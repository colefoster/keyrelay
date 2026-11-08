#!/usr/bin/env python3
"""Draft Claude Code command hook. No network, credential storage, or logging.

POSIX only (fork, select). Writes at most one JSON object to stdout and exits 0,
or exits 1 without a decision only when stdout itself cannot be written, so the
installed shell wrapper (install.py) discards any partial output and prints its
event-specific fallback instead.
"""

import argparse
from collections import Counter
import json
import math
import os
import re
import select
import signal
import sys
import time


MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 64
EVENTS = ("UserPromptSubmit", "PostToolUse")
INSTRUCTION = (
    "Remove the credential and resubmit using its environment variable name. "
    "Ask the agent to run Keyrelay with --env NAME -- COMMAND, then enter the "
    "credential only in Keyrelay's one-time browser form. No credential was saved "
    "or registered by this hook; redaction markers are not retrievable handles."
)
ERROR = "Keyrelay hook could not safely inspect this event. Stop and inspect the hook locally."
# Claude Code ignores onFailure for PostToolUse: a crash, timeout, or non-JSON stdout
# lets the raw result through. So the hook must always print a decision itself, and
# finish well inside the 5 s host timeout.
BUDGET_SECONDS = 3.0
# Then at most this long to hand the decision to a slow (non-blocking) stdout.
WRITE_SECONDS = 1.0
# A stop only ends the current turn: the raw result stays in the transcript and the
# model reads it if the session is continued or resumed (seen live on 2.1.319).
STOP = ERROR + (" The tool result was not inspected and is still in the session "
                "transcript; start a new session instead of continuing this one.")
# Valid for any event; used only when the event itself is unknown (bad arguments).
# install.py's shell fallback prints the event-specific reject(event, ERROR) instead.
FAILSAFE = {"continue": False, "stopReason": STOP, "decision": "block", "reason": ERROR}


def token_rule(expression):
    # Avoid matching a prefix embedded in a longer identifier or a truncated value.
    return re.compile(r"(?<![A-Za-z0-9_-])(?:" + expression + r")(?![A-Za-z0-9_-])")


RULES = (
    ("aws-access-id", token_rule(r"(?:AKIA|ASIA)[A-Z0-9]{16}")),
    ("github", token_rule(r"(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})")),
    ("anthropic", token_rule(r"sk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{40,160}")),
    ("openai", token_rule(r"sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{40,240}|[A-Za-z0-9]{48})")),
    ("stripe", token_rule(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,200}")),
    ("slack", token_rule(r"xox[baprs]-[0-9]{10,13}-(?:[0-9]{10,13}-){1,2}[A-Za-z0-9]{24,64}")),
    ("slack-app", token_rule(r"xapp-[0-9]-[A-Z0-9]{10,16}-[0-9]{10,16}-[a-z0-9]{32,64}")),
    ("pem-private-key", re.compile(
        r"-----BEGIN (?P<label>(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY)-----"
        r"[\s\S]*?(?:-----END (?P=label)-----|\Z)"
    )),
)
ASSIGNMENT = re.compile(
    # Optional leading dashes catch CLI flags such as --api-key=VALUE.
    r"(?<![\w.-])-{0,2}(?P<name>[A-Za-z_][A-Za-z0-9_.-]{0,80})[\"']?\s*[:=]\s*"
    # Unbounded so long runs don't backtrack past the 3 s budget (a forced rejection);
    # secret_assignment enforces the 512 cap through TOKEN_VALUE.
    r"[\"']?(?P<value>[A-Za-z0-9_+/=.\-]{24,})(?![A-Za-z0-9_+/=.\-])"
)
SECRET_NAME = re.compile(
    r"(?:^|[_.-])(?:api[_-]?key|(?:access|auth|api|client)[_-]?(?:token|secret)|"
    r"secret(?:_access_key)?|token|password|passwd|private[_-]?key)$", re.I
)
HEX = re.compile(r"[0-9a-fA-F]+\Z")
UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
TOKEN_VALUE = re.compile(r"[A-Za-z0-9_+/=.\-]{24,512}\Z")


def entropy(value):
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in Counter(value).values())


def secret_assignment(name, value):
    return (bool(SECRET_NAME.search(name)) and bool(TOKEN_VALUE.fullmatch(value))
            and not HEX.fullmatch(value) and not UUID.fullmatch(value)
            and entropy(value) >= 4.0)


# A non-secret assignment's value can hide a secret one (X=abc=API_KEY=VALUE, since
# the value class includes '='). Rescan such values, a bounded number of levels deep
# so long a=a=a=... runs stay linear.
NESTED_ASSIGNMENT_DEPTH = 4


def assignments(text, pos=0, endpos=None, depth=0):
    for match in ASSIGNMENT.finditer(text, pos, len(text) if endpos is None else endpos):
        value = match.group("value")
        if secret_assignment(match.group("name"), value):
            yield match.span("value")
        elif depth < NESTED_ASSIGNMENT_DEPTH and "=" in value:
            yield from assignments(text, match.start("value"), match.end("value"), depth + 1)


def findings(text):
    """Return offsets and fixed rule names, never copies or fingerprints of secrets."""
    found = [(m.start(), m.end(), kind) for kind, rule in RULES for m in rule.finditer(text)]
    found.extend((start, end, "secret-assignment") for start, end in assignments(text))
    # Prefer the enclosing PEM block/provider token over nested assignment matches.
    selected = []
    for start, end, kind in sorted(found, key=lambda item: (item[0], -item[1])):
        if selected and start < selected[-1][1]:
            continue
        selected.append((start, end, kind))
    return selected


def redact_text(text):
    matches = findings(text)
    if not matches:
        return text, False
    pieces, cursor = [], 0
    for start, end, kind in matches:
        pieces.extend((text[cursor:start], "[KEYRELAY:" + kind + "; re-enter via Keyrelay]"))
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces), True


def redact_json(value, depth=0):
    """Keep tool output types/structure, including arbitrary MCP content blocks."""
    if depth > MAX_DEPTH:
        raise ValueError("nested input")
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        items = [redact_json(item, depth + 1) for item in value]
        return [item for item, _ in items], any(changed for _, changed in items)
    if isinstance(value, dict):
        result, changed = {}, False
        for key, item in value.items():
            safe_key, key_changed = redact_text(key)
            safe_item, item_changed = redact_json(item, depth + 1)
            if isinstance(item, str) and secret_assignment(key, item):
                safe_item = "[KEYRELAY:secret-assignment; re-enter via Keyrelay]"
                item_changed = True
            # Never silently drop data if two secret-bearing MCP keys collide.
            if safe_key in result:
                raise ValueError("redacted key collision")
            result[safe_key] = safe_item
            changed |= key_changed or item_changed
        return result, changed
    return value, False


def reject(event, reason):
    output = {"decision": "block", "reason": reason}
    if event == "UserPromptSubmit":
        output["hookSpecificOutput"] = {
            "hookEventName": event, "suppressOriginalPrompt": True,
        }
    else:
        # PostToolUse 'block' alone only annotates; it does not suppress a result.
        output.update({"continue": False, "stopReason": STOP})
    return output


def process(payload, event):
    if not isinstance(payload, dict) or payload.get("hook_event_name") != event:
        raise ValueError("invalid event")
    if event == "UserPromptSubmit":
        prompt = payload.get("prompt")
        if not isinstance(prompt, str):
            raise ValueError("invalid prompt")
        if findings(prompt):
            return reject(event, "Possible credential detected. " + INSTRUCTION)
    else:
        if not isinstance(payload.get("tool_name"), str) or "tool_response" not in payload:
            raise ValueError("invalid tool result")
        safe, changed = redact_json(payload["tool_response"])
        if changed:
            return {"hookSpecificOutput": {
                "hookEventName": event,
                "updatedToolOutput": safe,
                "additionalContext": "Possible credentials replaced by Keyrelay instructions. " + INSTRUCTION,
            }}
    return {}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def invalid_constant(_value):
    raise ValueError("non-finite JSON number")


def finite_float(value):
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON number")
    return parsed


def compute(event):
    """Read and judge one event. Expected input errors become a fixed rejection."""
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            # Drain to EOF (the parent's budget still applies) so the host never gets
            # EPIPE writing the rest, which it may treat as a hook failure (fail-open).
            while sys.stdin.buffer.read(1 << 20):
                pass
            raise ValueError("oversized input")
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                             parse_constant=invalid_constant, parse_float=finite_float)
        return process(payload, event)
    except (ValueError, RecursionError, OSError):
        # Exception messages and tracebacks can contain untrusted input. Never echo them.
        return reject(event, ERROR)


def serialize(output):
    return json.dumps(output, ensure_ascii=True, allow_nan=False).encode("ascii")


def write_all(fd, data, timeout=None):
    """Write every byte, waiting out EAGAIN (a non-blocking pipe) for up to timeout."""
    deadline = None if timeout is None else time.monotonic() + timeout
    view = memoryview(data)
    while view:
        try:
            view = view[os.write(fd, view):]
        except BlockingIOError:
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise TimeoutError("stdout not writable")
            select.select([], [fd], [], remaining)


def run_child(event, fd):
    """Worker side of the fork. Never returns; never prints a traceback."""
    code = 1
    try:
        write_all(fd, serialize(compute(event)))
        code = 0
    except BaseException:
        pass
    os._exit(code)


def supervise(event, budget=BUDGET_SECONDS):
    """Run compute() in a forked worker and return its decision, or a rejection.

    The parent only waits on a pipe, so a worker stuck inside C code (a regex holds
    the GIL), crashing, or writing garbage still yields a fail-closed answer in time.
    """
    deadline = time.monotonic() + budget
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        # The worker talks only through its pipe. Any escape from here (a signal, a
        # patched run_child) must not unwind into main() and print a second object.
        try:
            os.close(read_fd)
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, 1)
            run_child(event, write_fd)
        finally:
            os._exit(1)
    os.close(write_fd)
    chunks, finished = [], False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([read_fd], [], [], remaining)[0]:
                break
            chunk = os.read(read_fd, 1 << 20)
            if not chunk:
                finished = True
                break
            chunks.append(chunk)
    finally:
        os.close(read_fd)
        if not finished:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        _, status = os.waitpid(pid, 0)
    if not finished or status != 0:
        return reject(event, ERROR)
    try:
        output = json.loads(b"".join(chunks).decode("ascii"))
    except ValueError:
        output = None
    return output if isinstance(output, dict) else reject(event, ERROR)


def parse_event(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", choices=EVENTS, required=True)
    return parser.parse_args(argv).event


def main(argv=None):
    """Exit 0 with at most one JSON decision on stdout; exit 1 if stdout is unwritable.

    Non-JSON stdout, a crash, or a timeout lets a PostToolUse result through, so
    every other failure becomes a printed rejection.
    """
    origin = os.getpid()
    try:
        event = parse_event(argv)
    except BaseException:
        output = FAILSAFE
    else:
        try:
            output = supervise(event)
        except BaseException:
            output = reject(event, ERROR)
    if os.getpid() != origin:  # a forked worker escaped supervise(); never print twice
        os._exit(1)
    if output:
        try:
            write_all(1, serialize(output) + b"\n", WRITE_SECONDS)
        except BaseException:
            return 1  # install.py's wrapper discards partial output, prints its fallback
    return 0


if __name__ == "__main__":
    sys.exit(main())
