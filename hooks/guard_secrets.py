#!/usr/bin/env python3
"""Claude Code PreToolUse guard: stop a literal credential before a Bash command or file write runs.

Bash commands with a literal secret are denied, so the secret is never run, approved, or saved as a
"don't ask again" rule; the reason tells Claude to use `keyrelay run` instead. A file write or edit with one
is sent to you to decide ("ask"), since test fixtures and .env templates are sometimes intended. The reason
names the rule only, never the value. Standard library only; no network, no files written, no logging.

Any error inside the guard lets the call through unchanged (fail-open): a broken guard must not stop every
command. It is a seatbelt for accidents, not a sandbox, and an agent that means to hide a secret can.
"""

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import keyrelay_scan  # noqa: E402

# Larger input could outrun the hook's 5 s timeout (about 2.5 s per MB worst case), which lets the call through
# anyway; past this size the guard passes it at once.
MAX_INPUT_BYTES = 1024 * 1024
VARIABLE = re.compile(r"(?<![\w$])(PGPASSWORD|MYSQL_PWD|SSHPASS|REDISCLI_AUTH)=")
HINT = {
    "sshpass": "SSHPASS",
    "redis-password": "REDISCLI_AUTH",
    "mysql-password": "MYSQL_PWD",
}


def texts(tool, tool_input):
    """(text, kind) pairs a tool call would run or write."""
    if tool == "Bash":
        yield tool_input.get("command"), "command"
    elif tool == "Write":
        yield tool_input.get("content"), "file"
    elif tool == "Edit":
        yield tool_input.get("new_string"), "file"
    elif tool == "MultiEdit":
        for edit in tool_input.get("edits") or []:
            if isinstance(edit, dict):
                yield edit.get("new_string"), "file"
    elif tool == "NotebookEdit":
        yield tool_input.get("new_source"), "file"


def decide(payload):
    if not isinstance(payload, dict) or payload.get("hook_event_name") != "PreToolUse":
        return None
    tool, tool_input = payload.get("tool_name"), payload.get("tool_input")
    if not isinstance(tool, str) or not isinstance(tool_input, dict):
        return None
    rules, named = [], None
    for text, kind in texts(tool, tool_input):
        if isinstance(text, str):
            rules += [rule for _, _, rule in keyrelay_scan.findings(text, kind)]
            named = named or VARIABLE.search(text)
    if not rules:
        return None
    names = ", ".join(sorted(set(rules)))
    if tool == "Bash":
        variable = named.group(1) if named else next((HINT[rule] for rule in rules if rule in HINT), "TOKEN")
        reason = (
            "Keyrelay blocked this command because it contains a literal credential (%s). Running it would put "
            "the credential in the command line and process list, and approving it with \"don't ask again\" can "
            "save it to .claude/settings.local.json. Do not retry with the value, and do not ask the user to paste it. "
            "Rewrite the command to read the credential from a variable and run it through Keyrelay, for example "
            "`npx -y keyrelay@0.2.0 run --env %s -- sh -c 'COMMAND USING \"$%s\"'`, then show the user the printed link so "
            "they can enter the credential in the browser form. If the credential was real, tell the user to "
            "rotate it, since it is already in this conversation." % (names, variable, variable))
        decision = "deny"
    else:
        target = os.path.basename(str(tool_input.get("file_path") or tool_input.get("notebook_path") or "the file"))
        # A file name can hold a token too, even glued to a prefix (backup-ghp_...); then it is not repeated.
        hidden = keyrelay_scan.findings(target, "file") or re.search(r"[A-Za-z0-9]{20}", target)
        target = "the file" if hidden else keyrelay_scan.printable(target)[:80]
        reason = (
            "Keyrelay: this %s writes what looks like a literal credential (%s) into %s. Allow it only if the "
            "value is a fake test fixture; otherwise have the file read the credential from an environment "
            "variable and supply it with `npx -y keyrelay@0.2.0 run --env NAME -- COMMAND`."
            % (tool, names, target))
        decision = "ask"
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": reason}}


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            return 0
        output = decide(json.loads(raw.decode("utf-8")))
    except Exception:  # noqa: BLE001 - fail open, and never echo input in a traceback.
        return 0
    if output:
        sys.stdout.write(json.dumps(output, ensure_ascii=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
