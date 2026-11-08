#!/usr/bin/env python3
"""Install or remove Keyrelay's Claude Code redaction hook. Dry run by default.

Prints only the hook entries it adds or removes, never other settings content
(settings files can hold env secrets that would land in an agent transcript).
Writes atomically, keeping the file's mode and following a symlinked settings file
to its target. Keeps the newest BACKUPS_KEPT backups. POSIX only.
Exit status: 0 on success or dry run, 1 if nothing could be changed safely.
"""

import argparse
import json
import os
import re
import shlex
import stat
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "redact_secrets.py")
EVENTS = {"UserPromptSubmit": None, "PostToolUse": "*"}
MARKER = "keyrelay-hook"
BACKUPS_KEPT = 3
NEW_FILE_MODE = 0o600
sys.path.insert(0, HERE)
from redact_secrets import ERROR, reject  # noqa: E402  (stdlib-only, no side effects)
DEFAULT_SETTINGS = os.path.join("~", ".claude", "settings.json")


class InstallError(Exception):
    pass


def ours_pattern(script=SCRIPT):
    """Our entries: the marker comment (any checkout), or this checkout's script path in
    any quoting followed by --event (older installs). Other redact_secrets.py hooks are
    never touched."""
    path = re.escape(script)
    return re.compile(r"(?:'%s'|\"%s\"|(?<!\S)%s) --event (\w+)|#\s*%s:(\w+)\s*$"
                      % (path, path, path, MARKER))


OURS = ours_pattern()


def fallback_json(event):
    return json.dumps(reject(event, ERROR), separators=(",", ":"))


def command_for(event, python="python3", script=SCRIPT):
    # -I: ignore PYTHON* env vars and user site-packages. Capturing the hook's stdout
    # means the host sees exactly one object: the hook's complete output, or (if the
    # interpreter is missing or the hook exits non-zero, possibly after a partial
    # write) the fallback. Empty or non-JSON stdout would let a tool result through.
    # Output that is not empty and not shaped like one JSON object also becomes the fallback.
    fb = shlex.quote(fallback_json(event))
    return ("out=$(%s -I %s --event %s) || out=%s; case \"$out\" in ''|'{'*'}') ;; *) out=%s;; esac;"
            " [ -z \"$out\" ] || printf '%%s\\n' \"$out\" # %s:%s"
            % (shlex.quote(python), shlex.quote(script), event, fb, fb, MARKER, event))


def entry_for(event, python="python3"):
    group = {"hooks": [{"type": "command", "command": command_for(event, python),
                        "timeout": 5, "onFailure": "block"}]}
    if EVENTS[event]:
        group["matcher"] = EVENTS[event]
    return group


def is_ours(hook, event):
    command = hook.get("command") if isinstance(hook, dict) else None
    match = OURS.search(command) if isinstance(command, str) else None
    return bool(match) and (match.group(1) or match.group(2)) == event


def load(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise InstallError("%s is not valid JSON (%s); refusing to touch it" % (path, exc.msg))
    if not isinstance(data, dict):
        raise InstallError("%s is not a JSON object; refusing to touch it" % path)
    return data


def strip_ours(data):
    """Remove only our hook entries. Drop a group, event list, or 'hooks' object only if
    removing ours emptied it. Return the events an entry was removed from."""
    removed = []
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return removed
    for event in EVENTS:
        groups = hooks.get(event)
        if not isinstance(groups, list):
            continue
        kept = []
        for group in groups:
            inner = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(inner, list):
                kept.append(group)
                continue
            remaining = [h for h in inner if not is_ours(h, event)]
            removed.extend([event] * (len(inner) - len(remaining)))
            if len(remaining) == len(inner):
                kept.append(group)
            elif remaining:
                kept.append(dict(group, hooks=remaining))
        if kept or len(kept) == len(groups):
            hooks[event] = kept
        else:
            del hooks[event]
    if not hooks and removed:
        del data["hooks"]
    return removed


def planned(data, uninstall, python="python3"):
    """Return (new settings, removed events, added (event, command) pairs)."""
    new = json.loads(json.dumps(data))
    removed, added = strip_ours(new), []
    if not uninstall:
        hooks = new.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            raise InstallError("existing 'hooks' is not an object; refusing to touch it")
        for event in EVENTS:
            current = hooks.setdefault(event, [])
            if not isinstance(current, list):
                raise InstallError("existing hooks.%s is not a list; refusing to touch it" % event)
            entry = entry_for(event, python)
            current.append(entry)
            added.append((event, entry["hooks"][0]["command"]))
    return new, removed, added


def dump(data):
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def backup_key(name, prefix):
    match = re.fullmatch(re.escape(prefix) + r"(\d{8}-\d{6})(?:-(\d+))?", name)
    return (match.group(1), int(match.group(2) or 1)) if match else None


def make_backup(path, mode):
    """Copy path to a new, never-reused name with the original's mode; prune old ones."""
    directory, prefix = os.path.dirname(path), os.path.basename(path) + ".keyrelay-bak-"
    with open(path, "rb") as source:
        content = source.read()
    stamp, n = time.strftime("%Y%m%d-%H%M%S"), 1
    while True:
        backup = os.path.join(directory, prefix + stamp + ("-%d" % n if n > 1 else ""))
        try:
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, NEW_FILE_MODE)
            break
        except FileExistsError:
            n += 1
    with os.fdopen(fd, "wb") as handle:
        os.fchmod(handle.fileno(), mode)
        handle.write(content)
    ours = sorted((key, name) for name in os.listdir(directory)
                  for key in [backup_key(name, prefix)] if key)
    for _, name in ours[:-BACKUPS_KEPT]:
        os.unlink(os.path.join(directory, name))
    return backup


def write_atomic(path, text, mode):
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".",
                               suffix=".keyrelay-tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def resolve(path):
    """Follow a symlinked settings file so the write goes through to its target."""
    real = os.path.realpath(path)
    if os.path.islink(path) and not os.path.exists(real):
        raise InstallError("%s is a symlink to missing %s; refusing to touch it" % (path, real))
    return real


def check_python(python):
    if os.sep in python and not (os.path.isfile(python) and os.access(python, os.X_OK)):
        raise InstallError("--python %s is not an executable file" % python)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--settings", default=DEFAULT_SETTINGS,
                        help="settings file to edit (default: %(default)s)")
    parser.add_argument("--apply", action="store_true", help="write the change (makes a backup first)")
    parser.add_argument("--uninstall", action="store_true",
                        help="remove only Keyrelay's hook entries (dry run unless --apply)")
    parser.add_argument("--python", default="python3",
                        help="interpreter the hook command runs; an absolute path pins it "
                             "(default: %(default)s from the host's PATH)")
    args = parser.parse_args(argv)
    path = os.path.abspath(os.path.expanduser(args.settings))
    try:
        if not os.path.isfile(SCRIPT):
            raise InstallError("hook script missing: %s" % SCRIPT)
        check_python(args.python)
        real = resolve(path)
        old = load(real)
        new, removed, added = planned(old, args.uninstall, args.python)
    except (InstallError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    verb = "remove from" if args.uninstall else "merge into"
    print("Hook script (referenced in place, not copied): %s" % SCRIPT)
    print("Would %s: %s%s" % (verb, path, " -> %s" % real if real != path else ""))
    changed = new != old
    if not changed:
        print("(no changes: already %s)" % ("absent" if args.uninstall else "installed"))
    else:
        for event in removed:
            print("  remove hooks.%s: existing Keyrelay entry" % event)
        for event, command in added:
            print("  add    hooks.%s: %s" % (event, command))
        print("Only these entries change; other settings are kept and not shown.")
    if not args.apply:
        print("\nDry run only. Nothing written. Re-run with --apply%s to write." %
              (" --uninstall" if args.uninstall else ""))
        return 0
    if not changed:
        return 0
    try:
        if os.path.exists(real):
            mode = stat.S_IMODE(os.stat(real).st_mode)
            print("Backup: %s" % make_backup(real, mode))
        else:
            mode = NEW_FILE_MODE
            os.makedirs(os.path.dirname(real), exist_ok=True)
        write_atomic(real, dump(new), mode)
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    print("Wrote %s" % real)
    return 0


if __name__ == "__main__":
    sys.exit(main())
