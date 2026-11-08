#!/usr/bin/env python3
"""Install or remove Keyrelay's Claude Code redaction hook. Dry run by default."""

import argparse
import difflib
import json
import os
import re
import shlex
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "redact_secrets.py")
EVENTS = {"UserPromptSubmit": None, "PostToolUse": "*"}
# Matches both the current wrapped command and the older bare one.
OURS = re.compile(r"redact_secrets\.py'? --event (\w+)(?:\s|$)")
sys.path.insert(0, HERE)
from redact_secrets import FAILSAFE  # noqa: E402  (stdlib-only, no side effects)
FAILSAFE_JSON = json.dumps(FAILSAFE, separators=(",", ":"))
DEFAULT_SETTINGS = os.path.join("~", ".claude", "settings.json")


class InstallError(Exception):
    pass


def command_for(event):
    # -I: ignore PYTHON* env vars and user site-packages. The printf fallback runs if
    # python3 is missing or exits non-zero, because the host treats empty or non-JSON
    # stdout as success and would pass the raw tool result through.
    return "python3 -I %s --event %s || printf '%%s\\n' %s" % (
        shlex.quote(SCRIPT), event, shlex.quote(FAILSAFE_JSON))


def entry_for(event):
    group = {"hooks": [{"type": "command", "command": command_for(event),
                        "timeout": 5, "onFailure": "block"}]}
    if EVENTS[event]:
        group["matcher"] = EVENTS[event]
    return group


def is_ours(hook, event):
    match = OURS.search(hook.get("command") or "") if isinstance(hook, dict) else None
    return bool(match) and match.group(1) == event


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
        raise InstallError("%s is not valid JSON (%s); refusing to touch it" % (path, exc))
    if not isinstance(data, dict):
        raise InstallError("%s is not a JSON object; refusing to touch it" % path)
    return data


def strip_ours(data):
    """Remove only our hook entries; drop groups/keys that become empty because of that."""
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return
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
            if len(remaining) == len(inner):
                kept.append(group)
            elif remaining:
                kept.append(dict(group, hooks=remaining))
        if kept:
            hooks[event] = kept
        else:
            del hooks[event]
    if not hooks:
        del data["hooks"]


def planned(data, uninstall):
    new = json.loads(json.dumps(data))
    strip_ours(new)
    if not uninstall:
        hooks = new.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            raise InstallError("existing 'hooks' is not an object; refusing to touch it")
        for event in EVENTS:
            current = hooks.setdefault(event, [])
            if not isinstance(current, list):
                raise InstallError("existing hooks.%s is not a list; refusing to touch it" % event)
            current.append(entry_for(event))
    return new


def dump(data):
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", default=DEFAULT_SETTINGS,
                        help="settings file to edit (default: %(default)s)")
    parser.add_argument("--apply", action="store_true", help="write the change (makes a backup first)")
    parser.add_argument("--uninstall", action="store_true",
                        help="remove only Keyrelay's hook entries (dry run unless --apply)")
    args = parser.parse_args(argv)
    path = os.path.abspath(os.path.expanduser(args.settings))
    write = args.apply
    try:
        if not os.path.isfile(SCRIPT):
            raise InstallError("hook script missing: %s" % SCRIPT)
        old = load(path)
        new = planned(old, args.uninstall)
    except (InstallError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    before, after = dump(old) if old else "{}\n", dump(new)
    verb = "remove from" if args.uninstall else "merge into"
    print("Hook script (referenced in place, not copied): %s" % SCRIPT)
    print("Would %s: %s" % (verb, path))
    diff = list(difflib.unified_diff(before.splitlines(), after.splitlines(), "before", "after", lineterm=""))
    print("\n".join(diff) if diff else "(no changes: already %s)" % ("absent" if args.uninstall else "installed"))
    if not write:
        print("\nDry run only. Nothing written. Re-run with --apply%s to write." %
              (" --uninstall" if args.uninstall else ""))
        return 0
    if not diff:
        return 0
    if os.path.exists(path):
        backup = "%s.keyrelay-bak-%s" % (path, time.strftime("%Y%m%d-%H%M%S"))
        n = 1
        while os.path.exists(backup):  # never overwrite an earlier backup
            n += 1
            backup = "%s.keyrelay-bak-%s-%d" % (path, time.strftime("%Y%m%d-%H%M%S"), n)
        shutil.copy2(path, backup)
        print("Backup: %s" % backup)
    else:
        os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".keyrelay-tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(after)
    os.replace(tmp, path)
    print("Wrote %s" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
