import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "hooks" / "install.py"
sys.path.insert(0, str(ROOT / "hooks"))
import install  # noqa: E402
sys.path.pop(0)
FAKE = "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE"
OTHER = {"type": "command", "command": "echo mine"}


def run(settings, *flags):
    return subprocess.run([sys.executable, str(INSTALL), "--settings", str(settings), *flags],
                          capture_output=True, text=True)


def ours(data):
    return [h for ev in data.get("hooks", {}).values() for g in ev for h in g["hooks"]
            if "keyrelay-hook:" in h["command"]]


class InstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "sub" / "settings.json"

    def write(self, data):
        self.path.parent.mkdir(exist_ok=True)
        self.path.write_text(data if isinstance(data, str) else json.dumps(data))

    def read(self):
        return json.loads(self.path.read_text())

    def test_dry_run_default_writes_nothing(self):
        r = run(self.path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("redact_secrets.py", r.stdout)
        self.assertIn("Dry run", r.stdout)
        self.assertFalse(self.path.parent.exists())
        original = {"model": "x"}
        self.write(original)
        text = self.path.read_text()
        run(self.path)
        self.assertEqual(self.path.read_text(), text)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_apply_missing_and_empty(self):
        self.assertEqual(run(self.path, "--apply").returncode, 0)
        self.assertEqual(len(ours(self.read())), 2)
        self.write("")
        self.assertEqual(run(self.path, "--apply").returncode, 0)
        data = self.read()
        self.assertEqual(len(ours(data)), 2)
        self.assertEqual(data["hooks"]["PostToolUse"][0]["matcher"], "*")
        self.assertEqual(data["hooks"]["UserPromptSubmit"][0]["hooks"][0]["onFailure"], "block")

    def test_apply_preserves_existing_and_backs_up(self):
        original = {"model": "opus", "permissions": {"allow": ["Bash(ls)"]},
                    "hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [OTHER]}],
                              "Stop": [{"hooks": [OTHER]}]}}
        self.write(original)
        r = run(self.path, "--apply")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = self.read()
        self.assertEqual(data["model"], "opus")
        self.assertEqual(data["permissions"], original["permissions"])
        self.assertEqual(data["hooks"]["Stop"], original["hooks"]["Stop"])
        self.assertEqual(data["hooks"]["PostToolUse"][0], original["hooks"]["PostToolUse"][0])
        self.assertEqual(len(data["hooks"]["PostToolUse"]), 2)
        backups = list(self.path.parent.glob("settings.json.keyrelay-bak-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(json.loads(backups[0].read_text()), original)

    def test_idempotent(self):
        self.write({"hooks": {"UserPromptSubmit": [{"hooks": [OTHER]}]}})
        run(self.path, "--apply")
        first = self.path.read_text()
        r = run(self.path, "--apply")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.path.read_text(), first)
        self.assertEqual(len(ours(self.read())), 2)

    def test_uninstall_removes_only_ours(self):
        original = {"hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [OTHER]}]}, "k": 1}
        self.write(original)
        run(self.path, "--apply")
        self.assertEqual(run(self.path, "--uninstall").returncode, 0)
        self.assertEqual(len(ours(self.read())), 2)  # dry run
        self.assertEqual(run(self.path, "--uninstall", "--apply").returncode, 0)
        self.assertEqual(self.read(), original)

    def test_upgrades_older_commands_from_this_checkout(self):
        quoted = ["python3 '%s' --event PostToolUse" % install.SCRIPT,
                  'python3 "%s" --event PostToolUse' % install.SCRIPT,
                  "python3 -I %s --event PostToolUse || printf x" % install.SCRIPT,
                  # A moved checkout: different path, but carries our marker.
                  "out=$(python3 -I /moved/hooks/redact_secrets.py --event PostToolUse)"
                  " # keyrelay-hook:PostToolUse"]
        for command in quoted:
            with self.subTest(command=command[:40]):
                old = {"type": "command", "timeout": 5, "onFailure": "block", "command": command}
                self.write({"hooks": {"PostToolUse": [{"matcher": "*", "hooks": [old]},
                                                      {"hooks": [OTHER]}]}})
                self.assertEqual(run(self.path, "--apply").returncode, 0)
                hooks = self.read()["hooks"]
                commands = [h["command"] for h in ours(self.read())]
                self.assertEqual(sorted(commands), sorted(install.command_for(e) for e in install.EVENTS))
                self.assertNotIn(command, json.dumps(hooks))
                self.assertIn(OTHER, [h for g in hooks["PostToolUse"] for h in g["hooks"]])
                self.assertIn('"continue":false', install.command_for("PostToolUse"))
                self.assertIn('"suppressOriginalPrompt":true', install.command_for("UserPromptSubmit"))

    def test_foreign_redact_hooks_are_never_touched(self):
        foreign = [{"type": "command", "command": c} for c in (
            "python3 /opt/acme/redact_secrets.py --event PostToolUse",
            "python3 '/opt/acme/redact_secrets.py' --event PostToolUse",
            'python3 "/opt/acme/redact_secrets.py" --event PostToolUse',
            "python3 /opt/acme%s --event PostToolUse" % install.SCRIPT)]
        original = {"hooks": {"PostToolUse": [{"matcher": "*", "hooks": foreign}]}}
        self.write(original)
        self.assertEqual(run(self.path, "--apply").returncode, 0)
        self.assertEqual(self.read()["hooks"]["PostToolUse"][0], original["hooks"]["PostToolUse"][0])
        self.assertEqual(run(self.path, "--uninstall", "--apply").returncode, 0)
        self.assertEqual(self.read(), original)

    def test_backups_never_overwritten(self):
        self.write({"a": 1})
        run(self.path, "--apply")
        run(self.path, "--uninstall", "--apply")
        backups = sorted(self.path.parent.glob("settings.json.keyrelay-bak-*"))
        self.assertEqual(len(backups), 2)
        self.assertIn({"a": 1}, [json.loads(b.read_text()) for b in backups])

    def test_uninstall_on_clean_file_is_noop(self):
        self.write({"a": 1})
        self.assertEqual(run(self.path, "--uninstall", "--apply").returncode, 0)
        self.assertEqual(self.read(), {"a": 1})

    def test_invalid_json_refused(self):
        for bad in ("{not json", "[1]"):
            self.write(bad)
            for flags in ((), ("--apply",), ("--uninstall", "--apply")):
                r = run(self.path, *flags)
                self.assertEqual(r.returncode, 1)
                self.assertIn("refusing", r.stderr)
                self.assertEqual(self.path.read_text(), bad)
        self.assertEqual(list(self.path.parent.glob("*bak*")), [])


    def test_settings_content_never_printed(self):
        self.write({"env": {"GITHUB_TOKEN": FAKE}, "model": "x"})
        for flags in ((), ("--apply",), ("--apply",), ("--uninstall",), ("--uninstall", "--apply")):
            with self.subTest(flags=flags):
                r = run(self.path, *flags)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn(FAKE, r.stdout + r.stderr)
                self.assertNotIn("GITHUB_TOKEN", r.stdout + r.stderr)
                self.assertNotIn('"model"', r.stdout)
        self.assertEqual(self.read()["env"]["GITHUB_TOKEN"], FAKE)
        self.write('{"env": {"GITHUB_TOKEN": "%s"}' % FAKE)  # invalid JSON error path
        r = run(self.path, "--apply")
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(FAKE, r.stdout + r.stderr)

    def test_reports_only_added_and_removed_entries(self):
        self.write({"model": "x"})
        r = run(self.path)
        self.assertIn("add    hooks.PostToolUse: " + install.command_for("PostToolUse"), r.stdout)
        run(self.path, "--apply")
        r = run(self.path, "--uninstall")
        self.assertIn("remove hooks.UserPromptSubmit: existing Keyrelay entry", r.stdout)
        self.assertIn("(no changes: already installed)", run(self.path, "--apply").stdout)

    def mode(self, path):
        return stat.S_IMODE(os.stat(path).st_mode)

    def test_mode_preserved_and_no_fixed_temp_name(self):
        self.write({"a": 1})
        os.chmod(self.path, 0o600)
        (self.path.parent / "settings.json.keyrelay-tmp").symlink_to("/nonexistent/target")
        old_umask = os.umask(0o022)
        try:
            self.assertEqual(run(self.path, "--apply").returncode, 0)
            self.assertEqual(self.mode(self.path), 0o600)
            backup, = self.path.parent.glob("settings.json.keyrelay-bak-*")
            self.assertEqual(self.mode(backup), 0o600)
            os.chmod(self.path, 0o640)
            self.assertEqual(run(self.path, "--uninstall", "--apply").returncode, 0)
            self.assertEqual(self.mode(self.path), 0o640)
            fresh = self.path.parent / "fresh.json"
            self.assertEqual(run(fresh, "--apply").returncode, 0)
            self.assertEqual(self.mode(fresh), 0o600)
        finally:
            os.umask(old_umask)
        names = {p.name for p in self.path.parent.iterdir()}
        self.assertFalse([n for n in names if n.endswith(".keyrelay-tmp") and n.startswith(".")])

    def test_symlinked_settings_written_through(self):
        target = Path(self.tmp.name) / "dotfiles" / "settings.json"
        target.parent.mkdir()
        target.write_text(json.dumps({"a": 1}))
        os.chmod(target, 0o600)
        self.path.parent.mkdir()
        self.path.symlink_to(target)
        self.assertEqual(run(self.path, "--apply").returncode, 0)
        self.assertTrue(self.path.is_symlink())
        self.assertEqual(len(ours(json.loads(target.read_text()))), 2)
        self.assertEqual(self.mode(target), 0o600)
        self.assertEqual(len(list(target.parent.glob("settings.json.keyrelay-bak-*"))), 1)
        dangling = self.path.parent / "dangling.json"
        dangling.symlink_to(Path(self.tmp.name) / "missing.json")
        r = run(dangling, "--apply")
        self.assertEqual(r.returncode, 1)
        self.assertIn("refusing", r.stderr)

    def test_uninstall_keeps_preexisting_empty_containers(self):
        for original in ({"hooks": {}}, {"hooks": {"PostToolUse": []}}):
            with self.subTest(original=original):
                self.write(original)
                r = run(self.path, "--uninstall", "--apply")
                self.assertEqual(r.returncode, 0)
                self.assertIn("no changes", r.stdout)
                self.assertEqual(self.read(), original)
                self.assertEqual(list(self.path.parent.glob("*bak*")), [])

    def test_backups_pruned_to_newest(self):
        self.write({"a": 1})
        for _ in range(4):
            run(self.path, "--apply")
            run(self.path, "--uninstall", "--apply")
        backups = list(self.path.parent.glob("settings.json.keyrelay-bak-*"))
        self.assertEqual(len(backups), install.BACKUPS_KEPT)
        unrelated = self.path.parent / "settings.json.keyrelay-bak-notes"
        unrelated.write_text("keep")
        run(self.path, "--apply")
        self.assertTrue(unrelated.exists())

    def test_python_option_pins_interpreter(self):
        r = run(self.path, "--apply", "--python", sys.executable)
        self.assertEqual(r.returncode, 0, r.stderr)
        for command in (h["command"] for h in ours(self.read())):
            self.assertTrue(command.startswith("out=$(%s -I " % sys.executable))
        r = run(self.path, "--apply", "--python", "/nonexistent/python3")
        self.assertEqual(r.returncode, 1)
        self.assertIn("not an executable", r.stderr)

    def test_wrapper_turns_non_json_stdout_into_fallback(self):
        import subprocess, tempfile
        cases = {'print("not json")': "fallback", 'print("{\\"ok\\": 1}")': '{"ok": 1}', "pass": "",
                 'import sys; sys.stdout.write("{\\"a\\":"); sys.exit(1)': "fallback"}
        with tempfile.TemporaryDirectory() as tmp:
            hook = Path(tmp) / "h.py"
            for body, want in cases.items():
                hook.write_text(body + "\n")
                cmd = install.command_for("PostToolUse", script=str(hook))
                out = subprocess.run(["sh", "-c", cmd], input="{}", capture_output=True, text=True).stdout.strip()
                if want == "fallback":
                    self.assertEqual(json.loads(out), json.loads(install.fallback_json("PostToolUse")), body)
                else:
                    self.assertEqual(out, want, body)

    def test_example_matches_installed_command(self):
        example = json.loads((ROOT / "hooks" / "claude-settings.example.json").read_text())
        placeholder = "/ABSOLUTE/PATH/TO/keyrelay/hooks/redact_secrets.py"
        for event in install.EVENTS:
            expected = install.entry_for(event)
            expected["hooks"][0]["command"] = install.command_for(event, script=placeholder)
            self.assertEqual(example["hooks"][event], [expected])

if __name__ == "__main__":
    unittest.main()
