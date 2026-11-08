import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "hooks" / "install.py"
OTHER = {"type": "command", "command": "echo mine"}


def run(settings, *flags):
    return subprocess.run([sys.executable, str(INSTALL), "--settings", str(settings), *flags],
                          capture_output=True, text=True)


def ours(data):
    return [h for ev in data.get("hooks", {}).values() for g in ev for h in g["hooks"]
            if "redact_secrets.py" in h["command"]]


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

    def test_upgrades_older_bare_command_to_fail_closed_wrapper(self):
        old = {"type": "command", "timeout": 5, "onFailure": "block",
               "command": "python3 '/old path/hooks/redact_secrets.py' --event PostToolUse"}
        self.write({"hooks": {"PostToolUse": [{"matcher": "*", "hooks": [old]}, {"hooks": [OTHER]}]}})
        self.assertEqual(run(self.path, "--apply").returncode, 0)
        commands = [h["command"] for h in ours(self.read())]
        self.assertEqual(len(commands), 2)
        for command in commands:
            self.assertIn("python3 -I ", command)
            self.assertIn("|| printf ", command)
            self.assertIn('"continue":false', command)
        self.assertIn(OTHER, [h for g in self.read()["hooks"]["PostToolUse"] for h in g["hooks"]])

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


if __name__ == "__main__":
    unittest.main()
