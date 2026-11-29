"""`keyrelay audit` on invented settings files in a temporary HOME. No real settings are read."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import keyrelay_scan  # noqa: E402
from command_corpus import ORDINARY, chars, leaky, password  # noqa: E402


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kr-audit-"))
        self.home, self.project = self.tmp / "home", self.tmp / "project"
        (self.home / ".claude").mkdir(parents=True)
        (self.project / ".claude").mkdir(parents=True)
        self.addCleanup(shutil.rmtree, self.tmp)

    def audit(self, *args, cwd=None):
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        result = subprocess.run([sys.executable, str(ROOT / "keyrelay.py"), "audit", *args], cwd=cwd or self.project,
                                env=env, capture_output=True, text=True, timeout=30)
        return result.returncode, result.stdout, result.stderr

    def write(self, path, document):
        path.write_text(json.dumps(document, indent=2), encoding="utf-8")

    def test_finds_saved_rules_and_env_and_masks_them(self):
        rows = leaky()
        pw = password()
        self.write(self.project / ".claude" / "settings.local.json", {"permissions": {
            "allow": ["Bash(%s)" % command for _, command, _ in rows] + ["Bash(npm run test:*)"],
            "deny": ["Read(./.env)"]}})
        self.write(self.home / ".claude" / "settings.json", {"env": {"DB_PASSWORD": pw, "LOG_LEVEL": "debug"}})
        code, out, err = self.audit()
        self.assertEqual(code, 1, err)
        self.assertIn("settings.local.json", out)
        self.assertIn("env.DB_PASSWORD", out)
        self.assertIn("****", out)
        self.assertNotIn("npm run test", out)
        code_json, out_json, _ = self.audit("--json")
        report = json.loads(out_json)
        self.assertEqual(code_json, 1)
        self.assertEqual(report["scanned"], 2)
        self.assertGreaterEqual(report["findings"], len(rows) + 1)
        rules = {item["path"] for file in report["files"] for item in file["findings"]}
        self.assertEqual({"permissions.allow[%d]" % i for i in range(len(rows))} | {"env.DB_PASSWORD"}, rules)
        for _, command, value in rows:
            secrets_in = [value] if value else []
            secrets_in += [command[s:e] for s, e, _ in keyrelay_scan.findings(command)]
            for secret in secrets_in:
                self.assertNotIn(secret, out + err + out_json)
        self.assertNotIn(pw, out + out_json)

    def test_clean_settings_exit_zero(self):
        self.write(self.project / ".claude" / "settings.local.json",
                   {"permissions": {"allow": ["Bash(%s)" % command for command in ORDINARY]}})
        code, out, _ = self.audit()
        self.assertEqual(code, 0)
        self.assertIn("No saved credentials found in 1 settings file", out)
        self.assertEqual(json.loads(self.audit("--json")[1])["findings"], 0)

    def test_tracked_by_git_is_reported(self):
        _, command, _ = leaky()[0]
        path = self.project / ".claude" / "settings.local.json"
        self.write(path, {"permissions": {"allow": ["Bash(%s)" % command]}})
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", ""), "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "init", "-q"], cwd=self.project, env=env, check=True)
        self.assertFalse(json.loads(self.audit("--json")[1])["files"][0]["tracked_by_git"])
        subprocess.run(["git", "add", "-f", ".claude/settings.local.json"], cwd=self.project, env=env, check=True)
        code, out, _ = self.audit()
        self.assertEqual(code, 1)
        self.assertIn("TRACKED BY GIT", out)

    def test_directory_walk_and_claude_json_approvals(self):
        _, command, value = leaky()[2]
        nested = self.tmp / "work" / "repo-a" / ".claude"
        nested.mkdir(parents=True)
        self.write(nested / "settings.local.json", {"permissions": {"allow": ["Bash(%s)" % command]}})
        skipped = self.tmp / "work" / "node_modules" / "pkg" / ".claude"
        skipped.mkdir(parents=True)
        self.write(skipped / "settings.json", {"permissions": {"allow": ["Bash(%s)" % command]}})
        report = json.loads(self.audit("--json", str(self.tmp / "work"))[1])
        self.assertEqual([Path(f["file"]).parent.parent.name for f in report["files"]], ["repo-a"])
        # ~/.claude.json: only saved tool approvals count; other state is ignored.
        self.write(self.home / ".claude.json", {"projects": {"/x": {"allowedTools": ["Bash(%s)" % command]}},
                                                "oauthAccount": {"note": command}})
        report = json.loads(self.audit("--json", cwd=self.tmp)[1])
        paths = [item["path"] for f in report["files"] for item in f["findings"]]
        self.assertEqual(paths, ["projects./x.allowedTools[0]"])
        self.assertNotIn(value, json.dumps(report))

    def test_git_fsmonitor_in_scanned_repo_does_not_run(self):
        _, command, _ = leaky()[0]
        self.write(self.project / ".claude" / "settings.local.json", {"permissions": {"allow": ["Bash(%s)" % command]}})
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", ""), "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "init", "-q"], cwd=self.project, env=env, check=True)
        marker = self.tmp / "fsmonitor-ran"
        hook = self.tmp / "monitor.sh"
        hook.write_text("#!/bin/sh\ntouch '%s'\n" % marker)
        hook.chmod(0o755)
        subprocess.run(["git", "config", "core.fsmonitor", str(hook)], cwd=self.project, env=env, check=True)
        self.assertEqual(self.audit()[0], 1)
        self.assertFalse(marker.exists())

    def test_mcp_server_env_in_claude_json(self):
        token = "ghp_" + "aB3dQ9" * 6
        self.write(self.home / ".claude.json", {"mcpServers": {"gh": {"env": {"GITHUB_TOKEN": token}}},
                                                "projects": {"/x": {"mcpServers": {"db": {"env": {"DB_PASSWORD": "Hunt3r2-xyz"}}}}}})
        code, out, _ = self.audit("--json", cwd=self.tmp)
        self.assertEqual(code, 1)
        paths = sorted(item["path"] for f in json.loads(out)["files"] for item in f["findings"])
        self.assertEqual(paths, ["mcpServers.gh.env.GITHUB_TOKEN", "projects./x.mcpServers.db.env.DB_PASSWORD"])
        self.assertNotIn(token, out)

    def test_mcp_server_headers_and_args_in_claude_json(self):
        token, pw = chars(40), password()
        self.write(self.home / ".claude.json", {"mcpServers": {
            "api": {"type": "http", "url": "https://mcp.example.com/mcp",
                    "headers": {"Authorization": "Bearer " + token, "X-API-Key": pw, "Accept": "application/json"}},
            "ref": {"type": "http", "url": "https://mcp.example.com/mcp",
                    "headers": {"Authorization": "Bearer ${API_TOKEN}", "X-API-Key": "${VENDOR_KEY}",
                                "X-CSRF-Token": chars(44)}},
            "cli": {"command": "npx", "args": ["-y", "vendor-mcp", "--api-key", token, "--password=" + pw,
                                               "--page-token", token, "--token", "${VENDOR_TOKEN}"]},
            "docker": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "DB_PASSWORD=" + pw, "-e",
                                                     "GITHUB_TOKEN", "ghcr.io/example/mcp:1"]}}})
        code, out, _ = self.audit("--json", cwd=self.tmp)
        self.assertEqual(code, 1)
        found = {item["path"]: item for f in json.loads(out)["files"] for item in f["findings"]}
        self.assertEqual(sorted(found), ["mcpServers.api.headers.Authorization", "mcpServers.api.headers.X-API-Key",
                                         "mcpServers.cli.args[3]", "mcpServers.cli.args[4]", "mcpServers.docker.args[4]"])
        self.assertEqual(found["mcpServers.cli.args[3]"]["preview"], "--api-key ****(40 chars)")
        self.assertEqual(found["mcpServers.cli.args[4]"]["preview"], "--password=****(%d chars)" % len(pw))
        self.assertEqual(found["mcpServers.docker.args[4]"]["preview"], "DB_PASSWORD=****(%d chars)" % len(pw))
        self.assertEqual(found["mcpServers.api.headers.Authorization"]["rule"], "auth-header")
        for secret in (token, pw, token[:8], pw[:6]):
            self.assertNotIn(secret, out)

    def test_fifo_deep_json_and_unreadable_directory(self):
        fifo = self.project / ".claude" / "settings.json"
        os.mkfifo(fifo)
        deep = self.tmp / "deep" / ".claude"
        deep.mkdir(parents=True)
        (deep / "settings.json").write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
        code, out, err = self.audit("--json", str(fifo), str(deep / "settings.json"))
        report = json.loads(out)
        self.assertEqual(code, 2)
        # Python 3.14+ parses the nesting and the scan hits the limit instead.
        errors = {e["error"] for e in report["errors"]}
        self.assertEqual(len(report["errors"]), 2)
        self.assertIn("not a regular file", errors)
        self.assertTrue(errors & {"unreadable or not JSON (RecursionError)", "nested too deeply to scan"}, errors)
        locked = self.tmp / "locked"
        (locked / "inner").mkdir(parents=True)
        os.chmod(locked / "inner", 0)
        self.addCleanup(os.chmod, locked / "inner", 0o755)
        if os.geteuid() != 0:
            code, out, err = self.audit(str(locked))
            self.assertEqual(code, 2)
            self.assertIn("could not be checked", out)

    def test_control_characters_in_names_are_escaped(self):
        _, command, _ = leaky()[0]
        evil = self.tmp / "evil\x1b[2J" / ".claude"
        evil.mkdir(parents=True)
        self.write(evil / "settings.json", {"permissions": {"allow\x07": ["Bash(%s)" % command]}})
        code, out, err = self.audit(str(self.tmp / ("evil\x1b[2J")))
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", out + err)
        self.assertNotIn("\x07", out + err)
        self.assertIn("\\x1b", out)

    def test_unreadable_and_invalid_files(self):
        _, command, value = leaky()[0]
        bad = self.project / ".claude" / "settings.local.json"
        bad.write_text('{"permissions": {"allow": ["Bash(%s)"' % command, encoding="utf-8")
        code, out, err = self.audit()
        self.assertEqual(code, 2)
        self.assertIn("not JSON", err)
        self.assertNotIn(value, out + err)
        code, _, err = self.audit(str(self.tmp / "missing.json"))
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
