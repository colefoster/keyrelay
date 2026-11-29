"""Detector precision on ordinary commands, recall on leaky ones, and the PreToolUse guard's contract."""

import base64
import json
from pathlib import Path
import subprocess
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import keyrelay_scan as scan  # noqa: E402
from command_corpus import FILE_TEXT, ORDINARY, generated_ordinary, leaky, public_anon_jwt  # noqa: E402
from secret_corpus import CASES  # noqa: E402

GUARD = ROOT / "hooks" / "guard_secrets.py"
# Stripe test-mode keys only reach a sandbox account; the guard leaves them alone on purpose.
NOT_BLOCKED = {"stripe-test"}


def guard(payload, raw=None):
    data = raw if raw is not None else json.dumps(payload).encode()
    result = subprocess.run([sys.executable, "-I", str(GUARD)], input=data, capture_output=True, timeout=10)
    return result.returncode, result.stdout.decode(), result.stderr.decode()


class PrecisionTest(unittest.TestCase):
    def test_ordinary_commands_have_no_findings(self):
        commands = ORDINARY + generated_ordinary()
        hits = [command for command in commands if scan.findings(command, "command")]
        self.assertEqual(hits, [], "false positives on ordinary commands")
        self.assertGreaterEqual(len(commands), 1000)

    def test_ordinary_file_text_has_no_findings(self):
        for text in FILE_TEXT:
            with self.subTest(text=text):
                self.assertEqual(scan.findings(text, "file"), [])

    def test_redaction_corpus_negatives(self):
        for label, text, rule, _ in CASES:
            if rule is None:
                with self.subTest(case=label):
                    self.assertEqual(scan.findings(text, "file"), [])

    def test_public_supabase_anon_key(self):
        self.assertEqual(scan.findings("curl -H 'apikey: %s' https://x.supabase.co" % public_anon_jwt()), [])


class RecallTest(unittest.TestCase):
    def test_leaky_commands_are_found_at_the_value(self):
        for label, command, value in leaky():
            with self.subTest(case=label):
                spans = scan.findings(command, "command")
                self.assertTrue(spans, "missed")
                if value:
                    self.assertIn(value, [command[start:end] for start, end, _ in spans])

    def test_redaction_corpus_positives(self):
        for label, text, rule, value in CASES:
            if rule and label not in NOT_BLOCKED:
                with self.subTest(case=label):
                    spans = scan.findings(text, "file")
                    self.assertTrue(spans)
                    self.assertTrue(any(value in text[start:end] or text[start:end] in value for start, end, _ in spans))

    def test_preview_never_contains_the_value(self):
        for label, command, value in leaky():
            spans = scan.findings(command, "command")
            shown = scan.preview(command, spans, "Bash(%s)")
            for start, end, _ in spans:
                secret = command[start:end]
                with self.subTest(case=label):
                    self.assertNotIn(secret, shown)
                    # No 4-character piece of the value survives either, beyond a known provider prefix.
                    body = secret[8:] if secret.startswith(("sk_live_", "rk_live_", "sk-", "ghp_", "github_pat_", "AKIA", "xox", "glpat-", "npm_", "sbp_", "eyJ")) else secret
                    pieces = {body[i:i + 4] for i in range(len(body) - 3)}
                    self.assertFalse([p for p in pieces if p in shown and not p.isdigit()], shown)

    def test_settings_previews_never_show_a_value(self):
        # Bare tokens, tokens as the first word, escaped spaces, and quoted passwords with brackets.
        texts = [value or command for _, command, value in leaky()]
        texts += ["Bash(%s)" % command for _, command, _ in leaky()]
        texts += ["Bash(%s --verbose)" % (value or command.split()[-1]) for _, command, value in leaky()]
        texts += ["Bash(mysql -u app -p'Pa(ss)[w0]rd%s' app)" % i for i in range(5)]
        texts += ["Bash(sshpass -p Pa55\\ w0rd\\ 9xQ ssh root@203.0.113.7)"]
        for text in texts:
            results = scan.scan_settings({"permissions": {"allow": [text]}})
            body = scan.RULE_TOOL.match(text).group("body") if scan.RULE_TOOL.match(text) else text
            kind = "command" if text.startswith("Bash(") else "file"
            secrets_in = [body[s:e] for s, e, _ in scan.findings(body, kind)]
            shown = json.dumps(results)
            for secret in secrets_in:
                with self.subTest(text=text[:40]):
                    core = secret[8:] if len(secret) > 16 else secret
                    pieces = {core[i:i + 6] for i in range(max(1, len(core) - 5))}
                    self.assertFalse([p for p in pieces if p in shown], shown)

    def test_quoted_passwords_with_brackets_are_found(self):
        for command in ("mysql -u app -p'Pa(ss)[w0]rd9' app", "PGPASSWORD='x(Y)z[1]2Q' psql -h db.example.com",
                        "sshpass -p 'a)b(c]d[9Z' ssh host"):
            with self.subTest(command=command):
                self.assertTrue(scan.findings(command))

    def test_hostile_settings_strings_are_fast(self):
        long_token = "Bash(PGPASSWORD=Abcd1234Zy psql " + "Q" * 1000000 + ")"
        for text in ("Bash(" + "A=b " * 50000 + ")", "Bash(" + "'" * 100000 + ")", "x" * 1000000,
                     "Bash(" + "a=\"" * 30000 + ")", "Bash(" + "-sshpass " * 40000 + ")", long_token):
            began = time.monotonic()
            scan.scan_settings({"a": [text]})
            self.assertLess(time.monotonic() - began, 4.5)

    def test_unknown_tool_and_first_word_are_not_echoed(self):
        token = "ghp_" + "aB3dQ9" * 6
        opaque = "Zq8" + "xY4kP2" * 5
        for text in (token + "(AKIA" + "QWERTYUIOPASDFGH" + ")", "Bash(%s --password Hunter2xyz9)" % opaque):
            shown = json.dumps(scan.scan_settings({"a": [text]}))
            self.assertNotIn(token, shown)
            self.assertNotIn(opaque, shown)

    def test_preview_hides_undetected_text(self):
        command = "PGPASSWORD=Abcd1234Zyx psql 'host=db sslpassword=Hunt3r2 dbname=app'"
        shown = scan.preview(command, scan.findings(command))
        self.assertNotIn("Hunt3r2", shown)
        self.assertTrue(shown.startswith("psql ..."), shown)

    def test_long_and_adversarial_input_is_fast(self):
        for text in ("mysql " * 170000, "redis-cli " * 100000, "curl " * 200000, "a=" * 500000,
                     "eyJ" + "A" * 20 + ".eyJ" + "B" * 500000 + "." + "C" * 30, "-----BEGIN PRIVATE KEY-----" * 30000):
            with self.subTest(text=text[:12]):
                began = time.monotonic()
                scan.findings(text[:1024 * 1024], "command")
                self.assertLess(time.monotonic() - began, 4.5)

    def test_deeply_nested_jwt_payload_still_counts(self):
        payload = base64.urlsafe_b64encode(b'{"a":' + b"[" * 5000 + b"]" * 5000 + b"}").decode().rstrip("=")
        token = "eyJhbGciOiJIUzI1NiJ9." + payload + "." + "sIg4tUr3-v4lu3_9xQ2pL7mN5kR8wZ1"
        self.assertEqual([rule for _, _, rule in scan.findings("TOKEN=" + token)], ["jwt"])


class GuardHookTest(unittest.TestCase):
    def test_bash_with_secret_is_denied_without_echoing_it(self):
        for label, command, value in leaky():
            with self.subTest(case=label):
                code, out, err = guard({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                        "tool_input": {"command": command}})
                self.assertEqual(code, 0)
                decision = json.loads(out)["hookSpecificOutput"]
                self.assertEqual(decision["permissionDecision"], "deny")
                self.assertIn("run --env", decision["permissionDecisionReason"])
                for start, end, _ in scan.findings(command):
                    self.assertNotIn(command[start:end], out + err)

    def test_ordinary_bash_passes_silently(self):
        for command in ORDINARY:
            with self.subTest(command=command):
                code, out, err = guard({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                        "tool_input": {"command": command}})
                self.assertEqual((code, out, err), (0, "", ""))

    def test_file_writes_with_secret_ask(self):
        command = dict((label, command) for label, command, _ in leaky())["anthropic"]
        value = command.split("=", 1)[1].split()[0]
        for tool, tool_input in (
                ("Write", {"file_path": "/tmp/app/.env", "content": "ANTHROPIC_API_KEY=" + value + "\n"}),
                ("Edit", {"file_path": "/tmp/app/config.py", "old_string": "x", "new_string": "KEY = '%s'" % value}),
                ("MultiEdit", {"file_path": "/tmp/a.py", "edits": [{"old_string": "a", "new_string": "b"},
                                                                   {"old_string": "c", "new_string": value}]}),
                ("NotebookEdit", {"notebook_path": "/tmp/n.ipynb", "new_source": "key = '%s'" % value})):
            with self.subTest(tool=tool):
                code, out, _ = guard({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input})
                decision = json.loads(out)["hookSpecificOutput"]
                self.assertEqual(decision["permissionDecision"], "ask")
                self.assertNotIn(value, out)

    def test_other_tools_and_events_pass(self):
        _, command, _ = leaky()[0]
        for payload in ({"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": command}},
                        {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": command}}):
            self.assertEqual(guard(payload), (0, "", ""))

    def test_bad_input_fails_open_quietly(self):
        _, command, value = leaky()[0]
        for raw in (b"", b"not json " + value.encode(), b"[1,2]", b'{"tool_input": 5}', b"\xff\xfe",
                    json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": 7}}).encode()):
            with self.subTest(raw=raw[:20]):
                code, out, err = guard(None, raw)
                self.assertEqual((code, out), (0, ""))
                self.assertNotIn(value, err)


if __name__ == "__main__":
    unittest.main()
