"""Detector precision on ordinary commands, recall on leaky ones, and the PreToolUse guard's contract."""

import base64
import json
from pathlib import Path
import re
import string
import subprocess
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import keyrelay_scan as scan  # noqa: E402
from command_corpus import FILE_TEXT, ORDINARY, chars, generated_ordinary, leaky, public_anon_jwt  # noqa: E402
from secret_corpus import CASES, invented  # noqa: E402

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
        # README: "none of over 1,100 ordinary commands" and "all 30 leaky command shapes".
        self.assertGreater(len(commands), 1100)
        self.assertEqual(len(leaky()), 30)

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

    def test_other_provider_formats(self):
        # Formats the README lists that the shared redaction corpus doesn't cover.
        for label, value in (("openrouter", "sk-or-v1-" + invented(64, "0123456789abcdef")),
                             ("google", "AIza" + invented(35)),
                             ("huggingface", "hf_" + invented(34, string.ascii_letters)),
                             ("sendgrid", "SG." + invented(22) + "." + invented(43, seed=7))):
            with self.subTest(case=label):
                text = "value: " + value
                spans = scan.findings(text, "file")
                self.assertTrue(any(value in text[start:end] for start, end, _ in spans), spans)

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

    def test_bare_header_does_not_hide_a_later_key(self):
        body = base64.b64encode(bytes(range(256)) * 3).decode()
        key = "-----BEGIN RSA PRIVATE KEY-----\n%s\n-----END RSA PRIVATE KEY-----\n" % "\n".join(
            body[i:i + 64] for i in range(0, len(body), 64))
        text = 'grep -q "-----BEGIN OPENSSH PRIVATE KEY-----" f\ncat <<EOF\n' + key + "EOF\n"
        for kind in ("command", "file"):
            with self.subTest(kind=kind):
                self.assertEqual([rule for _, _, rule in scan.findings(text, kind)], ["private-key"])

    def test_mcp_header_expansions_pass_and_shell_args_use_command_rules(self):
        for value in ("ApiKey ${ES_API_KEY}", "OAuth ${TOKEN}", "Bearer prefix-${TOKEN}", "key-$KEY", "{{token}}"):
            with self.subTest(value=value):
                self.assertIsNone(scan.header_finding("Authorization", value))
        self.assertEqual(scan.header_finding("Authorization", "ApiKey Hunt3r2xyzQ9"), "auth-header")
        for script in ("mysql -u root -pHunt3r2xyzQ9 db", "PGPASSWORD=Hunt3r2xyzQ9 psql -h db",
                       "sshpass -p Hunt3r2xyzQ9 ssh host"):
            with self.subTest(script=script):
                results = scan.scan_settings({"mcpServers": {"s": {"command": "sh", "args": ["-c", script]}}})
                self.assertEqual(len(results), 1)
                self.assertIn("****(12 chars)", results[0]["preview"])
                self.assertNotIn("Hunt3r", json.dumps(results))

    def test_dotted_letter_passwords_are_found_in_commands_and_env(self):
        # In a shell command or an env value, correct.horse.battery is the password itself, not code.
        for command in ("PGPASSWORD=correct.horse.battery psql -h db", "mysql -u app -pcorrect.horse.battery app",
                        "./bin/deploy --token process.env.DEPLOY_TOKEN"):
            with self.subTest(command=command):
                self.assertTrue(scan.findings(command))
        self.assertEqual(scan.env_finding("DB_PASSWORD", "correct.horse.battery"), "secret-env")
        # In file text it is still read as code.
        self.assertEqual(scan.findings("const token = process.env.GITHUB_TOKEN;\n", "file"), [])

    def test_env_passwords_with_brackets_are_found(self):
        for value in ("Pa(ss)[w0]rd", "x(Y)z[1]2Q", "hunter]2(9"):
            with self.subTest(value=value):
                self.assertEqual(scan.env_finding("DB_PASSWORD", value), "secret-env")
                results = scan.scan_settings({"env": {"PGPASSWORD": value}})
                self.assertEqual([r["rule"] for r in results], ["secret-env"])
                self.assertNotIn(value, json.dumps(results))
        # Expansions are filled in later, so they are not literals.
        for name, value in (("AUTH_TOKEN", "Bearer ${GITHUB_TOKEN}"), ("DB_PASSWORD", "pw-${ENV}-secret")):
            self.assertIsNone(scan.env_finding(name, value))

    def test_hostile_settings_strings_are_fast(self):
        long_token = "Bash(PGPASSWORD=Abcd1234Zy psql " + "Q" * 1000000 + ")"
        for text in ("Bash(" + "A=b " * 50000 + ")", "Bash(" + "'" * 100000 + ")", "x" * 1000000,
                     "Bash(" + "a=\"" * 30000 + ")", "Bash(" + "-sshpass " * 40000 + ")", long_token):
            began = time.monotonic()
            scan.scan_settings({"a": [text]})
            self.assertLess(time.monotonic() - began, 4.5)
        for server in ({"args": ["--password", "Ab1" * 400000]}, {"args": ["-e"] * 200000},
                       {"headers": {"x-" + "a-" * 400000 + "tokenz": "v" * 10}},
                       {"headers": {"Authorization": "Bearer " + "Ab1 " * 300000}}):
            began = time.monotonic()
            scan.scan_settings({"mcpServers": {"s": server}})
            self.assertLess(time.monotonic() - began, 4.5)

    def test_unknown_tool_and_first_word_are_not_echoed(self):
        token = "ghp_" + "aB3dQ9" * 6
        opaque = "Zq8" + "xY4kP2" * 5
        for text in (token + "(AKIA" + "QWERTYUIOPASDFGH" + ")", "Bash(%s --password Hunter2xyz9)" % opaque):
            shown = json.dumps(scan.scan_settings({"a": [text]}))
            self.assertNotIn(token, shown)
            self.assertNotIn(opaque, shown)

    def test_path_prefixed_program_shows_only_its_basename(self):
        token = "ghp_" + "aB3dQ9" * 6
        opaque = "Zq8" + "xY4kP2" * 5
        for text in ("Bash(/opt/%s/psql -h db -W)" % token, "Bash(/opt/%s/psql --password Hunter2xyz9)" % opaque,
                     "Bash('%s zz/psql' --password Hunter2xyz9)" % opaque):
            with self.subTest(text=text[:20]):
                results = scan.scan_settings({"a": [text]})
                self.assertEqual(len(results), 1)
                shown = json.dumps(results)
                self.assertNotIn(token[4:10], shown)
                self.assertNotIn(opaque[:6], shown)
                self.assertTrue(results[0]["preview"].startswith("Bash(psql ..."), shown)

    def test_preview_lists_at_most_five_findings(self):
        command = " ".join("--token %s" % chars(40) for _ in range(8))
        spans = scan.findings(command)
        self.assertEqual(len(spans), 8)
        shown = scan.preview(command, spans)
        self.assertEqual(shown.count("****"), 5)
        self.assertIn("(+3 more)", shown)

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
        token = "ghp_" + chars(36)
        for name in ("/tmp/%s.txt", "/tmp/backup-%s.txt", "/tmp/key_%s"):
            with self.subTest(name=name):
                code, out, _ = guard({"hook_event_name": "PreToolUse", "tool_name": "Write",
                                      "tool_input": {"file_path": name % token, "content": "GH_TOKEN=" + token}})
                self.assertIn("into the file", json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"])
                self.assertNotIn(token[10:16], out)

    def test_npx_pins_match_the_package_version(self):
        version = json.loads((ROOT / "package.json").read_text())["version"]
        for path in (GUARD, ROOT / "skills" / "keyrelay" / "SKILL.md", ROOT / "skills" / "audit" / "SKILL.md"):
            pins = re.findall(r"npx(?: -y)? keyrelay@(\S+)", path.read_text())
            with self.subTest(path=path.name):
                self.assertTrue(pins)
                self.assertEqual(set(pins), {version})
                self.assertNotIn("npx keyrelay@", path.read_text())
        plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
        self.assertEqual(plugin["version"], version)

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
