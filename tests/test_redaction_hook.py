import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from hooks import redact_secrets as hook
from secret_corpus import CASES, invented


ROOT = Path(__file__).resolve().parents[1]


class DetectionTest(unittest.TestCase):
    def test_corpus(self):
        for label, text, rule, value in CASES:
            with self.subTest(case=label):
                matches = hook.findings(text)
                self.assertEqual({kind for _, _, kind in matches}, {rule} if rule else set())
                safe, changed = hook.redact_text(text)
                self.assertEqual(changed, bool(rule))
                if rule:
                    self.assertNotIn(value, safe)
                    self.assertIn("KEYRELAY:", safe)
                    self.assertEqual(hook.redact_text(safe), (safe, False))
                else:
                    self.assertEqual(safe, text)

    def test_multiple_values_and_surrounding_text(self):
        secret = "ghp_" + invented(36)
        other = "sk-proj-" + invented(100)
        safe, changed = hook.redact_text("start " + secret + " mid " + other + " end " + secret)
        self.assertTrue(changed)
        self.assertNotIn(secret, safe)
        self.assertNotIn(other, safe)
        self.assertTrue(safe.startswith("start ") and " mid " in safe and " end " in safe)
        self.assertEqual(safe.count("KEYRELAY:"), 3)

    def test_generated_hash_and_uuid_negatives(self):
        for seed in range(100):
            for size in (32, 40, 64, 128):
                self.assertFalse(hook.findings("TOKEN=" + invented(size, "0123456789abcdef", seed)))

    def test_structured_negative_properties(self):
        for value in (invented(40, "0123456789abcdef"),
                      "550e8400-e29b-41d4-a716-446655440000",
                      "The token parser should handle escaped strings correctly.",
                      "${SERVICE_API_KEY}", "x" * 48):
            response = {"token": value}
            self.assertEqual(hook.redact_json(response), (response, False))

    def test_flag_and_chained_assignments(self):
        value = invented(40)
        for template in ("--api-key={}", "-api_key={}", "run --token={} now", "X=abc=API_KEY={}",
                         "a=b=c=d=SERVICE_AUTH_TOKEN={}", "--client-secret='{}'"):
            with self.subTest(template=template):
                text = template.format(value)
                self.assertEqual({kind for _, _, kind in hook.findings(text)}, {"secret-assignment"})
                safe, changed = hook.redact_text(text)
                self.assertTrue(changed)
                self.assertNotIn(value, safe)
        for text in ("--api-key=${SERVICE_API_KEY}", "--request-id=" + value,
                     "X=abc=API_KEY=" + invented(40, "0123456789abcdef"), "--api-key"):
            with self.subTest(negative=text):
                self.assertEqual(hook.findings(text), [])

    def test_chained_assignment_runs_stay_linear(self):
        start = time.monotonic()
        hook.findings("a=" * 200000 + invented(40))
        hook.findings("=".join(invented(30, seed=n) for n in range(2000)))
        self.assertLess(time.monotonic() - start, 2)

    def test_many_values_are_all_removed(self):
        secret = "ghp_" + invented(36)
        safe, changed = hook.redact_text((secret + "\n") * 1000)
        self.assertTrue(changed)
        self.assertNotIn(secret, safe)
        self.assertEqual(safe.count("KEYRELAY:"), 1000)


class ContractTest(unittest.TestCase):
    def invoke(self, event, payload=None, raw=None):
        if raw is None:
            raw = json.dumps(payload).encode()
        child = subprocess.run(
            [sys.executable, str(ROOT / "hooks/redact_secrets.py"), "--event", event],
            input=raw, capture_output=True, timeout=5,
        )
        self.assertEqual(child.returncode, 0)
        self.assertEqual(child.stderr, b"")
        return json.loads(child.stdout) if child.stdout else {}, child.stdout

    def test_every_positive_is_blocked_without_prompt_echo(self):
        for label, text, rule, value in CASES:
            if not rule:
                continue
            with self.subTest(case=label):
                output, raw = self.invoke("UserPromptSubmit", {
                    "hook_event_name": "UserPromptSubmit", "prompt": text,
                    "transcript_path": "/must/not/read", "session_id": "untrusted",
                })
                self.assertEqual(output["decision"], "block")
                self.assertTrue(output["hookSpecificOutput"]["suppressOriginalPrompt"])
                self.assertNotIn(value.encode(), raw)
                self.assertIn("Keyrelay", output["reason"])

    def test_clean_prompt_is_silent(self):
        output, raw = self.invoke("UserPromptSubmit", {
            "hook_event_name": "UserPromptSubmit", "prompt": "Fix the UUID parser",
        })
        self.assertEqual((output, raw), ({}, b""))

    def test_bash_replacement_preserves_shape_and_flags(self):
        secret = "ghp_" + invented(36)
        response = {"stdout": "before " + secret + " after", "stderr": secret,
                    "interrupted": False, "isImage": False, "exitCode": 3}
        output, raw = self.invoke("PostToolUse", {
            "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": response,
        })
        specific = output["hookSpecificOutput"]
        self.assertEqual(specific["hookEventName"], "PostToolUse")
        self.assertNotIn("decision", output)
        safe = specific["updatedToolOutput"]
        self.assertEqual(safe.keys(), response.keys())
        self.assertEqual(safe["exitCode"], 3)
        self.assertIs(safe["interrupted"], False)
        self.assertIn("before ", safe["stdout"])
        self.assertIn(" after", safe["stdout"])
        self.assertNotIn(secret.encode(), raw)

    def test_nested_mcp_response_and_sensitive_property(self):
        value = invented(40)
        response = {"content": [{"type": "text", "text": "API_KEY=" + value}],
                    "structuredContent": {"api_key": value}, "isError": True}
        output, raw = self.invoke("PostToolUse", {
            "hook_event_name": "PostToolUse", "tool_name": "mcp__demo__lookup",
            "tool_response": response,
        })
        safe = output["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(safe["content"][0]["type"], "text")
        self.assertIs(safe["isError"], True)
        self.assertNotIn(value.encode(), raw)

    def test_all_positive_outputs_are_replaced(self):
        for label, text, rule, value in CASES:
            if not rule:
                continue
            with self.subTest(case=label):
                output = hook.process({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                                       "tool_response": {"stdout": text}}, "PostToolUse")
                self.assertNotIn(value, json.dumps(output))
                self.assertIn("updatedToolOutput", output["hookSpecificOutput"])

    def test_clean_result_is_silent_and_ignores_metadata(self):
        secret = "ghp_" + invented(36)
        output, raw = self.invoke("PostToolUse", {
            "hook_event_name": "PostToolUse", "tool_name": secret,
            "tool_input": {"command": secret}, "tool_response": {"stdout": "safe"},
        })
        self.assertEqual((output, raw), ({}, b""))

    def test_arbitrary_mcp_keys_are_redacted(self):
        secret = "ghp_" + invented(36)
        safe, changed = hook.redact_json({secret: "safe"})
        self.assertTrue(changed)
        self.assertNotIn(secret, json.dumps(safe))

    def test_redacted_key_collision_stops_without_echo(self):
        secret = "ghp_" + invented(36)
        second = "ghp_" + invented(36, seed=55)
        output, raw = self.invoke("PostToolUse", {
            "hook_event_name": "PostToolUse", "tool_name": "mcp__demo__lookup",
            "tool_response": {secret: 1, second: 2},
        })
        self.assertIs(output["continue"], False)
        self.assertNotIn(secret.encode(), raw)
        self.assertNotIn(second.encode(), raw)

    def test_invalid_inputs_stop_without_echo(self):
        secret = "ghp_" + invented(36)
        invalid = [b"", ("broken " + secret).encode(), b"\xff", b"[]", b"null",
                   b'{"prompt":"first","prompt":"second"}', b'{"n":NaN}',
                   b'{"n":Infinity}', b'{"n":1e999}',
                   b'{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{"n":1e999}}',
                   b"[" * 2000 + b"]" * 2000,
                   b" " * (hook.MAX_INPUT_BYTES + 1)]
        for event in hook.EVENTS:
            for index, raw in enumerate(invalid):
                with self.subTest(event=event, case=index):
                    output, emitted = self.invoke(event, raw=raw)
                    self.assertEqual(output["decision"], "block")
                    self.assertNotIn(secret.encode(), emitted)
                    if event == "UserPromptSubmit":
                        self.assertTrue(output["hookSpecificOutput"]["suppressOriginalPrompt"])
                    else:
                        self.assertIs(output["continue"], False)

    def test_missing_fields_mismatched_event_and_deep_structure(self):
        bad = [{}, {"hook_event_name": "PostToolUse"},
               {"hook_event_name": "UserPromptSubmit", "prompt": 42}]
        for payload in bad:
            output, _ = self.invoke("UserPromptSubmit", payload)
            self.assertEqual(output["decision"], "block")
        nested = "safe"
        for _ in range(hook.MAX_DEPTH + 2):
            nested = [nested]
        output, _ = self.invoke("PostToolUse", {
            "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": nested,
        })
        self.assertIs(output["continue"], False)

    def test_no_file_or_network_access_in_processing(self):
        with patch("builtins.open", side_effect=AssertionError("file access")), \
                patch("socket.socket", side_effect=AssertionError("network access")):
            result = hook.process({"hook_event_name": "UserPromptSubmit", "prompt": "hello"},
                                  "UserPromptSubmit")
            self.assertEqual(result, {})

    def test_example_is_inert_synchronous_command_configuration(self):
        settings = json.loads((ROOT / "hooks/claude-settings.example.json").read_text())
        self.assertEqual(set(settings["hooks"]), set(hook.EVENTS))
        for event in hook.EVENTS:
            entry = settings["hooks"][event][0]
            command = entry["hooks"][0]
            self.assertEqual(command["type"], "command")
            self.assertEqual(command["onFailure"], "block")
            self.assertNotIn("async", command)
            self.assertIn("--event " + event, command["command"])


class FailClosedTest(unittest.TestCase):
    """Claude Code lets PostToolUse results through on crash, timeout, or bad stdout."""

    def assert_rejected(self, output, event="PostToolUse"):
        self.assertEqual(output, hook.reject(event, hook.ERROR))

    def test_unexpected_exception_in_worker_fails_closed(self):
        with patch.object(hook, "compute", side_effect=RuntimeError("boom ghp_x")):
            self.assert_rejected(hook.supervise("PostToolUse", budget=2))

    def test_worker_over_budget_is_killed_and_fails_closed(self):
        with patch.object(hook, "compute", side_effect=lambda event: time.sleep(30)):
            start = time.monotonic()
            self.assert_rejected(hook.supervise("PostToolUse", budget=0.3))
            self.assertLess(time.monotonic() - start, 2)

    def test_malformed_or_missing_worker_output_fails_closed(self):
        for garbage in (b"not json", b"[]", b"\xff", b'{"a": 1'):
            with patch.object(hook, "compute", return_value={}), \
                    patch.object(hook, "serialize", return_value=garbage):
                self.assert_rejected(hook.supervise("PostToolUse", budget=2))
        with patch.object(hook, "compute", side_effect=lambda event: os._exit(0)):
            self.assert_rejected(hook.supervise("PostToolUse", budget=2))
        with patch.object(hook, "compute", return_value={"bad": {1, 2}}):  # unserializable
            self.assert_rejected(hook.supervise("PostToolUse", budget=2))

    def test_main_turns_any_supervisor_error_into_rejection(self):
        for error in (ValueError("x"), RuntimeError("x"), KeyboardInterrupt(), OSError("x")):
            with self.subTest(error=type(error).__name__), \
                    patch.object(hook, "supervise", side_effect=error), \
                    patch.object(hook, "write_all") as write:
                self.assertEqual(hook.main(["--event", "PostToolUse"]), 0)
                emitted = json.loads(write.call_args[0][1])
                self.assert_rejected(emitted)

    def test_bad_arguments_print_universal_failsafe(self):
        for argv in ([], ["--event", "Stop"], ["--bogus"]):
            with self.subTest(argv=argv):
                child = subprocess.run([sys.executable, "-I", str(ROOT / "hooks/redact_secrets.py"), *argv],
                                       input=b"{}", capture_output=True, timeout=5)
                self.assertEqual(child.returncode, 0)
                self.assertEqual(json.loads(child.stdout), hook.FAILSAFE)
                self.assertIs(hook.FAILSAFE["continue"], False)

    def test_unwritable_stdout_exits_nonzero_for_shell_fallback(self):
        with patch.object(hook, "supervise", return_value=hook.reject("PostToolUse", hook.ERROR)), \
                patch.object(hook, "write_all", side_effect=BrokenPipeError()):
            self.assertEqual(hook.main(["--event", "PostToolUse"]), 1)

    def test_installed_command_falls_back_when_interpreter_fails(self):
        sys.path.insert(0, str(ROOT / "hooks"))
        try:
            import install
        finally:
            sys.path.pop(0)
        for event in hook.EVENTS:
            command = install.command_for(event)
            self.assertIn(" -I ", command)
            for broken in (command.replace("redact_secrets.py", "missing.py"),
                           command.replace("python3 -I", "false", 1)):
                with self.subTest(event=event, broken=broken[:20]):
                    child = subprocess.run(["sh", "-c", broken], input=b"{}",
                                           capture_output=True, timeout=5)
                    self.assertEqual(child.returncode, 0)
                    self.assertEqual(json.loads(child.stdout), hook.reject(event, hook.ERROR))
            secret = "ghp_" + invented(36)
            payload = json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                                  "tool_response": {"stdout": secret}}).encode()
            if event == "PostToolUse":
                child = subprocess.run(["sh", "-c", command], input=payload,
                                       capture_output=True, timeout=5)
                self.assertIn("updatedToolOutput", json.loads(child.stdout)["hookSpecificOutput"])
                self.assertNotIn(secret.encode(), child.stdout)



def harness(body):
    """Write a script that imports this checkout's hook, applies a fault, and runs main."""
    handle = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False)
    handle.write("import os, sys\nsys.path.insert(0, %r)\nimport redact_secrets as hook\n%s\n"
                 "sys.exit(hook.main(sys.argv[1:]))\n" % (str(ROOT / "hooks"), body))
    handle.close()
    return handle.name


PARTIAL_THEN = """
real_write, calls = os.write, []
def write(fd, data):
    if fd == 1:
        calls.append(1)
        if len(calls) == 1:
            return real_write(fd, bytes(data[:100]))
        raise %s
    return real_write(fd, data)
os.write = write
"""
EAGAIN_ONCE = """
real_write, calls = os.write, []
def write(fd, data):
    if fd == 1:
        calls.append(1)
        if len(calls) == 1:
            return real_write(fd, bytes(data[:100]))
        if len(calls) == 2:
            raise BlockingIOError(35, "again")
    return real_write(fd, data)
os.write = write
"""
CHILD_RAISES = """
def run_child(event, fd):
    raise KeyboardInterrupt
hook.run_child = run_child
"""


class SingleObjectTest(unittest.TestCase):
    """Host-visible stdout must be exactly one JSON object (or empty): anything else
    is treated as success and lets a PostToolUse result through."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "hooks"))
        try:
            import install
        finally:
            sys.path.pop(0)
        self.install = install
        self.payload = json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                                   "tool_response": {"stdout": "ghp_" + invented(36)}}).encode()

    def harness(self, body):
        path = harness(body)
        self.addCleanup(os.unlink, path)
        return path

    def run_sh(self, command, raw=None):
        return subprocess.run(["sh", "-c", command], input=self.payload if raw is None else raw,
                              capture_output=True, timeout=10)

    def test_worker_escaping_after_fork_prints_once(self):
        script = self.harness(CHILD_RAISES)
        for argv in ([sys.executable, script, "--event", "PostToolUse"],
                     ["sh", "-c", self.install.command_for("PostToolUse", sys.executable, script)]):
            child = subprocess.run(argv, input=self.payload, capture_output=True, timeout=10)
            self.assertEqual(child.returncode, 0)
            self.assertEqual(json.loads(child.stdout), hook.reject("PostToolUse", hook.ERROR))

    def test_eagain_after_partial_write_completes_the_object(self):
        script = self.harness(EAGAIN_ONCE)
        child = subprocess.run([sys.executable, script, "--event", "PostToolUse"],
                               input=self.payload, capture_output=True, timeout=10)
        self.assertEqual(child.returncode, 0)
        self.assertIn("updatedToolOutput", json.loads(child.stdout)["hookSpecificOutput"])

    def test_failed_partial_write_yields_only_the_fallback(self):
        script = self.harness(PARTIAL_THEN % "BrokenPipeError(32, 'pipe')")
        for event in hook.EVENTS:
            with self.subTest(event=event):
                child = self.run_sh(self.install.command_for(event, sys.executable, script),
                                    raw=b"not json")
                self.assertEqual(child.returncode, 0)
                self.assertEqual(json.loads(child.stdout), hook.reject(event, hook.ERROR))

    def test_stdout_stuck_on_eagain_gives_up_in_time(self):
        script = self.harness(PARTIAL_THEN % "BlockingIOError(35, 'again')")
        start = time.monotonic()
        child = self.run_sh(self.install.command_for("PostToolUse", sys.executable, script),
                            raw=b"not json")
        self.assertLess(time.monotonic() - start, 4)
        self.assertEqual(child.returncode, 0)
        self.assertEqual(json.loads(child.stdout), hook.reject("PostToolUse", hook.ERROR))

    def test_wrapper_passes_clean_events_through_silently(self):
        clean = json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                            "tool_response": {"stdout": "safe"}}).encode()
        child = self.run_sh(self.install.command_for("PostToolUse", sys.executable), raw=clean)
        self.assertEqual((child.returncode, child.stdout), (0, b""))

    def test_oversized_input_is_drained_before_reply(self):
        child = subprocess.Popen([sys.executable, str(ROOT / "hooks/redact_secrets.py"),
                                  "--event", "PostToolUse"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        errors = []

        def feed():
            try:
                child.stdin.write(b" " * (hook.MAX_INPUT_BYTES + (8 << 20)))
                child.stdin.close()
            except OSError as exc:
                errors.append(exc)

        writer = threading.Thread(target=feed)
        writer.start()
        with child.stdout, child.stderr:
            out = child.stdout.read()
        writer.join(10)
        child.wait(10)
        self.assertEqual(errors, [])
        self.assertIs(json.loads(out)["continue"], False)

if __name__ == "__main__":
    unittest.main()
