"""Drives experimental/mcp_url_elicitation.py as a scripted MCP client. Fake values only."""

import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE = ROOT / "experimental" / "mcp_url_elicitation.py"
URL_CAPS = {"elicitation": {"form": {}, "url": {}}}


class Client:
    def __init__(self, caps, ttl=None):
        self.log = tempfile.NamedTemporaryFile("r", suffix=".jsonl", delete=False)
        env = dict(os.environ, KEYRELAY_PROBE_LOG=self.log.name)
        if ttl:
            env["KEYRELAY_PROBE_TTL"] = str(ttl)
        self.proc = subprocess.Popen([sys.executable, str(PROBE)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
        self.seen = []  # every line the server sent the client
        # A reader thread, not select() on the buffered pipe: readline() may buffer a second line
        # that select() then never reports.
        self.lines = queue.Queue()
        threading.Thread(target=self.pump, daemon=True).start()
        self.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-11-25", "capabilities": caps, "clientInfo": {"name": "test", "version": "0"}}})
        self.init = self.read()
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message):
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def pump(self):
        for line in self.proc.stdout:
            self.lines.put(line)

    def read(self, timeout=10):
        try:
            line = self.lines.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError("probe sent nothing within %ss" % timeout) from None
        self.seen.append(line)
        return json.loads(line)

    def call(self):
        self.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fake_keyrelay_handoff", "arguments": {}}})

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(5)
        self.proc.stdout.close()
        self.log.close()
        os.unlink(self.log.name)


def submit(url, value):
    request = urllib.request.Request(url + "/submit", json.dumps({"secret": value}).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.status


class UrlElicitationProbeTest(unittest.TestCase):
    def setUp(self):
        self.clients = []

    def tearDown(self):
        for client in self.clients:
            client.close()

    def client(self, caps=URL_CAPS, ttl=None):
        client = Client(caps, ttl)
        self.clients.append(client)
        return client

    def elicit(self, client):
        client.call()
        request = client.read()
        self.assertEqual(request["method"], "elicitation/create")
        params = request["params"]
        self.assertEqual(params["mode"], "url")
        self.assertTrue(params["url"].startswith("http://127.0.0.1:"))
        self.assertTrue(params["elicitationId"])
        return request

    def result(self, client):
        while True:
            message = client.read()
            if message.get("id") == 2:
                return message["result"]["structuredContent"]

    def test_completed_handoff_returns_only_outcome_and_reference(self):
        client = self.client()
        request = self.elicit(client)
        client.send({"jsonrpc": "2.0", "id": request["id"], "result": {"action": "accept"}})
        self.assertEqual(submit(request["params"]["url"], "FAKE-TEST-VALUE"), 200)
        complete = client.read()
        self.assertEqual(complete, {"jsonrpc": "2.0", "method": "notifications/elicitation/complete",
                                    "params": {"elicitationId": request["params"]["elicitationId"]}})
        result = self.result(client)
        self.assertEqual(result["outcome"], "completed")
        self.assertTrue(result["fake_value_matched"])
        self.assertEqual(set(result), {"outcome", "reference", "elicitationId", "fake_value_matched"})
        self.assertNotIn("FAKE-TEST-VALUE", "".join(client.seen[1:]).replace("enter the fake test value", ""))
        # One-shot: the temporary broker is gone once the value is claimed.
        with self.assertRaises(urllib.error.URLError):
            urllib.request.urlopen(request["params"]["url"], timeout=5)

    def test_decline_and_cancel_offer_cli_fallback(self):
        for action, outcome in (("decline", "declined"), ("cancel", "cancelled")):
            client = self.client()
            request = self.elicit(client)
            client.send({"jsonrpc": "2.0", "id": request["id"], "result": {"action": action}})
            result = self.result(client)
            self.assertEqual(result["outcome"], outcome)
            self.assertIn("npx keyrelay run", result["fallback"])

    def test_accepted_but_never_submitted_expires(self):
        client = self.client(ttl=2)
        request = self.elicit(client)
        client.send({"jsonrpc": "2.0", "id": request["id"], "result": {"action": "accept"}})
        self.assertEqual(client.read()["method"], "notifications/elicitation/complete")
        self.assertEqual(self.result(client)["outcome"], "expired")

    def test_client_cancels_tool_call_while_prompt_is_open(self):
        client = self.client()
        self.elicit(client)
        client.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}})
        self.assertEqual(client.read()["method"], "notifications/elicitation/complete")
        self.assertEqual(self.result(client)["outcome"], "cancelled")

    def test_unsupported_clients_get_cli_fallback_without_elicitation(self):
        for caps in ({}, {"elicitation": {}}, {"elicitation": {"form": {}}}):
            client = self.client(caps)
            client.call()
            result = client.read()["result"]["structuredContent"]
            self.assertEqual(result["outcome"], "unsupported_client", caps)
            self.assertIn("npx keyrelay run", result["fallback"])

    def test_logs_client_capabilities_only(self):
        client = self.client()
        logged = json.loads(Path(client.log.name).read_text().splitlines()[0])
        self.assertEqual(logged["capabilities"], URL_CAPS)
        self.assertEqual(logged["clientInfo"]["name"], "test")
        self.assertEqual(client.init["result"]["protocolVersion"], "2025-11-25")


if __name__ == "__main__":
    unittest.main()
