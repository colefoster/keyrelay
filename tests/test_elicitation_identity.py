"""Tailnet identity binding for the URL-elicitation form, with a fake whois. Fake values only."""

import http.client
import json
import queue
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "prototypes"))

import keyrelay  # noqa: E402
import mcp_url_elicitation as probe  # noqa: E402
import tailnet_identity as ti  # noqa: E402

OWNER = ti.Identity("cole@example.com", "nPHONE1CNTRL", False)
OWNER_LAPTOP = ti.Identity("cole@example.com", "nLAPTOP1CNTRL", False)
STRANGER = ti.Identity("mallory@example.com", "nMALLORY1CNTRL", False)
TAGGED = ti.Identity("tagged-devices", "nSERVER1CNTRL", True)


class FakeWhois:
    """Attributes every peer to `identity`; None means whois could not attribute it."""

    def __init__(self, identity=OWNER):
        self.identity, self.calls = identity, 0

    def __call__(self, ip, port):
        self.calls += 1
        if self.identity is None:
            raise ti.IdentityError("no identity")
        return self.identity


def gated_server(policy, whois):
    # Tests can't bind a 100.x address, so serve the gated handler on loopback directly.
    server = ThreadingHTTPServer(("127.0.0.1", 0), None)
    authority = "127.0.0.1:%d" % server.server_port
    server.RequestHandlerClass = ti.gated_handler(policy, whois, authority)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://" + authority


def fetch(base, path, method="GET", body=None, host=None):
    parts = urllib.parse.urlsplit(base)
    headers = {"Host": host or parts.netloc}
    if body is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    connection.request(method, path, json.dumps(body) if body is not None else None, headers)
    response = connection.getresponse()
    content = response.read().decode()
    connection.close()
    return response.status, content


class GatedFormTest(unittest.TestCase):
    def setUp(self):
        self.whois = FakeWhois()
        self.server, self.base = gated_server(ti.Policy(["Cole@Example.com"]), self.whois)
        self.request_id = probe.open_request(60)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        keyrelay.pending.clear()

    def submit(self, value="FAKE-TEST-VALUE", request_id=None):
        return fetch(self.base, "/r/%s/submit" % (request_id or self.request_id), "POST", {"secret": value})[0]

    def status(self):
        return keyrelay.pending[self.request_id]["status"]

    def test_wrong_identity_rejected(self):
        self.whois.identity = STRANGER
        self.assertEqual(fetch(self.base, "/r/" + self.request_id)[0], 403)
        self.assertEqual(self.submit(), 403)
        self.assertEqual(self.status(), "waiting")

    def test_tagged_device_rejected(self):
        self.whois.identity = TAGGED
        self.assertEqual(self.submit(), 403)
        self.assertEqual(self.status(), "waiting")

    def test_missing_identity_fails_closed(self):
        self.whois.identity = None
        self.assertEqual(fetch(self.base, "/r/" + self.request_id)[0], 403)
        self.assertEqual(self.submit(), 403)
        self.assertEqual(self.status(), "waiting")

    def test_resolver_bug_fails_closed(self):
        def broken(ip, port):
            raise KeyError("bug")
        self.server.RequestHandlerClass = ti.gated_handler(ti.Policy(["cole@example.com"]), broken,
                                                           urllib.parse.urlsplit(self.base).netloc)
        self.assertEqual(self.submit(), 403)

    def test_rebound_host_rejected_before_whois(self):
        self.assertEqual(fetch(self.base, "/r/" + self.request_id, host="evil.example")[0], 403)
        self.assertEqual(self.whois.calls, 0)

    def test_only_form_routes_are_served(self):
        for path, method, body in (("/", "GET", None), ("/health", "GET", None),
                                   ("/api/requests", "POST", {"command": "x", "target": "Y"}),
                                   ("/api/requests/" + self.request_id, "GET", None)):
            self.assertEqual(fetch(self.base, path, method, body)[0], 403, path)

    def test_correct_identity_accepted_once(self):
        status, page = fetch(self.base, "/r/" + self.request_id)
        self.assertEqual(status, 200)
        self.assertIn("Ready for a secret", page)
        self.assertEqual(self.submit(), 200)
        self.assertEqual(keyrelay.pending[self.request_id]["secret"], "FAKE-TEST-VALUE")
        # Replay of the same one-time link is refused and doesn't overwrite the value.
        self.assertEqual(self.submit("FAKE-OTHER"), 400)
        self.assertEqual(keyrelay.pending[self.request_id]["secret"], "FAKE-TEST-VALUE")

    def test_claimed_request_cannot_be_replayed(self):
        self.assertEqual(self.submit(), 200)
        self.assertEqual(probe.take_if_ready(self.request_id), ("ready", "FAKE-TEST-VALUE"))
        self.assertEqual(self.submit(), 404)
        self.assertEqual(probe.take_if_ready(self.request_id), ("missing", None))

    def test_expired_request_rejected(self):
        keyrelay.pending[self.request_id]["expires"] = time.monotonic() - 1
        self.assertEqual(self.submit(), 404)
        self.assertNotIn(self.request_id, keyrelay.pending)

    def test_unknown_request_rejected(self):
        self.assertEqual(self.submit(request_id="not-a-request"), 404)

    def test_form_is_pinned_to_first_allowed_node(self):
        self.assertEqual(fetch(self.base, "/r/" + self.request_id)[0], 200)
        self.whois.identity = OWNER_LAPTOP  # same login, another device
        self.assertEqual(self.submit(), 403)
        self.whois.identity = OWNER
        self.assertEqual(self.submit(), 200)

    def test_node_allowlist(self):
        policy = ti.Policy(["cole@example.com"], ["nPHONE1CNTRL"])
        self.assertTrue(policy.allows(OWNER))
        self.assertFalse(policy.allows(OWNER_LAPTOP))


class PolicyAndConfigTest(unittest.TestCase):
    def test_policy_requires_a_login(self):
        for logins in ([], [""], [" ", "  "]):
            with self.assertRaises(ValueError):
                ti.Policy(logins)

    def test_bind_must_be_a_tailscale_address(self):
        self.assertEqual(ti.tailnet_address("100.101.102.103"), "100.101.102.103")
        for bad in ("0.0.0.0", "127.0.0.1", "192.168.1.5", "100.128.0.1", "fd7a:115c:a1e0::1", "nonsense"):
            with self.assertRaises(ValueError):
                ti.tailnet_address(bad)

    def test_tailnet_mode_without_allowlist_fails_closed(self):
        env = {"KEYRELAY_ELICIT_BIND": "100.101.102.103", "KEYRELAY_ELICIT_ALLOW_LOGINS": ""}
        with patch.dict("os.environ", env), patch.dict(probe.state, {"caps": {"elicitation": {"url": {}}}}), \
                patch.object(probe, "send") as send:
            self.assertEqual(probe.handoff("call")["outcome"], "misconfigured")
            send.assert_not_called()

    def test_bad_bind_address_fails_closed(self):
        env = {"KEYRELAY_ELICIT_BIND": "0.0.0.0", "KEYRELAY_ELICIT_ALLOW_LOGINS": "cole@example.com"}
        with patch.dict("os.environ", env), patch.dict(probe.state, {"caps": {"elicitation": {"url": {}}}}), \
                patch.object(probe, "send") as send:
            result = probe.handoff("call")
            self.assertEqual(result["outcome"], "misconfigured")
            self.assertIn("npx keyrelay run", result["fallback"])
            send.assert_not_called()


class WhoisParsingTest(unittest.TestCase):
    def whois(self, stdout="", returncode=0, exc=None):
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            if exc:
                raise exc
            return subprocess.CompletedProcess(argv, returncode, stdout, "")
        return ti.TailscaleWhois("tailscale", run=run), calls

    def test_parses_user_and_node(self):
        out = json.dumps({"Node": {"StableID": "nPHONE1CNTRL", "Name": "phone.example.ts.net."},
                          "UserProfile": {"LoginName": "Cole@Example.com", "DisplayName": "C"}})
        whois, calls = self.whois(out)
        self.assertEqual(whois("100.64.0.9", 51515), ti.Identity("cole@example.com", "nPHONE1CNTRL", False))
        self.assertEqual(calls, [["tailscale", "whois", "--json", "100.64.0.9:51515"]])

    def test_tagged_node(self):
        out = json.dumps({"Node": {"StableID": "nS", "Tags": ["tag:server"]}, "UserProfile": {"LoginName": "tagged-devices"}})
        self.assertTrue(self.whois(out)[0]("100.64.0.9", 1).tagged)

    def test_failures_raise_identity_error(self):
        cases = [dict(returncode=1), dict(stdout="not json"), dict(stdout="[]"), dict(stdout="{}"),
                 dict(stdout=json.dumps({"Node": {"StableID": "n"}, "UserProfile": {}})),
                 dict(exc=FileNotFoundError()), dict(exc=subprocess.TimeoutExpired("tailscale", 3))]
        for case in cases:
            whois, _ = self.whois(**case)
            with self.assertRaises(ti.IdentityError, msg=case):
                whois("100.64.0.9", 1)

    def test_binary_resolution(self):
        f = ti.tailscale_binary
        self.assertEqual(f({"KEYRELAY_TAILSCALE_BIN": "/x/ts"}, lambda p: True, lambda n: "/p/ts"), "/x/ts")
        self.assertEqual(f({}, lambda p: True, lambda n: "/p/ts"), ti.MACOS_APP_CLI)
        self.assertEqual(f({}, lambda p: False, lambda n: "/p/ts"), "/p/ts")
        self.assertEqual(f({}, lambda p: False, lambda n: None), "tailscale")

    def test_rejects_non_ip_peer_without_running(self):
        whois, calls = self.whois("{}")
        with self.assertRaises(ti.IdentityError):
            whois("-rf", 1)
        self.assertEqual(calls, [])


class HandoffThroughGateTest(unittest.TestCase):
    """The whole tool call in-process: elicitation out, gated submission, outcome + reference back."""

    def setUp(self):
        self.sent = queue.Queue()
        self.whois = FakeWhois()
        patches = [patch.object(probe, "send", self.sent.put),
                   patch.dict(probe.state, {"caps": {"elicitation": {"url": {}}}, "cancelled": set()})]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.outcome = {}
        broker = lambda: gated_server(ti.Policy(["cole@example.com"]), self.whois)  # noqa: E731
        self.thread = threading.Thread(target=lambda: self.outcome.update(probe.handoff("call-1", broker)), daemon=True)
        self.thread.start()
        self.elicitation = self.sent.get(timeout=5)
        self.assertEqual(self.elicitation["method"], "elicitation/create")
        self.url = urllib.parse.urlsplit(self.elicitation["params"]["url"])

    def tearDown(self):
        keyrelay.pending.clear()

    def accept(self):
        slot = probe.waiters[self.elicitation["id"]]
        slot[1] = {"jsonrpc": "2.0", "id": self.elicitation["id"], "result": {"action": "accept"}}
        slot[0].set()

    def submit(self, value="FAKE-TEST-VALUE"):
        base = "%s://%s" % (self.url.scheme, self.url.netloc)
        return fetch(base, self.url.path + "/submit", "POST", {"secret": value})[0]

    def test_owner_completes_and_agent_sees_only_outcome_and_reference(self):
        self.accept()
        self.assertEqual(self.submit(), 200)
        self.thread.join(10)
        self.assertEqual(self.outcome["outcome"], "completed")
        self.assertTrue(self.outcome["fake_value_matched"])
        self.assertEqual(set(self.outcome), {"outcome", "reference", "elicitationId", "fake_value_matched"})
        self.assertEqual(self.outcome["reference"], self.url.path.rsplit("/", 1)[1])
        sent = []
        while not self.sent.empty():
            sent.append(self.sent.get())
        self.assertEqual([m["method"] for m in sent], ["notifications/elicitation/complete"])
        self.assertNotIn("FAKE-TEST-VALUE", json.dumps(self.outcome) + json.dumps(sent))
        self.assertNotIn("cole@example.com", json.dumps(self.outcome))
        self.assertEqual(keyrelay.pending, {})

    def test_stranger_with_leaked_url_cannot_inject(self):
        self.accept()
        self.whois.identity = STRANGER
        self.assertEqual(self.submit("FAKE-INJECTED"), 403)
        self.whois.identity = None
        self.assertEqual(self.submit("FAKE-INJECTED"), 403)
        self.whois.identity = OWNER
        self.assertEqual(self.submit(), 200)
        self.thread.join(10)
        self.assertEqual(self.outcome["outcome"], "completed")
        self.assertTrue(self.outcome["fake_value_matched"])

    def test_unanswered_link_expires(self):
        with keyrelay.lock:
            keyrelay.pending[self.url.path.rsplit("/", 1)[1]]["expires"] = time.monotonic() - 1
        self.accept()
        self.thread.join(10)
        self.assertEqual(self.outcome["outcome"], "expired")
        with self.assertRaises(OSError):  # the per-call form server is gone
            self.submit()


if __name__ == "__main__":
    unittest.main()
