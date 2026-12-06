"""Tailnet identity binding for the URL-elicitation form, with a fake whois. Fake values only."""

import http.client
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experimental"))

import keyrelay  # noqa: E402
import mcp_url_elicitation as probe  # noqa: E402
import tailnet_identity as ti  # noqa: E402

OWNER = ti.Identity("owner@example.com", "nPHONE1CNTRL", False)
OWNER_LAPTOP = ti.Identity("owner@example.com", "nLAPTOP1CNTRL", False)
STRANGER = ti.Identity("mallory@example.com", "nMALLORY1CNTRL", False)
TAGGED = ti.Identity("tagged-devices", "nSERVER1CNTRL", True)
# A tagged node whose whois still names an allowlisted login must not pass on the login alone.
TAGGED_OWNER = ti.Identity("owner@example.com", "nSERVER2CNTRL", True)
BROKER_NODE = ti.Identity("owner@example.com", "nMAC1CNTRL", False)


class FakeWhois:
    """Attributes every peer to `identity`; None means whois could not attribute it."""

    def __init__(self, identity=OWNER):
        self.identity, self.calls = identity, 0

    def __call__(self, ip, port):
        self.calls += 1
        if self.identity is None:
            raise ti.IdentityError("no identity")
        return self.identity


def gated_server(policy, whois, denied_nodes=()):
    # Tests can't bind a 100.x address, so serve the gated handler on loopback directly.
    server = ThreadingHTTPServer(("127.0.0.1", 0), None)
    authority = "127.0.0.1:%d" % server.server_port
    server.RequestHandlerClass = ti.gated_handler(policy, whois, authority, denied_nodes)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://" + authority


def fetch(base, path, method="GET", body=None, host=None, extra=None):
    parts = urllib.parse.urlsplit(base)
    headers = dict({"Host": host or parts.netloc}, **(extra or {}))
    if body is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    connection.request(method, path, json.dumps(body) if body is not None else None, headers)
    response = connection.getresponse()
    content = response.read().decode()
    connection.close()
    return response.status, content


def stall(base, path):
    """Send POST headers promising a body that never comes (the review's stall PoC)."""
    parts = urllib.parse.urlsplit(base)
    sock = socket.create_connection((parts.hostname, parts.port))
    sock.sendall(("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"
                  "Content-Length: 100\r\n\r\n" % (path, parts.netloc)).encode())
    time.sleep(0.3)
    return sock


class GatedFormTest(unittest.TestCase):
    def setUp(self):
        self.whois = FakeWhois()
        self.server, self.base = gated_server(ti.Policy(["Owner@Example.com"]), self.whois)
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
        for identity in (TAGGED, TAGGED_OWNER):
            self.whois.identity = identity
            self.assertEqual(fetch(self.base, "/r/" + self.request_id)[0], 403)
            self.assertEqual(self.submit(), 403)
            self.assertEqual(self.status(), "waiting")
        self.assertNotIn("node", keyrelay.pending[self.request_id])

    def test_cross_site_subrequest_cannot_claim_pin(self):
        cross = {"Sec-Fetch-Site": "cross-site"}
        self.assertEqual(fetch(self.base, "/r/" + self.request_id, extra=cross)[0], 403)
        self.assertNotIn("node", keyrelay.pending[self.request_id])
        self.assertEqual(fetch(self.base, "/r/" + self.request_id, extra={"Sec-Fetch-Site": "none"})[0], 200)
        self.assertEqual(keyrelay.pending[self.request_id]["node"], OWNER.node)
        # Once pinned, the owner's own requests are judged by the pin.
        self.assertEqual(fetch(self.base, "/r/" + self.request_id, extra=cross)[0], 200)

    def test_stalled_body_does_not_hold_the_lock(self):
        with patch.object(ti, "SOCKET_TIMEOUT", 1):
            self.server.RequestHandlerClass = ti.gated_handler(ti.Policy(["owner@example.com"]), self.whois,
                                                               urllib.parse.urlsplit(self.base).netloc)
        sock = stall(self.base, "/r/%s/submit" % self.request_id)
        try:
            self.assertFalse(keyrelay.lock.locked())
            start = time.monotonic()
            self.assertEqual(probe.take_if_ready(self.request_id), ("waiting", None))
            self.assertLess(time.monotonic() - start, 0.5)
            sock.settimeout(5)
            self.assertEqual(sock.recv(1), b"")  # the server dropped the stalled client
        finally:
            sock.close()
        self.assertEqual(self.submit(), 200)

    def test_missing_identity_fails_closed(self):
        self.whois.identity = None
        self.assertEqual(fetch(self.base, "/r/" + self.request_id)[0], 403)
        self.assertEqual(self.submit(), 403)
        self.assertEqual(self.status(), "waiting")

    def test_resolver_bug_fails_closed(self):
        def broken(ip, port):
            raise KeyError("bug")
        self.server.RequestHandlerClass = ti.gated_handler(ti.Policy(["owner@example.com"]), broken,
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
        policy = ti.Policy(["owner@example.com"], ["nPHONE1CNTRL"])
        self.assertTrue(policy.allows(OWNER))
        self.assertFalse(policy.allows(OWNER_LAPTOP))

    def test_policy_rejects_tagged_node_with_allowlisted_login(self):
        self.assertFalse(ti.Policy(["owner@example.com"]).allows(TAGGED_OWNER))
        self.assertFalse(ti.Policy(["owner@example.com"], [TAGGED_OWNER.node]).allows(TAGGED_OWNER))


class ServeTest(unittest.TestCase):
    """serve() proves the bind address is this node's and denies that node. Loopback stands in for 100.x."""

    def serve(self, self_node, whois):
        with patch.object(ti, "tailnet_address", lambda bind: "127.0.0.1"):
            return ti.serve(ti.Policy(["owner@example.com"]), whois, "127.0.0.1", self_node)

    def test_broker_node_is_denied_other_owner_node_allowed(self):
        whois = FakeWhois(BROKER_NODE)
        server, base = self.serve(lambda bind: BROKER_NODE.node, whois)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(keyrelay.pending.clear)
        request_id = probe.open_request(60)
        self.assertEqual(fetch(base, "/r/" + request_id)[0], 403)
        self.assertEqual(fetch(base, "/r/%s/submit" % request_id, "POST", {"secret": "FAKE-TEST-VALUE"})[0], 403)
        self.assertNotIn("node", keyrelay.pending[request_id])
        whois.identity = OWNER
        self.assertEqual(fetch(base, "/r/" + request_id)[0], 200)

    def test_bind_must_be_this_node(self):
        def not_mine(bind):
            raise ti.IdentityError("bind address is not this node's Tailscale address")
        for self_node, whois in ((not_mine, FakeWhois(BROKER_NODE)),
                                 (lambda bind: "nOTHER1CNTRL", FakeWhois(BROKER_NODE)),
                                 (lambda bind: BROKER_NODE.node, FakeWhois(None))):
            with patch.object(keyrelay.ThreadingHTTPServer, "server_close", autospec=True,
                              side_effect=keyrelay.ThreadingHTTPServer.server_close) as close:
                with self.assertRaises(ti.IdentityError):
                    self.serve(self_node, whois)
                close.assert_called_once()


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

    def test_tailnet_mode_without_node_allowlist_fails_closed(self):
        for nodes in (None, "", " , "):
            env = {"KEYRELAY_ELICIT_BIND": "100.101.102.103", "KEYRELAY_ELICIT_ALLOW_LOGINS": "owner@example.com"}
            if nodes is not None:
                env["KEYRELAY_ELICIT_ALLOW_NODES"] = nodes
            run = Mock(side_effect=AssertionError("tailscale must not run"))
            with patch.dict("os.environ", env), patch.dict(probe.state, {"caps": {"elicitation": {"url": {}}}}), \
                    patch.object(probe, "send") as send, patch.object(subprocess, "run", run), \
                    patch.object(ti, "serve", Mock(side_effect=AssertionError("must not serve"))):
                if nodes is None:
                    os.environ.pop("KEYRELAY_ELICIT_ALLOW_NODES", None)
                result = probe.handoff("call")
                self.assertEqual(result["outcome"], "misconfigured")
                self.assertIn("npx keyrelay run", result["fallback"])
                send.assert_not_called()

    def test_unbindable_address_fails_closed(self):
        # In range but not an address of this machine: bind() raises OSError before any tailscale call.
        env = {"KEYRELAY_ELICIT_BIND": "100.101.102.103", "KEYRELAY_ELICIT_ALLOW_LOGINS": "owner@example.com",
               "KEYRELAY_ELICIT_ALLOW_NODES": "nPHONE1CNTRL"}
        run = Mock(side_effect=AssertionError("tailscale must not run"))
        with patch.dict("os.environ", env), patch.dict(probe.state, {"caps": {"elicitation": {"url": {}}}}), \
                patch.object(probe, "send") as send, patch.object(subprocess, "run", run):
            self.assertEqual(probe.handoff("call")["outcome"], "misconfigured")
            send.assert_not_called()

    def test_configured_broker_uses_resolved_binary(self):
        env = {"KEYRELAY_ELICIT_BIND": "100.101.102.103", "KEYRELAY_ELICIT_ALLOW_LOGINS": "owner@example.com",
               "KEYRELAY_ELICIT_ALLOW_NODES": "nPHONE1CNTRL"}
        seen = []

        def fake_serve(policy, resolve, bind, self_node):
            seen.append((resolve.binary, self_node == resolve.self_node))
            return None, None
        with patch.object(ti, "serve", fake_serve):
            with patch.dict("os.environ", dict(env, KEYRELAY_TAILSCALE_BIN="/opt/ts/tailscale")):
                probe.configured_broker()
            with patch.dict("os.environ", env), patch.object(ti, "tailscale_binary", lambda: "/resolved/tailscale"):
                os.environ.pop("KEYRELAY_TAILSCALE_BIN", None)
                probe.configured_broker()
        self.assertEqual(seen, [("/opt/ts/tailscale", True), ("/resolved/tailscale", True)])

    def test_bad_bind_address_fails_closed(self):
        env = {"KEYRELAY_ELICIT_BIND": "0.0.0.0", "KEYRELAY_ELICIT_ALLOW_LOGINS": "owner@example.com"}
        with patch.dict("os.environ", env), patch.dict(probe.state, {"caps": {"elicitation": {"url": {}}}}), \
                patch.object(probe, "send") as send:
            result = probe.handoff("call")
            self.assertEqual(result["outcome"], "misconfigured")
            self.assertIn("npx keyrelay run", result["fallback"])
            send.assert_not_called()


class SlowDripLocalTest(unittest.TestCase):
    """Local mode: a slowly dripped POST body must not hold keyrelay.lock or wedge the next call."""

    def test_slow_drip_cannot_wedge_next_call(self):
        sent = queue.Queue()
        accepted = {"elicitation": {"url": {}}}
        with patch.dict(probe.state, {"caps": accepted}), patch.object(probe, "send", sent.put), \
                patch.dict("os.environ", {"KEYRELAY_PROBE_TTL": "3"}), \
                patch.object(probe.LocalHandler, "timeout", 2), patch.object(ti, "BODY_DEADLINE", 2):
            out1 = {}
            t1 = threading.Thread(target=lambda: out1.update(probe.handoff("c1")), daemon=True)
            t1.start()
            msg1 = sent.get(timeout=5)
            port = int(msg1["params"]["url"].split(":")[2].split("/")[0])
            s = socket.create_connection(("127.0.0.1", port))
            self.addCleanup(s.close)
            s.sendall(("POST /api/requests HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: application/json\r\n"
                       "Content-Length: 60\r\n\r\n" % port).encode())
            stop = threading.Event()

            def drip():
                for _ in range(60):
                    if stop.wait(0.5):
                        return
                    try:
                        s.sendall(b" ")
                    except OSError:
                        return
            threading.Thread(target=drip, daemon=True).start()
            self.addCleanup(stop.set)
            time.sleep(0.5)
            self.assertFalse(keyrelay.lock.locked(), "body must be read before taking keyrelay.lock")
            slot = probe.waiters[msg1["id"]]
            slot[1] = {"id": msg1["id"], "result": {"action": "accept"}}
            slot[0].set()
            t1.join(10)
            self.assertEqual(out1.get("outcome"), "expired")

            while not sent.empty():
                sent.get()
            out2 = {}
            t2 = threading.Thread(target=lambda: out2.update(probe.handoff("c2")), daemon=True)
            t2.start()
            msg2 = sent.get(timeout=4)  # blocked in open_request() before the fix
            self.assertEqual(msg2["method"], "elicitation/create")
            probe.waiters[msg2["id"]][1] = {"id": msg2["id"], "result": {"action": "decline"}}
            probe.waiters[msg2["id"]][0].set()
            t2.join(5)

    def test_open_request_lock_wait_is_bounded(self):
        with patch.dict(probe.state, {"caps": {"elicitation": {"url": {}}}}), \
                patch.object(probe, "send") as send, patch.object(probe, "LOCK_WAIT", 0.2):
            keyrelay.lock.acquire()
            try:
                start = time.monotonic()
                result = probe.handoff("call")
                self.assertLess(time.monotonic() - start, 3)
            finally:
                keyrelay.lock.release()
            self.assertEqual(result["outcome"], "misconfigured")
            self.assertIn("npx keyrelay run", result["fallback"])
            send.assert_not_called()


class WhoisParsingTest(unittest.TestCase):
    def whois(self, stdout="", returncode=0, exc=None):
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            assert kwargs["stdin"] is subprocess.DEVNULL and kwargs["timeout"]
            if exc:
                raise exc
            return subprocess.CompletedProcess(argv, returncode, stdout, "")
        return ti.TailscaleWhois("tailscale", run=run), calls

    def test_parses_user_and_node(self):
        out = json.dumps({"Node": {"StableID": "nPHONE1CNTRL", "Name": "phone.example.ts.net."},
                          "UserProfile": {"LoginName": "Owner@Example.com", "DisplayName": "C"}})
        whois, calls = self.whois(out)
        self.assertEqual(whois("100.64.0.9", 51515), ti.Identity("owner@example.com", "nPHONE1CNTRL", False))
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

    def test_self_node(self):
        out = json.dumps({"Self": {"ID": "nMAC1CNTRL", "TailscaleIPs": ["100.84.0.1", "fd7a:115c:a1e0::1"]}})
        whois, calls = self.whois(out)
        self.assertEqual(whois.self_node("100.84.0.1"), "nMAC1CNTRL")
        self.assertEqual(calls[0], ["tailscale", "status", "--json"])
        for case in (dict(stdout=out, ip="100.84.0.2"), dict(stdout="[]"), dict(stdout="{}"),
                     dict(stdout=json.dumps({"Self": {"TailscaleIPs": ["100.84.0.1"]}})), dict(returncode=1)):
            ip = case.pop("ip", "100.84.0.1")
            with self.assertRaises(ti.IdentityError, msg=case):
                self.whois(**case)[0].self_node(ip)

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


class StalledBrokerHandoffTest(unittest.TestCase):
    """A client that stalls a request body must not keep the tool call from ending (review PoCs)."""

    def run_handoff(self, broker, stall_path, finish):
        sent = queue.Queue()
        outcome = {}
        with patch.object(probe, "send", sent.put), patch.object(probe, "LOCK_WAIT", 0.2), \
                patch.dict(probe.state, {"caps": {"elicitation": {"url": {}}}, "cancelled": set()}), \
                patch.dict("os.environ", {"KEYRELAY_PROBE_TTL": "2"}):
            thread = threading.Thread(target=lambda: outcome.update(probe.handoff("call-s", broker)), daemon=True)
            thread.start()
            elicitation = sent.get(timeout=5)
            url = urllib.parse.urlsplit(elicitation["params"]["url"])
            base = "%s://%s" % (url.scheme, url.netloc)
            sock = stall(base, stall_path(url.path))
            self.addCleanup(sock.close)
            slot = probe.waiters[elicitation["id"]]
            slot[1] = {"jsonrpc": "2.0", "id": elicitation["id"], "result": {"action": "accept"}}
            slot[0].set()
            finish()
            start = time.monotonic()
            thread.join(6)
        self.assertFalse(thread.is_alive(), "handoff wedged by a stalled body")
        self.assertLess(time.monotonic() - start, 6)
        with self.assertRaises(OSError):  # server shut down
            fetch(base, url.path)
        return outcome

    def tearDown(self):
        keyrelay.pending.clear()

    def test_local_mode_stalled_create_still_expires(self):
        # Local handler holds keyrelay.lock while reading POST /api/requests; take_if_ready times out instead.
        outcome = self.run_handoff(probe.local_broker, lambda path: "/api/requests", lambda: None)
        self.assertEqual(outcome["outcome"], "expired")

    def test_local_mode_stalled_create_still_cancels(self):
        outcome = self.run_handoff(probe.local_broker, lambda path: "/api/requests",
                                   lambda: probe.state["cancelled"].add("call-s"))
        self.assertEqual(outcome["outcome"], "cancelled")

    def test_gated_mode_stalled_submit_still_expires(self):
        broker = lambda: gated_server(ti.Policy(["owner@example.com"]), FakeWhois())  # noqa: E731
        outcome = self.run_handoff(broker, lambda path: path + "/submit", lambda: None)
        self.assertEqual(outcome["outcome"], "expired")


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
        broker = lambda: gated_server(ti.Policy(["owner@example.com"]), self.whois)  # noqa: E731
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
        self.assertNotIn("owner@example.com", json.dumps(self.outcome))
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
