"""--auth whois behind a reverse proxy on the same host, plus the service command lines as written.

A stub `tailscale` on PATH maps fake Tailnet addresses to fake example.com logins.
"""
import http.client
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import keyrelay

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "keyrelay.py")
HOST = "broker.example.com"
OWNER_EMAIL, OTHER_EMAIL = "fake-owner@example.com", "fake-other@example.com"
OWNER, OTHER = "100.64.0.10", "100.64.0.11"
FAKE_SECRET = "FAKE-SECRET-123"
# A whois-mode service command line with fake values; the port is filled in per test.
LIVE_ARGS = ["serve", "--email", OWNER_EMAIL, "--port", "{port}", "--auth", "whois", "--host", HOST]
STUB = """#!/bin/sh
[ "$1" = whois ] && [ "$2" = --json ] || exit 2
case "$3" in
  100.64.0.10|fd7a:115c:a1e0::10|::ffff:100.64.0.10|203.0.113.9) echo '{"UserProfile":{"LoginName":"fake-owner@example.com"}}' ;;
  100.64.0.11) echo '{"UserProfile":{"LoginName":"fake-other@example.com"}}' ;;
  *) exit 1 ;;
esac
"""


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def stub_env():
    directory = tempfile.mkdtemp(prefix="kr-stub-")
    path = os.path.join(directory, "tailscale")
    with open(path, "w") as stub:
        stub.write(STUB)
    os.chmod(path, 0o755)
    return directory, dict(os.environ, PATH=directory + os.pathsep + os.environ.get("PATH", ""), PYTHONDONTWRITEBYTECODE="1")


def call(port, path, method="GET", body=None, ip=OWNER, host=HOST, extra=None, ctype="application/json", token=None):
    headers = {"Host": host}
    if ip:
        headers["X-Real-IP"] = ip
    if token:
        headers["Authorization"] = "Bearer " + token
    headers.update(extra or {})
    data = None
    if body is not None:
        data = body if isinstance(body, str) else json.dumps(body)
        headers["Content-Type"] = ctype
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path, data, headers)
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


class Process:
    def __init__(self, argv, env):
        self.child = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def wait_listening(self, port):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.child.poll() is not None:
                raise AssertionError("broker exited %s: %s" % (self.child.returncode, self.child.stderr.read()))
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        raise AssertionError("broker never listened")

    def stop(self):
        self.child.terminate()
        try:
            _, err = self.child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.child.kill()
            _, err = self.child.communicate()
        return err


class LiveCommandTest(unittest.TestCase):
    """A whois command line starts, and the 20-case whois matrix passes against it."""

    @classmethod
    def setUpClass(cls):
        cls.stub_dir, cls.env = stub_env()
        cls.addClassCleanup(shutil.rmtree, cls.stub_dir, ignore_errors=True)
        cls.port = free_port()
        argv = [sys.executable, SCRIPT] + [a.format(port=cls.port) for a in LIVE_ARGS]
        cls.proc = Process(argv, cls.env)
        # tearDownClass is skipped when setUpClass fails; stop the broker anyway.
        cls.addClassCleanup(lambda: cls.proc.child.poll() is None and cls.proc.stop())
        cls.proc.wait_listening(cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.stderr = cls.proc.stop()

    def get(self, *args, **kwargs):
        return call(self.port, *args, **kwargs)

    def test_health_answers_for_owner(self):
        self.assertEqual(self.get("/health"), (200, '{"ok": true}'))

    def test_only_ipv4_tailnet_addresses(self):
        # The stub answers "owner" for these too; whois mode must refuse them before asking it.
        for ip in ("fd7a:115c:a1e0::10", "::ffff:100.64.0.10"):
            with self.subTest(ip=ip):
                self.assertEqual(self.get("/health", ip=ip)[0], 403)

    def test_whois_matrix(self):
        cases = [
            ("other tailnet user ip is refused", self.get("/health", ip=OTHER), 403),
            ("non-tailnet ip is refused", self.get("/health", ip="203.0.113.9"), 403),
            ("tailnet ip unknown to whois is refused", self.get("/health", ip="100.64.0.99"), 403),
            ("no X-Real-IP is refused", self.get("/health", ip=None), 403),
            ("wrong Host with owner ip is refused", self.get("/health", host="evil.example"), 403),
            ("spoofed login, no ip", self.get("/health", ip=None, extra={"Tailscale-User-Login": OWNER_EMAIL}), 403),
            ("spoofed login, other ip", self.get("/health", ip=OTHER, extra={"Tailscale-User-Login": OWNER_EMAIL}), 403),
            ("other user cannot create", self.get("/api/requests", "POST", {"command": "x", "target": "T"}, ip=OTHER), 403),
            ("text/plain create is rejected", self.get("/api/requests", "POST", '{"command":"x","target":"T"}', ctype="text/plain"), 400),
            ("owner ip, nginx Host: /health", self.get("/health"), 200),
        ]
        status, body = self.get("/api/requests", "POST", {"command": "printenv DEMO_TOKEN", "target": "DEMO_TOKEN"})
        cases.append(("owner creates a request", (status, body), 201))
        made = json.loads(body)
        rid, token = made["id"], made["token"]
        submit = "/r/%s/submit" % rid
        claim = "/api/requests/" + rid
        page = self.get("/r/" + rid)
        cases += [
            ("link page renders for owner", (page[0] if "Ready for a secret" in page[1] else -1, ""), 200),
            ("link page refused for other user", self.get("/r/" + rid, ip=OTHER), 403),
            ("cross-origin submit is refused", self.get(submit, "POST", {"secret": FAKE_SECRET}, extra={"Origin": "https://evil.example"}), 403),
            ("claim before submit is 409", self.get(claim, "POST", {}, token=token), 409),
            ("same-origin submit accepted", self.get(submit, "POST", {"secret": FAKE_SECRET}, extra={"Origin": "https://" + HOST}), 200),
            ("second submit refused", self.get(submit, "POST", {"secret": "again"}), 400),
            ("claim with wrong token is 404", self.get(claim, "POST", {}, token="wrong"), 404),
        ]
        status, body = self.get(claim, "POST", {}, token=token)
        cases.append(("claim returns the secret once", (status if json.loads(body).get("secret") == FAKE_SECRET else -1, ""), 200))
        cases.append(("second claim is 404", self.get(claim, "POST", {}, token=token), 404))
        self.assertEqual(len(cases), 20)
        for name, got, want in cases:
            with self.subTest(name):
                self.assertEqual(got[0], want)

    def test_forged_identity_header_is_ignored(self):
        # Without nginx in front, a client can send any header; whois mode must not read it.
        for ip in (None, OTHER, "203.0.113.9"):
            extra = {"Tailscale-User-Login": OWNER_EMAIL, "X-Forwarded-For": OWNER}
            self.assertEqual(self.get("/health", ip=ip, extra=extra)[0], 403)

    def test_host_is_case_insensitive(self):
        self.assertEqual(self.get("/health", host=HOST.upper())[0], 200)

    def test_origin_host_compare_ignores_case(self):
        status, body = self.get("/api/requests", "POST", {"command": "x", "target": "T"})
        submit = "/r/%s/submit" % json.loads(body)["id"]
        for origin in ("https://evil.example", "http://["):
            self.assertEqual(self.get(submit, "POST", {"secret": FAKE_SECRET}, host=HOST.upper(), extra={"Origin": origin})[0], 403)
        self.assertEqual(self.get(submit, "POST", {"secret": FAKE_SECRET}, host=HOST.upper(),
                                  extra={"Origin": "https://" + HOST})[0], 200)

    def test_non_ascii_authorization_is_refused_not_crashed(self):
        status, body = self.get("/api/requests", "POST", {"command": "x", "target": "T"})
        rid = json.loads(body)["id"]
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.putrequest("GET", "/api/requests/" + rid, skip_host=True)
        connection.putheader("Host", HOST)
        connection.putheader("X-Real-IP", OWNER)
        connection.putheader("Authorization", "Bearer caf\xe9".encode("latin-1"))
        connection.endheaders()
        self.assertEqual(connection.getresponse().status, 404)
        connection.close()


class ServiceFileTest(unittest.TestCase):
    """The repo unit's ExecStart, with its placeholders filled in, starts and serves."""

    def test_repo_unit_command_starts(self):
        with open(os.path.join(ROOT, "keyrelay.service")) as unit:
            line = next(l for l in unit if l.startswith("ExecStart="))
        argv = shlex.split(line[len("ExecStart="):])
        self.assertEqual(argv[:2], ["/usr/bin/python3", "/opt/keyrelay/keyrelay.py"])
        port = free_port()
        argv = [sys.executable, SCRIPT] + argv[2:]
        argv[argv.index("--port") + 1] = str(port)
        auth = argv[argv.index("--auth") + 1]
        host = argv[argv.index("--host") + 1]
        email = argv[argv.index("--email") + 1]
        self.assertTrue(email.endswith("@example.com"))
        stub_dir, env = stub_env()
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        proc = Process(argv, env)
        try:
            proc.wait_listening(port)
            headers = {"Tailscale-User-Login": email} if auth == "serve" else {}
            self.assertEqual(call(port, "/health", ip=None if auth == "serve" else OWNER, host=host, extra=headers)[0],
                             200 if auth == "serve" else 403)
        finally:
            proc.stop()

    def run_serve(self, *extra):
        return subprocess.run([sys.executable, SCRIPT, "serve", "--port", str(free_port())] + list(extra),
                              capture_output=True, text=True, timeout=10)

    def test_auth_mode_must_be_explicit_and_both_modes_need_host(self):
        self.assertEqual(self.run_serve("--email", OWNER_EMAIL, "--host", HOST).returncode, 2)
        for auth in ("serve", "whois"):
            with self.subTest(auth=auth):
                result = self.run_serve("--email", OWNER_EMAIL, "--auth", auth)
                self.assertEqual(result.returncode, 2)
                self.assertIn("--host", result.stderr)
                result = self.run_serve("--email", OWNER_EMAIL, "--auth", auth, "--host", "  ")
                self.assertEqual(result.returncode, 1)
                self.assertIn("--host must not be empty", result.stderr)

    def test_empty_email_is_rejected(self):
        for email in ("", "  "):
            result = self.run_serve("--email", email, "--auth", "whois", "--host", HOST)
            self.assertEqual(result.returncode, 1)
            self.assertIn("--email", result.stderr)


class SlowBodyTest(unittest.TestCase):
    """A client that stops mid-body must not block other requests, and is cut off by the timeout."""

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), keyrelay.handler_factory(OWNER_EMAIL, HOST, "whois"))
        cls.server.RequestHandlerClass.timeout = 1
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.login = patch.object(keyrelay, "tailnet_login", lambda ip: OWNER_EMAIL if ip == OWNER else None)
        cls.login.start()

    @classmethod
    def tearDownClass(cls):
        cls.login.stop()
        cls.server.shutdown()
        cls.server.server_close()
        keyrelay.pending.clear()

    def test_stalled_body_does_not_block_health_or_create(self):
        port = self.server.server_port
        stalled = socket.create_connection(("127.0.0.1", port))
        try:
            stalled.sendall(("POST /api/requests HTTP/1.1\r\nHost: %s\r\nX-Real-IP: %s\r\n"
                             "Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"comm" % (HOST, OWNER)).encode())
            time.sleep(0.2)
            started = time.monotonic()
            self.assertEqual(call(port, "/health")[0], 200)
            self.assertEqual(call(port, "/api/requests", "POST", {"command": "x", "target": "T"})[0], 201)
            self.assertLess(time.monotonic() - started, 0.9)
            # The handler gives up on the body after its timeout and closes the connection.
            stalled.settimeout(5)
            data = b""
            while chunk := stalled.recv(4096):
                data += chunk
            self.assertTrue(data == b"" or data.startswith(b"HTTP/1.0 400"), data[:40])
        finally:
            stalled.close()


if __name__ == "__main__":
    unittest.main()
