import base64
import email
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse

from integrations.gmail_drafts import server as gd


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "integrations" / "gmail_drafts" / "server.py"
SENTINELS = {
    "client_id": "SENTINEL-client-id-7f3a.apps.googleusercontent.com",
    "client_secret": "SENTINEL-client-secret-91c2",
    "refresh_token": "1//SENTINEL-refresh-token-4be8",
}
ACCESS = "ya29.SENTINEL-access-token-d05e"
ALL_SENTINELS = (*SENTINELS.values(), ACCESS)


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def http_error(url, code, payload):
    return urllib.error.HTTPError(url, code, "error", {}, io.BytesIO(json.dumps(payload).encode()))


class FakeGoogle:
    """Stands in for the network. Records every request that reaches it."""

    def __init__(self, drafts_status=None, token_payload=None):
        self.calls = []
        self.drafts_status = list(drafts_status or [])
        self.token_payload = token_payload or {"access_token": ACCESS, "expires_in": 3599}
        self.tokens_issued = 0

    def open(self, req, timeout=None):
        url = req.full_url
        self.calls.append((req.get_method(), url, req.data, dict(req.header_items())))
        base = url.split("?")[0]
        if base == gd.TOKEN_URL:
            self.tokens_issued += 1
            return Response(json.dumps(self.token_payload).encode())
        if self.drafts_status:
            code, payload = self.drafts_status.pop(0)
            raise http_error(url, code, payload)
        if req.get_method() == "POST":
            return Response(json.dumps({"id": "r-123", "message": {"id": "m-456", "threadId": "t-789"}}).encode())
        return Response(json.dumps({
            "drafts": [{"id": "r-1", "message": {"id": "m-1", "threadId": "t-1"}},
                       {"id": "r-2", "message": {"id": "m-2", "threadId": "t-2"}}],
            "nextPageToken": "next", "resultSizeEstimate": 2,
        }).encode())


class Untouchable:
    def open(self, req, timeout=None):
        raise AssertionError("network reached for %s %s" % (req.get_method(), req.full_url))


def gmail(fake=None):
    return gd.Gmail(dict(SENTINELS), gd.Transport(opener=fake or FakeGoogle()))


def rpc(lines, transport, path):
    out = io.StringIO()
    gd.serve(path, io.StringIO("".join(json.dumps(m) + "\n" for m in lines)), out, transport)
    return [json.loads(line) for line in out.getvalue().splitlines()]


class AllowlistTest(unittest.TestCase):
    REFUSED = [
        ("POST", gd.DRAFTS_URL + "/send"),
        ("POST", "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"),
        ("POST", "https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType=media"),
        ("POST", "https://gmail.googleapis.com/upload/gmail/v1/users/me/drafts/send"),
        ("GET", "https://gmail.googleapis.com/gmail/v1/users/me/messages"),
        ("GET", "https://gmail.googleapis.com/gmail/v1/users/me/messages/abc"),
        ("POST", "https://gmail.googleapis.com/gmail/v1/users/me/messages/import"),
        ("GET", gd.DRAFTS_URL + "/r-1"),
        ("PUT", gd.DRAFTS_URL + "/r-1"),
        ("DELETE", gd.DRAFTS_URL + "/r-1"),
        ("DELETE", gd.DRAFTS_URL),
        ("GET", gd.TOKEN_URL),
        ("POST", "https://gmail.googleapis.com/gmail/v1/users/me/settings/forwardingAddresses"),
        ("POST", "http://gmail.googleapis.com/gmail/v1/users/me/drafts"),
        ("POST", "https://evil.example/gmail/v1/users/me/drafts"),
        ("POST", "https://gmail.googleapis.com/gmail/v1/users/me/drafts/../messages/send"),
        ("GET", gd.DRAFTS_URL + "?q=in:inbox"),
        ("POST", gd.DRAFTS_URL + "?uploadType=media"),
        ("GET", gd.DRAFTS_URL + "#frag"),
    ]

    def test_send_and_other_requests_are_refused_before_network(self):
        transport = gd.Transport(opener=Untouchable())
        for method, url in self.REFUSED:
            with self.subTest(method=method, url=url):
                with self.assertRaises(gd.Refused):
                    transport.request(method, url, b"{}")

    def test_allowlist_is_exactly_token_and_two_draft_calls(self):
        self.assertEqual(gd.ALLOWED, {("POST", gd.TOKEN_URL), ("POST", gd.DRAFTS_URL), ("GET", gd.DRAFTS_URL)})
        for method, url in gd.ALLOWED:
            gd.check_allowed(method, url)
        gd.check_allowed("GET", gd.DRAFTS_URL + "?maxResults=5")

    def test_authorized_client_still_cannot_send(self):
        fake = FakeGoogle()
        client = gmail(fake)
        client.refresh()
        for method, url in self.REFUSED:
            with self.subTest(url=url), self.assertRaises(gd.Refused):
                client.api(method, url, {"raw": "x"})
        self.assertEqual([c[1] for c in fake.calls], [gd.TOKEN_URL])

    def test_redirects_are_not_followed(self):
        handler = gd.NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, gd.DRAFTS_URL + "/send"))


class ToolSurfaceTest(unittest.TestCase):
    def test_tools_list_has_only_the_two_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            replies = rpc([
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            ], gd.Transport(opener=Untouchable()), os.path.join(tmp, "missing.json"))
        self.assertEqual(len(replies), 2)
        self.assertEqual(replies[0]["result"]["capabilities"], {"tools": {}})
        names = [tool["name"] for tool in replies[1]["result"]["tools"]]
        self.assertEqual(names, ["gmail_create_draft", "gmail_list_drafts"])
        self.assertFalse([name for name in names if "send" in name])

    def test_unknown_tools_and_methods_are_errors(self):
        fake = FakeGoogle()
        get = lambda: gmail(fake)  # noqa: E731
        for name in ("gmail_send_draft", "gmail_send", "send", "gmail_list_messages"):
            with self.subTest(name=name):
                result = gd.call_tool(get, name, {"draft_id": "r-1"})
                self.assertTrue(result["isError"])
        self.assertEqual(fake.calls, [])
        reply = gd.handle({"jsonrpc": "2.0", "id": 9, "method": "resources/list"}, get)
        self.assertEqual(reply["error"]["code"], -32601)

    def test_header_injection_and_bad_arguments_are_rejected(self):
        fake = FakeGoogle()
        get = lambda: gmail(fake)  # noqa: E731
        bad = [
            {"to": "a@example.com\r\nBcc: x@example.com", "subject": "s", "body": "b"},
            {"to": "a@example.com", "subject": "s\nX-Evil: 1", "body": "b"},
            {"to": "a@example.com", "subject": "s"},
            {"to": "a@example.com", "subject": "s", "body": "b", "send": True},
            {"to": 5, "subject": "s", "body": "b"},
        ]
        for args in bad:
            with self.subTest(args=args):
                self.assertTrue(gd.call_tool(get, "gmail_create_draft", args)["isError"])
        for value in (0, 51, "5", True):
            self.assertTrue(gd.call_tool(get, "gmail_list_drafts", {"max": value})["isError"])
        self.assertEqual(fake.calls, [])


class HappyPathTest(unittest.TestCase):
    def test_create_draft(self):
        fake = FakeGoogle()
        get = lambda client=gmail(fake): client  # noqa: E731
        result = gd.call_tool(get, "gmail_create_draft", {
            "to": "pat@example.com", "subject": "Hello", "body": "Line one\nLine two",
            "cc": "cc@example.com", "bcc": "bcc@example.com", "thread_id": "t-789",
        })
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"], {"draft_id": "r-123", "message_id": "m-456", "thread_id": "t-789"})
        self.assertEqual([(m, u) for m, u, _, _ in fake.calls], [("POST", gd.TOKEN_URL), ("POST", gd.DRAFTS_URL)])
        _, _, body, headers = fake.calls[1]
        self.assertEqual(headers["Authorization"], "Bearer " + ACCESS)
        sent = json.loads(body)
        self.assertEqual(sent["message"]["threadId"], "t-789")
        raw = sent["message"]["raw"]
        mime = email.message_from_bytes(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        self.assertEqual((mime["To"], mime["Cc"], mime["Bcc"], mime["Subject"]),
                         ("pat@example.com", "cc@example.com", "bcc@example.com", "Hello"))
        self.assertEqual(mime.get_payload(decode=True).decode(), "Line one\nLine two\n")
        token_form = urllib.parse.parse_qs(fake.calls[0][2].decode())
        self.assertEqual(token_form["grant_type"], ["refresh_token"])

    def test_list_drafts_and_token_reuse(self):
        fake = FakeGoogle()
        client = gmail(fake)
        get = lambda: client  # noqa: E731
        result = gd.call_tool(get, "gmail_list_drafts", {"max": 2})
        gd.call_tool(get, "gmail_list_drafts", {})
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"]["count"], 2)
        self.assertTrue(result["structuredContent"]["more"])
        self.assertEqual(result["structuredContent"]["drafts"][0], {"draft_id": "r-1", "message_id": "m-1", "thread_id": "t-1"})
        self.assertEqual(fake.tokens_issued, 1)
        self.assertEqual(fake.calls[1][:2], ("GET", gd.DRAFTS_URL + "?maxResults=2"))
        self.assertEqual(fake.calls[2][:2], ("GET", gd.DRAFTS_URL + "?maxResults=10"))

    def test_expired_access_token_refreshes_once(self):
        fake = FakeGoogle(drafts_status=[(401, {"error": {"message": "Invalid Credentials"}})])
        client = gmail(fake)
        result = gd.call_tool(lambda: client, "gmail_list_drafts", {})
        self.assertFalse(result["isError"])
        self.assertEqual(fake.tokens_issued, 2)

    def test_store_saves_private_file_and_prints_no_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sub", "grant.json")
            out = io.StringIO()
            stdout, sys.stdout = sys.stdout, out
            try:
                gd.store(path, io.StringIO(json.dumps(SENTINELS) + "\n"), gd.Transport(opener=FakeGoogle()))
            finally:
                sys.stdout = stdout
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            with open(path) as f:
                self.assertEqual(json.load(f), SENTINELS)
            for value in ALL_SENTINELS:
                self.assertNotIn(value, out.getvalue())
            with self.assertRaises(SystemExit) as caught:
                gd.store(path, io.StringIO(json.dumps(SENTINELS) + "\n"), gd.Transport(opener=FakeGoogle()))
            self.assertIn("already exists", str(caught.exception))


class NoLeakTest(unittest.TestCase):
    def assertClean(self, text):
        for value in ALL_SENTINELS:
            self.assertNotIn(value, text)

    def test_tool_results_and_errors_never_contain_tokens(self):
        echo = "bad token %s / %s / %s" % (ACCESS, SENTINELS["refresh_token"], SENTINELS["client_secret"])
        cases = [
            FakeGoogle(),
            FakeGoogle(drafts_status=[(400, {"error": {"message": echo}})]),
            FakeGoogle(drafts_status=[(401, {"error": {"message": echo}})] * 2),
            FakeGoogle(drafts_status=[(500, {"error_description": echo})]),
            FakeGoogle(token_payload={"error": "invalid_grant", "error_description": echo}),
        ]
        for fake in cases:
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "grant.json")
                with open(path, "w") as f:
                    json.dump(SENTINELS, f)
                replies = rpc([
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "gmail_create_draft", "arguments": {"to": "a@example.com", "subject": "s", "body": "b"}}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "gmail_list_drafts", "arguments": {}}},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "gmail_send", "arguments": {}}},
                ], gd.Transport(opener=fake), path)
            self.assertEqual(len(replies), 3)
            self.assertClean(json.dumps(replies))

    def test_network_and_unexpected_exceptions_are_scrubbed(self):
        class Boom:
            def __init__(self, exc):
                self.exc = exc

            def open(self, req, timeout=None):
                raise self.exc

        for exc in (urllib.error.URLError("refused " + ACCESS), OSError(SENTINELS["client_secret"]),
                    RuntimeError(SENTINELS["refresh_token"])):
            client = gd.Gmail(dict(SENTINELS), gd.Transport(opener=Boom(exc)))
            result = gd.call_tool(lambda: client, "gmail_list_drafts", {})
            self.assertTrue(result["isError"])
            self.assertClean(json.dumps(result))

    def test_missing_credentials_file_is_a_clean_error(self):
        result = gd.call_tool(gd.lazy_gmail("/nonexistent/grant.json"), "gmail_list_drafts", {})
        self.assertTrue(result["isError"])
        self.assertIn("credentials file", result["content"][0]["text"])


class StdioTest(unittest.TestCase):
    def test_server_process_speaks_mcp_over_stdio(self):
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "serve", "--credentials", os.path.join(tmp, "none.json")],
                input="".join(json.dumps(m) + "\n" for m in messages), capture_output=True, text=True, timeout=30,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        replies = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2])
        self.assertEqual(len(replies[1]["result"]["tools"]), 2)


if __name__ == "__main__":
    unittest.main()
