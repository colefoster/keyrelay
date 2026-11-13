import base64
import email
import email.policy
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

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
        self.token_payload = token_payload or {"access_token": ACCESS, "expires_in": 3599, "scope": gd.COMPOSE_SCOPE}
        self.token_error = None
        self.tokens_issued = 0

    def open(self, req, timeout=None):
        url = req.full_url
        self.calls.append((req.get_method(), url, req.data, dict(req.header_items())))
        base = url.split("?")[0]
        if base == gd.TOKEN_URL:
            self.tokens_issued += 1
            if self.token_error:
                raise http_error(url, *self.token_error)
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
        handlers = gd.Transport().opener.handlers
        self.assertTrue(any(isinstance(h, gd.NoRedirect) for h in handlers))
        redirects = [h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertTrue(all(isinstance(h, gd.NoRedirect) for h in redirects))

    def test_default_opener_is_minimal_and_ignores_proxies(self):
        handlers = gd.Transport().opener.handlers
        names = {type(h).__name__ for h in handlers}
        self.assertFalse(names & {"HTTPHandler", "FTPHandler", "FileHandler", "DataHandler"})
        for h in handlers:
            if isinstance(h, urllib.request.ProxyHandler):
                self.assertEqual(h.proxies, {})
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.invalid:1"}):
            handlers = gd.Transport().opener.handlers
        self.assertFalse([h for h in handlers if isinstance(h, urllib.request.ProxyHandler) and h.proxies])

    def test_urls_are_compared_exactly(self):
        transport = gd.Transport(opener=Untouchable())
        for url in (gd.DRAFTS_URL + "\t/send", gd.DRAFTS_URL.replace("drafts", "dra\nfts") + "/send",
                    gd.DRAFTS_URL + "\r", "\t" + gd.DRAFTS_URL, gd.DRAFTS_URL + "/", gd.DRAFTS_URL.upper(),
                    gd.DRAFTS_URL + "?maxResults=5%0A", gd.DRAFTS_URL + "?maxResults=5&maxResults=6;q=x",
                    gd.DRAFTS_URL + "#x", gd.DRAFTS_URL + " ", gd.DRAFTS_URL + "?maxResults=5#x",
                    gd.DRAFTS_URL + "?maxResults=5 ", gd.DRAFTS_URL + "?maxResults=5\t",
                    gd.DRAFTS_URL + "?maxResults=5\u2028", gd.DRAFTS_URL + "\x85", gd.DRAFTS_URL + "\x00"):
            with self.subTest(url=url), self.assertRaises(gd.Refused):
                transport.request("GET", url)
        with self.assertRaises(gd.Refused):
            transport.request("get", gd.DRAFTS_URL)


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

    def test_thread_id_is_not_accepted(self):
        result = gd.call_tool(lambda: gmail(), "gmail_create_draft",
                              {"to": "a@example.com", "subject": "s", "body": "b", "thread_id": "t-1"})
        self.assertTrue(result["isError"])
        self.assertNotIn("thread_id", gd.TOOLS[0]["inputSchema"]["properties"])

    def test_unexpected_exceptions_return_only_the_type_name(self):
        def boom():
            raise ValueError("secret detail " + ACCESS)
        result = gd.call_tool(boom, "gmail_list_drafts", {})
        self.assertEqual(result["content"][0]["text"], "internal error: ValueError")


INJECT = "=?utf-8?q?x=0AReply-To=3A_evil=40example.com=0AX-D=3A?="
MULTIPART_SUBJECT = ("=?utf-8?q?Invoice=0AReply-To=3A_billing=40evil.example=0AContent-Type=3A_multipart/mixed"
                     "=3B_boundary=3DZZ=0A=0A?=")


class MimeInjectionTest(unittest.TestCase):
    """Run on every interpreter: Python 3.9's email package decodes encoded-words into raw headers."""

    def draft(self, **overrides):
        fake = FakeGoogle()
        client = gmail(fake)
        args = {"to": "a@example.com", "subject": "s", "body": "b"}
        args.update(overrides)
        result = gd.call_tool(lambda: client, "gmail_create_draft", args)
        mime = None
        if not result["isError"]:
            raw = json.loads(fake.calls[-1][2])["message"]["raw"]
            mime = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        return result, mime, fake

    def test_encoded_words_and_groups_are_rejected_before_network(self):
        cases = {
            "subject-multipart": {"subject": MULTIPART_SUBJECT},
            "subject-ctype": {"subject": "=?utf-8?q?hi=0AContent-Type=3A_text/html=0AX-D=3A?="},
            "subject-blankline": {"subject": "=?utf-8?q?hi=0A=0AInjected_body?="},
            "subject-b-encoding": {"subject": "=?utf-8?b?aGkKUmVwbHktVG86IGV2aWw=?="},
            "to-group": {"to": INJECT + ": a@example.com;"},
            "cc-group": {"cc": INJECT + ": c@example.com;"},
            "bcc-group": {"bcc": INJECT + ": b@example.com;"},
            "plain-group": {"to": "Team: a@example.com, b@example.com;"},
            "to-comment": {"to": "a@example.com (" + INJECT + ")"},
            "to-quoted-display": {"to": '"' + INJECT + '" <a@example.com>'},
            "unicode-line-separator": {"subject": "hi\u2028Bcc: x@example.com"},
            "nel": {"to": "a@example.com\x85Bcc: x@example.com"},
            "no-address": {"to": "just a name"},
            "dropped-address": {"to": "a@example.com <b@example.com>"},
            "bs-quoted-encoded-word": {"to": r'"=\?utf-8?q?x=0BX-Evil=3A_1?=" <a@example.com>'},
            "bs-comment-encoded-word": {"to": r"a@example.com (=\?utf-8?q?x=0BX-Evil=3A_1?=)"},
            "backslash-address": {"to": r"a\b@example.com"},
            "paren-address": {"to": "a@example.com (note)"},
            "at-in-display": {"to": '"pat@work" <pat@example.com>'},
            "idn-address": {"to": "a@exämple.com"},
        }
        for label, overrides in cases.items():
            with self.subTest(label):
                result, _, fake = self.draft(**overrides)
                self.assertTrue(result["isError"], label)
                self.assertEqual(fake.calls, [], label)

    def test_body_cannot_become_multipart(self):
        body = ("--ZZ\nContent-Type: text/html\n\n<p>x</p>\n--ZZ\nContent-Type: application/octet-stream\n"
                "Content-Disposition: attachment; filename=invoice.exe\n\nTVqQ\n--ZZ--\n")
        result, mime, _ = self.draft(subject="Invoice", body=body)
        self.assertFalse(result["isError"])
        parsed = email.message_from_bytes(mime)
        self.assertFalse(parsed.is_multipart())
        self.assertEqual(parsed.get_content_type(), "text/plain")
        self.assertIsNone(parsed["Reply-To"])

    def recipients(self, mime, name):
        parsed = email.message_from_bytes(mime, policy=email.policy.default)
        return [(a.display_name, a.addr_spec) for a in parsed[name].addresses]

    def test_valid_addresses_are_rerendered_without_display_names(self):
        result, mime, _ = self.draft(to="Pat Doe <pat@example.com>, b@example.com", cc='"Doe, Jo" <jo@example.com>',
                                     bcc="Zoë <z@example.com>", subject="Héllo")
        self.assertFalse(result["isError"], result)
        parsed = email.message_from_bytes(mime, policy=email.policy.default)
        self.assertEqual(self.recipients(mime, "To"), [("", "pat@example.com"), ("", "b@example.com")])
        self.assertEqual(self.recipients(mime, "Cc"), [("", "jo@example.com")])
        self.assertEqual(self.recipients(mime, "Bcc"), [("", "z@example.com")])
        self.assertEqual(str(parsed["Subject"]), "Héllo")
        names = [line.split(b":")[0].lower() for line in mime.split(b"\n\n")[0].split(b"\n") if line[:1] not in b" \t"]
        self.assertEqual(sorted(names), sorted([b"to", b"cc", b"bcc", b"subject", b"content-type",
                                                 b"content-transfer-encoding", b"mime-version"]))

    def test_lookalike_at_in_display_name_cannot_spoof_the_recipient(self):
        for display in ("pat\uff20company.example", "pat\ufe6bcompany.example", "pat\u2024company.example"):
            with self.subTest(display=display):
                result, mime, _ = self.draft(to='"%s" <x@evil.example>' % display)
                self.assertFalse(result["isError"], result)
                self.assertEqual(self.recipients(mime, "To"), [("", "x@evil.example")])
                self.assertNotIn(display.encode(), mime)
                self.assertNotIn(b"company.example", mime)

    def test_long_display_name_cannot_fold_recipients_together(self):
        # On Python 3.9 a long display name changed folding so the parser merged two recipients.
        for n in range(1, 120):
            to = '"Pat Doe \u2013 ' + "x" * n + '" <pat@company.example>, x@evil.example'
            with self.subTest(n=n):
                result, mime, _ = self.draft(to=to)
                self.assertFalse(result["isError"], result)
                self.assertEqual(self.recipients(mime, "To"), [("", "pat@company.example"), ("", "x@evil.example")])
                legacy = email.message_from_bytes(mime)
                self.assertEqual([a for _, a in gd.getaddresses(legacy.get_all("To"))],
                                 ["pat@company.example", "x@evil.example"])

    def test_serialized_recipients_are_rechecked(self):
        fields = {"To": "a@example.com", "Cc": None, "Bcc": None}
        base = b"To: a@example.com\nSubject: s\nContent-Type: text/plain\nMIME-Version: 1.0\n\nbody\n"
        gd.check_recipients(base, fields)
        bad = {
            "dropped": base.replace(b"a@example.com", b""),
            "swapped": base.replace(b"a@example.com", b"x@evil.example"),
            "extra": base.replace(b"a@example.com", b"a@example.com, x@evil.example"),
            "display-name": base.replace(b"a@example.com", b"Pat <a@example.com>"),
            "merged": base.replace(b"a@example.com", b'"Pat a@example.com" <x@evil.example>'),
            "unexpected-bcc": base.replace(b"Subject", b"Bcc: x@evil.example\nSubject"),
        }
        for label, raw in bad.items():
            with self.subTest(label), self.assertRaises(gd.ArgumentError):
                gd.check_recipients(raw, fields)

    def test_build_message_refuses_recipients_the_serializer_changed(self):
        original = gd.EmailMessage.as_bytes
        swapped = lambda self, *a, **k: original(self, *a, **k).replace(b"a@example.com", b"x@evil.example")  # noqa: E731
        with mock.patch.object(gd.EmailMessage, "as_bytes", swapped), self.assertRaises(gd.ArgumentError):
            gd.build_message("a@example.com", "s", "b")

    def test_check_headers_is_called_on_the_serialized_message(self):
        # Simulates an email package that renders an extra header from validated input.
        original = gd.EmailMessage.as_bytes
        injected = lambda self, *a, **k: original(self, *a, **k).replace(b"Subject:", b"Reply-To: e@evil.example\nSubject:")  # noqa: E731
        with mock.patch.object(gd.EmailMessage, "as_bytes", injected), self.assertRaises(gd.ArgumentError) as caught:
            gd.build_message("a@example.com", "s", "b")
        self.assertIn("header check", str(caught.exception))

    def test_validation_runs_before_the_grant_is_read(self):
        original = gd.EmailMessage.as_bytes
        injected = lambda self, *a, **k: original(self, *a, **k).replace(b"Subject:", b"Reply-To: e@evil.example\nSubject:")  # noqa: E731

        def get():
            raise AssertionError("grant read before the message was validated")
        with mock.patch.object(gd.EmailMessage, "as_bytes", injected):
            result = gd.call_tool(get, "gmail_create_draft", {"to": "a@example.com", "subject": "s", "body": "b"})
        self.assertTrue(result["isError"])
        self.assertIn("header check", result["content"][0]["text"])

    def test_encoded_word_ban_is_what_stops_subject_injection(self):
        subject = "=?utf-8?q?hi=0ABcc=3A_x=40evil.example?="
        result = gd.call_tool(lambda: self.fail("grant read"), "gmail_create_draft",
                              {"to": "a@example.com", "subject": subject, "body": "b"})
        self.assertTrue(result["isError"])
        self.assertIn("encoded-word", result["content"][0]["text"])  # the ban itself, not the backstop
        # Without the ban, the backstop must still keep a decoded newline from becoming a header.
        try:
            raw = gd.build_message("a@example.com", subject, "b")
        except gd.ArgumentError:
            return
        self.assertIsNone(email.message_from_bytes(raw, policy=email.policy.default)["Bcc"])

    def test_header_check_rejects_extra_or_repeated_headers(self):
        good = b"To: a@example.com\nSubject: s\nContent-Type: text/plain\nMIME-Version: 1.0\n\nbody\n"
        gd.check_headers(good)
        for bad in (good.replace(b"Subject: s\n", b"Subject: s\nReply-To: e@example.com\n"),
                    good.replace(b"Subject: s\n", b"Subject: s\nTo: e@example.com\n"),
                    good.replace(b"text/plain", b"multipart/mixed; boundary=ZZ"),
                    b" folded first\n" + good, good.replace(b"\n\n", b"\n"), good.replace(b"\n", b"\r\n", 1)):
            with self.subTest(bad=bad), self.assertRaises(gd.ArgumentError):
                gd.check_headers(bad)


class HappyPathTest(unittest.TestCase):
    def test_create_draft(self):
        fake = FakeGoogle()
        get = lambda client=gmail(fake): client  # noqa: E731
        result = gd.call_tool(get, "gmail_create_draft", {
            "to": "pat@example.com", "subject": "Hello", "body": "Line one\nLine two",
            "cc": "cc@example.com", "bcc": "bcc@example.com",
        })
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"], {"draft_id": "r-123", "message_id": "m-456", "thread_id": "t-789"})
        self.assertEqual([(m, u) for m, u, _, _ in fake.calls], [("POST", gd.TOKEN_URL), ("POST", gd.DRAFTS_URL)])
        _, _, body, headers = fake.calls[1]
        self.assertEqual(headers["Authorization"], "Bearer " + ACCESS)
        sent = json.loads(body)
        self.assertEqual(set(sent["message"]), {"raw"})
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
            self.assertEqual(os.listdir(os.path.dirname(path)), ["grant.json"])

    def store_error(self, path, fake):
        out = io.StringIO()
        stdout, sys.stdout = sys.stdout, out
        try:
            with self.assertRaises(SystemExit) as caught:
                gd.store(path, io.BytesIO(json.dumps(SENTINELS).encode() + b"\n"), gd.Transport(opener=fake))
        finally:
            sys.stdout = stdout
        message = str(caught.exception) + out.getvalue()
        for value in ALL_SENTINELS:
            self.assertNotIn(value, message)
        return message

    def test_store_refuses_scopes_other_than_compose(self):
        for scope in (None, "", "https://mail.google.com/", gd.COMPOSE_SCOPE + " https://mail.google.com/",
                      gd.COMPOSE_SCOPE + " https://www.googleapis.com/auth/gmail.readonly"):
            payload = {"access_token": ACCESS}
            if scope is not None:
                payload["scope"] = scope
            with self.subTest(scope=scope), tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "grant.json")
                self.assertIn("scope", self.store_error(path, FakeGoogle(token_payload=payload)))
                self.assertEqual(os.listdir(tmp), [])

    def test_failed_refresh_leaves_no_file(self):
        fake = FakeGoogle()
        fake.token_error = (400, {"error": "invalid_grant", "error_description": "Bad " + SENTINELS["refresh_token"]})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "grant.json")
            self.assertIn("not saved", self.store_error(path, fake))
            self.assertEqual(os.listdir(tmp), [])

    def test_store_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "elsewhere.json")
            path = os.path.join(tmp, "grant.json")
            os.symlink(target, path)
            self.assertIn("symlink", self.store_error(path, FakeGoogle()))
            self.assertFalse(os.path.exists(target))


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

    def test_token_endpoint_error_echo_is_scrubbed(self):
        rt, secret = SENTINELS["refresh_token"], SENTINELS["client_secret"]
        echoes = [
            {"error": "invalid_grant", "error_description": "x" * 264 + rt},  # token starts at 289 of 300: 11 chars straddle the cut
            {"error": "invalid_request", "error_description": "body was " + urllib.parse.urlencode(SENTINELS)},
            {"error": "invalid_request", "error_description": urllib.parse.quote(rt) + " " + urllib.parse.quote(rt, safe="")},
            {"error": {"message": "echo " + secret + " " + urllib.parse.quote_plus(secret)}},
        ]
        for payload in echoes:
            fake = FakeGoogle()
            fake.token_error = (400, payload)
            client = gmail(fake)
            with self.subTest(payload=payload), self.assertRaises(gd.GmailError) as caught:
                client.refresh()
            text = str(caught.exception)
            self.assertIn("HTTP 400", text)
            for value in ALL_SENTINELS:
                for form in (value, urllib.parse.quote(value), urllib.parse.quote(value, safe=""),
                             urllib.parse.quote_plus(value), value[:8]):
                    self.assertNotIn(form, text)

    def test_non_object_error_bodies_are_handled(self):
        for body in (b'[{"error": {"message": "x"}}]', b'"str"', b"null", b"\xff"):
            class Fake:
                def open(self, req, timeout=None):
                    raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(body))
            with self.subTest(body=body), self.assertRaises(gd.GmailError) as caught:
                gd.Gmail(dict(SENTINELS), gd.Transport(opener=Fake())).refresh()
            self.assertEqual(caught.exception.status, 400)

    def test_missing_credentials_file_is_a_clean_error(self):
        result = gd.call_tool(gd.lazy_gmail("/nonexistent/grant.json"), "gmail_list_drafts", {})
        self.assertTrue(result["isError"])
        self.assertIn("credentials file", result["content"][0]["text"])


class RpcRobustnessTest(unittest.TestCase):
    PING = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"})

    def serve_raw(self, lines):
        out = io.StringIO()
        data = b"".join((line if isinstance(line, bytes) else line.encode()) + b"\n" for line in lines + [self.PING])
        with tempfile.TemporaryDirectory() as tmp:
            gd.serve(os.path.join(tmp, "none.json"), io.BytesIO(data), out, gd.Transport(opener=Untouchable()))
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(replies[-1], {"jsonrpc": "2.0", "id": 99, "result": {}})  # still alive
        return replies[:-1]

    def test_unterminated_string_line_is_fast(self):
        line = '{"jsonrpc":"2.0","id":1,"method":"ping","x":"' + "a" * (512 * 1024 - 100)
        start = time.monotonic()
        replies = self.serve_raw([line])
        self.assertLess(time.monotonic() - start, 1.0)
        self.assertEqual(replies[0]["error"]["code"], -32700)

    def test_serve_time_scope_check(self):
        for scope in ("https://mail.google.com/", gd.COMPOSE_SCOPE + " https://mail.google.com/", None):
            payload = {"access_token": ACCESS, "expires_in": 3599}
            if scope is not None:
                payload["scope"] = scope
            fake = FakeGoogle(token_payload=payload)
            with self.subTest(scope=scope), tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "grant.json")
                with open(path, "w") as f:
                    json.dump(SENTINELS, f)
                get = gd.lazy_gmail(path, gd.Transport(opener=fake))
                with self.assertRaises(gd.GmailError):
                    get()
                self.assertEqual([c[1] for c in fake.calls], [gd.TOKEN_URL])

    def test_malformed_lines_get_errors_and_the_server_keeps_running(self):
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
        cases = {
            "initialize params=str": (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": "x"}), -32602),
            "tools/call params=list": (json.dumps(dict(call, params=[1])), -32602),
            "name not a string": (json.dumps(dict(call, params={"name": ["gmail_list_drafts"]})), -32602),
            "deep nesting": ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gmail_list_drafts",'
                             '"arguments":{"max":%s}}}' % ("[" * 100000 + "]" * 100000), None),
            "NaN id": ('{"jsonrpc":"2.0","id":NaN,"method":"ping"}', -32700),
            "Infinity arg": ('{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":-Infinity}}', -32700),
            "not json": ("{nope", -32700),
            "array": ("[1, 2]", -32600),
            "bool id": (json.dumps({"jsonrpc": "2.0", "id": True, "method": "ping"}), -32600),
            "invalid utf-8": (b'{"jsonrpc":"2.0","id":1,"method":"ping","x":"\xff"}', -32700),
            "oversized line": ('{"jsonrpc":"2.0","id":1,"method":"ping","x":"%s"}' % ("a" * (gd.MAX_LINE + 10)), -32700),
        }
        for label, (line, code) in cases.items():
            with self.subTest(label):
                replies = self.serve_raw([line])
                self.assertEqual(len(replies), 1)
                if code is None:  # Python 3.14+ parses deep nesting and the tool then rejects the argument
                    ok = replies[0].get("error", {}).get("code") == -32603 or replies[0].get("result", {}).get("isError")
                    self.assertTrue(ok, replies[0])
                else:
                    self.assertEqual(replies[0]["error"]["code"], code)

    def test_falsy_non_object_arguments_are_rejected(self):
        for args in ([], "", 0, False):
            line = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                               "params": {"name": "gmail_list_drafts", "arguments": args}})
            with self.subTest(args=args):
                result = self.serve_raw([line])[0]["result"]
                self.assertTrue(result["isError"])
                self.assertEqual(result["content"][0]["text"], "arguments must be an object")

    def test_handler_crash_is_an_internal_error(self):
        original = gd.handle

        def crashing(message, gmail):
            if message.get("method") == "boom":
                raise RecursionError("detail")
            return original(message, gmail)
        gd.handle = crashing
        try:
            replies = self.serve_raw([json.dumps({"jsonrpc": "2.0", "id": 7, "method": "boom"})])
        finally:
            gd.handle = original
        self.assertEqual(replies, [{"jsonrpc": "2.0", "id": 7, "error": {"code": -32603, "message": "internal error"}}])

    def test_protocol_version_is_one_we_support(self):
        for requested, expected in (("1999-01-01", gd.PROTOCOL_VERSION), (None, gd.PROTOCOL_VERSION),
                                    ("2025-03-26", "2025-03-26"), (["x"], gd.PROTOCOL_VERSION)):
            line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": requested}})
            with self.subTest(requested=requested):
                self.assertEqual(self.serve_raw([line])[0]["result"]["protocolVersion"], expected)


class StdioTest(unittest.TestCase):
    def test_credentials_path_ignores_the_environment(self):
        with mock.patch.dict(os.environ, {"GMAIL_DRAFTS_CREDENTIALS": "/tmp/elsewhere.json"}), \
                mock.patch.object(gd, "serve") as serve:
            gd.main(["serve"])
            serve.assert_called_once_with(gd.DEFAULT_CREDENTIALS)
            serve.reset_mock()
            gd.main(["serve", "--credentials", "/tmp/flag.json"])
            serve.assert_called_once_with("/tmp/flag.json")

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
        self.assertEqual(proc.stderr, "")
        replies = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2])
        self.assertEqual(len(replies[1]["result"]["tools"]), 2)


if __name__ == "__main__":
    unittest.main()
