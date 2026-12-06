#!/usr/bin/env python3
"""Drafts-only Gmail capability for agents: an MCP server over stdio.

Agents get capabilities, not tokens. This process holds the Google OAuth grant and
exposes exactly two tools, gmail_create_draft and gmail_list_drafts. Google has no
drafts-only scope (gmail.compose also allows sending), so the restriction lives here:
the HTTP layer refuses every request that is not on ALLOWED, before any network I/O.

  # once: hand the OAuth client and refresh token over through Keyrelay's form
  keyrelay run --stdin --field 'client_id=OAuth client ID' \
    --field 'client_secret=OAuth client secret' --field 'refresh_token=Refresh token' \
    -- python3 experimental/gmail_drafts/server.py store

  # then: register this as a stdio MCP server
  python3 experimental/gmail_drafts/server.py serve

Standard library only, Python 3.9+, POSIX only (macOS, Linux). See experimental/gmail-drafts.md.
"""

import argparse
import base64
import email
import email.policy
import json
import os
import re
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from email.utils import getaddresses


TOKEN_URL = "https://oauth2.googleapis.com/token"
DRAFTS_URL = "https://gmail.googleapis.com/gmail/v1/users/me/drafts"
# The complete set of requests this process may make: (method, exact URL before any query).
# drafts.send, messages.send, messages.list, drafts.get and everything else are absent.
ALLOWED = frozenset({
    ("POST", TOKEN_URL),
    ("POST", DRAFTS_URL),
    ("GET", DRAFTS_URL),
})
# Query parameters per allowed request; anything else is refused too.
ALLOWED_QUERY = {("GET", DRAFTS_URL): {"maxResults"}}
COMPOSE_SCOPE = "https://www.googleapis.com/auth/gmail.compose"
CREDENTIAL_FIELDS = ("client_id", "client_secret", "refresh_token")
DEFAULT_CREDENTIALS = os.path.join(os.path.expanduser("~"), ".config", "keyrelay", "gmail-drafts.json")
MAX_LIST = 50
MAX_BODY = 200_000
MAX_RECIPIENTS = 50
MAX_ERROR = 300
MAX_LINE = 1_048_576  # bytes per JSON-RPC line
PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MESSAGE_HEADERS = ("to", "cc", "bcc", "subject", "content-type", "content-transfer-encoding", "mime-version")
ADDR_SPEC = re.compile(r"[A-Za-z0-9.!#$%&'*+/^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\Z")
# C0/C1 controls, DEL, and Unicode line/paragraph separators: never valid in a header argument.
HEADER_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f  ]")
QUERY_CHARS = re.compile(r"[A-Za-z0-9=&_.-]*\Z")


class Refused(Exception):
    """A request outside the allowlist. Raised before the network is touched."""


class GmailError(Exception):
    """A failed Google call, with a message that never contains a credential."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class ArgumentError(Exception):
    """A tool argument the server rejects. Its message is safe to return to the agent."""


def check_allowed(method, url):
    # Compare exact strings: urlsplit silently drops tab, CR and LF, so it must not decide membership.
    if not isinstance(method, str) or not isinstance(url, str):
        raise Refused("refused: malformed request")
    base, _, query = url.partition("?")
    key = (method, base)
    if key not in ALLOWED:
        raise Refused("refused: %s %s is not on the drafts-only allowlist" % (method, urllib.parse.urlsplit(base).path or "/"))
    if not query:
        return
    names = {name for name, _ in urllib.parse.parse_qsl(query, keep_blank_values=True)}
    if not QUERY_CHARS.match(query) or names - ALLOWED_QUERY.get(key, set()):
        raise Refused("refused: query is not allowed on %s %s" % (method, urllib.parse.urlsplit(base).path))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_opener():
    """HTTPS only, no proxies from the environment, no redirects, no file/ftp/data handlers."""
    opener = urllib.request.OpenerDirector()
    for handler in (urllib.request.ProxyHandler({}), urllib.request.UnknownHandler(),
                    urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                    urllib.request.HTTPDefaultErrorHandler(), NoRedirect(), urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


class Transport:
    """The only path to the network. Every request passes check_allowed first."""

    def __init__(self, opener=None, timeout=20):
        self.opener = opener or build_opener()
        self.timeout = timeout

    def request(self, method, url, body=None, headers=None):
        check_allowed(method, url)
        req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
        with self.opener.open(req, timeout=self.timeout) as response:
            return json.loads(response.read().decode() or "{}")


class Gmail:
    def __init__(self, credentials, transport=None):
        missing = [name for name in CREDENTIAL_FIELDS if not isinstance(credentials.get(name), str) or not credentials[name]]
        if missing:
            raise GmailError("credentials file is missing " + ", ".join(missing))
        self._creds = {name: credentials[name] for name in CREDENTIAL_FIELDS}
        self._access = None
        self.transport = transport or Transport()

    def scrub(self, text):
        forms = set()
        for value in (*self._creds.values(), self._access):
            if value and len(value) >= 4:
                forms.update((value, urllib.parse.quote(value), urllib.parse.quote(value, safe=""),
                              urllib.parse.quote_plus(value)))
        for form in sorted(forms, key=len, reverse=True):
            text = text.replace(form, "[REDACTED]")
        return text

    def _fail(self, text, status=None):
        # Scrub before truncating, so a secret cut at the boundary cannot survive as a prefix.
        return GmailError(self.scrub(text)[:MAX_ERROR], status)

    def _call(self, method, url, body=None, headers=None):
        try:
            data = self.transport.request(method, url, body, headers)
        except Refused:
            raise
        except urllib.error.HTTPError as exc:
            try:
                text = "Google returned HTTP %d: %s" % (exc.code, google_message(exc))
            finally:
                exc.close()
            raise self._fail(text, exc.code) from None
        except Exception as exc:
            raise self._fail("request failed: %s" % type(exc).__name__) from None
        if not isinstance(data, dict):
            raise GmailError("Google returned an unexpected response")
        return data

    def refresh(self):
        """Mint an access token; returns the token response (without the token) for scope checks."""
        form = urllib.parse.urlencode({**self._creds, "grant_type": "refresh_token"}).encode()
        data = self._call("POST", TOKEN_URL, form, {"Content-Type": "application/x-www-form-urlencoded"})
        token = data.get("access_token")
        if not isinstance(token, str) or not token:
            raise GmailError("token endpoint returned no access token")
        self._access = token
        return {key: value for key, value in data.items() if key not in ("access_token", "refresh_token", "id_token")}

    def api(self, method, url, payload=None):
        if self._access is None:
            self.refresh()
        for attempt in (1, 2):
            headers = {"Authorization": "Bearer " + self._access, "Accept": "application/json"}
            body = None
            if payload is not None:
                headers["Content-Type"] = "application/json"
                body = json.dumps(payload).encode()
            try:
                return self._call(method, url, body, headers)
            except GmailError as exc:
                if attempt == 1 and exc.status == 401:
                    self.refresh()  # expired access token: refresh once and retry
                    continue
                raise

    def create_draft(self, to, subject, body, cc=None, bcc=None):
        raw = build_message(to, subject, body, cc, bcc)
        encoded = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        draft = self.api("POST", DRAFTS_URL, {"message": {"raw": encoded}})
        message = draft.get("message") if isinstance(draft.get("message"), dict) else {}
        out = {"draft_id": draft.get("id"), "message_id": message.get("id")}
        if message.get("threadId"):
            out["thread_id"] = message["threadId"]
        return out

    def list_drafts(self, max_results=10):
        data = self.api("GET", DRAFTS_URL + "?" + urllib.parse.urlencode({"maxResults": max_results}))
        drafts = []
        for d in data.get("drafts") or []:
            if not isinstance(d, dict):
                continue
            message = d.get("message") if isinstance(d.get("message"), dict) else {}
            drafts.append({"draft_id": d.get("id"), "message_id": message.get("id"), "thread_id": message.get("threadId")})
        return {"drafts": drafts, "count": len(drafts), "more": bool(data.get("nextPageToken"))}


def google_message(exc):
    try:
        data = json.loads(exc.read().decode())
    except Exception:
        return str(exc.reason or "error")
    if not isinstance(data, dict):
        return "error"
    err = data.get("error")
    if isinstance(err, dict):
        return str(err.get("message") or err.get("status") or "error")
    return str(data.get("error_description") or err or "error")


# ---- message construction ----------------------------------------------------------------------

def build_message(to, subject, body, cc=None, bcc=None):
    """Return the RFC 5322 bytes of a plain-text draft, or raise ArgumentError."""
    msg = EmailMessage()
    for name, value in (("To", to), ("Cc", cc), ("Bcc", bcc), ("Subject", subject)):
        if value:
            msg[name] = value
    msg.set_content(body)
    raw = msg.as_bytes()
    check_headers(raw)
    check_recipients(raw, {"To": to, "Cc": cc, "Bcc": bcc})
    return raw


def check_recipients(raw, fields):
    """Parse the serialized To/Cc/Bcc the way mail software will and require exactly the validated addresses."""
    modern = email.message_from_bytes(raw, policy=email.policy.default)
    legacy = email.message_from_bytes(raw)
    for name, value in fields.items():
        expected = [addr for _, addr in getaddresses([value])] if value else []
        try:
            header = modern[name]
            parsed = [a for a in header.addresses] if header is not None else []
            got = [a.addr_spec for a in parsed]
            named = any(a.display_name for a in parsed)
        except Exception:
            raise ArgumentError("message failed the recipient check") from None
        got_legacy = [addr for _, addr in getaddresses(legacy.get_all(name, []))]
        if got != expected or got_legacy != expected or named:
            raise ArgumentError("message failed the recipient check")


def check_headers(raw):
    """Backstop against header injection however the email package renders the input."""
    head, sep, _ = raw.partition(b"\n\n")
    if not sep or b"\r" in head:
        raise ArgumentError("message failed the header check")
    seen = set()
    for line in head.split(b"\n"):
        if line[:1] in (b" ", b"\t") and seen:
            continue  # folded continuation of the previous header
        name, colon, _ = line.partition(b":")
        name = name.decode("ascii", "replace").lower()
        if not colon or name not in MESSAGE_HEADERS or name in seen:
            raise ArgumentError("message failed the header check")
        seen.add(name)
    parsed = email.message_from_bytes(raw, policy=email.policy.default)
    if parsed.is_multipart() or parsed.get_content_type() != "text/plain" or "content-type" not in seen:
        raise ArgumentError("message failed the header check")


def address_arg(args, name, required=False):
    """Parse a comma-separated address list strictly and re-render it as bare addresses.

    Display names are dropped: they cannot be made safe across parsers (look-alike '@', header folding).
    """
    value = text_arg(args, name, required)
    if value is None:
        return None
    if ":" in value or ";" in value:
        raise ArgumentError("%s: group syntax (':' or ';') is not allowed" % name)
    if "\\" in value or "(" in value:
        raise ArgumentError("%s: backslashes and comments are not allowed" % name)
    pairs = getaddresses([value])
    if len(pairs) > MAX_RECIPIENTS:
        raise ArgumentError("%s: at most %d addresses" % (name, MAX_RECIPIENTS))
    rendered = []
    for display, addr in pairs:
        if HEADER_CONTROL.search(display) or "=?" in display or "@" in display:
            raise ArgumentError("%s: invalid display name" % name)
        if not ADDR_SPEC.match(addr):
            raise ArgumentError("%s: invalid address" % name)
        rendered.append(addr)
    # Every '@' must belong to a parsed address; otherwise the parser dropped or merged something.
    if not rendered or value.count("@") != len(rendered):
        raise ArgumentError("%s: invalid address list" % name)
    return ", ".join(rendered)


# ---- MCP tools ---------------------------------------------------------------------------------

TOOLS = [
    {
        "name": "gmail_create_draft",
        "description": "Create a Gmail draft for the owner to review and send. This server cannot send mail.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "Recipient address(es), comma-separated."},
                "subject": {"type": "string"},
                "body": {"type": "string", "description": "Plain-text body."},
                "cc": {"type": "string"},
                "bcc": {"type": "string"},
            },
            "required": ["to", "subject", "body"],
            "additionalProperties": False,
        },
    },
    {
        "name": "gmail_list_drafts",
        "description": "List recent Gmail drafts (IDs and thread IDs only).",
        "inputSchema": {
            "type": "object",
            "properties": {"max": {"type": "integer", "minimum": 1, "maximum": MAX_LIST, "default": 10}},
            "additionalProperties": False,
        },
    },
]


def text_arg(args, name, required=False, limit=2000):
    value = args.get(name)
    if value is None or value == "":
        if required:
            raise ArgumentError("%s is required" % name)
        return None
    if not isinstance(value, str):
        raise ArgumentError("%s must be a string" % name)
    if len(value) > limit:
        raise ArgumentError("%s is too long" % name)
    if name != "body":
        if HEADER_CONTROL.search(value):
            raise ArgumentError("%s must be a single line without control characters" % name)
        if "=?" in value:
            raise ArgumentError("%s must not contain an encoded-word ('=?')" % name)
    return value


def call_tool(gmail, name, args):
    """Run one tool and return an MCP result. Errors are returned, never raised."""
    try:
        if not isinstance(args, dict):
            raise ArgumentError("arguments must be an object")
        if name == "gmail_create_draft":
            known = {"to", "subject", "body", "cc", "bcc"}
            if set(args) - known:
                raise ArgumentError("unknown argument: " + sorted(set(args) - known)[0])
            to, subject = address_arg(args, "to", True), text_arg(args, "subject", True)
            body, cc, bcc = text_arg(args, "body", True, MAX_BODY), address_arg(args, "cc"), address_arg(args, "bcc")
            build_message(to, subject, body, cc, bcc)  # validate before reading the grant
            result = gmail().create_draft(to, subject, body, cc, bcc)
        elif name == "gmail_list_drafts":
            if set(args) - {"max"}:
                raise ArgumentError("unknown argument: " + sorted(set(args) - {"max"})[0])
            limit = args.get("max", 10)
            if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_LIST:
                raise ArgumentError("max must be an integer from 1 to %d" % MAX_LIST)
            result = gmail().list_drafts(limit)
        else:
            raise ArgumentError("unknown tool")
        return {"content": [{"type": "text", "text": json.dumps(result)}], "structuredContent": result, "isError": False}
    except (Refused, GmailError, ArgumentError) as exc:
        message = str(exc)
    except Exception as exc:  # never let a traceback (or a value inside one) reach the agent
        message = "internal error: " + type(exc).__name__
    return {"content": [{"type": "text", "text": message}], "isError": True}


def rpc_error(msg_id, code, message):
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def handle(message, gmail):
    """Answer one JSON-RPC message; None for notifications."""
    method, msg_id = message.get("method"), message.get("id")
    if "id" not in message:
        return None
    if isinstance(msg_id, bool) or not isinstance(msg_id, (str, int)) or not isinstance(method, str):
        return rpc_error(None, -32600, "invalid request")
    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return rpc_error(msg_id, -32602, "params must be an object")
    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_VERSIONS else PROTOCOL_VERSION
        result = {"protocolVersion": version, "capabilities": {"tools": {}},
                  "serverInfo": {"name": "keyrelay-gmail-drafts", "version": "0.2.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name, args = params.get("name"), params.get("arguments")
        if not isinstance(name, str):
            return rpc_error(msg_id, -32602, "name must be a string")
        result = call_tool(gmail, name, {} if args is None else args)
    else:
        return rpc_error(msg_id, -32601, "method not found")
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def scope_ok(scope):
    return isinstance(scope, str) and set(scope.split()) == {COMPOSE_SCOPE}


def lazy_gmail(path, transport=None):
    """Read the credentials file only when a tool first runs, so tools/list works without it."""
    state = {}

    def get():
        if "gmail" not in state:
            try:
                with open(path, encoding="utf-8") as f:
                    creds = json.load(f)
            except (OSError, ValueError):
                raise GmailError("cannot read the credentials file; run the store step in experimental/gmail-drafts.md") from None
            if not isinstance(creds, dict):
                raise GmailError("credentials file is not a JSON object")
            gmail = Gmail(creds, transport)
            try:
                scope = gmail.refresh().get("scope")
            except (GmailError, Refused) as exc:
                raise GmailError(str(exc)) from None
            if not scope_ok(scope):
                raise GmailError("the stored grant's scope must be exactly " + COMPOSE_SCOPE)
            state["gmail"] = gmail
        return state["gmail"]
    return get


def _reject_constant(name):
    raise ValueError("non-finite number")


def read_lines(stream):
    """Yield (text or None) per line; None marks a line that is oversized or not UTF-8."""
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            return
        if len(line) > MAX_LINE and line[-1:] not in ("\n", b"\n"):
            while True:  # drain the rest of the oversized line
                rest = stream.readline(MAX_LINE)
                if not rest or rest[-1:] in ("\n", b"\n"):
                    break
            yield None
            continue
        if isinstance(line, bytes):
            try:
                line = line.decode("utf-8")
            except UnicodeDecodeError:
                yield None
                continue
        yield line


def answer_line(line, gmail):
    if line is None:
        return rpc_error(None, -32700, "parse error")
    try:
        message = json.loads(line, parse_constant=_reject_constant)
    except ValueError:
        return rpc_error(None, -32700, "parse error")
    if not isinstance(message, dict):
        return rpc_error(None, -32600, "invalid request")
    try:
        return handle(message, gmail)
    except Exception:
        msg_id = message.get("id")
        return rpc_error(msg_id if isinstance(msg_id, (str, int)) and not isinstance(msg_id, bool) else None,
                         -32603, "internal error")


def serve(path, stdin=None, stdout=None, transport=None):
    stdin = stdin if stdin is not None else sys.stdin.buffer
    stdout = stdout if stdout is not None else sys.stdout
    gmail = lazy_gmail(path, transport)
    for line in read_lines(stdin):
        if line is not None and not line.strip():
            continue
        try:
            response = answer_line(line, gmail)
        except Exception:  # one bad line must never take the server down
            response = rpc_error(None, -32603, "internal error")
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()


def store(path, stdin=None, transport=None):
    """Save the grant Keyrelay passes on stdin, after checking it can mint a compose-only access token."""
    stdin = stdin if stdin is not None else sys.stdin.buffer
    line = stdin.readline(MAX_LINE)
    try:
        creds = json.loads(line.decode("utf-8") if isinstance(line, bytes) else line)
    except ValueError:
        raise SystemExit("expected one JSON object on stdin (use keyrelay run --stdin --field ...)") from None
    if not isinstance(creds, dict):
        raise SystemExit("expected one JSON object on stdin")
    creds = {name: (creds.get(name) if isinstance(creds.get(name), str) else "").strip() for name in CREDENTIAL_FIELDS}
    if os.path.islink(path):
        raise SystemExit("not saved: %s is a symlink; refusing to write through it" % path)
    if os.path.lexists(path):
        raise SystemExit("not saved: %s already exists; delete it first to replace the grant" % path)
    try:
        token_info = Gmail(creds, transport).refresh()
    except (GmailError, Refused) as exc:
        raise SystemExit("not saved: " + str(exc)) from None
    scope = token_info.get("scope")
    if not scope_ok(scope):
        raise SystemExit("not saved: the grant's scope must be exactly %s (got %s)"
                         % (COMPOSE_SCOPE, str(scope)[:200] if scope else "none"))
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".gmail-drafts-", suffix=".tmp", dir=directory)  # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(creds, f)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, path)  # atomic, and fails rather than replacing or following an existing path
        except FileExistsError:
            raise SystemExit("not saved: %s already exists; delete it first to replace the grant" % path) from None
    finally:
        os.unlink(tmp)
    print("Gmail drafts grant saved to", path)  # the outcome only, never a value


def main(argv=None):
    if os.name != "posix":
        raise SystemExit("gmail drafts server supports POSIX systems only (macOS, Linux)")
    parser = argparse.ArgumentParser(description="Drafts-only Gmail MCP server.")
    parser.add_argument("command", choices=("serve", "store"))
    parser.add_argument("--credentials", default=DEFAULT_CREDENTIALS,
                        help="path to the stored grant (default: %(default)s)")
    args = parser.parse_args(argv)
    if args.command == "store":
        store(args.credentials)
    else:
        serve(args.credentials)


if __name__ == "__main__":
    main()
