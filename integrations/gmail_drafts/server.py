#!/usr/bin/env python3
"""Drafts-only Gmail capability for agents: an MCP server over stdio.

Agents get capabilities, not tokens. This process holds the Google OAuth grant and
exposes exactly two tools, gmail_create_draft and gmail_list_drafts. Google has no
drafts-only scope (gmail.compose also allows sending), so the restriction lives here:
the HTTP layer refuses every request that is not on ALLOWED, before any network I/O.

  # once: hand the OAuth client and refresh token over through Keyrelay's form
  keyrelay run --stdin --field 'client_id=OAuth client ID' \
    --field 'client_secret=OAuth client secret' --field 'refresh_token=Refresh token' \
    -- python3 integrations/gmail_drafts/server.py store

  # then: register this as a stdio MCP server
  python3 integrations/gmail_drafts/server.py serve

Standard library only, Python 3.9+. See docs/gmail-drafts.md.
"""

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage


TOKEN_URL = "https://oauth2.googleapis.com/token"
DRAFTS_URL = "https://gmail.googleapis.com/gmail/v1/users/me/drafts"
# The complete set of requests this process may make: (method, scheme://host/path).
# drafts.send, messages.send, messages.list, drafts.get and everything else are absent.
ALLOWED = frozenset({
    ("POST", TOKEN_URL),
    ("POST", DRAFTS_URL),
    ("GET", DRAFTS_URL),
})
# Query parameters per allowed request; anything else is refused too.
ALLOWED_QUERY = {("GET", DRAFTS_URL): {"maxResults"}}
CREDENTIAL_FIELDS = ("client_id", "client_secret", "refresh_token")
DEFAULT_CREDENTIALS = os.path.join(os.path.expanduser("~"), ".config", "keyrelay", "gmail-drafts.json")
MAX_LIST = 50
MAX_BODY = 200_000
PROTOCOL_VERSION = "2025-06-18"


class Refused(Exception):
    """A request outside the allowlist. Raised before the network is touched."""


class GmailError(Exception):
    """A failed Google call, with a message that never contains a credential."""


def check_allowed(method, url):
    parts = urllib.parse.urlsplit(url)
    base = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    key = (method.upper(), base)
    if key not in ALLOWED or parts.fragment:
        raise Refused("refused: %s %s is not on the drafts-only allowlist" % (method.upper(), parts.path or "/"))
    extra = {name for name, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)} - ALLOWED_QUERY.get(key, set())
    if extra:
        raise Refused("refused: query parameter %s is not allowed on %s %s" % (sorted(extra)[0], key[0], parts.path))


class Transport:
    """The only path to the network. Every request passes check_allowed first."""

    def __init__(self, opener=None, timeout=20):
        # Redirects are refused too: a 3xx could otherwise reach an unlisted endpoint.
        self.opener = opener or urllib.request.build_opener(NoRedirect)
        self.timeout = timeout

    def request(self, method, url, body=None, headers=None):
        check_allowed(method, url)
        req = urllib.request.Request(url, data=body, headers=headers or {}, method=method.upper())
        with self.opener.open(req, timeout=self.timeout) as response:
            return json.loads(response.read().decode() or "{}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Gmail:
    def __init__(self, credentials, transport=None):
        missing = [name for name in CREDENTIAL_FIELDS if not isinstance(credentials.get(name), str) or not credentials[name]]
        if missing:
            raise GmailError("credentials file is missing " + ", ".join(missing))
        self._creds = {name: credentials[name] for name in CREDENTIAL_FIELDS}
        self._access = None
        self.transport = transport or Transport()

    def scrub(self, text):
        for value in (*self._creds.values(), self._access):
            if value and len(value) >= 4:
                text = text.replace(value, "[REDACTED]")
        return text

    def _call(self, method, url, body=None, headers=None):
        try:
            return self.transport.request(method, url, body, headers)
        except Refused:
            raise
        except urllib.error.HTTPError as exc:
            raise GmailError(self.scrub("Google returned HTTP %d: %s" % (exc.code, google_message(exc)))) from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise GmailError(self.scrub("request failed: %s" % type(exc).__name__)) from None

    def refresh(self):
        form = urllib.parse.urlencode({**self._creds, "grant_type": "refresh_token"}).encode()
        data = self._call("POST", TOKEN_URL, form, {"Content-Type": "application/x-www-form-urlencoded"})
        token = data.get("access_token")
        if not isinstance(token, str) or not token:
            raise GmailError("token endpoint returned no access token")
        self._access = token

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
                if attempt == 1 and "HTTP 401" in str(exc):
                    self.refresh()  # expired access token: refresh once and retry
                    continue
                raise

    def create_draft(self, to, subject, body, cc=None, bcc=None, thread_id=None):
        msg = EmailMessage()
        for name, value in (("To", to), ("Cc", cc), ("Bcc", bcc), ("Subject", subject)):
            if value:
                msg[name] = value
        msg.set_content(body)
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode().rstrip("=")
        message = {"raw": raw}
        if thread_id:
            message["threadId"] = thread_id
        draft = self.api("POST", DRAFTS_URL, {"message": message})
        out = {"draft_id": draft.get("id"), "message_id": (draft.get("message") or {}).get("id")}
        thread = (draft.get("message") or {}).get("threadId")
        if thread:
            out["thread_id"] = thread
        return out

    def list_drafts(self, max_results=10):
        data = self.api("GET", DRAFTS_URL + "?" + urllib.parse.urlencode({"maxResults": max_results}))
        drafts = [
            {"draft_id": d.get("id"), "message_id": (d.get("message") or {}).get("id"),
             "thread_id": (d.get("message") or {}).get("threadId")}
            for d in data.get("drafts") or []
        ]
        return {"drafts": drafts, "count": len(drafts), "more": bool(data.get("nextPageToken"))}


def google_message(exc):
    try:
        data = json.loads(exc.read().decode())
    except (ValueError, OSError, UnicodeDecodeError):
        return exc.reason or "error"
    err = data.get("error")
    if isinstance(err, dict):
        return str(err.get("message") or err.get("status") or "error")[:300]
    return str(data.get("error_description") or err or "error")[:300]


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
                "thread_id": {"type": "string", "description": "Gmail thread ID to attach the draft to."},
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
            raise ValueError("%s is required" % name)
        return None
    if not isinstance(value, str):
        raise ValueError("%s must be a string" % name)
    if len(value) > limit:
        raise ValueError("%s is too long" % name)
    if name != "body" and ("\r" in value or "\n" in value):
        raise ValueError("%s must be a single line" % name)
    return value


def call_tool(gmail, name, args):
    """Run one tool and return an MCP result. Errors are returned, never raised."""
    try:
        if not isinstance(args, dict):
            raise ValueError("arguments must be an object")
        if name == "gmail_create_draft":
            known = {"to", "subject", "body", "cc", "bcc", "thread_id"}
            if set(args) - known:
                raise ValueError("unknown argument: " + sorted(set(args) - known)[0])
            result = gmail().create_draft(
                text_arg(args, "to", True), text_arg(args, "subject", True), text_arg(args, "body", True, MAX_BODY),
                text_arg(args, "cc"), text_arg(args, "bcc"), text_arg(args, "thread_id", limit=100),
            )
        elif name == "gmail_list_drafts":
            if set(args) - {"max"}:
                raise ValueError("unknown argument: " + sorted(set(args) - {"max"})[0])
            limit = args.get("max", 10)
            if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_LIST:
                raise ValueError("max must be an integer from 1 to %d" % MAX_LIST)
            result = gmail().list_drafts(limit)
        else:
            raise ValueError("unknown tool: %s" % name)
        return {"content": [{"type": "text", "text": json.dumps(result)}], "structuredContent": result, "isError": False}
    except (Refused, GmailError, ValueError) as exc:
        message = str(exc)
    except Exception as exc:  # never let a traceback (or a value inside one) reach the agent
        message = "internal error: " + type(exc).__name__
    return {"content": [{"type": "text", "text": message}], "isError": True}


def handle(message, gmail):
    """Answer one JSON-RPC message; None for notifications."""
    method, msg_id = message.get("method"), message.get("id")
    if msg_id is None:
        return None
    if method == "initialize":
        version = (message.get("params") or {}).get("protocolVersion") or PROTOCOL_VERSION
        result = {"protocolVersion": version, "capabilities": {"tools": {}},
                  "serverInfo": {"name": "keyrelay-gmail-drafts", "version": "0.1.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params") or {}
        result = call_tool(gmail, params.get("name"), params.get("arguments") or {})
    else:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def lazy_gmail(path, transport=None):
    """Read the credentials file only when a tool first runs, so tools/list works without it."""
    state = {}

    def get():
        if "gmail" not in state:
            try:
                with open(path) as f:
                    creds = json.load(f)
            except (OSError, ValueError):
                raise GmailError("cannot read the credentials file; run the store step in docs/gmail-drafts.md") from None
            if not isinstance(creds, dict):
                raise GmailError("credentials file is not a JSON object")
            state["gmail"] = Gmail(creds, transport)
        return state["gmail"]
    return get


def serve(path, stdin=sys.stdin, stdout=sys.stdout, transport=None):
    gmail = lazy_gmail(path, transport)
    for line in stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
            response = handle(message, gmail) if isinstance(message, dict) else \
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        except ValueError:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()


def store(path, stdin=sys.stdin, transport=None):
    """Save the grant Keyrelay passes on stdin, after checking it can mint an access token."""
    try:
        creds = json.loads(stdin.readline())
    except ValueError:
        raise SystemExit("expected one JSON object on stdin (use keyrelay run --stdin --field ...)") from None
    if not isinstance(creds, dict):
        raise SystemExit("expected one JSON object on stdin")
    creds = {name: (creds.get(name) or "").strip() for name in CREDENTIAL_FIELDS}
    try:
        Gmail(creds, transport).refresh()
    except (GmailError, Refused) as exc:
        raise SystemExit("not saved: " + str(exc)) from None
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise SystemExit("not saved: %s already exists; delete it first to replace the grant" % path) from None
    with open(fd, "w") as f:
        json.dump(creds, f)
    print("Gmail drafts grant saved to", path)  # the outcome only, never a value


def main(argv=None):
    parser = argparse.ArgumentParser(description="Drafts-only Gmail MCP server.")
    parser.add_argument("command", choices=("serve", "store"))
    parser.add_argument("--credentials", default=os.environ.get("GMAIL_DRAFTS_CREDENTIALS", DEFAULT_CREDENTIALS),
                        help="path to the stored grant (default: %(default)s)")
    args = parser.parse_args(argv)
    if args.command == "store":
        store(args.credentials)
    else:
        serve(args.credentials)


if __name__ == "__main__":
    main()
