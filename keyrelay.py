#!/usr/bin/env python3
"""One-time credential handoff for CLI commands, locally or over a Tailnet."""

import argparse
import html
import ipaddress
import json
import os
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


MAX_BODY = 65536
MAX_SECRET = 16384
MAX_PENDING = 100
TTL = 300
POLL_SECONDS = 2
# Shorter field values would redact ordinary text such as "1" or "yes" throughout the output.
MIN_REDACT = 4
# Socket timeout per request so a stalled client cannot hold a handler thread forever.
REQUEST_TIMEOUT = 10
# The command's environment is an allowlist: too many variables make some program run other code (HOME and
# XDG_CONFIG_HOME pick startup and config files, SHELLOPTS+PS4, PERLLIB, LUA_INIT, GIT_CONFIG_*, ...).
# These pass through unshown: they name a locale, terminal, or time zone, not code. PATH passes and is checked;
# HOME, USER, and LOGNAME come from the account database. Anything else needs --pass-env, which shows it.
BASE_ENV = ("LANG", "TERM", "TZ")
BASE_PREFIXES = ("LC_",)
# Windows programs fail without these; none of the variables above exist there in the same form.
WINDOWS_ENV = ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA")
# Loader variables run code before any program starts; keyrelay never passes them on, even when asked.
LOADER_PREFIXES = ("DYLD_", "LD_")
pending = {}
lock = threading.Lock()


def reply(handler, status, data, content_type="application/json; charset=utf-8"):
    body = json.dumps(data).encode() if content_type.startswith("application/json") else data.encode()
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.end_headers()
    handler.wfile.write(body)


# The broker is on loopback or the Tailnet: never send a request, or the secret in its reply, through a proxy
# that the caller's environment names.
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(url, method="GET", data=None, token=None):
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    payload = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=payload, headers=headers, method=method)
    try:
        with DIRECT.open(req, timeout=15) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        try:
            message = json.load(exc)["error"]
        except (ValueError, KeyError):
            message = exc.reason
        raise RuntimeError("broker: " + str(message)) from None


HEAD = """<!doctype html><html lang="en"><meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <title>%s · Keyrelay</title><style>
  body{background:#101820;color:#f1f5f9;font:16px system-ui;margin:0;min-height:100vh;display:grid;place-items:center}
  main{box-sizing:border-box;width:min(34rem,100%%);padding:2rem}
  .eyebrow{color:#67e8f9;font-size:.85rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase}
  h1{font-size:2rem;margin:.4rem 0 1.5rem}dl{background:#1e293b;border-radius:12px;padding:1rem 1.2rem;overflow-wrap:anywhere}
  dt{color:#94a3b8;font-size:.85rem;margin-top:.8rem}dt:first-child{margin-top:0}dd{margin:.2rem 0 0;font-family:ui-monospace,monospace;white-space:pre-wrap}
  label{display:block;margin:1.4rem 0 .5rem}input,button{box-sizing:border-box;width:100%%;padding:.85rem;border-radius:8px;font:inherit}
  input{background:#fff;border:0;color:#111827}button{background:#67e8f9;border:0;color:#082f49;font-weight:700;margin-top:.8rem;cursor:pointer}
  button:disabled{opacity:.5;cursor:wait}p{color:#cbd5e1;line-height:1.5}#message{color:#67e8f9}#message.error{color:#fca5a5}
  .hint{font-size:.85rem;margin:.5rem 0 0}input:focus,button:focus-visible,#message:focus-visible{outline:3px solid #67e8f9;outline-offset:3px}
  .instructions{white-space:pre-wrap;overflow-wrap:anywhere}#reveal{background:transparent;color:#cbd5e1;border:1px solid #64748b}
  </style><main><div class="eyebrow">One-time credential handoff</div>"""

FORM = """<form id="form" autocomplete="off" data-bundle="%s" data-expires-in="%d">%s
  <p id="hint" class="hint">Sent once, only to this request. The fields clear after every attempt.</p>
  <p id="countdown" class="hint" aria-live="off"></p>
  <button type="submit">Send once</button>
  <button id="reveal" type="button" aria-pressed="false">Show values</button>
</form>
<p id="message" role="status" tabindex="-1"></p>"""

SCRIPT = """<script>
const form = document.getElementById('form');
const message = document.getElementById('message');
const reveal = document.getElementById('reveal');
const inputs = [...form.querySelectorAll('input')];
const button = form.querySelector('button');
const countdown = document.getElementById('countdown');
// The broker counts its own deadline; this one only locks the page so nobody types into a dead request.
const deadline = Date.now() + Number(form.dataset.expiresIn) * 1000;
let sending = false;
let expired = false;
let ticker = null;
function remaining() {
  return Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
}
function expire() {
  expired = true;
  clearInterval(ticker);
  inputs.forEach(input => { input.value = ''; });
  setVisible(false);
  setDisabled(true);
  button.textContent = 'Expired';
  countdown.textContent = '';
  document.querySelector('h1').textContent = 'This request expired';
  document.getElementById('intro').textContent = 'Nothing was sent. Ask your agent for a new link.';
  document.title = 'Expired · Keyrelay';
  show('This link expired. Ask your agent for a new link.', true);
}
function tick() {
  const left = remaining();
  if (left === 0) {
    if (!sending) expire();
    return;
  }
  countdown.textContent = 'Expires in ' + Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0') + '.';
}
function setVisible(visible) {
  inputs.forEach(input => { input.type = visible ? 'text' : 'password'; });
  reveal.textContent = visible ? 'Hide values' : 'Show values';
  reveal.setAttribute('aria-pressed', String(visible));
}
function setDisabled(disabled) {
  inputs.forEach(input => { input.disabled = disabled; });
  reveal.disabled = disabled;
  button.disabled = disabled;
}
function show(text, error) {
  message.textContent = text;
  message.classList.toggle('error', error);
}
reveal.addEventListener('click', () => {
  if (!sending && !expired) setVisible(reveal.getAttribute('aria-pressed') !== 'true');
});
form.addEventListener('submit', async event => {
  event.preventDefault();
  if (sending || expired) return;
  if (remaining() === 0) return expire();
  sending = true;
  const secret = form.dataset.bundle
    ? JSON.stringify(Object.fromEntries(inputs.map(input => [input.dataset.name, input.value])))
    : inputs[0].value;
  // Clear before sending so no outcome leaves the secret in the page.
  inputs.forEach(input => { input.value = ''; });
  setVisible(false);
  // Disabled so nothing typed while in flight stays in the fields afterward.
  setDisabled(true);
  button.textContent = 'Sending…';
  show('Sending…', false);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  let response = null;
  try {
    response = await fetch(location.pathname + '/submit', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({secret}), signal: controller.signal
    });
  } catch (error) {
    // Network failure or timeout: the broker may still have accepted it.
  } finally {
    clearTimeout(timer);
  }
  sending = false;
  if (response && response.ok) {
    clearInterval(ticker);
    form.remove();
    document.querySelector('h1').textContent = 'Secret sent';
    document.getElementById('intro').textContent = 'Keyrelay accepted the secret for this request. Check your terminal for the command result.';
    document.title = 'Secret sent · Keyrelay';
    show('Sent. The command in your terminal can continue. You can close this tab.', false);
    message.focus();
    return;
  }
  const status = response ? response.status : 0;
  if (status === 404 || remaining() === 0) return expire();
  setDisabled(false);
  button.textContent = 'Send once';
  show(
    status === 0 ? 'Could not confirm delivery. It may have arrived: check your terminal before sending again, or reload this page to see whether the request is still waiting.'
    : status === 400 ? 'Not accepted. This request may already have a secret, or a value was empty or too long. Reload this page to check whether it is still waiting.'
    : status === 403 ? 'Access denied. Open the link on the computer running the command, or with the Tailscale account the broker allows.'
    : 'Not sent (error ' + status + '). Reload this page to check whether the request is still waiting.',
    true);
  inputs[0].focus();
});
tick();
ticker = setInterval(tick, 1000);
</script>"""


def page(item, request_id):
    active = item["status"] == "waiting"
    status = "Ready for a secret" if active else "This request is no longer available"
    if active:
        intro = "Review the command before supplying the secret. The request expires after five minutes."
    else:
        intro = "A secret was already sent for this request. Check your terminal; if you need to try again, ask your agent for a new link."
    body = ""
    if active:
        # A single-key request is one field whose raw value is sent; labeled fields send a JSON object.
        fields = item["fields"] or [{"name": "secret", "label": "Token or key"}]
        inputs = "".join(
            '\n  <label for="field-%d">%s</label><input id="field-%d" data-name="%s" type="password" autocomplete="off" spellcheck="false" required%s aria-describedby="hint%s">%s'
            % (i, html.escape(field["label"]), i, html.escape(field["name"], quote=True), " autofocus" if i == 0 else "",
               " help-%d" % i if field.get("help") else "",
               '<p id="help-%d" class="hint instructions">%s</p>' % (i, html.escape(field["help"])) if field.get("help") else "")
            for i, field in enumerate(fields))
        if item["note"]:
            body = '<p class="instructions">' + html.escape(item["note"]) + "</p>"
        left = max(0, int(item.get("expires", time.monotonic() + TTL) - time.monotonic()))
        body += FORM % ("1" if item["fields"] else "", left, inputs) + SCRIPT
    return (HEAD % html.escape(status) + "<h1>" + html.escape(status) + '</h1><p id="intro">' + intro + "</p>"
            + "<dl><dt>Environment variable / input</dt><dd>" + html.escape(item["target"]) + "</dd>"
            + "<dt>Command</dt><dd>" + html.escape(item["command"]) + "</dd>"
            + "<dt>Request</dt><dd>" + html.escape(request_id) + "</dd></dl>" + body + "</main></html>")


def home_page():
    return (HEAD % "Ready" + "<h1>Keyrelay is ready</h1><p>Ask your coding agent to use Keyrelay when a command needs"
            " a token or key. It will give you a one-time link to enter the credential here.</p></main></html>")


def valid_field(field):
    return (isinstance(field, dict) and {"name", "label"} <= set(field) <= {"name", "label", "help"}
            and isinstance(field["name"], str) and field["name"].isascii() and field["name"].isidentifier()
            and len(field["name"]) <= 100 and isinstance(field["label"], str) and 0 < len(field["label"]) <= 100
            and isinstance(field.get("help", ""), str) and len(field.get("help", "")) <= 1000)


def tailnet_login(ip):
    """Tailscale login that owns a Tailnet address, from the local tailscaled; None on any doubt.

    Only IPv4 Tailnet addresses (100.64.0.0/10) are accepted, so the reverse proxy must listen on the Tailnet IPv4 address.
    """
    try:
        if ipaddress.ip_address(ip) not in ipaddress.ip_network("100.64.0.0/10"):
            return None
        result = subprocess.run(["tailscale", "whois", "--json", ip], capture_output=True, text=True, timeout=3)
        if result.returncode:
            return None
        login = json.loads(result.stdout).get("UserProfile", {}).get("LoginName")
        return login if isinstance(login, str) else None
    except (ValueError, AttributeError, OSError, subprocess.TimeoutExpired):
        return None


def handler_factory(allowed_email=None, host=None, auth="serve"):
    """Local mode when allowed_email is None; otherwise only that login at that exact host.

    auth="serve": identity from the Tailscale-User-Login header, which only Tailscale Serve may set.
    auth="whois": identity from `tailscale whois` of X-Real-IP, set by a reverse proxy on this host;
    identity headers from the client are never read.
    """
    if allowed_email is not None and (auth not in ("serve", "whois") or not host):
        raise ValueError("serve and whois modes need an auth mode and a host")

    class Handler(BaseHTTPRequestHandler):
        timeout = REQUEST_TIMEOUT

        def log_message(self, format, *args):
            # Never log request URLs or headers; they may contain sensitive metadata.
            pass

        def handle(self):
            try:
                super().handle()
            except ConnectionError:
                # A cancelled runner drops its poll mid-reply; socketserver would print a traceback to stderr.
                pass

        def login(self):
            if auth == "whois":
                # The broker listens on localhost, so X-Real-IP comes from the local proxy, which overwrites it.
                return tailnet_login(self.headers.get("X-Real-IP", ""))
            # Trustworthy only behind Tailscale Serve, which sets this header and replaces client-supplied copies.
            return self.headers.get("Tailscale-User-Login")

        def authorized(self):
            if allowed_email is None:
                # Exact authority prevents DNS rebinding; do not trust proxy headers.
                expected = "127.0.0.1:%d" % self.server.server_port
                return self.client_address[0] == "127.0.0.1" and self.headers.get("Host") == expected
            # Host first, so a wrong Host never costs a whois call.
            return ((self.headers.get("Host") or "").lower() == host.lower()
                    and (self.login() or "").lower() == allowed_email.lower())

        def read_json(self):
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY or self.headers.get("Content-Type", "").split(";", 1)[0] != "application/json":
                    raise ValueError()
                return json.loads(self.rfile.read(size))
            except ValueError:
                return None
            except OSError:
                # Timed out or dropped mid-body.
                self.close_connection = True
                return None

        def route(self):
            if not self.authorized():
                return reply(self, 403, {"error": "Local access denied" if allowed_email is None else "Tailscale user is not allowed"})
            origin, host_header = self.headers.get("Origin"), self.headers.get("Host")
            if self.command == "POST" and origin:
                try:
                    same = host_header is not None and urllib.parse.urlsplit(origin).netloc.lower() == host_header.lower()
                except ValueError:
                    same = False
                if not same:
                    return reply(self, 403, {"error": "Invalid origin"})
            path = urllib.parse.urlsplit(self.path).path
            if self.command == "GET" and path == "/":
                return reply(self, 200, home_page(), "text/html; charset=utf-8")
            if self.command == "GET" and path == "/health":
                return reply(self, 200, {"ok": True})
            parts = path.strip("/").split("/")
            # Read the body and send the reply outside the lock, so a slow client cannot stall other requests.
            body = self.read_json() if self.command == "POST" else None
            result = (404, {"error": "Not found"})
            with lock:
                now = time.monotonic()
                for request_id in [key for key, item in pending.items() if item["expires"] < now]:
                    del pending[request_id]
                if self.command == "POST" and path == "/api/requests":
                    result = self.create(body)
                elif len(parts) in (2, 3) and parts[0] == "r":
                    result = self.browser(parts, body)
                elif len(parts) == 3 and parts[:2] == ["api", "requests"]:
                    result = self.claim(parts[2])
            return reply(self, *result)

        def create(self, body):
            if (not isinstance(body, dict) or not isinstance(body.get("command"), str) or not isinstance(body.get("target"), str)
                    or not 0 < len(body["command"]) <= 2000 or not 0 < len(body["target"]) <= 100):
                return 400, {"error": "Invalid request"}
            fields, note = body.get("fields", []), body.get("note", "")
            if not isinstance(note, str) or len(note) > 2000:
                return 400, {"error": "Invalid note (maximum 2000 characters)"}
            if (not isinstance(fields, list) or len(fields) > 16 or not all(valid_field(f) for f in fields)
                    or len({f["name"] for f in fields}) != len(fields)):
                return 400, {"error": "Invalid fields"}
            if len(pending) >= MAX_PENDING:
                return 429, {"error": "Too many pending requests"}
            request_id, token = secrets.token_urlsafe(18), secrets.token_urlsafe(32)
            pending[request_id] = {"token": token, "secret": None, "status": "waiting", "expires": time.monotonic() + TTL,
                                   "command": body["command"], "target": body["target"], "fields": fields, "note": note}
            return 201, {"id": request_id, "token": token, "expires_in": TTL, "field_count": len(fields), "supports_notes": True}

        def browser(self, parts, body):
            item = pending.get(parts[1])
            if not item:
                return 404, {"error": "Request expired or missing"}
            if self.command == "GET" and len(parts) == 2:
                return 200, page(item, parts[1]), "text/html; charset=utf-8"
            if self.command != "POST" or parts[2:] != ["submit"]:
                return 404, {"error": "Not found"}
            if item["status"] != "waiting" or not isinstance(body, dict) or not isinstance(body.get("secret"), str) or not 0 < len(body["secret"]) <= MAX_SECRET:
                return 400, {"error": "Invalid or already used request"}
            if item["fields"]:
                try:
                    values = json.loads(body["secret"])
                    if (not isinstance(values, dict) or set(values) != {f["name"] for f in item["fields"]}
                            or any(not isinstance(v, str) or not v or "\x00" in v for v in values.values())):
                        raise ValueError()
                except (ValueError, TypeError):
                    return 400, {"error": "All credential fields are required"}
            item["secret"], item["status"] = body["secret"], "ready"
            return 200, {"ok": True}

        def claim(self, request_id):
            item = pending.get(request_id)
            # Compare bytes: compare_digest raises TypeError on non-ASCII str.
            supplied = self.headers.get("Authorization", "").encode("utf-8", "surrogateescape")
            if not item or not secrets.compare_digest(supplied, ("Bearer " + item["token"]).encode()):
                return 404, {"error": "Request expired or missing"}
            if self.command == "GET":
                return 200, {"status": item["status"]}
            if item["status"] != "ready":
                return 409, {"error": "Secret not ready"}
            del pending[request_id]
            return 200, {"secret": item["secret"]}

        do_GET = route
        do_POST = route

    return Handler


class Terminated(Exception):
    pass


def terminate(signum, frame):
    raise Terminated()


def parse_fields(args):
    fields = []
    for specification in args.field:
        name, separator, label = specification.partition("=")
        if not separator:
            raise RuntimeError("Fields use NAME=Label")
        fields.append({"name": name, "label": label})
    for specification in args.field_help:
        name, separator, help_text = specification.partition("=")
        matches = [field for field in fields if field["name"] == name]
        if not separator or len(matches) != 1 or "help" in matches[0] or not help_text or len(help_text) > 1000:
            raise RuntimeError("Field help uses NAME=Instructions for one existing field, once per field (maximum 1000 characters)")
        matches[0]["help"] = help_text
    if len(args.note) > 2000:
        raise RuntimeError("Note must be at most 2000 characters")
    return fields


def visible(text):
    """Escape backslashes and characters a page could collapse or hide (newlines, tabs, terminal and bidi controls)."""
    return "".join("\\\\" if c == "\\" else c if c.isprintable() else "\\x%02x" % ord(c) if ord(c) < 256
                   else "\\u%04x" % ord(c) if ord(c) < 0x10000 else "\\U%08x" % ord(c) for c in text)


def account():
    """Home directory and login name of the account running keyrelay, not of whoever set the environment."""
    try:
        import pwd
        entry = pwd.getpwuid(os.getuid())
        return entry.pw_dir, entry.pw_name
    except (ImportError, KeyError):
        return os.path.expanduser("~"), os.environ.get("USERNAME", "")


def writable(entry):
    """Whether the running account could put a program in this PATH entry (or create it)."""
    if not os.path.isabs(entry):
        return True
    while not os.path.exists(entry):
        parent = os.path.dirname(entry)
        if parent == entry:
            return False
        entry = parent
    if os.name == "nt":
        return os.access(entry, os.W_OK)
    info = os.stat(entry)
    if os.geteuid() == 0:
        # Root can write anywhere; flag what another account owns or can write.
        return info.st_uid != 0 or bool(info.st_mode & 0o022)
    return os.access(entry, os.W_OK) or info.st_uid == os.geteuid()


def base_env(name, pass_env=()):
    """Whether a variable is one the command (and keyrelay's own process) may see."""
    if name.startswith(LOADER_PREFIXES):
        return False
    return (name in BASE_ENV or name.startswith(BASE_PREFIXES) or name in ("PATH", "HOME", "USER", "LOGNAME")
            or name in pass_env or (os.name == "nt" and name.upper() in WINDOWS_ENV))


def python_venv(path):
    """The Python virtual environment an interpreter started as this path would use: pyvenv.cfg beside it or one up."""
    for directory in (os.path.dirname(path), os.path.dirname(os.path.dirname(path))):
        if os.path.isfile(os.path.join(directory, "pyvenv.cfg")):
            return directory
    return None


def identity(path):
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def venv_needs_link(executable):
    """Whether this interpreter finds its venv only from the path the kernel executed, not from argv[0].

    True for macOS framework builds (Homebrew, python.org, the Command Line Tools); Linux and other builds read argv[0].
    """
    return sys.platform == "darwin" and ".framework/" in executable


def prepare(command, pass_env=(), target=None):
    """Resolve what will run and build its whole environment, and describe both for the approval page.

    Symlinks are resolved here, once: the command runs from the resolved file and with resolved PATH entries, so
    retargeting a link while the page is open changes nothing. A Python virtual environment is the exception: the
    interpreter finds it from the path it was started by, so run() starts it by that path with its directories
    resolved, after checking that the link and venv directory still match what the page showed. venv is that path,
    the venv directory, and the directory's identity (both None when there is no venv).
    """
    for name in pass_env:
        # Loader names first: isolate() has already removed them from os.environ, which would read as "not set".
        if name.startswith(LOADER_PREFIXES) or (target and name == target):
            raise RuntimeError("--pass-env %s: not allowed" % name)
        if not name or "=" in name or name not in os.environ:
            raise RuntimeError("--pass-env %s: not set in this environment" % name)
    # Unset PATH means each program's own default, which for macOS sh and bash ends in "." (the working directory).
    search = os.environ.get("PATH", os.defpath)
    path = os.pathsep.join(os.path.realpath(entry) if os.path.isabs(entry) else entry for entry in search.split(os.pathsep))
    found = shutil.which(command[0], path=path)
    if not found:
        raise RuntimeError("Command not found: " + command[0])
    shown, cwd = os.path.abspath(found), os.getcwd()
    executable = os.path.realpath(found)
    # Directories resolved, last component kept: a venv's bin/python link must stay the path Python starts from.
    launch = os.path.join(os.path.realpath(os.path.dirname(shown)), os.path.basename(shown))
    directory = python_venv(launch)
    venv = (launch, directory, identity(directory)) if directory else (launch, None, None)
    if directory and venv[2] is None:
        raise RuntimeError("Cannot read the virtual environment " + directory)
    home, user = account()
    env = {name: value for name, value in os.environ.items() if base_env(name) and name not in ("PATH", "HOME", "USER", "LOGNAME")}
    env.update(PATH=path, HOME=home, USER=user, LOGNAME=user)
    env.update({name: os.environ[name] for name in pass_env})
    # Every word is shlex-quoted, so the first bare " # " always starts this context and nothing in it can hide the command.
    context = ["cwd " + shlex.quote(cwd)]
    if executable != shown:
        context.append("runs " + shlex.quote(executable))
    if directory:
        # Approving a venv interpreter approves the venv: pyvenv.cfg picks its standard library, and its packages run.
        context.append("venv " + shlex.quote(directory))
    context += [shlex.quote(name + "=" + env[name]) for name in ["HOME", *sorted(set(pass_env) - {"HOME"})]]
    head = shlex.join([shown, *command[1:]]) + "  # " + "; ".join(context)
    # Every PATH entry the account can write, since the command's helpers (npx's `env node`, git's ssh) are looked
    # up there too; entries searched before the command's own directory come first, as the likelier substitution.
    entries = path.split(os.pathsep)
    own = os.path.dirname(found) if os.sep not in command[0] else None
    cut = next((i for i, entry in enumerate(entries) if own and os.path.isabs(entry) and os.path.realpath(entry) == os.path.realpath(own)), 0)
    before = [entry for entry in entries[:cut] if writable(entry)]
    after = [entry for entry in entries[cut:] if writable(entry)]

    def listed(entries, shown):
        hidden = len(entries) - len(shown)
        return " ".join([shlex.quote(entry) for entry in shown] + (["(+%d more)" % hidden] if hidden else []))

    def flags(shown_before, shown_after):
        text = ""
        if before:
            text += "; PATH writable BEFORE " + shlex.quote(own) + ": " + listed(before, shown_before)
        if after:
            text += "; PATH writable " + listed(after, shown_after)
        return text
    # Drop later writable entries to fit, then earlier ones (npx adds a node_modules/.bin per parent directory, so a
    # deep working directory alone can fill the page), but always keep both warnings and their counts. If even that
    # does not fit, refuse.
    shown_before, shown_after = list(before), list(after)
    while shown_after and len(visible(head + flags(shown_before, shown_after))) > 2000:
        shown_after.pop()
    while shown_before and len(visible(head + flags(shown_before, shown_after))) > 2000:
        shown_before.pop()
    description = visible(head + flags(shown_before, shown_after))
    if len(description) > 2000:
        raise RuntimeError("Command, directory, passed environment, and PATH warnings exceed 2000 characters")
    return shown, executable, env, description, venv


def request_secret(base, args, description, fields):
    created = api(base + "/api/requests", "POST", {"command": description, "target": args.env or "standard input",
                                                   "fields": fields, "note": args.note})
    if (args.note or args.field_help) and not created.get("supports_notes"):
        raise RuntimeError("Broker does not support instructions; update the broker first")
    if fields and created.get("field_count") != len(fields):
        raise RuntimeError("Broker does not support labeled fields; update the broker first")
    request_id, token = created["id"], created["token"]
    print("Open " + base + "/r/" + request_id, flush=True)
    print("Waiting up to five minutes for the secret...", flush=True)
    deadline = time.monotonic() + created["expires_in"]
    while api(base + "/api/requests/" + request_id, token=token)["status"] != "ready":
        if time.monotonic() >= deadline:
            raise RuntimeError("Request expired")
        time.sleep(POLL_SECONDS)
    return api(base + "/api/requests/" + request_id, "POST", {}, token=token)["secret"]


def run(args):
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        raise RuntimeError("Provide a command after --")
    if args.env and not args.env.isidentifier():
        raise RuntimeError("Environment variable name must be an identifier")
    fields = parse_fields(args)
    server = None
    if args.url:
        base = args.url.rstrip("/")
        if not base.startswith("https://") and not (args.allow_http and base.startswith("http://127.0.0.1:")):
            raise RuntimeError("Broker URL must use HTTPS")
    shown, executable, env, description, venv = prepare(command, args.pass_env, args.env)
    if not args.url:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_factory())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d" % server.server_port
    try:
        secret = request_secret(base, args, description, fields)
    finally:
        if server:
            server.shutdown()
            server.server_close()
            with lock:
                pending.clear()
    if args.env:
        env[args.env] = secret
    # Raising inside subprocess.run makes it kill and reap the command instead of orphaning it.
    previous_sigterm = signal.signal(signal.SIGTERM, terminate)
    try:
        # POSIX encodes the environment with fsencode; use the same bytes for stdin and for redaction.
        # argv[0] is the path the page showed, directories resolved; the file executed is the one it resolved to. A shebang script reached
        # through a symlink therefore sees the resolved path as $0 (the kernel passes the script path to its
        # interpreter), so scripts that dispatch on their own name behave as if run by that name.
        # Python finds a venv from argv[0], or on macOS framework builds from the executed path, so argv[0] is always
        # the launch path and a venv is started by it. A link or venv directory replaced while the page was open, or
        # a pyvenv.cfg that appeared since (Python started by argv[0] would honour it unshown), stops the run.
        launch, directory, pinned = venv
        program = executable
        if python_venv(launch) != directory or (directory and (os.path.realpath(launch) != executable
                                                              or identity(directory) != pinned)):
            raise RuntimeError(launch + " changed after approval; not run")
        if directory and venv_needs_link(executable):
            program = launch
        result = subprocess.run([launch, *command[1:]], executable=program, input=None if args.env else os.fsencode(secret) + b"\n",
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)
    # Redact accidental plain-text echoes before output reaches the model context.
    values = [os.fsencode(value) for value in json.loads(secret).values()] if fields else []
    redactions = sorted({os.fsencode(secret)} | {value for value in values if len(value) >= MIN_REDACT}, key=len, reverse=True)
    for stream, data in ((sys.stdout, result.stdout), (sys.stderr, result.stderr)):
        for value in redactions:
            data = data.replace(value, b"[REDACTED]")
        stream.flush()
        stream.buffer.write(data)
        stream.flush()
    # Report a signal-terminated command the way a shell does (128 + signal number).
    return 128 - result.returncode if result.returncode < 0 else result.returncode


AUDIT_MAX_BYTES = 8 * 1024 * 1024
AUDIT_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".cache", "Library", ".Trash"}


def audit_targets(paths, errors):
    """Settings files to scan: the named files, or .claude/settings*.json under the named directories.

    The walk skips other hidden directories, AUDIT_SKIP, symlinked directories, and anything 8 levels down.
    Directories it cannot read are added to errors.
    """
    if not paths:
        home = os.path.expanduser("~")
        names = [os.path.join(os.getcwd(), ".claude", name) for name in ("settings.json", "settings.local.json")]
        names += [os.path.join(home, ".claude", name) for name in ("settings.json", "settings.local.json")]
        names.append(os.path.join(home, ".claude.json"))
        return [name for i, name in enumerate(names) if os.path.isfile(name) and name not in names[:i]]
    found = []
    for path in paths:
        if not os.path.isdir(path):
            found.append(path)  # a missing path is reported as unreadable
            continue
        base_depth = os.path.abspath(path).rstrip(os.sep).count(os.sep)
        walk_error = lambda exc: errors.append({"file": getattr(exc, "filename", None) or path,  # noqa: E731
                                                "error": "unreadable directory (%s)" % type(exc).__name__})
        for directory, subdirs, files in os.walk(path, onerror=walk_error):
            subdirs[:] = sorted(d for d in subdirs if d not in AUDIT_SKIP and (not d.startswith(".") or d == ".claude"))
            if os.path.abspath(directory).count(os.sep) - base_depth >= 8:
                subdirs[:] = []
            if os.path.basename(directory) == ".claude":
                found += [os.path.join(directory, name) for name in sorted(files)
                          if name.startswith("settings") and name.endswith(".json")]
    return found


def git_tracked(path):
    """True when git tracks this file (so it can reach a remote), False when not, None when unknown."""
    real = os.path.realpath(path)
    try:
        # core.fsmonitor in a scanned repo's .git/config would otherwise run a program of that repo's choosing.
        result = subprocess.run(["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", os.path.dirname(real),
                                 "ls-files", "--error-unmatch", "--", os.path.basename(real)], capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode == 0:
        return True
    return False if b"did not match" in result.stderr else None


def read_settings(path):
    """Parsed JSON of a regular settings file; raises ValueError with a short reason the output can show."""
    try:
        info = os.stat(path)
    except OSError as exc:
        raise ValueError("unreadable (%s)" % type(exc).__name__)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("not a regular file")
    if info.st_size > AUDIT_MAX_BYTES:
        raise ValueError("larger than 8 MB")
    try:
        with open(path, encoding="utf-8-sig") as handle:
            return json.load(handle)
    except (OSError, ValueError, RecursionError) as exc:
        # json errors quote a position, not the content; still keep only the class name.
        raise ValueError("unreadable or not JSON (%s)" % type(exc).__name__)


def audit(args):
    """Report literal credentials saved in Claude Code settings and permission rules. Values are always masked."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import keyrelay_scan
    show = keyrelay_scan.printable
    reports, errors = [], []
    for path in audit_targets(args.paths, errors):
        try:
            document = read_settings(path)
            if os.path.basename(path) == ".claude.json" and isinstance(document, dict):
                # The user-level state file: scan saved tool approvals and MCP server entries, not the rest of its state.
                projects = document.get("projects") if isinstance(document.get("projects"), dict) else {}
                document = {"mcpServers": document.get("mcpServers", {}),
                            "projects": {name: {"allowedTools": item.get("allowedTools", []), "mcpServers": item.get("mcpServers", {})}
                                         for name, item in projects.items() if isinstance(item, dict)}}
            found = keyrelay_scan.scan_settings(document)
        except ValueError as exc:
            errors.append({"file": path, "error": str(exc)})
            continue
        except RecursionError:
            errors.append({"file": path, "error": "nested too deeply to scan"})
            continue
        reports.append({"file": path, "tracked_by_git": git_tracked(path) if found else None, "findings": found})
    for item in reports + errors:
        item["file"] = show(item["file"])
    total = sum(item["count"] for report in reports for item in report["findings"])
    if args.json:
        print(json.dumps({"scanned": len(reports), "findings": total, "files": [r for r in reports if r["findings"]],
                          "errors": errors}, indent=2, ensure_ascii=True))
    else:
        for report in reports:
            if not report["findings"]:
                continue
            tracked = {True: "  TRACKED BY GIT", False: "", None: ""}[report["tracked_by_git"]]
            print(report["file"] + tracked)
            for item in report["findings"]:
                print("  %s  %s\n    %s" % (item["path"], item["rule"], item["preview"]))
        for error in errors:
            print("%s: %s" % (error["file"], error["error"]), file=sys.stderr)
        if total:
            files = sum(1 for r in reports if r["findings"])
            print("\n%d possible credential%s in %d file%s. Rotate each one, delete the rule or value, and supply it "
                  "with `keyrelay run --env NAME -- COMMAND` instead." % (total, "" if total == 1 else "s", files,
                                                                          "" if files == 1 else "s"))
        elif errors:
            print("No saved credentials found in %d readable settings file%s; %d path%s could not be checked."
                  % (len(reports), "" if len(reports) == 1 else "s", len(errors), "" if len(errors) == 1 else "s"))
        else:
            print("No saved credentials found in %d settings file%s." % (len(reports), "" if len(reports) == 1 else "s"))
    return 1 if total else 2 if errors else 0


def isolate(pass_env):
    """Reduce keyrelay's own process to the allowlisted environment before it requests a secret.

    Restarts as `python -I -S` (which ignores PYTHON* variables, the user site directory, and site-packages) when
    this interpreter was not started that way or saw loader variables. This cannot undo code that the starting
    interpreter already ran under the caller's control; the npm launcher starts Python isolated to begin with.
    """
    clean = {name: value for name, value in os.environ.items() if base_env(name, pass_env)}
    if os.name == "nt" or (sys.flags.isolated and sys.flags.no_site and not any(name.startswith(LOADER_PREFIXES) for name in os.environ)):
        os.environ.clear()
        os.environ.update(clean)
        return
    if not sys.executable:
        raise RuntimeError("Cannot find the Python interpreter to restart keyrelay isolated")
    sys.stdout.flush()
    sys.stderr.flush()
    os.execve(sys.executable, [sys.executable, "-I", "-S", os.path.abspath(__file__), *sys.argv[1:]], clean)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    serve = sub.add_parser("serve", help="Start a broker on localhost behind Tailscale Serve or a local reverse proxy")
    serve.add_argument("--email", required=True, help="Only this Tailscale user may use the broker")
    serve.add_argument("--auth", required=True, choices=("serve", "whois"),
                       help="Identity source: serve trusts the Tailscale-User-Login header from Tailscale Serve; "
                            "whois runs `tailscale whois` on X-Real-IP from a reverse proxy on this host")
    serve.add_argument("--host", required=True, help="Exact Host header to accept, such as broker.your-tailnet.ts.net")
    serve.add_argument("--port", type=int, default=8765)
    runner = sub.add_parser("run", help="Request a secret and run a command")
    runner.add_argument("--url", help="Optional private broker HTTPS URL; omit for a temporary local broker")
    mode = runner.add_mutually_exclusive_group(required=True)
    mode.add_argument("--env", help="Inject as this environment variable")
    mode.add_argument("--stdin", action="store_true", help="Pass secret to command on standard input")
    runner.add_argument("--field", action="append", default=[], metavar="NAME=Label", help="Add a labeled credential field; delivers a JSON object through --env or --stdin")
    runner.add_argument("--note", default="", metavar="Instructions", help="Instructions above the form (plain text, maximum 2000 characters; never include secrets)")
    runner.add_argument("--field-help", action="append", default=[], metavar="NAME=Instructions", help="Help below a named --field (plain text, maximum 1000 characters; never include secrets)")
    runner.add_argument("--pass-env", action="append", default=[], metavar="NAME",
                        help="Also pass this variable to the command; it is shown on the approval page. The command "
                             "otherwise gets only PATH, HOME, USER, LOGNAME, LANG, LC_*, TERM, and TZ")
    runner.add_argument("--allow-http", action="store_true", help=argparse.SUPPRESS)
    runner.add_argument("command", nargs=argparse.REMAINDER)
    auditor = sub.add_parser("audit", help="Find credentials saved in Claude Code settings and permission rules")
    auditor.add_argument("paths", nargs="*", metavar="PATH",
                         help="Settings files, or directories to search for .claude/settings*.json; default: this "
                              "project's .claude/, ~/.claude/, and saved approvals and MCP server env, headers, and "
                              "args in ~/.claude.json")
    auditor.add_argument("--json", action="store_true", help="Print a JSON report")
    args = parser.parse_args()
    try:
        if args.action == "run":
            isolate(args.pass_env)
        if args.action == "audit":
            return audit(args)
        if args.action == "serve":
            if args.port < 1 or args.port > 65535:
                raise RuntimeError("Invalid port")
            if not args.email.strip():
                raise RuntimeError("--email must not be empty")
            if not args.host.strip():
                raise RuntimeError("--host must not be empty")
            server = ThreadingHTTPServer(("127.0.0.1", args.port), handler_factory(args.email.strip(), args.host.strip(), args.auth))
            print("Listening on 127.0.0.1:%d for %s" % (args.port, args.host), flush=True)
            server.serve_forever()
            return 0
        return run(args)
    except KeyboardInterrupt:
        return 130
    except Terminated:
        return 128 + signal.SIGTERM
    except (RuntimeError, urllib.error.URLError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
