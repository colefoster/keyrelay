"""Tailnet identity binding for the URL-elicitation form. See experimental/elicitation-identity.md.

The form server binds to this machine's Tailscale address. Every request is attributed to a
Tailscale identity by looking up the TCP peer with `tailscale whois`, never from headers the
client sends. Anything that can't be attributed, or isn't on the allowlist, gets 403.
"""

import io
import ipaddress
import json
import os
import shutil
import subprocess
import threading
import time
import urllib.parse
from collections import namedtuple

import keyrelay

TAILNET_V4 = ipaddress.ip_network("100.64.0.0/10")

# login: lowercased Tailscale login; node: the node's StableID; tagged: a tagged device has no user.
Identity = namedtuple("Identity", "login node tagged")


class IdentityError(Exception):
    """The peer could not be attributed to a Tailscale identity. Callers must deny."""


MACOS_APP_CLI = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"


def tailscale_binary(env=os.environ, exists=os.path.exists, which=shutil.which):
    """The tailscale CLI: $KEYRELAY_TAILSCALE_BIN, else the macOS app binary, else PATH.

    On macOS the /usr/local/bin/tailscale symlink crashes with a bundleIdentifier error
    (verified on Tailscale 1.104.4); the app binary invoked by its real path works.
    """
    return env.get("KEYRELAY_TAILSCALE_BIN") or (MACOS_APP_CLI if exists(MACOS_APP_CLI) else which("tailscale") or "tailscale")


class TailscaleWhois:
    """Resolve a TCP peer with `tailscale whois --json IP:PORT` (LocalAPI /localapi/v0/whois)."""

    def __init__(self, binary=None, timeout=3, run=subprocess.run):
        self.binary, self.timeout, self.run = binary or tailscale_binary(), timeout, run

    def _json(self, *args):
        try:
            proc = self.run([self.binary, *args], capture_output=True, text=True, timeout=self.timeout,
                            stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as exc:
            raise IdentityError(type(exc).__name__) from None
        if proc.returncode != 0:
            raise IdentityError("tailscale %s exited %d" % (args[0], proc.returncode))
        try:
            return json.loads(proc.stdout)
        except ValueError:
            raise IdentityError("unparseable tailscale %s output" % args[0]) from None

    def self_node(self, ip):
        """This node's StableID if `ip` is one of its Tailscale addresses (`tailscale status --json`)."""
        try:
            own = self._json("status", "--json").get("Self") or {}
            ips, stable_id = own.get("TailscaleIPs") or [], own.get("ID")
        except AttributeError:
            raise IdentityError("unparseable tailscale status output") from None
        if ip not in ips or not (isinstance(stable_id, str) and stable_id):
            raise IdentityError("bind address is not this node's Tailscale address")
        return stable_id

    def __call__(self, ip, port):
        try:
            address = "%s:%d" % (ipaddress.ip_address(ip), int(port))
        except ValueError:
            raise IdentityError("not an IP peer") from None
        data = self._json("whois", "--json", address)
        try:
            node, user = data.get("Node") or {}, data.get("UserProfile") or {}
            login, stable_id, tags = user.get("LoginName"), node.get("StableID"), node.get("Tags") or []
        except AttributeError:
            raise IdentityError("unparseable whois output") from None
        if not (isinstance(login, str) and login and isinstance(stable_id, str) and stable_id and isinstance(tags, list)):
            raise IdentityError("whois output lacks a user or node")
        return Identity(login.lower(), stable_id, bool(tags))


class Policy:
    """Allowlisted logins (required) and, optionally, allowlisted node StableIDs."""

    def __init__(self, logins, nodes=()):
        self.logins = {login.strip().lower() for login in logins if login.strip()}
        self.nodes = {node.strip() for node in nodes if node.strip()}
        if not self.logins:
            raise ValueError("an allowlisted Tailscale login is required")

    def allows(self, identity):
        return (not identity.tagged and identity.login in self.logins
                and (not self.nodes or identity.node in self.nodes))


def tailnet_address(value):
    """Only a Tailscale IPv4 address may be bound, never 0.0.0.0 or a LAN address."""
    address = ipaddress.ip_address(value)
    if address.version != 4 or address not in TAILNET_V4:
        raise ValueError("bind address must be a Tailscale 100.64.0.0/10 address")
    return str(address)


# A stalled client may hold a handler this long; route() reads the body under keyrelay.lock.
SOCKET_TIMEOUT = 10
BODY_DEADLINE = 10  # total seconds to receive a body; the socket timeout alone resets on every byte
PIN_FETCH_SITES = (None, "none", "same-origin")


def buffer_body(handler):
    """Read the request body now, outside keyrelay.lock, within BODY_DEADLINE in total.

    Returns False for a bad length, a short read, or a client too slow (a one-byte drip
    defeats the per-recv socket timeout). On success handler.rfile replays the body."""
    try:
        size = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        return False
    if not 0 < size <= keyrelay.MAX_BODY:
        return False
    deadline = time.monotonic() + BODY_DEADLINE
    chunks, got = [], 0
    try:
        while got < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            handler.connection.settimeout(min(remaining, handler.timeout or SOCKET_TIMEOUT))
            chunk = handler.rfile.read1(size - got)
            if not chunk:
                return False
            chunks.append(chunk)
            got += len(chunk)
    except OSError:
        return False
    handler.rfile = io.BytesIO(b"".join(chunks))
    return True


def gated_handler(policy, resolve, authority, denied_nodes=()):
    """keyrelay's form handler, reachable only at `authority` by an allowlisted Tailscale identity.

    Only the form (GET /r/ID) and its submission (POST /r/ID/submit) are served: requests are
    created and claimed in-process, so no HTTP API is exposed on the Tailnet. The first allowed
    node to load or submit a form is pinned to it; later requests must come from that same node.
    Nodes in `denied_nodes` (the broker's own node, see serve()) are refused even if allowlisted.
    """
    base = keyrelay.handler_factory()
    denied_nodes = frozenset(denied_nodes)

    class Gated(base):
        timeout = SOCKET_TIMEOUT

        def handle(self):
            try:
                super().handle()
            except OSError:
                pass  # socket timeout from a stalled client: drop the connection quietly

        def authorized(self):
            # Exact authority defeats DNS rebinding, as in local mode.
            if self.headers.get("Host") != authority:
                return False
            parts = urllib.parse.urlsplit(self.path).path.strip("/").split("/")
            form = len(parts) == 2 and parts[0] == "r" and self.command == "GET"
            submit = len(parts) == 3 and parts[0] == "r" and parts[2] == "submit" and self.command == "POST"
            if not (form or submit):
                return False
            try:
                identity = resolve(self.client_address[0], self.client_address[1])
            except Exception:  # IdentityError, or a resolver bug: fail closed either way
                return False
            if not isinstance(identity, Identity) or not policy.allows(identity) or identity.node in denied_nodes:
                return False
            if submit and not buffer_body(self):
                raise ConnectionAbortedError  # drop the client quietly; handle() swallows it
            with keyrelay.lock:
                item = keyrelay.pending.get(parts[1])
                if item is None:
                    return True  # route() answers 404 without revealing anything
                if "node" not in item:
                    # Only a top-level visit or the form's own fetch may claim the pin, not a cross-site subrequest.
                    if self.headers.get("Sec-Fetch-Site") not in PIN_FETCH_SITES:
                        return False
                    item["node"] = identity.node
                return item["node"] == identity.node

    return Gated


def serve(policy, resolve, bind, self_node):
    """Start the gated form server on `bind`. Returns (server, base URL).

    `self_node(bind)` must return this node's StableID, which proves `bind` is this node's own
    Tailscale address. whois of the bind address must name that same node; it is then denied, so
    an agent on the broker machine can't load or submit the form through the 100.x address.
    Raises ValueError, OSError (bind failed) or IdentityError; callers treat all as misconfigured.
    """
    bind = tailnet_address(bind)
    server = keyrelay.ThreadingHTTPServer((bind, 0), None)
    try:
        local = self_node(bind)
        if resolve(bind, server.server_port).node != local:
            raise IdentityError("whois of the bind address is not this node")
    except BaseException:
        server.server_close()
        raise
    authority = "%s:%d" % (bind, server.server_port)
    server.RequestHandlerClass = gated_handler(policy, resolve, authority, {local})
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://" + authority
