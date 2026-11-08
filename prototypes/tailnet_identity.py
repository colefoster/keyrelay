"""Tailnet identity binding for the URL-elicitation form. See docs/elicitation-identity.md.

The form server binds to this machine's Tailscale address. Every request is attributed to a
Tailscale identity by looking up the TCP peer with `tailscale whois`, never from headers the
client sends. Anything that can't be attributed, or isn't on the allowlist, gets 403.
"""

import ipaddress
import json
import os
import shutil
import subprocess
import threading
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

    def __call__(self, ip, port):
        try:
            address = ipaddress.ip_address(ip)
            proc = self.run([self.binary, "whois", "--json", "%s:%d" % (address, int(port))],
                            capture_output=True, text=True, timeout=self.timeout)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            raise IdentityError(type(exc).__name__) from None
        if proc.returncode != 0:
            raise IdentityError("whois exited %d" % proc.returncode)
        try:
            data = json.loads(proc.stdout)
            node, user = data.get("Node") or {}, data.get("UserProfile") or {}
            login, stable_id, tags = user.get("LoginName"), node.get("StableID"), node.get("Tags") or []
        except (ValueError, AttributeError):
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


def gated_handler(policy, resolve, authority):
    """keyrelay's form handler, reachable only at `authority` by an allowlisted Tailscale identity.

    Only the form (GET /r/ID) and its submission (POST /r/ID/submit) are served: requests are
    created and claimed in-process, so no HTTP API is exposed on the Tailnet. The first allowed
    node that loads a form is pinned to it; the submission must come from that same node.
    """
    base = keyrelay.handler_factory()

    class Gated(base):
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
            except IdentityError:
                return False  # fail closed
            except Exception:  # a resolver bug must not open the form
                return False
            if not isinstance(identity, Identity) or not policy.allows(identity):
                return False
            with keyrelay.lock:
                item = keyrelay.pending.get(parts[1])
                if item is None:
                    return True  # route() answers 404 without revealing anything
                return item.setdefault("node", identity.node) == identity.node

    return Gated


def serve(policy, resolve, bind):
    """Start the gated form server on `bind` (a Tailscale address). Returns (server, base URL)."""
    server = keyrelay.ThreadingHTTPServer((tailnet_address(bind), 0), None)
    authority = "%s:%d" % (bind, server.server_port)
    server.RequestHandlerClass = gated_handler(policy, resolve, authority)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://" + authority
