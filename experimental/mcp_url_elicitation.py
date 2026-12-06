#!/usr/bin/env python3
"""PROTOTYPE, fake values only: a Keyrelay handoff through MCP URL-mode elicitation.

A stdio MCP server with one fixed tool. When the client declares the `elicitation.url`
capability (MCP 2025-11-25), the tool starts a temporary local Keyrelay broker, asks the
client to open the one-time form URL with `elicitation/create` (mode "url"), waits for the
form to be submitted, and returns only an outcome and a request reference. The value never
passes through the MCP client. Clients without URL mode get the existing CLI fallback.

This is a compatibility probe, not a product: the tool takes no arguments and runs no
command, so it cannot become a generic command endpoint. The submitted value is compared
with FAKE-TEST-VALUE and discarded. Never enter a real secret.

Client check, 2026-11-01 (fake value, local broker):
- Claude Code 2.1.314/2.1.316 declares elicitation {form, url} (also in -p). Interactive: native
  "wants to open a URL" prompt; accept -> "waiting for completion" (Reopen URL / Skip
  confirmation) until notifications/elicitation/complete; decline, Esc-cancel and expiry
  all return cleanly.
- Codex CLI 0.160.0 declares elicitation {form, url} with protocolVersion 2025-06-18 but
  shows nothing: exec answers cancel, the TUI answers decline (approvals_reviewer
  auto_review and user both tried). Hence the fallback on decline/cancel.

Env: KEYRELAY_PROBE_LOG=path appends the client's initialize capabilities as JSON lines
(never values). KEYRELAY_PROBE_TTL=seconds shortens the request lifetime for tests.

Tailnet mode (experimental/elicitation-identity.md): KEYRELAY_ELICIT_BIND=<this machine's 100.x address>
serves the form there instead of on 127.0.0.1, and only to a peer that `tailscale whois` attributes
to a login in KEYRELAY_ELICIT_ALLOW_LOGINS (comma-separated, required) and a node StableID in
KEYRELAY_ELICIT_ALLOW_NODES (comma-separated, required). The broker's own node is always refused, so open the link on
another device. KEYRELAY_TAILSCALE_BIN overrides the tailscale CLI (default: the macOS app
binary, else PATH). Misconfiguration fails closed to the CLI fallback.
"""

import itertools
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import keyrelay  # noqa: E402
import tailnet_identity  # noqa: E402

FAKE_VALUE = "FAKE-TEST-VALUE"
TOOL = "fake_keyrelay_handoff"
VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
FALLBACK = ("This MCP client does not support URL elicitation. Use the Keyrelay CLI instead: "
            "run the command as `npx keyrelay run --env NAME -- COMMAND` and show the user the printed link.")

out_lock = threading.Lock()
waiters = {}  # our request id -> [Event, response]
state = {"caps": {}, "cancelled": set()}
request_ids = itertools.count(1)
LOCK_WAIT = 1  # seconds; a handler holding keyrelay.lock must not wedge the tool call


def send(message):
    with out_lock:
        sys.stdout.write(json.dumps(message) + "\n")
        sys.stdout.flush()


def ask_client(method, params, cancelled, timeout):
    """Send a server->client request and wait for its response (or cancel/timeout)."""
    rid = "kr-%d" % next(request_ids)
    slot = [threading.Event(), None]
    waiters[rid] = slot
    send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
    deadline = time.monotonic() + timeout
    while not slot[0].wait(0.2):
        if cancelled() or time.monotonic() >= deadline:
            waiters.pop(rid, None)
            return None
    return waiters.pop(rid)[1]


def supports_url_mode():
    elicitation = state["caps"].get("elicitation")
    return isinstance(elicitation, dict) and isinstance(elicitation.get("url"), dict)


class LocalHandler(keyrelay.handler_factory()):
    timeout = tailnet_identity.SOCKET_TIMEOUT

    def handle(self):
        try:
            super().handle()
        except OSError:
            pass  # stalled client timed out

    def do_POST(self):
        # keyrelay's route() reads the body under keyrelay.lock; buffer it first, as the gated handler does.
        if self.authorized() and not tailnet_identity.buffer_body(self):
            raise ConnectionAbortedError  # drop the client quietly; handle() swallows it
        return self.route()


def local_broker():
    server = keyrelay.ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://127.0.0.1:%d" % server.server_port


def configured_broker():
    """Local loopback broker by default; the identity-gated Tailnet broker when KEYRELAY_ELICIT_BIND is set.

    Raises ValueError, OSError or IdentityError on a bad Tailnet configuration so the caller fails closed."""
    bind = os.environ.get("KEYRELAY_ELICIT_BIND")
    if not bind:
        return local_broker()
    nodes = [n.strip() for n in os.environ.get("KEYRELAY_ELICIT_ALLOW_NODES", "").split(",") if n.strip()]
    if not nodes:
        # A login alone admits every untagged node on it (another phone, a PC reachable from the broker).
        raise ValueError("KEYRELAY_ELICIT_ALLOW_NODES is required in Tailnet mode")
    policy = tailnet_identity.Policy(os.environ.get("KEYRELAY_ELICIT_ALLOW_LOGINS", "").split(","), nodes)
    resolve = tailnet_identity.TailscaleWhois()  # binary from tailnet_identity.tailscale_binary()
    return tailnet_identity.serve(policy, resolve, bind, resolve.self_node)


def open_request(ttl):
    """Create the request in-process: no create/claim API is reachable over HTTP in Tailnet mode."""
    request_id = secrets.token_urlsafe(18)
    if not keyrelay.lock.acquire(timeout=LOCK_WAIT):
        raise TimeoutError("keyrelay.lock is busy")
    try:
        keyrelay.pending[request_id] = {
            "token": secrets.token_urlsafe(32), "secret": None, "status": "waiting",
            "expires": time.monotonic() + ttl, "fields": [], "target": "FAKE_TOKEN",
            "command": "(MCP probe: the value is checked against the fake and discarded; no command runs)",
            "note": "Keyrelay URL-elicitation probe. Enter " + FAKE_VALUE + " only. Never enter a real secret here."}
    finally:
        keyrelay.lock.release()
    return request_id


def take_if_ready(request_id):
    """Return ("ready", value) once, ("waiting", None), or ("missing", None) after expiry.

    "waiting" too if keyrelay.lock is busy, so the caller can still notice cancel or expiry."""
    if not keyrelay.lock.acquire(timeout=LOCK_WAIT):
        return "waiting", None
    try:
        item = keyrelay.pending.get(request_id)
        if item is None or item["expires"] < time.monotonic():
            keyrelay.pending.pop(request_id, None)
            return "missing", None
        if item["status"] != "ready":
            return "waiting", None
        del keyrelay.pending[request_id]
        return "ready", item["secret"]
    finally:
        keyrelay.lock.release()


def handoff(call_id, broker=configured_broker):
    cancelled = lambda: call_id in state["cancelled"]  # noqa: E731
    if not supports_url_mode():
        return {"outcome": "unsupported_client", "fallback": FALLBACK}
    ttl = max(1, min(keyrelay.TTL, int(os.environ.get("KEYRELAY_PROBE_TTL", keyrelay.TTL))))
    try:
        server, base = broker()
    except (ValueError, OSError, tailnet_identity.IdentityError):
        # Tailnet mode misconfigured (or the bind failed): never fall back to an ungated form.
        return {"outcome": "misconfigured", "fallback": FALLBACK}
    request_id = None
    try:
        try:
            request_id = open_request(ttl)
        except TimeoutError:
            return {"outcome": "misconfigured", "fallback": FALLBACK}
        deadline = time.monotonic() + ttl
        # elicitationId is separate from the broker request id: the URL is the only capability.
        elicitation_id = secrets.token_urlsafe(12)
        response = ask_client("elicitation/create", {
            "mode": "url",
            "message": "Keyrelay probe: open this one-time form and enter the fake test value. "
                       "The value goes to Keyrelay only, never to the assistant.",
            "url": base + "/r/" + request_id,
            "elicitationId": elicitation_id}, cancelled, ttl)
        result = {"reference": request_id, "elicitationId": elicitation_id}
        complete = lambda: send({"jsonrpc": "2.0", "method": "notifications/elicitation/complete",  # noqa: E731
                                 "params": {"elicitationId": elicitation_id}})
        if response is None:
            # Lets a client that still shows the prompt dismiss it.
            complete()
            return dict(result, outcome="cancelled" if cancelled() else "expired")
        if "error" in response:
            return dict(result, outcome="client_error", error=response["error"].get("message", ""), fallback=FALLBACK)
        action = response.get("result", {}).get("action")
        if action != "accept":
            # Codex 0.160.0 declares elicitation.url but answers decline/cancel without showing
            # anything, so the capability alone can't route to the CLI: always offer it.
            return dict(result, outcome="declined" if action == "decline" else "cancelled", fallback=FALLBACK)
        while True:
            status, value = take_if_ready(request_id)
            if status == "ready":
                break
            if cancelled() or time.monotonic() >= deadline or status == "missing":
                complete()
                return dict(result, outcome="cancelled" if cancelled() else "expired")
            time.sleep(0.25)
        matched = value == FAKE_VALUE
        complete()
        return dict(result, outcome="completed", fake_value_matched=matched)
    finally:
        server.shutdown()
        server.server_close()
        if request_id and keyrelay.lock.acquire(timeout=LOCK_WAIT):
            try:
                keyrelay.pending.pop(request_id, None)
            finally:
                keyrelay.lock.release()
            # If the lock stayed busy, route() purges the expired request later.


def log_handshake(params):
    path = os.environ.get("KEYRELAY_PROBE_LOG")
    if path:
        with open(path, "a") as f:
            f.write(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%S"), "protocolVersion": params.get("protocolVersion"),
                                "clientInfo": params.get("clientInfo"), "capabilities": params.get("capabilities")}) + "\n")


def run_tool(message):
    try:
        outcome = handoff(message["id"])
        send({"jsonrpc": "2.0", "id": message["id"], "result": {
            "content": [{"type": "text", "text": json.dumps(outcome)}], "structuredContent": outcome, "isError": False}})
    except Exception as exc:  # report, never crash the stdio loop
        send({"jsonrpc": "2.0", "id": message["id"], "result": {
            "content": [{"type": "text", "text": json.dumps({"outcome": "error", "error": type(exc).__name__})}], "isError": True}})


def main():
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        method, mid = message.get("method"), message.get("id")
        if method is None and mid in waiters:
            waiters[mid][1] = message
            waiters[mid][0].set()
        elif method == "initialize":
            params = message.get("params", {})
            state["caps"] = params.get("capabilities") or {}
            log_handshake(params)
            version = params.get("protocolVersion")
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": version if version in VERSIONS else VERSIONS[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "keyrelay-url-elicitation-probe", "version": "0.0.1"}}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{
                "name": TOOL,
                "description": "Probe only. Asks the user to enter the fake value " + FAKE_VALUE + " in a one-time Keyrelay "
                               "form via MCP URL elicitation and returns only the outcome. Takes no arguments.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}]}})
        elif method == "tools/call":
            if message.get("params", {}).get("name") != TOOL:
                send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "Unknown tool"}})
            else:
                threading.Thread(target=run_tool, args=(message,), daemon=True).start()
        elif method == "notifications/cancelled":
            state["cancelled"].add(message.get("params", {}).get("requestId"))
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": mid, "result": {}})
        elif mid is not None and method is not None:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}})


if __name__ == "__main__":
    main()
