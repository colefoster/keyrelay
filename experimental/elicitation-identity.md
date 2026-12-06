# Identity binding for the URL-elicitation form

Status: prototype (`experimental/mcp_url_elicitation.py`, `experimental/tailnet_identity.py`). Fake values only.

## Problem

With MCP URL-mode elicitation, the server hands the client a URL and the user opens it to enter a
value. The URL passes through the MCP client, the agent's context, client logs, and possibly a
phone's share sheet or browser history. In local mode the form is on `127.0.0.1`, so only this
machine can use it. To enter a value from another device, the form has to be reachable on the
Tailnet. Then the URL alone must not let anyone else submit a value.

## Threat model

Protect against:

- **Leaked URL.** Someone other than the owner gets the link, for example from a log, a transcript, a
  shared screen, or a compromised agent, and tries to read the form or inject a value.
- **Other Tailnet members and tagged devices.** Shared users, other users on the Tailnet, and
  servers on the same tailnet can reach the address.
- **An agent on the broker machine.** A compromised local agent sees the link and can reach the
  Mac's own 100.x address.
- **Header spoofing.** A client sends `Tailscale-User-Login` (or `Tailscale_User_Login`) itself.
- **DNS rebinding.** A web page in the owner's browser makes requests to the form's address.
- **Replay and late use.** The link is reused after a value was submitted or claimed, or after it
  expired.
- **The agent learning the value.** The tool result and every MCP message carry only an outcome
  and a reference.

## Binding

1. **Peer identity from Tailscale, not from the request.** In Tailnet mode
   (`KEYRELAY_ELICIT_BIND=100.x.y.z`), the form server binds only to this machine's Tailscale
   IPv4 address. `0.0.0.0`, LAN addresses, and anything outside `100.64.0.0/10` are refused; an
   in-range address must also bind, appear in `tailscale status --json` `Self.TailscaleIPs`, and
   whois to `Self.ID`. For every request it
   runs `tailscale whois --json PEER_IP:PEER_PORT` on the TCP peer. That command wraps LocalAPI
   `/localapi/v0/whois`, which returns `Node` and `UserProfile`. Request headers are never used for
   identity.
2. **Allowlist.** The peer is allowed only when `UserProfile.LoginName` is in
   `KEYRELAY_ELICIT_ALLOW_LOGINS`, the node has no tags, and `Node.StableID` is in
   `KEYRELAY_ELICIT_ALLOW_NODES`, which is required and non-empty. A login alone would admit any
   untagged node on the owner's login, such as another household phone signed in as the owner, or a PC the
   broker machine can reach over ssh. List only the specific device StableIDs that should open
   the form (for example the phone). Get them from `tailscale status --json` (`Self.ID` and
   `Peer[*].ID`). Tagged devices are rejected because a tagged device has no
   user identity.
3. **The broker's own node is denied.** whois of a connection from the Mac to its own 100.x
   address names the Mac's untagged node and the owner's login, so the allowlist alone would let a
   local agent load and submit the form. `serve()` looks up the bind address once and refuses that
   StableID, even if it is in `KEYRELAY_ELICIT_ALLOW_NODES`. Verified live on 2026-11-07: GET and
   POST from this Mac to its own address return 403 with the owner's login allowlisted.
4. **Fail closed.** A whois error, timeout, missing CLI, unparseable output, a missing user or node,
   or a resolver exception returns 403. Tailnet mode with no allowlisted login, no allowlisted node, a bind address
   outside the Tailnet range, a bind that fails, or a bind address that isn't this node's returns
   `misconfigured` and the CLI fallback. It never falls back to an ungated form.
5. **Node pinning.** The first allowed node to load or submit a form owns that request. Requests
   from any other node, even with the same login, return 403. Only a request with no
   `Sec-Fetch-Site` header, or with `none` or `same-origin`, may claim the pin, so a cross-site
   subrequest from a page open on another of the owner's devices can't.
6. **Small surface.** Requests are created and claimed in-process. Over HTTP the gated server
   serves only `GET /r/ID` and `POST /r/ID/submit`. `/`, `/health`, and `/api/*` return 403.
   `Host` must equal the exact `IP:port` authority, which is checked before whois runs.
7. **One-time, short-lived link.** The request ID is 144 random bits. A request takes one
   submission, is deleted when claimed, and expires after at most five minutes. Each MCP stdio
   session is its own process. Each tool call starts a broker on a new ephemeral port, stops it
   when the call ends, and removes its own request. A link can't outlive the tool call that
   created it. Concurrent tool calls in one session share the request table, so while two calls
   are open either server accepts either request ID; identity and pinning still apply.
8. **Stalls can't wedge the call.** Handlers time out idle sockets after 10 seconds. Both the local and gated
   handlers read a POST body before taking the broker lock and give it 10 seconds in total, so a
   one-byte drip can't hold the lock. The tool waits at most one second for the lock when it opens
   a request or polls (a busy lock on open returns `misconfigured` with the CLI fallback). Cancel and expiry still return a result and stop the server.
9. **Outcome only.** The tool returns `{outcome, reference, elicitationId}`, plus
   `fake_value_matched` in this probe. The submitter's identity and rejected attempts are not
   reported to the agent.

### Why whois instead of Tailscale Serve headers

Main's `keyrelay serve` trusts `Tailscale-User-Login` behind `tailscale serve`. That is correct as
long as the broker listens only on localhost, because Serve removes client-supplied identity
headers. Tailscale fixed a bypass on 2026-11-02 (tailscale/tailscale#22143): the underscore
spelling `Tailscale_User_Login` used to pass through, and CGI-style backends read it as the same
header. Python's `http.server` treats the two spellings as different headers, so Keyrelay's header
check is not affected.

Headers are still a weaker fit for this case:

- They need persistent `tailscale serve` configuration for a short-lived, per-call port.
- Serve sends no identity headers for Funnel traffic or tagged nodes.
- Any local process can connect to the localhost backend and set the headers itself.

Whois uses the WireGuard-authenticated peer address directly and needs no Serve configuration.

## What it does not protect against

- **The owner's own devices.** Any device that whois attributes to an allowlisted login can open the
  form first and claim the pin, if it is on the node allowlist.
  A stolen, unlocked phone is the owner.
- **Same-user processes on the broker machine reading memory.** The broker's node is refused over
  HTTP, but a same-user process can still read the MCP server's memory. This is the same limit as
  the rest of Keyrelay.
- **A compromised `tailscaled` or Tailscale control plane, or a hijacked identity-provider
  account.** Identity is only as strong as Tailscale's.
- **Plain HTTP inside the Tailnet.** Traffic is encrypted by WireGuard, but the browser sees
  `http://100.x...`, so there is no TLS origin and password managers may warn.
- **IPv6.** Only Tailscale IPv4 is supported.
- **An approved malicious command, or what the target tool stores.** See the README.
- **Denial of service.** A Tailnet peer can still connect, and each connection costs one whois call.

## Configuration

| Variable | Meaning |
| --- | --- |
| `KEYRELAY_ELICIT_BIND` | This machine's Tailscale IPv4 address. If unset, the form is local-only on `127.0.0.1`. |
| `KEYRELAY_ELICIT_ALLOW_LOGINS` | Comma-separated Tailscale logins. Required in Tailnet mode. |
| `KEYRELAY_ELICIT_ALLOW_NODES` | Comma-separated device `StableID`s allowed to open the form. Required in Tailnet mode; empty or missing is a misconfiguration (CLI fallback). The broker machine is always denied, so list another device such as the phone. |
| `KEYRELAY_TAILSCALE_BIN` | Optional path to the tailscale CLI. Default: `/Applications/Tailscale.app/Contents/MacOS/Tailscale` if present, else `tailscale` on `PATH`. The `/usr/local/bin/tailscale` shim crashes on macOS. |

Clients without URL elicitation, and clients that decline it, still get the `npx keyrelay run` CLI
fallback.

## Opening the link

Because the broker's own node is denied, the form must be opened on another device, such as
the owner's phone. Claude Code's URL prompt opens the link in the Mac's browser, which gets 403. Copy
the link to the other device instead (for example with Universal Clipboard), then leave Claude
Code waiting until the form is submitted. The first device to load the link owns it.

## Verification

- Field names (`Node.StableID`, `Node.Tags`, `UserProfile.LoginName`, and `status` `Self.ID`,
  `Self.TailscaleIPs`) were checked against live `tailscale whois --json` and `status --json` on
  this Mac (Tailscale 1.104.4, app binary). `Self.ID` equals whois `Node.StableID`.
- Not yet done: a real phone-to-Mac run. Tests use a fake resolver on loopback.
