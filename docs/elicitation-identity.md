# Identity binding for the URL-elicitation form

Status: prototype (`prototypes/mcp_url_elicitation.py`, `prototypes/tailnet_identity.py`). Fake values only.

## Problem

With MCP URL-mode elicitation, the server hands the client a URL and the user opens it to enter a
value. The URL passes through the MCP client, the agent's context, client logs, and possibly a
phone's share sheet or browser history. In local mode the form is on `127.0.0.1`, so only this
machine can use it. To enter a value from another device, the form has to be reachable on the
Tailnet. Then the URL alone must not let anyone else submit a value.

## Threat model

Protect against:

- **Leaked URL.** Someone other than Cole gets the link, for example from a log, a transcript, a
  shared screen, or a compromised agent, and tries to read the form or inject a value.
- **Other Tailnet members and tagged devices.** Shared users, other users on the Tailnet, and
  servers such as `ash`, `hil`, or `unraid` can reach the address.
- **Header spoofing.** A client sends `Tailscale-User-Login` (or `Tailscale_User_Login`) itself.
- **DNS rebinding.** A web page in Cole's browser makes requests to the form's address.
- **Replay and late use.** The link is reused after a value was submitted or claimed, or after it
  expired.
- **The agent learning the value.** The tool result and every MCP message carry only an outcome
  and a reference.

## Binding

1. **Peer identity from Tailscale, not from the request.** In Tailnet mode
   (`KEYRELAY_ELICIT_BIND=100.x.y.z`), the form server binds only to this machine's Tailscale
   IPv4 address (`100.64.0.0/10`; `0.0.0.0` and LAN addresses are refused). For every request it
   runs `tailscale whois --json PEER_IP:PEER_PORT` on the TCP peer. That command wraps LocalAPI
   `/localapi/v0/whois`, which returns `Node` and `UserProfile`. Request headers are never used for
   identity.
2. **Allowlist.** The peer is allowed only when `UserProfile.LoginName` is in
   `KEYRELAY_ELICIT_ALLOW_LOGINS`, the node has no tags, and, if `KEYRELAY_ELICIT_ALLOW_NODES` is
   set, `Node.StableID` is in that list. Tagged devices are rejected because a tagged device has no
   user identity.
3. **Fail closed.** A whois error, timeout, missing CLI, unparseable output, a missing user or node,
   or a resolver exception returns 403. Tailnet mode with no allowlisted login, or with a bind
   address outside the Tailnet range, returns `misconfigured` and the CLI fallback. It never falls
   back to an ungated form.
4. **Node pinning.** The first allowed node that loads a form owns that request. A submission from
   any other node, even with the same login, returns 403.
5. **Small surface.** Requests are created and claimed in-process. Over HTTP the gated server
   serves only `GET /r/ID` and `POST /r/ID/submit`. `/`, `/health`, and `/api/*` return 403.
   `Host` must equal the exact `IP:port` authority, which is checked before whois runs.
6. **One-time, short-lived, per-session link.** The request ID is 144 random bits. A request takes
   one submission, is deleted when claimed, and expires after at most five minutes. Each MCP stdio
   session is its own process with its own broker. Each tool call starts a broker on a new
   ephemeral port, stops it when the call ends, and removes only its own request. A link can't
   outlive or cross the tool call that created it.
7. **Outcome only.** The tool returns `{outcome, reference, elicitationId}`, plus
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

- **Cole's own devices.** Any device that whois attributes to an allowlisted login can open the
  form first and claim the pin, unless `KEYRELAY_ELICIT_ALLOW_NODES` limits which nodes may use it.
  A stolen, unlocked phone is Cole.
- **Same-user processes on the broker machine.** They can connect to the 100.x address, which whois
  attributes to this machine's node and Cole's login, or they can read process memory. This is the
  same limit as the rest of Keyrelay.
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
| `KEYRELAY_ELICIT_ALLOW_NODES` | Optional comma-separated node `StableID`s. |
| `KEYRELAY_TAILSCALE` | Path to the tailscale CLI. With the macOS app, use the binary inside `Tailscale.app`. |

Clients without URL elicitation, and clients that decline it, still get the `npx keyrelay run` CLI
fallback.

## Not yet verified

- Field names (`Node.StableID`, `Node.Tags`, `UserProfile.LoginName`) come from Tailscale's
  `apitype.WhoIsResponse` and `tailcfg`. They have not been checked against a live `tailscale whois`
  on this machine; the macOS CLI shim crashed here, and no Tailscale configuration was changed.
- No real phone-to-Mac run has been done. Tests use a fake resolver on loopback.
