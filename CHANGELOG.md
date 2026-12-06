# Changelog

## 0.2.0

Breaking changes are listed first. See [Upgrading](README.md#upgrading).

### Claude Code plugin and secret guards (new)

- Keyrelay is now a Claude Code plugin and its own marketplace: `/plugin install keyrelay --marketplace
  colefoster/keyrelay`. It bundles the guard hook, a `keyrelay` skill, and `/keyrelay:audit`.
- New `keyrelay audit [PATH ...] [--json]` finds credentials saved in Claude Code settings: permission rules
  (allow, ask, deny), `env` blocks, `apiKeyHelper`, and in `~/.claude.json` the saved approvals and each MCP
  server's `env`, `headers`, and `args` (`--api-key VALUE`, `-e NAME=VALUE`). It prints the file,
  the rule's JSON path, the detection rule, the program name with each value masked, and whether git tracks the file. Exit status is 0 when
  nothing is found, 1 on findings, and 2 when nothing was found but a file couldn't be read.
- New `PreToolUse` guard (`hooks/guard_secrets.py`) denies Bash commands that contain a literal credential and asks
  before a file write or edit that adds one. Its message names the rule, never the value, and points Claude at
  `keyrelay run`. It fails open if it can't run.
- The detection rules live in `keyrelay_scan.py`, which the npm package now includes.

### Runner (`keyrelay run`)

- **Breaking:** the command no longer inherits the caller's environment. It gets `PATH`, `HOME`, `USER`,
  `LOGNAME`, `LANG`, `LC_*`, `TERM`, `TZ`, and the secret. `--pass-env NAME` (repeatable) adds a variable and shows
  its value on the approval page. `DYLD_*` and `LD_*` are never passed.
- **Breaking:** on macOS and Linux, the npm launcher uses the first Python 3.9+ at `/usr/bin/python3`, `/opt/homebrew/bin/python3`, or
  `/usr/local/bin/python3`, not the one on `PATH`, and starts it with `-I -S`.
- The approval page shows the resolved executable, working directory, `HOME`, passed variables, and every PATH
  directory your account can write, with control characters escaped.
- Symlinks are resolved when the page is built and that file runs, so a link retargeted while you read the page
  changes nothing. A script reached through a symlink sees the resolved path as `$0`.
- Python virtual environments keep working: a venv's interpreter is started by its venv path, the page names the
  venv, and the run is refused if the link or venv directory changed after the page was built.
- Keyrelay restarts its own Python isolated and talks to the broker without any proxy.
- A long PATH ahead of the command (npx adds a `node_modules/.bin` for every parent directory) no longer makes the
  approval page too long: those entries are shortened to a count, as later ones already were, instead of the run
  being refused.

### Broker (`keyrelay serve`)

- **Breaking:** `--auth serve` or `--auth whois` is required. 0.1.6 rejects `--auth`. `--host` stays required in
  both modes.
- New `--auth whois` for a reverse proxy on the same host: identity comes from `tailscale whois` of `X-Real-IP`
  (IPv4 Tailnet addresses only), and `Tailscale-User-Login` is never read.
- `Host` and `Origin` checks ignore letter case; a POST with an `Origin` but no `Host` is refused.
- Request bodies are read outside the global lock with a 10-second timeout, so a slow client can't stall others.
- An empty `--email` is rejected; a non-ASCII `Authorization` header gets 404.
- The approval page counts down to its five-minute expiry. When the request expires, it clears and locks the form
  and says nothing was sent.

### Repository

- Source-only drafts (the Gmail drafts MCP server, the MCP URL-elicitation and Tailnet identity prototypes, and
  their docs) moved from `integrations/`, `prototypes/` and `docs/` to `experimental/`. Neither the npm package
  nor the plugin uses them. This matters only to a clone of the repository: no npm release shipped them.

## 0.1.6

Earlier releases are described in the git history.
