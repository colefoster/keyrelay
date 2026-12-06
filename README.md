# Keyrelay

**Keyrelay keeps credentials out of your coding agent's chat, commands, and saved permission rules.**

The agent runs a command through Keyrelay. You get a one-time local link, check the command, and type the key
there. Only that command receives it. As a Claude Code plugin, Keyrelay also blocks Bash commands that contain a
literal secret and finds the secrets that "don't ask again" has already saved.

[Product page](https://keyrelay.colefoster.ca) · [Usage](docs/usage.md) · [Security](#security) ·
[Changelog](CHANGELOG.md)

![Keyrelay audit finds two saved credentials, the guard blocks a command with a literal password, and keyrelay run hands the password to the command instead](docs/keyrelay-guard-demo.gif)

## Why

When you approve a command with "Yes, and don't ask again", Claude Code saves the whole command as an allow rule
in `.claude/settings.local.json`. If the command contained a password or token, so does the rule. In November
2026 [Apiiro found](https://apiiro.com/blog/coding-agents-leaking-secrets-github-dont-ask-again) 1,122 public
GitHub settings files holding real secrets. Database passwords (`PGPASSWORD=...`, `mysql -p...`) were the most
common, followed by Supabase keys and API tokens. The
[Hacker News thread](https://news.ycombinator.com/item?id=50407882) asked for deterministic rules over model
judgement, and for secrets passed by reference instead of by value.

Claude Code has since stopped saving new rules that look like they hold a secret
([changelog](https://code.claude.com/docs/en/changelog)). Rules saved before that are still on disk, and the
secret still gets typed into the conversation and run. Keyrelay adds three pieces:

- `keyrelay audit` finds credentials already saved in settings files and shows them masked.
- The plugin's guard stops a command with a literal secret before it runs or can be approved.
- `keyrelay run` gives the agent a way to use the secret without ever seeing it.

## Quickstart (60 seconds)

Needs Node.js 18+ and Python 3.9+ at `/usr/bin`, `/opt/homebrew/bin` or `/usr/local/bin` (on macOS and Linux the
launcher ignores `PATH`; see [Security](#security)). For pyenv, asdf, Nix or Windows, see [Usage](docs/usage.md#which-python-it-uses).

### 1. Check what's already saved

From a project directory:

```sh
npx keyrelay audit            # this project's .claude/, ~/.claude/, and ~/.claude.json (approvals, MCP servers)
npx keyrelay audit ~/code     # .claude/settings*.json in projects under a directory
```

The directory search skips other hidden folders, `node_modules`, `venv` and `.venv`, symlinked folders, and
anything more than 8 levels down.

Each finding shows only the program name and the masked value (`Bash(psql ... ****(12 chars) ...)`), never the
rest of the command. Exit status is 1 when something is found, so it works in CI
and pre-commit. Add `--json` for a machine-readable report. If it finds anything, rotate that credential first:
it has been on disk in plain text, and on GitHub if the file was pushed.

### 2. Hand a secret to a command

Try it with a made-up value:

```sh
npx keyrelay run --env DEMO_TOKEN -- printenv DEMO_TOKEN
```

Open the printed link, enter anything, and select **Send once**. `printenv` prints the value and you see
`[REDACTED]`. `$DEMO_TOKEN` is never set in your shell; only that one command got it.

### 3. Install the Claude Code plugin

On Claude Code 2.1.275 or later:

```
/plugin install keyrelay --marketplace colefoster/keyrelay
```

On older versions, run `/plugin marketplace add colefoster/keyrelay`, then `/plugin install keyrelay@keyrelay`.
The plugin adds the guard hook, a `keyrelay` skill that tells Claude to use `keyrelay run` for credentials, and
`/keyrelay:audit`.

## The guard

The plugin's `PreToolUse` hook reads each Bash command and each file write or edit before it happens.

- A Bash command with a literal secret is denied. Claude is told to rerun it through `keyrelay run` and to have
  you enter the value in the form. A denied command never runs and never reaches the approval prompt.
- A file write or edit with a literal secret goes to you to approve. Test fixtures and `.env` templates are sometimes
  meant to hold a value, so the guard asks instead of refusing.

It looks for known provider formats (AWS, GitHub, GitLab, npm, Anthropic, OpenAI, OpenRouter, Stripe live keys,
Slack, Supabase, Google, Hugging Face, SendGrid, service JWTs, private keys) and for literals in credential
places: `PGPASSWORD=`, `MYSQL_PWD=`, `mysql -p...`, `sshpass -p`, `redis-cli -a`, `curl -u user:pass`,
`Authorization:` and API-key headers, `--password`/`--token`/`--api-key` flags, `scheme://user:pass@host`
URLs, and high-entropy values assigned to secret-named variables. The command-line places (`PGPASSWORD=`,
`mysql -p`, `sshpass -p`, `redis-cli -a`, `curl -u`, password and token flags) are checked in Bash commands only;
file writes get the provider formats, headers, URLs, and secret-named variables. Variable references (`$TOKEN`,
`${DB_PASS}`, `$(op read ...)`), placeholders, documentation example keys, hashes, UUIDs, and Supabase anon keys
pass.

It favours precision over recall: a guard that blocks ordinary commands gets uninstalled. In the test suite it
flags none of over 1,100 ordinary commands (git SHAs, UUIDs, base64 fixtures, image digests, npm integrity hashes,
`docker run -u user:group`) and catches all 30 leaky command shapes modelled on the reports above. The corpus is
small and partly hand-written, so treat these numbers as a regression check, not a measured rate.

The reason Claude sees names the rule, never the value. If the guard itself fails (Python missing, bad input),
the command goes through: a broken guard must not stop every command. The hook needs `python3` on `PATH`, so on
Windows without it the guard does nothing.

To use the hook without the plugin, add it to `.claude/settings.json` from a checkout:

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit",
      "hooks": [{"type": "command", "command": "python3 -I /path/to/keyrelay/hooks/guard_secrets.py", "timeout": 5}]
    }]
  }
}
```

## Use with any coding agent

Tested with Claude Code. Any agent that can run a shell command, leave it waiting, and show you its
output should work. Add this to your agent instructions:

> When a command needs a credential, run it with `npx keyrelay run --env VARIABLE -- COMMAND` (or `--stdin` if the tool reads it from standard input) and show me the printed link. Leave the runner waiting while I enter the credential. For several credentials, repeat `--field NAME=Label`; the command receives them as one JSON object. The command gets a minimal environment; if it needs another variable, such as `SSH_AUTH_SOCK` or `HTTPS_PROXY`, add `--pass-env NAME`, which shows its value on the approval page. Never ask me to paste credentials into the conversation.

## How `keyrelay run` works

1. The agent runs the command through Keyrelay. It starts a broker on `127.0.0.1` and prints a one-time link.
2. You open the link, check the exact command, and type the key.
3. Keyrelay hands the key to that command once and returns its exit status and output, with the key replaced by
   `[REDACTED]`.

The command runs with a minimal environment: `PATH`, your account's `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`,
`TERM`, `TZ`, and the secret. The approval page shows its resolved path, working directory, `HOME`, every PATH
directory your account can write, and any variable added with `--pass-env NAME`
([details](docs/usage.md#the-commands-environment)).

Standard-library Python plus a small npm launcher, no dependencies, no account. Multiple fields, sign-in flows,
and entering a key from another device over Tailscale (not yet tested end to end) are in [Usage](docs/usage.md).

## Security

Keyrelay keeps the secret out of the conversation, shell history, and command arguments. The broker accepts only
its exact loopback `Host` and same-origin posts, each link works once and expires after five minutes, and any exact copy of the
secret in the output is replaced with `[REDACTED]`. `keyrelay audit` and the guard make no network requests, keep no record of what they find, and print
only masked values. `audit` runs `git ls-files` (with `core.fsmonitor` off) to tell you whether a file is
tracked.

On macOS and Linux the npm launcher ignores the Python on `PATH` and uses the first Python 3.9+ at a fixed
system path, so whoever controls `PATH` can't choose the interpreter that receives the secret.

### What it doesn't protect against

- **A malicious command.** The command you approve gets the real secret and can store, send, or transform it
  (base64 slips past redaction). Read the command before you send. Keyrelay isn't a sandbox.
- **Other processes running as you.** They can read a process's environment and memory; use `--stdin` if that
  matters. Python can't scrub secrets from memory.
- **What the target tool keeps.** A CLI may save its own session or token to disk.
- **A secret already in the conversation.** When the guard blocks a command, the value is already in the chat
  transcript. The guard stops it from running and from being saved as a rule; rotate it anyway.
- **An agent trying to get around the guard.** Splitting, encoding, or reading a secret from a file defeats it.
  It catches accidents, not intent.
- **Formats it doesn't know.** A short password in an unusual place, or a provider format not on the list, passes.
  `keyrelay audit` doesn't read git history (use a history scanner for that) or a project's `.mcp.json`; pass that
  file as a path to scan it.
- **Your other devices on your Tailnet**, in Tailscale mode: any device signed in as you can open a pending link.


Prefer scoped, short-lived credentials. Report vulnerabilities via [SECURITY.md](SECURITY.md).

## Upgrading

From 0.1.6 to 0.2.0 ([changelog](CHANGELOG.md)):

- **The command no longer inherits your environment.** It gets `PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`,
  `TERM`, `TZ`, and the secret. Everything else, including `SSH_AUTH_SOCK`, `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY`,
  `TMPDIR`, and tool settings such as `GH_HOST` or `AWS_PROFILE`, needs `--pass-env NAME`, which shows its value on
  the approval page.
- **On macOS and Linux, the npm launcher ignores the Python on `PATH`.** It uses the first Python 3.9+ at `/usr/bin/python3`,
  `/opt/homebrew/bin/python3`, or `/usr/local/bin/python3`. Systems with Python only elsewhere, such as NixOS or a
  pyenv-only RHEL 8, need one installed at one of those paths, or run `python3 keyrelay.py` from a checkout.
- **`serve` requires `--auth serve` or `--auth whois`.** 0.1.6 rejects `--auth`, so update
  `keyrelay.py` and the service unit together. Behind Tailscale Serve, add `--auth serve` to an existing
  `keyrelay serve --email ... --host ...` command or unit. Behind your own reverse proxy, use
  `--auth whois --host HOST` with the `Host` your proxy sends; see [Usage](docs/usage.md).

## Development

```sh
python3 -m unittest discover -s tests
claude plugin validate --strict .
```

When releasing, bump the `keyrelay@` version pinned in `skills/keyrelay/SKILL.md`, `skills/audit/SKILL.md` and
`hooks/guard_secrets.py`, and the `version` in `.claude-plugin/plugin.json`, along with `package.json`. A test checks they match.

[`experimental/`](experimental) holds prototypes that the npm package and the plugin do not use: a
drafts-only Gmail MCP server (not ready to install; its notes say why) and an MCP URL-elicitation form bound to
Tailscale identity.

[`hooks/redact_secrets.py`](hooks/redact_secrets.py) is an older, separate draft that redacts credentials in
prompts and tool output. It isn't part of the plugin. `python3 hooks/install.py` adds it to your Claude Code
settings from a checkout (a dry run unless you add `--apply`); see its [specification](docs/redaction-hook-spec.md)
and [NOTES.md](NOTES.md).

## License

[MIT](LICENSE) © 2026 Cole Foster
