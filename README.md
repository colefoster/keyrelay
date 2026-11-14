# Keyrelay

**Give your agent the key, keep it out of the chat.**

Keyrelay prints a single-use link. You open it, check the command, and type the key. It goes straight to that one
command and never into the conversation.

[Product page](https://keyrelay.colefoster.ca) · [Usage](https://github.com/colefoster/keyrelay/blob/main/docs/usage.md) · [Security](#security)

![Keyrelay demo: an agent requests a key, you enter it in the browser](https://raw.githubusercontent.com/colefoster/keyrelay/main/docs/keyrelay-demo.gif)

## Quickstart

Needs Node.js 18+ and Python 3.9+. Try it with a made-up value:

```sh
npx keyrelay run --env DEMO_TOKEN -- printenv DEMO_TOKEN
```

Open the printed link, enter anything, and select **Send once**. `printenv` prints the value, and you see
`[REDACTED]`. Afterwards `$DEMO_TOKEN` isn't set in your shell: only that one command got it.

`keyrelay run --env NAME` asks you for the secret, then `-- your command` runs with it as `$NAME`.
Use `--stdin` instead for tools that read the secret from standard input.
The command runs with a minimal environment: `PATH`, your account's `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`,
`TERM`, `TZ`, and the secret. The approval page shows its resolved path, working directory, `HOME`, every PATH
directory your account can write, and any variable added with `--pass-env NAME`
([details](https://github.com/colefoster/keyrelay/blob/main/docs/usage.md#the-commands-environment)).

## Use with a coding agent

Add this to your agent instructions:

> When a command needs a credential, run it with `npx keyrelay run --env VARIABLE -- COMMAND` (or `--stdin` if the tool reads it from standard input) and show me the printed link. Leave the runner waiting while I enter the credential. For several credentials, repeat `--field NAME=Label`; the command receives them as one JSON object. The command gets a minimal environment; if it needs another variable, such as `SSH_AUTH_SOCK` or `HTTPS_PROXY`, add `--pass-env NAME`, which shows its value on the approval page. Never ask me to paste credentials into the conversation.

## How it works

1. The agent runs the command through Keyrelay. It starts a broker on `127.0.0.1` and prints a one-time link.
2. You open the link, check the exact command, and type the key.
3. Keyrelay hands the key to that command once and returns its exit status and output, with the key replaced by
   `[REDACTED]`.

One standard-library Python file (about 600 lines, no dependencies) plus a small npm launcher. Runs locally, no
account. Multiple fields, sign-in flows, and a Tailscale broker for entering keys from your phone are in
[Usage](https://github.com/colefoster/keyrelay/blob/main/docs/usage.md).

## Security

Keyrelay keeps the secret out of the conversation, shell history, and command arguments. The broker accepts only
its exact loopback `Host` and same-origin posts, each link works once and expires after five minutes, and any echo
of the secret in the output is redacted.

### What it doesn't protect against

- **A malicious command.** The command you approve gets the real secret and can store, send, or transform it
  (base64 slips past redaction). Read the command before you send. Keyrelay isn't a sandbox.
- **Other processes running as you.** They can read a process's environment and memory; use `--stdin` if that
  matters. Python can't scrub secrets from memory.
- **What the target tool keeps.** A CLI may save its own session or token to disk.
- **Your other devices on your Tailnet**, in Tailscale mode: any device signed in as you can open a pending link.

Prefer scoped, short-lived credentials. Report vulnerabilities via [SECURITY.md](SECURITY.md).

## Upgrading

- **From the release after 0.1.6, `serve` requires `--auth serve` or `--auth whois`.** 0.1.6 rejects `--auth`,
  so update `keyrelay.py` and the service unit together. Behind Tailscale Serve, add `--auth serve` to an existing
  `keyrelay serve --email ... --host ...` command or unit. Behind your own reverse proxy, use `--auth whois`; see
  [Usage](https://github.com/colefoster/keyrelay/blob/main/docs/usage.md).

## Development

```sh
python3 -m unittest discover -s tests
```

### Install the hook

One command from a checkout. It defaults to a dry run that prints the exact diff and
changes nothing:

```sh
python3 hooks/install.py                    # dry run against ~/.claude/settings.json
python3 hooks/install.py --apply            # merge it in (timestamped backup first)
python3 hooks/install.py --uninstall --apply  # remove only Keyrelay's entries
```

`--settings PATH` targets another file; `--python /abs/path/python3` pins the interpreter
(recommended; the default is `python3` from the host's `PATH`). Output lists only the hook
entries added or removed, never other settings content. The hook is referenced in place,
so keep the checkout where it is. Re-running is safe, and invalid JSON is never
overwritten. Writes are atomic and keep the file's permissions; a symlinked settings file
is updated at its target. The newest three `settings.json.keyrelay-bak-*` backups are
kept, with the original's permissions. Entries are recognised by a
`# keyrelay-hook:EVENT` marker (or this checkout's script path), so other hooks that
happen to be named `redact_secrets.py` are left alone. POSIX only. Restart Claude Code
afterwards. Read the limitations below first.

### Draft Claude Code secret hook

The optional source-checkout prototype in [`hooks/`](hooks/) blocks recognizable
credentials in submitted prompts and replaces them in successful tool results
with instructions to use Keyrelay. It is **not installed automatically**.

Run its offline check (Python 3.9+, no dependencies):

```sh
python3 -m unittest discover -s tests -p 'test_redaction_hook.py'
printf '%s\n' '{"hook_event_name":"UserPromptSubmit","prompt":"hello"}' \
  | python3 hooks/redact_secrets.py --event UserPromptSubmit
```

The clean prompt prints nothing and exits 0. For manual installation, contract
details, and synthetic-only evaluation, read the
[specification](docs/redaction-hook-spec.md). **Hooks cannot guarantee credentials
stay out of local transcripts/history or pre-hook telemetry.** Read
[`NOTES.md`](NOTES.md) before relying on this draft; keep real credentials in
Keyrelay's browser form.

## License

[MIT](LICENSE) © 2026 Cole Foster
