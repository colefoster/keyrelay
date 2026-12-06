# Keyrelay usage

Reference for everything beyond the [README](../README.md) quickstart.

## Which Python it uses

On macOS and Linux the npm launcher uses the first Python 3.9+ at `/usr/bin/python3`, `/opt/homebrew/bin/python3`
or `/usr/local/bin/python3`, and ignores `PATH`. On Windows it uses `py -3`, `python3` or `python` from `PATH`.
With Python only elsewhere (pyenv, asdf, Nix), run `python3 keyrelay.py` from a clone with the same arguments.

## `--env NAME` or `--stdin`

`--env NAME` sets the secret as an environment variable for the command. `--stdin` writes the secret, followed by
a newline, to the command's standard input. Use `--stdin` for tools that read the secret from input, such as
`gh auth login --with-token`.

## The command's environment

The command doesn't inherit the caller's environment. It gets only:

- `PATH`, as set by the caller, with symlinked entries resolved when the page is built, or `/bin:/usr/bin` if
  unset. The approval page names every PATH directory your account can write, because a program placed there
  could run instead of the command or one of its helpers (such as the `node` that `npx` starts). Directories
  searched before the command's own come first.
- `HOME`, `USER`, and `LOGNAME` for the account running Keyrelay, from the system's account database. The page shows
  `HOME`.
- `LANG`, `LC_*`, `TERM`, and `TZ`.
- The secret, for `--env NAME`.

Everything else is dropped, because too many variables make programs run other code: `HOME` and
`XDG_CONFIG_HOME` choose startup and config files, `SHELLOPTS` with `PS4` runs commands in bash, and `PERLLIB`,
`LUA_INIT`, `NODE_OPTIONS`, and `GIT_CONFIG_*` load code or settings. To pass a variable anyway, add
`--pass-env NAME` (repeatable). The page shows `NAME=value`, so don't pass variables that hold secrets.
`DYLD_*` and `LD_*` are never passed.

Common cases that need `--pass-env`:

- `SSH_AUTH_SOCK` for `git` over SSH, or other SSH, with keys in an agent.
- `HTTPS_PROXY`, `HTTP_PROXY`, and `NO_PROXY` behind a proxy.
- `TMPDIR` for tools that must use the per-user temporary directory instead of `/tmp`.
- Tool settings such as `GH_HOST`, `NPM_CONFIG_REGISTRY`, `AWS_PROFILE`, or `KUBECONFIG`.

`gh`, `npm`/`npx`, `node`, `git` over HTTPS, and scripts run by path need nothing extra.

The command runs from the file the page named: a symlinked command runs the target shown after `runs`, resolved
when the page was built. A script started through a symlink therefore sees the resolved path as `$0`.

Python virtual environments are the exception. A venv's `bin/python` is a symlink to the base interpreter, and
Python finds the venv from the path it was started by (on macOS framework builds, such as Homebrew's and Apple's,
the path the kernel ran). Keyrelay starts a venv's interpreter by its venv path, with any symlinked directories in
that path resolved, and the page adds `venv DIRECTORY`. Approving it approves the venv: its `pyvenv.cfg` and
installed packages run with the secret. Just before starting any command, Keyrelay refuses if the link no longer
resolves to the interpreter the page showed, the venv directory was replaced, or a `pyvenv.cfg` appeared beside or
above a command that had none. It doesn't check what is inside the venv. A change made after that check, until
Python has read `pyvenv.cfg` at startup, isn't caught; making one needs write access to the command's directory
or the one above it.

Keyrelay itself runs Python with `-I -S`, which ignores `PYTHON*` variables and the user site directory, keeps only
the variables above in its own environment, and talks to the broker without any proxy. The npm launcher uses the
first Python 3.9+ at `/usr/bin/python3`, `/opt/homebrew/bin/python3`, or `/usr/local/bin/python3`, not the one on
`PATH`, and never passes `DEVELOPER_DIR`, `SDKROOT`, `TOOLCHAINS`, `NODE_*`, `DYLD_*`, or `LD_*` to it, even with
`--pass-env`. Run directly as `python3 keyrelay.py`, Keyrelay restarts itself that way before it requests the secret,
but it can't undo code that the starting interpreter already ran.

### The approval page is not a sandbox

The page tells you which program receives the secret and with what environment. It doesn't tell you what that
program does with it. Before you send a secret, consider:

- **Files in the working directory.** Many tools read configuration from it. A `.git/config` can point `git` at
  another remote or credential helper, and an `.npmrc` can send an npm token to another registry. The page shows the
  directory, not its files.
- **Commands that run input.** A bare interpreter or shell (`python3`, `node`, `sh` with no script) given the secret
  with `--stdin`, or reading other input, can run anything.
- **The program itself.** Keyrelay checks where it is, not what it is. A writable PATH directory or command file
  can be changed after you approve.

## Several credentials: `--field NAME=Label`

```sh
npx keyrelay run --env X_CREDENTIALS_JSON \
  --field 'apiKey=API Key' --field 'apiSecret=API Key Secret' \
  --field 'accessToken=Access Token' --field 'accessTokenSecret=Access Token Secret' \
  -- your-command
```

The form shows one password field per `--field`. The command receives one JSON object keyed by field name, through
`--env` or `--stdin`. You can use up to 16 fields, each name must be a unique identifier, and every field is required.
The whole submission can be up to 16,384 characters.

## Instructions: `--note` and `--field-help NAME=Text`

`--note` adds plain text above the form, up to 2,000 characters. `--field-help` adds help under one field, up to
1,000 characters. **Never put credentials in labels, notes, help, or the command.** That text is shown on the form,
not kept secret.

Every form has **Show values** for checking what you pasted. The fields are cleared and hidden again when you submit.

## Sign in or exchange credentials for a token

Fields also cover sign-ins and first-run account setup. You type the username and password, and the command trades
them for something narrower, such as an API key:

```sh
npx keyrelay run --stdin \
  --field 'email=Admin email' --field 'password=Admin password' \
  -- python3 examples/immich_api_key.py http://immich.example:2283 immich-api-key.txt
```

[`examples/immich_api_key.py`](../examples/immich_api_key.py) creates the first Immich admin, signs in, creates an API
key, and signs out. A command like it should follow three rules:

- **Send secrets to the target on stdin, never in argv.** Arguments show up in the process list. Use
  `curl --data @-`, not `curl -d "$PASSWORD"`.
- **Print only the outcome**, such as "API key saved". Don't print the password, the key, or a raw response.
- **Save only the token**, in a file only you can read (mode `0600`). Never save the password.

Keyrelay can't handle sign-ins that need a person at the page, such as 2FA, CAPTCHAs, passkeys, or SSO. Use your
agent's own browser tool for those. The agent opens the sign-in page, stops reading it while you sign in, and carries
on once you say you're done.

## Another device: `--url` with a Tailscale broker

A local link works only on the computer running the command. To enter a secret from another device on your
Tailnet (the phone flow has not been tested end to end yet), run a persistent
broker behind [Tailscale Serve](https://tailscale.com/kb/1312/serve). It must be HTTPS and reachable only on your
Tailnet.

```sh
npx keyrelay serve --email you@example.com --auth serve --host your-broker.your-tailnet.ts.net
tailscale serve --bg http://127.0.0.1:8765
```

Then pass the broker to the runner:

```sh
npx keyrelay run --url https://your-broker.your-tailnet.ts.net --env DEMO_TOKEN -- printenv DEMO_TOKEN
```

The broker accepts a request only when `Host` matches `--host` (ignoring letter case) and Tailscale Serve identifies
the user as `--email`. `--auth serve` trusts the `Tailscale-User-Login` header, so it is safe only behind Tailscale
Serve, which replaces any copy a client sends; keep the broker bound to localhost. **Both modes trust every local
process:** anything on the host can connect over loopback and send its own identity header (`Tailscale-User-Login`
here, `X-Real-IP` in whois mode), so run the broker only on a machine with no untrusted users or processes. **Don't use Tailscale
Funnel or a public reverse proxy.** The secret still goes to the command on the machine that runs `keyrelay run`.

On macOS the `npx` launcher uses the first of `/usr/bin/python3`, `/opt/homebrew/bin/python3` and `/usr/local/bin/python3`, never a `python3` from PATH, so it picks Apple's
Python whenever it exists. That Python links LibreSSL without TLS 1.3, so `--url` connections use TLS 1.2. To get TLS 1.3 (and the
post-quantum key exchange Tailscale Serve offers), run `keyrelay.py` with a newer Python directly, for example
`/opt/homebrew/bin/python3 keyrelay.py run --url ...`.

### Behind your own reverse proxy: `--auth whois`

If a reverse proxy on the same machine terminates HTTPS on its Tailnet address, use whois mode instead:

```sh
keyrelay serve --email you@example.com --auth whois --host your-broker.example.com
```

The broker runs `tailscale whois` on the `X-Real-IP` address and accepts only `--email`. It never reads
`Tailscale-User-Login` in this mode. The proxy must overwrite `X-Real-IP` with the connecting address, send a fixed
`Host`, and listen only on the Tailnet's IPv4 address: whois mode accepts only addresses in `100.64.0.0/10`, so a
client that connects over IPv6 is refused. As in serve mode, any local process can connect over loopback and send
its own `X-Real-IP`.

### Run it as a service

[`keyrelay.service`](../keyrelay.service) is a template with placeholder values. Fill in the email, auth mode, and
host. **If a `keyrelay` unit already exists**, compare it with `systemctl cat keyrelay` and edit that unit instead;
copying the template over it replaces a working command line with placeholders. For a first install:

```sh
sudo install -D -m 644 keyrelay.py /opt/keyrelay/keyrelay.py
test -e /etc/systemd/system/keyrelay.service || sudo install -m 644 keyrelay.service /etc/systemd/system/keyrelay.service
sudo systemctl daemon-reload && sudo systemctl enable --now keyrelay.service
```

To update the broker later, replace `keyrelay.py`, check the unit's command line against the
[changelog](../CHANGELOG.md) (0.2.0 requires `--auth`), and restart the service.

## Alternatives

Keyrelay is for when an agent runs the command and you're not at its terminal. Other options can be a better fit:

- **`read -s` in your own terminal.** `read -s TOKEN && TOKEN="$TOKEN" your-command` keeps the value off-screen and
  out of history. This works when you're typing into the shell that runs the command, which an agent's tool calls
  usually aren't.
- **A password manager CLI**, such as `op run` from 1Password. Secrets are referenced by name and injected when the
  command runs. This works well if the secret is already in a vault and you're comfortable with the agent requesting
  it by name.
- **`.env` files with direnv.** These are convenient for long-lived development keys. The value sits in plain text on
  disk, where the agent can read it, so use this only for keys you'd let the agent see.
