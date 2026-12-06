---
name: keyrelay
description: Run a command that needs a credential (API key, token, password, database login) without the user pasting it into the chat. Use when a command needs a secret, when the user offers to paste one, or when the Keyrelay guard blocked a command for holding a literal credential.
---

# Credentials through Keyrelay

Never ask the user to paste a credential into the conversation, and never put a literal credential in a command,
a file, or a permission rule. Have the user enter it in Keyrelay's one-time browser form instead.

1. Run the command through Keyrelay, reading the credential from a variable:

   ```sh
   npx -y keyrelay@0.2.0 run --env API_TOKEN -- ./deploy.sh
   npx -y keyrelay@0.2.0 run --env PGPASSWORD -- psql -h db.example.com -U app app
   npx -y keyrelay@0.2.0 run --env TOKEN -- sh -c 'curl -H "Authorization: Bearer $TOKEN" https://api.example.com/me'
   ```

   Use `--stdin` instead of `--env NAME` for tools that read the secret from standard input. For several
   values, repeat `--field NAME=Label`; the command then receives one JSON object.
2. The runner waits up to five minutes, longer than the Bash tool's default two-minute timeout. Run it in the
   background, or with a timeout of at least 360000 ms. Show the user the printed `http://127.0.0.1:.../r/...`
   link and leave the runner waiting. The user checks the
   command on that page and types the secret there. The link works once and expires after five minutes.
3. Keyrelay runs the command with the secret and returns its output with any exact copy of the secret
   replaced by `[REDACTED]`.

The command gets a minimal environment (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`, `TERM`, `TZ`). If it
needs another variable, such as `SSH_AUTH_SOCK` or `HTTPS_PROXY`, add `--pass-env NAME`; its value is shown on the
approval page.

If the guard blocked a command, a credential is already in this conversation. Tell the user to rotate it, then
rerun the command through Keyrelay as above. Do not retry with the value.

Keyrelay is not a sandbox: the approved command receives the real secret. Pick commands the user can read and
check on the approval page.
