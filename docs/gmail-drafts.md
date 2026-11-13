# Drafts-only Gmail for agents (prototype)

> **Before install (decision for Cole).** The grant is a plain `0600` JSON file holding the OAuth client secret and
> refresh token. The `gmail.compose` scope also allows sending, and this server's drafts-only limit exists only
> inside its own process. Any agent or process running as the same OS user can read the file and send mail as you,
> bypassing the server entirely. The code can't fix that; the grant storage needs a decision (for example a separate
> OS user or a Keyrelay-held grant the agent can't read) before this is installed.

Agents get capabilities, not tokens. [`integrations/gmail_drafts/server.py`](../integrations/gmail_drafts/server.py)
is a local MCP server that holds a Google OAuth grant and gives an agent exactly two tools:

- `gmail_create_draft(to, subject, body, cc?, bcc?)` creates a plain-text draft. It can't reply into an existing
  thread.
- `gmail_list_drafts(max?)` lists recent drafts by draft, message, and thread ID.

You review and send drafts yourself in Gmail. Google has no drafts-only scope: `gmail.compose`, the narrowest scope
that can create drafts, also allows sending. So the server enforces the limit itself. Its HTTP layer has an explicit
allowlist of three requests, and anything else is refused before it reaches the network:

| Method | URL | Used for |
| --- | --- | --- |
| `POST` | `https://oauth2.googleapis.com/token` | Exchanging the refresh token for an access token |
| `POST` | `https://gmail.googleapis.com/gmail/v1/users/me/drafts` | `drafts.create` |
| `GET` | `https://gmail.googleapis.com/gmail/v1/users/me/drafts` | `drafts.list` (only `maxResults`) |

`drafts.send`, `messages.send`, reading mail, and deleting or editing drafts aren't on the list. Redirects aren't
followed, and proxy settings from the environment are ignored. Credentials never come from tool arguments, and
tool results and errors never contain them.

Header arguments (`to`, `cc`, `bcc`, `subject`) are single-line plain text. The server rejects RFC 2047
encoded-words (`=?`), address groups (`:` or `;`), and control characters. Address lists are re-rendered as bare
addresses: display names are dropped, so look-alike characters such as a fullwidth `＠` or header folding can't make
a mail client show a different recipient than the one that receives the draft. Address arguments also reject
backslashes, parenthesized comments, `@` in display names, and internationalized (non-ASCII) addresses. After
building the message, it re-parses the serialized To, Cc and Bcc headers and refuses unless they hold exactly the
validated addresses. It also checks that the only headers are `To`, `Cc`, `Bcc`, `Subject`, `Content-Type`,
`Content-Transfer-Encoding`, and `MIME-Version`, each at most once, and that the message is a single `text/plain`
part. Non-ASCII text is still allowed; the server encodes it itself.

On first use the server mints a token and checks that the stored grant's scope is exactly `gmail.compose`.

Standard library only, Python 3.9+, macOS or Linux. This prototype is untested against the live Gmail API.

## 1. Create a Google OAuth client

1. In the [Google Cloud console](https://console.cloud.google.com/), create a project and enable the **Gmail API**.
2. Under **Google Auth Platform**, configure the consent screen. A personal Gmail account uses the **External**
   audience. Add yourself as a test user and add the scope `https://www.googleapis.com/auth/gmail.compose`.
3. Under **Clients**, create a client of type **Web application**. Add the authorized redirect URI
   `https://developers.google.com/oauthplayground`.
4. Keep the client ID and client secret on that page; you'll paste them into Keyrelay in step 3.

While the app's publishing status is **Testing**, Google expires its refresh tokens after 7 days. To avoid
re-running steps 2 and 3 every week, publish the app to **In production**. Google then shows an "unverified app"
warning at consent, which you can accept for your own account. Check Google's current OAuth policy before relying on
either behavior.

## 2. Get a refresh token

1. Open the [OAuth 2.0 Playground](https://developers.google.com/oauthplayground). In its settings (gear icon),
   select **Use your own OAuth credentials** and enter the client ID and secret.
2. In **Step 1**, enter the scope `https://www.googleapis.com/auth/gmail.compose`, select **Authorize APIs**, and
   approve the consent screen.
3. In **Step 2**, select **Exchange authorization code for tokens**. Leave the refresh token on screen and continue
   to step 3. Don't paste it into a chat or a file.

## 3. Hand the grant to Keyrelay

From a checkout of this repository, have your agent run the following command, or run it yourself:

```sh
npx keyrelay run --stdin \
  --field 'client_id=OAuth client ID' \
  --field 'client_secret=OAuth client secret' \
  --field 'refresh_token=Refresh token' \
  --note 'Drafts-only Gmail: the grant is checked, then saved to a 0600 file.' \
  -- python3 integrations/gmail_drafts/server.py store
```

Open the link and enter the three values. The `store` step checks that the grant can mint an access token and that
the token's scope is exactly `gmail.compose`; a grant that also carries `https://mail.google.com/` or any other
scope is refused. It then writes the grant to `~/.config/keyrelay/gmail-drafts.json` with mode `0600`, atomically,
and prints only the path. It refuses to overwrite an existing grant or write through a symlink; delete the file
first to replace it. Pass `--credentials PATH` (after `store`, and in the server's registered command) for another
location; there is no environment-variable override. Then close the Playground tab.

The MCP server refers to the grant only by that path. Agents never receive it as an argument.

## 4. Register the MCP server

Use the absolute path of your checkout. These snippets are examples; adapt them to your own configuration.

Claude Code:

```sh
claude mcp add gmail-drafts -- python3 /path/to/keyrelay/integrations/gmail_drafts/server.py serve
```

or, in a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "gmail-drafts": {
      "command": "python3",
      "args": ["/path/to/keyrelay/integrations/gmail_drafts/server.py", "serve"]
    }
  }
}
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.gmail-drafts]
command = "python3"
args = ["/path/to/keyrelay/integrations/gmail_drafts/server.py", "serve"]
```

The server starts without a grant, so `tools/list` works before step 3. A tool call without a grant returns an
error that points here.

## What this does and doesn't guarantee

- **The Google grant itself still permits sending.** `gmail.compose` lets whoever holds the refresh token send mail.
  The drafts-only guarantee holds only while this server is the only holder of that token.
- **An agent that can read your files can read the grant.** The file is `0600`, but an agent running as your user
  with a shell or file-read tool can open it. Then it holds a full `gmail.compose` token. For a real boundary, keep
  the grant where the agent can't reach it. Options include running the server as a separate OS user that owns the
  file, or on another machine. At minimum, deny the agent read access to the path, for example a Claude Code
  `permissions.deny` rule for `Read(~/.config/keyrelay/**)`. A deny rule doesn't stop a shell command.
- **Drafts can still do harm.** A draft can include anything the agent writes, addressed to anyone. You send it, so
  read it first. Creating drafts consumes no send quota and notifies no one.
- **Drafts start new threads.** The prototype has no `thread_id` argument: Gmail threads a reply only when its
  `In-Reply-To`, `References`, and subject match, and the server deliberately doesn't let agents set those headers.
- **Listing shows IDs only.** Reading a draft's contents needs `drafts.get`, which this prototype doesn't allow.
- **Revoke the grant** at [Google Account permissions](https://myaccount.google.com/permissions), then delete the
  grant file.

## Tests

```sh
python3 -m unittest tests.test_gmail_drafts
```

The tests use a mocked Google API and a sentinel token. They check that send and other unlisted requests are refused
before the network, that header arguments can't add headers or MIME parts, that malformed JSON-RPC input gets an
error without stopping the server, that tokens never appear in tool results or errors, that `store` accepts only a
compose-scoped grant, and that draft creation and listing work against the mock. Run them on the oldest supported
Python (macOS `/usr/bin/python3` is 3.9) as well as a current one: the email package's header handling differs
between versions. No live Google calls are made.
