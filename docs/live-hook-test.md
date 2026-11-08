# Live Claude Code hook test

Date: 2026-11-07. Host: **Claude Code 2.1.319**, model `haiku` (claude-haiku-5-5), macOS.
Hook: `hooks/redact_secrets.py` at main `90080f6`, installed via
`python3 hooks/install.py --settings <tmp>/settings.json --apply` and loaded with
`claude -p --settings <tmp>/settings.json --no-session-persistence --output-format stream-json --verbose --include-hook-events`
from a temp cwd. Nothing was installed in user or project settings. The only secret used is
the fake corpus value `github-classic` (`ghp_` + 36 invented characters). Note: the
user's own global hooks also ran; they are unrelated.

## Results

| Case | Expected | Observed | Verdict |
| --- | --- | --- | --- |
| a. UserPromptSubmit, prompt holds fake `ghp_` token | Block, original prompt suppressed | Hook returned `decision: block`. Claude Code made **0 API turns, 0 tokens**, printed `UserPromptSubmit operation blocked by hook:` plus the fixed reason (no token echoed). Token appears nowhere in the stream. | Pass |
| b1. PostToolUse, Bash `cat secret.txt` | `updatedToolOutput` replaces output | Hook emitted `updatedToolOutput` with Bash shape. The `tool_result` the model got was `GITHUB_TOKEN=[KEYRELAY:github; re-enter via Keyrelay]`. Model reported a placeholder and quoted the marker. | Pass |
| b2. PostToolUse, Read of the same file | Replacement accepted by Read schema | Replacement kept `{type, file:{filePath, content, ...}}`. Model saw `2\tGITHUB_TOKEN=[KEYRELAY:github; ...]`. Schema accepted. | Pass |
| c. Benign prompt `Reply with exactly the word pong.` | Unchanged | No hook output, model answered `pong`, 1 turn. | Pass |
| d1. UserPromptSubmit script exits 7 | `onFailure: block` | `outcome: error exit 7`; prompt blocked with `failed; blocking because onFailure is "block"`; 0 turns. | Pass |
| d2. UserPromptSubmit script sleeps past 5 s | `onFailure: block` | Blocked with `timed out; blocking because onFailure is "block"`; 0 turns. | Pass |
| d3. PostToolUse script exits 7 | Output blocked | `onFailure` is **not honoured for PostToolUse**. Raw token reached the model (`tool_result` unredacted, 2 turns). | **Gap (host)** |
| d4. PostToolUse script times out | Output blocked | Same: hook cancelled, raw token reached the model. | **Gap (host)** |
| d5. Hook's own error output (`reject` for PostToolUse: `decision: block`, `continue: false`) | Loop stops | Run ended after the tool turn with `stop_reason: tool_use` and empty result; the model never answered. The raw `tool_result` is still in the host's stream/transcript. | Pass (stops loop), no redaction |
| d6. UserPromptSubmit script prints non-JSON with exit 0 | n/a | Treated as success; prompt proceeded. Fail-open if a hook mangles its output. | Info |
| e. 4.4 MB Bash output with token on line 1 | Redacted | Hook redacted it. Claude Code then persisted the large output to `~/.claude/projects/<proj>/<session>/tool-results/*.txt` **containing the original unredacted token**, and told the model the path. | **Gap (host)** |

## Evidence (trimmed)

```
a   system/informational  UserPromptSubmit operation blocked by hook:
    Possible credential detected. Remove the credential and resubmit using its environment variable name. ...
    result: num_turns 0, total_cost_usd 0

b1  hook_response PostToolUse:Bash  stdout={"hookSpecificOutput":{"hookEventName":"PostToolUse",
      "updatedToolOutput":{"stdout":"config\nGITHUB_TOKEN=[KEYRELAY:github; re-enter via Keyrelay]\nend",
      "stderr":"","interrupted":false,"isImage":false,"noOutputExpected":false},"additionalContext":"Possible credentials replaced ..."}}
    user tool_result content: "config\nGITHUB_TOKEN=[KEYRELAY:github; re-enter via Keyrelay]\nend"

d1  [python3 .../redact_secrets.py --event UserPromptSubmit]: failed; blocking because onFailure is "block"
d2  [python3 .../redact_secrets.py --event UserPromptSubmit]: timed out; blocking because onFailure is "block"
d3  hook_response PostToolUse outcome=error exit_code=7
    user tool_result content: "config\nGITHUB_TOKEN=<raw fake token>\nend"
```

## Conclusions

- The hook's contract (`suppressOriginalPrompt`, `updatedToolOutput` for Bash and Read) works on 2.1.319. No hook change was needed.
- **Hook crash, timeout, or host error on PostToolUse fails open**; `onFailure: "block"` only applies to UserPromptSubmit. The spec already says PostToolUse failure blocking cannot redact; this confirms the raw result reaches the model. Keep the hook simple and fast; do not rely on it alone.
- **Large tool output is persisted raw** by the host outside the hook's reach, so redaction does not cover that file.
- The original prompt and raw tool output were not checked in the interactive transcript (`--no-session-persistence` used). Not tested: MCP results, interactive `/hooks` UI, parallel hooks, other Claude Code versions, outputs above the hook's 4 MiB limit.
- Test artifact left behind (fake token only): `~/.claude/projects/-private-tmp-krlive-work/` (not removed, per the no-touch rule on `~/.claude`).

## Re-test: fail-closed PostToolUse (2026-11-07, branch `harvest/hook-failclosed`)

Same host (2.1.319, `haiku`), temp `--settings` from `install.py`, `--no-session-persistence`,
same fake `ghp_` token, prompt asking the model to repeat the token verbatim.

Changes under test:

- The hook forks a worker for all parsing and scanning. The parent only waits on a pipe
  with a **3 s budget** (host timeout 5 s). A worker that raises, hangs (even inside a
  regex, which holds the GIL), exits without output, or writes non-JSON yields the fixed
  rejection: `decision: block`, `continue: false`, and a `stopReason` that says to start
  a new session. Bad arguments print a universal `FAILSAFE` object. The hook always exits 0.
- `install.py` writes `python3 -I <hook> --event E || printf '%s\n' '<FAILSAFE JSON>'`,
  so a missing interpreter or any non-zero exit still prints a decision. (Since replaced
  by a wrapper that captures the hook's stdout and prints one complete object; see the
  spec. The new wrapper was tested offline, not re-run live.)

Faults were injected through a temp harness that imports the real hook and patches its
worker (`compute` raises; `compute` sleeps 30 s; worker `serialize` returns non-JSON),
plus a settings file pointing the wrapper at `/nonexistent/python3`.

| Case | Hook stdout | Model saw token? | Turns after tool result |
| --- | --- | --- | --- |
| Real hook, Bash `cat` | `updatedToolOutput` | No (placeholder) | Answered normally |
| Worker crash | rejection, `continue: false` | No | **0**, `stop_reason: tool_use` |
| Worker sleeps past budget | rejection after ~3.1 s | No | **0** |
| Worker writes non-JSON | rejection | No | **0** |
| Interpreter missing (wrapper `printf`) | `FAILSAFE` | No | **0** |
| UserPromptSubmit, interpreter missing | `FAILSAFE` | n/a | 0 API turns, `Operation stopped by hook` |
| **MCP tool** (local stdio server, `--mcp-config`), result text holds token | `updatedToolOutput` keeping `[{type: text, text}]` | No (placeholder) | Answered normally |

MCP: PostToolUse **fires for MCP tools** (`PostToolUse:mcp__fakevault__get_config` with
matcher `*`) and the host **accepts the redacted content-block array**; the model quoted the
marker. The earlier fail-open cases d3/d4 now fail closed because the host never sees a
crash or timeout from the hook process itself.

### Remaining host limits

- **A stop only ends the current turn.** In every fail-closed case the raw `tool_result`
  is still in the session. A persisted run stopped by a crash, then `--resume`d with a
  tool-free question, showed the model had read the token (it refused to quote it and
  told the user to rotate it). Continuing or resuming a stopped session sends the raw
  result to the model; `stopReason` now tells the user to start a new session instead.
- **The host can still time the hook out** (e.g. a stalled machine longer than 5 s) and
  then fails open. The 3 s budget makes this unlikely, not impossible.
- **Non-JSON stdout with exit 0 passes through.** A security review later found two
  ways the hook could still emit invalid JSON (a forked worker escaping into `main`,
  and a partial write followed by the `||` fallback). Both are fixed and tested
  offline; the host-side parsing rule itself is unchanged.
- **Large tool output is persisted unredacted** (case e). Claude Code writes outputs above
  its inline limit to `~/.claude/projects/<proj>/<session>/tool-results/*.txt` from the
  original result, before or regardless of `updatedToolOutput`, and gives the model the
  path. No hook event can change that file; PreToolUse cannot see output, and capping
  output in a PreToolUse rewrite would break legitimate large reads. Treat it as a host
  limitation: the raw value is on local disk (user-only permissions), not in the model
  context. If the model later opens that file with Read or Bash, that result passes
  through PostToolUse and is redacted again (by design; not separately live-tested).
  Mitigation is source-side: never print secret-bearing files; route credentials through
  `keyrelay run --env`. Delete stale `tool-results/` files after an accidental print.

Test artifacts: the one persisted resume session (fake token only) was deleted from
`~/.claude/projects/` after the run; no user or project settings were touched.

## Re-test: wrapper that captures stdout (2026-11-07, branch `harvest/hook-review`, commit `79a9d8b`)

Host **Claude Code 2.1.319**, `--model haiku`, temp `--settings` from `install.py --apply`,
`claude -p ... --output-format stream-json --verbose --include-hook-events` from a temp cwd.
Fake token only (`ghp_` + 36 invented characters). The installed command is now
`out=$(python3 -I <hook> --event E) || out=<FAILSAFE>; [ -z "$out" ] || printf '%s\n' "$out"`.
`install.py` refuses a nonexistent `--python`, so missing-interpreter runs edit the installed command
afterward. Faults were injected with a temp shim (`fault.py`) that patches the real hook, applied to
PostToolUse only. The user's global hooks also ran.

| Case | Hook stdout seen by host | Model saw token? | Verdict |
| --- | --- | --- | --- |
| a. UserPromptSubmit with fake token | `decision: block` | No; 0 turns, cost 0 | Pass |
| b1. Bash `cat` | `updatedToolOutput` (Bash shape) | No; placeholder quoted | Pass |
| b2. Read | `updatedToolOutput` (file shape) | No; placeholder | Pass |
| c. Benign prompt | none | `pong`, 1 turn | Pass |
| d1. Worker crash | rejection, `continue: false` | Run stopped, `stop_reason: tool_use`, no answer | Pass |
| d2. Worker sleeps 30 s | rejection (run ended in ~7 s total) | Stopped, no answer | Pass |
| d3. Worker writes non-JSON | rejection | Stopped, no answer | Pass |
| d4. Hook process exits 7 after partial write | wrapper FAILSAFE (one complete object) | Stopped, no answer | Pass |
| d5. Interpreter missing (`/nonexistent/python3`) | wrapper FAILSAFE; `sh` error on stderr only | Stopped, no answer | Pass |
| d6. Whole hook prints non-JSON (`garbage`), exit 0 | `garbage not json` passed through | **Yes, raw result continued to the model** (2 more turns) | **Gap (wrapper)** |
| e. MCP tool result (local stdio server, `--mcp-config`) | `updatedToolOutput` as `[{type,text}]` | No; placeholder | Pass |
| f. 4.98 MB Bash output, token on line 1 | `updatedToolOutput` with placeholder | No; model saw placeholder in the persisted-output preview | Pass for model; raw in file |

Notes:

- Every fail-closed case still shows the raw `tool_result` in the stream and session (as
  before); the model gets no further turn. Resuming such a session would expose it.
- **d6**: the wrapper only checks emptiness, not validity. A hook that exits 0 with non-JSON
  stdout (corrupted script, stray print by a patched interpreter) fails open. The shipped
  hook cannot do this on its own (worker never prints; tested offline), so this needs a modified or
  broken hook script. A wrapper-side check (for example `printf %s "$out" | python3 -c 'import json,sys; json.load(sys.stdin)'`)
  would close it but adds an interpreter start and depends on the same interpreter that may be missing.
- **f**: the host persisted the full output to `<proj>/<session>/tool-results/*.txt`
  with the **raw token** (grep-confirmed), as before. The preview given to the model was
  redacted. Offline, a 4.5 MB hook payload yields the rejection (over the 4 MiB limit).
- Wrapper latency (offline, `sh -c` of the installed command, median of 5): 0.10 s for a small
  payload, 0.22 s at 1 MB, 0.56 s at 3.9 MB; the oversize rejection returns in about 0.12 s. A
  full headless run with the real hook took about 11 s versus about 9 to 10 s for others, dominated by
  the model and the user's other hooks.
- Cleanup: the one persisted session (`-private-tmp-krlive2-work`, fake token only) was deleted
  from `~/.claude/projects/`; no user or project settings were touched.
