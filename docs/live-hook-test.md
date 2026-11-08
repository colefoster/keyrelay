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
