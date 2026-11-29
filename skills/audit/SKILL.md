---
name: audit
description: Find credentials saved in Claude Code settings and permission rules ("don't ask again" approvals, env blocks) and show them masked.
disable-model-invocation: true
argument-hint: "[PATH ...]"
---

# Audit saved credentials

Run:

```sh
npx -y keyrelay@0.2.0 audit $ARGUMENTS
```

With no paths it checks this project's `.claude/settings.json` and `.claude/settings.local.json`,
`~/.claude/settings.json`, and in `~/.claude.json` the saved tool approvals and each MCP server's `env`,
`headers` (Authorization, API-key headers), and `args` (`--api-key VALUE`, `-e NAME=VALUE`). A directory argument is searched for
`.claude/settings*.json`. Values are always masked; exit code 1 means something was found.

For each finding, tell the user the file, the rule path, and whether the file is tracked by git. Recommend, in
this order: rotate the credential (it has been on disk in plain text, and on GitHub if the file was pushed),
delete the rule or value, and run the command through `keyrelay run --env NAME -- COMMAND` from now on. Do not
edit the settings file without the user's go, and never print an unmasked value.
