# GitHub Copilot CLI adapter: what is verified and what is not

This file records where each fact used by `src/copilot/` comes from, which
design was chosen, and what still has to be checked against a real Copilot
CLI.

**Read this first.** "Verified" below means "GitHub's documentation says so,
in its public documentation repository at the commit given". Copilot CLI's
source code is not public and was not read. Nothing in this adapter has been
run against a real Copilot CLI. Everything that needs the real tool is listed
under [To verify](#to-verify).

## Sources

- The public repository `github/docs` at commit
  `c65064d4d39e40d1b3401e2b6cf331e7c415acc7` (2026-12-22):
  `content/copilot/reference/hooks-reference.md`. The documentation site could
  not be reached; this file is the source of that site's hooks reference.
- `changelog.md` in the public repository `github/copilot-cli`, latest entry
  1.0.129 (2026-12-18).

Both were read on 2026-12-22.

## Verified in the documentation

| Fact |
|:--|
| Copilot CLI reads every `*.json` file in `~/.copilot/hooks/` (or `$COPILOT_HOME/hooks/`), in a repository's `.github/hooks/`, and in a policy directory; and inline `hooks` in several settings files |
| A hooks file is `{"version": 1, "hooks": {event: [entry]}}`. An entry is `{type: "command", bash, powershell, command, cwd, env, timeoutSec, matcher}`. `timeoutSec` defaults to 30 |
| `disableAllHooks: true` in a file turns its hooks off |
| User-level hooks are not subject to the folder trust check that repository hooks are |
| Events can be written in lower camel case (`preToolUse`) or as in Claude Code (`PreToolUse`). With the second spelling the input has snake-case fields, `hook_event_name`, and Claude Code's tool names (`bash` becomes `Bash`, `view` becomes `Read`, `create` becomes `Write`, `edit` becomes `Edit`, and so on) |
| With the first spelling the input is `{sessionId, timestamp, cwd, toolName, toolArgs}` and has no event name |
| `preToolUse` answers, as top-level JSON: `permissionDecision` `allow`, `deny` or `ask`, `permissionDecisionReason`, `modifiedArgs`. No output means the default behaviour |
| "preToolUse hook permissionDecision 'allow' now suppresses the tool approval prompt" (changelog) |
| `ask` is refused in autopilot mode and by the cloud agent |
| **A `preToolUse` command that fails (crash, command not found, any non-zero exit code) denies the tool call**, even when it printed `allow`. A hook that times out does not |
| A hook cannot approve a request to leave the sandbox |
| `Stop` input: `hook_event_name`, `session_id`, `timestamp`, `cwd`, `transcript_path`, `stop_reason`, `stop_hook_active`. No text of the answer |
| `notification` input: `sessionId`, `timestamp`, `cwd`, `hook_event_name: "Notification"`, `message`, `title`, `notification_type` (`shell_completed`, `shell_detached_completed`, `agent_completed`, `agent_idle`, `permission_prompt`, `elicitation_dialog`). It cannot decide anything |
| A `permissionRequest` event also exists and answers `{behavior, message, interrupt}`; its input is not documented |

## The design, and why

- **Latch writes its own file, `~/.copilot/hooks/latch.json`.** Copilot CLI
  reads every file in that directory, so no file of the user's is edited.
  Uninstalling removes the file.
- **Events are written as `PreToolUse` and `Stop`**, the Claude Code
  spelling, plus `notification`. That spelling puts the event name in the
  input, which the hook needs to tell a call that is about to run from one
  that has run, and it gives Claude Code's tool names, which are the names
  Latch policy uses.
- **Only `PreToolUse` is gated**, not also `permissionRequest`: gating both
  would ask twice, and the input of `permissionRequest` is not documented.
- **Allow** prints `permissionDecision: "allow"`, with `modifiedArgs` when
  the arguments were changed on the phone. **Deny** prints `deny` with the
  user's words. **Ask** prints nothing: the word `ask` is refused in
  autopilot mode, and printing nothing leaves the decision to Copilot CLI.
- **The installed command ends in `|| true`.** Without it, a `latch` binary
  that was moved or removed would make the command fail, and Copilot CLI
  would refuse every tool call. With it, the command always succeeds and
  prints nothing, which means "no opinion". The hook itself also always exits
  with 0.
- **`Stop`** is reported as a finished run, without text. **`notification`**
  is reported as "needs attention" for `permission_prompt`,
  `elicitation_dialog` and `agent_idle`; the other types are about finished
  background work and are not passed on.
- Capabilities: block, steer, edit arguments. Not cancel.
- Timeouts written: `timeoutSec` 600 for `PreToolUse`, 10 for the others.
- The input does not say whether autopilot or "allow all" is on, so
  `bypass_mode` is never set.

The file uses the `bash` key. On Windows Copilot CLI uses `powershell`
instead; nothing is written for it yet.

## Tool names

With the event spelling Latch installs, Copilot CLI sends Claude Code's names
and nothing needs mapping. The table in the code is for input in Copilot
CLI's own spelling:

| Copilot CLI | Sent to policy as |
|:--|:--|
| `bash`, `powershell` | `Bash` |
| `view` | `Read` |
| `create` | `Write` |
| `edit`, `str_replace_editor`, `apply_patch` | `Edit` |
| `grep`, `rg` | `Grep` |
| `glob` | `Glob` |
| `web_fetch` | `WebFetch` |
| `web_search` | `WebSearch` |
| `update_todo` | `TodoWrite` |
| `task` | `Agent` |

Not mapped: MCP tools. The documentation does not say how their names look in
hook input, so they are sent as they arrive, and policy treats an unknown
name with care.

## To verify

1. Everything, against a real Copilot CLI: this adapter has not been run with
   one.
2. That a file in `~/.copilot/hooks/` may use the `PreToolUse` spelling and
   then gets the snake-case input with `hook_event_name`.
3. That `timeoutSec: 600` is accepted.
4. How MCP tool names look in the input.
5. Whether `tool_input` arrives as an object or as a string holding JSON. A
   third party saw a string in an older version; the adapter reads both.
6. That `|| true` behaves as intended in the shell Copilot CLI uses for the
   `bash` key, and what to write for `powershell`.
7. Whether an organisation's managed settings (`allowManagedHooksOnly`) stop
   user-level hooks. If so, `latch init` cannot help and should say so.
8. Whether a call inside a sub-agent reaches `PreToolUse`.
9. The Copilot cloud agent is out of scope: it runs on GitHub's machines.

## Sample payloads

The files in `tests/fixtures/copilot/` were written by hand from
`content/copilot/reference/hooks-reference.md`. None was captured from a
running Copilot CLI.

| File | Basis |
|:--|:--|
| `pre_tool_use_bash.json`, `pre_tool_use_edit.json` | Fields from the documentation's description of the Claude-Code-style input; `tool_input` assumed |
| `pre_tool_use_args_as_string.json` | Assumed, see item 5 above |
| `pre_tool_use_ask_user.json` | Tool name from the documentation's name table; `tool_input` assumed |
| `pre_tool_use_camel_case.json` | Fields from the documentation's camel-case input |
| `stop.json`, `subagent_stop.json` | Fields from the documentation |
| `notification_permission.json`, `notification_shell_completed.json` | Fields and types from the documentation; message text assumed |
