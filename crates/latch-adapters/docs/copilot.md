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
| `subagentStop` / `SubagentStop` "fires when a subagent completes normally, before returning results to the parent". Claude-Code-style input: `hook_event_name: "SubagentStop"`, `session_id`, `timestamp`, `cwd`, `transcript_path`, `agent_id`, `agent_type`, `agent_name`, optional `agent_display_name`, `last_assistant_message`, `stop_reason` (always `end_turn`). In Copilot CLI's own spelling the text is `response`. The built-in `general-purpose` agent does not send it |
| A command hook has `bash` ("shell command for Unix"), `powershell` ("shell command for Windows"), `command` (used for both when the other two are missing) or `exec` (a program started without a shell, Copilot CLI only) |
| `notification` input: `sessionId`, `timestamp`, `cwd`, `hook_event_name: "Notification"`, `message`, `title`, `notification_type` (`shell_completed`, `shell_detached_completed`, `agent_completed`, `agent_idle`, `permission_prompt`, `elicitation_dialog`). It cannot decide anything |
| A `permissionRequest` event also exists and answers `{behavior, message, interrupt}`; its input is not documented |

## The design, and why

- **Latch writes its own file, `~/.copilot/hooks/latch.json`.** Copilot CLI
  reads every file in that directory, so no file of the user's is edited.
  Uninstalling removes the file.
- **Events are written as `PreToolUse`, `Stop` and `SubagentStop`**, the
  Claude Code spelling, plus `notification`. That spelling puts the event name in the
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
- **`SubagentStop`** is reported as a finished run with the text
  `Subagent <name> finished: <last message>`. The name is
  `agent_display_name` when the input has one, else `agent_name`. Nothing
  arrives for the built-in `general-purpose` agent, because Copilot CLI
  sends no such event for it. `agent_id` and `agent_type` go on the event.
- Capabilities: block, steer, edit arguments. Not cancel: the answer to
  `PreToolUse` has no field that ends the turn, so when the user stops the
  run on the phone only the next call is refused.
- Timeouts written: `timeoutSec` 600 for `PreToolUse`, 10 for the others.
- The input does not say whether autopilot or "allow all" is on, so
  `bypass_mode` is never set.

The file uses the `bash` key. On Windows Copilot CLI reads `powershell`
instead, so an install on Windows writes both: `bash` as everywhere, and
`powershell` as `& '<path of latch.exe>' hook copilot; exit 0`. The path
is in single quotes, where PowerShell expands nothing, and `; exit 0`
does what `|| true` does for `bash`. An install on another system leaves a
`powershell` value that is already there alone.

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
   `bash` key. For `powershell`: nothing was run on Windows. The line
   follows PowerShell's documented quoting. Not known: which PowerShell
   Copilot CLI starts and how, whether the hook input on standard input
   reaches a program started with `&`, and whether `; exit 0` gives exit
   code 0 when `latch.exe` is missing.
7. Whether an organisation's managed settings (`allowManagedHooksOnly`) stop
   user-level hooks. If so, `latch init` cannot help and should say so.
8. Whether a call inside a sub-agent reaches `PreToolUse`, and that
   `SubagentStop` written in a file in `~/.copilot/hooks/` gets the input
   described above.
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
