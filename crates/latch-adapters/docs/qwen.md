# Qwen Code adapter: what is verified and what is not

This file records where each fact used by `src/qwen/` comes from, which
design was chosen, and what still has to be checked against a real Qwen Code.

**Read this first.** "Verified" below means "Qwen Code's documentation in its
repository says so, at the commit given". The implementation was not read,
and nothing in this adapter has been run against a real Qwen Code. Everything
that needs the real tool is listed under [To verify](#to-verify).

## Sources

The public repository `QwenLM/qwen-code` at commit
`ca5487e19d5a415befe58e7c7025c98c65b18034` (version 0.31.0), read on
2026-12-22: `docs/users/features/hooks.md` and
`packages/core/src/tools/tool-names.ts`.

## Verified in the documentation

| Fact |
|:--|
| Hooks are configured under `hooks` in `~/.qwen/settings.json` (user) or `.qwen/settings.json` (project), as groups with an optional `matcher` and a `hooks` list, as in Claude Code |
| A command hook has `type`, `command`, `name`, `timeout` and more. `timeout` is in seconds, default 60; a value of 1000 or more is read as milliseconds |
| `disableAllHooks` at the top level turns all hooks off; `hooks.disabled` lists single hooks |
| Project hooks need approval before they run; user hooks do not |
| Every input has `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `timestamp`, `permission_mode` (`default`, `plan`, `auto_edit`, `auto`, `yolo`) |
| `PermissionRequest` runs "when permission dialogs are displayed", with `tool_name`, `tool_input`, `permission_suggestions`; it answers `hookSpecificOutput.decision` with `behavior` `allow` or `deny`, `message`, `updatedInput` |
| `PreToolUse` runs before each tool call and answers `hookSpecificOutput.permissionDecision` `allow`, `deny` or `ask`, with `permissionDecisionReason` and `updatedInput` |
| A `PreToolUse` `allow` lets the call continue, but the usual permission checks and prompt still apply |
| A `PreToolUse` `ask` forces a confirmation, and becomes a refusal in a headless run |
| `Stop` has `last_assistant_message`; `Notification` has `message`, `title`, `notification_type` (`permission_prompt`, `idle_prompt`, `auth_success`) |
| `SubagentStop` runs "when subagent stops", with `agent_id`, `agent_type` (for example `Bash`, `Explorer`, `Plan`), `agent_transcript_path`, `last_assistant_message` and `stop_hook_active`; `Stop` "is not automatically remapped" for a subagent |
| Exit code 0: JSON on standard output decides. Exit code 2: blocking error, standard error goes to the model. Other codes: the call goes on, unless the hook sets `onFailure: "block"` |
| Tool names: `run_shell_command`, `edit`, `write_file`, `read_file`, `grep_search`, `glob`, `list_directory`, `web_fetch`, `web_search`, `todo_write`, `agent`, `skill`, `exit_plan_mode`, `ask_user_question`, `notebook_edit`, `lsp`; MCP tools are `mcp__<server>__<tool>` |

Qwen Code began as a fork of Gemini CLI. Its hooks are no longer Gemini
CLI's: the events, the field names and the answers are Claude Code's.

## The design, and why

The design is the same as the Codex adapter's.

- **`PermissionRequest` is always sent to `latchd`.** It fires exactly when
  Qwen Code would ask the user, and its answer replaces the dialog.
  Allow prints `behavior: "allow"`, with `updatedInput` when the arguments
  were changed on the phone. Deny prints `behavior: "deny"` with the user's
  words as `message`. Ask prints nothing, and Qwen Code shows its dialog.
- **`PreToolUse` is sent only in `yolo` mode.** With the dialog on, gating
  both events would ask twice about one call. In `yolo` mode there is no
  dialog, so `PreToolUse` is the only place to stop a call: deny prints
  `permissionDecision: "deny"`, a plain allow prints nothing, an allow with
  changed arguments prints `allow` with `updatedInput`.
- **`Stop`** is reported as a finished run with the last message.
  **`Notification`** is reported as "needs attention", except `auth_success`.
- **`SubagentStop`** is reported as a finished run with the text
  `Subagent <agent_type> finished: <last message>`, under the session the
  subagent ran in, with `agent_id` and `agent_type` on the event. This is the wording the Claude Code adapter uses.
- `ask_user_question` is not gated.
- Capabilities: block, steer, edit arguments, cancel. When the user stops the
  run on the phone, `PermissionRequest` is answered `deny` with
  `"interrupt": true`, and `PreToolUse` with `"continue": false` and
  `stopReason` and **no** deny: the documentation says that this stops the
  call and ends the turn, and `core/toolHookTriggers.ts` (main branch, read on
  2026-12-22) treats an answer that also denies as a plain denial.
  **To verify** with a real Qwen Code, both forms.
- The hook always exits with 0.
- Timeouts written: 600 seconds for the two gating hooks, 10 for the others.
- `bypass_mode` is set on events when `permission_mode` is `yolo`.

## Tool names

| Qwen Code | Sent to policy as |
|:--|:--|
| `run_shell_command` | `Bash` |
| `edit` | `Edit` |
| `write_file` | `Write` |
| `read_file` | `Read` |
| `list_directory` | `LS` |
| `glob` | `Glob` |
| `grep_search` | `Grep` |
| `web_fetch` | `WebFetch` |
| `web_search` | `WebSearch` |
| `todo_write` | `TodoWrite` |
| `notebook_edit` | `NotebookEdit` |
| `exit_plan_mode` | `ExitPlanMode` |
| `agent`, `skill`, `lsp` | `Agent`, `Skill`, `LSP` |
| `mcp__<server>__<tool>` | unchanged |

Any other tool is sent under its own name.

## To verify

1. Everything, against a real Qwen Code: this adapter has not been run with
   one.
2. Which name `tool_name` carries in hook input: the documentation's tool
   list uses `run_shell_command`, and its permission rules also accept
   `Bash`. Both are handled.
3. Whether `PermissionRequest` fires in `auto` and `auto_edit` modes for the
   calls those modes still ask about, and whether anything in `auto` mode
   runs without either hook giving Latch a say.
4. Whether `PermissionRequest` fires in a headless run (`-p`), or whether the
   call is refused before the hook runs.
5. That a `timeout` of 600 seconds is accepted.
6. That nothing printed, with exit code 0, leaves the dialog to the user.
7. The implementation: only the documentation was read.
8. Windows. The installer writes the hook command quoted for a POSIX shell on
   every system, and nothing was run on Windows. How Qwen Code starts a hook
   command there is not known. The Claude Code, Codex and Copilot CLI
   installers write a separate Windows form; this one does not yet.

## Sample payloads

The files in `tests/fixtures/qwen/` were written by hand from the field lists
in `docs/users/features/hooks.md`. None was captured from a running Qwen Code.

| File | Basis |
|:--|:--|
| `permission_request_shell.json`, `permission_request_edit.json` | Fields from the documentation; `tool_input` and `permission_suggestions` content assumed |
| `pre_tool_use_shell_yolo.json`, `pre_tool_use_shell_default.json`, `pre_tool_use_mcp_yolo.json` | Fields from the documentation; `tool_input` and `tool_use_id` assumed |
| `stop.json` | Fields from the documentation |
| `subagent_stop.json` | Fields from the documentation; the values are assumed |
| `notification_permission.json`, `notification_auth.json` | Fields and types from the documentation; message text assumed |
| `session_start.json` | Event name from the documentation; the rest assumed |
