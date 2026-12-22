# Gemini CLI adapter: what is verified and what is not

This file records where each fact used by `src/gemini/` comes from, which
design was chosen, and what still has to be checked against a real Gemini CLI.

**Read this first.** "Verified" below means "the Gemini CLI repository says
so, in the file and at the commit given". Nothing in this adapter has been run
against a real Gemini CLI. The tests drive the code with hand-written payloads
and a stand-in daemon. Everything that needs the real tool is listed under
[To verify](#to-verify).

## Sources

The public repository `google-gemini/gemini-cli` at commit
`153967b395520a79fb9c1839eaa47c0fb73764c0` (committed 2026-12-21, version
0.76.0-nightly), read on 2026-12-22. The documentation site could not be
reached; the files under `docs/hooks/` in the repository were read instead.

| Short name | File |
|:--|:--|
| docs | `docs/hooks/index.md`, `docs/hooks/reference.md` |
| types | `packages/core/src/hooks/types.ts` |
| runner | `packages/core/src/hooks/hookRunner.ts`, `hookEventHandler.ts`, `hookSystem.ts` |
| scheduler | `packages/core/src/scheduler/scheduler.ts`, `hook-utils.ts` |
| tools | `packages/core/src/tools/definitions/base-declarations.ts`, `packages/core/src/tools/mcp-tool.ts` |
| settings | `packages/cli/src/config/settingsSchema.ts` |

## Verified in the repository

| Fact | Where |
|:--|:--|
| Hooks are configured under `hooks` in `settings.json`, as groups with an optional `matcher` and a `hooks` list of `{type: "command", command, name, timeout}` | docs, settings |
| `timeout` is in milliseconds, default 60000 | docs |
| `hooksConfig.enabled: false` turns all hooks off | settings |
| Hooks from the user's `~/.gemini/settings.json` run without the trust step that project hooks need | docs |
| `BeforeTool` input: `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `timestamp`, `tool_name`, `tool_input`, and `mcp_context` with `server_name` and `tool_name` for MCP tools | types |
| The input does not say which approval mode is on | types |
| `BeforeTool` runs before Gemini CLI's own policy check and confirmation | scheduler |
| `decision: "deny"` (or `"block"`) stops the call; `reason` is given to the model as the tool's error | scheduler, docs |
| `decision: "allow"` does not skip the confirmation | scheduler |
| `decision: "ask"` forces a confirmation, also in YOLO mode | scheduler |
| `hookSpecificOutput.tool_input` replaces the call's arguments; invalid arguments become a tool error | scheduler |
| Exit code 0: standard output is parsed as JSON. Exit code 2: block, with standard error as the reason. Other codes: a warning, and the call goes on | runner, docs |
| `AfterAgent` input has `prompt`, `prompt_response`, `stop_hook_active` | types |
| `Notification` input has `notification_type` (`ToolPermission`), `message`, `details`; it cannot decide anything | types, docs |
| Built-in tool names: `run_shell_command`, `write_file`, `replace`, `read_file`, `read_many_files`, `list_directory`, `glob`, `grep_search`, `web_fetch`, `google_web_search`, `write_todos`, `ask_user`, `enter_plan_mode`, `exit_plan_mode`, `invoke_agent` and others | tools |
| MCP tools are named `mcp_<server>_<tool>` | tools |

One difference between the two sources: the documentation says
`hookSpecificOutput.tool_input` "merges with and overrides" the arguments; the
scheduler assigns the new object as the arguments. The adapter always sends
the complete edited arguments, which is right under both readings.

## The design, and why

- **Every `BeforeTool` call is sent to `latchd`**, except `ask_user`, which
  is itself a question to the user.
- **Deny** prints `{"decision":"deny","reason":"..."}`. The reason is what
  the user typed on the phone, in the same wording the Claude Code adapter
  uses, and the model reads it.
- **Allow** prints nothing. An `allow` would change nothing: Gemini CLI goes
  on to its own checks either way.
- **Allow with changed arguments** prints `decision: "allow"` with
  `hookSpecificOutput.tool_input`.
- **Ask** (the daemon has no answer) prints nothing. The word `ask` is never
  printed: it would force a prompt even in YOLO mode, at a terminal nobody
  may be at.
- **`AfterAgent`** is reported as a finished run with the model's last text.
  **`Notification`** is reported as "needs attention".
- **A sub-agent that finishes is not reported: Gemini CLI has no such
  event.** The hooks reference lists `BeforeTool`, `AfterTool`,
  `BeforeAgent`, `AfterAgent`, `BeforeModel`, `BeforeToolSelection`,
  `AfterModel`, `SessionStart`, `SessionEnd`, `Notification` and
  `PreCompress`, and nothing for sub-agents.
- Capabilities sent to the daemon: block, steer, edit arguments, cancel. When
  the user stops the run on the phone, the hook adds `"continue": false` and
  `stopReason` to the refusal, which ends the whole agent loop (hooks
  reference; `shouldStopExecution` in the hook source). **To verify** with a
  real Gemini CLI.
- The hook always exits with 0. Exit code 2 would block, so it is never used.
- Timeouts written: 600000 ms for `BeforeTool`, 10000 ms for the other two.
  The hook's own deadlines end 10 and 2 seconds earlier.

### What the user has to know

Gemini CLI's hook can refuse but not approve. In the default approval mode, an
approval on the phone is followed by Gemini CLI's own confirmation at the
terminal. To approve from the phone alone, Gemini CLI has to run in its
auto-approve (YOLO) mode, with Latch as the only gate. In that setup a hook
that fails open (no daemon, a timeout) means the call runs without anyone
being asked. `latch init` should say so before offering it.

Because the input does not name the approval mode, events from this adapter
never have `bypass_mode` set.

## Tool names

| Gemini CLI | Sent to policy as |
|:--|:--|
| `run_shell_command` | `Bash` |
| `write_file` | `Write` |
| `replace` | `Edit` |
| `read_file`, `read_many_files` | `Read` |
| `list_directory` | `LS` |
| `glob` | `Glob` |
| `grep_search` | `Grep` |
| `web_fetch` | `WebFetch` |
| `google_web_search` | `WebSearch` |
| `write_todos` | `TodoWrite` |
| `enter_plan_mode`, `exit_plan_mode` | `EnterPlanMode`, `ExitPlanMode` |
| `invoke_agent` | `Agent` |
| MCP tool with `mcp_context` | `mcp__<server>__<tool>` |

Not mapped, sent under their own names: `activate_skill`, `update_topic`,
`complete_task`, `read_mcp_resource`, `list_mcp_resources`,
`get_internal_docs`, the `tracker_*` tools, and an MCP tool that arrives
without `mcp_context` (its name `mcp_<server>_<tool>` cannot be split
reliably when either part contains an underscore).

## To verify

1. Everything, against a real Gemini CLI: this adapter has not been run with
   one.
2. That a `timeout` of 600000 ms is accepted and honoured.
3. That printing nothing with exit code 0 is read as "no opinion" in the
   released version (the source says so).
4. What the model sees after a deny, word for word.
5. Whether `hookSpecificOutput.tool_input` replaces or merges in the released
   version.
6. Whether `mcp_context` is present for every MCP tool call.
7. Whether `AfterAgent` fires once per turn, and whether `Notification` fires
   for anything other than permission prompts.
8. The published documentation, which could not be read, and whether it
   promises anything about the stability of hooks.
9. Windows. The installer writes the hook command quoted for a POSIX shell on
   every system, and nothing was run on Windows. How Gemini CLI starts a hook
   command there is not known. The Claude Code, Codex and Copilot CLI
   installers write a separate Windows form; this one does not yet.

## Sample payloads

The files in `tests/fixtures/gemini/` were written by hand from the input
types in `packages/core/src/hooks/types.ts`. None was captured from a running
Gemini CLI.

| File | Basis |
|:--|:--|
| `before_tool_shell.json`, `before_tool_write.json` | Field names from `BeforeToolInput`; the content of `tool_input` is assumed |
| `before_tool_mcp.json` | Field names from `BeforeToolInput` and `McpToolContext`; values assumed |
| `before_tool_ask_user.json` | Tool name from the source; `tool_input` assumed |
| `after_agent.json` | Field names from `AfterAgentInput` |
| `notification.json` | Field names from `NotificationInput`; `details` assumed |
| `before_model.json` | Event name from the source; the rest assumed |
