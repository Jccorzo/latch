# Factory Droid adapter: what is verified and what is not

This file records where each fact used by `src/droid/` comes from, which
design was chosen, and what still has to be checked against a real Droid.

**Read this first.** "Verified" below means "Factory's documentation says so,
in its public documentation repository at the commit given". Droid's source
code is not public and was not read. Nothing in this adapter has been run
against a real Droid. Everything that needs the real tool is listed under
[To verify](#to-verify).

## Sources

The public repository `Factory-AI/factory` at commit
`712696a1010f2b9e6ceb4f764d03eff4584624b2` (committed 2026-12-16), read on
2026-12-22: `docs/reference/hooks-reference.mdx`.

## Verified in the documentation

| Fact |
|:--|
| Hooks live in `hooks.json`: `~/.factory/hooks.json` for the user, `.factory/hooks.json` for a project |
| When `hooks.json` is absent, Droid reads the `hooks` key of the `settings.json` next to it. An older `hooks/hooks.json` keeps working until Droid next saves |
| The layout is Claude Code's: `{"hooks": {Event: [{matcher, hooks: [{type: "command", command, timeout}]}]}}`. `matcher` may be left out to match every tool |
| `timeout` is in seconds; the default is 60 |
| Events: `PreToolUse`, `PostToolUse`, `Notification`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `PreCompact`, `SessionStart`, `SessionEnd` |
| Input: `session_id`, `transcript_path`, `cwd`, `permission_mode` (`off`, `spec`, `auto-low`, `auto-medium`, `auto-high`), `hook_event_name`; tool events add `tool_name` and `tool_input` |
| `PreToolUse` answers `hookSpecificOutput.permissionDecision`: `allow` "bypasses the permission system", `deny` stops the call and its reason is shown to Droid, `ask` asks the user. `updatedInput` changes the tool's input |
| Exit code 0: JSON on standard output decides. Exit code 2: blocks, standard error goes to Droid. Other codes: shown to the user, and the call goes on |
| `Notification` fires when Droid needs permission, when input has been idle for 60 seconds, and for questions to the user. Its input has `message` |
| `Stop` input has `stop_hook_active` and no text of the answer |
| `SubagentStop` "runs when a sub-droid (Task tool call) has finished responding". The documentation gives one input for "Stop and SubagentStop": the common fields and `stop_hook_active`. Nothing names the sub-droid, and there is no text |
| Tool names: `Execute` (shell), `Create`, `Edit`, `Read`, `Grep`, `Glob`, `FetchUrl`, `WebSearch`, `Task`; MCP tools are `mcp__<server>__<tool>` |
| All matching hooks run in parallel; identical commands are run once |

## The design, and why

- **Every `PreToolUse` call is sent to `latchd`**, except the tool that asks
  the user a question.
- **Allow** prints `permissionDecision: "allow"`, which skips Droid's own
  prompt, with `updatedInput` when the arguments were changed on the phone.
  **Deny** prints `deny` with the user's words. **Ask** prints nothing, and
  Droid uses its own prompt.
- **`Notification`** is reported as "needs attention". **`Stop`** is reported
  as a finished run, without text, because the input has none.
- **`SubagentStop`** is reported as a finished run with the text
  `Subagent finished`. The input does not say which sub-droid it was or
  what it answered.
- Capabilities: block, steer, edit arguments, cancel. When the user stops the
  run on the phone, the hook adds `"continue": false` and `stopReason` to the
  refusal. The hooks reference says that Droid then stops processing and
  shows the reason to the user. **To verify** with a real Droid.
- The hook always exits with 0.
- Timeouts written: 600 seconds for `PreToolUse`, 10 for the others.
- `bypass_mode` is set when `permission_mode` is `auto-high`.

### Where the hooks are written

Writing a new `hooks.json` would switch off hooks a user keeps under the
`hooks` key of `settings.json`, because Droid reads that key only while
`hooks.json` is absent. `droid::settings_path` therefore returns the place
already in use: `hooks.json` when it exists, else the older
`hooks/hooks.json` when it exists, else `settings.json` when it has a `hooks`
key, else a new `hooks.json`.

## Tool names

| Droid | Sent to policy as |
|:--|:--|
| `Execute` | `Bash` |
| `Create` | `Write` |
| `FetchUrl` | `WebFetch` |
| `Edit`, `Read`, `Grep`, `Glob`, `WebSearch`, `Task` | unchanged |
| `mcp__<server>__<tool>` | unchanged |

Any other tool is sent under its own name. The documentation does not list
every tool, so there may be more that should be mapped.

## To verify

1. Everything, against a real Droid: this adapter has not been run with one.
2. That `allow` skips the prompt in every `permission_mode`, and what happens
   in `spec` mode.
3. That `auto-high` is the right mode to report as bypass, and whether Droid
   has a further "skip permissions" switch that the input does not show.
4. The name of the tool that asks the user a question. The documentation
   calls it "the AskUser tool"; the adapter assumes `tool_name` is `AskUser`.
5. That a `timeout` of 600 seconds is accepted.
6. That `settings.json` is plain JSON. If Droid accepts comments there, the
   installer will refuse such a file and say so.
7. The exact fallback order between `hooks.json`, `hooks/hooks.json` and
   `settings.json`, and what Droid's own "save" does to a file Latch edited.
8. Whether hooks run in `droid exec` (the non-interactive mode).
9. What `session_id` a `SubagentStop` input carries: the parent's or one of
   the sub-droid's own. The report is filed under whichever it is.
10. Windows. The installer writes the hook command quoted for a POSIX shell on
    every system, and nothing was run on Windows. How Droid starts a hook
    command there is not known. The Claude Code, Codex and Copilot CLI
    installers write a separate Windows form; this one does not yet.

## Sample payloads

The files in `tests/fixtures/droid/` follow the examples in
`docs/reference/hooks-reference.mdx`. None was captured from a running Droid.

| File | Basis |
|:--|:--|
| `pre_tool_use_create.json`, `post_tool_use.json`, `notification.json`, `stop.json` | The documentation's own examples, with paths shortened |
| `subagent_stop.json` | The `Stop` example with the event name changed, as the documentation gives one input for both |
| `pre_tool_use_execute.json`, `pre_tool_use_execute_auto_high.json` | Field names from the documentation; `tool_input` for `Execute` assumed |
| `pre_tool_use_mcp.json` | Tool name from the documentation; `tool_input` assumed |
| `pre_tool_use_ask_user.json` | Assumed, see item 4 above |
