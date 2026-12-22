# Goose adapter: what is verified and what is not

This file records where each fact used by `src/goose/` comes from, which
design was chosen, and what still has to be checked against a real Goose.

**Read this first.** "Verified" below means "the Goose repository says so, in
the file and at the commit given". Nothing in this adapter has been run
against a real Goose. Everything that needs the real tool is listed under
[To verify](#to-verify).

## Sources

The public repository `block/goose` at commit
`5e5728c80f64f8e89188adf3be82a3765d0f0f6f` (committed 2026-12-22), read on
2026-12-22.

| Short name | File |
|:--|:--|
| docs | `documentation/docs/guides/context-engineering/hooks.md` |
| hooks | `crates/goose/src/hooks/mod.rs` |
| plugins | `crates/goose/src/plugins/discovery.rs` |
| example | `examples/plugins/hello-hooks/` |

## Verified in the repository

| Fact | Where |
|:--|:--|
| Hooks are read from plugins: directories under `~/.agents/plugins/` and the project's `.agents/plugins/`, each with a `plugin.json` and a `hooks/hooks.json` | docs, plugins, example |
| `hooks.json` is `{"hooks": {Event: [{matcher, hooks: [{type: "command", command, timeout, on_failure}]}]}}`. `matcher` is a regular expression; leaving it out matches everything | docs, hooks |
| `timeout` is in seconds, default 30, with no upper limit in the code | hooks |
| A settings file may list `enabledPlugins`; when it does, a plugin that is not listed is not loaded | plugins |
| Input on standard input: `event`, `session_id`, `matcher_context`, `tool_call_id`, `tool_name`, `tool_input`, `working_dir`; `Stop` has `last_assistant_message` | hooks |
| `PreToolUse`: exit code 2 denies with standard error as the reason. `{"decision":"block","reason":...}` on standard output denies whatever the exit code. Exit code 0 with empty output or `{"decision":"allow"}` allows. Anything else is a failed hook, and the call goes on unless the entry has `on_failure: "block"` | hooks |
| "Allow" means the call goes on to Goose's own approval mode. A hook cannot approve past it and cannot change the arguments | docs, hooks |
| After a deny the model is told the call was denied by a policy hook, with the reason, and not to retry | docs |
| Built-in tool names: `shell`, `write`, `edit`, `tree`, `read_image`. Tools of an extension are named `<extension>__<tool>` | docs |

## The design, and why

- **Latch installs a plugin of its own**, `~/.agents/plugins/latch/`, with a
  `plugin.json` that names it and a `hooks/hooks.json`. No file of the user's
  is edited. Uninstalling removes the plugin directory, unless the user put
  other files into it.
- **Every `PreToolUse` call is sent to `latchd`.**
- **Deny** prints `{"decision":"block","reason":"..."}` with the user's
  words. **Allow** and **Ask** print nothing: both mean "go on to Goose's own
  approval mode".
- **Allow with changed arguments** is turned into a block that says the
  change could not be applied. Goose's hooks cannot change arguments, and
  running the unchanged call would run something the user did not approve.
- **`Stop`** is reported as a finished run with the last message.
- **A sub-agent that finishes is not reported: Goose has no such event.**
  The events in its source are `PreToolUse`, `PreToolUseResult`,
  `PostToolUse`, `PostToolUseFailure`, `SessionStart`, `SessionEnd`,
  `UserPromptSubmit`, `BeforeReadFile`, `AfterFileEdit`,
  `BeforeShellExecution`, `AfterShellExecution` and `Stop`.
- Capabilities: block, steer. Not edit arguments, not cancel.
- The hook always exits with 0 and prints either nothing or a `block`
  object, the two outputs Goose accepts.
- Detection looks for the `goose` program and for `~/.config/goose`. The
  `~/.agents` directory is shared with other tools and does not show that
  Goose is installed.
- Timeouts written: 600 seconds for `PreToolUse`, 10 for `Stop`.
- Goose does not tell the hook which approval mode is on, so `bypass_mode` is
  never set.

### What the user has to know

Goose's hook can refuse but not approve. With Goose's approval mode on, an
approval on the phone is followed by Goose's own question at the terminal. To
approve from the phone alone, Goose has to run in its auto-approve mode, with
Latch as the only gate; a hook that fails open then means the call runs
without anyone being asked.

## Tool names

| Goose | Sent to policy as |
|:--|:--|
| `shell` | `Bash` |
| `write` | `Write` |
| `edit` | `Edit` |
| `tree` | `LS` |
| `read_image` | `Read` |
| `<extension>__<tool>` | `mcp__<extension>__<tool>` |

Any other tool is sent under its own name.

## To verify

1. Everything, against a real Goose: this adapter has not been run with one.
2. Whether built-in tools arrive as `shell` or with an extension prefix such
   as `developer__shell`. With a prefix they would be sent as
   `mcp__developer__shell` and policy would not see them as shell commands.
3. That a plugin with only `plugin.json` and `hooks/hooks.json` is loaded, and
   which fields `plugin.json` must have.
4. That Goose's interface stays usable while a hook waits up to 600 seconds.
5. What happens when the user has an `enabledPlugins` list: Latch's plugin
   would have to be added to it, which the installer does not do.
6. Whether hooks run in `goose run` (the non-interactive mode) and in the
   desktop app.
7. The "Open Plugins" specification the source refers to was not read.
8. Windows. The installer writes the hook command quoted for a POSIX shell on
   every system, and nothing was run on Windows. How Goose starts a hook
   command there is not known. The Claude Code, Codex and Copilot CLI
   installers write a separate Windows form; this one does not yet.

## Sample payloads

The files in `tests/fixtures/goose/` were written by hand from the
`HookContext` type in `crates/goose/src/hooks/mod.rs`. None was captured from
a running Goose.

| File | Basis |
|:--|:--|
| `pre_tool_use_shell.json`, `pre_tool_use_write.json` | Field names from `HookContext`; tool arguments from the documentation |
| `pre_tool_use_extension.json` | Field names from `HookContext`; the tool name follows the documented pattern; arguments assumed |
| `stop.json`, `session_start.json` | Field names from `HookContext` |
