# Claude Code adapter: what is verified and what is not

This file records where each fact used by `src/claude/` comes from.

**Read this first.** "Verified" below means "Claude Code's documentation says
so, on the page and date given". Nothing in this adapter has been run against
a live Claude Code session yet. The tests drive the hook with sample payloads
and a stand-in daemon. Everything that needs a real session is listed under
[To verify](#to-verify).

## Sources

All pages were read on 2026-12-22.

| Short name | Page |
|:--|:--|
| hooks | <https://code.claude.com/docs/en/hooks> (Hooks reference) |
| guide | <https://code.claude.com/docs/en/hooks-guide> |
| headless | <https://code.claude.com/docs/en/headless> |
| settings | <https://code.claude.com/docs/en/settings> |
| env | <https://code.claude.com/docs/en/env-vars> |
| setup | <https://code.claude.com/docs/en/setup> |

One thing was observed directly instead of read: `claude --version` printed
`2.1.355 (Claude Code)` on one Linux machine on 2026-12-22. No session was
started.

## Verified against the documentation

### Configuration

| Fact | Source |
|:--|:--|
| Hooks live under `hooks` in a settings file: one array of matcher groups per event, each group with a `hooks` array of handlers. | hooks, "Configuration" |
| The user's file is `~/.claude/settings.json`. `CLAUDE_CONFIG_DIR` moves the directory. | hooks, "Hook locations"; env |
| A command handler is `{"type": "command", "command": "..."}`. Without `args` the string is run by `sh -c` on macOS and Linux ("shell form"). With `args`, `command` is started directly ("exec form"). | hooks, "Command hook fields" |
| `timeout` is in seconds. The default for command hooks is 600. | hooks, "Common fields", "Timeouts" |
| A group with no `matcher` runs on every occurrence of the event. `Stop` has no matcher support at all. | hooks, "Matcher patterns" |
| A handler with a `Bash` matcher cannot allow or rewrite `Monitor` commands; one with no matcher can. | hooks, "Match Monitor commands" |
| Matching hooks for one event run in parallel. For `PreToolUse` the strictest answer wins: deny, then defer, then ask, then allow. | hooks, "Hook handler fields", "PreToolUse decision control" |
| `disableAllHooks: true` turns off the hooks in a settings file. Managed settings can also restrict hooks to managed ones (`allowManagedHooksOnly`). | hooks, "Disable or remove hooks", "Hook locations" |
| Edits to hooks in settings files "are normally picked up automatically by the file watcher". | hooks, "Disable or remove hooks" |

### Input

| Fact | Source |
|:--|:--|
| The event arrives as one JSON object on standard input. | hooks, "Hook input and output" |
| Common fields: `session_id`, `transcript_path`, `cwd`, `hook_event_name`, and on some events `permission_mode`. | hooks, "Common input fields" |
| `permission_mode` is one of `default`, `plan`, `acceptEdits`, `auto`, `dontAsk`, `bypassPermissions`. | hooks, "Common input fields" |
| Inside a subagent the input also has `agent_id` and `agent_type`. | hooks, "Common input fields" |
| `PreToolUse` adds `tool_name`, `tool_input`, `tool_use_id`. For `Bash` and `PowerShell` the command line is `tool_input.command`. | hooks, "PreToolUse input" |
| `Notification` adds `message`, an optional `title`, and `notification_type`. The documented example has no `permission_mode`. | hooks, "Notification input" |
| `Stop` adds `stop_hook_active`, `last_assistant_message`, `background_tasks`, `session_crons`. It does not fire on a user interrupt or an API error. | hooks, "Stop" |
| `SubagentStop` adds `agent_id`, `agent_type`, `agent_transcript_path`, `last_assistant_message`. It also fires for agents Claude Code runs for its own features, with `agent_type` empty when the session has no named agent. | hooks, "SubagentStop input" |
| A hook has no controlling terminal. `CLAUDECODE=1` is set in its environment. | hooks, "Hook input and output"; env |

### Output and exit codes

| Fact | Source |
|:--|:--|
| Exit 0 with one JSON object on standard output, and nothing else there, is how a hook gives a structured answer. | hooks, "JSON output", "Exit code 0" |
| Exit 0 with no output means the hook has no decision. The call goes through the normal permission flow. | hooks, "How a hook resolves" |
| For `PreToolUse` the answer is `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": ..., "permissionDecisionReason": ...}}` with `allow`, `deny`, `ask` or `defer`. | hooks, "PreToolUse decision control" |
| The reason of a `deny` is shown to the model. The reason of an `allow` goes to the debug log only. | hooks, "PreToolUse decision control" |
| `updatedInput` inside `hookSpecificOutput` replaces the tool's whole input object. With `allow` the changed call runs without a prompt. | hooks, "PreToolUse decision control" |
| `allow` does not override the user's deny or ask rules, and some prompts cannot be skipped by a hook. | hooks, "PreToolUse decision control"; guide, "Hooks and permission modes" |
| `AskUserQuestion` and `ExitPlanMode` skip their own prompt only when `allow` comes with `updatedInput`. Sending `ExitPlanMode` its own input back approves the plan. | hooks, "Tools that require user interaction", "ExitPlanMode" |
| Exit 2 blocks a `PreToolUse` call, even when the JSON says `allow`. | hooks, "Exit code output" |
| Any other exit code, or output that is not valid, is a "non-blocking error": the call goes ahead and the user sees a "hook failed" notice. `onFailure: "block"` changes that; Latch does not set it. | hooks, "Exit code output", "Block the action when a hook fails" |
| A `PreToolUse` command hook that reaches its timeout is cancelled and does not block the call. | hooks, "Timeouts" |
| `Notification` hooks cannot block; their exit code is ignored. | hooks, "Exit code 2 behavior per event" |

### Questions the whole adapter depends on

| Question | What the documentation says | Source |
|:--|:--|:--|
| How long can a hook block, and how is that raised? | 600 seconds by default for command hooks. The `timeout` field of the handler sets another value. No upper limit is stated. | hooks, "Timeouts" |
| Do hooks fire in headless (`-p`) mode? | Yes: `claude -p` loads hooks as an interactive session would, and does not wait for workspace trust. With `--bare` hooks do not run, and the page says `--bare` will become the default for `-p` in a later release. | headless, "Start faster with bare mode"; hooks, "Workspace trust" |
| Do hooks fire with `--dangerously-skip-permissions`? | Yes: "`PreToolUse` hooks fire before any permission-mode check, in every permission mode", and a `deny` holds in `bypassPermissions` mode. | guide, "Hooks and permission modes" |
| Do hooks fire for subagents? | Yes: hooks from settings files also run inside subagents, with `agent_id` and `agent_type` in the input. | hooks, "Hook locations" |

### Installation layout

| Fact | Source |
|:--|:--|
| The native installer makes `~/.local/bin/claude` a link to `~/.local/share/claude/versions/<version>`. | setup |
| `claude --version` prints the version first, as in `2.1.89 (Claude Code)`. | setup; observed |

## Decisions made in this adapter

- **Events.** The installer registers `PreToolUse`, `Notification`, `Stop` and
  `SubagentStop`. `PostToolUse` is not registered: the local protocol has no
  message for a finished tool call, and the daemon already sees every call
  through `PreToolUse`. The handler accepts a `PostToolUse` payload and does
  nothing.
- **Shell form, not exec form.** The command is written as one string,
  `<binary> hook claude`, quoted for a POSIX shell when the path needs it. A
  Claude Code that did not know `args` would run the binary with no
  arguments. The documentation does not say when `args` was added.
- **Timeouts.** `PreToolUse` gets `"timeout": 600`, the documented default,
  written out so the hook's own deadline (590 seconds) is known to be below
  it. The other hooks get `"timeout": 10` and a 6 second deadline. The hook
  sends `max_wait_ms` so that the daemon answers `ask` before the deadline.
  The reporting hooks are not marked `async`, because a headless run stops
  async hooks when it ends, and the end of a run is the event that matters.
- **`ask` prints nothing.** Claude Code then behaves as if no hook were
  there. The hook does not print `"permissionDecision": "ask"`, because that
  forces a prompt even for calls the user's own rules would allow.
- **Failing open.** Every failure ends with exit code 0 and no output. Note
  what that means in `bypassPermissions` mode: a call Latch could not decide
  runs without anyone being asked. The daemon is told about the mode
  (`bypass_mode`) and can choose to answer `deny` instead of `ask` there; the
  adapter cannot make that choice when the daemon is not reachable.
- **Edited arguments that cannot be used.** `updatedInput` must be a whole
  input object. If the daemon returns edited arguments that are not a JSON
  object, the hook prints a `deny` with an explanation. Running the unchanged
  call would run something the user did not approve.
- **`AskUserQuestion` is not gated.** It is a question, and an `allow` cannot
  answer it. `ExitPlanMode` is gated: `allow` sends the plan's input back,
  which approves the plan, and `deny` gives the model the user's feedback.
- **`bypass_mode`** is true only for `permission_mode: "bypassPermissions"`.
- **Repository and worktree.** `repo_name` is the directory name of the
  repository that holds `cwd` (for a linked worktree, of the main
  repository). `worktree` is the checked-out branch, or the linked
  worktree's name when `HEAD` is detached. Both are read from `.git` without
  running git.
- **Notifications.** `auth_success`, `elicitation_complete`,
  `elicitation_response` and `quota_auto_resume_fired` are dropped. All other
  types, known or new, are sent as `attention`.
- **`SubagentStop`** is sent as `run_complete` with the message starting
  `Subagent <type> finished`. Events with an empty `agent_type` are dropped.
  The local protocol has no way to mark an event as coming from a subagent,
  so the daemon can tell the two apart only by that message.
- **The log.** `<latch home>/logs/hooks.log`, readable by the user only,
  rotated to `hooks.log.1` at 1 MiB. It holds the event, the tool name, the
  verdict and errors. It never holds commands, arguments, reasons or message
  text.
- **Settings file.** Keys keep their order. White space is normalised to
  two-space indentation. A number written as `1e2` comes back as `100.0`. A
  backup named `settings.json.latch-backup` is written before the first
  change and never replaced. A file that is not valid JSON, or where `hooks`
  is not shaped as documented, is left alone and reported as an error.

## To verify

Each of these needs a real Claude Code session, or information the
documentation does not give.

1. **To verify:** the four answers in "Questions the whole adapter depends
   on" hold in practice: the hook is called, and a `deny` stops the call,
   in an interactive session, under `-p`, under
   `--dangerously-skip-permissions`, and for a tool call made by a subagent.
2. **To verify:** a `timeout` of 600 is honoured for the full ten minutes,
   and whether a larger value is accepted. No maximum is documented.
3. **To verify:** what the user sees in the terminal while the hook waits for
   the phone, and whether pressing `Esc` cancels the wait cleanly.
4. **To verify:** in a `-p` run with no permission host, a call that would
   prompt is denied (documented). So when Latch answers `ask` in such a run,
   the result is a denial by Claude Code, not a prompt. The documented way to
   answer at that point is a `PermissionRequest` hook, which this adapter
   does not handle yet.
5. **To verify:** an already running session picks up the hooks after
   `install` without a restart. The page says the file watcher "normally"
   does this.
6. **To verify:** in an interactive session, hooks are held back until the
   workspace trust dialog is accepted (documented), so the first tool calls
   in a new folder may not reach Latch.
7. **To verify:** `allow` with `updatedInput` runs the changed call without
   a prompt in each permission mode. The page describes extra rules for auto
   mode when `updatedInput` comes without a decision; Latch always sends it
   with `allow`.
8. **To verify:** `allow` with the unchanged input approves an `ExitPlanMode`
   plan.
9. **To verify:** whether a `Notification` fires while `AskUserQuestion`
   waits for an answer. If none does, the phone never learns that the agent
   is waiting on a question.
10. **To verify:** the input field names of the `Monitor` tool. Its command
    line is not copied into `command`; it is still inside `args`.
11. **To verify:** `PreToolUse` does not fire for `@` file mentions, for
    shell commands a skill injects while loading, or for `EndConversation`
    (documented). Latch does not see those.
12. **To verify:** in some setups a "mod" can approve a call that a
    `PreToolUse` hook denied (guide, "Hooks and permission modes"). What
    that means for a Latch `deny` has not been looked at.
13. **To verify:** the npm install layout assumed by version detection: the
    `claude` program is a link into a package directory whose `package.json`
    has the name `@anthropic-ai/claude-code`.
14. **To verify:** payloads from older Claude Code versions. Every field
    except `hook_event_name` is optional in the parser, but no old payload
    was tested.
15. **To verify:** Windows. The daemon client has no named-pipe transport
    yet, so the hook always fails open there. The shell-form command would
    also need different quoting when Claude Code runs hooks in PowerShell.
16. **To verify:** the `latch` binary keeps unwinding panics. If it were
    built with `panic = "abort"`, a bug would end the hook with a signal,
    which Claude Code treats as a non-blocking error and shows as a "hook
    failed" notice. The call would still go ahead.

## Sample payloads

The files in `tests/fixtures/claude/` are hook inputs used by the tests. They
were written by hand for this repository; none was captured from a running
session.

"Verified" means every field name and value type matches an example or a
field table on the hooks page. "Assumed" means the fields are documented one
by one, but the page shows no complete payload of this kind, so the
combination is a guess.

| File | Event | Status |
|:--|:--|:--|
| `pre_tool_use_bash.json` | `PreToolUse`, `Bash` | Verified |
| `pre_tool_use_write.json` | `PreToolUse`, `Write`, with `effort`, `model`, `context_window` | Assumed |
| `pre_tool_use_edit_bypass.json` | `PreToolUse`, `Edit`, in `bypassPermissions` mode | Assumed |
| `pre_tool_use_subagent.json` | `PreToolUse` inside a subagent | Assumed |
| `pre_tool_use_mcp.json` | `PreToolUse`, an MCP tool, with `mcp_server` | Assumed |
| `pre_tool_use_exit_plan_mode.json` | `PreToolUse`, `ExitPlanMode` | Assumed |
| `pre_tool_use_ask_user_question.json` | `PreToolUse`, `AskUserQuestion` | Assumed |
| `post_tool_use_write.json` | `PostToolUse`, `Write` | Verified |
| `notification_permission_prompt.json` | `Notification`, `permission_prompt` | Verified |
| `notification_idle_prompt.json` | `Notification`, `idle_prompt`, with `title` | Assumed (message text invented) |
| `notification_auth_success.json` | `Notification`, `auth_success` | Assumed (message text invented) |
| `stop.json` | `Stop` | Verified |
| `subagent_stop.json` | `SubagentStop` | Verified |
| `subagent_stop_internal.json` | `SubagentStop` with an empty `agent_type` | Assumed |
| `permission_request.json` | `PermissionRequest`, which the adapter ignores | Verified |
