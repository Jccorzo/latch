# Claude Code adapter: what is verified and what is not

This file records where each fact used by `src/claude/` comes from.

**Read this first.** Two words are used with a fixed meaning.

- **Verified** means "Claude Code's documentation says so, on the page and
  date given".
- **Observed** means "seen in a real run of Claude Code 2.1.355 on Linux on
  2026-12-22". The runs are described under [Real runs](#real-runs). An
  observation holds for that version, that system and the cases that were
  run. It says nothing about macOS, Windows or other versions. The one
  exception is [Following a session](#following-a-session): those runs were
  made with 2.1.358 on macOS.

What neither covers is listed under [To verify](#to-verify).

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

## Real runs

Claude Code `2.1.355 (Claude Code)` was run 15 times on one Linux machine on
2026-12-22, with its smallest model (`haiku`), in an empty temporary project
with its own project settings file and a temporary configuration directory.
13 runs used `claude -p`. 2 runs were interactive, driven through a
pseudo-terminal by a script, to see the screen.

- **Recording runs.** Hooks that only saved their input were registered for
  every event. That gave the payloads now under `tests/fixtures/claude/` (see
  [Sample payloads](#sample-payloads)).
- **Runs with the real stack.** `latchd`, `latch-dev-relay` and a paired
  `latch-testphone` were started, the hooks were installed by `latch init`,
  and the test phone approved, denied or steered. These runs are now the
  script `verify/claude-code.sh` at the root of the repository; `verify/README.md`
  says how to repeat them.
- **Timing runs.** Hooks that sleep were registered with a short `timeout`.

Each case was run once, with one model. A different model may word its tool
calls differently, but the hook behaviour does not depend on the model.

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

All four answers were also seen in real runs, except that `--bare` was not
tried. See [Observed in real runs](#observed-in-real-runs).

### Installation layout

| Fact | Source |
|:--|:--|
| The native installer makes `~/.local/bin/claude` a link to `~/.local/share/claude/versions/<version>`. | setup |
| `claude --version` prints the version first, as in `2.1.89 (Claude Code)`. | setup; observed: `2.1.355 (Claude Code)` on standard output |

Observed on the machine of the real runs: neither documented layout. There
`claude` is a link to `<directory>/bin/claude`, with no `versions`
directory and no `package.json` above it. The file system says nothing
about the version on such an install.

## Observed in real runs

Every row was seen with Claude Code 2.1.355 on Linux. "Stack" means a run
with the real daemon, relay and test phone.

### Input

| Observation | Run |
|:--|:--|
| Every field name the adapter reads is the name Claude Code sends: `session_id`, `cwd`, `hook_event_name`, `permission_mode`, `tool_name`, `tool_input`, `agent_id`, `agent_type`, `message`, `title`, `notification_type`, `last_assistant_message`. No type in `src/claude/input.rs` had to change. | recording |
| Fields the documentation's examples do not all show: `prompt_id` on every event but `SessionStart`; `effort` (`{"level": ...}`), `model` and `context_window` (`{"context_window_size": ...}`) on tool and stop events. The adapter ignores them. | recording |
| `permission_mode` is `default` in a normal run and `bypassPermissions` under `--permission-mode bypassPermissions`. `Notification`, `SessionStart`, `SessionEnd` and `SubagentStart` carry no `permission_mode`. | recording |
| `tool_input` is `{command, description}` for `Bash`, `{file_path, content}` for `Write`, `{file_path, old_string, new_string, replace_all}` for `Edit`, `{file_path}` for `Read`. | recording |
| The tool that starts a subagent is named `Agent`. Calls made inside the subagent carry `agent_id` and `agent_type` (`general-purpose`), and the main session's `session_id`. | recording |
| `PermissionRequest` input has `tool_name`, `tool_input` and `permission_suggestions`, and no `tool_use_id`. | recording |
| `Notification` of type `permission_prompt` has the message `Claude needs your permission` and no `title`. It came 6 seconds after the permission dialog appeared. Type `idle_prompt` has `Claude is waiting for your input`, no `title`, and came 60 seconds after the reply. | interactive |
| No `Notification` fires in a `-p` run. | recording, stack |
| `SubagentStop` has `agent_transcript_path`, `last_assistant_message`, `stop_hook_active`, `background_tasks` and `session_crons`. | recording |

### When hooks run

| Observation | Run |
|:--|:--|
| Hooks from the project settings file run under `claude -p`. | recording |
| `PreToolUse` fires for every tool call, also for the ones Claude Code allows by itself (`Read`, `echo hello`). | recording |
| `PreToolUse` fires under `--permission-mode bypassPermissions`. | stack |
| `PreToolUse` fires for a tool call made by a subagent, and for the `Agent` call that starts it. | stack |
| In an interactive session no hook runs before the workspace trust dialog is accepted. `SessionStart` ran right after it was. | interactive |
| A hook added to the project settings file while a session runs is used from the next prompt on, without a restart. | interactive |
| `PermissionRequest` fires when Claude Code is about to ask the user. In a `-p` run it fires just before Claude Code refuses the call. It does not fire for calls that need no permission (`Read`, `echo hello`), and not for a call that a `PreToolUse` hook allowed or denied. | recording, stack |
| A `-p` run in a new directory runs hooks at once. It shows no trust dialog. | recording |

### What an answer does

| Observation | Run |
|:--|:--|
| `PreToolUse` `allow` runs a call that the `-p` run would otherwise refuse (`touch <file>`). The model gets the tool's normal result. | stack |
| `PreToolUse` `deny` stops the call in default mode, in `bypassPermissions` mode and inside a subagent. The model receives `PreToolUse:Bash hook error: <reason>`, and acts on the text of a steer. | stack |
| `PreToolUse` `allow` with `updatedInput` runs the changed command and not the original. `PostToolUse` then shows the changed input. The model is not told that the input changed, and reported the original command as done. | stack |
| No output from `PreToolUse` leaves the call to Claude Code. In a `-p` run a call that needs permission is then refused by Claude Code ("... but you haven't granted it yet"), and the model sees that refusal. So an `ask` from Latch in a `-p` run is a refusal, never a prompt. | stack |
| `PermissionRequest` `{"decision": {"behavior": "allow"}}` runs the call, in a `-p` run too. | stack |
| `PermissionRequest` `{"decision": {"behavior": "deny", "message": ...}}` stops the call. The model receives the message alone, with no "hook error" in front. | stack |
| `PermissionRequest` `allow` with `updatedInput` runs the changed command. | stack |
| With the daemon stopped the hook ends in about 30 ms with no output, and Claude Code goes on as if no hook were installed. | stack |

### Waiting, timeouts and the screen

| Observation | Run |
|:--|:--|
| A hook that waits for the phone holds the tool call for as long as it waits. A wait of 60 seconds was seen, ended by the daemon's own time limit. | stack |
| At the handler's `timeout` Claude Code sends the hook `SIGTERM`, records the outcome `cancelled`, and goes on as if the hook had printed nothing. Seen with `timeout: 3`: the signal came after 3.0 seconds. An answer printed later is not used. | timing |
| A `timeout` of 86400 on a `Stop` hook was accepted and the hook ran. Whether a wait that long is really allowed was not tested. | timing |
| While a `PreToolUse` hook waits, an interactive session shows a line like `running PreToolUse hook · 3s` under the spinner, and no dialog. `Esc` ends the wait: the hook gets `SIGTERM`, the call does not run, and the session asks what to do instead. | interactive |
| While a `PermissionRequest` hook waits, an interactive session shows its normal permission dialog at the same time. `Esc` in the dialog sends the hook `SIGTERM` and the call does not run. | interactive |

## Following a session

To say that an agent works, or that it stopped, the daemon has to hear of every
way in which a turn can end. What follows was seen on 2026-12-24 with Claude
Code 2.1.358 on macOS, in about 95 short sessions in temporary folders with
settings of their own, driven through a pseudo-terminal. A small program stood in
for the model, so what the "model" said was fixed. Two sessions used 2.1.334.

### Which events come

| What happens | Events, in order |
|:--|:--|
| A normal turn | `UserPromptSubmit`, `PreToolUse` and `PostToolUse` for each call, `PostToolBatch` after the calls of one step, `Stop`. All but `SessionStart` have a `prompt_id`, which names the turn |
| `Esc` or `Ctrl+C` while the agent works | `Interrupt`, about 0.1 seconds later. No `Stop` |
| "No" or `Esc` in a permission dialog | `Interrupt` with the reason `permission_denied`. In a sub-agent there is none: a `PostToolBatch` and a `SubagentStop` come instead |
| "No" with a text for the agent | `PostToolBatch`, and the turn goes on |
| The model cannot be reached | `StopFailure`. No `Stop` |
| The terminal is closed, or `SIGTERM` | `SessionEnd` with the reason `other`, 0.3 to 0.5 seconds later. No `Stop` and no `Interrupt` |
| `/exit`, `Ctrl+D` twice | `SessionEnd` with `prompt_input_exit` |
| `/clear` | `SessionEnd` with `clear`, and a new session id after it |
| `kill -9` | Nothing |
| A command is still running in the background when the turn ends | `Stop`, with the command in `background_tasks` (`"type": "shell"`). Its end wakes the session: `UserPromptSubmit` and later `Stop` |
| A command runs for more than two minutes | It is moved to the background, and a `Stop` follows |
| A sub-agent in the background | `Stop` lists it in `background_tasks` while it works. `SubagentStop` still lists the one that has just stopped. Then the session is woken, as above |
| `Esc` while a sub-agent works in the foreground | `Interrupt`, and **no** `SubagentStop` |
| `Esc` while one works in the background | `Interrupt`. The sub-agent goes on and later wakes the session |
| The user types a prompt while the agent works | `UserPromptSubmit` at once, with the `prompt_id` of the turn that runs. The prompt is taken in at the end of a step, or it begins a turn of its own after `Stop` or `Interrupt`. That turn has a new `prompt_id` and **no** `UserPromptSubmit` |
| A command after `!` | No `UserPromptSubmit`. A `Stop` at the end |
| `/compact` | `PreCompact`, and a `SubagentStop` with an empty `agent_type`. No `Stop` |
| Another `Stop` hook sends the agent on | `Stop`, and at the end a second `Stop` with `stop_hook_active` |
| Nothing for 60 seconds after `Stop` | `Notification` of type `idle_prompt` |

### Questions

`PermissionRequest` comes about 0.1 seconds after the `PreToolUse` of the same
call, and has no `tool_use_id`. It fires in the default mode, in `auto`, and for
`AskUserQuestion` in `bypassPermissions` mode too. Under `-p` it fires and the call
is refused at once. Several can be open at the same time.

**"Yes" has no event.** The next one comes when the call is over. So the end of a
question can be seen for tools that end the moment they are allowed:
`AskUserQuestion`, `ExitPlanMode`, `Edit`, `Write`, `NotebookEdit` and `Read`. For a
command, an MCP tool or a web request it cannot: the next event comes after it ran.
A `touch` that was allowed and a `sleep 12` that was allowed look the same as an open
question until then. The adapter says so with each question (`answered_by`), and
after a minute the daemon says that it does not know.

### An event that Claude Code does not know

`Interrupt` in the settings of version 2.1.334, which does not have it: each start of
an interactive session shows a dialog "Settings Warning" that has to be answered. So
the installer writes the seven events of this section only for a version that has
them all, 2.1.335 or later (`FOLLOW_SINCE`), and `latch init` takes them away again
when it finds an older one.

### Tried with the real daemon

45 sessions with the built `latch` and `latchd`, one for each row above and for
mixtures of them. `latch status` was right in each: "at work" while the agent
worked, "asked something" for the questions whose end can be seen, "not known" for an
open question about a command after a minute, and "none at work" five seconds after
the end. After `kill -9` it goes on saying "at work" until 15 minutes without a sign
have passed; that was checked in a test with a moved clock. With 2.1.334, and with
hooks that were missing, it named Claude Code as not followed.

### To verify

- Windows and Linux, for all of this section.
- A session that runs an older Claude Code than the one on `PATH`. The version is
  that of the program that is found, so such a session counts as followed, and its
  interrupts are not heard. After 15 minutes it reads as not known.
- Hooks in a managed settings file, in a plugin or given with `--settings`. The adapter
  looks at the user's file and at the two of the project, so these sessions count as
  not followed.

## Decisions made in this adapter

- **Events.** By default the installer registers `PreToolUse`,
  `Notification`, `Stop` and `SubagentStop`, and `PreToolUse` asks the daemon
  about every tool call. For a Claude Code of 2.1.335 or later it also registers
  the events that only report ([Following a session](#following-a-session)).
  `PostToolUse` is not registered: `PostToolBatch` says once for all calls of a
  step that they are over, and the daemon already sees every
  call through `PreToolUse`. The handler accepts a `PostToolUse` payload and
  does nothing. See [PreToolUse or PermissionRequest](#pretooluse-or-permissionrequest)
  for why `PermissionRequest` asks nobody by default: it reports that Claude Code
  shows a question.
- **No decision depends on what lies in a project.** A gating hook reads its input
  first. Then it looks at what is good to know beside it: the version of Claude Code,
  whether the session is followed, the repository and the branch. For that it opens
  files that the project chose, so it opens regular files only, up to a size, and never
  waits for a pipe or a device. Each look has a time limit, one or two and a half
  seconds, on a thread of its own. Whatever goes wrong there, the call is
  asked about, without the version or the branch and as a session that is not followed.
- **A report never holds anything up.** The hook of a reporting event sends one
  line, waits for `ok` for a moment, prints nothing and ends with 0, whatever
  comes back. Together they start more processes: one for each prompt, each step
  and each question. A prompt's text and a tool's result arrive in the hook's input
  and go no further: neither the daemon nor the log gets them.
- **Shell form away from Windows, exec form on Windows.** Away from
  Windows the command is written as one string, `<binary> hook claude`,
  quoted for a POSIX shell when the path needs it. A Claude Code that did
  not know `args` would run the binary with no arguments, and the
  documentation does not say when `args` was added, so the shell form is
  kept where it works. On Windows it does not: POSIX quoting is wrong for
  both `cmd.exe` and PowerShell. There the installer writes
  `{"type": "command", "command": "C:\\...\\latch.exe", "args": ["hook", "claude"], "timeout": 600}`,
  which Claude Code starts without a shell, so nothing needs quoting.
  Install, update and uninstall recognise a Latch entry in either form. An
  entry in the other form is rewritten into the platform's form, and `args`
  is removed only when the form being written has none. The exec form has
  not been run anywhere; see item 13 under [To verify](#to-verify).
- **The version.** `detect_in` looks only at the file system: the
  `versions` directory of the native installer, or a `package.json` above
  the program. Where that finds nothing, `detect` runs `claude --version`
  for at most 2 seconds and reads standard output only. `latch hook claude`
  calls `detect` on every hook call, so the answer is kept in
  `<latch home>/cache/claude-version.json` together with the program's
  path, size and modification time: a version for a day, "no version" for
  an hour, and neither once the program file changes. Observed: on the
  machine of the real runs this gives `2.1.355`.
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
- **One odd field does not cost the call.** A field that only describes the
  call (`session_id`, `cwd`, `permission_mode`, the message of a
  notification, and so on) with a value of the wrong type is treated as
  missing, and the call is still sent to the daemon. `hook_event_name`,
  `tool_name` and `tool_input` are read strictly: when one of them is not
  what it should be, Latch does not know what is being asked, logs "the
  hook input is not understood" and leaves the call to Claude Code. The
  other hook adapters follow the same rule.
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
- **Subagents.** Events raised inside a subagent carry its `agent_id` and
  `agent_type`, under the main session's id. A session that itself runs as a
  named agent has an `agent_type` and no `agent_id`; it is not marked.
- **Stopping the run.** When the user stops a run on the phone, the daemon
  says so in the answer to the session's next call. The hook then denies the
  call and ends the turn: `"continue": false` with `stopReason` for
  `PreToolUse`, `"interrupt": true` for `PermissionRequest`. Inside a
  subagent this ends the subagent only (hooks, "JSON output"). **To verify**
  with a real Claude Code, both forms.
- **The log.** `<latch home>/logs/hooks.log`, readable by the user only,
  rotated to `hooks.log.1` at 1 MiB. It holds the event, the tool name, the
  verdict and errors. It never holds commands, arguments, reasons or message
  text.
- **Settings file.** Keys keep their order. White space is normalised to
  two-space indentation. A number written as `1e2` comes back as `100.0`. A
  backup named `settings.json.latch-backup` is written before the first
  change and never replaced. A file that is not valid JSON, or where `hooks`
  is not shaped as documented, is left alone and reported as an error.

## PreToolUse or PermissionRequest

Claude Code has two events at which a hook can decide a tool call. Both were
run for real, and the adapter handles both.

| | `PreToolUse` | `PermissionRequest` |
|:--|:--|:--|
| Fires | before every tool call, in every mode | only when Claude Code is about to ask the user |
| In `bypassPermissions` mode | fires | expected not to fire: nothing asks there (not observed) |
| Calls Claude Code allows by itself | seen by the hook | not seen |
| The user's own allow rules | the hook is asked first | expected to be respected: a call a rule allows needs no prompt (not tested with a rule) |
| Interactive session while the hook waits | spinner line, no dialog | the normal dialog is on the screen as well |
| Text of a denial, as the model gets it | `PreToolUse:Bash hook error: <reason>` | `<reason>` |
| Changed arguments | `updatedInput` | `updatedInput` |

Rows marked "expected" follow from what the event is for and were not run;
they are item 17 under [To verify](#to-verify). Every other row was observed.

`PermissionRequest` is the better place for "approve from the phone": the
phone is asked exactly when a person would have been asked, the person at the
desk can still answer in the terminal, and the user's own rules keep working.
`PreToolUse` is the only place for "enforce Latch's policy": it is the only
event in `bypassPermissions` mode, and the only one that sees calls Claude
Code would allow without asking.

The adapter therefore has two ways of asking, chosen with `HookEnv::gate_on`
and installed with `install_with`:

- `GateOn::EveryToolCall` (the default). The daemon is asked from
  `PreToolUse` for every call. `PermissionRequest` only reports.
- `GateOn::PermissionPrompts`. The daemon is asked from `PermissionRequest`.
  `PreToolUse` stays registered, and asks the daemon only in
  `bypassPermissions` mode, where nothing else would. Sessions are not followed
  then, because this hook cannot also report.

**The default stays `EveryToolCall`**, for these reasons:

1. It is the arrangement that was run end to end with the real stack in
   every case: allow by policy, approve, deny, steer, changed arguments,
   daemon stopped, time limit, bypass mode, subagent. The other arrangement
   passed one run of four steps.
2. Under `PermissionPrompts`, outside bypass mode, Latch's policy is not
   applied to calls Claude Code allows by itself. A Latch rule that denies a
   command would do nothing for a command the user's own rules allow.
3. Registering both events with a full question on each would ask the phone
   twice for one call whenever the first answer is "no decision": after the
   daemon's time limit, and when the user has an `ask` rule.
4. `latch hook claude` and `latch init` do not yet have a setting that
   selects the other way.

The cost of the default is known: with a daemon that sends medium-risk calls
to the phone, every `Write` and `Edit` goes to the phone while the user is
away, including the ones the user's own rules or `acceptEdits` mode would
have allowed; and a person at the desk sees a spinner, not a dialog, while
the phone is asked.

**To verify, and the next step:** the arrangement that fits both jobs is
`PreToolUse` for policy only (deny what the policy denies, never send to the
phone) and `PermissionRequest` for the phone. The local protocol cannot
express the first half: a `gate` that waits may go to the phone, and an
`observe_only` one, which never does, must not be used by an adapter that can
hold the call back. It needs a way to ask "what does the policy alone say".
Until then `PermissionPrompts` is the closest, with the gap named in reason 2.

## To verify

Each of these needs a real Claude Code session that was not run, another
system, or information the documentation does not give. What was run is under
[Observed in real runs](#observed-in-real-runs).

1. **To verify:** a `deny` stops the call in an interactive session. The
   hook was seen to be called there and to hold the call, but the only
   interactive answers tried were "no answer" and `Esc`. The denial itself
   was observed under `-p`, in bypass mode and in a subagent.
2. **To verify:** a `timeout` of 600 is honoured for the full ten minutes.
   Observed: a `timeout` of 3 ends the hook after 3.0 seconds, a wait of 60
   seconds is not cut short, and a value of 86400 is accepted in the file.
   No maximum is documented.
3. **To verify:** a hook's `allow` or `deny` on `PermissionRequest` closes
   the dialog that an interactive session shows at the same time. The dialog
   was seen next to a waiting hook; the hook's answer was only tried in `-p`
   runs.
4. **To verify:** `allow` with `updatedInput` runs the changed call without
   a prompt in `acceptEdits`, `plan`, `auto` and `dontAsk` mode. Observed in
   `default` mode only. The page describes extra rules for auto mode when
   `updatedInput` comes without a decision; Latch always sends it with
   `allow`.
5. **To verify:** `allow` with the unchanged input approves an `ExitPlanMode`
   plan. No run used plan mode.
6. **To verify:** whether a `Notification` fires while `AskUserQuestion`
   waits for an answer. If none does, a phone gets no notification that the
   agent is waiting on a question. The daemon knows it from `PermissionRequest`,
   which was seen to fire ([Questions](#questions)).
7. **To verify:** the input field names of the `Monitor` tool. Its command
   line is not copied into `command`; it is still inside `args`.
8. **To verify:** `PreToolUse` does not fire for `@` file mentions, for
   shell commands a skill injects while loading, or for `EndConversation`
   (documented). Latch does not see those.
9. **To verify:** in some setups a "mod" can approve a call that a
   `PreToolUse` hook denied (guide, "Hooks and permission modes"). What
   that means for a Latch `deny` has not been looked at.
10. **To verify:** the two install layouts that version detection reads
    from the file system. The machine used for the real runs had neither,
    and there `detect` now gets the version by running `claude --version`.
    The two documented layouts themselves were never seen on a real
    install; the tests build them by hand.
11. **To verify:** payloads from older Claude Code versions. Every field
    except `hook_event_name` is optional in the parser, but only 2.1.355 was
    run.
12. **To verify:** macOS. Only [Following a session](#following-a-session) was
    run on a Mac, and the hooks with it.
13. **To verify:** Windows. Nothing here was run on Windows; the code is
    only compiled and linted for that target. Not known: that Claude Code
    on Windows starts an exec-form command as documented and passes the
    hook input on standard input; and what a Claude Code too old to know
    `args` does with an exec-form entry. If such a version runs `latch.exe`
    with no arguments, no hook runs and every call goes ahead without
    Latch, and it is then important that `latch` with no arguments does not
    exit with code 2, which Claude Code reads as "block". Also not known:
    the first version that understands `args`.
14. **To verify:** the `latch` binary keeps unwinding panics. If it were
    built with `panic = "abort"`, a bug would end the hook with a signal,
    which Claude Code treats as a non-blocking error and shows as a "hook
    failed" notice. The call would still go ahead.
15. **To verify:** a `-p` run started with `--bare` runs no hooks
    (documented), and the page says `--bare` will become the default for
    `-p`. Not run. If it becomes the default, a `-p` run needs a flag for
    Latch to see anything.
16. **To verify:** the names of permission modes. The command line of
    2.1.355 lists `manual` where the hook input says `default`. Only
    `default` and `bypassPermissions` were seen in hook input.
17. **To verify:** `PermissionRequest` does not fire in `bypassPermissions`
    mode for a command, and does not fire for a call one of the user's allow
    rules covers. Seen on macOS with 2.1.358: it does fire in that mode for
    `AskUserQuestion`, and for a call made by a subagent.
    `GateOn::PermissionPrompts` depends on the first of these.

## Sample payloads

The files in `tests/fixtures/claude/` are hook inputs used by the tests.

**Captured** files (`captured_*.json`) are inputs that Claude Code 2.1.355
sent to a recording hook on Linux on 2026-12-22. Before they were committed,
`verify/scrub-hook-input.py` replaced the session id, the prompt id, tool use
ids and agent ids with fixed made-up values, replaced the project directory
with `/home/dev/src/latch-verify` and the transcript paths with made-up
paths, and replaced the text of replies with `(text removed)`. Field names, field
order, value types, tool inputs and message texts of notifications are as
sent. The files marked 2.1.358 were captured on macOS on 2026-12-24, with a
program in place of the model, and went the same way.

**Written by hand** files have no `captured_` in the name. "Verified" means
every field name and value type matches an example or a field table on the
hooks page. "Assumed" means the fields are documented one by one, but the
page shows no complete payload of this kind, so the combination is a guess.

| File | Event | Status |
|:--|:--|:--|
| `captured_pre_tool_use_bash.json` | `PreToolUse`, `Bash`, a command Claude Code allows by itself | Captured, 2.1.355 |
| `captured_pre_tool_use_bash_bypass.json` | `PreToolUse`, `Bash`, in `bypassPermissions` mode | Captured, 2.1.355 |
| `captured_pre_tool_use_read.json` | `PreToolUse`, `Read` | Captured, 2.1.355 |
| `captured_pre_tool_use_write.json` | `PreToolUse`, `Write` | Captured, 2.1.355 |
| `captured_pre_tool_use_edit.json` | `PreToolUse`, `Edit` | Captured, 2.1.355 |
| `captured_pre_tool_use_agent.json` | `PreToolUse`, `Agent`: the call that starts a subagent | Captured, 2.1.355 |
| `captured_pre_tool_use_subagent.json` | `PreToolUse`, `Bash`, inside a subagent | Captured, 2.1.355 |
| `captured_permission_request_bash.json` | `PermissionRequest`, `Bash` | Captured, 2.1.355 |
| `captured_permission_request_write.json` | `PermissionRequest`, `Write` | Captured, 2.1.355 |
| `captured_post_tool_use_bash.json` | `PostToolUse`, `Bash` | Captured, 2.1.355 |
| `captured_post_tool_use_read.json` | `PostToolUse`, `Read` | Captured, 2.1.355 |
| `captured_notification_permission_prompt.json` | `Notification`, `permission_prompt` | Captured, 2.1.355, interactive |
| `captured_notification_idle_prompt.json` | `Notification`, `idle_prompt` | Captured, 2.1.355, interactive |
| `captured_stop.json` | `Stop` | Captured, 2.1.355 |
| `captured_subagent_start.json` | `SubagentStart` | Captured, 2.1.355 |
| `captured_subagent_stop.json` | `SubagentStop` | Captured, 2.1.355 |
| `captured_session_start.json` | `SessionStart`, which the adapter ignores | Captured, 2.1.355 |
| `captured_session_end.json` | `SessionEnd` | Captured, 2.1.355 |
| `captured_user_prompt_submit.json` | `UserPromptSubmit` | Captured, 2.1.358 |
| `captured_post_tool_batch.json` | `PostToolBatch` | Captured, 2.1.358 |
| `captured_permission_request_question.json` | `PermissionRequest`, `AskUserQuestion` | Captured, 2.1.358 |
| `captured_interrupt.json` | `Interrupt`, after `Esc` | Captured, 2.1.358 |
| `captured_interrupt_permission_denied.json` | `Interrupt`, after "No" in a permission dialog | Captured, 2.1.358 |
| `captured_stop_failure.json` | `StopFailure` | Captured, 2.1.358 |
| `captured_stop_background_shell.json` | `Stop`, while a command runs in the background | Captured, 2.1.358 |
| `captured_stop_background_subagent.json` | `Stop`, while a subagent works in the background | Captured, 2.1.358 |
| `captured_subagent_stop_background.json` | `SubagentStop` of that subagent | Captured, 2.1.358 |
| `pre_tool_use_bash.json` | `PreToolUse`, `Bash` | Written by hand. Verified. Also used by the daemon's tests |
| `pre_tool_use_edit_bypass.json` | `PreToolUse`, `Edit`, in `bypassPermissions` mode | Written by hand. Assumed. Also used by the daemon's tests |
| `pre_tool_use_mcp.json` | `PreToolUse`, an MCP tool, with `mcp_server` | Written by hand. Assumed |
| `pre_tool_use_exit_plan_mode.json` | `PreToolUse`, `ExitPlanMode` | Written by hand. Assumed |
| `pre_tool_use_ask_user_question.json` | `PreToolUse`, `AskUserQuestion` | Written by hand. Assumed |
| `post_tool_use_write.json` | `PostToolUse`, `Write` | Written by hand. Verified |
| `notification_auth_success.json` | `Notification`, `auth_success` | Written by hand. Assumed (message text invented) |
| `subagent_stop_internal.json` | `SubagentStop` with an empty `agent_type` | Written by hand. Assumed |

Seven hand-written files that a capture now covers were removed: the `Write`
and subagent `PreToolUse` inputs, the two prompt notifications, `Stop`,
`SubagentStop` and `PermissionRequest`.
