# Hook survey: which coding agents can run a command before a tool call

This file records, for each coding agent looked at, whether it can run a
command of the user's before a tool call or when an approval is needed, what
that command can decide, and whether Latch has an adapter for it.

**Read this first.**

- Everything here was read on 2026-12-22. Each entry names the page or the
  commit it comes from.
- "Read" means the text of the documentation or the source code was read.
  Nothing was run: no agent in this list was installed, so no statement here
  has been checked against a running program.
- Several documentation sites could not be reached from the machine this was
  written on. Where that happened the entry says **could not read** and
  nothing is claimed from that site. Where a public GitHub repository holds
  the same documentation or the source code, that was read instead.
- For three tools the only material available was someone else's notes. Those
  entries say so, and the adapter built from such notes (Cursor) marks every
  shape as an assumption.

## Verdicts

| Verdict | Meaning |
|:--|:--|
| hooks, can gate | A command hook runs before a tool call and its answer can stop the call. Latch has an adapter unless a reason is given. |
| hooks, observe only | Command hooks exist but cannot stop a call. |
| plugin or extension API | Code loaded into the agent can stop a call; there is no command hook. |
| MCP or ACP only | The only way in is a protocol server. |
| nothing | No extension point for approvals was found. |

"Can approve" in the table means: an `allow` from the hook makes the agent
skip its own approval prompt. Where it says no, the hook can only stop a call;
after an approval on the phone the agent may still ask at the terminal.

## Summary

| Tool | Verdict | Block | Approve | Text to model | Edit arguments | Adapter | What was read |
|:--|:--|:--|:--|:--|:--|:--|:--|
| Gemini CLI | hooks, can gate | yes | no | yes | yes | `gemini` | docs and source |
| Qwen Code | hooks, can gate | yes | yes (permission dialog) | yes | yes | `qwen` | docs |
| GitHub Copilot CLI | hooks, can gate | yes | yes | yes | yes | `copilot` | docs (from the docs repository) and changelog |
| GitHub Copilot cloud agent | hooks, can gate | yes | not applicable | yes | yes | none: runs on GitHub's machines | docs |
| Crush | hooks, can gate | yes | yes | yes | yes (merge) | `crush` | docs and source |
| Goose | hooks, can gate | yes | no | yes | no | `goose` | docs and source |
| Factory Droid | hooks, can gate | yes | yes | yes | yes | `droid` | docs (from the docs repository) |
| Cursor (editor and CLI) | hooks, can gate | yes | reported unreliable | yes | no | `cursor`, from third-party notes | **could not read** the documentation |
| Cline (VS Code and CLI) | hooks, can gate only by stopping the task | stops the task | no | only when not stopping | CLI only | none, see below | docs and source |
| Auggie (Augment CLI) | hooks, probably can gate | not confirmed | not confirmed | not confirmed | yes, per changelog | none: answer format **could not be read** | repository only |
| Windsurf (Cascade) | hooks, can gate | yes, by exit code 2 | no | not confirmed | no | none: documentation **could not be read** | search results only |
| Amp | plugin API; an older rule type runs a program | yes | yes | yes | not confirmed | none: documentation **could not be read** | search results only |
| Antigravity CLI | hooks, can gate | yes | yes | not confirmed | not confirmed | none: only third-party notes | third-party notes |
| Kiro CLI | not known | | | | | none | **could not read** |
| Continue CLI (`cn`) | hooks in the source, not wired in | | | | | none | source |
| Roo Code | nothing | | | | | none | source |
| Kilo Code | plugin API (fork of OpenCode) | | | | | none | source |
| Aider | nothing | | | | | none | source |
| OpenCode | plugin API, no command hooks | | | | | not part of this work | source |
| Pi | extension API, no command hooks | | | | | not part of this work | docs in the repository |

Claude Code and Codex are not in this table. Their adapters are described in
[claude-code.md](claude-code.md) and [codex.md](codex.md).

## Things that matter for every adapter

**What a non-zero exit code means differs.** In most tools only exit code 2
blocks, and any other failure of the hook command is ignored. GitHub Copilot
CLI is the exception: any failure of a `preToolUse` command, including "command
not found", denies the tool call. Latch's hooks always exit with 0, and the
command installed for Copilot CLI ends in `|| true` so that a missing binary
cannot block the user's work.

**Timeouts differ in unit and default.** Gemini CLI counts in milliseconds
(default 60000). The others count in seconds, with defaults of 30 (Copilot
CLI, Crush, Goose) or 60 (Qwen Code, Droid). Latch writes a long timeout for
the gating hook, because a person answering on a phone needs minutes. Whether
each tool accepts a value that large is not confirmed for any of them.

**Three tools cannot be told to skip their own prompt.** For Gemini CLI,
Goose and Cursor a phone approval is not the end: the tool then applies its
own approval rules. Latch still gates there, because a refusal does hold. For
unattended use those tools have to run in their own auto-approve mode, and
then a hook that fails open means the call runs unasked. Each adapter's
document says this.

**Most tools do not tell the hook that auto-approve is on.** Only Qwen Code
(`permission_mode: "yolo"`) and Droid (`permission_mode`) do. For the others
Latch cannot set `bypass_mode` on its events.

## Per tool

### Gemini CLI

- Source: repository `google-gemini/gemini-cli`, commit
  `153967b395520a79fb9c1839eaa47c0fb73764c0` (2026-12-21, version
  0.76.0-nightly). Files: `docs/hooks/index.md`, `docs/hooks/reference.md`,
  `packages/core/src/hooks/types.ts`, `hookRunner.ts`, `hookEventHandler.ts`,
  `packages/core/src/scheduler/scheduler.ts`,
  `packages/core/src/tools/definitions/base-declarations.ts`,
  `packages/cli/src/config/settingsSchema.ts`. The documentation site
  **could not be read**.
- Hook point: `BeforeTool`, before every tool call, and before Gemini CLI's
  own policy check and confirmation. Other events: `AfterTool`,
  `BeforeAgent`, `AfterAgent`, `BeforeModel`, `AfterModel`,
  `BeforeToolSelection`, `SessionStart`, `SessionEnd`, `PreCompress`,
  `Notification`.
- Can: block (`decision: "deny"`, reason goes to the model), force a prompt
  (`"ask"`), replace arguments (`hookSpecificOutput.tool_input`), stop the
  whole loop (`continue: false`). Cannot approve: `"allow"` does not skip the
  confirmation.
- Configuration: `hooks` in `settings.json` (`~/.gemini/settings.json`, the
  project's `.gemini/settings.json`, a system file). Groups with an optional
  `matcher` (a regular expression for tools) and a `hooks` list of
  `{type: "command", command, name, timeout}`. `hooksConfig.enabled` turns
  all hooks off. Hooks from a project file must be trusted first; hooks from
  the user file run without that step.
- Input on standard input: `session_id`, `transcript_path`, `cwd`,
  `hook_event_name`, `timestamp`, and for tools `tool_name`, `tool_input`,
  `mcp_context` (`server_name`, `tool_name`) for MCP tools. The approval mode
  is not in the input.
- Output: exit code 0 and JSON on standard output; exit code 2 blocks with
  standard error as the reason; any other code is a warning and the call goes
  on.
- Timeout: milliseconds, default 60000.
- Non-interactive and auto-approve: hooks run in both. In YOLO mode
  `BeforeTool` is the only check left.
- Stability: documented, and changing: the output fields differ between the
  documentation and the source in small ways (see [gemini.md](gemini.md)).
  Third-party notes say consumer accounts were moved to another product in
  2026; not confirmed here.
- Verdict: hooks, can gate. Adapter: `gemini`.

### Qwen Code

- Source: repository `QwenLM/qwen-code`, commit
  `ca5487e19d5a415befe58e7c7025c98c65b18034` (v0.31.0). Files:
  `docs/users/features/hooks.md`, `packages/core/src/tools/tool-names.ts`.
- Qwen Code began as a fork of Gemini CLI, but its hooks now follow Claude
  Code: the same event names (`PreToolUse`, `PermissionRequest`, `Stop`,
  `Notification` and many more), the same `hookSpecificOutput` answers.
- Hook points: `PermissionRequest` when a permission dialog would be shown;
  `PreToolUse` before every tool call.
- Can: answer the dialog (`decision.behavior` `allow` or `deny`, with a
  message and `updatedInput`); on `PreToolUse` block, force a prompt, or
  replace arguments. A `PreToolUse` `allow` does not skip the usual checks.
- Configuration: `hooks` in `~/.qwen/settings.json` or the project's
  `.qwen/settings.json`; groups as in Claude Code; `disableAllHooks` turns
  them off; `hooks.disabled` lists single hooks. Project hooks need approval.
- Input: `session_id`, `transcript_path`, `cwd`, `hook_event_name`,
  `timestamp`, `permission_mode` (`default`, `plan`, `auto_edit`, `auto`,
  `yolo`), `tool_name`, `tool_input`; `Stop` has `last_assistant_message`;
  `Notification` has `message` and `notification_type`.
- Output: exit code 0 with JSON; exit code 2 blocks with standard error as
  the reason; other codes go on unless the hook sets `onFailure: "block"`.
- Timeout: seconds, default 60. A value of 1000 or more is read as
  milliseconds.
- Non-interactive: a forced prompt (`ask`) becomes a refusal. Whether
  `PermissionRequest` fires in a headless run is not stated.
- Stability: documented in detail; the document is long and recent.
- Verdict: hooks, can gate. Adapter: `qwen`.

### GitHub Copilot CLI and the Copilot cloud agent

- Source: repository `github/docs`, commit
  `c65064d4d39e40d1b3401e2b6cf331e7c415acc7`, file
  `content/copilot/reference/hooks-reference.md`; and `changelog.md` of
  `github/copilot-cli` (latest entry 1.0.129). The documentation site itself
  **could not be read**; the repository holds the same text.
- Hook points: `preToolUse` before every tool call; `permissionRequest`
  before the permission service runs. Also `postToolUse`, `agentStop`,
  `subagentStop`, `notification`, session and prompt events.
- Can: `preToolUse` answers `permissionDecision` `allow`, `deny` or `ask`,
  with a reason and `modifiedArgs`. The changelog says `allow` suppresses the
  approval prompt. `ask` is refused in autopilot mode and by the cloud agent.
- Configuration: JSON files with `{"version": 1, "hooks": {event: [entry]}}`,
  entries `{type: "command", bash, powershell, timeoutSec}`. The CLI reads
  every `*.json` in `~/.copilot/hooks/` (or `$COPILOT_HOME/hooks/`), in the
  repository's `.github/hooks/`, a policy directory, and inline `hooks` in
  several settings files. The cloud agent reads only the repository's
  `.github/hooks/`.
- Input: with events written in lower camel case, camel-case fields and no
  event name. With events written as in Claude Code (`PreToolUse`), snake-case
  fields, the event name, and Claude Code's tool names.
- Exit codes: **a failing `preToolUse` command denies the call**, whatever it
  printed. A timeout does not. Exit code 2 denies.
- Timeout: `timeoutSec`, default 30.
- Stability: documented as a reference page; the changelog shows frequent
  additions.
- Verdict: hooks, can gate. Adapter: `copilot`, for the CLI. The cloud agent
  runs on GitHub's machines where there is no `latchd`; no adapter.

### Crush

- Source: repository `charmbracelet/crush`, commit
  `2a5291517092390e2be66b6a8ba80e432e8404f2`. Files:
  `docs/integrations/hooks/index.md`, `02-execution.md`,
  `03-input-output.md`, `05-reference.md`, `internal/hooks/config.go`,
  `internal/config/load.go`, `internal/agent/tools/*.go`.
- Hook point: `PreToolUse`. Thirteen events in all; `PermissionRequest` only
  observes and fires when Crush shows its own prompt; `TurnEnd` is the end of
  a turn.
- Can: `decision` `allow` (skips Crush's prompt) or `deny` (reason goes to
  the model), `halt` the turn, add `context`, change input fields with
  `updated_input` (merged into the input, not replacing it).
- Configuration: `hooks` in `crush.json` (global:
  `~/.config/crush/crush.json`, or under `$XDG_CONFIG_HOME` or
  `$CRUSH_GLOBAL_CONFIG`). A plain list of `{name, matcher, command, timeout,
  on_error}` per event.
- Input: `event` and `hook_event_name` (the same name twice), `session_id`,
  `cwd`, `tool_name`, `tool_input`, `tool_use_id`; `TurnEnd` has
  `last_assistant_message`. Also environment variables.
- Exit codes: 0 with JSON; 2 blocks; 49 halts the turn; others are ignored
  unless `on_error` is `deny`. A timeout counts as no opinion.
- Timeout: seconds, default 30.
- Stability: documented with a reference page.
- Verdict: hooks, can gate. Adapter: `crush`.

### Goose

- Source: repository `block/goose`, commit
  `5e5728c80f64f8e89188adf3be82a3765d0f0f6f`. Files:
  `documentation/docs/guides/context-engineering/hooks.md`,
  `crates/goose/src/hooks/mod.rs`, `crates/goose/src/plugins/discovery.rs`,
  `examples/plugins/hello-hooks/`.
- Hook point: `PreToolUse`. Also `Stop`, `UserPromptSubmit`, session events,
  `PostToolUse` and others.
- Can: block (`{"decision":"block","reason":...}` or exit code 2). The model
  is told the call was denied by a policy hook and not to retry. Cannot
  approve past Goose's approval mode, cannot change arguments. Output other
  than empty, `allow` or `block` counts as a failed hook.
- Configuration: hooks live in plugins. A plugin is a directory under
  `~/.agents/plugins/` or the project's `.agents/plugins/`, with a
  `plugin.json` and `hooks/hooks.json` (groups as in Claude Code, with
  `timeout` and `on_failure`).
- Input: `event`, `session_id`, `matcher_context`, `tool_call_id`,
  `tool_name`, `tool_input`, `working_dir`; `Stop` has
  `last_assistant_message`.
- Timeout: seconds, default 30. The source applies the configured value
  without an upper limit.
- Stability: the source says the format follows an outside "Open Plugins"
  specification. New in 2026.
- Verdict: hooks, can gate. Adapter: `goose`.

### Factory Droid

- Source: repository `Factory-AI/factory`, commit
  `712696a1010f2b9e6ceb4f764d03eff4584624b2`, file
  `docs/reference/hooks-reference.mdx`.
- Hook point: `PreToolUse`. Also `PostToolUse`, `Notification`,
  `UserPromptSubmit`, `Stop`, `SubagentStop`, `PreCompact`, session events.
- Can: `permissionDecision` `allow` ("bypasses the permission system"),
  `deny` (reason shown to the model), `ask`; `updatedInput` changes
  arguments.
- Configuration: `hooks.json` in `~/.factory/` or the project's `.factory/`,
  groups as in Claude Code. When `hooks.json` is absent Droid reads the
  `hooks` key of `settings.json`, and an older `hooks/hooks.json` keeps
  working.
- Input: `session_id`, `transcript_path`, `cwd`, `permission_mode` (`off`,
  `spec`, `auto-low`, `auto-medium`, `auto-high`), `hook_event_name`,
  `tool_name`, `tool_input`.
- Exit codes: 0 with JSON; 2 blocks; others are shown to the user and the
  call goes on.
- Timeout: seconds, default 60.
- Stability: documented with a reference page that mirrors Claude Code's.
- Verdict: hooks, can gate. Adapter: `droid`.

### Cursor (editor and `cursor-agent`)

- The documentation (`cursor.com/docs/hooks`) **could not be read**.
- What is known comes from a third party: the notes and source code of the
  `safe-chains` crate, version 0.246.2 (`HARNESS-BEHAVIORS.md` and
  `src/targets/cursor.rs`), whose author records reading Cursor's
  documentation on 2026-10-21 and driving `cursor-agent` once in July 2026.
- According to those notes: `~/.cursor/hooks.json` holds `{"version": 1,
  "hooks": {event: [{command, timeout}]}}`. `beforeShellExecution` gets
  `command`, `cwd`, `sandbox` and common fields, and answers `permission`
  `allow`, `deny` or `ask` with `user_message` and `agent_message`. `deny`
  worked in their run; `allow` did not skip Cursor's own allow-list prompt.
  Exit code 2 denies; other failures are ignored. A `preToolUse` event also
  exists.
- Verdict: hooks, can gate (refusals; approvals not reliable). Adapter:
  `cursor`, built from these notes, with every shape marked as an assumption
  in [cursor.md](cursor.md).

### Cline

- Source: repository `cline/cline`, commit
  `9989d14323e87ca176c90916100e9437751b9129`. Files:
  `.clinerules/hooks/README.md`, `apps/vscode/proto/cline/hooks.proto`,
  `apps/vscode/src/core/hooks/hook-factory.ts`, `apps/cli/src/utils/hooks.ts`,
  `sdk/packages/core/src/hooks/hook-file-config.ts`, `hook-file-hooks.ts`,
  `sdk/packages/agents/src/agent-runtime.ts`.
- Hooks are executable files named after the event (`PreToolUse`,
  `PostToolUse`, `TaskStart`, `TaskComplete` and others) in
  `~/Documents/Cline/Hooks/` or the workspace's `.clinerules/hooks/`.
- A `PreToolUse` hook answers `{"cancel": true, "errorMessage": ...}`. In the
  source this stops the whole task; it does not refuse one call and let the
  model go on. `contextModification` adds text for the model only when the
  hook does not cancel. The newer CLI also reads `overrideInput`.
- Limits: the VS Code extension gives a hook 30 seconds; the CLI gives tool
  hooks 120 seconds; the CLI does not run hooks at all in its yolo mode.
- Verdict: hooks, can gate only by stopping the task. **No adapter was
  built**, for three reasons: stopping the task is not what a refusal on the
  phone should do; 30 seconds is too short for a person to answer; and only
  one file per event name can exist in a directory, so installing would
  collide with a user's own `PreToolUse` file. An adapter that only notifies
  (`TaskComplete`) would be cheap and is left for later.

### Auggie (Augment CLI)

- Source: repository `augmentcode/auggie`, commit
  `7c63c565663f329ccf2697a9815b7f227fa6d065`. Files: `CHANGELOG.md`,
  `docs/1.x-preview-guide.md`, `plugin_marketplace/warp/hooks/hooks.json` and
  its scripts. The documentation page for hooks **could not be read**.
- What the repository shows: hooks under the `hooks` key of
  `~/.augment/settings.json` or the project's `.augment/settings.json`, and
  in plugins; groups as in Claude Code; events `SessionStart`, `Stop`,
  `Notification`, `PreToolUse`, `PostToolUse`, `PromptSubmit`. The changelog
  says `PreToolUse` hooks can update the tool input. The example scripts read
  `tool_name`, `conversation_id` and `workspace_roots` from the input. Tool
  names in version 1 are `read`, `edit`, `write`, `grep`, `find`, `bash`.
- Not found: how a hook blocks or approves a call.
- Verdict: hooks, probably can gate. No adapter until the answer format is
  read.

### Windsurf (Cascade hooks)

- The documentation **could not be read**. Only the snippets of one web
  search were seen.
- According to those snippets: a `hooks.json` with events such as
  `pre_run_command`, `pre_write_code`, `pre_read_code`, `pre_mcp_tool_use`;
  the input has `agent_action_name` and `tool_info`; a pre-hook blocks by
  exiting with code 2, and has no other answer.
- Verdict: hooks, can gate (block only). No adapter: the timeout, the input
  fields and where the message to the model comes from are not known. Note
  for whoever builds it: this tool needs exit code 2 to block, which the
  shared hook runner in this crate never returns.

### Amp

- The documentation **could not be read**. Only the snippets of one web
  search were seen.
- According to those snippets: permission rules under `amp.permissions` can
  hand a tool call to an outside program (`delegate`), which gets the
  parameters on standard input and answers by exit code (0 allow, 1 ask, 2
  reject with standard error for the model). The page calls these rules
  "legacy" and points to a plugin API for new work.
- Verdict: plugin API, with an older command rule. No adapter.

### Antigravity CLI

- Nothing official was read. The third-party notes named under Cursor
  describe hooks in `~/.gemini/config/hooks.json` and the workspace's
  `.agents/hooks.json`, a `PreToolUse` event with camel-case input
  (`hookEventName`, `toolCall.name`, `toolCall.args`), and answers that can
  approve, force a prompt or refuse.
- Verdict: hooks, can gate, per those notes. No adapter until official
  material is read.

### Kiro CLI

- **Could not read** any documentation, and the public repository
  `kirodotdev/Kiro` holds no hook code or hook documentation.
- Verdict: not known.

### Continue and its CLI

- Source: repository `continuedev/continue`, commit
  `5522c6f44ca0ac3528b37244818fbfa39b5af470` (last commit 2026-07-20).
- The CLI's source has a hook system that copies Claude Code's
  (`extensions/cli/src/hooks/`), reading `~/.claude/settings.json`,
  `~/.continue/settings.json` and the project's files. But no code in
  `extensions/cli/src` calls it when a tool runs: at this commit the hooks are
  defined and never fired.
- Verdict: nothing usable. If a later release wires the hooks in, note that
  it reads Claude Code's settings file: Latch's Claude Code hook would then
  run under `cn` too and report itself as Claude Code.

### Roo Code, Kilo Code, Aider

- Roo Code: repository `RooCodeInc/Roo-Code`, commit
  `b867ec9145750d0ae1ff7f02d35406e9bf2a0b16` (last commit 2026-05-15). No
  hook system in the source. Verdict: nothing.
- Kilo Code: repository `Kilo-Org/kilocode`, commit
  `ad34562c6cbb2d7e9e646ee54696f44ee7cc8273`. The code is now a fork of
  OpenCode (`packages/opencode/`); its configuration has no command hooks.
  Verdict: plugin API.
- Aider: repository `Aider-AI/aider`, commit
  `5dc9490bb35f9729ef2c95d00a19ccd30c26339c` (last commit 2026-05-22). No
  hooks. Verdict: nothing.

### OpenCode and Pi

Both have adapters of another kind in this project; the only question here
was whether they also have command hooks.

- OpenCode: repository `anomalyco/opencode`, commit
  `b580474c27bf7e789fd1cc40e2091c3162dfbe5d`. No command hooks in the
  configuration; plugins hook into permissions, tools and the session.
- Pi: repository `badlogic/pi-mono`, commit
  `7fd9cc8f0d1ce931ea27331793d38c812ed16497`. Extensions only
  (`docs/extensions.md`); the configuration has no hooks.

## To verify

1. Every adapter in this survey against its real tool. None has been run.
   (Claude Code and Codex, which are not in this survey, have been; see
   their own files.)
2. Each "could not read" above, from a machine that can reach the site.
3. Whether each tool accepts the long timeout Latch writes for the gating
   hook.
4. Cline: whether a newer version lets a hook refuse one call without
   stopping the task.
5. Auggie: the answer format of `PreToolUse`.
6. Windsurf and Amp: everything.
