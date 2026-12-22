# Cursor adapter: what is known and what is assumed

This file records where each fact used by `src/cursor/` comes from, which
design was chosen, and what has to be checked against a real Cursor.

**Read this first.** Cursor's documentation could not be reached from the
machine this was written on, and Cursor's source code is not public. So
**nothing below is verified against an official source**. The adapter is
built from a third party's notes and from what the author of this adapter
remembered of the documentation. It has not been run against a real Cursor.
Treat every shape here as an assumption until item 1 under
[To verify](#to-verify) is done.

## Sources

- **Third-party notes.** The crate `safe-chains`, version 0.246.2, as
  published on crates.io: `HARNESS-BEHAVIORS.md` (section "Cursor CLI") and
  `src/targets/cursor.rs`. Read on 2026-12-22. Its author records reading
  Cursor's hooks documentation on 2026-10-21, and running `cursor-agent`
  version 2026.07.16 with a hook installed in July 2026.
- **Memory.** The shapes of `beforeMCPExecution` and `stop` are not in those
  notes. They are written from memory of Cursor's documentation as it was
  when hooks were introduced, and no source read for this work confirms them.

## What the third-party notes say

| Statement | Their basis |
|:--|:--|
| Hooks are in `~/.cursor/hooks.json` (user) or `.cursor/hooks.json` (project): `{"version": 1, "hooks": {event: [{command, timeout}]}}` | documentation |
| `timeout` is in seconds | documentation |
| `beforeShellExecution` input: `command`, `cwd`, `sandbox`, and the common fields `conversation_id`, `generation_id`, `model`, `hook_event_name`, `cursor_version`, `workspace_roots`, `user_email`, `transcript_path` | documentation |
| Output: `permission` (`allow`, `deny`, `ask`), `user_message`, `agent_message` | documentation |
| Exit code 0 uses the JSON. Exit code 2 denies. Other failures and timeouts let the call go on unless the entry sets `failClosed` | documentation |
| Output that is not valid JSON, on a permission hook, blocks the action | documentation |
| `deny` blocked the command and showed the message | their run |
| `allow` did **not** skip Cursor's own "not in allowlist" prompt | their run, July 2026 |
| `cwd` arrived empty; `workspace_roots[0]` held the directory | their run |
| Other events exist: `preToolUse`, `beforeReadFile`, `afterFileEdit`, `beforeSubmitPrompt`, `stop` | documentation |

## The design, and why

- **`beforeShellExecution` and `beforeMCPExecution` are sent to `latchd`.**
  A shell command is sent as the tool `Bash`. An MCP tool is sent as
  `mcp__unknown__<tool>`: the input names the tool but not its server.
- **Deny** prints `{"permission":"deny", "user_message", "agent_message"}`
  with the user's words in both messages. **Allow** prints
  `{"permission":"allow"}`. **Ask** prints nothing.
- An allow may not be enough: by the third party's run, Cursor can still show
  its own prompt afterwards. The capabilities sent to the daemon therefore
  say block and steer only.
- **Allow with changed arguments** is turned into a deny that says the change
  could not be applied; these hooks cannot change what runs.
- **`stop`** is reported as a finished run: `completed`, or `cancelled` for
  status `aborted`, or `failed` for status `error`.
- **A sub-agent that finishes is not reported.** The third-party notes name
  no event for it. Cursor's own documentation was not read, so whether such
  an event exists is not known; see To verify.
- File edits are not gated. The notes name a `preToolUse` event that may
  cover them, but its input was not available.
- The input carries the user's email address. The adapter does not read that
  field, and a test checks that it reaches neither the daemon nor the log.
- The hook always exits with 0, and prints either nothing or one JSON object.
- Timeouts written: 600 seconds for the two gating hooks, 10 for `stop`.
- Cursor does not tell the hook whether its prompts are turned off, so
  `bypass_mode` is never set.

## Tool names

| Cursor hook event | Sent to policy as |
|:--|:--|
| `beforeShellExecution` | `Bash`, with the command |
| `beforeMCPExecution` | `mcp__unknown__<tool_name>` |

Not covered: file reads, file edits, web tools. They do not pass through the
two hooks this adapter installs.

## To verify

1. **Everything.** Read Cursor's hooks documentation and compare each row of
   the table above, then run the adapter against the editor and against
   `cursor-agent`.
2. The input of `beforeMCPExecution` (assumed: `tool_name`, `tool_input` as
   an object or a string holding JSON, and `command` or `url` for the
   server) and of `stop` (assumed: `status` with `completed`, `aborted` or
   `error`).
3. Whether `allow` now skips Cursor's own prompt, in the editor and in the
   CLI.
4. Whether printing nothing with exit code 0 is read as "no opinion" and not
   as invalid output that blocks.
5. That a `timeout` of 600 is accepted, and what the largest value is.
6. The `preToolUse` event: if it covers file edits and other tools, gating it
   would be better than the two events used now, as long as shell commands
   are not asked about twice.
7. Whether hooks run in the CLI's non-interactive mode and in background
   agents.
8. Whether the fields `user_message` and `agent_message` are spelled this way
   in every version; an older spelling in camel case is remembered.
9. Whether Cursor has an event for a sub-agent that finishes. If it has, it
   should be reported the way the other adapters report it.
10. Windows. The installer writes the hook command quoted for a POSIX shell on
    every system, and nothing was run on Windows. How Cursor starts a hook
    command there is not known. The Claude Code, Codex and Copilot CLI
    installers write a separate Windows form; this one does not yet.

## Sample payloads

The files in `tests/fixtures/cursor/` were written by hand. None was captured
from a running Cursor.

| File | Basis |
|:--|:--|
| `before_shell_execution.json` | The documentation's sample as quoted in the third-party source, with the model name and address replaced |
| `before_shell_execution_empty_cwd.json` | The same, with the empty `cwd` the third party observed |
| `before_mcp_execution.json`, `stop.json`, `stop_aborted.json`, `after_file_edit.json` | Assumed, from memory |
