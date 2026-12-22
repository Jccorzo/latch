# Crush adapter: what is verified and what is not

This file records where each fact used by `src/crush/` comes from, which
design was chosen, and what still has to be checked against a real Crush.

**Read this first.** "Verified" below means "the Crush repository says so, in
the file and at the commit given". Nothing in this adapter has been run
against a real Crush. Everything that needs the real tool is listed under
[To verify](#to-verify).

## Sources

The public repository `charmbracelet/crush` at commit
`2a5291517092390e2be66b6a8ba80e432e8404f2` (committed 2026-12-22), read on
2026-12-22.

| Short name | File |
|:--|:--|
| docs | `docs/integrations/hooks/index.md`, `02-execution.md`, `03-input-output.md`, `05-reference.md` |
| hook config | `internal/hooks/config.go` |
| config paths | `internal/config/load.go` |
| tools | `internal/agent/tools/*.go` |

## Verified in the repository

| Fact | Where |
|:--|:--|
| Hooks are a plain list per event under `hooks` in `crush.json`: `{name, matcher, command, timeout, on_error}` | docs, hook config |
| The global file is `crush.json` in `$CRUSH_GLOBAL_CONFIG`, else in `$XDG_CONFIG_HOME/crush`, else in `~/.config/crush` | config paths |
| `timeout` is in seconds, default 30 | hook config |
| Hooks in the global file must use absolute paths. Commands run in Crush's built-in POSIX shell | docs |
| Event names are not case sensitive | docs |
| Input: `event` and `hook_event_name` (the same name), `session_id`, `cwd`; tool events add `tool_name`, `tool_input`, `tool_use_id`; `TurnEnd` adds `last_assistant_message` | docs |
| `PreToolUse` output on exit code 0: `{"version": 1, "decision": "allow" or "deny", "reason", "halt", "context", "updated_input"}` | docs |
| `decision: "allow"` approves the call and Crush does not show its permission prompt | docs |
| `decision: "deny"` stops the call; the model sees `reason` and may try something else | docs |
| `updated_input` is merged into the tool's input, key by key | docs |
| No output means the normal permission flow | docs |
| Exit code 2 blocks; 49 halts the turn; other failures and timeouts count as no opinion unless the entry has `on_error: "deny"` | docs |
| `PermissionRequest` only observes, and fires only when Crush shows a prompt | docs |
| Tool events fire for sub-agents too; turn events only for the top-level agent | docs |
| Tool names: `bash`, `edit`, `multiedit`, `write`, `view`, `ls`, `glob`, `grep`, `fetch`, `web_fetch`, `web_search`, `agentic_fetch`, `download`, `todos`, `question`, and LSP and job tools | tools |

## The design, and why

- **Every `PreToolUse` call is sent to `latchd`**, except `question`, which
  asks the user something.
- **Allow** prints `{"decision":"allow","version":1}`; Crush then runs the
  call without its own prompt. **Deny** prints `decision: "deny"` with the
  user's words as `reason`. **Ask** prints nothing, and Crush shows its
  prompt.
- **Allow with changed arguments** adds `updated_input`. Because Crush merges
  it, a field the user removed on the phone stays in the call. See item 3
  under To verify.
- **`PermissionRequest`** is reported as "needs attention": it fires when
  Latch gave no answer and Crush is now waiting at the terminal.
  **`TurnEnd`** is reported as a finished run with the last message.
- **A sub-agent that finishes is not reported: Crush has no such event.**
  Its turn events (`TurnStart`, `Interrupt`, `TurnEnd`, `StopFailure`) fire
  only for the top-level agent. A sub-agent's tool calls do reach
  `PreToolUse` and are gated like any other.
- Capabilities: block, steer, edit arguments, cancel. When the user stops the
  run on the phone, the hook adds `"halt": true` to the refusal, which ends
  the turn (docs, and `internal/agent/hooked_tool.go`). **To verify** with a
  real Crush.
- The hook always exits with 0, and the entry has no `on_error`, so a hook
  that fails leaves the decision to Crush.
- Timeouts written: 600 seconds for `PreToolUse`, 10 for the others.
- Crush does not tell the hook whether its prompts are turned off, so
  `bypass_mode` is never set.

## Tool names

| Crush | Sent to policy as |
|:--|:--|
| `bash` | `Bash` |
| `edit` | `Edit` |
| `multiedit` | `MultiEdit` |
| `write` | `Write` |
| `view` | `Read` |
| `ls` | `LS` |
| `glob` | `Glob` |
| `grep` | `Grep` |
| `fetch`, `web_fetch`, `agentic_fetch` | `WebFetch` |
| `web_search` | `WebSearch` |
| `todos` | `TodoWrite` |
| `agent` | `Agent` |
| `mcp__<server>__<tool>` | unchanged |

Not mapped, sent under their own names: `download` (fetches a URL into a
file: both a network call and a file write, and policy has no single name for
that), `sourcegraph`, `terminal`, `job_output`, `job_kill`, `job_list`, the
`lsp_*` tools, `recall`, `crush_info`, the MCP resource tools, and MCP tools
in the older `mcp_<server>_<tool>` form.

## To verify

1. Everything, against a real Crush: this adapter has not been run with one.
2. That a `timeout` of 600 seconds is accepted and that Crush's interface
   stays usable while a hook waits that long.
3. Whether a merged `updated_input` is good enough for edits made on the
   phone, or whether removed fields need to be sent as `null`.
4. The name of the sub-agent tool (`agent` is assumed).
5. Whether Crush's "skip all prompts" mode changes when `PreToolUse` fires.
6. That the single quotes Latch puts around a binary path with spaces are
   understood by Crush's built-in shell.
7. Whether a `crushrc` file next to `crush.json` that also defines hooks
   changes which of the two is used.
8. Windows. The installer writes the hook command quoted for a POSIX shell on
   every system, and nothing was run on Windows. How Crush starts a hook
   command there is not known. Its documentation says commands run in a
   built-in POSIX shell, which would make the quoting right there too. The Claude
   Code, Codex and Copilot CLI installers write a separate Windows form; this
   one does not yet.

## Sample payloads

The files in `tests/fixtures/crush/` were written by hand from
`docs/integrations/hooks/05-reference.md`. None was captured from a running
Crush.

| File | Basis |
|:--|:--|
| `pre_tool_use_bash.json`, `permission_request.json`, `turn_end.json`, `session_start.json` | Fields and example values from the reference page |
| `pre_tool_use_edit.json`, `pre_tool_use_mcp.json`, `pre_tool_use_question.json` | Fields from the reference page; `tool_input` assumed |
