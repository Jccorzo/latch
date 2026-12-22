# Latch for Pi and omp

An extension that asks Latch before a tool runs. One file serves Pi and omp
(oh-my-pi), which is a fork of Pi.

| Latch says | What happens |
|---|---|
| `allow` | The tool runs. In omp, an approval prompt for the same call is answered |
| `allow` with changed arguments | The tool runs with those |
| `deny` | The tool does not run. The model reads the user's text as the result of the call |
| `ask`, no daemon, no answer in time | The extension does nothing, and the host goes on as without Latch |

The end of a turn is sent as a notice with the last message of the agent. Turns
the user stopped are not reported, and neither are omp's subagents.

**Pi has no permission prompts, and omp shows none by default.** "Goes on as
without Latch" means that the call runs. The extension therefore always tells
the daemon that the host does not ask (`bypass_mode`). A running daemon then
answers `deny` instead of `ask` when it cannot reach the user. Without a daemon
nothing is blocked. If you turned on approvals in omp (`tools.approvalMode`), set
`LATCH_BYPASS_MODE=0`, so that omp asks in that case.

## Differences between Pi and omp

| | Pi | omp |
|---|---|---|
| Time a handler may take | No limit. The extension waits 10 minutes | 30 seconds, then omp **blocks** the call. The extension waits 25 seconds |
| Changing arguments | The object in the event is changed in place | The handler returns `input`. Not possible for `edit`, `computer` and web pages opened with `read` |
| Own approval prompts | None | After the handler. The extension answers with `resolveToolApproval` |
| End of a turn | `agent_settled` | `agent_end` without `willContinue` |
| Stopping a turn | `ctx.signal` | `agent_end` |
| Global directory | `~/.pi/agent/extensions/` | `~/.omp/agent/extensions/` |
| Project directory | `.pi/extensions/`, after the project is trusted | `.omp/extensions/` |

### More time in omp

25 seconds is short for an answer from a phone. Raise omp's limit, and then
Latch's to a lower value. For ten minutes:

```sh
omp config set extensionHandlers.toolCallTimeoutMs 600000
export LATCH_GATE_TIMEOUT_MS=590000
```

Never set Latch's limit above omp's: omp would then block calls that Latch
leaves alone.

## Install

Build first, as described [here](../README.md). Then, in this directory:

```sh
node dist/install.js                            # Pi, for all projects
node dist/install.js --harness omp              # omp, for all projects
node dist/install.js --project <dir>            # for one project
node dist/install.js --uninstall                # with the same options as above
```

This writes one file, `latch.js`, to the directory in the table. Copying
`dist/latch.js` there by hand does the same. `PI_CODING_AGENT_DIR` is respected.
The installer prints one JSON line with `harness`, `path` and `status`. It does
not touch a file that Latch did not write, unless `--force` is given.

The variables in the [client's README](../latch-client-js/README.md#settings)
apply.

## Facts about Pi and omp

Checked on 2026-12-22 in the published packages and in the source.

- Pi is `@earendil-works/pi-coding-agent` 1.11.0, from
  [`earendil-works/pi`](https://github.com/earendil-works/pi/tree/7fd9cc8/packages/coding-agent),
  commit `7fd9cc8`. The older package `@mariozechner/pi-coding-agent` is
  deprecated in favour of it.
- omp is `@oh-my-pi/pi-coding-agent` 19.8.9, from
  [`can1357/oh-my-pi`](https://github.com/can1357/oh-my-pi/tree/c95e5b1), commit
  `c95e5b1`.
- In both, an extension is a file whose default export is a function that gets
  the API object, and `pi.on("tool_call", handler)` runs before every tool call.
  Returning `{ block: true, reason }` blocks the call.
- In both, a handler that throws blocks the call. The extension never throws, so
  a failure in Latch does not stop the agent.
- Tool calls inside Pi's `codemode` programs and omp's `eval` programs cause
  `tool_call` events of their own.

### Tool names

Built-in tools are sent under the names that `latch-policy` knows, for example
omp's `ast_edit` as `edit`. MCP tools keep their names, which start with `mcp__`.
All others are sent as `pi:<name>` or `omp:<name>`, which the policy treats as
unknown tools. That includes omp's `eval`, `debug` and `github`, which can do
anything.

Not sent at all: Pi's `codemode` (its calls are asked about one by one) and
`tool_search`, and omp's `ask`, `think`, `wait`, `yield`, `checkpoint`, `rewind`,
`recall` and `reflect`, which change nothing outside the agent.

## What was tried

On 2026-12-22 the built extension was installed with `install.js` and loaded by
the real Pi 1.11.0 and omp 19.8.9 on Linux, with their `-p` option. No account
and no model were used: a script on the same machine answered in place of the
model with fixed tool calls, and another one in place of `latchd`. In both:

- An allowed `bash` call ran.
- A denied call did not run, and the next request to the model held the text
  `User feedback via Latch: ...` as the result of the call.
- Changed arguments were the ones that ran.
- The end of the turn arrived as a notice.

In omp also: when the daemon did not answer, the extension gave up before omp's
limit and the call ran.

## To verify

- To verify: omp's approval prompt closes when the extension answers it. This
  was tested with a fake host only.
- To verify: stopping a turn with the keyboard withdraws the question, in both.
- To verify: calls inside `codemode` and `eval` programs, and calls to MCP
  servers.
- To verify: the longer limits for omp described above, with a real wait.
- To verify: macOS.
- Known limit: another extension that runs after this one can still change the
  arguments of an allowed call.
