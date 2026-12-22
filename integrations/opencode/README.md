# Latch for OpenCode

An OpenCode plugin that asks Latch before a tool runs. One file serves OpenCode
1 and OpenCode 2.

| Latch says | What happens |
|---|---|
| `allow` | The tool runs. When OpenCode's own rules would ask as well, that prompt is answered |
| `allow` with changed arguments | The tool runs with those |
| `deny` | The tool does not run. The model reads the user's text as the error of the call |
| `ask`, no daemon, no answer in time | The plugin does nothing, and OpenCode's own rules decide |

The end of a turn and errors are sent as notices, for sessions a person
started. Turns the user stopped and subagents are not reported. OpenCode 1's
prompt about a repeated call is sent as a loop notice.

**OpenCode allows most tools without asking.** With its default rules, "OpenCode
decides" means that the call runs. The plugin therefore tells the daemon for
each call whether OpenCode's rules can lead to a prompt (`bypass_mode`). When
they cannot, a running daemon answers `deny` instead of `ask` if it cannot reach
the user. Without a daemon nothing is blocked. To be asked by OpenCode in that
case, add rules to its configuration, such as
`"permission": { "bash": "ask" }` in OpenCode 1 or
`"permissions": [{ "action": "shell", "resource": "*", "effect": "ask" }]` in
OpenCode 2.

`opencode --auto` answers OpenCode's prompts by itself. The plugin cannot see
that option: set `LATCH_BYPASS_MODE=1` when you use it.

## Install

Build first, as described [here](../README.md). Then, in this directory:

```sh
node dist/install.js                      # for all projects
node dist/install.js --project <dir>      # for one project
node dist/install.js --uninstall          # add --project <dir> for a project
```

This writes one file, `latch.js`, to `~/.config/opencode/plugins/` (or
`$XDG_CONFIG_HOME/opencode/plugins/`), or to `.opencode/plugins/` in the
project. Copying `dist/latch.js` there by hand does the same. The installer
prints one JSON line with `harness`, `path` and `status`. It does not touch a
file that Latch did not write, unless `--force` is given.

Restart OpenCode afterwards. The variables in the
[client's README](../latch-client-js/README.md#settings) apply. The plugin waits
10 minutes for a decision unless `LATCH_GATE_TIMEOUT_MS` says otherwise.

## Facts about OpenCode

Checked on 2026-12-22 in the published packages and in the source.

| | OpenCode 1 | OpenCode 2 |
|---|---|---|
| Packages | `opencode-ai` and `@opencode-ai/plugin` 1.19.6 (2026-11-17) | `@opencode/cli` and `@opencode/plugin` 2.6.7 (2026-12-22) |
| Source | [`v1.19.6`](https://github.com/anomalyco/opencode/tree/v1.19.6/packages/opencode/src), commit `f4e363c` | [commit `75abc11`](https://github.com/anomalyco/opencode/tree/75abc11/packages/core/src) |
| Plugin form | A function that returns hooks | `{ id, setup(context) }`. A `server` function next to it serves OpenCode 1 |
| Before a tool | `tool.execute.before`. Throwing blocks the call. Arguments are changed in place | `context.tool.hook("execute.before")`. Throwing rejects this call. `event.input` can be replaced |
| Permission | The type definitions have a `permission.ask` hook, but nothing in the source calls it. The `permission.asked` event can be answered through the client, without a text | `context.permission.hook("evaluate")` can change the effect and give a text |
| Turn ends | Events `session.idle` and `session.error` | Events `session.execution.succeeded`, `failed` and `interrupted` |

### Why the plugin uses `execute.before` and not the permission hook

The permission stage looks like the right place, but it is not enough:

- In OpenCode 1 its hook is never called.
- It does not run for tools without a permission check.
- It does not have the full arguments, and cannot change them.
- In OpenCode 2 one call can cause several checks, and checks of calls inside a
  Code Mode program carry the id of the outer call.

So every call is asked about once, in `execute.before`. The permission stage is
only used to answer OpenCode's prompt for a call that Latch allowed. The cost:
the plugin runs before OpenCode's own rules, so a call that those rules deny can
still ask the user first. It stays denied.

OpenCode 2's Code Mode is the exception. A program can fetch pages and touch
files through functions of OpenCode that are not tools, and only the permission
hook sees those. They are asked about there, without the option to change
arguments. The `execute` tool that runs the program is not asked about itself.

### Tool names

Built-in tools are sent under the names that `latch-policy` knows, for example
`subagent` as `task`. MCP tools are sent as `mcp__<server>__<tool>`, all others
as `opencode:<name>`. The policy treats both as unknown tools, so a tool from a
plugin cannot pass as a safe one because of its name. `question` is never sent.

## What was tried

On 2026-12-22 the built plugin was installed with `install.js` and loaded by the
real OpenCode 2.6.7 and 1.19.6 on Linux with `opencode run`. No account and no
model were used: a script on the same machine answered in place of the model
with fixed tool calls, and another one in place of `latchd`. In both versions:

- An allowed call ran, and OpenCode's `ask` rule for it caused no refusal.
- A denied call did not run, and the next request to the model held the text
  `User feedback via Latch: ...` as the result of the call.
- Changed arguments were the ones that ran.
- `ask` left the call to OpenCode, which refused it, as `opencode run` does with
  prompts.
- The end of the turn arrived as a notice.
- With the plugin installed for the user and for the project, there was one
  question. There was one notice in OpenCode 2. OpenCode 1 sent two; that was
  fixed afterwards and is covered by a test with a fake host only.

In OpenCode 2 also: a `fetch` in a Code Mode program was denied and allowed, an
interrupted run withdrew its question without running the call, and without a
daemon the call ran.

## To verify

- To verify: the prompt in the terminal interface closes when the plugin answers
  it (OpenCode 1). Only `opencode run` was tried. That command also refuses
  prompts by itself, so the plugin's answer has to arrive first. It did in both
  tries, but nothing guarantees it.
- To verify: stopping a turn with the keyboard in OpenCode 1 withdraws the
  question. The plugin relies on `session.error` or `session.idle` arriving.
- To verify: calls to MCP servers and Code Mode in OpenCode 1. The rules come
  from the source and were tested with a fake host only.
- To verify: the loop notice of OpenCode 1 with a real repeated call.
- To verify: the desktop app and macOS.
- Known limit: another plugin that runs after this one can still change the
  arguments of an allowed call.
