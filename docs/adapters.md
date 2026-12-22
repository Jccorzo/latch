# Adapters

An adapter is the piece that connects one kind of tool to `latchd`. The plan
has eight types, A1 to A8. **Two have code today: A1 for Claude Code and Codex,
and A2 as a library that no command starts yet.**

**0 of 620 tools in the compatibility lab have been tested.** No adapter has
run against a live agent. The count comes from

```sh
cargo run -p latch-compat -- summary
```

and the rules for earning a status are in the
[lab's README](../compat/README.md). The matrix there lists which adapter each
tool is *expected* to need. That is not a claim that it works.

| Type | For | State |
|:--|:--|:--|
| A1 | Agents with hooks | Claude Code: built. Codex: built, installed by hand. Others: not built |
| A2 | Codex app-server | Library built; the command is not |
| A3 | Extensions for Pi and omp | Not built |
| A4 | ACP and MCP | Not built |
| A5 | Terminal multiplexers | Not built |
| A6 | Terminal wrapper | Not built |
| A7 | Containers and virtual machines | One flag exists |
| A8 | Closed projects | Guides not written |

The daemon's side is the same for all: an adapter speaks the
[local protocol](protocol/06-local.md). An application can do that today
without waiting for one of these.

## A1: hooks

The agent runs a Latch program before a tool call and obeys its answer. This is
the best kind of connection: it sits inside the agent, it can block, and a
denial can carry text to the model.

**Claude Code** is built. `latch init` installs hooks for `PreToolUse`,
`Notification`, `Stop` and `SubagentStop`. It gates every tool call except
`AskUserQuestion`, and reports the end of a run. It has been tested with
hand-written payloads only. Everything it assumes is in
[claude-code.md](../crates/latch-adapters/docs/claude-code.md).

**Codex** is built. `latch hook codex` works, but `latch init` does not
install it and `latch doctor` does not check it. Add this to
`~/.codex/hooks.json`, with the full path of your `latch`:

```json
{
  "hooks": {
    "PermissionRequest": [{ "hooks": [{ "type": "command", "command": "/path/to/latch hook codex", "timeout": 600 }] }],
    "PreToolUse": [{ "hooks": [{ "type": "command", "command": "/path/to/latch hook codex", "timeout": 600 }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "/path/to/latch hook codex", "timeout": 10 }] }],
    "SubagentStop": [{ "hooks": [{ "type": "command", "command": "/path/to/latch hook codex", "timeout": 10 }] }]
  }
}
```

If you have hooks there already, add these to them. Codex skips a new hook
until you approve it inside Codex. Outside bypass mode, Latch is asked only
about actions that Codex itself wants approved, so a Latch deny rule does not
see the rest. Details and open questions are in
[codex.md](../crates/latch-adapters/docs/codex.md). That file says that
`latch init` installs these hooks; it does not yet.

Hooks for other agents, such as OpenCode, are planned and not built.

## A2: Codex app-server proxy

This sits between Codex's app-server and the program that drives it. Every line
passes through unchanged. When Codex asks for approval, the question goes to
the front end and to Latch, and the first answer wins. It is meant for a Codex
where hooks cannot be used.

The code is in
[`crates/latch-adapters/src/codex/appserver`](../crates/latch-adapters/src/codex/appserver)
and is tested against a stand-in for Codex. `latch codex-server` is not
connected to it and prints that it is not built. The protocol gives a refused
action no text for the model, so instructions do not reach the agent this way.

## A3: extensions for Pi and omp

The plan is an extension that these agents load. It would see each tool call
before it runs and could hold, stop or change it.

Nothing is built.

## A4: ACP and MCP

The plan is two commands. `latch acp-wrap` would sit between an editor and an
agent that speak the Agent Client Protocol, and answer the agent's permission
requests. `latch mcp-gate` would stand in front of MCP servers whose tools need
approval. Actions that do not use that connection would not be seen.

Neither is built. MCP tools that Claude Code calls are already gated by its
hook, with medium risk because Latch does not know what they do.

## A5: terminal multiplexers

Agents that run in the panes of a multiplexer are covered by their own hooks
(A1). The plan is a bridge that also sends the multiplexer's own alerts to the
phone.

Nothing is built.

## A6: terminal wrapper

The plan is `latch run -- <command>`. It would run a command-line agent in a
terminal that Latch controls and look for questions on the screen. This would
be the least exact adapter, because a screen can be misread.

Nothing is built.

## A7: containers and virtual machines

The daemon would run next to an agent in a container, with no screen, paired by
a token that works once.

`latchd --headless` exists. It only makes the daemon treat you as always away,
which is the default anyway. Pairing with a token is not built. `latch pair
--accept-code` works without a terminal, if you have a way to pass the link and
the code.

## A8: closed projects

Some tools in the matrix are closed or archived. They get no adapter. The plan
is a guide for people who move away from each.

None is written. See [migration/README.md](migration/README.md).
