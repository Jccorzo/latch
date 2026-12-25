# Adapters

An adapter connects one tool to `latchd`. This page says which adapters exist,
what each one can do, and what was really run.

**0 of 620 tools in the [compatibility lab](../compat/README.md) are tested.** The
lab counts a tool only when a named person ran every scenario twice and published
the evidence. Nothing below is such a result. The matrix of the lab lists the
adapter each tool is *expected* to need; that is not a claim that it works.

- [What the words mean](#what-the-words-mean)
- [Status](#status)
- [What each adapter can do](#what-each-adapter-can-do)
- [What you can use today](#what-you-can-use-today)
- [Not built](#not-built)

## What the words mean

| Status | Meaning |
|:--|:--|
| **Real tool, real model** | The adapter ran inside the real tool, with a real model, the real daemon and the test phone |
| **Real tool, scripted model** | The same, but a small program gave fixed answers in place of the model. This shows that the tool calls the adapter and obeys it. It does not show how a model behaves |
| **Built, never run** | Written from the tool's documentation, its source, or someone's notes. Tested with sample input. The tool has never used it |
| **Not built** | There is no code |

All runs were on Linux, on 2026-12-22, and each check was done once unless the row
says otherwise. No adapter has been run on macOS or Windows with a real tool.

## Status

| Tool | Status | Version | How to connect it |
|:--|:--|:--|:--|
| [Claude Code](../crates/latch-adapters/docs/claude-code.md) | **Real tool, real model**: ten checks in runs without a screen ([list](../verify/README.md)). An answer from the phone in an interactive session was not tried | 2.1.355 | `latch init` |
| [Codex](../crates/latch-adapters/docs/codex.md), hooks | **Real tool, scripted model** (`codex exec`). Approving the hooks inside Codex was skipped with an option | 0.179.0 | by hand, [see below](#codex) |
| [OpenCode](../integrations/opencode/README.md) | **Real tool, scripted model** (`opencode run`) | 1.19.6 and 2.6.7 | its own installer |
| [Pi](../integrations/pi/README.md) | **Real tool, scripted model** | 1.11.0 | its own installer |
| [omp](../integrations/pi/README.md) | **Real tool, scripted model** | 19.8.9 | its own installer |
| aider, through the [terminal wrapper](#terminal-wrapper) | **Real tool, scripted model**: approve and deny only | 0.86.2 | `latch-pty-run` |
| [Gemini CLI](../crates/latch-adapters/docs/gemini.md) | **Real tool, scripted model**, with a test build | 0.74.1 | **no command** |
| [Qwen Code](../crates/latch-adapters/docs/qwen.md) | **Real tool, scripted model**, with a test build. Its permission dialog was not reached | 0.31.0 | **no command** |
| [GitHub Copilot CLI](../crates/latch-adapters/docs/copilot.md) | **Real tool, scripted model**, with a test build | 1.0.129 | **no command** |
| [Crush](../crates/latch-adapters/docs/crush.md) | **Real tool, scripted model**, with a test build | 1.1.0 | **no command** |
| [Goose](../crates/latch-adapters/docs/goose.md) | **Real tool, scripted model**, with a test build | 1.64.0 | **no command** |
| [Factory Droid](../crates/latch-adapters/docs/droid.md) | **Built, never run**, from the documentation | | **no command** |
| [Cursor](../crates/latch-adapters/docs/cursor.md) | **Built, never run**, from a third party's notes and partly from memory | | **no command** |
| [Codex app-server](../crates/latch-adapters/docs/codex.md) proxy | **Built, never run** with a request. Only the first exchange of messages was seen, with 0.179.0 | | **no command** |
| [ACP](../crates/latch-adapters/docs/acp.md) editors and agents, such as Zed | **Built, never run**, from the protocol's documents | | **no command** |
| [MCP](../crates/latch-adapters/docs/mcp.md) servers | **Built, never run** with a real client. It ran in front of one real server with a script as the client, with a test build | | **no command** |
| Everything else in the matrix | **Not built** as an adapter of its own. A tool that starts one of the agents above may get its hooks; not tested | | |

**"No command"** means that the adapter is library code and that `latch` has no
command that installs or starts it. You cannot use it without writing a program.
`latch init` sets up Claude Code and nothing else. **"With a test build"** means
that the run used a build of `latch` that connected the library code to a command.
That build is not in this repository.

The evidence is in [`compat/recipes/`](../compat/recipes) (one `recipe.toml` for
each tool, under `[facts]`), in [`verify/`](../verify/README.md), and for the
documentation that was read in the
[hook survey](../crates/latch-adapters/docs/hook-survey.md).

## What each adapter can do

These columns come from the code. Whether the tool obeys was seen only as far as
the status above says.

- **Block**: hold the action until there is an answer, and refuse it.
- **Skip the tool's prompt**: a yes in Latch is enough; the tool does not ask
  again.
- **Steer**: give the model your text with a denial.
- **Edit**: run changed arguments.
- **End the run**: end the turn when the daemon says so. **None of these was
  checked against the real tool**, and today almost nothing makes the daemon say
  so: see [stopping a run](how-it-works.md#stopping-a-run).
- **Sub-agent**: say which sub-agent an action comes from.

| Adapter | Block | Skip the tool's prompt | Steer | Edit | End the run | Sub-agent |
|:--|:--|:--|:--|:--|:--|:--|
| Claude Code | yes | yes | yes | yes | yes | yes |
| Codex, hooks | yes | yes | yes | only in bypass mode | no | yes |
| Codex app-server proxy | yes | yes | only for two older kinds of request | no | yes | no |
| OpenCode | yes | yes | yes | yes, with exceptions | no | no |
| Pi | yes | Pi has no prompt | yes | yes | no | no |
| omp | yes | yes | yes | yes, not for every tool | no | no |
| Terminal wrapper | only at a prompt it knows | types the answer | only at a prompt for text | no | yes, checked with a stand-in program | no |
| Gemini CLI | yes | no | yes | yes, not run | yes | no |
| Qwen Code | yes | yes | yes | yes | yes | yes |
| GitHub Copilot CLI | yes | yes | yes | yes | no | yes |
| Crush | yes | yes | yes | yes, merged into the call | yes | no |
| Goose | yes | no | yes | no | no | no |
| Factory Droid | yes | yes | yes | yes | yes | no |
| Cursor | shell commands and MCP tools only | not relied on | yes | no | no | no |
| ACP | yes | yes, when the agent offers "allow once" | no | no | yes | no |
| MCP gate | yes | no: the client asks first | yes, as the result of the call | yes | no | no |

An adapter that can only watch is possible in the
[local protocol](protocol/06-local.md#observe-only-requests). The only one today is
`latch-shim` without `--guard`.

What the adapters do not see:

- Claude Code: `AskUserQuestion`, file mentions, commands that a skill injects.
- Codex, outside bypass mode: every action that Codex does not want approved. A
  Latch deny rule does not stop those.
- Codex app-server proxy: input to a running terminal, permission requests and
  "human command" checkpoints.
- ACP and MCP: every action that does not go over that connection.
- Tools whose hooks do not say that prompts are switched off (Gemini CLI, Copilot
  CLI, Crush, Goose, Cursor): Latch cannot tell, and does not deny when it gets no
  answer.

## What you can use today

### Claude Code

`latch init` installs hooks for `PreToolUse`, `Notification`, `Stop` and
`SubagentStop`. Every tool call except `AskUserQuestion` goes to the daemon. The
end of a run, the end of a sub-agent and "needs your attention" become notices.

With Claude Code 2.1.335 or later it installs seven more, which only report:
`UserPromptSubmit`, `PermissionRequest`, `PostToolBatch`, `SubagentStart`,
`StopFailure`, `Interrupt` and `SessionEnd`. They answer nothing and hold nothing
up. An older version does not know all of them, and would show a warning about its
settings at every start, so it does not get them.

#### Whether an agent works

From these reports the daemon knows whether an agent works, waits for you or has
stopped. `latch status` says it, and a phone can show it on its lock screen. It is
said only for sessions whose every end Latch hears of: Claude Code from 2.1.335
on, with all hooks. No other tool is followed yet. What was seen:

| What happens | What Latch says |
|:--|:--|
| The agent works, also with a sub-agent in the background | Works |
| Its turn ends, you press Esc or Ctrl+C, the connection to the model fails, the terminal is closed, the session is left | Stopped, a few seconds later |
| It asks you a question, shows a plan, or asks before it changes a file | Asked something on this computer |
| It asks before it runs a **command** | Works, and after a minute "not known". Claude Code does not report a "yes" before the command is over, so a question that is still open and a command that runs look the same |
| Its process is killed (`kill -9`), or it gives no sign for 15 minutes | Not known since the last sign. A long command looks the same, and the next sign puts it right |
| A server that it started goes on running after its turn | Stopped |
| You run a command yourself with `!` | Nothing. Claude Code reports no beginning for it |
| Another hook sends the agent on after its turn | Stopped for a moment at most, then works |
| The daemon starts while a session runs | Not known until your next prompt in it |

MCP tools that Claude Code calls are covered by the hook. They have medium risk,
because Latch does not know what they do.

### Codex

`latch hook codex` works, but `latch init` does not install it. `latch doctor`
checks the file once it has Latch's hooks; it cannot see whether you approved
them inside Codex. Add this to `~/.codex/hooks.json`, with the full path of your
`latch`:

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

If you have hooks there already, add these to them. Codex skips a new hook until
you approve it inside Codex. To verify: that step; the runs skipped it.

### OpenCode, Pi and omp

These are plugins in TypeScript. Build them, then run the installer in the
plugin's directory:

```sh
cd integrations
npm ci --ignore-scripts && npm run build
(cd opencode && node dist/install.js)
(cd pi && node dist/install.js)                  # Pi
(cd pi && node dist/install.js --harness omp)    # omp
```

omp blocks a call when an extension takes longer than 30 seconds, so the plugin
gives up after 25. [Its page](../integrations/pi/README.md#more-time-in-omp) says how
to raise both limits.

Pi has no prompt of its own, and omp and OpenCode show few by default. When Latch
has no answer because the daemon is stopped, the action runs.

### Terminal wrapper

For agents without hooks. `latch run` is not built; the separate program
[`latch-pty-run`](commands.md#latch-pty-run) does the work. It reads the screen,
which can be misread, so use a hook where there is one.

It tells the phone that the program waits, repeats itself or is silent for five
minutes. With `--type-answers` it can also type your answer, but only for prompts
that are marked for it. In the built-in table those are aider's.

### PATH stand-ins

[`latch-shim`](commands.md#latch-shim) puts stand-ins for chosen commands in front of
an agent's `PATH`. They catch a careless agent, not one that calls a program by its
path.

### Your own application

Any program can speak the [local protocol](protocol/06-local.md). There is a Rust
crate and a TypeScript package for that: [embed.md](embed.md).

## Not built

- Commands for the adapters marked "no command".
- A bridge for terminal multiplexers that sends their own alerts to the phone.
  Agents in the panes are covered by their own hooks.
- Pairing a container with a token that works once. `latchd --headless` only makes
  the daemon treat you as always away. `latch pair --accept-code` works without a
  terminal, if you have a way to pass the link and the code.
- An adapter for agents that run on somebody else's machines.
- [Guides](migration/README.md) for people who leave a closed tool. One guide is
  written, for Claude Code's own permission rules.

`cargo run -p latch-compat -- summary` prints the numbers of the lab. It groups
tools by adapter types A1 to A8; [the protocol of the lab](../compat/PROTOCOL.md#adapters)
says what those are.
