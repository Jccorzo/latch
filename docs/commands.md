# Commands

Every program, command and flag in this repository, taken from the argument
parsers. Each program also has `--help` and `--version`.

- [latch](#latch)
- [latchd](#latchd)
- [latch-pty-run](#latch-pty-run)
- [latch-shim](#latch-shim)
- [latch-testphone](#latch-testphone)
- [latch-dev-relay](#latch-dev-relay)
- [latch-conformance](#latch-conformance)

`latch-compat` and `latch-vectors` are tools for working on this repository.
See the [latch-compat notes](../crates/latch-compat/README.md) and
[protocol/README.md](protocol/README.md).

## latch

Talks to a running `latchd`; `latch log`, `latch doctor` and `latch hook` also
work without one. Exit codes: 0 the command did what was asked, 1 it
did not and the reason is printed, 2 the command line was not understood.
`latch hook` always exits with 0.

`LATCH_HOME` sets the Latch home directory (default `~/.latch`). `NO_COLOR`
turns colours off.

| Command | What it does |
|:--|:--|
| `latch init [-y\|--yes]` | Finds Claude Code, shows the hooks it would add to its settings, and asks. Then offers pairing. `--yes` installs without asking and does not start pairing. Claude Code is the only agent it sets up today |
| `latch pair` | Shows a QR code and a link, then asks whether both sides show the same six-digit code. Says so when the new pairing replaces an earlier one, and removes that one on a yes |
| `latch pair --accept-code CODE` | Accepts only if the code is `CODE`, and asks nothing. `-` reads the expected code from standard input once a phone has answered |
| `latch pair --json --accept-code CODE` | The same with one JSON object per line: `started`, `code`, `paired`. `code` has the phone's `platform`, and `replaces_device_id` when the phone was paired before; `paired` then has `replaced_device_id` |
| `latch devices [list] [--json]` | Lists paired phones. A phone that reported that its keys no longer work is marked `BROKEN since` a date; pair it again |
| `latch devices revoke <device_id> [--json]` | Removes a phone and its keys. Temporary permissions that it gave end at once |
| `latch status [--json]` | The daemon, the relay connection and why it is down, what else is wrong with the relay, away mode and until when, a mistake in a policy file or a setting in it that does nothing, how the agents are, phones, waiting requests, and the push quota |
| `latch away [on\|off\|auto]` | `on`: always send to the phone. `off`: never. `auto`: what `presence` in `daemon.toml` says. The default is `on` |
| `latch away <mode> --for DURATION` | Keeps the mode for a time such as `30m`, `2h` or `1h30m`, 30 days at most, then goes back to `auto`. The daemon keeps the time and the command returns at once. `latch away auto` goes back early. Not with `auto` |
| `latch approve [event_id]` | Allows a waiting request. The identifier can be left out when exactly one waits |
| `latch deny [event_id] [--reason TEXT]` | Denies it. The agent reads the text |
| `latch log [-n COUNT] [--all] [--json]` | Shows the [decision record](privacy.md#the-decision-record): the last 20 requests that ended, or `COUNT` of them, or all that are kept. One line each: the time (UTC), the verdict, who decided, the tool, the risk, and how it ended. `--json` prints the lines as they are in the files. It reads the files itself and needs no daemon |
| `latch doctor [--json]` | Checks the set-up. See [troubleshooting.md](troubleshooting.md#latch-doctor) |
| `latch hook claude`, `latch hook codex` | Called by the agent's hook. Reads one event from standard input |
| `latch completions <shell>` | Prints a completion script |

Notes:

- `latch approve` needs no phone, no code and no biometric check, also for
  high and critical risk. Any program running as you can do the same. See
  [threat-model.md](threat-model.md#the-coding-agent-itself).
- In mode `auto`, `presence` in `daemon.toml` says when requests go to the
  phone. With the default, `"away"`, that is always. Only `"system"` looks at
  the keyboard and mouse. `latch status` cannot see which of these is set, so
  it says "you are taken to be away" or "you are taken to be at this computer"
  and not what the keyboard did.
- Without `--for`, `on` and `off` last `away_override_min` minutes (12 hours by
  default).
- `latch status` does not list notices, such as a loop notice.
- `Agents` in `latch status` is what a phone's lock screen says of this
  computer: whether agents work, wait for you or have stopped, and since when. It
  says "not known" when it does not know. A line `Not followed` names an agent
  whose end Latch would not hear of, with the reason and what to do: for Claude
  Code mostly `latch init`, which adds the hooks that are missing. Claude Code
  2.1.335 or later is needed for this. See
  [adapters.md](adapters.md#whether-an-agent-works).
- There is no command to uninstall the hooks or to stop the daemon.

### Not built yet

These names are reserved. Each prints that it is not built yet and exits
with 1.

| Command | Planned for |
|:--|:--|
| `latch codex-server` | The Codex app-server proxy. The library code exists and is tested; the command is not connected to it |
| `latch acp-wrap` | A proxy between an ACP editor and an agent. The same: library code, no command |
| `latch mcp-gate` | An approval gate for MCP servers. The same: library code, no command |
| `latch run` | Running a command-line agent inside a terminal wrapper. The separate program [`latch-pty-run`](#latch-pty-run) does this today |
| `latch shim` | Stand-ins on `PATH` for chosen commands. The separate program [`latch-shim`](#latch-shim) does this today |
| `latch login`, `latch upgrade` | Accounts |

## latchd

The daemon. It moves to the background once its socket answers, and waits up to
10 seconds for that.

| Flag | Meaning |
|:--|:--|
| `--home DIR` | The Latch home directory. Wins over `LATCH_HOME` |
| `--relay URL` | The relay. Wins over `daemon.toml` |
| `--foreground` | Stay in the terminal, and write the log there as well |
| `--headless` | Nobody sits at this machine: always treat the user as away |
| `--check-config` | Reads `daemon.toml`, says whether `latchd` would start with it, and exits with 0 or 1. Starts nothing. `latch doctor` uses it |
| `-h`, `--help`; `-V`, `--version` | |

To stop it, press Ctrl-C with `--foreground`, or send the process a normal
termination signal. One daemon runs per home directory. There is no command that
sets it up as a service; [install.md](install.md#start-the-daemon-at-login) has
files for that. On Windows the daemon has code for a named pipe, but the `latch`
command refuses to run there, so Latch is not usable on Windows.

Pairing a container with a one-time token is planned and not built.
`--headless` today changes only the presence setting.

## latch-pty-run

Runs a program in a terminal that Latch watches, for agents without hooks. Linux
and macOS only. On macOS, a program that suspends itself with Ctrl-Z leaves the
shell without its terminal; this is a known fault.

`latch-pty-run [--type-answers] [--name NAME] [--shims] [--] COMMAND [ARGUMENT...]`

| Flag | Meaning |
|:--|:--|
| `--type-answers` | Ask the phone about prompts that Latch knows how to answer, and type the answer. Without it the phone is only told that the program waits. With the built-in table only aider's prompts can be answered |
| `--name NAME` | The program's name, for the table of prompts and for the phone |
| `--shims` | Put the directory of `latch-shim` first in the program's `PATH` |

Your own prompts go into `prompts.toml` in the Latch home directory.

## latch-shim

Puts small stand-ins for chosen commands into a directory. An agent that has the
directory first in its `PATH` then runs the stand-in, which tells or asks the
daemon and runs the real command. It is a tripwire and not a sandbox: an agent
can call the real program by its path. Linux and macOS only.

| Command | What it does |
|:--|:--|
| `latch-shim install [--guard] [--fail-closed] [--dir DIR] [COMMAND...]` | Makes stand-ins. Without `--guard` they only report. With it they wait for an answer. With `--fail-closed` nothing but a yes lets the command run |
| `latch-shim status [--dir DIR]` | Shows them |
| `latch-shim uninstall [--dir DIR]` | Removes them |

They act only when `LATCH_AGENT_SESSION` is set. `latch-pty-run` sets it.

On macOS, install and uninstall them while no agent works. The stand-ins are
more names for one file, and now and then the system kills a command (signal 9)
that starts at the very moment in which such a name is made or removed.

## latch-testphone

A stand-in for the phone app, for development and tests. It keeps its keys in
plain files, and it claims any presence you tell it to. Do not pair it with a
workstation you use for real work.

Every command needs `--state DIR`, the directory with the phone's keys.

| Command | What it does |
|:--|:--|
| `pair <LINK> [--label TEXT] [--timeout SECONDS] [--replaces DEVICE_ID]` | Answers a pairing link and prints the six-digit code. Defaults: `Test phone`, 300. `--replaces` names the device this phone was in an earlier pairing |
| `events [--wait SECONDS] [--json]` | Prints waiting requests. `--wait` waits for an unanswered one |
| `push` | Reads the body of one push message from standard input, handles it as a phone app would, and prints what it brought. No push service is involved |
| `diff <EVENT_ID>` | Prints a request's diff |
| `approve <EVENT_ID>` | Approves |
| `approve <EVENT_ID> --grant NUMBER` | Also accepts a temporary permission that the workstation suggests. `events` lists them with their numbers |
| `approve <EVENT_ID> --pattern P [--ttl SECONDS] [--scope session\|worktree\|repository]` | For testing a workstation: sends a permission made up here. The daemon refuses any that it did not suggest. Defaults: 900, `session` |
| `approve <EVENT_ID> --args JSON` | Approves with other tool arguments. Not together with `--grant` or `--pattern` |
| `deny <EVENT_ID>` | Denies |
| `steer <EVENT_ID> <TEXT> [--comment PATH:SIDE:LINE:TEXT]` | Denies, with instructions for the agent. `--comment` adds a remark on one line of the diff, with SIDE `old` or `new`; it can be repeated, and needs a request that has a diff |
| `revert`, `kill`, `pause`, `continue <EVENT_ID>` | The other answers of the protocol. `kill`, `pause` and `continue` are accepted for a loop notice only, and `kill` and `pause` only when the notice offers them ([how-it-works.md](how-it-works.md#stopping-a-run)). `revert` undoes nothing, and no request accepts it today |
| `stop [--harness NAME --session ID] [--wait SECONDS]` | Stops an agent at any time, whether or not a request waits ([how-it-works.md](how-it-works.md#stopping-a-run)). Without `--harness` and `--session` it stops the session of the newest event this phone has opened. It prints what the workstation did, or, after 10 seconds without a result, that the relay only keeps the command. `--wait` changes the 10 seconds |
| `auto --policy approve-all\|deny-all [--max-events N] [--idle-timeout SECONDS]` | Answers without asking |
| `auto --policy script FILE` | Answers by a JSON list of rules |

The commands that answer, and `stop`, take `--presence none|unlocked|biometric`. The default
is `unlocked`; for `auto` it is `biometric`. The daemon refuses every answer with
`none`. Without `biometric` it refuses to let high and critical risk run, and
refuses `continue`.

## latch-dev-relay

The reference relay: in memory, plain HTTP, no accounts, no push messages.

| Flag | Meaning |
|:--|:--|
| `--listen ADDR` | Address to listen on. Default `127.0.0.1:8787` |
| `--web-push-key ID=KEY` | The public key the relay names to a browser (`GET /v1/push/web-key`): a name and 65 bytes as base64url. Without the option, an example key from RFC 8292 that nobody should use elsewhere |
| `--pushes-limit N` | Refuse requests with `quota_exceeded` after N pushes per workstation |
| `--public-url URL` | The address clients use, when a proxy is in front |
| `--feature NAME` | One more name to report to workstations. The features the relay has are always reported. Can be repeated |
| `--quiet` | No log lines |

Its own choices are listed in its
[notes](../crates/latch-dev-relay/NOTES.md).

## latch-conformance

Plays a workstation and a phone against a relay and checks the protocol. It
registers new workstations and devices and leaves them there, so do not point
it at a relay that people use. Exit codes: 0 every case passed, 1 a case
failed, 2 wrong arguments.

| Flag | Meaning |
|:--|:--|
| `--relay URL` | The relay to test. Required, except with `--list` |
| `--only NAME` | Only cases whose name starts with NAME. Can be repeated |
| `--timeout SECONDS` | Longest wait for one request or frame. Default 10 |
| `--ca-file FILE` | Extra certificate authorities to trust, as PEM |
| `--json` | Print the report as JSON |
| `--list` | List the cases and exit |
