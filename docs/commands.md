# Commands

Every program, command and flag in this repository, taken from the argument
parsers. Each program also has `--help` and `--version`.

- [latch](#latch)
- [latchd](#latchd)
- [latch-testphone](#latch-testphone)
- [latch-dev-relay](#latch-dev-relay)
- [latch-conformance](#latch-conformance)

`latch-compat` and `latch-vectors` are tools for working on this repository.
See the [latch-compat notes](../crates/latch-compat/README.md) and
[protocol/README.md](protocol/README.md).

## latch

Talks to a running `latchd`. Exit codes: 0 the command did what was asked, 1 it
did not and the reason is printed, 2 the command line was not understood.
`latch hook` always exits with 0.

`LATCH_HOME` sets the Latch home directory (default `~/.latch`). `NO_COLOR`
turns colours off.

| Command | What it does |
|:--|:--|
| `latch init [-y\|--yes]` | Finds Claude Code, shows the hooks it would add to its settings, and asks. Then offers pairing. `--yes` installs without asking and does not start pairing. Claude Code is the only agent it sets up today |
| `latch pair` | Shows a QR code and a link, then asks whether both sides show the same six-digit code |
| `latch pair --accept-code CODE` | Accepts only if the code is `CODE`, and asks nothing. `-` reads the expected code from standard input once a phone has answered |
| `latch pair --json --accept-code CODE` | The same with one JSON object per line: `started`, `code`, `paired` |
| `latch devices [list] [--json]` | Lists paired phones |
| `latch devices revoke <device_id> [--json]` | Removes a phone and its keys |
| `latch status [--json]` | The daemon, the relay connection, phones and waiting requests |
| `latch away [on\|off\|auto]` | `on`: always send to the phone. `off`: never. `auto`: what `presence` in `daemon.toml` says. The default is `on` |
| `latch away <mode> --for DURATION` | Keeps the mode for a time such as `30m`, `2h` or `1h30m`, 30 days at most, then goes back. The command keeps running until then; Ctrl-C goes back early |
| `latch approve [event_id]` | Allows a waiting request. The identifier can be left out when exactly one waits |
| `latch deny [event_id] [--reason TEXT]` | Denies it. The agent reads the text |
| `latch doctor [--json]` | Checks the set-up. See [troubleshooting.md](troubleshooting.md#latch-doctor) |
| `latch hook claude`, `latch hook codex` | Called by the agent's hook. Reads one event from standard input |
| `latch completions <shell>` | Prints a completion script |

Notes:

- `latch approve` needs no phone, no code and no biometric check, also for
  high and critical risk. Any program running as you can do the same. See
  [threat-model.md](threat-model.md#the-coding-agent-itself).
- `latch away auto` prints that requests go to the phone "when the keyboard and
  mouse are idle". That is true only with `presence = "system"`. With the
  default, `auto` always sends them.
- Without `--for`, `on` and `off` last `away_override_min` minutes (12 hours by
  default).
- There is no command to uninstall the hooks or to stop the daemon.

### Not built yet

These names are reserved. Each prints that it is not built yet and exits
with 1.

| Command | Planned for |
|:--|:--|
| `latch codex-server` | The Codex app-server proxy. The library code exists and is tested; the command is not connected to it |
| `latch acp-wrap` | A proxy between an ACP editor and an agent |
| `latch mcp-gate` | An approval gate for MCP servers |
| `latch run` | Running a command-line agent inside a terminal wrapper |
| `latch shim` | Wrappers on `PATH` that make sure the hooks are present |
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
| `-h`, `--help`; `-V`, `--version` | |

To stop it, press Ctrl-C with `--foreground`, or send the process a normal
termination signal. One daemon runs per home directory. There is no service
file. It does not run on Windows.

Pairing a container with a one-time token is planned and not built.
`--headless` today changes only the presence setting.

## latch-testphone

A stand-in for the phone app, for development and tests. It keeps its keys in
plain files, and it claims any presence you tell it to. Do not pair it with a
workstation you use for real work.

Every command needs `--state DIR`, the directory with the phone's keys.

| Command | What it does |
|:--|:--|
| `pair <LINK> [--label TEXT] [--timeout SECONDS]` | Answers a pairing link and prints the six-digit code. Defaults: `Test phone`, 300 |
| `events [--wait SECONDS] [--json]` | Prints waiting requests. `--wait` waits for an unanswered one |
| `diff <EVENT_ID>` | Prints a request's diff |
| `approve <EVENT_ID>` | Approves |
| `approve <EVENT_ID> --pattern P [--ttl SECONDS] [--scope session\|repository]` | Also allows matching commands for a while. Defaults: 900, `session` |
| `approve <EVENT_ID> --args JSON` | Approves with other tool arguments. Not together with `--pattern` |
| `deny <EVENT_ID>` | Denies |
| `steer <EVENT_ID> <TEXT>` | Denies, with instructions for the agent |
| `revert`, `kill`, `pause`, `continue <EVENT_ID>` | The other answers of the protocol. The daemon undoes and stops nothing: it treats `revert`, `kill` and `pause` as a denial |
| `auto --policy approve-all\|deny-all [--max-events N] [--idle-timeout SECONDS]` | Answers without asking |
| `auto --policy script FILE` | Answers by a JSON list of rules |

The commands that answer take `--presence none|unlocked|biometric`. The default
is `unlocked`; for `auto` it is `biometric`. The daemon refuses to approve high
and critical risk without `biometric`.

## latch-dev-relay

The reference relay: in memory, plain HTTP, no accounts, no push messages.

| Flag | Meaning |
|:--|:--|
| `--listen ADDR` | Address to listen on. Default `127.0.0.1:8787` |
| `--pushes-limit N` | Refuse requests with `quota_exceeded` after N pushes per workstation |
| `--public-url URL` | The address clients use, when a proxy is in front |
| `--feature NAME` | A name to report to workstations. Can be repeated |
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
