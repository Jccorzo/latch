# Privacy

What Latch sends, what the relay can observe, and what is kept on disk.

**There is no telemetry.** No program in this repository sends usage data,
crash reports or update checks. The design once planned some operational
metrics with a switch to turn them off; none exist, so there is no switch.
[How to check](#how-to-check).

This page covers the programs in this repository. The hosted relay and the
phone apps are separate and not open source. What they store or log cannot be
seen here. If the phone app is a web page, the server that delivers the page
delivers the code that decrypts your requests.

## What leaves the workstation

`latchd` opens one connection, to the relay you configured. Without a relay it
opens none. The hooks and `latch` talk only to the local socket.

Calls that the policy decides are not sent. A request that needs a person, and
a notice at the end of a run, is sent when a phone is paired and you count as
away.

### Encrypted: the phone can read it, the relay cannot

| Content | Treatment |
|:--|:--|
| Tool name | cut to size |
| Command | scrubbed, at most 4000 characters |
| Tool arguments | scrubbed, at most 16 KiB. This includes file content that the agent is about to write |
| Diff, when an adapter sends one. No adapter that you can start today does | scrubbed, left out when larger than 896 bytes; the file paths are scrubbed too |
| Working directory | scrubbed |
| Repository name, branch or worktree, session identifier, harness and version | **not scrubbed** |
| A SHA-256 digest of the real action | computed before scrubbing, without a salt |
| Risk level and reasons | |
| The agent's last message, at most 2000 characters | scrubbed |
| Text of the harness's notifications | scrubbed |
| Workstation label | |

Four things to know:

- **Names are not scrubbed.** A secret in the name of a repository or a branch, or
  in the key of a JSON argument, reaches the phone. The scrubber looks for
  secrets only, so a customer's name in a path reaches it as well.
- **The scrubber misses things**; see
  [the list](threat-model.md#the-secret-scrubber).
- **The digest covers what was removed.** Someone who can read the event and
  knows everything else in the action could test guesses for a short secret.
- `redact_secrets = false` turns scrubbing off for commands, arguments and
  diffs.

### Not encrypted for the phone: the relay reads it

The connection itself uses TLS, except to a relay on your own machine.

| Data | When |
|:--|:--|
| Workstation identifier, public identity key, `latchd` version | at login. The identifier is also in the address of the connection |
| Device identifier and public request key | at pairing |
| Where a phone takes push messages: a push token, or a browser's push address and keys | when a phone registers |
| Event identifier, kind of delivery, urgency, expiry time | for each request |
| Direction, epoch, session identifier and sequence number of each envelope | for each request |
| That an event is resolved | when it ends |
| A revoked device's identifier | on `latch devices revoke` |

The workstation label is in the pairing link and in encrypted messages. It is
not sent to the relay in clear.

## What the relay can observe

From the data above and the connection, whoever runs the relay can tell:

- your workstation's and your phone's IP addresses;
- when the workstation is connected, and so roughly when you work;
- how many requests there are, when, and how long each one took to answer;
- roughly how large each one is. Sizes are rounded up to 512 bytes, which
  separates a short command from one with a diff;
- roughly how serious each one is, from the urgency;
- which phones belong to which workstation, and when you pair or revoke one;
- when one side reports that a pairing no longer works;
- push tokens, which phones register with a relay that sends push messages.
  Such a relay also passes data to the push services of Apple or Google. The
  reference relay sends none.

It cannot tell the command, the files, the repository, the risk reasons or
whether you approved. The answer is inside the envelope.

The protocol also has a cleartext field for a lock-screen activity (how many
agents run, how many wait) and uploads for large diffs. The daemon uses
neither today. The protocol's own list is in
[protocol/README.md](protocol/README.md) and
[R-10](protocol/open-items.md#r-10-metadata-the-relay-sees).

## What is kept on the workstation

Everything is in the Latch home directory, `~/.latch` by default. The
directory is readable only by you (mode 0700), and the files are written with
mode 0600.

| Path | Content |
|:--|:--|
| `identity.json` | The workstation's private identity key and label |
| `devices/<id>.json` | Each phone's public keys and the current session keys |
| `grants.json` | Temporary grants, with their command patterns |
| `state.json` | Away mode, and revocations the relay has not confirmed |
| `daemon.toml`, `config.toml` | Your settings |
| `latchd.sock`, `latchd.lock` | The socket and the lock |
| `logs/latchd.log`, `.1` to `.3` | The daemon's log, 5 MiB each |
| `logs/hooks.log`, `.1` | The hooks' log, 1 MiB each |

**The keys are ordinary files.** They are not in the system's keychain and not
encrypted. A backup of your home directory contains them.

Session keys move forward with every message, and the old ones are
overwritten. The disk may keep old copies; Latch does not try to prevent that.

Waiting requests are kept in memory only.

`latch init` also writes `settings.json` and `settings.json.latch-backup` in
Claude Code's directory.

## What is logged

`latchd.log` has one JSON object per line: a time, an event name and a few
fields. The fields are identifiers, sizes, counts, durations and outcomes. The
code is written so that commands, arguments, diffs, instructions, pairing links
and keys are not logged.

`hooks.log` has the time, the harness, the hook event, the **tool name**, the
verdict and any error. It has no command and no argument.

Neither file is sent anywhere. There is no audit record: `latchd.log` says how each
request ended and who decided, without the action, and it is rotated and can lose
lines when the disk is slow.

Look at the files before you attach them to a bug report. They hold
identifiers, and error texts can contain paths.

## What the phone keeps

The phone apps are not in this repository. `latch-testphone` keeps its keys and
waiting requests in plain files in its `--state` directory.

## How to check

**In the code.** Network connections of the daemon are opened in one place:

```sh
grep -rn 'TcpStream::connect\|reqwest\|ureq\|hyper::client' crates/*/src
```

This finds `latch-daemon/src/relay.rs`, which connects to the configured relay,
and the test programs (`latch-testphone`, `latch-conformance`). Then look at
the dependencies of the two programs you run:

```sh
cargo tree -p latch-daemon -e normal
cargo tree -p latch-cli -e normal
```

`latch-daemon` has a WebSocket client for the relay. `latch-cli` has no HTTP
client.

**On the machine.** With the daemon running, list its connections. On Linux:

```sh
ss -tnp | grep latchd
```

There should be one, to your relay, or none.
