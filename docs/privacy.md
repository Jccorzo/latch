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
| Diff, when an adapter sends one. No adapter that you can start today does | scrubbed, left out when larger than 8192 bytes, or when the whole request would be larger than 64 KiB with it; the file paths are scrubbed too |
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
| Where a phone takes push messages: push tokens, which app they belong to, whether you want the card on the lock screen and a name for each Live Activity on show, or a browser's push address and keys | when a phone registers |
| Whether a card is needed, that is whether an agent worked in the last quarter of an hour or a request waits. How the agents are is encrypted for each phone, always in the same length | when something changes and every ten minutes, **only while a phone wants the card** |
| Event identifier, kind of delivery, urgency, expiry time | for each request |
| Direction, epoch, session identifier and sequence number of each envelope | for each request |
| The size of each envelope, in steps of 512 bytes. A request that is too long for a push message is compressed when that makes it fit, and then the size also depends a little on what it says. `compress_events = false` turns that off ([configuration](configuration.md)) | for each request |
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

**The card on the lock screen adds one thing.** A phone can show on its lock
screen how your agents are. The relay, Apple and Google cannot read it: it is
encrypted for that phone. But it is sent when something changes, so whoever runs
the relay can tell roughly when agents work, also when they ask nothing. As long
as no phone wants the card, the daemon sends none of this. The switch is in the
phone's app.

On an iPhone the key for the card lies in a file that the app shares with the
part of it that draws on the lock screen, because that part may not read the
keychain. The key changes once a day, on the computer and then on the phone as soon
as the app has read a new state, and the old one is forgotten. Whoever takes the
key can read the states of that day and the ones that follow, if they get hold of
them, and those can hold the command of a request that waited. They cannot read
what they recorded before. Pairing again ends it. The key opens no request and
signs no answer.

The protocol also has uploads for large diffs. The daemon does not use them
today. The protocol's own list is in
[protocol/README.md](protocol/README.md) and
[R-10](protocol/open-items.md#r-10-metadata-the-relay-sees).

## What is kept on the workstation

Everything is in the Latch home directory, `~/.latch` by default. The
directory is readable only by you (mode 0700), and the files are written with
mode 0600.

| Path | Content |
|:--|:--|
| `identity.json` | The workstation's private identity key and label |
| `devices/<id>.json` | Each phone's public keys and the current session keys, among them the one for the card and since when it is in use |
| `grants.json` | Temporary grants, with their command patterns |
| `state.json` | Away mode, and revocations the relay has not confirmed |
| `card.json` | When the last state for the card was sent. Nothing else about it |
| `daemon.toml`, `config.toml` | Your settings |
| `latchd.sock`, `latchd.lock` | The socket and the lock |
| `decisions/decisions.jsonl`, `decisions/decisions-<time>.jsonl` | The decision record: one line for every request that ended, 8 MiB a file. Never deleted unless you say so |
| `logs/latchd.log`, `.1` to `.3` | The daemon's log, 5 MiB each |
| `logs/hooks.log`, `.1` | The hooks' log, 1 MiB each |

**The keys are ordinary files.** They are not in the system's keychain and not
encrypted. A backup of your home directory contains them.

Session keys move forward with every message, and the old ones are
overwritten. The disk may keep old copies; Latch does not try to prevent that.

Waiting requests are kept in memory only, and so is what the daemon knows of your
agents' sessions: when a turn began, when it ended, and the names the agent gives
to them. The hooks for that also read what you type and what a tool returned,
because Claude Code hands it to them. They pass none of it on.

`latch init` also writes `settings.json` and `settings.json.latch-backup` in
Claude Code's directory.

## What is logged

`latchd.log` has one JSON object per line: a time, an event name and a few
fields. The fields are identifiers, sizes, counts, durations and outcomes. The
code is written so that commands, arguments, diffs, instructions, pairing links
and keys are not logged.

`hooks.log` has the time, the harness, the hook event, the **tool name**, the
verdict and any error. It has no command and no argument.

Neither file is sent anywhere. Both are for finding faults: they are rotated
away, and `latchd.log` can lose lines when the disk is slow. What lasts is the
decision record.

## The decision record

The daemon writes one line for every request that ended to
`decisions/decisions.jsonl` in the Latch home directory, and `latch log` shows
them. The line is written before the adapter gets its answer.

A line holds:

- the time, and how long the request took;
- who asked: the harness, the session, the adapter and the repository's name;
- the tool's name and, for a command, the name of the program it starts with
  (`git` for `git push origin main`);
- the SHA-256 digest of the action;
- the risk level and the names of the reasons for it;
- the verdict, who decided (`policy`, `phone` with the device, `local`,
  `timeout`, `withdrawn`, or why nobody did), and how the request ended;
- whether a temporary permission was used or given;
- whether the session ran without permission prompts;
- whether the line corrects the one before it: you stopped the agent from the
  phone in the moment its request was being written down, and it was denied.

A line never holds the command line, arguments, a path, file contents, a reason
somebody typed, or a key. With the digest you can check whether a command you
already know is the one that ran. The command cannot be read from it.

What you should know about it:

- **It is not proof against tampering.** It is a file of yours. Any program
  that runs as you can change or delete it, and so can the agent, by a way
  that Latch does not see. The built-in rule only stops tool calls that name
  the Latch home directory.
- **When it cannot be written, Latch lets nothing through.** A verdict of
  `allow` becomes `deny`, with a reason that says so, until the record works
  again. This is on purpose: otherwise an agent that fills the disk could
  choose when Latch stops remembering. `latch doctor` says what is wrong.
- **Nothing is deleted unless you say so.** A file is closed before it grows
  past 8 MiB and gets the time in its name. `decision_record_keep_files` in
  `daemon.toml` sets how many closed files are kept; without it all are.
  Every tool call is a line of about 300 bytes, so a busy agent writes a few
  megabytes a week.
- A line is in the file before the answer is given, and is not forced to the
  disk. A power failure can lose the last lines.
- A request whose caller went away has a line (`abandoned`). A request the
  daemon never got has none: when the daemon is stopped, nothing is recorded.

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
