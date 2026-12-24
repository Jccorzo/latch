# Getting started

This page takes you from nothing to an approved request.

**Read this first.** There are only alpha releases ([install.md](install.md));
this guide builds everything from source. There is no phone app and
no hosted relay in this repository; those are separate and not open source.
The other end in this guide is what the repository does contain: a reference
relay that runs on your own machine, and a command-line program that stands in
for the phone. This is enough to see how Latch behaves. It is not enough to be
away from your desk.

Latch works on Linux today. On macOS the tests run, and pairing and answering
requests were tried on one Mac, but not with a real coding agent. On Windows the `latch` command
refuses to run.

The steps below use only commands that exist. The daemon's own tests
(`crates/latch-daemon/tests/cli.rs` and `hook.rs`) run the same parts together:
the real daemon, the reference relay, the test phone, the `latch` command and
the Claude Code hook. No automated test runs a real Claude Code; a separate
script does ([verify/](../verify/README.md)).

## 1. Build

You need Rust 1.88 or newer and a C compiler (the TLS library needs one).
Clone this repository, and run this at its root:

```sh
cargo build --release -p latch-cli -p latch-daemon -p latch-dev-relay -p latch-testphone
export PATH="$PWD/target/release:$PATH"
```

This gives four programs: `latch`, `latchd`, `latch-dev-relay` and
`latch-testphone`.

## 2. Use a throwaway home

Latch keeps its keys, settings and logs in one directory, `~/.latch` by
default. For a trial, use another one. Set the same two variables in every
terminal you use below, and add the build directory to `PATH` there too.

```sh
export LATCH_HOME="$HOME/latch-trial/home"
export PHONE_STATE="$HOME/latch-trial/phone"
mkdir -p "$HOME/latch-trial"
```

`PHONE_STATE` is only a name for this guide. Latch does not read it.

## 3. Start the relay

In terminal 1:

```sh
latch-dev-relay
```

It listens on `http://127.0.0.1:8787` and prints that address. It uses plain
HTTP, keeps everything in memory, and lets anyone who can reach it register.
Leave it on the loopback address. When you stop it, it forgets every pairing.

## 4. Start the daemon

In terminal 2:

```sh
latchd --relay http://127.0.0.1:8787
latch status
```

`latchd` moves to the background once its socket answers. `latch status`
should show the relay as connected, and no paired phone.

To avoid the flag, put the address in `$LATCH_HOME/daemon.toml`:

```toml
relay = "http://127.0.0.1:8787"
```

There is no service file. After a reboot you start `latchd` yourself.

## 5. Pair the test phone

In terminal 2:

```sh
latch pair
```

It shows a QR code and a link that starts with `latch://pair`. The link works
once and holds a secret. Copy it, and in terminal 3 run:

```sh
latch-testphone pair '<the link>' --state "$PHONE_STATE"
```

Keep the quotes: the link contains `&`.

Both sides now show a six-digit code. The code exists only after the phone has
answered, so the terminal shows the link first and the code a moment later.
Compare the two. In terminal 2, answer the
question "Does the phone show the same code?" with yes only if they match. The
test phone then ends, and `latch devices` lists it.

To pair the same phone again, for example after `latch devices` marks it as
`BROKEN`, run both commands again and add `--replaces <device id>` to the test
phone's. `latch pair` then says which device the new one replaces, and removes the
old one when you confirm.

The reference relay forgets every pairing when it stops. Requests then fail with
`the relay does not know the paired phone`, and you have to pair again.

## 6. Send a request without an agent

You do not need an agent to see a request. The hook is a program that reads
one JSON object, so you can play the part of Claude Code. In terminal 2:

```sh
printf '%s' '{"hook_event_name":"PreToolUse","session_id":"trial","cwd":"'"$PWD"'","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"npm install left-pad"}}' | latch hook claude
```

The command waits. Nothing is installed: the hook only asks. In terminal 3:

```sh
latch-testphone events --state "$PHONE_STATE" --wait 30
```

It prints the request with its event identifier (`evt_...`), the command and
the risk, here `MEDIUM (package_install)`. Approve it:

```sh
latch-testphone approve <event id> --state "$PHONE_STATE"
```

Terminal 2 prints the answer that Claude Code would read:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"Latch: allowed (decided by: phone)"}}
```

Run the hook again and try the other answers:

```sh
latch-testphone deny <event id> --state "$PHONE_STATE"
latch-testphone steer <event id> 'Use the package we already have.' --state "$PHONE_STATE"
```

Both block the action. The text of `steer` goes to the agent as the reason.

More things to try:

- Approve with `--grant 1`. `events` prints what the workstation suggests, here
  `npm install left-pad` for 900 seconds in this working tree. The same command
  then runs without a question until the time is over.

- Change the command to `git push`. It has high risk, so an approval needs
  `--presence biometric`, and no temporary permission is suggested. The test
  phone only claims that a biometric check happened; see [the threat model](threat-model.md#a-stolen-or-compromised-phone).
- Change it to `git status`. The hook answers `allow` at once and nothing is
  sent, because the default policy does not ask about low risk.
- Change it to `latch approve`. The hook answers `deny` at once: Latch does not let
  an agent use its commands.
- Run the hook again, and while it waits stop the agent:
  `latch-testphone stop --state "$PHONE_STATE"`. The hook ends the run, and the
  test phone prints what the workstation did.
- Answer from the workstation instead: `latch approve` or `latch deny` in
  another terminal.

If the hook prints nothing, Latch had no decision. The reason is in
`$LATCH_HOME/logs/latchd.log` or `$LATCH_HOME/logs/hooks.log`; see
[troubleshooting.md](troubleshooting.md).

## 7. Connect Claude Code

**What was tried:** ten checks, once each, with Claude Code 2.1.355 on Linux in
runs without a screen. An answer from the phone in an interactive session was not
tried. What the adapter relies on, and what is still to verify, is in the
[Claude Code adapter notes](../crates/latch-adapters/docs/claude-code.md#to-verify).

```sh
latch init
```

`latch init` finds Claude Code, shows the change it wants to make, and asks.
On a yes it adds four hooks to `~/.claude/settings.json` and keeps the old file
as `settings.json.latch-backup`. That is your real settings file, even with a
throwaway `LATCH_HOME`.

The hook runs with the environment of Claude Code. So, for this trial, start
Claude Code from a terminal where `LATCH_HOME` is set to the trial directory.
Without it the hook looks for a daemon in `~/.latch`, finds none, and Latch
does nothing.

Know these three things before you rely on it:

- **Latch answers for you when it sees low risk.** The hook then prints
  `allow`, and Claude Code does not show its own prompt. This covers commands
  such as `cargo test`, which run whatever the repository's tests contain. To be
  asked, see [the example](configuration.md#ask-about-more).
- **Without the daemon there is no Latch.** The hook then prints nothing and
  Claude Code behaves as before. In bypass mode that means the action runs.
- **Latch is not a sandbox.** Read [threat-model.md](threat-model.md).

`latch doctor` checks the set-up.

Codex has hooks too, but `latch init` does not install them. See
[adapters.md](adapters.md#codex).

## 8. Clean up

Stop the relay with Ctrl-C. There is no `latch` command to stop the daemon;
send it a normal termination signal:

```sh
pgrep -a latchd        # find the process that belongs to the trial
kill <its process id>
rm -r "$HOME/latch-trial"
```

There is no uninstall command. If you ran `latch init`, open
`~/.claude/settings.json` and remove the entries whose command ends with
`latch hook claude`, or put `settings.json.latch-backup` back if nothing else
changed since.
