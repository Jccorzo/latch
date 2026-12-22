# A pretend ADE that embeds Latch

`main.rs` is a small terminal program that uses the crate
[`latch-embed`](../../crates/latch-embed). It pretends to run two agents.
Before each dangerous step it asks in two places at the same time: with its
own y/n prompt, and on your phone through Latch. Whichever answers first
counts, and the other question goes away. No command is really run.

[docs/embed.md](../../docs/embed.md) explains the interface.

## Without Latch

```sh
cargo run -p latch-embed --example two-agents
```

It says that Latch cannot be used, and its own prompt decides. This is what
your users see who do not have Latch.

## With Latch

Everything runs on your machine: the reference relay in place of the hosted
one, and `latch-testphone` in place of a phone. All commands are run in the
root of this repository, on Linux or macOS. Use two terminals, and start with
this in both:

```sh
export PATH="$PWD/target/debug:$PATH" LATCH_HOME=/tmp/latch-demo/home
```

**Terminal 1**: build, start the relay and the daemon, and begin to pair.

```sh
cargo build -p latch-daemon -p latch-cli -p latch-dev-relay -p latch-testphone
mkdir -p -m 700 "$LATCH_HOME"
latch-dev-relay --listen 127.0.0.1:8787 --quiet &
latchd --relay http://127.0.0.1:8787 --foreground 2>/dev/null &
sleep 1
latch pair
```

**Terminal 2**: answer with the link that `latch pair` printed. Quote it.

```sh
latch-testphone pair 'latch://pair?...' --state /tmp/latch-demo/phone
```

Both show the same six digits. Type `y` in terminal 1.

**Terminal 1**: start the program.

```sh
cargo run -q -p latch-embed --example two-agents
```

**Terminal 2**: look at what the phone got, and approve the first command.
Use the identifier that you see.

```sh
latch-testphone events --state /tmp/latch-demo/phone --wait 30
latch-testphone approve evt_... --state /tmp/latch-demo/phone
```

**Terminal 1**: type `2n` to answer the other question here.

**Terminal 2**: the phone has nothing left to ask.

```sh
latch-testphone events --state /tmp/latch-demo/phone
```

At the end, `kill %1 %2` in terminal 1 stops the relay and the daemon. Then
delete `/tmp/latch-demo`.

The command `rm -r build/cache` has the risk HIGH. To approve that one, the
phone has to confirm who holds it: add `--presence biometric`.

## A real run

This is the output of the commands above, run in this order. Left out are the
build, the QR code and the pairing link, which holds a secret; the name of the
machine is changed. The two terminals ran at the same time.

Terminal 1:

```text
$ latch pair
Scan this code with the Latch app on your phone:

[the QR code]

Or open this link on the phone:
latch://pair?...

The link works once and expires in 5m. It holds a secret: do not share it.
Waiting for the phone. Press Ctrl-C to stop.

A phone answered. It calls itself "Test phone".
Code: 779 356
Does the phone show the same code? [y/n] y
Paired "Test phone" (test), dev_01MAFE2X7NYZDG5NWVXASABX30.
$ cargo run -q -p latch-embed --example two-agents
Latch: questions go to your phone too.
[builder] reading package.json
[cleaner] looking for old files
(1) [builder] wants to run `npm install left-pad`. Allow? Type 1y or 1n.
(2) [cleaner] wants to run `rm -r build/cache`. Allow? Type 2y or 2n.
(1) answered by Latch (Phone)
[builder] ran `npm install left-pad` (not really)
[builder] tests pass
[builder] finished
2n
(2) `rm -r build/cache` for cleaner: answered here
[cleaner] skipped `rm -r build/cache`
[cleaner] nothing else to do
[cleaner] finished
Told Latch that both agents are done.
```

Terminal 2:

```text
$ latch-testphone pair 'latch://pair?...' --state /tmp/latch-demo/phone
code: 779356
Check that my-laptop shows the same code.
paired with my-laptop (wks_01MAFE2TNJQ3VKXW218MNCV6KZ)
$ latch-testphone events --state /tmp/latch-demo/phone --wait 30
evt_01MAFE2ZN0BG4Y06TP5P6TYSYF APPROVAL_REQUEST from my-laptop
  agent: two-agents in web-shop
  tool: bash
  command: npm install left-pad
  risk: MEDIUM (package_install)
  accepts: APPROVE, APPROVE_PATTERN, DENY, STEER
  expires in: 897 s
evt_01MAFE2ZN0B6XGFAZY9428NJPR APPROVAL_REQUEST from my-laptop
  agent: two-agents in web-shop
  tool: bash
  command: rm -r build/cache
  risk: HIGH (recursive_delete, file_delete)
  accepts: APPROVE, APPROVE_PATTERN, DENY, STEER
  expires in: 897 s
$ latch-testphone approve evt_01MAFE2ZN0BG4Y06TP5P6TYSYF --state /tmp/latch-demo/phone
sent APPROVE for evt_01MAFE2ZN0BG4Y06TP5P6TYSYF
$ latch-testphone events --state /tmp/latch-demo/phone
evt_01MAFE337NPTJZD8NPVZX7ARDZ RUN_COMPLETE from my-laptop
  agent: two-agents in web-shop
  outcome: completed Both agents are done.
resolved evt_01MAFE2ZN0BG4Y06TP5P6TYSYF
resolved evt_01MAFE2ZN0B6XGFAZY9428NJPR
no pending events
```

The last two lines but one show both questions gone from the phone: one
because it answered, one because it was answered in terminal 1.

## What to look at in the code

- `Event::Asks` starts the request and keeps a `Canceller` next to the
  question.
- `Event::Typed` is the user's own answer. It calls `cancel`, which returns
  the phone's decision when that one came first.
- `Event::Latch` is Latch's answer. No opinion leaves the prompt as it is.
