# @latch/client

A client for the local socket of `latchd`, as described in
[`docs/protocol/06-local.md`](../../docs/protocol/06-local.md). It has no
dependencies and runs on Node 18 and newer and on Bun. The package is not
published.

```ts
import { gateOrFallThrough } from "@latch/client";

const result = await gateOrFallThrough(
  {
    agent: { adapter: "A1", harness: "example", session_id: "s1", bypass_mode: false },
    action: { tool: "bash", command: "git push", args: { command: "git push" }, cwd: process.cwd() },
    capabilities: { can_block: true, can_steer: true, can_edit_args: false, can_cancel: false },
  },
  { client: "example/1.0", timeoutMs: 60_000 },
);
if (result.opinion && result.outcome.verdict === "deny") console.log(result.outcome.reason);
```

## What is in it

- `LatchClient`: one connection. `connect` also agrees on a protocol version.
  `gate` and `notify` each take a deadline and reject with a `LatchError`, whose
  `kind` says what went wrong. Several requests can be under way at once:
  replies are matched by id.
- `gateOrFallThrough` and `notifyOrIgnore`: one request on a connection of its
  own. They never throw and return by their deadline. Any failure is "no
  opinion".
- `Adapter`: what the plugins share. It reads the settings below, names the
  repository, writes the log and turns an answer into "run", "run with these
  arguments", "block with this text" or "no opinion".
- `@latch/client/install`: copies a plugin file into place, and replaces or
  removes only files that Latch wrote.

## Protocol versions

Everything that depends on the version is in [`src/protocol.ts`](src/protocol.ts).
The client offers the versions it knows, best first, and uses the first one the
daemon accepts. When there is none, the result is "no opinion".

It speaks version 1. Closing the connection withdraws a gate, so an aborted
`gateOrFallThrough` closes its connection. To take one gate back and keep the
connection, send the gate with a key (`newWithdrawKey()`, option
`withdrawKey`) and call `withdraw(key)`. The daemon lets only the caller that
raised a request take it back: by its connection, or by that key.

A `deny` with `stop_run` means that the user stopped the whole run. `Adapter`
treats it as a plain `deny`, and the plugins here offer no stop
(`can_cancel: false`).

## Settings

| Variable | Meaning |
|---|---|
| `LATCH_HOME` | Directory with the daemon's socket. The default is `~/.latch` |
| `LATCH_GATE_TIMEOUT_MS` | How long a plugin waits for a decision |
| `LATCH_BYPASS_MODE` | `1` or `0`: tells the daemon that the harness runs without its own prompts, or with them. Plugins work it out themselves when it is not set |

Plugins log to `logs/hooks.log` in the Latch home directory. Arguments,
commands and message text are never logged.

Windows has no local socket yet. There, every request gives "no opinion".
