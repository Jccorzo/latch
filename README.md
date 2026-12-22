# Latch

Approve, deny or redirect your local coding agents from your phone.

Latch sits between a coding agent and the actions it wants to take. When an
agent asks to run a command or change files and you are away from the keyboard,
Latch sends the request to your phone, end-to-end encrypted. You approve, deny,
or reply with instructions, and the agent carries on.

**Status: early development. Nothing here is released, and the cryptography has
not had an external review. Do not rely on it yet.**

## What is in this repository

Everything that runs on your workstation, and the protocol:

| Path | What |
|:--|:--|
| `crates/latch-proto` | Wire protocol: events, decisions, relay frames, pairing link, local socket protocol |
| `crates/latch-crypto` | Pairing handshake, session ratchet, envelopes, decision verification |
| `docs/protocol/` | The written protocol specification and test vectors |

More crates land here as they are built: the `latch` command and `latchd`
daemon, the adapters for each agent harness, a reference relay for development,
and the compatibility lab.

The hosted relay and the phone apps are separate and not open source. They see
only ciphertext: the relay holds no key that can read an event or forge a
decision.

## Build and test

```sh
cargo test --workspace
```

Rust 1.85 or newer.

## Security

See [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
