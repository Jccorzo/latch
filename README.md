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
| `crates/latch-cli` | The `latch` command: set-up, pairing, status, and the entry point harness hooks call |
| `crates/latch-daemon` | `latchd`, the workstation daemon: policy, events, pairing, the relay connection |
| `crates/latch-adapters` | Adapters for agent harnesses: Claude Code hooks, Codex hooks and app-server proxy |
| `crates/latch-policy` | Risk scoring of commands and file changes, and the `.latch.toml` rules |
| `crates/latch-scrub` | Removes secrets from commands and diffs before anything leaves the workstation |
| `crates/latch-git` | Snapshots, diffs and revert for a working tree |
| `crates/latch-afk` | Detects whether someone is at the workstation |
| `crates/latch-pty` | Runs a terminal program inside a pseudo-terminal and reports when it waits for you, for agents with no hooks |
| `crates/latch-shim` | Stand-ins for chosen commands in an agent's `PATH`; a tripwire, not a sandbox |
| `crates/latch-embed` | Library for other tools that want to ask Latch for approvals themselves (`docs/embed.md`) |
| `crates/latch-client` | Client for the daemon's local socket |
| `crates/latch-proto` | Wire protocol: events, decisions, relay frames, pairing link, local socket protocol |
| `crates/latch-crypto` | Pairing handshake, session ratchet, envelopes, decision verification |
| `crates/latch-crypto-ffi` | Swift and Kotlin bindings of the protocol for phone apps (`docs/bindings.md`) |
| `crates/latch-crypto-web` | The same bindings as a WebAssembly module for a web app; the package is `integrations/latch-crypto-web` (`docs/bindings.md`, "In a browser") |
| `crates/latch-dev-relay` | A reference relay that keeps everything in memory, for development and tests |
| `crates/latch-conformance` | A test suite any relay must pass |
| `crates/latch-testphone` | A command-line stand-in for the phone app, for development and tests |
| `crates/latch-vectors` | Generates the schemas, test vectors and examples in `docs/protocol/` |
| `crates/latch-compat`, `compat/` | The compatibility lab: which tools Latch has been tested with, and how |
| `integrations/` | TypeScript: plugins for OpenCode and Pi, a client for the local socket, and the embed package |
| `install/`, `packaging/` | Install scripts and release packaging (`docs/install.md`, `docs/releasing.md`) |
| `docs/` | User documentation and the threat model; start at `docs/README.md` |
| `docs/protocol/` | The written protocol specification, JSON Schemas and test vectors |

What works today, on Linux, with the reference relay and the test phone: pair a
device, gate a Claude Code tool call, and approve, deny or redirect it from the
phone. It has not been run against a live Claude Code or Codex session yet, and
no entry in the compatibility lab is marked as tested. macOS support is
untested on real hardware; Windows is not supported yet.

The hosted relay and the phone apps are separate and not open source. The relay
sees only ciphertext: it holds no key that can read an event or forge a
decision. The phone decrypts what you are asked to approve.

## Build and test

```sh
cargo test --workspace
```

Rust 1.88 or newer.

## Security

See [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
