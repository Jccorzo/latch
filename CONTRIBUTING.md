# Contributing to Latch

Latch is in early development. The protocol and the cryptography have not had
an external review. Reports, questions and small fixes are welcome.

## Security problems

**Do not open a public issue or pull request for a security problem.** Report
it privately, as [SECURITY.md](SECURITY.md) describes: the repository's
**Security** tab, **Report a vulnerability**.

If you are not sure whether something is a security problem, report it
privately.

## Build and test

You need Rust 1.85 or newer. There is nothing else to install.

```sh
cargo build --workspace
cargo test --workspace
```

Before you open a pull request, run what CI runs
(`.github/workflows/ci.yml`):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p latch-vectors -- --check
```

CI runs the tests on Linux, macOS and Windows. The local socket is Unix-only
today, so tests that need it do not run on Windows.

## Changing the contract

The contract is what the hosted relay and the phone apps are built against,
without reading the Rust:

- `crates/latch-proto` (every message, signing input and encoding);
- `crates/latch-crypto` (pairing, sessions, envelopes, decision checks);
- `docs/protocol/` (the written specification, JSON Schemas and test vectors).

A change to any of the three must keep all three in step. In the same pull
request:

1. **Update the specification.** The numbered files in `docs/protocol/` must
   describe what the code does after your change, exactly. If the code does
   not define something, write it in `docs/protocol/open-items.md`, not in the
   specification as a fact.
2. **Bump the version when the change is incompatible.** A change is
   incompatible when an implementation built from the previous specification
   would reject, misread or wrongly accept something. Then raise
   `PROTOCOL_VERSION` in `latch-proto`. Adding a value to an enumeration is
   incompatible today, because readers refuse values they do not know. The
   other version numbers and what each covers are listed in
   `docs/protocol/00-conventions.md`.
3. **Regenerate the schemas, vectors and examples**, and commit the result:

   ```sh
   cargo run -p latch-vectors
   ```

   This rewrites `docs/protocol/schemas/`, `docs/protocol/vectors/`,
   `docs/protocol/examples/` and the example blocks inside the markdown files.
   Do not edit those by hand. Read the diff: a vector that changed means the
   bytes on the wire changed, and that needs step 2.

CI fails when the committed files differ from what the code generates.

A change that alters a signing input, a key derivation or a byte layout should
also add or extend a vector that would have caught the old behaviour.

## Tests and test data

- Tests must check real behaviour. A vector that is meant to fail must fail
  for the stated reason.
- Never commit anything that looks like a real credential, even as a test
  fixture. Build fake secrets at test time from parts. The keys in the test
  vectors are repeated bytes such as `01 01 01 ...`, so that nobody mistakes
  them for real ones.
- Keep new dependencies few, well known and pure Rust. TLS uses rustls, not
  OpenSSL. No `unsafe` code.

## Style

- `cargo fmt` decides formatting (`rustfmt.toml`).
- Write plain, simple English in documentation, comments and messages.
- Say what is verified and what is assumed. Behaviour of another tool or
  platform that was not checked is written as an assumption and marked
  "To verify:".
- Give every public item a short documentation comment.

## Licence

Latch is licensed under Apache-2.0. See [LICENSE](LICENSE).
