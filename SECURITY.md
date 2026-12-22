# Security

## Status

Latch is in early development. The protocol and the cryptography in
`crates/latch-crypto` have **not** had an external review. Until they have, treat
them as unreviewed.

## What Latch protects, and what it does not

Latch guards against an agent's mistakes and keeps a record of human decisions.

- The relay carries ciphertext only. It holds no key that opens an event and no
  key that signs a decision.
- A decision is accepted only if it is signed by a paired phone, names the exact
  action that is pending, and arrives before the request expires.

Latch is not a sandbox. It does not protect a workstation that is already
compromised at the user's privilege level: software running as you can change
hooks, read your keychain through your session, or run commands directly.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Do not open a public issue for a
security problem.
