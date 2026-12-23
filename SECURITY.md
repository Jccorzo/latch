# Security

## Status

Latch is in early development. The protocol and the cryptography in
`crates/latch-crypto` have **not** had an external review. Until they have, treat
them as unreviewed.

## What Latch protects

Latch guards against an agent's mistakes. It asks a person before a risky action
and makes sure that the answer belongs to that action.

- The relay carries ciphertext only. It holds no key that opens a request, and no
  key that signs an answer.
- Every message to a phone is signed by the workstation, so a relay cannot invent
  a request.
- An answer from a phone is accepted only if it is signed by a paired phone, names
  the exact action that is waiting, and arrives before the request expires.
- A repository's own policy file can only make the rules stricter.
- Tool calls that touch Latch's own files, commands or hooks are denied, whatever
  the configuration says. This looks at the text of the call, not at what a
  program does once it runs.

## What it does not protect

Latch is not a sandbox. These limits are known, and nothing in the code removes
them:

- **Software that runs as you can get around Latch.** It can change the hooks,
  read the keys, stop the daemon, or run commands directly. It can also use the
  daemon's local socket to approve a waiting request, or to switch away mode
  off. The daemon checks the user, not the program. Only the adapter that
  raised a request can take it back. The agent you guard is such software as soon
  as it may run a program of its choice.
- **The keys on the workstation are plain files.** They are in the Latch home
  directory, readable only by your user, and not encrypted. They are not in the
  system's keychain. A backup of your home directory contains them.
- **Nothing proves that a person was present.** The phone app says whether the
  phone was unlocked and whether a biometric check was made. The workstation
  takes its word.
- **A copied session key stays useful.** Whoever copies a phone's session keys
  can read every later request until you revoke that phone and pair again. They
  cannot approve anything with them.
- **In bypass mode a missing answer can mean yes.** When the daemon is stopped, or
  a call is too large to read, the hook gives no answer and the agent goes on. A
  running daemon that cannot reach you denies instead.
- **The relay sees metadata**: which workstation and phones, when, how often, how
  large, how urgent, and how long each answer took.
- **A phone app that is a web page is only as trustworthy as the server that
  delivers the page.** That server can deliver other code at any time.
- **There is no lasting record of decisions.** The daemon writes a log for finding
  faults. It is rotated, and it is not an audit record.

Who can do what, and every known weakness, is in
[docs/threat-model.md](docs/threat-model.md). What is sent and stored is in
[docs/privacy.md](docs/privacy.md).

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Do not open a public issue for a
security problem.
