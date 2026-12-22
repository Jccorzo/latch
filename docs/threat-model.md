# Threat model

What Latch protects, against whom, and where it does not. This page describes
the code in this repository today. Where a protection was planned and does not
exist, it says so.

**Nobody outside the project has reviewed Latch.** Not the cryptography, not
the protocol, not the daemon. The reviews that exist are the author's own notes
in [protocol/open-items.md](protocol/open-items.md) and the test suites. No
part has been run against a live Claude Code or Codex session.

## In one paragraph

Latch is a guard against an agent's **mistakes**. It asks a person before a
risky action and makes sure that the answer comes from a paired phone and fits
the action that waits. It is **not a sandbox**. It runs as you, next to an
agent that also runs as you. A program that wants to get around it, and that is
already allowed to run, can.

What holds up best today is the part between the workstation and the phone: a
relay or a network attacker cannot read a request or forge an approval. What
holds up least is the workstation itself.

- [What is worth protecting](#what-is-worth-protecting)
- [Parties and trust boundaries](#parties-and-trust-boundaries)
- Attackers:
  [relay](#the-relay-operator-or-someone-who-takes-over-the-relay),
  [network](#a-network-attacker),
  [malicious repository](#a-malicious-repository),
  [the agent](#the-coding-agent-itself),
  [another local user](#another-local-user),
  [phone](#a-stolen-or-compromised-phone),
  [workstation](#a-compromised-workstation),
  [supply chain](#the-supply-chain)
- [Known weaknesses](#known-weaknesses)
- [What has been reviewed and tested](#what-has-been-reviewed-and-tested)
- [Not built yet](#not-built-yet)

## What is worth protecting

| Asset | Where it is |
|:--|:--|
| The decision whether an action runs | `latchd`, in memory, while the hook waits |
| The content of requests: commands, file content, paths | the agent, `latchd`, the phone |
| Secrets inside that content | the workstation |
| The phone's decision key (P-256) | the phone. Whoever has it can approve |
| Session keys, one pair per phone | the workstation and the phone. Whoever has them can read later requests |
| The workstation's identity key (Ed25519) | `identity.json`. It logs in to the relay |
| The policy | `config.toml`, `.latch.toml` |
| The hooks | the agent's own settings file |

## Parties and trust boundaries

| Party | Trusted with | Not trusted with |
|:--|:--|:--|
| You | everything | |
| `latchd` and `latch` | everything on your account | |
| Any program running as you | **in effect everything**: nothing separates it from Latch | |
| The harness | calling the hook, and obeying the answer | |
| The model inside the harness | nothing. Its tool calls are the input | |
| A repository's `.latch.toml` | making the policy stricter | making it looser |
| The phone and its app | showing the request truthfully, signing, reporting presence | |
| The relay | delivering, or not | reading, changing, inventing |

The boundaries, and what guards each:

1. **Agent to Latch.** The hook. It exists only while the harness calls it.
2. **Program to daemon.** The local socket. The user account is the only check.
3. **Workstation to relay to phone.** Encrypted envelopes and signed decisions.
4. **Repository to policy.** The rules for merging the two files.

There is no boundary between Latch and other programs of the same user.

## The relay operator, or someone who takes over the relay

**Cannot do:**

- **Read requests or answers.** Each envelope is sealed with
  XChaCha20-Poly1305 under a single-use key from a hash ratchet. The keys come
  from the pairing handshake, which uses a secret that only the QR code
  carries. `Session::seal` and `open` in
  [`latch-crypto/src/session.rs`](../crates/latch-crypto/src/session.rs);
  `PairingOffer::accept` in
  [`pairing.rs`](../crates/latch-crypto/src/pairing.rs).
- **Forge or change an approval.** The daemon accepts a decision only with a
  valid P-256 signature of the paired phone over the event, the workstation,
  the device, the action's hash and the answer. `check` in
  [`latch-crypto/src/decision.rs`](../crates/latch-crypto/src/decision.rs),
  called by `Core::decide` in
  [`latch-daemon/src/core.rs`](../crates/latch-daemon/src/core.rs).
- **Use an approval twice, late, or for something else.** An event can be
  answered once and is then gone. The daemon compares the hash with the action
  it holds and checks the expiry by its own clock. An envelope opens once.
- **Pair its own phone.** The handshake needs the secret in the link. The
  daemon also compares what the relay says about the phone with what the
  handshake says, and refuses a device identifier it already has. `vet` in
  [`latch-daemon/src/pairing.rs`](../crates/latch-daemon/src/pairing.rs).

**Can do:**

- **Withhold, delay or stop.** Requests then go to the harness's prompt, or are
  denied in bypass mode. If more than 256 envelopes in one direction are
  withheld, the session is over until you pair again
  ([R-8](protocol/open-items.md#r-8-a-gap-of-more-than-256-messages-ends-a-session)).
- **Claim that a phone is revoked, or that the quota is used up.** That stops
  delivery. It never adds a phone.
- **See the metadata** in [privacy.md](privacy.md#what-the-relay-can-observe).
- Keep the ciphertext. It becomes readable only with keys stolen from the
  workstation or phone, and then only messages from after the theft, unless old
  keys are recovered from a disk or a backup.

**What is left:** loss of service and a detailed record of activity. A relay
that also has a phone's session keys can show false requests; see
[Known weaknesses](#the-protocol).

## A network attacker

The daemon connects with TLS and checks the certificate against the public web
roots, plus the file in `relay_ca_file`. Plain `http://` is refused for any
host but this machine (`RelayUrl::parse` in
[`latch-daemon/src/config.rs`](../crates/latch-daemon/src/config.rs)). The
login signs a fresh challenge and the relay's host name, so it cannot be
replayed at another relay.

**Cannot do:** read or change requests. Breaking TLS gives this attacker what
the relay has, and no more.

**Can do:** see that this machine talks to this relay, when, and about how
much; cut the connection. A phone's signed request can be repeated for five
minutes ([R-6](protocol/open-items.md#r-6-signed-requests-can-be-repeated-for-five-minutes)).
Today that is harmless: a repeated poll, or an answer the daemon refuses.

**What is left:** no test in the daemon's own suite makes a real TLS
connection. To verify: the daemon against a relay with a public certificate.

## A malicious repository

You clone a repository that somebody else controls.

**Cannot do through `.latch.toml`:** add allow rules, lower a risk level, raise
a threshold, lengthen a time limit, or turn off redaction
(`Config::apply` in
[`latch-policy/src/config.rs`](../crates/latch-policy/src/config.rs)).

**Can do:**

- **Turn your deny rules into questions.** If its `.latch.toml` does not parse,
  the daemon uses a policy that asks about everything and contains none of your
  rules (`Config::locked_down`, used by `prepare` in
  [`engine.rs`](../crates/latch-daemon/src/engine.rs)). What you had forbidden
  can then be approved, by you or at the harness's prompt. This breaks the rule
  that a repository can only tighten.
- **Run code through actions that count as low risk.** `cargo test`,
  `npm test`, linters and similar commands run without a question, and what
  they do is up to the repository. That code runs as you.
- **Inject instructions** into the agent through any file it reads. See the
  next section.
- Deny or ask about everything, so that you grow tired of it.
- Put text into requests: paths and branch names are shown to you as they are.

**What is left:** the usual danger of running somebody else's code. Latch does
not reduce it below what the commands you allow can do.

## The coding agent itself

The agent runs as you. It may simply be wrong, or follow instructions injected
through a web page, an issue or a file. Suppose it wants its action to run
without you.

**What stops or shows it:**

- Actions that touch Latch are critical risk with the reason
  `policy_tampering`: writing to `.latch`, `.latch.toml`, the settings and hook
  files of Claude Code, Codex and others, and commands such as `latch approve`,
  `latch away off` or `pkill latchd`. They ask even in bypass mode, no allow
  rule or grant covers them, the level cannot be lowered, and approval on the
  phone needs a biometric claim. `SENSITIVE_WRITES` and the command table in
  [`latch-policy/src/rules.rs`](../crates/latch-policy/src/rules.rs).
- A command that Latch cannot read, or whose name is only known at run time, is
  critical.
- The text the phone shows comes from `latchd`, not from the agent's own
  description. The shown command is scrubbed and cut, and the approval is bound
  to the hash of the whole one.
- A denied action stays denied in bypass mode, according to Claude Code's
  documentation. To verify.

**What does not stop it.** All of the above reads the **text of a tool call**.
It does not see what a program does once it runs. So an agent that can run one
program of its choice can get around Latch:

- **It can approve its own request.** The socket serves every program with your
  user identifier, and `resolve` allows any waiting event with no signature,
  code or presence check (`connection` in
  [`server.rs`](../crates/latch-daemon/src/server.rs), `Core::resolve_local` in
  [`core.rs`](../crates/latch-daemon/src/core.rs)). A test file that opens the
  socket and is run with `cargo test` is a low-risk command.
- **It can switch Latch off** the same way: `away off`, revoke the phone, pair
  another one, or `shutdown`. Without the daemon, bypass mode runs everything.
- **It can edit files** from inside a program: the hooks, `config.toml`,
  `grants.json`, or a device file with a key of its own. The daemon reads the
  last two when it starts.
- **It can read Latch's keys.** Reading `~/.latch/identity.json` or
  `~/.latch/devices/` is scored only as a read outside the repository, medium
  risk. In bypass mode the default policy lets that through without asking.
  Only writes there count as tampering.
- **It can use what no hook covers.** `AskUserQuestion` is not gated.
  `disableAllHooks`, `--bare` and managed settings turn hooks off. Codex
  outside bypass mode asks Latch only about what Codex itself wants approved.
- **Its plans are approved by default.** `ExitPlanMode` has low risk, so Latch
  answers `allow` and Claude Code's own question is skipped. Set `ask_tools`;
  see [configuration.md](configuration.md#ask-about-more).
- **Symbolic links** are not followed when paths are scored. A harmless-looking
  name can lead elsewhere.
- **It can wear you out**, or hide the point of a long command: the phone shows
  the first 4000 characters and says that more was cut.

**What is left:** Latch catches mistakes and plain attempts. It does not hold
an agent that sets out to avoid it. If that is your concern, run the agent
under another user, or in a container or virtual machine without your
credentials.

### What failing open means

When the hook gets no answer, it prints nothing and exits with success, and the
harness goes on as if Latch were not there (`run_hook` in
[`claude/hook.rs`](../crates/latch-adapters/src/claude/hook.rs)). This is by
design: a broken Latch must not stop your work.

- With normal permission modes you get the harness's own prompt, as long as
  its rules and mode would have asked.
- In bypass mode there is no prompt. A running daemon answers `deny` instead
  (`no_decision` in `core.rs`). **When the daemon is stopped, crashed or too
  slow, or when the call is larger than the hook or the daemon reads, the
  action runs and nobody is asked.** The only trace is a line in
  `logs/hooks.log`.

So in bypass mode, stopping one process of yours removes the guard.

## Another local user

**Cannot do:** use the socket, or read the keys, the policy or the logs. The
Latch home directory has mode 0700 and the files 0600. The daemon checks the
owner of the directory, and the user identifier of every program that connects
(`Store::open` in [`store.rs`](../crates/latch-daemon/src/store.rs),
`connection` in `server.rs`). At each start the daemon closes a directory that
others can open, and `latch doctor` reports one. A process list does not show the pairing link: `latch pair` prints it and
does not pass it as an argument. (The test phone does take it as an argument.)

**Can do:** what the system lets them do to you anyway. `root` can do
everything.

**What is left:** the protection is only as good as the permissions. If you
make the directory readable, or a backup is, the keys are too. Windows has no
transport at all yet, so none of this has been designed there.

## A stolen or compromised phone

**Stolen and locked.** The thief sees what the lock screen shows, which depends
on the phone app. The phone apps are separate and are not described here.

**Stolen and unlocked.** The thief can read waiting requests, approve low and
medium risk, deny, and send instructions to the agent. High and critical risk
needs `user_presence: biometric`.

**`user_presence` is self-reported.** It is a field that the phone app fills in
and signs. The daemon learns that the app *says* a biometric check happened,
not that the hardware made one. Someone who controls the app, or its key, can
claim it. **A change is in progress**: a second key per phone that the hardware
releases only after a fresh check, so that the key proves presence. It is not
in the code described here
([R-5](protocol/open-items.md#r-5-user_presence-is-self-reported)).

**Instructions need no presence.** `STEER` puts text into the agent's context
at any risk level with `user_presence: none`. An agent acts on such text. What
it then does is still checked by the policy.

**Copied session keys.** Whoever copies them once can read every later request,
because the ratchet has no fresh key agreement. They cannot approve anything
without the decision key. With control of the relay as well, they can show you
a false request, and your approval would release the real one
([N-4](protocol/open-items.md#n-4-events-are-not-signed-by-the-workstation)).

**What you can do:** `latch devices revoke <device_id>` on the workstation. It
deletes that phone's keys and closes its requests at once, also when the relay
cannot be reached (`revoke` in `engine.rs`). Between the loss and that command
the phone works. A grant that the phone gave before is not withdrawn by
revoking it. It ends by itself, after eight hours at most.

## A compromised workstation

Someone runs code as you. **Latch does not protect against this**, and nothing
in it tries to. That code can do what the agent section lists, read the keys
and the phone's public data, talk to the relay as this workstation, read the
unscrubbed actions, or run its commands without asking anyone.

- The identity key and the session keys are plain files. The design called for
  the system keychain; that is not built. A keychain would help against stolen
  backups, and little against code running as you.
- The phone's decision key is not on the workstation. An attacker cannot sign a
  decision, and does not need to.
- After a break-in: revoke every phone, delete the Latch home directory, start
  again and pair again. There is no command to replace the identity key
  ([N-16](protocol/open-items.md#n-16-accounts-first-login-and-key-rotation)).

## The supply chain

**What exists:** `Cargo.lock` is committed and CI builds with `--locked`. CI
runs with read-only permissions and no secrets, and pins GitHub's actions by
commit ([`ci.yml`](../.github/workflows/ci.yml)). TLS and cryptography come from
established Rust crates. The hooks file is changed only after a yes, or with
`--yes`, and a backup is kept.

**What does not exist today:** releases, signed binaries, build provenance,
reproducible builds, and dependency auditing in CI. Whoever builds from source
trusts this repository, its dependencies and the Rust toolchain.

**What is left:** a malicious dependency in `latchd` would hold every key and
see every action. Changing the `latch` binary that the hook names changes the
guard; Claude Code does not check it. Codex asks for a new review when the
hook's command changes, but not when the file behind it does.

## Known weaknesses

"Open" means that nothing in the code addresses it. "Reduced" means that part
is handled and the entry says what is left. Entries with a letter and a number
are explained in [protocol/open-items.md](protocol/open-items.md).

### The workstation

| Weakness | Status |
|:--|:--|
| Any process running as you can use the socket: approve, revoke, pair, stop | Open. The daemon checks the user, not the program |
| In bypass mode an action runs unasked when the daemon does not answer the hook | Open, by design of the hook |
| No visible notice when a hook gives up | Open. `logs/hooks.log` only |
| A `.latch.toml` that does not parse replaces your own rules, deny rules included, with "ask about everything" | Open |
| Low-risk commands run repository code without a question, and skip the harness's prompt | Open. Use `ask_bash_patterns` |
| `ExitPlanMode` is allowed by the default policy | Open. Use `ask_tools` |
| Reading Latch's own keys is medium risk, so bypass mode does not ask | Open. Use `ask_paths = ["~/.latch/**"]` |
| Latch's own directory is recognised by the name `.latch`. With `LATCH_HOME` set to another name, writes there are only high risk (outside the repository) | Open. Keep the default name |
| Identity key and session keys are unencrypted files | Open |
| `grants.json` and the device files are trusted when the daemon starts | Open. Only file permissions protect them |
| Symbolic links are not followed when paths are scored | Open |
| The approval does not check that files are unchanged ([N-15](protocol/open-items.md#n-15-the-pre-image-tree-hash)) | Open. The hash field exists and is always empty |
| `second_approver_required` is satisfied by one approval | Open. The reason only forces a question |
| Loop detection, the grace period and the shim have settings and no effect | Open |
| No local transport on Windows ([N-17](protocol/open-items.md#n-17-the-local-transport-on-windows)) | Open. The daemon does not start there |

### The secret scrubber

It works on known formats, telling names and random-looking text. It misses:

- secrets with no known format, no telling name and no random look, such as a
  password made of words;
- hexadecimal keys that are not next to a telling name;
- the rest of an unquoted value after its first space;
- the middle of a private key, when neither its first nor its last line is in
  the text;
- paths, branch names, repository names and JSON keys, which it is not given.

It also removes harmless text, such as a hash next to the word "token". There
is no setting for your own patterns yet, though the library supports them. A
SHA-256 digest of the unscrubbed action travels in the encrypted event.
Status: open. Details in
[`latch-scrub/src/lib.rs`](../crates/latch-scrub/src/lib.rs).

### The policy engine

It reads command text as POSIX shell or Bash. It does not see what a script,
build or test does, and it does not know your shell's aliases. A command it
does not know is medium risk, which bypass mode does not ask about. Status:
open; this is a limit of the approach.

### The adapters

| Weakness | Status |
|:--|:--|
| No adapter has run against a live harness | Open. See "To verify" for [Claude Code](../crates/latch-adapters/docs/claude-code.md#to-verify) and [Codex](../crates/latch-adapters/docs/codex.md#to-verify) |
| Codex outside bypass mode: a Latch deny rule does not stop what Codex's own rules let through | Open, by design |
| Codex app-server proxy: terminal input, permission requests and "human command" checkpoints are not gated | Open, by design. The command is not connected yet |
| Claude Code: file mentions and commands that a skill injects do not reach the hook, according to its documentation | Open |
| Claude Code: in some set-ups a "mod" may approve what a hook denied | To verify |

### The daemon and its helpers

| Weakness | Status |
|:--|:--|
| No test of the daemon makes a TLS connection | To verify |
| Idle detection on Linux is tested with stand-ins; macOS and Windows code is only compiled. An unknown state counts as away | To verify |
| The daemon does not tell the idle detector about terminals, so typing over SSH does not count as presence | Open. It matters only with `presence = "system"`, and the effect is that the phone is asked |
| `latch-git` leaves out ignored files and submodules, and is tested on Linux only | Open. The daemon does not use it yet |

### The protocol

| Item | Weakness | Status |
|:--|:--|:--|
| [N-1](protocol/open-items.md#n-1-periodic-re-keying), [R-9](protocol/open-items.md#r-9-no-recovery-after-a-key-is-copied) | No new key agreement during a pairing. Copied session keys open every later message | Open. Revoke and pair again |
| [N-2](protocol/open-items.md#n-2-a-kill-command-that-is-not-tied-to-an-event) | A phone cannot stop an agent unless a request waits, and then only deny it | Open |
| [N-3](protocol/open-items.md#n-3-compression) | Compression would leak through sizes | Not used today |
| [N-4](protocol/open-items.md#n-4-events-are-not-signed-by-the-workstation) | Events are not signed by the workstation. Copied session keys plus the relay allow false requests | Open |
| [N-5](protocol/open-items.md#n-5-the-approval-gate-for-agents-that-run-in-the-cloud) | Nothing for agents that run in the cloud | Not built |
| [N-6](protocol/open-items.md#n-6-blobs-associated-data-upload-and-download) | Blobs show their exact size and are not bound to their event by the encryption | Open. The daemon sends none |
| [N-7](protocol/open-items.md#n-7-the-push-payload), [R-11](protocol/open-items.md#r-11-inline-diffs-barely-fit-in-a-push) | Push payload not defined; a diff barely fits | Open. The relay here sends no push messages |
| [N-8](protocol/open-items.md#n-8-phone-requests-that-are-not-defined) | A phone cannot tell that it was revoked | Open |
| [N-9](protocol/open-items.md#n-9-delivery-of-the-paired-message), [N-12](protocol/open-items.md#n-12-relay-policy-with-no-numbers) | Relay limits are not specified: slots, sizes, how long events are kept | Open. The reference relay has its own numbers |
| [N-13](protocol/open-items.md#n-13-two-ways-to-clear-an-event) | The relay can tell a phone that a request is resolved when it is not | Open. It could also just not deliver it |
| [N-14](protocol/open-items.md#n-14-pattern-grants) | The syntax and reach of pattern grants is not in the specification | Reduced. The daemon refuses broad patterns and applies grants up to medium risk only |
| [N-16](protocol/open-items.md#n-16-accounts-first-login-and-key-rotation) | A relay trusts the first key it sees for a workstation; the key cannot be replaced | Open |
| [N-18](protocol/open-items.md#n-18-sharing-a-session-between-two-processes) | Two processes on a phone can damage a shared session | Open. Concerns the phone apps |
| [N-19](protocol/open-items.md#n-19-clocks) | No rule for clocks that differ | Reduced. Only the workstation's clock decides expiry |
| [N-20](protocol/open-items.md#n-20-answers-in-the-local-protocol) | Some answers of the local protocol are not specified | Open. Not known to be exploitable |
| [R-1](protocol/open-items.md#r-1-the-six-digit-code-is-compared-not-entered) | The pairing code is compared, not typed. A reflex "yes" accepts a stranger who saw the QR code | Open. `--accept-code` compares by program |
| [R-2](protocol/open-items.md#r-2-the-relays-copy-of-the-device-is-not-authenticated), [R-14](protocol/open-items.md#r-14-device-identifiers-are-chosen-by-phones) | The relay's copy of a device is not authenticated; phones choose their identifiers | Handled in the daemon by `vet`: both copies must agree, and a known identifier is refused. Open for relays |
| [R-3](protocol/open-items.md#r-3-canonical-json-depends-on-float-formatting), [G-2](protocol/open-items.md#g-2-canonical_json-depends-on-build-features-of-serde_json) | Hashes of numbers with a fraction depend on how a library prints them | Open. A test vector fails if it changes. The effect is a refused decision |
| [R-4](protocol/open-items.md#r-4-what-the-decision-check-leaves-open) | Instructions need no presence. Events without an action never need biometrics. One biometric approval can create a grant for eight hours | Reduced. The policy applies a grant only up to medium risk. The rest is open |
| [R-5](protocol/open-items.md#r-5-user_presence-is-self-reported) | Presence is what the phone app claims | Open. A change is in progress |
| [R-6](protocol/open-items.md#r-6-signed-requests-can-be-repeated-for-five-minutes) | Phone requests can be repeated for five minutes and do not name the relay | Open. Harmless with today's requests |
| [R-7](protocol/open-items.md#r-7-unknown-enumeration-values), [G-8](protocol/open-items.md#g-8-schema_version-is-written-and-never-read) | No version exchange between phone and workstation; an unknown value refuses the whole message | Open. It fails closed |
| [R-8](protocol/open-items.md#r-8-a-gap-of-more-than-256-messages-ends-a-session) | More than 256 lost envelopes end a session | Reduced. The daemon seals only when it can send, repeats the same bytes, and takes a refused number back. The relay can still cause it |
| [R-10](protocol/open-items.md#r-10-metadata-the-relay-sees) | The relay sees a detailed activity record | Open |
| [R-12](protocol/open-items.md#r-12-live-activity-state-is-not-authenticated) | Lock-screen activity state is not authenticated | Open. The daemon sends none |
| [R-13](protocol/open-items.md#r-13-what-pairing-binds-and-what-it-does-not) | The handshake does not bind the relay's address, the link version or the label | Open. Whoever can change the QR code can change everything in it |
| [R-15](protocol/open-items.md#r-15-the-relay-decides-who-is-revoked-on-its-side) | The relay keeps its own list of revoked devices | Handled in the daemon. The relay's list only reduces delivery |
| [G-3](protocol/open-items.md#g-3-verify_signature-accepts-a-compressed-decision-key) | The signature check accepts a key form that pairing refuses | Open. No such key can be stored through pairing |
| [G-5](protocol/open-items.md#g-5-length-limits-in-the-pairing-link) | Text in a pairing link has no length limit | Open. Concerns the phone apps |
| [G-6](protocol/open-items.md#g-6-a-queued-event-does-not-name-its-workstation) | A queued event does not name its workstation | Open. Costs work, not safety |
| [G-9](protocol/open-items.md#g-9-smaller-points) | Smaller points, such as unsigned fields in the login | Open |

## What has been reviewed and tested

| | State |
|:--|:--|
| External review of the cryptography or protocol | **None** |
| External review of the code | **None** |
| Penetration test | **None** |
| The author's own reading of the protocol | Done. Its questions are parts R and N of the open items |
| Test vectors | Generated by the reference code. A second implementation in the tests (`latch-vectors/tests/independent.rs`) checks them. It is by the same project |
| Daemon, relay and test phone together | Automated tests on one machine (`latch-daemon/tests/`), refusals included |
| Policy | Tables of commands with their expected risk, and wrapped variants (`latch-policy/tests/commands.rs`) |
| Live Claude Code or Codex | **Not tested** |
| Any tool in the compatibility lab | **0 of 620 tested** |
| macOS on real hardware | **Not tested** |

If you find something, report it privately as [SECURITY.md](../SECURITY.md)
says.

## Not built yet

Protections that were planned and that the code does not have:

- a check that files are unchanged between the request and the approval;
- keys in the system keychain;
- events signed by the workstation;
- fresh session keys during a pairing;
- replacing the workstation's identity key;
- proof of presence by hardware (in progress);
- a second approver;
- stopping an agent and its processes from the phone;
- a visible warning when a bypass run is not guarded;
- signed releases with provenance, and dependency auditing;
- an external review.
