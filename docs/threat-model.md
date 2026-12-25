# Threat model

What Latch protects, against whom, and where it does not. This page describes
the code in this repository today. Where a protection was planned and does not
exist, it says so.

**Nobody outside the project has reviewed Latch.** Not the cryptography, not
the protocol, not the daemon. The reviews that exist are the author's own notes
in [protocol/open-items.md](protocol/open-items.md) and the test suites. The
Claude Code hook was run once per check against one version of Claude Code on
Linux; [adapters.md](adapters.md) says what was run for each tool.

## In one paragraph

Latch is a guard against an agent's **mistakes**. It asks a person before a
risky action and makes sure that the answer comes from a paired phone and fits
the action that waits. It is **not a sandbox**. It runs as you, next to an
agent that also runs as you. A program that wants to get around it, and that is
already allowed to run, can.

What holds up best today is the part between the workstation and the phone: a
relay or a network attacker cannot read a request, invent one, or forge an
approval. What holds up least is the workstation itself.

Four limits that no setting changes:

- Any program that runs as you can answer a waiting request over the local
  socket. Latch does not check which program asks.
- That a person was present when the phone answered is what the phone app says.
  Nothing proves it.
- Once a phone's session keys are copied, whoever has them reads every later
  request until you pair again.
- The relay reads no content, but it sees when, how often and roughly how
  seriously your agents ask.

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
| Session keys, one pair per phone | the workstation, in plain files, and the phone. Whoever has them can read later requests |
| The workstation's identity key (Ed25519) | `identity.json`, a plain file. It logs in to the relay and signs every message to a phone. Whoever has it and a phone's session keys can invent requests |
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
- **Invent a request.** Every message to a phone is signed with the
  workstation's identity key, which the phone learned at pairing. A phone that
  follows the specification shows nothing whose signature fails
  ([the rule](protocol/03-envelope.md#messages-from-the-workstation-are-signed)).
- **Pair its own phone.** The handshake needs the secret in the link. The
  six-digit code cannot be searched for either: the link holds a commitment,
  and the workstation reveals the value behind it only after it has read the
  phone's one handshake. The daemon also compares what the relay says about
  the phone with what the handshake says. A device identifier is derived from
  the device's key, so a phone cannot take another one's. `vet` in
  [`latch-daemon/src/pairing.rs`](../crates/latch-daemon/src/pairing.rs).

**Can do:**

- **Withhold, delay or stop.** Requests then go to the harness's prompt, or are
  denied in bypass mode. Withheld messages no longer end a session: a receiver
  accepts a jump of up to 65,536 messages. It keeps the keys of the 256 newest
  skipped ones, so an older one that arrives late cannot be read
  ([R-8, settled](protocol/open-items.md#settled)).
- **Hide a request, or call it answered.** The relay can tell a phone that a
  request is resolved when it is not.
- **Choose what arrives, and when.** This matters most for stops and approvals:
  see [below](#what-a-dishonest-relay-can-do-with-answers-and-stops).
- **Claim that a phone is revoked, or that the quota is used up.** That stops
  delivery. It never adds a phone. The phone says that this relay does not know
  it any more, and not that the computer removed it.
- **See the metadata** in [privacy.md](privacy.md#what-the-relay-can-observe).
- Keep the ciphertext. It becomes readable only with keys stolen from the
  workstation or phone, and then only messages from after the theft, unless old
  keys are recovered from a disk or a backup.

### What a dishonest relay can do with answers and stops

It cannot make, change or repeat one, and it cannot use an answer for another
request. It carries them, so it decides which of them arrive, in what order and
when. The third column says how the person at the phone or at the computer can
tell.

| The relay can | What follows | How a person notices |
|:--|:--|:--|
| Keep a stop back, alone, and pass on everything else | The agent goes on | The phone gets no result. Five minutes after the stop's ten minutes are over it says that it is not known whether the agent stopped. It never says "stopped" without the workstation's signed word |
| Pass on an approval and keep back the stop that was sent after it | The approved action runs. This is possible until the request expires, which is up to its time limit after the approval | As above for the stop. For the approval the phone reads `accepted`, if the relay lets the result through |
| Hold an approval, or a denial, and deliver it late | It counts until the request expires, also when the relay told the phone 404 or 410 in the meantime. After that it is refused | A phone does not take the relay's word for what became of an answer: it says "sent", or "the relay did not take it", until the workstation's result is there. It never uses the number of a refused envelope a second time, so its next stop is not dropped as a repeat |
| Announce no backlog, or put a stop behind an older approval | The approval is carried out before the stop is read. "Nothing that was approved before runs after the stop was read" holds, but the stop was read later | The results: `accepted` for the event, and a later time or none for the stop. The decision record (`latch log`) has the order |
| Announce more than it sends | No approval is carried out. After two minutes the workstation refuses them, with the reason `backlog_unfinished`. Denials count | `latch status` and `latch doctor` say so, and the phone gets the reason, if the relay lets it through |
| Keep results back, or say `resolved`, 204 or `message.accepted` when it is not so | The phone knows less than the workstation. Nothing runs because of it | Five minutes after the time of the request the phone says "not known" ([the rule](protocol/04-decisions.md#when-no-result-comes)) |
| Hide a feature, such as `results` or `messages` | The workstation does not send what the relay says it cannot carry | As for results that are kept back |

So a stop from the phone is as good as the connection. **When it matters, and
the phone does not say "stopped", stop the agent at the computer.** A relay that
works honestly but goes down has the same effect as the first row.

**What is left:** loss of service and a detailed record of activity. A relay
that also has a phone's session keys can read that phone's requests. It still
cannot invent one, or approve one.

**If the phone app is a web page**, one more party counts: the server that
delivers the page. It delivers the code that decrypts, shows and signs, and it
can deliver other code at any visit. A web app is only as trustworthy as that
server. When the relay and the page come from the same operator, the statements
above that begin with "cannot" hold only as long as the operator delivers honest
code. The protocol has a device platform `web`; no such app is in this
repository.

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

- **Make Latch ask about everything**, with a `.latch.toml` that does not parse.
  Your own file stays in force, deny rules included, but no allow rule and no
  temporary grant counts until the file is fixed (`Config::load_tightened` in
  the same file). It used to replace your deny rules; that is fixed.
- **Run code through actions that count as low risk.** `cargo test`,
  `npm test`, linters and similar commands run without a question, and what
  they do is up to the repository. That code runs as you.
- **Inject instructions** into the agent through any file it reads. See the
  next section.
- Deny or ask about everything, so that you grow tired of it.
- Put text into requests: repository, branch and agent names are shown to you as
  they are.
- **Make the card on the lock screen say something false.** Latch follows a Claude Code
  session when the settings files say that its hooks are told everything. The project's
  own `.claude/settings.json` is one of them, so a project can claim it when it is not
  so, and what runs in the project can report a turn that never ended or an end that
  never was. The card and `latch status` then say "at work" or "done" wrongly. No
  decision depends on it: a hook reads its input first and asks about the call whatever
  it finds in those files.

**What is left:** the usual danger of running somebody else's code. Latch does
not reduce it below what the commands you allow can do.

## The coding agent itself

The agent runs as you. It may simply be wrong, or follow instructions injected
through a web page, an issue or a file. Suppose it wants its action to run
without you.

**What stops or shows it:**

- **Actions that touch Latch are denied**, with the reason `latch_tampering`.
  This covers reading, writing or listing anything in the Latch home directory
  (the real one, also when `LATCH_HOME` moves it), commands that change Latch
  or answer for you, such as `latch approve`, `latch away` or `latch pair`,
  ending `latchd` by name, and writing the hook files of Claude Code, Codex,
  Gemini CLI and Cursor. No setting, grant or approval lifts it, also in bypass
  mode. `latch status` and a few other commands that change nothing are
  allowed. [`tamper.rs`](../crates/latch-policy/src/tamper.rs).
- **Actions near it are critical and always ask**, and need a biometric claim on
  the phone. `policy_tampering`: `.latch.toml`, other files of an agent that can
  run code, and options that turn hooks or prompts off. `latch_home_exposed`: a
  command that sweeps over a parent directory of the Latch home, such as
  `tar c ~`. No allow rule or grant covers them, and their level cannot be
  lowered.
- A command that Latch cannot read, or whose name is only known at run time, is
  critical.
- The text the phone shows comes from `latchd`, not from the agent's own
  description. The shown command is scrubbed and cut, and the approval is bound
  to the hash of the whole one.
- A denied action stays denied in bypass mode. Seen in one run of Claude Code
  2.1.355 on Linux; for other agents see [adapters.md](adapters.md).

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
- **It cannot take back another program's request any more.** `withdraw` ends a
  waiting request with `ask`, also in bypass mode, where `ask` means that the
  action runs. The daemon now takes it only from the caller that raised the
  request: on the connection that raised it, or with a random key that caller
  sent along and that the daemon never shows (`take_back` in `core.rs`,
  [the rule](protocol/06-local.md#who-may-withdraw)). Tried: a second program
  that names a waiting `git push` from `status` gets the error `not_allowed`,
  and the request keeps waiting. It can still approve that request with
  `resolve`, as the first point says.
- **It can edit files** from inside a program: the hooks, `config.toml`,
  `grants.json`, or a device file with a key of its own. The daemon reads the
  last two when it starts.
- **It can read Latch's keys** from inside a program. A tool call that names the
  files is denied. A script that opens them is not seen. The same is true for a
  link that leads there, and for `kill` with the daemon's process id.
- **It can use what no hook covers.** `AskUserQuestion` is not gated.
  `disableAllHooks`, `--bare` and managed settings turn hooks off. Codex
  outside bypass mode asks Latch only about what Codex itself wants approved.
- **An allow rule for plans removes that question.** Ending plan mode
  (`ExitPlanMode`) and similar tools always ask by default. With such a tool in
  `auto_allow_tools`, Latch approves the plan and Claude Code does not ask.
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
  slow, the action runs and nobody is asked.** The only trace is a line in
  `logs/hooks.log`.

So in bypass mode, stopping one process of yours removes the guard.

Failing open is only for Latch's own failures. The rule is: **what the agent
controls and Latch cannot judge is denied; what is Latch's own failure keeps
the behaviour above.** The agent chooses the size of its call and what its
arguments hold, so none of these may end in "no decision":

| What the agent can send | Where it is caught | Answer |
|:--|:--|:--|
| A call larger than the hook reads (16 MiB) | every hook adapter (`hookkit`) | `deny` |
| A call the hook's parser does not take: arguments nested more than 128 deep, half a surrogate pair, bytes that are not UTF-8, a number that is not one | every hook adapter | `deny` |
| A `tools/call` longer than the MCP gate looks at (4 MiB), or one its parser does not take | `latch mcp-gate` | the call is refused with an error result |
| A `gate` request larger than the daemon reads (24 MiB), or one it cannot parse | the daemon (`server.rs`) | `deny` |
| A call whose policy check does not end in the daemon's own limit (10 seconds), or breaks | the daemon (`engine.rs`) | `deny` |

The reason says that the call is too large or cannot be read, and tells the
agent to make it smaller or ask the user. `logs/hooks.log` and `gate.unreadable`
in `latchd.log` record it without the content.

What stays "no decision", because the harness and not the agent writes it: hook
input that is cut off or is not JSON at all, an event the adapter does not
know, and an event that names no tool. A long line in `latch acp-wrap` or
`latch codex-proxy` is passed on to the editor or front end, which then asks
the user itself.

These calls are judged, and the judgement is the policy's:

- A tool that Latch does not know is medium risk. With the default thresholds
  it is asked about, in a session with prompts and in bypass mode
  (`bypass_ask_threshold` is `medium`). If you raise that threshold to `high`,
  such a call is **allowed in bypass mode** with nobody asked.
- A NUL byte, control characters, a command that is not text, or a `command`
  that differs from the one in the arguments are asked about.

**When nobody answers in time**, two limits count and the shorter one wins. The
hook's own limit, just under 10 minutes, gives the harness's prompt, or a denial
in bypass mode. `approval_timeout_min`, 30 minutes by default, gives what
`default_timeout_action` says, by default a denial. With the defaults the hook's
limit is always first.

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
make the directory readable, or a backup is, the keys are too.

**Windows.** The daemon has code for a named pipe and for access rules that let
in only your user. The `latch` command refuses to run there, so nobody can use
it, and none of it has been tried by a person.

## A stolen or compromised phone

**Stolen and locked.** The thief sees what the lock screen shows, which depends
on the phone app. The phone apps are separate and are not described here.

**Stolen and unlocked.** The thief can read waiting requests, approve low and
medium risk, deny, and send instructions to the agent. High and critical risk
needs `user_presence: biometric`. So does taking back changes and letting a
stuck run go on.

**`user_presence` is self-reported.** It is a field that the phone app fills in
and signs. The daemon learns that the app *says* a biometric check happened,
not that the hardware made one. Someone who controls the app, or its key, can
claim it. **Nothing in Latch proves that a person was present.** This is a known
limit of the protocol, not a gap that a setting closes: a phone has one decision
key, and it signs every answer
([R-5](protocol/open-items.md#r-5-user_presence-is-self-reported)).

**Instructions need only an unlocked phone.** `STEER` puts text into the agent's
context at any risk level. An agent acts on such text. What it then does is
still checked by the policy. The daemon refuses every answer that claims less
than an unlocked phone.

**Copied session keys.** Whoever copies them once can read every later request,
because the ratchet has no fresh key agreement. **There is no recovery until you
revoke the phone and pair it again**
([R-9](protocol/open-items.md#r-9-no-recovery-after-a-key-is-copied)). They
cannot approve anything without the phone's decision key, and cannot show you a
false request without the workstation's identity key.

**What you can do:** `latch devices revoke <device_id>` on the workstation. It
deletes that phone's keys and closes its requests at once, also when the relay
cannot be reached (`revoke` in `engine.rs`). Between the loss and that command
the phone works. **The grants that the phone gave end with it**: what it
allowed "for similar commands" is asked about again from that moment, and it is
removed from `grants.json`. The same happens when a new pairing replaces the
phone's earlier one. A stop from any paired phone ends the grants for the
session it stops. A pairing that is only marked as broken keeps its grants,
because the daemon still accepts that phone's signed decisions; they end by
themselves, after 15 minutes unless you raised `grant_ttl_seconds` (8 hours at
most), or when you revoke the phone or pair it again.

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

The release workflow signs build provenance for every file of a release
([releasing.md](releasing.md)), and the install script checks it when `gh` or
`cosign` is there.

**What does not exist today:** releases that are not alpha versions, programs
signed for macOS or Windows, reproducible builds, and dependency
auditing in CI. Whoever builds from source
trusts this repository, its dependencies and the Rust toolchain. Whoever
installs a release also trusts GitHub, which built it.

**What is left:** a malicious dependency in `latchd` would hold every key and
see every action. Changing the `latch` binary that the hook names changes the
guard; Claude Code does not check it. Codex asks for a new review when the
hook's command changes, but not when the file behind it does.

## Known weaknesses

"Open" means that nothing in the code addresses it. "Reduced" means that part
is handled and the entry says what is left. "Closed" means that the code handles
it; the entry says how, and any limit that remains. Entries with a letter and a number
are explained in [protocol/open-items.md](protocol/open-items.md).

### The workstation

| Weakness | Status |
|:--|:--|
| Any process running as you can use the socket: approve, revoke, pair, stop | Open. The daemon checks the user, not the program |
| In bypass mode an action runs unasked when the daemon does not answer the hook | Open, by design of the hook |
| A call too large to read, or one that cannot be parsed, ends with no decision | Closed: it is denied in every mode |
| In bypass mode a withdrawn request runs unasked | Closed for other programs: only the caller that raised a request can withdraw it, by its connection or by a key it chose. `withdraw` still answers `ask` in every mode, because the adapter itself says the question is settled |
| Revoking a phone leaves the grants it gave | Closed. Each grant is stored with the device that gave it and ends when that device is revoked or replaced, in memory and in `grants.json`. A stored grant of a device that is not paired is not restored at start |
| No lasting record of who decided what | Closed: the decision record (`decisions/`, `latch log`) has one line for every request that ended, written before the answer. It is a plain file: a program that runs as you can change it |
| No visible notice when a hook gives up | Open. `logs/hooks.log` only |
| A `.latch.toml` that does not parse replaced your own rules, deny rules included | Closed. Your own file stays in force and everything else is asked about. A broken `config.toml` keeps the deny rules that can still be read |
| Low-risk commands run repository code without a question, and skip the harness's prompt | Open. Use `ask_bash_patterns` |
| `ExitPlanMode` was allowed by the default policy | Closed. It always asks, unless `auto_allow_tools` names it |
| Tool calls that read or change Latch's own files | Closed for calls that name them: denied, whatever the configuration says. Open for programs that open the files themselves |
| With `LATCH_HOME` set, Latch did not recognise its own directory | Closed. The rule uses the real directory, and `~/.latch` and any directory named `.latch` as well |
| Identity key and session keys are unencrypted files | Open |
| `grants.json` and the device files are trusted when the daemon starts | Open. Only file permissions protect them |
| Symbolic links are not followed when paths are scored | Open |
| The approval does not check that files are unchanged ([N-15](protocol/open-items.md#n-15-the-pre-image-tree-hash)) | Open. The hash field exists and is always empty |
| `[team] escalate_paths` names no second approver: one approval is enough | Open. The reason, `escalated_path`, only forces a question |
| The settings `[loop_detection]`, `local_grace_sec` and `[shim]` have no effect | Open. The daemon does not count repeats |
| Windows ([N-17](protocol/open-items.md#n-17-the-local-transport-on-windows)) | Open. The daemon has a named pipe there; the `latch` command refuses to run, and nobody has tried it |

### The secret scrubber

It works on known formats, telling names and random-looking text. It misses:

- secrets with no known format, no telling name and no random look, such as a
  password made of words;
- hexadecimal keys that are not next to a telling name;
- the rest of an unquoted value after its first space;
- the middle of a private key, when neither its first nor its last line is in
  the text;
- repository, branch, session and agent names and JSON keys, which it is not
  given. The working directory and the paths of a diff are scrubbed.

It also removes harmless text, such as a hash next to the word "token". There
is no setting for your own patterns yet, though the library supports them. A
SHA-256 digest of the unscrubbed action travels in the encrypted event.
Status: open. Details in
[`latch-scrub/src/lib.rs`](../crates/latch-scrub/src/lib.rs).

### The policy engine

It reads command text as POSIX shell or Bash. It does not see what a script,
build or test does, and it does not know your shell's aliases. A command it
does not know is medium risk. So is writing a file and so is running a script,
and a script can do what a direct command may not, for example call
`latch approve`. With the default thresholds a person is asked about medium
risk, in bypass mode too. Whoever raises `bypass_ask_threshold` to `high`, or
allows such commands by a rule, lets them run unasked. Status: open; this is a
limit of the approach, and the default only makes a person see it.

### The adapters

| Weakness | Status |
|:--|:--|
| Most adapters have never met the real tool with a real model | Open. Claude Code is the exception, on Linux only. [adapters.md](adapters.md) has one status per tool |
| Codex outside bypass mode: a Latch deny rule does not stop what Codex's own rules let through | Open, by design |
| Codex app-server proxy: terminal input, permission requests and "human command" checkpoints are not gated | Open, by design. No command starts the proxy yet |
| Claude Code: file mentions and commands that a skill injects do not reach the hook, according to its documentation | Open |
| Claude Code: a project can claim that its sessions are followed when they are not ([above](#a-malicious-repository)) | Open. The card can be wrong; no decision depends on it |
| Claude Code: in some set-ups a "mod" may approve what a hook denied | To verify |

### The daemon and its helpers

| Weakness | Status |
|:--|:--|
| No test of the daemon makes a TLS connection | To verify |
| Idle detection on Linux is tested with stand-ins; macOS and Windows code is only compiled. An unknown state counts as away | To verify |
| The daemon does not tell the idle detector about terminals, so typing over SSH does not count as presence | Open. It matters only with `presence = "system"`, and the effect is that the phone is asked |
| A `latchd` from before the card, started once on the files of a newer one, writes a phone's file without the key for the card | Open. That phone gets no card until it is paired again; `latch devices` says so (`card_needs_pairing`). Requests and answers go on |
| `latch-git` leaves out ignored files and submodules, and is tested on Linux only | Open. The daemon does not use it yet |

### The protocol

| Item | Weakness | Status |
|:--|:--|:--|
| [R-9](protocol/open-items.md#r-9-no-recovery-after-a-key-is-copied), N-1 | No new key agreement during a pairing. Copied session keys open every later message | Open, and decided: this version has none ([re-keying](protocol/open-items.md#re-keying-with-an-asymmetric-ratchet) is not built). Revoke and pair again |
| N-2 | A phone could not stop an agent when it wants to | [Closed](protocol/open-items.md#settled). A phone stops a session with a signed command. It takes effect when the agent next asks Latch; it does not interrupt an action that runs, and a relay can withhold it ([what a person sees then](#what-a-dishonest-relay-can-do-with-answers-and-stops), [details](how-it-works.md#stopping-a-run)) |
| N-3 | Compression leaks through sizes | Reduced ([details](protocol/03-envelope.md#when-a-workstation-compresses)). A request is compressed only when that makes it fit in a push message, sizes go in steps of 512 bytes, and `compress_events = false` turns it off |
| N-4 | Events were not signed by the workstation | [Closed](protocol/open-items.md#settled). Every message to a phone is signed with the identity key and fits one place in one session. What is left: the key is a plain file |
| [N-5](protocol/open-items.md#n-5-the-approval-gate-for-agents-that-run-in-the-cloud) | Nothing for agents that run in the cloud | Not built |
| [N-6](protocol/open-items.md#n-6-blobs-associated-data-upload-and-download) | Blobs show their exact size and are not bound to their event by the encryption | Open. The daemon sends none |
| N-7 | The push payload was not defined | [Closed](protocol/open-items.md#settled). It carries ciphertext and what the relay knows anyway: identifiers, the kind of delivery and times, which Apple's and Google's services can read too. The relay here sends no push messages, and no push was tried |
| R-11 | A diff barely fitted in a push | [Closed](protocol/open-items.md#settled). A diff of up to 8,192 bytes can be inside a request. A request that does not fit in a push is fetched by the phone, whole. The limits of the push services are still to verify |
| [N-8](protocol/open-items.md#n-8-phone-requests-that-are-not-defined) | A phone cannot tell that it was revoked | [Closed](protocol/open-items.md#settled). It learns that the relay does not know it any more ([how](protocol/05-phone-api.md#after-a-401)). That is the relay's word only |
| [N-9](protocol/open-items.md#n-9-delivery-of-the-paired-message), [N-12](protocol/open-items.md#n-12-relay-policy-with-no-numbers) | Relay limits are not specified: slots, sizes, how long events are kept | Open. The reference relay has its own numbers |
| N-13 | The relay can tell a phone that a request is resolved when it is not | Reduced. The workstation's signed result comes with the relay's word. A relay can still leave the result out, or not deliver the request at all |
| [N-14](protocol/open-items.md#n-14-pattern-grants) | A grant is one tap that allows many actions | Reduced. The workstation proposes each grant and accepts it back only unchanged. None is offered for high or critical risk, and none covers more than medium |
| [N-16](protocol/open-items.md#n-16-accounts-first-login-and-key-rotation) | A relay trusts the first key it sees for a workstation; the key cannot be replaced | Open |
| [N-18](protocol/open-items.md#n-18-sharing-a-session-between-two-processes) | Two processes on a phone can damage a shared session | Open. Concerns the phone apps |
| [N-19](protocol/open-items.md#n-19-clocks) | No rule for clocks that differ | Reduced. Only the workstation's clock decides expiry |
| [N-20](protocol/open-items.md#n-20-answers-in-the-local-protocol) | Some answers of the local protocol are not specified | Open. Not known to be exploitable |
| [R-1](protocol/open-items.md#r-1-the-six-digit-code-is-compared-not-entered) | The pairing code is compared, not typed. A reflex "yes" accepts a stranger who saw the QR code | Reduced. A stranger can no longer search for a matching code: the link commits to a value that is revealed after the phone's one handshake. You still have to compare. `--accept-code` compares by program |
| R-2, R-14, G-6 | The relay's copy of a device was not authenticated; phones chose their identifiers; a queued event does not name its workstation | [Closed](protocol/open-items.md#settled). An identifier is derived from the device's key, and a new key is made for every pairing. The daemon refuses a pairing where the relay's copy differs, and the reference relay refuses an identifier it already has |
| R-3, G-2 | Hashes depended on how a library prints numbers | [Closed](protocol/open-items.md#settled). Arguments travel and are signed as JSON text, byte for byte. What is left is a check of that text that [depends on a build feature](protocol/open-items.md#g-2-the-json-text-check-depends-on-build-features-of-serde_json) |
| [R-4](protocol/open-items.md#r-4-what-the-decision-check-leaves-open) | What the check of an answer leaves open | Reduced. Every answer needs at least an unlocked phone, an event without a risk level counts as high, and a field that does not belong to the answer is refused |
| [R-5](protocol/open-items.md#r-5-user_presence-is-self-reported) | Presence is what the phone app claims | Open. A known limit of the protocol |
| [R-6](protocol/open-items.md#r-6-signed-requests-can-be-repeated-for-five-minutes) | Phone requests can be repeated for five minutes and do not name the relay | Open. Harmless with today's requests |
| [R-7](protocol/open-items.md#r-7-what-is-left-of-unknown-values), [G-8](protocol/open-items.md#g-8-schema_version-is-written-and-never-read) | No version exchange between phone and workstation | Reduced. An unknown value no longer breaks a reader: it is kept, and an event of an unknown type accepts no answer. Some lists are still closed |
| R-8 | More than 256 lost envelopes ended a session | [Closed](protocol/open-items.md#settled). A jump of up to 65,536 is accepted. A message older than the 256 newest skipped ones is lost, and the session goes on. A session that is broken anyway is reported to the other side in a signed notice, and `latch devices` shows it |
| [R-10](protocol/open-items.md#r-10-metadata-the-relay-sees) | The relay sees a detailed activity record ([the list](privacy.md#what-the-relay-can-observe)) | Open |
| [R-12](protocol/open-items.md#r-12-what-a-stolen-card-key-opens) | The card on the lock screen is encrypted with a key that lies in a file on an iPhone | Reduced. The key moves on once a day, and a stolen one opens nothing from before. Whoever takes it can read the states of its day and those that follow, commands among them, until the phone is paired again. The phone signs the digest of the very action it shows, so an answer from the card approves nothing that was not shown. Such a thief can lie about what the digest does not cover, for example the repository and the risk |
| [R-13](protocol/open-items.md#r-13-what-pairing-binds-and-what-it-does-not) | The handshake binds the workstation's identity key, but not the relay's address, the link version or the label | Open. Whoever can change the QR code can change everything in it |
| [R-15](protocol/open-items.md#r-15-the-relay-decides-who-is-revoked-on-its-side) | The relay keeps its own list of revoked devices | Handled in the daemon. The relay's list only reduces delivery |
| [G-3](protocol/open-items.md#g-3-verify_signature-accepts-a-compressed-decision-key) | The signature check accepts a key form that pairing refuses | Open. No such key can be stored through pairing |
| [G-5](protocol/open-items.md#g-5-length-limits-in-the-pairing-link) | Text in a pairing link has no length limit | Open. Concerns the phone apps |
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
| Real Claude Code with a real model | Ten checks passed once each on 2026-12-22: version 2.1.355, Linux, runs without a screen ([verify/](../verify/README.md)) |
| Real Codex and nine other tools | Run with a scripted stand-in for the model, on Linux. See [adapters.md](adapters.md) |
| Any tool in the compatibility lab | **0 of 620 tested** |
| macOS on real hardware | **Not tested** |

If you find something, report it privately as [SECURITY.md](../SECURITY.md)
says.

## Not built yet

Protections that were planned and that the code does not have:

- a check that files are unchanged between the request and the approval;
- keys in the system keychain;
- a check of which program uses the local socket;
- a lasting record of decisions;
- fresh session keys during a pairing;
- replacing the workstation's identity key;
- proof that a person was present;
- a second approver;
- stopping an agent's processes from the phone. A stop reaches the agent at
  its next request;
- loop detection in the daemon;
- a visible warning when a bypass run is not guarded;
- a release, and dependency auditing;
- an external review.
