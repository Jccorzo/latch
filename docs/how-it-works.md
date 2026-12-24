# How it works

This page follows one tool call from the agent to the phone and back. It
describes the code as it is today. What is not built is listed
[at the end](#not-built-yet).

## The path of one tool call

```mermaid
sequenceDiagram
    participant H as Harness (Claude Code)
    participant K as latch hook
    participant D as latchd
    participant R as Relay
    participant P as Phone

    H->>K: tool call, as JSON
    K->>D: gate, over the local socket
    D->>D: policy: allow, deny or ask
    alt policy decides
        D-->>K: allow or deny
    else a person must decide
        D->>D: scrub secrets, cut to size, encrypt per phone
        D->>R: event.send (ciphertext and routing data)
        R->>P: the envelope
        P->>P: decrypt and show
        P->>R: signed decision, encrypted
        R->>D: the envelope
        D->>D: check signature, target, action, expiry, presence
        D-->>K: allow or deny
    end
    K-->>H: answer, or nothing
```

1. **Harness to hook.** The harness is the coding agent, such as Claude Code.
   Before a tool runs, it starts `latch hook claude` and writes the call to it.
   The hook decides nothing.
2. **Hook to daemon.** The hook sends a `gate` request to `latchd` over a Unix
   socket in the Latch home directory. It says how long it can wait.
3. **Policy.** The daemon reads the two policy files, scores the action and
   gives one of three answers. A deny rule stops the action. Below the asking
   level it runs. Otherwise a person must decide. See
   [configuration.md](configuration.md).
4. **Scrubber.** For a request that will be sent, the daemon replaces what
   looks like a secret in the command, the arguments, the working directory and
   the diff, and cuts long text. Names of repositories and branches are not
   scrubbed. If the scrubber refuses the text, nothing is sent.
5. **Relay.** The daemon signs the request with the workstation's key, encrypts
   it once for each paired phone and sends it over one outgoing WebSocket. The relay passes it on. It has no key
   that opens it.
6. **Phone.** The phone decrypts the request, checks the workstation's signature,
   shows it, and signs the answer
   with its decision key. The answer names the event, the workstation, the
   device and the hash of the action.
7. **Back.** The daemon opens the answer and checks it
   ([the full list](protocol/04-decisions.md#checks-before-a-decision-is-accepted)).
   The first valid answer counts, from any phone or from `latch approve` and
   `latch deny`. The hook prints the answer in the form the harness reads.

An `allow` from Latch skips the harness's own question. That is also true when
the policy allowed the call and no person saw it.

A denial can carry text. "Redirect" is a denial with instructions: the agent
reads them as the reason. If the request came with a diff, the instructions can
carry comments on single lines; the agent gets them as one text. No adapter that
you can start today sends a diff, so this is built and not in use.

What an answer needs:

- Every answer needs at least an unlocked phone.
- An answer that lets a high-risk or critical action run needs a biometric check
  as well. The daemon takes both on the phone app's word; see
  [threat-model.md](threat-model.md#a-stolen-or-compromised-phone).

**"Allow similar" for a while.** For an action of medium risk the workstation can
suggest a temporary permission, for example for the same command in this working
tree. The phone can accept a suggestion as it is. It cannot write one or change
one. A permission:

- is never suggested for high or critical risk, and never covers an action of
  more risk than the one it came from, nor of more than medium;
- lasts 15 minutes, or what `grant_ttl_seconds` in `daemon.toml` says, 8 hours at
  most;
- ends for a session when a phone stops that session;
- ends when you revoke the phone that gave it.

Codex works the same way with other events; see
[adapters.md](adapters.md#codex).

## Pairing

`latch pair` shows a QR code that holds a link. The link works once and carries a
secret and a commitment to a second value. The phone answers through the relay.
Only then does the workstation reveal the second value, and both sides show a
six-digit code made from it. So nobody can try out answers until a code fits.
You compare the two codes; that step is still needed, because someone else may
have seen the QR code.

A phone that pairs again can say which earlier device it replaces. `latch pair`
tells you, and removes the old entry when you confirm.

When one side can no longer use the keys of a pairing, it tells the other in a
signed notice. `latch status` and `latch devices` then show the phone as
`BROKEN` with the date. Pair it again.

## The card on the lock screen

A phone can show on its lock screen how your agents are: that they work, that a
request waits, that all have stopped, or that nobody knows. It is a Live Activity on
an iPhone and a Live Update on Android, and it is silent.

The hooks report to the daemon when a turn begins and ends and when the agent asks
something on the computer. The daemon adds that up, encrypts it for each phone that
wants it, and hands it to the relay, which passes on only the newest one. The relay
cannot read it. It says beside it whether your computer is connected.

Two rules keep it honest. Silence never counts as an end: what the daemon was not
told, it says it does not know. And every state has its time, so that an old one
can be seen to be old.

A request can stand on the card with "deny", and with "approve" where all of it
can be read there. That answer is made, signed and checked like every other one.
[protocol/05-phone-api.md](protocol/05-phone-api.md#the-card) has the details. A phone
that was paired before this existed has to pair again to get a card.

## Stopping a run

**A phone can stop an agent at any time**, whether or not a request waits.
Denying a request refuses one action, and the agent goes on. A stop ends the
run of one agent session:

- Every request of the session that waits is denied, and the adapter is told
  to end the run. For half a minute the session's further requests are denied
  too.
- When none waits, the daemon keeps the stop for one hour and gives it to the
  session's next request, also one that your policy allows.
- The daemon tells the phone what happened: the run was ended, the agent was
  told (its harness lets nobody end the run), the stop is kept, or it was
  refused.

**A stop acts only where the agent asks Latch.** It does not interrupt a
command that already runs, and an agent that asks nothing more is not reached.
A phone can stop a session it has had a request or notice of. It needs no
biometric check, and it works when your pushes are used up. The phone app and
the relay you use must support it; the test phone has it as
`latch-testphone stop`.

There is a second way. When a program reports that an agent repeats itself or
hangs, the phone gets a loop notice, and "stop" can be one of its answers. The
daemon keeps that answer in the same way.

| Part | State |
|:--|:--|
| Who sends a loop notice that offers "stop" | Only the terminal wrapper, `latch-pty-run --type-answers`. The wrapper ends the program itself. Tried with a stand-in program |
| Who else sends a loop notice | The OpenCode 1 plugin, and applications that embed Latch. These notices offer only "go on" |
| Adapters that can end the turn when told to | Claude Code, Gemini CLI, Qwen Code, Crush, Factory Droid, the Codex app-server proxy and the ACP bridge. **Built, not verified against the tools** |
| Adapters that cannot | Codex hooks, GitHub Copilot CLI, Goose, Cursor, the MCP gate, and the plugins for OpenCode and Pi. They refuse the calls that ask, and the phone is told so |

"Pause" does the same as "stop": nothing can resume the run.

## When the phone is asked

By default the daemon treats you as away all the time, so every request that
needs a person goes to the phone. Two things change that:

- `latch away off` stops sending, for 12 hours unless you say otherwise.
- `presence = "system"` in `daemon.toml` uses keyboard and mouse idle time.
  While you are at the workstation, requests are left to the harness's prompt.

In bypass mode the harness has no prompt. The phone is then asked even when you
seem to be at the workstation, but not with `latch away off`: the action is
denied instead.

## Who can see what

| | Hook, daemon | Relay | Phone |
|:--|:--|:--|:--|
| The action as the agent wrote it | yes | no | no |
| The action after scrubbing and cutting | yes | no | yes |
| A SHA-256 digest of the real action | yes | no | yes |
| Directory, repository, branch and session names | yes | no | yes |
| The agent's last message, scrubbed, at the end of a run | yes | no | yes |
| Which workstation and which phone, when, and how large | yes | yes | its own |
| Whether and when a request was answered | yes | yes | yes |
| What the answer was | yes | no | its own |
| Session keys | yes | no | yes |
| Workstation identity key, private part | yes | no | no |
| Decision key | no | no | yes |

The phone sees plaintext. Anyone who can read the phone can read the requests.
The details are in [privacy.md](privacy.md) and
[threat-model.md](threat-model.md).

## What happens when something fails

The rule is that **the agent never hangs because of Latch**. Every wait has a
limit. When Latch has no answer it says so, and the harness decides as if Latch
were not there. Security people call this failing open.

It is safe while the harness has its own prompt. In bypass mode (Claude Code's
`bypassPermissions`, Codex's `never` approval policy) there is no prompt. So a
running daemon turns "no answer" into a denial there. A daemon that is not
running cannot.

Failing open is for Latch's own failures. It is not for a call that Latch
cannot judge because of what the agent put in it. One rule separates the two:

- **What the agent controls and Latch cannot judge is denied**, in every mode.
  The agent chooses how large its call is, how deeply its arguments are nested
  and what text they hold. A call that is too large to read, or that no parser
  takes, is answered `deny` with a reason the agent sees: make it smaller, or
  ask the user. The hooks, the MCP gate and the daemon all follow this.
- **What is Latch's own failure keeps the behaviour in the table below**: the
  daemon not running, the relay down, a time limit, an internal error.

| What happens | Harness has prompts | Bypass mode |
|:--|:--|:--|
| Policy allows | runs | runs |
| Policy denies | denied | denied |
| Daemon not running, or too slow, or the hook fails | harness's own prompt | **the action runs, nobody is asked** |
| The call is too large to read (16 MiB for a hook, 24 MiB for the daemon, 4 MiB for the MCP gate) | denied | denied |
| The call's arguments cannot be parsed: nested too deeply, text that is not valid | denied | denied |
| The policy check of a call does not end in 10 seconds | denied | denied |
| The adapter that raised the request withdraws it | harness's own prompt | the adapter decides: it says the question is settled |
| Another program tries to withdraw the request | refused: the request keeps waiting | refused: the request keeps waiting |
| Relay not reachable, or it does not accept the request within 3 seconds | harness's own prompt | denied |
| No phone paired | harness's own prompt | denied |
| `latch away off` | harness's own prompt | denied |
| The scrubber refuses the text, or the request is too large to send | harness's own prompt | denied |
| The relay's push quota is used up | harness's own prompt | denied |
| Phone silent until the hook's own limit (just under 10 minutes) | harness's own prompt | denied |
| Phone silent until `approval_timeout_min` | what `default_timeout_action` says; the default is to deny | denied |
| `.latch.toml` cannot be read | your deny rules still deny; every other action in that repository is asked | the same |
| `config.toml` cannot be read | deny rules that can still be read deny; everything else is asked | the same |

"Harness's own prompt" means that the harness goes through its normal
permission flow. A run without a terminal has nobody to ask: in a `claude -p`
run, Claude Code 2.1.355 refused such a call.

Two details:

- **The first time limit wins.** The hook waits just under 10 minutes and the
  default `approval_timeout_min` is 30. So with the defaults a silent phone
  ends at the harness's prompt, and `default_timeout_action` is not used. It
  counts only when `approval_timeout_min` is 9 or less.
- **Nothing on screen tells you** that a hook gave up. It is written to
  `logs/hooks.log`. In bypass mode with the daemon stopped, that line is the
  only trace.

Where this is in the code: `run_hook` in
[`claude/hook.rs`](../crates/latch-adapters/src/claude/hook.rs), `gate` in
[`engine.rs`](../crates/latch-daemon/src/engine.rs), and `no_decision` and
`timeout_outcome` in [`core.rs`](../crates/latch-daemon/src/core.rs).

## Not built yet

- Diff review with file hashes. The daemon does not check that files are
  unchanged between the request and the approval. `latch-git` can take
  snapshots and revert, but the daemon does not use it.
- A local notification and grace period before the phone is asked.
- Loop, hang and budget detection in the daemon. Only the terminal wrapper looks
  for repeated output and long silence.
- New session keys while a pairing lasts. The keys move forward by hashing
  only, so a copied key stays useful until you pair again.
