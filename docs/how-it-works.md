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
   looks like a secret in the command, the arguments and the diff, and cuts
   long text. If the scrubber refuses the text, nothing is sent.
5. **Relay.** The daemon encrypts the request once for each paired phone and
   sends it over one outgoing WebSocket. The relay passes it on. It has no key
   that opens it.
6. **Phone.** The phone decrypts the request, shows it, and signs the answer
   with its decision key. The answer names the event, the workstation, the
   device and the hash of the action.
7. **Back.** The daemon opens the answer and checks it
   ([the full list](protocol/04-decisions.md#checks-before-a-decision-is-accepted)).
   The first valid answer counts, from any phone or from `latch approve` and
   `latch deny`. The hook prints the answer in the form the harness reads.

An `allow` from Latch skips the harness's own question. That is also true when
the policy allowed the call and no person saw it.

A denial can carry text. "Redirect" is a denial with instructions: the agent
reads them as the reason.

Codex works the same way with other events; see
[adapters.md](adapters.md#a1-hooks).

## When the phone is asked

By default the daemon treats you as away all the time, so every request that
needs a person goes to the phone. Two things change that:

- `latch away off` stops sending, for 12 hours unless you say otherwise.
- `presence = "system"` in `daemon.toml` uses keyboard and mouse idle time.
  While you are at the workstation, requests are left to the harness's prompt.

In bypass mode the harness has no prompt. The phone is then asked even when you
seem to be at the workstation.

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
| Workstation identity key | yes | no | no |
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

| What happens | Harness has prompts | Bypass mode |
|:--|:--|:--|
| Policy allows | runs | runs |
| Policy denies | denied | denied |
| Daemon not running, or too slow, or the hook fails | harness's own prompt | **the action runs, nobody is asked** |
| Relay not reachable, or it does not accept the request within 3 seconds | harness's own prompt | denied |
| No phone paired | harness's own prompt | denied |
| `latch away off` | harness's own prompt | denied |
| The scrubber refuses the text, or the request is too large | harness's own prompt | denied |
| The relay's push quota is used up | harness's own prompt | denied |
| Phone silent until the hook's own limit (just under 10 minutes) | harness's own prompt | denied |
| Phone silent until `approval_timeout_min` | what `default_timeout_action` says; the default is to deny | denied |
| A policy file cannot be read | everything is asked, also what your deny rules would stop | the same |

"Harness's own prompt" means that the harness goes through its normal
permission flow. A run without a terminal has nobody to ask.
To verify: in a `claude -p` run, Claude Code denies such a call.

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
- Loop, hang and budget detection.
- Stopping an agent from the phone. A `KILL` answer to an event is only a
  denial today.
- New session keys while a pairing lasts. The keys move forward by hashing
  only.
