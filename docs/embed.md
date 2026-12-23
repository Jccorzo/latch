# Embedding Latch in your own application

For engineers who build an editor, an agent orchestrator, a terminal
multiplexer or anything else that runs coding agents itself, and who want its
users to be able to answer an agent from their phone.

Latch's own adapters plug into the hooks of an agent harness. Embedding is the
other direction: your application talks to Latch.

## What you get

- **Decisions.** Before your agent does something that needs a person, you ask
  Latch. The user's rules may answer at once. Otherwise the request goes to
  their paired phone, end-to-end encrypted, and comes back as allow, deny, or
  deny with a text for the agent. Your own prompt can stay on screen meanwhile
  and answer first.
- **Notices.** "The agent finished", "the agent waits for you", "the agent
  looks stuck" reach the phone when the user is away.
- **State.** Whether Latch runs, a phone is paired, the relay is reachable and
  the user is away, to show in your interface.

You do not handle keys, accounts, pairing or push messages. The Latch daemon
(`latchd`) on the user's machine does. When it is not there, your application
works as it does today.

If your application starts harnesses that Latch already has an adapter for,
and the user has set that adapter up, those harnesses ask Latch themselves.
Ask through this interface only for what **your** application decides,
otherwise the user is asked twice for one action.

## Is the local protocol already the embed protocol?

Yes, for asking and telling. `latchd` serves one local socket protocol
([protocol/06-local.md](protocol/06-local.md)) to all programs of the same
user. An embedder uses four of its operations and needs no second protocol.
It has no way yet to be told about changes, and a few fields are missing. What
an embedder wants, one by one:

| An embedder wants to | Covered today? |
|:--|:--|
| 1. Ask for a decision, and get allow, deny or a text back | **Yes**: `gate` |
| 1b. Withdraw when its own prompt answered first | **Yes, by closing the connection** that carries the request: the daemon withdraws the event and the phone clears it. There is also an operation, `withdraw`, for a request that was sent with a `withdraw_key`. What the user answered is not recorded ([W](#w-withdraw-with-the-local-answer)) |
| 1c. Keep asking when the user walks away *after* the request | **No**: while the user is at the workstation, `gate` answers `ask` at once and is over ([A](#a-ask-when-the-user-leaves)) |
| 2. Report "finished", "needs attention", "stuck" | **Yes**: `notify`. The answer does not say whether a phone was told ([N](#n-say-what-happened-to-a-notice)) |
| 3. Know whether Latch is installed, running, paired, and whether the user is away | **Yes**: "running" by connecting, the rest from `status`, which also has the push quota and says why the relay is not connected. "Installed" is a guess from the file system. Whether a phone would be asked has to be worked out from several fields ([Q](#q-say-in-status-whether-a-phone-would-be-asked)) |
| 4. Be told when that state changes or a decision is made elsewhere | **No**: only by asking again ([S](#s-subscribe)) |
| 5. Say which session, pane or agent asks | **Partly**: harness, session identifier, repository, worktree and `launched_by`. There is no field for the name the user sees on the pane ([L](#l-a-label-for-the-session)), and `status.pending` gives repository and directory of an entry but not its session ([P](#p-connect-pending-entries-to-requests)) |
| 6. Never hang or break when Latch is absent, old or newer | **Yes for hanging**: `max_wait_ms`, and `ask` as the safe answer. **Weak for versions**: a daemon accepts exactly one version number ([V](#v-a-range-of-versions)) |

The letters are the [proposed additions](#proposed-additions).

## Three ways in

### 1. Speak the protocol

One JSON object per line over a Unix socket. Any language will do, and a
minimal client is about a hundred lines. Read
[The operations you need](#the-operations-you-need) and
[Failure behaviour](#failure-behaviour).

### 2. The Rust crate, `crates/latch-embed`

```rust,no_run
use latch_embed::{Agent, ApprovalRequest, Embedder, Latch, Verdict};

let latch = Latch::new(Embedder::new("example-ade", "1.4.0"));
let agent = Agent::new("session-81f2").label("left pane").harness("example-agent").repository("web-shop");

let request = ApprovalRequest::new(&agent, "bash").command("npm install left-pad").directory("/src/web-shop");
let handle = latch.request_approval(request); // returns at once
let from_the_phone = handle.canceller(); // give this to your own prompt: `cancel()` when the user answers there

match handle.wait().verdict {
    Verdict::Allow => { /* run it */ }
    Verdict::Deny { message } => { /* do not run it; give `message` to the agent */ }
    _ => { /* no opinion: your own prompt decides */ }
}
```

- `Latch` is blocking and needs no async runtime. It has one direct
  dependency, `serde_json`; with what that brings, five crates are linked.
  It uses one thread for each call in progress.
- With the feature `tokio`, `AsyncLatch` has the same calls. An approval is a
  future; dropping it, for example by losing a `tokio::select!`, withdraws the
  request.
- `cancel` returns the phone's decision when that one was first. It is the one
  place that decides the race, so act on what it returns.

[`examples/embed`](../examples/embed/README.md) is a whole program that shows
its own prompt and asks the phone at the same time.

### 3. The TypeScript package, `integrations/embed-js`

For Node 18 or newer and Bun, without runtime dependencies. ES modules; from
CommonJS, load it with `import()`. It is not published yet; build it with
`npm install && npm run build` in its directory.

```ts
import { Latch } from "latch-embed";

const latch = new Latch({ name: "example-ade", version: "1.4.0" });
const agent = { sessionId: "session-81f2", label: "left pane", harness: "example-agent" };

const ownPrompt = new AbortController(); // call `ownPrompt.abort()` when the user answers in your prompt
const decision = await latch.requestApproval(
  { agent, tool: "bash", command: "npm install left-pad", directory: "/src/web-shop" },
  { signal: ownPrompt.signal },
);
if (decision.verdict === "allow") {
  // run it
} else if (decision.verdict === "deny") {
  // do not run it; give decision.message to the agent
} else {
  // no opinion: your own prompt decides
}
```

`requestApproval` never rejects. The other calls reject with
`LatchUnavailable`, whose `reason` is a word you can switch on.

`npm test` tests it against a stand-in for a broken daemon and against the
protocol's schemas; `npm run test:real` builds the real daemon, the reference
relay and the test phone with cargo and uses those.

## The operations you need

The transport, the framing and every field are specified in
[protocol/06-local.md](protocol/06-local.md), whose examples are generated
from the reference types. This section says what matters to an embedder. Its
JSON lines are checked against the same types by a test
(`crates/latch-embed/tests/docs.rs`).

**Connect** to `$LATCH_HOME/latchd.sock`, or `~/.latch/latchd.sock` when
`LATCH_HOME` is not set. A missing file, or a refused connection, means that
the daemon does not run. On Windows the daemon has a named pipe, which nobody has
tried; the crate and the package do not support Windows.

**`hello`** comes first. Go on only when the answer is `hello`.

```json
{"id":"1","op":"hello","client":"example-ade/1.4.0","local_protocol_version":1}
{"id":"1","result":"hello","daemon_version":"0.0.1","local_protocol_version":1}
```

**`gate`** asks for a decision ([fields](protocol/06-local.md#gate)).

```json
{"id":"2","op":"gate","agent":{"adapter":"embed","harness":"example-agent","version":"2.0","session_id":"session-81f2","repo_name":"web-shop","launched_by":"example-ade (left pane)","bypass_mode":false},"action":{"tool":"bash","command":"npm install left-pad","cwd":"/src/web-shop"},"capabilities":{"can_block":true,"can_steer":true,"can_edit_args":false,"can_cancel":false},"max_wait_ms":900000}
{"id":"2","result":"gate","outcome":{"verdict":"deny","decided_by":"phone","reason":"Use the standard library.","event_id":"evt_00000000000000000000000004"}}
```

- `adapter` is `embed`. `harness` is the agent program, or your application's
  name when it is the agent. `launched_by` is your application.
- `session_id` must be stable for the session and different for every session.
  "Allow this pattern for the session" on the phone is remembered under
  `harness` and `session_id`.
- `can_block` must be `true` when you hold the action back until the answer;
  otherwise nobody is asked: the phone gets a notice that it can only
  acknowledge, and you get `ask`, `cannot_block` at once. `can_steer` says that you pass
  `reason` on to the agent. Set `can_edit_args` only if you run
  `edited_args` in place of your own when they come back.
- `command` must be what will really run, and `cwd` where: the user's rules
  match on them, and the repository's own policy file is found from `cwd`.
- `bypass_mode: true` means that nobody is asked in your application when Latch
  has no answer. The daemon then asks the phone even while the user may be at
  the workstation, and answers `deny` in place of `ask`.
- Always send `max_wait_ms`. The user's own approval timeout applies as well
  (30 minutes by default). When that one is shorter, the answer at its end is
  what the user configured, by default `deny` with `decided_by: "timeout"`.
- **To withdraw, close the connection.** So give each waiting `gate` a
  connection of its own. Closing only the sending side does not withdraw.
  To verify: the daemon's detection of a closed connection was checked on
  Linux only.
- **`withdraw`** does it and keeps the connection. Send a `withdraw_key` with
  the `gate` (32 random bytes in base64url, a new one for each request, kept in
  memory only) and give the same key in `withdraw`, on any connection. Without
  a key, `withdraw` takes an `event_id` and works only on the connection that
  sent the `gate`. A request that another program raised cannot be withdrawn:
  the error is `not_allowed`
  ([protocol](protocol/06-local.md#who-may-withdraw)). The crate and the
  package do not send a key; they close the connection.
  A withdrawn request is answered `ask`, `withdrawn`, also in bypass mode.
- The outcome can have `stop_run: true`, only with `deny`. It means that the user
  wants the whole run to end. It comes only after a `loop_detected` notice of the
  same session that was sent with `can_cancel`, which the crate and the package
  do not send.

**What decided.** `decided_by` is one of these words. A newer daemon may add
others.

| Word | Meaning | Verdict |
|:--|:--|:--|
| `policy` | A rule of the user, or of the repository | `allow` or `deny` |
| `phone` | A paired phone | `allow` or `deny` |
| `local` | `latch approve` or `latch deny` on the workstation | `allow` or `deny` |
| `present` | The user is at the workstation, or sending is switched off | no decision |
| `no_device` | No phone is paired | no decision |
| `offline` | The relay cannot be reached or did not take the request, or it could not be made safe to send | no decision |
| `quota` | The push quota is used up | no decision |
| `timeout` | Nobody answered in time | no decision, or `deny` when the user's own time limit ended |
| `cannot_block` | You said that you cannot hold the action back | no decision |
| `withdrawn` | The request was taken back | always `ask` |

"No decision" is `ask`, and `deny` when you sent `bypass_mode: true`.

A `gate` that the daemon cannot read is answered `deny` by `policy`, whatever
`bypass_mode` says, with a `reason` for the agent: a request line over the size
limit, a line that cannot be parsed, or an action whose policy check does not
end. The daemon does not let an action through that it could not judge. Write
`id` and `op` as the first two members of a request, as the examples do: that
is how the daemon finds them in a line it cannot read as a whole.

**`notify`** reports something ([kinds](protocol/06-local.md#notify)).

```json
{"id":"3","op":"notify","agent":{"adapter":"embed","harness":"example-agent","session_id":"session-81f2","launched_by":"example-ade (left pane)"},"notice":{"kind":"run_complete","summary":{"outcome":"completed","message":"Tests pass."}}}
{"id":"3","op":"notify","agent":{"adapter":"embed","harness":"example-agent","session_id":"session-81f2","launched_by":"example-ade (left pane)"},"notice":{"kind":"attention","message":"Which region should I deploy to?"}}
{"id":"3","result":"ok"}
```

`ok` means that the daemon read the notice, not that a phone got it. The daemon
drops a notice, and writes `notice.dropped` with the reason to its log, when:

- the user is at the workstation, or sending is switched off with `latch away
  off`;
- no phone is paired, or the relay cannot be reached;
- the push quota is used up, or too many requests are waiting;
- its text could not be checked for secrets, or is too large to send.

A `loop_detected` notice can be answered on the phone. Without `capabilities` the
only answer is "go on".

**`status`** gives the state ([fields](protocol/06-local.md#status)).

```json
{"id":"4","op":"status"}
{"id":"4","result":"status","status":{"daemon_version":"0.0.1","workstation_id":"wks_00000000000000000000000001","relay":"https://relay.example","relay_connected":true,"away_mode":"auto","away":true,"away_reason":"idle","devices":[{"device_id":"dev_00000000000000000000000002","label":"Test phone","platform":"ios","paired_at_unix_ms":1799913600000}],"pending":[]}}
```

A request made now would normally go to a phone when `away` and
`relay_connected` are true, `devices` is not empty, and `quota` (`used`, `limit`)
is not used up. `quota` is missing until the relay has reported one. Labels, commands and
every other text in `status` come from outside your application: treat them as
untrusted when you print them.

**Limits** of today's daemon: 256 connections at a time for all programs, 32
requests in progress on one connection, 24 MiB for one request line.

**Not for embedders**, though the protocol has them: `resolve`,
`devices.revoke` and `shutdown`; see [Security](#security). `away` is fine
behind a switch that the user flips. To offer pairing in your own interface,
use the three requests in [Pairing](protocol/06-local.md#pairing) on one
connection, or start `latch pair`; the crate and the package do not cover it.

## Failure behaviour

One rule: **when there is no clear allow or deny, do what you would do without
Latch.** Show your prompt, or leave it on screen. No answer is never a yes.

| What happens | What you see | Crate and package say |
|:--|:--|:--|
| Latch is not installed | No socket, no `~/.latch`, no program on `PATH` | `NotInstalled` / `not_installed` |
| The daemon does not run | No socket, or a refused connection | `NotRunning` / `not_running` |
| Windows | The crate and the package have no transport there | `NotSupported` / `not_supported` |
| The daemon is older or newer | `error` with `unsupported_version` | `Incompatible` / `incompatible` |
| The daemon is stuck | No answer to `hello` within 3 seconds | `NotResponding` / `not_responding` |
| The daemon stops while you wait | `ask`, or the connection ends | No opinion |
| The user is at the workstation | `ask`, `present` | No opinion, source `Present` |
| No phone is paired | `ask`, `no_device` | No opinion, source `NoDevice` |
| The relay cannot be reached | `ask`, `offline` | No opinion, source `Offline` |
| Nobody answers | `ask` or `deny`, `timeout` | No opinion, or a denial when the user configured it |
| A word you do not know | A newer daemon | No opinion |
| `edited_args` you did not ask for | | No opinion: running your own arguments would run something else than the user approved |

In the crate and the package these are values, not panics or exceptions, for
everything that asks for a decision. Every call has a time limit.

After a daemon restart nothing has to be set up again: each call opens its own
connection. A request that was waiting is not sent again by itself.

## Versioning

Latch is before 1.0, and nothing here is frozen.

- The **local protocol** has a version number, now `1`. A daemon accepts only
  its own number. Fields may be added without changing it; ignore the ones you
  do not know. When the number changes, a client that knows only the old one
  is told `unsupported_version` and has to be updated. There is no promise yet
  of how long an old number keeps working.
- The **crate and the package** hide the wire format, so a protocol change
  that keeps the meaning needs a new version of them but no change in your
  code. They try each protocol version they know. Their public API follows
  semantic versioning; before 1.0, that means that a change of the second
  number may break you. In Rust, enums that can grow are marked
  `#[non_exhaustive]`.
- Neither is published to a registry yet.

## Security

- **Any process that runs as the user can reach the socket.** The directory,
  the socket's mode and a check of the peer keep other users out, nothing
  more. Latch is not a sandbox against the agent you run: an agent with a shell
  could talk to the socket itself, or do the action without asking. Holding
  the action back is your application's job.
- **Never answer for the user.** Do not call `resolve`, and do not turn a rule
  or guess of your own into an answer to a Latch request. An answer in your own
  prompt is yours to act on: withdraw the request and go on. `resolve` would
  record a decision the user did not make through Latch, and without an
  `event_id` it decides the oldest request, which may belong to another
  program.
- **Do not show an agent's action as something else.** Send the command that
  will run. The daemon binds the decision to exactly what you sent.
- **Do not take secrets out yourself**, and do not put any in for debugging:
  the daemon replaces secrets it recognises before anything leaves the machine,
  unless the user switched that off.
- **`deny` is final** for that action. Do not ask again in your own prompt.
- You never receive keys and cannot sign a decision.
- For HIGH and CRITICAL actions the phone app must say that it made a fingerprint,
  face or similar check. The daemon takes the app's word, so do not tell your
  users that a person is proven to have been present. The daemon works out the
  risk; you cannot set it.

## Proposed additions

Nothing in this section exists. The crate and the package work without it;
where they stand in for one of these, that is in one file, `interim.rs` or
`interim.ts`, and marked `PROPOSED`.

### S. Subscribe

A client asks once and is told about changes on the same connection.

```text
→ {"id":"5","op":"subscribe","topics":["status","requests"]}
← {"id":"5","result":"subscribed","status":{…}}
← {"id":"5","result":"changed","status":{…}}
← {"id":"5","result":"request.waiting","event_id":"evt_…","session_id":"…","launched_by":"…","expires_at_unix_ms":…}
← {"id":"5","result":"request.ended","event_id":"evt_…","verdict":"deny","decided_by":"phone"}
```

- `status`: the first answer has the whole status, and each `changed` has it
  again. Changes within 100 ms may be sent as one.
- `requests`: starting and ending of requests, with the same words as in a
  `gate` outcome. The `reason` text is left out: it is meant
  for one agent. A client sees requests of all programs, as in
  `status.pending` today.
- The subscription ends with the connection. A client that does not read is
  disconnected, never waited for; it subscribes again and starts from the
  whole status, so nothing has to be replayed.

Today `wait_for_change` and `waitForChange` ask for `status` once a second.

### L. A label for the session

`agent.session_label`, optional text: what the user calls the session, such as
the title of a pane. Shown next to `harness` on the phone, cut like the other
names, not used by policy or grants. It belongs in the event schema as well.

Today the label travels in `launched_by`, as `example-ade (left pane)`. That
reaches the phone; whether an app shows it is up to the app.

### W. Withdraw with the local answer

`withdraw` exists, and only the caller that raised a request can use it: with
the `withdraw_key` it sent in `gate`, or with the event identifier on the same
connection. It does not say what the user answered. Proposed is a form that
withdraws one request on a shared connection and says why:

```text
→ {"id":"6","op":"withdraw","request_id":"2","answered":"allow"}
← {"id":"2","result":"gate","outcome":{"verdict":"ask","decided_by":"withdrawn"}}
← {"id":"6","result":"ok"}
```

- `request_id` is the `id` of a `gate` on the **same connection**. Only the
  connection that asked can withdraw, so this gives no power over other
  programs' requests.
- `answered` is `allow`, `deny` or absent (the agent went away). It is written
  to the log and may be shown on the phone. It does not become a verdict, and
  it creates no grant.
- When the decision was made first, the answer is `not_found` and the `gate`
  answer that was sent stands.

Closing the connection must keep working: it is what happens in a crash.

### A. Ask when the user leaves

A field of `gate`, `if_present`: `"answer"` (today's behaviour, the default)
or `"wait"`. With `"wait"`, a request made while the user is at the
workstation is held, and goes to the phone when the daemon begins to consider
the user away, until `max_wait_ms` ends. It is meant for callers that show
their own prompt at the same time and withdraw when it is answered. With
`away_mode` `off` the answer is still `ask` at once.

Until then, an embedder can watch the status while its prompt is open, and ask
again when the user is away.

### P. Connect pending entries to requests

`session_id` and `launched_by` in the entries of `status.pending`, and a first
answer to a `gate` that says it was sent (`{"id":"2","result":"gate.waiting",
"event_id":"evt_…","expires_at_unix_ms":…}`), only for clients that ask for
it with `"progress":true`. An embedder could then show "waiting for your
phone" next to the right pane, with the time left.

### N. Say what happened to a notice

Answer `notify` with `{"result":"notified","sent":false,"why":"present"}`,
where `why` is one of the `decided_by` words `present`, `no_device`, `offline`,
`quota`.
An embedder could then use its own desktop notification.

### Q. Say in `status` whether a phone would be asked

`asks_phone` (boolean) with the daemon's own view of whether a request made now
would be sent. Clients then need not rebuild that rule from other fields.

### V. A range of versions

`hello` offers `local_protocol_versions`, a list, and the daemon picks the
newest it speaks. The error `unsupported_version` carries the numbers the
daemon speaks as data, not only in its text. Together with a promise to keep
the previous number working for some time, an embedder and Latch could then be
updated separately, which they will be.
