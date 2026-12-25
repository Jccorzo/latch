# 6. The local socket protocol

`latchd` listens on a local socket. Everything on the same machine that talks
to it uses this protocol: the `latch hook` command that agent harnesses call,
the other adapters, the `latch` command line, and applications that embed
Latch.

This protocol never leaves the machine. The relay and the phone apps do not
implement it. It is specified here because adapters and embedding applications
are written against it.

Reference code: `latch_proto::local`, `crates/latch-client`.
Schemas: `schemas/local-request.json`, `schemas/local-response.json`.

## Transport

- A Unix domain socket at `$LATCH_HOME/latchd.sock`. `LATCH_HOME` defaults to
  `~/.latch` (`$HOME/.latch`, or `%USERPROFILE%\.latch`).
- The directory has mode `0700` and the socket mode `0600`.
- The daemon checks the peer's user identifier on every connection and serves
  only its own user.
- On Windows the transport is a named pipe in byte mode, with the same
  framing. `$LATCH_HOME\latchd.sock` is then a text file that holds the pipe's
  name. The daemon makes a new name at every start:
  `\\.\pipe\latchd-` and 1 to 64 random ASCII letters and digits. It creates
  the first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`, and only then
  writes the file, replacing an old one in a single step. It removes the file
  when it stops.
- The pipe is owned by the daemon's user, its access rules grant access to
  that user alone, and it is created with `PIPE_REJECT_REMOTE_CLIENTS`. This
  takes the place of the mode and of the peer check. The home directory is
  open only to the user, `SYSTEM` and the administrators.
- A Windows client reads the name from the file and MUST refuse a name of
  another form. After opening the pipe, and before sending anything, it MUST
  check that the pipe's owner is its own user, and it opens the pipe with
  `SECURITY_IDENTIFICATION` at most, so that the other end cannot act in its
  name. When the file is missing, or names a pipe that does not exist (a
  daemon that crashed leaves its file behind), the daemon is not running. On
  `ERROR_PIPE_BUSY` the client reads the file and tries again until its
  deadline.
- A pipe cannot be closed in one direction. A Windows client keeps it open
  until it has its answers; closing it cancels its requests.

The permissions and the peer check are requirements on the daemon, stated in
the protocol's module documentation. The daemon is not part of the crates this
specification is generated from.

## Framing

- One JSON object per line, UTF-8, ended by `\n` (a single line feed). A JSON
  object therefore MUST NOT contain a raw line feed; inside strings it is
  written `\n` as JSON requires.
- A client sends a **request** and reads **response** lines until one carries
  the same `id`.
- A connection may carry several requests, one after another or overlapping.
  A response to an earlier request may arrive in between; a client skips
  responses whose `id` it is not waiting for.

A request is a flat object: `id`, `op`, and the operation's fields.

<!-- include: examples/local/request-away.json -->
```json
{"id":"7","op":"away","mode":"auto"}
```

A response is a flat object: `id`, `result`, and the result's fields.

<!-- include: examples/local/response-ok.json -->
```json
{"id":"7","result":"ok"}
```

`id` is any text chosen by the client. The reference client counts up from
`1`. An unknown `op` or `result` makes the line unreadable for the reference
types; unknown fields are ignored.

A request line that the daemon cannot read is answered with the error
`bad_request`, with one exception. When the line is a `gate`, as far as the
daemon can tell from its start, and it is too large or cannot be parsed, the
answer is a gate result with the verdict `deny`, decided by `policy`, in every
mode. The agent chooses the size and content of its own tool call, so a call
that cannot be judged must not run.

## `hello`

The first request on a connection.

<!-- include: examples/local/request-hello.json -->
```json
{"id":"1","op":"hello","client":"latch-hook/0.0.1","local_protocol_version":1}
```

<!-- include: examples/local/response-hello.json -->
```json
{"id":"1","result":"hello","daemon_version":"0.0.1","local_protocol_version":1}
```

| Field | Value |
|:--|:--|
| `client` | Name and version of the caller. Informational |
| `local_protocol_version` | The version the caller speaks. Now `1` |
| `daemon_version` | Version of the daemon |

A daemon that does not speak the caller's version answers with the error
`unsupported_version`. Version 1 is not compatible with version 0: a daemon
of one does not serve a client of the other. What changed is listed in
[CHANGELOG.md](CHANGELOG.md#local-protocol-version-1).

**The version stays when something is only added**: an operation, or a field
that may be left out. A new version would do harm here. A program and a daemon
from two releases would refuse each other, and a hook that gets no answer lets
the action run. A daemon answers an operation it does not know with
`bad_request` and ignores a field it does not know. So an operation can be added
under the same version only when its sender can do without the answer, as with
[`run`](#run).

## `gate`

Asks whether an action may run. This is the request a hook makes before a tool
call.

<!-- include: examples/local/request-gate.json -->
```json
{"id":"2","op":"gate","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"action":{"tool":"bash","command":"pnpm prisma migrate deploy","args":{"background":false,"timeout":60},"cwd":"/src/billing-service"},"capabilities":{"can_block":true,"can_steer":true,"can_edit_args":false,"can_cancel":false},"max_wait_ms":55000}
```

| Field | Required | Value |
|:--|:--|:--|
| `agent` | yes | Who is asking; the same object as in an event ([07-events.md](07-events.md#agent)) |
| `action.tool` | yes | Tool name |
| `action.command` | no | The command line, when the tool runs one |
| `action.args` | no | Structured tool arguments, any JSON value. The daemon writes them as text once; that text is what the action digest covers and, when nothing had to be hidden, what the phone is sent ([07-events.md](07-events.md#the-action-digest)) |
| `action.cwd` | no | Working directory |
| `capabilities` | yes | What the adapter can carry out ([07-events.md](07-events.md#capabilities)). An adapter that waits for the verdict before it lets the action run MUST send `can_block: true`; with `false`, the phone can only acknowledge the action ([07-events.md](07-events.md#events-that-cannot-be-blocked)) |
| `diff` | no | A diff summary to show with the request ([07-events.md](07-events.md#diff_summary)). Its `paths` are the files the phone may comment on; the daemon leaves out a path it cannot list and may list fewer |
| `max_wait_ms` | no | The longest the caller can wait. The daemon answers `ask` before this passes, so the harness never hangs |
| `mode` | no | `decide` (the default, and the value when the field is left out) or `observe_only`. See [Observe-only requests](#observe-only-requests) |
| `withdraw_key` | no | A secret the caller chose for this request, with which it can take the request back ([`withdraw`](#withdraw)). 22 to 128 characters from `A-Z a-z 0-9 - _`; any other value is `bad_request` |
| `run` | no | Which turn the action belongs to, and whether the adapter hears of every end. See [`run`](#run) |

The caller does not send a risk level. The daemon works it out and adds it to
the event.

The daemon answers once policy, the user at the keyboard, or the phone has
decided, or when the wait ends:

<!-- include: examples/local/response-gate-allow.json -->
```json
{"id":"2","result":"gate","outcome":{"verdict":"allow","decided_by":"phone","event_id":"evt_00000000000000000000000004"}}
```

<!-- include: examples/local/response-gate-deny.json -->
```json
{"id":"2","result":"gate","outcome":{"verdict":"deny","decided_by":"phone","reason":"Make the column nullable and add a backfill script.","event_id":"evt_00000000000000000000000004"}}
```

<!-- include: examples/local/response-gate-ask.json -->
```json
{"id":"2","result":"gate","outcome":{"verdict":"ask","decided_by":"timeout","event_id":"evt_00000000000000000000000004"}}
```

| Field | Required | Value |
|:--|:--|:--|
| `outcome.verdict` | yes | `allow`: let the action run. `deny`: do not run it; `reason` is shown to the agent. `ask`: Latch has no decision; the harness uses its own prompt |
| `outcome.decided_by` | yes | See below |
| `outcome.reason` | no | Denial reason or steering text, for the agent. When the phone's decision carried line comments, they follow the text in the fixed form of [04-decisions.md](04-decisions.md#what-the-agent-is-told); an adapter passes the whole text on unchanged |
| `outcome.edited_args` | no | Replacement arguments, when the phone edited them: a JSON value. The phone signed these arguments as text ([00-conventions.md](00-conventions.md#json-text)); the daemon verified the signature over that text and parsed it once to give the value here. They are never the JSON value `null` |
| `outcome.event_id` | no | The event raised for this request, if one was |
| `outcome.stop_run` | default `false`; left out when `false` | `true` when the user asked for the whole run to stop, not only this action. Only with `deny`. See [Stopping a run](#stopping-a-run) |

| `decided_by` | Meaning |
|:--|:--|
| `policy` | A local rule decided |
| `phone` | A paired phone decided |
| `local` | The user decided on the workstation (`latch approve`, `latch deny`) |
| `present` | The user is at the keyboard, so nothing was sent |
| `timeout` | Nobody answered in time |
| `offline` | The request could not be sent or was not taken: the relay cannot be reached or did not take it, the device it was sent to was revoked, the daemon is stopping, or the request could not be made safe to send |
| `quota` | The account's push quota is used up |
| `cannot_block` | The adapter sent `can_block: false`, so nobody was asked. The phone was told about the action; `event_id` names the notice |
| `no_device` | No device is paired with this workstation |
| `withdrawn` | The adapter took the request back with [`withdraw`](#withdraw) |

`cannot_block` and `no_device` are new in version 1. Before, the first was
reported as `policy` and the second as `offline`.

In bypass mode (`agent.bypass_mode` is `true`: the harness runs with its own
permission prompts switched off) the harness has no prompt to fall back on.
There the daemon answers `deny`, not `ask`, whenever policy says a person
must decide and nobody could be asked, with the same `decided_by` values.
The one exception is `withdrawn`, which is always `ask`: the adapter itself
says the question is settled.

The rule for callers: **`ask` is always a safe answer.** A caller that cannot
reach the daemon, or gets no answer in time, behaves as if it had received
`ask` and lets the harness decide as it would without Latch.

### Observe-only requests

An adapter that only watches, and can change nothing about what the harness
does, sends `mode: "observe_only"`:

<!-- include: examples/local/request-gate-observe-only.json -->
```json
{"id":"2","op":"gate","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"action":{"tool":"bash","command":"pnpm prisma migrate deploy","args":{"background":false,"timeout":60},"cwd":"/src/billing-service"},"capabilities":{"can_block":false,"can_steer":false,"can_edit_args":false,"can_cancel":false},"mode":"observe_only"}
```

The daemon scores the action, checks it against policy and writes it to its
log, as for any request. It then answers at once:

- it **never** sends the request to a phone, raises no event, and never
  waits, whatever `max_wait_ms` says;
- the verdict is what policy says: `allow`, `deny` with the rule's reason,
  or `ask` when policy wants a person to decide. `decided_by` is `policy`
  in all three cases, and there is no `event_id`;
- the bypass-mode rule does not apply: the answer is a report, not a
  release, so `ask` stays `ask`;
- presence, pairing, the relay and the quota play no part.

<!-- include: examples/local/response-gate-observed.json -->
```json
{"id":"2","result":"gate","outcome":{"verdict":"ask","decided_by":"policy"}}
```

An adapter that can hold the action back MUST NOT use this mode to skip the
phone: the answer `ask` here means "nobody was asked".

### Stopping a run

`outcome.stop_run: true` tells the adapter that the user wants the whole run
to end. It comes only with `deny`.

<!-- include: examples/local/response-gate-stop-run.json -->
```json
{"id":"2","result":"gate","outcome":{"verdict":"deny","decided_by":"phone","reason":"The user stopped this run from their phone.","stop_run":true}}
```

- An adapter that can cancel its harness's run does so, and gives the agent
  `reason` if the harness has a place for it.
- An adapter that cannot cancel treats the answer as a plain `deny`. It
  MUST NOT treat an answer it does not understand as `allow`.

The daemon sets it in two cases:

- **A phone stopped the session** ([04-decisions.md](04-decisions.md#stopping-an-agent-at-any-time)).
  Every `gate` request of the session that waits is answered at once: `deny`,
  `decided_by: "phone"`, with `stop_run: true` and the `event_id` of its
  event. When none waits, the stop is kept for the next one. For half a
  minute after a request got the stop, every further request of the session
  gets it too; after that requests are judged as usual.
- **A phone answered a `loop_detected` notice** of the session with `KILL` or
  `PAUSE` ([`notify`](#notify)). Nobody waits on a notice, so the answer is
  kept for the next request, and is given once. A `STEER` answer is given the
  same way, with the steering text as `reason` and `stop_run` left out.

What is kept is given to the **next `gate` request of that session** (same
`agent.harness` and `agent.session_id`, compared as the phone was shown
them), before policy is looked at: that request is answered `deny`,
`decided_by: "phone"`, without an `event_id`. It is dropped after one hour if
the session sends no request, and when the phone that asked is revoked. It
survives a restart of the daemon. A request that can carry out neither a
`deny` nor a `stop_run` (observe-only, or neither `can_block` nor
`can_cancel`) does not use it up.

## `withdraw`

Takes back an event the daemon raised for the caller, because the harness
got its answer some other way: the user answered the harness's own prompt,
or the action is no longer wanted.

<!-- include: examples/local/request-withdraw-key.json -->
```json
{"id":"15","op":"withdraw","withdraw_key":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}
```

<!-- include: examples/local/request-withdraw.json -->
```json
{"id":"15","op":"withdraw","event_id":"evt_00000000000000000000000004"}
```

| Field | Required | Value |
|:--|:--|:--|
| `withdraw_key` | one of the two | The key of the `gate` request to take back |
| `event_id` | one of the two | The event to take back |

- The event ends. The daemon tells the relay (`event.resolved`), so every
  phone clears it, and a decision that arrives later is not applied.
- A `gate` request that is still waiting for this event is answered `ask`
  with `decided_by: "withdrawn"`, also in bypass mode.

### Who may withdraw

Only the caller that raised an event may take it back. The reason is the
second point above: in a session without permission prompts, `ask` lets the
action run. The identifier of a waiting event is no secret, because `status`
lists it for every program of the user, so naming the event proves nothing.

A caller shows that the event is its own in one of two ways:

- **By the connection.** It sends `withdraw` with the `event_id` on the
  connection that sent the `gate` or `notify` which raised the event.
- **By the key.** It sent a `withdraw_key` with its `gate`, and gives the
  same key in `withdraw`, on any connection. With the key and no `event_id`,
  every waiting event that was raised with that key ends. This is how a
  caller takes back a `gate` that is still waiting: it does not know the
  event's identifier yet, and it needs no second request on a connection
  that is busy.

| Request | Answer |
|:--|:--|
| Neither field, or a `withdraw_key` that does not have the form of a key | error `bad_request` |
| `event_id` of an event that is not waiting (decided, expired, or never there) | error `not_found` |
| `event_id` of a waiting event, from the connection that raised it | `ok` |
| `event_id` of a waiting event and the key it was raised with | `ok` |
| `event_id` of a waiting event, from another connection, with no key or another key | error `not_allowed`. Nothing changes |
| `withdraw_key` alone, and one or more waiting events were raised with it | `ok`. All of them end |
| `withdraw_key` alone, and no waiting event was raised with it | error `not_found` |

<!-- include: examples/local/response-error-not-allowed.json -->
```json
{"id":"15","result":"error","code":"not_allowed","message":"only the caller that raised this event can take it back: send `withdraw` on the connection that sent the `gate`, or give the `withdraw_key` that `gate` carried"}
```

### The key

The caller makes the key, one for each `gate` request:

- It MUST come from a cryptographic random source and hold at least 128
  random bits. 32 random bytes in base64url without padding (43 characters)
  is the form the reference client makes. The daemon can check only the
  form: 22 to 128 characters from `A-Z a-z 0-9 - _`.
- It is a secret between the caller and the daemon. A caller MUST NOT write
  it to a log, a file another program reads, a command line or an
  environment variable.
- The daemon keeps it in memory until the event ends, compares it in
  constant time, and never shows it: not in `status`, not in an answer or an
  error message, not in its log.
- A caller SHOULD NOT use a key for more than one request. If it does, a
  `withdraw` with that key alone ends all of them.

A key adds nothing against a program that can read the caller's memory. See
[the threat model](../threat-model.md).

### Knowing the event

An adapter that did not send a key knows the `event_id` in these ways:

- the answer to a `gate` with `can_block: false` carries it
  (`decided_by: "cannot_block"`): the adapter clears the notice when the
  harness has moved on. To do that later, on another connection, it sends a
  `withdraw_key` with the `gate`;
- `status` lists the events that requests are waiting on, with the
  repository and working directory they come from.

A `gate` that is waiting is also withdrawn when its connection closes, which
needs no identifier and no key. That stays the simplest way for an adapter
that holds the connection open while it waits.

## `notify`

Reports something that needs no decision from the caller. The daemon answers
at once.

<!-- include: examples/local/request-notify-run-complete.json -->
```json
{"id":"3","op":"notify","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"notice":{"kind":"run_complete","summary":{"outcome":"completed","duration_ms":184000}}}
```

<!-- include: examples/local/request-notify-loop-detected.json -->
```json
{"id":"4","op":"notify","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"notice":{"kind":"loop_detected","info":{"kind":"hang","detail":"No output for 10 minutes."}},"capabilities":{"can_block":false,"can_steer":true,"can_edit_args":false,"can_cancel":true}}
```

<!-- include: examples/local/request-notify-attention.json -->
```json
{"id":"5","op":"notify","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"notice":{"kind":"attention","message":"Waiting for input."}}
```

| `notice.kind` | Fields | Meaning |
|:--|:--|:--|
| `run_complete` | `summary` ([07-events.md](07-events.md#run_summary)) | The agent stopped |
| `loop_detected` | `info` ([07-events.md](07-events.md#loop_info)) | The adapter saw a loop, a hang or a budget overrun |
| `attention` | `message` | The harness is waiting for input or has something to say |

| Field | Required | Value |
|:--|:--|:--|
| `agent` | yes | Who reports; as in `gate`. A sub-agent sets `agent_id` and `agent_type` |
| `notice` | yes | One of the three above |
| `capabilities` | no; all `false` when left out | What the adapter can do **later** for this session if the phone answers the notice. Only `can_steer` and `can_cancel` are read, and only for `loop_detected` |
| `run` | no | As in `gate` |

The answer is `ok`.

Each notice becomes an event of its own type on the phone: `RUN_COMPLETE`,
`LOOP_DETECTED` or `ATTENTION` ([07-events.md](07-events.md#event-types)).
`RUN_COMPLETE` and `ATTENTION` accept no decision.

A `LOOP_DETECTED` event can be answered. With no capabilities it accepts
`CONTINUE` only. `can_steer` adds `STEER`; `can_cancel` adds `PAUSE` and
`KILL`. The caller of `notify` has its answer already and is not told what
the phone said. The daemon keeps a `KILL`, `PAUSE` or `STEER` and gives it
to the session's next `gate` request ([Stopping a run](#stopping-a-run)).
An adapter therefore claims a capability here only if it acts on
`stop_run` and `reason` in `gate` answers.

## `run`

Reports what a session does: a turn begins, the agent asks its user something,
a turn ends. From these the daemon knows how the agents are, and tells the
phones that want [the card](05-phone-api.md#the-card) and `latch status`. A
report asks nothing. It decides nothing, it reaches no phone as an event, and
**nothing waits for it**: the daemon answers `ok` at once, and an adapter goes
on whatever the answer is, also when there is none.

<!-- include: examples/local/request-run-turn-started.json -->
```json
{"id":"16","op":"run","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"run":{"turn_id":"turn_example_1","followed":true},"report":{"kind":"turn_started"}}
```

<!-- include: examples/local/request-run-question-shown.json -->
```json
{"id":"16","op":"run","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"run":{"turn_id":"turn_example_1","followed":true},"report":{"kind":"question_shown","answered_by":"step_end"}}
```

<!-- include: examples/local/request-run-turn-ended.json -->
```json
{"id":"16","op":"run","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"run":{"turn_id":"turn_example_1","followed":true},"report":{"kind":"turn_ended","how":"interrupted","still_working":[]}}
```

| Field | Required | Value |
|:--|:--|:--|
| `agent` | yes | As in `gate`. With `agent_id` the report is about that sub-agent |
| `run.turn_id` | no | The harness's own name for the turn. A report about a turn that is over is told by it from one about the next |
| `run.followed` | default `false`; left out when `false` | Whether the adapter hears of **everything** that can end a turn, in the way the harness is set up here |
| `report` | yes | One of the reports below |

| `report.kind` | Fields | Meaning |
|:--|:--|:--|
| `turn_started` | | The user gave a prompt. When a turn already runs, the prompt waits |
| `turn_ended` | `how`: `completed`, `interrupted` or `failed`. `still_working`, optional: the sub-agents that go on in the background, by `agent_id` | The main agent's turn is over |
| `step_ended` | | The calls the agent made in one step are all over |
| `question_shown` | `answered_by`: `next_call`, `step_end` or `none` | The harness asks its user something, on this computer. `answered_by` is what will show that it was answered: the agent's next call or a `step_ended`; only a `step_ended`; or nothing, until what was asked about has run |
| `subagent_started`, `subagent_ended` | `still_working` with the second, as above | The sub-agent in `agent` began, or is over |
| `idle` | | The harness has been waiting for a prompt for a while |
| `session_ended` | | The session is over |

`gate` and `notify` take `run` as well. A call or a notice of a turn is a sign
that it goes on.

**`followed` is a promise.** Silence and an end look the same from outside. So a
daemon says that an agent works, or that it stopped, only for a session whose
every end it would hear of. An adapter MUST leave `followed` out when a hook that
it needs is missing, or when the harness is too old to report every end.

How the reference daemon reads the reports. It keeps one row for each session, in
memory, with what happened and when. What that means is worked out each time
somebody asks:

| The session | Reads as |
|:--|:--|
| Is followed, and a turn or a sub-agent in it works | Works |
| The same, and the harness asked something whose answer will show | Asks |
| The harness asked something whose answer will not show | Works, for a minute. Then it is **not known**: the command may run, or the question may still be open. The next sign puts it right |
| Gave no sign for 15 minutes, or for an hour while it asks | Not known. After 45 minutes more it is left out |
| Ended its turn less than 5 seconds ago | Works. Another hook may send the agent on |
| Ended its turn, with no sub-agent left | Stopped |
| Is followed, and no prompt of it was seen since the daemon started | Not known, until its next prompt |
| Names more than 256 sub-agents and open questions together, or a turn or a sub-agent with a name of more than 256 bytes | The same. The daemon keeps no more than that, and leaves nothing out in silence |
| Is not followed | Nothing. It keeps the daemon from saying that no agent works, for an hour after its last sign |

The daemon adds up all of them, and the requests that wait, to one
[state](05-phone-api.md#what-a-state-says). It says `done` for 15 minutes, and
only when every session was seen to stop. For 15 minutes after its own start, and
until it has heard of an end, it says that it does not know.

## `status`

<!-- include: examples/local/request-status.json -->
```json
{"id":"6","op":"status"}
```

<!-- include: examples/local/response-status.json -->
```json
{"id":"6","result":"status","status":{"daemon_version":"0.0.1","workstation_id":"wks_00000000000000000000000001","relay":"https://relay.example","relay_connected":true,"away_mode":"on","away":true,"away_reason":"manual_on","away_until_unix_ms":1800007200000,"quota":{"used":42,"limit":1000,"resets_at_unix_ms":1800086400000},"devices":[{"device_id":"dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8","label":"Test phone","platform":"ios","paired_at_unix_ms":1799913600000}],"pending":[{"event_id":"evt_00000000000000000000000004","harness":"example-harness","tool":"bash","command":"pnpm prisma migrate deploy","risk_level":"HIGH","expires_at_unix_ms":1800001800000,"repository":"billing-service","cwd":"/src/billing-service"}],"agents":{"said_at_unix_ms":1800000000000,"status":"waiting_for_you","pending_count":1,"first_expires_at_unix_ms":1800001800000,"running_count":2,"work_began_at_unix_ms":1799999400000,"question":"not_here"}}}
```

| Field | Value |
|:--|:--|
| `daemon_version` | Version of the daemon |
| `workstation_id` | This workstation |
| `relay` | The relay's base URL |
| `relay_connected` | Whether the daemon is logged in to the relay |
| `relay_disconnect_reason` | Why not. Absent when connected. See below |
| `relay_disconnected_since_unix_ms` | Since when there has been no connection. It does not change while the daemon keeps trying. Absent when connected |
| `relay_problems` | What is wrong with the relay although there is, or was, a connection. A list of names, absent when it is empty. See below |
| `away_mode` | `on`, `off` or `auto` |
| `away` | Whether the daemon currently considers the user away |
| `away_reason` | Why `away` has its value. See below |
| `away_until_unix_ms` | When a mode of `on` or `off` ends and the mode is `auto` again. Absent in mode `auto` |
| `quota` | The push quota as the relay last reported it: `used`, `limit` (absent when there is none) and `resets_at_unix_ms`. Absent until the relay has reported one |
| `config_problem` | What is wrong with the policy configuration, in words for the user: a file that cannot be read or parsed, or a setting that has no effect. While a file is broken the daemon asks about every action that no deny rule of a readable file denies. Absent when there is nothing to report |
| `devices` | Paired devices: `device_id`, `label`, `platform`, `paired_at_unix_ms`, and `broken_since_unix_ms` for a pairing that is marked as broken (see [Devices](#devices)) |
| `agents` | How the agents on this workstation are: the [state](05-phone-api.md#what-a-state-says) that phones are told for the card, whether or not one wants it. `question` is always `not_here`: what waits is in `pending`. Absent when there is nothing to say |
| `not_followed` | The harnesses that had a session in the last hour whose end the daemon would not hear of ([`run`](#run)). What they do is not in `agents`. Absent when there is none |
| `pending` | Events that a `gate` request is waiting on: `event_id`, `harness`, `tool`, `command` (optional), `risk_level`, `expires_at_unix_ms`, `repository` (optional: the agent's `repo_name`) and `cwd` (optional: the action's working directory). `command` and `cwd` are in the form shown to the phone, with secrets replaced |

| `relay_disconnect_reason` | Meaning |
|:--|:--|
| `not_configured` | No relay is configured |
| `connecting` | The daemon has started and its first attempt is not over |
| `unreachable` | The relay could not be reached: name lookup, connection, TLS or the WebSocket handshake failed or took too long |
| `login_refused` | The relay answered and refused the login, or speaks no protocol version the daemon does |
| `lost` | A connection that worked has ended. The daemon is trying again |

| Name in `relay_problems` | Meaning |
|:--|:--|
| `backlog_unfinished` | For two minutes of connection the relay has not sent everything it announced after the login. A phone's stop may be missing, so the daemon refuses the decisions of phones that let an action run. It takes a denial ([02-relay.md](02-relay.md#what-a-relay-sends-again-after-a-login)). It goes away with the next login after which everything came |
| `clock_differs` | At the last login the relay's clock (`server_time_unix_ms`) and this computer's were more than five minutes apart. One of the two is wrong. Requests, answers and results can count as too old because of it |

| `away_reason` | `away` | Meaning |
|:--|:--|:--|
| `manual_on` | `true` | Mode `on` |
| `manual_off` | `false` | Mode `off`: nothing goes to the phone |
| `idle` | `true` | Mode `auto`: the keyboard and mouse are idle, the screen is locked, or their state is not known |
| `active` | `false` | Mode `auto`: somebody is using the workstation |
| `headless` | `true` | Mode `auto` on a machine set up as having no keyboard |

A status with trouble in it:

<!-- include: examples/local/response-status-trouble.json -->
```json
{"id":"6","result":"status","status":{"daemon_version":"0.0.1","workstation_id":"wks_00000000000000000000000001","relay":"https://relay.example","relay_connected":false,"relay_disconnect_reason":"unreachable","relay_disconnected_since_unix_ms":1799999940000,"relay_problems":["backlog_unfinished"],"away_mode":"auto","away":false,"away_reason":"active","config_problem":"config.toml, line 3, column 1: unknown key `ask_treshold`. Until this is fixed, every action is asked about","devices":[{"device_id":"dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8","label":"Test phone","platform":"ios","paired_at_unix_ms":1799913600000,"broken_since_unix_ms":1799996400000}],"pending":[],"not_followed":["example-harness"]}}
```

## `away`

Sets when events go to the phone.

| `mode` | Meaning |
|:--|:--|
| `on` | Always send to the phone |
| `off` | Never send to the phone |
| `auto` | Decide from keyboard and mouse idle time |

| Field | Required | Value |
|:--|:--|:--|
| `mode` | yes | One of the three |
| `duration_ms` | no | For `on` and `off`: how long the mode lasts, in milliseconds, more than zero. Left out, the daemon's configured time is used |

`on` and `off` always end: after `duration_ms`, or after the daemon's
configured time, the mode is `auto` again. The daemon keeps the time, also
across a restart; nothing has to stay running. `status` gives the end as
`away_until_unix_ms`. Mode `auto` has no end.

<!-- include: examples/local/request-away-for.json -->
```json
{"id":"7","op":"away","mode":"on","duration_ms":7200000}
```

The answer is `ok`. `duration_ms` together with `auto`, and a `duration_ms`
of zero, are refused with `bad_request` and change nothing.

Before version 1 there was no `duration_ms`, and a caller that wanted a mode
for a set time had to stay running and set it back.

## `resolve`

Decides a pending event from the workstation.

<!-- include: examples/local/request-resolve.json -->
```json
{"id":"8","op":"resolve","event_id":"evt_00000000000000000000000004","allow":false,"reason":"Not now."}
```

| Field | Required | Value |
|:--|:--|:--|
| `event_id` | no | The event. Without it, the oldest pending event |
| `allow` | yes | `true` to allow, `false` to deny |
| `reason` | no | Text for the agent |

The answer is `ok`, or the error `not_found` or `expired`.

## Pairing

Three requests drive the pairing of [01-pairing.md](01-pairing.md) from the
command line.

`pair.start` asks the daemon to obtain a slot and make a pairing link:

<!-- include: examples/local/request-pair-start.json -->
```json
{"id":"9","op":"pair.start"}
```

<!-- include: examples/local/response-pair-started.json -->
```json
{"id":"9","result":"pair.started","slot_id":"slot_00000000000000000000000003","app_url":"latch://pair?v=1&r=https%3A%2F%2Frelay.example&s=slot_00000000000000000000000003&w=wks_00000000000000000000000001&n=Test+laptop+%26+caf%C3%A9&k=zo060cy2M-x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk&p=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM&i=iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w&c=Szu4Nr5IJGn78AJoceTi1kC1UKQHo1reSKnZUW-Lwhg","expires_at_unix_ms":1800000300000}
```

`referrer`, when given, becomes the link's `ref` parameter. `app_url` is the
link in its `latch://` form. The caller shows it as a QR code.

`pair.wait` waits for a phone to answer the slot:

<!-- include: examples/local/request-pair-wait.json -->
```json
{"id":"10","op":"pair.wait","slot_id":"slot_00000000000000000000000003"}
```

<!-- include: examples/local/response-pair-code.json -->
```json
{"id":"10","result":"pair.code","slot_id":"slot_00000000000000000000000003","code":"824441","device_label":"Test phone","platform":"ios"}
```

The caller shows `code`, `device_label` and `platform` and asks the user
whether the phone shows the same code. `device_label` and `platform` (`ios`,
`android`, `web`, `test`, or a text this version does not know) come from the
decrypted handshake payload and are the phone's own words: show the label as untrusted text, and do not treat the
platform as proven.

`pair.code` has one more field when the phone said that it replaces a device
that is paired with this workstation
([01-pairing.md](01-pairing.md#pairing-again)): `replaces`, the summary of
that device (`device_id`, `label`, `platform`, `paired_at_unix_ms`). The
caller SHOULD tell the user that confirming will remove it. The field is
absent when the phone named no device, or one this workstation does not have.

`pair.confirm` reports the user's answer:

<!-- include: examples/local/request-pair-confirm.json -->
```json
{"id":"11","op":"pair.confirm","slot_id":"slot_00000000000000000000000003","accept":true}
```

<!-- include: examples/local/response-pair-done.json -->
```json
{"id":"11","result":"pair.done","device":{"device_id":"dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8","label":"Test phone","platform":"ios","paired_at_unix_ms":1799913600000}}
```

With `accept: true` the daemon stores the device, sends `pair.accept` to the
relay and answers `pair.done`. When the new device replaced an earlier one,
the daemon has removed that device as `devices.revoke` does, and `pair.done`
names it in `replaced_device_id`.

With `accept: false` the daemon drops the pairing, tells the relay
(`pair.reject`), stores nothing and answers **`ok`**. The slot is gone: a
later request that names it gets `not_found`.

When the daemon itself refuses a pairing, the answer to `pair.wait` or
`pair.confirm` is the error `pairing_refused`:

<!-- include: examples/local/response-error-pairing-refused.json -->
```json
{"id":"11","result":"error","code":"pairing_refused","message":"a device with this identifier is already paired"}
```

It is given when the phone's answer cannot be read or fails a check
([01-pairing.md](01-pairing.md#what-the-workstation-checks-in-the-payload)),
when the relay and the phone disagree about the device, when a device with
the same identifier is already paired, when too many devices are paired
(also from `pair.start`), and when the relay refuses the pairing. Nothing
was paired; the user starts again with `pair.start`. Other failures keep
their codes: `expired` for a link nobody answered in time, `relay_unavailable`
when the relay cannot be reached or does not confirm, `bad_request` for a
`pair.confirm` before any phone has answered.

The module documentation says `pair.wait` waits for "the pairing started on
this connection". Whether the three requests must share one connection is not
enforced by the types.

## Devices

<!-- include: examples/local/request-devices-list.json -->
```json
{"id":"12","op":"devices.list"}
```

<!-- include: examples/local/response-devices.json -->
```json
{"id":"12","result":"devices","devices":[{"device_id":"dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8","label":"Test phone","platform":"ios","paired_at_unix_ms":1799913600000}]}
```

<!-- include: examples/local/request-devices-revoke.json -->
```json
{"id":"13","op":"devices.revoke","device_id":"dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8"}
```

Each entry of `devices`, here and in `status`:

| Field | Value |
|:--|:--|
| `device_id`, `label`, `platform` | From the device's description at pairing |
| `paired_at_unix_ms` | When the user confirmed the pairing |
| `broken_since_unix_ms` | Absent for a pairing that works. Present when the phone said, in a notice the daemon verified, that it cannot use this pairing's session ([03-envelope.md](03-envelope.md#a-session-that-is-broken)): the time the daemon received that notice |
| `card_needs_pairing` | `true` when the phone wants the card and its pairing is from before there was a key for it ([01-pairing.md](01-pairing.md#key-derivation)). It gets no card until it is paired again. Left out when `false` |

**A pairing that is marked as broken has to be made again.** The mark changes
nothing else: the daemon keeps the device's keys and session, still sends it
events, and still takes a decision from it that verifies. A client shows the
mark and tells the user to pair the phone again (`latch pair`); `latch
devices` and `latch status` do. The mark goes away with the entry: when the
phone pairs again and the user confirms that it replaces this device, or when
the user revokes it.

`devices.revoke` removes the device's keys and session from the workstation
and tells the relay (`device.revoke`). The answer is `ok` or the error
`not_found`.

## `shutdown`

<!-- include: examples/local/request-shutdown.json -->
```json
{"id":"14","op":"shutdown"}
```

Asks the daemon to stop. The answer is `ok`.

## Errors

<!-- include: examples/local/response-error.json -->
```json
{"id":"13","result":"error","code":"not_found","message":"no such device"}
```

| `code` | Meaning |
|:--|:--|
| `bad_request` | The line could not be read or a field is invalid |
| `unsupported_version` | The daemon does not speak the caller's `local_protocol_version` |
| `not_found` | The event, slot or device named does not exist |
| `relay_unavailable` | The request needs the relay and it cannot be reached |
| `expired` | The event or slot named is past its time |
| `pairing_refused` | The daemon or the relay refused a pairing. Nothing was paired ([Pairing](#pairing)) |
| `not_allowed` | The caller may not do this: a `withdraw` of an event that another caller raised ([Who may withdraw](#who-may-withdraw)) |
| `internal` | The daemon failed |

`message` is for people and logs. The code defines the names; which request
gives which error is described above where the code or its comments say so,
and otherwise follows the names.

## Summary

| `op` | Answer (`result`) |
|:--|:--|
| `hello` | `hello` |
| `gate` | `gate` |
| `notify` | `ok` |
| `run` | `ok` |
| `status` | `status` |
| `away` | `ok` |
| `withdraw` | `ok` |
| `resolve` | `ok` |
| `pair.start` | `pair.started` |
| `pair.wait` | `pair.code` |
| `pair.confirm` | `pair.done`, or `ok` when `accept` is `false` |
| `devices.list` | `devices` |
| `devices.revoke` | `ok` |
| `shutdown` | `ok` |

Any request may be answered with `error`. The pairing of requests to answers
is by convention and by the names; the types allow any result for any
operation.
