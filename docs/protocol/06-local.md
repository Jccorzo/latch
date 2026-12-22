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

## `hello`

The first request on a connection.

<!-- include: examples/local/request-hello.json -->
```json
{"id":"1","op":"hello","client":"latch-hook/0.0.1","local_protocol_version":0}
```

<!-- include: examples/local/response-hello.json -->
```json
{"id":"1","result":"hello","daemon_version":"0.0.1","local_protocol_version":0}
```

| Field | Value |
|:--|:--|
| `client` | Name and version of the caller. Informational |
| `local_protocol_version` | The version the caller speaks. Now `0` |
| `daemon_version` | Version of the daemon |

A daemon that does not speak the caller's version answers with the error
`unsupported_version`.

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
| `action.args` | no | Structured tool arguments, any JSON |
| `action.cwd` | no | Working directory |
| `capabilities` | yes | What the adapter can carry out ([07-events.md](07-events.md#capabilities)). An adapter that waits for the verdict before it lets the action run MUST send `can_block: true`; with `false`, the phone can only acknowledge the action ([07-events.md](07-events.md#events-that-cannot-be-blocked)) |
| `diff` | no | A diff summary to show with the request ([07-events.md](07-events.md#diff_summary)) |
| `max_wait_ms` | no | The longest the caller can wait. The daemon answers `ask` before this passes, so the harness never hangs |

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
| `outcome.reason` | no | Denial reason or steering text, for the agent |
| `outcome.edited_args` | no | Replacement arguments, when the phone edited them |
| `outcome.event_id` | no | The event raised for this request, if one was |

| `decided_by` | Meaning |
|:--|:--|
| `policy` | A local rule decided |
| `phone` | A paired phone decided |
| `local` | The user decided on the workstation (`latch approve`, `latch deny`) |
| `present` | The user is at the keyboard, so nothing was sent |
| `timeout` | Nobody answered in time |
| `offline` | The relay could not be reached, or no device is paired |
| `quota` | The account's push quota is used up |

The rule for callers: **`ask` is always a safe answer.** A caller that cannot
reach the daemon, or gets no answer in time, behaves as if it had received
`ask` and lets the harness decide as it would without Latch.

## `notify`

Reports something that needs no decision.

<!-- include: examples/local/request-notify-run-complete.json -->
```json
{"id":"3","op":"notify","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"notice":{"kind":"run_complete","summary":{"outcome":"completed","duration_ms":184000}}}
```

<!-- include: examples/local/request-notify-loop-detected.json -->
```json
{"id":"4","op":"notify","agent":{"adapter":"A1","harness":"example-harness","version":"1.2.3","session_id":"ses_example","repo_name":"billing-service","worktree":"feat/webhook-retry","bypass_mode":false},"notice":{"kind":"loop_detected","info":{"kind":"hang","detail":"No output for 10 minutes."}}}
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

The answer is `ok`.

## `status`

<!-- include: examples/local/request-status.json -->
```json
{"id":"6","op":"status"}
```

<!-- include: examples/local/response-status.json -->
```json
{"id":"6","result":"status","status":{"daemon_version":"0.0.1","workstation_id":"wks_00000000000000000000000001","relay":"https://relay.example","relay_connected":true,"away_mode":"auto","away":true,"devices":[{"device_id":"dev_00000000000000000000000002","label":"Test phone","platform":"ios","paired_at_unix_ms":1799913600000}],"pending":[{"event_id":"evt_00000000000000000000000004","harness":"example-harness","tool":"bash","command":"pnpm prisma migrate deploy","risk_level":"HIGH","expires_at_unix_ms":1800001800000}]}}
```

| Field | Value |
|:--|:--|
| `daemon_version` | Version of the daemon |
| `workstation_id` | This workstation |
| `relay` | The relay's base URL |
| `relay_connected` | Whether the WebSocket is up |
| `away_mode` | `on`, `off` or `auto` |
| `away` | Whether the daemon currently considers the user away |
| `devices` | Paired devices: `device_id`, `label`, `platform`, `paired_at_unix_ms` |
| `pending` | Events waiting for a decision: `event_id`, `harness`, `tool`, `command` (optional), `risk_level`, `expires_at_unix_ms` |

## `away`

Sets when events go to the phone.

| `mode` | Meaning |
|:--|:--|
| `on` | Always send to the phone |
| `off` | Never send to the phone |
| `auto` | Decide from keyboard and mouse idle time |

The request is the first example of this file. The answer is `ok`.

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
{"id":"9","result":"pair.started","slot_id":"slot_00000000000000000000000003","app_url":"latch://pair?v=0&r=https%3A%2F%2Frelay.example&s=slot_00000000000000000000000003&w=wks_00000000000000000000000001&n=Test+laptop+%26+caf%C3%A9&k=zo060cy2M-x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk&p=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM&i=iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w","expires_at_unix_ms":1800000300000}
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
{"id":"10","result":"pair.code","slot_id":"slot_00000000000000000000000003","code":"386062","device_label":"Test phone"}
```

The caller shows `code` and `device_label` and asks the user whether the phone
shows the same code. `device_label` comes from the decrypted handshake payload
and is text chosen by the phone: show it as untrusted text.

`pair.confirm` reports the user's answer:

<!-- include: examples/local/request-pair-confirm.json -->
```json
{"id":"11","op":"pair.confirm","slot_id":"slot_00000000000000000000000003","accept":true}
```

<!-- include: examples/local/response-pair-done.json -->
```json
{"id":"11","result":"pair.done","device":{"device_id":"dev_00000000000000000000000002","label":"Test phone","platform":"ios","paired_at_unix_ms":1799913600000}}
```

With `accept: true` the daemon stores the device, sends `pair.accept` to the
relay and answers `pair.done`. The types do not say what the answer to
`accept: false` is; `ok` is the natural one.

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
{"id":"12","result":"devices","devices":[{"device_id":"dev_00000000000000000000000002","label":"Test phone","platform":"ios","paired_at_unix_ms":1799913600000}]}
```

<!-- include: examples/local/request-devices-revoke.json -->
```json
{"id":"13","op":"devices.revoke","device_id":"dev_00000000000000000000000002"}
```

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
| `status` | `status` |
| `away` | `ok` |
| `resolve` | `ok` |
| `pair.start` | `pair.started` |
| `pair.wait` | `pair.code` |
| `pair.confirm` | `pair.done` |
| `devices.list` | `devices` |
| `devices.revoke` | `ok` |
| `shutdown` | `ok` |

Any request may be answered with `error`. The pairing of requests to answers
is by convention and by the names; the types allow any result for any
operation.
