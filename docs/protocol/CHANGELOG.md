# Changes to the protocol

This file lists the changes that are not backward compatible, by version. A
change that only adds an optional field is listed too, marked "compatible",
so that one list says what a version holds.

The version numbers are defined in
[00-conventions.md](00-conventions.md#version-numbers), and the rule for
when one changes in [README.md](README.md#versioning).

## Local protocol version 1

`LOCAL_PROTOCOL_VERSION` goes from 0 to 1. This is the protocol between
`latchd` and the programs on the same machine ([06-local.md](06-local.md)).
A daemon of one version does not serve a client of the other: `hello` is
answered with `unsupported_version`. The daemon, the command line and the
adapters are built from one source tree and are updated together.

Not compatible:

| Change | Before | Now |
|:--|:--|:--|
| A new request, `withdraw` | An adapter could take back a waiting request only by closing its connection | `{"op":"withdraw","event_id":…}` ends the event on the phones; a `gate` that waits for it is answered `ask` with `decided_by: "withdrawn"` |
| New values of `decided_by` | A request from an adapter that cannot block was answered with `policy`; with no device paired, `offline` | `cannot_block` and `no_device`. Also `withdrawn`. A client that matches on `decided_by` has to know them |
| A new error code, `pairing_refused` | A pairing the daemon or the relay refused was `bad_request` or `relay_unavailable` | `pairing_refused` |
| `pair.code` carries `platform` | `slot_id`, `code`, `device_label` | Also `platform`, required |
| `status` carries `away_reason` | — | Required. Also the optional `away_until_unix_ms`, `quota`, `relay_disconnect_reason`, `relay_disconnected_since_unix_ms` and `config_problem`, and `repository` and `cwd` in each pending event |
| `attention` notices | Sent to the phone as a `RUN_COMPLETE` event with the outcome `needs_attention` | Sent as an `ATTENTION` event |
| `loop_detected` notices | Sent with no capabilities and not kept: a decision for one was refused as unknown | Kept until answered or expired. `CONTINUE` is accepted; `STEER`, `PAUSE` and `KILL` when `notify` says the adapter can carry them out |

Compatible (a field that may be left out, with the old behaviour when it is):

| Change | Meaning |
|:--|:--|
| `away.duration_ms` | How long `on` or `off` lasts. Left out, the daemon's configured time, as before |
| `gate.mode` | `observe_only`: judged by policy and logged, never sent to a phone. Left out, `decide`, as before |
| `notify.capabilities` | What the adapter can do later if the phone answers a loop notice. Left out, nothing |
| `gate` answer: `stop_run` | The user asked for the whole run to stop. Left out, `false` |
| `agent.agent_id`, `agent.agent_type` | Name a sub-agent |
| `diff` in `gate` | The new optional fields of a diff summary ([07-events.md](07-events.md#diff_summary)). An inline patch over 1,024 bytes is no longer sent to the phone; the summary then says `patch_omitted` |

Stated, and not changed: `pair.confirm` with `accept: false` answers `ok`.
