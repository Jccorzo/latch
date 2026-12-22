# 7. Events

An event is what the workstation sends to the phone: a request for a decision,
or a notice. Every adapter produces the same shapes, so the phone does not
depend on which agent harness raised the event.

An event travels as the `event` field of a `WorkstationMessage`, inside an
envelope ([05-phone-api.md](05-phone-api.md#messages-inside-envelopes)). The
relay never sees it.

Reference code: `latch_proto::event`. Schema: `schemas/event.json`.
Vectors: `vectors/action-digest.json`.

<!-- include: examples/events/approval-request.json -->
```json
{
  "schema_version": "1.0",
  "event_id": "evt_00000000000000000000000004",
  "event_type": "APPROVAL_REQUEST",
  "workstation": {
    "id": "wks_00000000000000000000000001",
    "label": "Test laptop & café"
  },
  "agent": {
    "adapter": "A1",
    "harness": "example-harness",
    "version": "1.2.3",
    "session_id": "ses_example",
    "repo_name": "billing-service",
    "worktree": "feat/webhook-retry",
    "bypass_mode": false
  },
  "action": {
    "tool": "bash",
    "command": "pnpm prisma migrate deploy",
    "args": {
      "background": false,
      "timeout": 60
    },
    "cwd": "/src/billing-service",
    "risk_level": "HIGH",
    "risk_reasons": [
      "database_migration"
    ]
  },
  "capabilities": {
    "can_block": true,
    "can_steer": true,
    "can_edit_args": true,
    "can_cancel": true
  },
  "integrity": {
    "action_sha256": "82ea9c978cec5c9ea0ff99a918b6afeba0b6278120ce40a57e9be96e2b96cf50",
    "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
    "issued_at_unix_ms": 1800000000000,
    "expires_at_unix_ms": 1800001800000
  }
}
```

## Fields of an event

| Field | Required | Value |
|:--|:--|:--|
| `schema_version` | yes | Version of the event and decision bodies. Now `"1.0"` |
| `event_id` | yes | The event's identifier |
| `event_type` | yes | One of the types below |
| `workstation` | yes | `id` and `label` of the workstation |
| `agent` | no | Which agent raised it |
| `action` | no | The pending action |
| `diff_summary` | no | A diff, inline or by reference |
| `loop_info` | no | Why the loop detector fired |
| `run_summary` | no | How a run ended |
| `resolves_event_id` | no | For `EVENT_RESOLVED`: the event that was decided elsewhere |
| `capabilities` | default: all `false` | What the adapter can carry out |
| `integrity` | yes | Hashes and times that bind a decision to this event |

The types do not tie the optional objects to the event type: any combination
parses. The "Carries" column below is what each type is expected to hold,
going by the field names and comments; the code does not enforce it.

### Event types

| `event_type` | Sent when | Carries | Decisions it can accept |
|:--|:--|:--|:--|
| `APPROVAL_REQUEST` | A tool call needs a human decision | `action`; optionally `diff_summary` | `APPROVE`, `APPROVE_PATTERN`, `DENY`, `STEER`, `EDIT_ARGS` |
| `DIFF_REVIEW` | A diff is ready for review | `diff_summary` | `APPROVE`, `REQUEST_CHANGES`, `REVERT` |
| `LOOP_DETECTED` | The loop, hang or burn detector fired | `loop_info` | `PAUSE`, `STEER`, `KILL`, `CONTINUE` |
| `RUN_COMPLETE` | The agent stopped | `run_summary` | none: informational |
| `EVENT_RESOLVED` | An earlier event was decided elsewhere | `resolves_event_id` | none: clears the earlier event on other devices |

### Accepted decisions

The decisions an event accepts are the list for its type, narrowed by
`capabilities` in two steps.

**Step 1.** Some kinds need a capability:

| Decision | Kept only if |
|:--|:--|
| `STEER` | `capabilities.can_steer` is `true` |
| `EDIT_ARGS` | `capabilities.can_edit_args` is `true` |
| `KILL`, `PAUSE` | `capabilities.can_cancel` is `true` |
| every other kind | kept |

**Step 2.** An `APPROVAL_REQUEST` whose `capabilities.can_block` is `false`
keeps `APPROVE` and nothing else. See
[Events that cannot be blocked](#events-that-cannot-be-blocked).

The phone shows only the kinds that are left. The workstation refuses any
other with `not_accepted`
([04-decisions.md](04-decisions.md#checks-before-a-decision-is-accepted)).

The result for each event type, produced by `Event::accepted_decisions`:

<!-- include: examples/events/accepted-decisions.txt -->
```text
event type        capabilities          accepted decisions
APPROVAL_REQUEST  none                  APPROVE
APPROVAL_REQUEST  all but can_block     APPROVE
APPROVAL_REQUEST  can_block             APPROVE, APPROVE_PATTERN, DENY
APPROVAL_REQUEST  can_block, can_steer  APPROVE, APPROVE_PATTERN, DENY, STEER
APPROVAL_REQUEST  all                   APPROVE, APPROVE_PATTERN, DENY, STEER, EDIT_ARGS
DIFF_REVIEW       none                  APPROVE, REQUEST_CHANGES, REVERT
LOOP_DETECTED     none                  CONTINUE
LOOP_DETECTED     can_steer             STEER, CONTINUE
LOOP_DETECTED     all                   PAUSE, STEER, KILL, CONTINUE
RUN_COMPLETE      all                   (none)
EVENT_RESOLVED    all                   (none)
```

### Events that cannot be blocked

Some adapters can report a tool call but cannot hold it back: the agent does
not wait for an answer. Such an adapter sends `can_block: false`, which is
also the value when the field is missing.

An `APPROVAL_REQUEST` with `can_block: false` is a **notice**. The action is
not waiting for the phone: it runs, or has run, whatever the phone answers.

- The only decision it accepts is `APPROVE`. Here `APPROVE` means "seen". It
  lets nothing run, because nothing is waiting, and the workstation uses it
  to clear the event on every device.
- `DENY` is not offered and is refused, because a denial that stops nothing
  would tell the user something false. The same holds for `STEER`, which
  stops the pending action before it returns text, for `EDIT_ARGS`, and for
  `APPROVE_PATTERN`, which would attach a standing rule to something the user
  could only acknowledge. The other capabilities do not bring them back:
  `can_steer: true` with `can_block: false` still gives `APPROVE` alone.
- A phone MUST show such an event as something to acknowledge, not as a
  question. It MUST NOT show a deny control. `Event::is_acknowledge_only` is
  the test.
- **Acknowledging needs no biometrics, whatever the risk level.** The
  `APPROVE` of a notice lets nothing run, so the presence rule does not
  apply to it: a notice about a `HIGH` or `CRITICAL` action is acknowledged
  with any `user_presence`. `Event::requires_biometric` is the test a phone
  uses to decide whether to ask for a fingerprint. The other checks on the
  decision are unchanged
  ([04-decisions.md](04-decisions.md#checks-before-a-decision-is-accepted)).

`can_block` matters only for `APPROVAL_REQUEST`. A `DIFF_REVIEW` and a
`LOOP_DETECTED` have no pending action to hold back, so their lists do not
depend on it.

**An adapter that can block MUST say so.** The default is `false`, so an
adapter that leaves `capabilities` out, or sets only the others, produces
notices and the user cannot deny anything.

### `capabilities`

| Field | Default | Meaning |
|:--|:--|:--|
| `can_block` | `false` | The adapter holds the action until a decision arrives and can stop it. Without it an `APPROVAL_REQUEST` can only be acknowledged |
| `can_steer` | `false` | It can return text to the agent |
| `can_edit_args` | `false` | It can run the action with changed arguments |
| `can_cancel` | `false` | It can pause or stop the agent |

How each one narrows the decisions is in
[Accepted decisions](#accepted-decisions).

### `workstation`

| Field | Value |
|:--|:--|
| `id` | The workstation identifier. A decision's `workstation_id` must equal it |
| `label` | A name for people |

### `agent`

| Field | Required | Value |
|:--|:--|:--|
| `adapter` | yes | The adapter that produced the event: `A1` to `A7`, or `embed` |
| `harness` | yes | Name of the agent harness |
| `version` | no | Its version |
| `session_id` | yes | The harness's own session identifier |
| `repo_name` | no | Repository name |
| `worktree` | no | Worktree or branch |
| `launched_by` | no | The application or wrapper that launched the harness, when known |
| `bypass_mode` | default `false` | `true` when the harness runs with its own permission prompts disabled |

### `action`

| Field | Required | In the digest | Value |
|:--|:--|:--|:--|
| `tool` | yes | yes | Tool name |
| `command` | no | yes | The command line, when the tool runs one |
| `args` | no | yes | Structured tool arguments, any JSON. `null` is read as absent |
| `cwd` | no | yes | Working directory |
| `risk_level` | yes | no | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL` |
| `risk_reasons` | default: empty | no | Short names of why the level was chosen |

The risk level of an **event** is its action's `risk_level`, or `LOW` when it
has no action. `HIGH` and `CRITICAL` need biometric user presence to approve,
which means a signature by the phone's presence key
([04-decisions.md](04-decisions.md#user_presence)). An acknowledge-only event
is the exception: see above.

### `diff_summary`

| Field | Required | Value |
|:--|:--|:--|
| `files_changed` | yes | Number of files |
| `insertions` | yes | Lines added |
| `deletions` | yes | Lines removed |
| `inline_hunks` | no | The diff itself, when it is small |
| `external_blob` | no | A reference to an encrypted blob, when it is not |

`inline_hunks`:

| Field | Value |
|:--|:--|
| `encoding` | `plain`: a UTF-8 unified diff. No other value is defined |
| `data` | The diff bytes, base64url |

<!-- include: examples/events/diff-review-inline.json -->
```json
{
  "schema_version": "1.0",
  "event_id": "evt_00000000000000000000000006",
  "event_type": "DIFF_REVIEW",
  "workstation": {
    "id": "wks_00000000000000000000000001",
    "label": "Test laptop & café"
  },
  "agent": {
    "adapter": "A1",
    "harness": "example-harness",
    "version": "1.2.3",
    "session_id": "ses_example",
    "repo_name": "billing-service",
    "worktree": "feat/webhook-retry",
    "bypass_mode": false
  },
  "diff_summary": {
    "files_changed": 1,
    "insertions": 1,
    "deletions": 1,
    "inline_hunks": {
      "encoding": "plain",
      "data": "LS0tIGEvc3JjL3JldHJ5LnJzCisrKyBiL3NyYy9yZXRyeS5ycwpAQCAtMSwzICsxLDMgQEAKIGZuIHJldHJpZXMoKSAtPiB1MzIgewotICAgIDMKKyAgICA1CiB9Cg"
    }
  },
  "capabilities": {
    "can_block": true,
    "can_steer": true,
    "can_edit_args": true,
    "can_cancel": true
  },
  "integrity": {
    "action_sha256": null,
    "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
    "issued_at_unix_ms": 1800000000000,
    "expires_at_unix_ms": 1800001800000
  }
}
```

`external_blob` ([03-envelope.md](03-envelope.md#blobs)):

| Field | Value |
|:--|:--|
| `blob_id` | The blob's identifier on the relay, from `blob.ticket` |
| `key` | The blob's 32-byte key, base64url. It is inside the envelope, so the relay never sees it |
| `ciphertext_sha256` | SHA-256 of the blob as stored, hex |
| `size` | A size in bytes. The code does not say of what; the examples use the stored (encrypted) size, as in `blob.request` |

<!-- include: examples/events/diff-review-blob.json -->
```json
{
  "schema_version": "1.0",
  "event_id": "evt_00000000000000000000000007",
  "event_type": "DIFF_REVIEW",
  "workstation": {
    "id": "wks_00000000000000000000000001",
    "label": "Test laptop & café"
  },
  "agent": {
    "adapter": "A1",
    "harness": "example-harness",
    "version": "1.2.3",
    "session_id": "ses_example",
    "repo_name": "billing-service",
    "worktree": "feat/webhook-retry",
    "bypass_mode": false
  },
  "diff_summary": {
    "files_changed": 12,
    "insertions": 480,
    "deletions": 95,
    "external_blob": {
      "blob_id": "blob_00000000000000000000000005",
      "key": "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws",
      "ciphertext_sha256": "0c287d83667ec4adea22441298063ac39b32e437a2dc509fe4e79d1b86b9dd86",
      "size": 134
    }
  },
  "capabilities": {
    "can_block": true,
    "can_steer": true,
    "can_edit_args": true,
    "can_cancel": true
  },
  "integrity": {
    "action_sha256": null,
    "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
    "issued_at_unix_ms": 1800000000000,
    "expires_at_unix_ms": 1800001800000
  }
}
```

### `loop_info`

| Field | Required | Value |
|:--|:--|:--|
| `kind` | yes | `repeat` (the same tool call repeated without progress), `hang` (no output for longer than the configured limit) or `burn` (token or cost budget exceeded) |
| `detail` | yes | Text for the user |
| `repeat_count` | no | How many times, for `repeat` |

<!-- include: examples/events/loop-detected.json -->
```json
{
  "schema_version": "1.0",
  "event_id": "evt_00000000000000000000000008",
  "event_type": "LOOP_DETECTED",
  "workstation": {
    "id": "wks_00000000000000000000000001",
    "label": "Test laptop & café"
  },
  "agent": {
    "adapter": "A1",
    "harness": "example-harness",
    "version": "1.2.3",
    "session_id": "ses_example",
    "repo_name": "billing-service",
    "worktree": "feat/webhook-retry",
    "bypass_mode": false
  },
  "loop_info": {
    "kind": "repeat",
    "detail": "The same test command failed 6 times in a row.",
    "repeat_count": 6
  },
  "capabilities": {
    "can_block": true,
    "can_steer": true,
    "can_edit_args": true,
    "can_cancel": true
  },
  "integrity": {
    "action_sha256": null,
    "pre_image_tree_sha256": null,
    "issued_at_unix_ms": 1800000000000,
    "expires_at_unix_ms": 1800001800000
  }
}
```

### `run_summary`

| Field | Required | Value |
|:--|:--|:--|
| `outcome` | yes | `completed`, `failed` or `cancelled`. This is free text in the type, not an enumeration |
| `message` | no | Text for the user |
| `duration_ms` | no | How long the run took |

<!-- include: examples/events/run-complete.json -->
```json
{
  "schema_version": "1.0",
  "event_id": "evt_00000000000000000000000010",
  "event_type": "RUN_COMPLETE",
  "workstation": {
    "id": "wks_00000000000000000000000001",
    "label": "Test laptop & café"
  },
  "agent": {
    "adapter": "A1",
    "harness": "example-harness",
    "version": "1.2.3",
    "session_id": "ses_example",
    "repo_name": "billing-service",
    "worktree": "feat/webhook-retry",
    "bypass_mode": false
  },
  "run_summary": {
    "outcome": "completed",
    "message": "All tests pass.",
    "duration_ms": 184000
  },
  "capabilities": {
    "can_block": false,
    "can_steer": false,
    "can_edit_args": false,
    "can_cancel": false
  },
  "integrity": {
    "action_sha256": null,
    "pre_image_tree_sha256": null,
    "issued_at_unix_ms": 1800000000000,
    "expires_at_unix_ms": 1800001800000
  }
}
```

### `EVENT_RESOLVED`

<!-- include: examples/events/event-resolved.json -->
```json
{
  "schema_version": "1.0",
  "event_id": "evt_00000000000000000000000011",
  "event_type": "EVENT_RESOLVED",
  "workstation": {
    "id": "wks_00000000000000000000000001",
    "label": "Test laptop & café"
  },
  "resolves_event_id": "evt_00000000000000000000000004",
  "capabilities": {
    "can_block": false,
    "can_steer": false,
    "can_edit_args": false,
    "can_cancel": false
  },
  "integrity": {
    "action_sha256": null,
    "pre_image_tree_sha256": null,
    "issued_at_unix_ms": 1800000000000,
    "expires_at_unix_ms": 1800001800000
  }
}
```

### `integrity`

| Field | Required | Value |
|:--|:--|:--|
| `action_sha256` | written as `null` when absent | The action digest (below) of the pending action, when the event has one |
| `pre_image_tree_sha256` | written as `null` when absent | A hash of the files the action or diff applies to, as they were when the event was issued |
| `issued_at_unix_ms` | yes | When the workstation issued the event |
| `expires_at_unix_ms` | yes | After this time the workstation refuses any decision |

A decision copies both hashes back unchanged. The workstation compares them
with the event's, and before releasing the action compares the event's with
what is on disk at that moment ([04-decisions.md](04-decisions.md)).

`pre_image_tree_sha256` is computed and checked only by the workstation, so
its exact definition does not affect interoperability. To the phone and the
relay it is 32 opaque bytes. The definition is not in the crates this
specification covers
([open-items.md](open-items.md#n-15-the-pre-image-tree-hash)).

## The action digest

`integrity.action_sha256` is SHA-256 over these bytes:

```text
"latch/v0/action" || 00
|| field(tool)            UTF-8
|| opt_field(command)     UTF-8
|| opt_field(args)        canonical JSON
|| opt_field(cwd)         UTF-8
```

`field` and `opt_field` are defined in
[00-conventions.md](00-conventions.md#length-prefixed-fields), and canonical
JSON in [the same file](00-conventions.md#canonical-json).

- It covers what will be executed: the tool, the command, the arguments and
  the working directory.
- It does **not** cover `risk_level` or `risk_reasons`. They describe the
  action and do not change what runs.
- An absent field and an empty one give different digests.
- The order of keys inside `args` does not matter; everything else does,
  down to a trailing space in `command`.

The digest input of the action in the first example of this file:

<!-- include: examples/events/action-digest-input.txt -->
```text
offset  length  field                          bytes
     0      16  tag                            6c 61 74 63 68 2f 76 30 2f 61 63 74 69 6f 6e 00
    16       4  tool: length                   00 00 00 04
    20       4  tool                           62 61 73 68
    24       4  command: length                00 00 00 1a
    28      26  command                        70 6e 70 6d 20 70 72 69 73 6d 61 20 6d 69 67 72
                                               61 74 65 20 64 65 70 6c 6f 79
    54       4  args (canonical JSON): length  00 00 00 21
    58      33  args (canonical JSON)          7b 22 62 61 63 6b 67 72 6f 75 6e 64 22 3a 66 61
                                               6c 73 65 2c 22 74 69 6d 65 6f 75 74 22 3a 36 30
                                               7d
    91       4  cwd: length                    00 00 00 14
    95      20  cwd                            2f 73 72 63 2f 62 69 6c 6c 69 6e 67 2d 73 65 72
                                               76 69 63 65
   115          (end)
```

Only the workstation computes this digest: when it issues the event, and
again just before it releases the action. The phone copies the value from the
event into its decision and does not recompute it. A phone app that wants to
show the user exactly what the digest covers can recompute it, and the vectors
make that possible.

`vectors/action-digest.json` has actions with their digest inputs split into
fields, groups of actions that MUST have equal digests (key order, risk
fields, `null` against absent), groups that MUST differ, and the canonical
JSON cases.

## Expiry

`expires_at_unix_ms` is set by the workstation. It is also copied in clear
into `event.send`, so the relay can stop delivering an event nobody can answer
any more. The workstation's own clock decides: a decision is accepted when
`now <= expires_at_unix_ms` on the workstation. How long an event lives is
workstation policy and is not fixed here.
