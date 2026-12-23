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
    "args": "{\"background\":false,\"timeout\":60}",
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
  "suggested_grants": [
    {
      "pattern": "pnpm prisma migrate deploy",
      "ttl_seconds": 900,
      "scope": "worktree"
    }
  ],
  "integrity": {
    "action_sha256": "a9c483948992fb6144c824ff22c575e343bb3815754353efb88e5123ea096c96",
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
| `event_type` | yes | One of the types below. An open enumeration: a type the reader does not know is read, shown as an event this version cannot show, and accepts no decision ([00-conventions.md](00-conventions.md#open-enumerations)) |
| `workstation` | yes | `id` and `label` of the workstation |
| `agent` | no | Which agent raised it |
| `action` | no | The pending action |
| `diff_summary` | no | A diff, inline or by reference |
| `loop_info` | no | Why the loop detector fired |
| `run_summary` | no | How a run ended |
| `attention` | no | For `ATTENTION`: what the agent needs from its user |
| `resolves_event_id` | no | For `EVENT_RESOLVED`: the event that was decided elsewhere |
| `capabilities` | default: all `false` | What the adapter can carry out |
| `suggested_grants` | default: empty; left out when empty | For an `APPROVAL_REQUEST`: the pattern grants the workstation is willing to give with `APPROVE_PATTERN`. See [`suggested_grants`](#suggested_grants) |
| `integrity` | yes | Hashes and times that bind a decision to this event |
| `redacted` | default `false`; left out when `false` | `true` when the workstation changed anything in this event before sending it: a secret replaced by a marker, text cut, or a part left out. See [What the phone is shown](#what-the-phone-is-shown) |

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
| `ATTENTION` | The agent needs its user: it waits for an answer, or has something to say | `attention` | none: informational |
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

**Step 3.** `APPROVE_PATTERN` is kept only when the event suggests at least
one grant that counts ([`suggested_grants`](#suggested_grants)). An event
whose action is of risk `CRITICAL` or above, or is shown in a changed form
(`action.redacted`), suggests none, whatever it lists.

The phone shows only the kinds that are left. The workstation refuses any
other with `not_accepted`
([04-decisions.md](04-decisions.md#checks-before-a-decision-is-accepted)).

The result for each event type, produced by `Event::accepted_decisions`:

<!-- include: examples/events/accepted-decisions.txt -->
```text
event type        capabilities             accepted decisions
APPROVAL_REQUEST  none                     APPROVE
APPROVAL_REQUEST  all but can_block        APPROVE
APPROVAL_REQUEST  can_block                APPROVE, APPROVE_PATTERN, DENY
APPROVAL_REQUEST  can_block, can_steer     APPROVE, APPROVE_PATTERN, DENY, STEER
APPROVAL_REQUEST  all                      APPROVE, APPROVE_PATTERN, DENY, STEER, EDIT_ARGS
APPROVAL_REQUEST  all; no suggested grant  APPROVE, DENY, STEER, EDIT_ARGS
APPROVAL_REQUEST  all; risk CRITICAL       APPROVE, DENY, STEER, EDIT_ARGS
DIFF_REVIEW       none                     APPROVE, REQUEST_CHANGES, REVERT
LOOP_DETECTED     none                     CONTINUE
LOOP_DETECTED     can_steer                STEER, CONTINUE
LOOP_DETECTED     all                      PAUSE, STEER, KILL, CONTINUE
RUN_COMPLETE      all                      (none)
EVENT_RESOLVED    all                      (none)
ATTENTION         all                      (none)
(any unknown type)  all                      (none)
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
  `APPROVE` of a notice lets nothing run, so a notice about a `HIGH` or
  `CRITICAL` action is acknowledged with `user_presence` `device_unlocked`,
  like a denial. `latch_proto::event::required_presence` is the test a phone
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

### `suggested_grants`

A pattern grant is a temporary rule: for a limited time, commands that match
a pattern run without the user being asked
([04-decisions.md](04-decisions.md#pattern_grant)). The workstation decides
which grants it is willing to give for an action and lists them here,
narrowest first. Each entry is a complete grant: `pattern`, `ttl_seconds`
and `scope`, as in a decision.

The phone does not build a grant and does not change one. It shows the
entries, and an `APPROVE_PATTERN` decision carries the one the user chose,
unchanged. The workstation refuses any other grant.

Which entries count (`Event::grant_suggestions`):

- none, unless the event is an `APPROVAL_REQUEST` with
  `capabilities.can_block` `true`, has an `action` whose `redacted` is not
  `true`, and its risk level is below `CRITICAL`;
- otherwise, only the first eight entries (`MAX_SUGGESTED_GRANTS`) are
  looked at, and of those the ones within the limits of a grant count: a
  pattern that is not blank, of at most 256 bytes and without control
  characters, and a lifetime from 1 to 28800 seconds. A ninth entry never
  counts, even when an earlier one is outside the limits.

A workstation MUST NOT list more than eight entries.

A reader drops an entry it cannot read, for example one with a scope that
its version does not know, and keeps the others. A later version can then
add a scope without breaking this one; a phone never offers what it could
not read, and the workstation, which wrote the entry, can.

When no entry counts, the event does not accept `APPROVE_PATTERN` and the
phone shows no "allow similar" button.

What a workstation suggests is its own choice, within these rules:

- A lifetime of at most 900 seconds, unless the workstation's owner raised
  that limit in the workstation's own configuration, and never more than
  28800.
- Only a pattern it would accept and apply. The workstation checks the
  pattern against its policy when it builds the event, not when the decision
  arrives.
- Nothing, when the phone is not shown the command as it is
  ([What the phone is shown](#what-the-phone-is-shown)): the user would
  approve a rule made from text that was hidden from them, and a pattern
  made from the command would show what was hidden. An event whose
  `action.redacted` is `true` suggests nothing, whatever it lists.

The reference workstation suggests, for a shell command, the command itself
and, when the command has options, the command without them (`cargo test`
for `cargo test --workspace`). It lists a pattern only when its policy,
holding that grant alone, would let this same action run, so it suggests
nothing for a command of high risk, for a line of several commands or for a
command that its rules deny. The scope is `worktree` when the action runs in
a repository and `session` otherwise. The lifetime is 900 seconds, or the
value of `grant_ttl_seconds` in `daemon.toml`; `0` there turns grants off.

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
| `agent_id` | no | When a sub-agent raised the event: the harness's identifier for that sub-agent. Absent for the session's main agent |
| `agent_type` | no | When a sub-agent raised the event: its kind, as the harness names it (free text, for example `reviewer`) |

`session_id` names the harness session in both cases. A phone groups events
by `session_id` and, inside a session, tells sub-agents apart by `agent_id`.

### `action`

| Field | Required | In the digest | Value |
|:--|:--|:--|:--|
| `tool` | yes | yes | Tool name |
| `command` | no | yes | The command line, when the tool runs one |
| `args` | no | yes | Structured tool arguments: a JSON string that holds JSON text ([00-conventions.md](00-conventions.md#json-text)). `null` in place of the string is read as absent. An action whose `args` is not valid JSON text is not read |
| `cwd` | no | yes | Working directory |
| `risk_level` | yes | no | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. An open enumeration: a level the reader does not know counts as **above `CRITICAL`** ([00-conventions.md](00-conventions.md#open-enumerations)) |
| `risk_reasons` | default: empty | no | Short names of why the level was chosen |
| `redacted` | default `false`; left out when `false` | no | `true` when `tool`, `command`, `args` or `cwd` as sent differ from the action that will run |

The risk level of an **event** is its action's `risk_level`. For display and
sorting, an event with no action counts as `LOW` (`Event::risk_level`). For
the presence rule it counts as `HIGH`: a decision that lets something run on
an event that names no risk needs biometric user presence, like one on a
`HIGH` or `CRITICAL` action
([04-decisions.md](04-decisions.md#user_presence)). An acknowledge-only event
is the exception: see above.

### What the phone is shown

The workstation does not send the action as it is. Before an event leaves, a
secret in a command, an argument, a path or a diff is replaced by a marker
such as `[REDACTED:password]`, long text is cut, and a part that cannot be
made safe is left out. The phone therefore often sees a scrubbed form of the
action, not the action.

- `event.redacted` is `true` when anything in the event was changed in this
  way. `action.redacted` is `true` when the action's own fields were. A phone
  SHOULD say so next to what it shows, for example "secrets hidden".
- **`integrity.action_sha256` covers the real action**, the one that will
  run, never the scrubbed one. When `action.redacted` is `true` the digest of
  the action in the event is a different value. **A phone MUST NOT compute a
  digest from the action it displays and compare it with
  `integrity.action_sha256`,** and MUST NOT refuse or warn because the two
  differ. It copies `integrity.action_sha256` into its decision unchanged.
  The same holds for `pre_image_tree_sha256` and the diff.
- A workstation that sends a redacted action MUST set
  `capabilities.can_edit_args` to `false`: arguments edited on the phone
  would be built from the scrubbed ones.
- What the user approves is therefore "this action, with the hidden parts as
  they are on the workstation". The hidden parts are secrets the user did not
  need to read; the workstation's risk score was computed on the real action.

<!-- include: examples/events/approval-request-redacted.json -->
```json
{
  "schema_version": "1.0",
  "event_id": "evt_00000000000000000000000013",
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
    "command": "psql --host db.internal --password=[REDACTED:password] -c 'select 1'",
    "cwd": "/src/billing-service",
    "risk_level": "MEDIUM",
    "risk_reasons": [],
    "redacted": true
  },
  "capabilities": {
    "can_block": true,
    "can_steer": true,
    "can_edit_args": false,
    "can_cancel": true
  },
  "integrity": {
    "action_sha256": "867a3fb17b2fce2e060590bba5e82200571c26481990e32d10b03c6fb3de87fb",
    "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
    "issued_at_unix_ms": 1800000000000,
    "expires_at_unix_ms": 1800001800000
  },
  "redacted": true
}
```

In this example the command that runs holds a password. `action_sha256` is
the digest of that command; the digest of the `action` object shown above is
another value (`latch-vectors` has a test that says so).

### `diff_summary`

| Field | Required | Value |
|:--|:--|:--|
| `files_changed` | yes | Number of files |
| `insertions` | yes | Lines added |
| `deletions` | yes | Lines removed |
| `paths` | default: empty; left out when empty | The files the diff changes; see [Paths](#paths) |
| `inline_hunks` | no | The diff itself, when it is at most 8192 bytes |
| `external_blob` | no | A reference to an encrypted blob, when it is larger |
| `secrets_hidden` | default `0`; left out when `0` | How many secrets were replaced by markers in the patch and its paths |
| `hidden_by_repository_rules` | default `0`; left out when `0` | How many of those were found by rules that come from the repository itself and not from the workstation's own. Never more than `secrets_hidden` |
| `nested_repositories` | default: empty; left out when empty | Paths, scrubbed, of repositories inside the working tree whose own changes are **not** in this diff |
| `patch_omitted` | default `false`; left out when `false` | `true` when there is a patch and the event carries neither `inline_hunks` nor `external_blob` for it: it is larger than `INLINE_PATCH_MAX_BYTES`, or could not be made safe to send, or the event with it is larger than an envelope. Never because the event does not fit in a push: the phone fetches it then ([05-phone-api.md](05-phone-api.md#size)) |

#### Paths

`paths` lists the files the diff changes, each by the path it has after the
change (before it, for a file that was deleted), relative to the top of the
working tree, with `/` between the parts, as the header lines of the patch
name them without the `a/` and `b/`. The order is the order of the patch.

- A path is listed as the phone is shown it: a secret found in a path is
  replaced by a marker here exactly as it is in the patch.
- At most **100** paths are listed (`latch_proto::event::DIFF_PATHS_MAX`),
  each at most **512 bytes** of UTF-8, not empty and without control
  characters (`is_listable_path`). A path that breaks those rules is left
  out, and a workstation MAY stop the list earlier to keep the event small.
  So the list can be shorter than `files_changed`, which always counts every
  file.
- A receiver that finds more than 100 entries uses the first 100. It does
  not show, and does not let the user comment on, an entry that breaks the
  rules.

The list is there for one purpose: a decision's line comments name files,
and the workstation accepts a comment only on a path that is in this list,
byte for byte ([04-decisions.md](04-decisions.md#line-comments)). The list
is in the event, and not worked out from the patch, because the patch may be
absent (`patch_omitted`), may be in a blob the workstation would have to
keep and parse again, and names files in a form with quoting rules of its
own. A phone that shows the patch matches a file header to an entry of
`paths` to know what to put in a comment; a file it cannot match takes no
comments.

All four additions are about what the user is *not* seeing, and a phone
SHOULD show each of them when set:

- `secrets_hidden`: "n secrets hidden". With `hidden_by_repository_rules`
  above zero, also that a rule from the repository hid part of the diff. Such
  a rule is written by whoever controls the repository, which may be the
  agent under review, so it can hide a line that is not a secret.
- `nested_repositories`: the listed directories changed in ways this diff
  does not show.
- `patch_omitted`: the counts are all there is; the diff has to be read on
  the workstation.

**Limits** (`latch_proto::event`):

| Constant | Value | Applies to |
|:--|:--|:--|
| `INLINE_PATCH_MAX_BYTES` | 8192 | The patch in `inline_hunks`, as UTF-8 (for `plain`, decoded). A larger patch goes into a blob |
| `BLOB_MAX_BYTES` | 5,000,000 | A blob as stored: nonce, ciphertext and tag. The largest patch is therefore 4,999,960 bytes. A larger one is not sent, and the summary says `patch_omitted` |

A workstation MUST NOT send more than `INLINE_PATCH_MAX_BYTES` inline. The
value is a ceiling, and not a promise that a patch of that size travels in a
push: whether an event does is decided by the length of its envelope, after
compression ([05-phone-api.md](05-phone-api.md#size)). It is chosen so that
the event stays a message an envelope can carry whatever the patch holds: a
character can take six bytes in JSON, and 8192 of them leave room for the
rest of the event in 65,536 bytes. A phone SHOULD refuse to download a blob
whose `size` is over `BLOB_MAX_BYTES`.

`inline_hunks` is one object. `encoding` says which other member holds the
patch:

| `encoding` | Other member | Written by |
|:--|:--|:--|
| `text` | `text`: a unified diff, as a JSON string | Every workstation. **A workstation sends a phone no other form** |
| `plain` | `data`: the bytes of a UTF-8 unified diff, base64url | Version 0.1.0-alpha.1, and an adapter that hands its diff to the daemon. A reader still takes it |

A reader refuses an event whose `encoding` is one of these two and whose
other member is missing or not in its form: it is a broken message. `encoding`
is an open enumeration: a phone that does not know the encoding keeps the
object as it is and shows the summary without the patch. When the bytes of a
`plain` patch are not UTF-8, there is no patch to show either.

`text` replaces `plain` because base64 costs a third of the room, and hides
the text from compression.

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
    "paths": [
      "src/retry.rs"
    ],
    "inline_hunks": {
      "encoding": "text",
      "text": "--- a/src/retry.rs\n+++ b/src/retry.rs\n@@ -1,3 +1,3 @@\n fn retries() -> u32 {\n-    3\n+    5\n }\n"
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
| `size` | The size in bytes of the blob **as stored**: nonce, ciphertext and tag, which is the plaintext size plus 40. It is the number given in `blob.request` and the number of bytes the download returns. At most `BLOB_MAX_BYTES` |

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
    "paths": [
      "Cargo.lock",
      "Cargo.toml",
      "docs/café menu.md",
      "migrations/0007_orders.sql",
      "src/db/mod.rs",
      "src/db/orders.rs",
      "src/db/pool.rs",
      "src/http/orders.rs",
      "src/http/router.rs",
      "src/lib.rs",
      "src/retry.rs",
      "tests/orders.rs"
    ],
    "external_blob": {
      "blob_id": "blob_00000000000000000000000005",
      "key": "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws",
      "ciphertext_sha256": "0c287d83667ec4adea22441298063ac39b32e437a2dc509fe4e79d1b86b9dd86",
      "size": 134
    },
    "secrets_hidden": 2,
    "hidden_by_repository_rules": 1,
    "nested_repositories": [
      "vendor/payments-sdk"
    ]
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
  },
  "redacted": true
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

A patch that is too large for a blob is not sent. The summary keeps the
counts and says so:

<!-- include: examples/events/diff-review-omitted.json -->
```json
{
  "schema_version": "1.0",
  "event_id": "evt_00000000000000000000000014",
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
    "files_changed": 310,
    "insertions": 212000,
    "deletions": 4100,
    "patch_omitted": true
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
  },
  "redacted": true
}
```

### `attention`

| Field | Required | Value |
|:--|:--|:--|
| `message` | yes | Text for the user |

An `ATTENTION` event says that the agent needs its user: it has stopped to
ask something, or it has something to say that is not the end of a run. It
accepts no decision. The phone shows it and the user goes to the workstation
(or answers through whatever the harness offers). Before protocol version 1
the daemon sent this as a `RUN_COMPLETE` with the outcome `needs_attention`;
it no longer does, and `RUN_COMPLETE` now always means that the agent
stopped.

<!-- include: examples/events/attention.json -->
```json
{
  "schema_version": "1.0",
  "event_id": "evt_00000000000000000000000012",
  "event_type": "ATTENTION",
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
    "bypass_mode": false,
    "agent_id": "agent_7",
    "agent_type": "reviewer"
  },
  "attention": {
    "message": "Waiting for your answer: which branch should I rebase onto?"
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

Both hashes are over what is on the workstation, not over what the event
shows ([What the phone is shown](#what-the-phone-is-shown)).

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
"latch/v1/action" || 00
|| field(tool)            UTF-8
|| opt_field(command)     UTF-8
|| opt_field(args)        the JSON text as carried, UTF-8
|| opt_field(cwd)         UTF-8
```

`field` and `opt_field` are defined in
[00-conventions.md](00-conventions.md#length-prefixed-fields), and JSON text
in [the same file](00-conventions.md#json-text).

- It covers what will be executed: the tool, the command, the arguments and
  the working directory.
- It does **not** cover `risk_level`, `risk_reasons` or `redacted`. They describe the
  action and do not change what runs.
- An absent field and an empty one give different digests.
- **`args` goes in as the bytes of its text**, not as a value. Everything
  matters, down to the order of keys and a space inside `args`, and a
  trailing space in `command`. The workstation writes the text of the
  arguments once, hashes that text, and keeps it; nobody parses it and
  writes it again on the way to a digest.

The digest input of the action in the first example of this file:

<!-- include: examples/events/action-digest-input.txt -->
```text
offset  length  field                              bytes
     0      16  tag                                6c 61 74 63 68 2f 76 31 2f 61 63 74 69 6f 6e 00
    16       4  tool: length                       00 00 00 04
    20       4  tool                               62 61 73 68
    24       4  command: length                    00 00 00 1a
    28      26  command                            70 6e 70 6d 20 70 72 69 73 6d 61 20 6d 69 67 72
                                                   61 74 65 20 64 65 70 6c 6f 79
    54       4  args (the text, as UTF-8): length  00 00 00 21
    58      33  args (the text, as UTF-8)          7b 22 62 61 63 6b 67 72 6f 75 6e 64 22 3a 66 61
                                                   6c 73 65 2c 22 74 69 6d 65 6f 75 74 22 3a 36 30
                                                   7d
    91       4  cwd: length                        00 00 00 14
    95      20  cwd                                2f 73 72 63 2f 62 69 6c 6c 69 6e 67 2d 73 65 72
                                                   76 69 63 65
   115          (end)
```

Only the workstation computes this digest: when it issues the event, and
again just before it releases the action. The phone copies the value from the
event into its decision and does not recompute it. It could not: the digest
is over the real action, and the event often carries a scrubbed one
([What the phone is shown](#what-the-phone-is-shown)). The `redacted` flag is
not part of the digest either.

`vectors/action-digest.json` has actions with their digest inputs split into
fields, groups of actions that MUST have equal digests (risk fields, `null`
against absent), groups that MUST differ (among them one value of `args`
written in six ways), actions that MUST NOT be read, and the JSON text
cases.

## Expiry

`expires_at_unix_ms` is set by the workstation. It is also copied in clear
into `event.send`, so the relay can stop delivering an event nobody can answer
any more. The workstation's own clock decides: a decision is accepted when
`now <= expires_at_unix_ms` on the workstation. How long an event lives is
workstation policy and is not fixed here.
