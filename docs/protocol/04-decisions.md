# 4. Decisions

A decision is the phone's answer to an event. It is signed on the phone with a
key the relay never has, and the workstation accepts it only after a fixed
list of checks. A command, which answers no event, is signed in the same way:
[Stopping an agent at any time](#stopping-an-agent-at-any-time).

Reference code: `latch_proto::decision`, `latch_crypto::decision`,
`latch_proto::command`, `latch_crypto::command`.
Schemas: `schemas/decision.json`, `schemas/signed-decision.json`,
`schemas/command.json`, `schemas/signed-command.json`.
Vectors: `vectors/decision.json`, `vectors/command.json`.

## The decision body

A signed decision is one flat JSON object: the decision's fields and a
`signature` object.

<!-- include: examples/decisions/steer.json -->
```json
{
  "event_id": "evt_00000000000000000000000004",
  "workstation_id": "wks_00000000000000000000000001",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "decision": "STEER",
  "steer_text": "Make the column nullable and add a backfill script.",
  "action_sha256": "a9c483948992fb6144c824ff22c575e343bb3815754353efb88e5123ea096c96",
  "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
  "decided_at_unix_ms": 1800000031000,
  "nonce": "oKGio6SlpqeoqaqrrK2urw",
  "user_presence": "device_unlocked",
  "signature": {
    "alg": "ES256",
    "sig": "MEUCIDzOthFAqM_lyCeUbWNVo71wtCKrNYq5HowfBc3t08V3AiEAsX4EYpGoKmqy470oev92OyYmyu8R1DbOMwrs70aBMg4"
  }
}
```

| Field | Required | Value |
|:--|:--|:--|
| `event_id` | yes | The event this answers |
| `workstation_id` | yes | The workstation that issued the event |
| `device_id` | yes | The device that decides |
| `decision` | yes | One of the kinds below |
| `steer_text` | for `STEER` and `REQUEST_CHANGES`; refused on every other kind | Text for the agent |
| `pattern_grant` | for `APPROVE_PATTERN`; refused on every other kind | A temporary rule: one of the grants the event suggests, unchanged; see below |
| `edited_args` | for `EDIT_ARGS`; refused on every other kind | Replacement tool arguments: a JSON string that holds JSON text ([00-conventions.md](00-conventions.md#json-text)). Any JSON value except `null` |
| `comments` | no; allowed on `STEER` and `REQUEST_CHANGES`, refused on every other kind | Comments on lines of the event's diff; see [Line comments](#line-comments) |
| `action_sha256` | must equal the event's | Copied from the event's `integrity.action_sha256`: 64 hex characters, or `null` when the event has none |
| `pre_image_tree_sha256` | must equal the event's | Copied from the event's `integrity.pre_image_tree_sha256` in the same way |
| `decided_at_unix_ms` | yes | The phone's clock when the user decided |
| `nonce` | yes | At least 16 random bytes, base64url |
| `user_presence` | yes | How the phone knows its owner decided; see below |
| `signature.alg` | yes | `ES256`. No other value is defined |
| `signature.sig` | yes | The signature, ASN.1 DER, base64url |

### Decision kinds

The decision kinds are a **closed** enumeration, and stay one
([00-conventions.md](00-conventions.md#open-enumerations)): a workstation
MUST refuse a decision whose kind it does not know. It does not read it as
an unknown message, does not apply it, and the event keeps waiting.
`vectors/unknown-values.json` has such a decision.

| `decision` | Meaning | Lets the action run | Needs |
|:--|:--|:--|:--|
| `APPROVE` | Approve | yes | |
| `APPROVE_PATTERN` | Approve, and allow matching actions without asking for a limited time | yes | `pattern_grant` |
| `DENY` | Deny | no | |
| `STEER` | Deny, and return text to the agent | no | `steer_text` |
| `EDIT_ARGS` | Approve with changed tool arguments | yes | `edited_args` |
| `REQUEST_CHANGES` | Ask for changes to a diff | no | `steer_text` |
| `REVERT` | Undo a diff | no | |
| `PAUSE` | Pause the agent | no | |
| `KILL` | Stop the agent | no | |
| `CONTINUE` | Let a flagged run go on | yes | |

Which kinds an event accepts depends on its type and on what its adapter can
do ([07-events.md](07-events.md#accepted-decisions)).

### Fields by kind

Four fields are optional in the JSON: `steer_text`, `pattern_grant`,
`edited_args` and `comments`. For each kind, each of the first three is
either **required** or **refused**; none is merely allowed. `comments` is
the one field that is **allowed**: the two kinds that send words to the
agent may carry it or not, and every other kind refuses it.

| `decision` | `steer_text` | `pattern_grant` | `edited_args` | `comments` |
|:--|:--|:--|:--|:--|
| `APPROVE` | refused | refused | refused | refused |
| `APPROVE_PATTERN` | refused | required | refused | refused |
| `DENY` | refused | refused | refused | refused |
| `STEER` | required, not blank | refused | refused | allowed |
| `EDIT_ARGS` | refused | refused | required | refused |
| `REQUEST_CHANGES` | required, not blank | refused | refused | allowed |
| `REVERT` | refused | refused | refused | refused |
| `PAUSE` | refused | refused | refused | refused |
| `KILL` | refused | refused | refused | refused |
| `CONTINUE` | refused | refused | refused | refused |

The same table, produced from the functions the check uses
(`DecisionKind::takes_steer_text`, `takes_pattern_grant`,
`takes_edited_args` and `takes_comments` in `latch_proto::decision`):

<!-- include: examples/decisions/fields-by-kind.txt -->
```text
decision         steer_text  pattern_grant  edited_args  comments
APPROVE          refused     refused        refused      refused
APPROVE_PATTERN  refused     required       refused      refused
DENY             refused     refused        refused      refused
STEER            required    refused        refused      allowed
EDIT_ARGS        refused     refused        required     refused
REQUEST_CHANGES  required    refused        refused      allowed
REVERT           refused     refused        refused      refused
PAUSE            refused     refused        refused      refused
KILL             refused     refused        refused      refused
CONTINUE         refused     refused        refused      refused

longest pattern grant: 28800 seconds
most comments: 32; longest comment text: 2048 bytes; most comment text in all: 8192 bytes
```

- **Required** means the field is present. For `steer_text` it also means the
  text is not blank: text that is empty or only white space counts as
  missing.
- **Refused** means the field is absent from the JSON, or `null`. A field
  that is present with any other value is refused, an empty string and an
  empty object included. For `comments`, an empty list is the same as
  absent: there is nothing in it to refuse.
- **Allowed** means the field may be present or absent, and the decision
  means the same kind of thing either way.
- **`edited_args` is text, and the text is what is signed.** The field is a
  JSON string that holds the JSON text of the new arguments
  ([00-conventions.md](00-conventions.md#json-text)). The phone writes the
  text once and signs its bytes. The workstation verifies the signature over
  the text exactly as it arrived, and only then parses it, to hand the
  arguments to the agent. A decision whose `edited_args` is not valid JSON
  text (it has the same key twice, for example) is not read as a decision at
  all.
- **The text `null` is not arguments.** `"edited_args": "null"` (with or
  without white space around the `null`) is present and says nothing: a
  program that is handed the parsed value would take it for "nothing was
  edited" and run the action as it was. The check refuses it: as `incomplete`
  on `EDIT_ARGS`, as `unexpected_field` on any other kind. `false`, `0`,
  `""`, `[]` and `{}` are values like any other.
- A `DENY` carries no text. A denial with a message for the agent is a
  `STEER`.

A decision that breaks this table is refused whole; the workstation does not
drop the extra field and carry on. The reason is that the extra field was
signed: an `APPROVE` that carries `edited_args` is a message the phone's
interface should never have produced, and a workstation that "acted only on
the fields that belong to the kind" would be guessing what the user saw.

A phone MUST build decisions that follow the table. In particular it MUST NOT
send `steer_text: ""` or an empty `pattern_grant` object as a placeholder.

### `user_presence`

| Value | Meaning |
|:--|:--|
| `none` | Decided from a notification action, without unlocking. **Never accepted** |
| `device_unlocked` | The device was unlocked |
| `biometric` | Face, fingerprint or device passcode was checked for this decision |

The values are ordered: `none`, then `device_unlocked`, then `biometric`. A
decision is accepted when its value is at least the one its event and kind
need.

**What each decision needs.** One function says it,
`latch_proto::event::required_presence(event, kind)`. The workstation's check
and the phone bindings both call it, so the rule is written once:

| Decision | Needs at least |
|:--|:--|
| The `APPROVE` of an acknowledge-only event ([07-events.md](07-events.md#events-that-cannot-be-blocked)), whatever the risk | `device_unlocked` |
| `REVERT` | `biometric` |
| A kind that lets the action run (`APPROVE`, `APPROVE_PATTERN`, `EDIT_ARGS`, `CONTINUE`) when the risk level is `HIGH` or above | `biometric` |
| Every other decision | `device_unlocked` |

The rows are read from the top; the first that fits applies. For this rule:

- an event with **no risk level** (it has no `action`: a diff review, a loop
  notice) counts as `HIGH`. So approving a diff and letting a looping run go
  on need `biometric`;
- a risk level this version does not know counts as above `CRITICAL`
  ([00-conventions.md](00-conventions.md#open-enumerations)).

No decision is accepted with `none`: a phone cannot answer from a
notification while it is locked. A denial needs `device_unlocked` and never
more, even for a critical action.

**One key, one approval.** A device has one decision key, and it signs every
decision whatever the value of `user_presence`. The value is what the phone
app reports about itself. It is covered by the signature, so the relay cannot
change it and nobody can raise it afterwards, but the workstation cannot
verify it beyond that: nothing in the protocol proves that a fingerprint or a
face was checked. This is a known limit
([open-items.md](open-items.md#r-5-user_presence-is-self-reported)).

### `pattern_grant`

A grant is a temporary rule on the workstation: for a limited time, a
command that matches the pattern runs without the user being asked.

| Field | Value |
|:--|:--|
| `pattern` | A command pattern, in the syntax of the workstation's allow rules. Not blank (empty or only white space), at most 256 bytes of UTF-8, no control characters |
| `ttl_seconds` | How long the rule lasts, in seconds: from `1` to `28800` (eight hours) |
| `scope` | `session`: the agent session that raised the event. `worktree`: the working tree the action ran in. `repository`: every working tree of that repository |

**Grants come from the workstation, never from the phone.** An event lists
the grants its workstation is willing to give, in `suggested_grants`
([07-events.md](07-events.md#suggested_grants)). An `APPROVE_PATTERN`
decision carries exactly one of them, with nothing changed. The rules:

1. A phone MUST NOT build a grant, and MUST NOT change one: not the pattern,
   not the lifetime, not the scope, not to make it wider and not to make it
   narrower. It copies the suggestion the user chose into the decision.
2. A phone that offers "allow similar" shows the user the pattern, the
   lifetime and the scope of each suggestion it offers, as they are.
3. An event that suggests no grant does not accept `APPROVE_PATTERN`
   ([07-events.md](07-events.md#accepted-decisions)), and the phone shows no
   such button.
4. The workstation accepts the grant only when it is, byte for byte, one of
   the event's suggestions. Two grants are the same when their encoded forms
   are the same; the encoded form is the one that is signed
   ([Signing input](#the-signing-input)): the length-prefixed pattern, the
   lifetime as four bytes, one byte for the scope. Nothing is trimmed,
   folded to one letter case or normalised before the comparison. Any other
   grant is refused (`invalid_grant`), and so is one outside the limits in
   the table above, whatever the event lists.

The comparison is with the event as the workstation holds it, the same copy
every other check uses. A suggestion that somebody added to the event on its
way to the phone is therefore not a suggestion.

A workstation suggests a lifetime of at most 900 seconds
(`DEFAULT_GRANT_TTL_SECONDS`), unless its owner has set a higher limit in
the workstation's own configuration. No configuration goes over
`MAX_GRANT_TTL_SECONDS`, 28800 seconds: `check` refuses a longer grant even
when the event lists it. The lifetime starts when the workstation accepts
the decision, by the workstation's clock.

**A grant never covers more risk than the action it was given for.** A
workstation that holds a grant from an event of risk R MUST NOT use it to
let an action of risk above R run, however well the command matches the
pattern, and MUST NOT use any grant for an action of risk `CRITICAL` or
above. It keeps R with the grant for this. A workstation MAY be stricter;
the reference workstation lets no grant cover more than `MEDIUM`. For the
same reason an event of risk `CRITICAL` or above suggests nothing. Nor does
an event that shows its action in a changed form (`action.redacted`): the
user would be giving a rule for a command they were not shown.

Notes on the design:

- *Why the phone cannot propose a pattern.* A pattern typed or built on a
  phone is a rule for commands nobody has seen yet, written on a small
  screen in a syntax the phone does not parse. The workstation knows its own
  pattern syntax and its policy, so it is the one that can say which
  patterns are narrow enough. The phone's part is the user's choice among
  them, and the signature covers that choice.
- *Why equality and not "no wider than".* Deciding whether one pattern is
  narrower than another needs the pattern syntax, which is the
  workstation's and may differ between workstations. Byte equality needs
  nothing, and an implementation cannot get it subtly wrong.
- *Why a shorter lifetime is refused too.* The same reason: one rule, no
  cases. A workstation that wants to offer two lifetimes lists two grants.

The pattern syntax is the workstation's own and is not defined in this
specification: a phone shows a pattern as text and never reads it.

<!-- include: examples/decisions/approve-pattern.json -->
```json
{
  "event_id": "evt_00000000000000000000000004",
  "workstation_id": "wks_00000000000000000000000001",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "decision": "APPROVE_PATTERN",
  "pattern_grant": {
    "pattern": "pnpm prisma migrate deploy",
    "ttl_seconds": 900,
    "scope": "worktree"
  },
  "action_sha256": "a9c483948992fb6144c824ff22c575e343bb3815754353efb88e5123ea096c96",
  "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
  "decided_at_unix_ms": 1800000031000,
  "nonce": "oKGio6SlpqeoqaqrrK2urw",
  "user_presence": "device_unlocked",
  "signature": {
    "alg": "ES256",
    "sig": "MEQCIGNt8LBidU2PLTM0t50_YNuI2KraIaGIOgm94H_wEfB3AiB7JX7mHThjE5_rvWx8lymmRFfwByEOxxO3R8cdaFc9pQ"
  }
}
```

### Line comments

A reviewer who sends a diff back wants to say where. `comments` is a list of
remarks, each tied to one line of one file of the event's diff:

```json
"comments": [
  { "path": "src/retry.rs", "side": "new", "line": 2, "text": "Read the count from the configuration." },
  { "path": "src/retry.rs", "side": "old", "line": 2, "text": "Why did 3 stop being enough?" }
]
```

| Field | Value |
|:--|:--|
| `path` | One of the strings in the event's `diff_summary.paths` ([07-events.md](07-events.md#diff_summary)), byte for byte |
| `side` | `old`: the file before the change. `new`: the file after it. A **closed** enumeration: a decision with any other value is not read as a decision |
| `line` | The line in the file on that side, counted from 1. A whole number from 1 to 4294967295 |
| `text` | The remark, for the agent. Not blank |

All four are required in every comment.

**Which decisions carry comments.** `STEER` and `REQUEST_CHANGES`, and no
other kind. These are the two kinds that hold something back and give the
agent words to act on; a comment is more such words, with a place attached.
The kinds that let something run (`APPROVE`, `APPROVE_PATTERN`, `EDIT_ARGS`,
`CONTINUE`) carry none, because a workstation that passed remarks to an
agent whose action was just approved would be steering it without anyone
having chosen "steer", and the user could not tell from the button they
pressed what the agent would do with the remark. `DENY`, `REVERT`, `PAUSE`
and `KILL` say nothing to the agent at all. Comments on any of those kinds
are refused as `unexpected_field`.

**Comments do not replace `steer_text`.** A `STEER` or `REQUEST_CHANGES`
with comments still needs its text. A phone that lets the user leave only
line comments must still ask for a sentence; it MUST NOT fill one in.
(Whether comments alone should be enough is open: C-5 in
[open-items.md](open-items.md#to-confirm).)

**Only what was shown can be commented on.** `path` MUST equal, byte for
byte, one of the event's `diff_summary.paths`. Paths are not normalised and
not compared without regard to case: `./src/retry.rs` and `src/Retry.rs` are
not `src/retry.rs`. An event without a `diff_summary`, or whose summary
lists no paths, takes no comments. This is what keeps a comment from naming
a file the user was never shown, which the agent would then be told to
change.

**Lines.** `line` counts lines of the whole file on the chosen side, as the
`@@ -old,+new @@` headers of a unified diff do, starting at 1. `side` `old`
is for a line that was removed or is shown as context before the change;
`new` for a line that was added or is context after it. The check does not
ask whether the file has that line, or whether the line is in the patch: the
workstation may not have sent the patch at all (`patch_omitted`), and a
remark on a line outside the hunks is still a remark the agent can use. A
phone SHOULD offer comments only on lines it shows.

**Limits.** The check refuses, as `invalid_comments`, a decision with

- more than **32** comments;
- a comment whose `text` is longer than **2048 bytes** of UTF-8, is blank
  (empty or only white space), or holds a control character other than tab
  (U+0009), line feed (U+000A) and carriage return (U+000D);
- more than **8192 bytes** of `text` in all its comments together;
- a comment whose `line` is 0;
- a comment whose `path` is not one of the first 100 of the event's
  `diff_summary.paths`, or is one that the event should not have listed
  (empty, longer than 512 bytes, or with a control character).

One bad comment refuses the whole decision; the workstation does not drop
the comment and keep the rest, because the rest was signed together with it.
Two comments on the same line are two comments. The order of the list is
the order the agent reads them in, and it is signed.

The limits keep a decision inside one envelope: 32 paths of 512 bytes and
8192 bytes of text are under 25 kB before JSON escaping, and no more than
about twice that after it, against the 65536 bytes an envelope holds
([03-envelope.md](03-envelope.md)). `steer_text` has no limit of its own; a
decision that does not fit an envelope cannot be sealed (`too_large`), and
the phone tells the user.

#### What the agent is told

The workstation gives the agent one text for a `STEER` or a
`REQUEST_CHANGES`. Without comments it is `steer_text`, unchanged. With
comments it is built like this (`latch_proto::decision::agent_text`), and an
adapter passes it on as it is:

```text
<steer_text>
<empty line>
Comments on lines of the diff ("old" is the file before the change, "new" is the file after it):
<empty line>
<path>:<line> (<side>)
    <first line of text>
    <next line of text>
<empty line>
<path>:<line> (<side>)
    <first line of text>
```

- Lines end with a line feed (U+000A); there is none after the last line.
- There is one block for each comment, in the order of the decision, with
  one empty line before each.
- The line that names the place is the path, a colon, the line number in
  decimal, a space, and `old` or `new` in round brackets. It starts in the
  first column.
- Every line of the comment's text follows, each after exactly four spaces.
  The text is split at line feeds; a carriage return just before a line feed
  is dropped. An empty line of the text gives a line of four spaces.

Because every line of a comment's text is indented and a line that names a
place never is, a comment whose text imitates the start of another comment
stays visibly inside its own block. The path is one the workstation itself
put in the event, with no control characters, so it cannot break the line.

`vectors/decision.json` has three such texts under `agent_text`.

## The signing input

The phone signs, and the workstation verifies, exactly these bytes:

```text
"latch/v1/decision" || 00
|| field(event_id)                       UTF-8
|| field(workstation_id)                 UTF-8
|| field(device_id)                      UTF-8
|| field(decision)                       the kind's name in ASCII, for example "APPROVE_PATTERN"
|| opt_field(steer_text)                 UTF-8
|| opt_field(pattern_grant)              encoded as below
|| opt_field(edited_args)                the JSON text as carried, UTF-8
|| opt_field(comments)                   encoded as below; absent when there are none
|| opt_field(action_sha256)              the 32 hash bytes, not their hex text
|| opt_field(pre_image_tree_sha256)      the 32 hash bytes
|| decided_at_unix_ms                    8 bytes, big-endian, no length prefix
|| field(nonce)                          the nonce bytes, not their base64 text
|| field(user_presence)                  the value's name in ASCII, for example "device_unlocked"
```

`field(x)` is a four-byte big-endian length followed by `x`. `opt_field(x)` is
`field(x)` when the value is present and the four bytes `ff ff ff ff` when it
is absent ([00-conventions.md](00-conventions.md#length-prefixed-fields)). A
value that is `null` or missing in the JSON is absent. An empty `steer_text`
is present, with length 0.

A present `pattern_grant` is encoded as one value:

```text
field(pattern)            UTF-8
|| ttl_seconds            4 bytes, big-endian
|| scope                  1 byte: 00 session, 01 repository, 02 worktree
```

This encoded form is also what makes two grants the same grant
([`pattern_grant`](#pattern_grant)).

`comments` is absent (`ff ff ff ff`) when the decision has no comments:
when the field is missing, `null` or an empty list. Otherwise it is one
value, built from the list in its order:

```text
count                     4 bytes, big-endian: how many comments
|| for each comment:
     field(path)          UTF-8
  || side                 1 byte: 00 old, 01 new
  || line                 4 bytes, big-endian
  || field(text)          UTF-8
```

`edited_args` goes in as the bytes of its text: the content of the JSON
string, after the string's own escapes are resolved, as UTF-8. It is not
parsed, sorted or rewritten
([00-conventions.md](00-conventions.md#json-text)). For

```json
"edited_args": "{\"timeout\": 1e3}"
```

the field holds the 16 bytes `{"timeout": 1e3}`.

The `signature` object is not part of the input.

The signing input of the `STEER` example above:

<!-- include: examples/decisions/steer-signing-input.txt -->
```text
offset  length  field                                     bytes
     0      18  tag                                       6c 61 74 63 68 2f 76 31 2f 64 65 63 69 73 69 6f
                                                          6e 00
    18       4  event_id: length                          00 00 00 1e
    22      30  event_id                                  65 76 74 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                                          30 30 30 30 30 30 30 30 30 30 30 30 30 34
    52       4  workstation_id: length                    00 00 00 1e
    56      30  workstation_id                            77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                                          30 30 30 30 30 30 30 30 30 30 30 30 30 31
    86       4  device_id: length                         00 00 00 2c
    90      44  device_id                                 64 65 76 5f 38 31 61 38 30 61 38 37 34 36 32 63
                                                          66 35 61 65 36 33 38 66 39 32 34 63 34 38 64 35
                                                          33 61 65 30 37 65 30 61 34 34 62 38
   134       4  decision: length                          00 00 00 05
   138       5  decision                                  53 54 45 45 52
   143       4  steer_text: length                        00 00 00 33
   147      51  steer_text                                4d 61 6b 65 20 74 68 65 20 63 6f 6c 75 6d 6e 20
                                                          6e 75 6c 6c 61 62 6c 65 20 61 6e 64 20 61 64 64
                                                          20 61 20 62 61 63 6b 66 69 6c 6c 20 73 63 72 69
                                                          70 74 2e
   198       4  pattern_grant: absent                     ff ff ff ff
   202       4  edited_args (the text, as UTF-8): absent  ff ff ff ff
   206       4  comments: absent                          ff ff ff ff
   210       4  action_sha256: length                     00 00 00 20
   214      32  action_sha256                             a9 c4 83 94 89 92 fb 61 44 c8 24 ff 22 c5 75 e3
                                                          43 bb 38 15 75 43 53 ef b8 8e 51 23 ea 09 6c 96
   246       4  pre_image_tree_sha256: length             00 00 00 20
   250      32  pre_image_tree_sha256                     2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c
                                                          2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c
   282       8  decided_at_unix_ms                        00 00 01 a3 18 5c c9 18
   290       4  nonce: length                             00 00 00 10
   294      16  nonce                                     a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af
   310       4  user_presence: length                     00 00 00 0f
   314      15  user_presence                             64 65 76 69 63 65 5f 75 6e 6c 6f 63 6b 65 64
   329          (end)
```

And of the `APPROVE_PATTERN` example, where the grant is one field of 35
bytes:

<!-- include: examples/decisions/approve-pattern-signing-input.txt -->
```text
offset  length  field                                     bytes
     0      18  tag                                       6c 61 74 63 68 2f 76 31 2f 64 65 63 69 73 69 6f
                                                          6e 00
    18       4  event_id: length                          00 00 00 1e
    22      30  event_id                                  65 76 74 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                                          30 30 30 30 30 30 30 30 30 30 30 30 30 34
    52       4  workstation_id: length                    00 00 00 1e
    56      30  workstation_id                            77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                                          30 30 30 30 30 30 30 30 30 30 30 30 30 31
    86       4  device_id: length                         00 00 00 2c
    90      44  device_id                                 64 65 76 5f 38 31 61 38 30 61 38 37 34 36 32 63
                                                          66 35 61 65 36 33 38 66 39 32 34 63 34 38 64 35
                                                          33 61 65 30 37 65 30 61 34 34 62 38
   134       4  decision: length                          00 00 00 0f
   138      15  decision                                  41 50 50 52 4f 56 45 5f 50 41 54 54 45 52 4e
   153       4  steer_text: absent                        ff ff ff ff
   157       4  pattern_grant: length                     00 00 00 23
   161      35  pattern_grant                             00 00 00 1a 70 6e 70 6d 20 70 72 69 73 6d 61 20
                                                          6d 69 67 72 61 74 65 20 64 65 70 6c 6f 79 00 00
                                                          03 84 02
   196       4  edited_args (the text, as UTF-8): absent  ff ff ff ff
   200       4  comments: absent                          ff ff ff ff
   204       4  action_sha256: length                     00 00 00 20
   208      32  action_sha256                             a9 c4 83 94 89 92 fb 61 44 c8 24 ff 22 c5 75 e3
                                                          43 bb 38 15 75 43 53 ef b8 8e 51 23 ea 09 6c 96
   240       4  pre_image_tree_sha256: length             00 00 00 20
   244      32  pre_image_tree_sha256                     2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c
                                                          2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c
   276       8  decided_at_unix_ms                        00 00 01 a3 18 5c c9 18
   284       4  nonce: length                             00 00 00 10
   288      16  nonce                                     a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af
   304       4  user_presence: length                     00 00 00 0f
   308      15  user_presence                             64 65 76 69 63 65 5f 75 6e 6c 6f 63 6b 65 64
   323          (end)
```

The input is never parsed back. It only has to be unambiguous: two different
decisions never give the same bytes.

## The signature

- **Algorithm:** ES256, which is ECDSA over the curve P-256 (secp256r1) with
  SHA-256. The signer hashes the signing input with SHA-256 and signs the
  digest. A platform API that takes the message and hashes it itself is given
  the signing input, not its hash.
- **Encoding:** ASN.1 DER, `SEQUENCE { INTEGER r, INTEGER s }`, as the iOS and
  Android keystores return it. This is 70 to 72 bytes in most cases and can be
  shorter. The fixed 64-byte form `r || s` is **refused**. The DER must be
  strict: a trailing byte or an integer with unnecessary leading zeros is
  refused.
- **Both values of S are accepted.** For any valid signature `(r, s)` the pair
  `(r, n - s)` is valid too. The workstation does not require the lower one,
  because platform keystores do not produce it. So the signature bytes are not
  a unique name for a decision and MUST NOT be used to detect duplicates.
- **Randomness:** a keystore signature differs every time. Verify it; do not
  compare it with a vector. The software signer used for the vectors is
  deterministic (RFC 6979), which is the only reason the vector signatures can
  be compared at all.

## The decision key

The phone's decision key is an ECDSA P-256 key. On a real phone it lives in
the Secure Enclave or the Android keystore and is not exportable. Its public
half reaches the workstation once, encrypted, in the pairing handshake payload
([01-pairing.md](01-pairing.md#the-payload-the-device-description)).

A device has one decision key. It signs every decision.

**Encoding:** the uncompressed SEC1 point, 65 bytes: `04`, then the X
coordinate, then the Y coordinate, each 32 bytes big-endian. In JSON it is
base64url without padding (87 characters). Pairing accepts only this length.

## How a decision travels

The phone wraps the signed decision in a `PhoneMessage`
(`{"type":"decision","decision":{...}}`), seals that in an envelope with its
session for the workstation, and posts it to the relay
([05-phone-api.md](05-phone-api.md)). The relay forwards the envelope in a
`decision` frame ([02-relay.md](02-relay.md)).

Two layers protect it. The envelope shows that the message came from the
paired phone's session and hides it from the relay. The signature shows that
the holder of the phone's decision key approved these exact fields.

## Checks before a decision is accepted

The workstation opens the envelope with the session of the device named in the
relay's frame. That device's identifier and stored decision key are the
`device_id` and `decision_key` used below. `now` is the workstation's clock.

`latch_crypto::decision::check` applies these checks in this order and reports
the first that fails:

| # | Check | Error |
|--:|:--|:--|
| 1 | `decision.event_id` equals the pending event's `event_id`, **and** `decision.workstation_id` equals the event's `workstation.id`, **and** `decision.device_id` equals the device whose session delivered it | `wrong_target` |
| 2 | The signature verifies over the signing input with that device's decision key. A key that is not a valid SEC1 point, or a signature that is not strict DER, fails here | `bad_signature` |
| 3 | `decision.action_sha256` equals the event's `integrity.action_sha256`. Both absent is equal; one absent is not | `action_changed` |
| 4 | `decision.pre_image_tree_sha256` equals the event's `integrity.pre_image_tree_sha256`, in the same way | `files_changed` |
| 5 | `now <= integrity.expires_at_unix_ms`. The event is still valid at exactly its expiry time | `expired` |
| 6 | `decided_at_unix_ms` is not more than five minutes (`MAX_CLOCK_SKEW_MS`) before the event's `integrity.issued_at_unix_ms`. A decision dated earlier, by less than that, is accepted: the clocks of a phone and a computer differ | `decided_before_issued` |
| 7 | The decision's kind is one this event accepts: allowed for the event type and not removed by the adapter's capabilities ([07-events.md](07-events.md#accepted-decisions)) | `not_accepted` |
| 8 | `user_presence` is at least what `required_presence(event, kind)` gives ([above](#user_presence)): `device_unlocked` for every decision, and `biometric` for `REVERT` and for a kind that lets an action of risk `HIGH` or above run, where an event without a risk level counts as `HIGH` | `presence_required` |
| 9 | The nonce is at least 16 bytes, **and** the kind has what it needs: non-blank `steer_text` for `STEER` and `REQUEST_CHANGES` (text that is empty or only white space is blank), a `pattern_grant` for `APPROVE_PATTERN`, `edited_args` whose text is not the value `null` for `EDIT_ARGS` | `incomplete` |
| 10 | The decision carries no field its kind does not use: no `steer_text` unless the kind is `STEER` or `REQUEST_CHANGES`, no `pattern_grant` unless it is `APPROVE_PATTERN`, no `edited_args` unless it is `EDIT_ARGS`, no `comments` (other than an empty list) unless the kind is `STEER` or `REQUEST_CHANGES` ([Fields by kind](#fields-by-kind)) | `unexpected_field` |
| 11 | A `pattern_grant` is, in its encoded form, one of the event's suggestions that count: among the first eight entries of `suggested_grants`, those within the limits, which are a pattern that is not blank, of at most 256 bytes and without control characters, and a `ttl_seconds` from 1 to 28800 ([`pattern_grant`](#pattern_grant), [07-events.md](07-events.md#suggested_grants)) | `invalid_grant` |
| 12 | Every comment names a path the event lists, has a line of 1 or more and a text within the rules, and the comments together are within the limits ([Line comments](#line-comments)) | `invalid_comments` |

Checks 10 to 12 come last, so a decision with an extra field and a bad
signature is reported as `bad_signature`, and one that lacks its own field and
carries another is reported as `incomplete`.

Check 6 looks in one direction only. A decision dated after the event's
expiry, or in the future, is judged by check 5 and the workstation's clock
alone. The check is there because a decision cannot be older than its
question: one that claims to be was made by a device whose clock is wrong by
more than the allowance, and the user can set the clock.

Check 8 is the presence rule. It compares a value the phone app wrote with
what the event needs; check 2 shows only that the value was signed with the
rest of the decision.

**Acknowledging a notice needs no biometrics, whatever the risk.** An
acknowledge-only event ([07-events.md](07-events.md#events-that-cannot-be-blocked))
describes an action that nothing holds back. Its one accepted decision,
`APPROVE`, means "seen" and lets nothing run, so it needs `device_unlocked`
like a denial.

### The check without the signature

`latch_crypto::decision::check_unsigned(event, decision, device_id, now)`
runs checks 1 and 3 to 12, in that order, on a decision that has no signature
yet. `check` is built on it: target, then signature, then `check_unsigned`.

A phone runs `check_unsigned` before it asks its hardware to sign, so that a
decision the workstation would refuse is refused before the user is asked for
a fingerprint. A workstation never accepts a decision on `check_unsigned`
alone.

### Telling the phone what became of its decision

The workstation tells a phone two things with one message, `decision_result`
(`latch_proto::phone::WorkstationMessage::DecisionResult`): that an event is
over and how it ended, and that a decision was not carried out.

| Field | Required | Value |
|:--|:--|:--|
| `event_id` | yes | The event |
| `outcome` | yes | What became of this device's decision, or of the event. Below |
| `reason` | no | For `refused` only: why. One of the twelve error names in the table above, `denied_by_policy` or `backlog_unfinished`. There is no free text |
| `event_over` | yes | Whether the event is over. While it is not, the phone may send another decision |
| `decided_by` | no | Who or what ended the event. Left out while the event is not over, and when the workstation does not know |
| `about` | with every `outcome` but `resolved` | The decision of this device that `outcome` speaks of: `decision`, its kind, and `nonce`, its nonce. Left out for `resolved`, which speaks of none |

| `outcome` | Meaning |
|:--|:--|
| `accepted` | The decision of this device passed every check and was carried out |
| `refused` | The decision of this device was not carried out. `reason` says why |
| `too_late` | The decision of this device came for an event that was not waiting: it had its answer, it had ended, or the workstation no longer knows it. The decision was not looked at further |
| `resolved` | The event is over, and no decision of this device ended it |

| `decided_by` | The event was ended by |
|:--|:--|
| `this_device` | A decision of the device that reads the message, or its stop |
| `other_device` | A decision or a stop of another paired device |
| `workstation` | The user, on the workstation itself |
| `policy` | A rule on the workstation |
| `timeout` | Nobody: its time ran out |
| `withdrawn` | Nobody: the request was taken back or could no longer be answered |

**A phone shows a result only for the answer it names.** The user may answer
an event twice before the workstation has read the first answer, and each
answer gets a result of its own. The phone keeps the `nonce` of every decision
it sends and compares it with `about.nonce`. What it shows as done is
`about.decision`, whatever was tapped last. For a result whose `about.nonce`
it does not know, for example after the app lost its list, it shows nothing
about an answer; it still takes `event_over` from it. The case that matters:

> The workstation is away. The user approves on phone A, thinks again, and
> denies on phone A. Phone B has the event too.
>
> When the workstation is back it reads the decisions in the order in which
> the relay got them. The approval is the first that passes every check, so
> **the action runs**. The denial finds the event over.
>
> Phone A reads two results, in either order: `accepted` about the approval,
> with `decided_by` `this_device`, and `too_late` about the denial. It shows
> "Approved", and that the denial came too late. Phone B reads `resolved`,
> `other_device`.

**A second decision does not take back the first** once the relay has the
first. A **stop** can, for as long as the workstation has not read the first:
after a login a workstation reads everything the relay kept for it before it
lets an action run ([Stopping an agent](#stopping-an-agent-at-any-time)).
That holds for what the relay already had. What is still on the phone, the
phone holds back itself
([below](#when-the-user-takes-an-answer-back)). So when the user denies an
event whose approval was sent and has no result yet, a phone SHOULD say that
the approval may count, and offer to stop the agent. When the first of the two
was refused (no biometric check, for example), it changed nothing, and the
second decides.

`outcome`, `reason` and `decided_by` are open enumerations. A phone that
meets a value it does not know says that the event is over or that the
decision was refused, by `event_over` and `outcome`, and nothing about why.

**A phone goes by `event_over`, not by `outcome`,** when it decides whether
the user can still answer. An accepted decision ends its event today; a later
version may have an event that needs more than one.

**When an event is over, every device it was sent to gets a result**, in
`event.resolved.deliveries` ([02-relay.md](02-relay.md#eventresolved-workstation-to-relay)),
each sealed with its own session. For the device whose decision ended the
event it is `accepted`:

<!-- include: examples/phone/workstation-message-decision-accepted.json -->
```json
{
  "type": "decision_result",
  "event_id": "evt_00000000000000000000000004",
  "outcome": "accepted",
  "event_over": true,
  "decided_by": "this_device",
  "about": {
    "decision": "APPROVE",
    "nonce": "oKGio6SlpqeoqaqrrK2urw"
  }
}
```

and for the others `resolved`:

<!-- include: examples/phone/workstation-message-event-over.json -->
```json
{
  "type": "decision_result",
  "event_id": "evt_00000000000000000000000004",
  "outcome": "resolved",
  "event_over": true,
  "decided_by": "other_device"
}
```

There is one exception to `accepted`. When the phone edited the arguments
(`EDIT_ARGS`) and a rule on the workstation denies the edited action, the
action was denied and the event is over: `refused` with the reason
`denied_by_policy`, `event_over` true and `decided_by` `policy`.

`backlog_unfinished` says that nothing was wrong with the decision, and that
it would have let the action run. The relay announced more than it sent after
the workstation's login, so a stop that is newer than the decision may be
missing, and the workstation did not carry the decision out
([02-relay.md](02-relay.md#what-a-relay-sends-again-after-a-login)). A decision
that lets nothing run is never refused for this. The event still waits. A
phone says that the connection to the workstation is not complete, that the
user can still deny, and that the action can be allowed at the workstation.
It does not send the decision again by itself.

`accepted` says that the workstation took the decision as the answer to the
request. It does not say that the action succeeded, or that the agent has run
it by now. For an answer to a loop notice (`KILL`, `PAUSE`, `STEER`) it says
that the answer is saved and is given to the session's next request within an
hour, as `kept` does for a stop command. A workstation MUST NOT say it before
the answer is saved: a restart would lose it, and the phone would show a stop
that never happened.

**When a decision is refused and its event goes on waiting, the device that
sent it gets a result, alone**, with `event_over` false. The user believes
that the answer counted and the agent still waits, so the workstation asks
the relay for an alert push:

<!-- include: examples/phone/workstation-message-decision-refused.json -->
```json
{
  "type": "decision_result",
  "event_id": "evt_00000000000000000000000004",
  "outcome": "refused",
  "reason": "presence_required",
  "event_over": false,
  "about": {
    "decision": "APPROVE",
    "nonce": "oKGio6SlpqeoqaqrrK2urw"
  }
}
```

It travels in `message.send` ([02-relay.md](02-relay.md#messagesend-workstation-to-relay)),
as does `too_late`, which asks for no alert. The device may get two results
for one event: `too_late` for its decision, and `resolved` for the event.
Both can be true of one phone at a time: `too_late` is about a decision,
`resolved` about the event.

The workstation sends no result when it could not open the envelope or read a
decision in it (it then does not know what to answer), and none for an event
that was never sent to the device: that is not the device's business.

A result is a statement about the past, and a phone may read results late and
out of order. **Once a phone has read that an event is over, no later message
makes it open again.**

A device that is told of an end by the relay alone (an entry of type
`resolved` without an envelope,
[05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq))
clears the event and does not say how it ended.

### When no result comes

A result can stay away for good. The relay can keep it back. And a
workstation can go down in the moment between reading a decision and acting
on it. It saves its session first, so the decision that the relay delivers
again is a repeat: it is acknowledged, and nothing is done with it. The events
that waited were in the memory of the workstation, and nobody is told that
they are over. So a phone needs a rule for silence, and it is the same for a
decision and for a stop (how often it asks until then is in
[05-phone-api.md](05-phone-api.md#when-a-phone-asks-after-an-answer-or-a-stop)):

- **No `decision_result` about a decision by the event's `expires_at_unix_ms`
  plus five minutes** (`MAX_CLOCK_SKEW_MS`): the phone says that it is **not
  known** what became of the answer. It MUST NOT say "approved" or "denied".
- **No `command_result` by the command's `expires_at_unix_ms` plus five
  minutes**: the phone says that it is not known whether the agent was
  stopped, and that the agent may go on.
- A result that comes later still counts, and takes the place of "not known".
- Until then a phone says that the answer was sent and is not confirmed. When
  the relay refused it, the phone says that **the relay did not take it**. It
  never says "it did not arrive" or "nothing ran" on the relay's word, and
  the refusal does not end the wait
  ([03-envelope.md](03-envelope.md#when-the-relay-refuses)).
- **The phone keeps the `nonce` of every decision it ever sent for an event**,
  the refused ones and those it no longer sends included, and a result about
  any of them counts. With it the phone keeps the event's
  `expires_at_unix_ms`: the event may be gone from the relay's list when the
  time is needed. (An entry of type `resolved` in that list has a field of the
  same name with another meaning: when the relay drops the entry.) It keeps
  both until the event is over and each of these decisions has its result, or
  for a day after the event's expiry, which is as long as a relay keeps a
  result.
- An entry of type `resolved` without a result says that the event is over.
  It is the relay's word and says nothing about the decision.

*Why the session is saved first.* The other order would let a repeat be read
again, and answered. But a workstation that went down after it had let the
action run would then say `too_late` about an approval that counted. Silence is
the better of the two: a phone that says "not known" says nothing untrue.

### When the user takes an answer back

A phone sends a decision again until the relay has taken it
([03-envelope.md](03-envelope.md#when-to-commit)). The user may change their
mind meanwhile:

> The phone has no connection. The user approves, and the request fails. The
> user thinks again and presses "stop". The connection is back, and the phone
> sends what is waiting.

If the approval were sent again and got to the workstation first, the action
would run, and the stop would come after it. Nothing holds two requests of a
phone in order on their way. So:

**When the user stops an agent, the phone sends no older decision of that
session again. When the user answers an event again, the phone sends no older
decision of that event again.** In the write that stores the stop or the newer
answer, it drops every older one that it keeps, sealed or not. The numbers of
the sealed ones stay used, and the phone goes on waiting for their results,
because any of them may have arrived.

- A stop waits for nothing. It is sent at once, also while a decision has no
  answer yet.
- A later answer does not take back a stop. The phone sends a stop again until
  the relay has taken it or its time is over.
- An answer that the user gives after the stop is not an older one. It is sent
  as usual.

### An answer given without a connection

A user may answer while the phone has no connection, and the system may end
the app before the connection is back. A phone MAY keep such an answer and
send it later. An approval that goes out after the user changed their mind
lets the action run, so four rules hold:

1. **Only a signed answer is kept.** `user_presence` says what the phone
   checked at the moment the user answered. An answer without its signature
   stays in memory: after a restart the phone asks the user again.
2. **An event has one kept answer at the most.** When the user answers the
   event again, the new answer takes the place of the old one in one write.
3. **A stop deletes the kept answers of its session**, in the write that
   stores the stop ([above](#when-the-user-takes-an-answer-back)).
4. **Sealing moves the answer, in one write.** The phone seals it with the
   session as it is at that moment, not as it was when the user answered. The
   sealed envelope and the new session state go in, and the kept answer goes
   out. When the app ends before that write, nothing was sent, and the answer
   is sealed again. When it ends after it, the same envelope is sent again. If
   both were kept, one answer would be sealed twice, and the phone would read
   `too_late` about an answer that counted.

Besides:

- A kept answer holds what the event says and a signature that counts. The
  phone keeps it as it keeps its session state: encrypted, on this device
  only, and not in a backup.
- Nobody but the phone knows of it. The phone says "not sent yet", never
  "approved", and the user can take the answer back.
- With a connection again, the phone asks for the waiting events first: the
  event may be over.
- The phone deletes the answer when the event is over or its
  `expires_at_unix_ms` has passed, and with the pairing. It looks for such
  answers at every start, and not only when the connection comes back.
- A signed stop may be kept in the same way, for the ten minutes it counts.
  Until it is sent, the phone says that the agent was not told to stop.

### Two checks the caller must make

`check` has no memory and cannot see the disk. The code that calls it MUST
also make sure that:

1. **The event is still waiting.** In this version a workstation takes one
   accepted decision for an event: after it, any further decision for the
   same event is refused, whether it comes from the same device, from
   another device, or is the same message again. (A repeated envelope is
   already refused by its sequence number, but a second device may answer
   independently.) This is what a workstation does today, not a property of
   a decision or of `check`: nothing in a decision or in its signature says
   that it is the only one its event will ever need, and a later version may
   have an event wait for decisions from more than one device. What must
   always hold is narrower: the **same** decision is never applied twice.
2. **The action and the files still match at the moment of release.** Just
   before letting the action run, the workstation recomputes the digest of the
   action that is actually pending and the hash of the files it applies to,
   and compares them with the event's `integrity` values. If either differs,
   the approval is void.

### What the checks do not look at

So that nobody assumes otherwise:

- `decided_at_unix_ms` is compared with the event's issue time (check 6) and
  with nothing else. A decision dated in the future is not refused for it.
- The syntax of a `pattern_grant`'s pattern is not examined here. The
  pattern is one the workstation suggested, so the workstation examined it
  when it built the event. What the grant then covers, and that it never
  covers more risk than the event it came from, is for the code that
  applies it ([`pattern_grant`](#pattern_grant)).
- The contents of `edited_args` are not examined here beyond what makes them
  JSON text and the `null` rule. The code that applies them decides whether
  they fit the tool, and the workstation's policy judges the edited action
  again before it runs.
- Whether a commented line exists in the file, or is part of the patch, is
  not examined ([Line comments](#line-comments)).
- The nonce is checked for length only. Nothing records nonces.
- `signature.alg` has one possible value; a body with any other value does
  not parse.

These are listed for review in
[open-items.md](open-items.md#r-4-what-the-decision-check-leaves-open).

## Stopping an agent at any time

A decision answers a question. A **command** does not wait for one: the user
picks up the phone and stops an agent, whether or not that agent is waiting.
There is one command, `STOP`. It ends the run of one agent session.

A phone sends it as a message of its own,
`{"type":"command","command":{...}}`, sealed with its session, to
`POST /v1/devices/{device_id}/messages`
([05-phone-api.md](05-phone-api.md#post-v1devicesdevice_idmessages)). The relay passes
it on in a `message` frame ([02-relay.md](02-relay.md#message-relay-to-workstation)).

A relay or a workstation of an earlier version does not know commands. The
relay answers the request with 404. How a phone notices an earlier
workstation is in
[open-items.md](open-items.md#c-21-to-confirm-how-a-phone-learns-that-a-stop-is-not-understood).

### The command body

A signed command is one flat JSON object, like a signed decision:

<!-- include: examples/decisions/stop.json -->
```json
{
  "command_id": "cmd_00000000000000000000000022",
  "workstation_id": "wks_00000000000000000000000001",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "command": "STOP",
  "harness": "example-harness",
  "session_id": "ses_example",
  "issued_at_unix_ms": 1800000031000,
  "expires_at_unix_ms": 1800000631000,
  "nonce": "DAwMDAwMDAwMDAwMDAwMDA",
  "user_presence": "device_unlocked",
  "signature": {
    "alg": "ES256",
    "sig": "MEUCIQDWxo5QkPKAgz29q7mpD5zPpLgSOfyQ6jSXQFulRBfKUAIgRvkG_rfZ5zOenTGYuRDu-CiHkuQtfg5ie3XoXppkWlY"
  }
}
```

| Field | Required | Value |
|:--|:--|:--|
| `command_id` | yes | Chosen by the phone, new for every command. The workstation carries out a command with one identifier once |
| `workstation_id` | yes | The workstation the command is for |
| `device_id` | yes | The device that sends it |
| `command` | yes | `STOP`. A closed enumeration, like the decision kind: a workstation refuses a command it does not know (`unsupported`) and never guesses |
| `harness` | yes | `agent.harness` of an event of the session, exactly as the event gave it. 1 to 2048 bytes |
| `session_id` | yes | `agent.session_id` of the same event, exactly as the event gave it. 1 to 2048 bytes |
| `issued_at_unix_ms` | yes | The phone's clock when the user gave the command |
| `expires_at_unix_ms` | yes | When the command stops counting: later than `issued_at_unix_ms`, by at most ten minutes (`MAX_COMMAND_LIFETIME_MS`) |
| `nonce` | yes | At least 16 random bytes, base64url |
| `user_presence` | yes | As in a decision. `device_unlocked` is enough |
| `signature` | yes | As in a decision, over the signing input below |

A phone knows a session by its events and by nothing else, so it can stop
only a session it has had an event of. The workstation compares the names as
it wrote them into events, which it cuts to 256 characters: two sessions
whose names are equal after the cut are stopped together.

A stop needs no biometrics, whatever the agent is doing. It releases nothing,
and a person who wants to stop something has no time.

The life is short on purpose. A stop that arrives the next morning, when the
laptop wakes up, was meant for something the user has forgotten.

### The signing input of a command

```text
"latch/v1/command" || 0x00
|| field(command_id)
|| field(workstation_id)
|| field(device_id)
|| field(command)
|| field(harness)
|| field(session_id)
|| issued_at_unix_ms (8 bytes, big-endian)
|| expires_at_unix_ms (8 bytes, big-endian)
|| field(nonce)
|| field(user_presence)
```

`command` and `user_presence` are their names on the wire (`STOP`,
`device_unlocked`). `field(x)` is a four-byte big-endian length followed by
the bytes of `x` ([00-conventions.md](00-conventions.md)). The label is one
that no decision uses, so a signature on a decision is never one on a
command.

For the command above:

<!-- include: examples/decisions/stop-signing-input.txt -->
```text
offset  length  field                   bytes
     0      17  label                   6c 61 74 63 68 2f 76 31 2f 63 6f 6d 6d 61 6e 64
                                        00
    17       4  command_id: length      00 00 00 1e
    21      30  command_id              63 6d 64 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 32 32
    51       4  workstation_id: length  00 00 00 1e
    55      30  workstation_id          77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 31
    85       4  device_id: length       00 00 00 2c
    89      44  device_id               64 65 76 5f 38 31 61 38 30 61 38 37 34 36 32 63
                                        66 35 61 65 36 33 38 66 39 32 34 63 34 38 64 35
                                        33 61 65 30 37 65 30 61 34 34 62 38
   133       4  command: length         00 00 00 04
   137       4  command                 53 54 4f 50
   141       4  harness: length         00 00 00 0f
   145      15  harness                 65 78 61 6d 70 6c 65 2d 68 61 72 6e 65 73 73
   160       4  session_id: length      00 00 00 0b
   164      11  session_id              73 65 73 5f 65 78 61 6d 70 6c 65
   175       8  issued_at_unix_ms       00 00 01 a3 18 5c c9 18
   183       8  expires_at_unix_ms      00 00 01 a3 18 65 f0 d8
   191       4  nonce: length           00 00 00 10
   195      16  nonce                   0c 0c 0c 0c 0c 0c 0c 0c 0c 0c 0c 0c 0c 0c 0c 0c
   211       4  user_presence: length   00 00 00 0f
   215      15  user_presence           64 65 76 69 63 65 5f 75 6e 6c 6f 63 6b 65 64
   230          (end)
```

The key is the device's decision key and the signature is made as for a
decision ([The signature](#the-signature)): ES256, in ASN.1 DER on the wire. A
key store that gives the 64-byte form, such as a browser's, has its signature
converted before it is sent ([docs/bindings.md](../bindings.md)).

### Checks before a command is accepted

`latch_crypto::command::check` applies these checks in this order and reports
the first that fails. `now` is the workstation's clock.

| # | Check | Reason |
|--:|:--|:--|
| 1 | `workstation_id` is this workstation, **and** `device_id` is the device whose session delivered the command | `wrong_target` |
| 2 | The signature verifies over the signing input with that device's decision key | `bad_signature` |
| 3 | `now` is at most five minutes (`MAX_CLOCK_SKEW_MS`) after `expires_at_unix_ms` | `expired` |
| 4 | `issued_at_unix_ms` is at most five minutes after `now` | `issued_in_future` |
| 5 | `expires_at_unix_ms` is after `issued_at_unix_ms`, by at most ten minutes | `invalid_lifetime` |
| 6 | `user_presence` is at least `device_unlocked` | `presence_required` |
| 7 | The nonce is at least 16 bytes, `command_id` is a valid identifier, and `harness` and `session_id` have 1 to 2048 bytes | `incomplete` |

`latch_crypto::command::check_unsigned` runs checks 1 and 3 to 7 without a
signature. A phone runs it before it asks its hardware to sign.

One more check needs memory, and the code that calls `check` MUST make it:
**a command is carried out once.** A workstation remembers the `command_id`
of a device's command for as long as check 3 could still pass. When the
relay delivers the command again, the workstation does nothing with it but
acknowledge it, and it asks this question before the seven checks: a command
that was carried out in time is not refused for its age when it comes a
second time.

### What a stop does

A stop ends every request of the session that is waiting for an answer:
each is answered `deny`, with the word that the user stopped the run and the
request to the harness to end it (`stop_run`, [06-local.md](06-local.md)).
Their events are over for every device, with `decided_by` `this_device` or
`other_device`. A loop notice of the session is over too; a notice of an
action that nothing holds back stays.

When no request is waiting, the workstation **keeps** the stop for one hour,
and answers the session's next request with it, whatever policy or a phone
says about that request. An agent that asks Latch nothing in that time is not
stopped: Latch acts only where the harness asks it.

For half a minute after a request got the stop, every further request of the
session gets it too. Agents ask for several calls at once, and all of them
belong to the run that was stopped. After that the session may go on: the
user has started it again.

**What a phone allowed for a time ends too.** A grant that was given in the
session before the stop is removed, whatever its scope, and a grant for the
repository that was given in another session no longer counts for this one.
Otherwise the agent would go on half a minute later, and nobody would be
asked. The other sessions keep their grants. What a phone allows in this
session after the stop counts again. Allow rules of the workstation's own
configuration are not touched: no phone gave them. The answer `KILL` to a
loop notice, the only event that takes it, ends the grants of its session in
the same way.

Four rules hold for every implementation:

- A stop MUST reach a request that is being judged. The reference workstation
  looks for one when a request comes in, in the same step in which the
  request starts to wait for a phone, and once more when nothing is left to
  do but to answer: after the last thing that can take time, which is writing
  the decision record. That last look decides, also over an approval that was
  already told to the phones. Nothing that a phone approved before runs after
  the stop was read. What is left is the answer itself, on its way from the
  workstation to the agent's program: it cannot be called back. A stop that
  is read in that moment finds nothing waiting, and the session's next
  request gets it.
- A stop MUST end the session's grants in the same step in which it is read.
- A stop, and the end of those grants, MUST be saved before the stop is
  acknowledged to the relay.
- A stop ends with the pairing of the device that sent it, as a grant does.

The reference workstation also keeps the stop over a restart.

What a stop cannot do: it does not interrupt an action that was already
allowed and runs, it does not reach an agent that does not ask Latch, and a
harness that gives Latch no way to end a run is only told
([open-items.md](open-items.md#c-22-to-confirm-what-a-stop-can-and-cannot-overtake)).

### What the phone is told about its stop

The answer of the relay to the phone's request, 204, says that the relay
holds the command. **It does not say that anything was stopped**, and a phone
MUST NOT show it as that. The workstation says what happened, in a
`command_result` to the device that sent the command. No push comes with it
unless the command was refused, so the phone asks for it
([when](05-phone-api.md#when-a-phone-asks-after-an-answer-or-a-stop)):

| Field | Required | Value |
|:--|:--|:--|
| `command_id` | yes | The command |
| `outcome` | yes | Below. An open enumeration |
| `reason` | no | For `refused` only: a reason of the table above, or `unsupported` for a command the workstation does not know |
| `until_unix_ms` | no | For `kept` only: until when the stop waits, by the workstation's clock |

| `outcome` | What happened | What a phone may say |
|:--|:--|:--|
| `stopped` | A request of the agent got the stop, and its harness was told to end the run | "Stopped" |
| `told` | A request of the agent was refused with the stop. The harness gives Latch no way to end the run, so what the agent does next is up to the agent | "Refused, and told to stop" |
| `kept` | The session asks nothing right now. Its next request before `until_unix_ms` gets the stop | "Will be stopped at its next request" |
| `refused` | The command was not carried out | "Not stopped", with the reason |

A `kept` stop has a second result, `stopped` or `told`, when a request got
it. It has none when the hour passes: the phone goes by `until_unix_ms`, and
after that time it says "The agent asked for nothing in that time. It was not
stopped." A second result that comes later still counts. **The newest result
counts, and `stopped` and `told` are final**: a `kept` that a phone reads
after one of them is old.

<!-- include: examples/phone/workstation-message-command-stopped.json -->
```json
{
  "type": "command_result",
  "command_id": "cmd_00000000000000000000000022",
  "outcome": "stopped"
}
```

<!-- include: examples/phone/workstation-message-command-kept.json -->
```json
{
  "type": "command_result",
  "command_id": "cmd_00000000000000000000000022",
  "outcome": "kept",
  "until_unix_ms": 1800003631000
}
```

<!-- include: examples/phone/workstation-message-command-refused.json -->
```json
{
  "type": "command_result",
  "command_id": "cmd_00000000000000000000000022",
  "outcome": "refused",
  "reason": "expired"
}
```

A result travels in `message.send`. `refused` asks for an alert push: the
user believes that the agent stops. The others ask for none. The workstation
sends the results of the first three kinds until the relay holds them, also
after a restart, and gives the relay twelve hours to hand them over; a
`refused` is sent as the result of a refused decision is.

A workstation answers a command it cannot read, such as one of a kind it does
not know, with `refused` and `unsupported` when it can read the `command_id`.
It answers nothing to an envelope it cannot open.

## Vectors

`vectors/decision.json` has, for the fixed fake key:

- decisions of each shape with their signing input split into fields, a
  signature that verifies, and the time at which the check passes, including
  one at exactly the expiry time and one with the other value of S;
- at least one decision refused by each of the twelve checks, among them a
  field altered after signing, a signature by another key, a signature in
  the 64-byte form, each kind of extra field, and decisions for an event
  whose adapter cannot block;
- pattern grants: each suggestion of an event that lists nine, of which the
  ninth does not count; a grant the phone made up; a suggestion with its
  pattern widened, shortened or changed by one space or one letter, its
  lifetime longer or shorter, its scope wider or narrower; a suggestion of
  another event; suggestions outside the limits; an event without
  suggestions and one of critical risk; and a signed grant replaced by
  another suggestion of the same event;
- the presence rule: a high-risk approval, a `REVERT` and the approval of a
  diff review without `biometric`, a denial and an acknowledgement sent with
  `none`, and `user_presence` raised after signing;
- an acknowledgement of a high-risk notice without biometrics, which is
  accepted;
- edited arguments as text: a decision whose arguments are written with
  white space, keys in no order, `1.2e2`, an integer too large for 64 bits,
  `1.0`, `-0`, and text both as characters outside ASCII and as escapes; the
  same arguments written differently under the same signature, each refused
  as `bad_signature`; the text `null`; and, under `unreadable`, texts that
  MUST NOT be read as a decision: edited arguments with a duplicate key, that
  are not JSON, or that are a JSON object where the string belongs;
- line comments: decisions with two comments, with the largest number of
  them, with the longest text and the largest line, and a `STEER` with one;
  comments refused as `invalid_comments` (a path the event does not list, a
  path that differs in case or by `./`, line 0, blank text, a control
  character, one byte too long, 33 comments, 8193 bytes in all, an event
  without a diff); comments on `APPROVE`, `REVERT` and `DENY`
  (`unexpected_field`); comments without `steer_text` (`incomplete`); a
  comment changed, moved, reordered, removed or added after signing
  (`bad_signature`); under `unreadable`, a `side` that is neither `old` nor
  `new` and a `line` that is not a whole number of 32 bits; and under
  `agent_text`, the text the agent is given.

Each refused entry names the first check that fails.

`vectors/command.json` has the same for commands: commands that are accepted,
with their signing input and the time at which the check passes, among them
one at the edge of each allowance; at least one refused by each of the seven
checks; and texts that MUST NOT be read as a command.
