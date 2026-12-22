# 4. Decisions

A decision is the phone's answer to an event. It is signed on the phone with a
key the relay never has, and the workstation accepts it only after a fixed
list of checks.

Reference code: `latch_proto::decision`, `latch_crypto::decision`.
Schemas: `schemas/decision.json`, `schemas/signed-decision.json`.
Vectors: `vectors/decision.json`.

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
    "sig": "MEQCIEqXgFKuj5bU_IC-Fd16r42xNmwgyahR6aX-pu6Sle0kAiAoKRb2VIaNUZBZmztPMqAwGn832jfgttpU2tD2DntAzg"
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
| `pattern_grant` | for `APPROVE_PATTERN`; refused on every other kind | A temporary rule; see below |
| `edited_args` | for `EDIT_ARGS`; refused on every other kind | Replacement tool arguments: a JSON string that holds JSON text ([00-conventions.md](00-conventions.md#json-text)). Any JSON value except `null` |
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

Three fields are optional in the JSON: `steer_text`, `pattern_grant` and
`edited_args`. For each kind, each of them is either **required** or
**refused**. None is merely allowed.

| `decision` | `steer_text` | `pattern_grant` | `edited_args` |
|:--|:--|:--|:--|
| `APPROVE` | refused | refused | refused |
| `APPROVE_PATTERN` | refused | required | refused |
| `DENY` | refused | refused | refused |
| `STEER` | required, not blank | refused | refused |
| `EDIT_ARGS` | refused | refused | required |
| `REQUEST_CHANGES` | required, not blank | refused | refused |
| `REVERT` | refused | refused | refused |
| `PAUSE` | refused | refused | refused |
| `KILL` | refused | refused | refused |
| `CONTINUE` | refused | refused | refused |

The same table, produced from the functions the check uses
(`DecisionKind::takes_steer_text`, `takes_pattern_grant` and
`takes_edited_args` in `latch_proto::decision`):

<!-- include: examples/decisions/fields-by-kind.txt -->
```text
decision         steer_text  pattern_grant  edited_args
APPROVE          refused     refused        refused
APPROVE_PATTERN  refused     required       refused
DENY             refused     refused        refused
STEER            required    refused        refused
EDIT_ARGS        refused     refused        required
REQUEST_CHANGES  required    refused        refused
REVERT           refused     refused        refused
PAUSE            refused     refused        refused
KILL             refused     refused        refused
CONTINUE         refused     refused        refused

longest pattern grant: 28800 seconds
```

- **Required** means the field is present. For `steer_text` it also means the
  text is not blank: text that is empty or only white space counts as
  missing.
- **Refused** means the field is absent from the JSON, or `null`. A field
  that is present with any other value is refused, an empty string and an
  empty object included.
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

| Field | Value |
|:--|:--|
| `pattern` | A command pattern, in the syntax of the workstation's allow rules. MUST NOT be blank (empty or only white space) |
| `ttl_seconds` | How long the rule lasts, in seconds: from `1` to `28800` (eight hours) |
| `scope` | `session` or `repository` |

The longest lifetime is `latch_proto::decision::MAX_GRANT_TTL_SECONDS`,
28800 seconds. A decision whose grant asks for more, or for 0 seconds, or has
a blank pattern, is refused (`invalid_grant`). The workstation does not
shorten a grant that is too long: the phone showed the user a lifetime, the
user's signature covers it, and a workstation that quietly applied another
one would make the phone's screen untrue. A phone MUST NOT offer a lifetime
over eight hours.

The lifetime starts when the workstation accepts the decision, by the
workstation's clock.

The pattern syntax, and what `repository` covers, are not defined in this
specification ([open-items.md](open-items.md#n-14-pattern-grants)).

<!-- include: examples/decisions/approve-pattern.json -->
```json
{
  "event_id": "evt_00000000000000000000000004",
  "workstation_id": "wks_00000000000000000000000001",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "decision": "APPROVE_PATTERN",
  "pattern_grant": {
    "pattern": "pnpm prisma migrate *",
    "ttl_seconds": 900,
    "scope": "session"
  },
  "action_sha256": "a9c483948992fb6144c824ff22c575e343bb3815754353efb88e5123ea096c96",
  "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
  "decided_at_unix_ms": 1800000031000,
  "nonce": "oKGio6SlpqeoqaqrrK2urw",
  "user_presence": "device_unlocked",
  "signature": {
    "alg": "ES256",
    "sig": "MEQCIERa5D1LKEqBf0ajzvJNa3ULhIYJXMDJuRtWtEnJea62AiAr_GnJRiSrYIGnEUELZ95Tr_V1_cKycbKMDbKnMh8kYQ"
  }
}
```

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
|| scope                  1 byte: 00 session, 01 repository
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
   206       4  action_sha256: length                     00 00 00 20
   210      32  action_sha256                             a9 c4 83 94 89 92 fb 61 44 c8 24 ff 22 c5 75 e3
                                                          43 bb 38 15 75 43 53 ef b8 8e 51 23 ea 09 6c 96
   242       4  pre_image_tree_sha256: length             00 00 00 20
   246      32  pre_image_tree_sha256                     2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c
                                                          2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c
   278       8  decided_at_unix_ms                        00 00 01 a3 18 5c c9 18
   286       4  nonce: length                             00 00 00 10
   290      16  nonce                                     a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af
   306       4  user_presence: length                     00 00 00 0f
   310      15  user_presence                             64 65 76 69 63 65 5f 75 6e 6c 6f 63 6b 65 64
   325          (end)
```

And of the `APPROVE_PATTERN` example, where the grant is one field of 30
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
   157       4  pattern_grant: length                     00 00 00 1e
   161      30  pattern_grant                             00 00 00 15 70 6e 70 6d 20 70 72 69 73 6d 61 20
                                                          6d 69 67 72 61 74 65 20 2a 00 00 03 84 00
   191       4  edited_args (the text, as UTF-8): absent  ff ff ff ff
   195       4  action_sha256: length                     00 00 00 20
   199      32  action_sha256                             a9 c4 83 94 89 92 fb 61 44 c8 24 ff 22 c5 75 e3
                                                          43 bb 38 15 75 43 53 ef b8 8e 51 23 ea 09 6c 96
   231       4  pre_image_tree_sha256: length             00 00 00 20
   235      32  pre_image_tree_sha256                     2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c
                                                          2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c 2c
   267       8  decided_at_unix_ms                        00 00 01 a3 18 5c c9 18
   275       4  nonce: length                             00 00 00 10
   279      16  nonce                                     a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af
   295       4  user_presence: length                     00 00 00 0f
   299      15  user_presence                             64 65 76 69 63 65 5f 75 6e 6c 6f 63 6b 65 64
   314          (end)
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
| 6 | The decision's kind is one this event accepts: allowed for the event type and not removed by the adapter's capabilities ([07-events.md](07-events.md#accepted-decisions)) | `not_accepted` |
| 7 | `user_presence` is at least what `required_presence(event, kind)` gives ([above](#user_presence)): `device_unlocked` for every decision, and `biometric` for `REVERT` and for a kind that lets an action of risk `HIGH` or above run, where an event without a risk level counts as `HIGH` | `presence_required` |
| 8 | The nonce is at least 16 bytes, **and** the kind has what it needs: non-blank `steer_text` for `STEER` and `REQUEST_CHANGES` (text that is empty or only white space is blank), a `pattern_grant` for `APPROVE_PATTERN`, `edited_args` whose text is not the value `null` for `EDIT_ARGS` | `incomplete` |
| 9 | The decision carries no field its kind does not use: no `steer_text` unless the kind is `STEER` or `REQUEST_CHANGES`, no `pattern_grant` unless it is `APPROVE_PATTERN`, no `edited_args` unless it is `EDIT_ARGS` ([Fields by kind](#fields-by-kind)) | `unexpected_field` |
| 10 | A `pattern_grant` has a pattern that is not blank and a `ttl_seconds` from 1 to 28800 | `invalid_grant` |

Checks 9 and 10 come last, so a decision with an extra field and a bad
signature is reported as `bad_signature`, and one that lacks its own field and
carries another is reported as `incomplete`.

Check 7 is the presence rule. It compares a value the phone app wrote with
what the event needs; check 2 shows only that the value was signed with the
rest of the decision.

**Acknowledging a notice needs no biometrics, whatever the risk.** An
acknowledge-only event ([07-events.md](07-events.md#events-that-cannot-be-blocked))
describes an action that nothing holds back. Its one accepted decision,
`APPROVE`, means "seen" and lets nothing run, so it needs `device_unlocked`
like a denial.

### The check without the signature

`latch_crypto::decision::check_unsigned(event, decision, device_id, now)`
runs checks 1 and 3 to 10, in that order, on a decision that has no signature
yet. `check` is built on it: target, then signature, then `check_unsigned`.

A phone runs `check_unsigned` before it asks its hardware to sign, so that a
decision the workstation would refuse is refused before the user is asked for
a fingerprint. A workstation never accepts a decision on `check_unsigned`
alone.

### Telling the phone that a decision was refused

When `check` refuses a decision, or the action the workstation holds no
longer matches the event, the workstation sends the device that made the
decision a `decision_refused` message
([05-phone-api.md](05-phone-api.md#messages-inside-envelopes)):

<!-- include: examples/phone/workstation-message-decision-refused.json -->
```json
{
  "type": "decision_refused",
  "event_id": "evt_00000000000000000000000004",
  "reason": "presence_required"
}
```

`reason` is one of the ten error names in the table above
(`latch_proto::phone::RefusalReason`). There is no free text. The event is
still waiting unless something else ended it, and the phone may send another
decision.

The message goes to that one device, sealed with its session, as an
`event.send` of kind `background` with an event identifier of its own. The
workstation sends none when it could not open the envelope or read a decision
in it (it then does not know what to answer), and none when the decision was
for an event that is no longer waiting: the phone learns that an event is
over from the relay's `resolved` list
([05-phone-api.md](05-phone-api.md#get-v1deviceevents)).

### Two checks the caller must make

`check` has no memory and cannot see the disk. The code that calls it MUST
also make sure that:

1. **The event has not already been decided.** An event is answered once.
   After a decision is accepted, any further decision for the same event is
   refused, whether it comes from the same device, from another device, or is
   the same message again. (A repeated envelope is already refused by its
   sequence number, but a second device may answer independently.)
2. **The action and the files still match at the moment of release.** Just
   before letting the action run, the workstation recomputes the digest of the
   action that is actually pending and the hash of the files it applies to,
   and compares them with the event's `integrity` values. If either differs,
   the approval is void.

### What the checks do not look at

So that nobody assumes otherwise:

- `decided_at_unix_ms` is signed but compared with nothing.
- The syntax of a `pattern_grant`'s pattern is not examined here, only that
  it is not blank. Whether the pattern is one the workstation is willing to
  turn into a rule is for the code that applies it.
- The contents of `edited_args` are not examined here beyond what makes them
  JSON text and the `null` rule. The code that applies them decides whether
  they fit the tool, and the workstation's policy judges the edited action
  again before it runs.
- The nonce is checked for length only. Nothing records nonces.
- `signature.alg` has one possible value; a body with any other value does
  not parse.

These are listed for review in
[open-items.md](open-items.md#r-4-what-the-decision-check-leaves-open).

## Vectors

`vectors/decision.json` has, for the fixed fake key:

- decisions of each shape with their signing input split into fields, a
  signature that verifies, and the time at which the check passes, including
  one at exactly the expiry time and one with the other value of S;
- at least one decision refused by each of the ten checks, among them a
  field altered after signing, a signature by another key, a signature in
  the 64-byte form, each kind of extra field, a grant that is one second too
  long, and decisions for an event whose adapter cannot block;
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
  are not JSON, or that are a JSON object where the string belongs.

Each refused entry names the first check that fails.
