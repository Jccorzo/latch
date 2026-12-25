# 0. Conventions

Rules that every other file relies on.

## JSON

- Text is UTF-8.
- Field names and enumeration values are exactly as shown, case included.
- **Unknown fields.** A receiver MUST ignore object fields it does not know.
  The reference types do.
- **Unknown enumeration values and message types.** Some enumerations are
  *open*: a receiver that meets a value it does not know keeps it and
  carries on. The others are *closed*: a receiver refuses the whole message.
  Which is which, and what a receiver does with an unknown value of each
  open one, is in [Open enumerations](#open-enumerations).
- **Optional fields.** On input, an optional field that is missing and one that
  is `null` mean the same. On output, the reference implementation leaves an
  absent optional field out, with two exceptions that it writes as `null`:
  `action_sha256` and `pre_image_tree_sha256`, in `integrity` and in a
  decision.
- **Fields with a default.** Boolean flags and lists marked "default" in the
  field tables may be missing on input and then take the stated default.
- **Integers** are JSON numbers without a fraction or exponent. `1.0` and `"1"`
  are refused where an integer is expected. Times are Unix time in
  milliseconds, in fields whose name ends in `_unix_ms`. They are 64-bit
  unsigned values; a JSON parser that reads numbers as 64-bit floats is exact
  up to 2^53, which is far beyond any real time.

## Open enumerations

An enumeration is a field whose values are listed in these files, or the
`type` that tells objects apart. Since protocol version 1 the ones below are
**open**. For an open enumeration:

- A receiver MUST NOT fail on a value it does not know. It reads the rest of
  the message as usual.
- A receiver that writes the value again (to its own storage, to its user
  interface, or to another party) writes it **unchanged**. The reference
  types keep the text, or for an object the whole object, in a case named
  `Unknown`.
- An unknown value is a JSON string (for a `type`, a string in an object).
  A number or `null` where the value belongs is a broken message, and is
  refused.
- A known `type` whose other fields cannot be read is a broken message too.
  It is refused, and is not treated as unknown.
- A sender MUST NOT send the text `Unknown` or invent values. It sends only
  values of the version it implements.

| Enumeration | Where | What a receiver does with a value it does not know |
|:--|:--|:--|
| Event type | `event.event_type` | Reads the event. It accepts **no decision** ([07-events.md](07-events.md#event-types)). A phone shows a generic notice: an event this version of the app cannot show |
| Risk level | `event.action.risk_level` | Reads the event. The level is the **strictest case: above `CRITICAL`**, wherever levels are compared or acted on. A decision that lets the action run needs `user_presence` `biometric`; a phone shows the action as the most dangerous kind; a workstation that sorts or filters by level puts it last |
| Hunk encoding | `diff_summary.inline_hunks.encoding` | Reads the event, and keeps the whole object as it is. A phone shows the diff summary and says that it cannot show the patch. A workstation that is handed such a patch by an adapter does not send it, because it cannot check it for secrets |
| Device platform | `platform` in the device description, and in the local protocol | Pairing goes on. The platform is shown as its text, which MUST be an identifier ([Identifiers](#identifiers)); a description whose unknown platform is not one is refused as `pairing_payload` |
| Push kind | `k` in the body of a push | A phone opens the envelope if there is one, asks the relay for its deliveries, and shows nothing on the strength of the push alone ([05-phone-api.md](05-phone-api.md#the-body)) |
| Error code | `code` in an `error` frame and in the body of a refused phone request | The request failed, and nothing is assumed about why. In an `error` frame, the workstation treats what `reference` names as refused, and not as "later". In the body of a refused phone request, the phone goes by the HTTP status of the answer, as when there is no body it can read |
| Frame from the relay | `type` | The workstation ignores the frame, notes the type in its log and keeps the connection |
| Frame from a workstation | `type` | The relay does not act on the frame and keeps the connection. It answers with an `error` frame of code `bad_request` and no `reference`, so that the sender learns of it |
| Entry of the events answer | `events[].type` | The phone skips the entry and counts its `seq` as read ([05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq)) |
| What became of a decision | `outcome`, `reason` and `decided_by` of a `decision_result` | The phone goes by `event_over`, shows that the event is over or that the decision did not count, and says nothing about why ([04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision)) |
| What became of a command | `outcome` and `reason` of a `command_result` | The phone does **not** say that the agent was stopped ([04-decisions.md](04-decisions.md#what-the-phone-is-told-about-its-stop)) |
| Message to a phone | `type` of the plaintext of an envelope | The phone ignores the message. The envelope was opened, so the session has advanced |
| Message to a workstation | `type` of the plaintext of an envelope | The workstation ignores the message and notes the type in its log. The session has advanced |

The state of the card is read more loosely still, because it is shown and
never passed on. A `status` that a phone does not know, or whose members are
not all there, is read as `unknown`; a `question` or a `text` in it that it
does not know is read as `not_here`
([05-phone-api.md](05-phone-api.md#what-a-state-says)). The value itself is
not kept.

These stay **closed**. A value the receiver does not know makes it refuse
the message:

| Enumeration | Why |
|:--|:--|
| Decision kind (`decision.decision`) | A workstation MUST NOT act on a decision it does not understand. A `decision` message with an unknown kind is refused as a whole; it is never read as an unknown message and never applied |
| Command (`command.command`) | The same. A workstation answers such a command with the reason `unsupported` when it can read its `command_id` |
| `user_presence`, a pattern grant's `scope`, the signature's `alg` | They are signed, or say how a signature is checked |
| `kind` and `urgency` of a delivery, the push `service` and `environment` | Not opened in this version |
| `op`, `result`, notice kinds and error codes of the local protocol | The local protocol never leaves one machine, and its parts are updated together |

Nothing that is signed or hashed depends on the unknown case: a risk level
is not part of the action digest, and the kind, the presence and the scope
of a decision are closed.

`vectors/unknown-values.json` has one text for each open enumeration that a
receiver MUST read and write back unchanged, the order of the risk levels
with an unknown one last, and a decision of an unknown kind that MUST be
refused. The schemas describe an open enumeration as "one of these values,
or any other string".

## Byte strings

| Kind | Encoding |
|:--|:--|
| Hashes (`*_sha256`) | 64 hexadecimal characters. Writers MUST use lowercase. The reference reader also accepts uppercase. |
| Everything else (keys, nonces, signatures, ciphertext, handshake messages) | base64url without padding (RFC 4648 section 5, alphabet `A-Z a-z 0-9 - _`) |

The base64url reader is strict. It refuses padding (`=`), the characters `+`
and `/`, white space, and a final character with unused bits set.

## Length-prefixed fields

Hash inputs and signing inputs are built by joining fields so that no two
different sets of values give the same bytes.

```text
field(x)      = length of x as 4 bytes, big-endian  ||  x
opt_field(x)  = field(x)        when x is present
              = ff ff ff ff     when x is absent
```

A present value can never have length `0xffffffff`, so an absent field differs
from an empty one. Text is encoded as UTF-8 with no terminator. Fixed-size
integers inside an input are big-endian and have no length prefix; each input
says where they are.

## Domain separation

Every hash input, signing input and key derivation starts with, or uses, a
label that no other use shares.

**The label scheme.** A label is the ASCII text `latch/v<n>/<name>`. `<name>`
says what the bytes are for. `<n>` is a number that belongs to that one label,
not to the protocol: it is raised by one every time the bytes that follow the
label, or what they mean, change in any way, so that nothing hashed, signed or
derived under one layout can ever be read under another. A label that has
never changed keeps the number it was first given. An implementation MUST use
exactly the labels in this table, and there is no fallback to an earlier
number: bytes made under `latch/v0/decision`, for example, verify under no
rule of this document.

| Label (ASCII) | Zero byte after it | Used for |
|:--|:--|:--|
| `latch/v1/device-id` | yes | Device identifier, from the device's `auth_key` ([Device identifiers](#device-identifiers)) |
| `latch/v1/action` | yes | Action digest ([07-events.md](07-events.md)) |
| `latch/v1/decision` | yes | Decision signing input ([04-decisions.md](04-decisions.md)) |
| `latch/v1/command` | yes | Command signing input: a stop ([04-decisions.md](04-decisions.md#the-signing-input-of-a-command)) |
| `latch/v0/relay-hello` | yes | Workstation login signature ([02-relay.md](02-relay.md)) |
| `latch/v0/device-request` | yes | Phone request signature ([05-phone-api.md](05-phone-api.md)) |
| `latch/v1/pair` | yes | Noise prologue ([01-pairing.md](01-pairing.md)) |
| `latch/v1/pair-commit` | yes | The commitment, in the pairing link, to the workstation's reveal value ([01-pairing.md](01-pairing.md#the-commitment)) |
| `latch/v1/pair-code` | yes | The hash that gives the six-digit code, over the code key and the reveal value ([01-pairing.md](01-pairing.md#the-code)) |
| `latch/v0/session` | no | HKDF info for the two chain keys |
| `latch/v1/sas` | no | HKDF info for the code key, one of the two inputs of the six-digit code |
| `latch/v1/session-id` | no | HKDF info for the session identifier ([01-pairing.md](01-pairing.md), [03-envelope.md](03-envelope.md#session-identifier)) |
| `latch/v1/card-key` | no | HKDF info for the card key of step 0 ([01-pairing.md](01-pairing.md#key-derivation)) |
| `latch/v1/card-next` | no | HKDF info for the card key of the next step ([03-envelope.md](03-envelope.md#the-key-moves-on)) |
| `latch/v1/card-seal` | no | HKDF info for the key that seals the states of a step ([03-envelope.md](03-envelope.md#the-key-moves-on)) |
| `latch/v1/card` | yes | Associated data of a sealed state of the card ([03-envelope.md](03-envelope.md#the-sealed-state-of-the-card)) |
| `latch/v1/session-broken` | yes | Signing input of a "session broken" notice ([03-envelope.md](03-envelope.md#a-session-that-is-broken)) |
| `latch/v1/workstation-message` | yes | Signing input of every message a workstation sends to a phone ([03-envelope.md](03-envelope.md#messages-from-the-workstation-are-signed)) |
| `latch/v0/blob` | no | Associated data of a blob ([03-envelope.md](03-envelope.md)) |
| `latch/v1/push-topic` | yes | The hash that gives the `Topic` of a Web Push request ([05-phone-api.md](05-phone-api.md#browsers-web-push)) |

"Zero byte after it: yes" means the label is followed by one byte `0x00`
before the first field.

## JSON text

Tool arguments are free-form JSON: the `args` of an action and the
`edited_args` of a decision. Both are covered by a hash or a signature. Two
programs that read the same JSON and write it again do not always write the
same bytes: they differ on numbers (`1.0` or `1`, `1e3` or `1000.0`, large
integers), on the order of keys and on escapes. So:

**Nothing in this protocol hashes or signs a JSON value. Free-form JSON is
carried as a JSON string that holds JSON text, and a hash or a signature
covers exactly the bytes of that text, as UTF-8.**

```json
"args": "{\"background\":false,\"timeout\":60}"
```

The rules:

1. **The party that creates the text writes it once**, in any way it likes.
   White space, key order and number forms are its choice.
2. **Everyone else keeps the text as received.** A receiver MUST NOT parse
   the text and write it again before it hashes it, verifies a signature
   over it, or passes it on. Two texts with the same meaning are different
   texts.
3. **A receiver parses the text only to show it or to act on it, and only
   after it has verified what covers it.**
4. **Text that is not valid JSON text is refused** when the message is read:
   a message with such a field is not an event or a decision at all.

Valid JSON text (`latch_proto::json_text::check`) is:

- exactly one JSON value as RFC 8259 defines it, of any type, with optional
  white space (space, tab, line feed, carriage return) before and after it,
  and nothing else. No byte order mark, no comments, no trailing comma;
- with **no object that has the same key twice.** Keys are compared after
  their escapes are resolved, so `"a"` and `"\u0061"` are the same key.
  Nothing else is folded: `"é"` as one code point and as `e` followed by
  U+0301 are different keys. The same key may appear in different objects;
- with no escape that is half of a surrogate pair without its other half;
- with arrays and objects nested at most 64 deep (`JSON_TEXT_MAX_DEPTH`): a
  scalar alone has depth 0, `[]` has depth 1;
- with no number so large that an IEEE 754 double cannot hold it (`1e400`).
  Every other number is accepted whatever its form: `-0`, `1.0`, `1e3`, an
  integer of any length, any number of digits.

Why duplicate keys are refused and not resolved: parsers disagree on which of
two values counts. A phone that showed the first and an agent that ran the
second would break the one promise this protocol makes, that what the user
approved is what runs.

Why large integers are accepted: the text is what is signed, so no party has
to represent the number to verify it. A party that acts on the text reads it
with its own parser, and one that cannot hold a number exactly SHOULD show
the text itself to the user and not a value it parsed.

There is no size limit of its own: the text is inside an envelope, which
holds 65,536 bytes.

The text `null` is valid JSON text. In an action, `"args": "null"` is present
arguments whose value is null, and `"args": null` (the JSON null, not a
string) is no arguments. A decision's `edited_args` whose text is `null` is
refused by the decision check ([04-decisions.md](04-decisions.md#fields-by-kind)).

`vectors/action-digest.json` has texts that MUST be accepted and kept byte
for byte, texts that MUST be refused, and one value written in several ways
with a different digest for each.

## Identifiers

Identifiers are text. They name events, workstations, devices, pairing slots
and blobs.

**One rule for every identifier.** An identifier is 1 to 64 characters from
`A-Z a-z 0-9 _ - .`, and is not `.` or `..`. Reference code:
`latch_proto::ids::is_valid_id`; the limit is `latch_proto::ids::MAX_ID_LEN`.

Every implementation MUST apply this rule to an identifier it receives from
somewhere else, and refuse the message, link or request that carries a text
that fails it:

- a phone, to the slot and the workstation identifier of a pairing link
  ([01-pairing.md](01-pairing.md)), and to an identifier before it puts it in a
  URL path;
- a workstation, to the device identifiers in a handshake
  ([01-pairing.md](01-pairing.md));
- a relay, to the identifiers in frames and in URL paths.

The rule exists because identifiers are used as one segment of a URL path, as
fields of signing inputs and in log lines. A slash, a space, a percent sign or
a character outside ASCII in any of those places has been the start of real
attacks. The two dot-only names are refused because URL libraries read them as
"this directory" and "the parent directory".

Beyond that rule an identifier is opaque: nothing parses it. Identifiers are
compared byte for byte, so `Dev_1` and `dev_1` are different.

A device identifier is the one identifier that is not chosen by whoever
creates it: see [Device identifiers](#device-identifiers) below.

The reference implementation creates the other identifiers as a prefix
followed by 26 characters:

| Prefix | Names |
|:--|:--|
| `evt_` | An event |
| `wks_` | A workstation |
| `slot_` | A pairing slot |
| `blob_` | A stored blob |
| `msg_` | A message that is not an event, in either direction ([02-relay.md](02-relay.md#message-frames)) |
| `cmd_` | A command ([04-decisions.md](04-decisions.md#stopping-an-agent-at-any-time)) |

The 26 characters are Crockford base32 (alphabet
`0123456789ABCDEFGHJKMNPQRSTVWXYZ`) of a 130-bit number, most significant
character first: two zero bits, 48 bits of Unix time in milliseconds, then 80
random bits. Identifiers made this way sort by creation time. A receiver MUST
NOT require this layout or a known prefix for any of these.

Identifiers appear inside length-prefixed fields in signing inputs and in the
envelope's associated data, as their bytes.

`vectors/identifiers.json` holds identifiers built from a stated time and
stated random bytes, texts that MUST be accepted, and texts that MUST be
refused.

### Device identifiers

A device identifier is derived from the device's `auth_key`, the Ed25519
public key that signs the phone's requests to the relay
([01-pairing.md](01-pairing.md)):

```text
device_id = "dev_" || lowercase_hex( SHA-256( "latch/v1/device-id" || 0x00 || field(auth_key) )[0..20] )
```

`field` is the length-prefixed form above, so the hash input is the 19 bytes
of the label and its zero byte, the four bytes `00 00 00 20`, and the 32 bytes
of the key: 55 bytes. The identifier is `dev_` and 40 characters from
`0-9 a-f`, 44 characters in all. It passes the rule for identifiers.
Reference code: `latch_proto::ids::device_id_for_key`.

Rules:

- **A new key for every pairing.** A phone MUST create a new `auth_key` each
  time it pairs. A phone that is paired with two workstations therefore has
  two device identifiers, and a device identifier belongs to exactly one
  pairing with exactly one workstation. The queue a relay keeps for a device
  identifier holds the events of that one workstation and nothing else.
- **Whoever learns an identifier together with its key checks the pair.** The
  check is: compute the identifier from the key and compare byte for byte
  (`latch_proto::ids::device_id_matches_key`). A key that is not 32 bytes
  matches nothing. This is done by:
  - the workstation, on the device description it decrypts from a pairing
    message, and on the copy the relay sends with it
    ([01-pairing.md](01-pairing.md));
  - a relay, when a device registers with `pair/complete`
    ([05-phone-api.md](05-phone-api.md)) and when a workstation names a
    device with its key in `pair.accept` ([02-relay.md](02-relay.md));
  - a phone, when it builds its own description and when it signs a request
    with a key and an identifier it was given.
  A pair that does not match is refused. Nothing accepts a device identifier
  that somebody chose.
- A device identifier that arrives **without** its key (in an envelope's
  associated data, in a decision, in a URL path) is looked up, not derived:
  the receiver already holds the key it belongs to.

Notes on the choice:

- The identifier is a hash of the key and not the key itself so that it keeps
  one short, fixed form (it is a URL path segment and a field of every signed
  decision) whatever key type a later version uses for `auth_key`.
- 160 bits are kept. Finding a second key for a given identifier takes about
  2^160 hash computations; finding any two keys with one identifier takes
  about 2^80. Neither helps an attacker much, since a relay keeps the first
  key it saw for an identifier and never replaces it, but 128 bits would have
  left the second number at 2^64.
- Lowercase hexadecimal, because every language produces it the same way.

`vectors/identifiers.json` holds device identifiers with the key, the hash
input and the hash of each (`device_ids`), and pairs of an identifier and a
key that MUST be refused (`device_id_mismatches`).

## Version numbers

| Name | Value | Where it appears | What it covers |
|:--|:--|:--|:--|
| `PROTOCOL_VERSION` | `1` | `hello.protocol_version`, `challenge.protocol_versions` | Relay frames, envelopes, signing inputs |
| `SCHEMA_VERSION` | `"1.0"` | `event.schema_version` | Event and decision JSON bodies. Written by the workstation; no code checks it on receipt |
| `PAIRING_LINK_VERSION` | `0` | Link parameter `v` | The pairing link. Any other value is refused |
| Envelope version | `1` | Envelope byte 0 | Envelope layout. Any other value is refused |
| Suite | `1` | Envelope byte 1 | The set of algorithms: Noise `Xpsk1` over X25519 for pairing, HMAC-SHA-256 ratchet, XChaCha20-Poly1305 envelopes. Any other value is refused |
| `LOCAL_PROTOCOL_VERSION` | `1` | Local `hello` | The local socket protocol |
| Session state version | `2` | `state_version` in a stored session | The stored form of a session |
| `v0` in labels | — | The labels above | Changes together with any signing input or derivation |

## Algorithms

| Purpose | Algorithm |
|:--|:--|
| Pairing handshake | `Noise_Xpsk1_25519_ChaChaPoly_SHA256` (Noise Protocol Framework, revision 34) |
| Key derivation after pairing | HKDF-SHA-256 (RFC 5869) |
| Ratchet | HMAC-SHA-256 (RFC 2104) |
| Envelopes and blobs | XChaCha20-Poly1305, 24-byte nonce, 16-byte tag |
| Decision signatures | ES256: ECDSA over P-256 with SHA-256, ASN.1 DER encoding |
| Workstation login and phone request signatures | Ed25519 (RFC 8032) |
| Hashes | SHA-256 |
