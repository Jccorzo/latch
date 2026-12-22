# Open items

This file lists what version 0 of the protocol does not settle, where the code
differs from the design notes it was written from, gaps found in the reference
crates while writing this specification, and a first review of the design.

Nothing in this file is part of the protocol. An item moves into the numbered
files when the code defines it.

- [Part 1: not settled in version 0](#part-1-not-settled-in-version-0) (N)
- [Part 2: where the code differs from the design notes](#part-2-where-the-code-differs-from-the-design-notes) (D)
- [Part 3: gaps found in the reference crates](#part-3-gaps-found-in-the-reference-crates) (G)
- [Part 4: review](#part-4-review) (R)

The three findings that most need a decision before anyone builds further:

1. [R-8](#r-8-a-gap-of-more-than-256-messages-ends-a-session): more than 256
   lost or undelivered envelopes in a row in one direction end a session for
   good. A relay that drops expired events, or a workstation that keeps
   sealing while over quota, will reach this.
2. [R-5](#r-5-user_presence-is-self-reported): the biometric requirement for
   high-risk approvals rests on a value the phone app reports about itself.
3. [N-4](#n-4-events-are-not-signed-by-the-workstation) with
   [R-9](#r-9-no-recovery-after-a-key-is-copied): events are authenticated
   only by a symmetric key that the phone must be able to read while locked,
   and there is no re-keying.

---

## Part 1: not settled in version 0

### N-1. Periodic re-keying

The envelope header has a 32-bit `epoch`. A session stores an epoch. Nothing
changes it: it is 0 from pairing onward, and an envelope with another value is
refused. There is no message, handshake or function that agrees a new root
key.

Not defined: what triggers a re-key, which keys take part (the workstation has
no long-term agreement key; see D-2), how the two sides switch without losing
messages in flight, and what happens to skipped keys from the old epoch.

Effect today: the hash ratchet gives forward secrecy for delivered messages.
It gives no recovery. See R-9.

### N-2. A kill command that is not tied to an event

`KILL` and `PAUSE` exist only as decision kinds, and only a `LOOP_DETECTED`
event accepts them, and only when the adapter can cancel. A user cannot stop
an agent from the phone unless such an event happens to be pending.

A stand-alone command needs a new `PhoneMessage` variant with its own signing
input (a new label), a target (which agent session), replay protection that
does not rely on an event being single-use, and a rule for user presence.

### N-3. Compression

The first byte of the framed plaintext is a compression marker. Only `0`
(none) is defined, and any other value is refused. `inline_hunks.encoding`
likewise has only `plain`.

Not defined: the algorithm, whether the 65536-byte limit applies before or
after decompression and what the decompressed limit is, and how compression
interacts with padding. Compressing text that mixes secrets with content an
attacker can influence leaks through length; padding to 512 bytes reduces
that leak and does not remove it.

### N-4. Events are not signed by the workstation

The workstation's Ed25519 identity key signs the relay login and is bound
into the pairing prologue. It signs nothing else. The phone receives it in the
link and then has no use for it.

Events are authenticated by the session only: an envelope that opens came
from someone who holds the chain key. Both ends hold both chain keys. So:

- an event carries no proof of origin that a third party could check;
- whoever copies the phone's stored session can produce envelopes that the
  phone accepts as events from the workstation. With control of the relay as
  well, they can show the user a request that differs from the one actually
  pending, while keeping the real `event_id` and hashes. The user's approval
  would then bind to the real pending action, not to what was displayed.

A signature by the identity key over each event would close this, at the cost
of 64 bytes and a signing input to define.

### N-5. The approval gate for agents that run in the cloud

Nothing in the code. No frame, endpoint or type exists for an agent that does
not run next to a `latchd`.

### N-6. Blobs: associated data, upload and download

- The associated data of every blob is the constant `latch/v0/blob`. It does
  not include the blob identifier, the event identifier or the size. The
  per-blob random key and the hash inside the event are what bind a blob to
  an event. Whether to add the blob identifier is open; note that the
  identifier is issued by the relay (`blob.ticket`) and must be known before
  encryption if it is to be bound.
- The upload is not defined: the method for `upload_url`, its headers, how the
  relay knows the uploader is the workstation that asked, and what it answers.
- The download is not defined: there is no phone request for a blob in the
  code.
- `size` in `BlobRef` has no stated meaning. The examples use the stored size.
- A blob is not padded. Its stored size is the plaintext size plus 40, so the
  relay learns the exact size of every large diff.
- Not defined: the largest blob, how long the relay keeps one, and whether a
  blob is deleted when its event is resolved or expires.
- `latch_crypto::blob::seal` always picks a random key and nonce, so the blob
  vectors are built from the primitive and only *opened* with the library
  (G-1).

### N-7. The push payload

There is no type for what the relay sends to APNs or FCM. Needed: the field
names and layout of the custom data (at least a version, something that
selects the session, the event identifier, the relay's delivery counter, the
delivery kind, the expiry time and the envelope), the generic title and text,
which APNs headers and FCM options are set, how `urgency` maps to push
priority, what a background push to clear an event looks like, and the rule
for an envelope that does not fit.

[05-phone-api.md](05-phone-api.md#push-payloads) states only the constraints
that follow from the envelope format.

### N-8. Phone requests that are not defined

The code names three requests. Not defined:

- updating push tokens after pairing (the `PushRegistration` type exists; no
  request uses it except pairing);
- downloading a blob;
- the response body and status codes of `POST /v1/pair/{slot_id}/complete` and
  `POST /v1/events/{event_id}/decision`;
- an error body for any request, and which HTTP status goes with which
  failure. The `ErrorCode` enumeration is used only in WebSocket frames;
- limits and paging for `GET .../events`, and whether a later `after` lets the
  relay delete what came before;
- how a phone learns it was revoked, and how a phone removes itself;
- any request a phone would need to pair with a second workstation while
  keeping one device identifier (G-6).

### N-9. Delivery of the `paired` message

`WorkstationMessage::Paired` is "the first message of a session". The only
frame that carries an envelope to a phone is `event.send`, which needs an
`event_id`, a `kind`, an `urgency` and an expiry time. The code does not say
which values the `paired` message uses, or whether it counts against a quota.

Related: `GET .../events` is the request that tells a phone `paired: false`
or `true`, so the relay must accept signed requests from a device the
workstation has not accepted yet, using the `auth_key` from the unsigned
pairing request. The module documentation says requests are signed "after
pairing"; it has to mean "after the pairing request".

### N-10. The exact form of `relay_host`

`hello_signing_input` takes `relay_host` as a string. Nothing derives it from
the relay URL. Workstation and relay must produce the same bytes or no login
succeeds.

Proposed, and used by the examples: the host of the URL the workstation
connected to, in lowercase ASCII (an internationalised name in its `xn--`
form), followed by `:` and the port only when the URL names a port that is not
the default for its scheme. An IPv6 address keeps its square brackets. A relay
behind a proxy that rewrites the `Host` header needs to be configured with its
public name.

### N-11. Text form of the request headers

The code fixes the header names and says the timestamp is "Unix milliseconds"
and the signature "base64url". This specification reads the timestamp as
decimal digits without sign or leading zeros. Not defined: whether a relay
must refuse other spellings (`+1800000000000`, `1.8e12`), and whether header
values may carry surrounding white space.

### N-12. Relay policy with no numbers

The types carry these values; nothing says what they are or bounds them:

- how long a pairing slot lives, how many a workstation may hold, and limits
  on requests to a slot;
- the length of the challenge nonce;
- what one "push" is for the quota (per event, per device, per delivery
  kind), and whether `paired`, `background` and `live_activity` deliveries
  count;
- the largest frame, envelope and number of deliveries in one `event.send`;
- how long the relay keeps an undelivered event, and whether it may drop one
  before or after `expires_at_unix_ms` (see R-8 before deciding);
- whether the relay keeps a `decision` for a workstation that is offline, and
  for how long;
- whether frames are answered in order, what happens to frames sent before
  `hello_ack`, and whether an `error` closes the connection;
- the meaning of `ping.t` and `pong.t`, and the keep-alive interval;
- the WebSocket subprotocol, if any;
- which form of the pairing link goes into the QR code.

The reference relay in this repository makes its own choices on several of
these. They are that relay's behaviour, not the protocol, until written here.

### N-13. Two ways to clear an event

`event.resolved` is a cleartext frame that tells the relay an event is done.
`EVENT_RESOLVED` is an encrypted event with `resolves_event_id`. And
`DeviceEventsResponse.resolved` is a cleartext list for the phone. The code
does not say which the workstation sends when, or whether a phone should
trust the cleartext list (a relay could hide a pending request by listing it
as resolved; it can equally just not deliver it).

### N-14. Pattern grants

`pattern_grant.pattern` is "in the syntax of the workstation's allow rules".
That syntax is not in the crates this specification covers. Also not defined:
the longest lifetime (`ttl_seconds` is 32 bits, about 136 years), what
`session` and `repository` scope mean exactly, and whether an action of any
risk level may be granted. See R-4.

### N-15. The pre-image tree hash

`pre_image_tree_sha256` is "a hash of the files the action or diff applies
to". Which files, in what order, with what framing, is not defined here. Only
the workstation computes and checks it, so this does not block the relay or
the apps, but it is part of the security argument and should be written down
and reviewed.

### N-16. Accounts, first login and key rotation

Not defined: what a relay does when it sees a `workstation_id` for the first
time (accept the key it is shown?), how it refuses a different key later, how
a workstation replaces its identity key, how several workstations join one
account, and what `account_id` and `tier` mean to a workstation.

### N-17. The local transport on Windows

The module documentation names a named pipe. `latch-client` has no Windows
implementation and returns an error. The pipe's name, its access control and
the peer check are not defined.

### N-18. Sharing a session between two processes

On a phone, the notification extension and the app both open envelopes for
the same session. The stored state has no version counter and no merge rule.
Two writers without a lock lose updates
([03-envelope.md](03-envelope.md#stored-session-state)). Not defined: the lock,
and what a process does when it finds the state changed under it.

### N-19. Clocks

`expires_at_unix_ms` is judged by the workstation's clock. The phone shows a
countdown by its own clock. `decided_at_unix_ms` is signed and never checked.
`server_time_unix_ms` is given and has no stated use. Not defined: how much
skew is tolerated and whether the workstation should measure its offset from
the relay.

### N-20. Answers in the local protocol

`latch_proto::local` defines requests and results as two independent lists.
Which result answers which request is by name and by comment only. The answer
to `pair.confirm` with `accept: false` is not stated, nor whether `hello`
must come first, nor whether the pairing requests must share a connection.

---

## Part 2: where the code differs from the design notes

The crates were written from design notes that are not published. Where they
differ, the code is the protocol. Each difference is recorded so that someone
holding the notes is not misled.

| # | Topic | Design notes | Code |
|:--|:--|:--|:--|
| D-1 | Workstation identity key | Signs events, so that the phone knows their origin | Signs the relay login only. Events are not signed (N-4) |
| D-2 | Workstation agreement key | A long-term X25519 key in the keychain | None. The workstation's only X25519 key is the single-use pairing key |
| D-3 | Pairing secret | 128 bits | 256 bits (32 bytes) |
| D-4 | Contents of the QR code | Slot, the workstation's public keys, secret, relay host | Version, relay base URL, slot, workstation identifier, label, pairing public key, secret, identity public key, optional referrer |
| D-5 | Compression | Every message is compressed before padding | No compression. A marker byte is reserved (N-3) |
| D-6 | Inline diff | One field holding zstd-compressed, base64 hunks | `inline_hunks` with `encoding: plain` and base64url `data` |
| D-7 | Re-keying | The root is re-established at least every 30 days and when the app comes to the foreground | No re-keying (N-1) |
| D-8 | Skipped keys | Kept for a bounded time | Kept until used or pushed out by count (256). No time limit |
| D-9 | Kill | A message from phone to workstation in its own right | A decision kind for `LOOP_DETECTED` only (N-2) |
| D-10 | Capabilities | `can_steer`, `can_edit_args`, `can_cancel` | Those three and `can_block` |
| D-11 | Absent fields in JSON | Examples write `null` | Absent optional fields are left out, except the two hashes; `null` is accepted on input |
| D-12 | Envelope header | Version, suite, workstation, device, sequence | Version, suite, direction, epoch, sequence. The identifiers are in the associated data, not in the envelope |
| D-13 | `hello` | Fields `pubkey`, `sig`; signature over nonce and relay host | Fields `identity_key`, `signature`, optional `client`; signature over a label, the nonce, the relay host and the workstation identifier |
| D-14 | `hello_ack` | Account, tier, quota, features, server time | Also `devices` |
| D-15 | Pairing frames | `pair.init`, `pair.slot`, `pair.completed{slot_id, device}` | `pair.completed` also carries `handshake`. `pair.accept` and `pair.reject` are new, as are `request_id` fields |
| D-16 | `event.send` | One `ciphertext`, a list `devices`, `la_state`, kind `liveactivity` | `deliveries`: one envelope per device; `live_activity`; kind `live_activity` |
| D-17 | Other frames | — | `event.accepted`, `device.revoked`, `error`, `ping`, `pong` are in the code and not in the notes. `blob.request` has `request_id` and names its hash `ciphertext_sha256` |
| D-18 | Phone requests | Five requests, each signed with the device key | Three requests named. The pairing request is not signed. The signing key is a separate Ed25519 request key, not the decision key (N-8) |
| D-19 | Phone agreement key | Decrypts envelopes in the notification extension | Used once, as the static key of the pairing handshake. Envelopes are opened with the session's chain keys |
| D-20 | Decision validity | Signature, both hashes still matching what is pending and on disk, before expiry, event not used before, biometric for high risk | `check` covers signature, hashes equal to the event's, expiry and biometric, and adds target, accepted kind and completeness. "Not used before" and "still matches the disk" are left to the caller |
| D-21 | What the relay sees | Account, workstation, device tokens, event identifier, urgency, expiry, ciphertext | Also delivery kind, Live Activity state, the envelope header (direction, epoch, sequence number), each device's request key, and the handshake message |
| D-22 | Limits per device class | Some device classes may approve only lower-risk actions | No such field or rule. `platform` is `ios`, `android` or `test` |
| D-23 | Slot lifetime | Five minutes | Whatever `pair.slot.expires_at_unix_ms` says (N-12) |
| D-24 | Event lifetime | Thirty minutes | Whatever the workstation writes in `expires_at_unix_ms` |
| D-25 | Push payload | A custom object with named fields | No type (N-7) |
| D-26 | Inline diff budget | 3 kilobytes of hunks fit in a push | They do not; see R-11 |

---

## Part 3: gaps found in the reference crates

Found while writing the specification and the vectors. None was changed: the
reference crates are not part of this work. Each entry says what was observed
and what change is suggested.

### G-1. No fixed-input entry points for sessions, blobs and identifiers

- `Session::new` is private to its crate. The envelope vectors need sessions
  with stated chain keys, so `latch-vectors` builds them by writing the stored
  state JSON and calling `Session::from_bytes`. That works and makes the
  vectors depend on the stored state format.
  *Suggested:* a hidden `Session::from_chain_keys(role, workstation_id,
  device_id, workstation_to_phone, phone_to_workstation)`.
- `blob::seal` has no variant with a chosen key and nonce.
  *Suggested:* a hidden `blob::seal_with(key, nonce, plaintext)`.
- `ids::encode` is private, so there is no vector for identifiers; a test
  decodes a fresh identifier instead.
  *Suggested:* make it public and hidden.

### G-2. `canonical_json` depends on build features of `serde_json`

`canonical_json` writes numbers through `serde_json`. If any crate in the same
build enables `serde_json`'s `arbitrary_precision` feature, numbers keep their
original text (`1e2` stays `1e2`, `2.50` stays `2.50`) and every action digest
and decision signing input that contains such a number changes. Cargo unifies
features across a workspace, so a dependency added elsewhere can do this
without touching `latch-proto`. `float_roundtrip` can change how some
fractions are read.

The case `numbers_with_a_fraction_or_exponent` in
`vectors/action-digest.json` fails if that happens, which is the only guard.

*Suggested:* have `canonical_json` format numbers itself, or refuse numbers
that are not 64-bit integers. See R-3.

### G-3. Keys in the device description are not validated

`PairingOffer::accept` checks that `decision_key` is 65 bytes and `auth_key`
is 32 bytes. It does not check that the first is a point on P-256 starting
with `04`, or that the second is a valid, non-weak Ed25519 key. A phone with
a bad key pairs successfully, and every decision it sends later fails with
`bad_signature`.

Separately, `decision::verify_signature` accepts a 33-byte compressed point,
which pairing would never have stored. Harmless, and inconsistent.

*Suggested:* parse both keys in `accept` and return `PairingPayload` on
failure.

### G-4. A pairing offer can accept more than one handshake

`PairingOffer::accept` takes `&self`. Calling it twice with the same message
returns two sessions with the same chain keys at sequence number 0. Calling it
with messages from two phones returns two valid sessions. The pairing key and
secret are documented as single-use; nothing enforces it.

If a daemon kept an offer alive after accepting, a relay could send
`pair.completed` again and, depending on the daemon, reset a session to
position 0 or pair a second phone on a slot the user thinks is finished.

*Suggested:* `accept(self, ...)`, so the offer and its private key are gone
after one use. A failed attempt would then need a new offer, which is the
safer default.

### G-5. The link parser accepts some odd input

`PairingLink::parse`:

- accepts any host in the web form, and tests the path with a string suffix on
  the whole address, so `https://pair#...` passes;
- accepts empty `s` and `w` (present with no value);
- checks `r` only by prefix: `http://` or `https://` followed by anything,
  including a user-info part (`https://relay.example@other.example`), a path,
  a query. Plain `http://` is accepted from any link, not only in development;
- in the app form, treats everything after `?` as parameters, a `#fragment`
  included;
- has no length limits.

None of this breaks the handshake: a wrong value makes it fail or pairs with
whoever made the QR code, which a hostile QR code can do anyway. A phone app
should still parse `r` as a URL and reject user-info, and should cap lengths
before showing the label.

*Suggested:* refuse empty `s` and `w`; parse `r` with a URL parser.

### G-6. A queued event does not name its workstation

`QueuedEvent` has `seq`, `event_id`, `kind`, `expires_at_unix_ms` and
`ciphertext`. The envelope names no workstation either. A phone paired with
two workstations under one device identifier cannot tell which session an
entry belongs to, except by trying each. Trying is safe (a failed `open`
changes nothing) and wasteful.

A phone can avoid this by choosing a new device identifier for each pairing,
which the protocol allows and nothing requires.

*Suggested:* add `workstation_id` to `QueuedEvent`. The relay knows it.

### G-7. `can_block` has no effect on accepted decisions

`Event::accepted_decisions` filters on `can_steer`, `can_edit_args` and
`can_cancel`. `can_block` filters nothing: an event from an adapter that
cannot stop an action still accepts `DENY`, and `check` passes it. The phone
is told "you may deny" about something a denial will not stop.

*Suggested:* decide what an `APPROVAL_REQUEST` with `can_block: false` means.
Either it is not sent at all, or it accepts no decision and is shown as a
notice.

### G-8. `schema_version` is written and never read

`Event.schema_version` is a free string. No code compares it with
`SCHEMA_VERSION`. What a phone does with an event of another version is not
defined, and a decision has no version field at all.

### G-9. Smaller points

- `RunSummary.outcome` is a string whose comment lists three values. It
  should be an enumeration or be documented as open text.
- `put_field` writes `len as u32`. A field of 4 GiB or more would wrap, and one
  of exactly `0xffffffff` bytes would look absent. Nothing in the protocol can
  be that large (an envelope holds at most 64 KiB); the function could assert.
- The hash fields accept uppercase hex on input, so one hash has more than
  one JSON spelling. Signing uses the bytes, so nothing breaks.
- `Hello.client`, `protocol_version` and `identity_key` are outside the login
  signature. The key is implied by verification; the other two are not
  protected by anything but TLS.

---

## Part 4: review

A first reading of the design by the author of this specification. These are
questions and concerns, not verdicts. The protocol has had no external review.

### R-1. The six-digit code is compared, not entered

The user sees a code on both screens and answers yes or no on the
workstation (`pair.confirm` carries a boolean). Someone who is not paying
attention answers yes.

What the code protects against: the pairing secret already limits the
handshake to people who saw the QR code. The code tells the user *which* of
those people's phones completed it. If an onlooker photographs the QR code and
their phone answers first, the workstation shows the onlooker's code and the
onlooker's chosen label. The user's own phone shows a different code or an
error, because the slot is single-use. Safety then rests on the user noticing
the mismatch before answering.

Questions:

- Should the user type the code from the phone into the terminal? Then a
  phone the user is not holding cannot be accepted by a reflex.
- The label shown next to the code is chosen by whoever paired. Should the
  terminal say so?
- Six digits from 32 bits by `mod 1000000` has a bias of under one part in
  four thousand; it does not matter here.

### R-2. The relay's copy of the device is not authenticated

`pair.completed.device` and `pair.accept.device` are cleartext. The same two
values are inside the authenticated handshake payload. The types do not link
them. A relay could tell the workstation one `device_id` while the payload
holds another; the session's associated data uses the payload's value and
routing uses the relay's.

The request key only protects the phone's access to the relay, and a hostile
relay can ignore it anyway, so the damage is limited to confusion. Still:

- the workstation should build `pair.accept.device` only from the payload;
- `pair.completed.device` could be removed, or defined as a hint;
- the workstation must refuse a `device_id` that is already paired. The
  identifier is chosen by the phone, and a second phone that claims an
  existing identifier must not replace the first one's keys.

### R-3. Canonical JSON depends on float formatting

Signing a JSON value needs one byte form. The form chosen is "whatever
`serde_json` prints", which for integers, strings and structure is easy to
match and for other numbers is not: it depends on a shortest-round-trip
algorithm, on the exponent style (`1e+21`), and on build features (G-2).
Duplicate keys are resolved silently.

Only two fields use it: an action's `args` and a decision's `edited_args`. The
first is hashed and checked by the workstation alone. The second is produced
by the phone and verified by the workstation, so that is where two
implementations must agree, unless the phone uses the published bindings.

Questions: restrict signed JSON to integers, strings, booleans, null, arrays
and objects, and refuse the rest? Or sign the exact bytes of `edited_args` as
sent, and carry them as a string?

### R-4. What the decision check leaves open

- **Steering needs no presence.** `STEER` and `REQUEST_CHANGES` put text from
  the phone into an agent's context. That text is an instruction. They are
  accepted with `user_presence: none` at any risk level, because only kinds
  that "let the action run" need biometrics. A lock-screen tap cannot type
  text, but the rule as coded does not depend on that.
- **Events without an action are low risk.** `DIFF_REVIEW` and
  `LOOP_DETECTED` carry no `action`, so approving any diff, or continuing any
  flagged run, never needs biometrics.
- **Pattern grants outlive the check.** `APPROVE_PATTERN` on a high-risk event
  needs biometrics once and creates a rule that then approves matching actions
  with no one present. The grant's pattern and lifetime are not examined
  (N-14).
- **Extra fields pass.** An `APPROVE` carrying `edited_args` is accepted. If a
  workstation ever read `edited_args` without looking at the kind, an approval
  could change arguments.
- **`decided_at_unix_ms` and `nonce` do nothing.** One is never compared; the
  other is only measured. Single use comes from the event being answered once
  and from the envelope's sequence number. Either give them a job (refuse a
  decision dated before the event was issued; remember nonces) or remove them.
- **`EDIT_ARGS`** binds the new arguments by signature and the old action by
  hash. The user saw the old action and typed new arguments; nothing binds
  what the phone displayed.
- **No decision by a device after it is revoked** is the caller's job too: the
  check takes whatever key it is given.

### R-5. `user_presence` is self-reported

High and critical approvals need `user_presence: biometric`. That value is a
field the phone app fills in, signed by the one decision key the device has.
The same key signs `none` decisions from a notification action, so the key
itself cannot require a biometric check for every use.

So the workstation learns "the app says a biometric check happened", not "the
hardware enforced one". Code running as the app, without the user, can claim
`biometric`.

A stronger design: two decision keys per device. One has no access control
and may sign only low and medium decisions. The other is created with a
biometric requirement in the Secure Enclave or keystore, so the hardware will
not sign without a fresh check; the workstation accepts high and critical
approvals only under that key. Then the level of presence is shown by *which
key signed*, not by a field.

### R-6. Signed requests can be repeated for five minutes

A phone request is signed over method, path, time, device and body hash. There
is no nonce and no counter, so the same request is valid again until its
timestamp is five minutes old. The three defined requests are harmless to
repeat (a poll, and a decision envelope the workstation will refuse the second
time). A future request that changes state, such as replacing a push token,
would not be.

The host is not signed either, unlike the workstation login. A request signed
for one relay is valid at any relay that knows the same device and key.

Questions: add the relay host and a per-device counter or nonce?

### R-7. Unknown enumeration values

The reference types refuse any enumeration value, frame type, operation or
result they do not know, and the whole message with it. So:

- a relay that sends a new `error` code is unreadable to older workstations;
- a new event type cannot be shown as "something new" by an older phone: the
  message fails to parse and the session still advances;
- a new `platform`, `kind`, `urgency` or `status` breaks older readers.

Every addition to every enumeration is therefore an incompatible change that
needs a version bump, which makes `PROTOCOL_VERSION` do a lot of work.

Suggested: give open enumerations (error codes, features, platforms, event
types) an "unknown" case, and say which enumerations are closed.

### R-8. A gap of more than 256 messages ends a session

A receiver refuses an envelope more than 256 positions ahead, and nothing
resynchronises. Each `event.send` delivery uses one sequence number when it is
sealed, whether or not it ever reaches the phone. So a session breaks for good
(until the user pairs again) when more than 256 consecutive envelopes in one
direction are never delivered. Ways to get there without any attacker:

- the phone is off for a weekend while agents raise events, and the relay
  discards the ones that expired;
- the account is over quota, the relay refuses each `event.send`, and the
  workstation has already advanced its chain for each;
- events for a device are sealed while the relay connection is down and then
  thrown away.

And with one: the relay withholds 257 envelopes.

What could be done, in rough order of cost:

- the relay never drops an envelope without delivering it, expired or not
  (expiry then only affects pushes), so the phone's chain can always catch up;
- the workstation does not seal until it knows the relay will take the event,
  or keeps a copy of the session from before sealing and goes back to it when
  the relay refuses (the `Session` type can be cloned);
- informational events are not sent to a device that is far behind;
- a resynchronisation step, which needs a design.

Until one of these is chosen, relay and daemon authors should treat "do not
lose envelopes" as a requirement.

Related: skipped keys have no time limit. A relay that withholds one envelope
leaves its key on the device until 256 later skips push it out, which may be
never. That key can still open the withheld envelope if the device is
compromised later.

### R-9. No recovery after a key is copied

The ratchet moves forward only by hashing. Someone who copies a chain key once
can derive every later key in that direction. Both chain keys are stored on
both devices. On the phone the stored session must be readable by the
notification extension while the phone is locked, so it cannot sit behind a
biometric check.

A copied session does not let an attacker forge a decision (that needs the
decision key). It lets them read every later event, and with relay access
show false events (N-4) and send envelopes the workstation accepts as coming
from the phone (which then fail the decision signature).

Re-keying (N-1) with fresh key agreement would bound this. The only recovery
today is to revoke the device and pair again.

### R-10. Metadata the relay sees

Beyond what any relay must know to route:

- sequence numbers and direction are in clear, so the relay counts messages
  per session exactly;
- `event_id` appears in clear on the event and on the decision, so the relay
  knows how long each decision took and which were never answered;
- `urgency` and `kind` approximate the risk level and type of every event;
- envelope sizes step by 512 bytes, which separates a short approval from one
  with a diff; blob sizes are exact;
- Live Activity counts show how many agents run and how many requests wait.

None of this is content. It is a fairly detailed activity record. Whether the
sequence number and epoch need to be in clear at all (they could be encrypted
under a header key, as in other ratchets) is worth asking.

### R-11. Inline diffs barely fit in a push

A push payload is about 4 kilobytes. An envelope is base64 in it, the event is
JSON in the envelope, and inline hunks are base64 again in that JSON. Padding
rounds up to 512 bytes. With the example approval event (about 900 bytes of
JSON), roughly 1.2 kilobytes of raw diff is the most that still fits in five
blocks; the design notes assumed 3 kilobytes. See the size table in
[05-phone-api.md](05-phone-api.md#push-payloads).

Either the push is treated as a signal and the phone always fetches, or the
inline limit is set from this arithmetic, or the event encoding changes.

### R-12. Live Activity state is not authenticated

By design it is cleartext. It is also unauthenticated: the relay or the push
service can show "done" for an agent that is waiting, or the reverse. The app
should never let a user act on it without a decrypted event behind it. A
signed state would not help, because no app code runs to verify it.

### R-13. What pairing binds, and what it does not

- The prologue binds the slot, the workstation identifier and the identity
  key. It does not bind the relay URL, the link version or the label. Someone
  who can alter the QR code can replace all of it, so binding more would not
  stop that attacker; binding the relay URL and version would still make the
  handshake fail on accidental mismatch and costs nothing.
- The identity key is bound and then never used by the phone (N-4). Binding it
  only pays off once the phone verifies something with it.
- The handshake is one message. The phone gets no cryptographic confirmation
  that the workstation completed it until the `paired` envelope arrives.
- Past sessions stay safe after a later theft of the phone's long-term
  agreement key **only if** the workstation really deleted the pairing private
  key and the phone its ephemeral key. That is why G-4 matters.

### R-14. Device identifiers are chosen by phones

`device_id` comes from the phone, inside the handshake payload. Nothing makes
it unique. The workstation must refuse one it already knows (R-2), and the
relay must scope identifiers to an account or refuse duplicates; otherwise one
phone's registration could displace another's push tokens. Should the
workstation or the relay assign the identifier instead?

### R-15. The relay decides who is revoked on its side

`device.revoked` and the `devices` list in `hello_ack` come from the relay.
They can only reduce delivery, never add trust, as long as the workstation
treats its own device list as the one that counts. The specification says so
in [02-relay.md](02-relay.md); the daemon has to be written that way.
