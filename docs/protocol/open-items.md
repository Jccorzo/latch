# Open items

This file lists what version 0 of the protocol does not settle, where the code
differs from the design notes it was written from, gaps found in the reference
crates while writing this specification, and a first review of the design.

Nothing in this file is part of the protocol. An item moves into the numbered
files when the code defines it, and is then listed under
[Settled](#settled) with one line on what was decided.

- [Part 1: not settled in version 0](#part-1-not-settled-in-version-0) (N)
- [Part 2: where the code differs from the design notes](#part-2-where-the-code-differs-from-the-design-notes) (D)
- [Part 3: gaps found in the reference crates](#part-3-gaps-found-in-the-reference-crates) (G)
- [Part 4: review](#part-4-review) (R)
- [To confirm](#to-confirm): choices made while building a decided change,
  which the owner of the protocol has not yet confirmed
- [Planned](#planned): decided, and not built in this version
- [Settled](#settled): items from the parts above that have been decided

The finding that most needs a decision before anyone builds further:

1. [R-9](#r-9-no-recovery-after-a-key-is-copied): a session cannot heal
   after its keys were copied (re-keying is [planned](#planned), not
   built). Whoever copied them reads every later message. They can no longer
   write one: messages from the workstation are signed by its identity key
   (see [Settled](#settled)).

---

## Part 1: not settled in version 0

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
- A blob is not padded. Its stored size is the plaintext size plus 40, so the
  relay learns the exact size of every large diff.
- Not defined: how long the relay keeps a blob, and whether a blob is
  deleted when its event is resolved or expires. (The largest blob is now
  defined: `BLOB_MAX_BYTES`.)
- The download is now defined
  ([05-phone-api.md](05-phone-api.md#get-v1blobsblob_id)): a signed `GET` that
  answers the stored bytes. The upload is still open.

### N-8. Phone requests that are not defined

Settled since the first draft: the answers and status codes of every phone
request, the error body, the push-token request, the blob download, and how a
phone gets a long list in parts (see [Settled](#settled)). Still not defined:

- how many entries a page of `GET .../events` holds. That there are pages,
  which entries they hold, how a phone learns that there are more and what a
  later `after` removes is settled
  ([05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq));
- how a phone removes itself. How it learns that a relay does not know it any
  more is settled ([05-phone-api.md](05-phone-api.md#after-a-401));
- the size limits of the request bodies. The reference relay has numbers
  (N-12); the specification has none;
- whether a phone request should ever be answered `quota_exceeded`. The
  status is fixed (429); nothing gives that answer today.

### N-9. Delivery of the `paired` message

`WorkstationMessage::Paired` is "the first message of a session". The
reference workstation sends it with `event.send`, which needs an
`event_id`, a `kind`, an `urgency` and an expiry time. `message.send` would
fit better, and a relay need not take it. The code does not say
which values the `paired` message uses, or whether it counts against a quota.

Related: `GET .../events` is the request that tells a phone `paired: false`
or `true`, so the relay must accept signed requests from a device the
workstation has not accepted yet, using the `auth_key` from the unsigned
pairing request. The module documentation says requests are signed "after
pairing"; it has to mean "after the pairing request".

### N-12. Relay policy with no numbers

The types carry these values; nothing says what they are or bounds them:

- how long a pairing slot lives, how many a workstation may hold, and limits
  on requests to a slot;
- the length of the challenge nonce;
- what one "push" is for the quota (per event, per device, per delivery
  kind), and whether `paired` and `background` deliveries count. That an
  update of the card never does is settled;
- the largest frame, envelope and number of deliveries in one `event.send`;
- how long the relay keeps an undelivered event, and whether it may drop one
  before or after `expires_at_unix_ms`;
- how many unacknowledged decisions a relay keeps for one workstation in
  all. How many of one device for one event, and until when, is settled (see
  [Settled](#settled), "Decisions are acknowledged");
- how many messages in a day a relay takes above the 200 for each device and
  direction that it has to;
- whether frames are answered in order, what happens to frames sent before
  `hello_ack`, and whether an `error` closes the connection;
- the meaning of `ping.t` and `pong.t`;
- the WebSocket subprotocol, if any;
- which form of the pairing link goes into the QR code.

The reference relay in this repository makes its own choices on several of
these. They are that relay's behaviour, not the protocol, until written here.

### N-14. Pattern grants

Settled: grants come from the workstation, and a decision carries one of the
event's suggestions unchanged (see [Settled](#settled)). The pattern syntax
stays the workstation's own on purpose: a phone shows a pattern and never
reads it. What is left is under
[To confirm](#c-6-to-confirm-the-numbers-and-scopes-of-pattern-grants).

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
countdown by its own clock. `server_time_unix_ms` is used for a warning only:
a workstation whose clock is more than five minutes away from it says so in
its log and in `latch status`.

Settled: one allowance, five minutes (`MAX_CLOCK_SKEW_MS`), for the
timestamp of a phone's request, for a decision dated before its event, and
for both ends of a command's life. Not defined: whether the workstation
should measure its offset from the relay, and whether a phone should show
its countdown by the workstation's clock.

### N-20. Answers in the local protocol

`latch_proto::local` defines requests and results as two independent lists.
Which result answers which request is by name and by comment only. Not
stated: whether `hello` must come first, and whether the pairing requests
must share a connection. (The answer to `pair.confirm` with `accept: false`
is now stated: `ok`.)

(Settled: a `gate` may carry a `withdraw_key` chosen by the client, and
`withdraw` takes back the request with that key while the `gate` still waits.
An event can be taken back only by the caller that raised it:
[06-local.md](06-local.md#who-may-withdraw).)

---

## Part 2: where the code differs from the design notes

The crates were written from design notes that are not published. Where they
differ, the code is the protocol. Each difference is recorded so that someone
holding the notes is not misled.

| # | Topic | Design notes | Code |
|:--|:--|:--|:--|
| D-1 | Workstation identity key | Signs events, so that the phone knows their origin | Signs the relay login, "session broken" notices and every message to a phone, not only events (see the Settled table) |
| D-2 | Workstation agreement key | A long-term X25519 key in the keychain | None. The workstation's only X25519 key is the single-use pairing key |
| D-3 | Pairing secret | 128 bits | 256 bits (32 bytes) |
| D-4 | Contents of the QR code | Slot, the workstation's public keys, secret, relay host | Version, relay base URL, slot, workstation identifier, label, pairing public key, secret, identity public key, optional referrer |
| D-5 | Compression | Every message is compressed before padding | Compression byte 1, a DEFLATE stream, used only where it makes a message fit in its push (C-13) |
| D-6 | Inline diff | One field holding zstd-compressed, base64 hunks | `inline_hunks` with `encoding: text` and the diff as a JSON string; the envelope around it is what may be compressed |
| D-7 | Re-keying | The root is re-established at least every 30 days and when the app comes to the foreground | No re-keying, by decision ([Planned](#planned)) |
| D-8 | Skipped keys | Kept for a bounded time | Kept until used or pushed out by count (256). No time limit. A receiver may jump up to 65536 numbers ahead |
| D-9 | Kill | A message from phone to workstation in its own right | Both: a command, `STOP`, for any session at any time, and the decision kind `KILL` for `LOOP_DETECTED` |
| D-10 | Capabilities | `can_steer`, `can_edit_args`, `can_cancel` | Those three and `can_block` |
| D-11 | Absent fields in JSON | Examples write `null` | Absent optional fields are left out, except the two hashes; `null` is accepted on input |
| D-12 | Envelope header | Version, suite, workstation, device, sequence | Version, suite, direction, epoch, sequence. The identifiers are in the associated data, not in the envelope |
| D-13 | `hello` | Fields `pubkey`, `sig`; signature over nonce and relay host | Fields `identity_key`, `signature`, optional `client`; signature over a label, the nonce, the relay host and the workstation identifier |
| D-14 | `hello_ack` | Account, tier, quota, features, server time | Also `devices` |
| D-15 | Pairing frames | `pair.init`, `pair.slot`, `pair.completed{slot_id, device}` | `pair.completed` also carries `handshake`. `pair.accept` and `pair.reject` are new, as are `request_id` fields |
| D-16 | `event.send` | One `ciphertext`, a list `devices`, `la_state`, kind `liveactivity` | `deliveries`: one envelope per device. The state of a Live Activity is in none of its fields: it is encrypted, in the frame `live_activity.update` |
| D-17 | Other frames | — | `event.accepted`, `device.revoked`, `error`, `ping`, `pong` are in the code and not in the notes. `blob.request` has `request_id` and names its hash `ciphertext_sha256` |
| D-18 | Phone requests | Five requests, each signed with the device key | Five requests. The pairing request is not signed. The signing key is a separate Ed25519 request key, not the decision key (N-8) |
| D-19 | Phone agreement key | Decrypts envelopes in the notification extension | Used once, as the static key of the pairing handshake. Envelopes are opened with the session's chain keys |
| D-20 | Decision validity | Signature, both hashes still matching what is pending and on disk, before expiry, event not used before, biometric for high risk | `check` covers signature, hashes equal to the event's, expiry and biometric, and adds target, accepted kind and completeness. "Not used before" and "still matches the disk" are left to the caller |
| D-21 | What the relay sees | Account, workstation, device tokens, event identifier, urgency, expiry, ciphertext | Also delivery kind, whether a card is needed and when its state changes, the envelope header (direction, epoch, sequence number), each device's request key, and the handshake message |
| D-22 | Limits per device class | Some device classes may approve only lower-risk actions | No such field or rule. `platform` is `ios`, `android` or `test` |
| D-23 | Slot lifetime | Five minutes | Whatever `pair.slot.expires_at_unix_ms` says (N-12) |
| D-24 | Event lifetime | Thirty minutes | Whatever the workstation writes in `expires_at_unix_ms` |
| D-25 | Push payload | A custom object with named fields | `latch_proto::push::PushBody`: seven members with one-letter names, all strings |
| D-26 | Inline diff budget | 3 kilobytes of hunks fit in a push | With compression, often: it depends on the diff. A patch of up to 8,192 bytes may be inline (`INLINE_PATCH_MAX_BYTES`); see the Settled table |

---

## Part 3: gaps found in the reference crates

Found while writing the specification and the vectors. Each entry says what
was observed and what change is suggested. G-1, G-3, G-4 and G-7 have since
been fixed in the crates and are listed under [Settled](#settled); what is
left of G-5 is below.

### G-2. The JSON text check depends on build features of `serde_json`

`latch_proto::json_text::check` reads a text with `serde_json`. If any crate
in the same build enables `serde_json`'s `arbitrary_precision` feature,
numbers are handed to the check in another form: a number too large for a
double (`1e400`) would be accepted, and a number would count as one level of
nesting. Cargo unifies features across a workspace, so a dependency added
elsewhere can do this without touching `latch-proto`. The cases
`number_too_large` and `deepest` in `vectors/action-digest.json` fail if that
happens, which is the only guard. Hashes and signatures are not affected:
they cover the text, whatever a parser makes of it.

*Suggested:* a scanner for JSON text written for this purpose, with no
dependency on a parser's features.

### G-3. `verify_signature` accepts a compressed decision key

Pairing now refuses a `decision_key` that is not a 65-byte uncompressed point
(see [Settled](#settled)). `latch_crypto::decision::verify_signature` and
`check` still take any SEC1 encoding of a valid point as the stored key, a
33-byte compressed point included. A workstation never stores one, because
pairing would have refused it, so this is harmless and inconsistent.

*Suggested:* have `verify_signature` call `validate_decision_key`, so a key
in another form is `key` there and `bad_signature` in `check`.

### G-5. Length limits in the pairing link

The link parser is strict about the relay URL and the identifiers now (see
[Settled](#settled)). It still has no length limits:

- the label `n` and the name `ref` are free text of any length. A phone shows
  the label to the user, so a hostile QR code can put a screen of text there;
- the link as a whole has no maximum length;
- a relay URL may have a path of any length.

*Suggested:* cap `n` at 64 characters and `ref` at 32 after decoding, refuse
control characters in both, and cap the whole link at 2048 bytes. Until then a
phone app SHOULD cut the label for display and MUST NOT show control or
text-direction characters from it.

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

One part of this item is settled: an attacker who saw the QR code and
controls the relay can no longer search for a handshake that gives the same
code as the user's phone, because the code now depends on a value the
workstation reveals only after the handshake is fixed
([01-pairing.md](01-pairing.md#what-this-defends-against)). What follows is
what remains.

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

### R-4. What the decision check leaves open

- **Steering needs no biometrics.** `STEER` and `REQUEST_CHANGES` put text
  from the phone into an agent's context, line comments included. That text
  is an instruction. They
  are accepted with `user_presence: device_unlocked` at any risk level,
  because only `REVERT` and the kinds that "let the action run" need
  biometrics.
- **Pattern grants outlive the check.** Settled as far as the protocol goes:
  a grant is one the workstation suggested, lasts 900 seconds unless the
  workstation's owner configured more, and never covers more risk than the
  event it came from (see [Settled](#settled)). It is still a rule that
  approves later commands with no one present; that is what a grant is.
- **`nonce` does nothing.** It is only measured. Single use comes from the
  envelope's sequence number and from what a workstation does today: it
  takes one accepted decision for an event. Either give it a job (remember
  nonces) or remove it. `decided_at_unix_ms` has a small one: a decision
  dated more than five minutes before its event is refused.
- **`EDIT_ARGS`** binds the new arguments by signature and the old action by
  hash. The user saw the old action and typed new arguments; nothing binds
  what the phone displayed.
- **No decision by a device after it is revoked** is the caller's job too: the
  check takes whatever key it is given.

### R-5. `user_presence` is self-reported

Decided: one key, one approval. A device has one decision key, and it signs
every decision. A second, hardware-gated key for `biometric` decisions was
considered and is not part of the protocol.

So this is a known limit, not something a later version is expected to
close on its own: `user_presence` is a field the phone app fills in. It is
signed with the decision, so it cannot be changed afterwards, but the
workstation learns "the app says a biometric check happened", not "a check
was enforced". Code that runs as the app, without the user, can claim
`biometric`. A reader of this specification must not take a `biometric`
decision as proof that a person was present.

What the rule still gives: one place that says what each decision needs
(`latch_proto::event::required_presence`), applied the same way by the phone
before it signs and by the workstation before it acts, and no decision at
all from a locked phone.

Not designed: attestation of the phone's key or of the app (App Attest and
DeviceCheck on iOS, key attestation on Android), which is what it would take
to say more.

### R-6. Signed requests can be repeated for five minutes

A phone request is signed over method, path, time, device and body hash. There
is no nonce and no counter, so the same request is valid again until its
timestamp is five minutes old. Repeating one is harmless for each request
defined so far: a poll and a blob download change nothing; a decision
envelope and a "session broken" notice are refused or ignored the second
time by the workstation; and a push registration is ordered by its
timestamp, so that an old one sent again cannot replace a newer one (see
[Settled](#settled)). A phone's message has an identifier: the relay stores
it once, and the workstation could not open it twice. A future request that
changes state would need its own rule.

The host is not signed either, unlike the workstation login. A request signed
for one relay is valid at any relay that knows the same device and key.

Questions: add the relay host and a per-device counter or nonce?

### R-7. What is left of unknown values

Since protocol version 1 the enumerations a newer peer is most likely to
extend are open: a receiver keeps a value it does not know and never fails
on it ([00-conventions.md](00-conventions.md#open-enumerations)). Left open:

- **No version or feature exchange between phone and workstation.** A
  workstation cannot know which event types a phone can show before it sends
  one. An older phone shows a generic notice and offers no decision, so the
  workstation must not depend on an answer to a new type. The `paired`
  message is the natural place for such an exchange.
- **Enumerations that are still closed and could be opened:** the `kind` and
  `urgency` of a delivery as the relay reads them, the push `service` and
  `environment`, the reason of a refused
  decision, and the notices and error codes of the local protocol. A new
  value of any of them needs a new version.
- **The unknown text is not limited.** Except for a device platform, which
  must be an identifier, an unknown value is any string. An implementation
  that shows one treats it as untrusted text.
- **A relay that answers every unknown frame with `error`** lets a newer
  workstation learn that a frame was not understood, but the `error` frame
  has no `reference` then, so the workstation cannot tell which frame it
  was when it sent several.

### R-9. No recovery after a key is copied

The ratchet moves forward only by hashing. Someone who copies a chain key once
can derive every later key in that direction. Both chain keys are stored on
both devices. On the phone the stored session must be readable by the
notification extension while the phone is locked, so it cannot sit behind a
biometric check.

A copied session does not let an attacker forge a decision (that needs the
decision key), and it does not let them show false events: every message
from the workstation is signed by its identity key, and a phone reports one
that is not
([03-envelope.md](03-envelope.md#messages-from-the-workstation-are-signed)).
It lets them read every later event, and with relay access send envelopes
the workstation accepts as coming from the phone (which then fail the
decision signature).

Re-keying with fresh key agreement would bound this. It is decided that this
version has none ([Planned](#planned)); the only recovery is to revoke the
device and pair again.

Related: skipped keys have no time limit. A relay that withholds one envelope
leaves its key on the device until 256 later skips push it out, which may be
never. That key can still open the withheld envelope if the device is
compromised later.

### R-10. Metadata the relay sees

Beyond what any relay must know to route:

- sequence numbers and direction are in clear, so the relay counts messages
  per session exactly;
- `event_id` appears in clear on the event and on the decision, so the relay
  knows how long each decision took and which were never answered;
- `urgency` and `kind` approximate the risk level and type of every event;
- envelope sizes step by 512 bytes, which separates a short approval from one
  with a diff; blob sizes are exact;
- while a phone wants the card, the times of `live_activity.update` show
  roughly when agents work, also when they ask nothing. What they say is
  encrypted and has always the same length;
- a phone's message that is not a decision is a stop today, so the relay
  knows that the user stopped something, when, and how long the workstation
  took to answer. It does not learn which agent. A `message.send` with
  `alert` tells it that a decision or a stop was refused.

None of this is content. It is a fairly detailed activity record. Whether the
sequence number and epoch need to be in clear at all (they could be encrypted
under a header key, as in other ratchets) is worth asking.

### R-12. What a stolen card key opens

The state that a phone shows on its lock screen is encrypted and authenticated
with a key that both sides hold, and that moves on once a day by a one-way step
([03-envelope.md](03-envelope.md#the-key-moves-on)). A stolen key opens nothing
from before its step. Four things are left:

- **A day, and not a message.** The states of the present step can be read by
  whoever recorded them and takes the key, and those can hold commands. On the
  phone the step lasts until the app has opened a state of the next one, so
  longer than a day when the app does not run.
- **What comes after can be read too.** A chain in one direction does not lock a
  thief out again. New random bytes in each step would, and would need a message
  from the phone that both sides count alike. Pairing again does it today.
- **The key lies in a file on an iPhone**, not in the keychain, because the
  extension that draws a Live Activity is refused the keychain.
- **No signature by the workstation.** A thief of the key who also controls the
  relay can write states. They cannot get another action approved, and they can
  show a lower risk than an action has. A signature costs 64 bytes in each form.
  The room for them is not there: 86 bytes of the push are unused, and five need
  430 characters. So it would mean a full form about 260 bytes shorter, or one
  workstation less.

### R-13. What pairing binds, and what it does not

- The prologue binds the slot, the workstation identifier and the identity
  key. It does not bind the relay URL, the link version or the label. Someone
  who can alter the QR code can replace all of it, so binding more would not
  stop that attacker; binding the relay URL and version would still make the
  handshake fail on accidental mismatch and costs nothing.
- The identity key is bound, and the phone verifies every message of the
  session and every "session broken" notice with it.
- The handshake is one message. The phone gets no cryptographic confirmation
  that the workstation completed it until the `paired` envelope arrives.
- Past sessions stay safe after a later theft of the phone's long-term
  agreement key **only if** the workstation really deleted the pairing private
  key and the phone its ephemeral key. That is why an offer is single use
  (see [Settled](#settled)).

### R-15. The relay decides who is revoked on its side

`device.revoked` and the `devices` list in `hello_ack` come from the relay.
They can only reduce delivery, never add trust, as long as the workstation
treats its own device list as the one that counts. The specification says so
in [02-relay.md](02-relay.md); the daemon has to be written that way.

---

## To confirm

Each item here is a choice that had to be made to build a change that was
decided. The conservative option was taken and is what the code, the text and
the vectors say. The owner of the protocol confirms it or changes it.

### C-1. To confirm: `too_far_ahead` as a reason for a "session broken" notice

A party sends a notice for two failures: `unknown_session` and
`too_far_ahead` ([03-envelope.md](03-envelope.md#when-a-notice-is-sent)).
The second can be provoked by the relay, which can write an envelope header
with a real session identifier and a sequence number far ahead; the receiver
then signs a genuine notice and the other side marks a working pairing as
broken. The cost is one more pairing, and only the relay can do it, which can
already stop every message. Without `too_far_ahead`, a session whose
receiver fell more than 65,536 envelopes behind would fail with nobody told.
Chosen: keep it. The other choice is to send notices for `unknown_session`
only.

### C-2. To confirm: the rate limit for notices

At most one notice for a device in 10 minutes
(`SESSION_BROKEN_MIN_INTERVAL_MS` = 600,000), and a workstation remembers at
most 256 devices it holds no pairing with. Both numbers were chosen here.

### C-3. To confirm: the envelope version and the room left in a push

The session identifier is 16 bytes in every envelope header. The envelope
version byte went from 1 to 2 (the header layout changed; `PROTOCOL_VERSION`
stays 1). The largest envelope that fits in a push, five blocks, grew from
3,487 to 3,508 base64url characters. The smallest limit leaves room for 3,598
([05-phone-api.md](05-phone-api.md#size)), so a shorter identifier would not
let a sixth block in; 16 bytes was chosen so that two sessions never share
one by chance.

### C-4. To confirm: what counts as JSON text

Three choices were made for the text of `args` and `edited_args`
([00-conventions.md](00-conventions.md#json-text)):

- Any JSON value is allowed, not only an object. Tool arguments are objects
  in every harness seen so far; a rule that says so would be stricter, and
  would refuse a harness that passes something else.
- Nesting is limited to 64 levels.
- A number too large for an IEEE 754 double is refused, because the parser
  the reference crates use cannot read it. Every other number is accepted as
  text, also when a parser would read it inexactly (an integer of 30
  digits). The stricter choice is to refuse every number that a double does
  not hold exactly; it was not taken because it would refuse `0.1`.

### C-5. To confirm: line comments need `steer_text` as well

A `STEER` or `REQUEST_CHANGES` with line comments still needs a non-blank
`steer_text` ([04-decisions.md](04-decisions.md#line-comments)). It is the
stricter choice: the rule "these two kinds always carry text" stays as it
was, and no decision that was complete before is read differently. The other
choice is to accept comments in place of the text, so that a reviewer who
has said everything on the lines need not write a sentence above them. Two
more numbers were chosen with it and can move: at most 32 comments, and 2048
bytes of text in each (8192 in all).

### C-6. To confirm: the numbers and scopes of pattern grants

The decision was that grants come only from the workstation, with a lifetime
of 1 to 900 seconds unless the workstation's configuration raises the cap,
and a new scope `worktree`. These details were chosen with it:

- **Limits.** A pattern is at most 256 bytes and has no control characters;
  an event's first eight suggestions count. Both numbers can move.
- **Where the 900 seconds is enforced.** `check` cannot know a workstation's
  configuration, so it enforces two things: the grant is one the event
  suggested, and it is within the absolute limit of 28800 seconds. The cap
  of 900 is a rule for what a workstation suggests, and the reference
  workstation keeps it in one place (`grant_ttl_seconds` in `daemon.toml`,
  default 900, `0` for no grants). A phone therefore sees a longer lifetime
  only from a workstation whose owner asked for it.
- **A shorter lifetime is refused too.** A phone cannot shorten a suggested
  lifetime; it takes the suggestion as it is. This follows from "byte for
  byte" and keeps one rule. If phones should be able to shorten, the
  workstation can list several lifetimes; nothing else needs to change.
- **High-risk events.** The contract lets an event of risk `HIGH` suggest a
  grant (never `CRITICAL`), and the grant then covers actions up to `HIGH`.
  The reference workstation is stricter: no grant covers more than
  `MEDIUM`, so it suggests nothing for a high-risk command. Whether the
  contract itself should forbid suggestions on `HIGH` events is the open
  part; today it does not.
- **`repository` and `worktree`.** `worktree` is the working tree the action
  ran in; `repository` is every working tree of the same repository. The
  reference workstation suggests only `worktree` and `session`, and when it
  holds a `repository` grant it applies it to the same directory as a
  `worktree` grant, because it does not yet find a repository's other
  working trees. A workstation that suggests `repository` must apply it as
  defined.

---

### C-20. To confirm: the details of `decision.ack`

Decided: a relay stores a decision before it answers the phone and delivers
it again after every `hello_ack` until the workstation acknowledges it, the
event is resolved or expires, or the device is revoked. The relay numbers
the decisions, and the acknowledgement names the number
([02-relay.md](02-relay.md#decisionack-workstation-to-relay)). Chosen here:

- **Five unacknowledged decisions** of one device for one event. Enough for
  a person who answers again while the workstation is away, and few enough
  that a relay need not guard against them.
- **The number is the relay's, one counter for a workstation.** The
  reference relay uses one counter for all, which also orders decisions and
  phones' messages. A relay that restarts must not give a number twice while
  an old decision could still be acknowledged.
- **A refused and an unusable decision are acknowledged.** The
  acknowledgement means "do not deliver this again" and carries no verdict.
  The verdict travels encrypted, from the workstation.
- **A workstation acknowledges before it sends the result of a refused
  decision.**
- **An acknowledgement has no answer**, also when the relay does not know
  what it names.

What the reference daemon saves before it acknowledges: the session state
(before it reads the decision), and a grant the decision gave. An event that
waits for a decision lives in the daemon's memory only, so a daemon that
stops between the two has lost the event with or without the decision; the
decision that comes again then no longer opens, is acknowledged, and nothing
is done with it. The phone is not told. It says "not known" when the event's
time is over
([04-decisions.md](04-decisions.md#when-no-result-comes)).

### C-21. To confirm: how a phone learns that a stop is not understood

A phone is not told what its workstation can do. Today it finds out by
trying:

- a relay that does not know `POST /v1/devices/{device_id}/messages`
  answers 404 at once;
- a workstation that does not know commands gives no answer. Its relay is
  told nothing and keeps the message until its time is over. The phone gives
  up after the command's life and the allowance for clocks: fifteen minutes.

The other way is a list of features in the `paired` message or in every
event. It would let a phone hide the button. It was not built, because every
workstation of this version knows commands, and version 1 is a draft.

### C-22. To confirm: what a stop can and cannot overtake

- **An approval that the relay had** when the workstation logged in never
  overtakes a stop that the relay took later, before that login: the
  workstation reads everything the relay sends again before it looks at a
  decision, and looks for a stop once more before it answers a request.
- **An approval that is still on the phone** is not held back by the relay or
  the workstation. The phone does it: after a stop it sends no older decision
  of that session again
  ([04-decisions.md](04-decisions.md#when-the-user-takes-an-answer-back)). One
  that is on its way at that moment cannot be called back, and the phone waits
  for its result.
- **An action that policy allows runs without a connection.** A workstation
  that is offline, or that has just started and has not logged in yet, cannot
  know that a stop waits for it. Holding every action back until the relay
  was reached would stop all work whenever a network is down. So a stop
  reaches the session's next request *after* the workstation has read it.
- **Two seconds, or a tenth of the time the request may take, whichever is
  shorter**, is how long a request waits for the frames sent again. An agent
  whose hook has a short limit must not be answered too late.
- **An approval that was announced as `accepted` a moment before the stop
  was read** may not have let the action run: the stop is looked for last.
  The phone then has both, `accepted` for the event and `stopped` for the
  command. Both are true, and an app should let the newer one stand.
- **To verify:** what each harness does with `stop_run` for a sub-agent, and
  whether the sub-agent's requests name the session the user saw.

### C-23. To confirm: how long a stop lives

Chosen: ten minutes from the user's tap to the last delivery, with five
minutes for clocks at either end; one hour for a stop that waits for the
session's next request; half a minute in which a stopped session's further
requests are stopped too; twelve hours in which the phone can fetch the
result.

- The hour can surprise. A user stops an idle agent from the phone, walks to
  the computer and types the next task: the first request of that task is
  stopped, with a text that says so. The other choice, a short hold, would
  let an agent that thinks for ten minutes go on after "stopped at its next
  request". An app can show the hour, from `until_unix_ms`.
- There is no way to take a stop back.
- **These times are read from the computer's clock**, because they have to
  survive a restart of the workstation. A clock that is set back makes them
  longer, so the session is stopped for longer than half a minute. A clock
  that is set forward makes them shorter, and can end a stop that waits.

### C-24. To confirm: the numbers for results and messages

- A relay keeps a result for 24 hours, and takes one for ten minutes after
  the event's expiry. The workstation goes on sending it for the same ten
  minutes.
- A message lives 24 hours at the most. Ten messages of a device wait for a
  workstation that is away.
- At least 200 messages in a day for each device in each direction. A user
  who answers every request of a busy day wrongly does not reach it. The
  workstation waits and tries again when a relay answers `rate_limited`, so
  a result over the limit is late and not lost, for up to an hour.
- A workstation waits two minutes of connection for a backlog that does not
  end, then it refuses the decisions of phones that let an action run. Long
  enough for four tries of 30 seconds; short enough that a user who waits for
  an agent learns of it. A denial that comes in these two minutes waits with
  the others, so that decisions are read in the order of their arrival: the
  agent waits too, and nothing runs meanwhile.
- `accepted` is sent although the workstation could not write its own
  decision record: the record is for the user's later reading, and the
  action was released.

### C-25. To confirm: how often each side asks and sends

- A phone looks for the result of an answer after 250 milliseconds, then less
  and less often, and stops after two minutes
  ([05-phone-api.md](05-phone-api.md#when-a-phone-asks-after-an-answer-or-a-stop)).
  That is six requests in the first 16 seconds and about as many in the
  rest. Not measured with real users or over a slow network.
- A relay takes 200 frames at once from a workstation and then 100 a second.
  These are the numbers the reference relay had. The reference workstation
  keeps at most 1024 results, and needs about 40 seconds after a login to
  send that many.
- A relay does not close a connection for its frames below 2,000 at once. The
  reference workstation needs about 25 seconds to send that many, and only one
  with that much to send does.
- A relay that limits the results it takes for events it does not hold takes
  at least 200 in a day for one workstation. One that is refused goes out
  again until the event's expiry, or for ten minutes after the event ended
  when that is later. After that the phone says "not known".
- One try with the relay's time after a 401, and not more
  ([05-phone-api.md](05-phone-api.md#after-a-401)). A relay that has lost its
  data for a moment and answers 401 twice ends the pairing on the phone; the
  user pairs again.
- To verify: what iOS does with a `clear` in practice. The text follows
  Apple's documentation ([05-phone-api.md](05-phone-api.md#a-clear-may-never-arrive)),
  not a measurement.

## Planned

Decided, and deliberately not built in this version. Nothing here is open.

### Re-keying with an asymmetric ratchet

This version has no re-keying. Forward secrecy comes from the hash ratchet.
Recovery after a key was copied needs a new pairing, which creates new keys.
The `epoch` field of the envelope header stays reserved and is always 0
([03-envelope.md](03-envelope.md#epoch)).

An asymmetric ratchet, in which the two sides agree fresh keys as they
exchange messages, is planned for after the external review of the
cryptography. It needs: a key agreement key on the workstation that outlives
pairing (today its only X25519 key is used once, D-2), a rule for what
happens to skipped keys of an earlier epoch, and a new protocol version.

### C-7. To confirm: how the reveal value travels, and for how long

The decision was that the workstation commits to a random value in the
pairing link and reveals it after the phone's pairing message, "inside the
handshake's protected reply or immediately after it". These details were
chosen with it:

- **A frame, not a reply.** The handshake is one message from the phone and
  has no reply. The value therefore travels immediately after it, in a new
  frame, `pair.reveal`, and reaches the phone as `pairing_reveal` in the
  answer to its events request. It is sent in clear through the relay. That
  is enough: the value is public once the handshake is fixed, and the phone
  checks it against the link. This is the one new frame this change needed.
- **How long the relay returns it.** At least until the pairing is accepted
  or rejected; after that a relay may drop it or keep returning it. The
  reference relay keeps it for as long as the device exists.
- **No push.** The phone polls for the value. How often, and for how long
  before it gives up, is the phone's choice; the reference test phone asks
  every 50 milliseconds for up to 30 seconds.
- **A phone that restarts in the middle** has lost the code key and shows no
  code. The user can still confirm on the workstation, and the pairing then
  completes; the alternative, storing the code key, was not chosen.

### C-8. To confirm: the details of the WebSocket address

The decision was `/v1/ws?workstation_id=<id>`, a `hello` that must name the
same identifier, and a specified error and close code for a mismatch. These
details were chosen with it:

- **The error and the close code.** `error` with code `bad_request`, then
  close code 4001. No new error code was added, so that a workstation of
  this version reads the answer; 4001 is the first number of the range the
  WebSocket standard leaves to applications after 4000. Both can change
  before a release.
- **Before the signature.** The comparison is made before the signature is
  verified, and gives the same answer either way.
- **A missing or malformed name** is refused with HTTP 400 before the
  WebSocket exists, not with a close code.
- **Other parameters are ignored**, so that one can be added later. A
  workstation sends none.
- **Nothing is decoded.** The value is the identifier as written; a
  percent-escaped spelling of a valid identifier is refused.
- **Limits on sockets without a verified `hello`** are a SHOULD without
  numbers, like the rest of relay policy (N-12).

### C-9. To confirm: the details of signed messages

The decision was: events are signed by the workstation's identity key, with
a 64-byte Ed25519 signature inside the encrypted payload, over a labelled
input that binds the event to the session and the sequence number; every
message that leads the user to act is covered; the phone verifies before it
shows anything and reports a failure as a possible attack. These details
were chosen with it
([03-envelope.md](03-envelope.md#messages-from-the-workstation-are-signed)):

- **Every message is signed, with no exception by type**, including
  `paired`, `decision_result`, `command_result`, notices that take no
  decision, and types a phone does not know. The narrower reading (approval events only) would
  leave a type to downgrade to.
- **The signed fields.** The label `latch/v1/workstation-message`, then
  `workstation_id`, `device_id`, the session identifier, the epoch, the
  sequence number and the message. The two identifiers and the epoch are
  more than was asked for; they cost nothing on the wire.
- **The signature covers the message text, not the ciphertext.**
- **A failed check leaves the session unchanged**, so the number is not used
  up. The other choice (count the number as used) would let a forger make
  the workstation's own message for that number unreadable.
- **What the phone does after it reports.** It drops the envelope and keeps
  working. It does not revoke the pairing by itself and sends no "session
  broken" notice. Whether an app should stop using the pairing after the
  first forged message is left to the app.
- **The relay's entries of type `resolved` and its `paired` flag are not
  signed.** They are the relay's statements. The workstation's own word that
  an event is over is the signed `decision_result` such an entry carries.
- **The 64 bytes come out of the room in a push.** A message of at most
  2,491 bytes travels in its push without compression, where 2,555 would
  without the signature ([05-phone-api.md](05-phone-api.md#size)).

### C-10. To confirm: the details of push registration

The decision was: a new service `web_push` whose registration carries
`endpoint`, `p256dh` and `auth` in place of a token; a tagged form, so that
the fields of two services cannot be mixed; and a replacement that is safe
against a late retry, by a counter or a timestamp in the signed request.
These details were chosen with it
([05-phone-api.md](05-phone-api.md#put-v1devicesdevice_idpush-token)):

- **The timestamp, and the one already in the request.** The order is by
  `Latch-Timestamp`, which every signed request has and the signature
  covers. Nothing was added to the body and no signing input changed. A
  counter was the other choice; it needs state on the device that every
  process which can register must share, and it breaks after a restore
  from a backup.
- **410 `expired` for an older registration**, an existing code, in place
  of a new one. A phone that does not know the rule reads 410 as "do not
  send this again", which is right.
- **The same timestamp.** The same registration under the same timestamp is
  the same request again and is answered 204; another registration under
  the same timestamp is refused. Two different registrations made in the
  same millisecond are therefore not both taken; the device sends the one
  it wants again, a millisecond later.
- **A clock that was ahead.** A device that registered with a clock up to
  five minutes ahead is refused until its clock passes that time. The other
  choice, comparing with the relay's time of arrival, would not order two
  requests that swap places on the way.
- **The registration in the pairing request counts as time 0.** It is not
  signed and has no timestamp. Any signed registration replaces it.
- **A member of another service is refused**, not ignored. A member that no
  version defines is still ignored.
- **The endpoint rule**: `https` only, a DNS name of two labels or more, no
  address, no port at all, no user name, no fragment, at most 2048 bytes.
  No port is stricter than the browsers' push services need today (to
  verify: that none of them uses a port was not checked). A list of allowed
  hosts is left to the relay.
- **`p256dh` is checked for length and first byte, not for being on the
  curve.** `latch-proto` has no elliptic-curve code, and a relay finds a
  bad point when it encrypts.
- **`apns` and `fcm` keep optional tokens**, as before: a registration of
  those services with no token is valid and reaches nothing. Making `token`
  required would be the stricter choice.
- **A missing `push` in the pairing request** still means "no
  registration".

### C-11. To confirm: the body of a push

Decided: one body for the three services, with the envelope and only the
routing data the relay knows anyway. Chosen here
([05-phone-api.md](05-phone-api.md#the-body)):

- **Names of one letter, and every value a string.** Each byte of the body is
  a byte the envelope cannot have, and a data message of Firebase holds
  strings only. One form for all services costs two quotation marks for each
  number.
- **Three kinds.** `alert`, `background` and `clear`. `clear` is a kind of
  its own and not a `background` with a flag, so that a phone can take a
  notification away without opening or fetching anything.
- **`k` is open**, and a kind a phone does not know is handled as
  `background`.
- **`m` beside `e`.** A push may be about a message that is not an event. No
  such message is defined in this version; the member is there so that the
  first one needs no new version of the body.
- **The generic title and text** ("Latch", "Open Latch to see what is new.")
  are in English and written by the relay. A relay may write them in another
  language, within 256 bytes for the whole `aps` object.

### C-12. To confirm: one size for all push services

The limits taken for APNs and FCM (4,096 bytes each) are assumptions. An
envelope travels in its push up to 2,631 bytes, whichever service carries it
([05-phone-api.md](05-phone-api.md#size)).

- The smallest limit, that of APNs, decides for all. FCM and Web Push have
  room for 3,904 and 3,758 characters, which is still less than the 4,191 a
  sixth block needs, so a limit for each service would change nothing today.
- The workstation is not told which service reaches a device. It would learn
  something about the phone it does not need.
- What each service really accepts has to be measured by whoever runs a
  relay: with an envelope of 2,631 bytes, the longest values of the other
  members and an `aps` object of 256 bytes.

### C-13. To confirm: compression

Decided: a compressed form for the payload of an envelope, so that a diff of
ordinary size arrives inside its push. Chosen here
([03-envelope.md](03-envelope.md#compression)):

- **Raw DEFLATE**, and not zstd. The reasons and the numbers are in
  [03-envelope.md](03-envelope.md#when-a-workstation-compresses).
- **Only where it makes a message fit in its push.** A message that fits as
  it is, and one that has to be fetched either way, are sent as they are.
  The length of a compressed message says a little about its content, and
  padding to 512 bytes blurs that and does not remove it. Compressing every
  message would save traffic and tell the relay more.
- **For every message of a workstation**, by the same rule, and not for
  events only.
- **On by default**, with a setting to turn it off (`compress_events` in the
  reference daemon).
- **A phone does not compress**, although a workstation has to read the
  compressed form in that direction too.
- **The signature is not compressed**: it is over the message, and in the
  stream it sits in a block of its own. A signature over the compressed bytes
  would have saved the receiver from unpacking what nobody signed. It was not
  chosen, because the signature would then depend on how the message was
  sent. The limit that holds while unpacking is what protects the receiver.

### C-14. To confirm: how long a phone may take to fetch an event

Decided: **nothing is left out of an event to make it fit in a push.** An
event that does not fit, compressed or not, is sent whole; its push comes
without the envelope and the phone fetches it
([05-phone-api.md](05-phone-api.md#size)). The reason: a person never approves
something they could not see, and a diff that only the workstation has is
exactly that. The price is that the phone has to ask the relay before it can
show such an event. In the history of this repository, most diffs of up to
about 6 KB would fit compressed, next to a short command, and few longer ones.

To confirm, by measuring it on phones: how long the fetch takes on a slow
connection, and how long the system lets the app's code run before the
notification has to appear with its generic text. A phone that did not finish
in time shows the generic text and fetches the event when it is opened.

Chosen here:

- **Above the limit of an envelope the patch goes first**, and alone when that
  is enough. Only then do the arguments and most of the command give way to
  notes. A patch in a blob would leave the event whole; the reference daemon
  sends none yet.
- **An inline patch may be up to 8,192 bytes**, where the limit was 896. It
  is no longer derived from what a push carries, but from what an envelope
  does.
- **`text` in place of `plain`.** A workstation sends the diff as a JSON
  string. `plain`, in base64url, is still read, and is what an adapter built
  with `latch-embed` still hands to the daemon.

### C-15. To confirm: a browser is sent alerts only

A relay sends no `background` and no `clear` to a `web_push` registration
([05-phone-api.md](05-phone-api.md#browsers-web-push)), because a browser
expects every push to end in a notification. What each browser does with one
that does not was not measured. The price: a notification for an event that
was answered elsewhere stays until the web app is opened or polls. The other
choice is a visible notification that replaces the old one ("answered
elsewhere"), which interrupts the user for something they need not do.

### C-16. To confirm: the relay's Web Push key

Decided: a web app learns the key from the relay, and a registration says for
which key it was made. Chosen here
([05-phone-api.md](05-phone-api.md#a-subscription-made-for-another-key)):

- **`key_id` is the relay's own name for the key**, and not a hash of it. A
  relay may choose a hash. It never uses one name for two keys.
- **One present key.** A relay that changes its key refuses registrations for
  the old one from then on. It may go on sending with the old key to
  subscriptions it holds; nothing tells the web app that its subscription is
  old but comparing `key_id`, which it does when it is opened.
- **404 `not_found` for another key**, an existing code, and 400 for the same
  mistake in a pairing request, where 404 already means that the slot is not
  known.
- **The request is not signed**, so that a web app can subscribe before it is
  paired and register in the pairing request.
- **The order of the checks**: a body that is not valid is 400; then another
  key is 404; then an older request is 410. Neither 400 nor 404 changes
  anything, also not the time the relay compares with.
- **The key is checked for its form only** (65 bytes, the first `0x04`), as
  `p256dh` is.

### C-17. To confirm: registrations that name the app and the Live Activities

Decided: a registration says which app its tokens belong to, and carries the
tokens of the Live Activities. Chosen here
([05-phone-api.md](05-phone-api.md#pushregistration)):

- **`app_id` may be left out**, and then means the app the relay is
  configured for. Required would be the stricter choice.
- **At most 8 Live Activities**, each with an identifier that occurs once.
  The app sends the whole list each time. A request for each activity would
  be smaller, and would need an order of its own.
- **`live_activity_token` is refused**, not ignored, in a registration for
  any service: it is the one member of an earlier version that a device could
  still send in good faith and wait for in vain.
- **Tokens are checked for their characters and length only**: printable
  ASCII without a space, 1 to 4,096 bytes; `app_id` 155 bytes from a small
  alphabet. The numbers are generous guesses. The rule keeps a token from
  ending a header or leaving a path.
- **`activity_id` is an identifier** of this protocol. That the names
  ActivityKit gives fit was not checked; an app can choose its own.

### C-26. To confirm: the card

Decided: a phone can show how the agents are on its lock screen, encrypted on
both systems, and can answer the first question there. Chosen here
([05-phone-api.md](05-phone-api.md#the-card)):

- **Two forms of each state**, 1197 and 301 bytes. One form of one length would
  have to be the short one, because a push to an iPhone has room for five
  workstations: then no question fits, and no answer from the card. Or it would
  have to be the full one, and then the card stands for two workstations. The
  price is that every update carries both.
- **1152 bytes for the full form.** With four short ones, 3754 of the 3840 bytes
  are used that a push leaves. Apple's limit of 4096 and the 256 bytes for the
  rest are assumed, as in C-12.
- **The full form goes to the workstation whose event waits longest.** The relay
  knows that already, so choosing tells it nothing. With questions on two
  workstations the card asks one and counts the other.
- **The numbers**: 10 minutes between two states at the most, a `ping` every 30
  seconds, away after 90, a state kept for an hour, 30 updates in a minute. None
  was measured with a real push service.
- **The key moves on once a day, and a phone follows 4096 steps at once.** More
  often would close recordings sooner and cost a write of the device's file each
  time. The limit is far above what a phone can be behind in practice, and the
  work for it is a few milliseconds. A phone that is further behind, after eleven
  years, pairs again for its card.
- **The step is in clear**, so that no clock of the two has to be right. It tells
  a relay how long a pairing has been in use, which it knows.
- **Five minutes for a state from the future**, the same as for a signed request.
  A phone takes none from further ahead, and a workstation whose last state lies
  further ahead than that starts again from its clock. Without a limit, one hour
  with a wrong clock would hide every state of the hour after it.
- **The time of the last state is in a file of its own** (`card.json`), written
  before each update. When it cannot be written the card goes on: the time is only
  needed when the clock is set back and the daemon starts again.
- **Every list of devices is answered with an update**, also one that names the same
  phones as before. One list can stand for a phone that turned the card off and on.
- **No `APPROVE` where a text holds a character that nobody sees.** The list is
  the control characters, what Unicode calls default ignorable, and a few separators.
  It also refuses a joined emoji, which is harmless; that request is approved in the
  app.
- **The repository, the worktree and bypass mode are beside the digest**, not under
  it, as in an event. Whoever holds the card's key can lie about them.
- **A pairing from before has no card.** Another way would be to send a new key in
  an envelope, signed like every message. It would spare the user a new pairing.
  It would also need a second way to get a key, for a case that ends with the
  first pairing after this release, so it is left out.
- **To verify with Apple and Google**: how many updates in an hour get through,
  whether a card that a push starts has to ring, and how long Android holds back a
  message of priority `NORMAL`. Nothing was sent to either from this repository.

### C-18. To confirm: fetching one event, and long lists

Decided: a phone can fetch the one event a push left out, and learns from
the list that there is more. Chosen here
([05-phone-api.md](05-phone-api.md#get-v1eventsevent_id)):

- **The path does not name the device.** The signature does, as for a
  decision.
- **One answer, 404, for every event that is not there to fetch**: unknown,
  another device's, resolved, expired.
- **Fetching does not take the event off the list**, and does not move
  `after`. Together with the rule that a push never moves `after`, a phone
  gets some envelopes twice, and the second one fails with `replay`. The
  other choice, a phone that tells the relay which entries it has, needs
  another request.
- **`more` is left out when there is nothing more**, and a phone asks again
  with the highest `seq` of the answer. No page number and no size: the
  relay chooses.
- **A push about a message** (`m`) without its envelope leads to the list.
  There is no request for one message.

---

## Settled

Items from the parts above that have been decided and are now in the code,
the specification and the vectors. Each line says what was decided and where
it is written.

| Item | Decided | Where |
|:--|:--|:--|
| G-1. Fixed-input entry points | `Session::from_chain_keys`, `blob::seal_with` and `ids::encode` exist, public and hidden from the documentation, for test vectors only. The vectors use them, and there is now a vector file for identifiers | `vectors/identifiers.json`, `vectors/blob.json` |
| G-3. Keys in the device description | The workstation refuses a pairing whose `decision_key` is not a 65-byte uncompressed P-256 point on the curve, or whose `auth_key` is not a 32-byte Ed25519 point of full order. The error is `device_key`, distinct from `pairing_payload`. What is left is the new G-3 above | [01-pairing.md](01-pairing.md#what-the-workstation-checks-in-the-payload) |
| G-4. A pairing offer is single use | `PairingOffer::accept` takes the offer by value. An offer reads one handshake, pass or fail; after a failure the user pairs again | [01-pairing.md](01-pairing.md#keys-used-in-pairing) |
| G-5. The link parser | A link is refused when `s` or `w` is not an identifier, when the relay URL is not `https` (or `http` to the machine itself), has a user name, a query or a fragment, or has no real host; the web form needs a real host; the app form has no fragment. Length limits are still open (the new G-5 above) | [01-pairing.md](01-pairing.md#reading-a-link) |
| G-7. `can_block` | An `APPROVAL_REQUEST` whose adapter cannot block accepts `APPROVE` only, as an acknowledgement. `DENY`, `STEER`, `EDIT_ARGS` and `APPROVE_PATTERN` are not offered and are refused | [07-events.md](07-events.md#events-that-cannot-be-blocked) |
| N-8 (part). Answers and errors of phone requests | Successful writes answer 204 with no body. A refused request carries `ErrorBody` (`code`, `message`) and a fixed status per code: 400, 401, 404, 410, 413, 429, 500. There is no 403: revoked and unknown devices get 401. The push-token request and the blob download are defined; the download answers the raw bytes as `application/octet-stream`, with no redirect | [05-phone-api.md](05-phone-api.md#answers) |
| N-10. The form of `relay_host` | The host of the URL the workstation dials, in lower case, with `:port` only when the URL names a port that is not the default of its scheme. The relay uses its configured public URL, or the `Host` header it received, by the same rule | [02-relay.md](02-relay.md#the-relay-host) |
| N-11. Text of `Latch-Timestamp` | Plain decimal digits: no sign, no leading zero, no white space, at most 2^64 - 1. A relay refuses any other form with 401 | [05-phone-api.md](05-phone-api.md#request-signing) |
| N-14. Pattern grants come from the workstation | An event lists the grants its workstation will give (`suggested_grants`). An `APPROVE_PATTERN` decision carries one of them, byte for byte in the signed encoding; any other grant is refused with `invalid_grant`, and an event without suggestions does not accept the kind. A grant lasts 1 to 28800 seconds, 900 at most unless the workstation's configuration says more; its pattern is not blank, at most 256 bytes, without control characters; its scope is `session`, `worktree` or `repository`. A phone neither builds nor changes a grant | [04-decisions.md](04-decisions.md#pattern_grant), [07-events.md](07-events.md#suggested_grants) |
| R-4 (part). What a grant covers | A grant never lets an action of more risk than the event it came from run, and never one of risk `CRITICAL` or above. An event of risk `CRITICAL` or above suggests none. The workstation keeps the risk with the grant | [04-decisions.md](04-decisions.md#pattern_grant) |
| R-4 (part). Extra fields in a decision | Each of `steer_text`, `pattern_grant` and `edited_args` is required or refused for each kind; none is optional. A decision with a field its kind does not use is refused with `unexpected_field` | [04-decisions.md](04-decisions.md#fields-by-kind) |
| R-7. Unknown values | Event types, risk levels, hunk encodings, device platforms, error codes, the frame types in both directions and the message types in both directions are open: a receiver keeps a value it does not know, writes it back unchanged, and never fails on it. An unknown risk level counts as above `CRITICAL`; an event of an unknown type accepts no decision; an unknown frame or message is ignored; an unknown error code means "refused, reason not known". The decision kind stays closed. `web` is a device platform. What is left is the new R-7 above | [00-conventions.md](00-conventions.md#open-enumerations) |
| N-1. Re-keying | Decided, not built: no re-keying in this version. Forward secrecy comes from the hash ratchet; recovery after a key compromise needs a new pairing; `epoch` is reserved and must be 0. An asymmetric ratchet is listed under [Planned](#planned) | [03-envelope.md](03-envelope.md#epoch) |
| R-8. A long gap no longer ends a session | A receiver accepts an envelope up to 65536 numbers ahead (`MAX_GAP`) and keeps keys for the 256 highest skipped numbers (`MAX_SKIP_STORED`). An older skipped envelope fails with `too_old` and the session carries on. A jump costs at most about 66,000 HMAC computations | [03-envelope.md](03-envelope.md#sequence-numbers-late-messages-and-limits) |
| R-8. Sealing without committing | `Session::prepare_seal` builds an envelope without changing the session; `Session::commit_seal` advances the chain and refuses an envelope that is not the next one (`not_next`). A sender commits only after the relay took the message and sends the same bytes again until then. `seal` is prepare and commit together | [03-envelope.md](03-envelope.md#when-to-commit) |
| What presence each decision needs | One function, `latch_proto::event::required_presence(event, kind)`: at least `device_unlocked` for every decision, `biometric` for `REVERT` and for a kind that lets an action of risk `HIGH` or above run (no risk level counts as `HIGH`, an unknown level as above `CRITICAL`); an acknowledgement needs `device_unlocked` only. One decision key per device signs every decision; that presence is the app's own claim stays a known limit, R-5 above | [04-decisions.md](04-decisions.md#user_presence) |
| R-4 (part). Acknowledging a notice | The `APPROVE` of an acknowledge-only event never needs `biometric`, whatever the risk (`Event::requires_biometric`) | [07-events.md](07-events.md#events-that-cannot-be-blocked) |
| R-4 (part). `edited_args` that is null | Refused by the check when the text of `edited_args` is the value `null`: `incomplete` on `EDIT_ARGS`, `unexpected_field` elsewhere | [04-decisions.md](04-decisions.md#fields-by-kind) |
| R-14, R-2, G-6. Device identifiers | A device identifier is derived from the device's `auth_key` (`dev_` and 40 hex characters of a labelled SHA-256), and a phone makes a new key for every pairing. The workstation, the relay and the phone each check an identifier against its key wherever they learn both; a mismatch is refused (`device_id` at pairing, `bad_request` at the relay). A relay refuses an identifier it already has, so a device's queue belongs to one workstation. The workstation refuses a pairing whose relay copy differs from the payload. `replaces_device_id` lets a phone that pairs again have its earlier entry removed, after the user confirms | [00-conventions.md](00-conventions.md#device-identifiers), [01-pairing.md](01-pairing.md#pairing-again) |
| A check without the signature | `decision::check_unsigned(event, decision, device_id, now)` runs every rule but the signature; `check` is built on it, and the phone binding uses it before asking for a signature | [04-decisions.md](04-decisions.md#the-check-without-the-signature) |
| N-13. The phone learns what became of its decision, and that an event is over | One message, `decision_result {event_id, outcome, reason?, event_over, decided_by?}`. When an event is over every device it was sent to gets one with `event.resolved` (`deliveries`), which reaches the phone as an entry of type `resolved` in the one list of the events answer. A decision that was refused while its event goes on waiting is answered to its device alone, with `message.send` and an alert. The event type `EVENT_RESOLVED`, the message `decision_refused` and the list `resolved` are gone: there is one way left. What was chosen in building it is C-24 under [To confirm](#to-confirm) | [04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision), [02-relay.md](02-relay.md#eventresolved-workstation-to-relay), [05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq) |
| Identifiers (was "nothing checks their shape") | One rule for every identifier: 1 to 64 characters from `A-Z a-z 0-9 _ - .`, not `.` or `..`. Exported as `latch_proto::ids::is_valid_id` and applied by the link parser, the workstation, the reference relay and the test phone | [00-conventions.md](00-conventions.md#identifiers) |
| R-11. Inline diffs barely fit in a push | A diff travels as text and not as base64, and an event that is too long for its push is compressed. A diff of up to about 3.9 KB then usually fits, where the limit was 896 bytes. `INLINE_PATCH_MAX_BYTES` is 8,192, a ceiling that no longer comes from what a push carries. The limits of the services are still marked "To verify" (C-12, C-14) | [05-phone-api.md](05-phone-api.md#size), [07-events.md](07-events.md#diff_summary) |
| N-3. Compression | Compression byte `1` is a raw DEFLATE stream whose output is the payload: 1 to 65,536 bytes, with the limit kept while unpacking. A workstation uses it only where it makes a message fit in its push, because the length says a little about the content. What was chosen in building it is C-13 under [To confirm](#to-confirm) | [03-envelope.md](03-envelope.md#compression), `vectors/envelope.json` |
| N-7. The push payload | One body for APNs, FCM and Web Push, where it sits in each, what a relay sets for each kind and urgency, and the one length that decides whether an envelope travels inside. A browser learns the relay's key with `GET /v1/push/web-key` and is sent alerts only. What the services accept is assumed and marked "To verify". The choices are C-11, C-12, C-15 and C-16 | [05-phone-api.md](05-phone-api.md#push-payloads), `vectors/push-body.json` |
| N-8 (part). How a phone learns that it was removed | From a second 401. Every answer of a relay carries `Date`, readable for a page of another origin. After a 401 the phone signs once more with that time; a second 401 means that this relay does not know the device any more. There is no error of its own for it, and a relay keeps no memory of removed phones | [05-phone-api.md](05-phone-api.md#after-a-401) |
| N-8 (part). One event, and long lists | `GET /v1/events/{event_id}` returns one event the relay holds for the device. The events answer has rising `seq` and says `more` when there is more. `after` moves only with that answer, never with a push. The choices are C-18 | [05-phone-api.md](05-phone-api.md#get-v1eventsevent_id) |
| R-12 (part). The state of the card is encrypted, with a key that moves on | It was cleartext and not authenticated, because the design took it that iOS runs no code of the app for a Live Activity. It does, so the state is sealed for each device. What is left is the new R-12 above, and what was chosen is C-26 | [05-phone-api.md](05-phone-api.md#the-card), `vectors/card.json` |
| Push registration: the app, the Live Activities, the relay's key | `apns` and `fcm` carry `app_id`; `apns` carries `live_activity`, with the token that starts one and at most 8 that update one; `web_push` carries `key_id`. Tokens are printable ASCII without a space, at most 4,096 bytes. The choices are C-16 and C-17 | [05-phone-api.md](05-phone-api.md#pushregistration), `vectors/push-registration.json` |
| N-6 (part). Blob size | `BLOB_MAX_BYTES` = 5,000,000, and `BlobRef.size` is the stored size (nonce, ciphertext, tag). Upload, lifetime and associated data are still open in N-6 | [07-events.md](07-events.md#diff_summary) |
| What the phone is shown | `Event.redacted` and `Action.redacted` say that the phone sees a scrubbed form. `integrity.action_sha256` covers the real action, and a phone never compares it with what it displays | [07-events.md](07-events.md#what-the-phone-is-shown) |
| Diff summary additions | `secrets_hidden`, `hidden_by_repository_rules`, `nested_repositories` and `patch_omitted`, all optional | [07-events.md](07-events.md#diff_summary) |
| A notice for "the agent needs you" | `EventType::ATTENTION` with an `attention { message }` object; it accepts no decision. `agent` gains optional `agent_id` and `agent_type` for sub-agents | [07-events.md](07-events.md#attention) |
| A session identifier, and a signed notice when a session is broken | Every session has a 16-byte identifier derived at pairing (`latch/v1/session-id`). It is in the header of every envelope and authenticated with it, so a receiver that holds no such session knows at once (`unknown_session`), without trying a key. A party that cannot use the session an envelope names (`unknown_session`, `too_far_ahead`, or a workstation that holds no pairing with the device) says so in a notice signed with its long-lived key (`latch/v1/session-broken`), at most once per device in 10 minutes. A notice that verifies has one effect: the pairing is marked as broken and the user is told to pair again. What is left is under [To confirm](#to-confirm), C-1 to C-3 | [03-envelope.md](03-envelope.md#session-identifier), [03-envelope.md](03-envelope.md#a-session-that-is-broken) |
| Line comments in a decision | A `STEER` or a `REQUEST_CHANGES` may carry `comments`, each a path, a side (`old` or `new`), a line and a text, inside the signing input. A path must be one of the event's `diff_summary.paths`, a new list of at most 100 paths. Limits: 32 comments, 2048 bytes of text each, 8192 in all. `check` and `check_unsigned` enforce it (`invalid_comments`; `unexpected_field` on another kind). The workstation hands the agent one text in a fixed form. C-5 under [To confirm](#to-confirm) is what is left | [04-decisions.md](04-decisions.md#line-comments), [07-events.md](07-events.md#paths) |
| R-3, G-2. JSON is signed as text | There is no canonical JSON any more. `args` and `edited_args` are JSON strings that hold JSON text, and the action digest and the decision signature cover the bytes of that text (labels `latch/v1/action`, `latch/v1/decision`). A receiver keeps the text and parses it only after verifying. Text that is not one JSON value, that has the same key twice in an object, that nests deeper than 64 or that holds a number too large for a double is refused when the message is read. `canonical_json` is gone from the crates. What is left is the new G-2 above and C-4 under [To confirm](#to-confirm) | [00-conventions.md](00-conventions.md#json-text) |
| Local protocol version 1 | `away` takes `duration_ms` and the daemon ends the mode; `withdraw` takes back an event, and only for the caller that raised it (on its connection, or with the `withdraw_key` it sent in `gate`; otherwise the error `not_allowed`); `gate` has `mode` (`decide` or `observe_only`) and its answer has `stop_run` and the causes `cannot_block`, `no_device` and `withdrawn`; `notify` takes `capabilities`, so that a loop notice can be answered with `KILL`, `PAUSE` or `STEER`; `status` reports why and since when the relay is down, why the user counts as away and until when, the quota and a configuration problem; `pair.code` carries the platform; `pair.confirm` with `accept: false` answers `ok`; a refused pairing has the error `pairing_refused` | [06-local.md](06-local.md) |
| R-1 (part). The six-digit code cannot be searched for | The pairing link (now version 1) carries a commitment, `c`, to a random value of the workstation. The workstation reveals the value (`pair.reveal`) only after it has read the phone's one handshake; the code is a hash of the handshake's code key and that value; the phone checks the value against the commitment before it shows a code and stops the pairing on a mismatch (`reveal_mismatch`). Labels `latch/v1/pair`, `latch/v1/sas`, `latch/v1/pair-commit`, `latch/v1/pair-code`. The user's comparison of the codes is still required | [01-pairing.md](01-pairing.md#the-six-digit-code), [02-relay.md](02-relay.md#pairreveal-workstation-to-relay), `vectors/pairing.json` |
| The WebSocket address names the workstation | A workstation opens `<relay>/v1/ws?workstation_id=<id>`. The relay reads the name without decoding, refuses an address that does not name exactly one workstation (HTTP 400), uses the name only to place the connection until a `hello` for the same workstation is verified, and refuses a `hello` that names another one (`bad_request`, close code 4001). The path and the query are not in the login signing input, which already holds the identifier | [02-relay.md](02-relay.md#the-websocket-address), `vectors/relay-hello.json` |
| N-4, D-1. Messages from the workstation are signed | In the direction workstation to phone the payload of every envelope is a 64-byte Ed25519 signature by the workstation's identity key, then the message. The signature covers the label `latch/v1/workstation-message`, both identifiers, the session identifier, the epoch, the envelope's sequence number and the message, so it fits one message in one place. A phone verifies before it parses and before its session changes; on a failure (`message_signature`) it shows nothing, keeps its session as it was and reports a possible attack. Every message type is covered, known or not. The longest message is 65,472 bytes. The details chosen with it are in C-9 | [03-envelope.md](03-envelope.md#messages-from-the-workstation-are-signed), [05-phone-api.md](05-phone-api.md#messages-inside-envelopes), `vectors/envelope.json` (`signed_messages`), `vectors/pairing.json` (`envelopes`) |
| R-6 (part), N-8 (part). Push registration | A registration is one of four forms, told apart by `service`: `apns`, `fcm`, `web_push` (a browser: `endpoint`, `p256dh`, `auth`, and `key_id` since) and `none`. A member of another form is refused. A relay orders registrations by the timestamp of the signed request and keeps the newest: a request that arrives late is answered 410 `expired` and changes nothing, and the same request again is answered 204. The endpoint of a browser's subscription is an `https` URL of a named host, and a relay does not follow redirects from it. The details chosen with it are in C-10 | [05-phone-api.md](05-phone-api.md#put-v1devicesdevice_idpush-token), `vectors/push-registration.json`, `vectors/phone-request.json` (`put_push_token`) |
| Decisions are acknowledged (N-12, part) | A relay stores a decision before it answers the phone, numbers it, and delivers it at once and after every `hello_ack` until `decision.ack` names the number, `event.resolved`, the event's expiry or the device's revocation. It holds up to five different ones of a device for an event. A workstation saves first and then acknowledges, and acknowledges a repeat without acting on it twice. What was chosen in building it is C-20 under [To confirm](#to-confirm) | [02-relay.md](02-relay.md#decision-relay-to-workstation), [02-relay.md](02-relay.md#decisionack-workstation-to-relay) |
| N-2. Stopping an agent at any time | A signed command, `STOP`, under a label of its own (`latch/v1/command`), sent with `POST /v1/devices/{device_id}/messages` and passed on as a `message` frame until `message.ack`. It names the agent session by the names an event gave, lives ten minutes, is carried out once for each `command_id`, needs an unlocked phone and no biometrics, and counts against no quota. The workstation answers with an encrypted `command_result`. After a login it reads everything the relay sends again before it acts on a decision, so an older approval does not overtake a stop. What was chosen in building it is C-21 to C-24 under [To confirm](#to-confirm) | [04-decisions.md](04-decisions.md#stopping-an-agent-at-any-time), [02-relay.md](02-relay.md#message-frames), [05-phone-api.md](05-phone-api.md#post-v1devicesdevice_idmessages) |
| N-12 (part). What a relay can do | `hello_ack.features` names it: `decision_ack`, `results`, `messages`, `commands`. A workstation sends the frames of a feature only to a relay that names it | [02-relay.md](02-relay.md#features-of-a-relay) |
