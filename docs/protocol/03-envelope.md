# 3. Envelopes and the ratchet

Every event and every decision travels inside an **envelope**: a short
cleartext header, a nonce, and an authenticated ciphertext. Envelopes are
sealed and opened with a **session**, which exists between one workstation and
one phone and is created by pairing ([01-pairing.md](01-pairing.md)).

Reference code: `latch_crypto::session`, `latch_crypto::blob`.
Vectors: `vectors/envelope.json`, `vectors/blob.json`.

## A session

Each end of a session holds:

| Item | Size | Meaning |
|:--|:--|:--|
| Role | — | `workstation` or `phone` |
| Workstation identifier | text | From the pairing link |
| Device identifier | text | From the device description |
| Epoch | 32-bit unsigned | Always 0 ([Epoch](#epoch)) |
| Sending chain key | 32 bytes | Secret |
| Next sending sequence number | 64-bit unsigned | Starts at 0 |
| Receiving chain key | 32 bytes | Secret |
| Next expected receiving sequence number | 64-bit unsigned | Starts at 0 |
| Skipped message keys | up to 256 entries | Sequence number to 32-byte message key, for messages that were jumped over and may still arrive |
| Receiving floor | 64-bit unsigned | One more than the highest skipped number whose key was discarded unused. Starts at 0 |

There are two independent chains, one per direction. The workstation's sending
chain is the phone's receiving chain, and the reverse. Each direction has its
own sequence numbers, both starting at 0.

| Direction byte | Direction | Chain key from pairing |
|:--|:--|:--|
| `0` | Workstation to phone | Bytes 32 to 63 of the `latch/v0/session` output |
| `1` | Phone to workstation | Bytes 0 to 31 of the `latch/v0/session` output |

## The ratchet

For a chain key `CK` at sequence number `n`:

```text
message key for n       MK(n)   = HMAC-SHA-256(key = CK(n), data = 01)
chain key for n + 1     CK(n+1) = HMAC-SHA-256(key = CK(n), data = 02)
```

The data is a single byte. `CK(0)` comes from pairing. After a message key is
derived and the chain key replaced, the old chain key is erased, so someone
who later reads the stored session cannot recompute keys for earlier messages.

A message key is used for exactly one envelope.

## Envelope layout

All integers are big-endian.

| Offset | Size | Field | Value |
|--:|--:|:--|:--|
| 0 | 1 | Version | `1` |
| 1 | 1 | Suite | `1` |
| 2 | 1 | Direction | `0` workstation to phone, `1` phone to workstation |
| 3 | 4 | Epoch | The session's epoch |
| 7 | 8 | Sequence number | Position of the message in its direction's chain |
| 15 | 24 | Nonce | Random bytes |
| 39 | n | Ciphertext | XChaCha20-Poly1305 of the framed plaintext; n is a multiple of 512 |
| 39 + n | 16 | Tag | Poly1305 tag |

The first 15 bytes are the **header**. The shortest well-formed envelope is
567 bytes (15 + 24 + 512 + 16).

<!-- include: examples/envelope/layout.txt -->
```text
offset  length  field            bytes
     0       1  version          01
     1       1  suite            01
     2       1  direction        00
     3       4  epoch            00 00 00 00
     7       8  sequence number  00 00 00 00 00 00 00 00
    15      24  nonce            30 30 30 30 30 30 30 30 30 30 30 30 30 30 30 30
                                 00 00 00 00 00 00 00 00
    39     512  ciphertext       fa 99 1f 84 55 90 c2 38 6b b5 79 c9 19 b6 a2 39
                                 90 24 59 c0 e4 bc ab 82 2d 4c 12 bc 9c b7 6d da
                                 ... 480 more bytes
   551      16  tag              77 e2 32 7f d4 ab c5 a3 b5 eb 9b f0 34 82 df 45
   567          (end)
```

The envelope does not name the workstation or the device. The receiver has to
know which session to use from where the envelope arrived. The workstation
knows it from the `device_id` of the relay's `decision` frame. A phone knows
it from the device identifier whose queue it read: a phone has one device
identifier for each workstation it is paired with
([00-conventions.md](00-conventions.md#device-identifiers)), so a queue holds
the envelopes of one session.
Opening an envelope with the wrong session fails authentication and changes
nothing.

On the wire an envelope is always carried as base64url without padding, in a
field named `ciphertext`.

### Associated data

```text
header (15 bytes)
|| field(workstation_id)    UTF-8
|| field(device_id)         UTF-8
```

`field(x)` is a four-byte big-endian length followed by `x`. The nonce is not
part of the associated data; it is authenticated by the AEAD itself.

<!-- include: examples/envelope/associated-data.txt -->
```text
offset  length  field                   bytes
     0      15  header                  01 01 00 00 00 00 00 00 00 00 00 00 00 00 00
    15       4  workstation_id: length  00 00 00 1e
    19      30  workstation_id          77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 31
    49       4  device_id: length       00 00 00 2c
    53      44  device_id               64 65 76 5f 38 31 61 38 30 61 38 37 34 36 32 63
                                        66 35 61 65 36 33 38 66 39 32 34 63 34 38 64 35
                                        33 61 65 30 37 65 30 61 34 34 62 38
    97          (end)
```

Because the header is authenticated, no header byte can be changed without
the envelope failing. Because the identifiers are authenticated, an envelope
cannot be moved to a session with other identifiers even if the keys were the
same.

### Plaintext framing and padding

Before encryption the payload is framed:

| Offset | Size | Field | Value |
|--:|--:|:--|:--|
| 0 | 1 | Compression | `0`: none. No other value is defined |
| 1 | 4 | Payload length | Big-endian |
| 5 | len | Payload | |
| 5 + len | pad | Padding | Zero bytes, as few as make the total a multiple of 512 |

<!-- include: examples/envelope/framed-plaintext.txt -->
```text
offset  length  field           bytes
     0       1  compression     00
     1       4  payload length  00 00 00 29
     5      41  payload         7b 22 74 79 70 65 22 3a 22 65 78 61 6d 70 6c 65
                                22 2c 22 74 65 78 74 22 3a 22 66 69 72 73 74 20
                                6d 65 73 73 61 67 65 22 7d
    46     466  zero padding    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
                                00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
                                ... 434 more bytes
   512          (end)
```

The padding hides the payload's exact length: an observer learns only the
number of 512-byte blocks.

| Payload length | Framed length | Envelope length |
|--:|--:|--:|
| 0 to 507 | 512 | 567 |
| 508 to 1019 | 1024 | 1079 |
| 1020 to 1531 | 1536 | 1591 |
| 65536 (the largest) | 66048 | 66103 |

The largest payload a sender may seal is 65536 bytes. Larger content goes into
a blob (below).

The receiver's limit is on the encrypted body, not on the payload (step 7 of
[Opening](#opening)). The reference receiver therefore opens an authentic
envelope whose payload is up to 66043 bytes, the most that frames to the same
66048 bytes. A sender MUST NOT rely on that.

The payload itself is one JSON message, described in
[05-phone-api.md](05-phone-api.md#messages-inside-envelopes).

## Sealing

Sealing has two parts, so that a message the relay never took does not use up
a sequence number:

- **Prepare** (`Session::prepare_seal`) builds the envelope and changes
  nothing in the session.
- **Commit** (`Session::commit_seal`) counts the envelope as sent: the sending
  chain moves on.

`Session::seal` is prepare followed at once by commit.

To prepare `payload`:

1. If the payload is longer than 65536 bytes, fail with `too_large`.
2. Build the header from the session's role, epoch and next sending sequence
   number `n`.
3. `MK = HMAC-SHA-256(sending chain key, 01)`.
4. Choose 24 random bytes as the nonce, from the operating system's random
   source.
5. `body = XChaCha20-Poly1305-Encrypt(key MK, nonce, framed payload,
   associated data)`. The body is the ciphertext followed by the 16-byte tag.
6. Erase `MK`. The prepared envelope is `header || nonce || body`, together
   with `n`.

To commit a prepared envelope:

1. If its header does not carry this session's sending direction, its epoch
   and its next sending sequence number, fail with `not_next` and change
   nothing. An envelope therefore cannot be committed twice, and an envelope
   prepared before another commit cannot be committed after it.
2. Replace the sending chain key with `HMAC-SHA-256(sending chain key, 02)`
   and add 1 to the next sending sequence number.

Until the commit, every prepare uses the same number and the same message
key. Each prepared envelope has its own random nonce, so two of them do not
weaken each other, but a receiver opens only the first one that arrives.

The vectors use fixed nonces so that their bytes can be compared. A real
sender MUST use a fresh random nonce for every envelope.

### When to commit

**A sender commits only after the relay has taken the message, and until then
sends the same bytes again.** "Taken" means the relay answered that it has the
envelope: `event.accepted` for an `event.send`, and a 204 for a decision
request. The rule is the same for the workstation and the phone.

1. **Check first, prepare last.** Prepare only when the message is about to
   be sent. Before that, check what can be checked without the relay's
   answer: the connection is up and logged in, the account is not known to
   be over quota, the event has not expired, and the payload fits.
2. **Keep the prepared bytes before sending them.** The sender stores the
   prepared envelope where it survives a restart, then sends it. A sender
   MUST NOT send two different messages under one sequence number: if the
   first one did arrive, the receiver refuses the second as a replay and the
   message in it is lost without either side learning of it. After a restart,
   a stored prepared envelope is sent again as it is, or it is committed
   unsent (which costs one number). It is never replaced by another message
   under the same number.
3. **No answer: send the same bytes again.** When the connection breaks, or
   no answer comes, or the relay says "later" (`rate_limited`), the sender
   does not know whether the relay has the envelope. It sends exactly the
   stored bytes again. If both copies arrive, the receiver refuses the second
   as a replay, which is harmless.
4. **The relay took it: commit, then store the session.** After that the
   prepared bytes are no longer needed.
5. **A definite refusal: drop the prepared envelope without committing.**
   When the relay answers that it did not take the envelope and will not take
   it later (`quota_exceeded`, `too_large`, `expired`, `not_found`,
   `bad_request`), the envelope is dead. The session was never changed, so
   the next message uses the same number.
6. **One uncommitted envelope per session at a time.** The next message
   cannot be prepared with the next number until this one is committed. A
   sender that wants several envelopes on their way at once commits each one
   as it prepares it (`Session::seal`), stores the session, and then sends.
   It gives up step 5: an envelope the relay refuses has used its number for
   nothing. That is allowed, because a receiver tolerates gaps
   ([below](#sequence-numbers-late-messages-and-limits)), but each such
   number is one the receiver has to step over.
7. **A relay SHOULD NOT drop an envelope it took** without delivering it. An
   expired event stops being pushed; a phone that never sees its envelope
   steps over the number like over any other gap.

A sender that commits before sending (step 6, or plain `seal`) stores the
session before the envelope leaves the device. If it restarted from an older
copy of its session it would reuse a sequence number for another message.

## Opening

To open an envelope (the reference function is `Session::open`), a receiver
does these steps in this order. The first failing step decides the error.

1. If the envelope is shorter than 55 bytes: `envelope: too short`.
2. If byte 0 is not `1`: `envelope: unsupported version`.
3. If byte 1 is not `1`: `envelope: unsupported suite`.
4. If byte 2 is greater than `1`: `envelope: bad direction`.
5. If the direction is the one this side sends in: `wrong_session`.
6. If the epoch is not the session's epoch: `wrong_session`.
7. If the body (everything after byte 38) is longer than 66064 bytes
   (65536 + 512 + 16): `too_large`.
8. Let `n` be the sequence number, `next` the next expected one and `floor`
   the receiving floor.
   - **If `n < next`** (a late message): if there is a skipped key for `n`,
     decrypt with that key; on failure, `authentication`. Unframe (step 11).
     On success delete the skipped key for `n` and return the payload. If
     there is no skipped key for `n`: fail with `too_old: n` when
     `n < floor`, and with `replay: n` otherwise. The chain is not touched.
   - **Otherwise** continue.
9. If `n - next > 65536`: `too_far_ahead`.
10. Working on a **copy** of the receiving chain key, advance the copy once
    for each sequence number from `next` to `n - 1`. For the last 256 of
    those numbers (from `max(next, n - 256)` on) also derive and remember the
    message key before advancing. Derive the message key for `n` and decrypt.
    On failure: `authentication`.
11. Unframe the plaintext:
    - shorter than 5 bytes, or its length is not a multiple of 512:
      `envelope: bad plaintext framing`;
    - compression byte not `0`: `envelope: unsupported compression`;
    - payload length greater than the plaintext length minus 5:
      `envelope: bad payload length`;
    - any padding byte not zero: `envelope: non-zero padding`.
12. Only now change the session: the receiving chain key becomes the chain key
    for `n + 1`, the next expected sequence number becomes `n + 1`, and the
    message keys remembered in step 10 are added to the skipped keys. If
    `n - 256 > next` (some numbers got no key in step 10), the floor becomes
    `n - 256` unless it is already higher.
13. While there are more than 256 skipped keys, delete the one with the lowest
    sequence number `m`, and raise the floor to `m + 1`.
14. Return the payload.

### What a failed `open` must not do

**A receiver MUST NOT change its session when `open` fails**, whatever the
reason. In particular it MUST NOT advance the receiving chain, change the next
expected sequence number, add skipped keys, or delete a skipped key.

This is what stops a forged or damaged envelope from desynchronising a
session: an attacker who sends an envelope that claims sequence number 65536
makes the receiver walk the chain 65536 steps, but everything derived on the
way is thrown away when the tag does not verify. `forged_far_ahead` in the
vectors is that case.

A successful `open` of a late message deletes exactly one skipped key. A
successful `open` of an in-order or ahead-of-order message advances the chain
and may add and evict skipped keys and raise the floor. Nothing else changes
the receiving half of a session.

Every entry under `rejections` in `vectors/envelope.json` MUST leave the
receiver's stored state byte for byte the same.

## Sequence numbers, late messages and limits

- Sequence numbers start at 0 and increase by 1 per committed envelope, per
  direction. They are in the cleartext header.
- An envelope may arrive up to **65536 positions ahead** of the next expected
  one (`n - next <= 65536`). One further ahead is refused with
  `too_far_ahead`, and nothing changes.
- **A gap does not end a session.** Whatever was lost on the way, the
  receiver steps over it and carries on with the envelope that did arrive.
- At most **256 skipped keys** are kept, those with the highest sequence
  numbers. A jump of more than 256 gives keys only to the 256 numbers just
  before the envelope that arrived; when later skips would make more than
  256, the keys with the lowest numbers are deleted first.
- An envelope whose key was not kept can never be opened. Opening it fails
  with `too_old`, and the session is not affected. `too_old` means "below the
  floor": the envelope was either skipped and its key discarded, or opened
  long ago. Above the floor, an envelope without a key was opened before, and
  the error is `replay`.
- A skipped key is deleted when its message arrives. There is no time limit
  on a skipped key: it stays until used or pushed out.
- An envelope is accepted at most once.

| Error | Meaning | What the receiver should do |
|:--|:--|:--|
| `replay: n` | `n` was opened before | Drop the envelope |
| `too_old: n` | `n` is below the floor and has no key | Drop the envelope. Its content is lost; for an event, the phone learns of it again only if the workstation sends it again |
| `too_far_ahead` | More than 65536 past the next expected number | Drop the envelope. If every new envelope fails this way the two sides have lost each other and must pair again |

**What a jump costs.** A receiver that opens an envelope `k` positions ahead
computes `k + 1` chain steps and at most 257 message keys, each one
HMAC-SHA-256 over one byte, before it can check the tag. The longest jump is
therefore about 66,000 HMAC computations. With the reference implementation,
built for release, that took about 30 milliseconds on one 2.1 GHz server
core, for a forged envelope and for a genuine one alike. To verify: the
figure on phone hardware; it is expected to be of the same order. The relay,
or anyone who can put an envelope in front of a receiver, can make the
receiver spend that time once per forged envelope and gains nothing else.
The test `cost_of_the_longest_jump` in `latch_crypto::session` prints the
figure for the machine it runs on.

The limit of 65536 exists only to bound that cost. A session whose peer got
more than 65536 envelopes ahead without one of them arriving cannot continue,
and the two sides pair again. At one event a minute that is 45 days of
events with not one delivered.

`vectors/envelope.json`, `sequences`, shows the session state after each step
of several delivery orders: jumps of exactly 256, 257, 10000, 65536 and 65537
positions from a fresh receiver, and late envelopes inside and outside the
range of kept keys.

## Epoch

**There is no re-keying in this version of the protocol. This is a decision,
not a gap.**

- The header has a 32-bit epoch field. It is reserved. A sender MUST write 0,
  and a receiver refuses any other value as `wrong_session`.
- **Forward secrecy** comes from the hash ratchet: every envelope has its own
  key, and the chain key that produced it is erased. Someone who reads a
  stored session learns nothing about envelopes that were opened before.
- **There is no recovery after a key compromise inside a session.** Someone
  who copies a session's chain keys can derive every later key of that
  session, for as long as the session is used. The only recovery is to pair
  the phone again: pairing creates new keys that have no relation to the old
  ones. A user who thinks a device or a workstation was copied revokes the
  device and pairs again.
- An asymmetric ratchet, which would let a session heal by itself, is planned
  for after the external review of the cryptography
  ([open-items.md](open-items.md#planned)). It will use the epoch field and a
  new protocol version.

## Stored session state

`Session::to_bytes` gives the state as JSON, for storage in a keychain or
keystore. **It contains the chain keys.** It never leaves the device and is
not sent to the other side, so its format matters only to code that shares one
stored session, such as an app and its notification extension.

<!-- include: examples/envelope/session-state.json -->
```json
{
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "epoch": 0,
  "recv": {
    "key": "NKPuqdBEu4uX8DQF0T-oh8EKBAzYsYeBNb0rZaE8C5w",
    "next_seq": 3
  },
  "recv_floor": 0,
  "role": "phone",
  "send": {
    "key": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
    "next_seq": 0
  },
  "skipped": {
    "1": "OuCzKzOWs7Xxw5GlVO5MBIB3Y3KP91npT-XQd05luvs"
  },
  "state_version": 2,
  "workstation_id": "wks_00000000000000000000000001"
}
```

| Field | Value |
|:--|:--|
| `state_version` | `2`. Any other value is refused when loading |
| `role` | `workstation` or `phone` |
| `workstation_id`, `device_id` | The identifiers in the associated data |
| `epoch` | `0` |
| `send.key`, `recv.key` | The current chain keys, 32 bytes, base64url without padding |
| `send.next_seq`, `recv.next_seq` | The next sequence numbers |
| `skipped` | An object. Each name is a sequence number in decimal; each value is that message's key, base64url. At most 256 entries |
| `recv_floor` | The receiving floor |

The example is a phone that opened message 2 and then message 0: it expects 3
next and still holds the key for 1.

The reference implementation writes the fields in the order
`state_version`, `role`, `workstation_id`, `device_id`, `epoch`, `send`,
`recv`, `skipped`, `recv_floor`; the example above is shown with sorted names.

State written with `state_version` 1 (protocol version 0) is refused. Such a
session cannot be carried over: the device pairs again.

A session is not safe for two writers. If two processes each load the state,
open or seal, and store it, one update is lost. Losing a receive update lets
an old envelope be accepted a second time; losing a send update puts the next
message under a number that was already used, and the receiver refuses it as
a replay. Code that shares a stored session MUST serialise access to
it across processes: load, use and store under one lock
([open-items.md](open-items.md#n-18-sharing-a-session-between-two-processes)).

## Blobs

A diff too large for an event is encrypted on its own and stored on the relay.
The event then carries a reference to it.

- Key: 32 random bytes, made for this blob only.
- Nonce: 24 random bytes.
- Associated data: the 13 ASCII bytes `latch/v0/blob`.
- Stored form: `nonce || XChaCha20-Poly1305-Encrypt(key, nonce, plaintext,
  associated data)`, that is nonce, ciphertext, 16-byte tag.
- `ciphertext_sha256`: SHA-256 of the stored form.

The plaintext is not framed, padded or compressed, so the stored size shows
the plaintext size exactly (stored size minus 40).

The stored form is at most 5,000,000 bytes
(`latch_proto::event::BLOB_MAX_BYTES`), so the plaintext is at most 4,999,960.
A workstation does not make a larger blob: it sends the event without the
patch and says so in it ([07-events.md](07-events.md#diff_summary)).

Opening fails with `key` when the key is not 32 bytes, with
`envelope: blob is too short` when the stored form is shorter than 40 bytes,
and with `authentication` when the tag does not verify.

The reference inside an event is `diff_summary.external_blob`
([07-events.md](07-events.md#diff_summary)): the blob's identifier, its key,
`ciphertext_sha256` and `size`, which is the size of the stored form. The key
travels inside the event's envelope, so the relay never sees it. A phone that
downloads a blob SHOULD check its length and its SHA-256 against the event
before decrypting.

The associated data is the same constant for every blob. It does not bind the
blob to its identifier or to an event; the per-blob key and the hash in the
event do that. A phone downloads a blob with a signed request
([05-phone-api.md](05-phone-api.md#get-v1blobsblob_id)). How a workstation
uploads one is not defined yet
([open-items.md](open-items.md#n-6-blobs-associated-data-upload-and-download)).
