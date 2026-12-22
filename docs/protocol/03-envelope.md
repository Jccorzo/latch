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
| Epoch | 32-bit unsigned | Always 0 in version 0 |
| Sending chain key | 32 bytes | Secret |
| Next sending sequence number | 64-bit unsigned | Starts at 0 |
| Receiving chain key | 32 bytes | Secret |
| Next expected receiving sequence number | 64-bit unsigned | Starts at 0 |
| Skipped message keys | up to 256 entries | Sequence number to 32-byte message key, for messages that were jumped over and may still arrive |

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
   551      16  tag              59 ef dd d0 fe e3 d4 b3 aa 58 f7 39 ce af 54 4f
   567          (end)
```

The envelope does not name the workstation or the device. The receiver has to
know which session to use from where the envelope arrived. The workstation
knows it from the `device_id` of the relay's `decision` frame. For a phone
paired with more than one workstation the types give no such field
([open-items.md](open-items.md#g-6-a-queued-event-does-not-name-its-workstation)).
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
    49       4  device_id: length       00 00 00 1e
    53      30  device_id               64 65 76 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 32
    83          (end)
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

To seal `payload` (the reference function is `Session::seal`):

1. If the payload is longer than 65536 bytes, fail with `too_large`.
2. Build the header from the session's role, epoch and next sending sequence
   number `n`.
3. `MK = HMAC-SHA-256(sending chain key, 01)`.
4. Choose 24 random bytes as the nonce, from the operating system's random
   source.
5. `body = XChaCha20-Poly1305-Encrypt(key MK, nonce, framed payload,
   associated data)`. The body is the ciphertext followed by the 16-byte tag.
6. Replace the sending chain key with `HMAC-SHA-256(sending chain key, 02)`,
   erase `MK`, and add 1 to the next sending sequence number.
7. The envelope is `header || nonce || body`.

A sender SHOULD store the updated session before the envelope leaves the
device. If it restarts from an older copy of its session it will reuse a
sequence number, and the receiver will refuse the envelope as a replay.

The vectors use fixed nonces so that their bytes can be compared. A real
sender MUST use a fresh random nonce for every envelope.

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
8. Let `n` be the sequence number and `next` the next expected one.
   - **If `n < next`** (a late message): if there is no skipped key for `n`,
     fail with `replay: n`. Otherwise decrypt with that key; on failure,
     `authentication`. Unframe (step 11). On success delete the skipped key
     for `n` and return the payload. The chain is not touched.
   - **Otherwise** continue.
9. If `n - next > 256`: `too_far_ahead`.
10. Working on a **copy** of the receiving chain key, derive and remember the
    message key for each sequence number from `next` to `n - 1`, advancing the
    copy each time. Derive the message key for `n` and decrypt. On failure:
    `authentication`.
11. Unframe the plaintext:
    - shorter than 5 bytes, or its length is not a multiple of 512:
      `envelope: bad plaintext framing`;
    - compression byte not `0`: `envelope: unsupported compression`;
    - payload length greater than the plaintext length minus 5:
      `envelope: bad payload length`;
    - any padding byte not zero: `envelope: non-zero padding`.
12. Only now change the session: the receiving chain key becomes the chain key
    for `n + 1`, the next expected sequence number becomes `n + 1`, and the
    message keys remembered in step 10 are added to the skipped keys.
13. While there are more than 256 skipped keys, delete the one with the lowest
    sequence number.
14. Return the payload.

### What a failed `open` must not do

**A receiver MUST NOT change its session when `open` fails**, whatever the
reason. In particular it MUST NOT advance the receiving chain, change the next
expected sequence number, add skipped keys, or delete a skipped key.

This is what stops a forged or damaged envelope from desynchronising a
session: an attacker who sends an envelope that claims sequence number 200
makes the receiver compute 200 keys, but all of them are thrown away when the
tag does not verify.

A successful `open` of a late message deletes exactly one skipped key. A
successful `open` of an in-order or ahead-of-order message advances the chain
and may add and evict skipped keys. Nothing else changes a session.

Every entry under `rejections` in `vectors/envelope.json` MUST leave the
receiver's stored state byte for byte the same.

## Sequence numbers, late messages and limits

- Sequence numbers start at 0 and increase by 1 per sealed envelope, per
  direction. They are in the cleartext header.
- A message may arrive up to **256 positions ahead** of the next expected one
  (`n - next <= 256`). The keys of the messages jumped over are kept.
- At most **256 skipped keys** are kept. When there would be more, the keys
  with the lowest sequence numbers are deleted first. A message whose key was
  deleted can never be opened.
- A skipped key is deleted when its message arrives. There is no time limit on
  a skipped key in version 0: it stays until used or pushed out.
- An envelope is accepted at most once. A second delivery of the same envelope
  fails with `replay`.

`vectors/envelope.json`, `sequences`, shows the session state after each step
of three delivery orders, including the two limits.

### A message that was sealed and not sent

> **Interim rule.** This section is a stopgap for version 0. It limits how
> often a sender uses up a sequence number for nothing; it does not remove
> the 256-message limit and it gives no way back for a session that passed
> it. The limit itself, and what replaces this rule, are open
> ([open-items.md](open-items.md#r-8-a-gap-of-more-than-256-messages-ends-a-session)).

Sealing uses up a sequence number at once, before anyone knows whether the
envelope will reach the relay. A receiver gives up on a session when more than
256 numbers in a row never arrive. So every number a sender uses up for an
envelope that is then thrown away brings the session closer to its end, and a
workstation that keeps sealing while the relay keeps refusing reaches the end
with no attacker involved.

**A sender MUST NOT consume a sequence number for a message that it does not
hand to the relay successfully.** "Handed to the relay successfully" means
the relay answered that it took the envelope: `event.accepted` for an
`event.send`, and a 204 for a decision request.

In practice, for the workstation and the phone alike:

1. **Check first, seal last.** Seal only when the message is about to be
   sent. Before sealing, check what can be checked without the relay's
   answer: the connection is up and logged in, the account is not known to
   be over quota (`hello_ack`, `quota.update`, a `quota_exceeded` error not
   yet followed by a new period), the event has not expired, and the payload
   fits. A message that fails one of these is not sealed.
2. **No answer: send the same envelope again.** When the connection breaks,
   or no answer comes, the sender does not know whether the relay took the
   envelope. It MUST keep the sealed bytes and send exactly those bytes
   again. It MUST NOT seal the message a second time, and it MUST NOT go
   back to the earlier sequence number: if the first copy did arrive, a
   second envelope with the same number would be refused as a replay, and
   two envelopes with different numbers would hand the same event to the
   phone twice. If both copies of one envelope arrive, the second is refused
   as a replay, which is harmless. The same holds for a refusal that says
   "later" (`rate_limited`).
3. **A definite refusal: take the number back.** When the relay answers that
   it did not take the envelope and will not take it later (`quota_exceeded`,
   `too_large`, `expired`, `not_found`, `bad_request`), the envelope is dead
   and its number must not stay used. The sender goes back to the session
   state from just before the seal, so that the next message uses the same
   number.
4. **Never throw away sealed envelopes in bulk.** A sender that holds sealed
   envelopes for a device (for example because the relay was unreachable)
   sends them, in order, when it can. If it decides to drop them instead, it
   goes back to the session state from before the first of them.
5. **A relay SHOULD NOT drop an envelope it took** without delivering it. An
   expired event stops being pushed; its envelope is still the only thing
   that lets the phone's chain move past that number.

**What the reference `Session` gives for step 3, and what it lacks.**
`Session::seal` advances the sending chain in place and cannot be undone: the
chain is one-way, so the earlier chain key is gone. The only way back today
is to keep a copy of the whole session from before the seal (`Session` can be
cloned, or stored with `to_bytes`) and to put that copy back. This is correct
**only if the session opened nothing in between**, because the copy also
holds the receiving chain and the skipped keys: putting it back after an
`open` would let that envelope be accepted a second time. A caller therefore
has to keep one session's `seal`, the wait for the relay's answer and any
`open` from overlapping. That is workable for a daemon that handles one frame
at a time per device, and easy to get wrong. An interface that seals without
advancing and advances only on success is needed to make step 3 safe by
construction; it is described in the open item and is not part of version 0.

When the stored state is involved, the order is: seal, store the session,
then send. A sender that crashes after storing and before sending has used
one number for nothing. This rule accepts that: it is one number, not a run
of them. The other order, send and then store, is worse: after a crash the
same number would go to a different message, and the receiver would refuse
one of the two as a replay. A sender that stored the state after the seal and
then gets a definite refusal stores the earlier state again.

## Epoch

The header has a 32-bit epoch, meant to count re-keyings of a session. In
version 0 nothing changes it: every session is at epoch 0 for its whole life,
and an envelope with another epoch is refused as `wrong_session`. There is no
re-keying ([open-items.md](open-items.md#n-1-periodic-re-keying)).

## Stored session state

`Session::to_bytes` gives the state as JSON, for storage in a keychain or
keystore. **It contains the chain keys.** It never leaves the device and is
not sent to the other side, so its format matters only to code that shares one
stored session, such as an app and its notification extension.

<!-- include: examples/envelope/session-state.json -->
```json
{
  "device_id": "dev_00000000000000000000000002",
  "epoch": 0,
  "recv": {
    "key": "NKPuqdBEu4uX8DQF0T-oh8EKBAzYsYeBNb0rZaE8C5w",
    "next_seq": 3
  },
  "role": "phone",
  "send": {
    "key": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
    "next_seq": 0
  },
  "skipped": {
    "1": "OuCzKzOWs7Xxw5GlVO5MBIB3Y3KP91npT-XQd05luvs"
  },
  "state_version": 1,
  "workstation_id": "wks_00000000000000000000000001"
}
```

| Field | Value |
|:--|:--|
| `state_version` | `1`. Any other value is refused when loading |
| `role` | `workstation` or `phone` |
| `workstation_id`, `device_id` | The identifiers in the associated data |
| `epoch` | `0` |
| `send.key`, `recv.key` | The current chain keys, 32 bytes, base64url without padding |
| `send.next_seq`, `recv.next_seq` | The next sequence numbers |
| `skipped` | An object. Each name is a sequence number in decimal; each value is that message's key, base64url |

The example is a phone that opened message 2 and then message 0: it expects 3
next and still holds the key for 1.

The reference implementation writes the fields in the order
`state_version`, `role`, `workstation_id`, `device_id`, `epoch`, `send`,
`recv`, `skipped`; the example above is shown with sorted names.

A session is not safe for two writers. If two processes each load the state,
open or seal, and store it, one update is lost. Losing a receive update lets
an old envelope be accepted a second time; losing a send update makes the next
envelope a replay. Code that shares a stored session MUST serialise access to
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

Opening fails with `key` when the key is not 32 bytes, with
`envelope: blob is too short` when the stored form is shorter than 40 bytes,
and with `authentication` when the tag does not verify.

The reference inside an event is `diff_summary.external_blob`
([07-events.md](07-events.md#diff_summary)): the blob's identifier, its key,
`ciphertext_sha256` and `size`. The key travels inside the event's envelope,
so the relay never sees it. A phone that downloads a blob SHOULD check its
SHA-256 against the event before decrypting.

The associated data is the same constant for every blob. It does not bind the
blob to its identifier or to an event; the per-blob key and the hash in the
event do that. A phone downloads a blob with a signed request
([05-phone-api.md](05-phone-api.md#get-v1blobsblob_id)). How a workstation
uploads one is not defined yet
([open-items.md](open-items.md#n-6-blobs-associated-data-upload-and-download)).
