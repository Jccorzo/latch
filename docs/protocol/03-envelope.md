# 3. Envelopes and the ratchet

Every event and every decision travels inside an **envelope**: a short
cleartext header, a nonce, and an authenticated ciphertext. Envelopes are
sealed and opened with a **session**, which exists between one workstation and
one phone and is created by pairing ([01-pairing.md](01-pairing.md)).

Reference code: `latch_crypto::session`, `latch_crypto::notice`,
`latch_crypto::blob`, `latch_crypto::card`.
Vectors: `vectors/envelope.json`, `vectors/notice.json`, `vectors/blob.json`,
`vectors/card.json`.

## A session

Each end of a session holds:

| Item | Size | Meaning |
|:--|:--|:--|
| Role | — | `workstation` or `phone` |
| Workstation identifier | text | From the pairing link |
| Device identifier | text | From the device description |
| Session identifier | 16 bytes | From pairing ([Session identifier](#session-identifier)). Not secret |
| Epoch | 32-bit unsigned | Always 0 ([Epoch](#epoch)) |
| Sending chain key | 32 bytes | Secret |
| Next sending sequence number | 64-bit unsigned | Starts at 0 |
| Receiving chain key | 32 bytes | Secret |
| Next expected receiving sequence number | 64-bit unsigned | Starts at 0 |
| Skipped message keys | up to 256 entries | Sequence number to 32-byte message key, for messages that were jumped over and may still arrive |
| Receiving floor | 64-bit unsigned | One more than the highest skipped number whose key was discarded unused. Starts at 0 |
| Card key and its step | 32 bytes and a 32-bit unsigned number, or none | Secret. For [the sealed state of the card](#the-sealed-state-of-the-card), and never used for an envelope. None in a session from before there was one |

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
| 0 | 1 | Version | `2` |
| 1 | 1 | Suite | `1` |
| 2 | 1 | Direction | `0` workstation to phone, `1` phone to workstation |
| 3 | 16 | Session identifier | The session the envelope was sealed with |
| 19 | 4 | Epoch | The session's epoch |
| 23 | 8 | Sequence number | Position of the message in its direction's chain |
| 31 | 24 | Nonce | Random bytes |
| 55 | n | Ciphertext | XChaCha20-Poly1305 of the framed plaintext; n is a multiple of 512 |
| 55 + n | 16 | Tag | Poly1305 tag |

The first 31 bytes are the **header**. The shortest well-formed envelope is
583 bytes (31 + 24 + 512 + 16).

The version byte is the version of this layout. It is `2` because the header
of version `1` had no session identifier; a receiver refuses version `1`, and
there is no way to read an envelope of one layout as the other.

<!-- include: examples/envelope/layout.txt -->
```text
offset  length  field               bytes
     0       1  version             02
     1       1  suite               01
     2       1  direction           00
     3      16  session identifier  5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e
    19       4  epoch               00 00 00 00
    23       8  sequence number     00 00 00 00 00 00 00 00
    31      24  nonce               30 30 30 30 30 30 30 30 30 30 30 30 30 30 30 30
                                    00 00 00 00 00 00 00 00
    55     512  ciphertext          fa 99 1f 84 55 90 c2 38 6b b5 79 c9 19 b6 a2 39
                                    90 24 59 c0 e4 bc ab 82 2d 4c 12 bc 9c b7 6d da
                                    ... 480 more bytes
   567      16  tag                 68 c6 1c 8b 49 03 65 7e 15 12 a8 e4 a6 d3 87 e3
   583          (end)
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
header (31 bytes)
|| field(workstation_id)    UTF-8
|| field(device_id)         UTF-8
```

`field(x)` is a four-byte big-endian length followed by `x`. The nonce is not
part of the associated data; it is authenticated by the AEAD itself.

<!-- include: examples/envelope/associated-data.txt -->
```text
offset  length  field                   bytes
     0      31  header                  02 01 00 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e
                                        5e 5e 5e 00 00 00 00 00 00 00 00 00 00 00 00
    31       4  workstation_id: length  00 00 00 1e
    35      30  workstation_id          77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 31
    65       4  device_id: length       00 00 00 2c
    69      44  device_id               64 65 76 5f 38 31 61 38 30 61 38 37 34 36 32 63
                                        66 35 61 65 36 33 38 66 39 32 34 63 34 38 64 35
                                        33 61 65 30 37 65 30 61 34 34 62 38
   113          (end)
```

Because the header is authenticated, no header byte can be changed without
the envelope failing. Because the identifiers are authenticated, an envelope
cannot be moved to a session with other identifiers even if the keys were the
same.

### Plaintext framing and padding

Before encryption the payload is framed:

| Offset | Size | Field | Value |
|--:|--:|:--|:--|
| 0 | 1 | Compression | `0`: the payload follows as it is. `1`: the payload follows compressed ([below](#compression)). No other value is defined |
| 1 | 4 | Length | Of what follows: the payload, or its compressed form. Big-endian |
| 5 | len | Payload, or its compressed form | |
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

The padding hides the exact length: an observer learns only the number of
512-byte blocks.

| Payload length | Framed length | Envelope length |
|--:|--:|--:|
| 0 to 507 | 512 | 583 |
| 508 to 1019 | 1024 | 1095 |
| 1020 to 1531 | 1536 | 1607 |
| 65536 (the largest) | 66048 | 66119 |

(For a compressed payload, the length of the compressed form.)

The largest payload a sender may seal is 65536 bytes. Larger content goes into
a blob (below).

The receiver's limit is on the encrypted body, not on the payload (step 8 of
[Opening](#opening)). The reference receiver therefore opens an authentic
envelope whose payload is up to 66043 bytes, the most that frames to the same
66048 bytes. A sender MUST NOT rely on that.

What the payload holds depends on the direction. From the phone it is one
JSON message. From the workstation it is a 64-byte signature followed by
one JSON message
([Messages from the workstation are signed](#messages-from-the-workstation-are-signed)).
The messages are described in
[05-phone-api.md](05-phone-api.md#messages-inside-envelopes). The examples
and vectors of this section and the next three show the envelope alone, with
payloads that are any bytes.

### Compression

With compression byte `1` the bytes after the length are one raw DEFLATE
stream (RFC 1951): no zlib or gzip header, no checksum. Its output is the
payload, byte for byte what would follow a compression byte of `0`. For a
message from the workstation the payload is the signature and then the
message, so the signature covers the message before it was compressed, and
nothing about it changes.

A receiver MUST read both values, in both directions. After the envelope
authenticated, and before anything else is done with the payload:

- the stream MUST end exactly where the length says. A stream that is not
  sound, ends early, or is followed by more bytes is `envelope: bad
  compressed payload`;
- the output MUST be 1 to 65536 bytes. No output at all is `envelope: empty
  compressed payload` (an empty payload is sent with compression byte `0`),
  and more is `envelope: compressed payload too large`;
- **the limit holds while unpacking.** A receiver MUST stop as soon as the
  output would pass 65536 bytes, and MUST NOT unpack first and look at the
  size afterwards. A thousand bytes can expand to a megabyte. The reference
  receiver unpacks into a buffer of 65536 bytes and stops when it is full.

These are failures like any other of `open`: the session does not change.

The compressed form is at most 65536 bytes too, so an envelope is never
longer than without compression. Which bytes an encoder makes of a payload is
its own business: a receiver only has to decode, and two senders may give two
streams. The reference sender puts the 64-byte signature in a stored block at
the front, because a signature does not compress, and compresses the message
after it.

`vectors/envelope.json` holds envelopes with a compressed payload that open
(`compressed`, and one of `signed_messages`), and one for each refusal
(`rejections`, the names that start with `compressed_`).

### When a workstation compresses

The length of a compressed message depends on what it says and not only on
how long it is. Where one part of a message is secret and another part can be
chosen by somebody who sees the lengths, repeating a guess until the length
drops finds the secret. Padding to 512 bytes makes this much harder and does
not rule it out. The relay sees the lengths.

Compression is therefore used for one purpose only: to make a message fit in
its push ([05-phone-api.md](05-phone-api.md#size)). A workstation SHOULD
seal a message

- as it is, when its envelope is at most 2631 bytes;
- compressed, when its envelope is longer than that as it is, and at most
  2631 bytes compressed;
- as it is otherwise. The phone fetches it either way, so there is nothing to
  win.

The length of a compressed envelope then says only "between one and five
blocks, and more than five without compression". Secrets the workstation
finds are replaced with markers before a message is written
([07-events.md](07-events.md#what-the-phone-is-shown)). A workstation SHOULD
let its user turn compression off. In the reference daemon that is the
setting `compress_events`, which is on unless the user says otherwise. A
phone's messages are short, and a phone SHOULD NOT compress them.

Why DEFLATE. The other candidate was zstd. On eight real diffs the pure-Rust
encoder of zstd that was tried gave 15 to 42 percent more bytes than DEFLATE;
the C library was left out, because the phones and the browser build have no
C code. The decoder adds 16 KB to the WebAssembly module (5.9 KB with
brotli). In practice a diff of up to about 3.9 KB travels in its push.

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
2. Build the header from the session's role, session identifier, epoch and
   next sending sequence number `n`.
3. `MK = HMAC-SHA-256(sending chain key, 01)`.
4. Choose 24 random bytes as the nonce, from the operating system's random
   source.
5. `body = XChaCha20-Poly1305-Encrypt(key MK, nonce, framed payload,
   associated data)`. The body is the ciphertext followed by the 16-byte tag.
6. Erase `MK`. The prepared envelope is `header || nonce || body`, together
   with `n`.

To commit a prepared envelope:

1. If its header does not carry this session's sending direction, its
   session identifier, its epoch and its next sending sequence number, fail
   with `not_next` and change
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
envelope: `event.accepted` for an `event.send`, `message.accepted` for a
`message.send`, and a 204 for a decision request or a phone's message.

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
   no answer comes, the sender does not know whether the relay has the
   envelope. It sends exactly the stored bytes again, and does the same after
   an answer that says "later" ([below](#when-the-relay-refuses)). If both
   copies arrive, the receiver refuses the second as a replay, which is
   harmless. A phone stops sending a decision again when the user has taken it
   back:

   **When the user stops an agent, the phone sends no older decision of that
   session again. When the user answers an event again, the phone sends no
   older decision of that event again.** In the write that stores the stop or
   the newer answer, it drops every older one that it keeps, sealed or not.
   The numbers of the sealed ones stay used, and the phone goes on waiting for
   their results, because any of them may have arrived.

   Why, and what else follows from it, is in
   [04-decisions.md](04-decisions.md#when-the-user-takes-an-answer-back).
4. **The relay took it: commit, then store the session.** After that the
   prepared bytes are no longer needed.
5. **The relay refuses it for good: drop it.** Which answers say so is in the
   table [below](#when-the-relay-refuses). The number of a dropped envelope
   counts as used: the sender commits, and the receiver steps over the number
   like over any gap. **A workstation may take the number back in one case
   only**: it sent these bytes once, and the answer was `quota_exceeded`,
   `too_large`, `expired`, `not_found` or `bad_request`. Then it drops the
   envelope without committing, the session was never changed, and the next
   message uses the same number. After any other try (no answer,
   `rate_limited`, `internal`, a code it does not know) the number is used,
   for good: that try may have arrived, and the sender MUST NOT prepare
   another message under its number. A refusal that comes later says nothing
   about the earlier try: a relay that passed a decision on may answer
   `not_found` once the event is over.
6. **One uncommitted envelope per session at a time.** The next message
   cannot be prepared with the next number until this one is committed. A
   sender that wants several envelopes on their way at once commits each one
   as it prepares it (`Session::seal`), stores the session, and then sends.
   It gives up step 5: an envelope the relay refuses has used its number for
   nothing. That is allowed, because a receiver tolerates gaps
   ([below](#sequence-numbers-late-messages-and-limits)), but each such
   number is one the receiver has to step over.
   **A phone always seals like this**, and never takes a number back, whatever
   the relay answered. "Refused" is the relay's word: a dishonest relay can
   refuse an envelope and deliver it later, and an HTTP library may have sent
   the request twice. The next message under the same number, which may be a
   stop, would then be dropped as a replay. A phone MUST be able to send a stop
   ([04-decisions.md](04-decisions.md#stopping-an-agent-at-any-time)) while a
   decision has no answer yet, or is put off with `rate_limited` because the
   workstation is away. A stop that waited for an older envelope would come
   too late.
7. **A relay SHOULD NOT drop an envelope it took** without delivering it. An
   expired event stops being pushed; a phone that never sees its envelope
   steps over the number like over any other gap.

A sender that commits before sending (step 6, or plain `seal`) stores the
session before the envelope leaves the device. If it restarted from an older
copy of its session it would reuse a sequence number for another message.

### When the relay refuses

A workstation reads a refusal from an `error` frame
([02-relay.md](02-relay.md#errors)), a phone from the answer to its request
([05-phone-api.md](05-phone-api.md#errors)). The codes are the same, and so
is what they mean for the bytes that were refused:

| Answer | The same bytes again | What a phone says about the answer or the stop it sent |
|:--|:--|:--|
| No answer: a broken connection, a time limit, the app ended | Yes | It is being sent |
| `rate_limited` | Yes | The relay does not take it now; the phone tries again |
| `internal` | Yes | The same |
| `unauthorized` | Yes, once and at once, in a request that is signed anew with the relay's time ([After a 401](05-phone-api.md#after-a-401)). After a second one the phone sends nothing more to this relay. A workstation gets this answer to its login, and logs in again | After the second: this relay does not know this phone any more. Pair again |
| `unsupported_version` | No | The relay did not take it, because the app is too old for this relay |
| `bad_request` | No | The relay did not take it |
| `not_found` | No | The same |
| `expired` | No | The same |
| `quota_exceeded` | No | The same |
| `too_large` | No | The same |

- **A code that the sender does not know.** A phone goes by the HTTP status,
  as if the answer had no body. A workstation has no status to go by: it does
  not send the bytes again.
- **An HTTP answer without the protocol's error body**, for example of a
  proxy in front of the relay. The status decides: 400 is `bad_request`, 404
  is `not_found`, 410 is `expired`, 413 is `too_large`, 429 is
  `rate_limited`. Every other status is `internal`, a redirect and an
  unexpected 2xx included, and also 401 and 403: they are not the relay's
  word about this phone, and the phone tries again later.

**"The relay did not take it" says no more than that.** It never means that
the message did not arrive, that nothing ran, or that the agent goes on: an
earlier try may have arrived, and the relay may not tell the truth. What
became of the message is known from the workstation's result alone, so after
a refusal the phone goes on waiting for it
([04-decisions.md](04-decisions.md#when-no-result-comes)). The user may
answer the event again, or stop the agent again, with a new message.

**When a phone tries again.** Two seconds after the refusal, or after it gave
up waiting for an answer, then after twice as long each time, up to one
minute. When the connection is back, or the app comes to the front, it tries
at once. It stops at the `expires_at_unix_ms` of the event or of the command:
the relay drops the message then. It stops before that with a decision that
the user has taken back by a stop or a newer answer (rule 3 of
[When to commit](#when-to-commit)).

**When a workstation tries again.** After two seconds, then after twice as
long each time, up to one minute for a frame about an event or a pairing and
ten minutes for a message, and after each login. It stops at the frame's
`expires_at_unix_ms` ([02-relay.md](02-relay.md) says for how long it repeats
the frames that have none).

## Opening

To open an envelope (the reference function is `Session::open`), a receiver
does these steps in this order. The first failing step decides the error.

1. If the envelope is shorter than 71 bytes: `envelope: too short`.
2. If byte 0 is not `2`: `envelope: unsupported version`.
3. If byte 1 is not `1`: `envelope: unsupported suite`.
4. If byte 2 is greater than `1`: `envelope: bad direction`.
5. If the direction is the one this side sends in: `wrong_session`.
6. If the session identifier is not the session's: `unknown_session`. No key
   is used for an envelope of another session.
7. If the epoch is not the session's epoch: `wrong_session`.
8. If the body (everything after byte 54) is longer than 66064 bytes
   (65536 + 512 + 16): `too_large`.
9. Let `n` be the sequence number, `next` the next expected one and `floor`
   the receiving floor.
   - **If `n < next`** (a late message): if there is a skipped key for `n`,
     decrypt with that key; on failure, `authentication`. Unframe (step 12).
     On success delete the skipped key for `n` and return the payload. If
     there is no skipped key for `n`: fail with `too_old: n` when
     `n < floor`, and with `replay: n` otherwise. The chain is not touched.
   - **Otherwise** continue.
10. If `n - next > 65536`: `too_far_ahead`.
11. Working on a **copy** of the receiving chain key, advance the copy once
    for each sequence number from `next` to `n - 1`. For the last 256 of
    those numbers (from `max(next, n - 256)` on) also derive and remember the
    message key before advancing. Derive the message key for `n` and decrypt.
    On failure: `authentication`.
12. Unframe the plaintext:
    - shorter than 5 bytes, or its length is not a multiple of 512:
      `envelope: bad plaintext framing`;
    - compression byte neither `0` nor `1`:
      `envelope: unsupported compression`;
    - length greater than the plaintext length minus 5:
      `envelope: bad payload length`;
    - any padding byte not zero: `envelope: non-zero padding`;
    - with compression byte `1`, unpack ([Compression](#compression)):
      `envelope: bad compressed payload`, `envelope: empty compressed
      payload` or `envelope: compressed payload too large`.
13. Only now change the session: the receiving chain key becomes the chain key
    for `n + 1`, the next expected sequence number becomes `n + 1`, and the
    message keys remembered in step 11 are added to the skipped keys. If
    `n - 256 > next` (some numbers got no key in step 11), the floor becomes
    `n - 256` unless it is already higher.
14. While there are more than 256 skipped keys, delete the one with the lowest
    sequence number `m`, and raise the floor to `m + 1`.
15. Return the payload.

Two of these failures mean that the receiver cannot use the session at all,
and are answered with a notice: `unknown_session` and `too_far_ahead`
([A session that is broken](#a-session-that-is-broken)).

A phone has one more step, between steps 12 and 13: it verifies the
workstation's signature on the payload, and fails with `message_signature`
([Messages from the workstation are signed](#messages-from-the-workstation-are-signed)).
In the reference crate that is `Session::open_signed`; `Session::open` is
the workstation's call and refuses to run on a phone's session, and
`Session::seal` refuses to run on a workstation's.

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

## Messages from the workstation are signed

Opening an envelope proves that its sender holds the session's chain keys.
Both ends hold them. So the envelope alone does not prove that a message
came from the workstation: a copy of a phone's stored session is enough to
write one. What a phone shows is what its user decides on, so every message
from the workstation also carries a signature that only the workstation can
make.

**In the direction workstation to phone, the payload of every envelope is a
signature followed by a message:**

| Offset | Size | Field | Value |
|--:|--:|:--|:--|
| 0 | 64 | Signature | Ed25519, by the workstation's identity key |
| 64 | the rest | Message | The UTF-8 text of one JSON message ([05-phone-api.md](05-phone-api.md#from-workstation-to-phone-workstationmessage)) |

<!-- include: examples/envelope/signed-payload.txt -->
```text
offset  length  field      bytes
     0      64  signature  8b 0e 2d 88 15 ee cf 1a 55 3b 22 cc 1f 12 3a 9c
                           05 4a 29 04 97 5e 53 13 6b 7b fd 94 56 b2 4e ea
                           d8 1f 48 9b 00 2e 8c 22 73 90 98 39 ee 16 0e f7
                           78 4c ac f1 73 a6 66 2e 92 8f 75 bd 12 e8 df 06
    64     109  message    7b 22 74 79 70 65 22 3a 22 70 61 69 72 65 64 22
                           2c 22 77 6f 72 6b 73 74 61 74 69 6f 6e 5f 69 64
                           ... 77 more bytes
   173          (end)
```

The identity key is the one whose public half is `i` in the pairing link
([01-pairing.md](01-pairing.md)). A phone keeps that public key with the
session. There is no way to change it short of pairing again.

The signature is over these bytes (the notation is in
[00-conventions.md](00-conventions.md#length-prefixed-fields)):

```text
"latch/v1/workstation-message" || 0x00
|| field(workstation_id)
|| field(device_id)
|| session_id          16 bytes
|| epoch               4 bytes, big-endian
|| seq                 8 bytes, big-endian
|| field(message)
```

<!-- include: examples/envelope/message-signing-input.txt -->
```text
offset  length  field                   bytes
     0      29  tag                     6c 61 74 63 68 2f 76 31 2f 77 6f 72 6b 73 74 61
                                        74 69 6f 6e 2d 6d 65 73 73 61 67 65 00
    29       4  workstation_id: length  00 00 00 1e
    33      30  workstation_id          77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 31
    63       4  device_id: length       00 00 00 2c
    67      44  device_id               64 65 76 5f 38 31 61 38 30 61 38 37 34 36 32 63
                                        66 35 61 65 36 33 38 66 39 32 34 63 34 38 64 35
                                        33 61 65 30 37 65 30 61 34 34 62 38
   111      16  session_id              5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e
   127       4  epoch                   00 00 00 00
   131       8  seq                     00 00 00 00 00 00 00 00
   139       4  message: length         00 00 00 6d
   143     109  message                 7b 22 74 79 70 65 22 3a 22 70 61 69 72 65 64 22
                                        2c 22 77 6f 72 6b 73 74 61 74 69 6f 6e 5f 69 64
                                        ... 77 more bytes
   252          (end)
```

`workstation_id`, `device_id`, `session_id` and `epoch` are the session's.
`seq` is the sequence number in the header of the envelope that carries the
message. `message` is the message's bytes exactly as they follow the
signature: nothing is parsed, sorted or written again before signing or
verifying.

So a signature fits one message, in one place: it does not verify for
another text, under another sequence number, in another session, for another
device or for another workstation. The reference functions are
`latch_proto::phone::workstation_message_signing_input`,
`Session::seal_signed` and `Session::open_signed`.

### The workstation

A workstation signs every message it seals. The longest message is 65,472
bytes (65,536 less the signature); a longer one fails with `too_large`.

A prepared envelope keeps its sequence number, so it is signed once and sent
again as the same bytes ([When to commit](#when-to-commit)). When a
workstation drops a prepared envelope without committing it and uses the
number for another message, it signs that message for the same number. Two
signed messages then exist for one number. Both are the workstation's own,
and a phone opens the first that arrives.

A workstation MUST NOT sign, with its identity key, anything whose bytes
start with this label and that it did not build as described here.

### The phone

A phone opens the envelope as in [Opening](#opening), with one more step
between steps 12 and 13, that is, after the payload has been decrypted and
unframed and **before the session changes**:

- If the payload is shorter than 64 bytes: `message_signature`.
- Build the signing input from the session's own identifiers and epoch, the
  sequence number `n` of the header, and the bytes after the first 64.
  Verify the first 64 bytes as an Ed25519 signature by the workstation's
  identity key. Verification is strict, as everywhere in the protocol: a
  signature that is not in canonical form, a weak (small-order) key, or a
  signature that does not verify all fail. On failure: `message_signature`.

Only then does step 13 change the session. For a late message (step 9) the
same check comes before the skipped key is deleted.

A phone MUST verify before it parses the message. A phone MUST NOT open an
envelope from the workstation in any way that skips this step, whatever the
message's `type` turns out to be.

When the check fails:

- The session is exactly as it was
  ([What a failed `open` must not do](#what-a-failed-open-must-not-do)). The
  sequence number is not used up: the workstation's own message for that
  number, if it comes, still opens.
- The phone MUST NOT show, store or act on any part of the message. It drops
  the envelope and does not ask the relay for it again.
- The phone MUST report it to its user as a possible attack. The envelope
  was encrypted with the session's keys and the workstation did not write
  what is inside, so somebody else holds those keys. The report SHOULD say
  that pairing again gives new keys.
- It is not a reason to send a "session broken" notice: the session works.

Every entry under `signed_messages.rejections` in `vectors/envelope.json` is
an envelope that opens and that a phone MUST refuse this way, with its
stored state byte for byte the same afterwards.

### Which messages are signed

All of them. The check is made before the type of the message is known, so
there is no type that travels unsigned, and a later version cannot add one
by accident.

| Message | Signed | What the user does with it |
|:--|:--|:--|
| `paired` | Yes | Believes that the workstation accepted the pairing, and reads its name |
| `event`, type `APPROVAL_REQUEST`, `DIFF_REVIEW`, `LOOP_DETECTED` | Yes | Decides. The decision is signed over the event's identifier and hashes, and the user chooses it from what the event shows |
| `event`, type `RUN_COMPLETE`, `ATTENTION` | Yes | Goes back to the workstation |
| `event`, a type this version does not know | Yes | Sees that there is an event this version cannot show |
| `decision_result` | Yes | Learns which of their decisions counted and how an event ended, or that a decision did not count and decides again |
| `command_result` | Yes | Believes that an agent is stopped, or will be |
| A message type this version does not know | Yes | Nothing: the phone ignores it after the check. The session moves, as for any message |

What reaches a phone outside of envelopes is not covered by this signature:

| Item | Why not | What limits it |
|:--|:--|:--|
| An entry of type `resolved`, without its envelope, and `paired` in the events answer ([05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq)) | They are the relay's statements, not the workstation's | `resolved` can only take an event off the list of waiting events, which a relay can do anyway by not delivering it. `paired` is a hint; the workstation's own word is the signed `paired` message |
| `session_broken` in the events answer | It has its own signature by the same key, under its own label ([below](#a-session-that-is-broken)) | |
| `pairing_reveal` | The phone has no session message before the code is shown | It is compared with the commitment in the link ([01-pairing.md](01-pairing.md#the-commitment)) |
| A blob | A blob is not a message | The signed event names the blob's key and the SHA-256 of its bytes, and the phone checks both ([Blobs](#blobs)) |
| [The sealed state of the card](#the-sealed-state-of-the-card) | Room: 64 bytes in each state, in a push that is full without them | Only the workstation and the phone hold its key. A false one could show a false count or a false question; no decision comes of a false question that the workstation would carry out ([below](#what-a-stolen-key-opens)) |
| Whether a workstation is away ([05-phone-api.md](05-phone-api.md#connected-or-away)) | It is the relay's statement | A phone shows it as a lack of news, and decides nothing by it |

Nothing changes in the direction phone to workstation. Its two messages, a
decision and a command, are signed by the device's decision key
([04-decisions.md](04-decisions.md)), and the workstation acts on nothing
else from a phone.

### Notes

What this defends against: somebody who holds a session's chain keys and
not the workstation's identity key. The phone's stored session is where
those keys are most exposed: in a copy of an app's data, in a backup, or,
for an app in a browser, in storage that page code can read while the
device's private keys cannot be read. Without the signature such a party
could write any event. The damaging case is a real, waiting event shown
with another command: the user approves what looks harmless, and the
decision, which names the event and carries the real action's hash, lets
the real action run. With the signature the phone shows only what the
workstation wrote.

What it does not defend against:

- A workstation that is itself taken over. It holds the identity key.
- Reading. Whoever holds the chain keys still reads every message in both
  directions. Pairing again is the remedy, which is why the phone tells its
  user.
- Withholding, delay and reordering, which a relay can always do.

Choices:

- *Every message, not only the events that ask for a decision.* One rule has
  no downgrade: there is no type an attacker can pick to get past the check,
  and the parser never reads bytes the workstation did not sign. The cost is
  64 bytes and one signature check per message.
- *Inside the encrypted payload.* The relay learns nothing new and cannot
  remove the signature without breaking the envelope.
- *Over the message and its place, not over the ciphertext.* The signed
  bytes do not depend on the random nonce, so a signer that lives in
  hardware signs something that can be shown and compared, and the vectors
  can be checked. The session identifier and the sequence number do the work
  that binding to the ciphertext would do.
- *The identity key, not a new key.* The phone already has it from the link,
  authenticated by the pairing, and it is the key that signs "session
  broken" notices. The label keeps the two kinds of signature, and the relay
  login, apart.
- *The session does not move on a failure.* Otherwise whoever holds the keys
  could use up the numbers of the workstation's own messages and make them
  unreadable.

The 64 bytes come out of what fits in a push
([05-phone-api.md](05-phone-api.md#size)).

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
| `too_far_ahead` | More than 65536 past the next expected number | Drop the envelope, and tell the sender with a notice ([below](#a-session-that-is-broken)): the two sides have lost each other and must pair again |
| `unknown_session` | The envelope names a session the receiver does not hold | The same |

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
more than 65536 envelopes ahead without one of them arriving cannot continue.
The receiver says so with a notice, and the two sides pair again. An event
takes two numbers, one for itself and one for its result, so at one event a
minute that is about 22 days with not one envelope delivered. The 256 keys
that are kept for late envelopes cover about 128 events.

`vectors/envelope.json`, `sequences`, shows the session state after each step
of several delivery orders: jumps of exactly 256, 257, 10000, 65536 and 65537
positions from a fresh receiver, and late envelopes inside and outside the
range of kept keys.

## Session identifier

Every session has an identifier of 16 bytes. Both sides derive it from the
pairing handshake, next to the chain keys
([01-pairing.md](01-pairing.md#key-derivation)):

```text
session_id = HKDF-Expand(PRK, info = "latch/v1/session-id", 16 bytes)
```

- It is **not secret**. It travels in clear in the header of every envelope.
  HKDF output under one `info` says nothing about the output under another,
  so it tells an observer nothing about the chain keys or the six-digit code.
- It is **fixed for the life of the session**. It does not change when the
  chains move, and the stored state keeps it.
- A new pairing gives a new identifier, also between the same phone and the
  same workstation.
- It is **authenticated**: it is part of the header, and the header is in the
  associated data. An envelope whose identifier was rewritten does not open
  (`session_identifier_rewritten` in the vectors).

A receiver compares the identifier before it touches a key (step 6 of
[Opening](#opening)). So it knows at once that an envelope belongs to a
session it does not hold, instead of learning only that "authentication
failed", which a damaged or forged envelope also gives.

Note on the choice. The identifier could have been left out and derived by
trial decryption, or made a hash of the two public identifiers. Trial
decryption cannot tell "another session" from "forged", and the public
identifiers do not change when a session is replaced. 16 bytes from the
handshake cost 16 bytes per envelope and need no state beyond the session.

`vectors/pairing.json` gives the identifier of its session
(`expected.session_id_hex`); `vectors/envelope.json` uses a chosen one.

## A session that is broken

A party that receives an envelope it can never use tells the other side, so
that the user is asked to pair again instead of waiting for answers that
cannot come. The notice cannot be sealed with the session, which is the thing
that is broken. It is sent in clear and **signed with the sender's long-lived
key**:

| Sender | Key that signs | The receiver knows it from |
|:--|:--|:--|
| Workstation | Its Ed25519 identity key | The pairing link (`i`) |
| Phone | Its Ed25519 request key for this pairing (`auth_key`) | The device description |

### When a notice is sent

A party sends a notice when all of this holds:

1. It received an envelope in the other side's sending direction, through the
   relay, for one pairing: a workstation in a `decision` or a `message`
   frame, which name the device; a phone in the queue or the push of one of its device
   identifiers.
2. It cannot use the session the envelope names:
   - opening failed with `unknown_session` or with `too_far_ahead`; or
   - (workstation only) it holds no pairing with the device the frame names.
     It then reads the session identifier from the envelope's header, bytes 3
     to 18, after the checks of steps 1 to 4 of [Opening](#opening).
3. It did not send a notice about the same device in the last 10 minutes.

**No other failure is answered with a notice.** `authentication` is what a
damaged or forged envelope gives, `replay` and `too_old` are what a repeated
one gives, and none of them says anything about the session. A party MUST NOT
send a notice for them.

**At most one notice per device in 10 minutes**
(`SESSION_BROKEN_MIN_INTERVAL_MS`), whatever arrives in between. A party
keeps the time of its last notice for each device; for devices it holds no
pairing with, a workstation keeps at most 256 such times and sends no notice
while that table is full of entries younger than 10 minutes. Someone who can
put envelopes in front of a party therefore gets at most one signature per
device per 10 minutes out of it, over a text they could have written
themselves.

### The notice

<!-- include: examples/phone/session-broken-request.json -->
```json
{
  "notice": {
    "workstation_id": "wks_00000000000000000000000001",
    "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
    "sender": "phone",
    "session_id": "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e",
    "sent_at_unix_ms": 1800000000000,
    "signature": "5BZgXtY8p8BRS7OwdnbJlTEzU0ePDQhxxUPyq5DTiu-dKUeSAgoaE8wgf8dZM8YlzXs0DGrPF4Xdojan8t9tAA"
  }
}
```

| Field | Value |
|:--|:--|
| `workstation_id`, `device_id` | The pairing |
| `sender` | `workstation` or `phone`. A closed enumeration: any other value is refused |
| `session_id` | The session identifier from the header of the envelope the sender could not use, 32 lowercase hex characters |
| `sent_at_unix_ms` | The sender's clock when it signed |
| `signature` | Ed25519 over the signing input, 64 bytes, base64url |

The signing input:

```text
"latch/v1/session-broken" || 0x00
|| field(workstation_id)       UTF-8
|| field(device_id)            UTF-8
|| sender                      1 byte: 01 workstation, 02 phone
|| session_id                  16 bytes
|| sent_at_unix_ms             8 bytes, big-endian
```

<!-- include: examples/envelope/session-broken-signing-input.txt -->
```text
offset  length  field                   bytes
     0      24  label                   6c 61 74 63 68 2f 76 31 2f 73 65 73 73 69 6f 6e
                                        2d 62 72 6f 6b 65 6e 00
    24       4  workstation_id: length  00 00 00 1e
    28      30  workstation_id          77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 31
    58       4  device_id: length       00 00 00 2c
    62      44  device_id               64 65 76 5f 38 31 61 38 30 61 38 37 34 36 32 63
                                        66 35 61 65 36 33 38 66 39 32 34 63 34 38 64 35
                                        33 61 65 30 37 65 30 61 34 34 62 38
   106       1  sender                  01
   107      16  session_id              5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e
   123       8  sent_at_unix_ms         00 00 01 a3 18 5c 50 00
   131          (end)
```

### How it travels

| From | Carried by | The relay |
|:--|:--|:--|
| Workstation | `session.broken.send` frame ([02-relay.md](02-relay.md#sessionbrokensend-workstation-to-relay)) | keeps the newest notice for the device and returns it in `session_broken` of every answer to `GET /v1/devices/{device_id}/events` ([05-phone-api.md](05-phone-api.md#session-broken-notices)) |
| Phone | `POST /v1/devices/{device_id}/session-broken`, a signed request ([05-phone-api.md](05-phone-api.md#session-broken-notices)) | passes it to the workstation as a `session.broken` frame ([02-relay.md](02-relay.md#sessionbroken-relay-to-workstation)), at once or when the workstation next logs in |

The relay checks what it can (the names in the notice, and the signature,
because it holds both public keys), so that it does not store or forward
rubbish. The receiver does not rely on that: it makes every check below
itself.

### When a notice counts

The receiver checks, in this order (`latch_crypto::notice::check_session_broken`):

1. `workstation_id` and `device_id` are those of a pairing it holds.
2. `sender` is the other side of that pairing. A party's own notice, sent
   back to it, does not count.
3. `session_id` is the identifier of the session it holds **now** for that
   pairing. A notice about any other session says nothing about this one.
4. The signature verifies under the other side's long-lived key, as the
   receiver learned it at pairing.

The first three fail with `notice`, the last with `signature`. **A notice
that fails any check is ignored**: nothing is marked, nothing is shown to the
user, nothing is sent back.

The time is not checked. A session identifier is never used for a second
session, so an old notice shown again can only repeat what it said the first
time. `sent_at_unix_ms` is signed so that the receiver can show it.

### What a notice does

A notice that counts has **exactly one effect**: the receiver marks that
pairing as broken and tells the user to pair the phone again.

- It deletes no key and no session, on either side.
- It does not revoke the device, cancel an event, answer a pending request or
  change what the workstation does while the user is away.
- It causes no notice in return.
- The mark stays until the user removes the pairing or pairs again. A second
  notice changes nothing.

The workstation shows the mark in `latch devices` and `latch status`
([06-local.md](06-local.md)); the phone app shows it next to the workstation.
A phone that pairs again names its old device identifier in
`replaces_device_id` ([01-pairing.md](01-pairing.md#pairing-again)), and the
workstation removes the old entry when the user confirms.

### Notes

- **Who can cause a false notice.** The header of an envelope is not secret,
  so the relay can build an envelope that names a real session and a sequence
  number far ahead. The receiver answers `too_far_ahead` with a genuine
  notice, and the other side marks a working pairing as broken. The relay can
  already stop every message between the two, so this gives it nothing new:
  the cost to the user is one more pairing, and pairing is protected by the
  six-digit code. Nobody but the relay can do it: a decision reaches the
  workstation only in a request signed by the phone, and events reach the
  phone only from the relay. To confirm: whether `too_far_ahead` should stay a
  reason for a notice ([open-items.md](open-items.md)). Without it, a session
  whose receiver fell more than 65536 envelopes behind would fail in silence.
- **What is not detected.** A sender that was restored from an old copy of
  its state seals with sequence numbers the receiver has already seen. The
  receiver answers `replay` or `too_old`, exactly as it does for a real
  replay, and sends no notice. The user sees decisions that do not arrive and
  pairs again without being told to.
- **Why a signature and not a message in the session.** The party that sends
  the notice is the one that cannot use the session. The long-lived keys are
  the only thing both sides still share.

`vectors/notice.json` has notices that count, notices that do not, and the
sending limit. `vectors/envelope.json` marks, for each refused envelope,
whether it is answered with a notice (`calls_for_notice`).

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
  "session_id": "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e",
  "skipped": {
    "1": "OuCzKzOWs7Xxw5GlVO5MBIB3Y3KP91npT-XQd05luvs"
  },
  "state_version": 3,
  "workstation_id": "wks_00000000000000000000000001"
}
```

| Field | Value |
|:--|:--|
| `state_version` | `3`. Any other value is refused when loading |
| `role` | `workstation` or `phone` |
| `workstation_id`, `device_id` | The identifiers in the associated data |
| `session_id` | The session identifier, 32 lowercase hex characters |
| `epoch` | `0` |
| `send.key`, `recv.key` | The current chain keys, 32 bytes, base64url without padding |
| `send.next_seq`, `recv.next_seq` | The next sequence numbers |
| `skipped` | An object. Each name is a sequence number in decimal; each value is that message's key, base64url. At most 256 entries |
| `recv_floor` | The receiving floor |
| `card_chain.key`, `card_chain.step` | The card key, 32 bytes, base64url without padding, and [its step](#the-key-moves-on). `card_chain` is left out when the session has none. It came later than the other fields, and `state_version` stayed: a program that does not know the field goes on without a card |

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

## The sealed state of the card

What a phone shows on its lock screen while agents work
([05-phone-api.md](05-phone-api.md#the-card)) does not travel in envelopes.
Three things are different from a message:

- **Only the newest one counts.** A state replaces the one before it, and most
  states are never delivered. In the ratchet every one of them would cost a
  sequence number and leave a skipped key.
- **It is opened where the session is out of reach.** iOS draws a Live
  Activity in an extension of the app that is refused the keychain, where the
  session lies, and that can write nothing: it could not store a session
  that moved. This was seen on one iPhone with iOS 27.2.1, where the same
  extension opened a sealed state with a key from a file.
- **Whoever draws it may open the same state many times.**

So a state is sealed with a key of its own. It does not move with each state, as
in the ratchet, but [once a day](#the-key-moves-on).

- Key: `seal_key` of the workstation's present step, the same for both forms.
- Nonce: 24 random bytes, new for each form of each state.
- Cipher: XChaCha20-Poly1305, as for envelopes.

<!-- include: examples/envelope/card-layout.txt -->
```text
offset  length  field       bytes
     0       1  version     01
     1       4  step        00 00 00 03
     5      24  nonce       67 67 67 67 67 67 67 67 67 67 67 67 67 67 67 67
                            67 67 67 67 67 67 67 67
    29     256  ciphertext  0e b2 72 7a 3d 81 be 02 b9 4d cb 6e 54 04 f2 42
                            86 75 82 fb 85 22 fd c7 ca 49 76 75 db 5b 49 66
                            ... 224 more bytes
   285      16  tag         32 3a 79 b4 ad 10 a4 84 51 f7 6f eb 6e 9d 33 e6
   301          (end)
```

| Offset | Size | Field | Value |
|--:|--:|:--|:--|
| 0 | 1 | Version | `1` |
| 1 | 4 | Step | The step of the key, 32-bit unsigned, big-endian |
| 5 | 24 | Nonce | Random |
| 29 | 1152 or 256 | Ciphertext | Of the framed state, below |
| 1181 or 285 | 16 | Tag | |

Associated data:

```text
"latch/v1/card" || 00 || version || step || session_id || field(workstation_id) || field(device_id)
```

<!-- include: examples/envelope/card-associated-data.txt -->
```text
offset  length  field                   bytes
     0      14  label                   6c 61 74 63 68 2f 76 31 2f 63 61 72 64 00
    14       1  version                 01
    15       4  step                    00 00 00 03
    19      16  session_id              5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e 5e
    35       4  workstation_id: length  00 00 00 1e
    39      30  workstation_id          77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 31
    69       4  device_id: length       00 00 00 2c
    73      44  device_id               64 65 76 5f 38 31 61 38 30 61 38 37 34 36 32 63
                                        66 35 61 65 36 33 38 66 39 32 34 63 34 38 64 35
                                        33 61 65 30 37 65 30 61 34 34 62 38
   117          (end)
```

`field(x)` is defined in [00-conventions.md](00-conventions.md#length-prefixed-fields).
The label and the key are both used for nothing else, so a state can never be
taken for an envelope or a blob, nor one of those for a state.

### The key moves on

Both sides hold a chain key and the number of its step. Step 0 is `card_key`
from the pairing ([01-pairing.md](01-pairing.md#key-derivation)). From the chain
key of step n come two keys, and nothing leads back from either:

```text
chain_key(n + 1) = HKDF-Expand(chain_key(n), info = "latch/v1/card-next", 32 bytes)
seal_key(n)      = HKDF-Expand(chain_key(n), info = "latch/v1/card-seal", 32 bytes)
```

`HKDF-Expand` is that of RFC 5869 with SHA-256. The info strings are the ASCII
bytes shown, with no terminator. A chain key seals nothing itself.

**A step is a counter, not a date.** It stands in clear in each sealed state, so
the phone goes by what the workstation did, and the two clocks need not agree.

**The workstation** moves on, for each phone by itself:

- at the earliest 24 hours after the last time (`CARD_STEP_MS`), by its own
  clock, and by one step only, however long it was off or however far the clock
  jumped. It SHOULD do so every day, also while the phone wants no card;
- never back. When its clock was set back behind the last time, the 24 hours
  begin again at the present time, and the step stays;
- in this order: derive the next chain key, write it **to disk in place of the
  old one**, as a whole file, and only then seal with it. When the write fails,
  it goes on with the old key and tries again. After a crash between the two, the
  file is one step ahead of what was sealed, and the phone follows that.

It MUST NOT seal with a key that is not on disk: after a crash it would seal with
the one before, which the phone no longer opens.

**The phone** follows:

- It opens a state of its own step and of a later one, up to 4096 steps ahead
  (`CARD_STEPS_AHEAD_MAX`; eleven years of a step each day). It derives the keys
  in between in memory. The limit bounds the work that a false step can cause,
  because a step is not proven until the state opens.
- It never opens a state of an earlier step.
- When the **app** has opened a state of a later step, it stores that step's chain
  key in place of its own. From then on, older recordings are closed on the phone
  too. A state that did not open MUST NOT move anything.
- **The code that draws the card only reads.** It derives forward each time, and
  shows the right thing before the app has run again.

**Who may write on the phone.** Only what may write the session writes the chain
key, under the same lock and by the same rule
([docs/bindings.md](../bindings.md#the-card-on-the-lock-screen)). Where the drawing
code cannot read the session, the app gives it a copy of the key, with the step and
the three identifiers of the associated data. The app alone writes the copy: after
the session, under the session's lock, and as a whole file that takes the place of
the old one. **A write never goes back.** The session takes only a later step, and
the copy is replaced only by a later step of the same pairing or by the key of a
new pairing.

A crash can come between any two of these writes, and every key it leaves works:

| What was written | What is true then |
|:--|:--|
| Nothing | Session and copy open the new state as before. The app follows with the next state it opens |
| The session, not the copy | The copy is behind and still opens every later state. The app compares the two at each start and writes the copy |
| Both | Done |

A workstation whose files were put back to an earlier copy seals with a step that
the phone may have left. Its envelopes do not open then either
([A session that is broken](#a-session-that-is-broken)), and pairing again mends
both.

### Framing and constant length

```text
length of the text, 2 bytes, big-endian  ||  the JSON text of the state  ||  zeros
```

| Form | Framed (`latch_proto::card`) | Sealed | As base64url |
|:--|--:|--:|--:|
| Full | 1152 bytes, `CARD_FULL_PLAINTEXT_LEN` | 1197 bytes, `SEALED_CARD_FULL_LEN` | 1596 characters |
| Short | 256 bytes, `CARD_SHORT_PLAINTEXT_LEN` | 301 bytes, `SEALED_CARD_SHORT_LEN` | 402 characters |

<!-- include: examples/envelope/card-plaintext.txt -->
```text
offset  length  field        bytes
     0       2  text length  00 c5
     2     197  text         7b 22 73 61 69 64 5f 61 74 5f 75 6e 69 78 5f 6d
                             73 22 3a 31 38 30 30 30 30 30 31 32 30 30 30 30
                             ... 165 more bytes
   199      57  zeros        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
                             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
                             00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
                             00 00 00 00 00 00 00 00 00
   256          (end)
```

**A sealed state is one of these two lengths and no other**, whatever it says.
A text that does not fit in the full form is made to fit by leaving out a part
as a whole and saying so ([05-phone-api.md](05-phone-api.md#the-question)). A
writer MUST NOT cut a text, and MUST NOT seal a form of another length. The
text is not compressed: its length would then depend on what it says, and a
question that fits today would not fit tomorrow.

### Opening a state

In this order. A state that fails a step is **no news**: the phone goes on
with the one it has, which gets old, and shows no error.

1. The length is 1197 or 301.
2. The version is 1.
3. The step is not before the phone's own (`too_old`), and not more than 4096
   steps past it (`too_far_ahead`).
4. The state opens with `seal_key` of that step and the associated data.
5. The two length bytes name a text that lies inside, and every byte after the
   text is zero.
6. The text reads as a state. What a reader does with a status or a question
   it does not understand is in [05-phone-api.md](05-phone-api.md#the-card): it
   never fails on one.

Opening by itself changes nothing, and a state opens any number of times. Two
states of one step both open, so a phone goes by the time in them: it keeps the
one with the later `said_at_unix_ms` and drops the other, and it takes none that lies
in the future ([05-phone-api.md](05-phone-api.md#how-old-a-state-is)).

`vectors/card.json` holds sealed states in both forms and ones that MUST NOT
open.

### What a stolen key opens

- **Nothing from before its step.** The keys of earlier steps are gone on both
  sides, and none can be worked out from a later one. A thief who recorded states
  for a year and then takes the key has those of the day it moved on last, and
  what comes after: how many agents worked and when, and the questions that
  fitted, with their commands. For envelopes the bound is a single message; here
  it is a day, or longer where the app did not run or the computer was off.
- **Everything that follows, until the phone pairs again.** Moving on does not
  lock a thief out: whoever has a chain key derives the next ones. Pairing again
  makes a new chain.
- **It opens nothing else.** No envelope, no diff, no blob. No decision can be
  signed with it, and it says nothing about the chain keys: HKDF output under
  one `info` tells nothing about the output under another.
- **It may have to lie where it is less safe.** The extension on an iPhone
  reads it from a file in the folder it shares with the app, which can be read
  from the first unlock after a start until the phone is switched off. A
  phone gives that place the card key, and MUST NOT put a session or a
  decision key there.
- **A holder can also write states.** The phone cannot tell who sealed one,
  because a workstation signs none of them. Such a party also has to get the
  state to the phone, so it is the relay, or works with it. It could then show
  a false count, or a false question. It cannot have one action approved in
  place of another: a phone offers to let an action run only when the whole
  action stands in the state and gives the digest that the decision is signed
  over ([05-phone-api.md](05-phone-api.md#answering-from-the-card)), and a
  workstation carries out a decision only for a request of its own with exactly
  that digest ([04-decisions.md](04-decisions.md)). It can mislead someone into
  a "no" or into thinking that nothing waits, and it can show an action with a
  lower risk than it has or without the reasons for it: the digest does not
  cover them. The workstation still asks for the presence that its own risk level
  needs.
- **A holder who works with the relay can also stop the card.** A state that
  they seal with a far later step moves the phone there, and it opens nothing of
  the workstation any more. The card then gets old and says so. Requests, their
  notifications and the answers in the app go on, and pairing again mends it.
- **The relay can hold a state back or send one of the same step again.** The key
  does not help it to do more. The time inside a state shows its age, and a phone
  shows that time ([05-phone-api.md](05-phone-api.md#how-old-a-state-is)). It
  cannot move the step: a changed one does not open.
