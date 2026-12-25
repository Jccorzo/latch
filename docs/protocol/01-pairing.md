# 1. Pairing

Pairing turns a QR code on the workstation's screen into a session between
that workstation and one phone. It takes one handshake message from the phone
to the workstation, one value that the workstation reveals in return, both
carried by the relay, and one confirmation by the user.

Reference code: `latch_proto::pairing`, `latch_crypto::pairing`.
Vectors: `vectors/pairing.json`.

## Sequence

```text
Workstation                         Relay                              Phone
    |  pair.init {request_id}         |                                  |
    |-------------------------------->|                                  |
    |  pair.slot {slot_id, expires}   |                                  |
    |<--------------------------------|                                  |
    |                                                                    |
    |  makes a pairing key, a pairing secret and a reveal value; shows the
    |  link, which holds a commitment to the reveal value, as a QR code
    |  ................................................................> |  scans
    |                                 |                                  |
    |                                 |  POST /v1/pair/{slot_id}/complete|
    |                                 |  {device, handshake, push}       |
    |                                 |<---------------------------------|
    |  pair.completed                 |                                  |  shows
    |  {slot_id, device, handshake}   |                                  |  no code
    |<--------------------------------|                                  |  yet
    |                                                                    |
    |  reads the one handshake; only if it is sound:
    |                                 |                                  |
    |  pair.reveal {slot_id, value}   |                                  |
    |-------------------------------->|  GET /v1/devices/{id}/events     |
    |                                 |<---------------------------------|
    |                                 |  {..., pairing_reveal}           |
    |                                 |--------------------------------->|
    |                                                                    |
    |                 checks the value against the commitment in the link;
    |                 stops if it does not match
    |                                                                    |
    |  both sides show the same six digits; the user compares them and
    |  answers on the workstation
    |                                 |                                  |
    |  pair.accept {slot_id, device}  |                                  |
    |  or pair.reject {slot_id}       |                                  |
    |-------------------------------->|                                  |
    |                                 |                                  |
    |  first envelope: {"type":"paired", ...}  (see 05-phone-api.md)     |
    |-------------------------------->| - - - - - - - - - - - - - - - -> |
```

The relay frames are in [02-relay.md](02-relay.md) and the phone's requests
are in [05-phone-api.md](05-phone-api.md). The order of the messages is part
of the protocol: see [The order of the messages](#the-order-of-the-messages).

## Keys used in pairing

| Key | Algorithm | Made by | Lifetime | Role |
|:--|:--|:--|:--|:--|
| Workstation identity key | Ed25519 | Workstation | Long-term | Its public half is in the link and is bound into the handshake. It also signs the relay login, every message the workstation sends to a phone, and "session broken" notices |
| Pairing key | X25519 | Workstation | One pairing attempt | The workstation's static key in the handshake. Its public half is in the link |
| Pairing secret | 32 random bytes | Workstation | One pairing attempt | The Noise pre-shared key. In the link |
| Reveal value | 32 random bytes | Workstation | One pairing attempt | Kept secret until the workstation has read the phone's handshake, then sent to the phone. The link holds a commitment to it. Half of what the six-digit code is made from |
| Phone agreement key | X25519 | Phone | Long-term | The phone's static key in the handshake. Sent encrypted |
| Phone ephemeral key | X25519 | Phone | One handshake | The Noise ephemeral key |
| Phone decision key | ECDSA P-256 | Phone | Long-term | Signs every decision of this device. Public half sent in the handshake payload |
| Phone request key (`auth_key`) | Ed25519 | Phone | One pairing: made new for every pairing, kept for as long as the pairing lasts | Signs HTTPS requests to the relay. Public half sent in the handshake payload and, in clear, to the relay. The device identifier is derived from it |

The workstation generates a new pairing key, a new pairing secret and a new
reveal value for every attempt with the operating system's random source. All
three are **single-use**: they process at most one handshake message, and the
workstation MUST discard them once an attempt is accepted, refused or
expired.

The reference type enforces this: `PairingOffer::accept` takes the offer by
value, so the same key and secret cannot read a second handshake, whether the
first one succeeded or failed. The relay's slot is single-use as well
([05-phone-api.md](05-phone-api.md)). After a failed handshake the user starts
pairing again, with a new slot, a new offer and a new QR code.

An X25519 public key is the 32-byte result of X25519(private, 9) as in
RFC 7748. An Ed25519 public key is the 32 bytes of RFC 8032. The P-256 public
key is the 65-byte uncompressed SEC1 point: `04`, then X, then Y, 32 bytes
each.

## The pairing link

The link holds everything the phone needs. It has two spellings with the same
parameters:

| Form | Text | For |
|:--|:--|:--|
| App | `latch://pair?<parameters>` | The installed app |
| Web | `https://<site>/pair#<parameters>` | A page that opens or installs the app. The parameters are in the fragment so that a browser does not send them to the web server |

<!-- include: examples/pairing/link.txt -->
```text
latch://pair?v=1&r=https%3A%2F%2Frelay.example&s=slot_00000000000000000000000003&w=wks_00000000000000000000000001&n=Test+laptop+%26+caf%C3%A9&k=zo060cy2M-x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk&p=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM&i=iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w&c=Szu4Nr5IJGn78AJoceTi1kC1UKQHo1reSKnZUW-Lwhg
https://latch.example/pair#v=1&r=https%3A%2F%2Frelay.example&s=slot_00000000000000000000000003&w=wks_00000000000000000000000001&n=Test+laptop+%26+caf%C3%A9&k=zo060cy2M-x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk&p=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM&i=iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w&c=Szu4Nr5IJGn78AJoceTi1kC1UKQHo1reSKnZUW-Lwhg
```

### Parameters

| Name | Required | Value |
|:--|:--|:--|
| `v` | yes | Link version. MUST be `1` |
| `r` | yes | Base URL of the relay, for example `https://relay.example`. See [The relay URL](#the-relay-url) |
| `s` | yes | The slot identifier from `pair.slot`. An identifier as in [00-conventions.md](00-conventions.md#identifiers) |
| `w` | yes | The workstation identifier. An identifier as in [00-conventions.md](00-conventions.md#identifiers) |
| `n` | no | The workstation's label, shown to the user. Empty when missing |
| `k` | yes | Public half of the pairing key: 32 bytes, base64url without padding |
| `p` | yes | The pairing secret: 32 bytes, base64url without padding |
| `i` | yes | The workstation's Ed25519 identity public key: 32 bytes, base64url without padding |
| `c` | yes | The commitment to the workstation's reveal value: 32 bytes, base64url without padding. See [The six-digit code](#the-six-digit-code) |
| `ref` | no | A short name for the application that started the pairing. Not part of the handshake |

### Writing a link

The parameters are written in the order of the table, `ref` last and only when
present, as `name=value` pairs joined with `&`. Names and values use
`application/x-www-form-urlencoded` encoding of their UTF-8 bytes:

- letters, digits and `*` `-` `.` `_` are written as they are;
- a space is written as `+`;
- every other byte is written as `%` and two uppercase hex digits.

So `Test laptop & café` becomes `Test+laptop+%26+caf%C3%A9`. The base64url
alphabet needs no escaping.

For the web form, the site's base URL has any trailing `/` removed, then
`/pair#` and the parameters are appended.

### Reading a link

1. If the text starts with `latch://pair?`, the parameters are everything
   after that prefix. They MUST NOT contain `#`: the app form has no
   fragment.
2. Otherwise the text MUST contain `#`. Call the part before the first `#` the
   address and the part after it the parameters. The address MUST be an
   `https://` URL with a host, read by the rules of
   [The relay URL](#the-relay-url) except that a query is allowed: no user
   name or password, a host that is a DNS name or an IP address, a valid port
   if there is one. Take the path of the address (what follows the host and
   port, up to the first `?`), remove trailing `/` characters, and the result
   MUST end with `/pair`. So `https://pair#...` and `https:///pair#...` are
   not pairing links.
3. Anything else is not a pairing link.
4. Split the parameters as `application/x-www-form-urlencoded`: pairs
   separated by `&`, name and value separated by the first `=`, `+` read as a
   space, `%xx` read as a byte with either case of hex digit.
5. A name that is not in the table is ignored. When a name appears more than
   once, the last value is used.
6. `v` MUST be present and equal to `1`. Version `0` was the link without a
   commitment. It is refused like any other version: there is no pairing
   without the commitment, and a phone MUST NOT fall back to one.
7. `r`, `s`, `w`, `k`, `p`, `i` and `c` MUST be present. `k`, `p`, `i` and
   `c` MUST decode, as strict base64url without padding, to exactly 32
   bytes.
8. `r` MUST be a relay URL as defined below.
9. `s` and `w` MUST each be an identifier: 1 to 64 characters from
   `A-Z a-z 0-9 _ - .`, and not `.` or `..`
   ([00-conventions.md](00-conventions.md#identifiers)). An empty value is
   refused.

A link that fails any step MUST be refused as a whole. A phone MUST NOT
contact the relay named in a link it refused.

Reference code: `PairingLink::parse` applies every step.
`PairingLink::validate` applies steps 8 and 9 to a link that was built in
code; a workstation calls it before it shows a link, so that it never shows a
QR code every phone will refuse. `latch_proto::pairing::validate_relay_url`
is step 8 alone.

The label `n` and the name `ref` are shown to the user and are otherwise
free text. They have no length limit yet
([open-items.md](open-items.md#g-5-length-limits-in-the-pairing-link)).

### The relay URL

The value of `r` is the base URL of the relay. The phone sends its pairing
request and every later request there, so the rules are strict.

- The scheme is `https`, written in lower case.
- The scheme may be `http` only when the host is the machine itself:
  the name `localhost` (in any letter case), an IPv4 address in `127.0.0.0/8`,
  or the IPv6 address `[::1]`. This exists for a relay on a development
  machine. An address on a local network, such as `192.168.1.20`, is not the
  machine itself, and `http` is refused for it.
- A host is required. It is one of:
  - a DNS name in ASCII: labels of 1 to 63 letters, digits and hyphens, not
    starting or ending with a hyphen, joined by dots, at most 253 characters,
    with no empty label and no trailing dot. An international name is written
    in its `xn--` form;
  - an IPv4 address written as four decimal numbers. A name whose last label
    is a number is read as an IPv4 address and refused unless it has exactly
    that form, so `127.1` and `0x7f.0.0.1` are refused;
  - an IPv6 address in square brackets, with no zone.
- A port is optional: `:` and 1 to 5 digits, from 1 to 65535.
- There is no user name or password: `@` MUST NOT appear before the path.
- There is no query and no fragment: the value MUST NOT contain `?` or `#`.
- A path is allowed. Requests are sent to the URL with any trailing `/`
  removed and the request path appended.
- Every character is printable ASCII (`0x21` to `0x7e`) and is not one of
  `"`, `<`, `>`, `\`, `^`, `{`, `|`, `}` or a backtick. A space, a control
  character or a character outside ASCII anywhere in the value is refused.

The relay URL is kept as written: a reader does not lower-case or otherwise
rewrite it. The name that is signed for the relay is derived from it by the
rule in [02-relay.md](02-relay.md#the-relay-host).

A consequence for development: a phone cannot pair with a relay that is
reached by plain `http` on another machine. Put TLS in front of such a relay,
or run the relay and the phone on one machine.

`vectors/pairing.json` lists links that MUST parse (`link_acceptances`) and
links that MUST be refused (`link_rejections`).

A phone MUST treat a scanned link as untrusted input: anyone can print a QR
code. What protects the user is the comparison of the six-digit code and the
fact that pairing only gives the *workstation* power over the phone's
notifications, not the reverse.

## The handshake

The handshake is `Noise_Xpsk1_25519_ChaChaPoly_SHA256` from the Noise Protocol
Framework. In Noise notation:

```text
Xpsk1:
  <- s
  ...
  -> e, es, s, ss, psk
```

It is a one-way pattern with a single message.

| Noise role | Party | Static key `s` |
|:--|:--|:--|
| Initiator | Phone | Its long-term agreement key |
| Responder | Workstation | The single-use pairing key, known to the phone from link parameter `k` |

- **Pre-shared key:** the 32-byte pairing secret (link parameter `p`), at
  position 1, which means it is mixed in at the end of the first message.
- **Prologue:** the label `latch/v1/pair`, a zero byte, then four
  length-prefixed fields: the slot identifier, the workstation identifier,
  the workstation's identity public key and the commitment, all exactly as in
  the link.
- **Payload:** the device description, as JSON.

The prologue for the example link:

<!-- include: examples/pairing/prologue.txt -->
```text
offset  length  field                   bytes
     0      14  tag                     6c 61 74 63 68 2f 76 31 2f 70 61 69 72 00
    14       4  slot_id: length         00 00 00 1f
    18      31  slot_id                 73 6c 6f 74 5f 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 30 33
    49       4  workstation_id: length  00 00 00 1e
    53      30  workstation_id          77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 31
    83       4  identity_key: length    00 00 00 20
    87      32  identity_key            8a 88 e3 dd 74 09 f1 95 fd 52 db 2d 3c ba 5d 72
                                        ca 67 09 bf 1d 94 12 1b f3 74 88 01 b4 0f 6f 5c
   119       4  commitment: length      00 00 00 20
   123      32  commitment              4b 3b b8 36 be 48 24 69 fb f0 02 68 71 e4 e2 d6
                                        40 b5 50 a4 07 a3 5a de 48 a9 d9 51 6f 8b c2 18
   155          (end)
```

The relay URL, the label, the referrer and the link version are **not** in the
prologue. The pairing key is bound through the `es` and `ss` operations.

The commitment is in the prologue so that the phone and the workstation agree
on it or have no handshake at all: a phone whose link carried another
commitment produces a message the workstation cannot read. The link version
needs no place of its own, because the label of the prologue changed with it.

### The handshake message

<!-- include: examples/pairing/handshake.txt -->
```text
offset  length  field                                                     bytes
     0      32  e: the phone's ephemeral public key, in clear             50 a6 14 09 b1 dd d0 32 5e 9b 16 b7 00 e7 19 e9
                                                                          77 2c 07 00 0b 1b d7 78 6e 90 7c 65 3d 20 49 5d
    32      48  s: the phone's agreement public key, encrypted, with tag  d0 f1 b2 ca 9d 2d 35 75 a5 bd 34 ea 3b ba 0c a4
                                                                          51 f8 ee 3e c3 17 8f 27 20 ed 64 d2 7e 1c 2d ed
                                                                          ac 2b 2c 69 fc ed dd eb f2 1d c3 83 d2 6c da d6
    80     299  payload: the device description, encrypted, with tag      5d 8a 78 ea 0e f2 f8 4a f0 39 f8 e5 6a 0f 6d 8c
                                                                          30 47 14 52 8a 91 65 03 7e 5f b3 e3 65 37 b8 d1
                                                                          ... 267 more bytes
   379          (end)
```

The message is 96 bytes longer than the payload. A message longer than 4096
bytes is refused by both sides.

### Step by step

This section restates what the Noise specification requires for this pattern,
so that the bytes can be checked without a Noise library. The tests in
`crates/latch-vectors/tests/independent.rs` follow these steps with plain
primitives and obtain the vector's bytes.

State: a hash `h` (32 bytes), a chaining key `ck` (32 bytes), an optional
cipher key `k` (32 bytes) and a counter `n`.

Operations:

- `MixHash(data)`: `h = SHA-256(h || data)`.
- `HKDF(ck, input)` gives up to three 32-byte outputs:
  `t = HMAC-SHA-256(ck, input)`, `o1 = HMAC-SHA-256(t, 01)`,
  `o2 = HMAC-SHA-256(t, o1 || 02)`, `o3 = HMAC-SHA-256(t, o2 || 03)`.
- `MixKey(input)`: `(ck, k) = (o1, o2)` of `HKDF(ck, input)`; `n = 0`.
- `MixKeyAndHash(input)`: with `(o1, o2, o3)` of `HKDF(ck, input)`: `ck = o1`,
  `MixHash(o2)`, `k = o3`; `n = 0`.
- `EncryptAndHash(plaintext)`: `c = ChaCha20-Poly1305(key k, nonce,
  plaintext, associated data h)`, where the 12-byte nonce is four zero bytes
  followed by `n` as eight little-endian bytes; then `n = n + 1`,
  `MixHash(c)`. The result `c` is the ciphertext followed by its 16-byte tag.
  `DecryptAndHash` is the reverse and also ends with `MixHash(c)`.
- `DH(private, public)`: X25519.

The phone, with the link's values:

1. `h = SHA-256("Noise_Xpsk1_25519_ChaChaPoly_SHA256")` (the 35 ASCII bytes of
   the name); `ck = h`.
2. `MixHash(prologue)`.
3. `MixHash(pairing public key)`. This is the responder's static key, known in
   advance.
4. Generate an ephemeral key pair `e` with the operating system's random
   source. Write its public key: message bytes 0 to 31.
   `MixHash(e.public)`, then `MixKey(e.public)`. The second call is there
   because the pattern uses a pre-shared key.
5. `MixKey(DH(e.private, pairing public key))`.
6. Write `EncryptAndHash(s.public)`, where `s` is the phone's agreement key:
   message bytes 32 to 79.
7. `MixKey(DH(s.private, pairing public key))`.
8. `MixKeyAndHash(pairing secret)`.
9. Write `EncryptAndHash(payload)`: message bytes 80 to the end.

The workstation does the same with the roles of the keys reversed: it reads
`e.public` from bytes 0 to 31, uses `DH(pairing private key, e.public)` in step
5, decrypts the phone's static key in step 6, uses
`DH(pairing private key, s.public)` in step 7 and decrypts the payload in
step 9. If any decryption fails, the handshake fails. A wrong pairing secret
shows at step 9: the static key in step 6 still decrypts, because the secret
is mixed in after it.

### The payload: the device description

The payload is one JSON object, as UTF-8 text.

<!-- include: examples/pairing/device-description.json -->
```json
{
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "label": "Test phone",
  "platform": "test",
  "decision_key": "BB4YUy_UdUwC8wQdnHXOszuD_9gax85P6ILMscmLxYlupGwxHE4v9A3ZajZT5uRURdMt_khuztdcepDGoYiBwKM",
  "auth_key": "iodf_x6zhFFXes1a_uQFRWVo3XyJ4JCGOgVXvHr0nxc",
  "app_version": "0.0.1"
}
```

| Field | Required | Value |
|:--|:--|:--|
| `device_id` | yes | The identifier that `auth_key` gives: `dev_` and 40 lowercase hexadecimal characters ([00-conventions.md](00-conventions.md#device-identifiers)). The phone does not choose it |
| `label` | yes | A name for the phone, shown on the workstation |
| `platform` | yes | `ios`, `android`, `web` (a browser) or `test` (the command-line test phone). The device's own word, for display. An open enumeration: a value the workstation does not know is kept and shown as its text, if that text is an identifier ([00-conventions.md](00-conventions.md#open-enumerations)) |
| `decision_key` | yes | P-256 public key that signs every decision of this device: uncompressed SEC1 point, exactly 65 bytes that start with `04`, base64url |
| `auth_key` | yes | Ed25519 public key that signs the phone's requests to the relay: exactly 32 bytes, base64url |
| `app_version` | no | Version of the app |
| `replaces_device_id` | no | The device identifier this phone had in an earlier pairing with the same workstation. See [Pairing again](#pairing-again) |

The reference implementation writes the object compactly, with the fields in
this order. The order and spacing do not matter to the reader.

### What the workstation checks in the payload

The handshake proves that the sender saw the QR code. It says nothing about
whether the keys in the payload are usable, so the workstation checks them
before it accepts anything. In this order:

1. The payload is this JSON, or the pairing is refused as `pairing_payload`.
2. `device_id` is an identifier
   ([00-conventions.md](00-conventions.md#identifiers)), or the pairing is
   refused as `pairing_payload`.
3. `decision_key` is a P-256 public key in the one accepted form, or the
   pairing is refused as `device_key: decision_key`:
   - exactly 65 bytes;
   - the first byte is `04` (uncompressed). The compressed form (`02` or
     `03`, 33 bytes) and the hybrid form (`06` or `07`) are refused;
   - the two 32-byte coordinates are each less than the field prime and
     satisfy the curve equation. The point at infinity has no such encoding
     and cannot appear. P-256 has cofactor 1, so every point on the curve is
     a valid public key and no subgroup check is needed.
4. `auth_key` is a usable Ed25519 public key, or the pairing is refused as
   `device_key: auth_key`:
   - exactly 32 bytes;
   - they decode to a point on the curve;
   - the point is not one of the eight points of small order. These include
     the identity (`01` followed by 31 zero bytes) and the all-zero key. A
     signature "made" by such a key verifies for almost any message, so a
     device that registered one could not be told apart from an attacker.
5. `device_id` is exactly the identifier that `auth_key` gives
   ([00-conventions.md](00-conventions.md#device-identifiers)), or the
   pairing is refused as `device_id`.
6. `replaces_device_id`, when present, is an identifier and is not
   `device_id` itself, or the pairing is refused as `pairing_payload`.

After these checks, the workstation compares the description with the copy
the relay sent next to the handshake (`pair.completed`,
[02-relay.md](02-relay.md)): the relay's `device_id` and `auth_key` MUST
equal the ones in the payload, or the pairing is refused. The workstation
MUST also refuse a pairing whose `device_id` it already has: a phone that
pairs again comes with a new key, and so with a new identifier.

A phone applies checks 2 to 6 to its own description before it sends it
(`latch_crypto::pairing::check_description`, which `respond` calls), so a
phone cannot produce a message that names it with any identifier but the one
its key gives.

The workstation cannot check how the phone made either key or where it keeps
it. A device has one decision key, and it signs every decision: nothing at
pairing, and nothing later, proves that a biometric check stands behind a
signature ([04-decisions.md](04-decisions.md#user_presence)).

Reference code: `latch_crypto::pairing::check_description`, which calls
`latch_crypto::decision::validate_decision_key`,
`latch_crypto::keys::validate_auth_key` and
`latch_proto::ids::device_id_matches_key`; `PairingOffer::accept` calls it.
A relay SHOULD make the same check on `auth_key` before it stores a device,
and MUST refuse a signature made by a small-order key in any case
([05-phone-api.md](05-phone-api.md)).

`vectors/pairing.json`, `handshake_rejections`, has a handshake for each of
these cases. Each is a sound handshake, made with the right pairing secret:
only the payload is wrong.

### Pairing again

A phone that pairs with a workstation it is already paired with (after the
app was installed again, after its session was lost, or because the user
wants to) makes new keys, as for any pairing, and so gets a new device
identifier. Without more, the workstation would keep both: the old entry,
which nothing can use any more, and the new one.

The phone therefore puts the identifier it had before into
`replaces_device_id`, if it still knows it. The field is inside the encrypted
payload: the relay cannot see, add or change it.

The workstation removes the earlier device only when all of these hold:

1. the new pairing passed every check above;
2. `replaces_device_id` names a device that is paired with this workstation
   at that moment. An identifier the workstation does not have is ignored: it
   is not an error, and nothing is removed;
3. the user confirmed the new pairing by comparing the six-digit codes, and
   the pairing was completed (the relay took `pair.accept` and the first
   envelope).

It then removes the earlier device exactly as a revocation does: it deletes
the device's keys and session, ends what is still waiting for that device, and
sends `device.revoke` for the earlier identifier ([02-relay.md](02-relay.md)).
A workstation SHOULD show the user, next to the six-digit code, which device
the pairing will replace (the local protocol's `pair.code` carries it,
[06-local.md](06-local.md)).

Notes:

- The field does not prove that the new phone is the old one. It does not
  have to: the only one who can use it is a device the user has just
  confirmed at the workstation, and such a device is trusted with more than
  removing a stale entry. A pairing the user does not confirm removes
  nothing.
- A phone that no longer knows its earlier identifier leaves the field out.
  The old entry then stays until the user revokes it (`latch devices`).

## Key derivation

After the message is written (phone) or read (workstation), both sides hold
the same `h` and `ck`.

1. The Noise split: `(k1, k2) = (o1, o2)` of `HKDF(ck, empty input)`.
2. `PRK = HKDF-Extract(salt = h, input key material = k1 || k2)` (RFC 5869,
   SHA-256; the salt is the 32-byte handshake hash, the input is 64 bytes).
3. `chains = HKDF-Expand(PRK, info = "latch/v0/session", 64 bytes)`.
   - bytes 0 to 31: the chain key for **phone to workstation**;
   - bytes 32 to 63: the chain key for **workstation to phone**.
4. `code_key = HKDF-Expand(PRK, info = "latch/v1/sas", 32 bytes)`. It is one
   of the two inputs of [the six-digit code](#the-six-digit-code), and it is
   secret until the pairing is over.
5. `session_id = HKDF-Expand(PRK, info = "latch/v1/session-id", 16 bytes)`.
   The session identifier is not secret
   ([03-envelope.md](03-envelope.md#session-identifier)).
6. `card_key = HKDF-Expand(PRK, info = "latch/v1/card-key", 32 bytes)`. It is
   the first key of a chain, step 0, from which come the keys that seal how the
   agents are, for the card on the phone's lock screen, and nothing else
   ([03-envelope.md](03-envelope.md#the-sealed-state-of-the-card)).

The info strings are the ASCII bytes shown, with no terminator.

Each side then starts a session ([03-envelope.md](03-envelope.md)) with the
two chain keys, the session identifier, the card key at step 0, both sequence counters
at 0, epoch 0, the workstation identifier from the link, and the device
identifier from the device description. The workstation sends with the workstation-to-phone chain and
receives with the other; the phone does the opposite.

The reference implementation erases `k1`, `k2` and the 64 bytes of chain key
material once the session is built. Noise would normally use `k1` and `k2`
directly as transport keys; Latch does not.

**A pairing made before there was a card key has none**, and it cannot get
one: `PRK` is gone on both sides, and what they still share, the chain keys,
has moved on differently on each. Everything else works as before. The phone
gets no card for that workstation until it
[pairs again](#pairing-again), and the workstation says so in `latch status`
([06-local.md](06-local.md#status)). A pairing between an old and a new program
gives a key to the new one only, with the same effect.

## The six-digit code

The code is made from two things: the code key, which comes out of the
handshake, and the reveal value, which the workstation chose before it showed
the link and tells nobody until it has read the phone's handshake.

### The commitment

The workstation makes the reveal value, 32 random bytes, when it makes the
offer. The link carries a commitment to it:

```text
commitment = SHA-256("latch/v1/pair-commit" || 00 || len(value) || value)
```

`len` is the length as four big-endian bytes
([00-conventions.md](00-conventions.md#length-prefixed-fields)). For the
example link:

<!-- include: examples/pairing/commitment-input.txt -->
```text
offset  length  field          bytes
     0      21  tag            6c 61 74 63 68 2f 76 31 2f 70 61 69 72 2d 63 6f
                               6d 6d 69 74 00
    21       4  value: length  00 00 00 20
    25      32  value          0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b
                               0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b
    57          (end)
```

### The code

```text
digest = SHA-256("latch/v1/pair-code" || 00 || len(code_key) || code_key
                                            || len(value)    || value)
code   = (the first four bytes of digest, as a big-endian unsigned integer) mod 1000000
```

written as exactly six decimal digits, with leading zeros. For the example
above:

<!-- include: examples/pairing/code-input.txt -->
```text
offset  length  field             bytes
     0      19  tag               6c 61 74 63 68 2f 76 31 2f 70 61 69 72 2d 63 6f
                                  64 65 00
    19       4  code_key: length  00 00 00 20
    23      32  code_key          05 2e 05 c5 a1 51 53 6a c9 f4 66 cf 34 03 60 01
                                  03 03 b6 e0 18 54 90 b0 64 19 73 27 70 f0 27 7d
    55       4  value: length     00 00 00 20
    59      32  value             0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b
                                  0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b 0b
    91          (end)
```

and the code is the `code` field of `vectors/pairing.json`.

### The order of the messages

The order is what makes the code worth comparing, so it is fixed.

1. The workstation makes the reveal value, computes the commitment, and
   shows the link. It tells nobody the value.
2. The phone reads the link, builds its handshake message and sends it
   (`POST /v1/pair/{slot_id}/complete`). It now holds the code key. It has
   **no code**, and MUST NOT show one or anything derived from the code key.
3. The relay passes the handshake on (`pair.completed`). The workstation
   reads it. This is the one use of the offer
   ([Keys used in pairing](#keys-used-in-pairing)).
4. Only if the handshake is sound and the device description passed every
   check does the workstation send the reveal value, in `pair.reveal`
   ([02-relay.md](02-relay.md#pairreveal-workstation-to-relay)). It MUST NOT send it before it has
   read a handshake, MUST NOT send it for a handshake it refused, and MUST
   NOT read a second handshake with the same offer afterwards. It sends the
   same value again when the first frame may have been lost. It computes
   its own code and shows it.
5. The relay hands the value to the phone in the answer to
   `GET /v1/devices/{device_id}/events`, as `pairing_reveal`
   ([05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq)). The
   phone asks until the value is there.
6. The phone checks the value: it MUST be exactly 32 bytes, and its
   commitment, computed as above, MUST equal parameter `c` of the link it
   scanned. The comparison is of all 32 bytes.
7. If the check fails, the phone MUST stop: it shows no code, deletes the
   session and the keys of this attempt, and tells the user that the pairing
   was stopped because someone may be interfering with it. It MUST NOT try
   another value, and MUST NOT complete this pairing if a `paired` message
   arrives later. The error is `reveal_mismatch`.
8. If the check passes, the phone computes the code and shows it.
9. The user compares the two codes and confirms **on the workstation**. Only
   then does the workstation trust the device and send `pair.accept`. The
   phone treats the pairing as complete when it opens the workstation's
   first envelope, a `paired` message
   ([05-phone-api.md](05-phone-api.md#messages-inside-envelopes)).

A phone that has waited for the value for some time without getting it gives
up and deletes the session and the keys of the attempt. The time is the
phone's choice; the reference test phone waits 30 seconds. A slot lasts five
minutes.

A phone that restarts between steps 2 and 6 has lost the code key, which is
kept in memory only. It cannot show a code. If the user confirms on the
workstation all the same, the pairing completes by the `paired` message as
before; if not, the user starts again.

Reference code: `latch_crypto::pairing`. `respond` returns a `PendingCode`,
which holds the code key and the commitment and has no way to give a code
except `PendingCode::reveal(value)`, which makes the check of step 6 first.
`PairingOffer::accept` returns the value to send only together with a sound
handshake. `vectors/pairing.json` has the inputs and outputs of each step,
and `reveal_rejections` lists values a phone MUST refuse.

### What this defends against

The relay sees the handshake message but holds neither the pairing secret nor
a private key, so on its own it cannot compute the code key or the chain
keys. Two different phones that answer the same link get different codes,
because each uses its own keys.

The harder case is an attacker who **saw the QR code** and **controls the
relay or the network path to it**. Such an attacker can make handshakes of
its own, and can put one in place of the phone's. If the code depended on
the handshake alone, the attacker could make handshakes on its own machine,
as many as it likes, until one gives the same six digits as the user's phone
will show, and send that one: a million tries take minutes. The user would
compare two equal codes and confirm the attacker's device.

With the commitment, whoever sends a handshake to the workstation has to
choose it before the reveal value is known, and the workstation reads one
handshake per offer. The code that handshake will give cannot be computed
without the value, so there is nothing to search. The attacker gets one
guess, and it is right one time in a million.

For this to hold:

- The commitment MUST be binding: the workstation, or an attacker who made a
  link of its own for the user to scan, cannot find a second value with the
  same commitment and so cannot choose the code after seeing the phone's
  handshake. This is the collision resistance of SHA-256.
- The commitment MUST hide the value until it is revealed. The value is 32
  random bytes, so the hash tells nothing useful about it.
- The value is revealed once, after one handshake was read, and the offer
  reads no other. A workstation that revealed the value and then read a
  second handshake would give the search back to the attacker.
- The phone checks the value before it shows a code. A relay that hands over
  another value gets no code shown at all.
- The commitment is in the handshake prologue. A link changed on its way to
  the phone, with another commitment, gives a handshake the workstation
  refuses.

What this does **not** do:

- It does not replace the user's comparison. The commitment says nothing
  about *which* phone answered. An onlooker who photographed the QR code and
  whose phone answers first is shown a perfectly good code; so is the
  workstation. The codes on the user's own phone and on the workstation then
  differ, or the user's phone shows an error because the slot is used, and
  the pairing is safe only if the user sees that and answers no. See
  [open-items.md](open-items.md#r-1-the-six-digit-code-is-compared-not-entered).
- It does not keep the value secret after step 4. It does not need to: by
  then the handshake is fixed, and the code key is still secret.
- It does not authenticate the relay. The relay can hold the value back, and
  then no code is shown and nothing is paired.

Why the value travels in a frame of its own and not inside the handshake:
the handshake is one message from the phone, and has no reply to put it in.
Adding a reply would mean another Noise pattern and a second round trip
through the relay in any case. The value needs no protection on the way, so
the smallest change is a frame from the workstation and a field in an answer
the phone already asks for.

## What each side keeps

The workstation learns, from `PairingOffer::accept`:

| Item | Kept for |
|:--|:--|
| The device description (`device_id`, `label`, `platform`, `decision_key`, `auth_key`, `app_version`, `replaces_device_id`) | `decision_key` verifies every decision. `auth_key` and `device_id` go to the relay in `pair.accept`. `replaces_device_id` is used once, after the user confirms |
| The session | Sealing events and opening decisions |
| The phone's agreement public key | Nothing in version 0 uses it after pairing |
| The code | Shown once, not kept |
| The reveal value | Sent in `pair.reveal`, again after a new login, and forgotten when the user confirms or declines |

The phone learns, from `respond`:

| Item | Kept for |
|:--|:--|
| The session | Opening events and sealing decisions |
| From the link: relay URL, workstation identifier, label | Reaching the relay; filling `workstation_id` in decisions |
| From the link: the workstation's identity key | Verifies every message the workstation sends in the session ([03-envelope.md](03-envelope.md#messages-from-the-workstation-are-signed)) and its "session broken" notices. Stored with the session; it changes only by pairing again |
| The handshake message | Sent once, not kept |
| The code key and the commitment from the link (`PendingCode`) | In memory only, until the reveal value has been checked. Then the code is shown once, and none of it is kept |

Both sides store the session only where the platform protects secrets. The
workstation discards the pairing key, the pairing secret and the reveal
value. The phone discards its ephemeral private key and the code key.

## The relay's part

The relay:

1. issues a slot on `pair.init` and answers `pair.slot` with the slot's
   identifier and expiry time;
2. accepts one `POST /v1/pair/{slot_id}/complete` for the slot. The request is
   not signed: knowing the slot identifier is what allows it;
3. forwards the body's `device` and `handshake` to the workstation in
   `pair.completed`;
4. on `pair.reveal`, keeps the value for the device that answered the slot
   and returns it to that device, unchanged, in every answer to its events
   request, at least until the pairing is accepted or rejected
   ([02-relay.md](02-relay.md#pairreveal-workstation-to-relay));
5. on `pair.accept`, registers the device for the workstation's account; on
   `pair.reject`, forgets it.

The relay learns the device identifier, the device's request key and its push
registration from the request body. It does not learn the decision key, the label or
the platform, which are inside the encrypted payload. It learns the reveal
value, which is not secret once the workstation has sent it, and it cannot
check it: it never sees the link, and so never sees the commitment.

The relay checks that the `device_id` in the request is the identifier that
the `auth_key` next to it gives, and refuses the request otherwise
([05-phone-api.md](05-phone-api.md)). It also refuses a `device_id` it
already has: a device identifier belongs to one pairing with one workstation.
And it refuses a browser's push registration made for another key than the
relay's present one; the slot stays open, so the web app can subscribe again
and send the request again
([05-phone-api.md](05-phone-api.md#a-subscription-made-for-another-key)).

The `device` object the relay forwards in `pair.completed` is **not
authenticated**: the relay could change it. The authenticated copy of
`device_id` and `auth_key` is the one inside the handshake payload. A
workstation MUST refuse a pairing in which the two differ, and MUST send
the authenticated values in `pair.accept`. A relay that swapped in a key of
its own would also have to swap the identifier, since the two are tied
together, and the workstation would see both differ from the payload.

How long a slot lives, how many slots a workstation may hold and how requests
to a slot are rate-limited are relay policy and are not fixed here
([open-items.md](open-items.md#n-12-relay-policy-with-no-numbers)).

## Failure cases

`vectors/pairing.json`, `handshake_rejections`, lists messages the workstation
MUST refuse:

| Case | Error |
|:--|:--|
| The phone used another pairing secret or pairing key | `handshake` |
| The phone's link had another slot, workstation identifier, identity key or commitment | `handshake` |
| Any byte of the message was changed, or the message is cut short or empty | `handshake` |
| The message is longer than 4096 bytes | `handshake` |
| The payload is not a device description, or the device identifier is not a valid identifier | `pairing_payload` |
| `decision_key` is not 65 bytes, does not start with `04`, or is not a point on the curve | `device_key: decision_key` |
| The payload has no `decision_key` | `pairing_payload` |
| `auth_key` is not 32 bytes, is not a point on the curve, or is a point of small order | `device_key: auth_key` |
| `device_id` is not the identifier that `auth_key` gives: a chosen name, the identifier of another key, another spelling of the right one | `device_id` |
| `replaces_device_id` is not an identifier, or is the device's own identifier | `pairing_payload` |

A failed handshake creates no session and no device on the workstation, and
it uses up the offer: the workstation discards the pairing key, the pairing
secret and the reveal value, **without revealing the value**, and tells the
relay to drop the slot (`pair.reject`, [02-relay.md](02-relay.md)). The user
starts again. The phone cannot tell
from its own side that the workstation will refuse: it always produces a
message. It learns the outcome from the relay
([05-phone-api.md](05-phone-api.md)).

`vectors/pairing.json`, `reveal_rejections`, lists values the phone MUST
refuse in step 6 of [The order of the messages](#the-order-of-the-messages),
each with the error `reveal_mismatch`: another value, the right value with
one bit changed, the commitment itself, and values that are not 32 bytes
long. A phone that refuses a value shows no code.
