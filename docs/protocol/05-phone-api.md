# 5. The phone's requests to the relay

The phone talks to the relay over HTTPS and receives push notifications. This
file covers the requests, how they are signed, what travels inside envelopes,
and the limits on push payloads.

Reference code: `latch_proto::phone`, `latch_proto::relay` (shared types).
Schemas: `schemas/pair-complete-request.json`, `schemas/push-registration.json`,
`schemas/device-events-response.json`, `schemas/decision-request.json`,
`schemas/workstation-message.json`, `schemas/phone-message.json`,
`schemas/live-activity-state.json`, `schemas/error-body.json`. Vectors:
`vectors/phone-request.json`.

## Endpoints

Paths are relative to the relay's base URL, which the phone learns from the
pairing link (parameter `r`).

| Request | Signed | Body | Answer on success | Purpose |
|:--|:--|:--|:--|:--|
| `POST /v1/pair/{slot_id}/complete` | no | `PairCompleteRequest` | 204, no body | Finish pairing: hand the handshake message to the workstation |
| `PUT /v1/devices/{device_id}/push-token` | yes | `PushRegistration` | 204, no body | Replace the device's push registration |
| `GET /v1/devices/{device_id}/events?after={seq}` | yes | none | 200, `DeviceEventsResponse` | Fetch events that a push did not deliver; learn whether pairing was accepted; receive the workstation's "session broken" notice |
| `POST /v1/devices/{device_id}/session-broken` | yes | `SessionBrokenRequest` | 204, no body | Tell the workstation that the phone cannot use the session |
| `POST /v1/events/{event_id}/decision` | yes | `DecisionRequest` | 204, no body | Return a sealed decision |
| `GET /v1/blobs/{blob_id}` | yes | none | 200, the stored blob | Download an encrypted diff |

Request and response bodies are JSON (`content-type: application/json`),
except the blob download, whose answer is the blob's bytes.

Every identifier in a path is an identifier as in
[00-conventions.md](00-conventions.md#identifiers). A phone MUST check an
identifier with that rule before it puts it in a path, and a relay refuses a
path segment that fails it.

## Answers

### Success

- A request that changes something (`pair/complete`, `push-token`,
  `decision`) answers **204** with no body. There is nothing to parse; the
  status is the answer.
- `GET .../events` answers **200** with a `DeviceEventsResponse`.
- `GET /v1/blobs/{blob_id}` answers **200** with the stored blob as the
  body, exactly the bytes the workstation uploaded (nonce, ciphertext, tag;
  [03-envelope.md](03-envelope.md#blobs)), and `content-type:
  application/octet-stream`. It does **not** answer with a redirect: the
  relay serves the bytes itself, on the same origin, so the phone's request
  signature and the relay's access check cover the download. A phone MUST NOT
  follow a redirect from any of these requests.

A phone treats any other 2xx status as a failure of the relay.

### Errors

A refused request is answered with a 4xx or 5xx status and this JSON body:

<!-- include: examples/phone/error.json -->
```json
{
  "code": "not_found",
  "message": "no pending event with this id for this device"
}
```

| Field | Value |
|:--|:--|
| `code` | One of the error codes of the `error` frame ([02-relay.md](02-relay.md#errors)). An open enumeration: a phone that does not know the code goes by the HTTP status, as when there is no body it can read |
| `message` | Text for a developer's log. Not for parsing, and not for showing to a user |

Reference type: `latch_proto::phone::ErrorBody`. The status for each code is
fixed (`latch_proto::phone::http_status`):

<!-- include: examples/phone/error-statuses.txt -->
```text
code                 status
bad_request          400
unauthorized         401
unsupported_version  400
not_found            404
expired              410
quota_exceeded       429
rate_limited         429
too_large            413
internal             500
```

What each one means for a phone request:

| Situation | Status | `code` |
|:--|:--|:--|
| The body is not the expected JSON, a field is invalid, an identifier in the path is not a valid identifier, `after` is not a whole number | 400 | `bad_request` |
| **Not authenticated**: a signed request without its three headers, a `Latch-Timestamp` that is not plain digits or is more than five minutes off, a signature that does not verify, a `Latch-Device` that differs from the device in the path | 401 | `unauthorized` |
| **Not allowed, or revoked**: the device is unknown to the relay, was revoked, or its pairing was rejected | 401 | `unauthorized` |
| **Unknown**: the slot, event or blob named in the path does not exist for this caller. This includes an event that was resolved, an event that was not delivered to this device, a blob of a workstation the device is not paired with, and a blob that has not been uploaded | 404 | `not_found` |
| **Gone**: the slot was already answered | 410 | `expired` |
| **Too large**: the body is over the relay's limit for the request | 413 | `too_large` |
| **Rate limited**: too many requests, or the relay cannot hold another decision for a workstation that is not connected | 429 | `rate_limited` |
| **Quota**: the account's quota is used up. No phone request of the reference relay gives this answer today; the status is fixed so that one can | 429 | `quota_exceeded` |
| The relay failed | 500 | `internal` |

Rules that follow from the table:

- **There is no 403.** A revoked or unknown device gets the same 401 as a bad
  signature or a wrong clock. The relay does not tell a caller which it was,
  so a device identifier cannot be probed. The price is that a phone cannot
  tell from this answer alone that it was revoked; how a phone learns that is
  still open
  ([open-items.md](open-items.md#n-8-phone-requests-that-are-not-defined)).
  A proxy in front of a relay may answer 403; a phone MUST treat 403 as it
  treats 401.
- **Unknown and not-yours are the same answer.** A relay MUST NOT answer 404
  for "does not exist" and something else for "exists, but belongs to another
  device". Both are 404 `not_found`.
- **An expired slot or event is 404, not 410.** The relay forgets expired
  things, so it cannot tell them from things that never existed. 410 is used
  only for a slot that is still remembered and was already answered.
- **The two 429 codes differ in what the phone does.** After `rate_limited`
  it tries again later. After `quota_exceeded` trying again does not help
  until the period ends.
- A phone decides by `code` when the body parses as an `ErrorBody`, and by
  the status alone when it does not (a proxy in front of the relay may answer
  with its own body).
- A relay MUST NOT put anything secret in `message`, and MUST NOT echo
  request headers or bodies in it.

A new error code is an incompatible change
([README.md](README.md#versioning)): a phone built from the reference types
cannot read an `ErrorBody` with a code it does not know, and then falls back
to the status.

The relay conformance suite (`latch-conformance`) checks these answers only as
far as it did before this table was written: it requires 401 or 403 where
authentication fails, accepts any 4xx status for the other refusals, and
does not check the error body. It was not made stricter. A relay SHOULD
follow the table exactly; the reference relay (`latch-dev-relay`) does.

## Request signing

Every request marked "signed" carries three headers:

| Header | Value |
|:--|:--|
| `Latch-Device` | The device identifier |
| `Latch-Timestamp` | The phone's clock, Unix time in milliseconds, as plain decimal digits |
| `Latch-Signature` | Ed25519 signature over the signing input, base64url without padding |

Header names are not case-sensitive in HTTP. The code holds them in lowercase:
`latch-device`, `latch-timestamp`, `latch-signature`.

**The text of `Latch-Timestamp`** is one form only:

- the decimal digits `0` to `9` and nothing else: no sign (`+`, `-`), no
  fraction, no exponent, no digit separators, no white space before or after;
- no leading zero. The number zero is the single digit `0`;
- a value of at most 18446744073709551615 (2^64 - 1), so at most 20 digits.

A relay MUST refuse a request whose `Latch-Timestamp` is in any other form,
with 401, before it looks at the signature. The signature covers the number,
not its text, so `+1800000031000` and `01800000031000` would otherwise verify
as the same request; one accepted spelling keeps two relays from disagreeing
about a request, and keeps a cache or a log from holding two names for one
request.

Reference code: `latch_proto::phone::parse_timestamp`. A phone writes the
value with its language's plain integer-to-text conversion.
`vectors/phone-request.json` lists header values that MUST be read
(`timestamps`) and values that MUST be refused (`timestamp_rejections`).

`Latch-Device` is an identifier
([00-conventions.md](00-conventions.md#identifiers)) and `Latch-Signature` is
strict base64url without padding of exactly 64 bytes. Neither may carry
surrounding white space.

The key is the device's Ed25519 request key. The relay learned its public
half, `auth_key`, in the pairing request and keeps it once the workstation
sends `pair.accept`.

### The signing input

```text
"latch/v0/device-request" || 00
|| field(method)              the HTTP method in upper-case ASCII
|| field(path_and_query)      the request target, UTF-8
|| timestamp                  8 bytes, big-endian, no length prefix
|| field(device_id)           UTF-8
|| SHA-256(body)              32 bytes, no length prefix
```

`field(x)` is a four-byte big-endian length followed by `x`.

- `method` is upper-cased before signing, so `get` and `GET` sign the same.
- `path_and_query` is the path and, when there is one, `?` and the query,
  exactly as the bytes appear on the request line: `/v1/devices/dev_1/events?after=3`.
  It is not normalised in any way. Signer and relay MUST use the same bytes; a
  proxy that rewrites the path breaks the signature.
- `timestamp` is the number in `Latch-Timestamp`.
- `device_id` is the value of `Latch-Device`.
- `body` is the request body exactly as sent. For a request without a body it
  is the empty string, whose SHA-256 is
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

The host name and the scheme are not signed.

The headers and signing input of the example decision request:

<!-- include: examples/phone/request-headers.txt -->
```text
POST /v1/events/evt_00000000000000000000000004/decision HTTP/1.1
content-type: application/json
latch-device: dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8
latch-timestamp: 1800000032000
latch-signature: SeKSbSr0ELPhyJ-NV9pCbu8mbRW0iTsX5ukg4VayDe1piR3rIgcPdZ1V7ptyi6IXHeU4V0KV7QxCEY8ioBSbAA
```

<!-- include: examples/phone/request-signing-input.txt -->
```text
offset  length  field                        bytes
     0      24  tag                          6c 61 74 63 68 2f 76 30 2f 64 65 76 69 63 65 2d
                                             72 65 71 75 65 73 74 00
    24       4  method (upper case): length  00 00 00 04
    28       4  method (upper case)          50 4f 53 54
    32       4  path_and_query: length       00 00 00 32
    36      50  path_and_query               2f 76 31 2f 65 76 65 6e 74 73 2f 65 76 74 5f 30
                                             30 30 30 30 30 30 30 30 30 30 30 30 30 30 30 30
                                             30 30 30 30 30 30 30 30 34 2f 64 65 63 69 73 69
                                             6f 6e
    86       8  timestamp_unix_ms            00 00 01 a3 18 5c cd 00
    94       4  device_id: length            00 00 00 2c
    98      44  device_id                    64 65 76 5f 38 31 61 38 30 61 38 37 34 36 32 63
                                             66 35 61 65 36 33 38 66 39 32 34 63 34 38 64 35
                                             33 61 65 30 37 65 30 61 34 34 62 38
   142      32  sha256(body)                 95 41 99 c8 ea 1e 56 74 75 31 8d a3 18 72 ed b3
                                             e6 c8 d3 d8 e1 59 52 39 7c d9 ca 44 7f c1 a1 a5
   174          (end)
```

### What the relay checks

1. `Latch-Device` names a device it knows.
2. `Latch-Timestamp` is in the form above, and is within 300000 ms (five
   minutes) of the relay's clock, earlier or later. This number is
   `MAX_CLOCK_SKEW_MS`. Exactly five minutes off is accepted.
3. The signature verifies, as strict Ed25519, with that device's `auth_key`
   over the input rebuilt from the request it actually received.
4. The device named in the path, where the path has one, is the device that
   signed.

A request that fails any step is answered with 401 `unauthorized`
([Errors](#errors)). There is no
per-request nonce: a request captured in transit could be sent again within
the five-minute window. TLS is what prevents the capture
([open-items.md](open-items.md#r-6-signed-requests-can-be-repeated-for-five-minutes)).

`vectors/phone-request.json` holds three signed requests and seven that MUST
be refused, and two lists of `Latch-Timestamp` texts: `timestamps`, which a
relay accepts with the stated value, and `timestamp_rejections`, which it
refuses.

## `POST /v1/pair/{slot_id}/complete`

Not signed. The slot identifier in the path is what authorises the request,
and the handshake inside authenticates the phone to the workstation, not to
the relay.

<!-- include: examples/phone/pair-complete-request.json -->
```json
{
  "device": {
    "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
    "auth_key": "iodf_x6zhFFXes1a_uQFRWVo3XyJ4JCGOgVXvHr0nxc"
  },
  "handshake": "UKYUCbHd0DJemxa3AOcZ6XcsBwALG9d4bpB8ZT0gSV3Q8bLKnS01daW9NOo7ugykUfjuPsMXjycg7WTSfhwt7awrLGn87d3r8h3Dg9Js2tZdinjqDvL4SvA5-OVqD22MMEcUUoqRZQN-X7PjZTe40bUmJ1ivQFC4NveYitpgp0y_PP_niUvhhE2HJOIpXeFJlPqwCDsDV6aDLE1Y4ZYBRbm7ijG1tulKTaNdPXLcRV__75djOiWOxD7GRua6bwJm_ev1Vpjl6DArQYp7KC7eWsQ6uaNvSZgYV27kcUcZKKJvjZozaybPClluw4864jp2ZPYncFKB_oN3Y2zkvmINw6ShTm-8dbUyp3ZwJj3fZhYHS4Yl7CkZdWANpKjAq5iqaZ6U-Rq8I-YW6nsV8n9UB7U7KJctfiLwVOAOhgqpMJMlyNdTx56lSBR8FFp4dwYZdva5GXX-NmtbH1psfbZtE2sK3tJrAll0FCh1k1AOQm-8P_WdO94QbgTHkw",
  "push": {
    "service": "apns",
    "token": "0000000000000000000000000000000000000000000000000000000000000000",
    "live_activity_token": "1111111111111111111111111111111111111111111111111111111111111111",
    "environment": "production"
  }
}
```

| Field | Required | Value |
|:--|:--|:--|
| `device.device_id` | yes | The device identifier, the same as in the handshake payload: the identifier that `device.auth_key` gives ([00-conventions.md](00-conventions.md#device-identifiers)) |
| `device.auth_key` | yes | The device's Ed25519 request key, 32 bytes, base64url; the same as in the handshake payload |
| `handshake` | yes | The Noise handshake message ([01-pairing.md](01-pairing.md)), base64url |
| `push` | no | A `PushRegistration` |

The relay MUST check the two values against each other before it does
anything else with the request: it computes the device identifier from
`device.auth_key` and compares it, byte for byte, with `device.device_id`. A
request in which they differ is 400 `bad_request` and changes nothing: no
device is stored, nothing is forwarded, and the slot stays open. A device can
therefore not register under an identifier that somebody chose, and nobody
can register a second key under an identifier that exists.

A device identifier belongs to one pairing. A request whose `device_id` the
relay already has, waiting on another slot or paired, with this workstation
or with any other, is 400 `bad_request`: a phone makes a new key, and so a
new identifier, for every pairing. The queue, the event counter and the push
registration of a device identifier therefore belong to exactly one
workstation.

The relay forwards `device` and `handshake` to the workstation in
`pair.completed`. It cannot read the handshake payload, so it cannot check
that `device` matches it; the workstation does
([01-pairing.md](01-pairing.md#the-relays-part)).

Answers: 204 when the relay took the answer. The phone then polls `events`
twice over: first until `pairing_reveal` is there, which it checks before it
shows the six-digit code
([01-pairing.md](01-pairing.md#the-order-of-the-messages)), and then until
`paired` is `true`, which says that the workstation accepted. A slot
that is unknown or past its time is 404 `not_found`; a slot that was already
answered is 410 `expired`; a body that is not a `PairCompleteRequest`, or
whose `device_id` is not a valid identifier, is not the identifier its
`auth_key` gives, or is already registered, is 400 `bad_request`. A slot is
answered once: after a 204 the same slot gives 410, so a phone MUST NOT send
the request twice for one handshake. An answer the relay refuses does not use
the slot up.

## `PUT /v1/devices/{device_id}/push-token`

Signed. The body is a `PushRegistration`, described next. It replaces the
whole registration of the device: a field left out is cleared, not kept. The
answer is 204 with no body. The first registration travels in the pairing
request (`push`); this request is for a token that changed later.

### `PushRegistration`

<!-- include: examples/phone/push-registration.json -->
```json
{
  "service": "fcm",
  "token": "example-fcm-registration-token"
}
```

| Field | Required | Value |
|:--|:--|:--|
| `service` | yes | `apns`, `fcm`, or `none` (no push; the device polls. Used by the test phone) |
| `token` | no | The push token for alerts and background pushes |
| `live_activity_token` | no | The token for Live Activity updates |
| `environment` | no | `sandbox` or `production` |

## `GET /v1/devices/{device_id}/events?after={seq}`

Signed. Returns what the relay holds for the device.

<!-- include: examples/phone/device-events-response.json -->
```json
{
  "events": [
    {
      "seq": 4,
      "event_id": "evt_00000000000000000000000004",
      "kind": "alert",
      "expires_at_unix_ms": 1800001800000,
      "ciphertext": "AgEAUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAXBxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh81bfz_VsOHpoAox2J1kqaKlqEm4Q98qDfkJAfHubXXJgU58hFvdsp87_IRloneIgUUVAZ-WuWJGDsCqpUziBvdnKhEJcSNW2LdyrntPtz24JCo-R9ntEwJnzKj9ELJN4mK7qdOkbGJQupGXbjSs0RfFDzMDsSeNmKkZQjsc-dnYSDi88CpM7LuRX_5fNLWUHFud8R9SC9ILscg32Rkk-0xixyeFspEDxwt3Xw3QUm1Kcqq8nCQG30CvMc-BZ4ZN4AU9fNgS8keaPSRr2abOlExyeFMDBsfQLAtpzyZr63zf-0kWgNQ0x6rGE2h3BB5rG68MjgGV1EGlZKHLK2KhMqvoIaZAPC8gOJ5OUGb_c3nQdrtJJPlkOSBe_vZUzqU5JeQ-SGIgKoDqi2UymzgePmwbrriGhY1-8Q3yLA9WxyMJMMP3kNgkFEnDpZdUfKwV229d6EUZO-WYUyITTpXXHEZ9O11JAXvnDzYf5NrFkRJpr7Gy2m4unJ50v2SmT8dKsFLnQ8oU_AKxFCkB2_ypjBVqnV4Wq6-n3Eq__aiAoe-hKZTSc0oGCQbhYEex6bCWO8nyhWXn0xZXD0YO1yiEAOI02YHuJuiJd4tovvALRSKVQ0eSxnNjYGkoQLsa0SCvk7ukcyHKNQyd6GhLAm3zS9W0PakIJszHgeRgg9f5SB2b4hdmb3MLti1NPxaN8zWFy7afX2NTOyoWw4incWnEP_0U8J8GqgItZpXJ_ZwDNbMj8tqI79PF9Td9QVCei4FujFm_IDCJI0QRcfYmbNmm9Qosg0fJqFag791p0C4hA67f7oycU2UPDG_QjGYlRwcARAlrWur6eZqiBlvHRPrdn9oZsrkYWOAytbnmm9WdyUmNvxPVf6lu84dR94zUSub2d0Q0Tpv6LTS4yAG9myLRIeaolNtXr4dP8MZ5NnyQpZlocG71mFGL-bGK73BzwNFSJUNb4BerKoyMj-LiChczExs6z1OBkWcfZ-oryHI83C2wJem7cTWrqDGJhQkJK1oscQvaQM8ETFsLsQrYkcg9dnp-AliRD_CsRwswi2Tn8bYM9WoIje03l59bLN5cAL7Q24T-LL5sj3gXQGTElmun6XBRlSNq6wrZLNl-odU3uN35eHaemkJd_B3tyrtN6_uSXz1b7k6SFrHnyQmzTRJfztO-P35JevCqBPE8uVYVY6BBAeM3ZGGLAoit-tDGzaii1tA2Gv_SzaCIFUY6joYBSv6ZD0wVyMzwDdMDKGMPHuw36LHm6Kecsj0Wn1nBT3uW_G83D6NG55zXcnmfS87owPJENcTT97nuc2Hd7ck4oRZfKjpNigl7_wyEOypa8Fsl_BAyNxp3rDDk_jlpIzkGEo3YtxmYSZCid_jpZDDjJH94w91PtlpdwDdtZ_DQxr5bKqX-zNpLotdQr65GfORhk8U8jSLKfzbtw1GSHht0tOmn6aeKJGBe_lbbMLyJTf5JmYAesy8Eemi7TOBnOcHhutIJeshA7ZYtTRW0Nv6lAMX-kwnTMP93p_CQoPcz_H9Gsl211Z9xfGjtbjmX3tb2BT7keWqic1g5R_u9OdzwiESo0lQA8WPVFAoggam7keIiAef2OYZ8K_c_OVjl9WsPyP_-SkTlGhuQ12BsPdiNp1woJa-jLrwqTJacobHLwu-dduNDccENPW76UMD8HWkSd4BaVaVb9sh3YQZhhdZ9UPTlmGa8twWWNiFKGArZ5FhDUybbxA2Ws004V_9eg4T1ypzZkksSADfTyFYStZo798K5c1QH4-RPx7LqBy2TuGCZ8Cy-L3nbOooRR5I4PXp3td7XPnsi_7Plh9jV9Ud5esY3J1oqxsGVPXll4DBhlEzZ31uHzAVSTmcFTaArNRVd3gGR5if2Nxi_2VCDLmER7ym6l_JP0gNTX8nUrrQsMZBehGc8Oc4zB68Ia78JlzR9Qi2X_yaxGiBR0ystVt7HjYE30_CkFLmXpDlBhivOA-kkgQlp92gT4ZJ1vRDBaiBj-C0pKhJC5aw52plo-fJmVZVZI6J2IBquW0_O_kG-dWn1L2YEi-XRUD63hkyj6hkEM7U"
    }
  ],
  "resolved": [
    "evt_00000000000000000000000012"
  ],
  "paired": true
}
```

| Field | Value |
|:--|:--|
| `events` | Events waiting for the device, each as below |
| `resolved` | Identifiers of events that were resolved since `after`. The phone clears them |
| `paired` | `false` until the workstation accepts the pairing; `true` afterwards |
| `pairing_reveal` | Absent, or the value the workstation sent in `pair.reveal` for this device's pairing ([02-relay.md](02-relay.md#pairreveal-workstation-to-relay)): 32 bytes, base64url. Present in every answer, whatever `after` is, from the moment the relay has it and at least until the pairing is accepted or rejected. Not authenticated by the relay: the phone checks it against the commitment in its pairing link and stops the pairing if it does not match ([01-pairing.md](01-pairing.md#the-order-of-the-messages)). A phone that is already paired ignores it |
| `session_broken` | Absent, or the newest "session broken" notice the workstation sent for this device ([below](#session-broken-notices)). The relay repeats it in every answer, whatever `after` is |

Each entry of `events`:

| Field | Value |
|:--|:--|
| `seq` | The relay's delivery counter for this device. It starts at 1. **It is not the envelope's sequence number**: the relay counts deliveries; the envelope counts messages in a session |
| `event_id` | The event's identifier, as the relay knows it |
| `kind` | `alert`, `background` or `live_activity` |
| `expires_at_unix_ms` | From `event.send` |
| `ciphertext` | The envelope, base64url |

`after` is the highest `seq` the phone has already handled; the relay returns
entries with a higher `seq`. A phone that has handled nothing asks with
`after=0`.

This request is also how a phone without push learns that pairing was
accepted: `paired` turns `true`, and the workstation's first envelope holds a
`paired` message.

While a pairing waits for the user, the answer looks like this:

<!-- include: examples/phone/device-events-response-pairing.json -->
```json
{
  "events": [],
  "resolved": [],
  "paired": false,
  "pairing_reveal": "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws"
}
```

No push is sent for `pairing_reveal`. A phone in the middle of pairing asks
every few hundred milliseconds; the value is normally there within a second
of the pairing request.

## Session broken notices

A workstation and a phone tell each other when one of them cannot use the
session the other writes to. The notice, when it is sent, how it is checked
and the one thing it does are in
[03-envelope.md](03-envelope.md#a-session-that-is-broken). The relay only
carries it.

### From the workstation: `session_broken` in the events answer

<!-- include: examples/phone/device-events-response-session-broken.json -->
```json
{
  "events": [],
  "resolved": [],
  "paired": true,
  "session_broken": {
    "workstation_id": "wks_00000000000000000000000001",
    "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
    "sender": "workstation",
    "session_id": "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e",
    "sent_at_unix_ms": 1800000000000,
    "signature": "2WIft6VMEIf4cy_n3d0PetVMkZgusiEA_9W9_8az2lYXPwTmJpkHseKPxEAFXE3KX_euJrYwrgB-G3ef2HSTAg"
  }
}
```

The relay returns the newest notice the workstation sent for the device
([02-relay.md](02-relay.md#sessionbrokensend-workstation-to-relay)) in every
answer, until the device is revoked. It does not depend on `after`, and
fetching it does not remove it: a phone that lost its state, or an app and
its notification extension that both fetch, all see it.

The phone checks the notice itself
([03-envelope.md](03-envelope.md#when-a-notice-counts)): the relay's word is
not enough, and a relay that returns a notice the workstation never signed
achieves nothing. A notice that does not verify, or that names a session the
phone does not hold now, is ignored. The second case is ordinary: after the
phone paired again, the relay may still hold the notice about the earlier
device, under the earlier device identifier.

### From the phone: `POST /v1/devices/{device_id}/session-broken`

Signed. The body is one notice.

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

The relay checks, after the request's signature
([What the relay checks](#what-the-relay-checks)):

| Check | Code and status |
|:--|:--|
| The device is paired (its pairing was accepted and it was not revoked) | `not_found`, 404 |
| `notice.device_id` is the device that signed the request, and `notice.workstation_id` is the workstation it is paired with | `bad_request`, 400 |
| `notice.sender` is `phone` | `bad_request`, 400 |
| `notice.signature` verifies under the device's request key over the notice's signing input | `bad_request`, 400 |

It answers 204 and passes the notice to the workstation in a `session.broken`
frame ([02-relay.md](02-relay.md#sessionbroken-relay-to-workstation)): at
once, or right after the workstation's next login. It keeps only the newest
notice of each device for a workstation that is not connected.

The notice is signed twice with the same key: once as a notice, which the
workstation verifies, and once as part of the request, which only the relay
verifies. The two signing inputs start with different labels, so neither
signature can be taken for the other.

A phone sends at most one notice for a pairing in 10 minutes
([03-envelope.md](03-envelope.md#when-a-notice-is-sent)). A relay MAY limit
the endpoint further and answer `rate_limited`; the phone then does not try
again for that envelope.

## `POST /v1/events/{event_id}/decision`

Signed. The body holds one envelope.

<!-- include: examples/phone/decision-request.json -->
```json
{
  "ciphertext": "AgEBUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAJCRkpOUlZaXmJmam5ydnp-goaKjpKWmp4nRqbZzFFYgY-Nv6ld3-NgwbDBNM2D42laMKNnZFqOoXPQyRXnbB7FGMZ56UPHmZHQfOp362ZHCuVROq-D3YEpa7UaOg3A3vKTFI-boDnvKufluRI_neOcUWIM-P-YqKd91m6NG_aC6VCH64ldYdVxnp_7OupBP2L-fBhdq47h_zNecFGE52xYFWmPbJ_qlKrEhicW2ufzViLhy96F1hbonTHTAXDWt_1HdJLTZsvrnCK-Ku6yMG_VQwRQoB1IDVLk0HggNu8LldtpRddnm41KFcKJb_v4Jxj6T6nSp-NEzD7W44xzZkoyiWGkHJyI_t3lYgnYU6z4QLJG3tfEhNADbcsoky8QL5B4mWWNKUyHmDFXuqestjpWRmf1u1m22RUsCPCUM3j2oi1PeX8qRZCn5QfTwNuhhJ2qOCOvwkrXgMYpSSAarto_sZdmrwCOJrhijHNnBxGl0TOTfuwuhCj76CzmxHI7-1hEsHlJv8mqcphywt17-x7qBP5bIUFh7hztsW_xIMuqMoBiLO3upsQxjNwTCWEQTIWO6WX33MredBmh9MJ8M1QXqbFTQSXXLX2EGGiMO80a4UmeoJNhECwHgtnYo8hAlZAxmr2c5dXUJa06xOierGXOoErYdAUcG3fFegI61BB89nmWTPsRsydBVJTzkfo9QXCc0c9FrCnINeHSptysaQUCMatp_pUV2BdJdwCdg59iRLm7NS2NaGbexFNSHuMUzo_GRwg2p4GpCm39fAA2XKpqXAVFpQETB2k8nMpufOtguIvqfPvjPwAXIOhGVEShw0CxXPUmw93V84bgjSFufDZa6uZa2xbDTayxzjJmQLsl3ZDgvUf_I5VzJPGu8yjZIGFoyz6f48eyxSYUeRk-yRDGxu35xIZpWBe2xxLh53BNaKgsYsTQiBdetlIcdZ1D-DsYxQKJVxDIxS5sc5m9PriNmHPmq6SuML4Q_fc9qVhXh2DkCmibe1xtkkYQ6bg8rgI7sgwu8zEDNIQ8sFFO9JrF17wM5dri97qeB0YfnHiaoqENny_WYyiQarfxrbMvtkoNrreR7EISfn97sP2H5693BlgMs5AkX92Vn1PWiqJ4XuSSqQsXCw90NXn-1mQ5bGnX-EivdQgqOm5UZ8plFyFDXUBTKdBISELxJ81f3lHS2tjOxbd7L9zG3fDa_L-k9mWCL776_YuTmn8b2ybIlhBZW1DRvttsit_LQgS3D-8Ms6cwGgOMpzG5h5n56ulxzZ_neCjg3mlwTrvNqEbHM5Y51xIx_hIY9OQZNf-lSwx-DvbPiKGWmiv26ClLGJ9Z_DCXmb3xPpKy4tSXFHSXnAOG30iQe2KML2j6spki4-MfPS9JP3NGQdIQT_POKMDs4TLhCAPgE53EU"
}
```

| Field | Value |
|:--|:--|
| `ciphertext` | An envelope whose plaintext is a `PhoneMessage`, base64url |

The relay forwards the envelope to the workstation in a `decision` frame, with
the `event_id` from the path and the `device_id` of the signer. The relay
cannot check that the envelope really answers that event; the workstation
does ([04-decisions.md](04-decisions.md)).

Answers: 204 when the relay took the decision, whether it forwarded it at
once or holds it for a workstation that is not connected. 204 does **not**
mean the workstation accepted the decision; the phone learns the outcome when
the event is resolved. An event that is unknown, resolved, expired, or was
not delivered to the signing device is 404 `not_found`, the same answer in
each case. 429 `rate_limited` means the relay did not take the decision and
the phone should send it again later.

The phone has already sealed the envelope when it learns that the request
failed. A phone that gets no answer MUST send the same envelope again, not
seal a new one: if both copies reach the workstation, the second is refused
as a replay, which is harmless. What to do after each kind of refusal is in
[03-envelope.md](03-envelope.md#a-message-that-was-sealed-and-not-sent).

## `GET /v1/blobs/{blob_id}`

Signed. Downloads the encrypted diff an event refers to
(`diff_summary.external_blob`, [07-events.md](07-events.md#diff_summary)).

The answer is 200 with `content-type: application/octet-stream`, and the
body is the stored blob: exactly the bytes the workstation uploaded. There is
no JSON wrapper and no redirect. The phone checks the SHA-256 of the body
against `ciphertext_sha256` from the event, then decrypts it with the key
from the event ([03-envelope.md](03-envelope.md#blobs)).

A device may download a blob only if it is paired with the workstation that
uploaded it. Any other device, a blob that was not uploaded yet, a blob the
relay has deleted and a blob that never existed all get 404 `not_found`.

How the workstation uploads a blob is in [02-relay.md](02-relay.md) as far as
it is defined
([open-items.md](open-items.md#n-6-blobs-associated-data-upload-and-download)).

## Messages inside envelopes

A message is one JSON object with a `type` field. The reference
implementation writes it compactly; white space and field order do not
matter to the reader.

From the phone, the payload of an envelope is the message. **From the
workstation, the payload is a 64-byte signature of the workstation's
identity key followed by the message**, and a phone verifies the signature
before it reads the message
([03-envelope.md](03-envelope.md#messages-from-the-workstation-are-signed)).
That holds for every type below and for types this version does not know. A
payload that does not verify is not a message: the phone shows nothing from
it, keeps its session as it was, and reports a possible attack to its user.

### From workstation to phone: `WorkstationMessage`

| `type` | Fields | Meaning |
|:--|:--|:--|
| `paired` | `workstation_id`, `workstation_label` | The first message of a session. Confirms that the workstation accepted the pairing |
| `event` | `event` | An event ([07-events.md](07-events.md)) |
| `decision_refused` | `event_id`, `reason` | The workstation read a decision from this device and did not accept it. `reason` is one of `wrong_target`, `bad_signature`, `action_changed`, `files_changed`, `expired`, `not_accepted`, `presence_required`, `incomplete`, `unexpected_field`, `invalid_grant`, `invalid_comments` ([04-decisions.md](04-decisions.md#telling-the-phone-that-a-decision-was-refused)) |

The message types are an open enumeration
([00-conventions.md](00-conventions.md#open-enumerations)). A phone that
opens an envelope, verifies the signature and finds a `type` it does not
know ignores the message.
It MUST keep the session state as it is after the opening: the sequence
number is used.

<!-- include: examples/phone/workstation-message-paired.json -->
```json
{
  "type": "paired",
  "workstation_id": "wks_00000000000000000000000001",
  "workstation_label": "Test laptop & café"
}
```

<!-- include: examples/phone/workstation-message-event.json -->
```json
{
  "type": "event",
  "event": {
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
      "risk_level": "MEDIUM",
      "risk_reasons": []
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
}
```

A `decision_refused` message travels like `paired`: as an `event.send` with
an event identifier of its own, which names no event the phone can answer.
The phone reads `event_id` inside the message to know which decision was
refused. A phone that receives one shows the reason next to the event and
lets the user decide again if the event is still waiting.

There is no message that says "this event is over". The relay's cleartext
`resolved` list in the answer to the events request already says so, and an
`EVENT_RESOLVED` event says so end to end
([open-items.md](open-items.md#n-13-two-ways-to-clear-an-event)).

How the workstation delivers the `paired` message, which has no event
identifier of its own, is not fixed by the code
([open-items.md](open-items.md#n-9-delivery-of-the-paired-message)).

### From phone to workstation: `PhoneMessage`

| `type` | Fields | Meaning |
|:--|:--|:--|
| `decision` | `decision` | A signed decision ([04-decisions.md](04-decisions.md)) |

The message types are an open enumeration here too: a workstation ignores a
message whose `type` it does not know and notes the type in its log; the
session has advanced. The **decision kind** inside a `decision` is closed: a
`decision` message whose kind the workstation does not know is refused as a
whole and never applied ([04-decisions.md](04-decisions.md#decision-kinds)).

<!-- include: examples/phone/phone-message-decision.json -->
```json
{
  "type": "decision",
  "decision": {
    "event_id": "evt_00000000000000000000000004",
    "workstation_id": "wks_00000000000000000000000001",
    "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
    "decision": "APPROVE",
    "action_sha256": "a9c483948992fb6144c824ff22c575e343bb3815754353efb88e5123ea096c96",
    "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
    "decided_at_unix_ms": 1800000031000,
    "nonce": "oKGio6SlpqeoqaqrrK2urw",
    "user_presence": "device_unlocked",
    "signature": {
      "alg": "ES256",
      "sig": "MEYCIQCo_n8gUoL46k0njsR25DP9Luv2cGj1NhJ1WRS6788T7gIhANpZzTRYI18aqnYBklVb-9KQmuC772gUoYSOJWDIKaGh"
    }
  }
}
```

## Push payloads

The code defines no push payload: there is no type for what the relay puts in
an APNs or FCM message. That format belongs to the relay and the apps and is
recorded as open
([open-items.md](open-items.md#n-7-the-push-payload)). What this
specification can state are the constraints that follow from the formats it
does define.

**A push carries ciphertext, not content.** An alert push holds the envelope
and enough cleartext routing data for the app to find the session. The visible
title and text of an alert MUST be generic until the app's notification
extension has decrypted the envelope on the device. The relay has nothing else
to put there.

**Size.** Padding makes envelope sizes step in blocks of 512 bytes, and
base64url adds a third:

<!-- include: examples/phone/envelope-sizes.txt -->
```text
blocks  largest payload  envelope bytes  base64url characters
     1              507             583                   778
     2             1019            1095                  1460
     3             1531            1607                  2143
     4             2043            2119                  2826
     5             2555            2631                  3508
     6             3067            3143                  4191
     7             3579            3655                  4874
     8             4091            4167                  5556

example message                                            payload bytes  blocks  base64url characters
paired                                                               173       1                   778
event (the approval request example)                                1079       3                  2143
decision (the approve example)                                       615       2                  1460
event (that request with a 896-byte inline diff)                    2428       5                  3508
```

To verify: APNs and FCM limit a payload to about 4 kilobytes (4096 bytes for
APNs, 4000 for an FCM data message, by their public documentation; not
checked here, and the exact figure for each kind of push on each platform
has to be confirmed by the relay). With the routing fields and the wrapper,
an envelope of more than five blocks will not fit. So:

- small events can travel in the push itself;
- for anything larger the push is only a signal, and the phone fetches the
  envelope with `GET /v1/devices/{device_id}/events`;
- a diff shown inline in an event has to be small, and anything else goes into
  a blob. Note that inline hunks are base64 inside JSON inside a base64
  envelope, so each byte of diff costs about 1.8 bytes of push payload.

**The inline diff limit comes from this table.** An event may carry at most
`INLINE_PATCH_MAX_BYTES` = 896 bytes of patch inline
([07-events.md](07-events.md#diff_summary)). The arithmetic, for the largest
envelope that fits in a push:

```text
five blocks hold a payload of                              2555 bytes
  the workstation's signature                                64
  896 bytes of patch as base64url, no padding              1195
  the diff_summary object around it, with its counts       about 130
  left for the rest of the message                         about 1165
    (the approval request example takes                    about 1040)

five blocks as base64url in the push                       3508 characters
  left under APNs' 4096                                     588
  left under FCM's 4000                                     492
    for the routing fields and the wrapper
```

(The header of an envelope carries the 16-byte session identifier. That is 21
characters of every push, whatever the envelope holds.)

The last row of the table above is that case, built from the real types: the
approval request example with an 896-byte patch, signed, is a payload of
2,428 bytes and takes five blocks. `latch-vectors` has a test that fails if
it stops fitting. (The limit was 1,024 bytes before messages were signed;
the signature's 64 bytes took the room.)

This holds for an event of about the example's size. An event with a long
command or large arguments and a full inline diff can still need a sixth
block; it is then delivered by the fetch, like any other large event, and
nothing breaks. The limit makes the common case fit; it is not a promise
that every event with an inline diff fits.

**A relay MUST NOT alter or truncate an envelope.** An envelope that does not
fit is not sent in the push.

## Live Activity state is cleartext

iOS delivers Live Activity updates to the system, which shows them without
running any app code. Nothing on the phone can decrypt them first. They
therefore **cannot be end-to-end encrypted**, and the relay and the push
service can read them. To verify: this is the platform behaviour the design
assumes; it has not been tested from this repository.

For that reason the state is a separate, deliberately small, cleartext object,
sent next to the envelope in `event.send` as `live_activity`:

<!-- include: examples/phone/live-activity-state.json -->
```json
{
  "status": "waiting_for_you",
  "pending_count": 1,
  "running_count": 2,
  "oldest_expires_at_unix_ms": 1800001800000
}
```

| Field | Required | Value |
|:--|:--|:--|
| `status` | yes | `running`, `waiting_for_you`, `blocked` or `done` |
| `pending_count` | yes | How many events wait for the user |
| `running_count` | yes | How many agents are running |
| `oldest_expires_at_unix_ms` | no | When the oldest pending event expires |

The rule:

- Live Activity state holds **one status from a fixed list, counts and one
  time. Nothing else.**
- It MUST NOT carry repository names, paths, commands, tool names, branch
  names, workstation labels, agent names, diff text, or any other text that
  comes from the workstation or the user.
- A relay MUST NOT add such data to a Live Activity update from any other
  source.
- Any future field added to this object MUST be an enumeration, a count or a
  time.

A phone SHOULD treat Live Activity content as a hint that is not
authenticated: the relay could send a false status. Anything the user acts on
comes from a decrypted event.
