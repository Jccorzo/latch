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
| `GET /v1/devices/{device_id}/events?after={seq}` | yes | none | 200, `DeviceEventsResponse` | Fetch events that a push did not deliver; learn whether pairing was accepted |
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
latch-device: dev_00000000000000000000000002
latch-timestamp: 1800000032000
latch-signature: O_5hKmqEfrO-EOTviquLsdBd7KxRnp21R7BM_6P033epMxvhfN3junjzMdFduP71WPY0VKzj-iXqZ9czJU1ZBA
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
    94       4  device_id: length            00 00 00 1e
    98      30  device_id                    64 65 76 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                             30 30 30 30 30 30 30 30 30 30 30 30 30 32
   128      32  sha256(body)                 b5 1c 01 39 f7 66 c8 1b dd 0a cd de e3 7e 2a 6c
                                             6f ed 35 af bf a5 da 0b 92 51 78 15 a7 92 11 da
   160          (end)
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
    "device_id": "dev_00000000000000000000000002",
    "auth_key": "iodf_x6zhFFXes1a_uQFRWVo3XyJ4JCGOgVXvHr0nxc"
  },
  "handshake": "UKYUCbHd0DJemxa3AOcZ6XcsBwALG9d4bpB8ZT0gSV3Q8bLKnS01daW9NOo7ugykUfjuPsMXjycg7WTSfhwt7QXxQVXIqCSysIa5kI5hmEFdinjqDvL4SvA5-OVqD22MMEccU9uZZVJ2WLflZ2Tu1ORzIVunFlm6MqScgJx5tkG7bq3umxD35ErMcu57We9FlLS-EGk7U6GRY09drMJGE_Dqjn_44OtAXKcMbj_Gf0futJl7fAKvmRT6UNewYDJonOmgRb6_-T0dbaVqOQakBdIT5fh3J54nYGjDQzIGELYiyI1yWiLHTUw6zsQ57yVcd7QqakLn7PdCD13toUItkrKWa3mfV5gEjmlOEWuXJxICe6kV3iUiIBFi7-uGrLKmN7uX2iXGfLdO5EAG_EEwKosSXZcxRyfbSNIQpw6mELRkoMBhkPbKLTprMl14WgZaceG0GWP-ZzUbbh0rcsDladkbbSHxCmbAd9JQUxU",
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
| `device.device_id` | yes | The device identifier, the same as in the handshake payload |
| `device.auth_key` | yes | The device's Ed25519 request key, 32 bytes, base64url; the same as in the handshake payload |
| `handshake` | yes | The Noise handshake message ([01-pairing.md](01-pairing.md)), base64url |
| `push` | no | A `PushRegistration` |

The relay forwards `device` and `handshake` to the workstation in
`pair.completed`. It cannot read the handshake payload, so it cannot check
that `device` matches it; the workstation can
([01-pairing.md](01-pairing.md#the-relays-part)).

Answers: 204 when the relay took the answer. The phone then learns whether
the workstation accepted by polling `events` until `paired` is `true`. A slot
that is unknown or past its time is 404 `not_found`; a slot that was already
answered is 410 `expired`; a body that is not a `PairCompleteRequest`, or
whose `device_id` is not a valid identifier, is 400 `bad_request`. A slot is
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
      "ciphertext": "AQEAAAAAAAAAAAAAAAABcHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHqLyIYclUeCD3XWkqI8ECERTwnTFWa5lODqoOo4ZNaHyYl4sqzkBasePMsy_piSfxoa3iyO5W8LLf82jus5qf5O_4gWU5oGvGI2D-7HhA9ja1N3v61bNlg9b6mL8gZwbspguFUXmwkMa_hAz8nX7N1ApfaHSQZjgtOJtXLlrUswCUCtzBGAVfYvkP8UZHZuLNZ1XsjB7oj1c54HtTZc2DhQ9N-xvPpW7mBV2dSBqe69seEmsbrjK2dzhxiYeRpjCc8I0n7IS7osexe8SwVu0YGopwdpY3bxZDMH5U8IFBEw3hLLtdgZufpywzTQJAVV1edNQGq3pbZGuH5U3i14bLjK3pwSdhdtlAmAxdK_dQWvoA9UR_x5yFHSkSgmYHRpgY6jPUfGyLjAfcA5CTk12P-7TLsalXajTUT9fArbgS8o4QbtO2rpLufDu7dv74sdq36O2kyWw6Fx0EdxFM719pLe0Cfta7GQF6ixVhiAZpCAnoVhmT0bvAZk6dP53QugTstBg37erLPAySQgtITSS7cWC2x9Q1J0ixUaJjmUfk6E4Q7ASwA2NAbydubWYb0mgT-v-SXki4PqkbbBmh95IZ14U7S0byMuTa6svj4Xt_sF2dMl-JmKVOISsYowvtDhriY4NmXd_7Q2YQgXKbhk7PSlSSUd5iKpApds2EQFOrfxeTWNWgmd2WY8TIRfB2GvwZHJnXMxVBen5thV6mnF5s8MizWkdZFpUhR9pZJNcOzSZSWOrOQobrxjbveC2yMUmS86GS-q0drmKe6GCFRX4dVhqzm4L4BkxrGnBQvTTryRLkWdyACwUxPT5yCYBQV61brAPP_Dmwjf3Pqi3fZtJNHVR60_PtwfmnuzNAc6V6YJ8ANFAOHaGfZ_iAaShNYzPVbzayND-kcyledKBQc6WhClskW57mu1dY5nZrk5lwWa1QT4bUXNk0051vLxkoLtOV_Kg7ypOr5fhYluJHDd1uGiyB_pW2E7h6wvCtZwLgzVqeJst0rmC5yoz-xKHn04rqXBNN7dewnTY0ZcoapybbDKIXv97rBDW99FXHU-pPR_R8GaqSahC_4OFC7yhu3ZnJm_c2xCoEGEnrLMdyc5Y-0tsGIfWcY5-r_42mDgXQqpPzHjPFf4-45B7a2Q5sTU5U8B_0vZlSU7mRQuzKy9dQXRGuhan2KMuB4W3j8kkNkRbk56L1It2G7bdoA7omutoI6mU7Gev7VLQxhVdJBdHJyjcYdhJHSmk2UWjF-asLs_i53Yscbsx7gJQMVCki6UnmRs6hNbjeTiLU2Tk7MliNNShboRT_wfY6NTro9Ia9fCYQu-tswr8R7hFP4ZbU1l5wLAs7RH_HDRCHWSSBxzMtODNaEVX-KGJo6lgH79wP0zY"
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

## `POST /v1/events/{event_id}/decision`

Signed. The body holds one envelope.

<!-- include: examples/phone/decision-request.json -->
```json
{
  "ciphertext": "AQEBAAAAAAAAAAAAAAAAkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanmMP22k1fiJgMKRDJ46apUEgo4eiilrmbdzfniJbsXHrsQKOwXvqOh7sNqgmujibOuyi_ef5DhMlk4c3zuWp_9pEPxDfKR16_eBg2F6NKS9foZNViE14XFoobHQ9svqjVvVqfY43hrt63fh8N3aVE5oWfu6TDE18u3OcsQtMtP7fuL_qwVGXmkfRIAuUQj2L0bl140WCtrq353OPwS6KNP7uuLWU0jaNj02xfOcxg_cAS-ki_vCYMhkkjYv50jlOfr-bFPNMRR-E-sdckVaAQeVrqwbjsTClYmaUERYNW1D52cVnn4R1--FppUuObeddLHdJ-EnLnwLvV-BkW_VIoyXpX9p8ED1SpRMKvSMspVtAQbf_E7Zl_Jmolff5fk9T8-oqQL9UXM8bQHYP1IIykInoMN6oBJkOzQVI0XkZ609wV1aOiy8WvLyhrZeLwupOzasC49vavx2DnxLRcBAXBKSgb2wsVJvUibPxlrMfBKn18hO32hHzbn-y9LFGsdNsE8wNzvadgiY48X_zxlrNUOv5kBnXYV-VSChTHqjeJ7T10u7tpLYVKo9i361QqfpRQRHdvakjjSB8SG-Zio5j2ZSi5LUB7O3WASMQ3_V45dCoauG0xbOg3IZhTfnWwbjwbpVg7XUbyS-7jzXLTubGuDC2-9ElYhbcs0mV44E2W-1NC_t7v0KBBVQj4N4ILhuQrqbhqiw8uze5YEGc6nQERUvb5wldDntLbFVuQ45NcbNL363E9ZA4kgAgcEEfo8CpO6efkP5S1EHILRF1KrocCDy1ayQGj_Qct7MfevBF03Qo6UeVmBMEYXLYWstEMMZBcpwDbS19bhz6wIwMm7VZL344qXkFT80dlW6VjGQPrOxE66k-zW4EkmKeMgh7Y112lv-L9mCpXwaOz7mfTqjTMssM-w-3haWfWwUtFhkZ1aG-p2-sTHlh0W6G9rGQdauftlzj_AxMeQ68MJTQz9ZCEkiYfn3BkfR1yPGf8jZ2FT18nAZtySKXBRjzxw5wB7YvexvDw5QJXGe_qoBeLPxYq9zgdOtGMBbzUqEUdE0piRHWPMbThJ-A_Fi-SAUUksA1hPwufmUOJom_dcuEOZQfD0mbmSg2dv12FO-cATm_4vgTq87Gui7C8DZLpIjeHvTzM1NoIjZILtu1qn6rUlUTg4CwlMSJ6r2qfIJayze0yGLH66xECqGHBWPXm2szLgnDChxJ13Yimn6WkTqte09GuArlRksrPzQgyhQGgC1YbJrtMcsBWEtb90Aj0TVk_KlkmrSrYwNqXKVCuJ_DBDUVdL_p8cos7fVTgDH0B09JlsEAm6cxn_3BxMH1ey501HnvF12cKFH9aMFFrABX3tGnoW8eN7FgQ-BlBh4aZb1fppBo"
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

The plaintext of an envelope is one JSON object with a `type` field. The
reference implementation writes it compactly; white space and field order do
not matter to the reader.

### From workstation to phone: `WorkstationMessage`

| `type` | Fields | Meaning |
|:--|:--|:--|
| `paired` | `workstation_id`, `workstation_label` | The first message of a session. Confirms that the workstation accepted the pairing |
| `event` | `event` | An event ([07-events.md](07-events.md)) |
| `decision_refused` | `event_id`, `reason` | The workstation read a decision from this device and did not accept it. `reason` is one of `wrong_target`, `bad_signature`, `action_changed`, `files_changed`, `expired`, `not_accepted`, `presence_required`, `incomplete`, `unexpected_field`, `invalid_grant` ([04-decisions.md](04-decisions.md#telling-the-phone-that-a-decision-was-refused)) |

The message types are an open enumeration
([00-conventions.md](00-conventions.md#open-enumerations)). A phone that
opens an envelope and finds a `type` it does not know ignores the message.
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
      "args": {
        "background": false,
        "timeout": 60
      },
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
    "integrity": {
      "action_sha256": "82ea9c978cec5c9ea0ff99a918b6afeba0b6278120ce40a57e9be96e2b96cf50",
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
    "device_id": "dev_00000000000000000000000002",
    "decision": "APPROVE",
    "action_sha256": "82ea9c978cec5c9ea0ff99a918b6afeba0b6278120ce40a57e9be96e2b96cf50",
    "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
    "decided_at_unix_ms": 1800000031000,
    "nonce": "oKGio6SlpqeoqaqrrK2urw",
    "user_presence": "device_unlocked",
    "signature": {
      "alg": "ES256",
      "sig": "MEUCIQCx-M4EpMZzqfcNypNb9rClDcJ00dTk1Kx5mT8YjBp8KwIgJ1VerWbXp6m5sznhlbunxF2rqrKgKTxYDl2DkIkmjiI"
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
     1              507             567                   756
     2             1019            1079                  1439
     3             1531            1591                  2122
     4             2043            2103                  2804
     5             2555            2615                  3487
     6             3067            3127                  4170
     7             3579            3639                  4852
     8             4091            4151                  5535

example message                                            payload bytes  blocks  base64url characters
paired                                                               109       1                   756
event (the approval request example)                                 910       2                  1439
decision (the approve example)                                       600       2                  1439
event (that request with a 1024-byte inline diff)                   2405       5                  3487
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
`INLINE_PATCH_MAX_BYTES` = 1,024 bytes of patch inline
([07-events.md](07-events.md#diff_summary)). The arithmetic, for the largest
envelope that fits in a push:

```text
five blocks hold a payload of                              2555 bytes
  1,024 bytes of patch as base64url, no padding            1366
  the diff_summary object around it, with its counts       about 130
  left for the rest of the message                         about 1060
    (the approval request example takes                     910)

five blocks as base64url in the push                       3487 characters
  left under APNs' 4096                                     609
  left under FCM's 4000                                     513
    for the routing fields and the wrapper
```

The last row of the table above is that case, built from the real types: the
approval request example with a 1,024-byte patch is 2,405 bytes and takes
five blocks. `latch-vectors` has a test that fails if it stops fitting.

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
