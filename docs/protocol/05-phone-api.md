# 5. The phone's requests to the relay

The phone talks to the relay over HTTPS and receives push notifications. This
file covers the requests, how they are signed, what travels inside envelopes,
and what a push carries.

Reference code: `latch_proto::phone`, `latch_proto::push`, `latch_proto::card`,
`latch_proto::relay` (shared types).
Schemas: `schemas/pair-complete-request.json`, `schemas/push-registration.json`,
`schemas/web-push-key.json`, `schemas/push-body.json`,
`schemas/device-events-response.json`, `schemas/decision-request.json`,
`schemas/message-request.json`,
`schemas/workstation-message.json`, `schemas/phone-message.json`,
`schemas/card-state.json`, `schemas/card-content.json`, `schemas/card-push.json`,
`schemas/error-body.json`. Vectors:
`vectors/phone-request.json`, `vectors/push-registration.json`,
`vectors/push-body.json`, `vectors/card.json`.

## Endpoints

Paths are relative to the relay's base URL, which the phone learns from the
pairing link (parameter `r`).

| Request | Signed | Body | Answer on success | Purpose |
|:--|:--|:--|:--|:--|
| `POST /v1/pair/{slot_id}/complete` | no | `PairCompleteRequest` | 204, no body | Finish pairing: hand the handshake message to the workstation |
| `PUT /v1/devices/{device_id}/push-token` | yes | `PushRegistration` | 204, no body | Replace the device's push registration, unless the relay holds a newer one |
| `GET /v1/push/web-key` | no | none | 200, `WebPushKey` | Learn the key a browser subscribes with |
| `GET /v1/devices/{device_id}/events?after={seq}` | yes | none | 200, `DeviceEventsResponse` | Fetch events, results and other messages; learn which events are over; learn whether pairing was accepted; receive the workstation's "session broken" notice |
| `GET /v1/events/{event_id}` | yes | none | 200, one `QueuedEvent` | Fetch the event of a push that came without its envelope |
| `POST /v1/devices/{device_id}/session-broken` | yes | `SessionBrokenRequest` | 204, no body | Tell the workstation that the phone cannot use the session |
| `POST /v1/events/{event_id}/decision` | yes | `DecisionRequest` | 204, no body | Return a sealed decision |
| `POST /v1/devices/{device_id}/messages` | yes | `MessageRequest` | 204, no body | Send a sealed message that answers no event: stop an agent |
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
  `decision`, `messages`) answers **204** with no body. There is nothing to parse; the
  status is the answer.
- `GET .../events` answers **200** with a `DeviceEventsResponse`,
  `GET /v1/events/{event_id}` with one entry of it, and
  `GET /v1/push/web-key` with a `WebPushKey`.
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
| **Another key**: a browser's registration that was made for another key than the relay's present one, or any browser's registration when the relay has no such key ([below](#a-subscription-made-for-another-key)) | 404 | `not_found` |
| **No key**: the relay sends no pushes to browsers (`GET /v1/push/web-key`) | 404 | `not_found` |
| **Gone**: the slot was already answered; a message whose `expires_at_unix_ms` is over; or a push registration older than the one the relay holds ([below](#a-late-request-does-not-put-an-old-registration-back)) | 410 | `expired` |
| **Too large**: the body is over the relay's limit for the request | 413 | `too_large` |
| **Rate limited**: too many requests; the relay cannot hold another decision for the workstation; the workstation has acknowledged none of the last five decisions of this device for the event, or of the last ten messages; or the device has sent its messages for today | 429 | `rate_limited` |
| **Quota**: the account's quota is used up. No phone request of the reference relay gives this answer today; the status is fixed so that one can | 429 | `quota_exceeded` |
| The relay failed | 500 | `internal` |

Rules that follow from the table:

- **There is no 403.** A revoked or unknown device gets the same 401 as a bad
  signature or a wrong clock. The relay does not tell a caller which it was,
  so a device identifier cannot be probed, and it does not have to remember
  the phones that were removed. A phone finds out with the relay's time
  ([After a 401](#after-a-401)).
  A proxy in front of a relay may answer 403. It says nothing about the
  phone, and the phone tries again later.
- **Unknown and not-yours are the same answer.** A relay MUST NOT answer 404
  for "does not exist" and something else for "exists, but belongs to another
  device". Both are 404 `not_found`.
- **An expired slot or event is 404, not 410.** The relay forgets expired
  things, so it cannot tell them from things that never existed. 410 is used
  for a slot that is still remembered and was already answered, for a
  push registration that is older than the one the relay holds, and for a
  message that names a time of expiry which is over. In each the request was
  sound and came too late, and sending it again does not help.
- **What a phone does after each code**, whether it sends the same bytes
  again, when, and what it tells the user, is in
  [03-envelope.md](03-envelope.md#when-the-relay-refuses). The two 429 codes
  differ in it: after `rate_limited` the phone tries again later, after
  `quota_exceeded` that does not help.
- A phone decides by `code` when the body parses as an `ErrorBody` with a
  code it knows, and by the status alone when it does not (a proxy in front
  of the relay may answer with its own body).
- A relay MUST NOT put anything secret in `message`, and MUST NOT echo
  request headers or bodies in it.

A later version may add error codes: `code` is an open enumeration
([00-conventions.md](00-conventions.md#open-enumerations)). A phone reads an
`ErrorBody` with a code it does not know, and goes by the status.

The relay conformance suite (`latch-conformance`) checks these answers only as
far as it did before this table was written: it requires 401 or 403 where
authentication fails, accepts any 4xx status for the other refusals, and
does not check the error body. One case is stricter: a wrong clock and an
unknown device are 401, with the relay's time. A relay SHOULD
follow the table exactly; the reference relay (`latch-dev-relay`) does.

### After a 401

A relay does not say why it answers 401. A phone meets it for two reasons:
its clock is wrong, or the relay does not know the device any more. The time
tells them apart.

**Every answer of a relay MUST carry the header `Date`** with the relay's time
([RFC 9110, section 6.6.1](https://www.rfc-editor.org/rfc/rfc9110#section-6.6.1)),
also a refusal. **It MUST also carry `Access-Control-Expose-Headers: Date`**,
whatever the origin of the request: without it a browser does not show the
time to a page of another origin.

1. **The first 401.** The phone reads `Date` and sends the same request once
   more, at once, signed anew with that time in `Latch-Timestamp`.
2. **The relay takes it.** The phone's clock is wrong. The phone asks the user
   to set it. Until then it signs its requests to this relay with its own
   time plus the difference.
3. **A second 401.** This relay does not know the device any more. The phone
   stores that with the pairing, sends nothing more for this pairing, not even
   an answer or a stop that waits, and offers to pair again
   ([01-pairing.md](01-pairing.md#pairing-again)). A phone that is waiting for
   its first `paired` says that the pairing did not come about.

- **It is the relay's word only.** The phone says "This relay does not know
  this phone any more". It does not say that the computer removed it: a relay
  may have lost its data, or may not tell the truth.
- **Only the relay's own 401 counts**: one with the error body, the code
  `unauthorized` and a `Date`. After a 403, or a 401 without one of these, a
  proxy may have answered. The phone concludes nothing and tries again later.
- **When the second try has no answer, or another refusal**, the phone
  concludes nothing. It does what the refusal asks for
  ([03-envelope.md](03-envelope.md#when-the-relay-refuses)), and begins with
  step 1 again when it next meets a 401.
- **The relay's time is for `Latch-Timestamp` and nothing else.** A phone MUST
  NOT use it for the time in a decision or a command, for the expiry of an
  event, or for how long it waits for a result. A dishonest relay could
  otherwise choose these times.
- **What was sent before and has no result stays open**, by the phone's own
  time: "not known", as in
  [04-decisions.md](04-decisions.md#when-no-result-comes).
- The keys and the session stay until a new pairing is confirmed. The phone
  names its old identifier in it (`replaces_device_id`).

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
([Errors](#errors)); what a phone does then is in
[After a 401](#after-a-401). There is no
per-request nonce: a request captured in transit could be sent again within
the five-minute window. TLS is what prevents the capture
([open-items.md](open-items.md#r-6-signed-requests-can-be-repeated-for-five-minutes)).

`vectors/phone-request.json` holds four signed requests and seven that MUST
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
    "app_id": "com.example.latch",
    "live_activity": {
      "start_token": "1111111111111111111111111111111111111111111111111111111111111111",
      "updates": [
        {
          "activity_id": "example-activity-1",
          "token": "2222222222222222222222222222222222222222222222222222222222222222"
        }
      ]
    },
    "environment": "production"
  }
}
```

| Field | Required | Value |
|:--|:--|:--|
| `device.device_id` | yes | The device identifier, the same as in the handshake payload: the identifier that `device.auth_key` gives ([00-conventions.md](00-conventions.md#device-identifiers)) |
| `device.auth_key` | yes | The device's Ed25519 request key, 32 bytes, base64url; the same as in the handshake payload |
| `handshake` | yes | The Noise handshake message ([01-pairing.md](01-pairing.md)), base64url |
| `push` | no | A [`PushRegistration`](#pushregistration). It is checked as in the push-token request: one that is not valid, or that a browser made for another key than the relay's, makes the whole request 400 `bad_request`. It has no timestamp and counts as registered at time 0, so the device's first signed registration replaces it. Left out, the device has no registration, as with `service: none` |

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

Signed. The body is a `PushRegistration`, described below. It replaces the
whole registration of the device: nothing of the earlier one is kept. The
first registration travels in the pairing request (`push`); this request is
for one that changed later, and for turning push off (`service: none`).

### A late request does not put an old registration back

Requests can arrive in another order than they were made: a retry that was
held up, a request from an app extension that runs next to the app, a page
and its service worker. Without a rule, the last one to arrive would win,
and a device could end up registered under a token or a subscription that no
longer works. A captured request sent again within five minutes would do the
same.

The relay therefore orders registrations by the time in the signed request,
and keeps the newest.

- With a device's registration the relay keeps the `Latch-Timestamp` of the
  request that set it. For the registration that came in the pairing request,
  and for a device that has none, that value is 0.
- The relay verifies the request as it verifies every signed request, and
  reads the body. A body that is not a valid `PushRegistration` is 400
  `bad_request`, whatever its timestamp, and changes nothing: neither the
  registration nor the timestamp kept with it.
- A browser's registration made for another key is 404 `not_found`
  ([below](#a-subscription-made-for-another-key)), whatever its timestamp,
  and changes nothing either.
- Then, with `t` the request's `Latch-Timestamp` and `held` the kept value:

| Case | The relay | Answer |
|:--|:--|:--|
| `t` is greater than `held` | replaces the registration and keeps `t` | 204 |
| `t` equals `held`, and the body is the registration the relay holds | changes nothing | 204 |
| anything else: `t` is less than `held`, or `t` equals `held` with another registration | changes nothing | 410 `expired` |

Two registrations are the same when they name the same service and hold the
same values; how the JSON was written does not matter. The timestamp is
compared as a number, in milliseconds. The relay MUST apply the comparison
and the replacement as one step, so that two requests that arrive together
cannot both be taken as the newer one.

What a device does:

- It signs each registration when it sends it, with its clock at that
  moment, and signs again for a retry, as for every request.
- When its registration changes while an earlier request is still being
  retried, it stops retrying the earlier one.
- **410 for this request means "the relay holds a newer registration from
  this device".** The device MUST NOT send that request again. If what it
  holds now differs from what it last had confirmed with 204, it sends its
  current registration in a new request.
- The same request sent twice is answered 204 twice.

A device whose clock was ahead when it registered and was corrected
afterwards is answered 410 until its clock passes the kept time. That is at
most five minutes, because the relay refuses a request whose time is further
than that from its own ([What the relay checks](#what-the-relay-checks)).

Reference: `latch_proto::phone::push_registration_order`.
`vectors/push-registration.json` (`order`) holds one case for each row of
the table, and `vectors/phone-request.json` a signed request of this kind.

Notes on the choice.

- *Why the request's time and not a counter in the body.* The time is
  already signed and already checked, so nothing is added to the request and
  no signing input changes. A counter would have to be stored by the device
  and shared by every process that can register (an app and its
  notification extension, a page and its service worker), and a device
  restored from a backup would come back with an old counter and be refused
  until it was paired again. A clock needs none of that.
- *Why 410.* The request is correctly signed and well formed, so it is not
  401 or 400, and it is not a conflict to retry. It is out of date, which is
  what `expired` says. No new error code is needed
  ([open-items.md](open-items.md#c-10-to-confirm-the-details-of-push-registration)).
- *What this does not cover.* The other signed requests can still be sent
  again within five minutes
  ([open-items.md](open-items.md#r-6-signed-requests-can-be-repeated-for-five-minutes)).
  A registration with a time up to five minutes ahead of the relay's clock
  is taken, as any request is.

### `PushRegistration`

A registration is one JSON object. `service` says which of four forms it is,
and each form has its own members:

| `service` | Members | Meaning |
|:--|:--|:--|
| `apns` | `token`, `app_id`, `live_activity`, `environment` | Apple Push Notification service |
| `fcm` | `token`, `app_id`, `live_activity` | Firebase Cloud Messaging. The token is whatever identifier the relay's push gateway addresses the app installation by, for example a Firebase installation ID; the workstation and this specification treat it as opaque text |
| `web_push` | `endpoint`, `p256dh`, `auth`, `key_id` | A browser's push subscription (RFC 8030) |
| `none` | none | No push. The device polls |

**A member of another form is refused, not ignored.** An `apns` registration
with an `endpoint`, an `fcm` registration with an `environment`, a `none`
registration with a `token`: each is 400 `bad_request`. A registration is
then exactly one way to reach the device, and a relay never has to choose
between two. A member this version does not define at all is ignored, as
everywhere in the protocol, and a member whose value is `null` counts as
left out. The one exception is `live_activity_token`, the member of `apns` in
version 0.1.0-alpha.1 that `live_activity` replaced: it is refused in every
form, because a device that still sends it would wait for updates that never
come. `service` is a closed enumeration
([00-conventions.md](00-conventions.md#open-enumerations)): a relay cannot
deliver to a service it does not know, so a registration that names one is
refused.

`apns`:

<!-- include: examples/phone/push-registration-apns.json -->
```json
{
  "service": "apns",
  "token": "0000000000000000000000000000000000000000000000000000000000000000",
  "app_id": "com.example.latch",
  "live_activity": {
    "start_token": "1111111111111111111111111111111111111111111111111111111111111111",
    "updates": [
      {
        "activity_id": "example-activity-1",
        "token": "2222222222222222222222222222222222222222222222222222222222222222"
      }
    ]
  },
  "environment": "production"
}
```

| Field | Required | Value |
|:--|:--|:--|
| `token` | no | The device token for alerts and background pushes |
| `app_id` | no | Which of the owner's apps the tokens belong to: the app's bundle identifier. A relay that serves several apps (one for testing and one from the store, for example) needs it to address a push. Left out, it is the app the relay is configured for. A relay that does not serve the app named here keeps the registration, and it reaches nothing |
| `live_activity` | no | **There when the user wants [the card](#the-card)**, also as an empty object: the app may be about to start a Live Activity and have no token yet. Its members are the tokens, below. Left out: no card |
| `environment` | no | `sandbox` or `production`: which of Apple's two services the tokens belong to |

`live_activity`:

| Field | Required | Value |
|:--|:--|:--|
| `start_token` | no | The token that lets the relay start a Live Activity on this device |
| `updates` | no | The Live Activities on show now, at most **8** (`LIVE_ACTIVITY_UPDATES_MAX`), each with `activity_id` and `token`, both required. `activity_id` is the app's name for the activity, an identifier ([00-conventions.md](00-conventions.md#identifiers)) that occurs once in the list; `token` is the token that updates this activity. The newest stands last. A phone needs one card, and two for a moment, so a relay MAY keep only the last two up to date |

Each Live Activity has an update token of its own, and the system may give it
a new one while it runs. Because a registration replaces the earlier one as a
whole, the app sends the full list each time one of them appears, changes or
ends: an activity that is not in the list is one the relay stops updating.
A phone shows one card for all its workstations. It names that one activity,
with the same `activity_id` and the same token, in the registration of each
pairing that wants the card, and a relay that holds several of them puts their
states [into one push](#pushes-about-the-card).
To verify: that the identifiers of ActivityKit are identifiers in the sense of
this specification, and that a push to start and to update an activity needs
exactly these two kinds of token, is how the design understands Apple's
documentation; nothing was tried from this repository.

`fcm`:

<!-- include: examples/phone/push-registration.json -->
```json
{
  "service": "fcm",
  "token": "example-fcm-registration-token",
  "app_id": "com.example.latch",
  "live_activity": {}
}
```

| Field | Required | Value |
|:--|:--|:--|
| `token` | no | The registration token |
| `app_id` | no | Which app the token belongs to: its application identifier (package name). As for `apns` |
| `live_activity` | no | There when the user wants [the card](#the-card): an empty object, `{}`. The app draws the card itself, so there is no token to give. Left out: no card. An object with a `start_token` or `updates` is 400 `bad_request` |

A browser has no card, and neither has a device that polls: `live_activity` is
refused in the two other forms.

A registration of these two services with no token is valid and reaches
nothing. What the tokens look like is the service's business. A relay checks
only what it needs to pass them on safely, in a header or in a path:

- a token (`token`, `start_token`, the `token` of an update) is 1 to 4096
  bytes of printable ASCII without a space (`0x21` to `0x7e`)
  (`PUSH_TOKEN_MAX_BYTES`);
- `app_id` is 1 to 155 bytes from `A-Z a-z 0-9 . - _`
  (`PUSH_APP_ID_MAX_BYTES`).

Anything else is 400 `bad_request`. To verify: that Apple's and Google's
tokens and application identifiers keep to this was not checked here.

`web_push`:

<!-- include: examples/phone/push-registration-web-push.json -->
```json
{
  "service": "web_push",
  "endpoint": "https://push.example.net/wpush/v2/example-subscription-0123456789",
  "p256dh": "BBAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk8",
  "auth": "oKGio6SlpqeoqaqrrK2urw",
  "key_id": "wpk_example"
}
```

| Field | Required | Value |
|:--|:--|:--|
| `endpoint` | yes | The subscription's push endpoint: the URL the relay sends to. See the rule below |
| `p256dh` | yes | The subscription's public key: a P-256 point in uncompressed form, **65 bytes of which the first is `0x04`**, as base64url without padding (87 characters). RFC 8291 names it `p256dh` |
| `auth` | yes | The subscription's authentication secret: **16 bytes**, as base64url without padding (22 characters). RFC 8291 |
| `key_id` | yes | The relay's name for the key the subscription was made with, from [`GET /v1/push/web-key`](#get-v1pushweb-key) |

All four are required. A browser gives the first three as the `endpoint` of its
`PushSubscription` and as `getKey("p256dh")` and `getKey("auth")`, which
are bytes, or through `toJSON()`, whose `keys` are already base64url without
padding. Padding (`=`), the standard alphabet (`+`, `/`), hex, another
length, or a compressed key is 400 `bad_request`.

To verify: that every browser's `toJSON()` writes the keys without padding
was not checked here. A web app that encodes the bytes of `getKey` itself
does not depend on it.

`none`:

<!-- include: examples/phone/push-registration-none.json -->
```json
{
  "service": "none"
}
```

#### The endpoint

The relay will send HTTPS requests to `endpoint`, and the device chose it.
The rule is therefore narrow. An endpoint MUST be:

- at most 2048 bytes, all of them printable ASCII (`0x21` to `0x7e`) and
  none of them one of ``" < > \ ^ ` { | }``;
- a URL that starts with `https://` in lower case;
- with a host that is a DNS name of two labels or more. Each label is 1 to
  63 letters, digits and hyphens and does not start or end with a hyphen;
  the whole name is at most 253 characters; the last label is not a
  number (all digits, or `0x` and then hex digits). This leaves out IPv4 and IPv6 addresses, `localhost` and other
  single names, and names that some resolvers read as numbers;
- without a port (not even `:443`), without a user name or password, and
  without a fragment. A path and a query are allowed and are kept as they
  are.

Anything else is 400 `bad_request`. Reference:
`latch_proto::phone::validate_push_endpoint`; accepted and refused texts are
in `vectors/push-registration.json` (`endpoints`, `endpoint_rejections`).

This rule makes an endpoint well formed. It does not make it safe to call:
a name can resolve to an address inside the relay's own network. A relay
that sends Web Push:

- MUST NOT follow a redirect from a push endpoint;
- MUST NOT send to an address that is loopback, private, link-local or
  otherwise not public, checked on the address it actually connects to and
  not only on a lookup made before;
- SHOULD send only to hosts it has listed as push services of browsers. To
  verify: this specification holds no such list; which hosts the browsers
  use was not checked here;
- MUST NOT put anything in the request but what RFC 8030, RFC 8291 and RFC
  8292 define, and treats the answer as untrusted.

The endpoint is a capability: whoever knows it can send requests to the
push service for that subscription, though not readable ones without the
keys. A relay keeps all three values out of its logs.

What the relay sends to the endpoint is in
[Push payloads](#push-payloads).

`p256dh` is checked for its length and first byte only. Whether the 65
bytes are a point on the curve is found by whoever encrypts to it; a relay
that cannot use the key treats the registration as one that reaches
nothing.

Reference type: `latch_proto::phone::PushRegistration`, with
`PushRegistration::check`, which a relay and a device both apply. Schema:
`schemas/push-registration.json`. `vectors/push-registration.json` holds
registrations a relay MUST read (`registrations`) and ones it MUST refuse
(`rejections`).

A valid registration can be large: one with eight Live Activities and tokens
of the greatest length is about 42 KB. A relay that limits the size of a
body leaves room for it in this request and in the pairing request. The
reference relay takes 65,536 bytes in both.

#### A subscription made for another key

A browser's subscription belongs to the key it was made with: a push service
takes a push for it only when the request is signed with that key (RFC 8292).
A relay that changed its key can therefore do nothing with a subscription
made for the old one, and a subscription made for another relay is of no use
either. `key_id` makes this visible at once, and not only when a push fails.

- A relay MUST answer 404 `not_found` to a push-token request whose `key_id`
  is not the name of its present key, and to every `web_push` registration
  when it has no such key. The registration it holds, and the timestamp kept
  with it, stay as they are.
- In the pairing request, which registers a device and not only a
  subscription, the same mistake is 400 `bad_request`. The slot stays open.
- **404 for this request means "subscribe again".** The web app asks for the
  key, subscribes with it and registers the new subscription. A
  subscription that exists for the old key has to be given up first
  (`unsubscribe`); to verify in each browser.
- A web app SHOULD ask for the key now and then, for example each time it is
  opened, and compare `key_id` with the one it registered: when it differs,
  the relay's pushes no longer arrive.

## `GET /v1/push/web-key`

Not signed: a web app may need the key before it is paired, and it is not a
secret. Returns the public key of the pair the relay signs its requests to
browsers' push services with (RFC 8292, "VAPID").

<!-- include: examples/phone/web-push-key.json -->
```json
{
  "key_id": "wpk_example",
  "public_key": "BEKtlx0DfRqyvt_OPxf5fbrRIF6nzHWgT_WC3cpWoL84H9ul5SQtUc52DyfAPhI3nYNy2cHJz5uqsdVYsRfHuQE"
}
```

| Field | Value |
|:--|:--|
| `key_id` | The relay's name for the key: an identifier ([00-conventions.md](00-conventions.md#identifiers)). A relay that changes its key gives the new one a new name, and never uses a name for two keys |
| `public_key` | A P-256 point in uncompressed form, 65 bytes of which the first is `0x04`, as base64url without padding (87 characters). It is what `pushManager.subscribe` takes as `applicationServerKey` |

A phone refuses an answer in which either value has another form. Whether the
65 bytes are a point on the curve is found by the browser.

A relay that sends no pushes to browsers answers 404 `not_found`. The web app
then works without push: it registers `service: none` and polls.

The answer is the same for everybody, so it can be cached for a short time.
A relay that changes its key keeps the old one out of this answer from then
on. It has one present key, not two: a subscription made with the old key is
answered as above. Reference type: `latch_proto::phone::WebPushKey`. Schema:
`schemas/web-push-key.json`.

## `GET /v1/devices/{device_id}/events?after={seq}`

Signed. Returns what the relay holds for the device: events, messages that
are not events, and the word that an event is over. All of them are in one
list, under one counter.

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
    },
    {
      "seq": 5,
      "type": "message",
      "message_id": "msg_00000000000000000000000021",
      "kind": "alert",
      "expires_at_unix_ms": 1800003631000,
      "ciphertext": "AgEAXl5eXl5eXl5eXl5eXl5eXgAAAAAAAAAAAAAAAjIyMjIyMjIyMjIyMjIyMjIAAAAAAAAAAu6nz7EQFtzPzG-gmmCFOw831y6SlRZcF1TbXCgRQ92wCJDKY-2p-5-cmu1b69kPZoLDfZuAUEbg20mGFsf413MnYDNO87VXoMKWdBt2YymTrsnavgzRLmLfHGH8L6lbi4tSs4DP6pUht6lnzMHu1GKnLzxyMi2IdU5VOR29MfpJyiyFIqvGwGwR6FARtn84agA7kxj0yexgta7LFkj_ZgT18rHOi8aCUrCIswV8cwZepAym_-7krkkqpXWNn8UJ87j3imMTXFrq9QHRiD3DFOHfX934SHkWGyGAJNnR-FLlrC-8gAinR5yhOfFhS0q8c7X0iz1ZUb16NuJdjnECn61c1eMe90bRfxJ6mvEg4h94ivzjac6GJDyed0Q1zFQ4aVvjzAs0-JegXh9Ry6EwQW3E57uua_JM0KXNCb04FuADQF9t__5vWsg5vyvJ4TRK0dtb17havu_0u7FAgNYjohWkR8zZAnd0dK2jjSAzjbUkOy-9F80kQQuV_4Ej9oM0ToPvgy9uz_e-zQf5nClgY9L_IpZgrZLTrF_Ky2blpijuYK43GhZdq9wRBqPD1MGiym_EzwoeBMQ9WBpF8HOleZiHyx2A20zAULaKx2zfciiVE7YjHCTHO5Nu6p8EA6tApSarsTzTHePyOuzEy-BMk-2W3f-mi1pOyk8ahW-SLFUyKAP_8uG1Azb85svwCHO6DQ"
    },
    {
      "seq": 7,
      "type": "resolved",
      "event_id": "evt_00000000000000000000000004",
      "kind": "background",
      "expires_at_unix_ms": 1800086431000,
      "ciphertext": "AgEAXl5eXl5eXl5eXl5eXl5eXgAAAAAAAAAAAAAAAzIyMjIyMjIyMjIyMjIyMjIAAAAAAAAAA3jRYcB_2dSLldF0kDGji7InbuNVXbQH7SeresPj9V8MIVdiFsDhovLFCLWRB_UqI7QCejqsNI2EwmMD2V_BJ_i0T3_hYYJITh3O4fnKZnD4QNjw5qaPPVR_Hn9UcNMvMjzFIWJ0m4fxOZPu7B9Tbf5j_v1UDlIFBtb_f_OkfAIpoNz-V7jJvmp3FAjbJe52AaUBMW4RWeXW2McSEcZIZNDolQrou95192woJYpeLKEFp1Hqa6UJqMpmnFWYZCIpg2mpBDWmUm3cQJh1T2P5d3liTCa_4SI24mWVv9XQBsS0z8m48KicEpssulbuQlLAY6hY1Sgl6_Ixlvy9RIXO1kEYUOYc5CNnNpvQ9VJeDO0E9vKX-_ApHy-L4V678e38jIOdJZbkhH2q1o3g1Q1043QQzKuPj9A6Mit5a1gOUa3qkex1GqBQOukcho8KI_fg6-8_fr8fQXkbkUibTOKds_WswK82GLWw7ugzXEHyL8aESnCIRJ9NBePPtrEXznUrXyHvkdcBJnThj3ahxDuIHp8GMlLNbQJz0PzQI8Fci5v2Kb3hbe3e8j2pSLdV2A3WOsvddqVnwmAxXyLlxF54ApmR6AzsK_FNniW39xb4bJOlgv1eurHiofxoP2VhMuTA79A737aMefRJQ2zoMSkcUyMfOc6NHMBZfv5WsZWLpbcSsuaO7anS-icRzsgqDjirug"
    }
  ],
  "more": true,
  "paired": true,
  "live_activity": {
    "state": "AQAAAANmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmbdy_OAJtledZ_4U6toHjsEZFS3_8jjEJeQT6XMGooQ1RxInFjqY6OEUhXPeYHFhsPNtpP1P3lV_g5YgtzWmvAwiGXK9M8EOfLfJgWSQQDoP-kxQmgwLhFn8eMyK8dPscu2tVwg6gCqrpiCl6A626QnxJUSsA4lbbs2uyeMLth4lVmDQrCNjPVfSym5gdqHojMoeDniCKlUt22TejU-Emhr3Lu4OZ680L3gARtOZUspRfDb20cUYVrOKh1YVGvKjQoq8V78QyJ7H1fj00mUnlwD6ilox91g_I20qHlxUsQsH0X9fG0bM8-x5uGrrfKhbwxKWi4zMQ9eXV_Y31D95GF6CFAxxLjHxF2CDm2uqlKe5Vy4VKbbdT0cXUh29sGc3gnzikOGKQZreW0eP9fOquSWHE6hR3Rrd104ORCoCNdDPdJhNUYQb2tUi7nuwkGqlRHa92gV34oDIqixN5OdIoxAA6nc85eEXAuT7b6ieKM7nngbGiKmVpwi87rvIU91j6LztkUe2sP9qL6OhAFgdLbz0xCXOAa-YA6vtELpj9U2sb_KsfjSdGZYP14WcRSPKq-NcZSqzDq23OmO3TjkUA7B3GWjSj0MakT-zRKNJ3reaUiSHw7t4loJkQX3bhTSynYTrvjxIzWeLeiuV0Kov61ATF3rncMRcVjwssocqNkorrJiflTILJ3f1-hnh_k18pn5cTinRmoxO9nZiZrkGhJhteeb9SwXCm4NuollXPqBVYpv3tiRXoxPwW0cIXd6XW-jSVM8ZftExb8Xz-RNJKc0YropY8IIcXlgQeT_cr8H1LE-zAaAFQjpG7PMCBdq3YWyUyIQoqfYAI9TUs4nVMxLUHIZYsyHllyyn-Tq_IhtJV7mvFEimKJoaVqKIQ35AmZzOyepQbKmrQtLAb0U3qC2roD7J6axCQFiqwDpuguasygpHwbPiTOq9fx1tPSj78GrUtzewKC9V_aEJi5l-gP8--26ykvxrTZWoIjR15PJk-v03ROK0GYmO_GiiBI00Rth_e4VGnz21fl1Mx5CjgrlTYbEtT1PeoSg90y3DW5XtLpEgRrtdixEQaRBxOktvSJDG8OPGlTEKJnBE8oKRMKUxjzmqmuM1Hrn6fHYFfAx3Ne7_7wz8NmeApnKYdTUYEo76wnvizeuE026K04V4J5w_swUm0IMb0COq5-5UAzqLawoq_90prSM0MUENgwPyPvCI35LZXEkzclhaeCr221PUywXrU8ol5VqBktmyPM6SVlZAJcDOixGDVD6g86m9rriDqSVkxtzsCiBndlpknSQhjLk1uLvwPemIodpF-at4Q-dOb66BL2v-3ZKkR4zoAwupeIb3j-2cQYHp2HCgNIEKzctHdVPuzE1gHTJ6NiTSalQzDNTk0DxjlJqyDfYy6HWFNbN_m8DvGHz6MtmkSnzr4pIRAnUJFFsHlCW4WultUWz5gGtJe1eMd8GGwkKvVpowMr9mK18XJZ1ddzS620fYpY2-N7eh6HqUpfcL347A-agr5UkWjbSOqNyTs_WgHAe7kwXBh8A2pcCtaMQ91IZ"
  }
}
```

| Field | Value |
|:--|:--|
| `events` | One page of entries for the device with a `seq` above `after`, each as below, in rising order of `seq` |
| `more` | `true` when the relay holds entries for the device beyond the last one in this answer. Left out otherwise |
| `paired` | `false` until the workstation accepts the pairing; `true` afterwards |
| `pairing_reveal` | Absent, or the value the workstation sent in `pair.reveal` for this device's pairing ([02-relay.md](02-relay.md#pairreveal-workstation-to-relay)): 32 bytes, base64url. Present in every answer, whatever `after` is, from the moment the relay has it and at least until the pairing is accepted or rejected. Not authenticated by the relay: the phone checks it against the commitment in its pairing link and stops the pairing if it does not match ([01-pairing.md](01-pairing.md#the-order-of-the-messages)). A phone that is already paired ignores it |
| `session_broken` | Absent, or the newest "session broken" notice the workstation sent for this device ([below](#session-broken-notices)). The relay repeats it in every answer, whatever `after` is |
| `live_activity` | Absent, or how the agents of this workstation are, for [the card](#the-card): the newest sealed state in its full form, and whether the workstation is away. In every answer, whatever `after` is, for a device that wants the card and for which the relay holds a state. It is no entry: it has no `seq` |

Each entry of `events`:

| Field | Value |
|:--|:--|
| `seq` | The relay's delivery counter for this device. It starts at 1, and entries of every type take their number from it. **It is not the envelope's sequence number**: the relay counts deliveries; the envelope counts messages in a session |
| `type` | What the entry is. Left out for an event. `message` or `resolved`, below |
| `event_id` | The event's identifier, as the relay knows it. Left out for a `message` |
| `message_id` | For a `message` only: the workstation's identifier for it. The workstation uses each one once, also over its devices |
| `kind` | `alert` or `background`: how the relay announced the entry. `background` for an entry that caused no alert |
| `expires_at_unix_ms` | When the relay drops the entry |
| `ciphertext` | The envelope, base64url. Left out for a `resolved` entry when the workstation gave no result |

| `type` | The entry is | The relay keeps it |
|:--|:--|:--|
| left out | An event, from `event.send` | Until the event expires or is over. A phone that asks again with a lower `after` gets it again |
| `message` | An envelope that is not an event, from `message.send`: the result of a decision whose event goes on waiting, the result of a stop | Until a request with an `after` at or above its `seq`, or until its time is over |
| `resolved` | The event `event_id` is over: it was decided, ran out or was taken back. The phone clears it. With `ciphertext`, the envelope holds the result for this device ([04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision)) | Until a request with an `after` at or above its `seq`, or for 24 hours |

`type` is an open enumeration. A phone skips an entry of a type it does not
know and counts its `seq` as read.

**`after` is the highest `seq` the phone has handled**: read, opened and
saved. A phone that has handled nothing asks with `after=0`. Entries
that are not events are gone once the phone has asked past them, so a phone
MUST save what an entry changed, and the session state that opening its
envelope moved, before it sends an `after` that covers it.

A relay MUST return the entries in rising order of `seq`. The answer is one
page: when more is waiting than it holds, it holds the entries with the
**lowest** numbers, whatever their type, and `more` is `true`. An answer with
`more` MUST NOT leave out an entry that comes before one it returns, so the
highest `seq` of an answer is always safe to use as the next `after`. How
many entries a page holds is the relay's choice; with entries waiting it
holds at least one. The reference relay puts up to 50 in it. After an answer
with `more` the phone handles the entries and asks again, with the highest
`seq` it was given, until an answer comes without it. An answer with `more`
and no entry is a fault of the relay: the phone stops, and asks again later.

There is no list of resolved events besides these entries. An event that
simply expired, and for which the workstation sent no `event.resolved`,
disappears without an entry: the phone has its `expires_at_unix_ms`.

**Only this answer moves `after`.** Whatever brought a phone an event before
(a push, or [`GET /v1/events/{event_id}`](#get-v1eventsevent_id)), the phone
asks with the highest `seq` of the entries it has handled *from this list*,
and with nothing else. Pushes arrive out of order, and some never arrive: a
phone that took the number from a push would never be given what came before
it. The price is that the list returns an event the phone has opened already.
Its envelope then fails with `replay`
([03-envelope.md](03-envelope.md#sequence-numbers-late-messages-and-limits)),
which the phone takes as "I have this one": it moves `after` past the entry
and shows nothing. A failure of another kind is handled as always.

This request is also how a phone without push learns that pairing was
accepted: `paired` turns `true`, and the workstation's first envelope holds a
`paired` message.

While a pairing waits for the user, the answer looks like this:

<!-- include: examples/phone/device-events-response-pairing.json -->
```json
{
  "events": [],
  "paired": false,
  "pairing_reveal": "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws"
}
```

No push is sent for `pairing_reveal`. A phone in the middle of pairing asks
every few hundred milliseconds; the value is normally there within a second
of the pairing request.

### When a phone asks after an answer or a stop

The user has just answered an event or stopped an agent, and waits for what
became of it. No push may come for that: a relay sends none for most messages
([02-relay.md](02-relay.md#messagesend-workstation-to-relay)), and
[a `clear` may never arrive](#a-clear-may-never-arrive). So the phone asks for
the list by itself, from the moment the relay has taken the answer or the
stop:

| While the app is in front | Wait before asking |
|:--|:--|
| The first six times | 250 milliseconds, then 0.5, 1, 2, 4 and 8 seconds |
| After that | 15 seconds each time, until two minutes after the relay took it |

- Each wait begins when the answer to the last request is there.
- The phone stops as soon as it has the result of everything it sent. A new
  answer or a new stop starts the table from the beginning.
- After the two minutes, and while the app is not in front, it asks no more by
  itself. It asks once when the app comes to the front again, and when a push
  arrives. Until then it shows the answer as sent. The second result of a stop
  that is `kept` can come an hour later, and is found in this way.
- A relay may answer `rate_limited`. The phone then waits as it does before it
  sends a refused message again
  ([03-envelope.md](03-envelope.md#when-the-relay-refuses)).
- When the time of the event or the command is over, the rule for silence
  holds ([04-decisions.md](04-decisions.md#when-no-result-comes)).

## `GET /v1/events/{event_id}`

Signed. Returns one event the relay holds for the device that signed the
request. It is for a push that came without its envelope: an app's
notification extension or a service worker has little time, and fetches the
one event it needs and not the whole list.

<!-- include: examples/phone/queued-event.json -->
```json
{
  "seq": 4,
  "event_id": "evt_00000000000000000000000004",
  "kind": "alert",
  "expires_at_unix_ms": 1800001800000,
  "ciphertext": "AgEAUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAXBxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh81bfz_VsOHpoAox2J1kqaKlqEm4Q98qDfkJAfHubXXJgU58hFvdsp87_IRloneIgUUVAZ-WuWJGDsCqpUziBvdnKhEJcSNW2LdyrntPtz24JCo-R9ntEwJnzKj9ELJN4mK7qdOkbGJQupGXbjSs0RfFDzMDsSeNmKkZQjsc-dnYSDi88CpM7LuRX_5fNLWUHFud8R9SC9ILscg32Rkk-0xixyeFspEDxwt3Xw3QUm1Kcqq8nCQG30CvMc-BZ4ZN4AU9fNgS8keaPSRr2abOlExyeFMDBsfQLAtpzyZr63zf-0kWgNQ0x6rGE2h3BB5rG68MjgGV1EGlZKHLK2KhMqvoIaZAPC8gOJ5OUGb_c3nQdrtJJPlkOSBe_vZUzqU5JeQ-SGIgKoDqi2UymzgePmwbrriGhY1-8Q3yLA9WxyMJMMP3kNgkFEnDpZdUfKwV229d6EUZO-WYUyITTpXXHEZ9O11JAXvnDzYf5NrFkRJpr7Gy2m4unJ50v2SmT8dKsFLnQ8oU_AKxFCkB2_ypjBVqnV4Wq6-n3Eq__aiAoe-hKZTSc0oGCQbhYEex6bCWO8nyhWXn0xZXD0YO1yiEAOI02YHuJuiJd4tovvALRSKVQ0eSxnNjYGkoQLsa0SCvk7ukcyHKNQyd6GhLAm3zS9W0PakIJszHgeRgg9f5SB2b4hdmb3MLti1NPxaN8zWFy7afX2NTOyoWw4incWnEP_0U8J8GqgItZpXJ_ZwDNbMj8tqI79PF9Td9QVCei4FujFm_IDCJI0QRcfYmbNmm9Qosg0fJqFag791p0C4hA67f7oycU2UPDG_QjGYlRwcARAlrWur6eZqiBlvHRPrdn9oZsrkYWOAytbnmm9WdyUmNvxPVf6lu84dR94zUSub2d0Q0Tpv6LTS4yAG9myLRIeaolNtXr4dP8MZ5NnyQpZlocG71mFGL-bGK73BzwNFSJUNb4BerKoyMj-LiChczExs6z1OBkWcfZ-oryHI83C2wJem7cTWrqDGJhQkJK1oscQvaQM8ETFsLsQrYkcg9dnp-AliRD_CsRwswi2Tn8bYM9WoIje03l59bLN5cAL7Q24T-LL5sj3gXQGTElmun6XBRlSNq6wrZLNl-odU3uN35eHaemkJd_B3tyrtN6_uSXz1b7k6SFrHnyQmzTRJfztO-P35JevCqBPE8uVYVY6BBAeM3ZGGLAoit-tDGzaii1tA2Gv_SzaCIFUY6joYBSv6ZD0wVyMzwDdMDKGMPHuw36LHm6Kecsj0Wn1nBT3uW_G83D6NG55zXcnmfS87owPJENcTT97nuc2Hd7ck4oRZfKjpNigl7_wyEOypa8Fsl_BAyNxp3rDDk_jlpIzkGEo3YtxmYSZCid_jpZDDjJH94w91PtlpdwDdtZ_DQxr5bKqX-zNpLotdQr65GfORhk8U8jSLKfzbtw1GSHht0tOmn6aeKJGBe_lbbMLyJTf5JmYAesy8Eemi7TOBnOcHhutIJeshA7ZYtTRW0Nv6lAMX-kwnTMP93p_CQoPcz_H9Gsl211Z9xfGjtbjmX3tb2BT7keWqic1g5R_u9OdzwiESo0lQA8WPVFAoggam7keIiAef2OYZ8K_c_OVjl9WsPyP_-SkTlGhuQ12BsPdiNp1woJa-jLrwqTJacobHLwu-dduNDccENPW76UMD8HWkSd4BaVaVb9sh3YQZhhdZ9UPTlmGa8twWWNiFKGArZ5FhDUybbxA2Ws004V_9eg4T1ypzZkksSADfTyFYStZo798K5c1QH4-RPx7LqBy2TuGCZ8Cy-L3nbOooRR5I4PXp3td7XPnsi_7Plh9jV9Ud5esY3J1oqxsGVPXll4DBhlEzZ31uHzAVSTmcFTaArNRVd3gGR5if2Nxi_2VCDLmER7ym6l_JP0gNTX8nUrrQsMZBehGc8Oc4zB68Ia78JlzR9Qi2X_yaxGiBR0ystVt7HjYE30_CkFLmXpDlBhivOA-kkgQlp92gT4ZJ1vRDBaiBj-C0pKhJC5aw52plo-fJmVZVZI6J2IBquW0_O_kG-dWn1L2YEi-XRUD63hkyj6hkEM7U"
}
```

The body is one entry of `events`, as in
[the answer above](#get-v1devicesdevice_ideventsafterseq), with the same
values. The path does not name the device; `Latch-Device` does.

| Case | Answer |
|:--|:--|
| The request does not verify | 401 `unauthorized` |
| `event_id` is not an identifier | 400 `bad_request` |
| The relay holds the event for this device | 200, the entry |
| Anything else: no such event, an event of another device, one that was resolved, one that has expired | 404 `not_found`, the same answer for all |

The request changes nothing. The event stays in the list, another request
gets the same answer, and `after` does not move. After a 404 there is nothing
to show: the phone removes a notification it may have put up for the event.

This request is for events only. A push about a message (`m`,
[below](#the-body)) that came without its envelope is a reason to ask for the
list.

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

Answers: 204 when the relay took the decision. The relay has stored it by
then, and delivers it to the workstation until the workstation acknowledges
it, the event ends or the device is revoked
([02-relay.md](02-relay.md#decision-relay-to-workstation)); it makes no
difference whether the workstation was connected. 204 does **not** mean the
workstation accepted the decision: the phone learns that from the
workstation ([04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision)).
An event that is unknown, resolved, expired, or was not delivered to the
signing device is 404 `not_found`, the same answer in each case. 429
`rate_limited` means that the relay does not take the decision now, and that
the phone sends the same envelope again later
([03-envelope.md](03-envelope.md#when-the-relay-refuses)).

The relay holds up to five different decisions of one device for one event
that the workstation has not acknowledged:

- The same envelope again, byte for byte, is answered 204 and changes
  nothing. This is what a phone sends when it saw no answer. A relay MUST
  answer so also when the workstation has acknowledged the decision or the
  event is over, until ten minutes after the event's expiry at least: "not
  found" would tell the phone that the relay did not take a decision which it
  did. A hash of the envelope is enough to know it by; the reference relay
  keeps one for 24 hours, and for longer when the event's expiry is further
  off. A relay MAY limit how many it remembers, for each device and never
  for all together: otherwise one phone could make it forget what it took
  from another. The reference relay remembers 8192 of a device.
- A different envelope for the same event is another decision. A phone sends
  one when the user answers again: after the first answer was refused, or
  because the workstation has not been heard from. The workstation looks at
  them in the order they came, and the first that passes every check decides.
- The sixth is answered 429 `rate_limited`. A workstation that is connected
  acknowledges within moments, so a phone meets this only while the
  workstation is away.

The phone has already sealed the envelope when it learns that the request
failed. A phone that gets no answer MUST send the same envelope again, not
seal a new one: if both copies reach the workstation, the second is refused
as a replay, which is harmless. What to do after each kind of refusal is in
[03-envelope.md](03-envelope.md#when-the-relay-refuses). There is one
exception, and it matters more than the rule:

**When the user stops an agent, the phone sends no older decision of that
session again. When the user answers an event again, the phone sends no older
decision of that event again.** In the write that stores the stop or the newer
answer, it drops every older one that it keeps, sealed or not. The numbers of
the sealed ones stay used, and the phone goes on waiting for their results,
because any of them may have arrived.

([Why](04-decisions.md#when-the-user-takes-an-answer-back).) A decision that is
put off MUST NOT hold up a stop. A phone commits each envelope as it seals it,
so that the next one can be sealed and sent at once
([03-envelope.md](03-envelope.md#when-to-commit), step 6).

## `POST /v1/devices/{device_id}/messages`

Signed. Sends one envelope to the workstation that answers no event. Today
that is a command: `STOP`
([04-decisions.md](04-decisions.md#stopping-an-agent-at-any-time)).

<!-- include: examples/phone/message-request.json -->
```json
{
  "message_id": "msg_00000000000000000000000023",
  "expires_at_unix_ms": 1800000631000,
  "ciphertext": "AgEBUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAbCxsrO0tba3uLm6u7y9vr_AwcLDxMXGx33KyGWGF2-bwI_Lp5EC9dOid3ns2KQkkMKlYpa4z61EgD5Vl_lZKAnHyf-Oy3rKBFxEZbB4iRdFmdmfgZKJg4KSvkZ_SZ8SUSKn7NuUPeDajaV8-dYn8SsTBJDseswKrJEru7BOdRUsx7xahJPGBKBuQZPfoY0aOEOpwrrjyd3KvuIfQWA1_XDj5aYWsRXsg7m1NuY9AmKbOyKxPbYyDwjCTdzsDcj77fBfnPtaR2gbrJsKy7o4TM0G4MxqUhNrQxQdCwWX-w6SjMfnK0FO7ECo75DWAXrORHvMxr1mKpJ4eriK9m3Re9I7tAXDXb3gkZyH60dhG6BYRTrwatEvA8zfQoLJw8S9DRON_fjfyVbXcwzPEZq_QSL-k46ptNRg4fojblp7JaSyBxGk9hkm2DdE1zhuvMbjDWNovEOLNlq0stGMWkNWvWCUpgbA77wrYk-22_v3GmFS8qxg_p7p6g--FgSxqaod5uLh8li2SZSwoy24a3RvLVv_tovgr92HGkHrUxp3AkhzaVFWVoZ2YxDP_9YZxZkTJqG2wvUd7tQ94kI4fEffk7FCW98MbrjLbUnuhZWe__Ek5f2H6GwwdpBaaSSPOjBrrlMCXHF4BWiipBqYMhLEAR2DA6um2sdEVweVZzJ5a4y_KkNWMPnXY2po1fCV7keb2AxPCA298YdHd62hzYsiqnacXssPDwXVBeyzDJslbJ4cGYt0sVjPaHPRhk3hbWFeNKDmt3MyVVV5oP_S-yVu6wlI8rre-YvtA-lg6P5aE_0RdaitNhX-fNPQZNmjIHo-8ke-IT2h8a8B0cvqzfAzUjzY4mt--0YA6paUJAtj50ro3p5D7h4HP9r-XfPNEDsjQGYw8d0gElQ6mVoQqt57f_fQ0h8fnLC2TZLRT22Cq0gAcRmgjPmIlyGYn0FNBc7V0Jbf94BvIZpszKt1BhJqXOxDNk4h2K4VMC_lA8RJLXZYD0vMkqVvtt_9RBMloIbHHq6-tUuo8OCXBTI2N0lyqknBpHc4dKZqft5a0Ci2zJSwRJ0W3ewAqVSFtO0CSqM7YfHhWbpTKusIaY4YjNnO9NCnqIetriEGHPfxpLKVUmft6IilcgbtScrsA2kepSqPN53fArORf2iID6-qJJfkDOOuqwov9K-gqdnyqO31nJ9sK8Zo7bk5Fo-1_QRS6UgNwUPXT10ik4NGFG6cs-AHmvOnuikzWMzG-6pneHdmMjOdB6ESTfZgt003fPs0-5bB_MhT0LSfvv4QrZGg9V-kFDkRB1FzvhlhVTiREkC3TLZMbcYwpRiRAv6w9Bga1-w5cw32lCI5Mzn5eDV2vS6bmU-TW9zQBUCrLD_CLRfcWitCijdBk_E6ufnDSJ87rBI7XDbhv7SGD6mJ"
}
```

| Field | Value |
|:--|:--|
| `message_id` | Chosen by the phone, new for every message ([00-conventions.md](00-conventions.md#identifiers)). A relay knows a message of a phone by its device and this identifier |
| `expires_at_unix_ms` | When the relay drops the message: for a command, the command's own `expires_at_unix_ms`. At most 24 hours ahead of the relay's clock |
| `ciphertext` | An envelope whose plaintext is a `PhoneMessage`, base64url |

The two fields in clear are there for the relay, which cannot open the
envelope: it has to know a request it has seen, and when to stop.

**204 means that the relay has stored the message, not that the workstation
has it, and not that anything was stopped.** The relay passes the message on
in a `message` frame, now or when the workstation next logs in, and again
until the workstation acknowledges it
([02-relay.md](02-relay.md#message-relay-to-workstation)). What became of it
comes from the workstation as a `command_result`. A phone that has none when
the command's time is over, with five minutes added for the clocks, says that
it is not known whether the agent was stopped
([04-decisions.md](04-decisions.md#when-no-result-comes)).

- **The same request again**, with the same `message_id`, time and envelope,
  is answered 204 and stored once, also when the workstation has acknowledged
  the message meanwhile, or its time is over since it was taken. A relay
  remembers the message until ten minutes after its time at least; the
  reference relay for 24 hours. A phone that gets no answer MUST send the same
  request again, and not seal a new envelope.
- The same `message_id` with another envelope or another time is 400
  `bad_request`.
- A time that is over is 410 `expired`; one more than 24 hours ahead is 400
  `bad_request`.
- A device whose pairing was not accepted yet is 404 `not_found`.
- More than ten messages of the device that the workstation has not
  acknowledged, or more in a day than the relay takes
  ([02-relay.md](02-relay.md#messages-in-a-day)), is 429 `rate_limited`.
- A relay that does not know this request answers 404. The error body may not
  be one this document defines.

**The request counts against no push quota**, and a relay MUST NOT refuse it
because the quota is used up. It causes no push.

What a phone does with its session after each kind of refusal is as for a
decision ([03-envelope.md](03-envelope.md#when-to-commit)).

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
| `decision_result` | `event_id`, `outcome`, `event_over`, optional `reason`, `decided_by` and `about` | What became of a decision of this device, or how an event ended ([04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision)) |
| `command_result` | `command_id`, `outcome`, optional `reason` and `until_unix_ms` | What became of a stop this device sent ([04-decisions.md](04-decisions.md#what-the-phone-is-told-about-its-stop)) |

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

How each type travels:

| Message | From the workstation | In the events answer |
|:--|:--|:--|
| `paired`, `event` | `event.send` | an event |
| `decision_result` with `event_over` true, for every device of the event | `event.resolved`, in `deliveries` | an entry of type `resolved` |
| `decision_result` for the one device whose decision was refused or came too late | `message.send` | an entry of type `message` |
| `command_result` | `message.send` | an entry of type `message` |

A phone does not depend on this table. It opens every envelope it is given
and goes by the message inside. A workstation connected to a relay that does
not take `message.send` sends a refusal as an event of kind `background`
under an identifier that names no event the phone can answer
([02-relay.md](02-relay.md#features-of-a-relay)).

The entry of type `resolved` is the one way to learn that an event is over.
The entry itself is the relay's word; the result inside it is the
workstation's, and signed.

How the workstation delivers the `paired` message, which has no event
identifier of its own, is not fixed by the code
([open-items.md](open-items.md#n-9-delivery-of-the-paired-message)).

### From phone to workstation: `PhoneMessage`

| `type` | Fields | Meaning |
|:--|:--|:--|
| `decision` | `decision` | A signed decision ([04-decisions.md](04-decisions.md)). Sent with `POST /v1/events/{event_id}/decision` |
| `command` | `command` | A signed command ([04-decisions.md](04-decisions.md#stopping-an-agent-at-any-time)). Sent with `POST /v1/devices/{device_id}/messages` |

A decision that arrives in a `message` frame, or a command in a `decision`
frame, is not carried out and not answered: the workstation acknowledges it
and notes it in its log.

The message types are an open enumeration here too: a workstation ignores a
message whose `type` it does not know and notes the type in its log; the
session has advanced. The **decision kind** inside a `decision` is closed: a
`decision` message whose kind the workstation does not know is refused as a
whole and never applied ([04-decisions.md](04-decisions.md#decision-kinds)).
So is a `command` of a kind the workstation does not know.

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

<!-- include: examples/phone/phone-message-command.json -->
```json
{
  "type": "command",
  "command": {
    "command_id": "cmd_00000000000000000000000022",
    "workstation_id": "wks_00000000000000000000000001",
    "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
    "command": "STOP",
    "harness": "example-harness",
    "session_id": "ses_example",
    "issued_at_unix_ms": 1800000031000,
    "expires_at_unix_ms": 1800000631000,
    "nonce": "DAwMDAwMDAwMDAwMDAwMDA",
    "user_presence": "device_unlocked",
    "signature": {
      "alg": "ES256",
      "sig": "MEUCIQDWxo5QkPKAgz29q7mpD5zPpLgSOfyQ6jSXQFulRBfKUAIgRvkG_rfZ5zOenTGYuRDu-CiHkuQtfg5ie3XoXppkWlY"
    }
  }
}
```

## Push payloads

For each delivery the relay sends one push, through the service the device
registered with. A relay MAY send the same push again when it does not know
whether the service took it (no answer, or a failure on the service's side),
a few times, with growing pauses, and with the same collapse identifier or
`Topic`, so that a repeat replaces the push before it. It MUST NOT send it
again once the service took it or refused it for good, after the time in `x`,
or when the event is over or answered by that device. A phone may therefore
get one push twice, and that harms nothing.

This section defines what the push carries, where it sits in the message of
each service, what the relay sets next to it, and which envelopes fit in it.

**A push carries ciphertext, not content.** It holds the envelope and enough
cleartext routing data for the app to find the session. The visible title and
text of an alert MUST be generic until the app has decrypted the envelope on
the device. The relay has nothing else to put there.

Reference code: `latch_proto::push`. Schema: `schemas/push-body.json`.
Vectors: `vectors/push-body.json`. The reference relay sends no pushes; it
writes to its log what it would send.

**To verify, for this whole section:** no push was sent from this repository.
What Apple's, Google's and the browsers' services accept, how they count, and
what they do with a message are assumptions, taken from their public
documentation as the design understands it. Only the numbers that name an RFC
were taken from its text.

### The body

One JSON object. Every member is a string, because a data message of Firebase
holds strings only:

<!-- include: examples/phone/push-body.json -->
```json
{
  "v": "1",
  "k": "alert",
  "e": "evt_00000000000000000000000004",
  "d": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "s": "4",
  "x": "1800001800000",
  "c": "AgEAUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAXBxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh81bfz_VsOHpoAox2J1kqaKlqEm4Q98qDfkJAfHubXXJgU58hFvdsp87_IRloneIgUUVAZ-WuWJGDsCqpUziBvdnKhEJcSNW2LdyrntPtz24JCo-R9ntEwJnzKj9ELJN4mK7qdOkbGJQupGXbjSs0RfFDzMDsSeNmKkZQjsc-dnYSDi88CpM7LuRX_5fNLWUHFud8R9SC9ILscg32Rkk-0xixyeFspEDxwt3Xw3QUm1Kcqq8nCQG30CvMc-BZ4ZN4AU9fNgS8keaPSRr2abOlExyeFMDBsfQLAtpzyZr63zf-0kWgNQ0x6rGE2h3BB5rG68MjgGV1EGlZKHLK2KhMqvoIaZAPC8gOJ5OUGb_c3nQdrtJJPlkOSBe_vZUzqU5JeQ-SGIgKoDqi2UymzgePmwbrriGhY1-8Q3yLA9WxyMJMMP3kNgkFEnDpZdUfKwV229d6EUZO-WYUyITTpXXHEZ9O11JAXvnDzYf5NrFkRJpr7Gy2m4unJ50v2SmT8dKsFLnQ8oU_AKxFCkB2_ypjBVqnV4Wq6-n3Eq__aiAoe-hKZTSc0oGCQbhYEex6bCWO8nyhWXn0xZXD0YO1yiEAOI02YHuJuiJd4tovvALRSKVQ0eSxnNjYGkoQLsa0SCvk7ukcyHKNQyd6GhLAm3zS9W0PakIJszHgeRgg9f5SB2b4hdmb3MLti1NPxaN8zWFy7afX2NTOyoWw4incWnEP_0U8J8GqgItZpXJ_ZwDNbMj8tqI79PF9Td9QVCei4FujFm_IDCJI0QRcfYmbNmm9Qosg0fJqFag791p0C4hA67f7oycU2UPDG_QjGYlRwcARAlrWur6eZqiBlvHRPrdn9oZsrkYWOAytbnmm9WdyUmNvxPVf6lu84dR94zUSub2d0Q0Tpv6LTS4yAG9myLRIeaolNtXr4dP8MZ5NnyQpZlocG71mFGL-bGK73BzwNFSJUNb4BerKoyMj-LiChczExs6z1OBkWcfZ-oryHI83C2wJem7cTWrqDGJhQkJK1oscQvaQM8ETFsLsQrYkcg9dnp-AliRD_CsRwswi2Tn8bYM9WoIje03l59bLN5cAL7Q24T-LL5sj3gXQGTElmun6XBRlSNq6wrZLNl-odU3uN35eHaemkJd_B3tyrtN6_uSXz1b7k6SFrHnyQmzTRJfztO-P35JevCqBPE8uVYVY6BBAeM3ZGGLAoit-tDGzaii1tA2Gv_SzaCIFUY6joYBSv6ZD0wVyMzwDdMDKGMPHuw36LHm6Kecsj0Wn1nBT3uW_G83D6NG55zXcnmfS87owPJENcTT97nuc2Hd7ck4oRZfKjpNigl7_wyEOypa8Fsl_BAyNxp3rDDk_jlpIzkGEo3YtxmYSZCid_jpZDDjJH94w91PtlpdwDdtZ_DQxr5bKqX-zNpLotdQr65GfORhk8U8jSLKfzbtw1GSHht0tOmn6aeKJGBe_lbbMLyJTf5JmYAesy8Eemi7TOBnOcHhutIJeshA7ZYtTRW0Nv6lAMX-kwnTMP93p_CQoPcz_H9Gsl211Z9xfGjtbjmX3tb2BT7keWqic1g5R_u9OdzwiESo0lQA8WPVFAoggam7keIiAef2OYZ8K_c_OVjl9WsPyP_-SkTlGhuQ12BsPdiNp1woJa-jLrwqTJacobHLwu-dduNDccENPW76UMD8HWkSd4BaVaVb9sh3YQZhhdZ9UPTlmGa8twWWNiFKGArZ5FhDUybbxA2Ws004V_9eg4T1ypzZkksSADfTyFYStZo798K5c1QH4-RPx7LqBy2TuGCZ8Cy-L3nbOooRR5I4PXp3td7XPnsi_7Plh9jV9Ud5esY3J1oqxsGVPXll4DBhlEzZ31uHzAVSTmcFTaArNRVd3gGR5if2Nxi_2VCDLmER7ym6l_JP0gNTX8nUrrQsMZBehGc8Oc4zB68Ia78JlzR9Qi2X_yaxGiBR0ystVt7HjYE30_CkFLmXpDlBhivOA-kkgQlp92gT4ZJ1vRDBaiBj-C0pKhJC5aw52plo-fJmVZVZI6J2IBquW0_O_kG-dWn1L2YEi-XRUD63hkyj6hkEM7U"
}
```

| Member | Required | Value |
|:--|:--|:--|
| `v` | yes | The version of this layout: `1` |
| `k` | yes | What the push is for: `alert`, `background` or `clear`, below. 1 to 16 bytes |
| `e` | one of the two | The identifier of the event the push is about |
| `m` | one of the two | The identifier of the message the push is about, when it is not about an event |
| `d` | yes | The device identifier the push is for. A phone has one for each pairing, so it names the session |
| `s` | yes | The relay's delivery counter, the `seq` of the same delivery in the [events answer](#get-v1devicesdevice_ideventsafterseq), as plain decimal digits |
| `x` | yes | When the delivery expires, Unix time in milliseconds, as plain decimal digits |
| `c` | no | The envelope, base64url without padding |

Exactly one of `e` and `m` is there. The numbers have the one form of the
[`Latch-Timestamp`](#request-signing) text. A member this version does not
define is ignored.

| `k` | Meaning | What the user sees |
|:--|:--|:--|
| `alert` | A new event, or a message meant for the user's eyes | A notification |
| `background` | Something for the app | Nothing |
| `clear` | The event `e` is over. An envelope, if there is one, says how it ended. [It may never arrive](#a-clear-may-never-arrive) | The event's notification goes away |

| What the workstation sent | The push to each of its devices |
|:--|:--|
| `event.send` of kind `alert` or `background` | The same kind, with `e` and the envelope |
| `event.resolved` | `clear`, with `e`, and the result for this device as the envelope when `deliveries` has one |
| `message.send` with `alert: true` | `alert`, with `m` and the envelope |
| `message.send` without it | None |

`k` is open: a phone reads a kind it does not know, handles the push like
`background`, and shows nothing on the strength of the push alone.

`c` is there when the envelope is at most **2631 bytes**
(`PUSH_ENVELOPE_MAX_BYTES`, [Size](#size)) and left out otherwise. A relay
MUST NOT shorten, split or change an envelope to make it fit.

A push that takes an event away, with the result for this device:

<!-- include: examples/phone/push-body-clear.json -->
```json
{
  "v": "1",
  "k": "clear",
  "e": "evt_00000000000000000000000004",
  "d": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "s": "7",
  "x": "1800086431000",
  "c": "AgEAXl5eXl5eXl5eXl5eXl5eXgAAAAAAAAAAAAAAAzIyMjIyMjIyMjIyMjIyMjIAAAAAAAAAA3jRYcB_2dSLldF0kDGji7InbuNVXbQH7SeresPj9V8MIVdiFsDhovLFCLWRB_UqI7QCejqsNI2EwmMD2V_BJ_i0T3_hYYJITh3O4fnKZnD4QNjw5qaPPVR_Hn9UcNMvMjzFIWJ0m4fxOZPu7B9Tbf5j_v1UDlIFBtb_f_OkfAIpoNz-V7jJvmp3FAjbJe52AaUBMW4RWeXW2McSEcZIZNDolQrou95192woJYpeLKEFp1Hqa6UJqMpmnFWYZCIpg2mpBDWmUm3cQJh1T2P5d3liTCa_4SI24mWVv9XQBsS0z8m48KicEpssulbuQlLAY6hY1Sgl6_Ixlvy9RIXO1kEYUOYc5CNnNpvQ9VJeDO0E9vKX-_ApHy-L4V678e38jIOdJZbkhH2q1o3g1Q1043QQzKuPj9A6Mit5a1gOUa3qkex1GqBQOukcho8KI_fg6-8_fr8fQXkbkUibTOKds_WswK82GLWw7ugzXEHyL8aESnCIRJ9NBePPtrEXznUrXyHvkdcBJnThj3ahxDuIHp8GMlLNbQJz0PzQI8Fci5v2Kb3hbe3e8j2pSLdV2A3WOsvddqVnwmAxXyLlxF54ApmR6AzsK_FNniW39xb4bJOlgv1eurHiofxoP2VhMuTA79A737aMefRJQ2zoMSkcUyMfOc6NHMBZfv5WsZWLpbcSsuaO7anS-icRzsgqDjirug"
}
```

And one about a message, the refusal of a decision whose event still waits:

<!-- include: examples/phone/push-body-message.json -->
```json
{
  "v": "1",
  "k": "alert",
  "m": "msg_00000000000000000000000021",
  "d": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "s": "5",
  "x": "1800003631000",
  "c": "AgEAXl5eXl5eXl5eXl5eXl5eXgAAAAAAAAAAAAAAAjIyMjIyMjIyMjIyMjIyMjIAAAAAAAAAAu6nz7EQFtzPzG-gmmCFOw831y6SlRZcF1TbXCgRQ92wCJDKY-2p-5-cmu1b69kPZoLDfZuAUEbg20mGFsf413MnYDNO87VXoMKWdBt2YymTrsnavgzRLmLfHGH8L6lbi4tSs4DP6pUht6lnzMHu1GKnLzxyMi2IdU5VOR29MfpJyiyFIqvGwGwR6FARtn84agA7kxj0yexgta7LFkj_ZgT18rHOi8aCUrCIswV8cwZepAym_-7krkkqpXWNn8UJ87j3imMTXFrq9QHRiD3DFOHfX934SHkWGyGAJNnR-FLlrC-8gAinR5yhOfFhS0q8c7X0iz1ZUb16NuJdjnECn61c1eMe90bRfxJ6mvEg4h94ivzjac6GJDyed0Q1zFQ4aVvjzAs0-JegXh9Ry6EwQW3E57uua_JM0KXNCb04FuADQF9t__5vWsg5vyvJ4TRK0dtb17havu_0u7FAgNYjohWkR8zZAnd0dK2jjSAzjbUkOy-9F80kQQuV_4Ej9oM0ToPvgy9uz_e-zQf5nClgY9L_IpZgrZLTrF_Ky2blpijuYK43GhZdq9wRBqPD1MGiym_EzwoeBMQ9WBpF8HOleZiHyx2A20zAULaKx2zfciiVE7YjHCTHO5Nu6p8EA6tApSarsTzTHePyOuzEy-BMk-2W3f-mi1pOyk8ahW-SLFUyKAP_8uG1Azb85svwCHO6DQ"
}
```

### What a phone does with a push

1. It reads the body. A push whose body it cannot read (another `v`, neither
   `e` nor `m`, or both, a value of the wrong form) is a reason to ask for
   the [list](#get-v1devicesdevice_ideventsafterseq), and not an error to
   show.
2. `d` selects the pairing. A push for a device identifier the phone does not
   hold is dropped.
3. With `c`, it opens the envelope. Without `c`, it fetches: an `e` with
   [`GET /v1/events/{event_id}`](#get-v1eventsevent_id), an `m` with the
   list. For a `clear` without an envelope there is nothing to fetch.
4. Only what came out of the envelope is shown. The members beside `c` are
   not authenticated: they are the relay's word, good for finding the session
   and for deciding what to fetch, as an entry of type `resolved` in the
   events answer is.
5. **It does not move `after`**
   ([why](#get-v1devicesdevice_ideventsafterseq)), whatever `s` says.

An envelope that was opened from a push is used up. When the list brings it
again it fails with `replay`, and so does a second copy of the push. Two
processes of an app that may open the same envelope share one stored session
and its lock ([03-envelope.md](03-envelope.md#stored-session-state)).

### Apple (APNs)

The members of the body are custom keys next to `aps`. An alert:

<!-- include: examples/phone/push-apns-alert.txt -->
```text
apns-push-type: alert
apns-priority: 10
apns-expiration: 1800001800
apns-collapse-id: evt_00000000000000000000000004

{
  "aps": {
    "alert": {
      "title": "Latch",
      "body": "Open Latch to see what is new."
    },
    "mutable-content": 1,
    "sound": "default",
    "interruption-level": "time-sensitive"
  },
  "v": "1",
  "k": "alert",
  "e": "evt_00000000000000000000000004",
  "d": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "s": "4",
  "x": "1800001800000",
  "c": "AgEAUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAXBxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh81bfz_VsOHpoAox2J1kqaKlqEm4Q98qDfkJAfHubXXJgU58hFvdsp87_IRloneIgUUVAZ-WuWJGDsCqpUziBvdnKhEJcSNW2LdyrntPtz24JCo-R9ntEwJnzKj9ELJN4mK7qdOkbGJQupGXbjSs0RfFDzMDsSeNmKkZQjsc-dnYSDi88CpM7LuRX_5fNLWUHFud8R9SC9ILscg32Rkk-0xixyeFspEDxwt3Xw3QUm1Kcqq8nCQG30CvMc-BZ4ZN4AU9fNgS8keaPSRr2abOlExyeFMDBsfQLAtpzyZr63zf-0kWgNQ0x6rGE2h3BB5rG68MjgGV1EGlZKHLK2KhMqvoIaZAPC8gOJ5OUGb_c3nQdrtJJPlkOSBe_vZUzqU5JeQ-SGIgKoDqi2UymzgePmwbrriGhY1-8Q3yLA9WxyMJMMP3kNgkFEnDpZdUfKwV229d6EUZO-WYUyITTpXXHEZ9O11JAXvnDzYf5NrFkRJpr7Gy2m4unJ50v2SmT8dKsFLnQ8oU_AKxFCkB2_ypjBVqnV4Wq6-n3Eq__aiAoe-hKZTSc0oGCQbhYEex6bCWO8nyhWXn0xZXD0YO1yiEAOI02YHuJuiJd4tovvALRSKVQ0eSxnNjYGkoQLsa0SCvk7ukcyHKNQyd6GhLAm3zS9W0PakIJszHgeRgg9f5SB2b4hdmb3MLti1NPxaN8zWFy7afX2NTOyoWw4incWnEP_0U8J8GqgItZpXJ_ZwDNbMj8tqI79PF9Td9QVCei4FujFm_IDCJI0QRcfYmbNmm9Qosg0fJqFag791p0C4hA67f7oycU2UPDG_QjGYlRwcARAlrWur6eZqiBlvHRPrdn9oZsrkYWOAytbnmm9WdyUmNvxPVf6lu84dR94zUSub2d0Q0Tpv6LTS4yAG9myLRIeaolNtXr4dP8MZ5NnyQpZlocG71mFGL-bGK73BzwNFSJUNb4BerKoyMj-LiChczExs6z1OBkWcfZ-oryHI83C2wJem7cTWrqDGJhQkJK1oscQvaQM8ETFsLsQrYkcg9dnp-AliRD_CsRwswi2Tn8bYM9WoIje03l59bLN5cAL7Q24T-LL5sj3gXQGTElmun6XBRlSNq6wrZLNl-odU3uN35eHaemkJd_B3tyrtN6_uSXz1b7k6SFrHnyQmzTRJfztO-P35JevCqBPE8uVYVY6BBAeM3ZGGLAoit-tDGzaii1tA2Gv_SzaCIFUY6joYBSv6ZD0wVyMzwDdMDKGMPHuw36LHm6Kecsj0Wn1nBT3uW_G83D6NG55zXcnmfS87owPJENcTT97nuc2Hd7ck4oRZfKjpNigl7_wyEOypa8Fsl_BAyNxp3rDDk_jlpIzkGEo3YtxmYSZCid_jpZDDjJH94w91PtlpdwDdtZ_DQxr5bKqX-zNpLotdQr65GfORhk8U8jSLKfzbtw1GSHht0tOmn6aeKJGBe_lbbMLyJTf5JmYAesy8Eemi7TOBnOcHhutIJeshA7ZYtTRW0Nv6lAMX-kwnTMP93p_CQoPcz_H9Gsl211Z9xfGjtbjmX3tb2BT7keWqic1g5R_u9OdzwiESo0lQA8WPVFAoggam7keIiAef2OYZ8K_c_OVjl9WsPyP_-SkTlGhuQ12BsPdiNp1woJa-jLrwqTJacobHLwu-dduNDccENPW76UMD8HWkSd4BaVaVb9sh3YQZhhdZ9UPTlmGa8twWWNiFKGArZ5FhDUybbxA2Ws004V_9eg4T1ypzZkksSADfTyFYStZo798K5c1QH4-RPx7LqBy2TuGCZ8Cy-L3nbOooRR5I4PXp3td7XPnsi_7Plh9jV9Ud5esY3J1oqxsGVPXll4DBhlEzZ31uHzAVSTmcFTaArNRVd3gGR5if2Nxi_2VCDLmER7ym6l_JP0gNTX8nUrrQsMZBehGc8Oc4zB68Ia78JlzR9Qi2X_yaxGiBR0ystVt7HjYE30_CkFLmXpDlBhivOA-kkgQlp92gT4ZJ1vRDBaiBj-C0pKhJC5aw52plo-fJmVZVZI6J2IBquW0_O_kG-dWn1L2YEi-XRUD63hkyj6hkEM7U"
}
```

`mutable-content: 1` makes the system run the app's notification service
extension, which opens the envelope and replaces the generic title and text.
A push of another kind is silent:

<!-- include: examples/phone/push-apns-clear.txt -->
```text
apns-push-type: background
apns-priority: 5
apns-expiration: 1800086431
apns-collapse-id: evt_00000000000000000000000004

{
  "aps": {
    "content-available": 1
  },
  "v": "1",
  "k": "clear",
  "e": "evt_00000000000000000000000004",
  "d": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "s": "7",
  "x": "1800086431000",
  "c": "AgEAXl5eXl5eXl5eXl5eXl5eXgAAAAAAAAAAAAAAAzIyMjIyMjIyMjIyMjIyMjIAAAAAAAAAA3jRYcB_2dSLldF0kDGji7InbuNVXbQH7SeresPj9V8MIVdiFsDhovLFCLWRB_UqI7QCejqsNI2EwmMD2V_BJ_i0T3_hYYJITh3O4fnKZnD4QNjw5qaPPVR_Hn9UcNMvMjzFIWJ0m4fxOZPu7B9Tbf5j_v1UDlIFBtb_f_OkfAIpoNz-V7jJvmp3FAjbJe52AaUBMW4RWeXW2McSEcZIZNDolQrou95192woJYpeLKEFp1Hqa6UJqMpmnFWYZCIpg2mpBDWmUm3cQJh1T2P5d3liTCa_4SI24mWVv9XQBsS0z8m48KicEpssulbuQlLAY6hY1Sgl6_Ixlvy9RIXO1kEYUOYc5CNnNpvQ9VJeDO0E9vKX-_ApHy-L4V678e38jIOdJZbkhH2q1o3g1Q1043QQzKuPj9A6Mit5a1gOUa3qkex1GqBQOukcho8KI_fg6-8_fr8fQXkbkUibTOKds_WswK82GLWw7ugzXEHyL8aESnCIRJ9NBePPtrEXznUrXyHvkdcBJnThj3ahxDuIHp8GMlLNbQJz0PzQI8Fci5v2Kb3hbe3e8j2pSLdV2A3WOsvddqVnwmAxXyLlxF54ApmR6AzsK_FNniW39xb4bJOlgv1eurHiofxoP2VhMuTA79A737aMefRJQ2zoMSkcUyMfOc6NHMBZfv5WsZWLpbcSsuaO7anS-icRzsgqDjirug"
}
```

- `apns-topic` is the `app_id` of the registration, or the app the relay is
  configured for.
- `apns-expiration` is `x` in whole seconds, rounded down.
- `apns-collapse-id` is the value of `e` or `m`: two pushes about one event
  take one place on the device.
- The `aps` object is at most **256 bytes** as compact JSON
  (`PUSH_APS_MAX_BYTES`). A relay that writes the generic text in another
  language keeps to it, so that the largest envelope still fits.

### Google (FCM)

A data message without a `notification` part, so that the app's own code runs
for every push and builds what the user sees. The members of the body are the
entries of `data`:

<!-- include: examples/phone/push-fcm.txt -->
```text
priority: HIGH
ttl: 1769s

data:
{
  "c": "AgEAUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAXBxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh81bfz_VsOHpoAox2J1kqaKlqEm4Q98qDfkJAfHubXXJgU58hFvdsp87_IRloneIgUUVAZ-WuWJGDsCqpUziBvdnKhEJcSNW2LdyrntPtz24JCo-R9ntEwJnzKj9ELJN4mK7qdOkbGJQupGXbjSs0RfFDzMDsSeNmKkZQjsc-dnYSDi88CpM7LuRX_5fNLWUHFud8R9SC9ILscg32Rkk-0xixyeFspEDxwt3Xw3QUm1Kcqq8nCQG30CvMc-BZ4ZN4AU9fNgS8keaPSRr2abOlExyeFMDBsfQLAtpzyZr63zf-0kWgNQ0x6rGE2h3BB5rG68MjgGV1EGlZKHLK2KhMqvoIaZAPC8gOJ5OUGb_c3nQdrtJJPlkOSBe_vZUzqU5JeQ-SGIgKoDqi2UymzgePmwbrriGhY1-8Q3yLA9WxyMJMMP3kNgkFEnDpZdUfKwV229d6EUZO-WYUyITTpXXHEZ9O11JAXvnDzYf5NrFkRJpr7Gy2m4unJ50v2SmT8dKsFLnQ8oU_AKxFCkB2_ypjBVqnV4Wq6-n3Eq__aiAoe-hKZTSc0oGCQbhYEex6bCWO8nyhWXn0xZXD0YO1yiEAOI02YHuJuiJd4tovvALRSKVQ0eSxnNjYGkoQLsa0SCvk7ukcyHKNQyd6GhLAm3zS9W0PakIJszHgeRgg9f5SB2b4hdmb3MLti1NPxaN8zWFy7afX2NTOyoWw4incWnEP_0U8J8GqgItZpXJ_ZwDNbMj8tqI79PF9Td9QVCei4FujFm_IDCJI0QRcfYmbNmm9Qosg0fJqFag791p0C4hA67f7oycU2UPDG_QjGYlRwcARAlrWur6eZqiBlvHRPrdn9oZsrkYWOAytbnmm9WdyUmNvxPVf6lu84dR94zUSub2d0Q0Tpv6LTS4yAG9myLRIeaolNtXr4dP8MZ5NnyQpZlocG71mFGL-bGK73BzwNFSJUNb4BerKoyMj-LiChczExs6z1OBkWcfZ-oryHI83C2wJem7cTWrqDGJhQkJK1oscQvaQM8ETFsLsQrYkcg9dnp-AliRD_CsRwswi2Tn8bYM9WoIje03l59bLN5cAL7Q24T-LL5sj3gXQGTElmun6XBRlSNq6wrZLNl-odU3uN35eHaemkJd_B3tyrtN6_uSXz1b7k6SFrHnyQmzTRJfztO-P35JevCqBPE8uVYVY6BBAeM3ZGGLAoit-tDGzaii1tA2Gv_SzaCIFUY6joYBSv6ZD0wVyMzwDdMDKGMPHuw36LHm6Kecsj0Wn1nBT3uW_G83D6NG55zXcnmfS87owPJENcTT97nuc2Hd7ck4oRZfKjpNigl7_wyEOypa8Fsl_BAyNxp3rDDk_jlpIzkGEo3YtxmYSZCid_jpZDDjJH94w91PtlpdwDdtZ_DQxr5bKqX-zNpLotdQr65GfORhk8U8jSLKfzbtw1GSHht0tOmn6aeKJGBe_lbbMLyJTf5JmYAesy8Eemi7TOBnOcHhutIJeshA7ZYtTRW0Nv6lAMX-kwnTMP93p_CQoPcz_H9Gsl211Z9xfGjtbjmX3tb2BT7keWqic1g5R_u9OdzwiESo0lQA8WPVFAoggam7keIiAef2OYZ8K_c_OVjl9WsPyP_-SkTlGhuQ12BsPdiNp1woJa-jLrwqTJacobHLwu-dduNDccENPW76UMD8HWkSd4BaVaVb9sh3YQZhhdZ9UPTlmGa8twWWNiFKGArZ5FhDUybbxA2Ws004V_9eg4T1ypzZkksSADfTyFYStZo798K5c1QH4-RPx7LqBy2TuGCZ8Cy-L3nbOooRR5I4PXp3td7XPnsi_7Plh9jV9Ud5esY3J1oqxsGVPXll4DBhlEzZ31uHzAVSTmcFTaArNRVd3gGR5if2Nxi_2VCDLmER7ym6l_JP0gNTX8nUrrQsMZBehGc8Oc4zB68Ia78JlzR9Qi2X_yaxGiBR0ystVt7HjYE30_CkFLmXpDlBhivOA-kkgQlp92gT4ZJ1vRDBaiBj-C0pKhJC5aw52plo-fJmVZVZI6J2IBquW0_O_kG-dWn1L2YEi-XRUD63hkyj6hkEM7U",
  "d": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "e": "evt_00000000000000000000000004",
  "k": "alert",
  "s": "4",
  "v": "1",
  "x": "1800001800000"
}
```

`ttl` is the whole seconds from now to `x`, rounded down, and 0 for a
delivery that has expired.

### Browsers (Web Push)

The body, as compact JSON in UTF-8, is the plaintext of the RFC 8291
encryption to the subscription's `p256dh` and `auth`. It is one record
(`aes128gcm`). The request is signed with the relay's key (RFC 8292):

<!-- include: examples/phone/push-web-push.txt -->
```text
TTL: 1769
Urgency: high
Topic: 3PZjxBg6BsISOp_FdkE82kjRbrfoj1Mk

the text inside the RFC 8291 encryption:
{"v":"1","k":"alert","e":"evt_00000000000000000000000004","d":"dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8","s":"4","x":"1800001800000","c":"AgEAUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAXBxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh81bfz_VsOHpoAox2J1kqaKlqEm4Q98qDfkJAfHubXXJgU58hFvdsp87_IRloneIgUUVAZ-WuWJGDsCqpUziBvdnKhEJcSNW2LdyrntPtz24JCo-R9ntEwJnzKj9ELJN4mK7qdOkbGJQupGXbjSs0RfFDzMDsSeNmKkZQjsc-dnYSDi88CpM7LuRX_5fNLWUHFud8R9SC9ILscg32Rkk-0xixyeFspEDxwt3Xw3QUm1Kcqq8nCQG30CvMc-BZ4ZN4AU9fNgS8keaPSRr2abOlExyeFMDBsfQLAtpzyZr63zf-0kWgNQ0x6rGE2h3BB5rG68MjgGV1EGlZKHLK2KhMqvoIaZAPC8gOJ5OUGb_c3nQdrtJJPlkOSBe_vZUzqU5JeQ-SGIgKoDqi2UymzgePmwbrriGhY1-8Q3yLA9WxyMJMMP3kNgkFEnDpZdUfKwV229d6EUZO-WYUyITTpXXHEZ9O11JAXvnDzYf5NrFkRJpr7Gy2m4unJ50v2SmT8dKsFLnQ8oU_AKxFCkB2_ypjBVqnV4Wq6-n3Eq__aiAoe-hKZTSc0oGCQbhYEex6bCWO8nyhWXn0xZXD0YO1yiEAOI02YHuJuiJd4tovvALRSKVQ0eSxnNjYGkoQLsa0SCvk7ukcyHKNQyd6GhLAm3zS9W0PakIJszHgeRgg9f5SB2b4hdmb3MLti1NPxaN8zWFy7afX2NTOyoWw4incWnEP_0U8J8GqgItZpXJ_ZwDNbMj8tqI79PF9Td9QVCei4FujFm_IDCJI0QRcfYmbNmm9Qosg0fJqFag791p0C4hA67f7oycU2UPDG_QjGYlRwcARAlrWur6eZqiBlvHRPrdn9oZsrkYWOAytbnmm9WdyUmNvxPVf6lu84dR94zUSub2d0Q0Tpv6LTS4yAG9myLRIeaolNtXr4dP8MZ5NnyQpZlocG71mFGL-bGK73BzwNFSJUNb4BerKoyMj-LiChczExs6z1OBkWcfZ-oryHI83C2wJem7cTWrqDGJhQkJK1oscQvaQM8ETFsLsQrYkcg9dnp-AliRD_CsRwswi2Tn8bYM9WoIje03l59bLN5cAL7Q24T-LL5sj3gXQGTElmun6XBRlSNq6wrZLNl-odU3uN35eHaemkJd_B3tyrtN6_uSXz1b7k6SFrHnyQmzTRJfztO-P35JevCqBPE8uVYVY6BBAeM3ZGGLAoit-tDGzaii1tA2Gv_SzaCIFUY6joYBSv6ZD0wVyMzwDdMDKGMPHuw36LHm6Kecsj0Wn1nBT3uW_G83D6NG55zXcnmfS87owPJENcTT97nuc2Hd7ck4oRZfKjpNigl7_wyEOypa8Fsl_BAyNxp3rDDk_jlpIzkGEo3YtxmYSZCid_jpZDDjJH94w91PtlpdwDdtZ_DQxr5bKqX-zNpLotdQr65GfORhk8U8jSLKfzbtw1GSHht0tOmn6aeKJGBe_lbbMLyJTf5JmYAesy8Eemi7TOBnOcHhutIJeshA7ZYtTRW0Nv6lAMX-kwnTMP93p_CQoPcz_H9Gsl211Z9xfGjtbjmX3tb2BT7keWqic1g5R_u9OdzwiESo0lQA8WPVFAoggam7keIiAef2OYZ8K_c_OVjl9WsPyP_-SkTlGhuQ12BsPdiNp1woJa-jLrwqTJacobHLwu-dduNDccENPW76UMD8HWkSd4BaVaVb9sh3YQZhhdZ9UPTlmGa8twWWNiFKGArZ5FhDUybbxA2Ws004V_9eg4T1ypzZkksSADfTyFYStZo798K5c1QH4-RPx7LqBy2TuGCZ8Cy-L3nbOooRR5I4PXp3td7XPnsi_7Plh9jV9Ud5esY3J1oqxsGVPXll4DBhlEzZ31uHzAVSTmcFTaArNRVd3gGR5if2Nxi_2VCDLmER7ym6l_JP0gNTX8nUrrQsMZBehGc8Oc4zB68Ia78JlzR9Qi2X_yaxGiBR0ystVt7HjYE30_CkFLmXpDlBhivOA-kkgQlp92gT4ZJ1vRDBaiBj-C0pKhJC5aw52plo-fJmVZVZI6J2IBquW0_O_kG-dWn1L2YEi-XRUD63hkyj6hkEM7U"}
```

- `TTL` is computed as FCM's `ttl` is.
- `Topic` (RFC 8030, section 5.4) makes a push replace an earlier one about
  the same event that was not delivered yet. It is 32 characters: the first
  24 bytes, as base64url, of

  ```text
  SHA-256( "latch/v1/push-topic" || 00 || member || identifier )
  ```

  where `member` is the one letter `e` or `m` and `identifier` is its value.
  The identifier itself would not do: it may be longer than a topic may be,
  and may hold a `.`.

**A relay sends a browser alerts only.** It MUST NOT send a push of kind
`background` or `clear` to a `web_push` registration. A web app's push
subscription is made with `userVisibleOnly`, a promise that every push ends
in a notification; a browser may show one of its own for a push that shows
none, or take the subscription away (to verify in each browser). A web app
therefore removes the notifications of events that are over when it next
polls, for example when it is opened, and not when they end.

### Kind and urgency

The relay takes the kind from the `kind` of the delivery
([02-relay.md](02-relay.md#eventsend-workstation-to-relay)), and sends a
`clear` to each device of an event that is resolved. It MAY leave out the
`clear` for an event it sent no alert for. `urgency` is
what the workstation gave with the event; an alert for a message
(`message.send`) has the urgency `high`. It matters for alerts only:

<!-- include: examples/phone/push-settings.txt -->
```text
kind        urgency   apns-push-type  apns-priority  interruption-level  sound    FCM priority  Web Push Urgency
alert       low       alert                       5  passive             -        NORMAL        low
alert       normal    alert                      10  active              default  HIGH          normal
alert       high      alert                      10  time-sensitive      default  HIGH          high
alert       critical  alert                      10  time-sensitive      default  HIGH          high
background  (any)     background                  5  -                   -        NORMAL        (not sent)
clear       (any)     background                  5  -                   -        NORMAL        (not sent)
```

`critical` is not a "critical alert" in Apple's sense, which sounds in
silent mode and needs a permission from Apple.

### A `clear` may never arrive

**A phone MUST NOT rely on a `clear`**, neither to learn a result nor to learn
that an event is over. Both are in the events list, and the phone asks for it
by itself
([when](#when-a-phone-asks-after-an-answer-or-a-stop)). A `clear` that does
arrive takes an old notification away sooner, and no more.

The reason is what the system does with a push that shows nothing. Apple says
of these pushes (`apns-push-type: background`) that the system treats them as
low priority and does not guarantee their delivery, that it may hold back more
when there are many, and that nobody should send more than two or three in an
hour. It holds only the newest one: a second `clear` discards the first. When
the user has closed the app by force, it discards what it held
([Pushing background updates to your
App](https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app),
read in December 2026). A busy hour has more events than that. A browser gets
no `clear` at all. To verify: how long Android delays a message of priority
`NORMAL`.

So an app that is opened, or that handles a push, asks for the list and
removes the notifications of the events that are over: those that an entry of
type `resolved` names, and those whose `expires_at_unix_ms` has passed.

### Size

Whether an envelope travels in its push is decided by its length alone, and
there is one limit for all services: a workstation does not know which
service carries a device's pushes. Each service has a limit of its own, and
the smallest decides:

<!-- include: examples/phone/push-limit.txt -->
```text
APNs: the assumed limit of a payload, in bytes                         4096
  less the `aps` object, at most                                        256
  less its name and the comma after it                                    7
  less the other members, each at its longest, and the punctuation      235
  leaves, for the envelope as base64url, in characters                 3598
FCM: the assumed limit of the keys and values of `data`, in bytes      4096
  less seven keys and the other values, each at its longest             192
  leaves, for the envelope                                             3904
Web Push: the plaintext of one message (RFC 8291, section 4)           3993
  less the other members, each at its longest, and the punctuation      235
  leaves, for the envelope                                             3758
the smallest of the three                                              3598

an envelope is 31 + 24 + 512 n + 16 bytes; the largest n that fits        5
  that envelope, in bytes                                              2631
  as base64url without padding, in characters                          3508
  one block more, in bytes                                             3143
  as base64url, in characters: too many for each service               4191

the framed plaintext of the largest envelope, in bytes                 2560
  less the compression marker and the length                              5
leaves, for the payload                                                2555
  less the workstation's signature                                       64
leaves, for the message: PUSH_PLAINTEXT_MAX_BYTES                      2491
```

So a message of at most **2491 bytes** (`PUSH_PLAINTEXT_MAX_BYTES`), the JSON
text of a [workstation message](#messages-inside-envelopes) before it is
signed and sealed, always travels in its push. The limits of APNs and FCM in
these lines are the assumed ones; the limit of Web Push follows from RFC 8030
(section 7.2) and RFC 8291 (section 4).

Padding makes the sizes of envelopes step in blocks of 512 bytes, and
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
command (the stop example)                                           525       2                  1460
event (that request with a diff of 40 changed lines)                4040       8                  5556
event (the same, compressed)                                        1305       3                  2143
```

The last two rows are one message, the example approval request with a diff
of 40 changed lines: as it is, it has to be fetched, and compressed
([03-envelope.md](03-envelope.md#compression)) it fits.

**What a workstation does.** The first of these that works decides:

1. The event fits in its push, as it is or compressed. It travels inside.
2. The event fits in an envelope, which holds 65,536 bytes with the
   signature. It is sent whole, the push comes without `c`, and the phone
   fetches it.
3. The event is larger than that. It is sent without its inline patch
   (`patch_omitted` and `redacted`,
   [07-events.md](07-events.md#diff_summary)), and with everything else.
4. It is too large without the patch as well. A note then takes the place of
   its arguments and of most of its command, its list of paths is empty, and
   its arguments cannot be edited.

**A workstation MUST NOT leave anything out of an event to make it fit in a
push.** A person would then be asked about a change that only the workstation
can show, and would approve something they could not see. A phone can fetch
the event, and it cannot answer before it has it: a decision is made from the
event itself ([04-decisions.md](04-decisions.md)).

The reference daemon has a setting that turns compression off
(`compress_events`). A message that does not fit as it is is then always
fetched.

**What the services can read.** Apple and Google see the body: identifiers,
the kind, the times and the length of the envelope, and not what is in it. A
browser's push service sees the request's headers and the length: the body is
inside the RFC 8291 encryption. All of them learn when a device is pushed to.

## The card

While agents work, a phone can show on its lock screen how they are. On the
iPhone and the iPad that is a Live Activity, on Android a Live Update; this
text calls both **the card**. It answers one question: does an agent need me?
It is silent. The notification of a request comes as before, with everything
in it, and the card stands beside it.

The way of a state:

1. The user wants the card, and the phone says so in its
   [registration](#pushregistration).
2. The relay tells the workstation which devices want it
   ([`live_activity.wanted`](02-relay.md#live_activitywanted-relay-to-workstation)).
3. The workstation seals how its agents are, for each of them, and hands that
   to the relay
   ([`live_activity.update`](02-relay.md#live_activityupdate-workstation-to-relay)).
4. The relay cannot read it. It hands the newest state out in the
   [events answer](#get-v1devicesdevice_ideventsafterseq) and in
   [pushes about the card](#pushes-about-the-card), and says beside it whether
   the workstation is connected.
5. The phone opens it with the card key of the pairing, which moves on once a day
   ([03-envelope.md](03-envelope.md#the-sealed-state-of-the-card)) and draws
   it.

A state is no message. It has no number, nobody acknowledges it, and only the
newest one counts. A phone that was paired before there was a card key gets
none until it pairs again
([01-pairing.md](01-pairing.md#key-derivation)).

Reference type: `latch_proto::card::CardState`. Schema:
`schemas/card-state.json`.

### What a state says

<!-- include: examples/phone/card-state.json -->
```json
{
  "said_at_unix_ms": 1800000120000,
  "status": "waiting_for_you",
  "pending_count": 1,
  "first_expires_at_unix_ms": 1800001800000,
  "running_count": 2,
  "work_began_at_unix_ms": 1799999400000,
  "question": {
    "event_id": "evt_00000000000000000000000004",
    "event_type": "APPROVAL_REQUEST",
    "expires_at_unix_ms": 1800001800000,
    "harness": "example-harness",
    "repo_name": "billing-service",
    "worktree": "feat/webhook-retry",
    "tool": "bash",
    "risk_level": "MEDIUM",
    "action_sha256": "a9c483948992fb6144c824ff22c575e343bb3815754353efb88e5123ea096c96",
    "pre_image_tree_sha256": "2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c",
    "text": "whole",
    "command": "pnpm prisma migrate deploy",
    "args": "{\"background\":false,\"timeout\":60}",
    "cwd": "/src/billing-service"
  }
}
```

`said_at_unix_ms` is in every state: when the workstation said this, by its
clock. Each state has a later time than the one before it, also when the
workstation's clock was set back, and also after it was started again: it keeps
the last time on disk. The one exception is a last time that lies more than five
minutes ahead of its clock (`MAX_CLOCK_SKEW_MS`). No phone goes by such a time
([below](#how-old-a-state-is)), so the workstation goes on with its clock.
`status` says how its agents are. The first
of these that is true counts, in this order:

| `status` | Meaning | Beside it, all required unless it says otherwise |
|:--|:--|:--|
| `waiting_for_you` | A request holds an agent, and a phone can answer it | `pending_count`, `first_expires_at_unix_ms`, `running_count`, `work_began_at_unix_ms`, `question` |
| `blocked` | An agent asked something on the workstation itself, where only the workstation can answer | `running_count`, `work_began_at_unix_ms` |
| `running` | An agent works | `running_count`, `work_began_at_unix_ms` |
| `unknown` | The workstation does not know how its agents are | `since_unix_ms`: the last moment at which it did. `work_began_at_unix_ms`, when it knew of any work |
| `done` | Every agent was **seen** to stop | `since_unix_ms`: when the last one stopped |

| Member | Value |
|:--|:--|
| `pending_count` | How many requests wait. Not zero |
| `first_expires_at_unix_ms` | When the first of them runs out. That need not be the oldest one |
| `running_count` | How many agents work, those that wait among them. Not zero |
| `work_began_at_unix_ms` | When the work began that has gone on longest: the prompt of one of the agents that work now |
| `question` | What the request that waits longest asks, [below](#the-question) |

One of each, without a question:

<!-- include: examples/phone/card-states.txt -->
```text
{"said_at_unix_ms":1800000120000,"status":"waiting_for_you","pending_count":1,"first_expires_at_unix_ms":1800001800000,"running_count":1,"work_began_at_unix_ms":1799999400000,"question":"not_here"}
{"said_at_unix_ms":1800000120000,"status":"blocked","running_count":1,"work_began_at_unix_ms":1799999400000}
{"said_at_unix_ms":1800000120000,"status":"running","running_count":1,"work_began_at_unix_ms":1799999400000}
{"said_at_unix_ms":1800000120000,"status":"unknown","since_unix_ms":1800000000000,"work_began_at_unix_ms":1799999400000}
{"said_at_unix_ms":1800000120000,"status":"done","since_unix_ms":1800000000000}
```

**Silence is never an end.** A workstation says `done` only when it was told of
every end. Otherwise it says `unknown`, or nothing: when no card is needed it
says that openly, in `needed` of the frame. How the reference workstation
knows is in [06-local.md](06-local.md#run).

**A reader never fails on a state it can open.** A `status` it does not know,
and a state in which something is missing that its status needs, are read as
`unknown` since `since_unix_ms`, or else since `said_at_unix_ms`. A question it
cannot make sense of is read as `not_here`. So a later version can add a
status, and an older phone says that it has no news instead of guessing. A text
without `said_at_unix_ms` is no state. `vectors/card.json` (`reading`) has a
case for each.

### The question

With `waiting_for_you` a state can hold what the request asks, so that a phone
can offer an answer on the card itself. `question` is an object, or the text
`not_here`:

| Member | Required | Value |
|:--|:--|:--|
| `event_id`, `event_type` | yes | The event ([07-events.md](07-events.md)) |
| `expires_at_unix_ms` | yes | When this request runs out |
| `harness` | yes | The program that asks |
| `bypass_mode` | no | `true` when the harness runs without its own approval prompts: nobody else is asked. Left out when it is not so |
| `repo_name`, `worktree` | no | The repository, and the worktree or branch, as the event names them |
| `tool`, `risk_level` | no | Of the event's action. Left out when it has none, which counts as risk `HIGH` |
| `action_sha256`, `pre_image_tree_sha256` | no | The two hashes of the event's `integrity`. They go into the decision |
| `text` | yes | How much of what is asked stands here, below |

| `text` | Beside it | Meaning |
|:--|:--|:--|
| `whole` | `command`, `args`, `cwd` and `risk_reasons`, each when the action has it | **The whole action.** The request is an `APPROVAL_REQUEST`, nothing in it was replaced or cut, and the event holds no diff. With `tool`, the first three are the members that `action_sha256` is over |
| `command` | `command` | The command, whole. The event holds more |
| `path` | `path` | The file the tool works on, whole. The event holds more |
| `not_here` | Nothing | It does not fit, or it is neither a command nor a file |

**Nothing is ever cut.** A workstation writes the most that fits in the full
form, from the top of the table down, and at last `"question":"not_here"`. It
MUST NOT shorten a text, and MUST NOT leave a member out without choosing the
value of `text` that says so. The short form always has
`"question":"not_here"`:

<!-- include: examples/phone/card-state-short.json -->
```json
{
  "said_at_unix_ms": 1800000120000,
  "status": "waiting_for_you",
  "pending_count": 1,
  "first_expires_at_unix_ms": 1800001800000,
  "running_count": 2,
  "work_began_at_unix_ms": 1799999400000,
  "question": "not_here"
}
```

A command of 300 characters still fits as `whole`, with its arguments, its
directory and names of a usual length. Of longer ones the command alone fits, up
to about 500 characters. `vectors/card.json` (`questions`) has one of each.

**What a question never says**, also where the text is `whole`: which sub-agent
asks, the version of the harness, what started it, its session, and the grants
that the event suggests. None of it changes what the action does. Who needs it
opens the app.

`action_sha256` covers the action, and not where it comes from: `harness`,
`bypass_mode`, `repo_name` and `worktree` are the workstation's word, and so are
`risk_level` and `risk_reasons`. Whoever can write states can write something else
there. A phone shows them, and decides nothing by them that a false one would make
less strict.

**A reader MUST check `whole`.** It computes the action's digest
([04-decisions.md](04-decisions.md)) from `tool`, `command`, `args` and `cwd` as
they stand in the state. When that is not `action_sha256`, or one of the two is
missing, the question MUST be read as `not_here`, and there is nothing to answer.
`vectors/card.json` (`false_questions`) has sealed states that open and hold such a
question.

**The question does not change under the thumb.** The workstation names the
request that waits longest, and goes on naming it until it is answered or
over, whatever came in between. A phone does the same: it keeps the question
it shows until that request is answered on this phone or over, and only then
shows another. It is over when an entry of type `resolved` names it, when its
time is up, when a newer state of the same workstation names another request,
and when a newer state has another status. `not_here` says nothing about it:
the request may still wait, and in a push most states are in the short form.
Only when `first_expires_at_unix_ms` of that newer state is later than the end of
the question on show is that one over, because it would have run out first.

### Answering from the card

An answer from the card is an ordinary decision
([04-decisions.md](04-decisions.md)). There is no other kind, no other
signature and no other key, and the workstation checks it as it checks every
one. A phone that offers answers on the card:

- MUST sign what the user read. The decision names the event that the button was
  drawn for, and as `action_sha256` the digest that the phone **computed from the
  very `tool`, `command`, `args` and `cwd` that it showed**. Only for a `DENY` to a
  question that is not `whole`, where there is nothing to compute it from, it copies
  the one in the question. It never takes "the request that waits now";
- MUST NOT sign from another state than the one it drew, unless that one asks the
  same: the same `event_id` and the same `action_sha256`. A state that names the
  same event with another action is another question. The phone draws it, and the
  press that came before counts for nothing. Without this rule, someone who can
  write states could show a harmless command, wait for the press, and have the
  command of the next state signed;
- MUST NOT offer anything but `DENY` and `APPROVE`, and those for an
  `APPROVAL_REQUEST` only. Every other answer needs the event itself;
- MUST show, beside the question, its own name for the workstation that asks, when
  it is paired with more than one. The name comes from the phone's list of
  pairings, by the key that opened the state. Nothing in a state says it, and two
  computers can ask the same in directories of the same name;
- MUST show that `bypass_mode` is `true`, when it offers `APPROVE`;
- MUST NOT offer `APPROVE` unless `text` is `whole`, and all of it can be read
  on the card at that moment: the command or the arguments, the whole name of the
  tool, and `cwd`. Two different actions never look the same. So a word that the
  phone itself breaks into two lines says so: many systems break a line after "/",
  and then `old/ backup` looks like `old/backup`. A phone MAY leave out what changes
  nothing that runs: which shell takes the command, and the agent's own description;
- MUST NOT count a press that was meant for what stood there before. The phone
  counts from the moment the question was drawn, and it knows the moment of the press
  only roughly: a system may ask for the unlock first and tell the app afterwards;
- MUST NOT offer or sign `APPROVE` when a text of the question holds a character
  that a person who reads it does not see: a control character, one that shows
  nothing, or one that turns the direction of the text. An agent chooses these texts,
  and one such character makes somebody read another command than the one that runs.
  The characters are listed once, in `vectors/card.json` (`hidden_characters`): the
  control characters, Unicode's `Default_Ignorable_Code_Point`, the separators of
  lines and paragraphs, and the marks of an annotation. In `command`, and in the texts
  and the member names inside `args`, a line feed and a tab are allowed; in every other
  member none is. What counts in `args` is the character, also where the JSON text
  writes it as a number. `DENY` stays possible. `vectors/card.json` (`approvals`) has
  sealed states of both kinds;
- beyond that offers `APPROVE` only where it would in a notification: the rule is
  the phone's own, and there is one of it. A reasonable one leaves out risk `HIGH`
  and above, text that does not fit, and characters that look like others;
- MUST apply the presence rule ([04-decisions.md](04-decisions.md#user_presence)):
  the phone is unlocked for either answer, and `biometric` for `APPROVE` at
  risk `HIGH` and above. The workstation goes by the risk it gave the action,
  not by what a card said;
- copies `pre_image_tree_sha256` from the question into the decision, seals it
  with the session and sends it
  [like any other](#post-v1eventsevent_iddecision). It learns what became of it
  as always, and the card says it only then.

The state on show can be one that the phone no longer opens, because the card key
[moved on](03-envelope.md#the-key-moves-on) and the card was not drawn again yet.
The phone then uses the newest state it has, if that asks the same, and otherwise
opens the app with the request.

The program that draws the card need not hold a session or a key that signs.
On an iPhone it hands the press of a button to the app. (Seen on one iPhone with iOS
27.2.1: the button of a Live Activity runs in the app's own process, also when the
app was closed, and signs there with a key of the Secure Enclave.)

Reference: `latch_proto::card::CardRequest::can_approve` is the rule for a yes, as
far as the library can know it, and `latch_proto::text::is_hidden` the list of
characters. `CardRequest::event` gives a phone what its own
check needs before it signs; the bindings have one function that does all of
it ([docs/bindings.md](../bindings.md)).

### Connected or away

Wherever a relay hands out a state, it is a `CardEntry`:

| Member | Required | Value |
|:--|:--|:--|
| `state` | yes | The sealed state, base64url |
| `away_since_unix_ms` | no | There while the workstation is [away](02-relay.md#when-a-workstation-is-away): when the relay last heard from it, by the relay's clock |

A workstation that lost its connection cannot say so itself. It is the relay's
word, and nothing proves it: a phone takes it as a reason to say that there is
no news, and for nothing else.

### How old a state is

- **The later one counts.** Pushes come out of order, late and twice. A phone
  keeps, for each workstation, the state with the latest `said_at_unix_ms`. Of
  two with the same time it takes what the later answer or push said about
  "away", and the question from the one that has it: they can be the two forms of
  one state. It keeps that time also when the card is taken off, so that an old state
  brings none back. A push to an Android phone with that same time brings none back
  either, because it can be late. An events answer with it does, because the relay
  holds the state now, and so does a push to an iPhone: iOS drops one that is older
  than what it shows, by Apple's `timestamp`.
- **A state from the future counts for nothing.** When `said_at_unix_ms` is more than
  five minutes ahead of the phone's own clock (`MAX_CLOCK_SKEW_MS`), the phone MUST
  NOT show the state and MUST NOT keep it. Otherwise no later state would count until
  that time has come. It SHOULD say that the clocks of the two differ. The same holds
  for the state it keeps: when a clock was set back and the kept one lies that far ahead
  now, any other takes its place. `vectors/card.json` (`news`) has a case for each, and
  `latch_proto::card::CardNews` is the rule.
- **An events answer is complete.** One without `live_activity` says that no
  card is needed for this workstation. It takes the workstation off the card.
- **A state gets old.** A workstation says it again after ten minutes at the
  latest (`CARD_REPEAT_MS`). So a phone that heard nothing for 25 minutes
  missed two in a row, and SHOULD then say since when it has no news instead of
  what it heard last. The same holds one minute after
  `first_expires_at_unix_ms`, when somebody should have said what became of
  the request, and one minute after a workstation went away.
- **Every sentence on a card SHOULD carry a time**, as "as of 14:32" does. The
  picture can freeze: a phone without a connection keeps the last one, and the
  sentence must still be true.
- **Only work starts a card.** `waiting_for_you`, `blocked` and `running` put
  one on the lock screen. `unknown` and `done` change one that is there, and
  start none.

### Pushes about the card

These are pushes of their own, beside the deliveries of
[Push payloads](#push-payloads). They count against no quota that a workstation
sees, nothing waits for them, and one that is lost is made good by the next or
by the events answer. They never ring. A relay sends them after the alerts
that are due, and joins changes that come close together.

**For an iPhone.** Apple's format for a push of type `liveactivity` is Apple's
and is not defined here. Its `content-state` is this object
(`latch_proto::card::CardContent`, `schemas/card-content.json`):

<!-- include: examples/phone/card-content.json -->
```json
{
  "computers": [
    {
      "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
      "state": "AQAAAANmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmbdy_OAJtledZ_4U6toHjsEZFS3_8jjEJeQT6XMGooQ1RxInFjqY6OEUhXPeYHFhsPNtpP1P3lV_g5YgtzWmvAwiGXK9M8EOfLfJgWSQQDoP-kxQmgwLhFn8eMyK8dPscu2tVwg6gCqrpiCl6A626QnxJUSsA4lbbs2uyeMLth4lVmDQrCNjPVfSym5gdqHojMoeDniCKlUt22TejU-Emhr3Lu4OZ680L3gARtOZUspRfDb20cUYVrOKh1YVGvKjQoq8V78QyJ7H1fj00mUnlwD6ilox91g_I20qHlxUsQsH0X9fG0bM8-x5uGrrfKhbwxKWi4zMQ9eXV_Y31D95GF6CFAxxLjHxF2CDm2uqlKe5Vy4VKbbdT0cXUh29sGc3gnzikOGKQZreW0eP9fOquSWHE6hR3Rrd104ORCoCNdDPdJhNUYQb2tUi7nuwkGqlRHa92gV34oDIqixN5OdIoxAA6nc85eEXAuT7b6ieKM7nngbGiKmVpwi87rvIU91j6LztkUe2sP9qL6OhAFgdLbz0xCXOAa-YA6vtELpj9U2sb_KsfjSdGZYP14WcRSPKq-NcZSqzDq23OmO3TjkUA7B3GWjSj0MakT-zRKNJ3reaUiSHw7t4loJkQX3bhTSynYTrvjxIzWeLeiuV0Kov61ATF3rncMRcVjwssocqNkorrJiflTILJ3f1-hnh_k18pn5cTinRmoxO9nZiZrkGhJhteeb9SwXCm4NuollXPqBVYpv3tiRXoxPwW0cIXd6XW-jSVM8ZftExb8Xz-RNJKc0YropY8IIcXlgQeT_cr8H1LE-zAaAFQjpG7PMCBdq3YWyUyIQoqfYAI9TUs4nVMxLUHIZYsyHllyyn-Tq_IhtJV7mvFEimKJoaVqKIQ35AmZzOyepQbKmrQtLAb0U3qC2roD7J6axCQFiqwDpuguasygpHwbPiTOq9fx1tPSj78GrUtzewKC9V_aEJi5l-gP8--26ykvxrTZWoIjR15PJk-v03ROK0GYmO_GiiBI00Rth_e4VGnz21fl1Mx5CjgrlTYbEtT1PeoSg90y3DW5XtLpEgRrtdixEQaRBxOktvSJDG8OPGlTEKJnBE8oKRMKUxjzmqmuM1Hrn6fHYFfAx3Ne7_7wz8NmeApnKYdTUYEo76wnvizeuE026K04V4J5w_swUm0IMb0COq5-5UAzqLawoq_90prSM0MUENgwPyPvCI35LZXEkzclhaeCr221PUywXrU8ol5VqBktmyPM6SVlZAJcDOixGDVD6g86m9rriDqSVkxtzsCiBndlpknSQhjLk1uLvwPemIodpF-at4Q-dOb66BL2v-3ZKkR4zoAwupeIb3j-2cQYHp2HCgNIEKzctHdVPuzE1gHTJ6NiTSalQzDNTk0DxjlJqyDfYy6HWFNbN_m8DvGHz6MtmkSnzr4pIRAnUJFFsHlCW4WultUWz5gGtJe1eMd8GGwkKvVpowMr9mK18XJZ1ddzS620fYpY2-N7eh6HqUpfcL347A-agr5UkWjbSOqNyTs_WgHAe7kwXBh8A2pcCtaMQ91IZ"
    },
    {
      "device_id": "dev_22f2a1cdaf3ceb36496a0fdba841cbb5b3d58084",
      "state": "AQAAAANnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2cOsnJ6PYG-ArlNy25UBPJChnWC-4Ui_cfKSXZ121tJZoy8drBUbXHtpbJWDg8PJB0goUuNavqakIsYmXrUjOwAd7TaGhyxmJhk5kEFEYhQKybBEnsoX5wfOrO6iMuPK_5bW3btoH4bdVGHHMw42Y9FJxYKiFXmEMW2zUpbtHiUFYDMPmWsFTyiDfMvq2neQFdNOWt5ESh-MUVBQo-kMaVsBUmLUJHYi7gLYt590c0yoRScEam9qvar1B_DuL3cpxJM_jxObBB1-LU6wg6fvtQT3t5XOfubX2pVR5kriiub-QOd1vxVa3B199VxeEFZpcCEIeIYv4gYMVqsziKIL_hJMjp5tK0QpIRR92_rbp0z5g",
      "away_since_unix_ms": 1800000090000
    }
  ]
}
```

One card stands for every workstation of the phone, so there is one entry for
each: `device_id`, the phone's identifier in the pairing with that workstation,
which selects the key, and the members of a `CardEntry`. A relay sends them all
each time, five at the most (`CARD_COMPUTERS_MAX`); with more it leaves out
those whose states are oldest, but never the one whose event has waited longest.

**With fewer than five the list is complete.** A workstation of this relay that is
missing needs no card any more, and the phone takes it off the card as after an
[events answer](#how-old-a-state-is) without a state. Otherwise the question of a
workstation whose phones were switched off would stay until its time is up. So a relay
MUST NOT leave one out because it could not learn its state at that moment: it
pushes nothing then, and looks again. After a minute of that it MAY go on without
the missing one, so that one fault does not silence the others. When five are named, one that is missing has
said nothing, and what the phone has of it gets old by itself. A push that ends the
card names none: `"computers": []`. The phone then shows no question any more, also
while the system has not taken the card away yet.

A push speaks for the workstations of the relay that sent it, and for no other. A
phone that is paired through two relays should know that the end of a card from
one of them ends it for both.

**One of them is in the full form, and the others are in the short one**,
because a push has no room for more. The full one is that of the workstation
whose event has waited longest for this phone. The relay knows that without
reading anything: it is the oldest event it holds for the phone that is neither
resolved nor expired. Without any such event it is the workstation with the
newest state. So the question on the card changes only when it is over, and the
form says nothing that the relay did not know.

| In bytes | |
|:--|--:|
| Apple's limit for the whole payload (the assumed one, as in [Size](#size)) | 4096 |
| Left for everything that is not in `content-state` | 256 |
| Room for `content-state` | 3840 |
| One full form and four short ones, each with `away_since_unix_ms`, as compact JSON | 3754 |
| Two full forms and three short ones | 4948 |

Three things a relay should know, and has to verify with Apple's service:

- A push SHOULD give the time from which iOS draws the card as old: 25 minutes
  after the newest state that is in it. The app's own drawing code runs again
  then, without a push and without the app. (Seen on one iPhone with iOS 27.2.1
  and in the simulator, with an activity the app had updated itself.)
- Apple slows down an app that sends many urgent updates. Only the beginning
  and the end of waiting are urgent. A relay MAY hold back other news, such as another
  number of agents, for two minutes. It keeps enough of what it may send in a day for
  the urgent ones.
- Whether a card that was started by a push has to ring. Starting one is not defined
  yet: Apple's `attributes-type` and `attributes` are missing here. Until they are
  written down, an app SHOULD leave `start_token` out, and its card begins while the
  app is open.

**For Android.** A data message, as for deliveries, with other members
(`latch_proto::card::CardPush`, `schemas/card-push.json`):

<!-- include: examples/phone/card-push.json -->
```json
{
  "d": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "k": "card",
  "l": "AQAAAANmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmbdy_OAJtledZ_4U6toHjsEZFS3_8jjEJeQT6XMGooQ1RxInFjqY6OEUhXPeYHFhsPNtpP1P3lV_g5YgtzWmvAwiGXK9M8EOfLfJgWSQQDoP-kxQmgwLhFn8eMyK8dPscu2tVwg6gCqrpiCl6A626QnxJUSsA4lbbs2uyeMLth4lVmDQrCNjPVfSym5gdqHojMoeDniCKlUt22TejU-Emhr3Lu4OZ680L3gARtOZUspRfDb20cUYVrOKh1YVGvKjQoq8V78QyJ7H1fj00mUnlwD6ilox91g_I20qHlxUsQsH0X9fG0bM8-x5uGrrfKhbwxKWi4zMQ9eXV_Y31D95GF6CFAxxLjHxF2CDm2uqlKe5Vy4VKbbdT0cXUh29sGc3gnzikOGKQZreW0eP9fOquSWHE6hR3Rrd104ORCoCNdDPdJhNUYQb2tUi7nuwkGqlRHa92gV34oDIqixN5OdIoxAA6nc85eEXAuT7b6ieKM7nngbGiKmVpwi87rvIU91j6LztkUe2sP9qL6OhAFgdLbz0xCXOAa-YA6vtELpj9U2sb_KsfjSdGZYP14WcRSPKq-NcZSqzDq23OmO3TjkUA7B3GWjSj0MakT-zRKNJ3reaUiSHw7t4loJkQX3bhTSynYTrvjxIzWeLeiuV0Kov61ATF3rncMRcVjwssocqNkorrJiflTILJ3f1-hnh_k18pn5cTinRmoxO9nZiZrkGhJhteeb9SwXCm4NuollXPqBVYpv3tiRXoxPwW0cIXd6XW-jSVM8ZftExb8Xz-RNJKc0YropY8IIcXlgQeT_cr8H1LE-zAaAFQjpG7PMCBdq3YWyUyIQoqfYAI9TUs4nVMxLUHIZYsyHllyyn-Tq_IhtJV7mvFEimKJoaVqKIQ35AmZzOyepQbKmrQtLAb0U3qC2roD7J6axCQFiqwDpuguasygpHwbPiTOq9fx1tPSj78GrUtzewKC9V_aEJi5l-gP8--26ykvxrTZWoIjR15PJk-v03ROK0GYmO_GiiBI00Rth_e4VGnz21fl1Mx5CjgrlTYbEtT1PeoSg90y3DW5XtLpEgRrtdixEQaRBxOktvSJDG8OPGlTEKJnBE8oKRMKUxjzmqmuM1Hrn6fHYFfAx3Ne7_7wz8NmeApnKYdTUYEo76wnvizeuE026K04V4J5w_swUm0IMb0COq5-5UAzqLawoq_90prSM0MUENgwPyPvCI35LZXEkzclhaeCr221PUywXrU8ol5VqBktmyPM6SVlZAJcDOixGDVD6g86m9rriDqSVkxtzsCiBndlpknSQhjLk1uLvwPemIodpF-at4Q-dOb66BL2v-3ZKkR4zoAwupeIb3j-2cQYHp2HCgNIEKzctHdVPuzE1gHTJ6NiTSalQzDNTk0DxjlJqyDfYy6HWFNbN_m8DvGHz6MtmkSnzr4pIRAnUJFFsHlCW4WultUWz5gGtJe1eMd8GGwkKvVpowMr9mK18XJZ1ddzS620fYpY2-N7eh6HqUpfcL347A-agr5UkWjbSOqNyTs_WgHAe7kwXBh8A2pcCtaMQ91IZ",
  "v": "1"
}
```

| Member | Required | Value |
|:--|:--|:--|
| `v` | yes | `1` |
| `k` | yes | `card` |
| `d` | yes | The device the push is for. It selects the pairing and the key |
| `l` | no | The sealed state in its full form, base64url. Left out: no card is needed for this workstation any more |
| `a` | no | `away_since_unix_ms`, as plain decimal digits. Only beside `l` |

There is no `e`, `m`, `s` or `x`: it is no delivery. The app draws the card
itself and adds up what its workstations say. A push that breaks these rules is
dropped (`vectors/card.json`, `push_rejections`). An app from before there was a
card finds no body in it that it can read, and
[asks for the list](#what-a-phone-does-with-a-push); it gets none of them unless
it asks for the card.

The priority SHOULD be `NORMAL`, because the user is shown nothing new. To
verify: how long Android holds such a message back.

- **The beginning and the end of waiting**, and that no card is needed, SHOULD go
  without a collapse key. Google delays
  messages with a collapse key after the first 20: it lets one through every three
  minutes. It stores at most 100 without one for a device that is off, and with more
  it throws all of them away, the deliveries too. So a relay keeps far below that.
- **Other news** SHOULD have the `device_id` as the collapse key, so that a newer
  state takes the place of one that was not delivered yet, and SHOULD go every three
  minutes at the most. Google keeps four different collapse keys for a device that is
  off, so one with more workstations can miss a state.

The `ttl` of both SHOULD be the same and short, 300 seconds. Otherwise a phone that was
out of reach gets the news and not the word that took them back.

A push without `l` has no time in it, so a late one looks like a new one. For all these
reasons an app SHOULD [ask the relay](#get-v1devicesdevice_ideventsafterseq) after a
push about the card, when the system lets it: the events answer is complete.

### What others can learn

The relay, Apple and Google cannot read a state. They see that one passes, when,
and for which phone; the relay also sees from which workstation, and `needed`. All
three can read the step of the key, which says about how many days the
workstation has used this pairing.
Its length is always the same, both forms always go to the relay, and which form
goes on follows from what the relay knows anyway. But **the times tell something**:
roughly when agents work, also when they ask nothing. For that reason a
workstation sends nothing while no phone wants the card, and a user can switch it
off.

Other people see a lock screen. What a state holds is therefore small: a status,
counts, times, and the one question. A workstation MUST NOT add a name of a
repository, a branch or a workstation, a diff, or a text of the agent. What of the
question a phone shows while it is locked is the phone's choice, by the same
setting that it has for the text of a notification.
