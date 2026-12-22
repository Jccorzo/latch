# 2. The workstation's connection to the relay

The workstation keeps one outbound WebSocket to the relay. Everything the
workstation and the relay say to each other travels on it.

Reference code: `latch_proto::relay`. Schemas: `schemas/workstation-frame.json`,
`schemas/relay-frame.json`. Vectors: `vectors/relay-hello.json`.

## Transport

- The WebSocket endpoint is `<relay>/v1/ws`, where `<relay>` is the relay's
  base URL with `https` read as `wss` (and `http` as `ws`, for development).
- Each WebSocket **text** message is one JSON object, called a frame. Its
  `type` field says which frame it is. The position of `type` in the object
  does not matter.
- Byte strings inside frames are base64url without padding; hashes are hex
  ([00-conventions.md](00-conventions.md)).
- The reference types refuse a frame whose `type` they do not know, and ignore
  fields they do not know.

The code defines the frames and one signing input. It does not define
subprotocol names, binary messages, a size limit for a frame, keep-alive
timing, or what happens to frames sent before the login completes. Those are
listed in [open-items.md](open-items.md#n-12-relay-policy-with-no-numbers).

## Login

```text
Relay                                   Workstation
  |  challenge {nonce, protocol_versions}   |
  |---------------------------------------->|
  |  hello {protocol_version, workstation_id, identity_key, signature, client}
  |<----------------------------------------|
  |  hello_ack {...}   or   error {...}     |
  |---------------------------------------->|
```

### `challenge` (relay to workstation)

The first frame on every connection.

<!-- include: examples/relay/challenge.json -->
```json
{
  "type": "challenge",
  "nonce": "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8",
  "protocol_versions": [
    1
  ]
}
```

| Field | Value |
|:--|:--|
| `nonce` | Random bytes chosen by the relay for this connection, base64url. The code does not fix a length; the example uses 32 bytes. A relay MUST NOT reuse a nonce |
| `protocol_versions` | The protocol versions this relay accepts |

### `hello` (workstation to relay)

<!-- include: examples/relay/hello.json -->
```json
{
  "type": "hello",
  "protocol_version": 1,
  "workstation_id": "wks_00000000000000000000000001",
  "identity_key": "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w",
  "signature": "c5TGfN7WX6M0eTtp-hLuhLd6x9Wl_xXpmcGKirNs_CDUubNoMXwXXuIeR9qYURhUCgEnouzzMUEX77hyCsQpDA",
  "client": "latchd/0.0.1"
}
```

| Field | Required | Value |
|:--|:--|:--|
| `protocol_version` | yes | The version the workstation speaks. It should be one the relay listed |
| `workstation_id` | yes | The workstation's identifier |
| `identity_key` | yes | The workstation's Ed25519 public key, 32 bytes, base64url |
| `signature` | yes | Ed25519 signature, 64 bytes, base64url, over the signing input below |
| `client` | no | Name and version of the client software. Informational |

### The login signing input

```text
"latch/v0/relay-hello" || 00
|| field(nonce)             the bytes of the challenge nonce, not its base64 text
|| field(relay_host)        UTF-8
|| field(workstation_id)    UTF-8
```

`field(x)` is a four-byte big-endian length followed by `x`.

<!-- include: examples/relay/hello-signing-input.txt -->
```text
offset  length  field                   bytes
     0      21  tag                     6c 61 74 63 68 2f 76 30 2f 72 65 6c 61 79 2d 68
                                        65 6c 6c 6f 00
    21       4  nonce: length           00 00 00 20
    25      32  nonce                   40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f
                                        50 51 52 53 54 55 56 57 58 59 5a 5b 5c 5d 5e 5f
    57       4  relay_host: length      00 00 00 0d
    61      13  relay_host              72 65 6c 61 79 2e 65 78 61 6d 70 6c 65
    74       4  workstation_id: length  00 00 00 1e
    78      30  workstation_id          77 6b 73 5f 30 30 30 30 30 30 30 30 30 30 30 30
                                        30 30 30 30 30 30 30 30 30 30 30 30 30 31
   108          (end)
```

`relay_host` is the name of the relay the workstation believes it is talking
to. The relay uses its own name when it verifies. Because the name is signed,
a login captured by one relay cannot be replayed to another.

### The relay host

`relay_host` is derived from the URL the workstation dials:

1. Take the host of the URL and write it in lower case. An IPv6 address keeps
   its square brackets and is not otherwise rewritten.
2. If the URL names a port, and that port is not the default of the URL's
   scheme, append `:` and the port in decimal without leading zeros. The
   default is 443 for `https` and `wss`, and 80 for `http` and `ws`.
3. Nothing else is part of it: not the scheme, not the path, not a query.

The relay's base URL and the WebSocket URL made from it give the same text,
so it does not matter which one a workstation starts from.

<!-- include: examples/relay/signing-hosts.txt -->
```text
URL                                 relay_host
https://relay.example               relay.example
wss://relay.example/v1/ws           relay.example
https://Relay.EXAMPLE               relay.example
https://relay.example:443           relay.example
wss://relay.example:443/v1/ws       relay.example
https://relay.example:8443          relay.example:8443
https://relay.example:80            relay.example:80
http://relay.example:80             relay.example
http://relay.example:443            relay.example:443
http://127.0.0.1:8787               127.0.0.1:8787
ws://127.0.0.1:8787/v1/ws           127.0.0.1:8787
http://127.0.0.1:08787              127.0.0.1:8787
http://LocalHost:8787               localhost:8787
ws://[::1]:8787/v1/ws               [::1]:8787
http://[::1]:80                     [::1]
https://[2001:DB8:0::1]             [2001:db8:0::1]
https://xn--bcher-kva.example       xn--bcher-kva.example
https://relay.example/base?x=1#top  relay.example
```

The URL has to be one this rule can read: scheme `https`, `wss`, `http` or
`ws` in lower case, a host as described in
[01-pairing.md](01-pairing.md#the-relay-url), an optional port from 1 to
65535, and no user name or password. A workstation MUST NOT dial a URL that
has no `relay_host`.

**The relay** verifies with its own name, which it gets in one of two ways:

- from its configured public URL, by the same rule. A relay behind a proxy
  or a load balancer MUST be configured this way, because the `Host` header
  it sees may not be what the workstation dialled;
- or from the `Host` header of the WebSocket request: lower-cased, with the
  port removed when it is the default of the scheme the relay is serving. A
  relay that serves plain HTTP on port 8787 and receives `Host:
  127.0.0.1:8787` uses `127.0.0.1:8787`; one that receives `Host:
  Relay.Example:80` uses `relay.example`.

The relay MUST NOT take the name from the `hello` frame or from anything else
the workstation can choose freely after seeing the challenge; the `Host`
header is acceptable only because a workstation that lies in it gains nothing
but a login to the relay it is already talking to.

Reference code: `latch_proto::relay::signing_host(url)`. A relay builds a URL
from its scheme and the `Host` header and calls the same function.
`vectors/relay-hello.json` lists URLs with the `relay_host` each one gives
(`signing_hosts`) and URLs that have none (`signing_host_rejections`).

The signing input does not include `protocol_version`, `identity_key` or
`client`.

### What the relay checks

The relay rebuilds the signing input from the nonce it sent, its own host name
and the `workstation_id` in the frame, and verifies `signature` with
`identity_key`. Verification is strict Ed25519: a key that is not 32 bytes is
refused as `key`; a signature that is not 64 bytes, is not in canonical form,
is made by a weak (small-order) key, or does not verify is refused as
`signature`.

A valid signature proves that the sender holds the private half of
`identity_key`. It does not by itself prove that `identity_key` belongs to
`workstation_id`. A relay that took any key for a known identifier would let
anyone take that identifier over, so a relay has to remember which key belongs
to which workstation. How a new workstation is first registered, and how an
identity key is replaced, is not defined by the code
([open-items.md](open-items.md#n-16-accounts-first-login-and-key-rotation)).

`vectors/relay-hello.json` holds one login and seven that MUST be refused,
and the list of relay URLs with the `relay_host` of each.

### `hello_ack` (relay to workstation)

<!-- include: examples/relay/hello_ack.json -->
```json
{
  "type": "hello_ack",
  "account_id": "acct_example",
  "tier": "example-tier",
  "quota": {
    "pushes_used": 41,
    "pushes_limit": 200,
    "period_ends_unix_ms": 1801440000000
  },
  "features": [
    "example_feature"
  ],
  "server_time_unix_ms": 1800000000000,
  "devices": [
    {
      "device_id": "dev_00000000000000000000000002",
      "auth_key": "iodf_x6zhFFXes1a_uQFRWVo3XyJ4JCGOgVXvHr0nxc"
    }
  ]
}
```

| Field | Value |
|:--|:--|
| `account_id` | The account the workstation belongs to. Opaque |
| `tier` | Name of the account's plan. Opaque text |
| `quota` | See [Quotas](#quotas) |
| `features` | Names of features switched on for the account. A workstation MUST ignore names it does not know |
| `server_time_unix_ms` | The relay's clock |
| `devices` | The devices the relay has registered for this workstation: identifier and request key. The workstation's own list of paired devices is the one that decides whom it trusts; this list only tells it what the relay will deliver to |

All six fields are required.

## Pairing frames

The flow is in [01-pairing.md](01-pairing.md).

### `pair.init` (workstation to relay)

Asks for a single-use pairing slot.

<!-- include: examples/relay/pair.init.json -->
```json
{
  "type": "pair.init",
  "request_id": "req_1"
}
```

`request_id` is any text the workstation chooses; the relay copies it into its
answer.

### `pair.slot` (relay to workstation)

<!-- include: examples/relay/pair.slot.json -->
```json
{
  "type": "pair.slot",
  "request_id": "req_1",
  "slot_id": "slot_00000000000000000000000003",
  "expires_at_unix_ms": 1800000300000
}
```

`slot_id` goes into the pairing link and into the Noise prologue. After
`expires_at_unix_ms` the relay no longer accepts a phone for the slot.

### `pair.completed` (relay to workstation)

A phone answered the slot.

<!-- include: examples/relay/pair.completed.json -->
```json
{
  "type": "pair.completed",
  "slot_id": "slot_00000000000000000000000003",
  "device": {
    "device_id": "dev_00000000000000000000000002",
    "auth_key": "iodf_x6zhFFXes1a_uQFRWVo3XyJ4JCGOgVXvHr0nxc"
  },
  "handshake": "UKYUCbHd0DJemxa3AOcZ6XcsBwALG9d4bpB8ZT0gSV3Q8bLKnS01daW9NOo7ugykUfjuPsMXjycg7WTSfhwt7QXxQVXIqCSysIa5kI5hmEFdinjqDvL4SvA5-OVqD22MMEccU9uZZVJ2WLflZ2Tu1ORzIVunFlm6MqScgJx5tkG7bq3umxD35ErMcu57We9FlLS-EGk7U6GRY09drMJGE_Dqjn_44OtAXKcMbj_Gf0futJl7fAKvmRT6UNewYDJonOmgRb6_-T0dbaVqOQakBdIT5fh3J54nYGjDQzIGELYiyI1yWiLHTUw6zsQ57yVcd7QqakLn7PdCD13toUItkrKWa3mfV5gEjmlOEWuXJwMFarIv2yM-XUAl_6bY6K-UMfGe7RX2S6lNtF40yU0QEZcvV_4jXnz7RecKgxKrIoV46Jwgio3QZRIpDkBFaABeUrmuYRCJZkFIGEk6dY9AD31RloJtRQoqVl1POkcNYzdk0M32YN2YBw0iHaWq0QEs0dZs3_Nq8_PWcXY6MuJp1yjyUac8Z7YsJcfojrau12Ezir5BAMTM3AagKt1NPuSB-JfVUEX5QCCHY1m0JELEGRxCxnIHff0Xhg-ecWeCHN57K0J4Ul8"
}
```

| Field | Value |
|:--|:--|
| `slot_id` | The slot |
| `device` | The device as the phone described it to the relay, in clear: `device_id` and `auth_key`. Not authenticated; see [01-pairing.md](01-pairing.md#the-relays-part) |
| `handshake` | The Noise handshake message, base64url |

### `pair.accept` and `pair.reject` (workstation to relay)

Sent after the user compared the codes.

<!-- include: examples/relay/pair.accept.json -->
```json
{
  "type": "pair.accept",
  "slot_id": "slot_00000000000000000000000003",
  "device": {
    "device_id": "dev_00000000000000000000000002",
    "auth_key": "iodf_x6zhFFXes1a_uQFRWVo3XyJ4JCGOgVXvHr0nxc"
  }
}
```

<!-- include: examples/relay/pair.reject.json -->
```json
{
  "type": "pair.reject",
  "slot_id": "slot_00000000000000000000000003"
}
```

On `pair.accept` the relay registers `device` for the workstation: from then
on it delivers events to that device. `pair.reject` ends the attempt; the
relay is expected to forget the device.

The types define no reply to either frame other than `error`.

## Event frames

### `event.send` (workstation to relay)

<!-- include: examples/relay/event.send.json -->
```json
{
  "type": "event.send",
  "event_id": "evt_00000000000000000000000004",
  "kind": "alert",
  "urgency": "high",
  "expires_at_unix_ms": 1800001800000,
  "deliveries": [
    {
      "device_id": "dev_00000000000000000000000002",
      "ciphertext": "AQEAAAAAAAAAAAAAAAABcHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHD32Jxv0oOO0BqqLvaOaHk3Dehk0JfRdU3hpdoM2AXWVFMMxYuv3UiEd-KJxCHV7J2peVNp5mxutjPUiK0ZOWN7WHeLOuq87OjFJhg8K5LgspZcldEgeeFIrqxhpm-_czsYqcea5oFOVU_On3CFAamAinB21vDhkDbx3CGO3xExU3y3yyumRQ5keg4rT8iZHLB1_hK16kYp377LpVCMyyeS64QGJKPmM7EKSGftETTy9kU6MOmmHT__zZ71gwhf2jFuCpo0NYGlTFpxzlwEOQ4cGXi7qh6yjRuBWRJOsvoqZeb3sYxj67Ixua488ICO0IQSD3h0m36jQR2y8mxuS6Nz8O7XTyewPIs20Xld5vpfix2ilWQZj9KZE061Ings_FRvdHy_-I42kvZmM_66Jb3T57MYrhygoLRWXcRTUzCG8jomEkiFw5nJMogXgIR4HIXCcdY-XFqrjYm3ZicnM1IWqi3jucHaUphxCa1KP5zO2HhqQmfb0QPQ6g6ybYI77ChwVu3hMjIGueZ_SnSifMOqgf4iGRA-JXi3u3eAJSRqP2OAtnWhWwEogoUdfoRJV6AnytEFO8Q4RariVn61oYEeMo_8ieBDalQlLI63sDz5RAei-rvcb1YPcsXZhMsnjxsgCXunsNWiHHF2MHcR03yAEWXyAlkTxT3V9-njeCKdurAffzRqj43ZYUWO4WP7IxYcbJmDwE_Dt12qtY49Wi5J2PcUqy2N8wYcGycIyXm7kpUcjRBb2WiyaCWsJo7O3QFw3UAhs3bU0xZxt0gpYpVSv9Egepzt_7iQlxiqWz7sqEZbTUKUqemFLuL4gyr7Kap-B9W6TqoQwEtTpofKIQRLDjmM8HFRw7fuiQvEhmKXjzuT0WNqwwTp9-StIs7Ur9fxV-q1C_rPV_WrUbFV4etrIhztGSHruWYFe3nvCSj53aZSK2TMwUqyFwpJBz3cNZbW1H6v3KeNfw3Z-CgXo5voX03EXoX0RPxFYA81gYKT811zaudamf2ye6opPjP5vOXe6XREJGMQFxl__z8aeTVo3PJx2Q9eiDDC_NMJTt2MA7y7XlcmG9r4TCze1sedB5lqTtISHh87mouUmeojFmWhgDh4Fj25uTETc3HHPRIsHRl6_wXtpd7jLuXhZ_CTceuimMczQBRcfCiUvyis0ayQQspjuG_ABOHGd0fM4NRlBzDDhAB_SSROj5JYT5Oz76DZC1vvfYTdUJFbWFX5ZWu30P2xu4LlQQNbo4rynWjx9DrjNrJ7z-Rhp-rA5JkHrofAai3wX2xX-AeXtT16WtGhZffPL-uJ9bMKA2-M5FlhdZBq18NDkPwoidyvM2Ihs7G6iQgRJ_jJjAUVlBoSly_FhtFzop0qVaU3HCYkttvQg"
    }
  ],
  "live_activity": {
    "status": "waiting_for_you",
    "pending_count": 1,
    "running_count": 2,
    "oldest_expires_at_unix_ms": 1800001800000
  }
}
```

| Field | Required | Value |
|:--|:--|:--|
| `event_id` | yes | The event's identifier. It is also inside the encrypted event; the relay sees this copy |
| `kind` | yes | How to deliver: `alert` (a visible notification), `background` (a silent push, for example to clear a resolved event) or `live_activity` (a Live Activity update only) |
| `urgency` | yes | `low`, `normal`, `high` or `critical`. A hint for the relay's choice of push priority. The mapping is relay policy |
| `expires_at_unix_ms` | yes | When the event stops being useful. The relay is expected not to deliver it after this time |
| `deliveries` | yes | One entry per device: `device_id` and `ciphertext`, an envelope ([03-envelope.md](03-envelope.md)) in base64url. Each device has its own session, so the same event is encrypted once per device |
| `live_activity` | no | Cleartext state for a Live Activity. See [05-phone-api.md](05-phone-api.md#live-activity-state-is-cleartext) for the strict limits on what it may hold |

The plaintext of each envelope is a `WorkstationMessage`
([05-phone-api.md](05-phone-api.md#messages-inside-envelopes)).

### `event.accepted` (relay to workstation)

The relay took the event for delivery.

<!-- include: examples/relay/event.accepted.json -->
```json
{
  "type": "event.accepted",
  "event_id": "evt_00000000000000000000000004",
  "quota": {
    "pushes_used": 41,
    "pushes_limit": 200,
    "period_ends_unix_ms": 1801440000000
  }
}
```

This says the relay accepted the event, not that a phone received it. A relay
that refuses an event is expected to send `error` with `reference` set to the
event identifier.

### `decision` (relay to workstation)

A phone answered an event.

<!-- include: examples/relay/decision.json -->
```json
{
  "type": "decision",
  "event_id": "evt_00000000000000000000000004",
  "device_id": "dev_00000000000000000000000002",
  "ciphertext": "AQEBAAAAAAAAAAAAAAAAkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanGPG50onSrdLoVr39DFftyHDcCvObSGMuKflYR2njyW3zTQ_OcwKkNaPrUUCmW-njsG0zJ3Z0-h9bgV43fYeAlx30QVaZYTiWZyCa34JS2q4F9LHgtQWGWKN87qceMICYeBsk3dp_44QPDhzU9652awSLrxGGy0pm5iW3XQlbuH3lmLKSGA9OCrQMYWFjC4MWLzEDeM-gIHo2_ltyJJnk4Df0xfjiO2WIyR08Vrr40O-eB2J80ayyPHtRYm1TakzQsgw3NoCtT2YWWLXqdPm3skBqMFZqLazblmFAEWbu6WnPLxUYPEYP8infj60HTgEp7cRQxcB2S48aw_oEs5ROFpalHxgS3z01kP1zz-ukp52V--zlUqXgSgnfU1dsFje5iynx2rGa1Dk9a3tMS38nc8s79lir6XqDe8z8y_MamGk5clyEZA5OEbtYUx497pwTUSEVChmCgoJCd3k9e8bAh4FTs8MDiNXXiw3jEGTepVi2R0WOvtncoFvytiqvDEcZWKyFt0FBgXprB3Jwcp4UYXpj781d-m-Vts3zNNDwXaPKHZLRjFRpk42oxw9lbzFtdtrE7gCD1ClcfWpU7iMxi8O6iVDf5UftIEIxB4FpkuJtbKheQvs88qey6KUZDeu0F8dIrLsryg13T-pgfR3dz3Nk6feIZswd_EA5eajOXtALGG_HzWJOYyMrOxiX5vS6IH8HVhUab029u9gUu9MPnVDkZBImcLMvP2Q-u7N1RO6CH5l75AdWd1m-VO4WnvGO8vOL898YCZQNVRnHEAXjyeHLBPW7xIqEImXPh963YMlgae5JUSULEJ66qsv_sGjONxIxF3T2uXqMnjyczsQcEa-NevtYbUjgLD8WlDPXs3Jl-TwLwzN5o-4ky4jgBgulCB3OlRRSRuOxKfIN9vZJiXLFKYcRC2mUi6SoN75cxW6IiyF6ltGCeU1LezHaGRCfajn315qR3qqTsRitx4ShOWIHOYPxSM5ZVUjQ5BFzOVDVVkpRwsSnNYnWPzNZny5uJ-AHnMKDzm5zSAy47Vtu6NxH-B5jv0UU1HKBdbwkeHQoXgns9UG3A8SV-QQmIYKHKc9mnO911bxV6qLjR2EzrSAtYjwjFHMpcI-HFajcUKdriQ6Qt1HkmNUBvBiFwu_Y2NaJ-E-aZHbqFOtzvvckN90tEjjtlT2ZI2y883wN7Zh20Buw4jfgePu9CfhNf5EAyP804cPBTNtaQDOLxH1CTdqZjggElMRlh-heQ9v3zAUz4nhtHHF6TUHejRzW-wHirvPFFuN4LFqxAlorFHvR6HfLH7zZKI5PZmtgku-rT0l47IlUgs-H3zwSnXx2mF05Wj17QPdriBwQiRv1kIA6ZJ4Y4kFkM9MpmlZaZ51JgHk"
}
```

| Field | Value |
|:--|:--|
| `event_id` | The event the phone says it answered. Chosen by the phone in its request path; not authenticated |
| `device_id` | The device whose signed request carried the envelope. The relay knows this from the request signature |
| `ciphertext` | An envelope holding a `PhoneMessage`, base64url |

The workstation opens the envelope with its session for `device_id` and then
applies every check in [04-decisions.md](04-decisions.md). The outer `event_id`
is only a hint; the signed decision names its own event.

### `event.resolved` (workstation to relay)

The event was decided. The relay clears it on every device that received it.

<!-- include: examples/relay/event.resolved.json -->
```json
{
  "type": "event.resolved",
  "event_id": "evt_00000000000000000000000004"
}
```

## Blob frames

A diff too large for an event is encrypted separately and stored on the relay
([03-envelope.md](03-envelope.md#blobs)).

### `blob.request` (workstation to relay)

<!-- include: examples/relay/blob.request.json -->
```json
{
  "type": "blob.request",
  "request_id": "req_2",
  "size": 134,
  "ciphertext_sha256": "0c287d83667ec4adea22441298063ac39b32e437a2dc509fe4e79d1b86b9dd86"
}
```

| Field | Value |
|:--|:--|
| `request_id` | Any text; copied into the answer |
| `size` | Size of the encrypted blob in bytes: nonce, ciphertext and tag. At most 5,000,000 (`latch_proto::event::BLOB_MAX_BYTES`); a relay MUST accept a blob of that size and MAY refuse a larger one with `too_large` |
| `ciphertext_sha256` | SHA-256 of the encrypted blob, hex |

### `blob.ticket` (relay to workstation)

<!-- include: examples/relay/blob.ticket.json -->
```json
{
  "type": "blob.ticket",
  "request_id": "req_2",
  "blob_id": "blob_00000000000000000000000005",
  "upload_url": "https://relay.example/v1/blobs/blob_00000000000000000000000005",
  "expires_at_unix_ms": 1800000600000
}
```

The workstation uploads the encrypted blob to `upload_url` before
`expires_at_unix_ms`, then refers to it by `blob_id` inside an event. A phone
downloads it with `GET /v1/blobs/{blob_id}`
([05-phone-api.md](05-phone-api.md#get-v1blobsblob_id)). The upload request
itself (method, headers, how it is authorised) is not defined yet
([open-items.md](open-items.md#n-6-blobs-associated-data-upload-and-download)).

## Device frames

### `device.revoke` (workstation to relay)

<!-- include: examples/relay/device.revoke.json -->
```json
{
  "type": "device.revoke",
  "device_id": "dev_00000000000000000000000002"
}
```

Tells the relay to stop serving the device. The code does not list what the
relay deletes; a relay SHOULD delete the device's push tokens, its queued
events and its request key. The workstation also deletes its own session and
keys for the device. That local step is what makes revocation effective,
because the workstation is the one that verifies decisions.

### `device.revoked` (relay to workstation)

<!-- include: examples/relay/device.revoked.json -->
```json
{
  "type": "device.revoked",
  "device_id": "dev_00000000000000000000000002"
}
```

The relay no longer serves the device. The code does not say whether this
frame is only the answer to `device.revoke` or may also arrive unprompted (for
example when the account owner disables a device elsewhere). A workstation
SHOULD accept it at any time and stop sending to that device. The relay cannot
make the workstation trust or distrust a decision key.

## Quotas

<!-- include: examples/relay/quota.update.json -->
```json
{
  "type": "quota.update",
  "tier": "example-tier",
  "quota": {
    "pushes_used": 200,
    "pushes_limit": 200,
    "period_ends_unix_ms": 1801440000000
  },
  "features": [
    "example_feature"
  ]
}
```

The `quota` object appears in `hello_ack`, `event.accepted` and `quota.update`.

| Field | Required | Value |
|:--|:--|:--|
| `pushes_used` | yes | Pushes counted in the current period |
| `pushes_limit` | no | The limit for the period. Missing means no limit |
| `period_ends_unix_ms` | yes | When the count starts again |

`quota.update` may arrive at any time and replaces what `hello_ack` said about
`tier`, `quota` and `features`.

When the quota is used up the relay is expected to refuse `event.send` with
the error code `quota_exceeded`. The workstation then stops asking the phone
and lets the agent's own prompt decide (the local verdict `ask` with
`decided_by: quota`, [06-local.md](06-local.md)). What counts as one push is
relay policy
([open-items.md](open-items.md#n-12-relay-policy-with-no-numbers)).

## Errors

<!-- include: examples/relay/error.json -->
```json
{
  "type": "error",
  "code": "quota_exceeded",
  "message": "push quota for this period is used up",
  "reference": "evt_00000000000000000000000004"
}
```

| Field | Required | Value |
|:--|:--|:--|
| `code` | yes | One of the codes below |
| `message` | yes | Text for logs. Not for parsing |
| `reference` | no | The `request_id`, `event_id` or `slot_id` the error is about |

| Code | Meaning |
|:--|:--|
| `bad_request` | The frame could not be read or a field is invalid |
| `unauthorized` | The login signature did not verify, or a frame needs a login that has not happened |
| `unsupported_version` | `protocol_version` is not one the relay accepts |
| `not_found` | The slot, event, device or blob named does not exist |
| `expired` | The slot, ticket or event named is past its time |
| `quota_exceeded` | The account's push quota is used up |
| `rate_limited` | Too many requests; try again later |
| `too_large` | A frame, an envelope or a blob is over the relay's limit |
| `internal` | The relay failed |

The code defines these names and nothing more: no frame is bound to a
particular code, and no code says whether the connection stays open. The
meanings above follow the names. The same codes are used in the body of a
refused phone request, where each has a fixed HTTP status
([05-phone-api.md](05-phone-api.md#errors)).

The error codes are an open enumeration
([00-conventions.md](00-conventions.md#open-enumerations)). A workstation
that receives a code it does not know treats what `reference` names as
refused and assumes nothing about why. It does not read the code as "later":
only `rate_limited` and `internal` leave open whether a frame will be taken
([03-envelope.md](03-envelope.md#when-to-commit)).

## Keep-alive

<!-- include: examples/relay/ping.json -->
```json
{
  "type": "ping",
  "t": 1800000000000
}
```

<!-- include: examples/relay/pong.json -->
```json
{
  "type": "pong",
  "t": 1800000000000
}
```

The workstation sends `ping` with a number `t`; the relay answers `pong`. The
examples use the sender's clock in milliseconds and echo it. The code does not
say what `t` means, whether the relay echoes it, or how often to ping.

## Summary of frames

| `type` | From | Purpose |
|:--|:--|:--|
| `challenge` | relay | Opens the login |
| `hello` | workstation | Answers the challenge |
| `hello_ack` | relay | Login accepted; account, quota, devices |
| `pair.init` | workstation | Ask for a pairing slot |
| `pair.slot` | relay | The slot |
| `pair.completed` | relay | A phone answered the slot |
| `pair.accept` | workstation | Register the device |
| `pair.reject` | workstation | Drop the pairing attempt |
| `event.send` | workstation | Deliver an encrypted event |
| `event.accepted` | relay | The event was taken for delivery |
| `decision` | relay | A phone's encrypted answer |
| `event.resolved` | workstation | Clear the event on every device |
| `blob.request` | workstation | Ask where to upload an encrypted blob |
| `blob.ticket` | relay | Where to upload it |
| `device.revoke` | workstation | Drop a device |
| `device.revoked` | relay | A device was dropped |
| `quota.update` | relay | New quota or features |
| `error` | relay | A frame was refused |
| `ping` | workstation | Keep-alive |
| `pong` | relay | Answer to `ping` |

The frame types are open enumerations in both directions
([00-conventions.md](00-conventions.md#open-enumerations)):

- A workstation that receives a frame whose `type` it does not know ignores
  it, notes the type in its log and keeps the connection.
- A relay that receives a frame whose `type` it does not know does not act
  on it and keeps the connection. It answers with an `error` frame of code
  `bad_request` and no `reference`.
- A frame of a known `type` that cannot be read (a field is missing or has
  the wrong form) is a broken frame. The relay answers `bad_request`; the
  workstation ignores it, except that an `error` frame it cannot read in
  full still refuses what its `reference` names.
