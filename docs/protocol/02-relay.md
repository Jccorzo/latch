# 2. The workstation's connection to the relay

The workstation keeps one outbound WebSocket to the relay. Everything the
workstation and the relay say to each other travels on it.

Reference code: `latch_proto::relay`. Schemas: `schemas/workstation-frame.json`,
`schemas/relay-frame.json`. Vectors: `vectors/relay-hello.json`.

## Transport

- The WebSocket address is `<relay>/v1/ws?workstation_id=<id>`, where
  `<relay>` is the relay's base URL with `https` read as `wss` (and `http` as
  `ws`, for development) and `<id>` is the workstation's identifier. See
  [The WebSocket address](#the-websocket-address).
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

## The WebSocket address

```text
/v1/ws?workstation_id=wks_00000000000000000000000001
```

The address names the workstation, so that a relay can decide where a
connection is handled before any frame arrives: a relay that keeps one unit
of state per workstation has to choose it while it answers the request that
opens the WebSocket.

**Writing it.** The workstation writes its identifier as it is. An identifier
([00-conventions.md](00-conventions.md#identifiers)) has no character that
needs escaping in a query. The workstation sends no other parameter.

**Reading it.** The relay reads the query, which is the text after the first
`?`, as it arrived and **without decoding anything**:

1. Split it at every `&` into pairs. Split a pair at its first `=` into a
   name and a value; a pair without `=` is a name with an empty value.
2. Exactly one pair MUST have the name `workstation_id`. The name is compared
   as written, letter case included.
3. Its value, as written, MUST be an identifier: 1 to 64 characters from
   `A-Z a-z 0-9 _ - .`, and not `.` or `..`. `%` and `+` are not such
   characters, so an escaped value is refused and not decoded.
4. Pairs with any other name are ignored.

A request whose address fails these rules is refused with HTTP status 400
and the body of a refused phone request, code `bad_request`
([05-phone-api.md](05-phone-api.md#errors)). The relay opens no WebSocket for
it.

<!-- include: examples/relay/websocket-addresses.txt -->
```text
path and query                                                          workstation
/v1/ws?workstation_id=wks_00000000000000000000000001                    wks_00000000000000000000000001
/v1/ws?workstation_id=wks_A-b.9                                         wks_A-b.9
/v1/ws?workstation_id=wks_00000000000000000000000001&trace=1            wks_00000000000000000000000001
/v1/ws?trace=1&workstation_id=wks_1                                     wks_1
/v1/ws?Workstation_ID=wks_2&workstation_id=wks_1&workstation_id2=wks_3  wks_1
/v1/ws?workstation_id=wks_1&                                            wks_1
/v1/ws                                                                  refused: No query.
/v1/ws?                                                                 refused: An empty query.
/v1/ws?trace=1                                                          refused: No workstation_id.
/v1/ws?workstation_id                                                   refused: The name without a value.
/v1/ws?workstation_id=                                                  refused: An empty value.
/v1/ws?Workstation_Id=wks_1                                             refused: The name in another letter case.
/v1/ws?workstation_id=wks_1&workstation_id=wks_1                        refused: Given twice with the same value.
/v1/ws?workstation_id=wks_1&workstation_id=wks_2                        refused: Given twice with two values.
/v1/ws?workstation_id=wks%5F1                                           refused: A percent escape. Nothing is decoded.
/v1/ws?workstation_id=wks+1                                             refused: A plus sign.
/v1/ws?workstation_id=wks/1                                             refused: A slash.
/v1/ws?workstation_id=.                                                 refused: A single dot.
/v1/ws?workstation_id=..                                                refused: Two dots.
/v1/ws?workstation_id=wks_1=x                                           refused: A second equals sign.
/v1/ws?workstation_id=wks_1;x=1                                         refused: A semicolon is not a separator.
/v1/ws?workstation_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...            refused: 65 characters.
/v1/ws?workstation%5Fid=wks_1                                           refused: An escaped name is another name.
```

**What it is worth.** The name in the address is a claim: nobody has shown a
key yet. Until a `hello` for the same workstation has been verified, a relay
MUST NOT do anything with it but decide where the connection is handled. In
particular, opening a WebSocket at a workstation's address, with or without a
`hello`, MUST NOT close, replace or otherwise disturb a connection of that
workstation that is logged in, and MUST NOT cause anything to be sent that is
meant for that workstation. A relay SHOULD limit how many connections without
a verified `hello` it keeps for one name, and how many names one network
address may open, since anyone can write this address.

**The address and the login.** The path and the query are **not** part of
[the login signing input](#the-login-signing-input). They do not need to be:
the signing input holds the workstation identifier itself, and the relay
compares the two. After the `challenge`, the `workstation_id` of `hello` MUST
equal the one in the address, byte for byte. If it does not, the relay:

1. answers with an `error` frame, code `bad_request`;
2. closes the WebSocket with close code **4001**;
3. does this whether or not the signature of the `hello` verifies, and before
   it looks at the signature, so that the answer says nothing about which
   workstations exist or which keys they have.

The same `hello` would be accepted at the address of the workstation it
names. A workstation that gets this answer has a fault of its own to report:
it does not happen to a client that writes the address from the identifier
it signs with. Close code 4001 is the only close code this protocol defines.

Reference code: `latch_proto::relay::websocket_path` writes the path and
query, and `workstation_id_from_query` reads it; `CLOSE_WORKSTATION_MISMATCH`
is the close code. `vectors/relay-hello.json` has addresses that name a
workstation (`websocket_addresses`), addresses a relay refuses
(`websocket_address_rejections`), and pairs of an address and a `hello` that
do not agree (`websocket_hello_mismatches`).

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
| `workstation_id` | yes | The workstation's identifier. It MUST be the one in [the WebSocket address](#the-websocket-address) |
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
   The `workstation_id` in the query of the WebSocket address is therefore
   not signed as part of the address. It is signed as the third field of the
   signing input, and the relay checks that the two are equal
   ([The WebSocket address](#the-websocket-address)).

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

In this order:

1. `protocol_version` is one the relay accepts, or the answer is `error`,
   code `unsupported_version`.
2. `workstation_id` equals the one in the WebSocket address, or the answer
   is `error`, code `bad_request`, and close code 4001
   ([The WebSocket address](#the-websocket-address)).
3. The signature verifies, or the answer is `error`, code `unauthorized`.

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
the list of relay URLs with the `relay_host` of each, and the WebSocket
addresses of [The WebSocket address](#the-websocket-address).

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
    "decision_ack",
    "results",
    "messages",
    "commands",
    "live_activity",
    "example_feature"
  ],
  "server_time_unix_ms": 1800000000000,
  "devices": [
    {
      "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
      "auth_key": "iodf_x6zhFFXes1a_uQFRWVo3XyJ4JCGOgVXvHr0nxc"
    }
  ],
  "backlog": 2
}
```

| Field | Value |
|:--|:--|
| `account_id` | The account the workstation belongs to. Opaque |
| `tier` | Name of the account's plan. Opaque text |
| `quota` | See [Quotas](#quotas) |
| `features` | Names of features: what this relay can do ([Features of a relay](#features-of-a-relay)), and what is switched on for the account. A workstation MUST ignore names it does not know |
| `server_time_unix_ms` | The relay's clock. When it is more than five minutes away from the workstation's (`MAX_CLOCK_SKEW_MS`), the reference workstation says so in its log and in `latch status`: what one side sends can count as `expired` on the other |
| `devices` | The devices the relay has registered for this workstation: identifier and request key. The workstation's own list of paired devices is the one that decides whom it trusts; this list only tells it what the relay will deliver to |
| `backlog` | How many stored decisions and messages of phones the relay sends right after this frame ([What a relay sends again after a login](#what-a-relay-sends-again-after-a-login)). Left out when there is none, which means 0 |

All fields but `backlog` are required.

### Features of a relay

A relay answers a frame whose type it does not know with `bad_request`. So
that a workstation need not try, `hello_ack` names what the relay can do:

| Name in `features` | The relay |
|:--|:--|
| `decision_ack` | stores decisions, numbers them (`seq` in the `decision` frame), delivers them again and takes `decision.ack` |
| `results` | takes `event.resolved` with `deliveries` and hands them to the devices |
| `messages` | takes `message.send` |
| `commands` | takes messages of phones ([05-phone-api.md](05-phone-api.md#post-v1devicesdevice_idmessages)), passes them on as `message` frames and takes `message.ack` |
| `live_activity` | takes `live_activity.update`, says with `live_activity.wanted` which devices want the card, and hands the states out ([below](#the-card-on-a-phones-lock-screen)) |

A workstation MUST NOT send `decision.ack`, `message.send`, `message.ack`,
`live_activity.update` or an `event.resolved` with `deliveries` to a relay
whose last `hello_ack` did not name the feature. `quota.update` also carries `features`; the names in
the table above are read from `hello_ack` only.

The reference workstation behaves like this with a relay that lacks one:

- Without `decision_ack` it acts on decisions and acknowledges none.
- Without `results` it sends `event.resolved` alone, and a phone learns that
  the event is over and not how it ended.
- Without `messages` it sends the result of a refused decision, while the
  event still waits, as an `event.send` of kind `background` with an event
  identifier of its own. A result that says an event is over is not sent.
- Without `live_activity` it says nothing about its agents, and no phone
  shows a card for it.

A feature is a promise for as long as the connection lasts. A relay that
names one implements all of it. A relay that names `commands` MUST name
`messages` too: without it the workstation could not tell a phone what became
of its stop.

### What a relay sends again after a login

Directly after `hello_ack`, before any other `decision` or `message` frame,
a relay sends every decision and every message of a phone that the
workstation has not acknowledged, **in the order in which they arrived at
the relay, decisions and messages together**. `backlog` says how many frames
that is. Frames of other types may come in between and are not counted.

The order and the number are there for one case. A user approves an action
while the workstation is offline, thinks again and stops the agent. After
the login the approval comes first, and a workstation that acted on it at
once would let the action run a moment before it read the stop. So:

- With a relay that names `commands`, a workstation MUST read all `backlog`
  frames before it lets an action run because of one of them. The reference
  workstation carries out a stop the moment it reads it, and looks at the
  decisions only after the last announced frame, oldest first. A decision for
  a request that a stop has ended is then answered `too_late`.
- A new request of an agent that comes in while the frames are still
  arriving waits for them, for two seconds at the most and never for more
  than a tenth of the time the request may take. Then it is judged without
  them. A workstation without a connection to a relay does not wait at all
  ([open-items.md](open-items.md#c-22-to-confirm-what-a-stop-can-and-cannot-overtake)).
- When the connection ends before the last announced frame, the decisions
  that came are dropped without an acknowledgement. They come again after
  the next login. When no frame comes for 30 seconds, the reference
  workstation ends the connection itself, with the same effect.
- A `decision` or `message` frame that the workstation cannot read counts as
  one of the announced frames. It may have been a stop, and the workstation
  carries out the older approvals all the same: one broken frame would block
  every answer for as long as the relay delivers it, and no waiting makes it
  readable. The frame is not acknowledged. If it was a stop, its phone gets
  no result and says so
  ([04-decisions.md](04-decisions.md#when-no-result-comes)).

**A backlog that never ends has a limit in time.** The number can be wrong,
through a fault or on purpose, and a workstation that waited for ever would
carry out nothing and tell nobody. The reference workstation adds up how long
its connections lasted while announced frames were missing. When that is two
minutes, it looks at the held decisions, oldest first, although a stop may be
missing:

- One that lets the action run (the column "Lets the action run" in
  [04-decisions.md](04-decisions.md#decision-kinds)) is not carried out.
  When nothing else is wrong with it, it is answered with the result
  `refused` and the reason `backlog_unfinished`
  ([04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision)).
- One that lets nothing run, such as `DENY` or `KILL`, counts: it is right
  whatever is missing.

It acknowledges both, and does the same at once with every decision that comes
on this connection before the last announced frame. A stop is carried out at
any time, also in the first two minutes.
`latch status` says what is wrong
([06-local.md](06-local.md#status)). Every new connection gets its 30
seconds again before decisions are refused on it, and after five minutes
without a frame the workstation starts one. The first complete backlog ends
all of this.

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

`request_id` is any text the workstation chooses, of 1 to 128 characters; the
relay copies it into its answer. A relay MAY refuse a frame with a longer one,
or with any other identifier of more than 128 characters, with `bad_request`,
and does not repeat the identifier then: a short frame could otherwise ask for
a very long answer.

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

A phone answered the slot. A relay that is not sure that the frame arrived may
send the same frame again.

<!-- include: examples/relay/pair.completed.json -->
```json
{
  "type": "pair.completed",
  "slot_id": "slot_00000000000000000000000003",
  "device": {
    "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
    "auth_key": "iodf_x6zhFFXes1a_uQFRWVo3XyJ4JCGOgVXvHr0nxc"
  },
  "handshake": "UKYUCbHd0DJemxa3AOcZ6XcsBwALG9d4bpB8ZT0gSV3Q8bLKnS01daW9NOo7ugykUfjuPsMXjycg7WTSfhwt7awrLGn87d3r8h3Dg9Js2tZdinjqDvL4SvA5-OVqD22MMEcUUoqRZQN-X7PjZTe40bUmJ1ivQFC4NveYitpgp0y_PP_niUvhhE2HJOIpXeFJlPqwCDsDV6aDLE1Y4ZYBRbm7ijG1tulKTaNdPXLcRV__75djOiWOxD7GRua6bwJm_ev1Vpjl6DArQYp7KC7eWsQ6uaNvSZgYV27kcUcZKKJvjZozaybPClluw4864jp2ZPYncFKB_oN3Y2zkvmINw6ShTm-8dbUyp3ZwJj3fZhYHS4Yl7CkZdWANpKjAq5iqaZ6U-Rq8I-YW6nsV8n9UB7U7KJctfiLwVOAOhgqpMJMlyNdTx56lSBR8FFp4dwYZdva5GXX-NmtbH1psfbZtE2sK3tJrAll0FCh1k1AOQm-8P_WdO94QbgTHkw"
}
```

| Field | Value |
|:--|:--|
| `slot_id` | The slot |
| `device` | The device as the phone described it to the relay, in clear: `device_id` and `auth_key`. Not authenticated; see [01-pairing.md](01-pairing.md#the-relays-part) |
| `handshake` | The Noise handshake message, base64url |

### `pair.reveal` (workstation to relay)

Sent after the workstation has read the handshake of `pair.completed`
and found it sound. It carries the value that the pairing link committed to
([01-pairing.md](01-pairing.md#the-six-digit-code)). The phone needs it
before it can show a code.

<!-- include: examples/relay/pair.reveal.json -->
```json
{
  "type": "pair.reveal",
  "slot_id": "slot_00000000000000000000000003",
  "value": "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws"
}
```

| Field | Value |
|:--|:--|
| `slot_id` | The slot |
| `value` | The reveal value: exactly 32 bytes, base64url |

The frame may be lost with a connection. So the workstation sends the same
frame again after every new login, and for every `pair.completed` that is the
same as the one it accepted, until the user has compared the codes. It does
not read the handshake a second time, and an answer that differs in any byte
gets no value.

The relay keeps `value` for the device that answered the slot, and returns it
to that device, byte for byte, as `pairing_reveal` in every answer to
`GET /v1/devices/{device_id}/events`
([05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq)). It
MUST do so at least until the pairing is accepted or rejected. It MAY keep
returning it afterwards; the reference relay does. It gives the value to no
other device.

| Case | Answer |
|:--|:--|
| The slot does not exist, is past its time, was accepted or rejected, or belongs to another workstation | `error`, code `not_found` |
| No phone has answered the slot | `error`, code `bad_request` |
| `value` is not exactly 32 bytes | `error`, code `bad_request` |
| The same value was already sent for the slot | Nothing: the frame changes nothing, so a workstation that is not sure its frame arrived may send it again |
| Another value was already sent for the slot | `error`, code `bad_request`. The first value stays |

The frame has no reply other than `error`.

The relay cannot check the value: it never sees the pairing link, and so
does not know the commitment. A relay that hands the phone another value, or
none, stops the pairing and gains nothing: the phone checks the value against
its link before it shows a code.

### `pair.accept` and `pair.reject` (workstation to relay)

Sent after the user compared the codes.

<!-- include: examples/relay/pair.accept.json -->
```json
{
  "type": "pair.accept",
  "slot_id": "slot_00000000000000000000000003",
  "device": {
    "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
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

The `device` in `pair.accept` MUST be the one that answered the slot, with
the same `device_id` and the same `auth_key`, and its `device_id` MUST be the
identifier that its `auth_key` gives
([00-conventions.md](00-conventions.md#device-identifiers)). The relay
answers anything else with `error`, code `bad_request`, and registers
nothing. A device belongs to the one workstation that accepted it: a relay
MUST NOT let a second workstation send to, revoke or receive decisions from
that device identifier.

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
      "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
      "ciphertext": "AgEAUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAXBxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh81bfz_VsOHpoAox2J1kqaKlqEm4Q98qDfkJAfHubXXJgU58hFvdsp87_IRloneIgUUVAZ-WuWJGDsCqpUziBvdnKhEJcSNW2LdyrntPtz24JCo-R9ntEwJnzKj9ELJN4mK7qdOkbGJQupGXbjSs0RfFDzMDsSeNmKkZQjsc-dnYSDi88CpM7LuRX_5fNLWUHFud8R9SC9ILscg32Rkk-0xixyeFspEDxwt3Xw3QUm1Kcqq8nCQG30CvMc-BZ4ZN4AU9fNgS8keaPSRr2abOlExyeFMDBsfQLAtpzyZr63zf-0kWgNQ0x6rGE2h3BB5rG68MjgGV1EGlZKHLK2KhMqvoIaZAPC8gOJ5OUGb_c3nQdrtJJPlkOSBe_vZUzqU5JeQ-SGIgKoDqi2UymzgePmwbrriGhY1-8Q3yLA9WxyMJMMP3kNgkFEnDpZdUfKwV229d6EUZO-WYUyITTpXXHEZ9O11JAXvnDzYf5NrFkRJpr7Gy2m4unJ50v2SmT8dKsFLnQ8oU_AKxFCkB2_ypjBVqnV4Wq6-n3Eq__aiAoe-hKZTSc0oGCQbhYEex6bCWO8nyhWXn0xZXD0YO1yiEAOI02YHuJuiJd4tovvALRSKVQ0eSxnNjYGkoQLsa0SCvk7ukcyHKNQyd6GhLAm3zS9W0PakIJszHgeRgg9f5SB2b4hdmb3MLti1NPxaN8zWFy7afX2NTOyoWw4incWnEP_0U8J8GqgItZpXJ_ZwDNbMj8tqI79PF9Td9QVCei4FujFm_IDCJI0QRcfYmbNmm9Qosg0fJqFag791p0C4hA67f7oycU2UPDG_QjGYlRwcARAlrWur6eZqiBlvHRPrdn9oZsrkYWOAytbnmm9WdyUmNvxPVf6lu84dR94zUSub2d0Q0Tpv6LTS4yAG9myLRIeaolNtXr4dP8MZ5NnyQpZlocG71mFGL-bGK73BzwNFSJUNb4BerKoyMj-LiChczExs6z1OBkWcfZ-oryHI83C2wJem7cTWrqDGJhQkJK1oscQvaQM8ETFsLsQrYkcg9dnp-AliRD_CsRwswi2Tn8bYM9WoIje03l59bLN5cAL7Q24T-LL5sj3gXQGTElmun6XBRlSNq6wrZLNl-odU3uN35eHaemkJd_B3tyrtN6_uSXz1b7k6SFrHnyQmzTRJfztO-P35JevCqBPE8uVYVY6BBAeM3ZGGLAoit-tDGzaii1tA2Gv_SzaCIFUY6joYBSv6ZD0wVyMzwDdMDKGMPHuw36LHm6Kecsj0Wn1nBT3uW_G83D6NG55zXcnmfS87owPJENcTT97nuc2Hd7ck4oRZfKjpNigl7_wyEOypa8Fsl_BAyNxp3rDDk_jlpIzkGEo3YtxmYSZCid_jpZDDjJH94w91PtlpdwDdtZ_DQxr5bKqX-zNpLotdQr65GfORhk8U8jSLKfzbtw1GSHht0tOmn6aeKJGBe_lbbMLyJTf5JmYAesy8Eemi7TOBnOcHhutIJeshA7ZYtTRW0Nv6lAMX-kwnTMP93p_CQoPcz_H9Gsl211Z9xfGjtbjmX3tb2BT7keWqic1g5R_u9OdzwiESo0lQA8WPVFAoggam7keIiAef2OYZ8K_c_OVjl9WsPyP_-SkTlGhuQ12BsPdiNp1woJa-jLrwqTJacobHLwu-dduNDccENPW76UMD8HWkSd4BaVaVb9sh3YQZhhdZ9UPTlmGa8twWWNiFKGArZ5FhDUybbxA2Ws004V_9eg4T1ypzZkksSADfTyFYStZo798K5c1QH4-RPx7LqBy2TuGCZ8Cy-L3nbOooRR5I4PXp3td7XPnsi_7Plh9jV9Ud5esY3J1oqxsGVPXll4DBhlEzZ31uHzAVSTmcFTaArNRVd3gGR5if2Nxi_2VCDLmER7ym6l_JP0gNTX8nUrrQsMZBehGc8Oc4zB68Ia78JlzR9Qi2X_yaxGiBR0ystVt7HjYE30_CkFLmXpDlBhivOA-kkgQlp92gT4ZJ1vRDBaiBj-C0pKhJC5aw52plo-fJmVZVZI6J2IBquW0_O_kG-dWn1L2YEi-XRUD63hkyj6hkEM7U"
    }
  ]
}
```

| Field | Required | Value |
|:--|:--|:--|
| `event_id` | yes | The event's identifier. It is also inside the encrypted event; the relay sees this copy |
| `kind` | yes | How to deliver: `alert` (a visible notification) or `background` (a silent push, for example to clear a resolved event) |
| `urgency` | yes | `low`, `normal`, `high` or `critical`. What the relay sets in the push for it is in [05-phone-api.md](05-phone-api.md#kind-and-urgency) |
| `expires_at_unix_ms` | yes | When the event stops being useful. The relay is expected not to deliver it after this time |
| `deliveries` | yes | One entry per device: `device_id` and `ciphertext`, an envelope ([03-envelope.md](03-envelope.md)) in base64url. Each device has its own session, so the same event is encrypted once per device. An envelope of at most 2631 bytes travels in its push ([05-phone-api.md](05-phone-api.md#size)) |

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

An `event.send` that comes again while the relay holds the event is accepted
again, and queued and counted once. **After `event.resolved` too, a relay
MUST answer the same frame as the first time**, with `event.accepted`, and
do nothing else, until the event's `expires_at_unix_ms` at least. This is the
case when the `event.accepted` was lost and the event ended before the
workstation logged in again: it sends the event again and then its end. A
relay that has forgotten the event would take it for a new one, with a second
alert and a second count. It MAY limit how many ended events it remembers, for
each workstation and never for all together. The reference relay remembers the
end of an event for 24 hours, and for longer when its expiry is further off.

### `decision` (relay to workstation)

A phone answered an event.

<!-- include: examples/relay/decision.json -->
```json
{
  "type": "decision",
  "event_id": "evt_00000000000000000000000004",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "seq": 17,
  "ciphertext": "AgEBUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAJCRkpOUlZaXmJmam5ydnp-goaKjpKWmp4nRqbZzFFYgY-Nv6ld3-NgwbDBNM2D42laMKNnZFqOoXPQyRXnbB7FGMZ56UPHmZHQfOp362ZHCuVROq-D3YEpa7UaOg3A3vKTFI-boDnvKufluRI_neOcUWIM-P-YqKd91m6NG_aC6VCH64ldYdVxnp_7OupBP2L-fBhdq47h_zNecFGE52xYFWmPbJ_qlKrEhicW2ufzViLhy96F1hbonTHTAXDWt_1HdJLTZsvrnCK-Ku6yMG_VQwRQoB1IDVLk0HggNu8LldtpRddnm41KFcKJb_v4Jxj6T6nSp-NEzD7W44xzZkoyiWGkHJyI_t3lYgnYU6z4QLJG3tfEhNADbcsoky8QL5B4mWWNKUyHmDFXuqestjpWRmf1u1m22RUsCPCUM3j2oi1PeX8qRZCn5QfTwNuhhJ2qOCOvwkrXgMYpSSAarto_sZdmrwCOJrhijHNnBxGl0TOTfuwuhCj76CzmxHI7-1hEsHlJv8mqcphywt17-x7qBP5bIUFh7hztsW_xIMuqMoBiLO3upsQxjNwTCWEQTIWO6WX33MredBmh9MJ8M1QXqbFTQSXXLX2EGGiMO80a4UmeoJNhECwHgtnYo8hAlZAxmr2c5dXUJa06xOierGXOoErYdAUcG3fFegI61BB89nmWTPsRsydBVJTzkfo9QXCc0c9FrCnINeHSptysaQUCMatp_pUV2BdJdwCdg59iRLm7NS2NaGbexFNSHuMUzo_GRwg2p4GpCm39fAA2XKpqXAVFpQETB2k8nMpufOtguIvqfPvjPwAXIOhGVEShw0CxXPUmw93V84bgjSFufDZa6uZa2xbDTayxzjJmQLsl3ZDgvUf_I5VzJPGu8yjZIGFoyz6f48eyxSYUeRk-yRDGxu35xIZpWBe2xxLh53BNaKgsYsTQiBdetlIcdZ1D-DsYxQKJVxDIxS5sc5m9PriNmHPmq6SuML4Q_fc9qVhXh2DkCmibe1xtkkYQ6bg8rgI7sgwu8zEDNIQ8sFFO9JrF17wM5dri97qeB0YfnHiaoqENny_WYyiQarfxrbMvtkoNrreR7EISfn97sP2H5693BlgMs5AkX92Vn1PWiqJ4XuSSqQsXCw90NXn-1mQ5bGnX-EivdQgqOm5UZ8plFyFDXUBTKdBISELxJ81f3lHS2tjOxbd7L9zG3fDa_L-k9mWCL776_YuTmn8b2ybIlhBZW1DRvttsit_LQgS3D-8Ms6cwGgOMpzG5h5n56ulxzZ_neCjg3mlwTrvNqEbHM5Y51xIx_hIY9OQZNf-lSwx-DvbPiKGWmiv26ClLGJ9Z_DCXmb3xPpKy4tSXFHSXnAOG30iQe2KML2j6spki4-MfPS9JP3NGQdIQT_POKMDs4TLhCAPgE53EU"
}
```

| Field | Value |
|:--|:--|
| `event_id` | The event the phone says it answered. Chosen by the phone in its request path; not authenticated |
| `device_id` | The device whose signed request carried the envelope. The relay knows this from the request signature |
| `seq` | The relay's number for this stored decision. `decision.ack` names it. The relay gives every decision of a workstation another number and never uses a number twice; the numbers grow, and may leave gaps. Left out by a relay that does not store decisions |
| `ciphertext` | An envelope holding a `PhoneMessage`, base64url |

The workstation opens the envelope with its session for `device_id` and then
applies every check in [04-decisions.md](04-decisions.md). The outer `event_id`
is only a hint; the signed decision names its own event.

**A relay stores a decision before it answers the phone**, and delivers it
until the workstation has it:

- The relay sends the `decision` frame at once when the workstation is
  connected.
- It sends the frame again, the same envelope under the same `seq`, **after
  every `hello_ack`**, whether or not an earlier connection was handed it. A
  frame written to a connection that broke may never have arrived, and the
  relay cannot tell. The order is in
  [What a relay sends again after a login](#what-a-relay-sends-again-after-a-login).
- It stops, and forgets the decision, at the first of: a `decision.ack` for
  it (below), `event.resolved` for its event, the event's expiry, and the
  revocation of the device that sent it.
- It holds **up to five different decisions** of one device for one event
  that are not acknowledged (`MAX_UNACKNOWLEDGED_DECISIONS`), each with a
  number of its own. One more is refused with 429 `rate_limited`
  ([05-phone-api.md](05-phone-api.md#post-v1eventsevent_iddecision)). The
  same envelope posted again is the same request again: it is taken (204)
  and is not stored or sent a second time, also when its delivery has ended.
  The relay remembers the envelope's hash for that, longer than the envelope
  ([05-phone-api.md](05-phone-api.md#post-v1eventsevent_iddecision)).

There is more than one because a user may answer twice before the
workstation has read the first answer: the first was refused, or was made
without the biometric check that the event needs. The workstation looks at
each. The first that passes every check decides
([04-decisions.md](04-decisions.md#two-checks-the-caller-must-make)).

### `decision.ack` (workstation to relay)

The workstation is done with a decision. The relay stops delivering it. Sent
only to a relay that names the feature `decision_ack`.

<!-- include: examples/relay/decision.ack.json -->
```json
{
  "type": "decision.ack",
  "seq": 17
}
```

| Field | Value |
|:--|:--|
| `seq` | The `seq` of the `decision` frame |

The acknowledgement says "do not deliver this again". It does **not** say
that the decision was accepted: the phone learns that from the workstation,
inside an envelope ([04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision)).

It names the number and not the event and the device: with several decisions
of one device for one event, those would not say which one the workstation
has read.

Rules for a workstation:

- It MUST acknowledge only after everything the decision changed for later is
  saved: the session state that opening the envelope moved, and what the
  decision granted or stopped beyond its event. A workstation that
  acknowledges first and then goes down has lost the decision.
- The event itself may live in memory only, as in the reference workstation.
  When it goes down after it saved the session and before it acted, the
  action does not run, the decision comes again as a repeat, and the phone
  gets no result
  ([04-decisions.md](04-decisions.md#when-no-result-comes)).
- It MUST acknowledge a decision it refused, and one it cannot use at all (an
  envelope that will never open, a message it cannot read, a device it does
  not hold). Otherwise the relay delivers it after every login until the
  event ends.
- It MUST acknowledge a repeat, and MUST NOT act on it twice. A repeat is the
  same envelope: its sequence number is used up, so it does not open a
  second time ([03-envelope.md](03-envelope.md#sequence-numbers-late-messages-and-limits)),
  and nothing more is needed to tell it from a new decision.
- It does not acknowledge a decision when it could not save its session, or
  what the decision asks of the agent's next request (a stop as the answer
  to a loop notice). The first has to come again. For the second the
  reference workstation tries the write again, and `event.resolved`
  acknowledges the decision when it has worked.

Rules for a relay:

- The frame has no answer, neither when the relay knows the number nor when
  it does not.
- A `decision.ack` for a decision the relay does not hold (already
  acknowledged, the event resolved or expired, the device revoked, a decision
  for another workstation) changes nothing. A workstation may send the same
  acknowledgement twice.

### `event.resolved` (workstation to relay)

The event is over. The relay clears it on every device that received it, and
hands each device named in `deliveries` its result.

<!-- include: examples/relay/event.resolved.json -->
```json
{
  "type": "event.resolved",
  "event_id": "evt_00000000000000000000000004",
  "deliveries": [
    {
      "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
      "ciphertext": "AgEAXl5eXl5eXl5eXl5eXl5eXgAAAAAAAAAAAAAAAzIyMjIyMjIyMjIyMjIyMjIAAAAAAAAAA3jRYcB_2dSLldF0kDGji7InbuNVXbQH7SeresPj9V8MIVdiFsDhovLFCLWRB_UqI7QCejqsNI2EwmMD2V_BJ_i0T3_hYYJITh3O4fnKZnD4QNjw5qaPPVR_Hn9UcNMvMjzFIWJ0m4fxOZPu7B9Tbf5j_v1UDlIFBtb_f_OkfAIpoNz-V7jJvmp3FAjbJe52AaUBMW4RWeXW2McSEcZIZNDolQrou95192woJYpeLKEFp1Hqa6UJqMpmnFWYZCIpg2mpBDWmUm3cQJh1T2P5d3liTCa_4SI24mWVv9XQBsS0z8m48KicEpssulbuQlLAY6hY1Sgl6_Ixlvy9RIXO1kEYUOYc5CNnNpvQ9VJeDO0E9vKX-_ApHy-L4V678e38jIOdJZbkhH2q1o3g1Q1043QQzKuPj9A6Mit5a1gOUa3qkex1GqBQOukcho8KI_fg6-8_fr8fQXkbkUibTOKds_WswK82GLWw7ugzXEHyL8aESnCIRJ9NBePPtrEXznUrXyHvkdcBJnThj3ahxDuIHp8GMlLNbQJz0PzQI8Fci5v2Kb3hbe3e8j2pSLdV2A3WOsvddqVnwmAxXyLlxF54ApmR6AzsK_FNniW39xb4bJOlgv1eurHiofxoP2VhMuTA79A737aMefRJQ2zoMSkcUyMfOc6NHMBZfv5WsZWLpbcSsuaO7anS-icRzsgqDjirug"
    }
  ]
}
```

| Field | Required | Value |
|:--|:--|:--|
| `event_id` | yes | The event that is over |
| `deliveries` | no | One entry for each device that is told how the event ended: `device_id` and `ciphertext`, an envelope whose plaintext is a `decision_result` ([04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision)). Left out, or empty, when there is nothing to tell. Sent only to a relay that names the feature `results` |

What a relay does with it:

- It removes the event from the list of every device it was delivered to,
  and puts an entry of type `resolved` in its place
  ([05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq)),
  with the device's result when `deliveries` has one. The entry has the kind
  `background`, and the push for it is a `clear`
  ([05-phone-api.md](05-phone-api.md#the-body)).
- It forgets the decisions it still holds for the event. `event.resolved`
  **acknowledges them all**.
- It keeps the entry for 24 hours for a device that does not fetch it
  (`RESULT_LIFETIME_MS`). A relay may also limit how many entries that are not
  events it keeps for a device. The reference relay keeps 512, and drops the
  oldest without a word, so a phone that was away for long can miss a result
  ([04-decisions.md](04-decisions.md#when-no-result-comes)).
- It takes the frame for at least **ten minutes after the event's expiry**
  (`RESULT_GRACE_MS`). An event that ends because its time ran out ends at
  the workstation after its expiry, by which time the relay may have
  forgotten it. The deliveries are stored all the same. The reference relay
  takes them however long ago the event expired.
- A delivery for a device that is not paired with this workstation is left
  out, and the rest is done. This is no error: the device may have been
  revoked a moment ago.
- The same frame again clears the event again and stores no delivery a second
  time. A relay remembers the frame for as long as it keeps the results. It
  MAY limit how many it remembers, for each workstation and never for all
  together.
- It answers nothing when it has done so. A frame with a field that is not
  valid (an identifier, an empty envelope, a device named twice, more
  deliveries than an event may have) is refused as a whole: `bad_request`, or
  `too_large` for an envelope over the limit, with the `event_id` in
  `reference`.
- The results count against no quota. A relay MAY limit how many frames with
  `deliveries` it takes in a day of UTC for events that it does not hold,
  because it cannot tell them from a way to store data for free. A limit is
  **at least 200 for one workstation** (`MIN_UNHELD_RESULTS_PER_DAY`). The
  same frame again counts once. The relay answers one more with
  `rate_limited` and the `event_id` in `reference`. The reference relay has no
  such limit.

The frame has no answer, so a workstation keeps it and sends it again after
every login: until the event's expiry or for ten minutes after the event
ended, whichever is later. When the relay says that it did not take the frame
now (`rate_limited` or `internal`, with the event in `reference`), the
workstation sends it again on the same connection, after two seconds and then
after twice as long each time, up to a minute.

## Message frames

An envelope that is not an event and belongs to none travels in a message of
its own, in either direction. Each message has an identifier that its sender
chose (`msg_`, [00-conventions.md](00-conventions.md#identifiers)) and a time
at which it stops being useful, both in clear.

### `message.send` (workstation to relay)

An envelope for one device: the result of a decision while its event goes on
waiting, and the result of a command. Sent only to a relay that names the
feature `messages`.

<!-- include: examples/relay/message.send.json -->
```json
{
  "type": "message.send",
  "message_id": "msg_00000000000000000000000021",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "expires_at_unix_ms": 1800003631000,
  "alert": true,
  "ciphertext": "AgEAXl5eXl5eXl5eXl5eXl5eXgAAAAAAAAAAAAAAAjIyMjIyMjIyMjIyMjIyMjIAAAAAAAAAAu6nz7EQFtzPzG-gmmCFOw831y6SlRZcF1TbXCgRQ92wCJDKY-2p-5-cmu1b69kPZoLDfZuAUEbg20mGFsf413MnYDNO87VXoMKWdBt2YymTrsnavgzRLmLfHGH8L6lbi4tSs4DP6pUht6lnzMHu1GKnLzxyMi2IdU5VOR29MfpJyiyFIqvGwGwR6FARtn84agA7kxj0yexgta7LFkj_ZgT18rHOi8aCUrCIswV8cwZepAym_-7krkkqpXWNn8UJ87j3imMTXFrq9QHRiD3DFOHfX934SHkWGyGAJNnR-FLlrC-8gAinR5yhOfFhS0q8c7X0iz1ZUb16NuJdjnECn61c1eMe90bRfxJ6mvEg4h94ivzjac6GJDyed0Q1zFQ4aVvjzAs0-JegXh9Ry6EwQW3E57uua_JM0KXNCb04FuADQF9t__5vWsg5vyvJ4TRK0dtb17havu_0u7FAgNYjohWkR8zZAnd0dK2jjSAzjbUkOy-9F80kQQuV_4Ej9oM0ToPvgy9uz_e-zQf5nClgY9L_IpZgrZLTrF_Ky2blpijuYK43GhZdq9wRBqPD1MGiym_EzwoeBMQ9WBpF8HOleZiHyx2A20zAULaKx2zfciiVE7YjHCTHO5Nu6p8EA6tApSarsTzTHePyOuzEy-BMk-2W3f-mi1pOyk8ahW-SLFUyKAP_8uG1Azb85svwCHO6DQ"
}
```

| Field | Required | Value |
|:--|:--|:--|
| `message_id` | yes | Chosen by the workstation, new for every message, also over all its devices: the relay knows a message of the workstation by this identifier alone. The same one for another device is the same message, and is not stored |
| `device_id` | yes | The device the envelope is for |
| `expires_at_unix_ms` | yes | When the relay drops the message. At most 24 hours ahead of the relay's clock (`MAX_MESSAGE_LIFETIME_MS`) |
| `alert` | no | `true` asks the relay to announce the message with an alert push, of urgency `high` ([05-phone-api.md](05-phone-api.md#the-body)). Left out, or `false`: no push at all. The device finds the message when it next asks |
| `ciphertext` | yes | An envelope whose plaintext is a `WorkstationMessage`, base64url |

The relay stores the message for the device, gives it the next `seq` of the
device's one counter, and hands it out in the events answer, with the events
([05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq)). It
keeps the message until the device has asked for something after it, or until
its time is over. **It counts against no push quota**, also when it is
announced: a user whose pushes are used up still learns that an answer did
not count.

The reference workstation asks for an alert in two cases: a decision was
refused while its event still waits, and a command was refused. In both the
user believes something that is not so.

### `message.accepted` (relay to workstation)

The relay holds the message.

<!-- include: examples/relay/message.accepted.json -->
```json
{
  "type": "message.accepted",
  "message_id": "msg_00000000000000000000000021"
}
```

A refusal is an `error` with the `message_id` in `reference`:

| `code` | When |
|:--|:--|
| `bad_request` | An identifier is not valid, the envelope is empty, or the time is more than 24 hours ahead |
| `expired` | The time is over |
| `not_found` | The device is not paired with this workstation |
| `too_large` | The envelope is over the relay's limit |
| `rate_limited` | The device has been sent its messages for today ([Messages in a day](#messages-in-a-day)) |

The workstation keeps the frame until it has one of these answers, and sends
the same frame again after a login. A `message_id` the relay has taken is
accepted again and stored once. The relay need not compare the rest of the
frame; the reference relay checks the size and the time first, so the frame
of a message that is over by now can be answered `expired`. After
`rate_limited` and `internal` the reference workstation sends the frame again
on the same connection: after two seconds, then after twice as long each
time, up to ten minutes apart. Every other code is final for this frame. The
result of a command that was carried out is then sealed anew and sent once
after each login, until the relay takes it or an hour after the command
stopped counting. When the relay gives no answer at all, the connection is not
to be trusted: the reference workstation starts a new one after three seconds
and sends the frame again, and waits twice as long after each further try, up
to five minutes. It does the same for an `event.send` without an answer.

### `message` (relay to workstation)

A phone sent a message that answers no event
([05-phone-api.md](05-phone-api.md#post-v1devicesdevice_idmessages)). Sent
only by a relay that names the feature `commands`.

<!-- include: examples/relay/message.json -->
```json
{
  "type": "message",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "message_id": "msg_00000000000000000000000023",
  "ciphertext": "AgEBUVRBm-lsbXKuE9t22an_LwAAAAAAAAAAAAAAAbCxsrO0tba3uLm6u7y9vr_AwcLDxMXGx33KyGWGF2-bwI_Lp5EC9dOid3ns2KQkkMKlYpa4z61EgD5Vl_lZKAnHyf-Oy3rKBFxEZbB4iRdFmdmfgZKJg4KSvkZ_SZ8SUSKn7NuUPeDajaV8-dYn8SsTBJDseswKrJEru7BOdRUsx7xahJPGBKBuQZPfoY0aOEOpwrrjyd3KvuIfQWA1_XDj5aYWsRXsg7m1NuY9AmKbOyKxPbYyDwjCTdzsDcj77fBfnPtaR2gbrJsKy7o4TM0G4MxqUhNrQxQdCwWX-w6SjMfnK0FO7ECo75DWAXrORHvMxr1mKpJ4eriK9m3Re9I7tAXDXb3gkZyH60dhG6BYRTrwatEvA8zfQoLJw8S9DRON_fjfyVbXcwzPEZq_QSL-k46ptNRg4fojblp7JaSyBxGk9hkm2DdE1zhuvMbjDWNovEOLNlq0stGMWkNWvWCUpgbA77wrYk-22_v3GmFS8qxg_p7p6g--FgSxqaod5uLh8li2SZSwoy24a3RvLVv_tovgr92HGkHrUxp3AkhzaVFWVoZ2YxDP_9YZxZkTJqG2wvUd7tQ94kI4fEffk7FCW98MbrjLbUnuhZWe__Ek5f2H6GwwdpBaaSSPOjBrrlMCXHF4BWiipBqYMhLEAR2DA6um2sdEVweVZzJ5a4y_KkNWMPnXY2po1fCV7keb2AxPCA298YdHd62hzYsiqnacXssPDwXVBeyzDJslbJ4cGYt0sVjPaHPRhk3hbWFeNKDmt3MyVVV5oP_S-yVu6wlI8rre-YvtA-lg6P5aE_0RdaitNhX-fNPQZNmjIHo-8ke-IT2h8a8B0cvqzfAzUjzY4mt--0YA6paUJAtj50ro3p5D7h4HP9r-XfPNEDsjQGYw8d0gElQ6mVoQqt57f_fQ0h8fnLC2TZLRT22Cq0gAcRmgjPmIlyGYn0FNBc7V0Jbf94BvIZpszKt1BhJqXOxDNk4h2K4VMC_lA8RJLXZYD0vMkqVvtt_9RBMloIbHHq6-tUuo8OCXBTI2N0lyqknBpHc4dKZqft5a0Ci2zJSwRJ0W3ewAqVSFtO0CSqM7YfHhWbpTKusIaY4YjNnO9NCnqIetriEGHPfxpLKVUmft6IilcgbtScrsA2kepSqPN53fArORf2iID6-qJJfkDOOuqwov9K-gqdnyqO31nJ9sK8Zo7bk5Fo-1_QRS6UgNwUPXT10ik4NGFG6cs-AHmvOnuikzWMzG-6pneHdmMjOdB6ESTfZgt003fPs0-5bB_MhT0LSfvv4QrZGg9V-kFDkRB1FzvhlhVTiREkC3TLZMbcYwpRiRAv6w9Bga1-w5cw32lCI5Mzn5eDV2vS6bmU-TW9zQBUCrLD_CLRfcWitCijdBk_E6ufnDSJ87rBI7XDbhv7SGD6mJ"
}
```

| Field | Value |
|:--|:--|
| `device_id` | The device whose signed request carried the envelope |
| `message_id` | The phone's identifier for the message. Unique for the device, not for the relay |
| `ciphertext` | An envelope holding a `PhoneMessage`, base64url |

A relay stores the message before it answers the phone. It sends the frame at
once when the workstation is connected, and again after every `hello_ack`, in
one order with the decisions
([What a relay sends again after a login](#what-a-relay-sends-again-after-a-login)).
It stops at the first of: `message.ack`, the message's `expires_at_unix_ms`,
and the revocation of the device.

### `message.ack` (workstation to relay)

The workstation is done with a phone's message. The relay stops delivering
it.

<!-- include: examples/relay/message.ack.json -->
```json
{
  "type": "message.ack",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "message_id": "msg_00000000000000000000000023"
}
```

| Field | Value |
|:--|:--|
| `device_id` | The `device_id` of the `message` frame |
| `message_id` | The `message_id` of the `message` frame |

The rules are those of [`decision.ack`](#decisionack-workstation-to-relay):
the workstation saves first and acknowledges then, acknowledges what it
refused, what it cannot use and what it has seen before, and gets no answer,
also for a message the relay does not hold. What became of a command is told
to the phone inside an envelope
([04-decisions.md](04-decisions.md#what-the-phone-is-told-about-its-stop)).

### Messages in a day

A relay may limit how many messages it takes for one device in one day of
UTC, separately in each direction: `message.send` is one, and the phone's
`POST /v1/devices/{device_id}/messages` the other. A limit is **at least 200
in each direction** (`MIN_MESSAGES_PER_DAY`). The answer over the limit is
`rate_limited`. A message sent again with the same identifier counts once.
The reference relay takes 1000.

The limit is there because messages count against no quota. It is not a plan:
a relay MUST NOT refuse a stop because the account's pushes are used up.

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
| `request_id` | Any text of 1 to 128 characters; copied into the answer |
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
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8"
}
```

Tells the relay to stop serving the device. The code does not list what the
relay deletes; a relay SHOULD delete the device's push registration, its queued
events and its request key. A workstation also sends it for the earlier
device when a phone has paired again and named that device in
`replaces_device_id` ([01-pairing.md](01-pairing.md#pairing-again)). The workstation also deletes its own session and
keys for the device. That local step is what makes revocation effective,
because the workstation is the one that verifies decisions.

### `device.revoked` (relay to workstation)

<!-- include: examples/relay/device.revoked.json -->
```json
{
  "type": "device.revoked",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8"
}
```

The relay no longer serves the device. The code does not say whether this
frame is only the answer to `device.revoke` or may also arrive unprompted (for
example when the account owner disables a device elsewhere). A workstation
SHOULD accept it at any time and stop sending to that device. The relay cannot
make the workstation trust or distrust a decision key.

## Session notices

A workstation and a phone tell each other, through the relay, when one of
them cannot use the session the other writes to. The notice, when one is
sent and what it does are in
[03-envelope.md](03-envelope.md#a-session-that-is-broken). This section says
what the relay does with one. The relay can read a notice: it holds no
secret.

### `session.broken.send` (workstation to relay)

<!-- include: examples/relay/session.broken.send.json -->
```json
{
  "type": "session.broken.send",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
  "notice": {
    "workstation_id": "wks_00000000000000000000000001",
    "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
    "sender": "workstation",
    "session_id": "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e",
    "sent_at_unix_ms": 1800000000000,
    "signature": "2WIft6VMEIf4cy_n3d0PetVMkZgusiEA_9W9_8az2lYXPwTmJpkHseKPxEAFXE3KX_euJrYwrgB-G3ef2HSTAg"
  }
}
```

| Field | Required | Value |
|:--|:--|:--|
| `device_id` | yes | The device the notice is for |
| `notice` | yes | The notice ([03-envelope.md](03-envelope.md#the-notice)) |

The relay checks, in this order, and answers a refusal with an `error` frame
whose `reference` is the `device_id` of the frame:

| Check | Code |
|:--|:--|
| `device_id` is a device paired with the logged-in workstation | `not_found` |
| `notice.workstation_id` is the logged-in workstation and `notice.device_id` is the frame's `device_id` | `bad_request` |
| `notice.sender` is `workstation` | `bad_request` |
| `notice.signature` verifies under the workstation's identity key (the key of its login) over the notice's signing input | `bad_request` |

A notice that passes is kept for the device. **The relay keeps one notice for
each device, the newest, and gives it to the phone in every answer to
`GET /v1/devices/{device_id}/events`** until the device is revoked
([05-phone-api.md](05-phone-api.md#session-broken-notices)). There is no
frame that answers a notice the relay took. A relay MAY also send the phone a
push so that it fetches; this version defines no push for it.

A device that is waiting for `pair.accept` is not yet paired, and a notice
for it is `not_found`.

### `session.broken` (relay to workstation)

<!-- include: examples/relay/session.broken.json -->
```json
{
  "type": "session.broken",
  "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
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

| Field | Required | Value |
|:--|:--|:--|
| `device_id` | yes | The device that sent the notice |
| `notice` | yes | The notice, as the phone sent it |

Sent when a phone posts a notice
([05-phone-api.md](05-phone-api.md#session-broken-notices)): at once when the
workstation is connected, and otherwise right after the `hello_ack` of its
next login. For each device the relay keeps only the newest notice that waits
for the workstation, and forgets it once it was sent.

The relay has checked that the device is paired with this workstation and
that the notice is signed by the device's request key. **The workstation
checks everything again** before it believes the notice
([03-envelope.md](03-envelope.md#when-a-notice-counts)): a relay can forward
a notice, and it cannot write one.

## The card on a phone's lock screen

While agents work, a phone can show how they are on its lock screen: in a
Live Activity on the iPhone and the iPad, in a Live Update on Android. What
the card says and how a phone reads it is in
[05-phone-api.md](05-phone-api.md#the-card), and how a state is sealed in
[03-envelope.md](03-envelope.md#the-sealed-state-of-the-card). Two frames
carry it, for a relay that names `live_activity` in
[`features`](#features-of-a-relay).

### `live_activity.wanted` (relay to workstation)

<!-- include: examples/relay/live_activity.wanted.json -->
```json
{
  "type": "live_activity.wanted",
  "device_ids": [
    "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8"
  ]
}
```

| Field | Required | Value |
|:--|:--|:--|
| `device_ids` | yes | The paired devices of this workstation whose push registration asks for the card ([05-phone-api.md](05-phone-api.md#pushregistration)), each once, 16 at the most (`CARD_DEVICES_MAX`). It is the whole list, and it may be empty |

The relay sends it after every login, behind the frames that `backlog`
announces, also when the list is empty. After that it sends the list again
each time it changes: a device registers with the card or without it, is
paired, or is revoked.

A workstation trusts the list no more than it has to: it counts each device once,
drops what it is not paired with, and stops at 16. **It answers every list with an
update**, also when nothing about its agents has changed. A relay forgets the state of
a device that no longer wants the card, and it may join "off" and "on" in one list; so a
workstation cannot know what the relay still holds.

A workstation sends nothing about its agents before the first list of a
connection, and nothing while the list is empty. So a relay learns when
agents work only while a phone asks for the card.

### `live_activity.update` (workstation to relay)

<!-- include: examples/relay/live_activity.update.json -->
```json
{
  "type": "live_activity.update",
  "needed": true,
  "states": [
    {
      "device_id": "dev_81a80a87462cf5ae638f924c48d53ae07e0a44b8",
      "full": "AQAAAANmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmbdy_OAJtledZ_4U6toHjsEZFS3_8jjEJeQT6XMGooQ1RxInFjqY6OEUhXPeYHFhsPNtpP1P3lV_g5YgtzWmvAwiGXK9M8EOfLfJgWSQQDoP-kxQmgwLhFn8eMyK8dPscu2tVwg6gCqrpiCl6A626QnxJUSsA4lbbs2uyeMLth4lVmDQrCNjPVfSym5gdqHojMoeDniCKlUt22TejU-Emhr3Lu4OZ680L3gARtOZUspRfDb20cUYVrOKh1YVGvKjQoq8V78QyJ7H1fj00mUnlwD6ilox91g_I20qHlxUsQsH0X9fG0bM8-x5uGrrfKhbwxKWi4zMQ9eXV_Y31D95GF6CFAxxLjHxF2CDm2uqlKe5Vy4VKbbdT0cXUh29sGc3gnzikOGKQZreW0eP9fOquSWHE6hR3Rrd104ORCoCNdDPdJhNUYQb2tUi7nuwkGqlRHa92gV34oDIqixN5OdIoxAA6nc85eEXAuT7b6ieKM7nngbGiKmVpwi87rvIU91j6LztkUe2sP9qL6OhAFgdLbz0xCXOAa-YA6vtELpj9U2sb_KsfjSdGZYP14WcRSPKq-NcZSqzDq23OmO3TjkUA7B3GWjSj0MakT-zRKNJ3reaUiSHw7t4loJkQX3bhTSynYTrvjxIzWeLeiuV0Kov61ATF3rncMRcVjwssocqNkorrJiflTILJ3f1-hnh_k18pn5cTinRmoxO9nZiZrkGhJhteeb9SwXCm4NuollXPqBVYpv3tiRXoxPwW0cIXd6XW-jSVM8ZftExb8Xz-RNJKc0YropY8IIcXlgQeT_cr8H1LE-zAaAFQjpG7PMCBdq3YWyUyIQoqfYAI9TUs4nVMxLUHIZYsyHllyyn-Tq_IhtJV7mvFEimKJoaVqKIQ35AmZzOyepQbKmrQtLAb0U3qC2roD7J6axCQFiqwDpuguasygpHwbPiTOq9fx1tPSj78GrUtzewKC9V_aEJi5l-gP8--26ykvxrTZWoIjR15PJk-v03ROK0GYmO_GiiBI00Rth_e4VGnz21fl1Mx5CjgrlTYbEtT1PeoSg90y3DW5XtLpEgRrtdixEQaRBxOktvSJDG8OPGlTEKJnBE8oKRMKUxjzmqmuM1Hrn6fHYFfAx3Ne7_7wz8NmeApnKYdTUYEo76wnvizeuE026K04V4J5w_swUm0IMb0COq5-5UAzqLawoq_90prSM0MUENgwPyPvCI35LZXEkzclhaeCr221PUywXrU8ol5VqBktmyPM6SVlZAJcDOixGDVD6g86m9rriDqSVkxtzsCiBndlpknSQhjLk1uLvwPemIodpF-at4Q-dOb66BL2v-3ZKkR4zoAwupeIb3j-2cQYHp2HCgNIEKzctHdVPuzE1gHTJ6NiTSalQzDNTk0DxjlJqyDfYy6HWFNbN_m8DvGHz6MtmkSnzr4pIRAnUJFFsHlCW4WultUWz5gGtJe1eMd8GGwkKvVpowMr9mK18XJZ1ddzS620fYpY2-N7eh6HqUpfcL347A-agr5UkWjbSOqNyTs_WgHAe7kwXBh8A2pcCtaMQ91IZ",
      "short": "AQAAAANnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2cOsnJ6PYG-ArlNy25UBPJChnWC-4Ui_cfKSXZ121tJZoy8drBUbXHtpbJWDg8PJB0goUuNavqakIsYmXrUjOwAd7TaGhyxmJhk5kEFEYhQKybBEnsoX5wfOrO6iMuPK_5bW3btoH4bdVGHHMw42Y9FJxYKiFXmEMW2zUpbtHiUFYDMPmWsFTyiDfMvq2neQFdNOWt5ESh-MUVBQo-kMaVsBUmLUJHYi7gLYt590c0yoRScEam9qvar1B_DuL3cpxJM_jxObBB1-LU6wg6fvtQT3t5XOfubX2pVR5kriiub-QOd1vxVa3B199VxeEFZpcCEIeIYv4gYMVqsziKIL_hJMjp5tK0QpIRR92_rbp0z5g"
    }
  ]
}
```

| Field | Required | Value |
|:--|:--|:--|
| `needed` | yes | Whether a card should be on show. The one thing a relay can read about the agents |
| `states` | no | The newest state for each device that has one, below. Each device once, 16 at the most. Left out when there is none |

Each entry of `states` is one state twice, sealed for this device:

| Field | Value |
|:--|:--|
| `device_id` | The device |
| `full` | The full form: base64url of exactly 1197 bytes (`SEALED_CARD_FULL_LEN`) |
| `short` | The short form: base64url of exactly 301 bytes (`SEALED_CARD_SHORT_LEN`) |

Both are sealed with a key that moves on once a day, and its step stands in clear
in the first bytes ([03-envelope.md](03-envelope.md#the-key-moves-on)). It is
nothing to a relay, which checks the two lengths and no more.

When the workstation has nothing to say any more, because the last agent
stopped long ago or nothing is known for long, no card is needed:

<!-- include: examples/relay/live_activity.update-not-needed.txt -->
```text
{
  "type": "live_activity.update",
  "needed": false
}
```

**The frame is the whole truth.** It replaces everything that the relay holds
about the agents of this workstation. A device that it does not name has no
state any more. So there is nothing to number, to acknowledge or to send
again: an update that is lost is made good by the next one. It is no
delivery, it waits in no queue and it counts against no quota.

A workstation:

- MUST send both forms for every device it names, each time. If the full form
  came only with a question, the relay would learn from it that there is one;
- sends one after every login, as soon as it has the list, one after each later
  list, one when something changed, and one when nothing did for ten minutes (`CARD_REPEAT_MS`), with
  the time of that moment in it. So a phone can tell a quiet workstation from
  a broken one;
- joins changes that come close together. The reference workstation leaves
  two seconds between two updates;
- says `needed: false` once, and once more after a new list, and then nothing
  until there is something to say;
- leaves out a device whose pairing is older than the card's key
  ([01-pairing.md](01-pairing.md#key-derivation)). There is no key to seal
  with, and there is no other form to fall back to.

A relay:

- keeps the newest update of each workstation, and nothing older. It gives a
  device its state in the
  [events answer](05-phone-api.md#get-v1devicesdevice_ideventsafterseq) and
  in [pushes of their own](05-phone-api.md#pushes-about-the-card);
- leaves out, without a word, a state for a device that does not want the
  card or is not paired with this workstation. The list may have changed while
  the frame was on its way;
- refuses with `error`, code `bad_request` and no `reference`, and changes
  nothing: states beside `needed: false`, more than 16 of them, a device
  named twice, and a form of another length;
- has no answer when all is well;
- takes at least 30 updates in a minute from one workstation
  (`MIN_CARD_UPDATES_PER_MINUTE`) before it answers `rate_limited`. The
  workstation then sends what is true when its next one is due;
- forgets the state of a device that is revoked, or that registers without
  the card;
- pushes nothing about this workstation to a device it holds no state for.
  With `needed: false` it takes the workstation off the cards it is on, and
  ends a card that no other workstation needs;
- tells the workstation with a new list when a device stops wanting the card for a
  reason of its own, such as a push service that says that the token is dead.

Nothing here may hold up an event, a decision or a message: a relay sends an
alert before it sends a push about the card.

### When a workstation is away

The relay cannot read a state, and a state cannot say that its workstation
lost its connection. So the relay says that beside it, wherever it hands one
out: `away_since_unix_ms`.

A workstation is **away** when it has no connection, or when nothing came from
it for 90 seconds (`AWAY_AFTER_MS`), which is three times the
[longest time between two pings](#keep-alive). The value is the last moment
at which the relay heard from it, by the relay's clock. A relay works this
out each time it answers a phone, and not only when a timer fires.

- The state stays. It is still the newest one the workstation has given.
- A new login ends "away" at once. The state is the old one until the
  workstation sends the next update, a moment later.
- A relay MAY wait a little before it *pushes* that a workstation is away, so
  that a short break does not go to every phone. In the events answer it does
  not wait.
- One hour after it last heard from the workstation (`CARD_KEEP_MS`) the relay
  forgets the state. By then no phone shows it any more.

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
| `reference` | no | The `request_id`, `event_id`, `slot_id`, `message_id` or `device_id` the error is about. Left out when the frame has none (`decision.ack`), or could not be read |

**A relay MUST NOT drop a frame in silence.** When it does not act on a frame
it could read, over a rate limit for example, it answers with an `error` that
names the frame in `reference`, or it closes the connection. `event.resolved`
and the acknowledgements have no answer when all is well, so a workstation
cannot notice such a loss by itself. `decision.ack` has no identifier, so an
`error` about one names nothing. That does no harm: the relay still has the
decision, delivers it again after the next login, and gets another
acknowledgement. The identifier that names a frame is the
first of these it has: `request_id`, `slot_id`, `message_id`, `event_id`,
`device_id`.

| Code | Meaning |
|:--|:--|
| `bad_request` | The frame could not be read or a field is invalid |
| `unauthorized` | The login signature did not verify, or a frame needs a login that has not happened |
| `unsupported_version` | `protocol_version` is not one the relay accepts |
| `not_found` | The slot, event, device or blob named does not exist |
| `expired` | The slot, ticket, event or message named is past its time |
| `quota_exceeded` | The account's push quota is used up |
| `rate_limited` | Too many requests; try again later |
| `too_large` | A frame, an envelope or a blob is over the relay's limit |
| `internal` | The relay failed |

Where a section of this document names the code for a case, a relay uses
that code. Elsewhere the code defines these names and nothing more: no frame
is bound to a particular code, and no code says whether the connection stays
open. The meanings above follow the names. The same codes are used in the body of a
refused phone request, where each has a fixed HTTP status
([05-phone-api.md](05-phone-api.md#errors)).

**What the sender does after each code**, whether it sends the same bytes
again and when, is one table for workstations and phones:
[03-envelope.md](03-envelope.md#when-the-relay-refuses). It holds for the
pairing frames too: `rate_limited` or `internal` to a `pair.init` or a
`pair.reveal` does not end the pairing.

The error codes are an open enumeration
([00-conventions.md](00-conventions.md#open-enumerations)). A workstation
that receives a code it does not know treats what `reference` names as
refused and assumes nothing about why: it does not read the code as "later",
and the number of an envelope in the frame counts as used.

## How many frames a workstation sends

A workstation that was away can have a lot to send at once: kept events,
messages and results, and an acknowledgement for each decision the relay
sends again. A relay that refuses what is too much, or that closes the
connection, would meet the same frames after the next login. So both sides
keep to the same numbers, counted for one connection from `hello_ack` on:

- A relay MUST take 200 frames at once (`MIN_FRAMES_AT_ONCE`), and after that
  100 in a second (`MIN_FRAMES_PER_SECOND`), before it answers `rate_limited`
  for their number. It MAY take more. The count is
  one that fills up again: a second without a frame gives 100 back, up to 200.
- **A relay answers a frame over its limit with `rate_limited` and leaves the
  connection open.** A correct workstation can be over it: when the way or the
  relay stood still for a moment, the frames of several seconds arrive at
  once. The relay MUST NOT close the connection for the number of frames
  before 2,000 have come at once (`FRAMES_BEFORE_CLOSE`), ten times what it
  has to take. The refused frames are sent again as
  [03-envelope.md](03-envelope.md#when-the-relay-refuses) says.
- A workstation MUST stay under both numbers, with every frame it sends, the
  kept ones and `ping` included. What is over them waits at the workstation.
- A workstation SHOULD let new events go before kept results, so that a
  request of the agent does not wait behind them.

The reference workstation sends 150 at once and then 75 in a second at the
most. Of the messages and results it kept, 100 go out right after a login and
then 25 in a second. The time that a frame waits at the workstation is not a
time in which the relay does not answer.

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
say what `t` means or whether the relay echoes it.

A workstation sends one at least every 30 seconds (`PING_EVERY_MS`), whatever
else it sends. A relay that hears nothing for 90 seconds tells the phones that
the workstation is [away](#when-a-workstation-is-away).

## Limits and times in one place

What a relay has to keep, for whoever writes one. The column "Name" is the
constant in `latch_proto`; a test compares it with this table. The rule itself
is in the section that the last column names. Limits of texts and lists inside
an event or a decision do not concern a relay, which cannot read them.

| What | Value | Name | Where |
|:--|:--|:--|:--|
| Most decisions of one device for one event that are not acknowledged | 5 | `MAX_UNACKNOWLEDGED_DECISIONS` | [`decision`](#decision-relay-to-workstation) |
| Most messages of one device that are not acknowledged | 10 | `MAX_UNACKNOWLEDGED_MESSAGES` | [`message`](#message-relay-to-workstation) |
| Fewest messages in a day that a relay takes, for one device in one direction | 200 | `MIN_MESSAGES_PER_DAY` | [Messages in a day](#messages-in-a-day) |
| Fewest frames a relay takes at once from a workstation | 200 | `MIN_FRAMES_AT_ONCE` | [How many frames](#how-many-frames-a-workstation-sends) |
| Fewest frames a relay takes in a second after that | 100 | `MIN_FRAMES_PER_SECOND` | [How many frames](#how-many-frames-a-workstation-sends) |
| Fewest frames at once for which a relay may close the connection | 2,000 | `FRAMES_BEFORE_CLOSE` | [How many frames](#how-many-frames-a-workstation-sends) |
| Fewest results in a day that a relay takes for events it does not hold, for one workstation | 200 | `MIN_UNHELD_RESULTS_PER_DAY` | [`event.resolved`](#eventresolved-workstation-to-relay) |
| Longest time a message may be held | 24 hours | `MAX_MESSAGE_LIFETIME_MS` | [`message.send`](#messagesend-workstation-to-relay) |
| How long the end of an event is kept for a device | 24 hours | `RESULT_LIFETIME_MS` | [`event.resolved`](#eventresolved-workstation-to-relay) |
| How long after its expiry an event's end is still taken, and the same envelope is answered 204 | 10 minutes | `RESULT_GRACE_MS` | [`event.resolved`](#eventresolved-workstation-to-relay), [05-phone-api.md](05-phone-api.md#post-v1eventsevent_iddecision) |
| Longest life of a command | 10 minutes | `MAX_COMMAND_LIFETIME_MS` | [04-decisions.md](04-decisions.md#stopping-an-agent-at-any-time) |
| How far two clocks may differ | 5 minutes | `MAX_CLOCK_SKEW_MS` | [05-phone-api.md](05-phone-api.md#what-the-relay-checks) |
| Shortest time between two "session broken" notices about a device | 10 minutes | `SESSION_BROKEN_MIN_INTERVAL_MS` | [03-envelope.md](03-envelope.md#when-a-notice-is-sent) |
| Largest blob a relay has to take | 5,000,000 bytes | `BLOB_MAX_BYTES` | [`blob.request`](#blobrequest-workstation-to-relay) |
| Longest token of a push registration | 4,096 bytes | `PUSH_TOKEN_MAX_BYTES` | [05-phone-api.md](05-phone-api.md#pushregistration) |
| Longest `app_id` | 155 bytes | `PUSH_APP_ID_MAX_BYTES` | [05-phone-api.md](05-phone-api.md#pushregistration) |
| Longest push address of a browser | 2,048 bytes | `PUSH_ENDPOINT_MAX_BYTES` | [05-phone-api.md](05-phone-api.md#pushregistration) |
| Most Live Activities in a registration | 8 | `LIVE_ACTIVITY_UPDATES_MAX` | [05-phone-api.md](05-phone-api.md#pushregistration) |
| Largest envelope that travels in its push | 2,631 bytes | `PUSH_ENVELOPE_MAX_BYTES` | [05-phone-api.md](05-phone-api.md#size) |
| Most devices in one frame about the card | 16 | `CARD_DEVICES_MAX` | [The card](#the-card-on-a-phones-lock-screen) |
| Length of a sealed state in its full form, always | 1,197 bytes | `SEALED_CARD_FULL_LEN` | [`live_activity.update`](#live_activityupdate-workstation-to-relay) |
| Length of a sealed state in its short form, always | 301 bytes | `SEALED_CARD_SHORT_LEN` | [`live_activity.update`](#live_activityupdate-workstation-to-relay) |
| Fewest updates of the card in a minute that a relay takes from one workstation | 30 | `MIN_CARD_UPDATES_PER_MINUTE` | [`live_activity.update`](#live_activityupdate-workstation-to-relay) |
| Longest time a workstation goes without saying its state again | 10 minutes | `CARD_REPEAT_MS` | [`live_activity.update`](#live_activityupdate-workstation-to-relay) |
| Shortest time a workstation uses one key for the card | 24 hours | `CARD_STEP_MS` | [03-envelope.md](03-envelope.md#the-key-moves-on) |
| Most steps of that key that a phone follows at once | 4,096 | `CARD_STEPS_AHEAD_MAX` | [03-envelope.md](03-envelope.md#the-key-moves-on) |
| Longest time between two `ping` frames | 30 seconds | `PING_EVERY_MS` | [Keep-alive](#keep-alive) |
| Silence after which a workstation is away | 90 seconds | `AWAY_AFTER_MS` | [When a workstation is away](#when-a-workstation-is-away) |
| How long the state of a workstation that is away is kept | 1 hour | `CARD_KEEP_MS` | [When a workstation is away](#when-a-workstation-is-away) |
| Most workstations in one push to a card of the iPhone | 5 | `CARD_COMPUTERS_MAX` | [05-phone-api.md](05-phone-api.md#pushes-about-the-card) |
| Longest identifier | 64 characters | `MAX_ID_LEN` | [00-conventions.md](00-conventions.md#identifiers) |

These are not fixed by the protocol. They are what the reference programs do,
and another relay may choose other values:

| What | Value |
|:--|:--|
| Reference relay: life of a pairing slot; of an address for a blob | 5 minutes; 1 hour |
| Reference relay: largest frame; envelope; body of a decision request; body of a registration or pairing request | 1 MiB; 96 KiB; 128 KiB; 64 KiB |
| Reference relay: devices in one `event.send` | 16 |
| Reference relay: entries it keeps for one device | 1000 events, 512 others |
| Reference relay: entries in one answer to the events request | 50 |
| Reference relay: messages in a day, for one device in one direction | 1000 |
| Reference relay: `message.send` frames and ended events it remembers for one workstation, and decisions for one device | 8192 of each. A decision and an ended event for 24 hours, or until ten minutes after the event's expiry when that is later |
| Reference relay: frames or requests on one connection | 200 at once, then 100 a second |
| Reference workstation: frames on one connection | 150 at once, then 75 a second |
| Reference workstation: kept messages and results after a login | 100 at once, then 25 a second |
| Reference workstation: without an answer to a frame it starts a new connection | after 3 seconds, then twice as long each time, up to 5 minutes |
| Reference workstation: after `rate_limited` or `internal` it sends the frame again | after 2 seconds, then twice as long each time, up to 1 minute for events and 10 minutes for messages |
| Reference workstation: waits for the next frame of a `backlog` | 30 seconds, and 2 minutes for all of it |
| Reference workstation: a new request waits for a `backlog` | 2 seconds, at most a tenth of its own time |
| Reference workstation: keeps a stop for the session's next request | 1 hour |
| Reference workstation: goes on stopping a session's requests after a stop | 30 seconds |
| Reference workstation: shortest time between two updates of the card | 2 seconds |

## Summary of frames

| `type` | From | Purpose |
|:--|:--|:--|
| `challenge` | relay | Opens the login |
| `hello` | workstation | Answers the challenge |
| `hello_ack` | relay | Login accepted; account, quota, devices, what the relay can do and how much it sends again |
| `pair.init` | workstation | Ask for a pairing slot |
| `pair.slot` | relay | The slot |
| `pair.completed` | relay | A phone answered the slot |
| `pair.reveal` | workstation | The value the pairing link committed to, for the phone that answered |
| `pair.accept` | workstation | Register the device |
| `pair.reject` | workstation | Drop the pairing attempt |
| `event.send` | workstation | Deliver an encrypted event |
| `event.accepted` | relay | The event was taken for delivery |
| `decision` | relay | A phone's encrypted answer |
| `decision.ack` | workstation | The workstation is done with a decision; stop delivering it |
| `event.resolved` | workstation | Clear the event on every device, and tell each how it ended |
| `message.send` | workstation | Deliver an envelope that is not an event |
| `message.accepted` | relay | The message is held for its device |
| `message` | relay | A phone's envelope that is not a decision: a command |
| `message.ack` | workstation | The workstation is done with a phone's message; stop delivering it |
| `blob.request` | workstation | Ask where to upload an encrypted blob |
| `blob.ticket` | relay | Where to upload it |
| `device.revoke` | workstation | Drop a device |
| `device.revoked` | relay | A device was dropped |
| `session.broken.send` | workstation | A signed notice for a device: the workstation cannot use its session |
| `session.broken` | relay | A device's signed notice: the phone cannot use its session |
| `quota.update` | relay | New quota or features |
| `live_activity.update` | workstation | How the agents are, sealed for each device that wants the card |
| `live_activity.wanted` | relay | Which devices want the card |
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
