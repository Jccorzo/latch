# Choices this relay makes where the protocol types leave behaviour open

One line per choice, so each can be accepted, changed or dropped when the
written specification is finished. "Suite" means `latch-conformance`; a line
marked **[suite]** is also checked there, so it already binds every relay that
must pass it.

## Workstation login

- The relay host in the hello signature follows the specification (`docs/protocol/02-relay.md`, "The relay host") through `latch_proto::relay::signing_host`: the `Host` header of the WebSocket request, lower-cased, with the port dropped when it is 80, the default of the plain HTTP this relay serves. `public_url` replaces the header behind a proxy and goes through the same rule, so `https://relay.example:443` gives `relay.example`. **[suite]** checks that a signature naming another host is refused.
- A client signs `signing_host` of the URL it dials. A default port written out in the URL (`ws://host:80/`) no longer matters: client and relay both leave it out of the signed host.
- A `Host` header that is not `host[:port]` gets 400 `bad_request` on the WebSocket request.
- The challenge nonce is 32 random bytes, new for every connection. **[suite]** checks at least 16 bytes and that two connections differ.
- `protocol_versions` in `challenge` is `[1]` (`latch_proto::PROTOCOL_VERSION`). A hello with any other version gets `error` with `unsupported_version`, then the socket is closed. **[suite]**
- A hello whose signature does not verify, or whose identity key differs from the one first seen for that `workstation_id`, gets `error` with `unauthorized`, then the socket is closed. **[suite]**
- The first hello for an unknown `workstation_id` registers its key (trust on first use). There is no way to change or remove a registered key.
- A first frame that is not `hello` gets `error` with `unauthorized` and the socket is closed. **[suite]** checks that it gets no service.
- A connection that sends no hello within ten seconds gets `error` with `unauthorized` and is closed.
- A second `hello` on an authenticated connection gets `error` with `bad_request`; the connection stays open. **[suite]** checks only that it is not accepted again.
- A second connection for the same workstation replaces the first, which is closed without a frame.
- `hello_ack`: `account_id` is `dev_<workstation_id>` (every workstation is its own account), `tier` is `dev`, `features` is `decision_ack`, `results`, `messages`, `commands` and `live_activity` **[suite]**, then whatever `--feature` listed, `devices` lists paired devices only, not pending ones. **[suite]** checks `devices`.
- `quota.update` is never sent.
- An authenticated connection has no idle timeout. The relay does not send pings of its own.
- Text that is not a known frame, and any binary message, gets `error` with `bad_request`; the connection stays open.
- `Config::new_frames: false` gives a relay as it was before those five features: it names none, answers their frames with `bad_request`, takes no message of a phone (404) and sends no `seq` and no `backlog`. For tests of a workstation.
- `error.reference` is the `request_id`, `event_id`, `slot_id`, `message_id` or `device_id` of the frame that was refused, and absent for errors about the connection itself.
- Identifiers (`workstation_id`, `device_id`, `event_id`, `blob_id`) must pass the shared rule `latch_proto::ids::is_valid_id`: 1 to 64 characters from `A-Z a-z 0-9 _ - .`, and not `.` or `..`.

## Pairing

- A slot identifier is `slot_` plus 26 characters from `latch_proto::ids::new_id` (80 random bits). It is the only capability needed to answer a slot.
- A slot can be answered for five minutes, and once. **[suite]** A wrong or expired slot is 404 `not_found`; a slot that was already answered is 410 `expired`. **[suite]** checks only that both are 4xx.
- An answer that is refused (bad body, too large) does not use the slot up. **[suite]**
- After a phone answers, the workstation has a further five minutes to send `pair.accept` or `pair.reject`. After that the slot and the pending device are forgotten.
- `pair.complete` validates: `auth_key` is 32 bytes, `handshake` is 1 to 4096 bytes, `device_id` is a valid identifier, and `device_id` is the identifier that `auth_key` gives (`latch_proto::ids::device_id_matches_key`). Anything else is 400 `bad_request`; nothing is stored or forwarded and the slot stays open. **[suite]** checks the last rule with four false identifiers and then the honest answer.
- `pair.completed` is held, like a decision, when the workstation is not connected.
- A successful `pair.complete` answers 204 with no body. The phone learns the outcome by polling `events` (`paired`).
- `pair.accept` and `pair.reject` have no answer frame on success.
- `pair.accept` must name exactly the `device` (identifier and key) that answered the slot, and its identifier must be the one its key gives; otherwise `error` with `bad_request` and the device stays pending. **[suite]** checks that the device that answered is not paired by an accept that names another key.
- `pair.accept` for an unknown, expired or foreign slot gets `error` with `not_found`; for a slot nobody answered, `bad_request`.
- `pair.reject` for an unknown slot is ignored. For a known slot it removes the slot and forgets a device that was only pending on it; the phone's next request gets 401.
- A device that is pending can call `events` (it gets `paired: false` and nothing else) and `push-token`.
- A `device_id` that is already registered, pending or paired, with this workstation or another, cannot answer a slot: 400 `bad_request`. A phone makes a new `auth_key`, and so a new identifier, for every pairing. The stored device (its key, queue and push registration) is not touched by the refused request. **[suite]**
- A device belongs to the one workstation whose slot it answered. It has one queue and one `seq` counter, and only that workstation can accept it, send to it or revoke it; `device.revoke` from another workstation is answered `device.revoked` and changes nothing. **[suite]**
- At most 16 slots are open per workstation; more gets `error` with `rate_limited`.

## Events

- `seq` is per device, starts at 1 and rises by one for each entry of any type stored for that device: an event, a message, an event that is over. The `seq` values of one type can have gaps. **[suite]** checks that the first event has `seq` 1, that `seq` strictly increases, and that events and messages share it.
- `events?after=N` returns entries with `seq` greater than N, lowest first, at most 50 per response, of all types together, and says `more` when others wait after the last one; a phone pages by asking again with the last `seq` it received. `after` defaults to 0. Asking removes the entries of type `message` and `resolved` with a `seq` up to N, and no event. **[suite]**
- `GET /v1/events/{event_id}` returns the one entry, for the device that signed. An event that is unknown, resolved, expired or another device's is 404 `not_found` with the same words, and so is the identifier of a message. Reading does not remove anything, and does not change what `events` returns. **[suite]**
- An event leaves the queue only when it is resolved, when it expires, or when the device is revoked. There is no acknowledgement from the phone.
- `event.send` is all or nothing: if any named device is not paired with this workstation, nothing is queued and the answer is `error` with `not_found`. **[suite]** checks refusal for unknown, pending, foreign and revoked devices.
- `event.send` needs 1 to 16 deliveries, each device named once, each ciphertext 1 byte to 96 KiB; otherwise `bad_request` or `too_large`.
- An `event.send` whose `expires_at_unix_ms` has already passed gets `error` with `expired`. **[suite]** checks only that it is never served.
- A repeated `event.send` with an `event_id` this workstation already sent, and that is still live, is answered with `event.accepted` again and is not queued or counted twice. An `event_id` in use by another workstation is `bad_request`.
- An event is expired when the relay's clock is past `expires_at_unix_ms`. Expired events are dropped from queues, and decisions for them are refused. **[suite]**
- `event.resolved` removes the event from every device's queue and leaves each of these devices, and each device named in `deliveries`, an entry of type `resolved` with its result, for 24 hours. **[suite]** It has no answer frame when it was taken. An unknown or expired event is taken all the same, however old; a foreign event is ignored. The same frame again stores nothing a second time.
- At most a fixed number of entries that are not events is kept per device (`MAX_OTHER_ENTRIES_PER_DEVICE`); the oldest goes first. The frames already taken are remembered up to a fixed number too (`MAX_TAKEN_REMEMBERED`).
- `urgency` is only logged. Every `kind` is queued the same way.
- A device's queue holds at most 1000 events; `event.send` is refused with `rate_limited` beyond that.

## Decisions

- A decision is stored before the phone is answered, and sent as a `decision` frame at once when the workstation is connected. Every decision and message the workstation has not acknowledged is sent again right after `hello_ack` on every later connection, before the other held frames, in the order of arrival, and `backlog` says how many. **[suite]**
- A stored decision is dropped at `decision.ack`, at `event.resolved`, when its event expires, and when its device is revoked. **[suite]** checks the first two. A `decision.ack` for anything else is ignored.
- Five unacknowledged decisions are kept for each device and event. The same bytes again are answered 204 and not stored or sent twice **[suite]**; a sixth is refused with 429 `rate_limited`. **[suite]**
- `decision.seq` comes from one counter of the whole relay, which also orders the messages of phones. It starts again at 1 with the relay, which forgets everything else at the same time.
- At most 256 unacknowledged decisions are kept per workstation (the same number as held frames, counted apart from them). Beyond that a new decision is refused with 429 `rate_limited`, so the phone knows it was not taken.
- A decision is refused with 404 `not_found` when the event is unknown, resolved, expired, or was not delivered to the device that signed the request. The same answer is given in each case, so a device learns nothing about other devices' events. **[suite]** checks 4xx and that nothing reaches the workstation.
- A successful decision request answers 204 with no body, whether or not the workstation was connected.

## Messages

- `message.send` is stored for its device and answered `message.accepted`. A `message_id` that was taken is accepted again and stored once, for as long as the message could have lived. **[suite]** The other answers are the specification's.
- `alert` is logged ("would send an alert push"); without it no push is logged.
- A message of a phone (`POST /v1/devices/{device_id}/messages`) is stored before the phone is answered. After `message.ack` only its identifier and the SHA-256 of its bytes are kept, until its time is over, so that the same request again is 204 and is not delivered again. **[suite]**
- At most 10 unacknowledged messages per device, and 1000 messages for each device and direction in a day of UTC (`Limits::max_messages_per_day`); beyond that `rate_limited`.
- Neither direction counts against the push quota. **[suite]**

## The card

- `live_activity.wanted` is sent after every login, also when the list is empty, as the last frame: after `hello_ack`, the announced frames, the held frames and the notices. After that it is sent when the list differs from the last one on this connection. **[suite]** checks the login and the change by a registration.
- A `live_activity.update` replaces all states of the workstation. A state for a device that does not want the card, or is not paired with this workstation, is left out without a word. **[suite]**
- States beside `needed: false`, more than 16 of them, a device named twice and a form of another length are `bad_request` without a `reference`, and change nothing. **[suite]**
- Only the general limit of frames applies to updates. That is above the 30 in a minute that every relay takes.
- The events answer gives the full form, for a device that wants the card and has a state. `away_since_unix_ms` is worked out at each request, from the last moment at which any frame came from the workstation: beside a connection that was silent for 90 seconds, and at once when there is none. **[suite]** checks the second.
- The states of a workstation that was away for an hour are forgotten.
- The relay sends no push, so the short form is stored and used nowhere. It logs on how many devices it would update a card, never a state.

## Session broken notices

- The checks and their order are the specification's (`docs/protocol/02-relay.md`, "Session notices"; `docs/protocol/05-phone-api.md`, "Session broken notices"): the device is paired with the workstation (`not_found`), the notice names that workstation, that device and the right sender, and its signature verifies under the sender's long-lived key (`bad_request`). **[suite]** checks a genuine notice in each direction, and that a notice with a false signature, for another device, with the wrong sender or from another workstation is refused and never delivered.
- One notice from the workstation is kept per device, the newest, and returned in every `events` answer, whatever `after` is, until the device is revoked. **[suite]**
- A device's notice is forwarded as `session.broken` at once when the workstation is connected. Otherwise the newest one per device is kept, outside the 256 held frames, and sent right after `hello_ack` and after the held frames, in the order of the device identifiers. **[suite]** checks the delivery to a connected workstation.
- The relay does not look at `session_id` or `sent_at_unix_ms`: it holds no session. A notice older than the one it keeps replaces it all the same.
- The relay sets no rate limit of its own on notices beyond the limits of every frame and request. The body cap of the phone's request is that of `push-token`, 64 KiB.
- A `session.broken.send` that is taken has no answer frame. A refused one gets `error` with the frame's `device_id` as `reference`.

## Signed phone requests

- The signed path is the request target exactly as sent: path and query, such as `/v1/devices/dev_1/events?after=3`. **[suite]** checks that a signature over another path or query is refused.
- Missing headers, an unknown device, a bad timestamp, a timestamp more than five minutes from the relay's clock, and a signature that does not verify are all 401 `unauthorized`. **[suite]** accepts 401 or 403. Exactly five minutes off is accepted.
- Every answer has `Date` (the HTTP library writes it) and `Access-Control-Expose-Headers: date`, so that a phone can sign once more with the relay's time after a 401. **[suite]** The relay answers no preflight and allows no other origin.
- `Latch-Timestamp` must be plain decimal digits (`latch_proto::phone::parse_timestamp`): a sign, a leading zero, white space or a fraction is 401, even when the signature would verify for the number.
- For `/v1/devices/{device_id}/...` the `Latch-Device` header must equal the path's device; otherwise 401. **[suite]** checks 4xx.
- The relay does not remember signatures, so a captured request can be replayed until its timestamp is five minutes old. Open question for the specification.
- `push-token` replaces the whole registration and answers 204, unless the relay holds a registration from a request with a later `Latch-Timestamp`: then it changes nothing and answers 410 `expired`. The same request again is 204. The registration from pairing counts as time 0. **[suite]** checks the order, the four forms and the refused ones. The dev relay stores a registration only to name the push service in its log; tokens, and a browser's endpoint path and keys, are never logged (the endpoint's host is).
- `GET /v1/push/web-key` is not signed and returns `web_push_key` of the configuration: by default the example key of RFC 8292, section 2.4, under the name `wpk_development`. Nothing here holds the private half, so this relay could not send a browser anything. With no key configured the answer is 404. **[suite]** takes either.
- A browser's registration whose `key_id` is not the name of that key is 404 `not_found` in `push-token`, before the order rule, and changes nothing; in `pair/complete` it is 400 and the slot stays open. **[suite]**
- Every refused HTTP request has a JSON body `{"code": <ErrorCode>, "message": <text>}`. The type is `latch_proto::phone::ErrorBody` (`latch_dev_relay::ErrorBody` is the same type, re-exported), and the status for each code is `latch_proto::phone::http_status`: `bad_request` and `unsupported_version` 400, `unauthorized` 401, `not_found` 404, `expired` 410, `too_large` 413, `rate_limited` and `quota_exceeded` 429, `internal` 500. This is now in the specification (`docs/protocol/05-phone-api.md`, "Answers").

## Blobs

- `upload_url` is `<relay>/v1/blobs/{blob_id}`: the same path the phone downloads from, with `PUT`. The upload is not signed; the blob identifier (80 random bits) is the capability.
- An upload is stored only if its length and SHA-256 equal the `size` and `ciphertext_sha256` of the `blob.request`. Anything else is 400 (413 when longer than announced) and stores nothing. **[suite]** checks 4xx and that nothing can be downloaded.
- A correct upload may be repeated; it answers 204 each time.
- `expires_at_unix_ms` in `blob.ticket` is when the relay deletes the blob, uploaded or not: one hour after the ticket. Open question: whether it should instead be the upload deadline.
- A blob can be downloaded by any device paired with the workstation that requested it. Anyone else, and a blob not yet uploaded, gets 404. **[suite]**
- A blob is at most 8 MiB and not empty; a workstation has at most 16 at a time. Otherwise `too_large`, `bad_request` or `rate_limited`, with the `request_id` as reference. **[suite]** checks that a request for 1 TiB is refused.

## Revocation

- `device.revoke` forgets the device: its queue, its place in the records of events, its key and its push registration go, and its next request gets 401. **[suite]** It is acted on only when it comes from the device's own workstation.
- `device.revoked` is always sent in answer, even for a device the relay did not know, because the state the workstation asked for holds either way. **[suite]** checks it for a known device.
- A pending device can be revoked the same way.

## Quota

- With `--pushes-limit N`, each delivery in an accepted `event.send` counts as one push, whatever its `kind`. A send that would pass N is refused whole with `error` `quota_exceeded`. **[suite]** runs when `hello_ack` reports a limit it can reach in 32 sends.
- The count is per workstation and never resets; `period_ends_unix_ms` is 30 days after the relay started.
- `event.resolved` and held frames are not counted.
- The suite needs room for three pushes per new workstation, so a relay that limits a new workstation to fewer cannot pass.

## Size and rate limits

- A WebSocket message over 1 MiB closes the connection; the relay tries to send `error` `too_large` first. **[suite]** sends 4 MiB and accepts an error frame or a closed socket.
- Body caps: `pair/complete`, `push-token` and `session-broken` 64 KiB (the largest valid registration is about 42 KB), `decision` and `messages` 128 KiB, `GET` requests no body, blob upload exactly the announced size. Larger is 413. **[suite]** sends 4 MiB and accepts any 4xx or a closed connection.
- An oversized body is read and thrown away (up to 32 MiB) before the 413 is sent, so the client can read the answer.
- Each WebSocket may send 100 frames a second with a burst of 200. A frame over the limit is dropped and answered with `error` `rate_limited`; the connection stays open, however many come. **[suite]** checks that 200 at once are taken, and that 1000 at once close nothing.
- Each HTTP connection may make 100 requests a second with a burst of 200; over that is 429. The limit is per TCP connection, so it does not slow a client that opens many connections.
- At most 1024 workstations and 4096 devices are registered; beyond that, new ones get `rate_limited`.

## Not implemented

- Push delivery (logged instead; for a browser nothing is logged as pushed but alerts), cross-origin headers (a relay that serves a web app from another origin needs them), accounts, persistence, TLS, metrics.
