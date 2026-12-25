# Changes to the protocol

This file lists the changes that are not backward compatible, by version. A
change that only adds an optional field is listed too, marked "compatible",
so that one list says what a version holds.

The version numbers are defined in
[00-conventions.md](00-conventions.md#version-numbers), and the rule for
when one changes in [README.md](README.md#versioning).

## Protocol version 1

`PROTOCOL_VERSION` goes from 0 to 1. It covers relay frames, envelopes and
signing inputs. A relay lists the versions it accepts in `challenge`; a
workstation of version 1 does not log in to a relay that accepts only 0.

Version 1 was changed several times before anything was released. This list
is the whole difference between version 0 and version 1.

Labels: every hash input, signing input and key derivation whose bytes
changed has a new label (`latch/v1/...`), and every new one starts at
`latch/v1/...`. Nothing made under an earlier label verifies. The scheme and
the full table are in
[00-conventions.md](00-conventions.md#domain-separation).

| Label | Change |
|:--|:--|
| `latch/v1/device-id` | New: the hash that gives a device identifier |
| `latch/v1/session-id` | New: the HKDF info that gives a session identifier |
| `latch/v1/session-broken` | New: the signing input of a "session broken" notice |
| `latch/v1/workstation-message` | New: the signing input of every message a workstation sends to a phone |
| `latch/v1/pair` | Was `latch/v0/pair`: the Noise prologue has a fourth field, the commitment from the pairing link |
| `latch/v1/sas` | Was `latch/v0/sas`: it gives a 32-byte code key, not the four bytes of the code |
| `latch/v1/pair-commit` | New: the hash that commits the pairing link to the workstation's reveal value |
| `latch/v1/pair-code` | New: the hash, over the code key and the reveal value, that gives the six-digit code |
| `latch/v1/action` | Was `latch/v0/action`: `args` goes into the digest as the bytes of its text, not as canonical JSON |
| `latch/v1/decision` | Was `latch/v0/decision`: `edited_args` goes into the signing input as the bytes of its text, a new field, `comments`, follows it, and a grant's scope byte has a third value, `02` for `worktree` |

Not compatible:

| Change | Before | Now |
|:--|:--|:--|
| A long gap in a session | More than 256 undelivered envelopes in one direction made every later envelope unreadable for good | A receiver accepts an envelope up to 65,536 numbers ahead (`MAX_GAP`) and keeps keys for the 256 highest skipped numbers (`MAX_SKIP_STORED`). An older skipped envelope fails with `too_old`, and the session carries on ([03-envelope.md](03-envelope.md#sequence-numbers-late-messages-and-limits)) |
| Stored session state | `state_version` 1 | `state_version` 3, with `recv_floor` and `session_id`. A stored state of any other version is refused: pair again |
| The envelope header | 15 bytes: version `1`, suite, direction, epoch, sequence number | 31 bytes: version `2`, suite, direction, **session identifier (16 bytes)**, epoch, sequence number. The identifier is derived at pairing (HKDF info `latch/v1/session-id`) and is part of the associated data. An envelope of version 1 is refused, and an envelope that names a session the receiver does not hold fails with `unknown_session` before any key is used. Every envelope is 16 bytes longer: the smallest is 583 bytes ([03-envelope.md](03-envelope.md#session-identifier)) |
| A session that one side cannot use | Nothing said so: envelopes failed and the user was not told | A signed notice, `SessionBrokenNotice`, sent at most once per device in 10 minutes for `unknown_session` and `too_far_ahead`. From the workstation: frame `session.broken.send`, which the relay returns to the phone as `session_broken` in the events answer. From the phone: `POST /v1/devices/{device_id}/session-broken`, which the relay passes on as frame `session.broken`. A notice that verifies marks the pairing as broken and does nothing else ([03-envelope.md](03-envelope.md#a-session-that-is-broken)) |
| Free-form JSON: `action.args` and `decision.edited_args` | A JSON value. The action digest and the decision signature covered its "canonical JSON" form, which depended on one library's way of writing numbers | **A JSON string that holds JSON text.** The digest and the signature cover the bytes of the text as carried. A receiver keeps the text and never writes it again. Text that is not one JSON value, has the same key twice in an object, nests deeper than 64 or holds a number too large for a double is refused when the message is read. Canonical JSON is gone ([00-conventions.md](00-conventions.md#json-text)) |
| Line comments in a decision | — | `comments: [{path, side, line, text}]` on `STEER` and `REQUEST_CHANGES`, inside the signing input (a new `opt_field` after `edited_args`). At most 32, 2048 bytes of text each and 8192 in all; `side` is `old` or `new`; `path` must be one of the event's `diff_summary.paths`. A new refusal, `invalid_comments`; comments on another kind are `unexpected_field`. The workstation gives the agent `steer_text` followed by the comments in a fixed form ([04-decisions.md](04-decisions.md#line-comments)) |
| Pattern grants | The phone built the grant: any pattern, any lifetime up to eight hours, scope `session` or `repository`. `APPROVE_PATTERN` was accepted by every approval request that could block | The workstation lists the grants it will give in the event's new `suggested_grants`. A decision carries one of them unchanged; anything else is `invalid_grant`. An event with no suggestion, and one of risk `CRITICAL` or above, does not accept `APPROVE_PATTERN` (`not_accepted`). A suggested lifetime is at most 900 seconds unless the workstation's own configuration raised it; 28800 stays the absolute limit. A pattern is at most 256 bytes, with no control characters. A new scope, `worktree`. A grant never covers more risk than the event it came from ([04-decisions.md](04-decisions.md#pattern_grant), [07-events.md](07-events.md#suggested_grants)) |
| `diff_summary.paths` | — | The files of the diff, at most 100, each at most 512 bytes: the only paths a comment may name ([07-events.md](07-events.md#paths)) |
| `edited_args` whose value is null | Accepted | Refused when the text is the value `null`: `incomplete` on `EDIT_ARGS`, `unexpected_field` elsewhere |
| The `APPROVE` of an event that cannot be blocked | Needed `biometric` for `HIGH` and `CRITICAL` | Never needs `biometric`: it acknowledges a notice. It needs `device_unlocked`, like every decision |
| The user presence a decision needs | `biometric` for a kind that lets a `HIGH` or `CRITICAL` action run; nothing else was asked, and an event without an action counted as `LOW` | One rule, `latch_proto::event::required_presence`: every decision needs at least `device_unlocked` (`none` is never accepted, also for a denial); `REVERT` needs `biometric`; a kind that lets the action run needs `biometric` at `HIGH` or above, and **an event with no risk level counts as `HIGH`**, so `APPROVE` of a diff review and `CONTINUE` of a loop notice need `biometric` ([04-decisions.md](04-decisions.md#user_presence)) |
| A new message to the phone about its decision | A phone was not told that its decision was refused | `decision_result` ([04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision)). At `0.1.0-alpha.1` it was `decision_refused {event_id, reason}`: see [below](#changed-after-010-alpha1) |
| A new event type, `ATTENTION` | "The agent needs you" was sent as `RUN_COMPLETE` with the outcome `needs_attention` | Its own type, with `attention.message`. Accepts no decision |
| Inline patch limit | Not stated; the reference workstation sent up to 3 KiB | `INLINE_PATCH_MAX_BYTES` = 896 bytes before base64. `BLOB_MAX_BYTES` = 5,000,000, and `external_blob.size` is the stored size |
| Open enumerations | A value the receiver did not know made it refuse the whole message | Event types, risk levels, hunk encodings, device platforms, error codes, frame types and message types are open: a receiver keeps the value and never fails on it ([00-conventions.md](00-conventions.md#open-enumerations)). An unknown risk level counts as above `CRITICAL`. The decision kind stays closed |
| A new device platform, `web` | `ios`, `android`, `test` | Also `web` |
| Device identifiers | Chosen by the phone: any identifier | Derived from the device's `auth_key`: `dev_` and the first 20 bytes, in lowercase hex, of `SHA-256("latch/v1/device-id" \|\| 0x00 \|\| field(auth_key))`. A phone makes a new `auth_key` for every pairing. The workstation refuses a pairing whose `device_id` is not its key's (`device_id`), the relay refuses such a `pair/complete` and `pair.accept` (`bad_request`), and a relay refuses a `device_id` it already has: a device belongs to one workstation |
| The relay's copy of the device in `pair.completed` | A workstation SHOULD compare it with the handshake payload | MUST: a pairing in which `device_id` or `auth_key` differ is refused |
| The WebSocket address | `<relay>/v1/ws` | `<relay>/v1/ws?workstation_id=<id>`. A relay refuses an address that does not name exactly one workstation with HTTP 400 `bad_request` and opens no WebSocket. A `hello` whose `workstation_id` is not the one in the address is refused with `error`, code `bad_request`, and WebSocket close code 4001, before the signature is looked at. The login signing input is unchanged: it already holds the workstation identifier, and not the path or the query ([02-relay.md](02-relay.md#the-websocket-address)) |
| The pairing link | `v=0`; parameters `r`, `s`, `w`, `n`, `k`, `p`, `i`, `ref` | `v=1`, with a new required parameter `c`: the commitment to a random value the workstation keeps to itself (32 bytes, base64url). A link of version 0, or without `c`, is refused |
| The six-digit code | The first four bytes of HKDF output under `latch/v0/sas`, mod 1,000,000. Both sides could compute it as soon as the handshake was written | Made from the handshake **and** the workstation's reveal value: `SHA-256("latch/v1/pair-code" \|\| 0x00 \|\| field(code_key) \|\| field(value))`, first four bytes, mod 1,000,000. The phone has no code until the workstation has revealed the value, and it checks the value against the link's commitment first; on a mismatch it stops the pairing (`reveal_mismatch`) ([01-pairing.md](01-pairing.md#the-six-digit-code)) |
| Messages from the workstation to a phone | The payload of an envelope was the message. Opening the envelope was the only proof of who wrote it | The payload is **a 64-byte Ed25519 signature by the workstation's identity key, then the message**. The signature is over `"latch/v1/workstation-message" \|\| 0x00 \|\| field(workstation_id) \|\| field(device_id) \|\| session_id \|\| epoch \|\| seq \|\| field(message)`. Every message type is signed. A phone verifies before it parses the message and before its session changes; a payload that does not verify is refused with `message_signature`, nothing is shown, the session stays as it was, and the phone reports a possible attack. The longest message is 65,472 bytes ([03-envelope.md](03-envelope.md#messages-from-the-workstation-are-signed)). Nothing changes in the direction phone to workstation |
| `PushRegistration` | One object with `service` (`apns`, `fcm`, `none`) and three optional members side by side; a member that did not fit the service was kept | **One form per service**, told apart by `service`: `apns` (`token`, `live_activity_token`, `environment`), `fcm` (`token`), the new `web_push` (`endpoint`, `p256dh`, `auth`; all three required) and `none` (no members). A member of another form makes the registration invalid: 400 `bad_request`. For `web_push`: `endpoint` is an `https://` URL of a DNS name with two labels or more, with no port, user name or fragment, at most 2048 bytes; `p256dh` is 65 bytes that start with `0x04`; `auth` is 16 bytes; both base64url without padding ([05-phone-api.md](05-phone-api.md#pushregistration)) |
| `PUT /v1/devices/{device_id}/push-token` | The last request to arrive replaced the registration | The relay keeps, with the registration, the `Latch-Timestamp` of the signed request that set it (0 for the one in the pairing request). A request with a greater timestamp replaces it (204); the same request again changes nothing (204); any other is refused with **410 `expired`** and changes nothing. No signing input changed: the timestamp was already signed ([05-phone-api.md](05-phone-api.md#a-late-request-does-not-put-an-old-registration-back)) |
| A new frame, `pair.reveal`, and a new field of the events answer, `pairing_reveal` | — | The workstation sends `pair.reveal {slot_id, value}` after it has read a sound handshake; the relay returns the value to the pending device as `pairing_reveal` in `GET /v1/devices/{device_id}/events` ([02-relay.md](02-relay.md#pairreveal-workstation-to-relay)). Both are required: a pairing without them shows no code on the phone |

Compatible (a field that may be left out):

| Change | Meaning |
|:--|:--|
| `event.redacted`, `action.redacted` | The phone is shown a scrubbed form. `integrity.action_sha256` covers the real action, so a phone never compares it with what it displays |
| `diff_summary.secrets_hidden`, `hidden_by_repository_rules`, `nested_repositories`, `patch_omitted` | What the diff the phone sees leaves out |
| `agent.agent_id`, `agent.agent_type` | Name a sub-agent |
| `event.attention` | The text of an `ATTENTION` event |
| `replaces_device_id` in the device description | A phone that pairs again names the identifier it had before. The workstation removes that device after the user confirms the new pairing |

`platform` in the device description already had the value `web`; a browser
uses it.

New in the reference crates, with no change on the wire: `Session::prepare_seal`
and `Session::commit_seal` (seal without committing, so that a sender
commits only after the relay took the message; for a workstation the calls
are `prepare_seal_signed` and `seal_signed`, and a phone opens with
`open_signed`), and
`decision::check_unsigned` (every rule of the decision check except the
signature).

Also with no change on the wire, in how the reference crates hold secrets:

| Type | Before | Now |
|:--|:--|:--|
| `latch_proto::pairing::PairingLink` | `pairing_secret` was a public field, and `Debug` printed it | The field is private: read it with `pairing_secret()`, build a link with `PairingLink::new`. `Debug` leaves the secret out. The secret is wiped when the link is dropped, so a field can no longer be moved out of a link: clone it |
| `latch_crypto::keys::AgreementKeypair` | `private` was a public field | Read it with `private()`. `Debug` prints the public key only |
| `latch_crypto::keys::SigningIdentity` | No `Debug` | `Debug` prints the public key only |
| `latch_crypto::blob::SealedBlob` | `key` was a public field and stayed in memory | Read it with `key()`; take the stored bytes with `into_ciphertext()`. The key is wiped when the value is dropped, and `Debug` leaves it out |
| `latch_crypto::session::Session` | Implemented `Serialize` and `Deserialize`, so a session could be read from JSON without the version check | Implements neither. `to_bytes` writes a session and `from_bytes` is the only way to read one; it checks the version and refuses anything after the state. The stored bytes are the same as before |
| `software-signer`, the feature of `latch-crypto` with a decision key in process memory | On by default | Off by default. The test phone, the conformance suite, the vectors and tests turn it on |

Not changed: a device has one decision key (`decision_key`), and it signs
every decision. `user_presence` stays the phone app's own statement
([open-items.md](open-items.md#r-5-user_presence-is-self-reported)).

### Changed after `0.1.0-alpha.1`

Version 1 is a draft until the first release without a pre-release label
([README.md](README.md#versioning)). These changes were made to version 1
after the tag `v0.1.0-alpha.1`, without a new number. A relay, a workstation
and a phone app built from that tag have to be updated together.

No signing input changed. There are two new labels: `latch/v1/command`, for a
signature under a command, and `latch/v1/push-topic`, for the hash that gives
the `Topic` of a Web Push request.

| Change | At `0.1.0-alpha.1` | Now |
|:--|:--|:--|
| Decisions are acknowledged: a new frame, `decision.ack`, and a new field, `seq`, in `decision` | The relay sent a `decision` frame once, or held it until the next `hello` when the workstation was away. A frame written to a connection that broke was lost, and the phone had been told 204 | The relay stores a decision before it answers the phone, numbers it (`decision.seq`) and delivers it at once and again after every `hello_ack`, until the workstation sends `decision.ack {seq}`, or `event.resolved` for the event, or the event expires, or the device is revoked. A workstation acknowledges after it has saved what the decision changed, and acknowledges a decision it refused, cannot use, or has seen before. An acknowledgement has no answer, also when it names a number the relay does not know ([02-relay.md](02-relay.md#decision-relay-to-workstation)) |
| `pair.reveal` is sent again | Sent once. When it was lost with a connection, the phone never showed its six digits | The same frame goes out again after every new login, and for every `pair.completed` that is the same as the accepted one, until the user confirms or declines. No new field; a relay already took the same value twice ([02-relay.md](02-relay.md#pairreveal-workstation-to-relay)) |
| Several decisions of one device for one event | Not stated | The relay holds up to five different ones that are not acknowledged. The sixth is 429 `rate_limited`. The same envelope again is 204 and stored once ([05-phone-api.md](05-phone-api.md#post-v1eventsevent_iddecision)) |
| The same envelope posted again after its delivery ended | Not stated. The reference relay answered 404 once the event was over | 204, also when the workstation has acknowledged the decision or the event is over, until ten minutes after the event's expiry at least. A phone's message sent again after its time: the same. **A phone never takes a seal back**: the number of an envelope is used once it is sealed, whatever the relay answers. A workstation may take one back after a single try that was refused for good ([03-envelope.md](03-envelope.md#when-to-commit), [05-phone-api.md](05-phone-api.md#post-v1eventsevent_iddecision)) |
| An `event.send` that comes again after `event.resolved` | A relay did not need to remember the event. The reference relay took it for a new one, with a second alert and a second count | A relay MUST answer `event.accepted` and do nothing else, until the event's expiry at least ([02-relay.md](02-relay.md#eventaccepted-relay-to-workstation)) |
| What a relay remembers of what it took | Not said | A relay may limit how many repeats it knows, for each device or workstation and never for all together ([05-phone-api.md](05-phone-api.md#post-v1eventsevent_iddecision)) |
| A decision that the user has taken back | "A phone that gets no answer MUST send the same envelope again", without an exception | After a stop the phone sends no older decision of that session again, and after a newer answer no older decision of that event. Their numbers stay used, and the phone goes on waiting for their results ([04-decisions.md](04-decisions.md#when-the-user-takes-an-answer-back)) |
| An answer given without a connection | Not said | A phone may keep it, under four rules: signed answers only, one for an event at the most, a stop deletes those of its session, and sealing moves the answer in one write ([04-decisions.md](04-decisions.md#an-answer-given-without-a-connection)) |
| What follows a refusal of the relay | Said for five codes | One table for workstations and phones: for each code whether the same bytes go out again, when, and what the phone tells the user. New in it: after `unauthorized` the phone tries once more, signed anew with the relay's time; after `unsupported_version` it does not. "The relay did not take it" never means "it did not arrive" ([03-envelope.md](03-envelope.md#when-the-relay-refuses)) |
| `decision_refused` is replaced by `decision_result` | `{"type":"decision_refused","event_id":…,"reason":…}`, to the device whose decision was refused, as an `event.send` of kind `background` | `{"type":"decision_result","event_id":…,"outcome":…,"reason":…,"event_over":…,"decided_by":…,"about":{"decision":…,"nonce":…}}`. `outcome` is `accepted`, `refused`, `too_late` or `resolved`; `reason` only for `refused`; `event_over` required; `decided_by` is `this_device`, `other_device`, `workstation`, `policy`, `timeout` or `withdrawn`. `outcome`, `reason` and `decided_by` are open enumerations. `about` names the decision of this device that `outcome` speaks of, by its kind and its nonce: present for every outcome but `resolved`. A phone that answered twice shows a result only for the answer it names. It is sent to every device of an event that is over, and to one device alone when its decision was refused or came too late ([04-decisions.md](04-decisions.md#telling-the-phone-what-became-of-its-decision)) |
| New reasons of a refused decision | Eleven, a closed enumeration | Also `decided_before_issued`, `denied_by_policy` and `backlog_unfinished`. The enumeration is open |
| A decision dated before its event | Accepted | Refused with `decided_before_issued` when `decided_at_unix_ms` is more than five minutes (`MAX_CLOCK_SKEW_MS`) before the event's `issued_at_unix_ms`. Up to five minutes is accepted ([04-decisions.md](04-decisions.md#checks-before-a-decision-is-accepted)) |
| `event.resolved` carries results | `{"type":"event.resolved","event_id":…}` | Also `deliveries: [{device_id, ciphertext}]`, which may be left out: one envelope with a `decision_result` for each device. The frame acknowledges every decision of the event. A relay takes it for at least ten minutes after the event's expiry and keeps the results for 24 hours ([02-relay.md](02-relay.md#eventresolved-workstation-to-relay)) |
| The events answer is one list | `events` held events. `resolved` held the identifiers of events that were resolved, without a number. No limit on the size of an answer | `events` holds entries under one `seq`. An entry may have a `type`: left out for an event, `message` (with `message_id`, without `event_id`), or `resolved` (`event_id`, and `ciphertext` when there is a result). **`resolved` is gone from the answer.** An answer is one page: the entries with the lowest numbers above `after`, in rising order of `seq`, with `more: true` when the relay holds others after the last one. Entries of type `message` and `resolved` are dropped once a request with an `after` at or above their `seq` came ([05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq)) |
| The event type `EVENT_RESOLVED` and the event's field `resolves_event_id` | Defined, and sent by nobody | Gone. An entry of type `resolved` is the one way to learn that an event is over |
| New frames for envelopes that are not events: `message.send` and `message.accepted` | — | `message.send {message_id, device_id, expires_at_unix_ms, alert?, ciphertext}` from the workstation, answered `message.accepted {message_id}` or `error` with the `message_id` in `reference`. At most 24 hours of life. Counts against no quota. `alert: true` asks for an alert push; without it there is none ([02-relay.md](02-relay.md#messagesend-workstation-to-relay)) |
| Stopping an agent at any time: a new message of the phone, `command`, with a new label, `latch/v1/command` | A phone could answer a loop notice with `KILL`, and nothing else | `{"type":"command","command":{…,"signature":…}}` with `command: "STOP"`, for a session named by `harness` and `session_id` of an event. Signed with the decision key; at least `device_unlocked`; a life of at most ten minutes; carried out once for each `command_id`. The workstation answers with `command_result {command_id, outcome, reason?, until_unix_ms?}`, `outcome` being `stopped`, `told`, `kept` or `refused` ([04-decisions.md](04-decisions.md#stopping-an-agent-at-any-time)) |
| What a stop ends | — | Also the grants: one given in the session is removed, and one for the repository no longer counts for this session. A `KILL` does the same ([04-decisions.md](04-decisions.md#what-a-stop-does)) |
| A new request, `POST /v1/devices/{device_id}/messages`, and new frames `message` and `message.ack` | — | The body is `{message_id, expires_at_unix_ms, ciphertext}` and the answer 204: the relay has stored the message. It passes it on as `message {device_id, message_id, ciphertext}`, again after every `hello_ack`, until `message.ack {device_id, message_id}`, the message's end or the device's revocation. The request counts against no push quota ([05-phone-api.md](05-phone-api.md#post-v1devicesdevice_idmessages), [02-relay.md](02-relay.md#message-relay-to-workstation)) |
| The order after a login, and a new field of `hello_ack`, `backlog` | Not stated | After `hello_ack` the relay sends stored decisions and messages in one order, that of their arrival. `backlog` is their number; left out, 0. A workstation reads all of them before a decision among them lets an action run, so that an older approval does not overtake a stop ([02-relay.md](02-relay.md#what-a-relay-sends-again-after-a-login)) |
| A backlog that never ends | — | After two minutes of connection without all the announced frames, the reference workstation refuses the decisions that let an action run, with `backlog_unfinished`, and acknowledges them. The others, such as `DENY` and `KILL`, count. A frame of type `decision` or `message` that cannot be read counts as one of the announced ([02-relay.md](02-relay.md#what-a-relay-sends-again-after-a-login)) |
| What a relay can do | A workstation tried a frame and was answered `bad_request` | `hello_ack.features` names it: `decision_ack`, `results`, `messages`, `commands`. A workstation sends the new frames only to a relay that names them ([02-relay.md](02-relay.md#features-of-a-relay)) |
| A frame a relay does not act on | The reference relay answered a frame over its rate limit with an `error` without `reference` | The `error` names the frame in `reference`, or the relay closes the connection. A relay MUST NOT drop a frame in silence ([02-relay.md](02-relay.md#errors)) |
| Messages in a day | — | A relay may refuse messages with `rate_limited` over a daily limit for each device and direction, of 200 at least ([02-relay.md](02-relay.md#messages-in-a-day)) |
| What a push carries | Not defined | One body for all three services: `{"v":"1","k":"alert\|background\|clear","e":"<event id>","d":"<device id>","s":"<seq>","x":"<expiry>","c":"<envelope>"}`, every value a string; `m` with a message identifier in place of `e` for a push that is not about an event; `c` left out when the envelope is over 2631 bytes. Where it sits in APNs, FCM and Web Push, and what a relay sets for each `kind` and `urgency`, is defined. A browser is sent alerts only ([05-phone-api.md](05-phone-api.md#push-payloads)) |
| What a phone does after a 401 | It could not tell a wrong clock from its removal | Every answer of a relay carries `Date` and `Access-Control-Expose-Headers: Date`. The phone signs once more with that time. A 401 or 403 without the relay's error body says nothing. A second 401 of the relay means that this relay does not know the device any more: the phone says so, sends nothing more and offers to pair again ([05-phone-api.md](05-phone-api.md#after-a-401)) |
| How many frames a workstation sends | Not said. The reference workstation sent everything it had kept at once, and a relay that closes the connection for that would have met it again after each login | A relay takes at least 200 at once and then 100 a second; a workstation stays under that. A relay answers what is over its limit with `rate_limited` and leaves the connection open; it may close it from 2,000 at once on ([02-relay.md](02-relay.md#how-many-frames-a-workstation-sends)) |
| A pairing frame that the relay answers with `rate_limited` or `internal` | The pairing ended | `pair.init` and `pair.reveal` are sent again ([02-relay.md](02-relay.md#errors)) |
| `message_id` of a workstation | "New for every message" | Unique for the workstation, also over its devices ([02-relay.md](02-relay.md#messagesend-workstation-to-relay)) |
| Results of events that the relay does not hold | Taken without a limit | A relay may limit in a day how many it takes, at 200 for a workstation or more, and answers one more with `rate_limited` and the `event_id` ([02-relay.md](02-relay.md#eventresolved-workstation-to-relay)) |
| When a phone asks after an answer or a stop | Not said | While the app is in front, 250 milliseconds after the relay took it, then after 0.5, 1, 2, 4 and 8 seconds, then every 15 seconds up to two minutes ([05-phone-api.md](05-phone-api.md#when-a-phone-asks-after-an-answer-or-a-stop)) |
| What a `clear` is good for | Not said | A phone does not rely on one to learn a result or an end: iOS lets only a few silent pushes through in an hour ([05-phone-api.md](05-phone-api.md#a-clear-may-never-arrive)) |
| What a push moves | Not said | Nothing. A phone takes `after` only from the answer to its events request, never from a push |
| How often a push is sent | "At most one push" for a delivery | One; a relay may repeat it while it does not know whether the service took it, with the same collapse identifier, and never once it knows. Compatible |
| `request_id` | Any text, without a limit | 1 to 128 characters. A relay may refuse a longer identifier with `bad_request`, without repeating it. The reference workstation uses about 30 |
| The compression byte of an envelope | `0` only | `1`: a raw DEFLATE stream whose output is the payload, 1 to 65,536 bytes, with the limit kept while unpacking. Every receiver has to read it. Three new details of the error `envelope`: `bad compressed payload`, `empty compressed payload`, `compressed payload too large` ([03-envelope.md](03-envelope.md#compression)) |
| `diff_summary.inline_hunks` | `{"encoding":"plain","data":"<base64url>"}` | A workstation sends a phone `{"encoding":"text","text":"<the diff>"}`. `plain` is still read ([07-events.md](07-events.md#diff_summary)) |
| `INLINE_PATCH_MAX_BYTES` | 896 | 8,192, as a ceiling. Whether the event travels in its push is decided by the length of its envelope. An event that does not fit is sent whole and fetched: nothing is left out of it for the push ([05-phone-api.md](05-phone-api.md#size)) |
| `PushRegistration`, `apns` | `token`, `live_activity_token`, `environment` | `token`, `app_id`, `live_activity` (`start_token`, and `updates` with an `activity_id` and a `token` for each of at most 8 Live Activities), `environment`. `live_activity_token` is refused ([05-phone-api.md](05-phone-api.md#pushregistration)) |
| `PushRegistration`, `fcm` | `token` | Also `app_id`, which may be left out |
| `PushRegistration`, `web_push` | `endpoint`, `p256dh`, `auth` | Also `key_id`, required: the relay's name for the key the subscription was made with |
| Tokens in a registration | Any text | 1 to 4096 bytes of printable ASCII without a space. `app_id` is 1 to 155 bytes from `A-Z a-z 0-9 . - _` |
| `PUT /v1/devices/{device_id}/push-token` | 204, 400, 410 | Also 404 `not_found`, for a browser's registration made for another key than the relay's present one. The same registration in a pairing request makes it 400 |
| A new request, `GET /v1/push/web-key` | — | Not signed. `{"key_id":…,"public_key":…}`: the key a browser subscribes with, or 404 when the relay sends no pushes to browsers ([05-phone-api.md](05-phone-api.md#get-v1pushweb-key)) |
| A new request, `GET /v1/events/{event_id}` | — | Signed. The one event a push left out, as an entry of the events answer, or 404 ([05-phone-api.md](05-phone-api.md#get-v1eventsevent_id)) |

### Changed after `0.1.0-alpha.2`

These changes were made to version 1 after the tag `v0.1.0-alpha.2`, without a
new number. They are about one thing, the card that a phone shows on its lock
screen while agents work. **Everything else works between a program from that tag
and a newer one**: pairing, requests, decisions, results and stops. A card needs a
new workstation, a new relay and a new app.

No signing input changed. There are four new labels: `latch/v1/card-key`,
`latch/v1/card-next` and `latch/v1/card-seal`, HKDF infos for the card key, the one
after it and the key that seals, and `latch/v1/card`, for the associated data of a
sealed state.

| Change | At `0.1.0-alpha.2` | Now |
|:--|:--|:--|
| The state of the agents, for a Live Activity | Cleartext, in `event.send`: `live_activity {status, pending_count, running_count, oldest_expires_at_unix_ms?}`. The text gave as the reason that iOS shows an update without running any code of the app. That is not so: the app's own extension draws it | **Encrypted for each device**, in a frame of its own. Nothing about the agents is readable but whether a card is needed ([05-phone-api.md](05-phone-api.md#the-card)) |
| `event.send` | `live_activity`, and a `kind` `live_activity` | Both are gone. A relay ignores the field, as any it does not know, and refuses the kind. The reference workstation never sent either. The same `kind` is gone from the events answer |
| A key for the card | — | `card_key`, 32 bytes, derived at pairing next to the session identifier. **A pairing from before has none and cannot get one**: that phone shows no card until it pairs again. Everything else of the pairing goes on ([01-pairing.md](01-pairing.md#key-derivation)). The stored session has a new optional field, `card_chain`, under the same `state_version` |
| How long that key lasts | — | **A one-way chain.** The workstation moves on once a day and forgets the key before; the step stands in clear in each state, and the phone follows, up to 4096 steps at once. A stolen key opens nothing of an earlier step ([03-envelope.md](03-envelope.md#the-key-moves-on)) |
| The sealed state | — | XChaCha20-Poly1305 under a key derived from the card key, always 1197 bytes in the full form and 301 in the short one ([03-envelope.md](03-envelope.md#the-sealed-state-of-the-card)) |
| What a state says | `running`, `waiting_for_you`, `blocked`, `done` | Also `unknown`, with `since_unix_ms`, and every status that a phone does not know is read as it. Every state has its own time, `said_at_unix_ms`, later than the one before it also after a restart; a phone takes none that lies more than five minutes in its future ([05-phone-api.md](05-phone-api.md#how-old-a-state-is)). `first_expires_at_unix_ms` takes the place of `oldest_expires_at_unix_ms`: the oldest request need not be the first to run out. `work_began_at_unix_ms` is required while agents work. `done` says since when |
| The question on the card | Any text of the user was forbidden in the state | With `waiting_for_you` the full form can hold the request that waits longest, whole or with a word that says what is missing, with the harness, the repository, the worktree and whether the harness asks nobody else. A phone may offer `DENY` for it, and `APPROVE` under the rule of its notifications, but never where a text holds a character that nobody sees. With more than one paired computer it shows which one asks. **No new kind of decision, and no other check.** The phone computes the digest from the action it shows and signs that one ([05-phone-api.md](05-phone-api.md#answering-from-the-card)) |
| New frames: `live_activity.update` and `live_activity.wanted` | — | The workstation says how its agents are, whole each time, and the relay which devices want to know. For a relay that names the new feature `live_activity`. No queue and no quota ([02-relay.md](02-relay.md#the-card-on-a-phones-lock-screen)). A workstation from before ignores `live_activity.wanted` and notes it in its log |
| The events answer | — | A new optional member, `live_activity {state, away_since_unix_ms?}` ([05-phone-api.md](05-phone-api.md#get-v1devicesdevice_ideventsafterseq)) |
| `PushRegistration`, `apns` | `live_activity` without a member was the same as leaving it out | That it is there says that the user wants the card, also when it is empty |
| `PushRegistration`, `fcm` | `live_activity` was refused | An empty object when the user wants the card. **A relay from before answers it with 400 `bad_request`**, and holds what it held. An app that gets that answer registers again without the member and shows no card |
| Pushes about the card | "Apple's format, not defined here" | What `content-state` holds, for up to five workstations at once, and a data message with `k` = `card` for Android ([05-phone-api.md](05-phone-api.md#pushes-about-the-card)) |
| How often a workstation sends `ping` | Not said. The reference workstation: every 30 seconds | At least every 30 seconds. A relay that hears nothing for 90 seconds tells the phones that the workstation is away ([02-relay.md](02-relay.md#when-a-workstation-is-away)) |

## Local protocol version 1

`LOCAL_PROTOCOL_VERSION` goes from 0 to 1. This is the protocol between
`latchd` and the programs on the same machine ([06-local.md](06-local.md)).
A daemon of one version does not serve a client of the other: `hello` is
answered with `unsupported_version`. The daemon, the command line and the
adapters are built from one source tree and are updated together.

Not compatible:

| Change | Before | Now |
|:--|:--|:--|
| A new request, `withdraw` | An adapter could take back a waiting request only by closing its connection | `{"op":"withdraw",…}` ends the event on the phones; a `gate` that waits for it is answered `ask` with `decided_by: "withdrawn"`. **Only the caller that raised the event may send it**: it names the event with `event_id` on the connection that raised it, or it gives the `withdraw_key` it sent with the `gate`, on any connection. A `withdraw` that names an event from another connection without its key is refused with `not_allowed` ([06-local.md](06-local.md#who-may-withdraw)) |
| A new error code, `not_allowed` | — | The caller may not do this. Given to a `withdraw` of an event another caller raised |
| New values of `decided_by` | A request from an adapter that cannot block was answered with `policy`; with no device paired, `offline` | `cannot_block` and `no_device`. Also `withdrawn`. A client that matches on `decided_by` has to know them |
| A new error code, `pairing_refused` | A pairing the daemon or the relay refused was `bad_request` or `relay_unavailable` | `pairing_refused` |
| `pair.code` carries `platform` | `slot_id`, `code`, `device_label` | Also `platform`, required |
| `status` carries `away_reason` | — | Required. Also the optional `away_until_unix_ms`, `quota`, `relay_disconnect_reason`, `relay_disconnected_since_unix_ms` and `config_problem`, and `repository` and `cwd` in each pending event |
| `attention` notices | Sent to the phone as a `RUN_COMPLETE` event with the outcome `needs_attention` | Sent as an `ATTENTION` event |
| `loop_detected` notices | Sent with no capabilities and not kept: a decision for one was refused as unknown | Kept until answered or expired. `CONTINUE` is accepted; `STEER`, `PAUSE` and `KILL` when `notify` says the adapter can carry them out |

Compatible (a field that may be left out, with the old behaviour when it is):

| Change | Meaning |
|:--|:--|
| `away.duration_ms` | How long `on` or `off` lasts. Left out, the daemon's configured time, as before |
| `gate.mode` | `observe_only`: judged by policy and logged, never sent to a phone. Left out, `decide`, as before |
| `gate.withdraw_key` | A secret the caller chose, at least 128 random bits as 22 to 128 characters of `A-Z a-z 0-9 - _`, with which it can take the request back. Never shown by the daemon. Left out, the request can be taken back only on its own connection, or by closing it |
| `notify.capabilities` | What the adapter can do later if the phone answers a loop notice. Left out, nothing |
| `pair.code`: `replaces`; `pair.done`: `replaced_device_id` | The paired device that a new pairing removes, when the phone said it replaces one ([01-pairing.md](01-pairing.md#pairing-again)) |
| `broken_since_unix_ms` in each entry of `devices` (`status` and `devices.list`) | The phone said, in a notice the daemon verified, that it cannot use this pairing's session. Show it and tell the user to pair again. Left out for a pairing that works |
| `relay_problems` in `status` | What is wrong with the relay besides the connection. Left out when nothing is. `backlog_unfinished`: decisions of phones that let an action run are refused for now. `clock_differs`: the relay's clock is more than five minutes away from this computer's |
| `gate` answer: `stop_run` | The user asked for the whole run to stop. Left out, `false` |
| `agent.agent_id`, `agent.agent_type` | Name a sub-agent |
| `diff` in `gate` | The new optional fields of a diff summary ([07-events.md](07-events.md#diff_summary)). An inline patch over the protocol's limit (`INLINE_PATCH_MAX_BYTES`) is not sent to the phone; the summary then says `patch_omitted` |

Added after `0.1.0-alpha.2`, all compatible, and the version stays 1. Another
number would make every hook refuse a daemon from the release before or after it,
and a hook without an answer lets the action run:

| Change | Meaning |
|:--|:--|
| A new request, `run` | An adapter reports when a turn begins and ends and when the harness asks its user something. A daemon that does not know it answers `bad_request`, and the adapter goes on ([06-local.md](06-local.md#run)) |
| `gate.run`, `notify.run` | Which turn the call or the notice belongs to, and whether the adapter hears of every end |
| `status`: `agents`, `not_followed` | How the agents are, as the phones are told, and the harnesses of which that cannot be said |
| `card_needs_pairing` in each entry of `devices` | The phone wants the card and has to pair again for it |

Stated about [the card](05-phone-api.md#the-card), with no change of any message:

- a push to an iPhone that names fewer than five workstations is the complete list, and
  one that ends the card names none;
- a question that a newer state does not repeat is over when the first request of that
  state runs out after it;
- of two states with the same time, an events answer and a push to an iPhone bring back
  a card that was taken off, and a push to an Android phone does not;
- the newest activity stands last in `updates`, and a relay may update only the last two;
- a relay may hold back news that are not urgent for two minutes, and for Android for
  three; the urgent ones have no collapse key there;
- how a push starts a card is not defined yet.

Stated, and not changed: `pair.confirm` with `accept: false` answers `ok`.
