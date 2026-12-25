# Latch protocol specification

**Status: version 1, draft. Not reviewed.** Nothing here has had an external
security review. Version 1 is a draft: it can still change, in ways that are
not compatible, until the first release without a pre-release label
([Versioning](#versioning)). Do not rely on it to protect anything yet.

This directory describes how the three parts of Latch talk to each other. It is
written for people who build a relay or a phone app without reading the Rust
code. The reference implementation is `crates/latch-proto` (data shapes) and
`crates/latch-crypto` (cryptography). Where this text and that code disagree,
the code is right and the text has a bug: please report it.

## The three parties

| Party | What it is | What it holds |
|:--|:--|:--|
| **Workstation** | The `latchd` daemon on the user's computer | Its Ed25519 identity key; one session per paired phone; each phone's public keys |
| **Phone** | The app on the user's phone | A P-256 decision key in hardware; an Ed25519 request key; an X25519 agreement key; one session per paired workstation |
| **Relay** | A server between them | Account and routing data; push tokens; ciphertext in transit. No key that opens an envelope, and no key that signs a decision |

The workstation and the phone never connect to each other. The workstation
keeps one outbound WebSocket to the relay. The phone makes HTTPS requests to
the relay and receives push notifications.

### What each party can and cannot do

**The workstation** creates events, encrypts one copy for each paired phone,
and is the only party that accepts or refuses a decision. It checks the
phone's signature, that the decision names the exact pending action, and that
the request has not expired ([04-decisions.md](04-decisions.md)).

**The phone** reads events and signs decisions. It cannot make the workstation
run anything the workstation did not ask about: a decision only answers an
event the workstation issued.

**The relay** can see:

- the workstation's identifier, identity public key and client name, and when
  it is connected;
- each device's identifier, Ed25519 request key and push registration: its
  push tokens, which app they belong to, whether the user wants the card on
  the lock screen and how many Live Activities are on show or, for a browser,
  its push endpoint and the two keys of the subscription;
- for each event: its identifier, delivery kind, urgency, expiry time, which
  devices it goes to, and the size of the ciphertext rounded up to 512 bytes.
  For an event that was compressed to fit in a push, that size depends a
  little on what the event says
  ([03-envelope.md](03-envelope.md#when-a-workstation-compresses));
- the cleartext envelope header: direction, epoch and sequence number, so it
  can count messages in each session;
- while a phone wants the card: whether one is needed, and when the state of
  the agents changes. The state itself is encrypted and has always the same
  length ([05-phone-api.md](05-phone-api.md#what-others-can-learn));
- that a device answered an event and when, but not what it answered;
- during pairing: the slot, the handshake message (the phone's ephemeral public
  key in clear, everything else encrypted), and the device's request key;
- the size and hash of each encrypted blob.

The relay cannot:

- read an event, a diff, a decision or the state of the agents;
- forge an event for a phone or a decision for a workstation, because it holds
  no session key and no decision key;
- learn the pairing link. The link's secret is in a QR code on the user's
  screen, and in the web form it sits in the URL fragment, which browsers do
  not send to a server.

The relay can still drop, delay, repeat or reorder messages, refuse service,
report false quota numbers, and say falsely that a workstation is away.
Repeated envelopes are refused by sequence number
([03-envelope.md](03-envelope.md)). A state of the card that comes again, or
late, is known by the time in it.
The rest is a limit of the design, listed in [open-items.md](open-items.md).

## Files

| File | Contents |
|:--|:--|
| [00-conventions.md](00-conventions.md) | Encodings used everywhere: JSON rules, byte strings, length-prefixed fields, JSON text, identifiers, version numbers |
| [01-pairing.md](01-pairing.md) | The pairing link, the Noise handshake, key derivation, the six-digit code |
| [02-relay.md](02-relay.md) | The workstation's WebSocket: every frame, the login signature, error codes, quotas |
| [03-envelope.md](03-envelope.md) | Envelope layout, the ratchet, sequence numbers, stored session state, blobs, the sealed state of the card |
| [04-decisions.md](04-decisions.md) | The decision body, its signing input and signature, every check before it is accepted, and what the phone is told; stopping an agent at any time |
| [05-phone-api.md](05-phone-api.md) | The phone's HTTPS requests, request signing, the messages inside envelopes, what a push carries, the card on the lock screen |
| [06-local.md](06-local.md) | The local socket protocol between `latchd` and hooks, adapters and the command line |
| [07-events.md](07-events.md) | The event model: every field, the action digest, which decisions each event accepts |
| [open-items.md](open-items.md) | What this version does not settle, where the code differs from earlier design notes, and a first review of weak points |
| [CHANGELOG.md](CHANGELOG.md) | What changed between versions, and which changes are not compatible |
| `schemas/` | JSON Schema for every wire type, generated from `latch-proto` |
| `vectors/` | Test vectors with fixed inputs and expected outputs, including cases that must fail |
| `examples/` | The example messages shown in these files, generated from the real types |

## Generated files

`schemas/`, `vectors/` and `examples/` are written by the `latch-vectors` crate
from the real types and the real cryptography, with fixed keys that are plainly
fake (one byte repeated). Do not edit them by hand.

```sh
cargo run -p latch-vectors              # rewrite them
cargo run -p latch-vectors -- --check   # exit 1 if any is out of date
```

Every example in these markdown files sits under a comment of the form
`<!-- include: examples/... -->`. The same tool copies the generated file into
the block below that comment, and the tests fail when a block is stale. An
example in this specification is therefore always something the code produced.

What the tests of `latch-vectors` establish:

- the committed files equal what the code generates today;
- every vector holds against `latch-proto` and `latch-crypto`, and every
  negative vector fails for the stated reason;
- the pairing handshake, key derivation, envelope and blob formats and the
  layout of identifiers, built a second time from primitives by following
  this text, give the same bytes as the library.

What they do not establish: that the design is secure. See the status line at
the top.

### Schemas

One file per top-level message. Types used inside a message are under `$defs`
in each file that uses them. The schemas come from the Rust types and are less
strict than the text in two ways: a byte string is described only as a string,
with no pattern or length, and no schema forbids extra properties.

### Vectors

| File | Covers |
|:--|:--|
| `vectors/pairing.json` | Link text in both forms, the handshake message, the code, the first envelopes of the session; refused handshakes, among them device descriptions with unusable public keys; accepted and refused links |
| `vectors/envelope.json` | Sealing in both directions with every intermediate value; out-of-order delivery; the skip limit; compressed payloads that open; refused envelopes, among them every compressed payload a receiver must refuse, each with whether it is answered with a "session broken" notice |
| `vectors/notice.json` | "Session broken" notices from both sides with their signing inputs; notices that do not count, each with the reason; when the sending limit allows a notice |
| `vectors/decision.json` | Signing inputs, signatures that verify, and a decision refused by each check; edited arguments signed as text, the same arguments written again under the old signature, and texts that are not read as a decision |
| `vectors/command.json` | Commands that stop an agent: signing inputs, signatures that verify, a command refused by each check, and texts that are not read as a command |
| `vectors/action-digest.json` | JSON text: texts that are accepted and kept byte for byte, and texts that are refused (`not_json`, `duplicate_key`, `too_deep`). Action digests, with one value of the arguments written in several ways and a different digest for each; actions that are not read |
| `vectors/relay-hello.json` | The workstation login signature; relay URLs and the host that is signed for each |
| `vectors/phone-request.json` | The phone request signature; accepted and refused texts of the timestamp header |
| `vectors/push-registration.json` | Push registrations of each service, and ones that must be refused; accepted and refused push endpoints of a browser; the rule that orders registrations, case by case |
| `vectors/push-body.json` | The body of a push, and texts that are not one; which envelopes travel in a push; what a relay sets for each service; the topic of a Web Push request |
| `vectors/blob.json` | Blob encryption |
| `vectors/card.json` | The keys of the card for some steps; sealed states in both forms, ones of a later step, and ones that must not open; questions that are not what their digest covers, which take no answer; how a phone reads a state it does not fully understand; what a question says when it fits and when it does not; pushes about the card to an Android app |
| `vectors/identifiers.json` | Identifiers built from stated inputs; texts that are and are not identifiers; device identifiers with the key each comes from, and pairs of identifier and key that must be refused |
| `vectors/unknown-values.json` | One text for each open enumeration with a value this version does not know, which a receiver must read and write back unchanged; a decision of an unknown kind, which must be refused |

In every file, binary values are lowercase hex in fields whose name ends in
`_hex`. A value split into named parts (`*_parts`) is the concatenation of the
parts in order. A field named `expected_error` gives the reason a negative
vector must fail, using the names in the table below.

| Name in a vector file | Meaning |
|:--|:--|
| `handshake` | The pairing handshake message was not accepted |
| `pairing_payload` | The handshake was sound but the device description inside it could not be read, or its device identifier is not a valid identifier |
| `reveal_mismatch` | The value handed to the phone as the workstation's reveal is not the one the pairing link committed to. The phone shows no code and stops the pairing ([01-pairing.md](01-pairing.md#the-order-of-the-messages)) |
| `device_id` | The handshake was sound but the device identifier is not the one the device's `auth_key` gives ([00-conventions.md](00-conventions.md#device-identifiers)) |
| `device_key: decision_key`, `device_key: auth_key` | The handshake was sound but that public key in the device description cannot be used ([01-pairing.md](01-pairing.md#what-the-workstation-checks-in-the-payload)) |
| `envelope: <detail>` | The envelope or its plaintext framing is malformed |
| `wrong_session` | The envelope's direction or epoch does not fit the receiving session |
| `unknown_session` | The envelope names a session identifier the receiver does not hold for this pairing |
| `notice` | A "session broken" notice is about another pairing or another session, or names the wrong sender ([03-envelope.md](03-envelope.md#when-a-notice-counts)) |
| `authentication` | The AEAD tag did not verify |
| `message_signature` | The envelope opened, and its payload is not a message signed by the workstation's identity key for that sequence number of that session. The phone shows nothing, keeps its session as it was, and reports a possible attack ([03-envelope.md](03-envelope.md#messages-from-the-workstation-are-signed)) |
| `signature_required` | Not a wire error: the reference crate refuses to seal a workstation's message without a signature, and to open one on a phone without verifying it |
| `replay: <n>` | Sequence number `n` was opened before |
| `too_far_ahead` | The sequence number is more than 65536 past the next expected one. For a state of the card: its step is more than 4096 past the receiver's |
| `too_old: <n>` | Sequence number `n` is below the receiver's floor: its key was discarded, or it was opened long ago. For a state of the card: `n` is a step before the receiver's |
| `not_next` | `commit_seal` was given a prepared envelope that is not the next one the session sends |
| `too_large` | The envelope body is over the size limit |
| `key` | A key has the wrong length or is not a valid key |
| `signature` | An Ed25519 signature did not verify |
| `pairing_link: <detail>`, `encoding` | The pairing link was refused |
| `relay_url: <detail>` | A relay URL has no host that can be signed ([02-relay.md](02-relay.md#the-relay-host)) |
| `wrong_target`, `bad_signature`, `action_changed`, `files_changed`, `expired`, `decided_before_issued`, `not_accepted`, `presence_required`, `incomplete`, `unexpected_field`, `invalid_grant`, `invalid_comments` | The decision check that failed ([04-decisions.md](04-decisions.md#checks-before-a-decision-is-accepted)) |
| `wrong_target`, `bad_signature`, `expired`, `issued_in_future`, `invalid_lifetime`, `presence_required`, `incomplete` | In `vectors/command.json`: the command check that failed ([04-decisions.md](04-decisions.md#checks-before-a-command-is-accepted)) |
| `push_registration` | The JSON is not a push registration: no service or an unknown one, a member of another service, a browser's registration without one of its four members, or a value that is not in its exact form ([05-phone-api.md](05-phone-api.md#pushregistration)) |
| `push_body` | The JSON is not the body of a push. The phone asks the relay for its deliveries instead ([05-phone-api.md](05-phone-api.md#what-a-phone-does-with-a-push)) |
| `web_push_key` | The JSON is not the relay's Web Push key: `key_id` is not an identifier, or `public_key` is not 65 bytes that start with `0x04` ([05-phone-api.md](05-phone-api.md#get-v1pushweb-key)) |
| `not_json`, `duplicate_key`, `too_deep` | Why a text is not JSON text ([00-conventions.md](00-conventions.md#json-text)) |

Lists of texts that must be accepted or refused (`link_acceptances`,
`signing_hosts`, `timestamps`, `accepted`, `endpoints` and their
counterparts) need no
error name: an implementation passes when it accepts every text in the first
list, with the stated result, and refuses every text in the second.

## Versioning

Several version numbers exist. All are listed in
[00-conventions.md](00-conventions.md#version-numbers).

- `PROTOCOL_VERSION` (now `1`) covers relay frames, envelopes and signing
  inputs. The relay lists the versions it accepts in its first frame and the
  workstation states the one it uses. It is bumped on any incompatible change.
- A change is **compatible** when an implementation of the old version still
  works with one of the new: a new optional field with a default, for example.
  Receivers ignore object fields they do not know.
- A change is **incompatible** when it alters a byte layout, a signing input, a
  key derivation or the meaning of an existing field, when it makes a
  receiver refuse something it took before or take something it refused
  before, or when it adds a value to a closed enumeration.
- **A new value of an open enumeration is compatible.** Since version 1
  these are open: event types, risk levels, hunk encodings, device
  platforms, error codes, the frame types in both directions on the
  WebSocket, the message types in both directions inside envelopes, the
  types of an entry in the events answer, the outcomes and reasons in
  `decision_result` and `command_result`, and what a state of the card says. A
  receiver that meets a value it does not know **never fails on it**: it
  ignores the frame or message, shows a generic notice, or treats the value
  as the strictest case, as the table in
  [00-conventions.md](00-conventions.md#open-enumerations) says for each
  one, and it writes the value back unchanged wherever it passes it on. So a
  later version can add an event type, a frame or an error code without a
  new `PROTOCOL_VERSION`, and an older peer degrades in the stated way
  instead of breaking.

  Adding a value is compatible; relying on it is not. A sender that needs
  the receiver to *act* on a new value (a workstation that needs an answer
  to a new event type, say) cannot assume that an older receiver will.
  There is no version exchange between phone and workstation yet
  ([open-items.md](open-items.md#r-7-what-is-left-of-unknown-values)).
- **A new value of a closed enumeration is incompatible** and needs a new
  `PROTOCOL_VERSION`. Closed are: the decision kind, the command,
  `user_presence`, the scope of a pattern grant, the signature algorithm,
  the `kind` and `urgency` of a delivery, the push `service` and
  `environment`, and everything in the
  local protocol. A receiver refuses a message that holds a value of these
  that it does not know. For the decision kind this is a safety rule and
  will not change: a workstation never acts on a decision it does not
  understand.
- Version 1 is not compatible with version 0; what changed is in
  [CHANGELOG.md](CHANGELOG.md). **Version 1 is a draft.** Until the first
  release without a pre-release label (a version such as `0.1.0-alpha.1` has
  one), version 1 can change without a new number, also in ways that are
  not compatible, and nothing is promised between two commits. Each such
  change is listed in [CHANGELOG.md](CHANGELOG.md). The rule
  for contributors is in `CONTRIBUTING.md`: a change to `latch-proto`,
  `latch-crypto` or this directory updates the text, regenerates the vectors,
  and bumps `PROTOCOL_VERSION` when it is incompatible.

## Words

"MUST", "MUST NOT" and "SHOULD" are used as in RFC 2119. A statement without
one of these words describes what the reference implementation does.
