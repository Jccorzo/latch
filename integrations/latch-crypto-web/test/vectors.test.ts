// The test vectors of the protocol specification (docs/protocol/vectors),
// through the JavaScript API.
//
// Every vector a phone can check is here, the accepted and the refused.
// What is not here, and why, is said at the end of this file.

import assert from "node:assert/strict";
import test from "node:test";
import { codeOf, latch, testing, throwsCode } from "./support/checked.ts";
import type { DecisionKind, DecisionOptions, LatchErrorCode, PushRegistration } from "./support/checked.ts";
import {
  atTime,
  base64url,
  concat,
  fromBase64url,
  hex,
  stateFrom,
  text,
  toHex,
  utf8,
  vectors,
  withRandom,
  type Vectors,
} from "./support/env.ts";

const RELAY = "https://relay.example";

const pairing = vectors("pairing.json");
const decision = vectors("decision.json");
const command = vectors("command.json");
const envelope = vectors("envelope.json");
const requests = vectors("phone-request.json");
const notice = vectors("notice.json");
const blob = vectors("blob.json");
const identifiers = vectors("identifiers.json");
const push = vectors("push-registration.json");
const card = vectors("card.json");
const pushBody = vectors("push-body.json");
const digests = vectors("action-digest.json");
const unknown = vectors("unknown-values.json");

/** The phone of the examples: its keys are in the vectors. */
const device = pairing.vectors[0].inputs.device;
const decisionPublicKey = hex(decision.decision_public_sec1_hex);

/** `SCREAMING_SNAKE` or `snake_case`, as the wire has it, in camel case. */
function camel(wire: string): string {
  return wire.toLowerCase().replace(/_([a-z0-9])/g, (_, letter: string) => letter.toUpperCase());
}

/** An envelope that names a session and a number, with noise for ciphertext. */
function unopenable(sessionId: Uint8Array, seq: bigint): Uint8Array {
  const header = Buffer.alloc(3 + 16 + 4 + 8);
  header.set([2, 1, 0], 0);
  header.set(sessionId, 3);
  header.writeBigUInt64BE(seq, 23);
  return concat(header, new Uint8Array(552).fill(7));
}

// ---------------------------------------------------------------- pairing

test("pairing.json: every accepted link parses to its parts", () => {
  assert.equal(pairing.link_acceptances.length, 10);
  for (const link of pairing.link_acceptances) {
    const info = latch.parsePairingLink(link.url);
    assert.equal(info.relayUrl, link.parsed.relay, link.name);
    assert.equal(info.slotId, link.parsed.slot_id, link.name);
    assert.equal(info.workstationId, link.parsed.workstation_id, link.name);
    assert.equal(info.workstationLabel, link.parsed.workstation_label, link.name);
    assert.equal(toHex(info.workstationIdentityKey), link.parsed.identity_key_hex, link.name);
    assert.equal(info.referrer ?? null, link.parsed.referrer, link.name);
  }
  // Both forms of each vector's link: for the app and for the web site.
  for (const vector of pairing.vectors) {
    for (const url of [vector.expected.app_url, vector.expected.web_url]) {
      const info = latch.parsePairingLink(url);
      assert.equal(info.slotId, vector.inputs.slot_id);
      assert.equal(toHex(info.workstationIdentityKey), vector.expected.workstation_identity_public_hex);
      assert.equal(info.referrer ?? null, vector.inputs.referrer);
    }
  }
});

test("pairing.json: every refused link is refused, by the parser and by the answer", () => {
  assert.equal(pairing.link_rejections.length, 48);
  const agreementKey = hex(pairing.vectors[0].inputs.device_agreement_private_hex);
  for (const link of pairing.link_rejections) {
    throwsCode(() => latch.parsePairingLink(link.url), "InvalidPairingLink", link.name);
    throwsCode(
      () =>
        latch.respondToPairingWithPublicAuthKey(
          link.url,
          agreementKey,
          fromBase64url(device.auth_key),
          decisionPublicKey,
          { label: "Test phone", platform: "web" },
        ),
      "InvalidPairingLink",
      link.name,
    );
  }
});

test("pairing.json: the answer names the device, the workstation and the relay of the vector", () => {
  for (const vector of pairing.vectors) {
    const inputs = vector.inputs;
    const answer = latch.respondToPairingWithPublicAuthKey(
      vector.expected.app_url,
      hex(inputs.device_agreement_private_hex),
      fromBase64url(inputs.device.auth_key),
      fromBase64url(inputs.device.decision_key),
      {
        label: inputs.device.label,
        platform: "web",
        appVersion: inputs.device.app_version,
        replacesDeviceId: inputs.device.replaces_device_id,
      },
    );
    assert.equal(answer.deviceId, inputs.device.device_id);
    assert.equal(answer.workstationId, inputs.workstation_id);
    assert.equal(answer.workstationLabel, inputs.workstation_label);
    assert.equal(answer.relayUrl, inputs.relay);
    assert.equal(answer.pendingCode.length, 64);
    assert.equal(answer.request.method, "POST");
    assert.equal(answer.request.url, `${inputs.relay}/v1/pair/${inputs.slot_id}/complete`);
    const body = JSON.parse(text(answer.request.body));
    assert.equal(body.device.device_id, inputs.device.device_id);
    assert.equal(body.device.auth_key, inputs.device.auth_key);
    assert.deepEqual(fromBase64url(body.handshake), answer.handshake);
    // The same length as the vector's message for a device description
    // of the same size would be; the bytes differ, because the phone's
    // ephemeral key is new each time.
    assert.ok(answer.handshake.length > 32 + 48);
    // The commitment the phone holds the workstation to is the link's.
    assert.equal(toHex(answer.pendingCode.subarray(32)), vector.expected.commitment_hex);
    const info = latch.sessionInfo(answer.state);
    assert.equal(info.deviceId, inputs.device.device_id);
    assert.equal(toHex(info.workstationIdentityKey), vector.expected.workstation_identity_public_hex);
    assert.equal(info.generation, 0n);
  }
});

test("pairing.json: the six digits, and every refused reveal", () => {
  for (const vector of pairing.vectors) {
    // What the phone holds after its handshake: the key of the code, and
    // the commitment from the link.
    const pendingCode = hex(vector.expected.code_key_hex + vector.expected.commitment_hex);
    assert.equal(latch.pairingCode(pendingCode, hex(vector.inputs.reveal_hex)), vector.expected.code);
  }
  const first = pairing.vectors[0];
  const pendingCode = hex(first.expected.code_key_hex + first.expected.commitment_hex);
  assert.equal(pairing.reveal_rejections.length, 6);
  for (const refused of pairing.reveal_rejections) {
    throwsCode(() => latch.pairingCode(pendingCode, hex(refused.value_hex)), "PairingRevealMismatch", refused.name);
  }
});

// ------------------------------------------------------------ identifiers

test("identifiers.json: what may name a device in a request", () => {
  assert.ok(identifiers.accepted.length >= 7 && identifiers.refused.length >= 17);
  for (const { text: id } of identifiers.accepted) {
    assert.equal(latch.eventsRequest(id, 7n).path, `/v1/devices/${id}/events?after=7`);
    assert.equal(latch.pushTokenRequest(id, { type: "noPush" }).method, "PUT");
  }
  const request = latch.eventsRequest("dev_1", 0n);
  for (const { text: id } of identifiers.refused) {
    throwsCode(() => latch.eventsRequest(id, 0n), "InvalidArgument", id);
    throwsCode(() => latch.pushTokenRequest(id, { type: "noPush" }), "InvalidArgument", id);
    throwsCode(() => latch.requestSigningInput(id, RELAY, request, 1n), "InvalidArgument", id);
    throwsCode(() => testing.signRequest(new Uint8Array(32).fill(1), id, RELAY, request), "InvalidArgument", id);
  }
});

test("identifiers.json: a device identifier is the one its auth key gives", () => {
  const link = pairing.vectors[0].expected.app_url;
  const agreementKey = hex(pairing.vectors[0].inputs.device_agreement_private_hex);
  assert.equal(identifiers.device_ids.length, 3);
  let derived = 0;
  for (const example of identifiers.device_ids) {
    const respond = () =>
      latch.respondToPairingWithPublicAuthKey(link, agreementKey, hex(example.auth_key_hex), decisionPublicKey, {
        label: "Test phone",
        platform: "web",
      });
    // The identifier is a hash of 32 bytes, and one example hashes bytes
    // that are no usable Ed25519 key. A phone cannot pair with those.
    if (codeOf(respond) === "InvalidKey") continue;
    assert.equal(respond().deviceId, example.device_id, example.description);
    derived += 1;
  }
  assert.ok(derived >= 2, `${derived} identifiers derived`);
  // Only the identifier of the key signs: with the key of the examples,
  // every other identifier is refused.
  const authKey = hex(requests.auth_secret_hex);
  const own = identifiers.device_ids[0].device_id;
  assert.equal(toHex(hex(requests.auth_public_hex)), identifiers.device_ids[0].auth_key_hex);
  assert.equal(testing.signRequest(authKey, own, RELAY, latch.eventsRequest(own, 0n)).method, "GET");
  assert.equal(identifiers.device_id_mismatches.length, 9);
  for (const mismatch of identifiers.device_id_mismatches) {
    if (mismatch.device_id === own) continue;
    throwsCode(
      () => testing.signRequest(authKey, mismatch.device_id, RELAY, latch.eventsRequest(own, 0n)),
      "InvalidArgument",
      mismatch.description,
    );
  }
});

// ---------------------------------------------------------- phone requests

test("phone-request.json: the bytes to sign, and the signed request", () => {
  assert.equal(requests.vectors.length, 5);
  for (const vector of requests.vectors) {
    const request = { method: vector.method, path: vector.path_and_query, body: utf8(vector.body) };
    const time = BigInt(vector.timestamp_unix_ms);
    const input = latch.requestSigningInput(vector.device_id, RELAY, request, time);
    assert.equal(toHex(input), vector.signing_input_hex, vector.name);

    const signed = latch.finishRequest(hex(requests.auth_public_hex), RELAY, request, time, hex(vector.signature_hex));
    // The method is signed and sent in capitals, however it was given.
    assert.equal(signed.method, vector.method.toUpperCase());
    assert.equal(signed.url, RELAY + vector.path_and_query);
    assert.deepEqual(signed.body, request.body);
    for (const header of vector.headers) {
      assert.deepEqual(
        signed.headers.find((has) => has.name === header.name),
        header,
        `${vector.name}: ${header.name}`,
      );
    }

    // The form that takes the private key gives the same request: an
    // Ed25519 signature is fixed by the key and the bytes.
    const direct = atTime(vector.timestamp_unix_ms, () =>
      testing.signRequest(hex(requests.auth_secret_hex), vector.device_id, RELAY, request),
    );
    assert.deepEqual(direct, signed, vector.name);
    const at = testing.signRequestAt(hex(requests.auth_secret_hex), vector.device_id, RELAY, request, time);
    assert.deepEqual(at, signed, vector.name);
  }
});

test("phone-request.json: a signature over anything else is refused", () => {
  assert.equal(requests.rejections.length, 7);
  for (const refused of requests.rejections) {
    const request = { method: refused.method, path: refused.path_and_query, body: utf8(refused.body) };
    const time = BigInt(refused.timestamp_unix_ms);
    const finish = () => latch.finishRequest(hex(refused.auth_public_hex), RELAY, request, time, hex(refused.signature_hex));
    if (refused.name === "other_device") {
      // The relay refuses a request that names one device and is signed
      // by another's key. A phone cannot write that request: the device
      // it names is always the one its key gives.
      const named = finish().headers.find((header) => header.name === "latch-device")?.value;
      assert.notEqual(named, refused.device_id);
      assert.equal(named, requests.vectors[0].device_id);
      continue;
    }
    throwsCode(finish, "InvalidSignature", refused.name);
  }
});

// -------------------------------------------------------------- envelopes

/** The phone of envelope.json, with the chain keys the file gives. */
function envelopePhone(overrides: { workstationId?: string; deviceId?: string; sessionId?: Uint8Array } = {}): Uint8Array {
  return stateFrom({
    decisionPublicKey,
    identityKey: hex(envelope.signed_messages.identity_public_hex),
    workstationId: overrides.workstationId ?? envelope.workstation_id,
    deviceId: overrides.deviceId ?? envelope.device_id,
    sessionId: overrides.sessionId ?? hex(envelope.session_id_hex),
    sendKey: hex(envelope.phone_to_workstation_chain_key_hex),
    recvKey: hex(envelope.workstation_to_phone_chain_key_hex),
  });
}

test("envelope.json: the workstation's signed messages open, in order, and only once", () => {
  let state = envelopePhone();
  const messages = envelope.signed_messages.messages;
  assert.equal(messages.length, 10);
  // One of them is sealed with its payload compressed. It is opened by the
  // same call, and what the app gets does not say which form it had.
  assert.deepEqual(
    messages.map((vector: Vectors) => vector.compression),
    [0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
  );
  for (const [index, vector] of messages.entries()) {
    const sent = JSON.parse(vector.message);
    const opened = latch.openEnvelope(state, hex(vector.envelope_hex));
    assert.equal(latch.sessionInfo(opened.newState).generation, BigInt(index + 1));
    const message = opened.message;
    switch (sent.type) {
      case "paired":
        assert.deepEqual(message, {
          type: "paired",
          workstationId: sent.workstation_id,
          workstationLabel: sent.workstation_label,
        });
        break;
      case "event":
        assert.equal(message.type, "event");
        if (message.type === "event") {
          assert.deepEqual(JSON.parse(message.eventJson), sent.event);
          assert.equal(message.summary.eventId, sent.event.event_id);
          assert.deepEqual(message.summary, latch.eventSummary(message.eventJson));
        }
        break;
      case "decision_result":
        assert.deepEqual(message, {
          type: "decisionResult",
          eventId: sent.event_id,
          outcome: camel(sent.outcome),
          eventOver: sent.event_over,
          ...(sent.reason === undefined ? {} : { reason: camel(sent.reason) }),
          ...(sent.decided_by === undefined ? {} : { decidedBy: camel(sent.decided_by) }),
          ...(sent.about === undefined
            ? {}
            : { about: { decision: camel(sent.about.decision), decisionNonce: sent.about.nonce } }),
        });
        break;
      case "command_result":
        assert.deepEqual(message, {
          type: "commandResult",
          commandId: sent.command_id,
          outcome: camel(sent.outcome),
          ...(sent.reason === undefined ? {} : { reason: camel(sent.reason) }),
          ...(sent.until_unix_ms === undefined ? {} : { untilUnixMs: BigInt(sent.until_unix_ms) }),
        });
        break;
      default:
        // A message of a kind this version does not know: the envelope
        // counts as opened, and the app is told there is nothing to show.
        assert.equal(message.type, "unsupported");
    }
    // The same envelope again, against the state it gave and against the
    // one before it.
    throwsCode(() => latch.openEnvelope(opened.newState, hex(vector.envelope_hex)), "Replay", vector.name);
    assert.deepEqual(latch.openEnvelope(state, hex(vector.envelope_hex)), opened, "opening is a function of its inputs");
    state = opened.newState;
  }
});

test("envelope.json: a message the identity key did not sign is forged, and changes nothing", () => {
  const messages = envelope.signed_messages.messages;
  const refusals = envelope.signed_messages.rejections;
  assert.equal(refusals.length, 14);
  for (const refused of refusals) {
    const forged = hex(refused.envelope_hex);
    // The state that expects this envelope's number: the genuine messages
    // before it are opened first.
    const seq = Number(Buffer.from(forged).readBigUInt64BE(23));
    let state = envelopePhone();
    for (const before of messages.slice(0, seq)) {
      state = latch.openEnvelope(state, hex(before.envelope_hex)).newState;
    }
    assert.equal(refused.expected_error, "message_signature");
    throwsCode(() => latch.openEnvelope(state, forged), "ForgedMessage", refused.name);
    // Nothing moved: the genuine message with that number still opens.
    if (seq < messages.length) {
      assert.equal(latch.sessionInfo(latch.openEnvelope(state, hex(messages[seq].envelope_hex)).newState).generation, BigInt(seq + 1));
    }
  }
});

/** The binding's error for each of the reference implementation's. */
function envelopeError(expected: string): LatchErrorCode | undefined {
  if (expected.startsWith("envelope:")) return "MalformedEnvelope";
  return (
    {
      wrong_session: "WrongSession",
      authentication: "AuthenticationFailed",
      too_far_ahead: "TooFarAhead",
      unknown_session: "UnknownSession",
    } as Record<string, LatchErrorCode>
  )[expected];
}

test("envelope.json: every refused envelope a phone can be handed is refused with its error", () => {
  let checked = 0;
  let notices = 0;
  let compressed = 0;
  for (const refused of envelope.rejections) {
    // A rejection that needs earlier envelopes opened first uses unsigned
    // ones, which a phone does not open: its replay case is in the test of
    // the signed messages above.
    if (refused.receiver !== "phone" || refused.opened_first_hex.length > 0) continue;
    const state = envelopePhone({
      workstationId: refused.receiver_workstation_id,
      deviceId: refused.receiver_device_id,
      sessionId: hex(refused.receiver_session_id_hex),
    });
    const expected = envelopeError(refused.expected_error);
    assert.ok(expected, `no rule for ${refused.expected_error}`);
    throwsCode(() => latch.openEnvelope(state, hex(refused.envelope_hex)), expected, refused.name);
    checked += 1;
    compressed += refused.name.startsWith("compressed_") ? 1 : 0;

    // Whether the phone then tells the workstation that the session is
    // broken, which the vector states.
    const input = latch.prepareSessionBroken(state, hex(refused.envelope_hex), undefined, 1_800_000_000_000n);
    assert.equal(input !== undefined, refused.calls_for_notice, `${refused.name}: notice`);
    notices += refused.calls_for_notice ? 1 : 0;

    // The refusal changed nothing. The envelope that still opens is an
    // unsigned one: for a phone, "forged" is what comes after the keys
    // fitted and the plaintext was read.
    if (refused.then_opens) {
      throwsCode(() => latch.openEnvelope(state, hex(refused.then_opens.envelope_hex)), "ForgedMessage", refused.name);
    }
  }
  assert.ok(checked >= 20, `${checked} rejections checked`);
  // Among them, the payloads whose compressed form is not sound.
  assert.equal(compressed, 12);
  assert.ok(notices >= 2, `${notices} call for a notice`);
});

// -------------------------------------------------------------- decisions

/** The phone of decision.json for one event. */
function decisionPhone(event: Vectors, key = decisionPublicKey, deviceId: string = decision.device_id): Uint8Array {
  return stateFrom({
    decisionPublicKey: key,
    identityKey: new Uint8Array(32).fill(9),
    workstationId: event.workstation.id,
    deviceId,
    sessionId: new Uint8Array(16).fill(0x5e),
    sendKey: new Uint8Array(32).fill(1),
    recvKey: new Uint8Array(32).fill(2),
  });
}

/** What the app would pass for the decision a vector shows. */
function optionsOf(signed: Vectors): { kind: DecisionKind; options: DecisionOptions } {
  const presence = { none: "notVerified", device_unlocked: "deviceUnlocked", biometric: "biometric" } as const;
  const options: DecisionOptions = {
    userPresence: presence[signed.user_presence as keyof typeof presence],
  };
  if (signed.steer_text != null) options.steerText = signed.steer_text;
  if (signed.pattern_grant != null) {
    options.patternGrant = {
      pattern: signed.pattern_grant.pattern,
      ttlSeconds: signed.pattern_grant.ttl_seconds,
      scope: camel(signed.pattern_grant.scope) as "session",
    };
  }
  if (signed.edited_args != null) options.editedArgsJson = signed.edited_args;
  if (signed.comments != null) options.comments = signed.comments;
  return { kind: camel(signed.decision) as DecisionKind, options };
}

/** The module's random bytes: the vector's nonce where 16 are asked for. */
function nonceOf(signed: Vectors): (bytes: Uint8Array) => void {
  const nonce = fromBase64url(signed.nonce);
  return (bytes) => {
    if (bytes.length === nonce.length) bytes.set(nonce);
    else bytes.fill(0x24);
  };
}

test("decision.json: the bytes to sign are the vector's, and its signature finishes the decision", async () => {
  assert.equal(decision.vectors.length, 31);
  // The decision key of the examples, in WebCrypto, to sign as a browser does.
  const publicKey = decisionPublicKey;
  const webKey = await crypto.subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x: base64url(publicKey.subarray(1, 33)),
      y: base64url(publicKey.subarray(33, 65)),
      d: base64url(hex(decision.decision_secret_hex)),
    },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );

  for (const vector of decision.vectors) {
    const event = decision.events[vector.event];
    const eventJson = JSON.stringify(event);
    const state = decisionPhone(event);
    const { kind, options } = optionsOf(vector.signed);

    const prepared = withRandom(nonceOf(vector.signed), () =>
      atTime(vector.signed.decided_at_unix_ms, () => latch.prepareDecision(state, eventJson, kind, options)),
    );
    assert.equal(toHex(prepared.signingInput), vector.signing_input_hex, vector.name);

    // The vector's own signature, in DER as the protocol carries it.
    const sealed = atTime(vector.now_unix_ms, () =>
      latch.finishDecision(state, prepared.prepared, hex(vector.signature_der_hex), "der"),
    );
    assert.equal(sealed.eventId, event.event_id);
    assert.equal(sealed.request.method, "POST");
    assert.equal(sealed.request.path, `/v1/events/${event.event_id}/decision`);
    assert.deepEqual(fromBase64url(JSON.parse(text(sealed.request.body)).ciphertext), sealed.envelope);
    assert.equal(latch.sessionInfo(sealed.newState).generation, 1n);

    // A signature WebCrypto makes over the same bytes, in its raw form.
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, webKey, prepared.signingInput));
    assert.equal(raw.length, 64);
    const again = atTime(vector.now_unix_ms, () => latch.finishDecision(state, prepared.prepared, raw, "raw"));
    assert.equal(again.eventId, event.event_id);
    // The state after a seal does not depend on the signature's form.
    assert.deepEqual(again.newState, sealed.newState);
    // Named as the wrong form, either signature is refused.
    throwsCode(
      () => atTime(vector.now_unix_ms, () => latch.finishDecision(state, prepared.prepared, raw, "der")),
      "InvalidSignature",
      vector.name,
    );
  }
});

/** The binding's error for each of the workstation's refusals. */
const REFUSALS: Record<string, LatchErrorCode> = {
  invalid_comments: "InvalidComments",
  unexpected_field: "DecisionUnexpectedField",
  incomplete: "DecisionIncomplete",
  bad_signature: "InvalidSignature",
  invalid_grant: "InvalidGrant",
  not_accepted: "DecisionNotAccepted",
  wrong_target: "WrongSession",
  // The hashes are copied from the event when a decision is prepared, so a
  // prepared decision with other hashes is a damaged one.
  action_changed: "InvalidArgument",
  files_changed: "InvalidArgument",
  expired: "EventExpired",
  decided_before_issued: "ClockBehind",
  presence_required: "PresenceRequired",
};

test("decision.json: every decision the workstation refuses is refused before it is sealed", () => {
  assert.equal(decision.rejections.length, 109);
  const seen = new Map<string, number>();
  for (const refused of decision.rejections) {
    const event = decision.events[refused.event];
    const { signature, ...unsigned } = refused.signed;
    // What `prepareDecision` hands to `finishDecision`, with the vector's
    // decision in it: the check before sealing is the workstation's own.
    const prepared = utf8(JSON.stringify({ v: 1, decision: unsigned, event }));
    seen.set(refused.expected_error, (seen.get(refused.expected_error) ?? 0) + 1);
    const storedKey = hex(refused.decision_key_hex);
    if (storedKey.length !== 65) {
      // The workstation refuses a decision when the key it stored for the
      // device is not a key. A phone cannot hold such a key at all: it is
      // refused at pairing, and a state with it does not load.
      throwsCode(() => latch.sessionInfo(decisionPhone(event, storedKey, refused.device_id)), "InvalidState", refused.name);
      continue;
    }
    const state = decisionPhone(event, storedKey, refused.device_id);
    const code = codeOf(() =>
      atTime(refused.now_unix_ms, () => latch.finishDecision(state, prepared, fromBase64url(signature.sig), "der")),
    );
    assert.equal(code, REFUSALS[refused.expected_error], `${refused.name}: ${refused.expected_error}`);
  }
  assert.deepEqual([...seen.keys()].sort(), Object.keys(REFUSALS).sort());
});

test("decision.json: what is refused without a signature is refused when the decision is prepared", () => {
  assert.equal(decision.unsigned_rejections.length, 3);
  for (const refused of decision.unsigned_rejections) {
    const event = decision.events[refused.event];
    const state = decisionPhone(event, decisionPublicKey, refused.device_id);
    let code: LatchErrorCode | undefined;
    if (refused.decision.device_id === refused.device_id) {
      const { kind, options } = optionsOf(refused.decision);
      code = codeOf(() =>
        atTime(refused.decision.decided_at_unix_ms, () => latch.prepareDecision(state, JSON.stringify(event), kind, options)),
      );
    } else {
      // A decision that names another device than the one that sends it.
      // `prepareDecision` cannot write one: it takes the device from the
      // state. The check before sealing refuses one all the same.
      const prepared = utf8(JSON.stringify({ v: 1, decision: refused.decision, event }));
      const anySignature = hex(decision.vectors[0].signature_der_hex);
      code = codeOf(() => atTime(refused.now_unix_ms, () => latch.finishDecision(state, prepared, anySignature, "der")));
    }
    assert.equal(code, REFUSALS[refused.expected_error], refused.name);
  }
});

// --------------------------------------------------------------- commands

/** The phone of command.json. */
function commandPhone(key = hex(command.decision_public_sec1_hex)): Uint8Array {
  return decisionPhone({ workstation: { id: command.workstation_id } }, key, command.device_id);
}

test("command.json: the bytes to sign have the vector's fields, and its signature finishes the stop", () => {
  assert.equal(command.vectors.length, 5);
  for (const vector of command.vectors) {
    const { signature, ...unsigned } = vector.signed;
    const state = commandPhone();
    // The module chooses the identifier, so its bytes to sign are the
    // vector's with another identifier of the same length in them.
    const prepared = withRandom(nonceOf(unsigned), () =>
      atTime(unsigned.issued_at_unix_ms, () =>
        latch.prepareStop(
          state,
          { harness: unsigned.harness, sessionId: unsigned.session_id },
          unsigned.user_presence === "biometric" ? "biometric" : "deviceUnlocked",
        ),
      ),
    );
    const id = toHex(utf8(JSON.parse(text(prepared.prepared)).command.command_id));
    assert.equal(id.length, unsigned.command_id.length * 2);
    assert.equal(toHex(prepared.signingInput), vector.signing_input_hex.replace(toHex(utf8(unsigned.command_id)), id), vector.name);

    // The vector's own command, with its own signature.
    const own = utf8(JSON.stringify({ v: 1, command: unsigned }));
    const sealed = atTime(vector.now_unix_ms, () => latch.finishCommand(state, own, hex(vector.signature_der_hex), "der"));
    assert.equal(sealed.commandId, unsigned.command_id);
    assert.equal(sealed.expiresAtUnixMs, BigInt(unsigned.expires_at_unix_ms));
    assert.equal(sealed.request.method, "POST");
    assert.equal(sealed.request.path, `/v1/devices/${command.device_id}/messages`);
    const body = JSON.parse(text(sealed.request.body));
    assert.deepEqual(fromBase64url(body.ciphertext), sealed.envelope);
    assert.equal(body.expires_at_unix_ms, unsigned.expires_at_unix_ms);
    assert.match(body.message_id, /^msg_[0-9A-HJKMNP-TV-Z]{26}$/);
    assert.equal(latch.sessionInfo(sealed.newState).generation, 1n);
    assert.equal(signature.alg, "ES256");
  }
});

test("command.json: every stop the workstation refuses is refused before it is sealed", () => {
  // Every refusal that names a part `prepareStop` sets itself means that
  // the prepared bytes are damaged.
  const refusals: Record<string, LatchErrorCode> = {
    wrong_target: "WrongSession",
    bad_signature: "InvalidSignature",
    expired: "CommandExpired",
    issued_in_future: "InvalidArgument",
    invalid_lifetime: "InvalidArgument",
    presence_required: "PresenceRequired",
    incomplete: "InvalidArgument",
  };
  const seen = new Set<string>();
  for (const refused of command.rejections) {
    const { signature, ...unsigned } = refused.signed;
    const prepared = utf8(JSON.stringify({ v: 1, command: unsigned }));
    const state = commandPhone(hex(refused.decision_key_hex));
    const code = codeOf(() =>
      atTime(refused.now_unix_ms, () => latch.finishCommand(state, prepared, fromBase64url(signature.sig), "der")),
    );
    assert.equal(code, refusals[refused.expected_error], `${refused.name}: ${refused.expected_error}`);
    seen.add(refused.expected_error);
  }
  assert.deepEqual([...seen].sort(), Object.keys(refusals).sort());
  for (const unreadable of command.unreadable) {
    const { signature: _, ...unsigned } = JSON.parse(unreadable.input);
    // A command without a signature is one that was not finished.
    if (unreadable.name === "no_signature") continue;
    const prepared = utf8(JSON.stringify({ v: 1, command: unsigned }));
    const finish = () => latch.finishCommand(commandPhone(), prepared, hex(command.vectors[0].signature_der_hex), "der");
    throwsCode(() => atTime(command.vectors[0].now_unix_ms, finish), "InvalidArgument", unreadable.name);
  }
});

test("decision.json: a decision that cannot be read is not sealed", () => {
  assert.equal(decision.unreadable.length, 13);
  const event = decision.events.diff_review;
  for (const unreadable of decision.unreadable) {
    const { signature, ...unsigned } = JSON.parse(unreadable.signed_json);
    const prepared = utf8(JSON.stringify({ v: 1, decision: unsigned, event: decision.events[unsigned.event_id] ?? event }));
    const sig = typeof signature?.sig === "string" ? fromBase64url(signature.sig) : new Uint8Array(70);
    throwsCode(
      () => atTime(1_800_000_031_500, () => latch.finishDecision(decisionPhone(event), prepared, sig, "der")),
      "InvalidArgument",
      unreadable.name,
    );
  }
});

test("action-digest.json: edited arguments are JSON text by the protocol's rules", () => {
  const event = decision.events.approval_medium;
  const state = decisionPhone(event);
  const prepare = (editedArgsJson: string) =>
    atTime(event.integrity.issued_at_unix_ms + 1000, () =>
      latch.prepareDecision(state, JSON.stringify(event), "editArgs", { userPresence: "deviceUnlocked", editedArgsJson }),
    );
  assert.equal(digests.json_text_accepted.length, 14);
  for (const accepted of digests.json_text_accepted) {
    // The text `null` is JSON, and is no arguments: the decision is then
    // incomplete, which is another rule (decision.json has it).
    if (accepted.text.trim() === "null") {
      throwsCode(() => prepare(accepted.text), "DecisionIncomplete", accepted.name);
      continue;
    }
    const prepared = prepare(accepted.text);
    // The text is signed byte for byte.
    assert.ok(toHex(prepared.signingInput).includes(accepted.bytes_hex), accepted.name);
  }
  assert.equal(digests.json_text_refused.length, 29);
  for (const refused of digests.json_text_refused) {
    throwsCode(() => prepare(refused.text), "InvalidArgument", refused.name);
  }
});

// ---------------------------------------------------------------- notices

/** The phone of notice.json. */
function noticePhone(sessionId = hex(notice.session_id_hex)): Uint8Array {
  return stateFrom({
    decisionPublicKey,
    identityKey: hex(notice.identity_public_hex),
    workstationId: notice.workstation_id,
    deviceId: notice.device_id,
    sessionId,
    sendKey: new Uint8Array(32).fill(1),
    recvKey: new Uint8Array(32).fill(2),
  });
}

test("notice.json: the workstation's notice is accepted, and every other one ignored", () => {
  const genuine = notice.vectors.find((vector: Vectors) => vector.receiver === "phone");
  assert.deepEqual(latch.checkSessionBroken(noticePhone(), utf8(JSON.stringify(genuine.notice))), {
    workstationId: notice.workstation_id,
    deviceId: notice.device_id,
    sentAtUnixMs: BigInt(genuine.notice.sent_at_unix_ms),
  });
  let checked = 0;
  for (const refused of notice.rejections) {
    if (refused.receiver !== "phone") continue;
    throwsCode(
      () => latch.checkSessionBroken(noticePhone(), utf8(JSON.stringify(refused.notice))),
      "NoticeIgnored",
      refused.name,
    );
    checked += 1;
  }
  assert.equal(checked, 10);
});

test("notice.json: the phone's own notice is the vector's, byte for byte", () => {
  const own = notice.vectors.find((vector: Vectors) => vector.receiver === "workstation");
  const now = BigInt(own.notice.sent_at_unix_ms);
  // The phone holds another session than the one the envelope names.
  const state = noticePhone(new Uint8Array(16).fill(0x6f));
  const arrived = unopenable(hex(own.notice.session_id), 0n);
  throwsCode(() => latch.openEnvelope(state, arrived), "UnknownSession");

  const input = latch.prepareSessionBroken(state, arrived, undefined, now);
  assert.ok(input);
  assert.equal(toHex(input), own.signing_input_hex);

  const request = latch.finishSessionBroken(state, hex(notice.auth_public_hex), arrived, now, hex(own.signature_hex));
  assert.equal(request.method, "POST");
  assert.equal(request.path, `/v1/devices/${notice.device_id}/session-broken`);
  assert.deepEqual(JSON.parse(text(request.body)), { notice: own.notice });
  // The form that takes the private key gives the same request.
  assert.deepEqual(testing.sessionBrokenRequest(state, hex(notice.auth_secret_hex), arrived, undefined, now), request);

  // A signature by another key, or over another time, is refused.
  const other = notice.rejections.find((refused: Vectors) => refused.name === "from_phone_signed_by_another_key");
  throwsCode(
    () => latch.finishSessionBroken(state, hex(notice.auth_public_hex), arrived, now, fromBase64url(other.notice.signature)),
    "InvalidSignature",
  );
  throwsCode(
    () => latch.finishSessionBroken(state, hex(notice.auth_public_hex), arrived, now + 1n, hex(own.signature_hex)),
    "InvalidSignature",
  );
});

test("notice.json: at most one notice in ten minutes", () => {
  const state = noticePhone(new Uint8Array(16).fill(0x6f));
  const arrived = unopenable(hex(notice.session_id_hex), 0n);
  assert.equal(notice.rate_limit.length, 5);
  for (const limit of notice.rate_limit) {
    const last = limit.last_sent_unix_ms === null ? undefined : BigInt(limit.last_sent_unix_ms);
    const input = latch.prepareSessionBroken(state, arrived, last, BigInt(limit.now_unix_ms));
    assert.equal(input !== undefined, limit.allowed, limit.description);
    const direct = testing.sessionBrokenRequest(state, hex(notice.auth_secret_hex), arrived, last, BigInt(limit.now_unix_ms));
    assert.equal(direct !== undefined, limit.allowed, limit.description);
  }
});

// ------------------------------------------------------------------ blobs

/** An event that names a blob with this key, for this ciphertext. */
async function blobEvent(keyHex: string, ciphertext: Uint8Array<ArrayBuffer>): Promise<string> {
  const event = structuredClone(decision.events.diff_review_blob);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", ciphertext));
  event.diff_summary.external_blob = {
    ...event.diff_summary.external_blob,
    key: base64url(hex(keyHex)),
    ciphertext_sha256: toHex(digest),
    size: ciphertext.length,
  };
  return JSON.stringify(event);
}

test("blob.json: a blob opens to the vector's plaintext, and a changed one does not", async () => {
  assert.equal(blob.vectors.length, 2);
  for (const vector of blob.vectors) {
    const ciphertext = hex(vector.ciphertext_hex);
    const event = await blobEvent(vector.key_hex, ciphertext);
    assert.equal(toHex(latch.openBlob(event, ciphertext)), vector.plaintext_hex, vector.name);
    // The summary names the blob and gives the request that fetches it.
    const summary = latch.eventSummary(event);
    assert.equal(summary.blob?.size, BigInt(ciphertext.length));
    assert.equal(summary.blob?.request.method, "GET");
    // Other bytes than the event names are not even decrypted.
    const other = ciphertext.slice();
    other[other.length - 1]! ^= 1;
    throwsCode(() => latch.openBlob(event, other), "BlobMismatch", vector.name);
  }
  const expected: Record<string, LatchErrorCode> = { authentication: "AuthenticationFailed", key: "InvalidKey" };
  assert.equal(blob.rejections.length, 6);
  for (const refused of blob.rejections) {
    const ciphertext = hex(refused.ciphertext_hex);
    const event = await blobEvent(refused.key_hex, ciphertext);
    const code = refused.expected_error.startsWith("envelope:") ? "MalformedEnvelope" : expected[refused.expected_error];
    throwsCode(() => latch.openBlob(event, ciphertext), code!, refused.name);
  }
});

// ---------------------------------------------------- push registrations

/** The registration a wire form states, as the app would pass it. */
function registration(wire: Record<string, unknown>): PushRegistration {
  // The module's own strict decoder: a text that is not base64url without
  // padding is refused there, as the relay would refuse it.
  const bytes = (value: unknown) => (typeof value === "string" ? latch.decodeBase64url(value) : value);
  const { service, ...rest } = wire;
  const fields: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(rest)) {
    fields[camel(name)] = name === "p256dh" || name === "auth" ? bytes(value) : value;
  }
  // For Android the app says yes or no, and the wire has an empty object or
  // nothing. Anything else goes to the module as it is.
  if (service === "fcm" && ["{}", undefined].includes(JSON.stringify(fields.liveActivity))) {
    fields.liveActivity = fields.liveActivity !== undefined;
  }
  // The one member that is an object: its members get their names too.
  // `updates` is required here, and may be left out on the wire.
  if (typeof fields.liveActivity === "object" && fields.liveActivity !== null) {
    const named = (value: object) => Object.fromEntries(Object.entries(value).map(([name, inner]) => [camel(name), inner]));
    const tokens = { updates: [], ...named(fields.liveActivity) } as { updates: object[] };
    fields.liveActivity = { ...tokens, updates: tokens.updates.map(named) };
  }
  const type = { apns: "apns", fcm: "fcm", web_push: "webPush", none: "noPush" }[String(service)];
  // Whatever the wire form says goes to the module as it is, typed or not:
  // the refusals are the module's.
  return { type: type ?? service, ...fields } as unknown as PushRegistration;
}

test("push-registration.json: every registration is written as the vector has it", () => {
  let written = 0;
  for (const example of push.registrations) {
    const wire = JSON.parse(example.json) as Record<string, unknown>;
    // Three examples show what a reader must tolerate from another writer
    // (a field it does not know, a null). This API writes; it has no way
    // to say either.
    if (example.json.includes("null") || "added_later" in wire) continue;
    const request = latch.pushTokenRequest(device.device_id, registration(wire));
    assert.equal(request.method, "PUT");
    assert.equal(request.path, `/v1/devices/${device.device_id}/push-token`);
    assert.deepEqual(JSON.parse(text(request.body)), wire, example.name);
    written += 1;
  }
  assert.equal(written, push.registrations.length - 3);
  assert.ok(written >= 9, `${written} registrations written`);
});

test("push-registration.json: every refused registration is refused", () => {
  assert.equal(push.rejections.length, 42);
  for (const refused of push.rejections) {
    const wire = JSON.parse(refused.json) as Record<string, unknown>;
    throwsCode(() => latch.pushTokenRequest(device.device_id, registration(wire)), "InvalidArgument", refused.name);
  }
});

test("push-registration.json: which endpoints a Web Push registration may name", () => {
  const withEndpoint = (endpoint: string): PushRegistration => ({
    type: "webPush",
    endpoint,
    p256dh: concat(Uint8Array.of(4), new Uint8Array(64).fill(7)),
    auth: new Uint8Array(16).fill(8),
    keyId: "wpk_1",
  });
  assert.equal(push.endpoints.length, 4);
  for (const endpoint of push.endpoints) {
    const request = latch.pushTokenRequest(device.device_id, withEndpoint(endpoint));
    assert.equal(JSON.parse(text(request.body)).endpoint, endpoint);
  }
  assert.equal(push.endpoint_rejections.length, 26);
  for (const refused of push.endpoint_rejections) {
    throwsCode(() => latch.pushTokenRequest(device.device_id, withEndpoint(refused.text)), "InvalidArgument", refused.description);
  }
});

// --------------------------------------------------------------- the card

/** A state of the card, from its JSON text, as the module gives it. */
function stateOf(wire: string, canApprove = true): unknown {
  const { said_at_unix_ms: saidAtUnixMs, status, question, ...rest } = JSON.parse(wire) as Record<string, unknown>;
  const work: Record<string, unknown> = { type: camel(String(status)) };
  for (const [name, value] of Object.entries(rest)) {
    work[camel(name)] = name.endsWith("_unix_ms") ? BigInt(value as number) : value;
  }
  if (question === "not_here") work.question = { type: "notHere" };
  if (typeof question === "object" && question !== null) {
    const asked = question as Record<string, string & string[]>;
    assert.equal(asked.text, "whole", "the one question in `sealed`");
    work.question = {
      type: "asked",
      request: {
        eventId: asked.event_id,
        eventType: camel(asked.event_type!),
        expiresAtUnixMs: BigInt(asked.expires_at_unix_ms!),
        harness: asked.harness,
        bypassMode: Boolean(asked.bypass_mode),
        repoName: asked.repo_name,
        worktree: asked.worktree,
        tool: asked.tool,
        riskLevel: camel(asked.risk_level!),
        actionSha256: hex(asked.action_sha256!),
        canApprove,
        text: { type: "whole", command: asked.command, argsJson: asked.args, cwd: asked.cwd, riskReasons: asked.risk_reasons ?? [] },
      },
    };
  }
  return { saidAtUnixMs: BigInt(saidAtUnixMs as number), work };
}

/** `value` without the members that are `undefined`, as the module leaves them out. */
function present<T>(value: T): T {
  if (Array.isArray(value)) return value.map(present) as T;
  if (typeof value !== "object" || value === null || value instanceof Uint8Array) return value;
  return Object.fromEntries(Object.entries(value).filter(([, inner]) => inner !== undefined).map(([name, inner]) => [name, present(inner)])) as T;
}

/** The phone of card.json, at one of its steps, or without a card key. */
const cardPhone = (step?: number) =>
  stateFrom({
    decisionPublicKey,
    identityKey: new Uint8Array(32).fill(9),
    workstationId: card.workstation_id,
    deviceId: card.device_id,
    sessionId: hex(card.session_id_hex),
    sendKey: new Uint8Array(32).fill(1),
    recvKey: new Uint8Array(32).fill(2),
    ...(step !== undefined && {
      cardChain: { step, key: hex(card.steps.find((keys: Vectors) => keys.step === step).chain_key_hex) },
    }),
  });

test("card.json: every state opens with the pairing's card key, and nothing else does", () => {
  const phone = cardPhone(card.held_step);
  const key = latch.cardKey(phone)!;
  assert.equal(card.sealed.length, 12);
  for (const state of card.sealed) {
    const sealed = hex(state.sealed_hex);
    const opened = latch.openCardState(key, sealed);
    assert.deepEqual(opened, present(stateOf(state.text)), state.name);
    // Any number of times: who draws the card only reads.
    assert.deepEqual(latch.openCardState(key, sealed), opened);
    // The app gets a new state to store when the key moved on, with the key
    // of that very step in it.
    const { card: read, newState } = latch.openCard(phone, sealed);
    assert.deepEqual(read, opened, state.name);
    assert.equal(newState !== undefined, state.step > card.held_step, state.name);
    if (newState !== undefined) assert.deepEqual(latch.cardKey(newState), latch.cardKey(cardPhone(state.step)), state.name);
  }
  assert.equal(card.rejections.length, 16);
  for (const refused of card.rejections) {
    const codes: Record<string, LatchErrorCode> = { authentication: "AuthenticationFailed", too_old: "TooOld", too_far_ahead: "TooFarAhead" };
    const code = codes[refused.expected_error.split(":")[0]] ?? "MalformedEnvelope";
    throwsCode(() => latch.openCardState(key, hex(refused.sealed_hex)), code, refused.name);
    throwsCode(() => latch.openCard(phone, hex(refused.sealed_hex)), code, refused.name);
  }
  // A pairing from before there was a card has no key, and that is no error.
  assert.equal(latch.cardKey(cardPhone()), undefined);
  // The session state is no card key.
  throwsCode(() => latch.openCardState(phone, hex(card.sealed[0].sealed_hex)), "InvalidState");
});

test("card.json: a phone that followed opens nothing of an earlier step, and its copy of the key never goes back", () => {
  const [held, later] = [cardPhone(card.held_step), cardPhone(card.held_step + 1)];
  const [copy, newer] = [latch.cardKey(held)!, latch.cardKey(later)!];
  const recorded = hex(card.sealed[0].sealed_hex);
  throwsCode(() => latch.openCard(later, recorded), "TooOld");
  throwsCode(() => latch.openCardState(newer, recorded), "TooOld");
  assert.deepEqual(latch.cardKeyToStore(held, undefined), copy);
  assert.equal(latch.cardKeyToStore(held, copy), undefined);
  assert.deepEqual(latch.cardKeyToStore(later, copy), newer);
  assert.equal(latch.cardKeyToStore(held, newer), undefined);
  // A copy that only says that it is this key is written again.
  const damaged = JSON.parse(Buffer.from(newer).toString()) as { chain: { key: string } };
  damaged.chain.key = "A".repeat(43);
  assert.deepEqual(latch.cardKeyToStore(held, utf8(JSON.stringify(damaged))), copy);
  assert.equal(latch.cardKeyToStore(cardPhone(), undefined), undefined);
});

test("card.json: a question that is not what its digest covers takes no answer", () => {
  const phone = cardPhone(card.held_step);
  assert.equal(card.false_questions.length, 7);
  for (const lie of card.false_questions) {
    const sealed = hex(lie.sealed_hex);
    assert.deepEqual(latch.openCard(phone, sealed).card, present(stateOf(lie.reads_as)), lie.name);
    const { question, said_at_unix_ms: now } = JSON.parse(lie.text);
    const digest = question.action_sha256 === undefined ? undefined : hex(question.action_sha256);
    for (const kind of ["approve", "deny"] as const) {
      const answer = () => atTime(now, () => latch.prepareCardDecision(phone, sealed, question.event_id, digest, kind, "biometric"));
      throwsCode(answer, "InvalidArgument", lie.name);
    }
  }
});

test("card.json: a yes is taken only where a person sees all there is", () => {
  const phone = cardPhone(card.held_step);
  assert.equal(card.approvals.length, 15);
  for (const one of card.approvals) {
    const sealed = hex(one.sealed_hex);
    const { question, said_at_unix_ms: now } = JSON.parse(one.text);
    if (question.text === "whole") {
      assert.deepEqual(latch.openCard(phone, sealed).card, present(stateOf(one.text, one.can_approve)), one.name);
    }
    const answer = (kind: DecisionKind) => () =>
      atTime(now, () => latch.prepareCardDecision(phone, sealed, question.event_id, hex(question.action_sha256), kind, "biometric"));
    if (one.can_approve) answer("approve")();
    else throwsCode(answer("approve"), "DecisionNotAccepted", one.name);
    answer("deny")();
  }
});

test("card.json: which of two states counts", () => {
  assert.equal(card.news.length, 9);
  for (const one of card.news) {
    const kept = one.kept_said_at_unix_ms === null ? undefined : BigInt(one.kept_said_at_unix_ms);
    assert.equal(latch.cardNews(BigInt(one.said_at_unix_ms), kept, BigInt(one.now_unix_ms)), camel(one.news), one.name);
  }
});

test("card.json: an answer on the card is the decision the event itself gives", () => {
  const state = cardPhone(card.held_step);
  const sealed = hex(card.sealed.find((one: Vectors) => one.name === "waiting_for_you_full").sealed_hex);
  const { event, full_text } = card.questions.find((question: Vectors) => question.name === "whole");
  const { event_id: eventId, integrity } = JSON.parse(event) as { event_id: string; integrity: { action_sha256: string } };
  const digest = hex(integrity.action_sha256);
  const now: number = JSON.parse(full_text).said_at_unix_ms;
  const same = <T>(work: () => T): T => withRandom((bytes) => bytes.fill(0x0d), () => atTime(now, work));
  for (const kind of ["approve", "deny"] as const) {
    const fromCard = same(() => latch.prepareCardDecision(state, sealed, eventId, digest, kind, "deviceUnlocked"));
    const fromEvent = same(() => latch.prepareDecision(state, event, kind, { userPresence: "deviceUnlocked" }));
    assert.equal(toHex(fromCard.signingInput), toHex(fromEvent.signingInput), kind);
  }
  const answer = (from: Uint8Array, id: string, kind: DecisionKind, at = now, shown: Uint8Array | undefined = digest) => () =>
    atTime(at, () => latch.prepareCardDecision(state, from, id, shown, kind, "deviceUnlocked"));
  throwsCode(answer(sealed, "evt_other", "approve"), "InvalidArgument", "another event than the card asks about");
  throwsCode(answer(sealed, eventId, "approve", now, new Uint8Array(32)), "InvalidArgument", "another action than the button was drawn for");
  throwsCode(answer(sealed, eventId, "steer"), "DecisionNotAccepted", "an answer a card does not take");
  throwsCode(answer(sealed, eventId, "deny", JSON.parse(full_text).first_expires_at_unix_ms + 1), "EventExpired");
  for (const name of ["waiting_for_you_short", "running_full"]) {
    const other = hex(card.sealed.find((one: Vectors) => one.name === name).sealed_hex);
    throwsCode(answer(other, eventId, "deny"), "InvalidArgument", `${name} asks nothing`);
  }
});

test("card.json: a push about the card is read, and another one is not", () => {
  assert.equal(card.pushes.length, 3);
  for (const example of card.pushes) {
    const read = latch.parseCardPush(utf8(example.json));
    assert.equal(read.deviceId, example.device_id, example.name);
    assert.equal(read.entry === undefined ? null : toHex(read.entry.state), example.state_hex, example.name);
    const away = example.away_since_unix_ms === null ? undefined : BigInt(example.away_since_unix_ms);
    assert.equal(read.entry?.awaySinceUnixMs, away, example.name);
    // It is no delivery: nobody can take it for an event.
    throwsCode(() => latch.parsePushBody(utf8(example.json)), "InvalidArgument", example.name);
  }
  assert.equal(card.push_rejections.length, 5);
  for (const refused of card.push_rejections) {
    throwsCode(() => latch.parseCardPush(utf8(refused.json)), "InvalidArgument", refused.name);
  }
});

// ---------------------------------------------------------- what a push says

test("push-body.json: every body is read, and what is not a body is refused", () => {
  const kinds: Record<string, string> = { alert: "alert", background: "background", clear: "clear" };
  assert.ok(pushBody.bodies.length >= 5);
  for (const example of pushBody.bodies) {
    const body = latch.parsePushBody(utf8(example.json));
    assert.equal(body.kind, example.kind_is_known ? kinds[example.kind] : "unknown", example.name);
    assert.equal(body.eventId ?? null, example.event_id, example.name);
    assert.equal(body.messageId ?? null, example.message_id, example.name);
    assert.equal(body.deviceId, example.device_id, example.name);
    // From the body, where they are text: `JSON.parse` rounds the largest
    // of the numbers beside it.
    const sent = JSON.parse(example.json) as { s: string; x: string };
    assert.deepEqual([body.seq, body.expiresAtUnixMs], [BigInt(sent.s), BigInt(sent.x)], example.name);
    assert.equal(body.envelope === undefined ? null : toHex(body.envelope), example.envelope_hex, example.name);
  }
  assert.ok(pushBody.rejections.length >= 10);
  for (const refused of pushBody.rejections) {
    throwsCode(() => latch.parsePushBody(utf8(refused.json)), "InvalidArgument", refused.name);
  }
});

test("one event is fetched by its identifier, and the relay's key without signing", () => {
  const request = latch.eventRequest("dev_1", "evt_1");
  assert.deepEqual([request.method, request.path, request.body.length], ["GET", "/v1/events/evt_1", 0]);
  for (const id of ["", "..", "evt/1", "evt?1"]) {
    throwsCode(() => latch.eventRequest("dev_1", id), "InvalidArgument", id);
    throwsCode(() => latch.eventRequest(id, "evt_1"), "InvalidArgument", id);
  }
  const entry = { seq: 7, event_id: "evt_1", kind: "alert", expires_at_unix_ms: 1800000000000, ciphertext: base64url(Uint8Array.of(1, 2, 3)) };
  const queued = latch.parseEventResponse(utf8(JSON.stringify(entry)));
  assert.deepEqual([queued.seq, queued.entryType, queued.eventId, queued.kind, toHex(queued.envelope!)], [7n, "event", "evt_1", "alert", "010203"]);
  // The answer to the other request is a list, and not one entry.
  throwsCode(() => latch.parseEventResponse(utf8(JSON.stringify({ paired: true, events: [entry] }))), "InvalidArgument", "a list");
  const key = latch.webPushKeyRequest(RELAY);
  assert.deepEqual([key.method, key.url, key.headers, key.body.length], ["GET", `${RELAY}/v1/push/web-key`, [], 0]);
  const point = concat(Uint8Array.of(4), new Uint8Array(64).fill(7));
  const answer = (publicKey: Uint8Array) => utf8(JSON.stringify({ key_id: "wpk_1", public_key: base64url(publicKey) }));
  const read = latch.parseWebPushKey(answer(point));
  assert.deepEqual([read.keyId, toHex(read.publicKey)], ["wpk_1", toHex(point)]);
  throwsCode(() => latch.parseWebPushKey(answer(point.slice(1))), "InvalidArgument", "64 bytes");
});

// ---------------------------------------------------------- unknown values

test("unknown-values.json: what a phone reads of a value it does not know", () => {
  let events = 0;
  for (const example of unknown.cases) {
    if (example.read_as === "event") {
      if (example.expect === "kept") {
        const summary = latch.eventSummary(example.input);
        assert.equal(summary.eventId, JSON.parse(example.input).event_id, example.name);
      } else {
        throwsCode(() => latch.eventSummary(example.input), "InvalidArgument", example.name);
      }
      events += 1;
    }
    if (example.read_as === "error_body") {
      const refusal = latch.parseErrorResponse(400, utf8(example.input));
      assert.equal(refusal.code, "badRequest", "the phone goes by the HTTP status");
    }
  }
  assert.equal(events, 4);
  const byName = (name: string) => unknown.cases.find((example: Vectors) => example.name === name);
  assert.equal(latch.eventSummary(byName("event_type").input).eventType, "unknown");
  assert.deepEqual(latch.eventSummary(byName("event_type").input).acceptedDecisions, []);
  assert.equal(latch.eventSummary(byName("risk_level").input).riskLevel, "unknown");
});

// What is not here.
//
// - relay-hello.json: the workstation's login at the relay. A phone has no
//   part in it.
// - pairing.json, `handshake_rejections` and the fixed handshake bytes: the
//   workstation checks a handshake; the phone only writes one, with a new
//   ephemeral key each time, so its bytes cannot be compared. The
//   end-to-end test pairs with a real daemon instead.
// - envelope.json, `seal` and `sequences`, and the rejections that need
//   earlier envelopes: those envelopes carry no signature of the
//   workstation's identity key, and a phone opens only signed ones. The
//   same rules are tested on the signed messages above.
// - action-digest.json, `actions`: the workstation computes the digest; the
//   phone copies it from the event into its decision (decision.json checks
//   that copy, in the bytes to sign).
// - decision.json, `agent_text`: how the workstation words a decision for
//   the agent.
// - phone-request.json, `timestamps`: how the relay reads the header.
// - push-registration.json, `order`: which registration the relay keeps.
// - card.json, `reading` and `questions`: texts to seal, which only a
//   workstation does. The Rust tests read them. `hidden_characters`: the list
//   by which `approvals` is decided.
// - identifiers.json, `generated`: identifiers the workstation and the
//   relay make.
