// A valid call of every function of the package, with the inputs of the
// specification's vectors. The tests of malformed input start from these and
// change one place at a time; the parity test gives the same calls to the
// native bindings.

import { createHash, createPrivateKey, sign } from "node:crypto";
import { latch } from "./checked.ts";
import { atTime, concat, fromBase64url, hex, stateFrom, utf8, vectors, withRandom } from "./env.ts";

export const pairing = vectors("pairing.json");
export const decision = vectors("decision.json");
export const envelope = vectors("envelope.json");
export const requests = vectors("phone-request.json");
export const notice = vectors("notice.json");
const blob = vectors("blob.json");
const card = vectors("card.json");

export const RELAY = "https://relay.example";
export const link: string = pairing.vectors[0].expected.app_url;
export const decisionPublicKey = hex(decision.decision_public_sec1_hex);
const event = decision.events.approval_medium;
export const eventJson = JSON.stringify(event);
export const first = decision.vectors.find((vector: { event: string }) => vector.event === "approval_medium");
export const NOW: number = first.now_unix_ms;

export const envelopeState = stateFrom({
  decisionPublicKey,
  identityKey: hex(envelope.signed_messages.identity_public_hex),
  workstationId: envelope.workstation_id,
  deviceId: envelope.device_id,
  sessionId: hex(envelope.session_id_hex),
  sendKey: hex(envelope.phone_to_workstation_chain_key_hex),
  recvKey: hex(envelope.workstation_to_phone_chain_key_hex),
});
export const decisionState = stateFrom({
  decisionPublicKey,
  identityKey: new Uint8Array(32).fill(9),
  workstationId: event.workstation.id,
  deviceId: decision.device_id,
  sessionId: new Uint8Array(16).fill(0x5e),
  sendKey: new Uint8Array(32).fill(1),
  recvKey: new Uint8Array(32).fill(2),
});
export const noticeState = stateFrom({
  decisionPublicKey,
  identityKey: hex(notice.identity_public_hex),
  workstationId: notice.workstation_id,
  deviceId: notice.device_id,
  sessionId: new Uint8Array(16).fill(0x6f),
  sendKey: new Uint8Array(32).fill(1),
  recvKey: new Uint8Array(32).fill(2),
});
/** A phone whose pairing has a card key: the one of the vectors, at the step they give the phone. */
export const cardState = stateFrom({
  decisionPublicKey,
  identityKey: new Uint8Array(32).fill(9),
  workstationId: card.workstation_id,
  deviceId: card.device_id,
  sessionId: hex(card.session_id_hex),
  sendKey: new Uint8Array(32).fill(1),
  recvKey: new Uint8Array(32).fill(2),
  cardChain: {
    step: card.held_step,
    key: hex(card.steps.find((keys: { step: number }) => keys.step === card.held_step).chain_key_hex),
  },
});
const sealedCardOf = (name: string) => hex(card.sealed.find((sealed: { name: string }) => sealed.name === name).sealed_hex);
const sealedCard = sealedCardOf("waiting_for_you_full");
const cardEvent = JSON.parse(card.questions[0].event) as { event_id: string; integrity: { action_sha256: string } };
const genuineNotice = notice.vectors.find((vector: { receiver: string }) => vector.receiver === "phone");
const ownNotice = notice.vectors.find((vector: { receiver: string }) => vector.receiver === "workstation");
/** An envelope of the session the phone's own notice is about. */
export const stray = (() => {
  const header = Buffer.alloc(31);
  header.set([2, 1, 0], 0);
  header.set(hex(ownNotice.notice.session_id), 3);
  return concat(header, new Uint8Array(552).fill(7));
})();

// The decision of the vector, so that the vector's signature fits it.
export const prepared = withRandom(
  (bytes) => bytes.set(fromBase64url(first.signed.nonce).subarray(0, bytes.length)),
  () =>
    atTime(first.signed.decided_at_unix_ms, () =>
      latch.prepareDecision(decisionState, eventJson, "approve", { userPresence: "deviceUnlocked" }),
    ),
);
// A stop, prepared at the same time with a fixed nonce, and signed with the
// key of the vectors.
export const agentSession = { harness: event.agent.harness, sessionId: event.agent.session_id };
export const preparedStop = withRandom(
  (bytes) => bytes.fill(0x0c),
  () => atTime(NOW, () => latch.prepareStop(decisionState, agentSession, "deviceUnlocked")),
);
const decisionKey = createPrivateKey({
  key: {
    kty: "EC",
    crv: "P-256",
    x: Buffer.from(decisionPublicKey.subarray(1, 33)).toString("base64url"),
    y: Buffer.from(decisionPublicKey.subarray(33, 65)).toString("base64url"),
    d: Buffer.from(hex(decision.decision_secret_hex)).toString("base64url"),
  },
  format: "jwk",
});
export const stopSignature = Uint8Array.from(
  sign("sha256", preparedStop.signingInput, { key: decisionKey, dsaEncoding: "ieee-p1363" }),
);
const postDecision = requests.vectors.find((vector: { name: string }) => vector.name === "post_decision");
export const relayRequest = { method: "POST", path: postDecision.path_and_query, body: utf8(postDecision.body) };
const webPush = {
  type: "webPush",
  endpoint: "https://push.example.net/send/abc",
  p256dh: concat(Uint8Array.of(4), new Uint8Array(64).fill(7)),
  auth: new Uint8Array(16).fill(8),
  keyId: "wpk_1",
};
const deviceInfo = { label: "Test phone", platform: "web", appVersion: "0.0.1", replacesDeviceId: "dev_1" };
const options = {
  userPresence: "biometric",
  steerText: "use the other branch",
  patternGrant: { pattern: "npm install *", ttlSeconds: 600, scope: "session" },
  editedArgsJson: '{"command":"ls"}',
  comments: [{ path: "src/main.rs", side: "new", line: 3, text: "why?" }],
};
const queuedEvent = {
  seq: 1,
  event_id: "evt_00000000000000000000000004",
  kind: "alert",
  expires_at_unix_ms: 1_800_000_090_000,
  ciphertext: envelope.signed_messages.messages[0].envelope_hex.length > 0 ? "AAAA" : "",
};
const pushBody = {
  v: "1",
  k: "alert",
  e: "evt_00000000000000000000000004",
  d: "dev_1",
  s: "1",
  x: "1800000090000",
  c: "AAAA",
};
const webPushKey = { key_id: "wpk_1", public_key: Buffer.from(webPush.p256dh).toString("base64url") };
const eventsBody = utf8(
  JSON.stringify({
    events: [
      queuedEvent,
      {
        seq: 2,
        type: "resolved",
        event_id: "evt_00000000000000000000000003",
        kind: "background",
        expires_at_unix_ms: 1_800_000_090_000,
      },
    ],
    more: true,
    paired: true,
    pairing_reveal: Buffer.from(hex(pairing.vectors[0].inputs.reveal_hex)).toString("base64url"),
    session_broken: genuineNotice.notice,
    live_activity: { state: Buffer.from(sealedCard).toString("base64url"), away_since_unix_ms: 1_800_000_210_000 },
  }),
);
const blobVector = blob.vectors[0];
/** An event that names the blob of the vector. */
const blobEvent = (() => {
  const named = structuredClone(decision.events.diff_review_blob);
  const ciphertext = hex(blobVector.ciphertext_hex);
  named.diff_summary.external_blob = {
    ...named.diff_summary.external_blob,
    key: Buffer.from(hex(blobVector.key_hex)).toString("base64url"),
    ciphertext_sha256: createHash("sha256").update(ciphertext).digest("hex"),
    size: ciphertext.length,
  };
  return JSON.stringify(named);
})();

/** Valid arguments for every function, by its name. */
export const VALID: Record<string, unknown[]> = {
  cardKey: [cardState],
  cardKeyToStore: [cardState, utf8("half a fi")],
  cardNews: [1_800_000_120_000n, 1_800_000_119_000n, 1_800_000_121_000n],
  checkSessionBroken: [
    stateFrom({
      decisionPublicKey,
      identityKey: hex(notice.identity_public_hex),
      workstationId: notice.workstation_id,
      deviceId: notice.device_id,
      sessionId: hex(notice.session_id_hex),
      sendKey: new Uint8Array(32).fill(1),
      recvKey: new Uint8Array(32).fill(2),
    }),
    utf8(JSON.stringify(genuineNotice.notice)),
  ],
  commentLimits: [],
  createDeviceKeys: [],
  decodeBase64url: ["AAEC_-8"],
  eventRequest: [decision.device_id, queuedEvent.event_id],
  eventSummary: [eventJson],
  eventsRequest: [decision.device_id, 7n],
  finishCommand: [decisionState, preparedStop.prepared, stopSignature, "raw"],
  finishDecision: [decisionState, prepared.prepared, hex(first.signature_der_hex), "der"],
  finishRequest: [
    hex(requests.auth_public_hex),
    RELAY,
    relayRequest,
    BigInt(postDecision.timestamp_unix_ms),
    hex(postDecision.signature_hex),
  ],
  finishSessionBroken: [
    noticeState,
    hex(notice.auth_public_hex),
    stray,
    BigInt(ownNotice.notice.sent_at_unix_ms),
    hex(ownNotice.signature_hex),
  ],
  maxGrantTtlSeconds: [],
  openBlob: [blobEvent, hex(blobVector.ciphertext_hex)],
  openCard: [cardState, sealedCardOf("the_next_step_short")],
  openCardState: [latch.cardKey(cardState), sealedCard],
  openEnvelope: [envelopeState, hex(envelope.signed_messages.messages[0].envelope_hex)],
  pairingCode: [
    hex(pairing.vectors[0].expected.code_key_hex + pairing.vectors[0].expected.commitment_hex),
    hex(pairing.vectors[0].inputs.reveal_hex),
  ],
  parseCardPush: [utf8(card.pushes[1].json)],
  parseErrorResponse: [429, utf8('{"error":{"code":"rate_limited","message":"slow down"}}')],
  parseEventResponse: [utf8(JSON.stringify(queuedEvent))],
  parseEventsResponse: [eventsBody],
  parsePairingLink: [link],
  parsePushBody: [utf8(JSON.stringify(pushBody))],
  parseWebPushKey: [utf8(JSON.stringify(webPushKey))],
  prepareCardDecision: [cardState, sealedCard, cardEvent.event_id, hex(cardEvent.integrity.action_sha256), "approve", "deviceUnlocked"],
  prepareDecision: [decisionState, eventJson, "approve", { userPresence: "deviceUnlocked" }],
  prepareStop: [decisionState, agentSession, "deviceUnlocked"],
  prepareSessionBroken: [noticeState, stray, 5n, 1_800_000_000_000n],
  pushTokenRequest: [decision.device_id, webPush],
  requestSigningInput: [postDecision.device_id, RELAY, relayRequest, BigInt(postDecision.timestamp_unix_ms)],
  respondToPairing: [
    link,
    { authKey: hex(requests.auth_secret_hex), agreementKey: hex(pairing.vectors[0].inputs.device_agreement_private_hex) },
    decisionPublicKey,
    deviceInfo,
    webPush,
  ],
  respondToPairingWithPublicAuthKey: [
    link,
    hex(pairing.vectors[0].inputs.device_agreement_private_hex),
    hex(requests.auth_public_hex),
    decisionPublicKey,
    deviceInfo,
    webPush,
  ],
  sessionBrokenRequest: [noticeState, hex(notice.auth_secret_hex), stray, 5n, 1_800_000_000_000n],
  sessionInfo: [envelopeState],
  signRequest: [hex(requests.auth_secret_hex), postDecision.device_id, RELAY, relayRequest],
  signRequestAt: [hex(requests.auth_secret_hex), postDecision.device_id, RELAY, relayRequest, 1_800_000_000_000n],
  versions: [],
  webPushKeyRequest: [RELAY],
};

/** A fuller record than the valid call uses, so that every field is reached. */
export const FULL: Record<string, unknown> = { DecisionOptions: options };
