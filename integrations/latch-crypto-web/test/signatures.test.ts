// What WebCrypto produces, and what the module accepts of it.
//
// The rules are written in docs/bindings.md ("In a browser"). In short:
//
// - Public keys: export both with the format "raw". The decision key is
//   then 65 bytes (04 || X || Y) and the auth key 32 bytes.
// - An ECDSA signature of WebCrypto is r || s, 64 bytes: give it to
//   `finishDecision` as "raw". The module converts it to the DER the
//   protocol carries, with the same strict function the phones' code has.
// - Either value of s is accepted, in both forms: there is no low-S rule,
//   as the workstation's check has none. WebCrypto gives a high s about
//   half the time.

import assert from "node:assert/strict";
import { createPrivateKey, sign as nodeSign } from "node:crypto";
import test from "node:test";
import { latch, throwsCode } from "./support/checked.ts";
import { atTime, concat, fromBase64url, hex, toHex } from "./support/env.ts";
import { decisionState, eventJson, link, NOW, pairing, relayRequest, RELAY } from "./support/valid.ts";

const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;
const SIGN = { name: "ECDSA", hash: "SHA-256" } as const;
/** The order of the P-256 group. */
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

const agreementKey = hex(pairing.vectors[0].inputs.device_agreement_private_hex);
const device = { label: "Test phone", platform: "web" } as const;

function scalar(bytes: Uint8Array): bigint {
  return BigInt(`0x${toHex(bytes)}`);
}

function bytesOf(value: bigint): Uint8Array<ArrayBuffer> {
  return hex(value.toString(16).padStart(64, "0"));
}

test("public keys: WebCrypto's raw export is what pairing takes", async () => {
  const decision = await crypto.subtle.generateKey(ECDSA, false, ["sign"]);
  const auth = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign"])) as CryptoKeyPair;
  const decisionRaw = new Uint8Array(await crypto.subtle.exportKey("raw", decision.publicKey));
  const authRaw = new Uint8Array(await crypto.subtle.exportKey("raw", auth.publicKey));
  assert.equal(decisionRaw.length, 65);
  assert.equal(decisionRaw[0], 4);
  assert.equal(authRaw.length, 32);

  const respond = (authKey: Uint8Array, decisionKey: Uint8Array) =>
    latch.respondToPairingWithPublicAuthKey(link, agreementKey, authKey, decisionKey, device);
  const answer = respond(authRaw, decisionRaw);
  assert.deepEqual(latch.sessionInfo(answer.state).decisionPublicKey, decisionRaw);

  // The X.509 form ("spki", 91 bytes) is the one Android has, and is taken
  // too. The state keeps the 65 bytes either way.
  const decisionSpki = new Uint8Array(await crypto.subtle.exportKey("spki", decision.publicKey));
  assert.equal(decisionSpki.length, 91);
  assert.deepEqual(latch.sessionInfo(respond(authRaw, decisionSpki).state).decisionPublicKey, decisionRaw);

  // Everything else is refused, as the workstation would refuse it.
  const compressed = concat(Uint8Array.of(2 + (decisionRaw[64]! & 1)), decisionRaw.subarray(1, 33));
  const offCurve = decisionRaw.slice();
  offCurve[64]! ^= 1;
  const p384 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign"]);
  const refusedDecisionKeys: [string, Uint8Array][] = [
    ["a compressed point", compressed],
    ["a point that is not on the curve", offCurve],
    ["X and Y without the first byte", decisionRaw.subarray(1)],
    ["a P-384 key", new Uint8Array(await crypto.subtle.exportKey("raw", p384.publicKey))],
    ["the X.509 form with a byte more", concat(decisionSpki, Uint8Array.of(0))],
    ["the auth key", authRaw],
    ["nothing", new Uint8Array(0)],
  ];
  for (const [what, key] of refusedDecisionKeys) {
    throwsCode(() => respond(authRaw, key), "InvalidKey", what);
  }
  // The auth key is 32 bytes and nothing else: not its X.509 form.
  const authSpki = new Uint8Array(await crypto.subtle.exportKey("spki", auth.publicKey));
  assert.equal(authSpki.length, 44);
  for (const [what, key] of [
    ["the X.509 form", authSpki],
    ["31 bytes", authRaw.subarray(1)],
    ["33 bytes", concat(authRaw, Uint8Array.of(0))],
  ] as const) {
    throwsCode(() => respond(key, decisionRaw), "InvalidKey", what);
  }
});

test("a P-256 signature: raw or DER, either s, and nothing else", async () => {
  // A key that can be exported, in this test only, so that Node can make
  // the DER form of a signature for comparison.
  const pair = await crypto.subtle.generateKey(ECDSA, true, ["sign"]);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const state = decisionState.slice();
  state.set(publicKey, 12);
  const prepared = atTime(NOW, () => latch.prepareDecision(state, eventJson, "approve", { userPresence: "deviceUnlocked" }));
  const finish = (signature: Uint8Array, encoding: "raw" | "der") =>
    atTime(NOW, () => latch.finishDecision(state, prepared.prepared, signature, encoding));

  // What WebCrypto gives: 64 bytes, r then s.
  const raw = new Uint8Array(await crypto.subtle.sign(SIGN, pair.privateKey, prepared.signingInput));
  assert.equal(raw.length, 64);
  const sealed = finish(raw, "raw");

  // The same signature with the other s: also a valid signature, and
  // accepted. The module does not ask for the lower one.
  const r = raw.subarray(0, 32);
  const s = scalar(raw.subarray(32));
  const other = concat(r, bytesOf(N - s));
  assert.deepEqual(finish(other, "raw").newState, sealed.newState);
  const [low, high] = s <= N / 2n ? [raw, other] : [other, raw];
  assert.ok(scalar(low.subarray(32)) <= N / 2n && scalar(high.subarray(32)) > N / 2n);

  // DER, as Node writes it, for the same key and bytes.
  const nodeKey = createPrivateKey({
    key: Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)),
    format: "der",
    type: "pkcs8",
  });
  const der = Uint8Array.from(nodeSign("sha256", prepared.signingInput, { key: nodeKey, dsaEncoding: "der" }));
  assert.equal(der[0], 0x30);
  assert.deepEqual(finish(der, "der").newState, sealed.newState);

  // Each form under the other's name is refused: the module does not guess.
  throwsCode(() => finish(der, "raw"), "InvalidSignature");
  throwsCode(() => finish(raw, "der"), "InvalidSignature");

  const zero = new Uint8Array(32);
  const refused: [string, Uint8Array, "raw" | "der"][] = [
    ["63 bytes", raw.subarray(1), "raw"],
    ["65 bytes", concat(raw, Uint8Array.of(0)), "raw"],
    ["nothing", new Uint8Array(0), "raw"],
    ["r of zero", concat(zero, raw.subarray(32)), "raw"],
    ["s of zero", concat(r, zero), "raw"],
    ["r of the group order", concat(bytesOf(N), raw.subarray(32)), "raw"],
    ["s of the group order", concat(r, bytesOf(N)), "raw"],
    ["s above the group order", concat(r, bytesOf(N + s)), "raw"],
    ["all bits set", new Uint8Array(64).fill(0xff), "raw"],
    ["r and s exchanged", concat(raw.subarray(32), r), "raw"],
    ["one bit of r changed", raw.map((byte, index) => (index === 5 ? byte ^ 4 : byte)), "raw"],
    ["DER with a byte after its end", concat(der, Uint8Array.of(0)), "der"],
    ["DER with a length in the long form", concat(Uint8Array.of(0x30, 0x81, der[1]!), der.subarray(2)), "der"],
    ["DER cut short", der.subarray(0, der.length - 1), "der"],
    ["nothing", new Uint8Array(0), "der"],
  ];
  for (const [what, signature, encoding] of refused) {
    throwsCode(() => finish(signature, encoding), "InvalidSignature", `${what}, as ${encoding}`);
  }
  // A signature over other bytes, by the right key.
  const elsewhere = new Uint8Array(await crypto.subtle.sign(SIGN, pair.privateKey, new Uint8Array(8)));
  throwsCode(() => finish(elsewhere, "raw"), "InvalidSignature");

  // How often WebCrypto gives the higher s: about half the time. An app
  // must not assume the lower one.
  let highCount = 0;
  for (let round = 0; round < 200; round++) {
    const one = new Uint8Array(await crypto.subtle.sign(SIGN, pair.privateKey, prepared.signingInput));
    if (scalar(one.subarray(32)) > N / 2n) highCount += 1;
    if (round < 20) finish(one, "raw");
  }
  assert.ok(highCount > 50 && highCount < 150, `${highCount} of 200 signatures had the higher s`);
});

test("an Ed25519 signature of WebCrypto signs a request", async () => {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign"])) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const deviceId = latch.respondToPairingWithPublicAuthKey(
    link,
    agreementKey,
    publicKey,
    fromBase64url(pairing.vectors[0].inputs.device.decision_key),
    device,
  ).deviceId;
  const time = 1_800_000_000_000n;
  const input = latch.requestSigningInput(deviceId, RELAY, relayRequest, time);
  // The bytes are signed as they are: Ed25519 hashes inside.
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, input));
  assert.equal(signature.length, 64);
  const request = latch.finishRequest(publicKey, RELAY, relayRequest, time, signature);
  const header = (name: string) => request.headers.find((one) => one.name === name)?.value;
  assert.equal(header("latch-device"), deviceId);
  assert.equal(header("latch-timestamp"), String(time));
  assert.equal(header("latch-signature"), Buffer.from(signature).toString("base64url"));

  const finish = (sig: Uint8Array, at = time) => latch.finishRequest(publicKey, RELAY, relayRequest, at, sig);
  throwsCode(() => finish(signature, time + 1n), "InvalidSignature", "another time than the one signed");
  throwsCode(() => finish(signature.subarray(1)), "InvalidSignature", "63 bytes");
  throwsCode(() => finish(concat(signature, Uint8Array.of(0))), "InvalidSignature", "65 bytes");
  throwsCode(() => finish(signature.map((byte, index) => (index === 40 ? byte ^ 1 : byte))), "InvalidSignature", "one bit changed");
  throwsCode(() => finish(new Uint8Array(64)), "InvalidSignature", "64 zero bytes");
});
