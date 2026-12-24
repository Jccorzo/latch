// The module gives what the native bindings give.
//
// The native bindings are latch-crypto-ffi compiled for this machine: the
// code the Swift and Kotlin bindings call. A small program
// (crates/latch-crypto-web/examples/peer.rs) calls them for this test. The
// same call goes to both, and the results must be equal: the same bytes, or
// the same error with the same text.
//
// Some functions draw random bytes, so two runs of one of them differ.
// Those are compared in every part that is not random, and then each side
// finishes what the other began.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { latch, LatchError, testing } from "./support/checked.ts";
import { atTime, base64url, hex, packageDir, text, vectors } from "./support/env.ts";
import { decode, encode, Peer, type Native } from "./support/peer.ts";
import { surface, type Field, type Kind } from "./support/surface.ts";
import { agentSession, decisionState, eventJson, FULL, NOW, VALID } from "./support/valid.ts";

const peer = new Peer();
after(() => peer.stop());

type AnyFunction = (...args: unknown[]) => unknown;
const entryOf = new Map(surface.functions.map((declared) => [declared.name, declared.entry]));
const exported = (name: string) =>
  (entryOf.get(name) === "main" ? (latch as unknown as Record<string, AnyFunction>) : (testing as unknown as Record<string, AnyFunction>))[name]!;

/** What the module gave, in the form the native program answers in. */
function inModule(name: string, args: unknown[], now: number): Native {
  try {
    return { ok: atTime(now, () => exported(name)(...args)) };
  } catch (error) {
    assert.ok(error instanceof LatchError, `${name}: threw ${String(error)}`);
    return { error: error.code, message: error.message };
  }
}

/** The parts of a result that do not depend on random bytes. */
function fixedParts(name: string, value: unknown): unknown {
  const result = value as unknown;
  switch (name) {
    case "createDeviceKeys": {
      const keys = result as { authKey: Uint8Array; agreementKey: Uint8Array };
      return { authKey: keys.authKey.length, agreementKey: keys.agreementKey.length };
    }
    case "respondToPairing":
    case "respondToPairingWithPublicAuthKey": {
      const answer = result as {
        pendingCode: Uint8Array;
        state: Uint8Array;
        handshake: Uint8Array;
        request: { body: Uint8Array };
      };
      const body = JSON.parse(text(answer.request.body)) as { handshake: string };
      return {
        ...answer,
        // The code key comes from the handshake; the commitment is the link's.
        pendingCode: answer.pendingCode.subarray(32),
        // The keys in the state come from the handshake. Its fixed parts:
        // everything before the session, and the session's names.
        state: [answer.state.subarray(0, 4 + 8 + 65 + 32), JSON.parse(text(answer.state.subarray(109)), (key, inner) => (["key", "session_id", "card_key"].includes(key) ? "random" : inner))],
        handshake: answer.handshake.length,
        request: { ...answer.request, body: { ...body, handshake: body.handshake.length } },
      };
    }
    case "prepareCardDecision":
    case "prepareDecision": {
      const prepared = result as { signingInput: Uint8Array; prepared: Uint8Array };
      const blob = JSON.parse(text(prepared.prepared)) as { decision: { nonce: string } };
      return { signingInput: prepared.signingInput.length, prepared: { ...blob, decision: { ...blob.decision, nonce: blob.decision.nonce.length } } };
    }
    case "prepareStop": {
      const prepared = result as { signingInput: Uint8Array; prepared: Uint8Array };
      const blob = JSON.parse(text(prepared.prepared)) as { command: { nonce: string; command_id: string } };
      // The identifier starts with the time and ends with random bytes.
      const { nonce, command_id: id, ...command } = blob.command;
      return { signingInput: prepared.signingInput.length, prepared: { ...blob, command: { ...command, nonce: nonce.length, id: [id.slice(0, 14), id.length] } } };
    }
    case "finishCommand":
    case "finishDecision": {
      const sealed = result as { envelope: Uint8Array; request: { body: Uint8Array } };
      // The envelope's nonce is random; the state after it is not.
      return { ...sealed, envelope: sealed.envelope.length, request: { ...sealed.request, body: sealed.request.body.length } };
    }
    default:
      return value;
  }
}

let compared = 0;
const agreed = new Map<string, number>();

/** Fails unless the two outcomes are the same. */
function same(name: string, module: Native, native: Native, note: string): void {
  compared += 1;
  if ("error" in module || "error" in native) {
    assert.ok("error" in module && "error" in native, `${note}: module ${JSON.stringify(encode(module)).slice(0, 300)}, native ${JSON.stringify(encode(native)).slice(0, 300)}`);
    assert.equal(module.error, native.error, note);
    // The program names every argument "argument"; the module names the one
    // that could not be read.
    if (native.message !== "an argument is not valid: argument") {
      assert.equal(module.message, native.message, note);
    } else {
      assert.match(module.message, /^an argument is not valid: /, note);
    }
    agreed.set(module.error, (agreed.get(module.error) ?? 0) + 1);
    return;
  }
  assert.deepEqual(fixedParts(name, module.ok), fixedParts(name, native.ok), note);
  agreed.set("a result", (agreed.get("a result") ?? 0) + 1);
}

/** Gives one call to both and compares. */
async function both(name: string, args: unknown[], now: number, note: string): Promise<void> {
  same(name, inModule(name, args, now), await peer.call(name, args, BigInt(now)), note);
}

test("the program is the native build of the same version", async () => {
  const native = await peer.call("versions", []);
  assert.deepEqual(native, { ok: latch.versions() });
});

test("every call the vector tests make gives the same in the native bindings", async () => {
  // The vector tests run once more, in a process of their own, and write
  // down each call and what the module gave.
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "latch-parity-")), "calls.jsonl");
  const run = spawnSync(process.execPath, ["--test", "--test-timeout=120000", path.join(import.meta.dirname, "vectors.test.ts")], {
    cwd: packageDir,
    encoding: "utf8",
    // Without the variable the test runner sets for its own children, so
    // that this run is a run of its own.
    env: { ...process.env, NODE_TEST_CONTEXT: undefined, LATCH_WEB_RECORD: log },
  });
  assert.equal(run.status, 0, run.stdout.slice(-2000));
  const lines = fs.readFileSync(log, "utf8").trim().split("\n");
  fs.rmSync(path.dirname(log), { recursive: true });
  assert.ok(lines.length > 800, `${lines.length} calls recorded`);
  const perFunction = new Map<string, number>();
  for (const line of lines) {
    const call = JSON.parse(line) as { name: string; args: unknown[]; now: string; ok?: unknown; error?: string; message?: string };
    const module: Native = call.error !== undefined ? { error: call.error, message: call.message ?? "" } : { ok: decode(call.ok) };
    const native = await peer.call(call.name, call.args.map(decode), BigInt(call.now));
    same(call.name, module, native, `${call.name}(${JSON.stringify(call.args).slice(0, 200)})`);
    perFunction.set(call.name, (perFunction.get(call.name) ?? 0) + 1);
  }
  // The functions no vector is about. The tests below compare them.
  const missing = surface.functions.map((declared) => declared.name).filter((name) => !perFunction.has(name));
  assert.deepEqual(missing.sort(), ["commentLimits", "createDeviceKeys", "maxGrantTtlSeconds", "parseEventsResponse", "respondToPairing", "versions"]);
});

/** Values that JSON can carry to the native program, of every type. */
function plainValues(): unknown[] {
  return [
    undefined,
    true,
    0,
    1,
    -1,
    1.5,
    65535,
    65536,
    2 ** 32 - 1,
    2 ** 32,
    0n,
    1n,
    2n ** 53n,
    2n ** 64n - 1n,
    "",
    "x",
    "noPush",
    "der",
    "approve",
    "web",
    "https://relay.example",
    "dev_1",
    "a\u0000b",
    "\u00e9\u{1f600}",
    new Uint8Array(0),
    new Uint8Array(1),
    new Uint8Array(16).fill(1),
    new Uint8Array(32).fill(1),
    new Uint8Array(33).fill(2),
    new Uint8Array(64).fill(0xff),
    new Uint8Array(65).fill(4),
    new Uint8Array(4096).fill(0x7b),
    [],
    [1],
    {},
    { type: "noPush" },
    { type: "fcm", token: "t" },
    { type: "nothing" },
  ];
}

/** Every place of a call's arguments, as in the test of malformed input. */
function places(declared: Field[], args: unknown[]): ((value: unknown) => unknown[])[] {
  const found: ((value: unknown) => unknown[])[] = [];
  const walk = (kind: Kind, current: unknown, put: (value: unknown) => unknown[]) => {
    found.push(put);
    const inner = typeof kind === "object" && "optional" in kind ? kind.optional : kind;
    if (typeof inner !== "object") return;
    if ("list" in inner) {
      const items = Array.isArray(current) && current.length > 0 ? current : [undefined];
      walk(inner.list, items[0], (value) => put([value, ...items.slice(1)]));
      return;
    }
    if (!("named" in inner)) return;
    const named = surface.types[inner.named]!;
    const object = (FULL[inner.named] ?? current) as Record<string, unknown> | undefined;
    if (named.shape === "record") {
      for (const field of named.fields) {
        walk(field.type, object?.[field.name], (value) => put({ ...object, [field.name]: value }));
      }
      found.push((value) => put({ ...object, extra: value }));
    }
    if (named.shape === "union") {
      for (const which of named.cases) {
        const base: Record<string, unknown> = object?.type === which.name ? object : { type: which.name };
        for (const field of which.fields) {
          walk(field.type, base[field.name], (value) => put({ ...base, [field.name]: value }));
        }
      }
    }
  };
  for (const [index, field] of declared.entries()) {
    walk(field.type, args[index], (value) => args.map((arg, at) => (at === index ? value : arg)));
  }
  return found;
}

for (const declared of surface.functions) {
  test(`${declared.name}: the valid call, and the call changed in every place`, async () => {
    const args = VALID[declared.name]!;
    await both(declared.name, args, NOW, "the valid call");
    for (const [place, put] of places(declared.args, args).entries()) {
      for (const [index, value] of plainValues().entries()) {
        await both(declared.name, put(value), NOW, `place ${place}, value ${index}`);
      }
    }
    // Each argument of bytes or text cut short, and with one bit changed.
    for (const [index, field] of declared.args.entries()) {
      const good = args[index];
      const put = (value: unknown) => args.map((arg, at) => (at === index ? value : arg));
      if (field.type === "bytes" && good instanceof Uint8Array) {
        const step = Math.max(1, Math.floor(good.length / 120));
        for (let at = 0; at < good.length; at += step) {
          await both(declared.name, put(good.slice(0, at)), NOW, `${field.name} cut to ${at}`);
          const changed = good.slice();
          changed[at]! ^= 1 << (at % 8);
          await both(declared.name, put(changed), NOW, `${field.name} changed at ${at}`);
        }
      }
      if (field.type === "string" && typeof good === "string") {
        const step = Math.max(1, Math.floor(good.length / 120));
        for (let at = 0; at < good.length; at += step) {
          await both(declared.name, put(good.slice(0, at)), NOW, `${field.name} cut to ${at}`);
          await both(declared.name, put(`${good.slice(0, at)}~${good.slice(at + 1)}`), NOW, `${field.name} changed at ${at}`);
        }
      }
    }
    // Other times, for the calls that read the clock or are given a time.
    for (const now of [0, 1, NOW - 600_000, NOW + 600_000, 2 ** 53 - 1]) {
      await both(declared.name, args, now, `at ${now}`);
    }
  });
}

test("what one side prepares, the other finishes, and both end in the same state", async () => {
  const decision = vectors("decision.json");
  const publicKey = hex(decision.decision_public_sec1_hex);
  const key = await crypto.subtle.importKey(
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
  const sign = async (input: Uint8Array<ArrayBuffer>) =>
    new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, input));
  const args = [decisionState, eventJson, "approve", { userPresence: "deviceUnlocked" }];
  type Prepared = { signingInput: Uint8Array<ArrayBuffer>; prepared: Uint8Array };
  type Sealed = { newState: Uint8Array; eventId: string; envelope: Uint8Array };

  // Prepared in the module, finished by the native bindings.
  const here = atTime(NOW, () => latch.prepareDecision(decisionState, eventJson, "approve", { userPresence: "deviceUnlocked" }));
  const hereSigned = await sign(here.signingInput);
  const finishedThere = await peer.call("finishDecision", [decisionState, here.prepared, hereSigned, "raw"], BigInt(NOW));
  assert.ok("ok" in finishedThere, JSON.stringify(finishedThere));
  const finishedHere = atTime(NOW, () => latch.finishDecision(decisionState, here.prepared, hereSigned, "raw"));
  assert.deepEqual((finishedThere.ok as Sealed).newState, finishedHere.newState);
  assert.equal((finishedThere.ok as Sealed).envelope.length, finishedHere.envelope.length);

  // Prepared by the native bindings, finished in the module.
  const there = await peer.call("prepareDecision", args, BigInt(NOW));
  assert.ok("ok" in there, JSON.stringify(there));
  const prepared = there.ok as Prepared;
  const thereSigned = await sign(prepared.signingInput);
  const sealed = atTime(NOW, () => latch.finishDecision(decisionState, prepared.prepared, thereSigned, "raw"));
  assert.deepEqual(sealed.newState, finishedHere.newState);
  // A signature made for one is refused with the other's decision, by both.
  await both("finishDecision", [decisionState, prepared.prepared, hereSigned, "raw"], NOW, "the other decision's signature");
  await both("finishDecision", [decisionState, here.prepared, thereSigned, "raw"], NOW, "the other decision's signature");

  // The same for a stop. A signature on a decision is none on a stop.
  const stopHere = atTime(NOW, () => latch.prepareStop(decisionState, agentSession, "deviceUnlocked"));
  const stopThere = await peer.call("prepareStop", [decisionState, agentSession, "deviceUnlocked"], BigInt(NOW));
  assert.ok("ok" in stopThere, "error" in stopThere ? String(stopThere.error) : "");
  const stop = stopThere.ok as Prepared;
  const stopSigned = await sign(stop.signingInput);
  const stoppedHere = await peer.call("finishCommand", [decisionState, stopHere.prepared, await sign(stopHere.signingInput), "raw"], BigInt(NOW));
  assert.ok("ok" in stoppedHere, "error" in stoppedHere ? String(stoppedHere.error) : "");
  const stoppedThere = atTime(NOW, () => latch.finishCommand(decisionState, stop.prepared, stopSigned, "raw"));
  assert.deepEqual((stoppedHere.ok as Sealed).newState, stoppedThere.newState);
  await both("finishCommand", [decisionState, stop.prepared, hereSigned, "raw"], NOW, "a decision's signature");
});

test("the count", () => {
  assert.ok(compared > 5000, `${compared} calls compared`);
  console.log(`${compared} calls compared: ${[...agreed].sort((a, b) => b[1] - a[1]).map(([code, count]) => `${code} ${count}`).join(", ")}`);
});
