// The end-to-end steps: a web phone against the reference relay and a real
// daemon.
//
// Like the web phone, this file uses the package and web APIs only, so the
// same steps run in Node, in a page and in a service worker. The
// workstation's side (start a pairing, confirm the code, ask for an
// approval, read the logs) is reached through `control`, which carries one
// JSON request to the program that runs the relay and the daemon.

import * as latch from "@latch/crypto-web";
import { createKeys, MemoryStore, RelayRefused, WebPhone, type Handled, type Store } from "./web-phone.ts";

/** One request to the workstation's side. Rejects when it fails. */
export type Control = (message: Record<string, unknown>) => Promise<Record<string, unknown>>;

export interface Environment {
  control: Control;
  /** A new, empty store for one pairing. */
  newStore?: () => Store;
}

/** What a step found, for the test's report. */
export type Facts = Record<string, string | number | boolean>;

class Failed extends Error {}

function expect(condition: unknown, what: string): asserts condition {
  if (!condition) throw new Failed(`not true: ${what}`);
}

function equal<T>(actual: T, expected: T, what: string): void {
  const same =
    actual instanceof Uint8Array && expected instanceof Uint8Array
      ? actual.length === expected.length && actual.every((byte, index) => byte === expected[index])
      : actual === expected;
  if (!same) throw new Failed(`${what}: got ${String(actual)}, expected ${String(expected)}`);
}

/** The code of the `LatchError` that `work` ends with. */
async function codeOf(work: () => unknown): Promise<latch.LatchErrorCode | "no error"> {
  try {
    await work();
    return "no error";
  } catch (error) {
    if (error instanceof latch.LatchError) return error.code;
    throw error;
  }
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const utf8 = (text: string) => new TextEncoder().encode(text);
const fromUtf8 = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const toHex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const fromHex = (text: string) => Uint8Array.from(text.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));

// The layout of a phone's state (docs/bindings.md): "LPS2", a counter of 8
// bytes, the decision public key (65), the workstation's identity key (32),
// then the session as JSON. An app never looks inside. Two steps below do,
// to put a phone in a condition that otherwise takes a restored backup.
const KEY_AT = 4 + 8;
const SESSION_AT = KEY_AT + 65 + 32;

function withDecisionKey(state: Uint8Array, publicKey: Uint8Array): Uint8Array {
  const changed = state.slice();
  changed.set(publicKey, KEY_AT);
  return changed;
}

function withSessionId(state: Uint8Array, sessionId: string): Uint8Array {
  const session = JSON.parse(fromUtf8(state.subarray(SESSION_AT))) as Record<string, unknown>;
  session.session_id = sessionId;
  const json = utf8(JSON.stringify(session));
  const changed = new Uint8Array(SESSION_AT + json.length);
  changed.set(state.subarray(0, SESSION_AT));
  changed.set(json, SESSION_AT);
  return changed;
}

/** A push subscription as a browser gives one, with made-up values. */
async function subscription(keyId: string): Promise<latch.PushRegistration> {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  return {
    type: "webPush",
    endpoint: "https://push.example.net/send/0f3a9c",
    p256dh: new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)),
    auth: crypto.getRandomValues(new Uint8Array(16)),
    keyId,
  };
}

interface Paired {
  phone: WebPhone;
  link: latch.PairingLinkInfo;
  code: string;
}

/** Pairs a new web phone with the workstation, as a user would. */
async function pair(env: Environment, label: string, fetcher?: typeof fetch): Promise<Paired> {
  const { control } = env;
  const started = await control({ op: "pairStart" });
  const appUrl = String(started.appUrl);
  const link = latch.parsePairingLink(appUrl);
  const phone = new WebPhone(await createKeys(), env.newStore?.() ?? new MemoryStore(), fetcher);

  // The workstation waits for the phone's answer, then shows its code.
  const shown = control({ op: "pairWait", slotId: started.slotId });
  const code = await phone.pair(appUrl, label);
  const workstation = await shown;
  equal(code, String(workstation.code), "the six digits on both sides");
  equal(String(workstation.deviceLabel), label, "the label the workstation shows");
  // The user compared the codes and confirms on the workstation.
  const done = await control({ op: "pairConfirm", slotId: started.slotId, accept: true });
  equal(String(done.deviceId), phone.pairing.deviceId, "the device the workstation stored");

  // The workstation's first message, signed with the key in the link.
  const paired = await phone.waitFor("paired");
  equal(paired.workstationId, link.workstationId, "the workstation that says it paired");
  const info = latch.sessionInfo((await phone.store.load())!);
  equal(info.workstationIdentityKey, link.workstationIdentityKey, "the identity key the state keeps");
  equal(info.decisionPublicKey, phone.keys.decisionPublicKey, "the decision key the state keeps");
  return { phone, link, code };
}

/** Asks the workstation for an approval and waits for the event. */
async function gate(env: Environment, phone: WebPhone, command: string, session?: string) {
  const { gateId } = await env.control({ op: "gate", command, session });
  const event = await phone.waitFor("event", (message) => message.eventJson.includes(command));
  return { gateId, event };
}

async function gateResult(env: Environment, gateId: unknown): Promise<{ verdict: string; decided_by: string }> {
  return (await env.control({ op: "gateResult", gateId })) as { verdict: string; decided_by: string };
}

// ---------------------------------------------------------------- the steps

/** The keys WebCrypto makes, and that no private half can be read. */
async function keys(): Promise<Facts> {
  const made = await createKeys();
  equal(made.decisionKey.extractable, false, "the decision key is not extractable");
  equal(made.authKey.extractable, false, "the auth key is not extractable");
  for (const [name, key] of [
    ["decision", made.decisionKey],
    ["auth", made.authKey],
  ] as const) {
    for (const format of ["pkcs8", "jwk", "raw"] as const) {
      let refused = false;
      try {
        await crypto.subtle.exportKey(format, key);
      } catch {
        refused = true;
      }
      expect(refused, `exporting the ${name} key as ${format} is refused`);
    }
  }
  equal(made.decisionPublicKey.length, 65, "the decision public key, raw");
  equal(made.decisionPublicKey[0], 4, "its first byte");
  equal(made.authPublicKey.length, 32, "the auth public key, raw");

  // What WebCrypto's ECDSA gives: 64 bytes, r then s, and s in either half
  // of its range. The module takes both.
  const input = utf8("a message");
  let high = 0;
  const HALF_ORDER = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8n;
  for (let round = 0; round < 64; round++) {
    const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, made.decisionKey, input));
    equal(signature.length, 64, "an ECDSA signature of WebCrypto");
    if (BigInt(`0x${toHex(signature.subarray(32))}`) > HALF_ORDER) high += 1;
  }
  const ed = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, made.authKey, input));
  equal(ed.length, 64, "an Ed25519 signature of WebCrypto");
  return { highSOf64: high };
}

/** Pairing, an event, an approval the daemon accepts, a push registration. */
async function approval(env: Environment): Promise<Facts> {
  const { phone, code } = await pair(env, "Web phone");
  const { deviceId } = phone.pairing;

  // A push subscription, registered with a request the auth key signs.
  // It is made for the key the relay names. One made for another key is
  // refused, and the web app subscribes again.
  const key = await phone.webPushKey();
  equal(key.publicKey.length, 65, "the relay's public key, uncompressed");
  let otherKey: number | string = "accepted";
  try {
    await phone.registerPush(await subscription("wpk_of_yesterday"));
  } catch (error) {
    if (!(error instanceof RelayRefused)) throw error;
    otherKey = error.status;
  }
  equal(otherKey, 404, "a subscription made for another key");
  await phone.registerPush(await subscription(key.keyId));
  const relayLog = async () => ((await env.control({ op: "relayLog" })).lines as string[]).join("\n");
  expect(
    (await relayLog()).includes(`device ${deviceId}: push registration service=web_push endpoint host=push.example.net keys=present`),
    "the relay took the web push registration",
  );

  // An agent on the workstation wants to run a command.
  const command = "npm install left-pad";
  const { gateId, event } = await gate(env, phone, command);
  equal(event.summary.eventType, "approvalRequest", "the event's type");
  equal(event.summary.riskLevel, "medium", "the event's risk");
  equal(event.summary.workstationId, phone.pairing.workstationId, "the event's workstation");
  expect(event.summary.acceptedDecisions.includes("approve"), "the event takes an approval");
  expect(!event.summary.biometricDecisions.includes("approve"), "a medium risk needs no biometric check");
  expect((await relayLog()).includes(`would push to ${deviceId} via web_push`), "the relay would have pushed to the browser");

  // The same event by its identifier, as for a push without an envelope.
  const lastSeq = phone.pairing.lastSeq;
  const fetched = await phone.fetchEvent(event.summary.eventId);
  equal(fetched.eventId, event.summary.eventId, "the event fetched by its identifier");
  equal(fetched.seq, lastSeq, "its number");
  equal(phone.pairing.lastSeq, lastSeq, "the number to ask with, after fetching one event");

  // The user approves. WebCrypto signs; the daemon lets the command run.
  const before = latch.sessionInfo((await phone.store.load())!).generation;
  const sealed = await phone.decide(event.eventJson, "approve", { userPresence: "deviceUnlocked" });
  equal(sealed.eventId, event.summary.eventId, "the event decided");
  equal(latch.sessionInfo((await phone.store.load())!).generation, before + 1n, "the session moved by one");
  const outcome = await gateResult(env, gateId);
  equal(outcome.verdict, "allow", "the daemon's verdict");
  equal(outcome.decided_by, "phone", "who decided");

  // The same decision again is not taken twice.
  let again: number | string = "accepted";
  try {
    await phone.sendSigned(sealed.request);
  } catch (error) {
    if (!(error instanceof RelayRefused)) throw error;
    again = error.status;
  }
  return { code, verdict: outcome.verdict, sameDecisionAgain: again };
}

/** A high risk: the approval needs a biometric check, the denial does not. */
async function presence(env: Environment): Promise<Facts> {
  const { phone } = await pair(env, "Web phone (presence)");
  const { gateId, event } = await gate(env, phone, "git push origin main");
  equal(event.summary.riskLevel, "high", "the event's risk");
  expect(event.summary.biometricDecisions.includes("approve"), "an approval of a high risk needs a biometric check");
  const before = await phone.store.load();
  equal(
    await codeOf(() => phone.decide(event.eventJson, "approve", { userPresence: "deviceUnlocked" })),
    "PresenceRequired",
    "an approval without the check",
  );
  equal((await phone.store.load())!, before!, "the state after the refusal");
  await phone.decide(event.eventJson, "deny", { userPresence: "deviceUnlocked" });
  const outcome = await gateResult(env, gateId);
  equal(outcome.verdict, "deny", "the daemon's verdict");
  return { verdict: outcome.verdict };
}

/** Stopping the agent: while it asks for nothing, and while it waits. */
async function stop(env: Environment): Promise<Facts> {
  const { phone } = await pair(env, "Web phone (stop)");
  // A session of its own: what a stopped session asks for next is refused.
  const { gateId, event } = await gate(env, phone, "npm install is-stopped", `session-${crypto.randomUUID()}`);
  const session = event.summary.agentSession;
  expect(session, "the event names its session");

  // It waits for the user, who stops it and does not answer the question.
  const sealed = await phone.stop(session);
  const outcome = await gateResult(env, gateId);
  equal(outcome.verdict, "deny", "the daemon's verdict");
  equal(outcome.decided_by, "phone", "who decided");
  const result = await phone.waitFor("commandResult", (message) => message.commandId === sealed.commandId);
  expect(result.outcome === "stopped" || result.outcome === "told", `the outcome is ${result.outcome}`);
  equal(result.reason, undefined, "the reason");
  const over = await phone.waitFor("decisionResult", (message) => message.eventId === event.summary.eventId);
  equal(over.outcome, "resolved", "the event's outcome");
  equal(over.eventOver, true, "the event is over");
  equal(over.decidedBy, "thisDevice", "who ended the event");
  return { verdict: outcome.verdict, outcome: result.outcome };
}

/** A message the workstation's identity key did not sign. */
async function forged(env: Environment): Promise<Facts> {
  const { phone } = await pair(env, "Web phone (forged)");
  const before = (await phone.store.load())!;
  const found: Facts = {};
  for (const how of ["unsigned", "otherIdentity"]) {
    // Somebody who holds the session's keys, and not the identity key,
    // writes the next message of the session.
    const made = await env.control({ op: "forge", state: { $bytes: toHex(before) }, how });
    const result = await phone.open(fromHex(String((made as { $bytes?: string }).$bytes)));
    expect("error" in result, `the ${how} message was opened`);
    equal((result as Extract<Handled, { error: unknown }>).error, "ForgedMessage", `the ${how} message`);
    equal((await phone.store.load())!, before, "the state after a forged message");
    found[how] = "ForgedMessage";
  }
  // Nothing moved: the workstation's real next message has the number the
  // forged ones claimed, and opens.
  const { gateId, event } = await gate(env, phone, "npm install is-odd");
  await phone.decide(event.eventJson, "deny", { userPresence: "deviceUnlocked" });
  equal((await gateResult(env, gateId)).verdict, "deny", "the daemon's verdict");
  return found;
}

/** A relay that hands over another value than the link committed to. */
async function tamperedReveal(env: Environment): Promise<Facts> {
  const found: Facts = {};
  for (const how of ["oneBit", "anotherValue"] as const) {
    let tampered = 0;
    // The relay, or somebody on the way, changes the value in its answer.
    const fetcher: typeof fetch = async (input, options) => {
      const response = await fetch(input, options);
      if (!String(input).includes("/events")) return response;
      const body = (await response.json()) as { pairing_reveal?: string };
      if (typeof body.pairing_reveal === "string") {
        const value = latch.decodeBase64url(body.pairing_reveal);
        if (how === "oneBit") value[7]! ^= 0x10;
        else crypto.getRandomValues(value);
        body.pairing_reveal = btoa(String.fromCharCode(...value)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
        tampered += 1;
      }
      return new Response(JSON.stringify(body), { status: response.status, headers: { "content-type": "application/json" } });
    };
    const started = await env.control({ op: "pairStart" });
    const phone = new WebPhone(await createKeys(), env.newStore?.() ?? new MemoryStore(), fetcher);
    const shown = env.control({ op: "pairWait", slotId: started.slotId });
    // No code: the phone has nothing to show, and stops.
    equal(await codeOf(() => phone.pair(String(started.appUrl), "Web phone (reveal)")), "PairingRevealMismatch", `the reveal with ${how}`);
    equal(tampered, 1, "the value was changed once, and not asked for again");
    // The workstation has a code. The user has none to compare it with,
    // and says no.
    await shown;
    await env.control({ op: "pairConfirm", slotId: started.slotId, accept: false });
    found[how] = "PairingRevealMismatch";
  }
  return found;
}

/** A decision signed by another key than the one given at pairing. */
async function wrongKey(env: Environment): Promise<Facts> {
  let decisionsSent = 0;
  const fetcher: typeof fetch = (input, options) => {
    if (String(input).endsWith("/decision")) decisionsSent += 1;
    return fetch(input, options);
  };
  const { phone } = await pair(env, "Web phone (wrong key)", fetcher);
  const { gateId, event } = await gate(env, phone, "npm install is-even");
  const other = await createKeys();
  const approve = { userPresence: "deviceUnlocked" } as const;

  // The module checks the signature against the key in the state before it
  // seals anything: nothing is sent, and the session does not move.
  const before = (await phone.store.load())!;
  equal(await codeOf(() => phone.decide(event.eventJson, "approve", approve, other.decisionKey)), "InvalidSignature", "a signature of another key");
  equal((await phone.store.load())!, before, "the state after the refusal");
  equal(decisionsSent, 0, "decisions sent");

  // The workstation makes the same check with the key it stored at
  // pairing. To see it, the phone's state is given the other key, which an
  // app cannot do: the module then seals the decision, and the daemon
  // refuses it.
  await phone.store.update(async (state) => ({ state: withDecisionKey(state!, other.decisionPublicKey), result: undefined }));
  await phone.decide(event.eventJson, "approve", approve, other.decisionKey);
  equal(decisionsSent, 1, "decisions sent");
  const refused = await phone.waitFor("decisionResult");
  equal(refused.eventId, event.summary.eventId, "the event of the refusal");
  equal(refused.outcome, "refused", "the daemon's answer");
  equal(refused.reason, "badSignature", "the daemon's reason");
  equal(refused.eventOver, false, "the event is not over");
  const status = (await env.control({ op: "gateDone", gateId })) as { done: boolean };
  equal(status.done, false, "the event still waits");

  // With the right key again, the approval counts.
  await phone.store.update(async (state) => ({ state: withDecisionKey(state!, phone.keys.decisionPublicKey), result: undefined }));
  await phone.decide(event.eventJson, "approve", approve);
  equal((await gateResult(env, gateId)).verdict, "allow", "the daemon's verdict");
  return { refusedByModule: "InvalidSignature", refusedByDaemon: refused.reason ?? "no reason" };
}

/** A phone that holds another session than the workstation writes to. */
async function unknownSession(env: Environment): Promise<Facts> {
  const { phone } = await pair(env, "Web phone (lost session)");
  // What a phone restored from a backup of another pairing would hold: a
  // state of this pairing's names with a session the workstation does not
  // write to.
  const lost = "5e".repeat(16);
  await phone.store.update(async (state) => ({ state: withSessionId(state!, lost), result: undefined }));

  const { gateId } = await env.control({ op: "gate", command: "npm install is-number", maxWaitMs: 3000 });
  let failed: Extract<Handled, { error: unknown }> | undefined;
  for (let round = 0; failed === undefined && round < 100; round++) {
    failed = (await phone.poll()).handled.find((one): one is Extract<Handled, { error: unknown }> => "error" in one);
    if (failed === undefined) await sleep(100);
  }
  expect(failed, "an envelope arrived");
  equal(failed.error, "UnknownSession", "the envelope of the session the phone does not hold");

  // The module says a notice is due; the auth key signs it in the browser;
  // the relay takes it and the workstation marks the pairing.
  equal(await phone.reportBrokenSession(failed.envelope), true, "a notice was sent");
  // At most one in ten minutes: the same envelope again leads to nothing.
  equal(await phone.reportBrokenSession(failed.envelope), false, "a second notice");

  let marked = false;
  for (let round = 0; !marked && round < 100; round++) {
    const log = String((await env.control({ op: "daemonLog" })).text);
    marked = log.split("\n").some((line) => line.includes('"session.broken"') && line.includes(phone.pairing.deviceId));
    if (!marked) await sleep(100);
  }
  expect(marked, "the daemon marked the pairing as broken");
  // Nobody could answer: the workstation falls back on its own rule.
  const outcome = await gateResult(env, gateId);
  expect(outcome.decided_by !== "phone", "the phone did not decide");
  return { error: failed.error, noticeSent: true, decidedBy: outcome.decided_by };
}

/** The steps, by name. */
export const steps = { keys: (_env: Environment) => keys(), approval, presence, stop, forged, tamperedReveal, wrongKey, unknownSession };
export type StepName = keyof typeof steps;
export const stepNames = Object.keys(steps) as StepName[];

/** Runs one step. A failure comes back as text, with the step's name. */
export async function runStep(name: StepName, env: Environment): Promise<{ ok: true; facts: Facts } | { ok: false; error: string }> {
  try {
    await latch.init();
    return { ok: true, facts: await steps[name](env) };
  } catch (error) {
    const text = error instanceof Error ? `${error.name}: ${error.message}${error instanceof latch.LatchError ? ` (${error.code})` : ""}` : String(error);
    return { ok: false, error: `${name}: ${text}` };
  }
}
