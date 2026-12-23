// No input makes the module fault.
//
// Every exported function is called with malformed values in the place of
// every argument and of every field of every record it takes, each time
// with the other arguments valid, so that the bad value is what the
// function meets. Whatever happens must be a `LatchError` with a code of
// the list, or a result of the declared type. A fault (a trap inside the
// WebAssembly module) would show as a restart of the module, and the test
// counts those: there must be none. After each function, the module is
// used again.

import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { latch, LatchError, testing } from "./support/checked.ts";
import type { LatchErrorCode } from "./support/checked.ts";
import { atTime, fromBase64url, hex, packageDir, utf8 } from "./support/env.ts";
import { decisionState, envelope, envelopeState, eventJson, FULL, NOW, pairing, VALID } from "./support/valid.ts";
import { surface, type Field, type Kind } from "./support/surface.ts";

const internals = (
  (await import(path.join(packageDir, "dist", "loader.js"))) as {
    internals: { restarts(): number; maxInputBytes(): number };
  }
).internals;

const codes = new Set(surface.errors.map((error) => error.code));
type AnyFunction = (...args: unknown[]) => unknown;
const exported = (name: string, entry: string) =>
  (entry === "main" ? (latch as unknown as Record<string, AnyFunction>) : (testing as unknown as Record<string, AnyFunction>))[name]!;

test("the valid call of every function works", () => {
  for (const declared of surface.functions) {
    const args = VALID[declared.name];
    assert.ok(args, `no valid call for ${declared.name}`);
    const result = atTime(NOW, () => exported(declared.name, declared.entry)(...args));
    if (declared.name !== "prepareSessionBroken" && declared.name !== "sessionBrokenRequest") {
      assert.notEqual(result, undefined, declared.name);
    }
  }
  // With every optional field given, the decision is refused for carrying
  // fields its kind does not take: the fields were all read.
  assert.throws(
    () => atTime(NOW, () => latch.prepareDecision(decisionState, eventJson, "approve", FULL.DecisionOptions as never)),
    (error: unknown) => error instanceof LatchError && error.code === "DecisionUnexpectedField",
  );
});

// ------------------------------------------------------------ malformed values

class Unrelated {
  value = 1;
}

function throwing(): object {
  return new Proxy(
    {},
    {
      get() {
        throw new Error("trap: get");
      },
      has() {
        throw new Error("trap: has");
      },
      ownKeys() {
        throw new Error("trap: ownKeys");
      },
      getPrototypeOf() {
        throw new Error("trap: getPrototypeOf");
      },
      getOwnPropertyDescriptor() {
        throw new Error("trap: getOwnPropertyDescriptor");
      },
    },
  );
}

function revoked(target: object): object {
  const { proxy, revoke } = Proxy.revocable(target, {});
  revoke();
  return proxy;
}

function cyclic(): object {
  const value: Record<string, unknown> = {};
  value.self = value;
  value.list = [value];
  return value;
}

function deep(levels: number, array: boolean): unknown {
  let value: unknown = array ? [] : {};
  for (let level = 0; level < levels; level++) {
    value = array ? [value] : { inner: value };
  }
  return value;
}

function detached(): Uint8Array {
  const bytes = new Uint8Array(64).fill(3);
  structuredClone(bytes.buffer, { transfer: [bytes.buffer] });
  return bytes;
}

const sparse: unknown[] = [];
sparse.length = 2 ** 32 - 1;

/** A JSON text nested far deeper than any parser should follow. */
const deepJson = "[".repeat(200_000) + "]".repeat(200_000);

const overBudget = new Uint8Array(internals.maxInputBytes() + 1);
const atBudget = new Uint8Array(internals.maxInputBytes());
const longText = "a".repeat(internals.maxInputBytes() / 3 + 1);

/** Values that are of no type any function takes, or are hostile. */
function hostile(): [string, unknown][] {
  return [
    ["null", null],
    ["true", true],
    ["a negative number", -1],
    ["a fraction", 1.5],
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["2^53", 2 ** 53],
    ["2^64 as a number", 2 ** 64],
    ["a negative bigint", -1n],
    ["2^64 as a bigint", 2n ** 64n],
    ["a symbol", Symbol("x")],
    ["a function", () => 1],
    ["an empty object", {}],
    ["an object with no prototype", Object.create(null)],
    ["an instance of a class", new Unrelated()],
    ["a date", new Date(0)],
    ["a map", new Map([["type", "noPush"]])],
    ["an empty array", []],
    ["an array of numbers", [1, 2, 3]],
    ["an array of 4294967295 holes", sparse],
    ["an array of a million empty objects", Array.from({ length: 1_000_000 }, () => ({}))],
    ["a Uint16Array", new Uint16Array(32)],
    ["an Int8Array", new Int8Array(32)],
    ["a Float64Array", new Float64Array(8)],
    ["an ArrayBuffer", new ArrayBuffer(32)],
    ["a DataView", new DataView(new ArrayBuffer(32))],
    ["bytes over shared memory", new Uint8Array(new SharedArrayBuffer(32))],
    ["bytes whose buffer was transferred away", detached()],
    ["bytes of a resizable buffer", new Uint8Array(new ArrayBuffer(32, { maxByteLength: 64 }))],
    ["a Buffer", Buffer.from("hello")],
    ["a Uint8Array with another prototype", Object.setPrototypeOf(new Uint8Array(32), Array.prototype)],
    ["an object that says it is a Uint8Array", { length: 32, byteLength: 32, [Symbol.toStringTag]: "Uint8Array" }],
    ["an object with the prototype of Uint8Array", Object.create(Uint8Array.prototype)],
    ["a proxy of bytes", new Proxy(new Uint8Array(32), {})],
    ["a proxy of an object", new Proxy({ type: "noPush" }, {})],
    ["a proxy that throws", throwing()],
    ["a revoked proxy of an object", revoked({})],
    ["a revoked proxy of an array", revoked([])],
    ["a getter that throws", Object.defineProperty({}, "type", { enumerable: true, get: () => { throw new Error("getter"); } })],
    ["an object that refers to itself", cyclic()],
    ["objects nested 100000 deep", deep(100_000, false)],
    ["arrays nested 100000 deep", deep(100_000, true)],
    ["a String object", new String("text")],
    ["a Number object", new Number(1)],
    ["an object with a toString that throws", { toString() { throw new Error("toString"); }, valueOf() { throw new Error("valueOf"); } }],
    ["a __proto__ key", JSON.parse('{"__proto__": {"type": "noPush"}, "type": "noPush"}')],
    ["half a surrogate pair", "abc\ud800"],
    ["the other half", "\udc00abc"],
    ["the empty string", ""],
    ["a string with a NUL", "a\u0000b"],
    ["a string of every kind of character", "\u0000\u001f \u007f\u0080\u07ff\u0800\uffff\u{10000}\u{10ffff}\u202e\ufeff"],
    ["a text over the limit", longText],
    ["deeply nested JSON", deepJson],
    ["no bytes", new Uint8Array(0)],
    ["one byte", new Uint8Array(1)],
    ["64 bytes of 0xff", new Uint8Array(64).fill(0xff)],
    ["bytes over the limit", overBudget],
    ["bytes at the limit", atBudget],
    ["deeply nested JSON as bytes", utf8(deepJson)],
    ["zero", 0],
    ["zero as a bigint", 0n],
    ["the largest 64-bit value", 2n ** 64n - 1n],
    ["65535", 65535],
    ["4294967295", 2 ** 32 - 1],
  ];
}

/** Whether a value is of the type, by the rules docs/bindings.md gives. */
function fits(kind: Kind, value: unknown): boolean {
  if (kind === "string") return typeof value === "string" && value.isWellFormed() && value.length * 3 <= internals.maxInputBytes();
  if (kind === "boolean") return typeof value === "boolean";
  if (kind === "u64") return typeof value === "bigint" && value >= 0n && value < 2n ** 64n;
  if (kind === "u32") return typeof value === "number" && Number.isInteger(value) && value >= 0 && value < 2 ** 32;
  if (kind === "u16") return typeof value === "number" && Number.isInteger(value) && value >= 0 && value < 2 ** 16;
  if (kind === "bytes") {
    // A real Uint8Array, whatever was done to its prototype: the engine's
    // own answer, which a proxy or a look-alike does not get.
    return realTypeOf.call(value) === "Uint8Array" && realBytesOf.call(value) <= internals.maxInputBytes();
  }
  return false;
}

const realBytesOf = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "byteLength")!.get as (
  this: unknown,
) => number;

const realTypeOf = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), Symbol.toStringTag)!.get as (
  this: unknown,
) => string | undefined;

interface Site {
  where: string;
  kind: Kind;
  optional: boolean;
  /** The arguments, with `value` at this site. */
  put(value: unknown): unknown[];
}

/** Every place of a function's arguments where a value goes. */
function sites(name: string, declared: Field[], args: unknown[]): Site[] {
  const found: Site[] = [];
  const walk = (kind: Kind, optional: boolean, where: string, current: unknown, put: (value: unknown) => unknown[]) => {
    found.push({ where, kind, optional, put });
    const inner = typeof kind === "object" && "optional" in kind ? kind.optional : kind;
    if (typeof inner !== "object") return;
    if ("list" in inner) {
      const items = Array.isArray(current) && current.length > 0 ? current : [undefined];
      walk(inner.list, false, `${where}[0]`, items[0], (value) => put([value, ...items.slice(1)]));
      return;
    }
    if (!("named" in inner)) return;
    const named = surface.types[inner.named]!;
    const object = (FULL[inner.named] ?? current) as Record<string, unknown> | undefined;
    if (named.shape === "record") {
      for (const field of named.fields) {
        walk(field.type, field.optional, `${where}.${field.name}`, object?.[field.name], (value) =>
          put({ ...object, [field.name]: value }),
        );
      }
      found.push({ where: `${where}.<a field the record does not have>`, kind: "never" as Kind, optional: false, put: (value) => put({ ...object, extra: value }) });
    }
    if (named.shape === "union") {
      for (const which of named.cases) {
        const base: Record<string, unknown> = object?.type === which.name ? object : { type: which.name };
        for (const field of which.fields) {
          walk(field.type, field.optional, `${where}<${which.name}>.${field.name}`, base[field.name], (value) =>
            put({ ...base, [field.name]: value }),
          );
        }
      }
      found.push({ where: `${where}.type`, kind: "never" as Kind, optional: false, put: (value) => put({ ...object, type: value }) });
    }
  };
  for (const [index, field] of declared.entries()) {
    walk(field.type, field.optional, `${name}(${field.name})`, args[index], (value) => args.map((arg, at) => (at === index ? value : arg)));
  }
  return found;
}

let calls = 0;
const outcomes = new Map<string, number>();

/** Calls, and checks that what comes out is a result or a `LatchError`. */
function attempt(name: string, entry: string, args: unknown[], note: string): LatchErrorCode | undefined {
  calls += 1;
  try {
    atTime(NOW, () => exported(name, entry)(...args));
    outcomes.set("returned", (outcomes.get("returned") ?? 0) + 1);
    return undefined;
  } catch (error) {
    assert.ok(error instanceof LatchError, `${note}: threw ${String(error)}`);
    assert.ok(codes.has(error.code), `${note}: code ${String(error.code)}`);
    assert.equal(typeof error.message, "string");
    outcomes.set(error.code, (outcomes.get(error.code) ?? 0) + 1);
    return error.code;
  }
}

for (const declared of surface.functions) {
  test(`${declared.name}: malformed values in every place`, () => {
    const before = internals.restarts();
    const args = VALID[declared.name]!;
    const values = hostile();
    for (const site of sites(declared.name, declared.args, args)) {
      // Nothing at all where a value goes.
      const missing = attempt(declared.name, declared.entry, site.put(undefined), `${site.where} = undefined`);
      if (!site.optional && !(typeof site.kind === "object" && "list" in site.kind) && site.kind !== ("never" as Kind)) {
        assert.equal(missing, "InvalidArgument", `${site.where} left out`);
      }
      for (const [what, value] of values) {
        const note = `${site.where} = ${what}`;
        const code = attempt(declared.name, declared.entry, site.put(value), note);
        const inner = typeof site.kind === "object" && "optional" in site.kind ? site.kind.optional : site.kind;
        const simple = typeof inner === "string" && inner !== ("never" as Kind);
        if (simple && !fits(inner, value) && !(site.optional && value === null)) {
          // A value of another type is refused as an argument, whatever
          // else the function would have said.
          assert.equal(code, "InvalidArgument", note);
        }
        if (site.kind === ("never" as Kind) && site.where.endsWith("does not have>")) {
          assert.equal(code, "InvalidArgument", note);
        }
      }
    }
    // Fewer arguments than the function takes, and more.
    for (let count = 0; count < args.length; count++) {
      attempt(declared.name, declared.entry, args.slice(0, count), `${declared.name} with ${count} arguments`);
    }
    attempt(declared.name, declared.entry, [...args, 1, "extra", {}], `${declared.name} with extra arguments`);

    assert.equal(internals.restarts(), before, "the module faulted and was started again");
    // The module still works: the valid call gives what it gave.
    atTime(NOW, () => exported(declared.name, declared.entry)(...args));
    assert.equal(latch.versions().protocolVersion, 1);
  });
}

test("random bytes and random text in every place, and every truncation of a valid input", () => {
  const before = internals.restarts();
  // A fixed sequence, so that a failure can be repeated.
  let seed = 0x1234_5678;
  const next = () => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return seed >>> 0;
  };
  const noise = (length: number) => Uint8Array.from({ length }, () => next() & 0xff);
  for (const declared of surface.functions) {
    const args = VALID[declared.name]!;
    for (const site of sites(declared.name, declared.args, args)) {
      const inner = typeof site.kind === "object" && "optional" in site.kind ? site.kind.optional : site.kind;
      if (inner !== "bytes" && inner !== "string") continue;
      const valid = site.put("\u0000marker")[0] === "\u0000marker" && declared.args.length === 1 ? args[0] : undefined;
      for (const length of [1, 2, 31, 32, 33, 63, 64, 65, 70, 72, 100, 583, 4096]) {
        const bytes = noise(length);
        const value = inner === "bytes" ? bytes : Buffer.from(bytes).toString("latin1");
        attempt(declared.name, declared.entry, site.put(value), `${site.where}: ${length} random bytes`);
      }
      void valid;
    }
    // A valid byte or text argument cut short at every length (up to a
    // point), and with one bit changed at every position.
    for (const [index, field] of declared.args.entries()) {
      const good = args[index];
      const put = (value: unknown) => args.map((arg, at) => (at === index ? value : arg));
      if (field.type === "bytes" && good instanceof Uint8Array) {
        const step = Math.max(1, Math.floor(good.length / 300));
        for (let length = 0; length < good.length; length += step) {
          attempt(declared.name, declared.entry, put(good.slice(0, length)), `${declared.name}(${field.name}) cut to ${length}`);
          const changed = good.slice();
          changed[length]! ^= 1 << (length % 8);
          attempt(declared.name, declared.entry, put(changed), `${declared.name}(${field.name}) changed at ${length}`);
        }
      }
      if (field.type === "string" && typeof good === "string") {
        const step = Math.max(1, Math.floor(good.length / 300));
        for (let length = 0; length < good.length; length += step) {
          attempt(declared.name, declared.entry, put(good.slice(0, length)), `${declared.name}(${field.name}) cut to ${length}`);
          attempt(
            declared.name,
            declared.entry,
            put(good.slice(0, length) + "\u{1f600}" + good.slice(length + 1)),
            `${declared.name}(${field.name}) changed at ${length}`,
          );
        }
      }
    }
  }
  assert.equal(internals.restarts(), before, "the module faulted and was started again");
});

test("a state changed in every byte is refused or gives a state, never a fault", () => {
  const before = internals.restarts();
  const message = hex(envelope.signed_messages.messages[0].envelope_hex);
  for (let at = 0; at < envelopeState.length; at++) {
    for (const bit of [1, 0x80]) {
      const changed = envelopeState.slice();
      changed[at]! ^= bit;
      attempt("sessionInfo", "main", [changed], `state changed at ${at}`);
      attempt("openEnvelope", "main", [changed, message], `state changed at ${at}`);
      attempt("prepareDecision", "main", [changed, eventJson, "approve", { userPresence: "deviceUnlocked" }], `state changed at ${at}`);
    }
  }
  assert.equal(internals.restarts(), before);
});

test("the same answers after all of it", () => {
  assert.ok(calls > 20_000, `${calls} calls`);
  assert.equal(internals.restarts(), 0);
  const opened = latch.openEnvelope(envelopeState, hex(envelope.signed_messages.messages[0].envelope_hex));
  assert.equal(opened.message.type, "paired");
  assert.equal(latch.pairingCode(VALID.pairingCode![0] as Uint8Array, VALID.pairingCode![1] as Uint8Array), pairing.vectors[0].expected.code);
  assert.deepEqual(fromBase64url("AAEC_-8"), latch.decodeBase64url("AAEC_-8"));
  console.log(`${calls} calls: ${[...outcomes].sort((a, b) => b[1] - a[1]).map(([code, count]) => `${code} ${count}`).join(", ")}`);
});
