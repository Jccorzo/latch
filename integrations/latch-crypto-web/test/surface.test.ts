// The JavaScript binding has what Swift and Kotlin have.
//
// dist/surface.json is the list UniFFI writes into the built library of
// latch-crypto-ffi, the one Swift and Kotlin are generated from. These
// tests compare the built package with it: the functions the entry points
// export, the functions the WebAssembly module itself exports, and the
// error codes.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import * as main from "@latch/crypto-web";
import * as testing from "@latch/crypto-web/testing";
import { packageDir } from "./support/env.ts";
import { surface } from "./support/surface.ts";

/** What the main entry point has besides the functions of the bindings. */
const OWN = ["init", "isReady", "LatchError", "LATCH_ERROR_CODES"];

test("every function Swift and Kotlin have is exported, from the right entry point", () => {
  assert.ok(surface.functions.length >= 26, `the surface has ${surface.functions.length} functions`);
  for (const declared of surface.functions) {
    if (declared.name in surface.absent) {
      assert.ok(surface.absent[declared.name]!.length > 0, `${declared.name} is absent without a reason`);
      continue;
    }
    const [has, hasNot] = declared.entry === "main" ? [main, testing] : [testing, main];
    const exported = (has as Record<string, unknown>)[declared.name];
    assert.equal(typeof exported, "function", `${declared.name} is not exported from the ${declared.entry} entry point`);
    assert.equal((exported as (...args: unknown[]) => unknown).length, declared.args.length, `${declared.name}: arguments`);
    assert.ok(!(declared.name in hasNot), `${declared.name} is exported from both entry points`);
  }
});

test("the entry points export nothing the phones do not have", () => {
  const names = (entry: string) => surface.functions.filter((f) => f.entry === entry).map((f) => f.name);
  assert.deepEqual(Object.keys(main).sort(), [...names("main"), ...OWN].sort());
  assert.deepEqual(Object.keys(testing).sort(), names("testing").sort());
});

test("no function that takes a private signing key is in the main entry point", () => {
  assert.deepEqual(Object.keys(testing).sort(), ["createDeviceKeys", "respondToPairing", "sessionBrokenRequest", "signRequest"]);
  for (const declared of surface.functions.filter((f) => f.entry === "main")) {
    for (const arg of declared.args) {
      assert.notEqual(arg.name, "authKey", declared.name);
      assert.notDeepEqual(arg.type, { named: "DeviceKeys" }, declared.name);
    }
  }
});

test("the WebAssembly module exports the same functions", async () => {
  const glue = (await import(path.join(packageDir, "dist", "wasm", "latch_crypto_web.js"))) as Record<string, unknown>;
  const loaderOnly = ["checkEnvironment", "maxInputBytes", "default", "initSync", "__wbg_reset_state"];
  const expected = surface.functions.filter((f) => !(f.name in surface.absent)).map((f) => f.name);
  assert.deepEqual(Object.keys(glue).sort(), [...expected, ...loaderOnly].sort());
});

test("the error codes are the names of the errors in Swift and Kotlin", () => {
  assert.equal(surface.errors.length, 26);
  assert.deepEqual([...main.LATCH_ERROR_CODES], surface.errors.map((error) => error.code));
  const error = new main.LatchError("InvalidKey", "text");
  assert.ok(error instanceof Error);
  assert.equal(error.name, "LatchError");
  assert.equal(error.code, "InvalidKey");
});

test("the declarations are typed: no any, bigint for 64 bits, Uint8Array for bytes", () => {
  const read = (file: string) => fs.readFileSync(path.join(packageDir, "dist", file), "utf8");
  const declarations = [read("generated/main.d.ts"), read("generated/testing.d.ts"), read("generated/types.d.ts")];
  for (const declared of surface.functions) {
    const where = declarations[declared.entry === "main" ? 0 : 1]!;
    assert.ok(where.includes(`export declare function ${declared.name}(`), `${declared.name} is not declared`);
  }
  for (const text of declarations) {
    const code = text
      .split("\n")
      .filter((line) => !/^\s*(\/\*\*|\*)/.test(line))
      // Outside string literals, which are the cases of enumerations.
      .map((line) => line.split('"').filter((_, index) => index % 2 === 0).join(" "))
      .join("\n");
    assert.doesNotMatch(code, /\b(any|unknown|object|Function)\b/);
  }
  assert.match(declarations[0]!, /eventsRequest\(deviceId: string, afterSeq: bigint\): RelayRequest/);
  assert.match(declarations[0]!, /openEnvelope\(state: Uint8Array, envelope: Uint8Array\): OpenedEnvelope/);
  assert.match(declarations[2]!, /generation: bigint;/);
  assert.match(declarations[2]!, /export type PushRegistration =/);
});

test("the package depends on nothing at run time", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(packageDir, "package.json"), "utf8")) as Record<string, unknown>;
  assert.equal(manifest.dependencies, undefined);
  assert.equal(manifest.peerDependencies, undefined);
  assert.equal(manifest.private, true);
  // And the built files import only each other.
  const dist = path.join(packageDir, "dist");
  for (const file of fs.readdirSync(dist, { recursive: true, encoding: "utf8" })) {
    if (!file.endsWith(".js")) continue;
    // The code, without its comments.
    const source = fs
      .readFileSync(path.join(dist, file), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^\s*\/\/.*$/gm, "");
    for (const found of source.matchAll(/^\s*(?:import|export)\b[^"']*from\s*["']([^"']+)["']/gm)) {
      assert.match(found[1]!, /^\.\.?\//, `${file} imports ${found[1]}`);
    }
    assert.doesNotMatch(source, /\bimport\s*\(/, `${file} has a dynamic import, which a service worker refuses`);
    assert.doesNotMatch(source, /\b(eval|new Function)\s*\(/, `${file} evaluates text, which a content security policy refuses`);
  }
});
