// The JavaScript binding has what Swift and Kotlin have.
//
// dist/surface.json is the list UniFFI writes into the built library of
// latch-crypto-ffi, the one Swift and Kotlin are generated from. These
// tests compare the built package with it: the functions the entry points
// export, the functions the WebAssembly module itself exports, and the
// error codes.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import * as main from "@latch/crypto-web";
import * as testing from "@latch/crypto-web/testing";
import { packageDir, repo } from "./support/env.ts";
import { surface } from "./support/surface.ts";

/** What the main entry point has besides the functions of the bindings. */
const OWN = ["init", "isReady", "LatchError", "LATCH_ERROR_CODES"];

test("every function Swift and Kotlin have is exported, from the right entry point", () => {
  assert.ok(surface.functions.length >= 28, `the surface has ${surface.functions.length} functions`);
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
  assert.deepEqual(Object.keys(testing).sort(), ["createDeviceKeys", "respondToPairing", "sessionBrokenRequest", "signRequest", "signRequestAt"]);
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

// The module holds the places of its sources, for the text of a panic. They
// must not be those of the machine that built it: they name its account.
test("no built file names a folder or the account of the machine that built it", () => {
  const dist = path.join(packageDir, "dist");
  const files = fs.readdirSync(dist, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile());
  assert.ok(files.some((file) => file.name.endsWith(".wasm")));
  const name = os.userInfo().username.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const own = new RegExp(`/Users/|/home/|\\\\Users\\\\|[/\\\\]${name}[/\\\\]`, "gi");
  for (const file of files) {
    const text = fs.readFileSync(path.join(file.parentPath, file.name), "latin1");
    const found = [...text.matchAll(own)].map((match) => text.slice(match.index, match.index + 60));
    assert.deepEqual(found, [], `${file.name} has paths of this machine`);
    assert.ok(!text.includes(os.homedir()) && !text.includes(repo), file.name);
  }
});

test("the error codes are the names of the errors in Swift and Kotlin", () => {
  assert.equal(surface.errors.length, 28);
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

test("the module asks its environment for the time and for random bytes, and for nothing else", () => {
  const bytes = fs.readFileSync(path.join(packageDir, "dist", "wasm", "latch_crypto_web_bg.wasm"));
  const imports = WebAssembly.Module.imports(new WebAssembly.Module(bytes));
  // Everything it imports comes from its own glue file.
  assert.deepEqual([...new Set(imports.map((one) => one.module))], ["./latch_crypto_web_bg.js"]);
  // What the glue reaches for, by the names wasm-bindgen gives the imports
  // (`__wbg_<name>_<hash>`): values to read and build, `Date.now` and
  // `crypto.getRandomValues`. A new name here is a new thing the module
  // needs from the page, and belongs in docs/bindings.md.
  // (`__wbindgen_generic` are conversions of a number, a string and a
  // 64-bit value into JavaScript values.)
  const names = [...new Set(imports.map((one) => one.name.replace(/^__wbg_/, "").replace(/_[0-9a-f]{16}$/, "")))].sort();
  assert.deepEqual(names, [
    "__wbindgen_bigint_get_as_i64",
    "__wbindgen_boolean_get",
    "__wbindgen_generic",
    "__wbindgen_init_externref_table",
    "__wbindgen_is_null_or_undefined",
    "__wbindgen_is_object",
    "__wbindgen_is_string",
    "__wbindgen_is_undefined",
    "__wbindgen_jsval_eq",
    "__wbindgen_number_get",
    "__wbindgen_string_get",
    "__wbindgen_throw",
    "getRandomValues",
    "get",
    "get_unchecked",
    "instanceof_Uint8Array",
    "isArray",
    "keys",
    "length",
    "new",
    "new_from_slice",
    "now",
    "prototypesetcall",
    "push",
    "set",
  ].sort());

  const text = bytes.toString("latin1");
  // The standard library's clock, which does not exist on this target and
  // stops the program when it is asked: no code that reads it is in the
  // module. (latch-proto has such a function; nothing here reaches it.)
  assert.ok(!text.includes("time not implemented on this platform"));
  // No path of the machine that built it.
  assert.ok(!text.includes(repo), "the module names the directory it was built in");
  assert.doesNotMatch(text, /\/(home|Users|root)\//);
});
