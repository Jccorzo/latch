// Loads the WebAssembly module and carries every call into it.
//
// Nothing here knows the protocol. This file copies arguments, calls the
// module and gives its errors a class. Every check, every conversion and
// all cryptography is in the module, which is the same Rust code the phone
// apps use.

import initModule, * as glue from "./wasm/latch_crypto_web.js";
import { LATCH_ERROR_CODES, type LatchErrorCode } from "./generated/types.ts";

/**
 * Every error of the bindings is thrown as this.
 *
 * `code` is stable: it is the name of the error, the same in Swift and
 * Kotlin. `message` is English text for a log, with no key, state or
 * argument value in it; do not parse it.
 */
export class LatchError extends Error {
  /** The name of the error. */
  readonly code: LatchErrorCode;

  constructor(code: LatchErrorCode, message: string) {
    super(message);
    this.name = "LatchError";
    this.code = code;
  }
}

/**
 * Where the WebAssembly module comes from:
 *
 * - a URL (an object or a string) or a `Request`, which is fetched;
 * - a `Response`, or a promise of one;
 * - the bytes of the module;
 * - a compiled `WebAssembly.Module`.
 */
export type WasmSource = URL | string | Request | Response | Promise<Response> | BufferSource | WebAssembly.Module;

const functions = glue as unknown as Record<string, (...args: unknown[]) => unknown>;

let ready = false;
let loading: Promise<void> | undefined;
let restarts = 0;
// The exports of the instance `init` made. For the tests only.
let firstInstance: unknown;

/**
 * Loads the WebAssembly module. Call it once and wait for it before any
 * other function; calling it again does nothing.
 *
 * With no argument the module is fetched from the file next to this one
 * (`./wasm/latch_crypto_web_bg.wasm`, relative to `import.meta.url`).
 * That is the only request this package ever makes, and it is made here,
 * not when the package is imported. Give a `source` to load the module
 * from somewhere else, or to make no request at all (bytes or a compiled
 * module).
 *
 * Fails when the module cannot be fetched or compiled, and with a
 * `LatchError` of code `Internal` when this JavaScript environment has no
 * `crypto.getRandomValues`.
 */
export function init(source?: WasmSource): Promise<void> {
  loading ??= load(source).catch((error: unknown) => {
    loading = undefined;
    throw error;
  });
  return loading;
}

/** True once `init` has finished. */
export function isReady(): boolean {
  return ready;
}

async function load(source: WasmSource | undefined): Promise<void> {
  const module = await compile(source ?? ownModule());
  firstInstance = await initModule({ module_or_path: module });
  guarded(() => functions.checkEnvironment!());
  maxBytes = functions.maxInputBytes!() as number;
  ready = true;
}

// The module's own file, next to this one. Written as one expression,
// which is the form bundlers recognise and copy the file for.
function ownModule(): URL {
  try {
    return new URL("./wasm/latch_crypto_web_bg.wasm", import.meta.url);
  } catch {
    // A bundle that is not an ES module has no address of its own.
    throw new Error(
      "init() was given no source, and this script has no address to find the WebAssembly module from: " +
        "give init() the address or the bytes of latch_crypto_web_bg.wasm",
    );
  }
}

async function compile(source: WasmSource): Promise<WebAssembly.Module> {
  if (source instanceof WebAssembly.Module) {
    return source;
  }
  if (source instanceof ArrayBuffer || ArrayBuffer.isView(source)) {
    return WebAssembly.compile(source);
  }
  const address = source instanceof URL ? source.href : typeof source === "string" ? source : undefined;
  if (address?.startsWith("file:")) {
    return WebAssembly.compile(await readFile(address));
  }
  const response = await (source instanceof Response || source instanceof Promise ? source : fetch(source as URL | string | Request));
  if (!response.ok) {
    throw new Error(`loading the WebAssembly module failed: HTTP status ${response.status}`);
  }
  const streaming = response.headers.get("content-type")?.toLowerCase().startsWith("application/wasm") ?? false;
  if (streaming && typeof WebAssembly.compileStreaming === "function") {
    return WebAssembly.compileStreaming(response);
  }
  return WebAssembly.compile(await response.arrayBuffer());
}

// A `file:` address, which only Node has: `fetch` does not read files there.
// The file system module is asked for by name at run time, so that a bundler
// for the browser finds nothing to resolve and a service worker, where a
// dynamic import is not allowed, never meets one.
async function readFile(address: string): Promise<BufferSource> {
  type FileSystem = { promises: { readFile(path: URL): Promise<Uint8Array<ArrayBuffer>> } };
  type Process = { getBuiltinModule?: (name: string) => FileSystem | undefined };
  const fs = (globalThis as { process?: Process }).process?.getBuiltinModule?.("node:fs");
  if (fs === undefined) {
    throw new Error("a file: address can be loaded in Node 22 only: give init() the bytes of the module");
  }
  return fs.promises.readFile(new URL(address));
}

// The getter every typed array inherits. It answers with the array's real
// type for an array made in any window or worker, and nothing a caller can
// set on an object changes its answer.
const typedArray = Object.getPrototypeOf(Uint8Array.prototype) as object;
const typedArrayName = Object.getOwnPropertyDescriptor(typedArray, Symbol.toStringTag)!.get as (
  this: unknown,
) => string | undefined;
// Its length in bytes, from the same place.
const typedArrayBytes = Object.getOwnPropertyDescriptor(typedArray, "byteLength")!.get as (this: unknown) => number;

/** The deepest value any function takes is four levels down. */
const MAX_DEPTH = 8;
// The most bytes the arguments of one call may hold together. The module
// sets it and enforces it; it is read from the module when it is loaded.
// Here it only saves copying what the module would refuse.
let maxBytes = 0;
// The module counts each item of a list as this many bytes at least.
const BYTES_PER_ITEM = 64;

// A copy of an argument that is plain data: own properties only, no
// getters, no proxies, and bytes that cannot change under the module. Any
// code of the caller's that reading the argument runs (a getter, a proxy
// trap) runs here, before the module is entered. The module then decides
// whether the copy is a valid argument: nothing is checked here.
function plain(value: unknown, depth: number): unknown {
  if (typeof value !== "object" || value === null) {
    return value;
  }
  if (depth > MAX_DEPTH) {
    throw new RangeError("nested too deeply");
  }
  if (typedArrayName.call(value) === "Uint8Array") {
    if (typedArrayBytes.call(value) > maxBytes) {
      throw new RangeError("too large");
    }
    return new Uint8Array(value as Uint8Array);
  }
  if (Array.isArray(value)) {
    if (value.length > maxBytes / BYTES_PER_ITEM) {
      throw new RangeError("too large");
    }
    return Array.from(value, (item: unknown) => plain(item, depth + 1));
  }
  // A record is an object literal. Anything else (another typed array, a
  // Map, an instance of a class) is no argument of any function, and is not
  // walked through.
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== null && Object.getPrototypeOf(prototype) !== null) {
    throw new TypeError("not a plain object");
  }
  const copy: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    // Not an assignment: an assignment to `__proto__` would not make a
    // property.
    Object.defineProperty(copy, key, {
      value: plain((value as Record<string, unknown>)[key], depth + 1),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return copy;
}

function isLatchErrorCode(code: unknown): code is LatchErrorCode {
  return (LATCH_ERROR_CODES as readonly unknown[]).includes(code);
}

// Runs `work`, which calls into the module, and gives what it throws the
// class `LatchError`.
//
// The module throws an `Error` with a `code` for every failure it reports.
// Anything else that comes out of it is a fault: a trap, which means the
// Rust code panicked or ran out of memory. No input is meant to cause one.
// If one happens, the instance is not used again: a new one is made from
// the compiled module before this returns. The module keeps nothing between
// calls (the session state is the caller's, bytes in and bytes out), so
// nothing is lost with the old instance, and the failed call changed
// nothing the caller holds.
function guarded<T>(work: () => T): T {
  try {
    return work();
  } catch (error) {
    if (error instanceof Error && error.name === "LatchError") {
      const code = (error as { code?: unknown }).code;
      if (isLatchErrorCode(code)) {
        throw new LatchError(code, error.message);
      }
    }
    restarts += 1;
    try {
      glue.__wbg_reset_state();
    } catch {
      ready = false;
      loading = undefined;
    }
    throw new LatchError("Internal", "an internal error: the WebAssembly module stopped and was started again");
  }
}

/**
 * Calls the function `name` of the module. For the generated functions of
 * this package only.
 */
export function call(name: string, args: unknown[]): unknown {
  if (!ready) {
    throw new LatchError("Internal", "the WebAssembly module is not loaded: wait for init() first");
  }
  let copies: unknown[];
  try {
    copies = args.map((arg) => plain(arg, 0));
  } catch {
    throw new LatchError("InvalidArgument", `an argument is not valid: ${name}: an argument could not be read`);
  }
  return guarded(() => functions[name]!(...copies));
}

/**
 * For this package's own tests. Not part of the API: it is not exported
 * from the package's entry points.
 */
export const internals = {
  /** How many times the module was started again after a fault. */
  restarts: (): number => restarts,
  /** Runs `work` as a call into the module is run. */
  guarded,
  /** The WebAssembly exports of the instance `init` made. */
  firstInstance: (): unknown => firstInstance,
  /** The most bytes the arguments of one call may hold together. */
  maxInputBytes: (): number => maxBytes,
};
