// Run as a process of its own by test/loader.test.ts: one way of loading the
// module, with every request and every instantiation counted.
//
//   node init-child.ts <how> [address]
//
// Prints one line of JSON.

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [how, address] = process.argv.slice(2);
const wasmFile = path.resolve(import.meta.dirname, "..", "..", "dist", "wasm", "latch_crypto_web_bg.wasm");

const fetched: string[] = [];
const realFetch = globalThis.fetch;
globalThis.fetch = (input, options) => {
  fetched.push(String(input instanceof Request ? input.url : input));
  return realFetch(input, options);
};
let read = 0;
const realRead = fs.promises.readFile;
fs.promises.readFile = ((...args: Parameters<typeof realRead>) => {
  read += 1;
  return realRead(...args);
}) as typeof realRead;

const latch = await import("@latch/crypto-web");
// Importing the package does nothing: no request, no file, no module.
const atImport = { fetched: fetched.length, read, ready: latch.isReady() };
let beforeInit: string | undefined;
try {
  latch.versions();
} catch (error) {
  beforeInit = error instanceof latch.LatchError ? error.code : String(error);
}

const bytes = fs.readFileSync(wasmFile);
let failure: string | undefined;
try {
  switch (how) {
    case "default":
      await latch.init();
      break;
    case "bytes":
      await latch.init(Uint8Array.from(bytes));
      break;
    case "buffer":
      await latch.init(Uint8Array.from(bytes).buffer);
      break;
    case "module":
      await latch.init(await WebAssembly.compile(bytes));
      break;
    case "response":
      await latch.init(new Response(bytes, { headers: { "content-type": "application/wasm" } }));
      break;
    case "response-plain":
      await latch.init(Promise.resolve(new Response(bytes, { headers: { "content-type": "application/octet-stream" } })));
      break;
    case "file-url":
      await latch.init(pathToFileURL(wasmFile));
      break;
    case "url":
      await latch.init(new URL(address!));
      break;
    case "url-string":
      await latch.init(address);
      break;
    case "request":
      await latch.init(new Request(address!));
      break;
    case "twice":
      await Promise.all([latch.init(Uint8Array.from(bytes)), latch.init(Uint8Array.from(bytes))]);
      await latch.init();
      break;
    case "no-random": {
      Object.defineProperty(globalThis, "crypto", { configurable: true, value: {} });
      await latch.init(Uint8Array.from(bytes));
      break;
    }
    default:
      throw new Error(`unknown way: ${how}`);
  }
} catch (error) {
  failure = error instanceof latch.LatchError ? `LatchError ${error.code}: ${error.message}` : String(error);
}

let version: string | undefined;
try {
  version = latch.versions().bindingVersion;
} catch (error) {
  version = undefined;
}
console.log(JSON.stringify({ atImport, beforeInit, fetched, read, failure, ready: latch.isReady(), version }));
