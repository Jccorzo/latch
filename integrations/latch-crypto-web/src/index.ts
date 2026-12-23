// @latch/crypto-web: the Latch protocol and cryptography for a web app.
//
// The functions are the ones the phone apps have (docs/bindings.md), with
// the same names, records and errors. The ones that take a private signing
// key as bytes are not here: they are in "@latch/crypto-web/testing".

export { init, isReady, LatchError, type WasmSource } from "./loader.ts";
export * from "./generated/main.ts";
export type * from "./generated/types.ts";
export { LATCH_ERROR_CODES } from "./generated/types.ts";
