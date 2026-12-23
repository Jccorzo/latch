# @latch/crypto-web

The Latch protocol and cryptography for a web app: the Rust code the phone
apps use, built as a WebAssembly module, with TypeScript types. A web app
pairs with a workstation, opens its events and signs decisions with it, in a
page or in a service worker.

This directory is the package: the loader, the build script and the tests.
The Rust side is `crates/latch-crypto-web`. The guide is
[`docs/bindings.md`](../../docs/bindings.md), section "In a browser": how to
load and call it, a walk-through from pairing to approval, how a page and a
service worker share one session, and what a browser cannot protect.

**Status: early development, not published, and the cryptography has had no
external review.** Run in Node 22 and in headless Chromium only.

```sh
# From the repository root, once:
export RUSTUP_TOOLCHAIN=$(node -p "require('./integrations/latch-crypto-web/package.json').config.rust")
rustup toolchain install "$RUSTUP_TOOLCHAIN" --target wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked --root target/tools

cd integrations/latch-crypto-web
npm ci --ignore-scripts
npm run build          # the module, the generated TypeScript, dist/
npm run check          # type-check, the tests included
npm test               # Node: needs `cargo` for the native program the tests compare with
npm run test:browser   # headless Chromium: npx playwright install chromium
```

Building needs Node 22.18 or newer, Rust with the target
`wasm32-unknown-unknown`, in the version that `config.rust` in `package.json`
names, and the `wasm-bindgen` tool in exactly the version of the
`wasm-bindgen` crate in `Cargo.lock`. The build says so when a version
differs; another Rust version is only a warning. `dist/`, `src/wasm/` and `src/generated/` are build output
and are not committed.

Unlike the other packages in `integrations/`, this one is not in the npm
workspace: the workspace's `npm run build` must not need a Rust toolchain.

## Use

```ts
import { init, parsePairingLink, LatchError } from "@latch/crypto-web";

await init();   // fetches the .wasm file next to the package; or init(urlOrBytes)

try {
  const info = parsePairingLink(text);
} catch (error) {
  if (error instanceof LatchError) console.log(error.code);   // "InvalidPairingLink"
}
```

- Bytes are `Uint8Array`, 64-bit numbers are `bigint`, records are plain
  objects, and every error is a `LatchError` with a stable `code`.
- Both signing keys are made by WebCrypto as keys that cannot be exported;
  the module gets public keys and signatures. The functions that take a
  private signing key are in `@latch/crypto-web/testing`, for tests only.
- A page with a Content Security Policy needs `'wasm-unsafe-eval'` in
  `script-src`.

## Tests

| File | What it checks |
|:--|:--|
| `test/surface.test.ts` | The exports against the surface Swift and Kotlin have; what the module imports |
| `test/loader.test.ts` | Loading, and what happens when the environment lacks something or the module faults |
| `test/vectors.test.ts` | The specification's test vectors, through the JavaScript functions |
| `test/parity.test.ts` | The same calls in the module and in the native library give the same bytes |
| `test/robustness.test.ts` | Malformed input in every place of every function: an error with a code, never a fault |
| `test/signatures.test.ts` | Which key and signature forms of WebCrypto are accepted |
| `test/docs.test.ts` | The TypeScript in the guide compiles against the package |
| `test/e2e.test.ts` | A web phone (`test/e2e/`) against the reference relay and a real daemon, in Node |
| `test/browser/chromium.test.ts` | The same in headless Chromium, in a page and in a service worker; one session shared by both |

The parity and end-to-end tests start `crates/latch-crypto-web/examples/peer.rs`,
a native program that calls `latch-crypto-ffi` and runs the relay and the
daemon. The tests build it with cargo; `LATCH_WEB_PEER_BIN` names one built
elsewhere. The end-to-end tests are skipped on Windows, where the daemon does
not run.
