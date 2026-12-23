//! JavaScript bindings to the Latch protocol and cryptography, for a web app
//! in a browser.
//!
//! This is the third binding of `latch-crypto-ffi`, next to Swift and
//! Kotlin. It exports the same functions, with the same records and the
//! same errors, as a WebAssembly module with `wasm-bindgen` glue. The npm
//! package around it is `integrations/latch-crypto-web`, and
//! `docs/bindings.md` is the guide.
//!
//! What is different from the phone bindings, and why:
//!
//! - **No clock in the module.** `wasm32-unknown-unknown` has none, and
//!   `std::time::SystemTime::now()` panics there. The three calls that need
//!   the time read the browser's, `Date.now()`, here in the glue, and call
//!   the `_at` forms of `latch-crypto-ffi`.
//! - **Random bytes come from `crypto.getRandomValues`.** Before a call
//!   that needs them, the glue checks that the source answers, so a missing
//!   source is an error and not a panic.
//! - **A panic cannot be caught.** On this target a panic ends the module
//!   instance. No input a caller can give is meant to reach one; the
//!   package's loader replaces the instance if it happens all the same.
//!
//! The crate is empty on every other target, so that building the whole
//! workspace for a workstation compiles nothing of it.

#![warn(missing_docs)]

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod api;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod convert;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod macros;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod types;
