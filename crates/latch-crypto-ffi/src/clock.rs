//! The device's clock.
//!
//! Three exported calls read it: `sign_request`, `prepare_decision` and
//! `finish_decision`. Each is its `_at` form with the time from here. Every
//! other call that needs a time takes it as an argument.
//!
//! This module does not exist for `wasm32-unknown-unknown`. That target has
//! no system clock, and `std::time::SystemTime::now()` panics there, which
//! ends a WebAssembly module. So in a build for a browser nothing in this
//! crate can read a clock: the JavaScript binding reads the browser's and
//! calls the `_at` forms.

/// The system clock, in milliseconds since the Unix epoch.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) fn now_unix_ms() -> u64 {
    latch_proto::ids::unix_ms()
}
