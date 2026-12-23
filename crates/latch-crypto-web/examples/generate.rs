//! Writes the TypeScript declarations of the JavaScript binding.
//!
//! ```text
//! cargo run -p latch-crypto-web --example generate -- <directory>
//! ```
//!
//! The files are `types.ts`, `main.ts`, `testing.ts` and `surface.json`.
//! They are generated from the built library of `latch-crypto-ffi`, and are
//! not committed: `integrations/latch-crypto-web/scripts/build.mjs` runs
//! this.

// The test uses more of this module than the example does.
#[cfg(not(target_arch = "wasm32"))]
#[allow(dead_code)]
#[path = "../native/surface.rs"]
mod surface;

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    let Some(dir) = std::env::args_os().nth(1) else {
        eprintln!("usage: generate <directory>");
        std::process::exit(2);
    };
    surface::read().write(std::path::Path::new(&dir));
}

#[cfg(target_arch = "wasm32")]
fn main() {}
