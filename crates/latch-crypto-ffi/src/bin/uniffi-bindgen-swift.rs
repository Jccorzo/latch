//! Writes the Swift sources, header and module map separately, in the
//! layout an XCFramework needs. `docs/bindings.md` shows how it is run.

fn main() {
    uniffi::uniffi_bindgen_swift()
}
