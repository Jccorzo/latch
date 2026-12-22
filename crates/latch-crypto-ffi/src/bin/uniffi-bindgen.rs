//! Writes the Swift and Kotlin sources. `scripts/check-bindings.sh` shows
//! how it is run.

fn main() {
    uniffi::uniffi_bindgen_main()
}
