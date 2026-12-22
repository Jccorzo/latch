//! The one binary behind every PATH shim. See the library's documentation.

fn main() -> std::process::ExitCode {
    latch_shim::main_entry()
}
