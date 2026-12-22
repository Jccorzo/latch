//! Rewrites or checks the generated files in `docs/protocol/`.
//!
//! ```text
//! latch-vectors                 rewrite the files
//! latch-vectors --check         exit 1 if a file is not current; write nothing
//! latch-vectors --dir <path>    use another directory instead of docs/protocol
//! ```

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut check = false;
    let mut dir = latch_vectors::docs_dir();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check" => check = true,
            "--dir" => match args.next() {
                Some(path) => dir = PathBuf::from(path),
                None => {
                    eprintln!("--dir needs a path");
                    return ExitCode::from(2);
                }
            },
            "-h" | "--help" => {
                println!("usage: latch-vectors [--check] [--dir <path>]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if check {
        match latch_vectors::check(&dir) {
            Ok(differences) if differences.is_empty() => {
                println!("{}: schemas, vectors and examples are current", dir.display());
                ExitCode::SUCCESS
            }
            Ok(differences) => {
                for difference in &differences {
                    eprintln!("{difference}");
                }
                eprintln!("run `cargo run -p latch-vectors` and commit the result");
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("cannot read {}: {e}", dir.display());
                ExitCode::FAILURE
            }
        }
    } else {
        match latch_vectors::write(&dir) {
            Ok(changed) => {
                for path in &changed {
                    println!("wrote {path}");
                }
                println!("{} file(s) changed in {}", changed.len(), dir.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("cannot write {}: {e}", dir.display());
                ExitCode::FAILURE
            }
        }
    }
}
