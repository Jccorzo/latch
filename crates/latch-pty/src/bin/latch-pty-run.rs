//! Runs a program in the terminal wrapper. The `latch run` command is meant
//! for users; this small program is for the tests and for trying the wrapper
//! by itself.
//!
//! ```text
//! latch-pty-run [--type-answers] [--name NAME] [--shims] [--] COMMAND [ARGUMENT...]
//! ```

use std::ffi::OsString;

use latch_pty::patterns::PatternTable;
use latch_pty::{run, RunOptions};

fn main() {
    let home = latch_client::latch_home();
    let mut options = RunOptions::new(&home);
    let mut words = std::env::args_os().skip(1).peekable();
    let mut command: Vec<OsString> = Vec::new();
    while let Some(word) = words.next() {
        match word.to_str() {
            Some("--type-answers") => options.type_answers = true,
            Some("--shims") => options.shim_dir = Some(latch_shim::default_dir()),
            Some("--name") => options.harness = words.next().map(|name| name.to_string_lossy().into_owned()),
            Some("--") => {
                command.extend(words);
                break;
            }
            _ => {
                command.push(word);
                command.extend(words);
                break;
            }
        }
    }
    if command.is_empty() {
        eprintln!("usage: latch-pty-run [--type-answers] [--name NAME] [--shims] [--] COMMAND [ARGUMENT...]");
        std::process::exit(2);
    }
    match PatternTable::load(&home.join("prompts.toml")) {
        Ok(patterns) => options.patterns = patterns,
        Err(e) => eprintln!("latch: {e}; using the built-in prompts"),
    }
    match run(&command, options) {
        Ok(ended) => ended.kind.exit(),
        Err(e) => {
            eprintln!("latch: {}: {e}", command[0].to_string_lossy());
            std::process::exit(if e.kind() == std::io::ErrorKind::NotFound { 127 } else { 126 });
        }
    }
}
