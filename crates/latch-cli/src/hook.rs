//! `latch hook <harness>`: the entry point harnesses call.
//!
//! Whatever is wrong with the arguments, this exits with 0 and prints nothing
//! on standard output, so the harness carries on as if Latch were not
//! installed. A line in the hook log says what happened.

use std::ffi::OsString;
use std::io::IsTerminal;

use latch_adapters::claude::{self, HookEnv};
use latch_adapters::codex;
use latch_adapters::hooklog::{default_log_path, HookLog};

/// The arguments after `hook`, when this is a hook call: the first argument
/// that is not an option is `hook`. Options before it do not matter, because
/// a wrong one must not end in a usage error either.
pub fn hook_args(args: &[OsString]) -> Option<&[OsString]> {
    let first = args.iter().position(|arg| !arg.as_encoded_bytes().starts_with(b"-"))?;
    (args[first] == "hook").then(|| &args[first + 1..])
}

/// Handles a hook call and returns the exit code, which is always 0.
pub fn run(args: &[OsString]) -> i32 {
    // The adapter catches its own panics. This is for the few lines around it.
    let result = std::panic::catch_unwind(|| match args {
        [harness] if harness == "claude" => claude::run_hook(std::io::stdin(), std::io::stdout(), &claude_env()),
        [harness] if harness == "codex" => {
            codex::run_hook(std::io::stdin(), std::io::stdout(), &codex::HookEnv::from_process())
        }
        _ => {
            reject(args);
            claude::EXIT_OK
        }
    });
    result.unwrap_or(claude::EXIT_OK)
}

fn claude_env() -> HookEnv {
    let mut env = HookEnv::from_process();
    // Read from the install layout, without starting anything. This is the
    // `claude` on PATH, which is normally the one that called the hook.
    env.harness_version = claude::detect().version;
    let project = std::env::var_os("CLAUDE_PROJECT_DIR").map(std::path::PathBuf::from);
    let settings = claude::settings_files(&claude::DetectEnv::from_process(), project.as_deref());
    env.followed = claude::following(&settings, env.harness_version.as_deref()) == claude::Following::Yes;
    // `launched_by` stays empty: nothing says yet which tool started Claude
    // Code. The PATH shim is planned to.
    env
}

fn reject(args: &[OsString]) {
    let problem = match args {
        [] => "no harness name".to_owned(),
        [harness] => match plain_name(harness) {
            Some(name) => format!("unknown harness {name}"),
            None => "unknown harness".to_owned(),
        },
        // Not the arguments themselves: they can hold anything.
        [_, extra @ ..] => format!("{} unexpected argument(s) after the harness name", extra.len()),
    };
    HookLog::new(default_log_path(&latch_client::latch_home()), "hook").warn(&format!("no decision: {problem}"));
    // A harness reads standard error through a pipe. At a terminal a person
    // is trying the command out, and silence would be confusing.
    if std::io::stderr().is_terminal() {
        eprintln!("latch hook: {problem}. Harnesses run `latch hook claude` or `latch hook codex`; it reads the event from standard input.");
    }
}

fn plain_name(text: &OsString) -> Option<&str> {
    text.to_str().filter(|text| {
        !text.is_empty() && text.len() <= 32 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn hook_calls_are_found_whatever_surrounds_them() {
        assert_eq!(hook_args(&args(&["hook", "claude"])), Some(&args(&["claude"])[..]));
        assert_eq!(hook_args(&args(&["hook"])), Some(&[][..]));
        assert_eq!(hook_args(&args(&["--nope", "-x", "hook", "--help"])), Some(&args(&["--help"])[..]));
        for other in [&[][..], &["status"], &["--help"], &["help", "hook"], &["run", "--", "hook"]] {
            assert_eq!(hook_args(&args(other)), None, "{other:?}");
        }
    }
}
