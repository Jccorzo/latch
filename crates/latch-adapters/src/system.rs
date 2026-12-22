//! What every adapter asks of the machine in the same way: where the
//! user's home directory is, where a program is on `PATH`, and what a
//! program prints when asked for its version.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The user's home directory, from this process's environment.
///
/// On Windows this is `%USERPROFILE%`, and `HOME` only when that is not
/// set. Git Bash sets `HOME` and PowerShell does not, so a tool that went
/// by `HOME` first could look in different places depending on the shell
/// it was started from. Everywhere else it is `$HOME`, then `USERPROFILE`.
/// This is the same order `latch_client::latch_home` uses.
pub fn home_dir() -> Option<PathBuf> {
    home_dir_from(cfg!(windows), |name| std::env::var_os(name))
}

/// [`home_dir`] for a given platform and a given way to read variables.
/// A variable that is set to nothing counts as not set.
pub fn home_dir_from(windows: bool, var: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let names = if windows { ["USERPROFILE", "HOME"] } else { ["HOME", "USERPROFILE"] };
    names.into_iter().find_map(|name| var(name).filter(|value| !value.is_empty())).map(PathBuf::from)
}

/// A variable of this process's environment, when it is set to something.
pub fn env_var(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

/// The first program on `path` with one of `names`. On Windows each name
/// is also tried with `.exe` and `.cmd`, in that order, before the bare
/// name.
pub fn find_on_path(path: &OsStr, names: &[&str]) -> Option<PathBuf> {
    for dir in std::env::split_paths(path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in names {
            let mut candidates = Vec::with_capacity(3);
            if cfg!(windows) {
                candidates.push(dir.join(format!("{name}.exe")));
                candidates.push(dir.join(format!("{name}.cmd")));
            }
            candidates.push(dir.join(name));
            if let Some(found) = candidates.into_iter().find(|candidate| is_executable_file(candidate)) {
                return Some(found);
            }
        }
    }
    None
}

/// True for a file that can be run. Away from Unix, any file counts.
#[cfg(unix)]
pub fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// True for a file that can be run. Away from Unix, any file counts.
#[cfg(not(unix))]
pub fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// `2.1.89`, optionally followed by a suffix such as `-beta.1` or
/// `+build5`.
pub fn looks_like_version(text: &str) -> bool {
    let core = text.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Runs `<binary> <args>` and returns what it wrote to standard output, at
/// most 4096 bytes of it. Gives up and stops the program after `limit`.
///
/// Standard error is thrown away. Tools print warnings there before their
/// answer (Codex does when its home directory is in a temporary
/// directory), and such a line must never be read as the answer.
///
/// `None` when the program cannot be started, runs past `limit`, or its
/// output is not text. The exit code is not looked at.
pub fn stdout_of(binary: &Path, args: &[&str], limit: Duration) -> Option<String> {
    let mut child = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() < limit => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    // The answer is far smaller than a pipe's buffer, so the program cannot
    // have been stuck writing it, and reading after exit is safe.
    let mut output = String::new();
    child.stdout.take()?.take(4096).read_to_string(&mut output).ok()?;
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |name| pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| OsString::from(value))
    }

    #[test]
    fn windows_goes_by_the_profile_and_everything_else_by_home() {
        let both = vars(&[("HOME", "/c/Users/dev"), ("USERPROFILE", "C:\\Users\\dev")]);
        assert_eq!(home_dir_from(true, &both), Some(PathBuf::from("C:\\Users\\dev")));
        assert_eq!(home_dir_from(false, &both), Some(PathBuf::from("/c/Users/dev")));
    }

    #[test]
    fn the_other_variable_is_used_when_the_first_is_missing_or_empty() {
        assert_eq!(home_dir_from(true, vars(&[("HOME", "/home/dev")])), Some(PathBuf::from("/home/dev")));
        assert_eq!(home_dir_from(false, vars(&[("USERPROFILE", "C:\\U")])), Some(PathBuf::from("C:\\U")));
        let empty_first = vars(&[("HOME", ""), ("USERPROFILE", "C:\\U")]);
        assert_eq!(home_dir_from(false, &empty_first), Some(PathBuf::from("C:\\U")));
        let empty_profile = vars(&[("HOME", "/home/dev"), ("USERPROFILE", "")]);
        assert_eq!(home_dir_from(true, &empty_profile), Some(PathBuf::from("/home/dev")));
        assert_eq!(home_dir_from(true, vars(&[])), None);
        assert_eq!(home_dir_from(false, vars(&[("HOME", "")])), None);
    }

    #[test]
    fn versions_are_recognised() {
        for good in ["2.1.89", "0.0.1", "10.20.300", "2.1.89-beta.1", "2.1.89+build5"] {
            assert!(looks_like_version(good), "{good}");
        }
        for bad in ["", "2.1", "2.1.x", "v2.1.89", "claude", "2..1", "2.1.89.4"] {
            assert!(!looks_like_version(bad), "{bad}");
        }
    }
}
