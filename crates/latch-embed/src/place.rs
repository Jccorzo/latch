//! Finding the daemon.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::types::Unavailable;

/// `$LATCH_HOME`, or `~/.latch`. The same rule as in `latch-client`.
pub(crate) fn default_home() -> PathBuf {
    if let Some(home) = std::env::var_os("LATCH_HOME") {
        return PathBuf::from(home);
    }
    let base = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
    base.unwrap_or_else(|| PathBuf::from(".")).join(".latch")
}

/// Whether anything suggests that Latch is installed.
fn installed(home: &Path, search: Option<&OsStr>) -> bool {
    home.is_dir()
        || search.is_some_and(|search| {
            std::env::split_paths(search).any(|dir| {
                ["latch", "latchd"]
                    .iter()
                    .any(|name| dir.join(name).with_extension(std::env::consts::EXE_EXTENSION).is_file())
            })
        })
}

/// What a failed connect means.
pub(crate) fn connect_failed(home: &Path, error: &std::io::Error) -> Unavailable {
    match error.kind() {
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
            if installed(home, std::env::var_os("PATH").as_deref()) {
                Unavailable::NotRunning
            } else {
                Unavailable::NotInstalled
            }
        }
        ErrorKind::Unsupported => Unavailable::NotSupported,
        _ => Unavailable::Failed(format!("the socket could not be opened: {error}")),
    }
}

/// What a failed read or write means.
pub(crate) fn io_failed(error: &std::io::Error) -> Unavailable {
    match error.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => Unavailable::NotResponding,
        _ => Unavailable::Failed(format!("the connection to the daemon ended: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_home_directory_is_the_one_the_daemon_uses() {
        assert_eq!(default_home(), latch_client::latch_home());
        assert_eq!(default_home().join("latchd.sock"), latch_client::default_socket_path());
    }

    #[test]
    fn a_home_directory_or_a_program_counts_as_installed() {
        let dir = tempfile::tempdir().unwrap();
        let (home, bin) = (dir.path().join("home"), dir.path().join("bin"));
        std::fs::create_dir(&bin).unwrap();
        assert!(!installed(&home, None));
        assert!(!installed(&home, Some(bin.as_os_str())));
        std::fs::write(bin.join("latchd").with_extension(std::env::consts::EXE_EXTENSION), "").unwrap();
        assert!(installed(&home, Some(bin.as_os_str())));
        assert!(!installed(&home, None));
        std::fs::create_dir(&home).unwrap();
        assert!(installed(&home, None));
    }
}
