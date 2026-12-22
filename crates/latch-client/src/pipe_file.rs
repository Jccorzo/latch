//! The file through which a client on Windows finds the daemon's pipe.
//!
//! Pipe names are one list for the whole computer, so the name cannot be the
//! path of a file in the Latch home as a Unix socket's is. The daemon makes a
//! new random name each time it starts and writes it to `latchd.sock` in its
//! home directory; the client reads it from there.

use std::io::{Error, ErrorKind, Read};
use std::path::Path;

/// How every pipe name of the daemon starts. `\\.\` is this computer, so a
/// name with this prefix never leads to another one.
const PREFIX: &str = r"\\.\pipe\latchd-";
/// Longest random part that is accepted.
const MAX_RANDOM: usize = 64;

/// A new pipe name that nobody can guess.
pub fn new_name() -> String {
    latch_proto::ids::new_id(PREFIX)
}

/// Reads the pipe's name from the file at `path`. A file with anything else
/// in it is an error, so that a wrong file cannot send the client elsewhere.
pub fn read_name(path: &Path) -> std::io::Result<String> {
    let mut text = String::new();
    std::fs::File::open(path)?.take(256).read_to_string(&mut text)?;
    let name = text.trim_end();
    let random = name.strip_prefix(PREFIX).unwrap_or_default();
    if random.is_empty() || random.len() > MAX_RANDOM || !random.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(Error::new(ErrorKind::InvalidData, "the file does not hold the name of a latchd pipe"));
    }
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_name_is_unique_and_can_be_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("latchd.sock");
        let name = new_name();
        assert_ne!(name, new_name());
        std::fs::write(&path, format!("{name}\r\n")).unwrap();
        assert_eq!(read_name(&path).unwrap(), name);
    }

    #[test]
    fn only_a_latchd_pipe_on_this_computer_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("latchd.sock");
        assert_eq!(read_name(&path).unwrap_err().kind(), ErrorKind::NotFound);
        let long = format!("{PREFIX}{}", "a".repeat(MAX_RANDOM + 1));
        for bad in [
            "",
            PREFIX,
            r"\\server\pipe\latchd-abc",
            r"\\.\pipe\other",
            r"\\.\pipe\latchd-..\x",
            r"C:\file",
            "\\\\.\\pipe\\latchd-a\nb",
            &long,
        ] {
            std::fs::write(&path, bad).unwrap();
            assert_eq!(read_name(&path).unwrap_err().kind(), ErrorKind::InvalidData, "{bad:?}");
        }
    }
}
