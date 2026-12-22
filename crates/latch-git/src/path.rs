//! Paths inside a working tree, as bytes, and their form for people.

use std::fmt;
use std::path::{Component, Path, PathBuf};

use crate::Error;

/// A path relative to the top of the working tree.
///
/// Its text form is safe to send: secrets are replaced by markers, and control
/// and text-direction characters are escaped. It may therefore not name the
/// file exactly.
#[derive(Clone, PartialEq, Eq)]
pub struct FilePath {
    raw: Vec<u8>,
    shown: String,
    hidden: u32,
    hidden_by_repository: u32,
}

impl FilePath {
    pub(crate) fn new(raw: &[u8], options: &latch_scrub::Options) -> Result<Self, Error> {
        let scrubbed = latch_scrub::scrub(&String::from_utf8_lossy(raw), options)?;
        let mut shown = String::with_capacity(scrubbed.text.len());
        for c in scrubbed.text.chars() {
            let direction = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            if c.is_control() || direction {
                shown.extend(c.escape_default());
            } else {
                shown.push(c);
            }
        }
        let by_repo = scrubbed.findings.iter().filter(|f| f.source == latch_scrub::Source::Repository).count();
        Ok(Self {
            raw: raw.into(),
            shown,
            hidden: scrubbed.findings.len() as u32,
            hidden_by_repository: by_repo as u32,
        })
    }

    /// The scrubbed text.
    pub fn as_str(&self) -> &str {
        &self.shown
    }

    /// Secrets replaced in the text.
    pub fn secrets_hidden(&self) -> u32 {
        self.hidden
    }

    pub(crate) fn hidden_by_repository(&self) -> u32 {
        self.hidden_by_repository
    }

    /// The exact bytes of the path. They may hold a secret and must never leave the workstation.
    pub fn raw_never_send(&self) -> &[u8] {
        &self.raw
    }
}

impl fmt::Display for FilePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.shown)
    }
}

impl fmt::Debug for FilePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.shown)
    }
}

/// Bytes from git as a path of this system. `None` if it cannot hold them.
#[cfg(unix)]
pub(crate) fn os_path(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    Some(std::ffi::OsStr::from_bytes(bytes).into())
}

#[cfg(not(unix))]
pub(crate) fn os_path(bytes: &[u8]) -> Option<PathBuf> {
    std::str::from_utf8(bytes).ok().map(PathBuf::from)
}

/// Bytes of a path of this system, as git writes them.
#[cfg(unix)]
pub(crate) fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(not(unix))]
pub(crate) fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().replace('\\', "/").into_bytes()
}

/// A path from an index or tree as a relative path, only if it stays inside the
/// working tree and outside every `.git`. An index is untrusted input.
pub(crate) fn inside(bytes: &[u8]) -> Option<PathBuf> {
    if bytes.is_empty() || bytes.contains(&0) || bytes.split(|b| *b == b'/').any(|part| part.is_empty()) {
        return None;
    }
    let path = os_path(bytes)?;
    let fine = path.components().all(|c| matches!(c, Component::Normal(n) if !n.eq_ignore_ascii_case(".git")));
    // `components` drops a `.` in the middle, so look at the bytes for it.
    (fine && !bytes.split(|b| *b == b'/').any(|part| part == b".")).then_some(path)
}

/// Escapes a path as git does inside the double quotes of a diff header.
pub(crate) fn c_quoted(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        match b {
            0x07 => out.push_str("\\a"),
            0x08 => out.push_str("\\b"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            0x0b => out.push_str("\\v"),
            0x0c => out.push_str("\\f"),
            b'\r' => out.push_str("\\r"),
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03o}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_that_leave_the_tree_are_refused() {
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a//b",
            "./a",
            "a/./b",
            ".git/config",
            "sub/.GIT/hooks/x",
            "a/",
            "a\0b",
        ] {
            assert_eq!(inside(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(inside(b"a/.gitignore"), Some("a/.gitignore".into()));
        assert_eq!(inside(b"..a/b.."), Some("..a/b..".into()));
    }

    #[test]
    fn shown_form_escapes_controls_and_direction_marks() {
        let p = FilePath::new("a\nb\u{202e}txt.exe".as_bytes(), &Default::default()).unwrap();
        assert_eq!(p.as_str(), "a\\nb\\u{202e}txt.exe");
        assert_eq!(p.raw_never_send(), "a\nb\u{202e}txt.exe".as_bytes());
    }
}
