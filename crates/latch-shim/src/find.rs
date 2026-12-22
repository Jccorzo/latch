//! Finds the program a shim stands in front of.

use std::ffi::OsStr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::config::FILE_NAME;

/// The first program called `name` in `path` that is not a shim.
///
/// Skipped are directories that hold shims, wherever and however often they
/// appear in `path`, and any file that is the same file as `own`, the running
/// shim. So a shim never starts itself or another shim, also when `path`
/// names the shim directory twice, in different spellings, or through a
/// symbolic link.
///
/// As in a shell, an empty entry in `path` means the current directory.
pub fn find_real_program(name: &OsStr, path: &OsStr, own: Option<&Path>) -> Option<PathBuf> {
    let own = own.and_then(|own| std::fs::metadata(own).ok()).map(|m| (m.dev(), m.ino()));
    std::env::split_paths(path).find_map(|dir| {
        let dir = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir };
        let candidate = dir.join(name);
        let found = std::fs::metadata(&candidate).ok()?;
        let runnable = found.is_file() && found.permissions().mode() & 0o111 != 0;
        let is_shim = Some((found.dev(), found.ino())) == own || dir.join(FILE_NAME).exists();
        (runnable && !is_shim).then_some(candidate)
    })
}
