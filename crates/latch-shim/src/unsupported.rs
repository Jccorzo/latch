//! The same functions for systems without `exec` and Unix sockets.

use std::ffi::OsStr;
use std::io::{Error, ErrorKind, Result};
use std::path::Path;
use std::process::ExitCode;

use crate::{Installed, ShimConfig, Status};

fn unsupported<T>() -> Result<T> {
    Err(Error::new(ErrorKind::Unsupported, "PATH shims are not supported on this system"))
}

/// Not supported on this system.
pub fn install(_dir: &Path, _binary: &Path, _config: &ShimConfig) -> Result<Installed> {
    unsupported()
}

/// Not supported on this system.
pub fn uninstall(_dir: &Path) -> Result<Vec<String>> {
    unsupported()
}

/// Not supported on this system.
pub fn status(_dir: &Path, _binary: Option<&Path>, _path: Option<&OsStr>) -> Result<Status> {
    unsupported()
}

/// Not supported on this system.
pub fn path_line(_dir: &Path) -> String {
    String::new()
}

/// Says that this system is not supported.
pub fn main_entry() -> ExitCode {
    eprintln!("latch-shim: PATH shims are not supported on this system");
    ExitCode::FAILURE
}
