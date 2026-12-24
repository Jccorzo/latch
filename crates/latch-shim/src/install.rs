//! Creates, checks and removes a directory of shims.

use std::ffi::OsStr;
use std::fs;
use std::io::{Error, ErrorKind, Result, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;

use crate::config::FILE_NAME;
use crate::{CommandStatus, Installed, ShimConfig, ShimState, Status};

/// Text that is inside every build of the shim binary and tells one apart
/// from other programs, so that nothing else is ever overwritten or removed.
/// The one compiled-in copy is this constant itself.
static SIGNATURE: [u8; 36] = *b"latch-shim binary 6f1d0e5a b2c94477 ";

/// Creates a shim in `dir` for each command in `config`, from the program
/// `binary` (the installed `latch-shim`).
///
/// Shims are hard links to `binary`, or copies when it is on another file
/// system. They are not symbolic links: a shim learns its name from the path
/// of the running file, which a symbolic link would hide. After an upgrade of
/// Latch the links still hold the old version, so this must run again;
/// [`status`] shows them as [`ShimState::Outdated`].
///
/// On macOS, do not run this while an agent works: now and then the system
/// kills a program (signal 9) that starts at the very moment in which another
/// hard link to its file is made or removed. Shims that stay as they are were
/// started 39,000 times in a row without that.
///
/// Running it again is safe and leaves right shims alone. Shims from an
/// earlier run that `config` does not list are removed. A directory that has
/// other files in it and no shims is refused, and so is a file with the name
/// of a command that is not a shim. Shell start-up files are never touched;
/// [`Installed::path_line`] is for the user.
pub fn install(dir: &Path, binary: &Path, config: &ShimConfig) -> Result<Installed> {
    for name in config.commands.keys() {
        let odd = name.is_empty() || name.starts_with(['.', '-']) || name.contains(['/', '\0']);
        if odd || name.starts_with("latch") {
            return Err(Error::new(ErrorKind::InvalidInput, format!("`{name}` cannot have a shim")));
        }
    }
    if !is_shim_binary(binary) {
        return Err(Error::new(ErrorKind::InvalidInput, format!("{} is not latch-shim", binary.display())));
    }
    let binary = &binary.canonicalize()?;
    if !dir.is_absolute() {
        return Err(Error::new(ErrorKind::InvalidInput, "the shim directory must be an absolute path"));
    }
    if dir.to_str().is_none_or(|text| text.contains([':', '\n'])) {
        return Err(Error::new(ErrorKind::InvalidInput, "the shim directory's name cannot be used in PATH"));
    }
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let before = match ShimConfig::load(dir) {
        Ok(before) => before,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if fs::read_dir(dir)?.next().is_some() {
                let message = format!("{} has other files in it; choose an empty directory", dir.display());
                return Err(Error::new(ErrorKind::AlreadyExists, message));
            }
            ShimConfig::default()
        }
        // Damaged settings are replaced below. Files that are not listed any
        // more stay, unless they are shims for a wanted command.
        Err(_) => ShimConfig::default(),
    };
    // Look before changing anything.
    for name in config.commands.keys() {
        if state(&dir.join(name), Some(binary)) == ShimState::NotOurs {
            let message = format!("{} exists and is not a shim", dir.join(name).display());
            return Err(Error::new(ErrorKind::AlreadyExists, message));
        }
    }

    // The settings come first: a directory with shims must always have them,
    // because they are what keeps one shim from starting another.
    replace(&dir.join(FILE_NAME), |new| {
        let mut file = fs::File::create(new)?;
        file.write_all(&serde_json::to_vec_pretty(config)?)
    })?;
    let mut done = Installed { written: vec![], unchanged: vec![], removed: vec![], path_line: path_line(dir) };
    for name in config.commands.keys() {
        let shim = dir.join(name);
        if state(&shim, Some(binary)) == ShimState::Ready {
            done.unchanged.push(name.clone());
            continue;
        }
        replace(&shim, |new| {
            fs::hard_link(binary, new).or_else(|_| {
                fs::copy(binary, new)?;
                fs::set_permissions(new, fs::Permissions::from_mode(0o755))
            })
        })?;
        done.written.push(name.clone());
    }
    for name in before.commands.keys().filter(|name| !config.commands.contains_key(*name)) {
        if remove_shim(&dir.join(name))? {
            done.removed.push(name.clone());
        }
    }
    Ok(done)
}

/// Removes the shims in `dir`, the settings, and the directory if it is then
/// empty. Files that are not shims stay. Returns the names of the removed
/// shims.
pub fn uninstall(dir: &Path) -> Result<Vec<String>> {
    let config = match ShimConfig::load(dir) {
        Ok(config) => config,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut removed = Vec::new();
    for name in config.commands.keys() {
        if remove_shim(&dir.join(name))? {
            removed.push(name.clone());
        }
    }
    fs::remove_file(dir.join(FILE_NAME))?;
    let _ = fs::remove_dir(dir);
    Ok(removed)
}

/// Describes the shims in `dir`. `binary` is what they should be made from;
/// `path` is the `PATH` to check them against.
pub fn status(dir: &Path, binary: Option<&Path>, path: Option<&OsStr>) -> Result<Status> {
    let config = match ShimConfig::load(dir) {
        Ok(config) => config,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(Status { installed: false, dir_in_path: false, commands: Vec::new() })
        }
        Err(e) => return Err(e),
    };
    let path = path.unwrap_or_default();
    let same = |a: &Path, b: &Path| matches!((fs::metadata(a), fs::metadata(b)), (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()));
    let commands = config.commands.iter().map(|(name, rule)| {
        let first = std::env::split_paths(path)
            .map(|d| d.join(name))
            .find(|c| fs::metadata(c).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0));
        CommandStatus {
            name: name.clone(),
            rule: *rule,
            state: state(&dir.join(name), binary),
            // Compared by directory: hard links of one file are all "the
            // same file".
            first_in_path: first.and_then(|f| f.parent().map(|d| same(d, dir))).unwrap_or(false),
            real_program: crate::find_real_program(OsStr::new(name), path, None),
        }
    });
    Ok(Status {
        installed: true,
        dir_in_path: std::env::split_paths(path).any(|d| same(&d, dir)),
        commands: commands.collect(),
    })
}

/// The line that puts `dir` first in `PATH`, for a POSIX shell.
pub fn path_line(dir: &Path) -> String {
    let dir = crate::quote::quote(dir.to_string_lossy().as_bytes());
    format!("export PATH={dir}:\"$PATH\"")
}

fn state(shim: &Path, binary: Option<&Path>) -> ShimState {
    let Ok(found) = fs::symlink_metadata(shim) else { return ShimState::Missing };
    if !found.is_file() || !is_shim_binary(shim) {
        return ShimState::NotOurs;
    }
    let same = binary.is_none_or(|binary| {
        fs::metadata(binary).is_ok_and(|b| {
            (b.dev(), b.ino()) == (found.dev(), found.ino())
                || (b.len() == found.len() && matches!((fs::read(binary), fs::read(shim)), (Ok(a), Ok(b)) if a == b))
        })
    });
    if same && found.permissions().mode() & 0o111 != 0 {
        ShimState::Ready
    } else {
        ShimState::Outdated
    }
}

fn is_shim_binary(path: &Path) -> bool {
    // Read through a volatile copy so that the compiler keeps the bytes in
    // the binary as they are.
    let signature = std::hint::black_box(&SIGNATURE);
    fs::read(path).is_ok_and(|bytes| bytes.windows(signature.len()).any(|w| w == signature))
}

fn remove_shim(shim: &Path) -> Result<bool> {
    match state(shim, None) {
        ShimState::Ready | ShimState::Outdated => fs::remove_file(shim).map(|()| true),
        ShimState::Missing | ShimState::NotOurs => Ok(false),
    }
}

/// Makes a file under a temporary name and moves it into place, so that a
/// command that starts meanwhile finds the old file or the new one.
fn replace(path: &Path, make: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let new = path.with_file_name(format!(".new-{}-{}", std::process::id(), name.trim_start_matches('.')));
    let _ = fs::remove_file(&new);
    // Renaming one hard link over another of the same file does nothing and
    // leaves both, so the temporary name is removed either way.
    let result = make(&new).and_then(|()| fs::rename(&new, path));
    let _ = fs::remove_file(&new);
    result
}
