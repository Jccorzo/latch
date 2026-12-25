//! Reading and rewriting a harness's JSON settings file without damaging it.
//!
//! The rules every installer follows:
//!
//! - A file that is not valid JSON, or whose top level is not an object, is
//!   never written. The caller gets an error and the file stays as it was.
//! - Before the first change, the original bytes are copied to a backup file
//!   next to the settings file. An existing backup is kept, so it always
//!   holds the file as it was before Latch first touched it.
//! - The new content is written to a temporary file in the same directory
//!   and moved over the old file in one step, so a crash leaves either the
//!   old file or the new one, never half of each.
//! - A settings path that is a symbolic link stays one: the file it points
//!   to is replaced, not the link.
//! - The file's permissions are kept. A new file is readable by its owner
//!   only, because settings files can hold credentials.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use latch_client::files::read_regular;

use crate::ordered_json::Node;

/// Added to the settings file's name to make the backup's name.
pub const BACKUP_SUFFIX: &str = ".latch-backup";

/// A settings file larger than this is not read.
pub const MAX_SETTINGS_BYTES: u64 = 8 * 1024 * 1024;

/// Why a settings file could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("cannot read {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    /// The file was left untouched.
    #[error("{path} is not valid JSON and was left untouched: {message}")]
    InvalidJson { path: PathBuf, message: String },
    /// The file is JSON, but not laid out the way the harness documents. It
    /// was left untouched.
    #[error("{path} was left untouched: {what}")]
    UnexpectedShape { path: PathBuf, what: String },
    #[error("{path} is larger than {MAX_SETTINGS_BYTES} bytes and was left untouched")]
    TooLarge { path: PathBuf },
    /// Something else wrote the file between reading and replacing it.
    #[error("{path} changed while it was being edited and was left untouched; try again")]
    ChangedOnDisk { path: PathBuf },
    #[error("cannot write {path}: {source}")]
    Write { path: PathBuf, source: std::io::Error },
    /// The arguments given to the installer cannot be used.
    #[error("{0}")]
    BadArgument(String),
}

/// A settings file as read from disk.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// The file that will be written: the given path with symbolic links
    /// followed, when the file exists.
    pub real_path: PathBuf,
    /// The bytes on disk, or `None` when there is no file yet.
    pub original: Option<Vec<u8>>,
    /// The parsed content. An empty object when the file is missing or holds
    /// only whitespace.
    pub root: Node,
}

/// Reads and parses the settings file at `path`. It can lie in a project,
/// where anything can lie in its place: only a regular file is opened.
pub fn load(path: &Path) -> Result<Loaded, SettingsError> {
    let read_error = |source| SettingsError::Read { path: path.to_owned(), source };
    let real_path = match std::fs::canonicalize(path) {
        Ok(real) => real,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // A link whose target is missing is not a missing file: writing
            // "through" it could put the file somewhere unexpected.
            if std::fs::symlink_metadata(path).is_ok() {
                return Err(read_error(error));
            }
            return Ok(Loaded { real_path: path.to_owned(), original: None, root: Node::Object(Vec::new()) });
        }
        Err(error) => return Err(read_error(error)),
    };
    let bytes = read_regular(&real_path, MAX_SETTINGS_BYTES).map_err(read_error)?;
    if bytes.len() as u64 > MAX_SETTINGS_BYTES {
        return Err(SettingsError::TooLarge { path: path.to_owned() });
    }
    let invalid = |message: String| SettingsError::InvalidJson { path: path.to_owned(), message };
    let text = std::str::from_utf8(&bytes).map_err(|e| invalid(format!("not UTF-8: {e}")))?;
    let root = if text.trim().is_empty() {
        Node::Object(Vec::new())
    } else {
        Node::parse(text).map_err(|e| invalid(e.to_string()))?
    };
    if root.as_object().is_none() {
        return Err(SettingsError::UnexpectedShape {
            path: path.to_owned(),
            what: "the top level is not a JSON object".into(),
        });
    }
    Ok(Loaded { real_path, original: Some(bytes), root })
}

/// Where the backup of `real_path` is kept.
pub fn backup_path(real_path: &Path) -> PathBuf {
    let mut name = real_path.as_os_str().to_owned();
    name.push(BACKUP_SUFFIX);
    PathBuf::from(name)
}

/// Replaces the file read by [`load`] with `new_root`. Returns the backup's
/// path when this call wrote one.
pub fn save(loaded: &Loaded, new_root: &Node) -> Result<Option<PathBuf>, SettingsError> {
    let path = &loaded.real_path;
    let write_error = |source| SettingsError::Write { path: path.clone(), source };
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&directory).map_err(write_error)?;

    let mut backup = None;
    let mut mode = None;
    match &loaded.original {
        Some(original) => {
            // A cheap check that nothing else, such as the harness itself,
            // rewrote the file since it was read. It cannot close the gap
            // completely; it makes losing someone else's change unlikely.
            let current = std::fs::read(path).map_err(write_error)?;
            if &current != original {
                return Err(SettingsError::ChangedOnDisk { path: path.clone() });
            }
            mode = file_mode(path);
            let backup_file = backup_path(path);
            if write_new_file(&backup_file, original, mode).map_err(write_error)? {
                backup = Some(backup_file);
            }
        }
        None => {
            if path.exists() {
                return Err(SettingsError::ChangedOnDisk { path: path.clone() });
            }
        }
    }

    let file_name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let temporary = directory.join(format!(".{file_name}.latch-tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    let written = write_new_file(&temporary, new_root.to_pretty_string().as_bytes(), mode)
        .and_then(|_| std::fs::rename(&temporary, path));
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(write_error(error));
    }
    // Make the rename itself durable. Not possible on every platform, and
    // not worth failing for.
    if let Ok(dir) = std::fs::File::open(&directory) {
        let _ = dir.sync_all();
    }
    Ok(backup)
}

/// Creates `path` with `content`, failing if it exists. Returns `false`,
/// without writing, when the file is already there.
fn write_new_file(path: &Path, content: &[u8], mode: Option<u32>) -> std::io::Result<bool> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Start private; the wanted permissions are set once the content is in.
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => return Err(error),
    };
    file.write_all(content)?;
    set_mode(&file, mode)?;
    file.sync_all()?;
    Ok(true)
}

#[cfg(unix)]
fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn file_mode(_path: &Path) -> Option<u32> {
    None
}

#[cfg(unix)]
fn set_mode(file: &std::fs::File, mode: Option<u32>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match mode {
        Some(mode) => file.set_permissions(std::fs::Permissions::from_mode(mode)),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn set_mode(_file: &std::fs::File, _mode: Option<u32>) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("latch-settings-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(std::fs::canonicalize(&dir).unwrap())
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn missing_file_loads_as_an_empty_object_and_is_created_private() {
        let scratch = Scratch::new("missing");
        let path = scratch.0.join("nested").join("settings.json");
        let loaded = load(&path).unwrap();
        assert!(loaded.original.is_none());
        assert_eq!(loaded.root, Node::Object(Vec::new()));
        let backup = save(&loaded, &Node::object([("a", Node::integer(1))])).unwrap();
        assert_eq!(backup, None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\n  \"a\": 1\n}\n");
        #[cfg(unix)]
        assert_eq!(file_mode(&path), Some(0o600));
    }

    #[test]
    fn backup_is_written_once_and_holds_the_first_original() {
        let scratch = Scratch::new("backup");
        let path = scratch.0.join("settings.json");
        std::fs::write(&path, "{ \"first\": true }").unwrap();
        let loaded = load(&path).unwrap();
        let backup = save(&loaded, &Node::object([("second", Node::Bool(true))])).unwrap();
        assert_eq!(backup, Some(backup_path(&path)));
        assert_eq!(std::fs::read_to_string(backup_path(&path)).unwrap(), "{ \"first\": true }");

        let loaded = load(&path).unwrap();
        let backup = save(&loaded, &Node::object([("third", Node::Bool(true))])).unwrap();
        assert_eq!(backup, None, "the backup must not be replaced by a later state");
        assert_eq!(std::fs::read_to_string(backup_path(&path)).unwrap(), "{ \"first\": true }");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\n  \"third\": true\n}\n");
        assert_eq!(scratch.names(), ["settings.json", "settings.json.latch-backup"], "temporary file left behind");
    }

    #[test]
    fn invalid_content_is_rejected() {
        let scratch = Scratch::new("invalid");
        let path = scratch.0.join("settings.json");
        std::fs::write(&path, "{ not json").unwrap();
        assert!(matches!(load(&path), Err(SettingsError::InvalidJson { .. })));
        std::fs::write(&path, "[1, 2]").unwrap();
        assert!(matches!(load(&path), Err(SettingsError::UnexpectedShape { .. })));
        std::fs::write(&path, [0xff, 0xfe, b'{', b'}']).unwrap();
        assert!(matches!(load(&path), Err(SettingsError::InvalidJson { .. })));
        std::fs::write(&path, " \n\t").unwrap();
        assert_eq!(load(&path).unwrap().root, Node::Object(Vec::new()));
    }

    #[test]
    fn a_file_changed_after_loading_is_not_overwritten() {
        let scratch = Scratch::new("changed");
        let path = scratch.0.join("settings.json");
        std::fs::write(&path, "{}").unwrap();
        let loaded = load(&path).unwrap();
        std::fs::write(&path, "{\"written_by_someone_else\":1}").unwrap();
        let result = save(&loaded, &Node::object([("a", Node::integer(1))]));
        assert!(matches!(result, Err(SettingsError::ChangedOnDisk { .. })));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"written_by_someone_else\":1}");
        assert_eq!(scratch.names(), ["settings.json"]);

        // The same for a file that appeared after "missing" was observed.
        let other = scratch.0.join("other.json");
        let loaded = load(&other).unwrap();
        std::fs::write(&other, "{}").unwrap();
        assert!(matches!(save(&loaded, &Node::Object(Vec::new())), Err(SettingsError::ChangedOnDisk { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn permissions_are_kept_for_the_file_and_its_backup() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new("mode");
        let path = scratch.0.join("settings.json");
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let loaded = load(&path).unwrap();
        save(&loaded, &Node::object([("a", Node::integer(1))])).unwrap();
        assert_eq!(file_mode(&path), Some(0o640));
        assert_eq!(file_mode(&backup_path(&path)), Some(0o640));
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_followed_not_replaced() {
        let scratch = Scratch::new("symlink");
        let target_dir = scratch.0.join("dotfiles");
        std::fs::create_dir_all(&target_dir).unwrap();
        let target = target_dir.join("claude-settings.json");
        std::fs::write(&target, "{}").unwrap();
        let link = scratch.0.join("settings.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let loaded = load(&link).unwrap();
        assert_eq!(loaded.real_path, target);
        save(&loaded, &Node::object([("a", Node::integer(1))])).unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "{\n  \"a\": 1\n}\n");
        assert!(backup_path(&target).exists());

        // A link to nothing is an error, not a file to create.
        let dangling = scratch.0.join("dangling.json");
        std::os::unix::fs::symlink(scratch.0.join("nowhere.json"), &dangling).unwrap();
        assert!(matches!(load(&dangling), Err(SettingsError::Read { .. })));
    }
}
