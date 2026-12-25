//! Finding out whether Claude Code is installed, and which version.
//!
//! Claude Code counts as present when a `claude` program is on `PATH` or its
//! configuration directory exists. The version is read from the file system
//! where the install layout allows it, which costs nothing ([`detect_in`]).
//! Where the layout does not say, [`detect`] asks the program itself with
//! `claude --version` and remembers the answer, so that the program is not
//! started again until it changes.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use latch_client::files::open_regular;
use serde_json::{json, Value};

use crate::system::{self, env_var, find_on_path, looks_like_version};

/// Longest wait for `claude --version` in [`detect`]. A native install
/// answers in well under a tenth of a second; one that starts Node takes
/// a few tenths.
pub const VERSION_QUERY_LIMIT: Duration = Duration::from_secs(2);

/// The file in the cache directory that holds the remembered version.
const VERSION_CACHE_FILE: &str = "claude-version.json";

/// How long a remembered version is used before the program is asked
/// again. The program's path, size and time of change are compared as
/// well, but a launcher script can stay the same while what it starts is
/// updated.
const REMEMBER_VERSION_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// How long "the program gave no version" is remembered. Shorter, so that
/// one slow start does not hide the version for a day.
const REMEMBER_FAILURE_FOR: Duration = Duration::from_secs(60 * 60);

/// The parts of the process environment that detection reads. Tests fill
/// this in by hand so they never look at the real home directory.
#[derive(Debug, Clone, Default)]
pub struct DetectEnv {
    /// The value of `PATH`.
    pub path: Option<OsString>,
    /// The user's home directory.
    pub home: Option<PathBuf>,
    /// The value of `CLAUDE_CONFIG_DIR`, which moves Claude Code's
    /// configuration directory away from `~/.claude`.
    pub config_dir: Option<PathBuf>,
}

impl DetectEnv {
    /// Reads `PATH`, the home directory ([`system::home_dir`]) and
    /// `CLAUDE_CONFIG_DIR`.
    pub fn from_process() -> Self {
        DetectEnv {
            path: env_var("PATH"),
            home: system::home_dir(),
            config_dir: env_var("CLAUDE_CONFIG_DIR").map(PathBuf::from),
        }
    }

    /// Where Claude Code keeps the user's settings, whether or not the
    /// directory exists.
    pub fn config_dir(&self) -> Option<PathBuf> {
        self.config_dir.clone().or_else(|| self.home.as_ref().map(|home| home.join(".claude")))
    }
}

/// What was found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Detection {
    /// The `claude` program found on `PATH`.
    pub binary: Option<PathBuf>,
    /// The configuration directory, when it exists.
    pub config_dir: Option<PathBuf>,
    /// The version, when it is known. [`detect_in`] reads it from the
    /// install layout only; [`detect`] also asks the program.
    pub version: Option<String>,
}

impl Detection {
    /// True when Claude Code appears to be installed.
    pub fn installed(&self) -> bool {
        self.binary.is_some() || self.config_dir.is_some()
    }

    /// The user settings file inside the configuration directory. This is
    /// the file to give to `install`.
    pub fn settings_path(&self) -> Option<PathBuf> {
        self.config_dir.as_ref().map(|dir| dir.join("settings.json"))
    }
}

/// Looks for Claude Code using this process's environment.
///
/// When the install layout does not give the version away, this runs
/// `claude --version` for at most [`VERSION_QUERY_LIMIT`] and keeps the
/// answer in `cache/` under the Latch home directory. Later calls read
/// that file and start nothing, which matters to the hook: it calls this
/// once for every hook event.
pub fn detect() -> Detection {
    let cache_dir = latch_client::latch_home().join("cache");
    detect_with_version(&DetectEnv::from_process(), Some(&cache_dir), VERSION_QUERY_LIMIT)
}

/// Looks for Claude Code using the given environment, on the file system
/// only. Nothing is run.
pub fn detect_in(env: &DetectEnv) -> Detection {
    let binary = env.path.as_deref().and_then(|path| find_on_path(path, &["claude"]));
    let version = binary.as_deref().and_then(version_from_layout);
    let config_dir = env.config_dir().filter(|dir| dir.is_dir());
    Detection { binary, config_dir, version }
}

/// Like [`detect_in`], and when that finds the program but not its
/// version, asks the program: `<binary> --version`, standard output only,
/// for at most `limit`.
///
/// With a `cache_dir`, the answer is kept in a file there, next to the
/// program's path, size and time of change, and used again while those
/// stay the same (for a day at most; an hour for "no version"). Nothing
/// here fails: a cache that cannot be read or written only means the
/// program is asked.
pub fn detect_with_version(env: &DetectEnv, cache_dir: Option<&Path>, limit: Duration) -> Detection {
    let mut found = detect_in(env);
    if found.version.is_none() {
        if let Some(binary) = &found.binary {
            found.version = asked_version(binary, cache_dir, limit);
        }
    }
    found
}

/// What tells one installed program from another without running it.
#[derive(Debug, Clone, PartialEq)]
struct Identity {
    program: String,
    bytes: u64,
    modified_ms: u64,
}

impl Identity {
    fn of(binary: &Path) -> Option<Identity> {
        let real = std::fs::canonicalize(binary).ok()?;
        let metadata = std::fs::metadata(&real).ok()?;
        let modified = metadata.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        Some(Identity {
            program: real.to_string_lossy().into_owned(),
            bytes: metadata.len(),
            modified_ms: u64::try_from(modified.as_millis()).ok()?,
        })
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|since| since.as_secs()).unwrap_or(0)
}

fn asked_version(binary: &Path, cache_dir: Option<&Path>, limit: Duration) -> Option<String> {
    let cache = cache_dir.map(|dir| dir.join(VERSION_CACHE_FILE)).zip(Identity::of(binary));
    if let Some((file, identity)) = &cache {
        if let Some(remembered) = remembered_version(file, identity, now_secs()) {
            return remembered;
        }
    }
    let version = query_version(binary, limit);
    if let Some((file, identity)) = &cache {
        remember_version(file, identity, version.as_deref(), now_secs());
    }
    version
}

/// The remembered answer for this program: `Some(None)` is "it gave no
/// version, do not ask again yet". `None` when nothing usable is
/// remembered.
fn remembered_version(file: &Path, identity: &Identity, now: u64) -> Option<Option<String>> {
    let mut text = String::new();
    std::fs::File::open(file).ok()?.take(64 * 1024).read_to_string(&mut text).ok()?;
    let note: Value = serde_json::from_str(&text).ok()?;
    let same = note.get("program")?.as_str()? == identity.program
        && note.get("bytes")?.as_u64()? == identity.bytes
        && note.get("modified_ms")?.as_u64()? == identity.modified_ms;
    if !same {
        return None;
    }
    // A time in the future is a clock that was set back: ask again.
    let age = now.checked_sub(note.get("asked_at")?.as_u64()?)?;
    match note.get("version")? {
        Value::String(version) if looks_like_version(version) && age < REMEMBER_VERSION_FOR.as_secs() => {
            Some(Some(version.clone()))
        }
        Value::Null if age < REMEMBER_FAILURE_FOR.as_secs() => Some(None),
        _ => None,
    }
}

fn remember_version(file: &Path, identity: &Identity, version: Option<&str>, now: u64) {
    let note = json!({
        "program": identity.program,
        "bytes": identity.bytes,
        "modified_ms": identity.modified_ms,
        "version": version,
        "asked_at": now,
    });
    let Some(dir) = file.parent() else { return };
    // Written beside the file and moved into place, so a reader never sees
    // half of it. Failing is fine: the program is asked again next time.
    let partial = dir.join(format!("{VERSION_CACHE_FILE}.{}.tmp", std::process::id()));
    let written = std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(&partial, format!("{note}\n")))
        .and_then(|()| std::fs::rename(&partial, file));
    if written.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
}

/// Reads the version from where the program is installed.
///
/// - The native installer makes `claude` a link to a file named after the
///   version, `.../versions/2.1.89`.
/// - An npm install makes it a link into the package directory, whose
///   `package.json` has the version. To verify: this layout is assumed, not
///   taken from Claude Code's documentation.
fn version_from_layout(binary: &Path) -> Option<String> {
    let real = std::fs::canonicalize(binary).ok()?;
    let in_versions = real.parent().and_then(Path::file_name).is_some_and(|dir| dir == "versions");
    if in_versions {
        if let Some(version) = real.file_name().and_then(|name| name.to_str()).filter(|name| looks_like_version(name)) {
            return Some(version.to_owned());
        }
    }
    for dir in real.ancestors().skip(1).take(3) {
        if let Some(version) = version_from_package_json(&dir.join("package.json")) {
            return Some(version);
        }
    }
    None
}

fn version_from_package_json(path: &Path) -> Option<String> {
    // The program can be one that the project brings along.
    let file = open_regular(path).ok()?;
    let mut text = String::new();
    file.take(256 * 1024).read_to_string(&mut text).ok()?;
    let package: serde_json::Value = serde_json::from_str(&text).ok()?;
    if package.get("name")?.as_str()? != "@anthropic-ai/claude-code" {
        return None;
    }
    package.get("version")?.as_str().filter(|v| looks_like_version(v)).map(str::to_owned)
}

/// Reads the version from what `claude --version` prints, for example
/// `2.1.89 (Claude Code)`.
pub fn version_from_output(output: &str) -> Option<String> {
    let first = output.split_whitespace().next()?;
    looks_like_version(first).then(|| first.to_owned())
}

/// Runs `<binary> --version` and reads the version from what it writes to
/// standard output. Gives up and stops the program after `limit`. This
/// starts Claude Code, which can take a noticeable part of a second.
pub fn query_version(binary: &Path, limit: Duration) -> Option<String> {
    version_from_output(&system::stdout_of(binary, &["--version"], limit)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_read_from_the_command_output() {
        assert_eq!(version_from_output("2.1.355 (Claude Code)\n").as_deref(), Some("2.1.355"));
        assert_eq!(version_from_output("  2.1.89\n").as_deref(), Some("2.1.89"));
        assert_eq!(version_from_output("Claude Code 2.1.89"), None);
        assert_eq!(version_from_output(""), None);
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lt-detect-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_remembered_version_is_used_for_the_same_program_for_a_day() {
        let dir = scratch_dir("version");
        let file = dir.join("cache").join(VERSION_CACHE_FILE);
        let program = Identity {
            program: "/usr/local/lib/claude/bin/claude".into(),
            bytes: 4096,
            modified_ms: 1_700_000_000_123,
        };
        assert_eq!(remembered_version(&file, &program, 5_000), None, "nothing is remembered yet");

        remember_version(&file, &program, Some("2.1.355"), 5_000);
        let hour = 60 * 60;
        assert_eq!(remembered_version(&file, &program, 5_000), Some(Some("2.1.355".into())));
        assert_eq!(remembered_version(&file, &program, 5_000 + 23 * hour), Some(Some("2.1.355".into())));
        assert_eq!(remembered_version(&file, &program, 5_000 + 24 * hour), None, "asked again after a day");
        assert_eq!(remembered_version(&file, &program, 4_999), None, "the clock was set back");

        // Another program, or the same path with other content.
        for other in [
            Identity { program: "/usr/bin/claude".into(), ..program.clone() },
            Identity { bytes: 4097, ..program.clone() },
            Identity { modified_ms: 1_700_000_000_124, ..program.clone() },
        ] {
            assert_eq!(remembered_version(&file, &other, 5_000), None, "{other:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_version_is_remembered_for_an_hour() {
        let dir = scratch_dir("failure");
        let file = dir.join(VERSION_CACHE_FILE);
        let program = Identity { program: "/usr/local/lib/claude/bin/claude".into(), bytes: 1, modified_ms: 2 };
        remember_version(&file, &program, None, 5_000);
        assert_eq!(remembered_version(&file, &program, 5_000 + 59 * 60), Some(None));
        assert_eq!(remembered_version(&file, &program, 5_000 + 60 * 60), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_cache_file_that_makes_no_sense_is_ignored() {
        let dir = scratch_dir("nonsense");
        let file = dir.join(VERSION_CACHE_FILE);
        let program = Identity { program: "/p/claude".into(), bytes: 1, modified_ms: 2 };
        let note = |version: &str| {
            format!(r#"{{"program":"/p/claude","bytes":1,"modified_ms":2,"version":{version},"asked_at":10}}"#)
        };
        std::fs::write(&file, note("\"2.1.355\"")).unwrap();
        assert_eq!(remembered_version(&file, &program, 10), Some(Some("2.1.355".into())));
        // Only something that looks like a version is ever handed on.
        for content in
            [note("\"rm -rf /\""), note("7"), note("[]"), "not json".to_owned(), String::new(), "[]".to_owned()]
        {
            std::fs::write(&file, &content).unwrap();
            assert_eq!(remembered_version(&file, &program, 10), None, "{content}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn config_dir_prefers_the_override() {
        let env = DetectEnv { path: None, home: Some("/home/dev".into()), config_dir: Some("/srv/claude-work".into()) };
        assert_eq!(env.config_dir(), Some(PathBuf::from("/srv/claude-work")));
        let env = DetectEnv { path: None, home: Some("/home/dev".into()), config_dir: None };
        assert_eq!(env.config_dir(), Some(PathBuf::from("/home/dev/.claude")));
        assert_eq!(DetectEnv::default().config_dir(), None);
    }
}
