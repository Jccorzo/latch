//! Finding out whether Claude Code is installed, and which version.
//!
//! Claude Code counts as present when a `claude` program is on `PATH` or its
//! configuration directory exists. The version is read from the file system
//! where the install layout allows it, which costs nothing. Running
//! `claude --version` is a separate, slower step: [`query_version`].

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
    /// Reads `PATH`, `HOME` (or `USERPROFILE`) and `CLAUDE_CONFIG_DIR`.
    pub fn from_process() -> Self {
        let non_empty = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
        DetectEnv {
            path: non_empty("PATH"),
            home: non_empty("HOME").or_else(|| non_empty("USERPROFILE")).map(PathBuf::from),
            config_dir: non_empty("CLAUDE_CONFIG_DIR").map(PathBuf::from),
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
    /// The version, when it could be read without running Claude Code.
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
pub fn detect() -> Detection {
    detect_in(&DetectEnv::from_process())
}

/// Looks for Claude Code using the given environment.
pub fn detect_in(env: &DetectEnv) -> Detection {
    let binary = env.path.as_deref().and_then(find_on_path);
    let version = binary.as_deref().and_then(version_from_layout);
    let config_dir = env.config_dir().filter(|dir| dir.is_dir());
    Detection { binary, config_dir, version }
}

fn find_on_path(path: &OsStr) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) { &["claude.exe", "claude.cmd", "claude"] } else { &["claude"] };
    for dir in std::env::split_paths(path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in names {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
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
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(256 * 1024).read_to_string(&mut text).ok()?;
    let package: serde_json::Value = serde_json::from_str(&text).ok()?;
    if package.get("name")?.as_str()? != "@anthropic-ai/claude-code" {
        return None;
    }
    package.get("version")?.as_str().filter(|v| looks_like_version(v)).map(str::to_owned)
}

/// `2.1.89`, optionally followed by a suffix such as `-beta.1`.
fn looks_like_version(text: &str) -> bool {
    let core = text.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Reads the version from what `claude --version` prints, for example
/// `2.1.89 (Claude Code)`.
pub fn version_from_output(output: &str) -> Option<String> {
    let first = output.split_whitespace().next()?;
    looks_like_version(first).then(|| first.to_owned())
}

/// Runs `<binary> --version` and reads the version from its output. Gives up
/// and stops the program after `limit`. This starts Claude Code, which can
/// take a noticeable part of a second, so it is not part of [`detect`].
pub fn query_version(binary: &Path, limit: Duration) -> Option<String> {
    let mut child = Command::new(binary)
        .arg("--version")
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
    // The version line is far smaller than a pipe's buffer, so the program
    // cannot have been stuck writing it, and reading after exit is safe.
    let mut output = String::new();
    child.stdout.take()?.take(4096).read_to_string(&mut output).ok()?;
    version_from_output(&output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_recognised() {
        for good in ["2.1.89", "0.0.1", "10.20.300", "2.1.89-beta.1", "2.1.89+build5"] {
            assert!(looks_like_version(good), "{good}");
        }
        for bad in ["", "2.1", "2.1.x", "v2.1.89", "claude", "2..1", "2.1.89.4"] {
            assert!(!looks_like_version(bad), "{bad}");
        }
    }

    #[test]
    fn version_is_read_from_the_command_output() {
        assert_eq!(version_from_output("2.1.355 (Claude Code)\n").as_deref(), Some("2.1.355"));
        assert_eq!(version_from_output("  2.1.89\n").as_deref(), Some("2.1.89"));
        assert_eq!(version_from_output("Claude Code 2.1.89"), None);
        assert_eq!(version_from_output(""), None);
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
