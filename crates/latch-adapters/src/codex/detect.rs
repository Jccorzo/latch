//! Finding out whether Codex is installed, and where its hooks file is.
//!
//! Codex counts as present when a `codex` program is on `PATH` or its
//! configuration directory exists. Nothing here starts Codex, except
//! [`query_version`].

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::system::{self, env_var, find_on_path, looks_like_version};

/// Most bytes of `config.toml` read when looking for a `[hooks]` table.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// The parts of the process environment that detection reads. Tests fill
/// this in by hand so they never look at the real home directory.
#[derive(Debug, Clone, Default)]
pub struct DetectEnv {
    /// The value of `PATH`.
    pub path: Option<OsString>,
    /// The user's home directory.
    pub home: Option<PathBuf>,
    /// The value of `CODEX_HOME`, which moves Codex's configuration
    /// directory away from `~/.codex`.
    pub codex_home: Option<PathBuf>,
}

impl DetectEnv {
    /// Reads `PATH`, the home directory ([`system::home_dir`]) and
    /// `CODEX_HOME`.
    pub fn from_process() -> Self {
        DetectEnv {
            path: env_var("PATH"),
            home: system::home_dir(),
            codex_home: env_var("CODEX_HOME").map(PathBuf::from),
        }
    }

    /// Where Codex keeps the user's configuration, whether or not the
    /// directory exists.
    pub fn config_dir(&self) -> Option<PathBuf> {
        self.codex_home.clone().or_else(|| self.home.as_ref().map(|home| home.join(".codex")))
    }
}

/// What was found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Detection {
    /// The `codex` program found on `PATH`.
    pub binary: Option<PathBuf>,
    /// The configuration directory, when it exists.
    pub config_dir: Option<PathBuf>,
    /// True when `config.toml` in that directory appears to define hooks of
    /// its own in a `[hooks]` table. Codex warns when one directory has
    /// hooks in both `config.toml` and `hooks.json`, so the caller should
    /// tell the user before installing. This is a line scan, not a TOML
    /// parser: hooks written as an inline table or with dotted keys are not
    /// noticed.
    pub toml_hooks: bool,
}

impl Detection {
    /// True when Codex appears to be installed.
    pub fn installed(&self) -> bool {
        self.binary.is_some() || self.config_dir.is_some()
    }

    /// The user's hooks file inside the configuration directory. This is the
    /// file to give to `install`.
    pub fn hooks_path(&self) -> Option<PathBuf> {
        self.config_dir.as_ref().map(|dir| dir.join("hooks.json"))
    }
}

/// Looks for Codex using this process's environment.
pub fn detect() -> Detection {
    detect_in(&DetectEnv::from_process())
}

/// Looks for Codex using the given environment.
pub fn detect_in(env: &DetectEnv) -> Detection {
    let binary = env.path.as_deref().and_then(|path| find_on_path(path, &["codex"]));
    let config_dir = env.config_dir().filter(|dir| dir.is_dir());
    let toml_hooks = config_dir.as_deref().is_some_and(|dir| config_defines_hooks(&dir.join("config.toml")));
    Detection { binary, config_dir, toml_hooks }
}

/// Reads the version from what `codex --version` writes to standard
/// output: the first word of the first line that looks like `1.2.3`, with
/// an optional suffix such as `-alpha.1`. Codex 0.179.0 prints
/// `codex-cli 0.179.0`.
///
/// Give this standard output only. Codex writes warnings to standard error
/// before the version (it does when `CODEX_HOME` is under a temporary
/// directory), and mixed in, such a line would come first.
/// [`query_version`] keeps the two apart.
pub fn version_from_output(output: &str) -> Option<String> {
    output.lines().next()?.split_whitespace().find(|word| looks_like_version(word)).map(str::to_owned)
}

/// Runs `<binary> --version` and reads the version from what it writes to
/// standard output; standard error is thrown away. Gives up and stops the
/// program after `limit`. This starts Codex, so it is for `latch init` and
/// `latch doctor`, not for the hook.
pub fn query_version(binary: &Path, limit: Duration) -> Option<String> {
    version_from_output(&system::stdout_of(binary, &["--version"], limit)?)
}

/// True when the file has a table header for a hook event, such as
/// `[[hooks.PreToolUse]]`. `[hooks.state...]` tables are Codex's own record
/// of reviewed hooks and do not count.
fn config_defines_hooks(config: &Path) -> bool {
    let Ok(file) = std::fs::File::open(config) else { return false };
    let mut text = String::new();
    if file.take(MAX_CONFIG_BYTES).read_to_string(&mut text).is_err() {
        return false;
    }
    text.lines().any(|line| {
        let header = line.trim().trim_start_matches('[').trim_start();
        match header.strip_prefix("hooks") {
            Some(rest) if line.trim_start().starts_with('[') => {
                let rest = rest.trim_start();
                rest.starts_with('.') && !rest[1..].trim_start().starts_with("state")
            }
            _ => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_read_from_the_first_line() {
        assert_eq!(version_from_output("codex-cli 0.142.0\n").as_deref(), Some("0.142.0"));
        assert_eq!(version_from_output("1.2.3-alpha.4 (extra)").as_deref(), Some("1.2.3-alpha.4"));
        assert_eq!(version_from_output("codex\n1.2.3"), None);
        assert_eq!(version_from_output("codex-cli unknown"), None);
        assert_eq!(version_from_output(""), None);
    }

    #[test]
    fn the_config_directory_follows_codex_home() {
        let env = DetectEnv { path: None, home: Some("/home/u".into()), codex_home: None };
        assert_eq!(env.config_dir(), Some(PathBuf::from("/home/u/.codex")));
        let moved = DetectEnv { codex_home: Some("/srv/codex".into()), ..env };
        assert_eq!(moved.config_dir(), Some(PathBuf::from("/srv/codex")));
        assert_eq!(DetectEnv::default().config_dir(), None);
    }
}
