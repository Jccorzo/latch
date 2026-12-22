//! Finds a harness on this machine: its program on `PATH` and its
//! configuration directory. Nothing is run unless [`query_version`] is
//! called.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// What to look for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Program {
    /// The program's possible names on `PATH`, most likely first.
    pub names: &'static [&'static str],
    /// The configuration directory, as path parts under the home directory.
    pub config_dir: &'static [&'static str],
    /// Environment variables that move the configuration directory, in the
    /// order they are tried: the variable's name and the path parts added to
    /// its value.
    pub config_vars: &'static [(&'static str, &'static [&'static str])],
}

/// The parts of the environment that detection reads. Tests fill it in by
/// hand.
#[derive(Debug, Clone, Default)]
pub struct DetectEnv {
    /// The value of `PATH`.
    pub path: Option<OsString>,
    /// The user's home directory.
    pub home: Option<PathBuf>,
    /// The values of the variables named in [`Program::config_vars`].
    pub vars: Vec<(String, OsString)>,
}

impl DetectEnv {
    /// Reads the process environment for `program`.
    pub fn from_process(program: &Program) -> Self {
        let vars = program
            .config_vars
            .iter()
            .filter_map(|(name, _)| std::env::var_os(name).map(|value| ((*name).to_owned(), value)))
            .collect();
        DetectEnv {
            path: std::env::var_os("PATH"),
            home: std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from),
            vars,
        }
    }

    /// Where `program` keeps its configuration, whether or not the directory
    /// exists.
    pub fn config_dir(&self, program: &Program) -> Option<PathBuf> {
        for (name, parts) in program.config_vars {
            let value = self.vars.iter().find(|(var, _)| var == name).map(|(_, value)| value);
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                return Some(join(PathBuf::from(value), parts));
            }
        }
        self.home.clone().map(|home| join(home, program.config_dir))
    }
}

fn join(mut base: PathBuf, parts: &[&str]) -> PathBuf {
    for part in parts {
        base.push(part);
    }
    base
}

/// What was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// The program, when one of its names is an executable file on `PATH`.
    pub binary: Option<PathBuf>,
    /// The configuration directory, when it exists.
    pub config_dir: Option<PathBuf>,
}

impl Detection {
    /// True when the program or its configuration directory was found.
    pub fn installed(&self) -> bool {
        self.binary.is_some() || self.config_dir.is_some()
    }
}

/// Looks for `program` using the process environment.
pub fn detect(program: &Program) -> Detection {
    detect_in(program, &DetectEnv::from_process(program))
}

/// Looks for `program` using `env`.
pub fn detect_in(program: &Program, env: &DetectEnv) -> Detection {
    Detection {
        binary: env.path.as_deref().and_then(|path| find_on_path(path, program.names)),
        config_dir: env.config_dir(program).filter(|dir| dir.is_dir()),
    }
}

fn find_on_path(path: &OsStr, names: &[&str]) -> Option<PathBuf> {
    for dir in std::env::split_paths(path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in names {
            let mut candidates = vec![dir.join(name)];
            if cfg!(windows) {
                candidates.insert(0, dir.join(format!("{name}.cmd")));
                candidates.insert(0, dir.join(format!("{name}.exe")));
            }
            if let Some(found) = candidates.into_iter().find(|candidate| is_executable_file(candidate)) {
                return Some(found);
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

/// The first word of `output` that looks like a version number, without a
/// leading `v`. Version commands print lines such as `0.76.0`,
/// `crush version v0.30.1` or `GitHub Copilot CLI 1.0.129`.
pub fn version_from_output(output: &str) -> Option<String> {
    output
        .split(|c: char| c.is_whitespace() || c == ',' || c == '(' || c == ')')
        .map(|word| word.strip_prefix('v').unwrap_or(word))
        .find(|word| looks_like_version(word))
        .map(str::to_owned)
}

fn looks_like_version(text: &str) -> bool {
    let core = text.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Runs `<binary> --version` and reads the version from what it prints.
/// Gives up after `limit`. This starts the harness's program, so it is for
/// `latch init` and `latch doctor`, never for the hook.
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

    const PROGRAM: Program =
        Program { names: &["tool"], config_dir: &[".config", "tool"], config_vars: &[("TOOL_HOME", &["sub"])] };

    #[test]
    fn versions_are_found_in_typical_output() {
        assert_eq!(version_from_output("0.76.0\n").as_deref(), Some("0.76.0"));
        assert_eq!(version_from_output("crush version v0.30.1").as_deref(), Some("0.30.1"));
        assert_eq!(version_from_output("GitHub Copilot CLI 1.0.129 (build 5)").as_deref(), Some("1.0.129"));
        assert_eq!(version_from_output("0.31.0-nightly.1").as_deref(), Some("0.31.0-nightly.1"));
        assert_eq!(version_from_output("no version here 1.2"), None);
        assert_eq!(version_from_output(""), None);
    }

    #[test]
    fn the_configuration_directory_follows_the_variable_then_home() {
        let mut env = DetectEnv { path: None, home: Some(PathBuf::from("/home/u")), vars: Vec::new() };
        assert_eq!(env.config_dir(&PROGRAM), Some(PathBuf::from("/home/u/.config/tool")));
        env.vars.push(("TOOL_HOME".into(), OsString::from("/elsewhere")));
        assert_eq!(env.config_dir(&PROGRAM), Some(PathBuf::from("/elsewhere/sub")));
        env.vars[0].1 = OsString::new();
        assert_eq!(env.config_dir(&PROGRAM), Some(PathBuf::from("/home/u/.config/tool")));
        let nothing = DetectEnv::default();
        assert_eq!(nothing.config_dir(&PROGRAM), None);
        assert!(!detect_in(&PROGRAM, &nothing).installed());
    }
}
