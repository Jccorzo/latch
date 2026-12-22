//! Runs git with a fixed environment, a timeout and bounded output.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::Error;

/// Cap on lists of files.
pub(crate) const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 4096;

#[cfg(windows)]
pub(crate) const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
pub(crate) const NULL_DEVICE: &str = "/dev/null";

/// Settings that hold for every command. They repeat git's defaults in part, so
/// that the result does not depend on the shadow's configuration file either.
const CONFIG: &[&str] = &[
    "core.bare=false",
    "core.fsmonitor=false",
    "core.untrackedCache=false",
    "core.splitIndex=false",
    "core.autocrlf=false",
    "core.safecrlf=false",
    "core.quotePath=true",
    "core.looseCompression=1",
    "core.commitGraph=false",
    "gc.auto=0",
    "maintenance.auto=false",
    "submodule.recurse=false",
    "diff.ignoreSubmodules=all",
    "protocol.allow=never",
    #[cfg(unix)]
    "core.fileMode=true",
    #[cfg(unix)]
    "core.symlinks=true",
];

/// Finds `git` in the absolute entries of `path`, never inside `worktree`.
pub(crate) fn find_git(path: &OsStr, worktree: &Path) -> Result<PathBuf, Error> {
    let name = if cfg!(windows) { "git.exe" } else { "git" };
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|p| p.is_file() && p.canonicalize().is_ok_and(|real| !real.starts_with(worktree)))
        .ok_or(Error::GitNotFound)
}

/// What a finished process gave back.
pub(crate) struct Output {
    /// `None` when a signal ended it.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// One git command. `git_dir` is always a directory this crate made.
pub(crate) struct Git<'a> {
    program: &'a Path,
    timeout: Duration,
    args: Vec<OsString>,
    envs: Vec<(&'static str, OsString)>,
    cwd: PathBuf,
    stdin: Vec<u8>,
    max_output: usize,
}

impl<'a> Git<'a> {
    pub fn new(program: &'a Path, timeout: Duration, git_dir: &Path) -> Self {
        Self {
            program,
            timeout,
            args: Vec::new(),
            envs: vec![("GIT_DIR", git_dir.into())],
            cwd: git_dir.into(),
            stdin: Vec::new(),
            max_output: MAX_LIST_BYTES,
        }
    }

    pub fn worktree(mut self, dir: &Path) -> Self {
        self.cwd = dir.into();
        self.env("GIT_WORK_TREE", dir)
    }

    pub fn index(self, file: &Path) -> Self {
        self.env("GIT_INDEX_FILE", file)
    }

    /// A later value for the same name wins.
    pub fn env(mut self, name: &'static str, value: impl AsRef<OsStr>) -> Self {
        self.envs.push((name, value.as_ref().into()));
        self
    }

    pub fn args<S: AsRef<OsStr>>(mut self, args: impl IntoIterator<Item = S>) -> Self {
        self.args.extend(args.into_iter().map(|a| a.as_ref().to_owned()));
        self
    }

    pub fn stdin(mut self, bytes: Vec<u8>) -> Self {
        self.stdin = bytes;
        self
    }

    pub fn max_output(mut self, bytes: usize) -> Self {
        self.max_output = bytes;
        self
    }

    /// Runs the command and returns its standard output. A failure exit is an error.
    pub fn run(self) -> Result<Vec<u8>, Error> {
        let name = self.name();
        let Output { code, stdout, stderr } = self.run_any()?;
        if code == Some(0) {
            Ok(stdout)
        } else {
            Err(Error::Git { command: name, message: String::from_utf8_lossy(&stderr).trim().to_owned() })
        }
    }

    fn name(&self) -> String {
        self.args.first().map(|a| a.to_string_lossy().into_owned()).unwrap_or_default()
    }

    /// Like [`Git::run`], but gives the exit code to the caller.
    pub fn run_any(self) -> Result<Output, Error> {
        let name = self.name();
        let deadline = Instant::now() + self.timeout;
        let io = |source| Error::Io { context: format!("running git {name}"), source };

        let mut command = Command::new(self.program);
        command.env_clear();
        // Git needs neither, but a launcher in its place may.
        for keep in ["SystemRoot", "TMPDIR"] {
            if let Some(value) = std::env::var_os(keep) {
                command.env(keep, value);
            }
        }
        if let Some(path) = std::env::var_os("PATH") {
            if let Ok(path) = std::env::join_paths(std::env::split_paths(&path).filter(|p| p.is_absolute())) {
                command.env("PATH", path);
            }
        }
        command
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .envs(self.envs)
            .arg("--no-pager");
        for setting in CONFIG {
            command.args(["-c", setting]);
        }
        for null in ["core.hooksPath", "core.attributesFile", "core.excludesFile"] {
            command.arg("-c").arg(format!("{null}={NULL_DEVICE}"));
        }
        command
            .args(&self.args)
            .current_dir(&self.cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command.spawn().map(Reaped).map_err(io)?;
        let mut stdin = child.0.stdin.take().expect("stdin is piped");
        let input = self.stdin;
        // The threads are not joined: after a timeout, a process git started
        // could still hold a pipe open. They end when the pipes close.
        std::thread::spawn(move || {
            // Git may exit without reading everything. Its exit code tells.
            let _ = stdin.write_all(&input);
        });
        let (tx, rx) = mpsc::sync_channel::<(bool, std::io::Result<Vec<u8>>)>(16);
        pump(child.0.stdout.take().expect("stdout is piped"), false, tx.clone());
        pump(child.0.stderr.take().expect("stderr is piped"), true, tx);

        let timeout = || Error::Timeout { command: name.clone(), limit: self.timeout };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        loop {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok((true, chunk)) => {
                    let room = MAX_STDERR_BYTES.saturating_sub(stderr.len());
                    stderr.extend(chunk.map_err(io)?.into_iter().take(room));
                }
                Ok((false, chunk)) => {
                    stdout.extend(chunk.map_err(io)?);
                    if stdout.len() > self.max_output {
                        return Err(Error::OutputTooLarge { command: name, limit: self.max_output });
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(timeout()),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        loop {
            if let Some(status) = child.0.try_wait().map_err(io)? {
                return Ok(Output { code: status.code(), stdout, stderr });
            }
            if Instant::now() >= deadline {
                return Err(timeout());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Stops and reaps the process on every early return.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        // Both do nothing useful once the process has been waited for.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn pump(mut from: impl Read + Send + 'static, is_err: bool, to: mpsc::SyncSender<(bool, std::io::Result<Vec<u8>>)>) {
    std::thread::spawn(move || {
        let mut buf = vec![0; 64 * 1024];
        loop {
            let message = match from.read(&mut buf) {
                Ok(0) => return,
                Ok(n) => Ok(buf[..n].to_vec()),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => Err(e),
            };
            let failed = message.is_err();
            if to.send((is_err, message)).is_err() || failed {
                return;
            }
        }
    });
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn git_is_never_taken_from_the_working_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (tree, real, link) = (root.join("tree"), root.join("real"), root.join("link"));
        for d in [&tree, &real, &link] {
            std::fs::create_dir(d).unwrap();
        }
        std::fs::write(tree.join("git"), "").unwrap();
        std::fs::write(real.join("git"), "").unwrap();
        std::os::unix::fs::symlink(tree.join("git"), link.join("git")).unwrap();
        let path = std::env::join_paths([Path::new("."), Path::new(""), &tree, &link, &real]).unwrap();
        assert_eq!(find_git(&path, &tree).unwrap(), real.join("git"));
        let path = std::env::join_paths([&tree, &link]).unwrap();
        assert!(matches!(find_git(&path, &tree), Err(Error::GitNotFound)));
    }
}
