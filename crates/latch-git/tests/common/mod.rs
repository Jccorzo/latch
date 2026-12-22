//! A temporary repository with the settings a test needs and nothing from the machine.
#![allow(dead_code)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use latch_git::{After, Diff, Settings, Snapshot, Workspace};
use tempfile::TempDir;

pub struct Repo {
    pub dir: TempDir,
    pub root: PathBuf,
}

impl Repo {
    /// An empty repository without commits.
    pub fn empty() -> Self {
        Self::with_format("sha1")
    }

    pub fn with_format(format: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir(&root).unwrap();
        let repo = Self { root, dir };
        repo.git(&["init", "-q", "-b", "main", "--object-format", format]);
        repo.git(&["config", "user.name", "Test"]);
        repo.git(&["config", "user.email", "test@example.com"]);
        repo
    }

    /// A repository with a few committed files.
    pub fn new() -> Self {
        let repo = Self::empty();
        repo.write("a.txt", "one\ntwo\nthree\n");
        repo.write("dir/b.txt", "bee\n");
        repo.write(".gitignore", "*.log\nbuild/\n");
        repo.commit();
        repo
    }

    pub fn git(&self, args: &[&str]) -> String {
        git_in(&self.root, args)
    }

    pub fn commit(&self) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "x"]);
    }

    pub fn path(&self, name: impl AsRef<[u8]>) -> PathBuf {
        self.root.join(OsStr::from_bytes(name.as_ref()))
    }

    pub fn write(&self, name: impl AsRef<[u8]>, content: impl AsRef<[u8]>) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    pub fn read(&self, name: impl AsRef<[u8]>) -> Vec<u8> {
        fs::read(self.path(name)).unwrap()
    }

    pub fn remove(&self, name: impl AsRef<[u8]>) {
        fs::remove_file(self.path(name)).unwrap();
    }

    pub fn exists(&self, name: impl AsRef<[u8]>) -> bool {
        self.path(name).symlink_metadata().is_ok()
    }

    pub fn settings(&self) -> Settings {
        let mut settings = Settings::new(self.dir.path().join("state"));
        settings.home = None;
        settings.xdg_config_home = None;
        settings
    }

    pub fn open(&self) -> Workspace {
        Workspace::open(&self.root, self.settings()).unwrap()
    }
}

pub fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Everything in the user's git directory that a snapshot could disturb: each file and its bytes.
pub fn git_dir_content(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.join(".git")];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                out.push((p.clone(), fs::read(p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

pub fn diff(ws: &Workspace, before: &Snapshot) -> Diff {
    ws.diff(before, After::WorkTree).unwrap()
}

/// `kind path` per file, to compare in one go.
pub fn names(diff: &Diff) -> Vec<String> {
    use latch_git::ChangeKind::*;
    diff.files()
        .iter()
        .map(|f| match &f.kind {
            Renamed { from } => format!("R {from} -> {}", f.path),
            Added => format!("A {}", f.path),
            Modified => format!("M {}", f.path),
            Deleted => format!("D {}", f.path),
            ModeChanged => format!("X {}", f.path),
            TypeChanged => format!("T {}", f.path),
        })
        .collect()
}
