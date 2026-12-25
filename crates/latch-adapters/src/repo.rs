//! Repository name and branch for a directory, read from `.git`.
//!
//! Adapters label every event with the repository and worktree the agent is
//! working in, so the phone can show which of several agents is asking. A
//! hook runs on every tool call, so this reads two or three small files and
//! never starts a `git` process.
//!
//! What is handled:
//!
//! - A normal checkout: `.git` is a directory.
//! - A linked worktree (`git worktree add`): `.git` is a file holding
//!   `gitdir: <path>`, and that directory has a `commondir` file pointing at
//!   the main repository.
//! - A submodule: `.git` is a file, and there is no `commondir`.
//! - A directory outside any repository: only the directory's own name is
//!   reported.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use latch_client::files::open_regular;

/// Parent directories searched for `.git` before giving up.
const MAX_ANCESTORS: usize = 64;

/// Most bytes read from `.git`, `commondir` or `HEAD`. They hold one short line.
const MAX_GIT_FILE_BYTES: u64 = 4096;

/// What could be learnt about a directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RepoInfo {
    /// The repository's directory name. For a linked worktree this is the
    /// main repository's name, not the worktree directory's. Outside a
    /// repository it is the name of the directory itself.
    pub repo_name: Option<String>,
    /// Top of the working tree that holds the directory. `None` outside a
    /// repository.
    pub root: Option<PathBuf>,
    /// The checked-out branch. `None` when `HEAD` is detached or unreadable.
    pub branch: Option<String>,
    /// The worktree's name under `.git/worktrees/`, for a linked worktree.
    pub linked_worktree: Option<String>,
}

impl RepoInfo {
    /// A short label for the working tree: the branch, or for a detached
    /// linked worktree its name.
    pub fn worktree_label(&self) -> Option<String> {
        self.branch.clone().or_else(|| self.linked_worktree.clone())
    }
}

/// Looks at `dir` and its parents for a `.git` entry and reads what it says.
/// Never fails: anything unreadable is left out of the result.
pub fn repo_info(dir: &Path) -> RepoInfo {
    for ancestor in dir.ancestors().take(MAX_ANCESTORS) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        let dot_git = ancestor.join(".git");
        let Ok(metadata) = std::fs::metadata(&dot_git) else { continue };
        let git_dir = if metadata.is_dir() {
            dot_git
        } else {
            match read_git_file(ancestor, &dot_git) {
                Some(path) => path,
                // A `.git` file that names no directory: not a repository we
                // can read, and looking further up would report the wrong one.
                None => break,
            }
        };
        return describe(ancestor, &git_dir);
    }
    RepoInfo { repo_name: file_name(dir), ..RepoInfo::default() }
}

fn describe(root: &Path, git_dir: &Path) -> RepoInfo {
    let common_dir = read_first_line(&git_dir.join("commondir")).map(|line| resolve(git_dir, Path::new(&line)));
    let (repo_name, linked_worktree) = match &common_dir {
        // Only linked worktrees have `commondir`. It names the main
        // repository's git directory: `<repo>/.git`, or `<repo>.git` when
        // the main repository is bare.
        Some(common) => {
            let name = if common.file_name().is_some_and(|n| n == ".git") {
                common.parent().and_then(file_name)
            } else {
                file_name(common).map(|n| n.strip_suffix(".git").map(str::to_owned).unwrap_or(n))
            };
            let in_worktrees = git_dir.parent().and_then(Path::file_name).is_some_and(|n| n == "worktrees");
            (name, if in_worktrees { file_name(git_dir) } else { None })
        }
        None => (file_name(root), None),
    };
    RepoInfo { repo_name, root: Some(root.to_owned()), branch: read_branch(git_dir), linked_worktree }
}

/// Reads `gitdir: <path>` from a `.git` file. A relative path is relative to
/// the directory that holds the file.
fn read_git_file(holder: &Path, dot_git: &Path) -> Option<PathBuf> {
    let line = read_first_line(dot_git)?;
    let target = line.strip_prefix("gitdir:")?.trim();
    if target.is_empty() {
        return None;
    }
    Some(resolve(holder, Path::new(target)))
}

/// The branch named by `HEAD`, when it is `ref: refs/heads/<branch>`.
fn read_branch(git_dir: &Path) -> Option<String> {
    let line = read_first_line(&git_dir.join("HEAD"))?;
    let branch = line.strip_prefix("ref:")?.trim().strip_prefix("refs/heads/")?;
    // Repositories that keep references in the reftable format put this
    // placeholder in `HEAD`; the real branch is not in a plain file.
    if branch.is_empty() || branch == ".invalid" {
        return None;
    }
    Some(branch.to_owned())
}

fn read_first_line(path: &Path) -> Option<String> {
    // The project chose what lies here.
    let file = open_regular(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_GIT_FILE_BYTES).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let line = text.lines().next()?.trim();
    (!line.is_empty()).then(|| line.to_owned())
}

/// Joins `path` to `base` unless it is absolute, and removes `.` and `..`.
/// Uses the real path when the directory exists, so symbolic links are
/// followed the way git follows them.
fn resolve(base: &Path, path: &Path) -> PathBuf {
    let joined = if path.is_absolute() { path.to_owned() } else { base.join(path) };
    std::fs::canonicalize(&joined).unwrap_or_else(|_| clean(&joined))
}

fn clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn file_name(path: &Path) -> Option<String> {
    path.file_name().map(|name| name.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch directory removed when the test ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("latch-repo-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            // Compare against real paths: the temporary directory may be
            // reached through a symbolic link.
            Scratch(std::fs::canonicalize(&dir).unwrap())
        }

        fn write(&self, relative: &str, content: &str) {
            let path = self.0.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }

        fn dir(&self, relative: &str) -> PathBuf {
            let path = self.0.join(relative);
            std::fs::create_dir_all(&path).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn normal_checkout_from_a_subdirectory() {
        let scratch = Scratch::new("normal");
        scratch.write("orders-api/.git/HEAD", "ref: refs/heads/fix/retry-backoff\n");
        let nested = scratch.dir("orders-api/src/handlers");
        let info = repo_info(&nested);
        assert_eq!(info.repo_name.as_deref(), Some("orders-api"));
        assert_eq!(info.root, Some(scratch.0.join("orders-api")));
        assert_eq!(info.branch.as_deref(), Some("fix/retry-backoff"));
        assert_eq!(info.linked_worktree, None);
        assert_eq!(info.worktree_label().as_deref(), Some("fix/retry-backoff"));
    }

    #[test]
    fn detached_head_has_no_branch() {
        let scratch = Scratch::new("detached");
        scratch.write("app/.git/HEAD", "4e1402e0d7c1f5a0b6c3d2e1f0a9b8c7d6e5f4a3\n");
        let info = repo_info(&scratch.0.join("app"));
        assert_eq!(info.repo_name.as_deref(), Some("app"));
        assert_eq!(info.branch, None);
        assert_eq!(info.worktree_label(), None);
    }

    #[test]
    fn linked_worktree_reports_the_main_repository() {
        let scratch = Scratch::new("linked");
        scratch.write("main/.git/HEAD", "ref: refs/heads/main\n");
        scratch.write("main/.git/worktrees/fix-login/HEAD", "ref: refs/heads/fix/login\n");
        scratch.write("main/.git/worktrees/fix-login/commondir", "../..\n");
        let gitdir = scratch.0.join("main/.git/worktrees/fix-login");
        scratch.write("trees/fix-login/.git", &format!("gitdir: {}\n", gitdir.display()));
        let nested = scratch.dir("trees/fix-login/crates/core");
        let info = repo_info(&nested);
        assert_eq!(info.repo_name.as_deref(), Some("main"));
        assert_eq!(info.root, Some(scratch.0.join("trees/fix-login")));
        assert_eq!(info.branch.as_deref(), Some("fix/login"));
        assert_eq!(info.linked_worktree.as_deref(), Some("fix-login"));
        assert_eq!(info.worktree_label().as_deref(), Some("fix/login"));
    }

    #[test]
    fn detached_linked_worktree_is_labelled_by_its_name() {
        let scratch = Scratch::new("linked-detached");
        scratch.write("main/.git/HEAD", "ref: refs/heads/main\n");
        scratch.write("main/.git/worktrees/review/HEAD", "17de2db0aa11bb22cc33dd44ee55ff6677889900\n");
        scratch.write("main/.git/worktrees/review/commondir", "../..\n");
        // A relative `gitdir`, as written by `git worktree add --relative-paths`.
        scratch.write("main-review/.git", "gitdir: ../main/.git/worktrees/review\n");
        let info = repo_info(&scratch.0.join("main-review"));
        assert_eq!(info.repo_name.as_deref(), Some("main"));
        assert_eq!(info.branch, None);
        assert_eq!(info.worktree_label().as_deref(), Some("review"));
    }

    #[test]
    fn worktree_of_a_bare_repository() {
        let scratch = Scratch::new("bare");
        scratch.write("store/api.git/HEAD", "ref: refs/heads/main\n");
        scratch.write("store/api.git/worktrees/wt1/HEAD", "ref: refs/heads/topic\n");
        scratch.write("store/api.git/worktrees/wt1/commondir", "../..\n");
        let gitdir = scratch.0.join("store/api.git/worktrees/wt1");
        scratch.write("wt1/.git", &format!("gitdir: {}\n", gitdir.display()));
        let info = repo_info(&scratch.0.join("wt1"));
        assert_eq!(info.repo_name.as_deref(), Some("api"));
        assert_eq!(info.branch.as_deref(), Some("topic"));
    }

    #[test]
    fn submodule_is_named_after_its_own_directory() {
        let scratch = Scratch::new("submodule");
        scratch.write("super/.git/HEAD", "ref: refs/heads/main\n");
        scratch.write("super/.git/modules/vendor-lib/HEAD", "ref: refs/heads/release\n");
        scratch.write("super/vendor/lib/.git", "gitdir: ../../.git/modules/vendor-lib\n");
        let info = repo_info(&scratch.0.join("super/vendor/lib"));
        assert_eq!(info.repo_name.as_deref(), Some("lib"));
        assert_eq!(info.root, Some(scratch.0.join("super/vendor/lib")));
        assert_eq!(info.branch.as_deref(), Some("release"));
        assert_eq!(info.linked_worktree, None);
    }

    #[test]
    fn reftable_placeholder_is_not_a_branch() {
        let scratch = Scratch::new("reftable");
        scratch.write("app/.git/HEAD", "ref: refs/heads/.invalid\n");
        assert_eq!(repo_info(&scratch.0.join("app")).branch, None);
    }

    #[test]
    fn outside_a_repository_only_the_directory_name_is_known() {
        let scratch = Scratch::new("none");
        let dir = scratch.dir("notes");
        // Only meaningful when no parent of the temporary directory is a
        // repository, which is the normal case.
        if scratch.0.ancestors().any(|a| a.join(".git").exists()) {
            return;
        }
        let info = repo_info(&dir);
        assert_eq!(info, RepoInfo { repo_name: Some("notes".into()), root: None, branch: None, linked_worktree: None });
    }

    #[test]
    fn a_broken_git_file_stops_the_search() {
        let scratch = Scratch::new("broken");
        scratch.write("outer/.git/HEAD", "ref: refs/heads/main\n");
        scratch.write("outer/inner/.git", "not a gitdir line\n");
        let info = repo_info(&scratch.0.join("outer/inner"));
        assert_eq!(info.root, None, "must not report the outer repository for a broken inner one");
        assert_eq!(info.repo_name.as_deref(), Some("inner"));
    }

    #[test]
    fn missing_and_empty_directories_do_not_fail() {
        assert_eq!(repo_info(Path::new("")), RepoInfo::default());
        let info = repo_info(Path::new("/latch-test-missing-dir/child"));
        assert_eq!(info.repo_name.as_deref(), Some("child"));
        assert_eq!(info.root, None);
    }

    #[test]
    fn clean_removes_dot_components() {
        assert_eq!(clean(Path::new("/a/b/../c/./d")), PathBuf::from("/a/c/d"));
        assert_eq!(clean(Path::new("../x")), PathBuf::from("../x"));
    }
}
