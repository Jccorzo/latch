//! Snapshots, scrubbed diffs and safe reverts of git working trees.
//!
//! [`Workspace`] is the entry point. Take a [`Snapshot`] before an agent works,
//! ask for a [`Diff`] afterwards, bind the reviewer's decision to
//! [`Diff::files_hash`], and call [`Workspace::revert`] if they say so.
//!
//! # Mechanism: a shadow repository
//!
//! Latch never runs git on the user's repository. For each working tree it
//! keeps a small bare repository of its own under [`Settings::state_dir`], and
//! runs git with `GIT_DIR` set to that and `GIT_WORK_TREE` set to the user's
//! files. A snapshot is a tree object in the shadow repository, built with a
//! temporary index and `git write-tree`. This gives four things:
//!
//! - The user's index, HEAD, refs, reflog, stash and object store are never
//!   written. A detached HEAD, a linked worktree and a repository with no
//!   commits need no special handling, because HEAD is never read.
//! - The repository's own configuration is never loaded, so it cannot name a
//!   program to run. See the table below.
//! - A snapshot stays whole even if the agent runs `git gc` or deletes `.git`.
//! - File content is stored byte for byte. Line-ending, `ident`, encoding and
//!   filter conversions are off, so a revert gives back the exact bytes.
//!
//! The price is disk space and time: the first snapshot stores a compressed copy
//! of every covered file. Later ones reuse a cached index and store only what
//! changed. [`Workspace::forget_older_than`] frees space. The shadow holds
//! source code, so on Unix only its owner can open its directory. Snapshots are
//! not forced to disk, so a power cut can lose a recent one.
//!
//! Four things are read from the user's repository, as data only: the
//! `gitdir:` and `commondir` pointers, a copy of the index (for the names of
//! tracked files), `info/exclude`, and the object format.
//!
//! # What a snapshot covers
//!
//! Regular files and symbolic links that are tracked, or untracked and not
//! ignored: the content, the path and the executable bit. A diff also covers
//! every file of the `before` snapshot, even if it has since been ignored or
//! untracked. It does not cover:
//!
//! - ignored files, empty directories, other permission bits, times, extended
//!   attributes, sockets and pipes;
//! - submodules and other nested repositories. Latch does not look inside them;
//!   [`Diff::nested_repositories`] names them so the reader can be told;
//! - a new file that an edited `.gitignore` hides. The edit itself is in the
//!   diff. An edit to `.git/info/exclude` or to the user's global ignore file
//!   hides nothing: those rules are fixed when the snapshot is taken.
//!
//! A file that was ignored before and is not any more shows as added, with
//! [`FileChange::existed_before`] set. A revert leaves it alone, because it may
//! be the user's own.
//!
//! # Git settings that can run a program
//!
//! A repository is untrusted input. The main defence is the same for every row:
//! the setting is in configuration that is never loaded (`GIT_DIR` is the shadow,
//! `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL` is the null device, and the
//! environment is cleared, so no inherited `GIT_*` variable counts).
//!
//! | Setting | Would run during | Second defence |
//! |:--|:--|:--|
//! | `filter.<name>.clean`, `.process` | adding a file | attribute `!filter` in the shadow's `info/attributes`, which outranks every `.gitattributes` |
//! | `filter.<name>.smudge`, `.process` | checkout | checkout is never run; files are written by this crate |
//! | `core.fsmonitor` | any index refresh | `-c core.fsmonitor=false` |
//! | `core.hooksPath`, `.git/hooks/*` (`post-index-change`, `post-checkout`, `reference-transaction`) | index writes, checkout, ref updates | `-c core.hooksPath` is the null device; the shadow has no hooks |
//! | `diff.external`, `diff.<name>.command`, `GIT_EXTERNAL_DIFF` | diff | `--no-ext-diff`, attribute `!diff` |
//! | `diff.<name>.textconv` | diff | `--no-textconv`, attribute `!diff` |
//! | `merge.<name>.driver` | merge | merge is never run |
//! | configuration of a submodule (`git add` and `git diff` start `git status` inside one) | add, worktree diff | a directory is never passed to git, and diffs compare two trees |
//! | `core.pager`, `pager.<cmd>`, `interactive.diffFilter` | output to a terminal | output is a pipe, `--no-pager` |
//! | `core.editor`, `sequence.editor` | commit, rebase | never run |
//! | `core.sshCommand`, `core.gitProxy`, `remote.<name>.vcs`, `remote.<name>.uploadpack`, `credential.helper`, `core.askPass` | network access, including the fetch of a missing object in a partial clone | `GIT_NO_LAZY_FETCH=1`, no protocol allowed, `GIT_TERMINAL_PROMPT=0` |
//! | `gpg.program`, `gpg.ssh.program` | signing, `log --show-signature` | never run |
//! | `alias.*` | an unknown subcommand | only built-in subcommands are used |
//! | `gc.auto`, `maintenance.*` | after some commands | `-c gc.auto=0`, `-c maintenance.auto=false` |
//! | `include.path`, `core.worktree` | (point elsewhere) | not loaded |
//!
//! None of the known ones is left open. Two limits remain. The user's own global
//! git configuration is read once per operation for the one value
//! `core.excludesFile`; reading runs nothing. And `git` itself must be the real
//! one: it is looked up in the absolute entries of `PATH` that are outside the
//! working tree.
//!
//! # The files hash
//!
//! [`Diff::files_hash`] goes in `Integrity::pre_image_tree_sha256`. It is
//! SHA-256 over this input, where `field(x)` is a four-byte big-endian length
//! and then the bytes (`latch_proto::encoding::put_field`), and an absent field
//! is the length `0xFFFFFFFF` alone:
//!
//! ```text
//! "latch/v0/files" 0x00
//! for each path whose mode or content differs between the snapshot and now,
//! in ascending order of the path's bytes:
//!     field(path)         relative to the top of the working tree, "/" between parts
//!     field(before mode)  "100644", "100755" or "120000"; absent if the file is new
//!     field(before id)    64 lowercase hex digits; absent if the file is new
//!     field(after mode)   absent if the file was deleted
//!     field(after id)     absent if the file was deleted
//! ```
//!
//! An id is git's SHA-256 blob id of the raw bytes on disk: SHA-256 over
//! `"blob "`, the length in decimal, `0x00` and the content. For a symbolic link
//! the content is its target. The format does not depend on the object format of
//! the user's repository. A rename counts as one deleted and one new path.
//!
//! # To verify
//!
//! This crate has been tested on Linux only. On macOS and Windows these are
//! assumptions: names that differ only in case or Unicode form, the null device
//! as a configuration path on Windows, and Apple's `git` launcher with an empty
//! environment. Windows has no executable bit here, and non-UTF-8 names are an error.

mod diff;
mod exec;
mod locate;
mod patch;
mod path;
mod revert;
mod workspace;

use std::path::PathBuf;
use std::time::Duration;

pub use diff::{After, ChangeKind, Delivery, Diff, FileChange, PendingBlob};
pub use path::FilePath;
pub use revert::{FailedFile, RevertReport};
pub use workspace::{Snapshot, Workspace};

/// Largest patch, in bytes, that travels inside the event. This is the protocol's limit.
pub const MAX_INLINE_BYTES: usize = latch_proto::event::INLINE_PATCH_MAX_BYTES;

/// Largest sealed diff, in bytes of ciphertext. This is the protocol's limit.
pub const MAX_BLOB_BYTES: usize = latch_proto::event::BLOB_MAX_BYTES;

/// Largest patch that is kept: [`MAX_BLOB_BYTES`] less the nonce and tag of a sealed blob.
pub const MAX_PATCH_BYTES: usize = MAX_BLOB_BYTES - 40;

/// Bounds on what one operation may cost.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Most files in a snapshot.
    pub max_files: usize,
    /// Most bytes over all files in a snapshot.
    pub max_total_bytes: u64,
    /// Longest time one git process may take. One operation starts several.
    pub command_timeout: Duration,
}

impl Default for Limits {
    /// 100,000 files, 1 GiB, 30 seconds.
    fn default() -> Self {
        Self { max_files: 100_000, max_total_bytes: 1 << 30, command_timeout: Duration::from_secs(30) }
    }
}

/// How to open a [`Workspace`].
#[derive(Debug, Clone)]
pub struct Settings {
    /// Directory for the shadow repositories. It must be outside the working
    /// tree and must belong to Latch alone. Only one process may use it at a time.
    pub state_dir: PathBuf,
    /// Rules for hiding secrets in patches and paths.
    pub scrub: latch_scrub::Options,
    /// Bounds on cost.
    pub limits: Limits,
    /// Absolute path of `git`. `None` looks it up in `PATH`.
    pub git_program: Option<PathBuf>,
    /// Home directory, for the user's global ignore file. `None` ignores that file.
    pub home: Option<PathBuf>,
    /// The user's `XDG_CONFIG_HOME`. `None` means `.config` under `home`.
    pub xdg_config_home: Option<PathBuf>,
}

impl Settings {
    /// Default limits and scrubbing, with `home` and `xdg_config_home` from the environment.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        let dir = |name| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
        Self {
            state_dir: state_dir.into(),
            scrub: latch_scrub::Options::default(),
            limits: Limits::default(),
            git_program: None,
            home: dir("HOME"),
            xdg_config_home: dir("XDG_CONFIG_HOME"),
        }
    }
}

/// Why an operation failed. Nothing partial is ever returned.
///
/// The messages can hold unscrubbed paths. They are for the workstation's own
/// log and screen; do not send them.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No working tree was found at or above the directory.
    #[error("{0} is not in a git working tree")]
    NotAWorkingTree(PathBuf),
    /// The repository's own files are damaged or not as expected.
    #[error("cannot read the repository: {0}")]
    BadRepository(String),
    /// [`Settings::state_dir`] is inside the working tree.
    #[error("the state directory must be outside the working tree")]
    StateDirInside,
    /// No usable `git` program.
    #[error("git was not found")]
    GitNotFound,
    /// More files than [`Limits::max_files`].
    #[error("the working tree has more than {limit} files")]
    TooManyFiles {
        /// The limit.
        limit: usize,
    },
    /// More bytes than [`Limits::max_total_bytes`].
    #[error("the working tree has more than {limit} bytes")]
    TooLarge {
        /// The limit.
        limit: u64,
    },
    /// Git refuses to store this path, so the snapshot would not be complete.
    #[error("git cannot store the path {0:?}")]
    UnsupportedPath(String),
    /// A git process took longer than [`Limits::command_timeout`] and was stopped.
    #[error("git {command} took longer than {limit:?}")]
    Timeout {
        /// The subcommand.
        command: String,
        /// The limit.
        limit: Duration,
    },
    /// A git process wrote more than is accepted and was stopped.
    #[error("git {command} wrote more than {limit} bytes")]
    OutputTooLarge {
        /// The subcommand.
        command: String,
        /// The limit.
        limit: usize,
    },
    /// A git process failed.
    #[error("git {command} failed: {message}")]
    Git {
        /// The subcommand.
        command: String,
        /// What it wrote to standard error, shortened.
        message: String,
    },
    /// The snapshot is unknown, was forgotten, or belongs to another working tree.
    #[error("no such snapshot in this working tree: {0}")]
    UnknownSnapshot(String),
    /// The diff could not be scrubbed. Send nothing in its place.
    #[error(transparent)]
    Scrub(#[from] latch_scrub::ScrubError),
    /// A file operation failed.
    #[error("{context}: {source}")]
    Io {
        /// What was being done.
        context: String,
        /// The cause.
        source: std::io::Error,
    },
}

pub(crate) trait IoContext<T> {
    fn context(self, what: &str, path: &std::path::Path) -> Result<T, Error>;
}

impl<T> IoContext<T> for std::io::Result<T> {
    fn context(self, what: &str, path: &std::path::Path) -> Result<T, Error> {
        self.map_err(|source| Error::Io { context: format!("{what} {}", path.display()), source })
    }
}
