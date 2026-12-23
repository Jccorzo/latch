//! The changes between a snapshot and a later state.

use std::collections::HashMap;
use std::fmt;

use latch_proto::event::{BlobRef, DiffSummary, HunkEncoding, InlineHunks};

use crate::patch::make_safe;
use crate::workspace::{file_paths, files_hash, shared, split_nul, Snapshot, Workspace};
use crate::{Error, FilePath, MAX_INLINE_BYTES, MAX_PATCH_BYTES};

/// What to compare a snapshot with.
#[derive(Debug, Clone, Copy)]
pub enum After<'a> {
    /// The files as they are now.
    WorkTree,
    /// A later snapshot. A file of the first snapshot that was ignored when the
    /// second was taken shows as deleted, because the second does not hold it.
    Snapshot(&'a Snapshot),
}

/// What happened to a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    /// New.
    Added,
    /// New content, and perhaps a new mode.
    Modified,
    /// Gone.
    Deleted,
    /// Moved, perhaps with new content.
    Renamed {
        /// The old path.
        from: FilePath,
    },
    /// Same content, new executable bit.
    ModeChanged,
    /// A file became a symbolic link, or the other way round.
    TypeChanged,
}

/// One changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    /// The path, the new one after a rename.
    pub path: FilePath,
    /// What happened.
    pub kind: ChangeKind,
    /// Mode before: `100644`, `100755` or `120000` for a symbolic link.
    pub old_mode: Option<String>,
    /// Mode after.
    pub new_mode: Option<String>,
    /// Lines added. 0 for a binary file.
    pub insertions: u32,
    /// Lines removed. 0 for a binary file.
    pub deletions: u32,
    /// The patch names a binary file but holds none of its content.
    pub binary: bool,
    /// The file is new to Latch, but it or its directory was there, ignored,
    /// when the first snapshot was taken. A revert leaves it alone.
    pub existed_before: bool,
}

/// The changes between two states. Everything it returns is scrubbed, except
/// what a method named `..._never_send` returns.
#[derive(Clone)]
pub struct Diff {
    files: Vec<FileChange>,
    /// `None` when it is over the limit.
    patch: Option<Patch>,
    secrets_hidden: u32,
    hidden_by_repository: u32,
    files_hash: [u8; 32],
    nested: Vec<FilePath>,
}

#[derive(Clone)]
struct Patch {
    raw: Vec<u8>,
    safe: String,
}

/// Leaves the raw patch out.
impl fmt::Debug for Diff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Diff")
            .field("files", &self.files)
            .field("patch", &self.patch())
            .field("secrets_hidden", &self.secrets_hidden)
            .finish_non_exhaustive()
    }
}

/// How a diff travels to the phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Put this in the event. The patch is inside.
    Inline(DiffSummary),
    /// Upload the ciphertext, then build the summary with [`PendingBlob::into_summary`].
    Blob(PendingBlob),
    /// The patch is over [`MAX_PATCH_BYTES`]. The summary has the counts only
    /// and says `patch_omitted`, so that the reader is told that there is more
    /// to see at the workstation.
    TooLarge(DiffSummary),
}

/// A sealed patch that still has to be uploaded.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingBlob {
    /// What to upload.
    pub ciphertext: Vec<u8>,
    /// SHA-256 of `ciphertext`.
    pub ciphertext_sha256: [u8; 32],
    key: [u8; 32],
    counts: DiffSummary,
}

impl fmt::Debug for PendingBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingBlob").field("size", &self.ciphertext.len()).finish_non_exhaustive()
    }
}

impl PendingBlob {
    /// The summary for the event, once the relay has given the blob its id.
    /// `BlobRef::size` is the size of the ciphertext.
    pub fn into_summary(self, blob_id: impl Into<String>) -> DiffSummary {
        let blob = BlobRef {
            blob_id: blob_id.into(),
            key: self.key.to_vec(),
            ciphertext_sha256: self.ciphertext_sha256,
            size: self.ciphertext.len() as u64,
        };
        DiffSummary { external_blob: Some(blob), ..self.counts }
    }
}

impl Diff {
    /// The changed files, by path. It is complete even when there is no patch.
    pub fn files(&self) -> &[FileChange] {
        &self.files
    }

    /// The unified diff with secrets replaced. Bytes that are not UTF-8 are
    /// replaced too. `None` when it is over [`MAX_PATCH_BYTES`].
    ///
    /// Paths in the headers are quoted as git does it: `"b/na\303\257ve"`.
    pub fn patch(&self) -> Option<&str> {
        self.patch.as_ref().map(|p| p.safe.as_str())
    }

    /// The patch as git wrote it, with every secret in it. It is for use on the
    /// workstation only and must never leave it, not even encrypted.
    pub fn raw_patch_never_send(&self) -> Option<&[u8]> {
        self.patch.as_ref().map(|p| p.raw.as_slice())
    }

    /// Secrets replaced in the patch and in the paths. When there is no patch,
    /// only those in the paths.
    pub fn secrets_hidden(&self) -> u32 {
        self.secrets_hidden
    }

    /// How many of [`Diff::secrets_hidden`] were found by a rule from the
    /// repository. A hostile repository could use one to hide a change, so
    /// point these out.
    pub fn hidden_by_repository_rules(&self) -> u32 {
        self.hidden_by_repository
    }

    /// Binds a decision to these changes. See the crate documentation.
    pub fn files_hash(&self) -> [u8; 32] {
        self.files_hash
    }

    /// Submodules and other repositories inside the working tree. Changes in
    /// them are not part of this diff. Empty for [`After::Snapshot`].
    pub fn nested_repositories(&self) -> &[FilePath] {
        &self.nested
    }

    /// Counts for an event, without the patch: files and lines, the secrets
    /// that were hidden, and the nested repositories that were left out.
    pub fn counts(&self) -> DiffSummary {
        let sum = |count: fn(&FileChange) -> u32| self.files.iter().map(count).fold(0, u32::saturating_add);
        DiffSummary {
            files_changed: self.files.len() as u32,
            insertions: sum(|f| f.insertions),
            deletions: sum(|f| f.deletions),
            // The daemon keeps the ones it can list; see
            // `latch_proto::event::DiffSummary::paths`.
            paths: self.files.iter().map(|file| file.path.as_str().to_owned()).collect(),
            inline_hunks: None,
            external_blob: None,
            secrets_hidden: self.secrets_hidden,
            hidden_by_repository_rules: self.hidden_by_repository,
            nested_repositories: self.nested.iter().map(|path| path.as_str().to_owned()).collect(),
            patch_omitted: false,
        }
    }

    /// Prepares the scrubbed patch for sending: inside the event up to
    /// [`MAX_INLINE_BYTES`], else encrypted with a new key.
    pub fn delivery(&self) -> Delivery {
        let counts = self.counts();
        match self.patch() {
            None => Delivery::TooLarge(DiffSummary { patch_omitted: true, ..counts }),
            Some(patch) if patch.len() <= MAX_INLINE_BYTES => {
                let hunks = InlineHunks { encoding: HunkEncoding::Plain, data: patch.into() };
                Delivery::Inline(DiffSummary { inline_hunks: Some(hunks), ..counts })
            }
            Some(patch) => {
                let sealed = latch_crypto::blob::seal(patch.as_bytes());
                Delivery::Blob(PendingBlob {
                    ciphertext_sha256: sealed.ciphertext_sha256,
                    key: *sealed.key(),
                    counts,
                    ciphertext: sealed.into_ciphertext(),
                })
            }
        }
    }
}

impl Workspace {
    /// The changes from `before` to `after`.
    pub fn diff(&self, before: &Snapshot, after: After<'_>) -> Result<Diff, Error> {
        let _lock = shared();
        let old = self.entries_of(before)?;
        let (tree, new, nested) = match after {
            After::WorkTree => {
                let state = self.capture(&before.rules, Some(&old))?;
                (state.tree, state.entries, state.nested)
            }
            After::Snapshot(s) => (s.tree.clone(), self.entries_of(s)?, Vec::new()),
        };
        let hash = files_hash(&old, &new);
        self.remember_review(&hash, &tree)?;

        let compare = |format: &[&str], limit: Option<usize>| {
            let mut git = self.git().args(["diff-tree", "-r", "--no-ext-diff", "--no-textconv", "--no-color"]);
            git = git.args(["--find-renames", "-l1000"]).args(format).args([before.tree.as_str(), tree.as_str()]);
            match limit {
                Some(bytes) => git.max_output(bytes).run(),
                None => git.run(),
            }
        };
        let stats = parse_numstat(&compare(&["--numstat", "-z"], None)?).ok_or_else(unreadable)?;
        let mut files = Vec::new();
        for raw in parse_raw(&compare(&["--raw", "--no-abbrev", "-z"], None)?).ok_or_else(unreadable)? {
            let path = |p: &[u8]| FilePath::new(p, &self.settings.scrub);
            let counts = stats.get(raw.path).copied().flatten();
            let kind = match raw.status {
                b'A' => ChangeKind::Added,
                b'D' => ChangeKind::Deleted,
                b'T' => ChangeKind::TypeChanged,
                b'R' => ChangeKind::Renamed { from: path(raw.from.ok_or_else(unreadable)?)? },
                b'M' if raw.same_content => ChangeKind::ModeChanged,
                b'M' => ChangeKind::Modified,
                _ => return Err(unreadable()),
            };
            let mode = |m: &str| (m != "000000").then(|| m.to_owned());
            files.push(FileChange {
                path: path(raw.path)?,
                existed_before: matches!(kind, ChangeKind::Added | ChangeKind::Renamed { .. })
                    && before.existed(raw.path),
                kind,
                old_mode: mode(raw.old_mode),
                new_mode: mode(raw.new_mode),
                insertions: counts.map_or(0, |c| c.0),
                deletions: counts.map_or(0, |c| c.1),
                binary: counts.is_none(),
            });
        }

        let mut paths = Vec::new();
        for file in &files {
            paths.push(&file.path);
            if let ChangeKind::Renamed { from } = &file.kind {
                paths.push(from);
            }
        }
        let mut hidden: u32 = paths.iter().map(|p| p.secrets_hidden()).sum();
        let mut hidden_by_repository: u32 = paths.iter().map(|p| p.hidden_by_repository()).sum();
        let format = ["--patch", "--unified=3", "--src-prefix=a/", "--dst-prefix=b/", "--diff-algorithm=default"];
        let patch = match compare(&format, Some(MAX_PATCH_BYTES)) {
            Err(Error::OutputTooLarge { .. }) => None,
            Err(e) => return Err(e),
            Ok(raw) => {
                let safe = make_safe(&raw, &paths, &self.settings.scrub)?;
                // Markers can make the text longer.
                (safe.text.len() <= MAX_PATCH_BYTES).then(|| {
                    hidden += safe.hidden;
                    hidden_by_repository += safe.hidden_by_repository;
                    Patch { raw, safe: safe.text }
                })
            }
        };
        let nested = file_paths(&nested, &self.settings)?;
        Ok(Diff { files, patch, secrets_hidden: hidden, hidden_by_repository, files_hash: hash, nested })
    }
}

fn unreadable() -> Error {
    Error::BadRepository("git printed a diff this program cannot read".into())
}

struct Raw<'a> {
    old_mode: &'a str,
    new_mode: &'a str,
    same_content: bool,
    status: u8,
    from: Option<&'a [u8]>,
    path: &'a [u8],
}

/// Parses `:<mode> <mode> <id> <id> <status>\0<path>\0`, with two paths after a rename.
fn parse_raw(out: &[u8]) -> Option<Vec<Raw<'_>>> {
    let mut parts = split_nul(out);
    let mut all = Vec::new();
    while let Some(head) = parts.next() {
        let fields: Vec<&str> = std::str::from_utf8(head).ok()?.strip_prefix(':')?.split(' ').collect();
        let [old_mode, new_mode, old, new, status] = fields[..] else { return None };
        let status = status.bytes().next()?;
        let from = if status == b'R' { Some(parts.next()?) } else { None };
        all.push(Raw { old_mode, new_mode, same_content: old == new, status, from, path: parts.next()? });
    }
    Some(all)
}

/// Lines added and removed by path. `None` for a binary file.
type Stats = HashMap<Vec<u8>, Option<(u32, u32)>>;

/// Parses `<added>\t<removed>\t<path>\0`, or `<added>\t<removed>\t\0<old>\0<new>\0` for a rename.
fn parse_numstat(out: &[u8]) -> Option<Stats> {
    let mut parts = out.split(|b| *b == 0);
    let mut all = HashMap::new();
    while let Some(head) = parts.next() {
        if head.is_empty() {
            continue;
        }
        let mut fields = head.splitn(3, |b| *b == b'\t');
        let mut number = || std::str::from_utf8(fields.next()?).ok();
        let (added, removed) = (number()?, number()?);
        let mut path = fields.next()?;
        if path.is_empty() {
            parts.next()?;
            path = parts.next()?;
        }
        let counts = match (added, removed) {
            ("-", "-") => None,
            (a, r) => Some((a.parse().ok()?, r.parse().ok()?)),
        };
        all.insert(path.to_vec(), counts);
    }
    Some(all)
}
