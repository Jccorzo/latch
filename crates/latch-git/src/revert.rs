//! Puts the files of a reviewed diff back as they were.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::workspace::{changed, exclusive, file_paths, files_hash, parents_are_real, Entry};
use crate::{path, Error, FilePath, Snapshot, Workspace};

const LINK: &str = "120000";

/// What a revert did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevertReport {
    /// The files no longer match what was reviewed. Nothing was changed.
    Refused {
        /// Files that differ from the reviewed state. Empty when Latch has no
        /// record of a diff with the expected hash.
        moved: Vec<FilePath>,
    },
    /// The files were put back, except those in `failed`.
    Reverted {
        /// Id of a snapshot taken just before. To undo the revert, find it with
        /// [`Workspace::snapshot`] and revert to it.
        backup: String,
        /// Files written back.
        restored: Vec<FilePath>,
        /// Files the agent had added, now removed.
        removed: Vec<FilePath>,
        /// Files that are new in the diff but were there, ignored, before. They are untouched.
        left_in_place: Vec<FilePath>,
        /// Files that could not be put back, or changed while the revert ran. They are untouched.
        failed: Vec<FailedFile>,
    },
}

/// A file that a revert did not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedFile {
    /// Which file.
    pub path: FilePath,
    /// Why. It holds no path.
    pub reason: String,
}

impl Workspace {
    /// Puts back every file that changed since `before`, if the changes are
    /// still exactly those that `expected_files_hash` stands for.
    ///
    /// Files outside the diff are not touched, and neither is the user's index:
    /// what the agent staged stays staged. Directories the agent made stay, empty.
    ///
    /// Each file is compared once more just before it is changed. A write in the
    /// moment between that and the change cannot be noticed, so the agent should
    /// not be running.
    pub fn revert(&self, before: &Snapshot, expected_files_hash: &[u8; 32]) -> Result<RevertReport, Error> {
        let _lock = exclusive();
        let old = self.entries_of(before)?;
        let state = self.capture(&before.rules, Some(&old))?;
        let now = &state.entries;
        if files_hash(&old, now) != *expected_files_hash {
            let moved = match self.reviewed(expected_files_hash)? {
                Some(reviewed) => file_paths(changed(&reviewed, now), &self.settings)?,
                None => Vec::new(),
            };
            return Ok(RevertReport::Refused { moved });
        }

        let backup = self.record(&state, before.rules.clone())?;
        let paths = changed(&old, now);
        self.check_content(paths.iter().filter_map(|p| old.get(*p)))?;
        let top = self.top();
        let moved: Vec<_> = paths.iter().copied().filter(|p| !matches(top, p, now.get(*p))).collect();
        if !moved.is_empty() {
            return Ok(RevertReport::Refused { moved: file_paths(moved, &self.settings)? });
        }

        let (mut restored, mut removed, mut left_in_place, mut failed) = (vec![], vec![], vec![], vec![]);
        // Removals first: a file the agent added may be where a directory was.
        let (restore, remove): (Vec<_>, Vec<_>) = paths.into_iter().partition(|p| old.contains_key(*p));
        for raw in remove {
            let shown = FilePath::new(raw, &self.settings.scrub)?;
            if before.existed(raw) {
                left_in_place.push(shown);
                continue;
            }
            match remove_file(top, raw, &now[raw]) {
                Ok(()) => removed.push(shown),
                Err(e) => failed.push(FailedFile { path: shown, reason: e.to_string() }),
            }
        }
        for raw in restore {
            let shown = FilePath::new(raw, &self.settings.scrub)?;
            let entry = &old[raw];
            let limit = usize::try_from(self.settings.limits.max_total_bytes).unwrap_or(usize::MAX);
            let done = self
                .git()
                .args(["cat-file", "blob", &entry.id])
                .max_output(limit)
                .run()
                .map_err(|e| io::Error::other(e.to_string()))
                .and_then(|content| write_file(top, raw, now.get(raw), entry, &content));
            match done {
                Ok(()) => restored.push(shown),
                Err(e) => failed.push(FailedFile { path: shown, reason: e.to_string() }),
            }
        }
        Ok(RevertReport::Reverted { backup: backup.id().into(), restored, removed, left_in_place, failed })
    }

    /// Fails unless the shadow still has the content of every entry.
    fn check_content<'a>(&self, entries: impl Iterator<Item = &'a Entry>) -> Result<(), Error> {
        let ids: String = entries.map(|e| format!("{}\n", e.id)).collect();
        let out = self.git().args(["cat-file", "--batch-check"]).stdin(ids.into_bytes()).run()?;
        if String::from_utf8_lossy(&out).lines().any(|line| line.split(' ').nth(1) != Some("blob")) {
            return Err(Error::BadRepository("content of the snapshot is missing".into()));
        }
        Ok(())
    }
}

/// Whether the file on disk is `expected`. `None` means there is no file; a directory counts as none.
fn matches(top: &Path, raw: &[u8], expected: Option<&Entry>) -> bool {
    let Some(relative) = path::inside(raw) else { return false };
    let found = if parents_are_real(top, &relative) { read_entry(&top.join(relative)) } else { Ok(None) };
    found.is_ok_and(|found| found.as_ref() == expected)
}

/// Mode and blob id of a file, computed the way git does.
fn read_entry(file: &Path) -> io::Result<Option<Entry>> {
    let meta = match fs::symlink_metadata(file) {
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Ok(None),
        other => other?,
    };
    if meta.is_dir() {
        return Ok(None);
    }
    if meta.is_symlink() {
        let target = path::path_bytes(&fs::read_link(file)?);
        let mut hash = Sha256::new();
        hash.update(format!("blob {}\0", target.len()));
        hash.update(&target);
        return Ok(Some(Entry { mode: LINK.into(), id: hex::encode(hash.finalize()) }));
    }
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut hash = Sha256::new();
    hash.update(format!("blob {}\0", meta.len()));
    // If the size changes while reading, the id is wrong and nothing matches it.
    let mut from = File::open(file)?.take(meta.len().saturating_add(1));
    let mut buf = vec![0; 64 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hash.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let mode = if is_executable(&meta) { "100755" } else { "100644" };
    Ok(Some(Entry { mode: mode.into(), id: hex::encode(hash.finalize()) }))
}

fn changed_meanwhile() -> io::Error {
    io::Error::other("it changed while the revert ran")
}

fn remove_file(top: &Path, raw: &[u8], expected: &Entry) -> io::Result<()> {
    if !matches(top, raw, Some(expected)) {
        return Err(changed_meanwhile());
    }
    fs::remove_file(top.join(path::inside(raw).ok_or_else(changed_meanwhile)?))
}

/// Writes next to the target and renames, so the file is never half written and
/// a link at the target is replaced, not followed.
fn write_file(top: &Path, raw: &[u8], current: Option<&Entry>, wanted: &Entry, content: &[u8]) -> io::Result<()> {
    let relative = path::inside(raw).ok_or_else(|| io::Error::other("the path is not allowed"))?;
    let target = top.join(&relative);
    let parent = target.parent().ok_or_else(changed_meanwhile)?;
    let mut dirs: Vec<_> = relative.ancestors().skip(1).filter(|p| !p.as_os_str().is_empty()).collect();
    dirs.reverse();
    for dir in dirs.iter().map(|d| top.join(d)) {
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(io::Error::other("something else is where its directory was")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&dir)?,
            Err(e) => return Err(e),
        }
    }
    let temporary = parent.join(format!(".latch-{}", hex::encode(latch_crypto::keys::random_bytes::<8>())));
    let written = (|| {
        if wanted.mode == LINK {
            make_link(content, &temporary)?;
        } else {
            let mut file = File::create_new(&temporary)?;
            file.write_all(content)?;
            set_mode(&file, &target, wanted.mode == "100755")?;
            file.sync_all()?;
        }
        if !matches(top, raw, current) {
            return Err(changed_meanwhile());
        }
        if fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir()) {
            // The agent put a directory here. Its files are gone by now, unless
            // some were not part of the diff.
            if !only_empty_dirs(&target)? {
                return Err(io::Error::other("a directory with other files is in its place"));
            }
            remove_empty_dirs(&target)?;
        }
        fs::rename(&temporary, &target)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

fn only_empty_dirs(dir: &Path) -> io::Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() || !only_empty_dirs(&entry.path())? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `remove_dir` fails on a directory that is not empty, so no file can be lost.
fn remove_empty_dirs(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        remove_empty_dirs(&entry?.path())?;
    }
    fs::remove_dir(dir)
}

#[cfg(unix)]
fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    // Git looks at the owner's bit only.
    meta.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn is_executable(_: &fs::Metadata) -> bool {
    false
}

/// Keeps the permissions of the file that is replaced, apart from the executable bits.
#[cfg(unix)]
fn set_mode(file: &File, target: &Path, executable: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut mode = file.metadata()?.permissions().mode() & 0o777;
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.is_file() {
            mode = meta.permissions().mode() & 0o777;
        }
    }
    let mode = if executable { mode | 0o100 | (mode & 0o444) >> 2 } else { mode & !0o111 };
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_: &File, _: &Path, _: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn make_link(target: &[u8], at: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(path::os_path(target).ok_or_else(changed_meanwhile)?, at)
}

#[cfg(not(unix))]
fn make_link(_: &[u8], _: &Path) -> io::Result<()> {
    Err(io::Error::other("symbolic links cannot be restored on this system"))
}
