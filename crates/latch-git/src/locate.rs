//! Finds a working tree and reads the few things Latch needs from its
//! repository, without running git on it.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::{path, Error, IoContext};

const MAX_POINTER_BYTES: u64 = 16 * 1024;
const MAX_TEXT_BYTES: u64 = 1024 * 1024;
const MAX_INDEX_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct Located {
    /// Top of the working tree, with symbolic links resolved.
    pub top: PathBuf,
    /// This working tree's own git directory.
    pub git_dir: PathBuf,
    /// The directory shared by linked worktrees.
    pub common_dir: PathBuf,
}

pub(crate) fn locate(dir: &Path) -> Result<Located, Error> {
    let dir = dir.canonicalize().context("opening", dir)?;
    for top in dir.ancestors() {
        let dot_git = top.join(".git");
        let Ok(meta) = fs::metadata(&dot_git) else { continue };
        let git_dir = if meta.is_dir() {
            dot_git
        } else {
            let text = read_small(&dot_git, MAX_POINTER_BYTES)?.unwrap_or_default();
            let Some(target) = text.strip_prefix(b"gitdir: ") else { continue };
            top.join(pointer(target)?)
        };
        if !git_dir.join("HEAD").exists() {
            continue;
        }
        let common_dir = match read_small(&git_dir.join("commondir"), MAX_POINTER_BYTES)? {
            Some(target) => git_dir.join(pointer(&target)?),
            None => git_dir.clone(),
        };
        return Ok(Located { top: top.into(), git_dir, common_dir });
    }
    Err(Error::NotAWorkingTree(dir))
}

fn pointer(bytes: &[u8]) -> Result<PathBuf, Error> {
    let end = bytes.iter().rposition(|b| !matches!(b, b'\n' | b'\r')).map_or(0, |i| i + 1);
    path::os_path(&bytes[..end]).ok_or_else(|| Error::BadRepository("a path in it is not valid".into()))
}

impl Located {
    /// The repository's `info/exclude`.
    pub fn exclude(&self) -> Result<Vec<u8>, Error> {
        Ok(read_small(&self.common_dir.join("info/exclude"), MAX_TEXT_BYTES)?.unwrap_or_default())
    }

    /// The repository's `config`, unparsed.
    pub fn config(&self) -> Result<Vec<u8>, Error> {
        Ok(read_small(&self.common_dir.join("config"), MAX_TEXT_BYTES)?.unwrap_or_default())
    }

    /// The index and, when it is split, the shared parts it may refer to.
    /// `None` when nothing was ever added.
    pub fn index_files(&self) -> Result<Option<IndexFiles>, Error> {
        let Some(index) = read_small(&self.git_dir.join("index"), MAX_INDEX_BYTES)? else { return Ok(None) };
        let mut shared = Vec::new();
        for entry in fs::read_dir(&self.git_dir).context("reading", &self.git_dir)? {
            let entry = entry.context("reading", &self.git_dir)?;
            let name = entry.file_name();
            if name.to_str().is_some_and(|n| n.starts_with("sharedindex.")) {
                if let Some(bytes) = read_small(&entry.path(), MAX_INDEX_BYTES)? {
                    shared.push((name, bytes));
                }
            }
        }
        Ok(Some(IndexFiles { index, shared }))
    }
}

pub(crate) struct IndexFiles {
    pub index: Vec<u8>,
    pub shared: Vec<(std::ffi::OsString, Vec<u8>)>,
}

/// Reads a regular file of at most `limit` bytes. `None` when there is no such file.
pub(crate) fn read_small(file: &Path, limit: u64) -> Result<Option<Vec<u8>>, Error> {
    // Checked before opening, because opening a pipe would block.
    match fs::metadata(file) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(Error::BadRepository(format!("{} is not a regular file", file.display()))),
        Err(_) => return Ok(None),
    }
    let mut out = Vec::new();
    File::open(file).context("opening", file)?.take(limit + 1).read_to_end(&mut out).context("reading", file)?;
    if out.len() as u64 > limit {
        return Err(Error::BadRepository(format!("{} is larger than {limit} bytes", file.display())));
    }
    Ok(Some(out))
}
