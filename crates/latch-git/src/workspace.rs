//! The shadow repository and the snapshots in it.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use latch_proto::encoding::{b64_decode, b64_encode, put_field, put_opt_field};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::exec::{find_git, Git};
use crate::locate::{locate, read_small, Located};
use crate::{path, Error, FilePath, IoContext, Settings};

/// Outranks every `.gitattributes`, so git sees raw bytes and no driver.
const ATTRIBUTES: &str =
    "* -text !eol !crlf -ident !filter !diff !merge !working-tree-encoding !whitespace !conflict-marker-size\n";

/// Shared by snapshots and diffs, exclusive for reverts and clean-up.
static LOCK: RwLock<()> = RwLock::new(());

pub(crate) fn shared() -> RwLockReadGuard<'static, ()> {
    LOCK.read().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn exclusive() -> RwLockWriteGuard<'static, ()> {
    LOCK.write().unwrap_or_else(|e| e.into_inner())
}

/// Mode and SHA-256 blob id of one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub mode: String,
    pub id: String,
}

pub(crate) type Entries = BTreeMap<Vec<u8>, Entry>;

/// The covered files of a working tree at one moment.
pub(crate) struct State {
    pub tree: String,
    pub entries: Entries,
    /// Nested repositories, without the trailing slash.
    pub nested: Vec<Vec<u8>>,
}

/// The state of a working tree at one moment. It is stored on disk and can be
/// found again with [`Workspace::snapshot`].
#[derive(Debug, Clone)]
pub struct Snapshot {
    id: String,
    pub(crate) workspace: String,
    pub(crate) tree: String,
    /// Ignore rules from outside the working tree, as they were.
    pub(crate) rules: Vec<u8>,
    /// Paths that existed but are not covered. One that ends in `/` stands for all below it.
    pub(crate) uncovered: Vec<Vec<u8>>,
    created_at_unix_ms: u64,
}

impl Snapshot {
    /// Name to keep and to pass to [`Workspace::snapshot`]. It says nothing about the content.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// When it was taken.
    pub fn created_at_unix_ms(&self) -> u64 {
        self.created_at_unix_ms
    }

    pub(crate) fn existed(&self, path: &[u8]) -> bool {
        self.uncovered.iter().any(|u| if u.ends_with(b"/") { path.starts_with(u) } else { path == u.as_slice() })
    }
}

/// How a snapshot is stored.
#[derive(Serialize, Deserialize)]
struct Record {
    version: u32,
    tree: String,
    rules: String,
    uncovered: Vec<String>,
    created_at_unix_ms: u64,
}

/// One working tree and its shadow repository.
#[derive(Debug, Clone)]
pub struct Workspace {
    pub(crate) located: Located,
    pub(crate) settings: Settings,
    program: PathBuf,
    /// Name of the shadow: a hash of the working tree's path.
    pub(crate) key: String,
    shadow: PathBuf,
}

impl Workspace {
    /// Opens the working tree that `repo_dir` is in, and creates its shadow
    /// repository if there is none.
    pub fn open(repo_dir: &Path, settings: Settings) -> Result<Self, Error> {
        let located = locate(repo_dir)?;
        let state = std::path::absolute(&settings.state_dir).context("opening", &settings.state_dir)?;
        // Checked on the nearest existing parent first, so that nothing is created inside the tree.
        let existing = state.ancestors().find_map(|p| p.canonicalize().ok());
        if existing.is_some_and(|p| p.starts_with(&located.top)) {
            return Err(Error::StateDirInside);
        }
        create_private_dir(&state)?;
        let state = state.canonicalize().context("opening", &state)?;
        let program = match &settings.git_program {
            Some(p) if p.is_absolute() => p.clone(),
            Some(_) => return Err(Error::GitNotFound),
            None => find_git(&std::env::var_os("PATH").unwrap_or_default(), &located.top)?,
        };
        let key = hex::encode(&Sha256::digest(path::path_bytes(&located.top))[..16]);
        let shadow = state.join(&key);
        create_private_dir(&shadow)?;
        for dir in ["snapshots", "reviews", "tmp"] {
            create_private_dir(&shadow.join(dir))?;
        }
        let git_dir = shadow.join("shadow.git");
        make_git_dir(&git_dir, "sha256")?;
        create_private_dir(&git_dir.join("info"))?;
        replace_file(&git_dir.join("info/attributes"), ATTRIBUTES.as_bytes())?;
        Ok(Self { located, settings, program, key, shadow })
    }

    /// Top of the working tree.
    pub fn top(&self) -> &Path {
        &self.located.top
    }

    /// Records the working tree as it is now.
    pub fn take_snapshot(&self) -> Result<Snapshot, Error> {
        let _lock = shared();
        let mut rules = self.global_ignore_rules()?;
        rules.push(b'\n');
        rules.extend(self.located.exclude()?);
        let state = self.capture(&rules, None)?;
        self.record(&state, rules)
    }

    /// Finds a snapshot by its id.
    pub fn snapshot(&self, id: &str) -> Result<Snapshot, Error> {
        let unknown = || Error::UnknownSnapshot(id.chars().take(64).collect());
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(unknown());
        }
        let file = self.shadow.join("snapshots").join(id);
        let bytes = match fs::read(&file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(unknown()),
            other => other.context("reading", &file)?,
        };
        let record: Record = serde_json::from_slice(&bytes).map_err(|_| unknown())?;
        if record.version != 1 {
            return Err(unknown());
        }
        let decode = |s: &String| b64_decode(s).map_err(|_| unknown());
        Ok(Snapshot {
            id: id.into(),
            workspace: self.key.clone(),
            tree: record.tree,
            rules: decode(&record.rules)?,
            uncovered: record.uncovered.iter().map(decode).collect::<Result<_, _>>()?,
            created_at_unix_ms: record.created_at_unix_ms,
        })
    }

    /// The files hash of the changes from `before` to now. The crate
    /// documentation says exactly what goes in. It differs from an earlier one
    /// if any covered file changed in between.
    pub fn files_hash(&self, before: &Snapshot) -> Result<[u8; 32], Error> {
        let _lock = shared();
        let old = self.entries_of(before)?;
        let now = self.capture(&before.rules, Some(&old))?;
        Ok(files_hash(&old, &now.entries))
    }

    /// Deletes snapshots and reverts' backups older than `age`, and the stored
    /// content that nothing else needs.
    pub fn forget_older_than(&self, age: Duration) -> Result<(), Error> {
        let _lock = exclusive();
        let limit = SystemTime::now().checked_sub(age).unwrap_or(UNIX_EPOCH);
        let mut trees = BTreeSet::new();
        for (dir, is_snapshot) in [("snapshots", true), ("reviews", false)] {
            let dir = self.shadow.join(dir);
            for entry in fs::read_dir(&dir).context("reading", &dir)? {
                let file = entry.context("reading", &dir)?.path();
                let modified = fs::metadata(&file).and_then(|m| m.modified()).context("reading", &file)?;
                if modified <= limit {
                    fs::remove_file(&file).context("deleting", &file)?;
                } else if is_snapshot {
                    if let Ok(s) = self.snapshot(&file.file_name().unwrap_or_default().to_string_lossy()) {
                        trees.insert(s.tree);
                    }
                } else {
                    trees.insert(fs::read_to_string(&file).context("reading", &file)?);
                }
            }
        }
        // Left over from a crash: nothing else runs while the lock is held.
        let tmp = self.shadow.join("tmp");
        fs::remove_dir_all(&tmp).context("deleting", &tmp)?;
        create_private_dir(&tmp)?;
        // It may name objects that are about to go.
        remove_if_there(&self.cached_index())?;
        // Beyond this the ids may not fit on a command line. The next call gets there.
        if trees.len() <= 10_000 {
            self.git().args(["prune", "--expire=now", "--"]).args(&trees).run()?;
        }
        Ok(())
    }

    /// A git command on the shadow repository and the user's files.
    pub(crate) fn git(&self) -> Git<'_> {
        self.git_in(&self.shadow.join("shadow.git")).worktree(&self.located.top)
    }

    fn git_in(&self, git_dir: &Path) -> Git<'_> {
        Git::new(&self.program, self.settings.limits.command_timeout, git_dir)
    }

    fn cached_index(&self) -> PathBuf {
        self.shadow.join("index")
    }

    /// Stores a snapshot of `state`.
    pub(crate) fn record(&self, state: &State, rules: Vec<u8>) -> Result<Snapshot, Error> {
        let mut uncovered = self.ignored(state, &rules)?;
        uncovered.extend(state.nested.iter().map(|n| [n, b"/".as_slice()].concat()));
        let id = hex::encode(latch_crypto::keys::random_bytes::<16>());
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
        let record = Record {
            version: 1,
            tree: state.tree.clone(),
            rules: b64_encode(&rules),
            uncovered: uncovered.iter().map(|u| b64_encode(u)).collect(),
            created_at_unix_ms: now,
        };
        let bytes = serde_json::to_vec(&record).expect("a record serialises");
        replace_file(&self.shadow.join("snapshots").join(&id), &bytes)?;
        Ok(Snapshot { id, workspace: self.key.clone(), tree: record.tree, rules, uncovered, created_at_unix_ms: now })
    }

    /// Remembers which tree a files hash stands for, so that a refused revert
    /// can say what moved.
    pub(crate) fn remember_review(&self, hash: &[u8; 32], tree: &str) -> Result<(), Error> {
        replace_file(&self.shadow.join("reviews").join(hex::encode(hash)), tree.as_bytes())
    }

    pub(crate) fn reviewed(&self, hash: &[u8; 32]) -> Result<Option<Entries>, Error> {
        match fs::read_to_string(self.shadow.join("reviews").join(hex::encode(hash))) {
            Ok(tree) => self.entries(&tree).map(Some),
            Err(_) => Ok(None),
        }
    }

    pub(crate) fn entries_of(&self, snapshot: &Snapshot) -> Result<Entries, Error> {
        if snapshot.workspace != self.key {
            return Err(Error::UnknownSnapshot(snapshot.id.clone()));
        }
        self.entries(&snapshot.tree)
    }

    fn entries(&self, tree: &str) -> Result<Entries, Error> {
        // `<mode> <type> <id>\t<path>`
        parse_entries(&self.git().args(["ls-tree", "-r", "-z", "--full-tree", tree]).run()?, 2)
    }

    /// Records the covered files. With `before`, every file in it is covered,
    /// whatever the ignore rules say now.
    pub(crate) fn capture(&self, rules: &[u8], before: Option<&Entries>) -> Result<State, Error> {
        let cached = self.cached_index();
        match self.capture_with(rules, before, cached.exists().then_some(&cached)) {
            // The cache may be damaged. Everything can be done without it.
            Err(Error::Git { .. }) if cached.exists() => {
                remove_if_there(&cached)?;
                self.capture_with(rules, before, None)
            }
            other => other,
        }
    }

    fn capture_with(&self, rules: &[u8], before: Option<&Entries>, cache: Option<&PathBuf>) -> Result<State, Error> {
        let scratch = Scratch::new(&self.shadow.join("tmp"))?;
        let index = scratch.0.join("index");
        let git = || self.git().index(&index);

        // Files that count even if they are ignored.
        let mut named = self.tracked(&scratch)?;
        named.extend(before.into_iter().flat_map(|b| b.keys().cloned()));
        let mut disk = Disk::new(self);
        let mut wanted = disk.present(named)?;

        if let Some(cache) = cache {
            // Git trusts an entry's times only if they are older than the index
            // file, so the copy must keep the time of the original.
            let time = fs::metadata(cache).and_then(|m| m.modified()).context("reading", cache)?;
            fs::copy(cache, &index).context("copying", cache)?;
            fs::File::options()
                .write(true)
                .open(&index)
                .and_then(|f| f.set_modified(time))
                .context("copying", &index)?;
            // What is left in the index decides what git calls untracked, so
            // the result must not depend on what was cached.
            let old = git().args(["ls-files", "-z"]).run()?;
            let stale: Vec<_> = split_nul(&old).filter(|p| !wanted.contains(*p)).collect();
            if !stale.is_empty() {
                git().args(["update-index", "--force-remove", "-z", "--stdin"]).stdin(join_nul(stale)).run()?;
            }
        }
        let add = |paths: &BTreeSet<Vec<u8>>| {
            // With `--remove`, a file that has gone in the meantime is not an error.
            let args = ["update-index", "--add", "--remove", "--replace", "-z", "--stdin"];
            git().args(args).stdin(join_nul(paths.iter().map(Vec::as_slice))).run()
        };
        add(&wanted)?;

        let mut nested = Vec::new();
        let mut untracked = Vec::new();
        for path in split_nul(&self.untracked(&index, rules, &scratch, &[])?) {
            match path.strip_suffix(b"/") {
                Some(repo) => nested.push(repo.to_vec()),
                None => untracked.push(path.to_vec()),
            }
        }
        let untracked = disk.present(untracked)?;
        add(&untracked)?;
        wanted.extend(untracked);

        // `<mode> <id> <stage>\t<path>`
        let entries = parse_entries(&git().args(["ls-files", "-s", "-z"]).run()?, 1)?;
        // Git skips a path it finds unsafe and only prints a warning.
        for path in wanted.iter().filter(|p| !entries.contains_key(*p)) {
            if disk.is_present(path) {
                return Err(Error::UnsupportedPath(String::from_utf8_lossy(path).into_owned()));
            }
        }
        let tree = String::from_utf8_lossy(&git().args(["write-tree"]).run()?).trim().to_owned();
        if index.exists() {
            fs::rename(&index, self.cached_index()).context("saving", &index)?;
        }
        Ok(State { tree, entries, nested })
    }

    /// Names in the user's index, from a copy of it.
    fn tracked(&self, scratch: &Scratch) -> Result<Vec<Vec<u8>>, Error> {
        let Some(files) = self.located.index_files()? else { return Ok(Vec::new()) };
        let config = self.located.config()?;
        let reader = scratch.0.join("reader.git");
        let mut format = "sha1";
        if config.to_ascii_lowercase().windows(12).any(|w| w == b"objectformat") {
            make_git_dir(&reader, format)?;
            let copy = scratch.0.join("user-config");
            fs::write(&copy, &config).context("writing", &copy)?;
            let out = self
                .git_in(&reader)
                .args(["config", "--no-includes", "--file"])
                .args([&copy])
                .args(["--get", "extensions.objectFormat"])
                .run_any()?;
            if out.stdout.trim_ascii().eq_ignore_ascii_case(b"sha256") {
                format = "sha256";
            }
        }
        make_git_dir(&reader, format)?;
        for (name, bytes) in &files.shared {
            let copy = reader.join(name);
            fs::write(&copy, bytes).context("writing", &copy)?;
        }
        let copy = scratch.0.join("user-index");
        fs::write(&copy, &files.index).context("writing", &copy)?;
        let mut git = self.git_in(&reader).index(&copy).args(["ls-files", "-s", "-z"]);
        // A sparse index is expanded with tree objects from the user's store.
        let objects = self.located.common_dir.join("objects");
        if !path::path_bytes(&objects).iter().any(|b| matches!(b, b':' | b';' | b'"' | b'\n')) {
            git = git.env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &objects);
        }
        let out = git.run()?;
        // Submodules are directories on disk, so `Disk::present` drops them.
        Ok(split_nul(&out)
            .filter_map(|line| line.iter().position(|b| *b == b'\t').map(|tab| line[tab + 1..].to_vec()))
            .collect())
    }

    /// `git ls-files --others` with the ignore files in the tree and `rules`.
    fn untracked(&self, index: &Path, rules: &[u8], scratch: &Scratch, extra: &[&str]) -> Result<Vec<u8>, Error> {
        let file = scratch.0.join("ignore");
        fs::write(&file, rules).context("writing", &file)?;
        let mut from = std::ffi::OsString::from("--exclude-from=");
        from.push(&file);
        self.git()
            .index(index)
            .args(["ls-files", "--others", "-z", "--exclude-per-directory=.gitignore"])
            .args([from])
            .args(extra)
            .run()
    }

    /// Ignored files that exist, with a directory that is ignored as a whole as one entry.
    fn ignored(&self, state: &State, rules: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let scratch = Scratch::new(&self.shadow.join("tmp"))?;
        let index = scratch.0.join("index");
        self.git().index(&index).args(["read-tree", &state.tree]).run()?;
        let out = self.untracked(&index, rules, &scratch, &["--ignored", "--directory"])?;
        let all: BTreeSet<&[u8]> = split_nul(&out).collect();
        // Git also lists a directory that merely holds nothing but ignored
        // files, and then the files too. Such a directory is not ignored.
        Ok(all
            .iter()
            .filter(|p| {
                let mut below = all.range::<[u8], _>((std::ops::Bound::Excluded(**p), std::ops::Bound::Unbounded));
                !(p.ends_with(b"/") && below.next().is_some_and(|next| next.starts_with(p)))
            })
            .map(|p| p.to_vec())
            .collect())
    }

    /// The user's global ignore file. This is the one place that reads the
    /// user's own git configuration.
    fn global_ignore_rules(&self) -> Result<Vec<u8>, Error> {
        let Some(home) = &self.settings.home else { return Ok(Vec::new()) };
        let xdg = self.settings.xdg_config_home.clone().unwrap_or_else(|| home.join(".config"));
        let mut file = xdg.join("git/ignore");
        let configs = [xdg.join("git/config"), home.join(".gitconfig")];
        for config in configs.iter().filter(|c| c.is_file()) {
            let out = self
                .git_in(&self.shadow.join("shadow.git"))
                .env("HOME", home)
                .args(["config", "--includes", "--file"])
                .args([config])
                .args(["--path", "-z", "--get", "core.excludesFile"])
                .run_any()?;
            if out.code == Some(0) {
                file = path::os_path(out.stdout.strip_suffix(b"\0").unwrap_or(&out.stdout)).unwrap_or(file);
            }
        }
        // `core.excludesFile` is set to the null device by people who want none.
        if !file.is_absolute() || !file.is_file() {
            return Ok(Vec::new());
        }
        Ok(read_small(&file, 1024 * 1024)?.unwrap_or_default())
    }
}

/// Looks at files on disk and counts them against the limits.
struct Disk<'a> {
    workspace: &'a Workspace,
    files: usize,
    bytes: u64,
    /// Directories known to be real ones, not links.
    real_dirs: HashSet<PathBuf>,
}

impl<'a> Disk<'a> {
    fn new(workspace: &'a Workspace) -> Self {
        Self { workspace, files: 0, bytes: 0, real_dirs: HashSet::new() }
    }

    /// Those paths that are a regular file or a link now.
    fn present(&mut self, paths: Vec<Vec<u8>>) -> Result<BTreeSet<Vec<u8>>, Error> {
        let limits = &self.workspace.settings.limits;
        let mut out = BTreeSet::new();
        for path in paths {
            let Some(size) = self.size(&path) else { continue };
            if !out.insert(path) {
                continue;
            }
            self.files += 1;
            self.bytes = self.bytes.saturating_add(size);
            if self.files > limits.max_files {
                return Err(Error::TooManyFiles { limit: limits.max_files });
            }
            if self.bytes > limits.max_total_bytes {
                return Err(Error::TooLarge { limit: limits.max_total_bytes });
            }
        }
        Ok(out)
    }

    fn is_present(&mut self, path: &[u8]) -> bool {
        self.size(path).is_some()
    }

    fn size(&mut self, path: &[u8]) -> Option<u64> {
        let relative = path::inside(path)?;
        let top = &self.workspace.located.top;
        let parent = relative.parent()?;
        if !self.real_dirs.contains(parent) {
            if !parents_are_real(top, &relative) {
                return None;
            }
            self.real_dirs.insert(parent.into());
        }
        let meta = fs::symlink_metadata(top.join(relative)).ok()?;
        (meta.is_file() || meta.is_symlink()).then_some(meta.len())
    }
}

/// Whether every directory above `relative` is a directory and not a link.
pub(crate) fn parents_are_real(top: &Path, relative: &Path) -> bool {
    relative
        .ancestors()
        .skip(1)
        .take_while(|p| !p.as_os_str().is_empty())
        .all(|p| fs::symlink_metadata(top.join(p)).is_ok_and(|m| m.is_dir()))
}

/// Hash that binds a decision to the changed files. The crate documentation specifies it.
pub(crate) fn files_hash(before: &Entries, after: &Entries) -> [u8; 32] {
    let mut input = b"latch/v0/files\0".to_vec();
    for path in changed(before, after) {
        put_field(&mut input, path);
        for side in [before.get(path), after.get(path)] {
            put_opt_field(&mut input, side.map(|e| e.mode.as_bytes()));
            put_opt_field(&mut input, side.map(|e| e.id.as_bytes()));
        }
    }
    Sha256::digest(&input).into()
}

/// Paths whose entry differs, in order.
pub(crate) fn changed<'a>(a: &'a Entries, b: &'a Entries) -> BTreeSet<&'a Vec<u8>> {
    a.keys().chain(b.keys()).filter(|p| a.get(*p) != b.get(*p)).collect()
}

/// Parses `<mode> ... \t<path>` records. `id_field` is where the id is.
fn parse_entries(out: &[u8], id_field: usize) -> Result<Entries, Error> {
    split_nul(out)
        .map(|line| {
            let tab = line.iter().position(|b| *b == b'\t')?;
            let head = std::str::from_utf8(&line[..tab]).ok()?;
            let fields: Vec<&str> = head.split(' ').collect();
            let entry = Entry { mode: (*fields.first()?).into(), id: (*fields.get(id_field)?).into() };
            Some((line[tab + 1..].to_vec(), entry))
        })
        .collect::<Option<_>>()
        .ok_or_else(|| Error::BadRepository("git printed a list this program cannot read".into()))
}

pub(crate) fn split_nul(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split(|b| *b == 0).filter(|p| !p.is_empty())
}

fn join_nul<'a>(paths: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    paths.into_iter().flat_map(|p| p.iter().copied().chain([0])).collect()
}

/// A new directory that goes away again.
struct Scratch(PathBuf);

impl Scratch {
    fn new(parent: &Path) -> Result<Self, Error> {
        let dir = parent.join(hex::encode(latch_crypto::keys::random_bytes::<8>()));
        create_private_dir(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // What stays behind is removed by `forget_older_than`.
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes the four things that make a bare repository. `git init` could copy
/// hooks from a template directory; this cannot.
fn make_git_dir(dir: &Path, format: &str) -> Result<(), Error> {
    for sub in ["objects", "refs"] {
        create_private_dir(&dir.join(sub))?;
    }
    let config = if format == "sha1" {
        "[core]\n\trepositoryformatversion = 0\n\tbare = true\n".to_owned()
    } else {
        format!("[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = {format}\n")
    };
    replace_file(&dir.join("config"), config.as_bytes())?;
    replace_file(&dir.join("HEAD"), b"ref: refs/heads/none\n")
}

fn create_private_dir(dir: &Path) -> Result<(), Error> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).context("creating", dir)
}

/// Writes a file so that a reader sees the old or the new content, never a part.
fn replace_file(file: &Path, bytes: &[u8]) -> Result<(), Error> {
    if fs::read(file).is_ok_and(|old| old == bytes) {
        // Counts as new for `forget_older_than`.
        return fs::File::options()
            .write(true)
            .open(file)
            .and_then(|f| f.set_modified(SystemTime::now()))
            .context("writing", file);
    }
    let mut name = file.file_name().expect("a file has a name").to_owned();
    name.push(format!(".{}.tmp", hex::encode(latch_crypto::keys::random_bytes::<8>())));
    let tmp = file.with_file_name(name);
    let written = fs::File::create_new(&tmp).and_then(|mut f| f.write_all(bytes)).and_then(|()| fs::rename(&tmp, file));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written.context("writing", file)
}

fn remove_if_there(file: &Path) -> Result<(), Error> {
    match fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).context("deleting", file),
        _ => Ok(()),
    }
}

/// The scrubbed form of each path.
pub(crate) fn file_paths<'a>(
    paths: impl IntoIterator<Item = &'a Vec<u8>>,
    settings: &Settings,
) -> Result<Vec<FilePath>, Error> {
    paths.into_iter().map(|p| FilePath::new(p, &settings.scrub)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(mode: &str, id: &str) -> Entry {
        Entry { mode: mode.into(), id: id.into() }
    }

    /// The documented input, built by hand, so that a change of format is noticed.
    #[test]
    fn files_hash_input_is_as_documented() {
        let before = Entries::from([
            (b"b".to_vec(), entry("100644", "11")),
            (b"gone".to_vec(), entry("100644", "22")),
            (b"same".to_vec(), entry("100644", "33")),
        ]);
        let after = Entries::from([
            (b"b".to_vec(), entry("100755", "11")),
            (b"a".to_vec(), entry("120000", "44")),
            (b"same".to_vec(), entry("100644", "33")),
        ]);
        let mut input = b"latch/v0/files\0".to_vec();
        input.extend(b"\0\0\0\x01a\xff\xff\xff\xff\xff\xff\xff\xff\0\0\0\x06120000\0\0\0\x0244");
        input.extend(b"\0\0\0\x01b\0\0\0\x06100644\0\0\0\x0211\0\0\0\x06100755\0\0\0\x0211");
        input.extend(b"\0\0\0\x04gone\0\0\0\x06100644\0\0\0\x0222\xff\xff\xff\xff\xff\xff\xff\xff");
        assert_eq!(files_hash(&before, &after), <[u8; 32]>::from(Sha256::digest(&input)));
    }
}
