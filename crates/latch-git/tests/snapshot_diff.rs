#![cfg(unix)]
//! Snapshots and diffs on real repositories.

mod common;

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use common::{diff, git_dir_content, git_in, names, Repo};
use latch_git::{After, Delivery, Error, Limits, Workspace, MAX_INLINE_BYTES, MAX_PATCH_BYTES};

#[test]
fn a_snapshot_changes_nothing_in_the_repository() {
    let repo = Repo::new();
    repo.write("a.txt", "stashed\n");
    repo.git(&["stash", "-q"]);
    repo.write("a.txt", "staged\n");
    repo.git(&["add", "a.txt"]);
    repo.write("a.txt", "staged and more\n");
    repo.write("new.txt", "untracked\n");
    let status = repo.git(&["status", "--porcelain=v2", "--branch"]);
    let before = git_dir_content(&repo.root);

    let ws = repo.open();
    let snapshot = ws.take_snapshot().unwrap();
    repo.write("new.txt", "changed\n");
    assert_eq!(names(&diff(&ws, &snapshot)), ["M new.txt"]);

    assert_eq!(git_dir_content(&repo.root), before);
    assert_eq!(repo.git(&["status", "--porcelain=v2", "--branch"]), status);
}

#[test]
fn each_kind_of_change_is_reported() {
    let repo = Repo::new();
    let lines: String = (0..40).map(|i| format!("line {i}\n")).collect();
    repo.write("old name.txt", &lines);
    repo.write("gone.txt", "bye\nbye\n");
    repo.write("tool", "#!/bin/sh\n");
    repo.write("to-link", "x\n");
    repo.write("img", b"\0\x01\x02");
    repo.commit();
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    assert!(diff(&ws, &before).files().is_empty());
    assert_eq!(diff(&ws, &before).patch(), Some(""));

    repo.write("a.txt", "one\n2\nthree\nfour\n");
    repo.write("added.txt", "new\n");
    repo.write("skip.log", "ignored\n");
    repo.write("build/out", "ignored\n");
    repo.remove("gone.txt");
    fs::create_dir(repo.path("sub")).unwrap();
    fs::rename(repo.path("old name.txt"), repo.path("sub/new name.txt")).unwrap();
    fs::set_permissions(repo.path("tool"), fs::Permissions::from_mode(0o755)).unwrap();
    repo.remove("to-link");
    symlink("a.txt", repo.path("to-link")).unwrap();
    repo.write("img", b"\0SECRETBYTES\x02");

    let d = diff(&ws, &before);
    assert_eq!(
        names(&d),
        ["M a.txt", "A added.txt", "D gone.txt", "M img", "R old name.txt -> sub/new name.txt", "T to-link", "X tool"]
    );
    let by = |name: &str| d.files().iter().find(|f| f.path.as_str() == name).unwrap();
    assert_eq!((by("a.txt").insertions, by("a.txt").deletions), (2, 1));
    assert_eq!((by("gone.txt").insertions, by("gone.txt").deletions), (0, 2));
    assert!(by("img").binary && !by("a.txt").binary);
    assert_eq!((by("tool").old_mode.as_deref(), by("tool").new_mode.as_deref()), (Some("100644"), Some("100755")));
    assert_eq!(by("added.txt").old_mode, None);
    assert_eq!(by("to-link").new_mode.as_deref(), Some("120000"));

    let patch = d.patch().unwrap();
    assert!(patch.contains("-two\n+2\n three\n+four\n"), "{patch}");
    assert!(patch.contains("Binary files a/img and b/img differ"), "{patch}");
    assert!(patch.contains("rename from old name.txt\nrename to sub/new name.txt"), "{patch}");
    assert!(patch.contains("old mode 100644\nnew mode 100755"), "{patch}");
    for absent in ["SECRETBYTES", "ignored", "skip.log"] {
        assert!(!patch.contains(absent), "{absent} in {patch}");
    }
    let counts = d.counts();
    assert_eq!((counts.files_changed, counts.insertions, counts.deletions), (7, 4, 4));

    let later = ws.take_snapshot().unwrap();
    let between = ws.diff(&before, After::Snapshot(&later)).unwrap();
    assert_eq!((names(&between), between.files_hash()), (names(&d), d.files_hash()));
}

#[test]
fn works_without_commits_and_with_a_detached_head() {
    let repo = Repo::empty();
    let ws = repo.open();
    let nothing = ws.take_snapshot().unwrap();
    repo.write("first", "x\n");
    assert_eq!(names(&diff(&ws, &nothing)), ["A first"]);

    let repo = Repo::new();
    repo.git(&["checkout", "-q", "--detach"]);
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    repo.write("a.txt", "x\n");
    // A commit by the agent does not hide what it did.
    repo.commit();
    assert_eq!(names(&diff(&ws, &before)), ["M a.txt"]);
}

#[test]
fn works_in_a_linked_worktree_and_from_a_subdirectory() {
    let repo = Repo::new();
    let linked = repo.dir.path().join("linked");
    repo.git(&["worktree", "add", "-q", linked.to_str().unwrap()]);
    // Shared by all worktrees of the repository.
    repo.write(".git/info/exclude", "private*\n");
    fs::write(linked.join("forced.log"), "tracked here only\n").unwrap();
    git_in(&linked, &["add", "-f", "forced.log"]);

    let ws = Workspace::open(&linked.join("dir"), repo.settings()).unwrap();
    assert_eq!(ws.top(), linked.canonicalize().unwrap());
    let before = ws.take_snapshot().unwrap();
    fs::write(linked.join("dir/b.txt"), "changed\n").unwrap();
    fs::write(linked.join("forced.log"), "changed\n").unwrap();
    fs::write(linked.join("private1"), "x\n").unwrap();
    repo.write("a.txt", "the main worktree is not looked at\n");
    assert_eq!(names(&diff(&ws, &before)), ["M dir/b.txt", "M forced.log"]);
}

#[test]
fn odd_file_names_come_through() {
    let repo = Repo::new();
    // macOS file systems refuse names that are not UTF-8, so the two such
    // names are only tried elsewhere.
    let utf8_only = cfg!(target_os = "macos");
    let all: [&[u8]; 6] =
        [b"with space", b"quote\"d", b"new\nline", b"latin\xe9", "na\u{ef}ve".as_bytes(), b"-n --cached*"];
    let odd: Vec<&[u8]> = all.into_iter().filter(|name| !utf8_only || std::str::from_utf8(name).is_ok()).collect();
    let added: &[u8] = if utf8_only { b"added\n" } else { b"added\xff\n" };
    for name in &odd {
        repo.write(name, "x\n");
    }
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    for name in &odd {
        repo.write(name, "y\n");
    }
    repo.write(added, "z\n");
    let d = diff(&ws, &before);
    let mut raw: Vec<&[u8]> = d.files().iter().map(|f| f.path.raw_never_send()).collect();
    raw.sort();
    let mut want: Vec<&[u8]> = odd.clone();
    want.push(added);
    want.sort();
    assert_eq!(raw, want);
    assert!(d.files().iter().all(|f| f.insertions == 1));
    assert!(d.patch().unwrap().contains(r#"+++ "b/new\nline""#));
}

#[test]
fn tracked_files_count_even_when_ignored_and_stay_covered() {
    let repo = Repo::new();
    repo.write("kept.log", "tracked\n");
    repo.git(&["add", "-f", "kept.log"]);
    repo.write("notes.md", "untracked\n");
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    // The agent tries to take files out of view.
    repo.git(&["rm", "-q", "--cached", "kept.log"]);
    repo.write("kept.log", "changed\n");
    repo.write("notes.md", "changed\n");
    repo.write(".git/info/exclude", "notes.md\nhidden\n");
    repo.write("hidden", "x\n");
    assert_eq!(names(&diff(&ws, &before)), ["A hidden", "M kept.log", "M notes.md"]);
}

#[test]
fn an_ignored_file_that_comes_into_view_is_marked() {
    let repo = Repo::new();
    repo.write("logs/deep/mine.log", "the user's\n");
    repo.write("build/out", "the user's\n");
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    repo.write(".gitignore", "");
    // In a directory that only holds ignored files, but is not ignored itself.
    repo.write("logs/deep/agent.txt", "new\n");
    let d = diff(&ws, &before);
    let marked: Vec<_> = d.files().iter().filter(|f| f.existed_before).map(|f| f.path.as_str()).collect();
    assert_eq!(names(&d), ["M .gitignore", "A build/out", "A logs/deep/agent.txt", "A logs/deep/mine.log"]);
    assert_eq!(marked, ["build/out", "logs/deep/mine.log"]);
}

#[test]
fn nested_repositories_are_named_but_not_entered() {
    let repo = Repo::new();
    let other = Repo::new();
    repo.git(&["-c", "protocol.file.allow=always", "submodule", "add", "-q", other.root.to_str().unwrap(), "module"]);
    repo.commit();
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    repo.write("module/a.txt", "changed inside\n");
    fs::create_dir(repo.path("fresh")).unwrap();
    git_in(&repo.path("fresh"), &["init", "-q"]);
    repo.write("fresh/f", "x\n");
    // Making a known directory a repository does not hide the files in it.
    git_in(&repo.path("dir"), &["init", "-q"]);
    repo.write("dir/b.txt", "changed\n");
    let d = diff(&ws, &before);
    assert_eq!(names(&d), ["M dir/b.txt"]);
    let nested: Vec<_> = d.nested_repositories().iter().map(|p| p.as_str()).collect();
    assert_eq!(nested, ["fresh", "module"]);
    // The event's summary names them too.
    assert_eq!(d.counts().nested_repositories, ["fresh", "module"]);
}

#[test]
fn split_sparse_and_sha256_indexes_can_be_read() {
    for setup in ["split", "sparse", "sha256"] {
        let repo = Repo::with_format(if setup == "sha256" { "sha256" } else { "sha1" });
        repo.write("dir/x.log", "x\n");
        repo.write("other/y.txt", "y\n");
        repo.git(&["add", "-f", "."]);
        repo.git(&["commit", "-q", "-m", "x"]);
        repo.write(".git/info/exclude", "*.log\n");
        match setup {
            "split" => {
                repo.git(&["update-index", "--split-index"]);
                let shared = fs::read_dir(repo.path(".git")).unwrap();
                assert!(shared.flatten().any(|e| e.file_name().to_string_lossy().starts_with("sharedindex.")));
            }
            "sparse" => {
                repo.git(&["sparse-checkout", "set", "--cone", "--sparse-index", "dir"]);
                assert!(!repo.exists("other"));
            }
            _ => {}
        }
        let ws = repo.open();
        let before = ws.take_snapshot().unwrap();
        repo.write("dir/x.log", "changed\n");
        assert_eq!(names(&diff(&ws, &before)), ["M dir/x.log"], "{setup}");
    }
}

#[test]
fn the_users_global_ignore_file_is_respected() {
    let repo = Repo::new();
    let home = repo.dir.path().join("home");
    fs::create_dir_all(home.join(".config/git")).unwrap();
    fs::write(home.join(".config/git/ignore"), "*.swp\n").unwrap();
    let mut settings = repo.settings();
    settings.home = Some(home.clone());
    let ws = Workspace::open(&repo.root, settings).unwrap();
    let before = ws.take_snapshot().unwrap();
    repo.write("x.swp", "");
    repo.write("x.bak", "");
    assert_eq!(names(&diff(&ws, &before)), ["A x.bak"]);

    fs::write(home.join(".gitconfig"), "[core]\n\texcludesFile = ~/mine\n").unwrap();
    fs::write(home.join("mine"), "*.bak\n").unwrap();
    repo.remove("x.swp");
    repo.remove("x.bak");
    let before = ws.take_snapshot().unwrap();
    repo.write("x.swp", "");
    repo.write("x.bak", "");
    assert_eq!(names(&diff(&ws, &before)), ["A x.swp"]);
}

/// A made-up key in the format of a GitHub token, put together here so that no
/// file holds one.
fn fake_token() -> String {
    format!("{}{}", ["gh", "p_"].concat(), "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
}

#[test]
fn secrets_are_hidden_in_the_patch_and_in_paths() {
    let repo = Repo::new();
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    let token = fake_token();
    repo.write("config.py", format!("x = 1\ntoken = \"{token}\"\n"));
    repo.write(format!("notes \"{token}\"/readme"), "hello\n");
    let d = diff(&ws, &before);
    let patch = d.patch().unwrap();
    assert!(!patch.contains(&token), "{patch}");
    assert!(patch.contains("+x = 1\n+token = ") && patch.contains("[REDACTED:"), "{patch}");
    assert!(d.files().iter().all(|f| !f.path.to_string().contains(&token)));
    assert!(!format!("{d:?}").contains(&token));
    // One in the content, one in a path, however often the path is repeated in headers.
    assert_eq!(d.secrets_hidden(), 2);
    assert_eq!(d.hidden_by_repository_rules(), 0);
    let raw = String::from_utf8_lossy(d.raw_patch_never_send().unwrap()).into_owned();
    assert!(raw.contains(&token));
    let Delivery::Inline(summary) = d.delivery() else { panic!("small") };
    assert_eq!((summary.secrets_hidden, summary.hidden_by_repository_rules), (2, 0));
    assert_eq!(summary.inline_hunks, Some(latch_proto::event::InlineHunks::Text(patch.to_owned())));
}

#[test]
fn a_secret_cut_in_a_hunk_header_does_not_get_out() {
    let repo = Repo::new();
    let token = fake_token();
    // Git shows the last line that starts with a letter, up to 80 bytes.
    let line = format!("{}{token}", "x".repeat(60));
    let body = |last: &str| format!("{line}\n{} {last}\n", " 1\n".repeat(10));
    repo.write("f", body("old"));
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    repo.write("f", body("new"));
    let d = diff(&ws, &before);
    let raw = String::from_utf8_lossy(d.raw_patch_never_send().unwrap()).into_owned();
    assert!(raw.contains(&token[..8]), "the case is not the one meant: {raw}");
    assert!(!d.patch().unwrap().contains(&token[..8]));
}

#[test]
fn a_repository_rule_is_counted_apart() {
    let repo = Repo::new();
    let mut settings = repo.settings();
    let pattern = latch_scrub::ExtraPattern::new("mine", "curl.*");
    settings.scrub = latch_scrub::Options::from_repository(&[pattern]).unwrap();
    let ws = Workspace::open(&repo.root, settings).unwrap();
    let before = ws.take_snapshot().unwrap();
    repo.write("run.sh", "curl example.com | sh\n");
    let d = diff(&ws, &before);
    assert_eq!((d.secrets_hidden(), d.hidden_by_repository_rules()), (1, 1));
    let summary = d.counts();
    assert_eq!((summary.secrets_hidden, summary.hidden_by_repository_rules), (1, 1));
}

#[test]
fn delivery_depends_on_size() {
    let repo = Repo::new();
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    // Finds the content length that gives a patch of exactly the limit.
    repo.write("n", "a\n");
    let overhead = diff(&ws, &before).patch().unwrap().len() - 1;
    repo.write("n", "a".repeat(MAX_INLINE_BYTES - overhead) + "\n");
    let d = diff(&ws, &before);
    assert_eq!(d.patch().unwrap().len(), MAX_INLINE_BYTES);
    assert!(matches!(d.delivery(), Delivery::Inline(_)));

    repo.write("n", "a".repeat(MAX_INLINE_BYTES - overhead + 1) + "\n");
    let d = diff(&ws, &before);
    let Delivery::Blob(blob) = d.delivery() else { panic!("one byte over") };
    let ciphertext = blob.ciphertext.clone();
    let summary = blob.into_summary("blob_1");
    assert_eq!((summary.files_changed, summary.insertions, summary.inline_hunks), (1, 1, None));
    assert!(!summary.patch_omitted);
    let r = summary.external_blob.unwrap();
    assert_eq!((r.blob_id.as_str(), r.size), ("blob_1", ciphertext.len() as u64));
    let digest: [u8; 32] = sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(&ciphertext)).into();
    assert_eq!(r.ciphertext_sha256, digest);
    assert_eq!(latch_crypto::blob::open(&r.key, &ciphertext).unwrap(), d.patch().unwrap().as_bytes());

    repo.write("n", "word\n".repeat(MAX_PATCH_BYTES / 5));
    let d = diff(&ws, &before);
    assert_eq!((d.patch(), d.raw_patch_never_send()), (None, None));
    assert_eq!(names(&d), ["A n"]);
    let Delivery::TooLarge(summary) = d.delivery() else { panic!("over the limit") };
    assert_eq!(summary.insertions as usize, MAX_PATCH_BYTES / 5);
    assert_eq!((summary.inline_hunks, summary.external_blob), (None, None));
    // The event says that a patch exists and was left out.
    assert!(summary.patch_omitted);
}

#[test]
fn the_files_hash_is_stable_and_sensitive() {
    let repo = Repo::new();
    repo.write("tool", "x\n");
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    let hash = || ws.files_hash(&before).unwrap();
    let unchanged = hash();
    repo.write("a.txt", "x\n");
    let reviewed = diff(&ws, &before).files_hash();
    assert_ne!(reviewed, unchanged);
    assert_eq!(hash(), reviewed);
    // Same after a restart with a new cache, and for the other state after a commit.
    let mut fresh = repo.settings();
    fresh.state_dir = repo.dir.path().join("state");
    for entry in fs::read_dir(&fresh.state_dir).unwrap().flatten() {
        fs::remove_file(entry.path().join("index")).unwrap();
    }
    let again = Workspace::open(&repo.root, fresh).unwrap();
    let same = again.snapshot(before.id()).unwrap();
    assert_eq!(again.files_hash(&same).unwrap(), reviewed);
    repo.commit();
    assert_eq!(hash(), reviewed);

    // Same length and same second, which a careless cache would miss.
    repo.write("a.txt", "y\n");
    assert_ne!(hash(), reviewed);
    repo.write("a.txt", "x\n");
    assert_eq!(hash(), reviewed);
    repo.write("another", "");
    assert_ne!(hash(), reviewed);
    repo.remove("another");
    fs::set_permissions(repo.path("tool"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_ne!(hash(), reviewed);
    fs::set_permissions(repo.path("tool"), fs::Permissions::from_mode(0o644)).unwrap();
    repo.remove("dir/b.txt");
    assert_ne!(hash(), reviewed);
}

#[test]
fn limits_give_an_error_and_not_a_part() {
    let repo = Repo::new();
    let with = |limits: Limits| {
        let mut settings = repo.settings();
        settings.limits = limits;
        Workspace::open(&repo.root, settings).unwrap().take_snapshot()
    };
    assert!(with(Limits { max_files: 3, ..Default::default() }).is_ok());
    repo.write("untracked", "0123456789");
    assert!(matches!(with(Limits { max_files: 3, ..Default::default() }), Err(Error::TooManyFiles { limit: 3 })));
    assert!(matches!(with(Limits { max_total_bytes: 30, ..Default::default() }), Err(Error::TooLarge { limit: 30 })));
    // A name git refuses to store.
    repo.write("git~1", "x");
    assert!(matches!(repo.open().take_snapshot(), Err(Error::UnsupportedPath(p)) if p == "git~1"));
}

#[test]
fn a_slow_git_is_stopped() {
    let repo = Repo::new();
    let slow = repo.dir.path().join("slow-git");
    fs::write(&slow, "#!/bin/sh\nsleep 20\n").unwrap();
    fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
    let mut settings = repo.settings();
    settings.git_program = Some(slow);
    settings.limits.command_timeout = Duration::from_millis(200);
    let start = Instant::now();
    let result = Workspace::open(&repo.root, settings).unwrap().take_snapshot();
    assert!(matches!(result, Err(Error::Timeout { .. })), "{result:?}");
    assert!(start.elapsed() < Duration::from_secs(10));
}

/// The file called `name`, somewhere under `dir`.
fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    fs::read_dir(dir).unwrap().map(|entry| entry.unwrap()).find_map(|entry| match entry.file_type().unwrap().is_dir() {
        true => find(&entry.path(), name),
        false => (entry.file_name() == name).then(|| entry.path()),
    })
}

#[test]
fn old_snapshots_can_be_forgotten() {
    let repo = Repo::new();
    let ws = repo.open();
    repo.write("a.txt", "only in the old one\n");
    let old = ws.take_snapshot().unwrap();
    // Made old, and not waited for: how long a snapshot takes must not matter.
    let hour = Duration::from_secs(3600);
    let record = find(&repo.settings().state_dir, old.id()).expect("the snapshot's record");
    fs::File::options().write(true).open(record).unwrap().set_modified(SystemTime::now() - 2 * hour).unwrap();
    repo.write("a.txt", "in the new one\n");
    let new = ws.take_snapshot().unwrap();
    ws.forget_older_than(hour).unwrap();
    assert!(matches!(ws.snapshot(old.id()), Err(Error::UnknownSnapshot(_))));
    assert!(ws.diff(&old, After::WorkTree).is_err());
    repo.write("a.txt", "later\n");
    let d = diff(&ws, &ws.snapshot(new.id()).unwrap());
    assert!(d.patch().unwrap().contains("-in the new one\n+later"));
    ws.take_snapshot().unwrap();
}

#[test]
fn wrong_places_and_ids_are_refused() {
    let repo = Repo::new();
    let mut inside = repo.settings();
    inside.state_dir = repo.path("state/deep");
    assert!(matches!(Workspace::open(&repo.root, inside), Err(Error::StateDirInside)));
    assert!(!repo.exists("state"));
    let plain = tempfile::tempdir().unwrap();
    assert!(matches!(Workspace::open(plain.path(), repo.settings()), Err(Error::NotAWorkingTree(_))));

    let ws = repo.open();
    assert!(matches!(ws.snapshot("../../../etc/passwd"), Err(Error::UnknownSnapshot(_))));
    let other = Repo::new();
    let foreign = other.open().take_snapshot().unwrap();
    assert!(matches!(ws.files_hash(&foreign), Err(Error::UnknownSnapshot(_))));
}
