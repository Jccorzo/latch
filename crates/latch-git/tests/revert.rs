#![cfg(unix)]
//! Reverts on real repositories.

mod common;

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

use common::{diff, names, Repo};
use latch_git::{FilePath, RevertReport};

fn list(paths: &[FilePath]) -> Vec<&str> {
    paths.iter().map(|p| p.as_str()).collect()
}

#[test]
fn a_revert_gives_back_the_exact_state_and_can_be_undone() {
    let repo = Repo::new();
    repo.write("crlf.txt", "a\r\nb\r\n");
    repo.write(".gitattributes", "* text=auto eol=lf\n*.txt ident\n");
    repo.write("ident.txt", "$Id: kept as it is $\r\n");
    repo.write("gone.txt", "bye\n");
    repo.write("tool", "#!/bin/sh\n");
    symlink("a.txt", repo.path("link")).unwrap();
    fs::set_permissions(repo.path("tool"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(repo.path("a.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();

    repo.write("a.txt", "agent\n");
    repo.write("crlf.txt", "agent\n");
    repo.write("ident.txt", "agent\n");
    repo.write("dir/new/file.txt", "agent\n");
    repo.remove("gone.txt");
    repo.remove("link");
    symlink("/etc/hostname", repo.path("link")).unwrap();
    fs::set_permissions(repo.path("tool"), fs::Permissions::from_mode(0o640)).unwrap();
    // Outside the diff.
    repo.write("ignored.log", "agent\n");
    repo.git(&["add", "a.txt"]);
    let index = repo.read(".git/index");

    let reviewed = diff(&ws, &before).files_hash();
    let report = ws.revert(&before, &reviewed).unwrap();
    let RevertReport::Reverted { backup, restored, removed, left_in_place, failed } = report else {
        panic!("{report:?}")
    };
    assert_eq!(list(&restored), ["a.txt", "crlf.txt", "gone.txt", "ident.txt", "link", "tool"]);
    assert_eq!(list(&removed), ["dir/new/file.txt"]);
    assert!(left_in_place.is_empty() && failed.is_empty(), "{failed:?}");

    assert_eq!(repo.read("a.txt"), b"one\ntwo\nthree\n");
    assert_eq!(repo.read("crlf.txt"), b"a\r\nb\r\n");
    assert_eq!(repo.read("ident.txt"), b"$Id: kept as it is $\r\n");
    assert_eq!(repo.read("gone.txt"), b"bye\n");
    assert_eq!(fs::read_link(repo.path("link")).unwrap().to_str(), Some("a.txt"));
    let mode = |name: &str| fs::metadata(repo.path(name)).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode("tool"), mode("a.txt")), (0o750, 0o600));
    assert!(!repo.exists("dir/new/file.txt"));
    assert_eq!(repo.read("ignored.log"), b"agent\n");
    assert_eq!(repo.read(".git/index"), index);
    assert!(diff(&ws, &before).files().is_empty());

    // The backup is found by id, and reverting to it undoes the revert.
    let backup = repo.open().snapshot(&backup).unwrap();
    let undo = ws.files_hash(&backup).unwrap();
    assert!(matches!(ws.revert(&backup, &undo).unwrap(), RevertReport::Reverted { .. }));
    assert_eq!(repo.read("a.txt"), b"agent\n");
    assert_eq!(repo.read("dir/new/file.txt"), b"agent\n");
    assert!(!repo.exists("gone.txt"));
    assert_eq!(ws.files_hash(&before).unwrap(), reviewed);
}

#[test]
fn a_later_edit_stops_the_revert() {
    let repo = Repo::new();
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    repo.write("a.txt", "agent\n");
    repo.write("added.txt", "agent\n");
    let reviewed = diff(&ws, &before).files_hash();
    repo.write("added.txt", "the user's work\n");
    repo.write("dir/b.txt", "the user's work\n");
    let RevertReport::Refused { moved } = ws.revert(&before, &reviewed).unwrap() else { panic!("not refused") };
    assert_eq!(list(&moved), ["added.txt", "dir/b.txt"]);
    assert_eq!(repo.read("a.txt"), b"agent\n");
    assert_eq!(repo.read("added.txt"), b"the user's work\n");
    assert_eq!(ws.revert(&before, &[7; 32]).unwrap(), RevertReport::Refused { moved: vec![] });
    assert_eq!(repo.read("a.txt"), b"agent\n");
}

#[test]
fn files_and_directories_that_changed_places() {
    let repo = Repo::new();
    repo.write("was-file", "x\n");
    repo.write("blocked", "x\n");
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    repo.remove("dir/b.txt");
    fs::remove_dir(repo.path("dir")).unwrap();
    // A link in place of a directory must not lead the revert elsewhere.
    let outside = repo.dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    symlink(&outside, repo.path("dir")).unwrap();
    repo.remove("was-file");
    repo.write("was-file/deep/er/f", "agent\n");
    repo.remove("blocked");
    repo.write("blocked/f", "agent\n");
    repo.write("blocked/not-in-the-diff.log", "the user's\n");
    let d = diff(&ws, &before);
    assert_eq!(names(&d).len(), 6, "{d:?}");
    let report = ws.revert(&before, &d.files_hash()).unwrap();
    let RevertReport::Reverted { restored, removed, failed, .. } = report else { panic!("{report:?}") };
    assert_eq!(list(&restored), ["dir/b.txt", "was-file"]);
    assert_eq!(list(&removed), ["blocked/f", "dir", "was-file/deep/er/f"]);
    assert_eq!(failed.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["blocked"]);
    assert_eq!(repo.read("dir/b.txt"), b"bee\n");
    assert_eq!(repo.read("was-file"), b"x\n");
    assert_eq!(repo.read("blocked/not-in-the-diff.log"), b"the user's\n");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    // No temporary file stays behind.
    assert_eq!(
        fs::read_dir(repo.path(""))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".latch-"))
            .count(),
        0
    );
}

#[test]
fn files_that_were_there_before_are_never_deleted() {
    let repo = Repo::new();
    repo.write("mine.log", "the user's\n");
    repo.write("build/out", "the user's\n");
    repo.write("own/f", "in the user's nested repository\n");
    common::git_in(&repo.path("own"), &["init", "-q"]);
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    repo.write(".gitignore", "");
    fs::remove_dir_all(repo.path("own/.git")).unwrap();
    repo.write("agent.txt", "x\n");
    let reviewed = diff(&ws, &before).files_hash();
    let report = ws.revert(&before, &reviewed).unwrap();
    let RevertReport::Reverted { removed, left_in_place, restored, .. } = report else { panic!("{report:?}") };
    assert_eq!(list(&restored), [".gitignore"]);
    assert_eq!(list(&removed), ["agent.txt"]);
    assert_eq!(list(&left_in_place), ["build/out", "mine.log", "own/f"]);
    for name in ["mine.log", "build/out", "own/f"] {
        assert!(repo.exists(name), "{name}");
    }
}
