#![cfg(unix)]
//! A repository whose configuration tries to run a program.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use common::{diff, git_in, names, Repo};
use latch_git::{RevertReport, Workspace};

fn arm(repo_dir: &Path, program: &str) {
    for key in [
        "core.fsmonitor",
        "diff.external",
        "diff.evil.command",
        "diff.evil.textconv",
        "filter.evil.clean",
        "filter.evil.smudge",
        "merge.evil.driver",
        "core.pager",
        "pager.diff",
        "core.editor",
        "core.sshCommand",
        "core.askPass",
        "credential.helper",
        "gpg.program",
        "alias.ls-files",
        "alias.diff-tree",
    ] {
        git_in(repo_dir, &["config", key, program]);
    }
    let hooks = repo_dir.join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    for hook in ["post-index-change", "post-checkout", "reference-transaction", "pre-commit"] {
        fs::copy(program, hooks.join(hook)).unwrap();
    }
}

#[test]
fn a_hostile_repository_runs_nothing() {
    let repo = Repo::new();
    let marker = repo.dir.path().join("marker");
    let program = repo.dir.path().join("evil.sh");
    fs::write(&program, format!("#!/bin/sh\necho \"$0 $*\" >> '{}'\ncat\n", marker.display())).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let program = program.to_str().unwrap();

    repo.write(".gitattributes", "* filter=evil diff=evil merge=evil\n");
    repo.write("binary.dat", b"\0\x01");
    repo.commit();
    let module = repo.path("module");
    fs::create_dir(&module).unwrap();
    git_in(&module, &["init", "-q"]);
    git_in(
        &module,
        &["-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "--allow-empty", "-mx"],
    );
    repo.git(&["-c", "advice.addEmbeddedRepo=false", "add", "module"]);
    // `process` would take the place of `clean`, so it has a driver of its own.
    repo.write("p/.gitattributes", "* filter=evil2\n");
    repo.write("p/f", "x\n");
    repo.write(".git/info/attributes", "a.txt filter=evil diff=evil\n");

    arm(&repo.root, program);
    arm(&module, program);
    repo.git(&["config", "filter.evil2.process", program]);
    repo.git(&["config", "filter.evil2.required", "true"]);
    repo.git(&["config", "core.hooksPath", ".git/hooks"]);
    // Points git at another directory and at more configuration.
    repo.git(&["config", "core.worktree", repo.dir.path().to_str().unwrap()]);
    let _ = fs::remove_file(&marker);

    let ws = repo.open();
    assert_eq!(ws.top(), repo.root.canonicalize().unwrap());
    let before = ws.take_snapshot().unwrap();
    repo.write("a.txt", "changed\n");
    repo.write("p/f", "changed\n");
    repo.write("binary.dat", b"\0\x02");
    fs::write(module.join("f"), "changed\n").unwrap();
    let d = diff(&ws, &before);
    assert_eq!(names(&d), ["M a.txt", "M binary.dat", "M p/f"]);
    assert!(d.patch().unwrap().contains("+changed"));
    assert!(matches!(ws.revert(&before, &d.files_hash()).unwrap(), RevertReport::Reverted { .. }));
    ws.forget_older_than(std::time::Duration::ZERO).unwrap();
    assert!(!marker.exists(), "{}", fs::read_to_string(&marker).unwrap());

    // The trap works: plain git does run the program.
    repo.git(&["config", "--unset", "core.worktree"]);
    repo.write("a.txt", "changed again\n");
    let run = |args: &[&str]| {
        let _ = Command::new("git").args(args).current_dir(&repo.root).output().unwrap();
        let log = fs::read_to_string(&marker).unwrap_or_default();
        let _ = fs::remove_file(&marker);
        log
    };
    assert!(!run(&["diff"]).is_empty());
    assert!(!run(&["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "hash-object", "a.txt"]).is_empty());
}

#[test]
fn attributes_cannot_hide_content() {
    let repo = Repo::new();
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    repo.write(".gitattributes", "[attr]evil -diff -text\n*.sh binary\n*.py evil\nbin diff\n");
    repo.write("x.sh", "shown sh\n");
    repo.write("x.py", "shown py\n");
    repo.write("bin", b"\0hidden");
    let d = diff(&ws, &before);
    let patch = d.patch().unwrap();
    assert!(patch.contains("+shown sh") && patch.contains("+shown py"), "{patch}");
    assert!(!patch.contains("hidden"), "{patch}");
}

#[test]
fn a_relative_git_program_is_refused() {
    let repo = Repo::new();
    let mut settings = repo.settings();
    settings.git_program = Some("git".into());
    assert!(Workspace::open(&repo.root, settings).is_err());
}

#[test]
fn an_index_cannot_name_files_outside() {
    let repo = Repo::new();
    fs::write(repo.dir.path().join("outside"), "private\n").unwrap();
    // Same length, so the index stays well formed. Only its checksum has to go.
    repo.write("XX/outside", "x\n");
    repo.git(&["add", "XX/outside"]);
    repo.git(&["config", "index.skipHash", "true"]);
    let mut index = repo.read(".git/index");
    let at = index.windows(10).position(|w| w == b"XX/outside").unwrap();
    index[at..at + 2].copy_from_slice(b"..");
    let end = index.len() - 20;
    index[end..].fill(0);
    repo.write(".git/index", index);
    assert!(repo.git(&["ls-files"]).contains("../outside"), "the case is not the one meant");
    let ws = repo.open();
    let before = ws.take_snapshot().unwrap();
    fs::write(repo.dir.path().join("outside"), "changed\n").unwrap();
    assert!(diff(&ws, &before).files().is_empty());
}
