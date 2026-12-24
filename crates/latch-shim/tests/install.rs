//! Creating, checking and removing a directory of shims.

#![cfg(unix)]

mod common;

use std::path::Path;

use common::{own_binary, Place, GUARD, OBSERVE};
use latch_shim::{install, status, uninstall, ShimConfig, ShimState};

#[test]
fn installing_again_changes_nothing_and_a_new_list_replaces_the_old_one() {
    let place = Place::new(GUARD);
    let dir = place.shims();
    let config = ShimConfig::load(&dir).unwrap();
    let again = install(&dir, &place.binary(), &config).unwrap();
    assert_eq!((again.written.len(), again.unchanged.len(), again.removed.len()), (0, 2, 0));

    let changed = install(&dir, &place.binary(), &ShimConfig::for_commands(["git", "rm"], OBSERVE)).unwrap();
    assert_eq!((changed.written, changed.unchanged), (vec!["rm".to_owned()], vec!["git".to_owned()]));
    assert_eq!(changed.removed, ["tool"]);
    let mut names: Vec<String> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, [".latch-shims.json", "git", "rm"]);

    assert_eq!(uninstall(&dir).unwrap(), ["git", "rm"]);
    assert!(!dir.exists());
    assert_eq!(uninstall(&dir).unwrap(), Vec::<String>::new());
    assert!(place.binary().exists(), "removing a hard link must not remove the binary");
}

#[test]
fn files_of_others_are_never_replaced_or_removed() {
    let root = tempfile::tempdir().unwrap();
    let binary = own_binary(root.path());
    let config = ShimConfig::for_commands(["git"], OBSERVE);

    // A directory in use, such as /usr/local/bin.
    let used = root.path().join("bin");
    std::fs::create_dir(&used).unwrap();
    std::fs::write(used.join("other"), "x").unwrap();
    assert!(install(&used, &binary, &config).is_err());
    assert_eq!(std::fs::read_dir(&used).unwrap().count(), 1);

    let dir = root.path().join("shims");
    install(&dir, &binary, &config).unwrap();
    std::fs::write(dir.join("rm"), "mine").unwrap();
    assert!(install(&dir, &binary, &ShimConfig::for_commands(["git", "rm"], OBSERVE)).is_err());
    std::fs::remove_file(dir.join("git")).unwrap();
    std::fs::write(dir.join("git"), "mine").unwrap();
    assert_eq!(status(&dir, None, None).unwrap().commands[0].state, ShimState::NotOurs);
    assert_eq!(uninstall(&dir).unwrap(), Vec::<String>::new());
    assert_eq!(std::fs::read(dir.join("git")).unwrap(), b"mine");
    assert_eq!(std::fs::read(dir.join("rm")).unwrap(), b"mine");
}

#[test]
fn names_and_binaries_that_make_no_sense_are_refused() {
    let root = tempfile::tempdir().unwrap();
    let binary = own_binary(root.path());
    let dir = root.path().join("shims");
    for name in ["", "../x", "a/b", ".x", "-x", "latch", "latch-shim"] {
        assert!(install(&dir, &binary, &ShimConfig::for_commands([name], OBSERVE)).is_err(), "{name}");
    }
    let config = ShimConfig::for_commands(["git"], OBSERVE);
    assert!(install(&dir, Path::new("/bin/sh"), &config).is_err());
    assert!(install(Path::new("relative"), &binary, &config).is_err());
    assert!(install(&root.path().join("a:b"), &binary, &config).is_err());
    assert!(!dir.exists());
}

#[test]
fn status_shows_what_a_name_resolves_to() {
    let place = Place::new(GUARD);
    let real = place.script("tool", "true");
    let dir = place.shims();
    let look = |path: &[&Path]| {
        let path = std::env::join_paths(path).unwrap();
        let status = status(&dir, Some(&place.binary()), Some(&path)).unwrap();
        let tool = status.commands.into_iter().find(|c| c.name == "tool").unwrap();
        (status.dir_in_path, tool)
    };
    let bin = place.path("bin");
    let (in_path, tool) = look(&[&dir, &bin]);
    assert!(in_path && tool.first_in_path);
    assert_eq!((tool.state, tool.rule, tool.real_program), (ShimState::Ready, GUARD, Some(real)));
    let (in_path, tool) = look(&[&bin, &dir]);
    assert!(in_path && !tool.first_in_path);
    let (in_path, tool) = look(&[&bin]);
    assert!(!in_path && !tool.first_in_path);

    // Another build of the binary: the same signature, other bytes.
    let shim = dir.join("tool");
    let mut other = std::fs::read(&shim).unwrap();
    other.push(0);
    std::fs::remove_file(&shim).unwrap();
    std::fs::write(&shim, other).unwrap();
    assert_eq!(look(&[&dir]).1.state, ShimState::Outdated);
    std::fs::remove_file(&shim).unwrap();
    assert_eq!(look(&[&dir]).1.state, ShimState::Missing);
    let repaired = install(&dir, &place.binary(), &ShimConfig::load(&dir).unwrap()).unwrap();
    assert_eq!(repaired.written, ["tool"]);
    assert!(!status(&place.path("none"), None, None).unwrap().installed);
}

#[test]
fn the_printed_line_puts_the_shims_first_in_a_real_shell() {
    let root = tempfile::tempdir().unwrap();
    let binary = own_binary(root.path());
    let dir = root.path().join("it's my dir");
    let done = install(&dir, &binary, &ShimConfig::for_commands(["tool"], OBSERVE)).unwrap();
    let out = std::process::Command::new("sh").arg("-c").arg(format!("{}; command -v tool", done.path_line)).output();
    assert_eq!(String::from_utf8(out.unwrap().stdout).unwrap().trim_end(), dir.join("tool").to_str().unwrap());
}
