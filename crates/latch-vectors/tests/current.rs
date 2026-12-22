//! The committed files in `docs/protocol/` must be exactly what the code
//! generates. If this fails, run `cargo run -p latch-vectors` and commit.

use latch_vectors::{check, docs_dir, generate, write, Difference};

#[test]
fn committed_files_are_current() {
    let differences = check(&docs_dir()).expect("docs/protocol is readable");
    let report: Vec<String> = differences.iter().map(ToString::to_string).collect();
    assert!(
        differences.is_empty(),
        "docs/protocol is out of date; run `cargo run -p latch-vectors` and commit the result:\n{}",
        report.join("\n")
    );
}

#[test]
fn generation_is_deterministic() {
    // Two runs in one process must agree byte for byte. This covers the
    // ECDSA signatures (RFC 6979, no randomness) as well as the fixed keys
    // and nonces.
    let first = generate();
    let second = generate();
    assert_eq!(first.len(), second.len());
    for (path, content) in &first {
        assert_eq!(Some(content), second.get(path), "{path} differs between two runs");
    }
}

#[test]
fn every_generated_directory_has_files() {
    let files = generate();
    for dir in latch_vectors::GENERATED_DIRS {
        assert!(files.keys().any(|path| path.starts_with(&format!("{dir}/"))), "nothing generated under {dir}/");
    }
    for (path, content) in &files {
        assert!(content.ends_with('\n') && !content.contains('\r'), "{path} must use LF line endings");
    }
}

#[test]
fn check_reports_each_kind_of_drift() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("drift");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("page.md"),
        "<!-- include: examples/relay/ping.json -->\n```json\n{\"stale\": true}\n```\n",
    )
    .unwrap();

    // Before anything is written, every file is missing and the page is stale.
    let before = check(&dir).unwrap();
    assert!(before.contains(&Difference::Missing("vectors/envelope.json".into())));
    assert!(before.contains(&Difference::StaleInclude("page.md".into())));

    let changed = write(&dir).unwrap();
    assert!(changed.contains(&"schemas/event.json".to_owned()));
    assert!(changed.contains(&"page.md".to_owned()));
    assert_eq!(check(&dir).unwrap(), Vec::new());
    let page = std::fs::read_to_string(dir.join("page.md")).unwrap();
    assert!(page.contains("\"type\": \"ping\"") && !page.contains("stale"), "{page}");
    assert_eq!(write(&dir).unwrap(), Vec::<String>::new(), "a second write changes nothing");

    // Each kind of drift is reported, and only that.
    std::fs::write(dir.join("vectors/blob.json"), "{}\n").unwrap();
    std::fs::write(dir.join("examples/old.json"), "{}\n").unwrap();
    std::fs::remove_file(dir.join("schemas/event.json")).unwrap();
    std::fs::write(dir.join("page.md"), "<!-- include: examples/nothing.json -->\n").unwrap();
    let mut after = check(&dir).unwrap();
    after.sort_by_key(ToString::to_string);
    assert_eq!(
        after,
        vec![
            Difference::Stale("examples/old.json".into()),
            Difference::Broken(
                "page.md".into(),
                "include of examples/nothing.json, which is not a generated file".into()
            ),
            Difference::Missing("schemas/event.json".into()),
            Difference::Changed("vectors/blob.json".into()),
        ]
    );

    // Writing repairs the files it owns and removes the stale one.
    std::fs::remove_file(dir.join("page.md")).unwrap();
    write(&dir).unwrap();
    assert_eq!(check(&dir).unwrap(), Vec::new());
    assert!(!dir.join("examples/old.json").exists());
}

#[test]
fn every_markdown_include_names_a_generated_file() {
    let files = generate();
    let mut seen = 0;
    for entry in std::fs::read_dir(docs_dir()).expect("docs/protocol exists") {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "md") {
            let text = std::fs::read_to_string(&path).unwrap();
            for include in latch_vectors::markdown::included(&text) {
                assert!(files.contains_key(&include), "{} includes {include}", path.display());
                seen += 1;
            }
        }
    }
    assert!(seen > 0, "the specification shows no generated example at all");
}
