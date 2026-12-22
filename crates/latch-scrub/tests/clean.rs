//! Ordinary code, config and diff text must come through unchanged.

use latch_scrub::{scrub, Options};

const CLEAN: &str = include_str!("data/clean.txt");

/// Lines that were changed, for a readable failure.
fn changed(text: &str) -> Vec<String> {
    let out = scrub(text, &Options::default()).unwrap();
    assert_eq!(out.text.lines().count(), text.lines().count());
    let lines = text.lines().zip(out.text.lines()).filter(|(a, b)| a != b).map(|(a, b)| format!("{a}\n  -> {b}"));
    let lines: Vec<String> = lines.collect();
    assert_eq!(lines.is_empty(), out.text == text);
    lines
}

#[test]
fn ordinary_lines_are_unchanged() {
    assert!(CLEAN.lines().count() >= 150, "{}", CLEAN.lines().count());
    // One at a time, so that no line is protected by the state another one leaves.
    // The continuation of the split image string is the exception: it needs the line before it.
    let alone: Vec<String> = CLEAN.lines().filter(|l| !l.starts_with("  \"8w38")).flat_map(changed).collect();
    let together = changed(CLEAN);
    println!("false positives: {} alone, {} together, of {} lines", alone.len(), together.len(), CLEAN.lines().count());
    assert!(alone.is_empty(), "{}", alone.join("\n"));
    assert!(together.is_empty(), "{}", together.join("\n"));
}

#[test]
fn ordinary_lines_in_a_diff_are_unchanged() {
    for prefix in ["+", "-", " "] {
        let n = CLEAN.lines().count();
        let mut diff = format!(
            "diff --git a/f b/f\nindex 83db48f..bf2a1c9 100644\n--- a/f\n+++ b/f\n@@ -1,{n} +1,{n} @@ fn f()\n"
        );
        for l in CLEAN.lines() {
            diff.push_str(&format!("{prefix}{l}\n"));
        }
        let bad = changed(&diff);
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }
}

#[test]
fn a_lockfile_full_of_random_hashes_is_unchanged() {
    // Hashes that differ from run to run of the generator, not a few chosen ones.
    let mut state = 7u64;
    let mut next = |n: usize, set: &[u8]| -> String {
        (0..n)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                set[(state >> 33) as usize % set.len()] as char
            })
            .collect()
    };
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const HEX: &[u8] = b"0123456789abcdef";
    let mut text = String::new();
    for i in 0..500 {
        text += &format!("    \"integrity\": \"sha512-{}==\",\n", next(86, B64));
        text += &format!("example.com/mod{i} v1.0.{i} h1:{}=\n", next(43, B64));
        text += &format!("checksum = \"{}\"\ncommit {}\n", next(64, HEX), next(40, HEX));
        text += &format!("  resolution: {{integrity: sha512-{}==}}\n", next(86, B64));
        text += &format!("  \"pkg{i}\": [\"pkg{i}@1.0.0\", \"\", {{}}, \"sha512-{}==\"],\n", next(86, B64));
    }
    let bad = changed(&text);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn certificates_are_unchanged() {
    let line = |i: usize| {
        ["zDCCArSgAwIBAgIIWesoywKx", "oNQwDQYJKoZIhvcNAQELBQAw", "STELMAkGA1UE"].concat()[i % 7..].to_string()
    };
    let body: Vec<String> = (0..12).map(line).collect();
    let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", body.join("\n"));
    let quoted: String = pem.lines().map(|l| format!("    \"{l}\\n\"\n")).collect();
    for text in [pem, quoted] {
        assert!(changed(&text).is_empty(), "{:?}", changed(&text));
    }
}
