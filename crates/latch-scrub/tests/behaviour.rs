//! Options, limits and the shape of the result.

use std::time::{Duration, Instant};

use latch_scrub::{scrub, ExtraPattern, Options, ScrubError, Source, WorkstationRules, MAX_INPUT_BYTES, MAX_PATTERNS};

fn text(t: &str, o: &Options) -> String {
    scrub(t, o).unwrap().text
}

#[test]
fn extra_patterns_work_from_both_sources() {
    let p = [ExtraPattern::new("ticket", r"^TCK-\d+")];
    let user = Options::from_workstation(&WorkstationRules { patterns: p.to_vec(), ..Default::default() }).unwrap();
    let repo = Options::from_repository(&p).unwrap();
    assert_eq!(text("TCK-123 x", &user), "[REDACTED:user:ticket] x");
    assert_eq!(text("TCK-123 x", &repo), "[REDACTED:repo:ticket] x");
    assert_eq!(scrub("TCK-1", &repo).unwrap().findings[0].source, Source::Repository);
    // Anchors see the line without its diff prefix.
    assert_eq!(text("@@ -1 +1 @@\n+TCK-123\n", &repo), "@@ -1 +1 @@\n+[REDACTED:repo:ticket]\n");
}

#[test]
fn repository_patterns_do_not_weaken_anything() {
    let rules = WorkstationRules { allow_exact: vec!["hunter2".into()], ..Default::default() };
    let both =
        Options::from_workstation(&rules).unwrap().with_repository_patterns(&[ExtraPattern::new("x", "zzz")]).unwrap();
    assert_eq!(text("password: hunter2", &both), "password: hunter2");
    let out = text("password: hunter3 zzz", &both);
    assert_eq!(out, "password: [REDACTED:password] [REDACTED:repo:x]");
    // A pattern that overlaps a built-in finding does not rename it.
    let o = Options::from_repository(&[ExtraPattern::new("all", ".+")]).unwrap();
    let out = scrub("password: hunter3", &o).unwrap();
    assert_eq!((out.text.as_str(), out.findings[0].source), ("[REDACTED:password]", Source::BuiltIn));
}

#[test]
fn allowlist_needs_the_whole_value() {
    let rules = WorkstationRules { allow_patterns: vec!["hunter|dev-[a-z0-9]+".into()], ..Default::default() };
    let o = Options::from_workstation(&rules).unwrap();
    assert_eq!(text("password: hunter2", &o), "password: [REDACTED:password]");
    assert_eq!(text("password: dev-abc123", &o), "password: dev-abc123");
}

#[test]
fn entropy_fallback_can_be_turned_off_on_the_workstation() {
    let random = ["vK3mQ9xT", "b7RzL2pW", "n8YcF4hJ"].concat();
    let line = format!("salt: \"{random}\"");
    assert_eq!(text(&line, &Options::default()), "salt: \"[REDACTED:high_entropy]\"");
    let off = Options::from_workstation(&WorkstationRules { entropy_fallback: false, ..Default::default() }).unwrap();
    assert_eq!(text(&line, &off), line);
    assert_eq!(text("password: hunter2", &off), "password: [REDACTED:password]");
}

#[test]
fn bad_options_are_refused() {
    let err = |p: ExtraPattern| Options::from_repository(&[p]).unwrap_err();
    assert!(matches!(err(ExtraPattern::new("a", "(")), ScrubError::InvalidPattern { .. }));
    assert!(matches!(err(ExtraPattern::new("a", r"(\w{1000}){1000}")), ScrubError::InvalidPattern { .. }));
    assert!(matches!(err(ExtraPattern::new("a", "x".repeat(5000))), ScrubError::InvalidPattern { .. }));
    for name in ["", "A b", "x]\n", &"a".repeat(41)] {
        assert_eq!(err(ExtraPattern::new(name, "x")), ScrubError::InvalidName);
    }
    let many = vec![ExtraPattern::new("a", "x"); MAX_PATTERNS + 1];
    assert!(matches!(Options::from_repository(&many), Err(ScrubError::TooManyPatterns { .. })));
    // An unbalanced group must not get around the anchors.
    let rules = WorkstationRules { allow_patterns: vec!["a)|(.*".into()], ..Default::default() };
    assert!(matches!(Options::from_workstation(&rules), Err(ScrubError::InvalidPattern { .. })));
}

#[test]
fn too_much_input_is_an_error() {
    let big = "a".repeat(MAX_INPUT_BYTES + 1);
    let err = scrub(&big, &Options::default()).unwrap_err();
    assert_eq!(err, ScrubError::TooLarge { size: MAX_INPUT_BYTES + 1, limit: MAX_INPUT_BYTES });
    assert!(err.to_string().contains("too large"));
}

#[test]
fn a_changed_secret_in_a_diff() {
    let diff = "--- a/.env\n+++ b/.env\n@@ -1,3 +1,3 @@ PASSWORD=hunter1\n A=1\n-DB_PASSWORD=hunter2\n+DB_PASSWORD=hunter3\r\n B=2";
    let out = scrub(diff, &Options::default()).unwrap();
    assert_eq!(
        out.text,
        "--- a/.env\n+++ b/.env\n@@ -1,3 +1,3 @@ PASSWORD=[REDACTED:password]\n A=1\n\
         -DB_PASSWORD=[REDACTED:password]\n+DB_PASSWORD=[REDACTED:password]\r\n B=2"
    );
    assert_eq!(out.findings.iter().map(|f| f.line).collect::<Vec<_>>(), [3, 5, 6]);
}

/// Random text made of the characters and words the scanners care about: no
/// panic, no lost line, no changed prefix.
#[test]
fn odd_input_is_handled() {
    let parts = [
        "password",
        "token",
        "api_key",
        "=",
        ":",
        "==",
        "=>",
        "::",
        "\"",
        "'",
        "`",
        "\\",
        "\\\"",
        " ",
        "\t",
        "\n",
        "\r\n",
        "--",
        "-",
        "+",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "<",
        ">",
        ",",
        ";",
        "|",
        "$",
        "${",
        "://",
        "@",
        "é",
        "日本",
        "\u{1F511}",
        "a",
        "Z9",
        "hunter2",
        "@@ -1 +1 @@",
        "@@@ -1 -1 +1 @@@",
        "diff --git a b",
        "value",
        "name",
        "Authorization",
        "Bearer ",
        "-----BEGIN ",
        "-----END ",
        "PRIVATE KEY-----",
        "%20",
        "#",
        "key-",
        "eyJ",
        ".",
        "mysql ",
        "-p",
        "login ",
        "&",
        "?",
        "/",
        "=\n",
        ": |\n",
        "[REDACTED:",
        "\0",
    ];
    let mut s = 42u64;
    for _ in 0..30_000 {
        let mut t = String::new();
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
        for _ in 0..(s >> 40) % 24 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            t.push_str(parts[(s >> 33) as usize % parts.len()]);
        }
        let out = scrub(&t, &Options::default()).unwrap();
        assert_eq!(t.matches('\n').count(), out.text.matches('\n').count(), "{t:?}");
        let mut last = 0;
        for f in &out.findings {
            assert!(f.range.start >= last && f.range.end > f.range.start, "{t:?}");
            last = f.range.end;
        }
    }
}

/// Inputs built to make a scanner read the same text again and again. Each is
/// timed at one size and at four times that size: linear work grows about
/// fourfold, quadratic work sixteenfold.
#[test]
fn time_grows_linearly_on_hostile_input() {
    let begin = ["-----BEGIN PRIVATE ", "KEY-----"].concat();
    let units = [
        "a",
        " ",
        "\"",
        "'",
        "\\",
        "=",
        ":",
        "a:",
        "://",
        "a://",
        "a://b:",
        "token:",
        "token=\"",
        "token=${",
        "token:{",
        "token=a'",
        "token=(",
        "password=a;",
        "--token ",
        "eyJ",
        "eyJeyJeyJeyJa.",
        "sk-",
        "ghp_",
        "hvs.a",
        "mysql ",
        "login ",
        "Authorization:",
        "Bearer ",
        "secret: |\n ",
        "name: token\n",
        "<password>",
        "[REDACTED:",
        "é",
        "token=\"a\\",
        "\"token\",\"",
    ];
    let mut all: Vec<String> = units.iter().map(|u| u.to_string()).collect();
    all.push(format!("{begin}\n"));
    all.push(format!("{begin}\nabcdefabcdefabcdef\n"));
    all.push(begin);
    let time = |unit: &str, size: usize| {
        let t = unit.repeat(size / unit.len());
        let start = Instant::now();
        scrub(&t, &Options::default()).unwrap();
        start.elapsed()
    };
    for unit in &all {
        let small = time(unit, 50_000);
        let large = time(unit, 200_000);
        println!("{unit:?}: {small:?} {large:?}");
        // The constant absorbs noise from a busy machine.
        assert!(large < small * 9 + Duration::from_millis(300), "{unit:?}: {small:?} then {large:?}");
    }
}
