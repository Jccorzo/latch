//! Tests on the committed lab, and on changed copies of it.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use latch_compat::matrix::{Adapter, Status};
use latch_compat::pages::Page;
use latch_compat::results::{combined_status, json_schema, TestResult};
use latch_compat::scenarios::{Need, Scenario};
use latch_compat::{check, import, matrix, pages, recipe, Lab};
use tempfile::TempDir;

/// Every core and required A1 scenario passes.
const WORKS: &str = r#"
schema_version = 1
ade_id = "opencode"
date = "2026-12-22"
os = "linux"
os_version = "Ubuntu 26.04"
status = "works"
tester = "ci"
evidence = ["https://example.com/log"]
adapter = "A1"
latch_version = "0.1.0"
ade_version = "1.2.3"
phone = "latch-testphone 0.1.0"
[scenarios]
approve-runs = { outcome = "pass" }
deny-blocks = { outcome = "pass" }
timeout-falls-back = { outcome = "pass" }
daemon-stopped = { outcome = "pass" }
steer-reaches-model = { outcome = "pass" }
bypass-mode = { outcome = "pass" }
"#;

fn committed() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compat")
}

/// A copy of the committed lab that a test may change.
struct Copy {
    path: PathBuf,
    _dir: TempDir,
}

impl Copy {
    fn new() -> Copy {
        fn copy(from: &Path, to: &Path) {
            fs::create_dir_all(to).unwrap();
            for entry in fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let target = to.join(entry.file_name());
                if entry.path().is_dir() {
                    copy(&entry.path(), &target);
                } else {
                    fs::copy(entry.path(), target).unwrap();
                }
            }
        }
        let dir = TempDir::new().unwrap();
        // Recipes name files from the root of the repository, which holds `compat`.
        copy(&committed(), &dir.path().join("compat"));
        copy(&committed().join("../verify"), &dir.path().join("verify"));
        let lab = Copy { path: dir.path().join("compat"), _dir: dir };
        // Start from a lab without results, whatever has been committed since.
        let ids: Vec<String> = Lab::load(lab.path()).results.keys().cloned().collect();
        for id in ids {
            fs::remove_dir_all(lab.path().join("results").join(id)).unwrap();
        }
        let (mut entries, _) = matrix::parse(&lab.read("matrix.csv"));
        entries.iter_mut().for_each(|e| e.lab_status = Status::NotTested);
        lab.write("matrix.csv", &matrix::to_csv(&entries).unwrap());
        lab.set_tested(0);
        assert_eq!(lab.problems(), Vec::<String>::new());
        lab
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.path().join(file)).unwrap()
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn edit(&self, file: &str, from: &str, to: &str) {
        let text = self.read(file);
        assert!(text.contains(from), "{file} has no `{from}`");
        self.write(file, &text.replacen(from, to, 1));
    }

    fn set_tested(&self, count: usize) {
        self.write("README.md", &format!("{count} of 620 tested"));
    }

    fn set_status(&self, id: &str, status: Status) {
        let (mut entries, _) = matrix::parse(&self.read("matrix.csv"));
        entries.iter_mut().find(|e| e.id == id).unwrap().lab_status = status;
        self.write("matrix.csv", &matrix::to_csv(&entries).unwrap());
    }

    fn problems(&self) -> Vec<String> {
        Lab::load(self.path()).problems
    }

    /// Exactly one problem, and it says `text`.
    fn assert_one_problem(&self, text: &str) {
        let problems = self.problems();
        assert_eq!(problems.len(), 1, "expected one problem about `{text}`, got {problems:#?}");
        assert!(problems[0].contains(text), "`{}` does not say `{text}`", problems[0]);
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_latch-compat")).arg("--compat").arg(self.path()).args(args).output().unwrap()
    }
}

fn result(text: &str) -> TestResult {
    check::parse_result(text).unwrap()
}

/// `WORKS` with some text replaced.
fn changed(changes: &[(&str, &str)]) -> String {
    changes.iter().fold(WORKS.to_string(), |text, (from, to)| {
        assert!(text.contains(from), "no `{from}`");
        text.replacen(from, to, 1)
    })
}

fn contains_word(text: &str, word: &str) -> bool {
    text.to_lowercase().split(|c: char| !c.is_alphanumeric()).any(|w| w == word)
}

// --- The committed lab -----------------------------------------------------

#[test]
fn committed_lab_passes_check() {
    let lab = Lab::load(&committed());
    assert_eq!(lab.problems, Vec::<String>::new());
    assert_eq!(lab.entries.len(), 620);
    assert!(lab.entries.iter().map(|e| e.rank).eq(1..=620));
}

#[test]
fn matrix_file_is_exactly_what_the_tool_writes() {
    let text = fs::read_to_string(committed().join("matrix.csv")).unwrap();
    let (entries, _) = matrix::parse(&text);
    assert_eq!(matrix::to_csv(&entries).unwrap(), text);
}

#[test]
fn matrix_notes_are_the_reviewed_notes() {
    let mut reviewed = import::reviewed_notes().unwrap();
    for entry in Lab::load(&committed()).entries {
        assert_eq!(entry.integration_note, reviewed.remove(&entry.id).unwrap_or_default(), "{}", entry.id);
    }
    assert!(reviewed.is_empty(), "notes without an entry: {reviewed:?}");
}

/// Written apart from the list `check` uses, so that shortening that list is noticed.
#[test]
fn no_private_planning_text_under_compat() {
    fn files(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, found);
            } else {
                found.push(path);
            }
        }
    }
    let mut found = Vec::new();
    files(&committed(), &mut found);
    assert!(found.len() >= 6);
    for path in found {
        let text = fs::read_to_string(&path).unwrap().to_lowercase();
        for phrase in ["gtm", "posture", "row source", "gemini plan", "(from gemini", "comp-win", "rescue", "latch.sh"]
        {
            assert!(!text.contains(phrase), "{} contains `{phrase}`", path.display());
        }
        for code in ["p0-", "p1-", "p2-", "p3-"] {
            assert!(!text.contains(code), "{} contains a `{code}` code", path.display());
        }
        // "Gemini" only as the name of the tool. A recipe also needs its file and variable names.
        if path.starts_with(committed().join("recipes")) {
            continue;
        }
        for (at, _) in text.match_indices("gemini") {
            let rest = &text[at..];
            assert!(
                ["gemini cli", "gemini-cli", "gemini/gemini-cli", "gemini.md"]
                    .iter()
                    .any(|name| rest.starts_with(name)),
                "{}: {}",
                path.display(),
                rest.chars().take(30).collect::<String>()
            );
        }
    }
}

#[test]
fn committed_schema_is_current() {
    let text = fs::read_to_string(committed().join("schema/result.schema.json")).unwrap();
    assert_eq!(text, json_schema(), "run: cargo run -p latch-compat -- schema > compat/schema/result.schema.json");
}

#[test]
fn example_result_is_valid_and_ignored() {
    let text = fs::read_to_string(committed().join("results/_example/2026-01-31-linux.toml")).unwrap();
    assert!(text.starts_with("# EXAMPLE ONLY"));
    assert_eq!(result(&text).problems(), Vec::<String>::new());
    assert!(!Lab::load(&committed()).results.contains_key("_example"));
}

#[test]
fn protocol_lists_the_same_scenarios_and_needs_as_the_code() {
    let text = fs::read_to_string(committed().join("PROTOCOL.md")).unwrap();
    let mut rows = Vec::new();
    for line in text.lines().filter(|l| l.starts_with("| `") && l.matches('|').count() == 10) {
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        rows.push((cells[0].trim_matches('`').to_string(), cells[1..].join("")));
    }
    let expected: Vec<(String, String)> = Scenario::ALL
        .iter()
        .map(|s| {
            let needs = Adapter::ALL.iter().map(|a| match s.need(*a) {
                Need::Required => 'R',
                Need::Optional => 'O',
                Need::NotYet => 'N',
                Need::None => '-',
            });
            (s.id().to_string(), needs.collect())
        })
        .collect();
    assert_eq!(rows, expected);
    for scenario in Scenario::ALL {
        assert!(text.contains(&format!("**`{}`.**", scenario.id())), "{} is not described", scenario.id());
        assert_eq!(serde_json::to_value(scenario).unwrap(), scenario.id());
    }
}

// --- check refuses each kind of mistake ------------------------------------

#[test]
fn check_refuses_bad_matrix_rows() {
    let first = "1,opencode,OpenCode,ide,234203,T1,A1,A1,active,https://github.com/anomalyco/opencode";
    let cases = [
        ("2,orca,", "2,opencode,", "id `opencode` is used twice"),
        ("2,orca,", "2,Orca!,", "id `Orca!` is not"),
        ("2,orca,", "1,orca,", "rank 1 is not higher"),
        ("2,orca,", "two,orca,", "rank `two`"),
        ("2,orca,Orca,", "2,orca,,", "name is empty"),
        ("integrations/orca\n", "integrations/opencode\n", "docs_slug `integrations/opencode` is used twice"),
        ("integrations/orca\n", "https://example.com/orca\n", "is not a path of slugs"),
        (first, &first.replace(",ide,", ",editor,"), "unknown category `editor`"),
        (first, &first.replace("234203", "many"), "github_stars `many`"),
        (first, &first.replace(",T1,", ",T9,"), "unknown tier `T9`"),
        (first, &first.replace(",T1,", ",T2,"), "tier T2 does not match 234203 stars"),
        (first, &first.replace(",A1,A1,", ",A9,A9,"), "unknown adapter `A9`"),
        (first, &first.replace(",A1,A1,", ",A1;A1,A1,"), "adapter A1 is listed twice"),
        (first, &first.replace(",A1,A1,", ",A1;A2,A2,"), "primary_adapter `A2`"),
        (first, &first.replace(",active,", ",dead,"), "unknown lifecycle `dead`"),
        (first, &first.replace("https://", "http://"), "is not a plain https URL"),
        (",A,not_tested,", ",Z,not_tested,", "unknown lab wave `Z`"),
        (",A,not_tested,", ",A,tested,", "unknown lab status `tested`"),
    ];
    let lab = Copy::new();
    let original = lab.read("matrix.csv");
    for (from, to, message) in cases {
        lab.write("matrix.csv", &original);
        lab.edit("matrix.csv", from, to);
        let problems = lab.problems();
        assert!(problems.iter().any(|p| p.contains(message)), "`{message}` missing from {problems:#?}");
        assert!(problems.iter().all(|p| !p.contains('\n')));
    }
    lab.write("matrix.csv", &original.replacen("rank,id", "id,rank", 1));
    assert!(lab.problems()[0].contains("header is"));
}

#[test]
fn check_refuses_every_tested_status_without_a_result() {
    let lab = Copy::new();
    for status in [Status::Works, Status::WorksWithLimits, Status::Broken] {
        lab.set_status("opencode", status);
        lab.set_tested(1);
        lab.assert_one_problem(&format!("lab_status {status} has no valid result file"));
    }
    lab.set_status("opencode", Status::NotApplicable);
    lab.set_tested(0);
    lab.assert_one_problem("lab_status not_applicable has no valid result file");
}

#[test]
fn check_binary_prints_one_line_per_problem_and_fails() {
    let lab = Copy::new();
    let good = lab.run(&["check"]);
    assert!(good.status.success());

    lab.set_status("opencode", Status::Works);
    lab.set_status("orca", Status::Broken);
    lab.set_tested(2);
    let bad = lab.run(&["check"]);
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(String::from_utf8(bad.stdout).unwrap().lines().count(), 2);

    // Nothing is published from a lab with problems.
    let out = TempDir::new().unwrap();
    let pages = lab.run(&["pages", "--out", out.path().to_str().unwrap()]);
    assert_eq!(pages.status.code(), Some(2));
    assert_eq!(fs::read_dir(out.path()).unwrap().count(), 0);
}

#[test]
fn check_accepts_a_status_with_a_matching_result() {
    let lab = Copy::new();
    lab.write("results/opencode/2026-12-22-linux.toml", WORKS);
    lab.assert_one_problem("lab_status is not_tested, but the results say works");
    lab.set_status("opencode", Status::Works);
    lab.assert_one_problem("does not say `1 of 620 tested`");
    lab.set_tested(1);
    assert_eq!(lab.problems(), Vec::<String>::new());
}

#[test]
fn check_refuses_misplaced_and_unreadable_results() {
    let place = "results/opencode/2026-12-22-linux.toml";
    let cases = [
        ("results/no-such-tool/2026-12-22-linux.toml", WORKS.to_string(), "no entry with this id"),
        ("results/stray.toml", WORKS.to_string(), "only README.md and one directory per tool"),
        ("results/opencode/2026-12-22-linux.json", "{}".into(), "ends in .toml"),
        ("results/opencode/2026-12-22-macos.toml", WORKS.to_string(), "the file name must be 2026-12-22-linux.toml"),
        ("results/opencode/2026-12-22-linuxish.toml", WORKS.to_string(), "the file name must be"),
        (place, changed(&[("\"opencode\"", "\"orca\"")]), "ade_id `orca` is not the directory's id"),
        (place, changed(&[("\"A1\"", "\"A5\"")]), "adapter A5 is not in the matrix row"),
        (place, "not toml".into(), "near line 1"),
        (place, changed(&[("tester =", "testers =")]), "unknown field"),
        (place, changed(&[("deny-blocks", "deny-all")]), "unknown variant"),
        (place, changed(&[("\"works\"", "\"not_tested\"")]), "unknown variant"),
        (place, changed(&[("outcome = \"pass\"", "outcome = \"ok\"")]), "unknown variant"),
    ];
    for (file, text, message) in cases {
        let lab = Copy::new();
        lab.write(file, &text);
        lab.assert_one_problem(message);
    }
}

#[test]
fn an_invalid_result_earns_nothing() {
    let lab = Copy::new();
    lab.write("results/opencode/2026-12-22-linux.toml", &changed(&[("deny-blocks = { outcome = \"pass\" }\n", "")]));
    lab.set_status("opencode", Status::Works);
    lab.set_tested(1);
    let problems = lab.problems();
    assert!(problems.iter().any(|p| p.contains("required scenario deny-blocks is `not run`")), "{problems:#?}");
    assert!(problems.iter().any(|p| p.contains("lab_status works has no valid result file")), "{problems:#?}");
}

#[test]
fn check_refuses_two_results_for_the_same_day_and_setup() {
    let lab = Copy::new();
    lab.write("results/opencode/2026-12-22-linux.toml", WORKS);
    lab.write("results/opencode/2026-12-22-linux-again.toml", WORKS);
    lab.set_status("opencode", Status::Works);
    lab.set_tested(1);
    lab.assert_one_problem("two results on 2026-12-22");
}

#[test]
fn check_refuses_private_planning_text() {
    let lab = Copy::new();
    lab.write("results/README.md", "first line\nthe GTM posture\n");
    lab.assert_one_problem("results/README.md line 2: `gtm`");
}

// --- What a result has to say ----------------------------------------------

#[test]
fn result_fields_are_checked() {
    let cases: &[(&str, &str, &str)] = &[
        ("schema_version = 1", "schema_version = 2", "schema_version is 2"),
        ("2026-12-22", "2026-02-29", "is not a day"),
        ("2026-12-22", "22-12-2026", "is not a day"),
        ("\"ci\"", "\"@somebody\"", "is not a GitHub handle"),
        ("[\"https://example.com/log\"]", "[]", "evidence is empty"),
        ("https://example.com/log", "javascript:alert(1)", "is not a plain https URL"),
        ("latch_version = \"0.1.0\"\n", "", "latch_version is missing"),
        ("ade_version = \"1.2.3\"\n", "", "ade_version is missing"),
        ("phone = \"latch-testphone 0.1.0\"\n", "", "phone is missing"),
        ("adapter = \"A1\"\n", "", "adapter is missing"),
        ("adapter = \"A1\"", "adapter = \"A8\"", "can only have the status not_applicable"),
        ("adapter = \"A1\"", "adapter = \"A1\"\nnot_applicable_reason = \"closed\"", "only for the status"),
        ("bypass-mode = { outcome = \"pass\" }", "bypass-mode = { outcome = \"not_applicable\" }", "needs a note"),
        ("[scenarios]", "[scenarios]\nunknown-prompt = { outcome = \"pass\" }", "does not belong to adapter A1"),
        ("[scenarios]", "[scenarios]\ndiff-review = { outcome = \"pass\" }", "Latch cannot do that yet"),
        ("adapter = \"A1\"", "adapter = \"A2\"", "`latch codex-server` is not built"),
    ];
    for (from, to, message) in cases {
        let problems = result(&changed(&[(from, to)])).problems();
        assert_eq!(problems.len(), 1, "{message}: {problems:#?}");
        assert!(problems[0].contains(message), "`{}` does not say `{message}`", problems[0]);
    }
}

/// Problems of a result with this status, these limits and one changed scenario.
fn claim(status: &str, limits: &str, scenario: &str, outcome: &str) -> Vec<String> {
    let line = format!("{scenario} = {{ outcome = \"pass\" }}");
    let new = format!("{scenario} = {{ outcome = \"{outcome}\", note = \"seen\" }}");
    let mut text = changed(&[
        ("status = \"works\"", &format!("status = \"{status}\"")),
        ("adapter =", &format!("limits = {limits}\nadapter =")),
    ]);
    if text.contains(&line) {
        text = text.replacen(&line, &new, 1);
    } else {
        text = format!("{text}{new}\n");
    }
    result(&text).problems()
}

#[test]
fn works_needs_every_required_scenario_and_no_shortfall() {
    let ok = |scenario, outcome| claim("works", "[]", scenario, outcome).is_empty();
    assert!(ok("approve-runs", "pass"));
    for scenario in Scenario::ALL.iter().filter(|s| s.need(Adapter::A1) == Need::Required) {
        for outcome in ["limited", "fail", "not_run"] {
            assert!(!ok(scenario.id(), outcome), "{} {outcome}", scenario.id());
        }
        assert_eq!(ok(scenario.id(), "not_applicable"), *scenario == Scenario::BypassMode, "{}", scenario.id());
    }
    // Optional scenarios may be left out, but a shortfall in one counts.
    assert!(ok("run-complete", "not_run"));
    assert!(ok("run-complete", "not_applicable"));
    assert!(!ok("run-complete", "fail"));
    assert!(!ok("run-complete", "limited"));
    assert!(!claim("works", "[\"Slow.\"]", "approve-runs", "pass").is_empty());
}

#[test]
fn works_with_limits_needs_a_safe_core_and_a_stated_limit() {
    let ok = |scenario, outcome| claim("works_with_limits", "[\"A limit.\"]", scenario, outcome).is_empty();
    for outcome in ["fail", "limited", "not_applicable"] {
        assert!(ok("steer-reaches-model", outcome), "{outcome}");
        for core in ["approve-runs", "deny-blocks", "daemon-stopped"] {
            assert!(!ok(core, outcome), "{core} {outcome}");
        }
    }
    assert!(!ok("steer-reaches-model", "not_run"));
    assert!(ok("timeout-falls-back", "limited"));
    assert!(!ok("timeout-falls-back", "fail"));
    assert!(!claim("works_with_limits", "[]", "steer-reaches-model", "fail").is_empty());
}

#[test]
fn broken_needs_a_failed_core_scenario() {
    assert!(claim("broken", "[]", "deny-blocks", "fail").is_empty());
    assert!(!claim("broken", "[]", "deny-blocks", "pass").is_empty());
    assert!(!claim("broken", "[]", "steer-reaches-model", "fail").is_empty());
}

#[test]
fn not_applicable_needs_a_reason_and_no_scenarios() {
    let head = WORKS.split("adapter =").next().unwrap().replace("\"works\"", "\"not_applicable\"");
    assert!(result(&head).problems()[0].contains("needs not_applicable_reason"));
    let text = format!("{head}not_applicable_reason = \"deleted\"\n");
    assert_eq!(result(&text).problems(), Vec::<String>::new());
    let text = format!("{text}[scenarios]\napprove-runs = {{ outcome = \"pass\" }}\n");
    assert!(result(&text).problems()[0].contains("must not list scenarios"));
}

#[test]
fn newest_result_of_each_setup_counts() {
    let make = |date: &str, os: &str, status: &str| {
        result(&changed(&[
            ("2026-12-22", date),
            ("os = \"linux\"", &format!("os = \"{os}\"")),
            ("\"works\"", &format!("\"{status}\"")),
        ]))
    };
    let old = make("2026-12-01", "linux", "broken");
    let new = make("2026-12-22", "linux", "works");
    let mac = make("2026-12-10", "macos", "broken");
    let closed = make("2027-01-01", "linux", "not_applicable");
    assert_eq!(combined_status([]), Status::NotTested);
    assert_eq!(combined_status([&old]), Status::Broken);
    assert_eq!(combined_status([&old, &new]), Status::Works);
    assert_eq!(combined_status([&old, &new, &mac]), Status::WorksWithLimits);
    assert_eq!(combined_status([&old, &new, &mac, &closed]), Status::NotApplicable);
}

// --- Pages -----------------------------------------------------------------

fn read_pages(dir: &Path) -> Vec<Page> {
    fn walk(root: &Path, dir: &Path, found: &mut Vec<Page>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, found);
            } else {
                let name = path.strip_prefix(root).unwrap().to_str().unwrap().replace('\\', "/");
                found.push(Page { path: name, text: fs::read_to_string(&path).unwrap() });
            }
        }
    }
    let mut found = Vec::new();
    walk(dir, dir, &mut found);
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

#[test]
fn pages_are_deterministic_and_complete() {
    let lab = Copy::new();
    let (one, two) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    for out in [&one, &two] {
        let output = lab.run(&["pages", "--out", out.path().to_str().unwrap()]);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }
    let pages = read_pages(one.path());
    assert_eq!(pages.len(), 621);
    assert_eq!(pages, read_pages(two.path()));
    let paths: BTreeSet<&str> = pages.iter().map(|p| p.path.as_str()).collect();
    let index = &pages.iter().find(|p| p.path == "index.md").unwrap().text;
    for entry in Lab::load(lab.path()).entries {
        let path = format!("{}.md", entry.docs_slug);
        assert!(paths.contains(path.as_str()) && index.contains(&format!("]({path})")), "{path}");
    }
    assert!(pages.iter().all(|p| !p.text.contains("{{") && !p.text.contains("<!--")));
}

#[test]
fn untested_pages_never_say_works() {
    let lab = Lab::load(Copy::new().path());
    let names: Vec<String> = lab
        .entries
        .iter()
        .flat_map(|e| [Some(e.name.clone()), e.repository.clone(), Some(e.docs_slug.clone())])
        .flatten()
        .collect();
    for page in pages::render(&lab) {
        // A tool may have the word in its own name or address.
        let text = names
            .iter()
            .filter(|name| contains_word(name, "works"))
            .fold(page.text.clone(), |text, name| text.replace(name.as_str(), ""));
        for word in ["works", "compatible", "verified"] {
            assert!(!contains_word(&text, word), "{} says `{word}`", page.path);
        }
        assert!(text.contains("Not tested yet"), "{}", page.path);
        if page.path != "index.md" {
            assert!(text.contains("not what was seen") && !text.contains("## Test results"), "{}", page.path);
        }
    }
}

#[test]
fn tested_page_shows_the_evidence_and_escapes_contributed_text() {
    let lab = Copy::new();
    let text = changed(&[
        ("status = \"works\"", "status = \"works_with_limits\""),
        ("adapter =", "limits = [\"<script>alert(1)</script> | [x](http://evil)\\nnext\"]\nadapter ="),
        (
            "steer-reaches-model = { outcome = \"pass\" }",
            "steer-reaches-model = { outcome = \"fail\", note = \"no text\" }",
        ),
    ]);
    lab.write("results/opencode/2026-12-22-linux.toml", &text);
    lab.set_status("opencode", Status::WorksWithLimits);
    lab.set_tested(1);
    let loaded = Lab::load(lab.path());
    assert_eq!(loaded.problems, Vec::<String>::new());
    let pages = pages::render(&loaded);
    let page = &pages.iter().find(|p| p.path == "integrations/opencode.md").unwrap().text;
    for expected in [
        "**Status: Works with limits**",
        "### 2026-12-22, Ubuntu 26.04",
        "Tool version: 1.2.3",
        "Latch version: 0.1.0",
        "Evidence: <https://example.com/log>",
        "| Reply with instructions | fail | no text |",
        "| Notice that the run ended | not run |  |",
        "- &lt;script&gt;alert(1)&lt;/script&gt; \\| \\[x\\](http://evil) next\n",
        "## Setup",
    ] {
        assert!(page.contains(expected), "`{expected}` missing from:\n{page}");
    }
    assert!(!page.contains("Review a diff"), "a page must not list what Latch cannot do yet");
    assert!(!page.contains("expect"), "a tested page must not show expectations");
    let orca = &pages.iter().find(|p| p.path == "integrations/orca.md").unwrap().text;
    assert!(orca.contains("Not tested yet"));
}

#[test]
fn setup_steps_use_only_commands_that_exist() {
    let docs = fs::read_to_string(committed().join("../docs/commands.md")).unwrap();
    let section = docs.split("### Not built yet").nth(1).expect("the section exists").split("\n## ").next().unwrap();
    let mut listed: Vec<&str> = section
        .lines()
        .filter(|l| l.starts_with("| `latch "))
        .flat_map(|l| l.split('|').nth(1).unwrap().split(','))
        .map(|command| command.trim().trim_matches('`').strip_prefix("latch ").unwrap())
        .collect();
    let mut known = recipe::NOT_BUILT.to_vec();
    listed.sort_unstable();
    known.sort_unstable();
    assert_eq!(listed, known, "docs/commands.md and NOT_BUILT differ");

    for adapter in Adapter::ALL {
        let [expected, setup, planned] = pages::template(*adapter);
        assert!(!expected.is_empty() && !setup.is_empty(), "{adapter}");
        assert_eq!(planned.is_empty(), *adapter == Adapter::A8, "{adapter}");
        assert_eq!(recipe::unbuilt_command(setup), None, "{adapter}");
        // What the first version of these pages told people to type.
        assert!(!setup.contains("one-time token"), "{adapter}");
    }
    for (text, found) in [
        ("run `latch run -- aider`", Some("latch run")),
        ("Then latch shim", Some("latch shim")),
        ("`latch hook gemini` as the command", Some("latch hook gemini")),
        ("`latch hook codex`, `latch init` and `latch-pty-run -- aider`", None),
    ] {
        assert_eq!(recipe::unbuilt_command(text).as_deref(), found, "{text}");
    }
}

#[test]
fn a_page_shows_the_steps_of_the_recipe_and_what_is_planned() {
    let pages = pages::render(&Lab::load(&committed()));
    let page = |id: &str| &pages.iter().find(|p| p.path == format!("integrations/{id}.md")).unwrap().text;
    assert!(page("pi").contains("3. In `integrations/pi/`, run `node dist/install.js`.\n"), "{}", page("pi"));
    assert!(!page("pi").contains("Planned, not built yet"));
    let gemini = page("gemini-cli");
    let (before, after) = gemini.split_once("Planned, not built yet:").expect("the part exists");
    assert!(!before.contains("latch hook gemini") && after.contains("`latch hook gemini`"), "{gemini}");
}

// --- Recipes ---------------------------------------------------------------

const PI: &str = "recipes/pi/recipe.toml";

#[test]
fn committed_recipe_schema_is_current() {
    let text = fs::read_to_string(committed().join("schema/recipe.schema.json")).unwrap();
    let command = "cargo run -p latch-compat -- schema --recipe > compat/schema/recipe.schema.json";
    assert_eq!(text, recipe::json_schema(), "run: {command}");
}

#[test]
fn every_directly_supported_tool_has_a_recipe() {
    let recipes = Lab::load(&committed()).recipes;
    let ids: Vec<&str> = recipes.iter().map(|r| r.tool.as_str()).collect();
    let expected = [
        "aider",
        "claude-code",
        "crush",
        "cursor",
        "factory-droid",
        "gemini-cli",
        "github-copilot",
        "goose",
        "mcp-server",
        "omp-oh-my-pi",
        "openai-codex",
        "opencode",
        "pi",
        "qwen-code",
        "zed",
    ];
    assert_eq!(ids, expected);
}

#[test]
fn recipe_check_refuses_each_kind_of_mistake() {
    let cases = [
        ("tool = \"pi\"", "tool = \"orca\"", "is not the directory's name"),
        ("adapter = \"A3\"", "adapter = \"A1\"", "but the matrix row starts with A3"),
        ("tool = \"pi\"", "tool = \"pi\"\ngeneric = true", "so the recipe is not generic"),
        ("2026-12-22", "2026-13-22", "is not a day"),
        ("\"https://", "\"http://", "is not a plain https URL"),
        ("schema_version", "version", "unknown field"),
        ("state = \"runnable\"", "state = \"ready\"", "unknown variant"),
        ("state = \"runnable\"", "state = \"waiting\"", "waiting_for belongs to"),
        ("state = \"runnable\"", "state = \"manual\"", "is `runnable` or `waiting`"),
        ("\"Start Pi again.\"", "\"Run `latch shim`.\"", "uses `latch shim`, which is not built"),
        ("pi/run.py\"", "pi/gone.py\"", "gone.py`"),
        ("\"compat/recipes/pi/run.py\"", "\"compat/recipes/pi/../../../x\"", "is not a path under"),
        ("\"compat/recipes/pi/run.py\"", "\"verify/claude-code.sh\"", "is not a path under"),
        ("_lib/recipe.py", "_lib/gone.py", "gone.py`"),
        ("\"deny-blocks\", ", "", "required scenario deny-blocks is not listed"),
        ("person = []", "person = [\"deny-blocks\"]", "deny-blocks is listed twice"),
        ("person = []", "person = [\"diff-review\"]", "diff-review cannot be run yet"),
        ("person = []", "person = [\"unknown-prompt\"]", "does not belong to adapter A3"),
        ("\"PI_CODING_AGENT_DIR\"", "", "needs run.config_variables"),
        ("\"ANTHROPIC_API_KEY\"", "\"key=abc\"", "is not the name of an environment variable"),
        ("\"To verify: ", "\"", "does not start with `To verify: `"),
    ];
    let lab = Copy::new();
    let original = lab.read(PI);
    for (from, to, message) in cases {
        lab.write(PI, &original);
        lab.edit(PI, from, to);
        let problems = lab.problems();
        assert!(problems.iter().any(|p| p.contains(message)), "`{message}` missing from {problems:#?}");
        let output = lab.run(&["recipe", "check"]);
        assert_eq!(output.status.code(), Some(1), "{message}");
        assert!(String::from_utf8(output.stdout).unwrap().contains(message), "{message}");
    }
    lab.write(PI, &original);
    assert!(lab.run(&["recipe", "check"]).status.success());
    fs::create_dir(lab.path().join("recipes/no-such-tool")).unwrap();
    lab.assert_one_problem("recipes/no-such-tool/recipe.toml:");
}

#[cfg(unix)]
#[test]
fn recipe_scripts_have_to_be_executable() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Copy::new();
    fs::set_permissions(lab.path().join("recipes/pi/run.py"), fs::Permissions::from_mode(0o644)).unwrap();
    lab.assert_one_problem("is not executable");
}

#[test]
fn recipe_list_and_show_print_the_recipes() {
    let lab = Copy::new();
    let list = String::from_utf8(lab.run(&["recipe", "list"]).stdout).unwrap();
    assert_eq!(list.lines().count(), 15);
    assert!(list.lines().any(|l| l.starts_with("pi ") && l.contains("runnable") && l.ends_with("pi/run.py")), "{list}");
    let shown = String::from_utf8(lab.run(&["recipe", "show", "zed"]).stdout).unwrap();
    for part in ["zed (A4, waiting)", "Planned, not built", "`latch acp-wrap`", "Not checked"] {
        assert!(shown.contains(part), "`{part}` missing from:\n{shown}");
    }
    assert_eq!(lab.run(&["recipe", "show", "no-such-tool"]).status.code(), Some(2));
}

// --- Evidence from a recipe's script -----------------------------------------

/// A result of Pi's recipe and the log it was made with.
fn recipe_result(change: impl Fn(&mut Vec<serde_json::Value>)) -> (String, String) {
    use sha2::{Digest, Sha256};
    let scenarios =
        ["approve-runs", "deny-blocks", "steer-reaches-model", "daemon-stopped", "timeout-falls-back", "edit-args"];
    let mut lines = vec![serde_json::json!({
        "what": "recipe", "ade_id": "pi", "adapter": "A3", "ade_version": "1.11.0", "latch_version": "latch 0.0.1",
        "latch_commit": "0123456789abcdef0123456789abcdef01234567", "clean_checkout": true, "built_by_script": true,
        "phone": "latch-testphone 0.0.1", "model": "example/model", "os_version": "Ubuntu 26.04",
        "started_at": "2026-12-22T10:00:00Z",
    })];
    for (index, scenario) in scenarios.iter().enumerate() {
        for round in 1..=2 {
            lines.push(serde_json::json!({
                "what": "round", "scenario": scenario, "round": round, "outcome": "pass", "seconds": 2.5, "requests": 1,
                "started_at": format!("2026-12-22T10:{:02}:00Z", index * 2 + round),
            }));
        }
    }
    lines.push(serde_json::json!({"what": "end", "finished_at": "2026-12-22T10:30:00Z"}));
    change(&mut lines);
    let log: String = lines.iter().map(|line| format!("{line}\n")).collect();
    let digest: String = Sha256::digest(log.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();

    let (head, end) = (&lines[0], &lines[lines.len() - 1]);
    let mut text = String::from(
        "schema_version = 1\nade_id = \"pi\"\ndate = \"2026-12-22\"\nos = \"linux\"\nos_version = \"Ubuntu 26.04\"\n\
         status = \"works\"\ntester = \"octocat\"\nevidence = []\nadapter = \"A3\"\nlatch_version = \"latch 0.0.1\"\n\
         ade_version = \"1.11.0\"\nphone = \"latch-testphone 0.0.1\"\n[scenarios]\n",
    );
    scenarios.iter().for_each(|s| text += &format!("{s} = {{ outcome = \"pass\" }}\n"));
    text += "[recipe_run]\nscript = \"compat/recipes/pi/run.py\"\n";
    for key in ["latch_commit", "clean_checkout", "built_by_script", "model", "started_at"] {
        text += &format!("{key} = {}\n", head[key]);
    }
    text += &format!("finished_at = {}\nlog_sha256 = \"{digest}\"\nrounds = [\n", end["finished_at"]);
    for line in lines.iter().filter(|line| line["what"] == "round") {
        let fields = ["scenario", "round", "outcome", "started_at", "seconds", "requests"];
        let fields: Vec<String> = fields.iter().map(|key| format!("{key} = {}", line[key])).collect();
        text += &format!("  {{ {} }},\n", fields.join(", "));
    }
    (text + "]\n", log)
}

const PI_RESULT: &str = "results/pi/2026-12-22-linux";

fn lab_with_pi_result(result: &str, log: Option<&str>) -> Copy {
    let lab = Copy::new();
    lab.write(&format!("{PI_RESULT}.toml"), result);
    if let Some(log) = log {
        lab.write(&format!("{PI_RESULT}.log"), log);
    }
    lab
}

#[test]
fn a_recipe_run_is_evidence_without_a_link() {
    let (text, log) = recipe_result(|_| {});
    let lab = lab_with_pi_result(&text, Some(&log));
    lab.assert_one_problem("lab_status is not_tested, but the results say works");
    lab.set_status("pi", Status::Works);
    lab.set_tested(1);
    assert_eq!(lab.problems(), Vec::<String>::new());
}

#[test]
fn a_recipe_run_has_to_carry_its_data() {
    type Change = Box<dyn Fn(&mut Vec<serde_json::Value>)>;
    let set = |line: usize, key: &'static str, value: serde_json::Value| -> Change {
        Box::new(move |lines| lines[line][key] = value.clone())
    };
    let cases: Vec<(Change, &str)> = vec![
        (Box::new(|lines| drop(lines.remove(2))), "approve-runs has 1 round, needs 2"),
        (Box::new(|lines| drop(lines.drain(1..3))), "approve-runs has no rounds"),
        (set(0, "clean_checkout", false.into()), "the checkout had changes"),
        (set(0, "built_by_script", false.into()), "did not build the Latch programs"),
        (set(0, "model", "scripted/scripted".into()), "does not name a model"),
        (set(0, "model", "default".into()), "does not name a model"),
        (set(0, "latch_commit", "0123456".into()), "not a full commit id"),
        (set(0, "started_at", "2026-12-21T23:59:59Z".into()), "not on 2026-12-22"),
        (set(0, "started_at", "2026-12-22 10:00".into()), "is not a time"),
        (set(1, "started_at", "2026-12-22T09:00:00Z".into()), "outside the time of the run"),
        (set(3, "started_at", "2026-12-22T10:01:30Z".into()), "not in the order"),
        (set(2, "round", 1.into()), "not numbered 1, 2"),
        (set(2, "seconds", 0.0.into()), "took no time"),
        (set(2, "requests", 0.into()), "without a request on the phone"),
        (set(2, "outcome", "fail".into()), "its worst round is `fail`"),
        (set(2, "outcome", "not_run".into()), "no outcome of a round"),
        (set(0, "ade_version", "9.9.9".into()), "the log says ade_version"),
        (set(0, "phone", "a real phone".into()), "the log says phone"),
    ];
    for (change, message) in cases {
        let (text, log) = recipe_result(change);
        let problems = lab_with_pi_result(&text, Some(&log)).problems();
        assert!(problems.iter().any(|p| p.contains(message)), "`{message}` missing from {problems:#?}");
    }
}

#[test]
fn a_recipe_run_has_to_match_its_log_and_script() {
    let (text, log) = recipe_result(|_| {});
    lab_with_pi_result(&text, None).assert_one_problem("the log 2026-12-22-linux.log of the recipe run");
    lab_with_pi_result(&text, Some(&log.replace("2.5", "2.6"))).assert_one_problem("is not the one");
    // The table changed after the run, and the log did not.
    let longer = text.replacen("seconds = 2.5", "seconds = 9.5", 1);
    lab_with_pi_result(&longer, Some(&log)).assert_one_problem("the rounds in the log are not the rounds");
    let other = text.replace("recipes/pi/run.py", "recipes/opencode/run.py");
    lab_with_pi_result(&other, Some(&log)).assert_one_problem("is not the script of this tool's recipe");
    // A scenario a person did needs a link.
    let more = text.replace("[recipe_run]", "run-complete = { outcome = \"pass\" }\n[recipe_run]");
    lab_with_pi_result(&more, Some(&log)).assert_one_problem("run-complete has no rounds");
    let linked = more.replace("evidence = []", "evidence = [\"https://example.com/log\"]");
    lab_with_pi_result(&linked, Some(&log)).assert_one_problem("the results say works");

    let lab = Copy::new();
    lab.write("results/pi/2026-12-22-linux.log", &log);
    lab.assert_one_problem("there is no 2026-12-22-linux.toml beside it");
}

#[test]
fn a_tool_whose_recipe_waits_has_no_result() {
    let lab = Copy::new();
    lab.write("results/gemini-cli/2026-12-22-linux.toml", &changed(&[("\"opencode\"", "\"gemini-cli\"")]));
    lab.assert_one_problem("recipes/gemini-cli says this cannot run yet");
}

// --- Summary ---------------------------------------------------------------

#[test]
fn summary_counts_add_up() {
    let lab = Copy::new();
    lab.write("results/opencode/2026-12-22-linux.toml", WORKS);
    lab.set_status("opencode", Status::Works);
    lab.set_tested(1);
    let output = lab.run(&["summary", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!((&json["total"], &json["tested"]), (&620.into(), &1.into()));
    assert_eq!((&json["by_status"]["works"], &json["by_status"]["not_tested"]), (&1.into(), &619.into()));
    for group in ["by_status", "by_tier", "by_primary_adapter", "by_wave"] {
        let sum: u64 = json[group].as_object().unwrap().values().map(|v| v.as_u64().unwrap()).sum();
        assert_eq!(sum, 620, "{group}");
    }
    let text = String::from_utf8(lab.run(&["summary"]).stdout).unwrap();
    assert!(text.starts_with("1 of 620 tested\n"));
}

// --- Import ----------------------------------------------------------------

const SHEET: &str = "\u{feff}#,Name,Category,GitHub stars,Entry tier,Adapters,Primary adapter,Secret plan,Lifecycle,\
Integration note (private),GitHub,Lab wave,Lab status,Integration page
3,Same Name!,WEB,,T4 (no star count),Not specified,None stated,hidden-word,Sunset / archived / 404,hidden-word,\
https://github.com/features/thing,Guide,Migration guide,example.org/migrate/same-name
1,OpenCode,IDE,1000,\"T1 (>1,000 stars)\",\"A1,A6\",A1,hidden-word,Active,hidden-word,\
https://github.com/some/repo,A,Works,example.org/integrations/opencode
2,Same (Name),Not recovered,10,T2 (10–999 stars),A3,A3,hidden-word,Active,,,D,Not yet tested,example.org/integrations/x
";

#[test]
fn import_keeps_public_columns_only() {
    let imported = import::import_text(SHEET, &Default::default()).unwrap();
    let (entries, problems) = matrix::parse(&imported.csv);
    assert_eq!(problems, Vec::<String>::new());
    assert!(!imported.csv.contains("hidden-word") && !imported.csv.contains("example.org"));

    let rows: Vec<_> = entries.iter().map(|e| (e.rank, e.id.as_str(), e.docs_slug.as_str())).collect();
    let expected = [
        (1, "opencode", "integrations/opencode"),
        (2, "same-name", "integrations/same-name"),
        (3, "same-name-3", "migrate/same-name-3"),
    ];
    assert_eq!(rows, expected);
    assert_eq!(entries[0].adapters, [Adapter::A1, Adapter::A6]);
    assert_eq!(entries[0].github_stars, Some(1000));
    assert_eq!(entries[0].repository.as_deref(), Some("https://github.com/some/repo"));
    assert_eq!(entries[2].repository, None);
    // The sheet says "Works", but there is no result.
    assert!(entries.iter().all(|e| e.lab_status == Status::NotTested));
    assert!(imported.report.contains("0 unchanged, 1 rewritten, 1 blanked"), "{}", imported.report);
    assert!(!imported.report.contains("hidden-word"));

    let earned = [("opencode".to_string(), vec![result(WORKS)])].into();
    let (entries, _) = matrix::parse(&import::import_text(SHEET, &earned).unwrap().csv);
    assert_eq!(entries[0].lab_status, Status::Works);
}

#[test]
fn import_reports_what_it_cannot_read() {
    let run = |from: &str, to: &str| {
        assert!(SHEET.contains(from));
        import::import_text(&SHEET.replacen(from, to, 1), &Default::default()).unwrap_err()
    };
    assert!(run("Lifecycle", "Life").contains("no column `Lifecycle`"));
    assert!(run(",IDE,", ",EDITOR,").contains("row 1: unknown category `EDITOR`"));
    assert!(run("\"A1,A6\"", "\"A1,B6\"").contains("row 1: unknown adapter `B6`"));
}
