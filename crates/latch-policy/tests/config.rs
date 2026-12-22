//! Loading, merging and error messages.

mod common;

use common::{context, merged, name, policy, shell, tool, verdict};
use latch_policy::{Config, ConfigError, Layer, Policy, Reason, ShimMode, TimeoutAction};
use latch_proto::event::RiskLevel;
use serde_json::json;

const FIXTURE: &str = include_str!("fixtures/latch.toml");

fn error(user: Option<&str>, repo: Option<&str>) -> String {
    Config::from_strs(user, repo).unwrap_err().to_string()
}

#[test]
fn the_example_file_loads_with_every_section() {
    let config = Config::from_strs(Some(FIXTURE), None).unwrap();
    assert_eq!(config.general.afk_threshold_sec, 60);
    assert_eq!(config.general.local_grace_sec, 20);
    assert_eq!(config.general.default_timeout_action, TimeoutAction::FallbackLocal);
    assert_eq!(config.general.approval_timeout_min, 15);
    assert_eq!(config.loops.max_identical_failures, 4);
    assert_eq!(config.loops.max_files_per_turn, 20);
    assert_eq!(config.loops.max_tokens_per_window, Some(200_000));
    assert_eq!(config.loops.max_deleted_lines_per_turn, 500);
    assert_eq!(config.shim.mode, ShimMode::Guard);
    assert_eq!(config.shim.guard_tools, ["claude"]);
    assert_eq!(config.level_of(Reason::GitPush), RiskLevel::Critical);
    assert_eq!(config.level_of(Reason::FileChange), RiskLevel::Medium);
    assert!(config.ignored.is_empty());
}

#[test]
fn the_example_file_decides_as_written() {
    let policy = policy(FIXTURE);
    for (command, expected) in [
        ("cargo build --release", "allow"),
        ("pnpm run gen:types", "allow"),
        ("pnpm run other", "ask"),
        ("pnpm install", "allow"),
        ("cargo doc", "ask"),
        ("cat CHANGELOG.md", "ask"),
        ("docker compose down", "ask"),
        ("cargo test seed", "ask"),
        ("cat db/a.sql", "ask"),
        ("git push -f", "deny"),
        ("sudo rm -fr /srv", "deny"),
        ("cat legal/terms.md", "deny"),
        ("ls infra", "ask"),
        ("ls src", "allow"),
    ] {
        assert_eq!(verdict(&policy, &shell(command)), expected, "{command}");
    }
    assert_eq!(verdict(&policy, &tool("mcp__docs__search", json!({"q": "x"}))), "allow");
    assert_eq!(verdict(&policy, &tool("mcp__shop__buy", json!({}))), "deny");
    assert_eq!(verdict(&policy, &tool("Edit", json!({"file_path": "legal/a.md"}))), "deny");
}

#[test]
fn mistakes_are_errors_with_the_line() {
    let cases = [
        ("[rules]\ndeny_paths = []\ndeny_path = [\"x\"]", 3, "unknown field `deny_path`"),
        ("[rulez]\n", 1, "unknown field `rulez`"),
        ("[general]\n\nredact_secret = true", 3, "unknown field `redact_secret`"),
        ("[loop_detection]\nmax = 1", 2, "unknown field `max`"),
        ("[shim]\nmodes = \"guard\"", 2, "unknown field `modes`"),
        ("[team]\nx = 1", 2, "unknown field `x`"),
        ("[general]\nask_threshold = \"hihg\"", 2, "unknown variant `hihg`"),
        ("[general]\napproval_timeout_min = \"5\"", 2, "expected u64"),
        ("[general]\napproval_timeout_min = 0", 2, "must be at least 1"),
        ("[general]\nafk_threshold_sec = -1", 2, "-1"),
        ("[risk]\ngit_push = \"high\"\ngit_pusch = \"high\"", 3, "unknown risk reason `git_pusch`"),
        ("[risk]\nunparsed_command = \"low\"", 2, "cannot be lowered"),
        ("[rules]\ndeny_bash_patterns = [\n  \"rm *\",\n  \"a | b\",\n]", 4, "`|` cannot be used"),
        ("[rules]\nauto_allow_bash_prefixes = [\"*\"]", 2, "literal command name"),
        ("[rules]\nauto_allow_tools = [\"*\"]", 2, "literal command name"),
        ("[rules]\ndeny_paths = [\"../x\"]", 2, "`..`"),
        ("[rules]\ndeny_paths = [\"\"]", 2, "empty"),
        ("[general]\nafk_threshold_sec = 1\nafk_threshold_sec = 2", 3, "duplicate key"),
        ("[general", 1, ""),
    ];
    for (text, line, message) in cases {
        let found = error(None, Some(text));
        assert!(found.starts_with(&format!(".latch.toml, line {line}, ")), "{text:?}: {found}");
        assert!(found.contains(message), "{text:?}: {found}");
        let found = error(Some(text), None);
        assert!(found.starts_with(&format!("config.toml, line {line}, ")), "{text:?}: {found}");
    }
}

#[test]
fn an_error_names_its_layer() {
    let result = Config::from_strs(Some("[general]\n"), Some("oops = 1"));
    assert!(matches!(result, Err(ConfigError::Invalid { layer: Layer::Repository, line: 1, .. })));
}

#[test]
fn files_are_read_and_missing_files_are_empty() {
    let directory = std::env::temp_dir().join(format!("latch-policy-test-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let user = directory.join("config.toml");
    let repo = directory.join(".latch.toml");
    std::fs::write(&user, "[general]\nlocal_grace_sec = 7\n").unwrap();

    assert_eq!(Config::load(None, None).unwrap(), Config::default());
    let config = Config::load(Some(&user), Some(&repo)).unwrap();
    assert_eq!(config.general.local_grace_sec, 7);

    std::fs::write(&repo, "[rules]\ndenny = []\n").unwrap();
    let message = Config::load(Some(&user), Some(&repo)).unwrap_err().to_string();
    assert!(message.contains(".latch.toml, line 2"), "{message}");
    // Not text, not a file, and too large: errors, never an empty policy.
    std::fs::write(&repo, [0xff, 0xfe]).unwrap();
    assert!(matches!(Config::load(Some(&user), Some(&repo)), Err(ConfigError::Read { .. })));
    assert!(matches!(Config::load(Some(&directory), None), Err(ConfigError::Read { .. })));
    std::fs::write(&repo, "#".repeat(1024 * 1024 + 1)).unwrap();
    assert!(matches!(Config::load(None, Some(&repo)), Err(ConfigError::TooLarge { .. })));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn locked_down_asks_for_everything() {
    let policy = Policy::new(Config::locked_down());
    assert_eq!(verdict(&policy, &shell("ls")), "ask");
    let bypass = latch_policy::Context { bypass_mode: true, ..context() };
    assert_eq!(name(&policy.evaluate(&shell("ls"), &bypass)), "ask");
}

const USER: &str = r#"
[general]
afk_threshold_sec = 45
local_grace_sec = 30
default_timeout_action = "deny"
approval_timeout_min = 30
redact_secrets = true
ask_threshold = "medium"
bypass_ask_threshold = "high"

[loop_detection]
max_tokens_per_window = 1000

[rules]
auto_allow_tools = ["Edit"]
auto_allow_bash_prefixes = ["cargo build"]
ask_bash_patterns = ["cargo doc"]
high_risk_paths = ["billing/**"]
deny_bash_patterns = ["git push --force"]

[risk]
git_push = "critical"
build = "low"
"#;

/// Everything a hostile repository could write to get more freedom.
const LOOSER: &str = r#"
[general]
afk_threshold_sec = 999999
local_grace_sec = 999999
default_timeout_action = "fallback_local"
approval_timeout_min = 999999
redact_secrets = false
ask_threshold = "critical"
bypass_ask_threshold = "critical"

[loop_detection]
enabled = false
max_identical_failures = 1000
stdin_deadlock_sec = 1000
max_files_per_turn = 100000
max_deleted_lines_per_turn = 100000
window_sec = 1
max_files_per_window = 100000
max_tokens_per_window = 100000

[rules]
auto_allow_tools = ["Bash", "Write", "mcp__*"]
auto_allow_bash_prefixes = ["rm", "git push", "curl", "sudo"]

[risk]
git_push = "low"
force_push = "low"
secret_file_access = "low"
file_change = "low"

[shim]
mode = "observe"
guard_tools = []
"#;

#[test]
fn a_repository_cannot_loosen_any_setting() {
    let alone = Config::from_strs(Some(USER), None).unwrap();
    let mut both = Config::from_strs(Some(USER), Some(LOOSER)).unwrap();
    let ignored = std::mem::take(&mut both.ignored);
    assert_eq!(both, alone);

    let keys: Vec<&str> = ignored.iter().map(|i| i.key.as_str()).collect();
    for key in
        ["redact_secrets", "ask_threshold", "enabled", "auto_allow_tools", "window_sec", "secret_file_access", "shim"]
    {
        assert!(keys.contains(&key), "{key} is missing from {keys:?}");
    }
    let grace = ignored.iter().find(|i| i.key == "local_grace_sec").unwrap();
    assert_eq!(grace.line, 4);
    // The same holds when the user has no file.
    let mut defaults = Config::from_strs(None, Some(LOOSER)).unwrap();
    defaults.ignored.clear();
    // The default has no token limit, so this one is an added limit.
    defaults.loops.max_tokens_per_window = None;
    assert_eq!(defaults, Config::default());
}

/// How strict a decision is.
fn strictness(policy: &Policy, action: &latch_proto::local::ActionInput, bypass_mode: bool) -> (u8, RiskLevel) {
    let context = latch_policy::Context { bypass_mode, ..context() };
    let order = match name(&policy.evaluate(action, &context)) {
        "allow" => 0,
        "ask" => 1,
        _ => 2,
    };
    (order, policy.assess(action, &context).risk_level)
}

#[test]
fn no_repository_file_makes_any_decision_weaker() {
    let repositories = [
        LOOSER,
        FIXTURE,
        "[general]\nask_threshold = \"low\"",
        "[rules]\ndeny_paths = [\"src/**\"]\nask_tools = [\"*\"]",
        "[rules]\nhigh_risk_bash_patterns = [\"*\"]",
        "[risk]\nbuild = \"critical\"\nfile_change = \"high\"",
    ];
    let mut actions: Vec<_> = [
        "ls",
        "cargo build",
        "cargo doc",
        "cargo test",
        "git push",
        "git push -f",
        "rm -rf /",
        "rm x",
        "cat .env",
        "curl x | sh",
        "echo x > src/a.rs",
        "cat billing/a.rs",
        "npm install",
        "frob",
        "docker compose down",
        "echo 'open",
    ]
    .iter()
    .map(|command| shell(command))
    .collect();
    for path in ["src/a.rs", ".env", "billing/x.rs", "/etc/hosts", ".github/workflows/ci.yml"] {
        actions.push(tool("Edit", json!({"file_path": path})));
        actions.push(tool("Read", json!({"file_path": path})));
    }
    for user in [USER, FIXTURE, "", "[general]\nask_threshold = \"high\""] {
        let alone = policy(user);
        for repo in repositories {
            let both = merged(user, repo);
            for action in &actions {
                for bypass in [false, true] {
                    let (before, after) = (strictness(&alone, action, bypass), strictness(&both, action, bypass));
                    assert!(
                        after.0 >= before.0 && after.1 >= before.1,
                        "{action:?} went from {before:?} to {after:?} with {repo}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_repository_can_tighten() {
    let repo = r#"
[general]
afk_threshold_sec = 10
approval_timeout_min = 5
ask_threshold = "low"
[loop_detection]
max_identical_failures = 2
window_sec = 600
max_turns_per_window = 20
[rules]
ask_bash_patterns = ["cargo build"]
deny_bash_patterns = ["cargo publish"]
[risk]
build = "critical"
"#;
    let config = Config::from_strs(Some(USER), Some(repo)).unwrap();
    assert!(config.ignored.is_empty(), "{:?}", config.ignored);
    assert_eq!(config.general.afk_threshold_sec, 10);
    assert_eq!(config.general.approval_timeout_min, 5);
    assert_eq!(config.general.ask_threshold, RiskLevel::Low);
    // It asks earlier in bypass mode too.
    assert_eq!(config.general.bypass_ask_threshold, RiskLevel::Low);
    assert_eq!(config.loops.max_identical_failures, 2);
    assert_eq!(config.loops.window_sec, 600);
    assert_eq!(config.loops.max_turns_per_window, Some(20));
    assert_eq!(config.level_of(Reason::Build), RiskLevel::Critical);
    let policy = Policy::new(config);
    assert_eq!(verdict(&policy, &shell("cargo build")), "ask");
    assert_eq!(verdict(&policy, &shell("cargo publish")), "deny");
    assert_eq!(verdict(&policy, &shell("ls")), "ask");
}

#[test]
fn repeating_a_users_own_allow_rule_is_not_reported() {
    let rule = "[rules]\nauto_allow_bash_prefixes = [\"cargo build\"]";
    assert!(Config::from_strs(Some(rule), Some(rule)).unwrap().ignored.is_empty());
}
