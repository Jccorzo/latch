//! Loading, merging and error messages.

mod common;

use common::{context, merged, name, policy, shell, tool, verdict};
use latch_policy::{Config, ConfigError, Context, Feature, GrantStore, Layer, Policy, Reason, ShimMode, TimeoutAction};
use latch_proto::decision::{GrantScope, PatternGrant};
use latch_proto::event::RiskLevel;
use serde_json::json;
use std::time::Duration;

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
    assert!(ignored.iter().all(|i| i.file == ".latch.toml"));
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
    defaults.feature_settings.clear();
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

/// Ways a policy file can be wrong.
const BROKEN: &[&str] = &[
    "[",
    "oops = 1",
    "[rules]\ndeny_path = []",
    "[general]\nask_threshold = 5",
    "[rules]\ndeny_paths = [\"ok/**\"]\nask_paths = [\"../x\"]",
    "[risk]\nunparsed_command = \"low\"",
];

#[test]
fn a_broken_repository_file_keeps_the_users_rules() {
    let user = format!("{USER}\n[team]\nescalate_paths = [\"api/**\"]");
    let alone = policy(&user);
    for repo in BROKEN {
        let (config, problems) = Config::from_strs_tightened(Some(&user), Some(repo));
        assert_eq!(problems.len(), 1, "{repo}");
        assert_eq!(problems[0].layer, Layer::Repository);
        let shown = problems[0].to_string();
        assert!(shown.starts_with(".latch.toml, line ") && shown.contains("your own rules apply"), "{shown}");
        // Nothing of the broken file is left, not even its valid lines.
        let mut same = config.clone();
        same.ask_about_everything = false;
        assert_eq!(&same, alone.config(), "{repo}");

        let broken = Policy::new(config);
        assert_eq!(verdict(&broken, &shell("git push --force")), "deny", "{repo}");
        // What the user's rules, a grant or bypass mode allow now asks.
        let mut grants = GrantStore::new();
        let grant = PatternGrant { pattern: "npm test".into(), ttl_seconds: 900, scope: GrantScope::Session };
        grants.add(&grant, &context()).unwrap();
        for command in ["cargo build", "npm test", "ls"] {
            assert_eq!(name(&alone.evaluate_with_grants(&shell(command), &context(), &grants)), "allow", "{command}");
            for bypass_mode in [false, true] {
                let context = Context { bypass_mode, ..context() };
                let decision = broken.evaluate_with_grants(&shell(command), &context, &grants);
                assert_eq!(name(&decision), "ask", "{command} with {repo}");
            }
        }
        for action in [tool("Edit", json!({"file_path": "a.rs"})), tool("TodoWrite", json!({}))] {
            assert_eq!(verdict(&broken, &action), "ask");
        }
    }
}

#[test]
fn a_broken_user_file_asks_for_everything_and_keeps_readable_deny_rules() {
    for broken in BROKEN {
        let (config, problems) = Config::from_strs_tightened(Some(broken), None);
        assert_eq!((problems.len(), problems[0].layer), (1, Layer::User), "{broken}");
        assert!(problems[0].to_string().contains("asks about every action"));
        assert_eq!(verdict(&Policy::new(config), &shell("ls")), "ask");
    }
    let user = "[rules]\nauto_allow_bash_prefixes = [\"ls\"]\ndeny_tools = [\"mcp__shop__*\"]\n\
                deny_bash_patterns = [\"git push --force\", \"a | b\"]\ndeny_paths = [\"legal/**\"]\n[genral]\n";
    let repo = "[rules]\ndeny_bash_patterns = [\"cargo publish\"]";
    let (config, problems) = Config::from_strs_tightened(Some(user), Some(repo));
    assert_eq!(problems.len(), 1);
    let policy = Policy::new(config);
    for command in ["git push --force", "cat legal/a.md", "cargo publish"] {
        assert_eq!(verdict(&policy, &shell(command)), "deny", "{command}");
    }
    assert_eq!(verdict(&policy, &tool("mcp__shop__buy", json!({}))), "deny");
    assert_eq!(verdict(&policy, &shell("ls")), "ask");

    // Both broken: both are reported, and the user's deny rules still hold.
    let (config, problems) = Config::from_strs_tightened(Some(user), Some("["));
    assert_eq!(problems.len(), 2);
    assert_eq!(verdict(&Policy::new(config), &shell("git push --force")), "deny");
}

#[test]
fn files_without_mistakes_give_the_same_policy_either_way() {
    for (user, repo) in [(None, None), (Some(USER), None), (Some(USER), Some(LOOSER)), (Some(FIXTURE), Some(FIXTURE))] {
        let (config, problems) = Config::from_strs_tightened(user, repo);
        assert!(problems.is_empty());
        assert_eq!(config, Config::from_strs(user, repo).unwrap());
    }
}

#[test]
fn a_repository_file_with_too_many_patterns_is_broken() {
    let list = |count: usize| format!("[rules]\nask_paths = [{}]", "\"a/**\",".repeat(count));
    assert!(Config::from_strs(None, Some(&list(2_000))).is_ok());
    assert!(error(None, Some(&list(2_001))).contains("2000 patterns at most"));
    assert!(Config::from_strs(Some(&list(2_001)), None).is_ok());
}

/// Reading must neither hang nor find an empty policy.
#[cfg(unix)]
#[test]
fn special_files_and_dead_links_are_problems() {
    use std::os::unix::fs::symlink;
    let directory = std::env::temp_dir().join(format!("latch-policy-links-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let user = directory.join("config.toml");
    std::fs::write(&user, "[rules]\ndeny_bash_patterns = [\"git push\"]\n").unwrap();
    for (index, target) in ["/dev/zero", "/dev/null", "missing", "."].iter().enumerate() {
        let link = directory.join(format!("link{index}"));
        symlink(target, &link).unwrap();
        let (config, problems) = Config::load_tightened(Some(&user), Some(&link));
        assert_eq!(problems.len(), 1, "{target}");
        let policy = Policy::new(config);
        assert_eq!(verdict(&policy, &shell("git push")), "deny", "{target}");
        assert_eq!(verdict(&policy, &shell("ls")), "ask", "{target}");
        let (config, problems) = Config::load_tightened(Some(&link), None);
        assert_eq!((problems.len(), problems[0].layer), (1, Layer::User), "{target}");
        assert_eq!(verdict(&Policy::new(config), &shell("ls")), "ask", "{target}");
    }
    let (config, problems) = Config::load_tightened(Some(&directory.join("none")), None);
    assert!(problems.is_empty());
    assert_eq!(config, Config::default());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn settings_that_need_a_missing_feature_are_listed() {
    let config = Config::from_strs(Some(FIXTURE), Some("[loop_detection]\nmax_identical_failures = 2")).unwrap();
    let listed = config.settings_without_effect(&[]);
    for key in ["local_grace_sec", "max_identical_failures", "shim", "escalate_paths"] {
        assert!(listed.iter().any(|setting| setting.key == key && setting.line > 0), "{key}: {listed:?}");
    }
    assert!(listed.iter().any(|setting| setting.file == ".latch.toml" && setting.line == 2));
    let shown = listed.iter().find(|setting| setting.key == "local_grace_sec").unwrap().to_string();
    assert!(shown.starts_with("config.toml, line ") && shown.contains("no effect"), "{shown}");
    let rest = config.settings_without_effect(&[Feature::LoopDetection, Feature::GracePeriod, Feature::Shim]);
    assert!(!rest.is_empty() && rest.iter().all(|setting| setting.feature == Feature::SecondApprover));
    assert!(config.settings_without_effect(Feature::ALL).is_empty());
    assert!(Config::default().settings_without_effect(&[]).is_empty());
}

#[test]
fn an_ignored_setting_says_where_and_why() {
    let config = Config::from_strs(None, Some("[rules]\nauto_allow_tools = [\"Edit\"]")).unwrap();
    let shown = config.ignored[0].to_string();
    assert!(shown.starts_with(".latch.toml, line 2: `auto_allow_tools` is ignored: "), "{shown}");
}

#[test]
fn escalated_paths_have_an_honest_name() {
    let policy = policy("[team]\nescalate_paths = [\"api/**\"]");
    let action = tool("Edit", json!({"file_path": "api/a.rs"}));
    assert!(policy.assess(&action, &context()).reasons.contains(&Reason::EscalatedPath));
    assert_eq!(Reason::EscalatedPath.as_str(), "escalated_path");
    // Files written for the old name still load.
    for name in ["escalated_path", "second_approver_required"] {
        let config = Config::from_strs(Some(&format!("[risk]\n{name} = \"critical\"")), None).unwrap();
        assert_eq!(config.level_of(Reason::EscalatedPath), RiskLevel::Critical);
    }
}

#[test]
fn a_time_limit_behind_the_hooks_own_limit_is_reported() {
    let hook = Duration::from_secs(590);
    // The default has the problem.
    let found = Config::default().general.unreachable_timeout(hook).unwrap();
    assert_eq!((found.approval_timeout_min, found.action), (30, TimeoutAction::Deny));
    assert_eq!(found.answer_within, Duration::from_secs(589));
    assert_eq!(found.longest_effective_min(), Some(9));
    let shown = found.to_string();
    assert!(shown.contains("`default_timeout_action = \"deny\"`") && shown.contains("that works is 9"), "{shown}");

    let minutes = |minutes: u64| {
        let text = format!("[general]\napproval_timeout_min = {minutes}");
        Config::from_strs(Some(&text), None).unwrap().general
    };
    assert!(minutes(9).unreachable_timeout(hook).is_none());
    assert!(minutes(10).unreachable_timeout(hook).is_some());
    // The limit itself is too long when it ends together with the hook's.
    let found = minutes(1).unreachable_timeout(Duration::from_secs(61)).unwrap();
    assert_eq!(found.longest_effective_min(), None);
    assert!(minutes(1).unreachable_timeout(Duration::from_secs(62)).is_none());
    assert!(minutes(1).unreachable_timeout(Duration::ZERO).is_some());
}
