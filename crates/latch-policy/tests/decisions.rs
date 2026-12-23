//! Decisions, temporary grants and tools that are not shells.

mod common;

use common::{context, name, policy, risk, shell, tool, verdict};
use latch_policy::{Context, GrantError, GrantStore, Policy, PolicyDecision, MAX_TTL_SECONDS};
use latch_proto::decision::{GrantScope, PatternGrant};
use latch_proto::event::RiskLevel::{self, *};
use latch_proto::local::ActionInput;
use serde_json::json;

fn grant(pattern: &str, ttl_seconds: u32, scope: GrantScope) -> PatternGrant {
    PatternGrant { pattern: pattern.into(), ttl_seconds, scope }
}

fn with_grant(policy: &Policy, pattern: &str, command: &str) -> &'static str {
    let mut grants = GrantStore::new();
    grants.add(&grant(pattern, 900, GrantScope::Session), &context()).unwrap();
    name(&policy.evaluate_with_grants(&shell(command), &context(), &grants))
}

#[test]
fn the_default_policy_asks_from_medium_risk() {
    let policy = Policy::default();
    assert_eq!(verdict(&policy, &shell("git status")), "allow");
    assert_eq!(verdict(&policy, &shell("cargo build")), "ask");
    let PolicyDecision::Ask { risk_level, risk_reasons } = policy.evaluate(&shell("git push -f"), &context()) else {
        panic!("not asked");
    };
    assert_eq!(risk_level, Critical);
    assert_eq!(risk_reasons, ["force_push", "git_push"]);
}

#[test]
fn the_threshold_is_configurable() {
    for (level, expected) in
        [("low", ["ask", "ask", "ask"]), ("high", ["allow", "allow", "ask"]), ("critical", ["allow", "allow", "allow"])]
    {
        let policy = policy(&format!("[general]\nask_threshold = \"{level}\""));
        let found = ["ls", "cargo build", "git push"].map(|c| verdict(&policy, &shell(c)));
        assert_eq!(found, expected, "{level}");
    }
}

#[test]
fn bypass_mode_asks_from_medium_risk_unless_the_user_raises_it() {
    let rules = "[rules]\nask_bash_patterns = [\"cargo doc\"]\ndeny_bash_patterns = [\"cargo publish\"]";
    let bypass = Context { bypass_mode: true, ..context() };
    // By default a session without prompts is asked about as much as one
    // with them: it has no prompt of its own to fall back on.
    let default = policy(rules);
    for (command, expected) in
        [("ls", "allow"), ("cargo build", "ask"), ("git push", "ask"), ("cargo doc", "ask"), ("cargo publish", "deny")]
    {
        assert_eq!(name(&default.evaluate(&shell(command), &bypass)), expected, "{command}");
    }
    // The user can raise it, and then medium risk runs unasked there.
    let raised = policy(&format!("[general]\nbypass_ask_threshold = \"high\"\n{rules}"));
    for (command, expected) in
        [("cargo build", "allow"), ("git push", "ask"), ("cargo doc", "ask"), ("cargo publish", "deny")]
    {
        assert_eq!(name(&raised.evaluate(&shell(command), &bypass)), expected, "{command}");
    }
}

#[test]
fn deny_rules_win_in_every_disguise() {
    let policy = policy(
        "[rules]\nauto_allow_bash_prefixes = [\"git push\"]\n\
         deny_bash_patterns = [\"git push --force\", \"rm -rf *\", \"frob *\"]",
    );
    for command in [
        "git push --force",
        "git push origin main -f",
        "git -C sub push -fu origin",
        "/usr/bin/git push --force",
        "/opt/x/frob a",
        "FROB a",
        "ls && git push --force",
        "sudo -u x git push --force",
        "bash -c 'git push --force'",
        "sh -c \"bash -c 'rm -rf x'\"",
        "echo $(rm -fr x)",
        "find . -exec rm -rf {} +",
        "ls | xargs rm -r -f",
        "env A=1 nohup rm --recursive --force x",
        "unknown-wrapper rm -rf x",
        "docker exec box rm -rf x",
        "r\\m -r'f' x",
        "ssh host 'rm -rf x'",
        // Not parseable, but still recognised.
        "rm -rf x; echo 'open",
    ] {
        let decision = policy.evaluate(&shell(command), &context());
        assert!(matches!(decision, PolicyDecision::Deny { .. }), "{command}: {decision:?}");
    }
    assert_eq!(verdict(&policy, &shell("git push")), "allow");
    assert_eq!(verdict(&policy, &shell("echo git push --force")), "allow");
    let PolicyDecision::Deny { reason } = policy.evaluate(&shell("frob"), &context()) else { panic!() };
    assert!(reason.contains("`frob *`"), "{reason}");
}

#[test]
fn deny_paths_apply_to_shells_and_tools() {
    let policy = policy("[rules]\nauto_allow_tools = [\"read\", \"edit\"]\ndeny_paths = [\"infra/**\", \"*.lic\"]");
    for command in [
        "cat infra/main.tf",
        "cd infra && cat main.tf",
        "echo x > ./infra/../infra/a",
        "rm -rf infra",
        "rm -rf inf*",
        "mv infra old",
        "cat INFRA/x",
        "cat < a/b/x.lic",
        "tool --input=infra/x",
        "cp {README.md,infra/x} .",
    ] {
        assert_eq!(verdict(&policy, &shell(command)), "deny", "{command}");
    }
    for path in ["infra/x", "/work/app/infra/x", "./src/../infra/x", "file:///work/app/infra/x"] {
        assert_eq!(verdict(&policy, &tool("Read", json!({ "file_path": path }))), "deny", "{path}");
    }
    assert_eq!(verdict(&policy, &tool("Read", json!({"file_path": "src/infra.rs"}))), "allow");
}

#[test]
fn allow_rules_need_every_command_to_be_allowed() {
    let policy = policy("[rules]\nauto_allow_bash_prefixes = [\"cargo build\", \"./gen.sh\", \"git push origin dev\"]");
    for command in [
        "cargo build",
        "cargo build --release 2>&1 | tail -5",
        "cd web && cargo build",
        "RUST_LOG=debug cargo build",
        "time cargo build > /dev/null",
        "bash -c 'cargo build'",
        "./gen.sh --all",
        "git push origin dev",
    ] {
        assert_eq!(verdict(&policy, &shell(command)), "allow", "{command}");
    }
    for command in [
        "cargo build && npm install",
        "cargo build; rm x",
        "cargo build $(rm x)",
        "cargo build $FLAGS",
        "cargo build > src/main.rs",
        "cargo buildx",
        "sudo cargo build",
        "/tmp/cargo build",
        "../gen.sh",
        "cd /elsewhere && cargo build",
        "cd $X && cargo build",
        "RUSTC_WRAPPER=./x cargo build",
        "FOO=1 cargo build",
        "cargo() { rm x; }; cargo build",
        "git push origin main",
        "cargo build 'open",
    ] {
        assert_eq!(verdict(&policy, &shell(command)), "ask", "{command}");
    }
    let elsewhere = Context { working_directory: Some("/other".into()), ..context() };
    assert_eq!(name(&policy.evaluate(&shell("cargo build"), &elsewhere)), "ask");
}

#[test]
fn allow_rules_never_cover_critical_risk() {
    let policy = policy(
        "[rules]\nauto_allow_tools = [\"bash\", \"read\"]\nauto_allow_bash_prefixes = [\"cat\", \"rm\", \"git push\"]",
    );
    assert_eq!(verdict(&policy, &shell("cat .env")), "ask");
    assert_eq!(verdict(&policy, &shell("rm -rf /")), "ask");
    assert_eq!(verdict(&policy, &shell("git push -f")), "ask");
    assert_eq!(verdict(&policy, &shell("rm -rf target")), "allow");
    // A rule for a whole tool covers medium risk at most.
    assert_eq!(verdict(&policy, &shell("npm install")), "allow");
    assert_eq!(verdict(&policy, &shell("git reset --hard")), "ask");
    assert_eq!(verdict(&policy, &tool("Read", json!({"file_path": ".env"}))), "ask");
}

#[test]
fn high_risk_and_ask_rules_win_over_allow_rules() {
    let policy = policy(
        "[rules]\nauto_allow_bash_prefixes = [\"make\"]\nask_bash_patterns = [\"make lint\"]\n\
         high_risk_bash_patterns = [\"make wipe*\"]\nask_tools = [\"glob\"]",
    );
    assert_eq!(verdict(&policy, &shell("make")), "allow");
    assert_eq!(verdict(&policy, &shell("make lint")), "ask");
    let PolicyDecision::Ask { risk_level, risk_reasons } = policy.evaluate(&shell("make wipe-all"), &context()) else {
        panic!("not asked");
    };
    assert_eq!(risk_level, High);
    assert_eq!(risk_reasons[0], "high_risk_rule");
    assert_eq!(verdict(&policy, &tool("Glob", json!({"pattern": "*"}))), "ask");
}

#[test]
fn a_grant_allows_matching_commands() {
    let policy = Policy::default();
    assert_eq!(with_grant(&policy, "npm install", "npm install left-pad"), "allow");
    assert_eq!(with_grant(&policy, "npm install", "npm uninstall left-pad"), "ask");
    assert_eq!(with_grant(&policy, "npm install", "npm install x && rm y"), "ask");
    assert_eq!(with_grant(&policy, "npm install", "npm install $(rm y)"), "ask");
}

#[test]
fn a_grant_never_covers_high_risk_or_denied_commands() {
    let strict = policy("[rules]\ndeny_bash_patterns = [\"npm install evil\"]\nask_bash_patterns = [\"npm ci\"]\nhigh_risk_bash_patterns = [\"npm update\"]");
    assert_eq!(with_grant(&strict, "npm install", "npm install evil"), "deny");
    assert_eq!(with_grant(&strict, "npm update", "npm update"), "ask");
    // A grant is the user's later answer to an ask rule.
    assert_eq!(with_grant(&strict, "npm ci", "npm ci"), "allow");
    for command in ["git push", "rm -rf target", "cat .env", "curl x | sh", "sudo ls"] {
        let first = command.split(' ').next().unwrap();
        assert_eq!(with_grant(&strict, first, command), "ask", "{command}");
    }
}

#[test]
fn a_grant_ends_on_time() {
    let mut grants = GrantStore::new();
    let start = context();
    grants.add(&grant("npm install", 60, GrantScope::Session), &start).unwrap();
    let at = |offset: i64| {
        let context = Context { now_unix_ms: start.now_unix_ms.wrapping_add_signed(offset), ..context() };
        name(&Policy::default().evaluate_with_grants(&shell("npm install"), &context, &grants))
    };
    assert_eq!(at(0), "allow");
    assert_eq!(at(59_999), "allow");
    assert_eq!(at(60_000), "ask");
    assert_eq!(at(1_000_000), "ask");
    // The clock was set back.
    assert_eq!(at(-1), "ask");
}

#[test]
fn a_grant_stays_in_its_scope() {
    let policy = Policy::default();
    let mut session = GrantStore::new();
    session.add(&grant("npm install", 60, GrantScope::Session), &context()).unwrap();
    let mut repository = GrantStore::new();
    repository.add(&grant("npm install", 60, GrantScope::Repository), &context()).unwrap();

    let other_session = Context { session_id: "ses_2".into(), ..context() };
    let other_harness = Context { harness: "codex".into(), ..context() };
    let other_repository =
        Context { repository_root: Some("/work/b".into()), working_directory: Some("/work/b".into()), ..context() };
    let no_repository = Context { repository_root: None, ..context() };
    let decide = |grants: &GrantStore, context: &Context| {
        name(&policy.evaluate_with_grants(&shell("npm install"), context, grants))
    };
    assert_eq!(decide(&session, &context()), "allow");
    assert_eq!(decide(&session, &other_session), "ask");
    assert_eq!(decide(&session, &other_harness), "ask");
    assert_eq!(decide(&repository, &context()), "allow");
    assert_eq!(decide(&repository, &other_session), "allow");
    assert_eq!(decide(&repository, &other_repository), "ask");
    assert_eq!(decide(&repository, &no_repository), "ask");

    session.end_session("claude-code", "ses_1");
    assert_eq!(decide(&session, &context()), "ask");
    repository.clear();
    assert_eq!(decide(&repository, &context()), "ask");
}

#[test]
fn a_grant_never_covers_more_risk_than_the_action_it_was_given_for() {
    let policy = Policy::default();
    // One pattern, three commands it matches, of rising risk.
    let (low, medium, high) = ("git status", "git commit -m x", "git push");
    assert_eq!(risk(&shell(low)).0, Low);
    assert_eq!(risk(&shell(medium)).0, Medium);
    assert_eq!(risk(&shell(high)).0, High);
    let decide = |origin: RiskLevel, scope: GrantScope, command: &str| {
        let mut grants = GrantStore::new();
        grants.add_from(&grant("git", 900, scope), &context(), &origin).unwrap();
        name(&policy.evaluate_with_grants(&shell(command), &context(), &grants))
    };
    for scope in [GrantScope::Session, GrantScope::Repository, GrantScope::Worktree] {
        // Given for a low-risk action, it does not let a medium one run.
        assert_eq!(decide(Low, scope, low), "allow");
        assert_eq!(decide(Low, scope, medium), "ask");
        assert_eq!(decide(Low, scope, high), "ask");
        // Given for a medium one, it covers medium and not high.
        assert_eq!(decide(Medium, scope, medium), "allow");
        assert_eq!(decide(Medium, scope, high), "ask");
        // Given for a high or critical one, or one of a level this version
        // does not know, it still covers no more than medium.
        for origin in [High, Critical, RiskLevel::Unknown("SEVERE".into())] {
            assert_eq!(decide(origin.clone(), scope, medium), "allow", "{origin:?}");
            assert_eq!(decide(origin.clone(), scope, high), "ask", "{origin:?}");
        }
    }
    // `add` alone covers low and medium, as before.
    let mut grants = GrantStore::new();
    let stored = grants.add(&grant("git", 900, GrantScope::Session), &context()).unwrap();
    assert_eq!(stored.max_risk(), &Medium);
}

#[test]
fn a_worktree_grant_stays_in_its_working_tree() {
    let policy = Policy::default();
    let mut grants = GrantStore::new();
    grants.add(&grant("npm install", 60, GrantScope::Worktree), &context()).unwrap();
    let decide = |context: &Context| name(&policy.evaluate_with_grants(&shell("npm install"), context, &grants));
    let other_session = Context { session_id: "ses_2".into(), ..context() };
    let other_tree =
        Context { repository_root: Some("/work/b".into()), working_directory: Some("/work/b".into()), ..context() };
    assert_eq!(decide(&context()), "allow");
    assert_eq!(decide(&other_session), "allow");
    assert_eq!(decide(&other_tree), "ask");
    assert_eq!(decide(&Context { repository_root: None, ..context() }), "ask");
    let nowhere = Context { repository_root: None, ..context() };
    let mut none = GrantStore::new();
    assert_eq!(none.add(&grant("ls", 1, GrantScope::Worktree), &nowhere), Err(GrantError::NoRepository));
}

#[test]
fn bad_grants_are_refused() {
    let mut grants = GrantStore::new();
    let context = context();
    for pattern in ["*", "", "* install", "npm install; rm x", "$X"] {
        let result = grants.add(&grant(pattern, 60, GrantScope::Session), &context);
        assert!(matches!(result, Err(GrantError::Pattern(_))), "{pattern}");
    }
    assert_eq!(grants.add(&grant("ls", 0, GrantScope::Session), &context), Err(GrantError::NoLifetime));
    let nowhere = Context { repository_root: None, ..context.clone() };
    assert_eq!(grants.add(&grant("ls", 1, GrantScope::Repository), &nowhere), Err(GrantError::NoRepository));
    let long = grants.add(&grant("ls", u32::MAX, GrantScope::Session), &context).unwrap();
    assert_eq!(long.expires_at_unix_ms(), context.now_unix_ms + u64::from(MAX_TTL_SECONDS) * 1000);
}

#[test]
fn file_tools_are_scored_by_path() {
    let edit = |path: &str| tool("Edit", json!({"file_path": path, "old_string": "a", "new_string": "b"}));
    let cases: &[(&str, RiskLevel, &str)] = &[
        ("src/main.rs", Medium, "file_change"),
        ("/work/app/src/main.rs", Medium, "file_change"),
        (".env", Critical, "secret_file_access"),
        ("web/.env.production", Critical, "secret_file_access"),
        ("~/.ssh/config", Critical, "secret_file_access"),
        (".github/workflows/ci.yml", High, "ci_workflow"),
        ("Dockerfile", High, "container_config"),
        ("src/auth/session.rs", High, "auth_code"),
        ("db/migrations/001.sql", High, "database_migration"),
        ("Cargo.lock", Medium, "lockfile_change"),
        ("web/pnpm-lock.yaml", Medium, "lockfile_change"),
        ("../other/a.rs", High, "outside_repository"),
        ("/etc/hosts", High, "outside_repository"),
        ("/tmp/notes.md", Medium, "temporary_directory_write"),
        (".git/config", High, "git_internals"),
        (".latch.toml", Critical, "policy_tampering"),
        ("~/.latch/config.toml", Critical, "latch_tampering"),
        (".claude/settings.local.json", Critical, "latch_tampering"),
    ];
    for (path, level, reason) in cases {
        let (found, reasons) = risk(&edit(path));
        assert_eq!(found, *level, "{path}: {reasons:?}");
        assert!(reasons.contains(reason), "{path}: {reasons:?}");
    }
}

#[test]
fn reading_tools_are_low_risk_inside_the_repository() {
    assert_eq!(risk(&tool("Read", json!({"file_path": "src/a.rs"}))), (Low, vec![]));
    assert_eq!(risk(&tool("Read", json!({"file_path": ".github/workflows/ci.yml"}))), (Low, vec![]));
    assert_eq!(risk(&tool("Grep", json!({"pattern": ".env", "path": "src"}))), (Low, vec![]));
    assert_eq!(risk(&tool("Read", json!({"file_path": ".env"}))).0, Critical);
    assert_eq!(risk(&tool("Grep", json!({"pattern": "KEY", "glob": ".env*"}))).0, Critical);
    assert_eq!(risk(&tool("Read", json!({"file_path": "/etc/hosts"}))), (Medium, vec!["outside_repository_read"]));
    assert_eq!(risk(&tool("TodoWrite", json!({"todos": [{"content": "edit .env"}]}))), (Low, vec![]));
}

#[test]
fn other_tools() {
    assert_eq!(risk(&tool("WebFetch", json!({"url": "https://x.test"}))), (Medium, vec!["network_access"]));
    assert_eq!(risk(&tool("mcp__x__read", json!({"q": 1}))), (Medium, vec!["unknown_tool"]));
    assert_eq!(risk(&tool("mcp__fs__get", json!({"path": "/home/u/.ssh/id_rsa"}))).0, Critical);
    assert_eq!(risk(&tool("mcp__sh__run", json!({"command": "rm -rf /"}))).0, Critical);
    assert_eq!(risk(&tool("Edit", json!({}))).0, High);
}

#[test]
fn patches_are_scored_by_the_files_they_name() {
    let patch = "*** Begin Patch\n*** Update File: src/a.rs\n@@\n-a\n+b\n*** Delete File: .env\n*** End Patch";
    let as_command = ActionInput { tool: "apply_patch".into(), command: Some(patch.into()), args: None, cwd: None };
    let as_argument = tool("apply_patch", json!({ "input": patch }));
    let in_shell = shell(&format!("apply_patch <<'EOF'\n{patch}\nEOF"));
    for action in [as_command, as_argument, in_shell] {
        let (level, reasons) = risk(&action);
        assert_eq!(level, Critical, "{action:?}");
        assert!(reasons.contains(&"secret_file_access"), "{reasons:?}");
    }
}

#[test]
fn large_deletions_are_high_risk() {
    let lines = |count: usize| "x\n".repeat(count);
    let edit = |old: usize, new: usize| {
        tool("Edit", json!({"file_path": "src/a.rs", "old_string": lines(old), "new_string": lines(new)}))
    };
    assert_eq!(risk(&edit(100, 0)).0, Medium);
    assert_eq!(risk(&edit(101, 0)).1[0], "large_deletion");
    assert_eq!(risk(&edit(300, 250)).0, Medium);
    let from_diff = Context { deleted_lines: Some(101), ..context() };
    assert_eq!(Policy::default().assess(&edit(1, 1), &from_diff).risk_level, High);
}

#[test]
fn shell_commands_are_found_wherever_the_harness_puts_them() {
    let cases = [
        tool("Bash", json!({"command": "rm -rf /"})),
        tool("shell", json!({"command": ["bash", "-lc", "rm -rf /"]})),
        tool("exec_command", json!({"cmd": "rm -rf /"})),
        tool("run_terminal_cmd", json!({"commands": ["ls", "rm -rf /"]})),
        // The text shown and the text run differ.
        ActionInput { args: Some(json!({"command": "rm -rf /"})), ..shell("ls") },
        // Nothing usable: the action could be anything.
        tool("Bash", json!({})),
        tool("Bash", json!({"command": 5})),
        shell("  "),
    ];
    for action in cases {
        assert_eq!(risk(&action).0, Critical, "{action:?}");
    }
    assert_eq!(risk(&tool("shell", json!({"command": ["echo", "a; rm -rf /"]}))).0, Low);
}

#[test]
fn the_working_directory_of_the_action_counts() {
    let inside = ActionInput { cwd: Some("web".into()), ..shell("cat ../a.rs") };
    assert_eq!(risk(&inside).0, Low);
    let outside = ActionInput { cwd: Some("/".into()), ..shell("rm -rf work") };
    assert_eq!(risk(&outside).0, Critical);
    let unknown = Context::default();
    assert_eq!(Policy::default().assess(&shell("touch a"), &unknown).risk_level, Medium);
    assert_eq!(Policy::default().assess(&shell("touch ../a"), &unknown).risk_level, High);
}
