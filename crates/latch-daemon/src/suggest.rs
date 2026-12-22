//! The pattern grants an approval request suggests.
//!
//! A phone cannot propose a grant: an `APPROVE_PATTERN` decision carries
//! one of the grants the event listed, unchanged
//! (`docs/protocol/04-decisions.md`, "pattern_grant"). This module makes
//! that list. It is short and narrow on purpose:
//!
//! 1. the command itself, as a pattern;
//! 2. the command without its options, when that is shorter: `cargo test`
//!    for `cargo test --workspace`.
//!
//! A pattern is listed only when the policy, given that grant, would let
//! this same action run. That one test covers a good deal: a pattern the
//! policy cannot read, an action of high risk (no grant covers one), a line
//! of several commands, a command that writes through a redirect or runs
//! under `sudo`.
//!
//! Nothing is suggested for an action of critical risk, when the user's
//! configuration sets the lifetime to zero, or when the phone is not shown
//! the real command: a pattern made from it would show what was hidden.

use latch_policy::{Context, GrantStore, Policy, PolicyDecision};
use latch_proto::decision::{GrantScope, PatternGrant, MAX_GRANT_TTL_SECONDS, MAX_SUGGESTED_GRANTS};
use latch_proto::event::RiskLevel;
use latch_proto::local::ActionInput;

/// The grants to list in the event for `action`, narrowest first.
///
/// - `risk`: the risk the event states for the action.
/// - `shown_as_it_is`: the phone is shown the command unchanged.
/// - `ttl_seconds`: the lifetime every suggestion carries. Zero means that
///   this workstation gives no grants.
pub fn suggest_grants(
    policy: &Policy,
    action: &ActionInput,
    context: &Context,
    risk: &RiskLevel,
    shown_as_it_is: bool,
    ttl_seconds: u32,
) -> Vec<PatternGrant> {
    let Some(command) = action.command.as_deref() else { return Vec::new() };
    if ttl_seconds == 0 || !shown_as_it_is || *risk >= RiskLevel::Critical {
        return Vec::new();
    }
    // The narrowest reach there is a holder for.
    let scope = if context.repository_root.is_some() { GrantScope::Worktree } else { GrantScope::Session };
    let words: Vec<&str> = command.split_whitespace().collect();
    let without_options: Vec<&str> = words.iter().copied().take_while(|word| !word.starts_with('-')).collect();
    let mut patterns = vec![words.join(" ")];
    if without_options.len() >= 2 && without_options.len() < words.len() {
        patterns.push(without_options.join(" "));
    }
    patterns
        .into_iter()
        .map(|pattern| PatternGrant { pattern, ttl_seconds: ttl_seconds.min(MAX_GRANT_TTL_SECONDS), scope })
        .filter(|grant| grant.is_within_limits() && lets_it_run(policy, action, context, risk, grant))
        .take(MAX_SUGGESTED_GRANTS)
        .collect()
}

/// True when the policy, holding `grant` and nothing else, allows `action`.
fn lets_it_run(
    policy: &Policy,
    action: &ActionInput,
    context: &Context,
    risk: &RiskLevel,
    grant: &PatternGrant,
) -> bool {
    let mut grants = GrantStore::new();
    if grants.add_from(grant, context, risk).is_err() {
        return false;
    }
    matches!(policy.evaluate_with_grants(action, context, &grants), PolicyDecision::Allow { .. })
}

#[cfg(test)]
mod tests {
    use latch_policy::Config;

    use super::*;

    fn context() -> Context {
        Context {
            working_directory: Some("/work/app".into()),
            repository_root: Some("/work/app".into()),
            session_id: "ses_1".into(),
            harness: "claude-code".into(),
            now_unix_ms: 1_000_000,
            ..Context::default()
        }
    }

    fn shell(command: &str) -> ActionInput {
        ActionInput { tool: "Bash".into(), command: Some(command.into()), args: None, cwd: None }
    }

    fn suggested(command: &str) -> Vec<String> {
        let policy = Policy::default();
        let risk = policy.assess(&shell(command), &context()).risk_level;
        suggest_grants(&policy, &shell(command), &context(), &risk, true, 900)
            .into_iter()
            .map(|grant| {
                assert_eq!((grant.ttl_seconds, grant.scope), (900, GrantScope::Worktree));
                grant.pattern
            })
            .collect()
    }

    #[test]
    fn the_command_itself_and_the_command_without_its_options() {
        assert_eq!(suggested("cargo build"), ["cargo build"]);
        assert_eq!(suggested("cargo test --workspace"), ["cargo test --workspace", "cargo test"]);
        assert_eq!(suggested("  cargo   test  -p   core "), ["cargo test -p core", "cargo test"]);
        assert_eq!(
            suggested("cargo run --bin server -- --port 80"),
            ["cargo run --bin server -- --port 80", "cargo run"]
        );
        // One word before the options is the program alone: too wide.
        assert_eq!(suggested("make -j8"), ["make -j8"]);
        assert_eq!(suggested("npm install left-pad"), ["npm install left-pad"]);
    }

    #[test]
    fn nothing_for_what_no_grant_would_cover() {
        // High and critical risk.
        for command in ["git push origin main", "git push --force", "rm -rf /"] {
            assert!(suggested(command).is_empty(), "{command}");
        }
        // Several commands, a redirect, a wrapper, a value known only when
        // it runs: the policy gives no grant its way with these.
        for command in ["cargo build && cargo test", "cargo build > out.txt", "sudo cargo build", "cargo build $X"] {
            assert!(suggested(command).is_empty(), "{command}");
        }
        // A tool call without a command.
        let policy = Policy::default();
        let tool = ActionInput { tool: "Write".into(), command: None, args: None, cwd: None };
        assert!(suggest_grants(&policy, &tool, &context(), &RiskLevel::Medium, true, 900).is_empty());
    }

    #[test]
    fn nothing_when_the_risk_the_event_states_is_critical() {
        let policy = Policy::default();
        let action = shell("cargo build");
        let with = |risk: RiskLevel| suggest_grants(&policy, &action, &context(), &risk, true, 900).len();
        assert_eq!(with(RiskLevel::Medium), 1);
        assert_eq!(with(RiskLevel::Critical), 0);
        assert_eq!(with(RiskLevel::Unknown("SEVERE".into())), 0);
    }

    #[test]
    fn nothing_when_grants_are_off_or_the_command_is_not_shown_as_it_is() {
        let policy = Policy::default();
        let action = shell("cargo build");
        let risk = RiskLevel::Medium;
        assert_eq!(suggest_grants(&policy, &action, &context(), &risk, true, 900).len(), 1);
        assert!(suggest_grants(&policy, &action, &context(), &risk, true, 0).is_empty());
        assert!(suggest_grants(&policy, &action, &context(), &risk, false, 900).is_empty());
    }

    #[test]
    fn the_lifetime_is_the_configured_one_and_never_over_the_protocols() {
        let policy = Policy::default();
        let action = shell("cargo build");
        let ttl =
            |seconds| suggest_grants(&policy, &action, &context(), &RiskLevel::Medium, true, seconds)[0].ttl_seconds;
        assert_eq!(ttl(60), 60);
        assert_eq!(ttl(900), 900);
        assert_eq!(ttl(MAX_GRANT_TTL_SECONDS), MAX_GRANT_TTL_SECONDS);
        assert_eq!(ttl(u32::MAX), MAX_GRANT_TTL_SECONDS);
    }

    #[test]
    fn the_scope_is_the_working_tree_when_there_is_one() {
        let policy = Policy::default();
        let action = shell("cargo build");
        let nowhere = Context { repository_root: None, ..context() };
        let grants = suggest_grants(&policy, &action, &nowhere, &RiskLevel::Medium, true, 900);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].scope, GrantScope::Session);
    }

    #[test]
    fn a_deny_rule_or_a_long_command_gives_nothing() {
        let config = Config::from_strs(Some("[rules]\ndeny_bash_patterns = [\"cargo publish\"]\n"), None).unwrap();
        let policy = Policy::new(config);
        let action = shell("cargo publish");
        assert!(suggest_grants(&policy, &action, &context(), &RiskLevel::Medium, true, 900).is_empty());
        let long = format!("cargo build {}", "x".repeat(300));
        assert!(suggested(&long).is_empty());
    }
}
