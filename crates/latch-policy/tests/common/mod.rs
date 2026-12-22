#![allow(dead_code)] // Each test file uses a part of this module.

use latch_policy::{Config, Context, Policy, PolicyDecision};
use latch_proto::event::RiskLevel;
use latch_proto::local::ActionInput;

pub const ROOT: &str = "/work/app";

pub fn shell(command: &str) -> ActionInput {
    ActionInput { tool: "Bash".into(), command: Some(command.into()), args: None, cwd: None }
}

pub fn tool(name: &str, args: serde_json::Value) -> ActionInput {
    ActionInput { tool: name.into(), command: None, args: Some(args), cwd: None }
}

pub fn context() -> Context {
    Context {
        working_directory: Some(ROOT.into()),
        repository_root: Some(ROOT.into()),
        session_id: "ses_1".into(),
        harness: "claude-code".into(),
        now_unix_ms: 1_000_000,
        ..Default::default()
    }
}

pub fn policy(user: &str) -> Policy {
    Policy::new(Config::from_strs(Some(user), None).unwrap())
}

pub fn merged(user: &str, repo: &str) -> Policy {
    Policy::new(Config::from_strs(Some(user), Some(repo)).unwrap())
}

/// Level and reason names under the default configuration.
pub fn risk(action: &ActionInput) -> (RiskLevel, Vec<&'static str>) {
    let found = Policy::default().assess(action, &context());
    (found.risk_level, found.reasons.iter().map(|r| r.as_str()).collect())
}

/// `allow`, `ask` or `deny`.
pub fn verdict(policy: &Policy, action: &ActionInput) -> &'static str {
    name(&policy.evaluate(action, &context()))
}

pub fn name(decision: &PolicyDecision) -> &'static str {
    match decision {
        PolicyDecision::Allow { .. } => "allow",
        PolicyDecision::Deny { .. } => "deny",
        PolicyDecision::Ask { .. } => "ask",
    }
}
