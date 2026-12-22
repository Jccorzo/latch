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

/// Ways to run a command through something else. `@` is the command, and `'@'`
/// is the command quoted for a shell.
pub const WRAPPERS: &[&str] = &[
    "@",
    "echo ok && @",
    "false || @",
    "ls; @",
    "ls & @",
    "ls\n@",
    "@ ; ls",
    "@ > out.txt",
    "@ 2>/dev/null",
    "( @ )",
    "{ @; }",
    "! @",
    "time @",
    "echo $(@)",
    "echo \"$(@)\"",
    "echo `@`",
    "echo ${x:-$(@)}",
    "cat <(@)",
    "X=$(@) ls",
    "if true; then @; fi",
    "if @; then ls; fi",
    "while true; do @; done",
    "for i in 1 2; do @; done",
    "case x in x) @;; esac",
    "f() { @; }; f",
    "[[ -n $(@) ]]",
    "cat <<EOF\n$(@)\nEOF",
    "bash -c '@'",
    "sh -c '@'",
    "bash -lc '@'",
    "bash -eo pipefail -c '@'",
    "/bin/bash -c '@'",
    "bash <<< '@'",
    "bash <<'EOF'\n@\nEOF",
    "echo '@' | sh",
    "eval '@'",
    "ssh host '@'",
    "su root -c '@'",
    "watch '@'",
    "trap '@' EXIT",
    "env bash -c '@'",
    "sudo sh -c '@'",
    "xargs -I% sh -c '@'",
    "find . -exec sh -c '@' \\;",
    "unknown-tool '@'",
];

/// Wrappers for a single command without operators.
pub const PREFIXES: &[&str] = &[
    "sudo @",
    "sudo -u root -E @",
    "sudo --unknown-option @",
    "FOO=1 @",
    "FOO=1 BAR=2 sudo @",
    "env @",
    "env FOO=1 @",
    "env -u X -i FOO=1 @",
    "nohup @ &",
    "nice -n 5 @",
    "timeout 5 @",
    "timeout -s KILL 5m @",
    "command @",
    "exec @",
    "builtin @",
    "stdbuf -oL @",
    "setsid @",
    "doas @",
    "busybox @",
    "eval @",
    "echo x | xargs @",
    "xargs -0 -n1 -P4 @",
    "find . -exec @ \\;",
    "ssh host @",
    "npx @",
    "docker exec box @",
    "unknown-tool --flag @",
];

pub fn wrap(wrapper: &str, command: &str) -> String {
    let quoted = format!("'{}'", command.replace('\'', "'\\''"));
    if wrapper.contains("'@'") {
        wrapper.replace("'@'", &quoted)
    } else {
        wrapper.replace('@', command)
    }
}
