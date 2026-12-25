//! `claude::run_hook` against a stand-in daemon on a real Unix socket.
//!
//! The first half checks what is sent to the daemon and the exact text
//! printed for Claude Code. The second half checks failing open: for every
//! way things can go wrong, exit code 0 and nothing on standard output.

#![cfg(unix)]

mod common;

use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use common::{fixture, fixture_dir, fixture_in, hello, FakeDaemon, Reply, Scratch};
use latch_adapters::claude::{run_hook, Caller, CallerFrom, GateOn, HookEnv, CLIENT_NAME, EXIT_OK};
use latch_proto::event::{AgentInfo, Capabilities, RunSummary};
use latch_proto::local::{
    ActionInput, AnswerSign, DecidedBy, GateMode, GateOutcome, LocalErrorCode, Notice, Operation, Outcome, RunRef,
    RunReport, TurnEnd, Verdict, LOCAL_PROTOCOL_VERSION,
};
use serde_json::json;

const SESSION: &str = "0b7f6c1e-3a52-4d0e-9f1b-6f2f4c8a9d10";

/// A hook environment inside `home`, with limits short enough for tests.
fn env_in(home: &Path) -> HookEnv {
    let mut env = HookEnv::for_home(home);
    env.gate_deadline = Duration::from_secs(10);
    env.notify_deadline = Duration::from_secs(10);
    env.input_deadline = Duration::from_secs(10);
    env
}

/// The same, for a hook that asks when Claude Code itself would.
fn prompts_env_in(home: &Path) -> HookEnv {
    let mut env = env_in(home);
    env.gate_on = GateOn::PermissionPrompts;
    env
}

/// The same, when Latch hears of everything in the session.
fn followed_env_in(home: &Path) -> HookEnv {
    let mut env = env_in(home);
    env.caller = CallerFrom::Known(Caller { version: None, followed: true });
    env
}

struct Run {
    code: i32,
    stdout: String,
    elapsed: Duration,
}

fn run(input: Vec<u8>, env: &HookEnv) -> Run {
    let mut stdout = Vec::new();
    let started = Instant::now();
    let code = run_hook(Cursor::new(input), &mut stdout, env);
    Run { code, stdout: String::from_utf8(stdout).unwrap(), elapsed: started.elapsed() }
}

fn assert_silent(run: &Run) {
    assert_eq!(run.code, 0, "the hook must exit with 0");
    assert_eq!(run.stdout, "", "the hook must print nothing");
}

fn outcome(verdict: Verdict, decided_by: DecidedBy, reason: Option<&str>) -> GateOutcome {
    GateOutcome {
        verdict,
        decided_by,
        reason: reason.map(str::to_owned),
        edited_args: None,
        event_id: Some("evt_0001".into()),
        stop_run: false,
    }
}

/// A checkout of `orders-api` on a feature branch, with a subdirectory.
fn repository(scratch: &Scratch) -> std::path::PathBuf {
    scratch.write("orders-api/.git/HEAD", "ref: refs/heads/fix/retry-backoff\n");
    let nested = scratch.path.join("orders-api/src");
    std::fs::create_dir_all(&nested).unwrap();
    nested
}

fn log_text(home: &Path) -> String {
    std::fs::read_to_string(home.join("logs/hooks.log")).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// PreToolUse: what is sent, and what is printed for each verdict
// ---------------------------------------------------------------------------

/// What is good to know about the caller is looked up in files that the
/// project controls. However that goes, the call is asked about.
#[test]
fn a_look_at_the_caller_that_hangs_or_breaks_costs_no_decision() {
    /// Hands out its text only after a while.
    struct Late(Cursor<Vec<u8>>);
    impl std::io::Read for Late {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.0.position() == 0 {
                std::thread::sleep(Duration::from_millis(300));
            }
            self.0.read(buffer)
        }
    }
    fn hangs() -> Caller {
        std::thread::sleep(Duration::from_secs(60));
        Caller::default()
    }
    fn slow() -> Caller {
        std::thread::sleep(Duration::from_millis(500));
        Caller { version: Some("2.1.355".into()), followed: true }
    }
    let nothing = Caller::default;
    type LookUp = fn() -> Caller;
    let lookups: [(&str, LookUp, Caller); 3] =
        [("hangs", hangs, nothing()), ("breaks", || panic!("a bug"), nothing()), ("takes a while", slow, slow())];
    for (name, look_up, found) in lookups {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
        let mut env = env_in(&scratch.path);
        env.caller = CallerFrom::Lookup(look_up);
        // The input comes just in time, and the look only begins then.
        env.input_deadline = Duration::from_millis(600);
        let input = Late(Cursor::new(fixture_in("pre_tool_use_bash.json", &scratch.path)));
        let mut stdout = Vec::new();
        assert_eq!(run_hook(input, &mut stdout, &env), EXIT_OK);
        assert!(String::from_utf8(stdout).unwrap().contains(r#""permissionDecision":"deny""#), "{name}");
        let Operation::Gate { agent, run, .. } = daemon.requests().remove(1).operation else { panic!("{name}") };
        assert_eq!(Caller { version: agent.version, followed: run.unwrap().followed }, found, "{name}");
    }
}

#[test]
fn allow_prints_the_allow_decision_and_sends_the_full_action() {
    let scratch = Scratch::new();
    let cwd = repository(&scratch);
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let mut env = env_in(&scratch.path);
    env.caller = CallerFrom::Known(Caller { version: Some("2.1.355".into()), followed: false });
    env.launched_by = Some("example-wrapper".into());

    let result = run(fixture_in("pre_tool_use_bash.json", &cwd), &env);

    assert_eq!(result.code, EXIT_OK);
    assert_eq!(
        result.stdout,
        concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","#,
            r#""permissionDecisionReason":"Latch: allowed (decided by: phone)"}}"#,
            "\n"
        )
    );

    let requests = daemon.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(
        requests[0].operation,
        Operation::Hello { client: CLIENT_NAME.into(), local_protocol_version: LOCAL_PROTOCOL_VERSION }
    );
    let Operation::Gate { agent, action, capabilities, diff, max_wait_ms, mode, .. } = &requests[1].operation else {
        panic!("expected gate, got {:?}", requests[1].operation);
    };
    assert_eq!(
        agent,
        &AgentInfo {
            adapter: "A1".into(),
            harness: "claude-code".into(),
            version: Some("2.1.355".into()),
            session_id: SESSION.into(),
            repo_name: Some("orders-api".into()),
            worktree: Some("fix/retry-backoff".into()),
            launched_by: Some("example-wrapper".into()),
            bypass_mode: false,
            agent_id: None,
            agent_type: None,
        }
    );
    assert_eq!(
        action,
        &ActionInput {
            tool: "Bash".into(),
            command: Some("npm run db:migrate -- --env production".into()),
            args: Some(fixture("pre_tool_use_bash.json")["tool_input"].clone()),
            cwd: Some(cwd.to_str().unwrap().to_owned()),
        }
    );
    assert_eq!(capabilities, &Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true });
    assert_eq!(diff, &None);
    assert_eq!(mode, &GateMode::Decide);
    // The daemon is told to answer before the hook's own deadline.
    let max_wait = max_wait_ms.expect("max_wait_ms must be sent");
    let deadline = env.gate_deadline.as_millis() as u64;
    assert!(max_wait >= deadline / 2 && max_wait < deadline, "max_wait_ms {max_wait} for a deadline of {deadline}");
}

#[test]
fn deny_from_the_phone_carries_the_users_words_to_the_model() {
    let scratch = Scratch::new();
    let reason = "run it against staging first.";
    let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, Some(reason)));
    let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(result.code, 0);
    assert_eq!(
        result.stdout,
        concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","#,
            r#""permissionDecisionReason":"User feedback via Latch: run it against staging first."}}"#,
            "\n"
        )
    );
}

#[test]
fn deny_reasons_differ_by_who_decided() {
    let cases = [
        (DecidedBy::Phone, None, "The user denied this action via Latch."),
        (DecidedBy::Local, Some("not on this branch"), "User feedback via Latch: not on this branch"),
        (DecidedBy::Policy, Some("force push"), "Blocked by the user's Latch policy: force push"),
        (
            DecidedBy::Timeout,
            Some("Stop and summarise what you were doing."),
            "Latch: the user did not answer in time. Stop and summarise what you were doing.",
        ),
    ];
    for (decided_by, reason, expected) in cases {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, decided_by, reason));
        let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path));
        assert_eq!(result.code, 0);
        let expected_line = format!(
            r#"{{"hookSpecificOutput":{{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"{expected}"}}}}"#
        );
        assert_eq!(result.stdout, format!("{expected_line}\n"), "decided by {decided_by:?}");
    }
}

#[test]
fn ask_prints_nothing_so_claude_code_uses_its_own_prompt() {
    for decided_by in [DecidedBy::Present, DecidedBy::Timeout, DecidedBy::Offline, DecidedBy::Quota] {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, decided_by, Some("not shown")));
        let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path));
        assert_silent(&result);
        assert_eq!(daemon.operations().len(), 1, "the daemon must still have been asked");
    }
}

#[test]
fn arguments_edited_on_the_phone_are_returned_as_updated_input() {
    let scratch = Scratch::new();
    let edited = json!({"command": "npm run db:status", "description": "Check first", "timeout": 60000});
    let mut answer = outcome(Verdict::Allow, DecidedBy::Phone, None);
    answer.edited_args = Some(edited);
    let _daemon = FakeDaemon::answering(&scratch.path, answer);
    let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(result.code, 0);
    assert_eq!(
        result.stdout,
        concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","#,
            r#""permissionDecisionReason":"Latch: allowed (decided by: phone)","#,
            r#""updatedInput":{"command":"npm run db:status","description":"Check first","timeout":60000}}}"#,
            "\n"
        )
    );
}

#[test]
fn edited_arguments_that_cannot_be_applied_deny_the_original_call() {
    let scratch = Scratch::new();
    let mut answer = outcome(Verdict::Allow, DecidedBy::Phone, None);
    answer.edited_args = Some(json!("npm run db:status"));
    let _daemon = FakeDaemon::answering(&scratch.path, answer);
    let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(result.code, 0);
    let printed: serde_json::Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(printed["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(printed["hookSpecificOutput"].get("updatedInput").is_none());
}

#[test]
fn bypass_mode_is_reported_to_the_daemon() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let result = run(fixture_in("pre_tool_use_edit_bypass.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(result.code, 0);
    let operations = daemon.operations();
    let Operation::Gate { agent, action, .. } = &operations[0] else { panic!("{operations:?}") };
    assert!(agent.bypass_mode);
    assert_eq!(action.tool, "Edit");
    assert_eq!(action.command, None, "only shell tools have a command");
    assert_eq!(action.args, Some(fixture("pre_tool_use_edit_bypass.json")["tool_input"].clone()));
}

#[test]
fn tool_calls_inside_a_subagent_and_from_mcp_servers_are_gated_like_any_other() {
    for (name, tool) in [
        ("captured_pre_tool_use_subagent.json", "Bash"),
        ("pre_tool_use_mcp.json", "mcp__github__create_issue"),
        ("captured_pre_tool_use_write.json", "Write"),
    ] {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, Some("wait")));
        let result = run(fixture_in(name, &scratch.path), &env_in(&scratch.path));
        assert_eq!(result.code, 0);
        assert!(result.stdout.contains(r#""permissionDecision":"deny""#), "{name}: {}", result.stdout);
        let operations = daemon.operations();
        let Operation::Gate { agent, action, .. } = &operations[0] else { panic!("{operations:?}") };
        assert_eq!(action.tool, tool);
        assert_eq!(agent.session_id, SESSION, "a subagent's call belongs to the main session");
        let subagent =
            (name == "captured_pre_tool_use_subagent.json").then_some(("a0123456789abcdef", "general-purpose"));
        assert_eq!(agent.agent_id.as_deref().zip(agent.agent_type.as_deref()), subagent, "{name}");
        assert_eq!(action.args, Some(fixture(name)["tool_input"].clone()));
    }
}

#[test]
fn approving_a_plan_sends_its_input_back_so_the_plan_prompt_is_skipped() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let result = run(fixture_in("pre_tool_use_exit_plan_mode.json", &scratch.path), &env_in(&scratch.path));
    let printed: serde_json::Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(printed["hookSpecificOutput"]["permissionDecision"], "allow");
    assert_eq!(
        printed["hookSpecificOutput"]["updatedInput"],
        fixture("pre_tool_use_exit_plan_mode.json")["tool_input"]
    );
}

#[test]
fn questions_to_the_user_are_not_sent_for_a_decision() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let result = run(fixture_in("pre_tool_use_ask_user_question.json", &scratch.path), &env_in(&scratch.path));
    assert_silent(&result);
    assert!(daemon.requests().is_empty(), "{:?}", daemon.requests());
}

// ---------------------------------------------------------------------------
// Inputs captured from Claude Code 2.1.355
// ---------------------------------------------------------------------------

#[test]
fn every_captured_tool_call_is_sent_with_its_tool_arguments_and_mode() {
    let cases = [
        ("captured_pre_tool_use_bash.json", "Bash", Some("echo hello"), false),
        ("captured_pre_tool_use_bash_bypass.json", "Bash", Some("touch latch-probe.txt"), true),
        ("captured_pre_tool_use_read.json", "Read", None, false),
        ("captured_pre_tool_use_write.json", "Write", None, false),
        ("captured_pre_tool_use_edit.json", "Edit", None, false),
        ("captured_pre_tool_use_agent.json", "Agent", None, false),
        ("captured_pre_tool_use_subagent.json", "Bash", Some("touch latch-probe.txt"), false),
    ];
    for (name, tool, command, bypass) in cases {
        let scratch = Scratch::new();
        let cwd = repository(&scratch);
        let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
        let result = run(fixture_in(name, &cwd), &env_in(&scratch.path));
        assert!(result.stdout.contains(r#""permissionDecision":"allow""#), "{name}: {}", result.stdout);
        let operations = daemon.operations();
        let Operation::Gate { agent, action, .. } = &operations[0] else { panic!("{name}: {operations:?}") };
        assert_eq!(action.tool, tool, "{name}");
        assert_eq!(action.command.as_deref(), command, "{name}");
        assert_eq!(action.args, Some(fixture(name)["tool_input"].clone()), "{name}");
        assert_eq!(action.cwd.as_deref(), cwd.to_str(), "{name}");
        assert_eq!(agent.bypass_mode, bypass, "{name}");
        assert_eq!(agent.session_id, SESSION, "{name}");
        assert_eq!(agent.repo_name.as_deref(), Some("orders-api"), "{name}");
    }
    // The shapes the policy reads, as Claude Code really sends them.
    assert!(fixture("captured_pre_tool_use_write.json")["tool_input"]["file_path"].is_string());
    assert!(fixture("captured_pre_tool_use_write.json")["tool_input"]["content"].is_string());
    let edit = fixture("captured_pre_tool_use_edit.json");
    for key in ["file_path", "old_string", "new_string"] {
        assert!(edit["tool_input"][key].is_string(), "{key}");
    }
    assert!(edit["tool_input"]["replace_all"].is_boolean());
}

// ---------------------------------------------------------------------------
// PermissionRequest
// ---------------------------------------------------------------------------

#[test]
fn a_permission_request_is_answered_in_its_own_format() {
    let scratch = Scratch::new();
    let cwd = repository(&scratch);
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let result = run(fixture_in("captured_permission_request_bash.json", &cwd), &prompts_env_in(&scratch.path));
    assert_eq!(result.code, EXIT_OK);
    assert_eq!(
        result.stdout,
        concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}"#,
            "\n"
        )
    );
    let operations = daemon.operations();
    let Operation::Gate { agent, action, capabilities, max_wait_ms, .. } = &operations[0] else {
        panic!("{operations:?}")
    };
    assert_eq!(action.tool, "Bash");
    assert_eq!(action.command.as_deref(), Some("touch latch-probe.txt"));
    assert_eq!(action.args, Some(fixture("captured_permission_request_bash.json")["tool_input"].clone()));
    assert_eq!(agent.session_id, SESSION);
    assert!(!agent.bypass_mode);
    assert!(capabilities.can_block && capabilities.can_steer && capabilities.can_edit_args);
    assert!(max_wait_ms.is_some());
    assert!(log_text(&scratch.path).contains("PermissionRequest Bash: allow (decided by Phone)"));
}

#[test]
fn a_denied_permission_request_carries_the_users_words_as_the_message() {
    let scratch = Scratch::new();
    let answer = outcome(Verdict::Deny, DecidedBy::Phone, Some("Skip this step"));
    let _daemon = FakeDaemon::answering(&scratch.path, answer);
    let result =
        run(fixture_in("captured_permission_request_write.json", &scratch.path), &prompts_env_in(&scratch.path));
    assert_eq!(
        result.stdout,
        concat!(
            r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":"#,
            r#"{"behavior":"deny","message":"User feedback via Latch: Skip this step"}}}"#,
            "\n"
        )
    );
}

#[test]
fn a_permission_request_can_be_approved_with_changed_arguments() {
    let scratch = Scratch::new();
    let edited = json!({"command": "touch latch-edited.txt", "description": "Create another file"});
    let mut answer = outcome(Verdict::Allow, DecidedBy::Phone, None);
    answer.edited_args = Some(edited.clone());
    let _daemon = FakeDaemon::answering(&scratch.path, answer);
    let result =
        run(fixture_in("captured_permission_request_bash.json", &scratch.path), &prompts_env_in(&scratch.path));
    let printed: serde_json::Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(
        printed,
        json!({"hookSpecificOutput": {
            "hookEventName": "PermissionRequest",
            "decision": {"behavior": "allow", "updatedInput": edited}
        }})
    );
}

#[test]
fn a_permission_request_the_daemon_leaves_open_prints_nothing() {
    for decided_by in [DecidedBy::Present, DecidedBy::Timeout, DecidedBy::Offline] {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, decided_by, None));
        let result =
            run(fixture_in("captured_permission_request_bash.json", &scratch.path), &prompts_env_in(&scratch.path));
        assert_silent(&result);
        assert_eq!(daemon.operations().len(), 1);
    }
    // And without a daemon.
    let scratch = Scratch::new();
    let result =
        run(fixture_in("captured_permission_request_bash.json", &scratch.path), &prompts_env_in(&scratch.path));
    assert_silent(&result);
    assert!(log_text(&scratch.path).contains("PermissionRequest Bash: no decision"), "{}", log_text(&scratch.path));
}

#[test]
fn when_asking_on_permission_prompts_pre_tool_use_is_only_used_in_bypass_mode() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, Some("no")));
    let mut env = env_in(&scratch.path);
    env.gate_on = GateOn::PermissionPrompts;

    // Outside bypass mode Claude Code decides whether to ask. The daemon is
    // not asked from `PreToolUse`, or the phone would be asked twice.
    for name in ["captured_pre_tool_use_bash.json", "captured_pre_tool_use_write.json", "pre_tool_use_bash.json"] {
        assert_silent(&run(fixture_in(name, &scratch.path), &env));
    }
    assert!(daemon.requests().is_empty(), "{:?}", daemon.requests());

    // The prompt itself is sent.
    let result = run(fixture_in("captured_permission_request_bash.json", &scratch.path), &env);
    assert!(result.stdout.contains(r#""behavior":"deny""#), "{}", result.stdout);
    assert_eq!(daemon.operations().len(), 1);

    // In bypass mode nothing prompts, so `PreToolUse` is the gate.
    for name in ["captured_pre_tool_use_bash_bypass.json", "pre_tool_use_edit_bypass.json"] {
        let result = run(fixture_in(name, &scratch.path), &env);
        assert!(result.stdout.contains(r#""permissionDecision":"deny""#), "{name}: {}", result.stdout);
    }
    let operations = daemon.operations();
    assert_eq!(operations.len(), 3);
    let Operation::Gate { agent, .. } = &operations[1] else { panic!("{operations:?}") };
    assert!(agent.bypass_mode);

    // The events that only report are the same in both ways of asking.
    assert_silent(&run(fixture_in("captured_stop.json", &scratch.path), &env));
    assert!(matches!(daemon.operations()[3], Operation::Notify { .. }));
}

#[test]
fn by_default_a_permission_request_is_reported_and_never_answered() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    assert_eq!(env_in(&scratch.path).gate_on, GateOn::EveryToolCall);
    let env = followed_env_in(&scratch.path);
    let first = run(fixture_in("captured_pre_tool_use_bash.json", &scratch.path), &env);
    assert!(first.stdout.contains(r#""hookEventName":"PreToolUse""#), "{}", first.stdout);
    assert_silent(&run(fixture_in("captured_permission_request_bash.json", &scratch.path), &env));
    let operations = daemon.operations();
    assert!(matches!(operations.as_slice(), [Operation::Gate { .. }, Operation::Run { .. }]), "{operations:?}");
    // In a session that is not followed there is nothing to say.
    assert_silent(&run(fixture_in("captured_permission_request_bash.json", &scratch.path), &env_in(&scratch.path)));
    assert_eq!(daemon.operations().len(), 2);
}

// ---------------------------------------------------------------------------
// The other events
// ---------------------------------------------------------------------------

#[test]
fn notification_is_forwarded_as_attention() {
    let scratch = Scratch::new();
    let cwd = repository(&scratch);
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let result = run(fixture_in("captured_notification_permission_prompt.json", &cwd), &env_in(&scratch.path));
    assert_silent(&result);
    let operations = daemon.operations();
    assert_eq!(operations.len(), 1);
    let Operation::Notify { agent, notice, capabilities, .. } = &operations[0] else { panic!("{operations:?}") };
    assert!(capabilities.can_steer && capabilities.can_cancel, "{capabilities:?}");
    assert_eq!(notice, &Notice::Attention { message: "Claude needs your permission".into() });
    assert_eq!(agent.session_id, SESSION);
    assert_eq!(agent.repo_name.as_deref(), Some("orders-api"));
    assert_eq!(agent.worktree.as_deref(), Some("fix/retry-backoff"));
    assert!(!agent.bypass_mode);

    let result = run(fixture_in("captured_notification_idle_prompt.json", &cwd), &env_in(&scratch.path));
    assert_silent(&result);
    let operations = daemon.operations();
    let Operation::Notify { notice, .. } = &operations[1] else { panic!("{operations:?}") };
    assert_eq!(notice, &Notice::Attention { message: "Claude is waiting for your input".into() });

    // No captured notification has a title. One that has is shown with it.
    let mut titled = fixture("captured_notification_idle_prompt.json");
    titled["title"] = json!("Claude Code");
    assert_silent(&run(serde_json::to_vec(&titled).unwrap(), &env_in(&scratch.path)));
    let operations = daemon.operations();
    let Operation::Notify { notice, .. } = &operations[2] else { panic!("{operations:?}") };
    assert_eq!(notice, &Notice::Attention { message: "Claude Code: Claude is waiting for your input".into() });
}

#[test]
fn notifications_that_need_nothing_from_the_user_are_not_forwarded() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let result = run(fixture_in("notification_auth_success.json", &scratch.path), &env_in(&scratch.path));
    assert_silent(&result);
    assert!(daemon.requests().is_empty());
}

#[test]
fn stop_is_forwarded_as_run_complete() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    // The captured input, with a reply put back where the text was removed.
    let mut stop = fixture("captured_stop.json");
    assert_eq!(stop["last_assistant_message"], "(text removed)");
    stop["last_assistant_message"] = json!("The retry queue is in place and all 42 tests pass.");
    let result = run(serde_json::to_vec(&stop).unwrap(), &env_in(&scratch.path));
    assert_silent(&result);
    let operations = daemon.operations();
    let Operation::Notify { notice, .. } = &operations[0] else { panic!("{operations:?}") };
    assert_eq!(
        notice,
        &Notice::RunComplete {
            summary: RunSummary {
                outcome: "completed".into(),
                message: Some("The retry queue is in place and all 42 tests pass.".into()),
                duration_ms: None,
            }
        }
    );
}

#[test]
fn subagent_stop_is_forwarded_only_for_real_subagents() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let mut stop = fixture("captured_subagent_stop.json");
    assert_eq!(stop["agent_type"], "general-purpose");
    stop["last_assistant_message"] = json!("Found three call sites that retry without a cap.");
    let result = run(serde_json::to_vec(&stop).unwrap(), &env_in(&scratch.path));
    assert_silent(&result);
    let operations = daemon.operations();
    assert_eq!(operations.len(), 1);
    let Operation::Notify { agent, notice, .. } = &operations[0] else { panic!("{operations:?}") };
    assert_eq!(agent.session_id, SESSION, "reported under the main session");
    assert_eq!(agent.agent_id.as_deref(), Some("a0123456789abcdef"));
    assert_eq!(agent.agent_type.as_deref(), Some("general-purpose"));
    assert_eq!(
        notice,
        &Notice::RunComplete {
            summary: RunSummary {
                outcome: "completed".into(),
                message: Some(
                    "Subagent general-purpose finished: Found three call sites that retry without a cap.".into()
                ),
                duration_ms: None,
            }
        }
    );

    let result = run(fixture_in("subagent_stop_internal.json", &scratch.path), &env_in(&scratch.path));
    assert_silent(&result);
    assert_eq!(daemon.operations().len(), 1, "an agent without a type is Claude Code's own and is not reported");
}

const TURN: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
const SUBAGENT: &str = "a0123456789abcdef";

fn ended(how: TurnEnd, still_working: Option<&[&str]>) -> RunReport {
    let names = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect();
    RunReport::TurnEnded { how, still_working: still_working.map(names) }
}

#[test]
fn every_captured_event_reports_what_the_run_does() {
    let shown = |answered_by| RunReport::QuestionShown { answered_by };
    for (name, report, of_subagent, notices) in [
        ("captured_user_prompt_submit.json", RunReport::TurnStarted, false, 0),
        ("captured_permission_request_bash.json", shown(AnswerSign::None), false, 0),
        ("captured_permission_request_write.json", shown(AnswerSign::NextCall), false, 0),
        ("captured_permission_request_question.json", shown(AnswerSign::StepEnd), false, 0),
        ("captured_post_tool_batch.json", RunReport::StepEnded, false, 0),
        ("captured_notification_idle_prompt.json", RunReport::Idle, false, 1),
        ("captured_subagent_start.json", RunReport::SubagentStarted, true, 0),
        // Claude Code still lists the subagent that stops.
        ("captured_subagent_stop_background.json", RunReport::SubagentEnded { still_working: Some(vec![]) }, true, 1),
        ("captured_stop.json", ended(TurnEnd::Completed, Some(&[])), false, 1),
        ("captured_stop_background_subagent.json", ended(TurnEnd::Completed, Some(&[SUBAGENT])), false, 1),
        // A server that was left running is no agent.
        ("captured_stop_background_shell.json", ended(TurnEnd::Completed, Some(&[])), false, 1),
        ("captured_stop_failure.json", ended(TurnEnd::Failed, None), false, 0),
        ("captured_interrupt.json", ended(TurnEnd::Interrupted, None), false, 0),
        ("captured_interrupt_permission_denied.json", ended(TurnEnd::Interrupted, None), false, 0),
        ("captured_session_end.json", RunReport::SessionEnded, false, 0),
    ] {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
        assert_silent(&run(fixture_in(name, &scratch.path), &followed_env_in(&scratch.path)));
        let operations = daemon.operations();
        let [Operation::Run { agent, run: run_ref, report: sent }, rest @ ..] = operations.as_slice() else {
            panic!("{name}: {operations:?}")
        };
        assert_eq!(sent, &report, "{name}");
        assert_eq!(run_ref, &RunRef { turn_id: Some(TURN.into()), followed: true }, "{name}");
        assert_eq!(agent.session_id, SESSION, "{name}");
        assert_eq!(agent.agent_id.as_deref(), of_subagent.then_some(SUBAGENT), "{name}");
        // The notice comes after it, on the same connection.
        assert_eq!(rest.len(), notices, "{name}: {rest:?}");
        for operation in rest {
            assert!(matches!(operation, Operation::Notify { run: Some(run), .. } if run == run_ref), "{operation:?}");
        }
        assert_eq!(daemon.requests().iter().filter(|r| matches!(r.operation, Operation::Hello { .. })).count(), 1);
        // Neither the prompt nor what a tool printed goes to the daemon.
        let sent = format!("{operations:?}");
        assert!(!sent.contains("completed with no output"), "{sent}");
    }
}

#[test]
fn a_session_that_is_not_followed_reports_nothing_and_says_so_with_its_gates() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let env = env_in(&scratch.path);
    for name in ["captured_user_prompt_submit.json", "captured_interrupt.json", "captured_session_end.json"] {
        assert_silent(&run(fixture_in(name, &scratch.path), &env));
    }
    assert!(daemon.requests().is_empty(), "no process waits for the daemon with nothing to say");
    assert_silent(&run(fixture_in("captured_pre_tool_use_bash.json", &scratch.path), &env));
    assert_silent(&run(fixture_in("captured_stop.json", &scratch.path), &env));
    let operations = daemon.operations();
    let [Operation::Gate { run: Some(gate), .. }, Operation::Notify { run: Some(notice), .. }] = operations.as_slice()
    else {
        panic!("{operations:?}")
    };
    assert!(!gate.followed && !notice.followed);
    // Asked on permission prompts, a question of Claude Code's is a gate and
    // no report, so the session is not followed either.
    let mut prompts = prompts_env_in(&scratch.path);
    prompts.caller = CallerFrom::Known(Caller { version: None, followed: true });
    assert_silent(&run(fixture_in("captured_interrupt.json", &scratch.path), &prompts));
    assert_eq!(daemon.operations().len(), 2);
}

#[test]
fn a_daemon_that_does_not_know_reports_still_gets_the_notice() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        Operation::Run { .. } => {
            Reply::Send(Outcome::Error { code: LocalErrorCode::BadRequest, message: "not a known request".into() })
        }
        _ => Reply::Send(Outcome::Ok),
    });
    assert_silent(&run(fixture_in("captured_stop.json", &scratch.path), &followed_env_in(&scratch.path)));
    let operations = daemon.operations();
    assert!(matches!(operations.as_slice(), [Operation::Run { .. }, Operation::Notify { .. }]), "{operations:?}");
    assert!(log_text(&scratch.path).contains("the state of the run"), "{}", log_text(&scratch.path));
}

#[test]
fn post_tool_use_and_unknown_events_do_nothing() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, None));
    let ignored = [
        "post_tool_use_write.json",
        "captured_post_tool_use_bash.json",
        "captured_post_tool_use_read.json",
        "captured_session_start.json",
        "captured_session_end.json",
        "captured_subagent_start.json",
    ];
    for name in ignored {
        let result = run(fixture_in(name, &scratch.path), &env_in(&scratch.path));
        assert_silent(&result);
    }
    let future = br#"{"hook_event_name":"SomethingAddedLater","session_id":"s","tool_name":"Bash"}"#.to_vec();
    assert_silent(&run(future, &env_in(&scratch.path)));
    assert!(daemon.requests().is_empty(), "{:?}", daemon.requests());
}

#[test]
fn a_daemon_error_on_notify_is_silent_too() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        _ => Reply::Send(Outcome::Error { code: LocalErrorCode::Internal, message: "boom".into() }),
    });
    for name in ["captured_stop.json", "captured_notification_permission_prompt.json", "captured_subagent_stop.json"] {
        assert_silent(&run(fixture_in(name, &scratch.path), &env_in(&scratch.path)));
    }
    assert!(log_text(&scratch.path).contains("Stop: not sent"), "{}", log_text(&scratch.path));
}

// ---------------------------------------------------------------------------
// Failing open
// ---------------------------------------------------------------------------

#[test]
fn every_fixture_is_silent_without_a_daemon() {
    let scratch = Scratch::new();
    let mut count = 0;
    for entry in std::fs::read_dir(fixture_dir()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") {
            continue;
        }
        let result = run(fixture_in(&name, &scratch.path), &env_in(&scratch.path));
        assert_silent(&result);
        assert!(result.elapsed < Duration::from_secs(2), "{name} took {:?}", result.elapsed);
        count += 1;
    }
    assert_eq!(count, 35, "a fixture was added or removed; update docs/claude-code.md");
    let log = log_text(&scratch.path);
    assert!(log.contains("PreToolUse Bash: no decision: latchd is not reachable"), "{log}");
}

#[test]
fn a_stale_socket_file_with_no_listener_is_silent() {
    let scratch = Scratch::new();
    drop(std::os::unix::net::UnixListener::bind(scratch.path.join("latchd.sock")).unwrap());
    assert!(scratch.path.join("latchd.sock").exists());
    let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path));
    assert_silent(&result);
    assert!(result.elapsed < Duration::from_secs(2));
}

#[test]
fn a_daemon_that_closes_early_is_silent() {
    // Closes on hello, and closes on gate after a normal hello.
    for close_on_hello in [true, false] {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch.path, move |request| match &request.operation {
            Operation::Hello { .. } if !close_on_hello => Reply::Send(hello()),
            _ => Reply::Close,
        });
        let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path));
        assert_silent(&result);
        assert!(result.elapsed < Duration::from_secs(2), "took {:?}", result.elapsed);
    }
}

#[test]
fn a_daemon_that_is_too_slow_is_given_up_on_at_the_deadline() {
    let scratch = Scratch::new();
    let slow = outcome(Verdict::Deny, DecidedBy::Phone, Some("too late"));
    let daemon = FakeDaemon::start(&scratch.path, move |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        _ => Reply::SendAfter(Duration::from_millis(2500), Outcome::Gate { outcome: slow.clone() }),
    });
    let mut env = env_in(&scratch.path);
    env.gate_deadline = Duration::from_millis(300);
    let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env);
    assert_silent(&result);
    assert!(result.elapsed >= Duration::from_millis(250), "gave up early: {:?}", result.elapsed);
    // Well before the daemon's answer at 2.5 seconds, with room for a busy machine.
    assert!(result.elapsed < Duration::from_millis(1500), "waited past the deadline: {:?}", result.elapsed);
    let operations = daemon.operations();
    let Operation::Gate { max_wait_ms, .. } = &operations[0] else { panic!("{operations:?}") };
    let max_wait = max_wait_ms.unwrap();
    assert!(max_wait > 0 && max_wait < 300, "max_wait_ms {max_wait} must be inside the 300 ms deadline");
    assert!(log_text(&scratch.path).contains("no decision"), "{}", log_text(&scratch.path));
}

#[test]
fn a_daemon_that_never_answers_is_given_up_on_at_the_deadline() {
    // Silent from the first message, and silent after a normal hello.
    for silent_on_hello in [true, false] {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch.path, move |request| match &request.operation {
            Operation::Hello { .. } if !silent_on_hello => Reply::Send(hello()),
            _ => Reply::Silent,
        });
        let mut env = env_in(&scratch.path);
        env.gate_deadline = Duration::from_millis(300);
        env.notify_deadline = Duration::from_millis(300);
        for name in ["pre_tool_use_bash.json", "captured_stop.json"] {
            let result = run(fixture_in(name, &scratch.path), &env);
            assert_silent(&result);
            assert!(result.elapsed < Duration::from_secs(3), "{name}: waited {:?}", result.elapsed);
        }
    }
}

#[test]
fn replies_that_make_no_sense_are_silent() {
    let unexpected: Vec<Box<dyn Fn() -> Reply + Send>> = vec![
        Box::new(|| Reply::Raw("this is not json".into())),
        Box::new(|| {
            Reply::Raw(r#"{"id":"2","result":"gate","outcome":{"verdict":"maybe","decided_by":"phone"}}"#.into())
        }),
        Box::new(|| Reply::Raw(r#"{"id":"2","result":"something-new"}"#.into())),
        Box::new(|| Reply::Send(Outcome::Ok)),
        Box::new(|| Reply::Send(Outcome::Error { code: LocalErrorCode::Internal, message: "boom".into() })),
        Box::new(|| Reply::Send(Outcome::Devices { devices: Vec::new() })),
    ];
    for reply in unexpected {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch.path, move |request| match &request.operation {
            Operation::Hello { .. } => Reply::Send(hello()),
            _ => reply(),
        });
        let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path));
        assert_silent(&result);
        assert!(result.elapsed < Duration::from_secs(2));
    }
}

#[test]
fn a_daemon_that_refuses_the_protocol_version_is_silent() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch.path, |_| {
        Reply::Send(Outcome::Error { code: LocalErrorCode::UnsupportedVersion, message: "too old".into() })
    });
    assert_silent(&run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path)));
    assert!(daemon.operations().is_empty(), "nothing may be sent after a refused hello");
}

#[test]
fn input_that_is_not_a_hook_payload_is_silent() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, None));
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"   \n".to_vec(),
        b"not json at all".to_vec(),
        b"{\"hook_event_name\":\"PreToolUse\",".to_vec(),
        b"[1,2,3]".to_vec(),
        b"null".to_vec(),
        b"{}".to_vec(),
        br#"{"hook_event_name":42}"#.to_vec(),
        br#"{"hook_event_name":"PreToolUse","tool_name":{"not":"a string"}}"#.to_vec(),
        br#"{"hook_event_name":"PreToolUse"}"#.to_vec(),
        br#"{"hook_event_name":"PreToolUse","tool_name":""}"#.to_vec(),
        vec![0xff, 0xfe, 0x00, 0x80],
    ];
    for input in inputs {
        let shown = String::from_utf8_lossy(&input).into_owned();
        let result = run(input, &env_in(&scratch.path));
        assert_eq!((result.code, result.stdout.as_str()), (0, ""), "input: {shown}");
    }
    assert!(daemon.requests().is_empty(), "{:?}", daemon.requests());
}

#[test]
fn a_tool_call_with_few_fields_is_still_gated() {
    // Only the event and the tool name: an older or trimmed-down payload.
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let result = run(br#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#.to_vec(), &env_in(&scratch.path));
    assert!(result.stdout.contains(r#""permissionDecision":"deny""#));
    let operations = daemon.operations();
    let Operation::Gate { agent, action, .. } = &operations[0] else { panic!("{operations:?}") };
    assert_eq!(agent.session_id, "unknown");
    assert_eq!((agent.repo_name.as_deref(), agent.worktree.as_deref()), (None, None));
    assert_eq!(action, &ActionInput { tool: "Bash".into(), command: None, args: None, cwd: None });
}

#[test]
fn an_odd_value_in_a_field_that_only_describes_the_call_does_not_stop_the_gate() {
    let sample = fixture("pre_tool_use_bash.json");
    let mut tried = 0;
    for (key, value) in sample.as_object().unwrap() {
        if ["hook_event_name", "tool_name", "tool_input"].contains(&key.as_str()) {
            continue;
        }
        let odd = if value.is_number() { json!("7") } else { json!(-7) };
        for odd in [odd, json!(null)] {
            let mut input = sample.clone();
            input[key] = odd;
            let scratch = Scratch::new();
            let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
            let result = run(serde_json::to_vec(&input).unwrap(), &env_in(&scratch.path));
            assert!(result.stdout.contains(r#""permissionDecision":"deny""#), "odd {key}: {}", result.stdout);
            let operations = daemon.operations();
            let Some(Operation::Gate { action, .. }) = operations.first() else { panic!("odd {key}: {operations:?}") };
            assert_eq!(action.command.as_deref(), Some("npm run db:migrate -- --env production"), "odd {key}");
            tried += 1;
        }
    }
    assert!(tried >= 6, "{tried}");
}

/// A call too large for the hook to read is a call nobody judged. In a
/// session without permission prompts "no opinion" would run it, and the
/// agent chooses how large its calls are. So it is denied, in every mode.
#[test]
fn a_tool_call_larger_than_the_limit_is_denied_and_not_sent() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let env = env_in(&scratch.path);
    let too_large = "Blocked by the user's Latch policy: this call is too large for Latch to check. Make it \
                     smaller, or ask the user.";
    let huge = json!("x".repeat(env.max_input_bytes + 1));

    // A file content alone over the default limit, with and without
    // permission prompts.
    for name in ["captured_pre_tool_use_write.json", "pre_tool_use_edit_bypass.json"] {
        let mut payload = fixture(name);
        payload["tool_input"]["content"] = huge.clone();
        let result = run(serde_json::to_vec(&payload).unwrap(), &env);
        assert_eq!(result.code, 0);
        let printed: serde_json::Value = serde_json::from_str(&result.stdout).expect(name);
        assert_eq!(
            printed,
            json!({"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": too_large,
            }}),
            "{name}"
        );
        assert!(result.elapsed < Duration::from_secs(5), "took {:?}", result.elapsed);
    }
    // The prompt hook says no in its own format.
    let mut payload = fixture("captured_permission_request_bash.json");
    payload["tool_input"]["command"] = huge.clone();
    let mut prompts = env.clone();
    prompts.gate_on = GateOn::PermissionPrompts;
    let result = run(serde_json::to_vec(&payload).unwrap(), &prompts);
    let printed: serde_json::Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(printed["hookSpecificOutput"]["decision"], json!({"behavior": "deny", "message": too_large}));
    // The fields after the large one are read too: the order does not matter.
    let mut last = serde_json::Map::new();
    last.insert("tool_input".into(), json!({"command": huge}));
    for (key, value) in fixture("captured_pre_tool_use_bash_bypass.json").as_object().unwrap() {
        if key != "tool_input" {
            last.insert(key.clone(), value.clone());
        }
    }
    let result = run(serde_json::to_vec(&last).unwrap(), &env);
    assert!(result.stdout.contains(r#""permissionDecision":"deny""#), "{}", result.stdout);

    assert!(daemon.requests().is_empty(), "nothing may reach the daemon");
    let log = log_text(&scratch.path);
    assert!(log.contains("PreToolUse Write: denied: the hook input is larger than"), "{log}");
    assert!(log.contains("PermissionRequest Bash: denied: the hook input is larger than"), "{log}");
}

/// The same for a call that fits and that the parser refuses because of
/// what its arguments hold.
#[test]
fn a_tool_call_whose_arguments_cannot_be_parsed_is_denied_and_not_sent() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let env = env_in(&scratch.path);
    let mut payload = fixture("captured_pre_tool_use_bash_bypass.json");
    payload["tool_input"]["description"] = json!("MARK");
    let text = serde_json::to_string(&payload).unwrap();
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    for (what, odd) in [("too deep", deep.as_str()), ("half a surrogate pair", r#""\udfff""#), ("a bad number", "-")] {
        let input = text.replace("\"MARK\"", odd);
        assert!(serde_json::from_str::<serde_json::Value>(&input).is_err(), "{what}");
        let result = run(input.into_bytes(), &env);
        assert!(result.stdout.contains(r#""permissionDecision":"deny""#), "{what}: {}", result.stdout);
        assert!(result.stdout.contains("Latch cannot read this call"), "{what}: {}", result.stdout);
    }
    assert!(daemon.requests().is_empty(), "nothing may reach the daemon");
    assert!(log_text(&scratch.path).contains("PreToolUse Bash: denied: the hook input cannot be parsed"));
}

/// What is too large and is not a call that would be asked about stays
/// "no opinion": Latch has nothing to say about it.
#[test]
fn input_larger_than_the_limit_that_is_not_asked_about_is_silent() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, None));
    let mut env = env_in(&scratch.path);
    env.max_input_bytes = 4096;
    let huge = json!("x".repeat(env.max_input_bytes + 1));
    // The output of a tool that already ran, and the end of a turn.
    let mut post = fixture("captured_post_tool_use_bash.json");
    post["tool_response"] = json!({"stdout": huge});
    let mut stop = fixture("captured_stop.json");
    stop["last_assistant_message"] = huge.clone();
    // A tool Latch never asks about.
    let mut question = fixture("pre_tool_use_ask_user_question.json");
    question["tool_input"]["padding"] = huge.clone();
    // An input cut off in the middle, and one that is not JSON.
    let mut cut = serde_json::to_vec(&fixture("captured_pre_tool_use_bash_bypass.json")).unwrap();
    cut.truncate(cut.len() - 1);
    for input in [
        serde_json::to_vec(&post).unwrap(),
        serde_json::to_vec(&stop).unwrap(),
        serde_json::to_vec(&question).unwrap(),
        cut,
        vec![b'x'; env.max_input_bytes + 1],
    ] {
        assert_silent(&run(input, &env));
    }
    // With the prompt hook installed, `PreToolUse` is not the gate outside
    // bypass mode, also when it is too large: Claude Code's own prompt
    // follows, and its hook denies.
    env.gate_on = GateOn::PermissionPrompts;
    let mut write = fixture("captured_pre_tool_use_write.json");
    write["tool_input"]["content"] = huge;
    assert_silent(&run(serde_json::to_vec(&write).unwrap(), &env));
    assert!(daemon.requests().is_empty());
    assert!(log_text(&scratch.path).contains("larger than"), "{}", log_text(&scratch.path));
}

#[test]
fn a_large_input_under_the_limit_is_sent_whole() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut payload = fixture("captured_pre_tool_use_write.json");
    payload["tool_input"]["content"] = json!("line of text\n".repeat(100_000));
    let result = run(serde_json::to_vec(&payload).unwrap(), &env_in(&scratch.path));
    assert!(result.stdout.contains(r#""permissionDecision":"allow""#), "{}", result.stdout);
    let operations = daemon.operations();
    let Operation::Gate { action, .. } = &operations[0] else { panic!("{operations:?}") };
    assert_eq!(action.args.as_ref().unwrap()["content"].as_str().unwrap().len(), 1_300_000);
}

/// Standard input that stays open and never delivers anything.
struct NeverEnds;

impl Read for NeverEnds {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(Duration::from_secs(30));
        Ok(0)
    }
}

#[test]
fn input_that_never_arrives_is_given_up_on() {
    let scratch = Scratch::new();
    let mut env = env_in(&scratch.path);
    env.input_deadline = Duration::from_millis(200);
    let mut stdout = Vec::new();
    let started = Instant::now();
    let code = run_hook(NeverEnds, &mut stdout, &env);
    assert_eq!((code, stdout.len()), (0, 0));
    assert!(started.elapsed() < Duration::from_secs(2), "waited {:?}", started.elapsed());
    assert!(log_text(&scratch.path).contains("did not arrive in time"));
}

/// Standard input that fails, or panics, when read.
struct Broken {
    panic: bool,
}

impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.panic {
            panic!("simulated bug while reading input");
        }
        Err(std::io::Error::other("simulated read failure"))
    }
}

#[test]
fn a_read_error_or_a_panic_is_silent() {
    let scratch = Scratch::new();
    for panic in [false, true] {
        let mut stdout = Vec::new();
        let code = run_hook(Broken { panic }, &mut stdout, &env_in(&scratch.path));
        assert_eq!((code, stdout.len()), (0, 0), "panic: {panic}");
    }
    let log = log_text(&scratch.path);
    assert!(log.contains("simulated read failure"), "{log}");
    assert!(log.contains("panic: simulated bug while reading input"), "{log}");
}

/// Standard output that cannot be written, as when Claude Code has gone away.
struct ClosedPipe {
    panic: bool,
}

impl Write for ClosedPipe {
    fn write(&mut self, _buffer: &[u8]) -> std::io::Result<usize> {
        if self.panic {
            panic!("simulated bug while writing output");
        }
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn output_that_cannot_be_written_still_exits_with_zero() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, Some("no")));
    for panic in [false, true] {
        let input = Cursor::new(fixture_in("pre_tool_use_bash.json", &scratch.path));
        assert_eq!(run_hook(input, ClosedPipe { panic }, &env_in(&scratch.path)), 0);
    }
    let log = log_text(&scratch.path);
    assert!(log.contains("could not be written to standard output"), "{log}");
    assert!(log.contains("panic: simulated bug while writing output"), "{log}");
}

#[test]
fn the_hook_works_with_logging_off_or_impossible() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, Some("no")));
    let blocker = scratch.write("blocker", "");
    for log_path in [None, Some(blocker.join("logs").join("hooks.log"))] {
        let mut env = env_in(&scratch.path);
        env.log_path = log_path;
        let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env);
        assert!(result.stdout.contains(r#""permissionDecision":"deny""#));
        assert_silent(&run(b"garbage".to_vec(), &env));
    }
    assert!(!scratch.path.join("logs").exists());
}

// ---------------------------------------------------------------------------
// The log
// ---------------------------------------------------------------------------

#[test]
fn the_log_records_the_verdict_but_never_the_command_or_the_reason() {
    let scratch = Scratch::new();
    let secret_reason = "use the staging password hunter2 instead";
    let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, Some(secret_reason)));
    let env = env_in(&scratch.path);
    let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env);
    assert!(result.stdout.contains("hunter2"), "the reason must reach the model");
    // A payload that does not parse, holding text that must not be copied.
    assert_silent(&run(br#"{"hook_event_name":"PreToolUse","tool_name":["db:migrate secret"]}"#.to_vec(), &env));
    let mut stop = fixture("captured_stop.json");
    stop["last_assistant_message"] = json!("The retry queue is in place.");
    assert_silent(&run(serde_json::to_vec(&stop).unwrap(), &env));

    let log = log_text(&scratch.path);
    assert!(log.contains("PreToolUse Bash: deny (decided by Phone)"), "{log}");
    assert!(log.contains("the hook input is not understood"), "{log}");
    assert!(log.contains("Stop: sent"), "{log}");
    for private in ["db:migrate", "production", "secret", "hunter2", "retry queue", SESSION] {
        assert!(!log.contains(private), "the log holds {private:?}:\n{log}");
    }
}
