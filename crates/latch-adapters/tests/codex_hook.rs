//! `codex::run_hook` against a stand-in daemon on a real Unix socket.
//!
//! The first half checks what is sent to the daemon and the exact answer
//! printed for Codex. The second half checks failing open: for every way
//! things can go wrong, exit code 0 and nothing on standard output.
//!
//! The payloads in `tests/fixtures/codex/hooks/` were written by hand from
//! Codex's generated hook schemas; none was captured from a running Codex.
//! See `docs/codex.md`.

#![cfg(unix)]

mod common;

use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{hello, FakeDaemon, Reply, Scratch};
use latch_adapters::codex::{run_hook, HookEnv, HookInput, CLIENT_NAME, EDIT_NOT_APPLIED, EXIT_OK};
use latch_proto::event::{AgentInfo, Capabilities, RunSummary};
use latch_proto::local::{
    ActionInput, DecidedBy, GateOutcome, LocalErrorCode, Notice, Operation, Outcome, Verdict, LOCAL_PROTOCOL_VERSION,
};
use serde_json::{json, Value};

const SESSION: &str = "019b6f2e-7a41-7c20-9d53-2f6f1c0a4e11";

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/codex/hooks")
}

fn fixture(name: &str) -> Value {
    let path = fixture_dir().join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()))
}

/// A sample payload with `cwd` replaced, as bytes ready to feed to the hook.
fn fixture_in(name: &str, cwd: &Path) -> Vec<u8> {
    let mut value = fixture(name);
    value["cwd"] = Value::String(cwd.to_str().unwrap().to_owned());
    serde_json::to_vec(&value).unwrap()
}

/// A hook environment inside `home`, with limits short enough for tests.
fn env_in(home: &Path) -> HookEnv {
    let mut env = HookEnv::for_home(home);
    env.gate_deadline = Duration::from_secs(10);
    env.notify_deadline = Duration::from_secs(10);
    env.input_deadline = Duration::from_secs(10);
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

/// The one JSON line the hook printed.
fn printed(run: &Run) -> Value {
    assert_eq!(run.code, EXIT_OK);
    assert!(run.stdout.ends_with('\n'), "{:?}", run.stdout);
    assert_eq!(run.stdout.matches('\n').count(), 1, "more than one line: {:?}", run.stdout);
    serde_json::from_str(&run.stdout).unwrap()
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
fn repository(scratch: &Scratch) -> PathBuf {
    scratch.write("orders-api/.git/HEAD", "ref: refs/heads/fix/retry-backoff\n");
    let nested = scratch.path.join("orders-api/src");
    std::fs::create_dir_all(&nested).unwrap();
    nested
}

fn log_text(home: &Path) -> String {
    std::fs::read_to_string(home.join("logs/hooks.log")).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// PermissionRequest: what is sent, and what is printed for each verdict
// ---------------------------------------------------------------------------

#[test]
fn allow_prints_the_allow_decision_and_sends_the_full_action() {
    let scratch = Scratch::new();
    let cwd = repository(&scratch);
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let mut env = env_in(&scratch.path);
    env.harness_version = Some("0.142.0".into());
    env.launched_by = Some("example-wrapper".into());

    let result = run(fixture_in("permission_request_bash.json", &cwd), &env);

    assert_eq!(
        printed(&result),
        json!({"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": {"behavior": "allow"}}})
    );

    let requests = daemon.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(
        requests[0].operation,
        Operation::Hello { client: CLIENT_NAME.into(), local_protocol_version: LOCAL_PROTOCOL_VERSION }
    );
    let Operation::Gate { agent, action, capabilities, diff, max_wait_ms, .. } = &requests[1].operation else {
        panic!("expected gate, got {:?}", requests[1].operation);
    };
    assert_eq!(
        agent,
        &AgentInfo {
            adapter: "A1".into(),
            harness: "codex".into(),
            version: Some("0.142.0".into()),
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
            command: Some("pnpm prisma migrate deploy".into()),
            args: Some(json!({"command": "pnpm prisma migrate deploy", "description": "Apply the pending migration"})),
            cwd: Some(cwd.to_str().unwrap().to_owned()),
        }
    );
    // Codex refuses changed input and interruption from this event.
    assert_eq!(
        capabilities,
        &Capabilities { can_block: true, can_steer: true, can_edit_args: false, can_cancel: false }
    );
    assert_eq!(diff, &None);
    let max_wait = max_wait_ms.expect("the hook must tell the daemon how long it can wait");
    assert!(max_wait > 5_000 && max_wait < 10_000, "max_wait_ms {max_wait} is not inside the 10 s deadline");
}

#[test]
fn deny_carries_the_users_words_to_the_model() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(
        &scratch.path,
        outcome(Verdict::Deny, DecidedBy::Phone, Some("Run it against staging first.")),
    );
    let result = run(fixture_in("permission_request_bash.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(
        printed(&result),
        json!({"hookSpecificOutput": {
            "hookEventName": "PermissionRequest",
            "decision": {"behavior": "deny", "message": "User feedback via Latch: Run it against staging first."}
        }})
    );
    assert_eq!(daemon.operations().len(), 1);
}

#[test]
fn ask_prints_nothing_so_codex_shows_its_own_prompt() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let result = run(fixture_in("permission_request_bash.json", &scratch.path), &env_in(&scratch.path));
    assert_silent(&result);
    assert_eq!(daemon.operations().len(), 1, "the daemon was asked");
    assert!(log_text(&scratch.path).contains("PermissionRequest Bash: ask (decided by Present)"));
}

#[test]
fn a_patch_is_sent_with_its_size_and_without_a_command_line() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let result = run(fixture_in("permission_request_apply_patch.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(printed(&result)["hookSpecificOutput"]["decision"]["behavior"], "allow");
    let operations = daemon.operations();
    let Operation::Gate { action, diff, .. } = &operations[0] else { panic!("expected gate") };
    assert_eq!(action.tool, "apply_patch");
    assert_eq!(action.command, None);
    let patch = action.args.as_ref().unwrap()["command"].as_str().unwrap();
    assert!(patch.starts_with("*** Begin Patch\n"));
    let diff = diff.as_ref().expect("a patch has a diff summary");
    assert_eq!((diff.files_changed, diff.insertions, diff.deletions), (2, 3, 1));
}

#[test]
fn an_approval_with_changed_arguments_is_not_run() {
    let scratch = Scratch::new();
    let mut answer = outcome(Verdict::Allow, DecidedBy::Phone, None);
    answer.edited_args = Some(json!({"command": "pnpm prisma migrate status"}));
    let _daemon = FakeDaemon::answering(&scratch.path, answer);
    let result = run(fixture_in("permission_request_bash.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(
        printed(&result)["hookSpecificOutput"]["decision"],
        json!({"behavior": "deny", "message": EDIT_NOT_APPLIED})
    );
}

#[test]
fn an_mcp_tool_call_from_a_subagent_is_sent_with_its_arguments() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let result = run(fixture_in("permission_request_mcp_subagent.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(printed(&result)["hookSpecificOutput"]["decision"]["message"], "Blocked by the user's Latch policy.");
    let operations = daemon.operations();
    let Operation::Gate { agent, action, diff, .. } = &operations[0] else { panic!("expected gate") };
    let input = fixture("permission_request_mcp_subagent.json");
    assert_eq!(agent.agent_id.as_deref(), Some(input["agent_id"].as_str().unwrap()));
    assert_eq!(agent.agent_type.as_deref(), Some(input["agent_type"].as_str().unwrap()));
    assert_eq!(action.tool, "mcp__tracker__create_issue");
    assert_eq!(action.command, None);
    assert_eq!(action.args, Some(json!({"title": "Retry backoff is not capped", "labels": ["bug"]})));
    assert_eq!(diff, &None);
}

// ---------------------------------------------------------------------------
// PreToolUse: gated only when Codex never asks for approval
// ---------------------------------------------------------------------------

#[test]
fn pre_tool_use_is_ignored_while_codex_asks_for_approval_itself() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let result = run(fixture_in("pre_tool_use_bash.json", &scratch.path), &env_in(&scratch.path));
    assert_silent(&result);
    assert!(daemon.requests().is_empty(), "the daemon must not be contacted: {:?}", daemon.requests());
}

#[test]
fn pre_tool_use_in_bypass_mode_can_stop_a_call() {
    let scratch = Scratch::new();
    let daemon =
        FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, Some("no force pushes")));
    let result = run(fixture_in("pre_tool_use_bash_bypass.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(
        printed(&result),
        json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "Blocked by the user's Latch policy: no force pushes"
        }})
    );
    let operations = daemon.operations();
    let Operation::Gate { agent, action, capabilities, .. } = &operations[0] else { panic!("expected gate") };
    assert!(agent.bypass_mode);
    assert_eq!(action.command.as_deref(), Some("git push --force origin main"));
    assert_eq!(
        capabilities,
        &Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false }
    );
}

#[test]
fn pre_tool_use_in_bypass_mode_prints_nothing_for_allow_and_rewrites_on_edit() {
    let scratch = Scratch::new();
    {
        let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
        assert_silent(&run(fixture_in("pre_tool_use_bash_bypass.json", &scratch.path), &env_in(&scratch.path)));
    }
    std::fs::remove_file(scratch.path.join("latchd.sock")).unwrap();
    let mut answer = outcome(Verdict::Allow, DecidedBy::Phone, None);
    answer.edited_args = Some(json!({"command": "git push origin main"}));
    let _daemon = FakeDaemon::answering(&scratch.path, answer);
    let result = run(fixture_in("pre_tool_use_bash_bypass.json", &scratch.path), &env_in(&scratch.path));
    assert_eq!(
        printed(&result),
        json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {"command": "git push origin main"}
        }})
    );
}

#[test]
fn an_odd_value_in_a_field_that_only_describes_the_call_does_not_stop_the_gate() {
    let sample = fixture("permission_request_bash.json");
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
            assert_eq!(printed(&result)["hookSpecificOutput"]["decision"]["behavior"], "deny", "odd {key}");
            let operations = daemon.operations();
            assert!(matches!(operations.as_slice(), [Operation::Gate { .. }]), "odd {key}: {operations:?}");
            tried += 1;
        }
    }
    assert!(tried >= 6, "{tried}");
}

#[test]
fn a_review_only_call_is_never_gated() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let mut payload = fixture("pre_tool_use_bash_bypass.json");
    payload["review_only"] = json!(true);
    assert_silent(&run(serde_json::to_vec(&payload).unwrap(), &env_in(&scratch.path)));
    assert!(daemon.requests().is_empty());
}

// ---------------------------------------------------------------------------
// Events that only report
// ---------------------------------------------------------------------------

#[test]
fn stop_reports_the_end_of_the_run() {
    let scratch = Scratch::new();
    let cwd = repository(&scratch);
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    assert_silent(&run(fixture_in("stop.json", &cwd), &env_in(&scratch.path)));
    let operations = daemon.operations();
    assert_eq!(operations.len(), 1, "{operations:?}");
    let Operation::Notify { agent, notice, .. } = &operations[0] else { panic!("expected notify") };
    assert_eq!((agent.harness.as_str(), agent.session_id.as_str()), ("codex", SESSION));
    assert_eq!(agent.repo_name.as_deref(), Some("orders-api"));
    assert_eq!(
        notice,
        &Notice::RunComplete {
            summary: RunSummary {
                outcome: "completed".into(),
                message: Some("The retry backoff now doubles on each attempt. All 42 tests pass.".into()),
                duration_ms: None,
            }
        }
    );
}

#[test]
fn subagent_stop_names_the_subagent() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    assert_silent(&run(fixture_in("subagent_stop.json", &scratch.path), &env_in(&scratch.path)));
    let operations = daemon.operations();
    let Operation::Notify { agent, notice: Notice::RunComplete { summary }, .. } = &operations[0] else {
        panic!("expected run_complete, got {operations:?}")
    };
    assert_eq!(agent.agent_type.as_deref(), Some("reviewer"));
    assert_eq!(agent.agent_id.as_deref(), fixture("subagent_stop.json")["agent_id"].as_str());
    assert!(agent.agent_id.is_some());
    assert_eq!(summary.message.as_deref(), Some("Subagent reviewer finished: No blocking findings."));
}

#[test]
fn other_events_are_ignored_without_contacting_the_daemon() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    assert_silent(&run(fixture_in("session_start.json", &scratch.path), &env_in(&scratch.path)));
    let post = br#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#.to_vec();
    assert_silent(&run(post, &env_in(&scratch.path)));
    assert!(daemon.requests().is_empty());
    assert!(log_text(&scratch.path).contains("ignored event SessionStart"));
}

#[test]
fn every_fixture_parses_as_hook_input() {
    let mut count = 0;
    for entry in std::fs::read_dir(fixture_dir()).unwrap() {
        let path = entry.unwrap().path();
        let input = HookInput::parse(&std::fs::read(&path).unwrap())
            .unwrap_or_else(|e| panic!("{} does not parse: {e}", path.display()));
        assert!(!input.hook_event_name.is_empty());
        count += 1;
    }
    assert_eq!(count, 8);
}

// ---------------------------------------------------------------------------
// Failing open
// ---------------------------------------------------------------------------

#[test]
fn no_daemon_means_no_answer_and_no_delay() {
    let scratch = Scratch::new();
    let result = run(fixture_in("permission_request_bash.json", &scratch.path), &env_in(&scratch.path));
    assert_silent(&result);
    assert!(result.elapsed < Duration::from_secs(2), "took {:?}", result.elapsed);
    assert_silent(&run(fixture_in("stop.json", &scratch.path), &env_in(&scratch.path)));
    assert!(log_text(&scratch.path).contains("PermissionRequest Bash: no decision: latchd is not reachable"));
}

#[test]
fn a_daemon_that_never_answers_is_abandoned_at_the_deadline() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        _ => Reply::Silent,
    });
    let mut env = env_in(&scratch.path);
    env.gate_deadline = Duration::from_millis(300);
    let result = run(fixture_in("permission_request_bash.json", &scratch.path), &env);
    assert_silent(&result);
    assert!(result.elapsed >= Duration::from_millis(200), "gave up too early: {:?}", result.elapsed);
    assert!(result.elapsed < Duration::from_secs(3), "took {:?}", result.elapsed);
}

#[test]
fn an_answer_that_comes_after_the_deadline_is_not_printed() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        _ => Reply::SendAfter(
            Duration::from_millis(900),
            Outcome::Gate { outcome: outcome(Verdict::Allow, DecidedBy::Phone, None) },
        ),
    });
    let mut env = env_in(&scratch.path);
    env.gate_deadline = Duration::from_millis(250);
    let result = run(fixture_in("permission_request_bash.json", &scratch.path), &env);
    assert_silent(&result);
    assert!(result.elapsed < Duration::from_millis(800), "took {:?}", result.elapsed);
}

#[test]
fn a_daemon_that_misbehaves_gives_no_answer() {
    type MakeReply = fn() -> Reply;
    let replies: Vec<(&str, MakeReply)> = vec![
        ("closes", || Reply::Close),
        ("garbage", || Reply::Raw("this is not json".into())),
        ("wrong id", || Reply::Raw(r#"{"id":"someone-else","result":"ok"}"#.into())),
        ("error", || Reply::Send(Outcome::Error { code: LocalErrorCode::Internal, message: "broken".into() })),
        ("wrong kind", || Reply::Send(Outcome::Ok)),
    ];
    for (name, reply) in replies {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch.path, move |request| match &request.operation {
            Operation::Hello { .. } => Reply::Send(hello()),
            _ => reply(),
        });
        let mut env = env_in(&scratch.path);
        env.gate_deadline = Duration::from_millis(400);
        let result = run(fixture_in("permission_request_bash.json", &scratch.path), &env);
        assert_silent(&result);
        assert!(result.elapsed < Duration::from_secs(3), "{name}: took {:?}", result.elapsed);
    }
}

#[test]
fn a_daemon_that_refuses_hello_gives_no_answer() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch.path, |_| {
        Reply::Send(Outcome::Error { code: LocalErrorCode::UnsupportedVersion, message: "too old".into() })
    });
    assert_silent(&run(fixture_in("permission_request_bash.json", &scratch.path), &env_in(&scratch.path)));
    assert!(daemon.operations().is_empty(), "nothing may be sent after a refused hello");
}

#[test]
fn input_that_cannot_be_used_gives_no_answer() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let env = env_in(&scratch.path);
    for input in [
        b"".to_vec(),
        b"not json at all".to_vec(),
        br#"{"hook_event_name":"PermissionRequest""#.to_vec(),
        br#"["PermissionRequest"]"#.to_vec(),
        br#"{"tool_name":"Bash"}"#.to_vec(),
        br#"{"hook_event_name":"PermissionRequest"}"#.to_vec(),
        br#"{"hook_event_name":"PermissionRequest","tool_name":""}"#.to_vec(),
        vec![0xff, 0xfe, 0x00],
    ] {
        assert_silent(&run(input, &env));
    }
    assert!(daemon.requests().is_empty());
}

#[test]
fn a_tool_call_too_large_to_read_is_denied_and_not_sent() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.max_input_bytes = 2048;
    let too_large = "this call is too large for Latch to check";
    for name in ["permission_request_bash.json", "pre_tool_use_bash_bypass.json"] {
        let mut payload = fixture(name);
        payload["tool_input"]["command"] = Value::String("x".repeat(5000));
        let result = run(serde_json::to_vec(&payload).unwrap(), &env);
        assert_eq!(result.code, 0);
        assert!(result.stdout.contains("deny") && result.stdout.contains(too_large), "{name}: {}", result.stdout);
        // A call the parser refuses, of any size.
        payload["tool_input"]["command"] = Value::String("MARK".into());
        let odd = serde_json::to_string(&payload).unwrap().replace("\"MARK\"", r#""\ud800""#);
        let result = run(odd.into_bytes(), &env_in(&scratch.path));
        assert!(result.stdout.contains("deny") && result.stdout.contains("cannot read"), "{name}: {}", result.stdout);
    }
    assert!(daemon.requests().is_empty());
    assert!(log_text(&scratch.path).contains("denied: the hook input is larger than 2048 bytes"));
    // What is not a call to ask about stays without an answer.
    let mut other = fixture("pre_tool_use_bash_bypass.json");
    other["hook_event_name"] = Value::String("PostToolUse".into());
    other["tool_response"] = Value::String("x".repeat(5000));
    assert_silent(&run(serde_json::to_vec(&other).unwrap(), &env));
    assert!(daemon.requests().is_empty());
}

/// Standard input that never ends, as when Codex keeps the pipe open.
struct NeverEnds;

impl Read for NeverEnds {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(Duration::from_secs(30));
        Ok(0)
    }
}

#[test]
fn input_that_never_arrives_does_not_hang_the_hook() {
    let scratch = Scratch::new();
    let mut env = env_in(&scratch.path);
    env.input_deadline = Duration::from_millis(200);
    let mut stdout = Vec::new();
    let started = Instant::now();
    let code = run_hook(NeverEnds, &mut stdout, &env);
    assert_eq!(code, 0);
    assert!(stdout.is_empty());
    assert!(started.elapsed() < Duration::from_secs(3), "took {:?}", started.elapsed());
}

/// Standard output that is closed.
struct Broken;

impl Write for Broken {
    fn write(&mut self, _buffer: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_closed_standard_output_still_ends_with_exit_code_zero() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let input = fixture_in("permission_request_bash.json", &scratch.path);
    assert_eq!(run_hook(Cursor::new(input), Broken, &env_in(&scratch.path)), 0);
    assert!(log_text(&scratch.path).contains("could not be written"));
}

#[test]
fn the_log_never_holds_commands_or_reasons() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::answering(
        &scratch.path,
        outcome(Verdict::Deny, DecidedBy::Phone, Some("the staging password is hunter-two")),
    );
    run(fixture_in("permission_request_bash.json", &scratch.path), &env_in(&scratch.path));
    run(fixture_in("stop.json", &scratch.path), &env_in(&scratch.path));
    let log = log_text(&scratch.path);
    assert!(log.contains("PermissionRequest Bash: deny"), "{log}");
    for secret in ["prisma", "hunter-two", "staging", "42 tests"] {
        assert!(!log.contains(secret), "the log holds {secret:?}: {log}");
    }
}
