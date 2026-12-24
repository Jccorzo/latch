//! `acp::run_proxy` between a scripted editor, a scripted agent, and a
//! stand-in daemon on a real socket.
//!
//! The test plays both ends by hand: it writes lines as the editor or as
//! the agent and checks, byte for byte, what the proxy passed on.
//!
//! Nothing here ran against a real editor or a real agent. The messages in
//! `tests/fixtures/acp/` are either the examples of the protocol's own
//! documentation or written by hand from its schema; `README.md` in that
//! directory says which is which. See `docs/acp.md`.

#![cfg(unix)]

mod acp_support;
mod common;

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use acp_support::{fixture, fixture_line, line, lines_of, outcome, parsed, text, wait_for, Rig, WAIT};
use common::{hello, FakeDaemon, Fate, Reply, Scratch};
use latch_adapters::acp::{run_acp_wrap, run_proxy, ProxyEnd, ProxyEnv, CLIENT_NAME, EXIT_NOT_STARTED};
use latch_proto::event::Capabilities;
use latch_proto::local::{DecidedBy, GateMode, GateOutcome, Notice, Operation, Outcome, Verdict};
use serde_json::{json, Value};

const SESSION: &str = "sess_abc123def456";

/// A hold window so short that the editor is asked almost at once.
const SHORT_WINDOW: Duration = Duration::from_millis(30);

fn acp(name: &str) -> Vec<u8> {
    fixture_line("acp", name)
}

fn env_in(home: &Path) -> ProxyEnv {
    let mut env = ProxyEnv::for_home(home);
    env.gate_deadline = Duration::from_secs(10);
    env.notify_deadline = Duration::from_secs(10);
    env.drain_grace = Duration::from_millis(300);
    env
}

fn start(env: ProxyEnv) -> Rig<ProxyEnd> {
    Rig::start(move |from_client, to_client, from_agent, to_agent| {
        run_proxy(from_client, to_client, from_agent, to_agent, &env)
    })
}

/// Plays `initialize` and `session/new` in both directions. The session is
/// started in `cwd`.
fn handshake(rig: &mut Rig<ProxyEnd>, cwd: &Path) {
    let mut new_session = fixture("acp", "session_new.json");
    new_session["params"]["cwd"] = json!(cwd.to_str().unwrap());
    let exchanges = [
        (acp("initialize.json"), acp("initialize_response.json")),
        (line(&new_session), acp("session_new_response.json")),
    ];
    for (request, response) in exchanges {
        rig.client_says(&request);
        assert_eq!(text(&rig.server_hears()), text(&request));
        rig.server_says(&response);
        assert_eq!(text(&rig.client_hears()), text(&response));
    }
}

fn selected(id: Value, option: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": {"outcome": {"outcome": "selected", "optionId": option}}})
}

fn cancel_request(id: Value) -> Value {
    json!({"jsonrpc": "2.0", "method": "$/cancel_request", "params": {"requestId": id}})
}

fn gates(daemon: &FakeDaemon, count: usize) -> Vec<Operation> {
    wait_for(count, || daemon.operations())
}

// ---------------------------------------------------------------------------
// Passing traffic through
// ---------------------------------------------------------------------------

#[test]
fn everything_passes_through_byte_for_byte_in_both_directions() {
    let scratch = Scratch::new();
    // No daemon is running: a permission request passes like any other line.
    let mut rig = start(env_in(&scratch.path));
    let from_client: Vec<Vec<u8>> = vec![
        acp("initialize.json"),
        acp("session_new.json"),
        acp("session_prompt.json"),
        acp("session_cancel.json"),
        acp("future_message.json"),
        // Odd spacing, key order and escapes must survive.
        b"{ \"params\" : {\"sessionId\":\"s\",\"prompt\":[{\"type\":\"text\",\"text\":\"caf\\u00e9 \xc3\xa9 \\n\"}]},  \"method\":\"session/prompt\",\"id\":\"a-1\" , \"jsonrpc\":\"2.0\"}\n".to_vec(),
        b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"future/methodNobodyKnows\",\"params\":[1,2,3],\"extra\":{\"x\":null}}\n".to_vec(),
        b"this is not json\n".to_vec(),
        b"\n".to_vec(),
        b"{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"outcome\":{\"outcome\":\"cancelled\"}}}\r\n".to_vec(),
        b"[{\"jsonrpc\":\"2.0\",\"method\":\"a\"},{\"jsonrpc\":\"2.0\",\"method\":\"b\"}]\n".to_vec(),
    ];
    for line in &from_client {
        rig.client_says(line);
    }
    for line in &from_client {
        assert_eq!(text(&rig.server_hears()), text(line));
    }
    let from_agent: Vec<Vec<u8>> = vec![
        acp("initialize_response.json"),
        acp("session_new_response.json"),
        acp("tool_call.json"),
        acp("request_permission.json"),
        acp("request_permission_execute.json"),
        acp("request_permission_edit.json"),
        acp("request_permission_v2_command.json"),
        acp("state_update_idle_v2.json"),
        acp("future_message.json"),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{\"sessionId\":\"s\",\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"type\":\"text\",\"text\":\"\\ud83d\\ude80 done\"}}}}\n".to_vec(),
        b"{\"jsonrpc\":\"2.0\",\"id\":\"a-1\",\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}\n".to_vec(),
        b"{\"truncated\":\n".to_vec(),
        b"[]\n".to_vec(),
    ];
    for line in &from_agent {
        rig.server_says(line);
    }
    for line in &from_agent {
        assert_eq!(text(&rig.client_hears()), text(line));
    }
}

#[test]
fn a_line_too_long_to_look_at_is_passed_on_whole_and_not_asked_about() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.max_inspect_bytes = 2048;
    let mut rig = start(env);

    let mut request = fixture("acp", "request_permission_execute.json");
    request["params"]["toolCall"]["rawInput"]["command"] = json!("x".repeat(10_000));
    let request = line(&request);
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request));
    let mut long = vec![b'y'; 300_000];
    long.push(b'\n');
    rig.client_says(&long);
    assert_eq!(rig.server_hears(), long);
    // Lines at the limit, with and without their line break counted.
    for size in [2047, 2048, 2049] {
        let mut exact = vec![b'z'; size];
        exact.push(b'\n');
        rig.client_says(&exact);
        assert_eq!(rig.server_hears(), exact);
    }
    rig.nothing_more_for_server();
    assert!(daemon.operations().is_empty(), "a request that was not read must not be asked about");
}

// ---------------------------------------------------------------------------
// A decision before the editor is asked
// ---------------------------------------------------------------------------

#[test]
fn a_rule_that_allows_answers_the_agent_and_the_editor_is_not_asked() {
    let scratch = Scratch::new();
    scratch.write("orders-api/.git/HEAD", "ref: refs/heads/fix/retry\n");
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    // Long enough that the test cannot miss the window on a slow machine.
    env.early_answer_window = WAIT;
    let log_path = env.log_path.clone().unwrap();
    let mut rig = start(env);
    let cwd = scratch.path.join("orders-api");
    handshake(&mut rig, &cwd);

    rig.server_says(&acp("request_permission_execute.json"));
    assert_eq!(parsed(&rig.server_hears()), selected(json!(6), "allow-once"));
    // The editor is told what the request said about the tool call, and is
    // never shown the request.
    assert_eq!(
        parsed(&rig.client_hears()),
        json!({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": SESSION, "update": {
            "sessionUpdate": "tool_call_update", "toolCallId": "call_002", "title": "Run the database migration",
            "kind": "execute", "status": "pending",
            "rawInput": {"command": "pnpm prisma migrate deploy", "description": "Apply pending migrations"}
        }}})
    );
    rig.nothing_more_for_client();
    rig.nothing_more_for_server();

    let seen = gates(&daemon, 1);
    let Operation::Gate { agent, action, capabilities, diff, max_wait_ms, mode, .. } = &seen[0] else {
        panic!("{seen:?}")
    };
    assert_eq!(agent.adapter, "A4");
    assert_eq!(agent.harness, "my-agent");
    assert_eq!(agent.version.as_deref(), Some("1.0.0"));
    assert_eq!(agent.session_id, SESSION);
    assert_eq!(agent.repo_name.as_deref(), Some("orders-api"));
    assert_eq!(agent.worktree.as_deref(), Some("fix/retry"));
    assert_eq!(agent.launched_by.as_deref(), Some("my-client"));
    assert!(!agent.bypass_mode);
    assert_eq!(action.tool, "shell");
    assert_eq!(action.command.as_deref(), Some("pnpm prisma migrate deploy"));
    assert_eq!(action.cwd.as_deref(), cwd.to_str());
    assert_eq!(
        action.args,
        Some(json!({
            "command": "pnpm prisma migrate deploy", "description": "Apply pending migrations",
            "_acp": {"toolCallId": "call_002", "kind": "execute", "title": "Run the database migration"}
        }))
    );
    assert_eq!(
        *capabilities,
        Capabilities { can_block: true, can_steer: false, can_edit_args: false, can_cancel: true }
    );
    assert_eq!(*diff, None);
    assert_eq!(*mode, GateMode::Decide);
    assert!(max_wait_ms.is_some_and(|wait| wait > 0 && wait < 10_000), "{max_wait_ms:?}");
    // The greeting names this adapter.
    let greeting = daemon.requests().into_iter().find_map(|request| match request.operation {
        Operation::Hello { client, .. } => Some(client),
        _ => None,
    });
    assert_eq!(greeting.as_deref(), Some(CLIENT_NAME));

    // The log says what happened and nothing about the action itself.
    let log = wait_for(1, || {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if log.contains("session/request_permission: allow") {
            vec![log]
        } else {
            vec![]
        }
    });
    assert!(log[0].contains("the editor was not asked"), "{}", log[0]);
    assert!(!log[0].contains("prisma"), "the log must not hold commands: {}", log[0]);
}

#[test]
fn a_rule_that_denies_selects_reject_once_and_the_editor_is_not_asked() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, Some("no migrations")));
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);

    rig.server_says(&acp("request_permission_edit.json"));
    // The answer has no place for the reason: the agent only learns "rejected".
    assert_eq!(parsed(&rig.server_hears()), selected(json!("perm-7"), "reject-once"));
    let update = parsed(&rig.client_hears());
    assert_eq!(update["method"], "session/update");
    assert_eq!(update["params"]["update"]["sessionUpdate"], "tool_call_update");
    assert_eq!(update["params"]["update"]["toolCallId"], "call_003");
    rig.nothing_more_for_client();

    let seen = gates(&daemon, 1);
    let Operation::Gate { agent, action, diff, .. } = &seen[0] else { panic!("{seen:?}") };
    // Before `initialize` was seen, the agent has no name.
    assert_eq!(agent.harness, "acp");
    assert_eq!(action.tool, "edit");
    assert_eq!(action.command, None);
    assert_eq!(action.args.as_ref().unwrap()["path"], "/work/project/config.json");
    assert_eq!(
        action.args.as_ref().unwrap()["_acp"]["locations"],
        json!([{"path": "/work/project/config.json", "line": 2}])
    );
    let diff = diff.as_ref().expect("an edit with a diff has a summary");
    assert_eq!((diff.files_changed, diff.insertions, diff.deletions), (1, 1, 1));
}

#[test]
fn a_rule_does_not_approve_a_request_that_says_nothing_about_the_action() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);

    // The specification's own example: a tool call id and nothing else.
    let request = acp("request_permission.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request), "the editor decides");
    gates(&daemon, 1);
    let answer = line(&selected(json!(5), "reject-once"));
    rig.client_says(&answer);
    assert_eq!(text(&rig.server_hears()), text(&answer));
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
}

#[test]
fn ask_leaves_the_request_to_the_editor() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);

    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    // The request is passed on as soon as the daemon said `ask`, not when
    // the window ends.
    assert_eq!(text(&rig.client_hears()), text(&request));
    let answer = line(&selected(json!(6), "allow-always"));
    rig.client_says(&answer);
    assert_eq!(text(&rig.server_hears()), text(&answer));
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
    assert_eq!(gates(&daemon, 1).len(), 1);
}

#[test]
fn without_a_daemon_the_proxy_is_a_plain_pipe() {
    let scratch = Scratch::new();
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);
    handshake(&mut rig, &scratch.path);

    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request));
    let answer = line(&selected(json!(6), "allow-once"));
    rig.client_says(&answer);
    assert_eq!(text(&rig.server_hears()), text(&answer));
    // The end of a turn cannot be reported either, and nothing breaks.
    rig.client_says(&acp("session_prompt.json"));
    assert_eq!(text(&rig.server_hears()), text(&acp("session_prompt.json")));
    rig.server_says(&acp("session_prompt_response.json"));
    assert_eq!(text(&rig.client_hears()), text(&acp("session_prompt_response.json")));
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
}

#[test]
fn a_daemon_that_answers_nonsense_or_hangs_up_leaves_the_request_to_the_editor() {
    for reply in ["garbage", "error", "close", "wrong kind"] {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch.path, move |request| match (&request.operation, reply) {
            (Operation::Hello { .. }, _) => Reply::Send(hello()),
            (_, "garbage") => Reply::Raw("{not json".into()),
            (_, "error") => Reply::Send(Outcome::Error {
                code: latch_proto::local::LocalErrorCode::Internal,
                message: "the daemon broke".into(),
            }),
            (_, "close") => Reply::Close,
            _ => Reply::Send(Outcome::Ok),
        });
        let mut env = env_in(&scratch.path);
        env.early_answer_window = WAIT;
        let mut rig = start(env);
        let request = acp("request_permission_execute.json");
        rig.server_says(&request);
        assert_eq!(text(&rig.client_hears()), text(&request), "{reply}");
        rig.nothing_more_for_server();
    }
}

// ---------------------------------------------------------------------------
// A decision after the editor was asked
// ---------------------------------------------------------------------------

#[test]
fn the_phone_approves_first_and_the_editors_prompt_is_cancelled() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request), "nobody decided in the window: the editor is asked");
    desk.answer(0, outcome(Verdict::Allow, DecidedBy::Phone, None));
    assert_eq!(parsed(&rig.server_hears()), selected(json!(6), "allow-once"));
    assert_eq!(parsed(&rig.client_hears()), cancel_request(json!(6)));

    // An editor that acts on the cancellation answers the request. Whatever
    // it answers, the agent already has its one answer.
    rig.client_says(b"{\"jsonrpc\":\"2.0\",\"id\":6,\"error\":{\"code\":-32800,\"message\":\"Request cancelled\"}}\n");
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
}

#[test]
fn the_phone_denies_first_and_words_from_the_user_cannot_be_delivered() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request));
    let Operation::Gate { capabilities, .. } = &desk.gates(1)[0] else { panic!() };
    assert!(!capabilities.can_steer, "the daemon is told that text cannot reach the agent");
    desk.answer(0, outcome(Verdict::Deny, DecidedBy::Phone, Some("use the staging database")));
    assert_eq!(parsed(&rig.server_hears()), selected(json!(6), "reject-once"));
    assert_eq!(parsed(&rig.client_hears()), cancel_request(json!(6)));
    // The editor answers with a result this time. It is dropped as well.
    rig.client_says(&line(&selected(json!(6), "allow-always")));
    rig.nothing_more_for_server();
}

#[test]
fn a_stopped_run_cancels_the_turn_and_every_open_request_of_the_session() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);
    let cancelled = |id: Value| json!({"jsonrpc": "2.0", "id": id, "result": {"outcome": {"outcome": "cancelled"}}});
    let stop =
        || GateOutcome { stop_run: true, ..outcome(Verdict::Deny, DecidedBy::Phone, Some("that is not the task")) };
    let session_cancel = json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": SESSION}});

    // Two requests of one session, and one of another, all shown in the editor.
    let mut elsewhere = parsed(&acp("request_permission_execute.json"));
    elsewhere["id"] = json!(8);
    elsewhere["params"]["sessionId"] = json!("another_session");
    for (count, request) in
        [acp("request_permission_execute.json"), acp("request_permission_edit.json"), line(&elsewhere)]
            .iter()
            .enumerate()
    {
        rig.server_says(request);
        assert_eq!(text(&rig.client_hears()), text(request));
        desk.gates(count + 1);
    }

    desk.answer(0, stop());
    assert_eq!(parsed(&rig.server_hears()), session_cancel, "the agent hears first that the turn is over");
    let id = |message: &Value| message["id"].to_string();
    let mut answers = [parsed(&rig.server_hears()), parsed(&rig.server_hears())];
    answers.sort_by_key(id);
    assert_eq!(answers, [cancelled(json!("perm-7")), cancelled(json!(6))]);
    let mut prompts = [parsed(&rig.client_hears()), parsed(&rig.client_hears())];
    prompts.sort_by_key(|message| message["params"]["requestId"].to_string());
    assert_eq!(prompts, [cancel_request(json!("perm-7")), cancel_request(json!(6))]);
    // Late answers of the editor are dropped, and the other session goes on.
    rig.client_says(&line(&selected(json!(6), "allow-once")));
    rig.client_says(&line(&selected(json!("perm-7"), "allow-once")));
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
    let answer = line(&selected(json!(8), "allow-once"));
    rig.client_says(&answer);
    assert_eq!(text(&rig.server_hears()), text(&answer));
}

#[test]
fn a_run_stopped_before_the_editor_is_asked_is_cancelled_without_a_prompt() {
    let scratch = Scratch::new();
    let stop = GateOutcome { stop_run: true, ..outcome(Verdict::Deny, DecidedBy::Phone, None) };
    let _daemon = FakeDaemon::answering(&scratch.path, stop);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);
    rig.server_says(&acp("request_permission_execute.json"));
    assert_eq!(parsed(&rig.server_hears())["method"], "session/cancel");
    assert_eq!(parsed(&rig.server_hears())["result"]["outcome"]["outcome"], "cancelled");
    // The editor is told about the tool call and is asked nothing.
    assert_eq!(parsed(&rig.client_hears())["method"], "session/update");
    rig.nothing_more_for_client();
}

#[test]
fn a_slow_daemon_does_not_hold_the_request_back() {
    let scratch = Scratch::new();
    let slow = Duration::from_millis(1000);
    let _daemon = FakeDaemon::start(&scratch.path, move |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        Operation::Gate { .. } => {
            Reply::SendAfter(slow, Outcome::Gate { outcome: outcome(Verdict::Allow, DecidedBy::Phone, None) })
        }
        _ => Reply::Send(Outcome::Ok),
    });
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    let asked = std::time::Instant::now();
    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request));
    assert!(asked.elapsed() < slow, "the editor was asked only after {:?}", asked.elapsed());
    // Other traffic goes on while the daemon thinks.
    rig.nothing_more_for_client();
    rig.nothing_more_for_server();
    assert_eq!(parsed(&rig.server_hears()), selected(json!(6), "allow-once"));
    assert_eq!(parsed(&rig.client_hears()), cancel_request(json!(6)));
}

#[test]
fn a_daemon_that_never_answers_is_given_up_on() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        _ => Reply::Silent,
    });
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    env.gate_deadline = Duration::from_millis(250);
    let log_path = env.log_path.clone().unwrap();
    let mut rig = start(env);

    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request));
    wait_for(1, || {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if log.contains("left to the editor") {
            vec![log]
        } else {
            vec![]
        }
    });
    let answer = line(&selected(json!(6), "allow-once"));
    rig.client_says(&answer);
    assert_eq!(text(&rig.server_hears()), text(&answer));
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
}

#[test]
fn a_decision_that_lands_while_the_request_is_being_written_still_cancels_the_prompt() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;

    // The editor does not read for a while, and the request is larger than
    // a pipe holds: the proxy is stuck in the middle of writing it.
    let (from_client, _client) = std::io::pipe().unwrap();
    let (mut client_side, to_client) = std::io::pipe().unwrap();
    let (from_agent, mut agent) = std::io::pipe().unwrap();
    let (agent_side, to_agent) = std::io::pipe().unwrap();
    std::thread::spawn(move || run_proxy(from_client, to_client, from_agent, to_agent, &env));
    let agent_hears = lines_of(agent_side);

    let mut request = fixture("acp", "request_permission_execute.json");
    request["params"]["toolCall"]["rawInput"]["notes"] = json!("n".repeat(1024 * 1024));
    let request = line(&request);
    let to_write = request.clone();
    // The agent's side stays open until the test is over.
    let (keep, kept) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        agent.write_all(&to_write).unwrap();
        let _ = keep.send(agent);
    });
    desk.gates(1);
    // The first byte arriving shows that the proxy has started to write the
    // request. It cannot finish before the editor reads the rest.
    let mut seen = vec![0; request.len()];
    client_side.read_exact(&mut seen[..1]).unwrap();
    desk.answer(0, outcome(Verdict::Allow, DecidedBy::Phone, None));
    assert_eq!(parsed(&agent_hears.recv_timeout(WAIT).unwrap()), selected(json!(6), "allow-once"));

    // Now the editor reads on: the whole request, then the cancellation.
    client_side.read_exact(&mut seen[1..]).unwrap();
    assert!(seen == request, "the request must arrive whole");
    let editor_hears = lines_of(client_side);
    assert_eq!(parsed(&editor_hears.recv_timeout(WAIT).unwrap()), cancel_request(json!(6)));
    drop(kept.recv_timeout(WAIT).unwrap());
}

#[test]
fn an_id_latch_answered_can_be_used_again_by_the_agent() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    rig.server_says(&acp("request_permission_execute.json"));
    rig.client_hears();
    desk.answer(0, outcome(Verdict::Allow, DecidedBy::Phone, None));
    assert_eq!(parsed(&rig.server_hears()), selected(json!(6), "allow-once"));
    assert_eq!(parsed(&rig.client_hears()), cancel_request(json!(6)));
    // The editor ignored the cancellation and never answered. A later
    // request of the agent has the same id; its answer must get through.
    let read_file = b"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"fs/read_text_file\",\"params\":{\"sessionId\":\"s\",\"path\":\"/work/a\"}}\n";
    rig.server_says(read_file);
    assert_eq!(text(&rig.client_hears()), text(read_file));
    let content = b"{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"content\":\"hello\"}}\n";
    rig.client_says(content);
    assert_eq!(text(&rig.server_hears()), text(content));
}

// ---------------------------------------------------------------------------
// The editor decides first; cancellation
// ---------------------------------------------------------------------------

#[test]
fn the_editor_answers_first_and_the_question_to_the_daemon_is_withdrawn() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request));
    desk.gates(1);
    assert_eq!(desk.fate(0), Fate::Waiting);
    let answer = line(&selected(json!(6), "allow-once"));
    rig.client_says(&answer);
    assert_eq!(text(&rig.server_hears()), text(&answer));
    // The connection the question was on is closed, which is how the
    // daemon learns that its event is no longer wanted.
    desk.wait_for_fate(0, Fate::HungUp);
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
}

#[test]
fn cancelling_the_turn_ends_latchs_part_in_requests_the_editor_has() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request));
    desk.gates(1);
    rig.client_says(&acp("session_cancel.json"));
    assert_eq!(text(&rig.server_hears()), text(&acp("session_cancel.json")));
    desk.wait_for_fate(0, Fate::HungUp);
    // The editor answers its own prompt with `cancelled`, as the protocol
    // tells it to. That answer is the agent's one answer.
    let cancelled = b"{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"outcome\":{\"outcome\":\"cancelled\"}}}\n";
    rig.client_says(cancelled);
    assert_eq!(text(&rig.server_hears()), text(cancelled));
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
}

#[test]
fn cancelling_the_turn_answers_a_request_the_editor_was_never_shown() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);

    rig.server_says(&acp("request_permission_execute.json"));
    desk.gates(1);
    rig.client_says(&acp("session_cancel.json"));
    assert_eq!(text(&rig.server_hears()), text(&acp("session_cancel.json")));
    assert_eq!(
        parsed(&rig.server_hears()),
        json!({"jsonrpc": "2.0", "id": 6, "result": {"outcome": {"outcome": "cancelled"}}})
    );
    desk.wait_for_fate(0, Fate::HungUp);
    // The editor never hears of the request, and the agent's other output
    // flows again.
    rig.nothing_more_for_client();
    rig.nothing_more_for_server();
}

#[test]
fn a_cancel_for_another_session_changes_nothing() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    rig.server_says(&acp("request_permission_execute.json"));
    rig.client_hears();
    desk.gates(1);
    let other = b"{\"jsonrpc\":\"2.0\",\"method\":\"session/cancel\",\"params\":{\"sessionId\":\"another_session\"}}\n";
    rig.client_says(other);
    assert_eq!(text(&rig.server_hears()), text(other));
    desk.answer(0, outcome(Verdict::Allow, DecidedBy::Phone, None));
    assert_eq!(parsed(&rig.server_hears()), selected(json!(6), "allow-once"));
}

#[test]
fn the_agent_taking_its_request_back_withdraws_the_question() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    rig.server_says(&acp("request_permission_execute.json"));
    rig.client_hears();
    desk.gates(1);
    let taken_back = line(&cancel_request(json!(6)));
    rig.server_says(&taken_back);
    assert_eq!(text(&rig.client_hears()), text(&taken_back));
    desk.wait_for_fate(0, Fate::HungUp);
    rig.nothing_more_for_server();
}

// ---------------------------------------------------------------------------
// Several requests, odd requests, limits
// ---------------------------------------------------------------------------

#[test]
fn requests_are_answered_in_any_order() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    let (first, second) = (acp("request_permission_execute.json"), acp("request_permission_edit.json"));
    rig.server_says(&first);
    rig.server_says(&second);
    assert_eq!(text(&rig.client_hears()), text(&first));
    assert_eq!(text(&rig.client_hears()), text(&second));
    let asked = desk.gates(2);
    let tool = |operation: &Operation| match operation {
        Operation::Gate { action, .. } => action.tool.clone(),
        other => panic!("{other:?}"),
    };
    let edit = asked.iter().position(|operation| tool(operation) == "edit").unwrap();
    // The second request is decided first, on the phone.
    desk.answer(edit, outcome(Verdict::Deny, DecidedBy::Phone, None));
    assert_eq!(parsed(&rig.server_hears()), selected(json!("perm-7"), "reject-once"));
    assert_eq!(parsed(&rig.client_hears()), cancel_request(json!("perm-7")));
    // The first is decided in the editor.
    let answer = line(&selected(json!(6), "allow-once"));
    rig.client_says(&answer);
    assert_eq!(text(&rig.server_hears()), text(&answer));
    desk.wait_for_fate(1 - edit, Fate::HungUp);
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
}

#[test]
fn requests_that_cannot_be_read_are_left_to_the_editor() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);

    let odd: Vec<Vec<u8>> = vec![
        // No session.
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"session/request_permission\",\"params\":{\"toolCall\":{\"toolCallId\":\"c\"},\"options\":[]}}\n".to_vec(),
        // Params that are not an object.
        b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"session/request_permission\",\"params\":[\"s\",{\"toolCallId\":\"c\"}]}\n".to_vec(),
        // No params.
        b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"session/request_permission\"}\n".to_vec(),
        // An id that is neither a string nor a number.
        b"{\"jsonrpc\":\"2.0\",\"id\":{\"a\":1},\"method\":\"session/request_permission\",\"params\":{\"sessionId\":\"s\",\"toolCall\":{\"toolCallId\":\"c\"},\"options\":[]}}\n".to_vec(),
        // A notification: nobody waits for an answer.
        b"{\"jsonrpc\":\"2.0\",\"method\":\"session/request_permission\",\"params\":{\"sessionId\":\"s\",\"toolCall\":{\"toolCallId\":\"c\"},\"options\":[]}}\n".to_vec(),
        // The method given twice.
        b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"session/update\",\"method\":\"session/request_permission\",\"params\":{\"sessionId\":\"s\",\"options\":[]}}\n".to_vec(),
        // Cut off.
        b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"session/request_permission\",\"params\":{\n".to_vec(),
    ];
    for request in &odd {
        rig.server_says(request);
        assert_eq!(text(&rig.client_hears()), text(request));
    }
    rig.nothing_more_for_server();
    assert!(daemon.operations().is_empty(), "{:?}", daemon.operations());
}

#[test]
fn more_requests_than_the_limit_are_left_to_the_editor() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    env.max_pending_gates = 1;
    let mut rig = start(env);

    let (first, second) = (acp("request_permission_execute.json"), acp("request_permission_edit.json"));
    rig.server_says(&first);
    assert_eq!(text(&rig.client_hears()), text(&first));
    rig.server_says(&second);
    assert_eq!(text(&rig.client_hears()), text(&second));
    rig.nothing_more_for_client();
    assert_eq!(desk.gates(1).len(), 1, "the second request must not be asked about");
    let answer = line(&selected(json!("perm-7"), "allow-once"));
    rig.client_says(&answer);
    assert_eq!(text(&rig.server_hears()), text(&answer));
}

#[test]
fn a_second_request_with_the_id_of_a_waiting_one_is_left_to_the_editor() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    let first = acp("request_permission_execute.json");
    rig.server_says(&first);
    assert_eq!(text(&rig.client_hears()), text(&first));
    let mut second = fixture("acp", "request_permission_edit.json");
    second["id"] = json!(6);
    let second = line(&second);
    rig.server_says(&second);
    assert_eq!(text(&rig.client_hears()), text(&second));
    rig.nothing_more_for_client();
    assert_eq!(desk.gates(1).len(), 1);
    // The first one is still Latch's to answer.
    desk.answer(0, outcome(Verdict::Allow, DecidedBy::Phone, None));
    assert_eq!(parsed(&rig.server_hears()), selected(json!(6), "allow-once"));
}

#[test]
fn a_protocol_version_from_the_future_makes_the_proxy_a_plain_pipe() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);

    rig.client_says(&acp("initialize.json"));
    rig.server_hears();
    let mut response = fixture("acp", "initialize_response.json");
    response["result"]["protocolVersion"] = json!(3);
    rig.server_says(&line(&response));
    rig.client_hears();
    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request));
    rig.nothing_more_for_server();
    assert!(daemon.operations().is_empty());
}

#[test]
fn an_odd_value_beside_the_protocol_version_does_not_hide_it() {
    // The agent's own description is not needed for anything. If it cannot
    // be read, the version next to it must still be.
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);

    rig.client_says(&acp("initialize.json"));
    rig.server_hears();
    let mut response = fixture("acp", "initialize_response.json");
    response["result"]["protocolVersion"] = json!(3);
    response["result"]["agentInfo"] = json!({"name": 7, "version": ["1"]});
    rig.server_says(&line(&response));
    rig.client_hears();
    let request = acp("request_permission_execute.json");
    rig.server_says(&request);
    assert_eq!(text(&rig.client_hears()), text(&request));
    rig.nothing_more_for_server();
    assert!(daemon.operations().is_empty());
}

#[test]
fn an_odd_title_does_not_stop_a_permission_request_from_being_sent() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let mut rig = start(env_in(&scratch.path));
    handshake(&mut rig, &scratch.path);
    let mut request = fixture("acp", "request_permission_execute.json");
    request["params"]["title"] = json!(12);
    request["params"]["description"] = json!({"text": "x"});
    rig.server_says(&line(&request));
    rig.client_hears();
    let answer = parsed(&rig.server_hears());
    assert_eq!(answer["result"]["outcome"]["outcome"], "selected", "{answer}");
    assert_eq!(daemon.operations().len(), 1);
}

// ---------------------------------------------------------------------------
// The end of a turn
// ---------------------------------------------------------------------------

#[test]
fn the_end_of_a_turn_is_reported() {
    let scratch = Scratch::new();
    scratch.write("orders-api/.git/HEAD", "ref: refs/heads/main\n");
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let mut rig = start(env_in(&scratch.path));
    handshake(&mut rig, &scratch.path.join("orders-api"));

    let turns = [
        (json!(2), json!({"result": {"stopReason": "end_turn"}}), "completed", None),
        (json!("p-3"), json!({"result": {"stopReason": "cancelled"}}), "cancelled", None),
        (json!(4), json!({"result": {"stopReason": "max_tokens"}}), "failed", Some("the agent stopped: max_tokens")),
        (
            json!(5),
            json!({"error": {"code": -32603, "message": "the model is overloaded"}}),
            "failed",
            Some("the model is overloaded"),
        ),
    ];
    for (count, (id, response, outcome, message)) in turns.into_iter().enumerate() {
        let mut prompt = fixture("acp", "session_prompt.json");
        prompt["id"] = id.clone();
        rig.client_says(&line(&prompt));
        rig.server_hears();
        let mut response = response;
        response["jsonrpc"] = json!("2.0");
        response["id"] = id;
        let response = line(&response);
        rig.server_says(&response);
        assert_eq!(text(&rig.client_hears()), text(&response));

        let seen = gates(&daemon, count + 1);
        let Operation::Notify { agent, notice: Notice::RunComplete { summary }, capabilities, .. } = &seen[count]
        else {
            panic!("{seen:?}")
        };
        assert!(capabilities.can_cancel && !capabilities.can_steer, "{capabilities:?}");
        assert_eq!(agent.adapter, "A4");
        assert_eq!(agent.harness, "my-agent");
        assert_eq!(agent.session_id, SESSION);
        assert_eq!(agent.repo_name.as_deref(), Some("orders-api"));
        assert_eq!(agent.worktree.as_deref(), Some("main"));
        assert_eq!(agent.launched_by.as_deref(), Some("my-client"));
        assert_eq!(summary.outcome, outcome);
        assert_eq!(summary.message.as_deref(), message);
        assert!(summary.duration_ms.is_some());
    }
    // A response to something that was not a prompt is not a turn.
    rig.server_says(b"{\"jsonrpc\":\"2.0\",\"id\":77,\"result\":{\"stopReason\":\"end_turn\"}}\n");
    rig.client_hears();
    rig.nothing_more_for_client();
    assert_eq!(daemon.operations().len(), 4);
}

#[test]
fn an_answer_to_another_request_under_a_reused_id_is_not_the_end_of_a_turn() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let mut rig = start(env_in(&scratch.path));
    handshake(&mut rig, &scratch.path);

    // A prompt the agent never answers.
    let mut prompt = fixture("acp", "session_prompt.json");
    prompt["id"] = json!(9);
    rig.client_says(&line(&prompt));
    rig.server_hears();
    // The editor uses the id again, for a request that is not a prompt.
    // The agent refuses it. That is no failed turn.
    let other = line(&json!({"jsonrpc": "2.0", "id": 9, "method": "session/set_mode", "params": {"modeId": "x"}}));
    rig.client_says(&other);
    assert_eq!(text(&rig.server_hears()), text(&other));
    let refused = line(&json!({"jsonrpc": "2.0", "id": 9, "error": {"code": -32601, "message": "Method not found"}}));
    rig.server_says(&refused);
    assert_eq!(text(&rig.client_hears()), text(&refused));
    rig.nothing_more_for_client();
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(daemon.operations().is_empty(), "{:?}", daemon.operations());
}

// ---------------------------------------------------------------------------
// Protocol version 2 (a preview at the time of writing)
// ---------------------------------------------------------------------------

#[test]
fn version_two_requests_and_turn_ends_are_understood() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let mut rig = start(env);

    rig.client_says(&acp("initialize_v2.json"));
    assert_eq!(text(&rig.server_hears()), text(&acp("initialize_v2.json")));
    rig.server_says(&acp("initialize_response_v2.json"));
    assert_eq!(text(&rig.client_hears()), text(&acp("initialize_response_v2.json")));

    // The prompt's response does not end the turn in this version.
    rig.client_says(&acp("session_prompt.json"));
    rig.server_hears();
    for update in ["session_prompt_response_v2.json", "state_update_running_v2.json"] {
        rig.server_says(&acp(update));
        assert_eq!(text(&rig.client_hears()), text(&acp(update)));
    }

    // A command subject has no tool call, so there is nothing to replay.
    rig.server_says(&acp("request_permission_v2_command.json"));
    assert_eq!(parsed(&rig.server_hears()), selected(json!(5), "allow-once"));
    rig.nothing_more_for_client();
    let seen = gates(&daemon, 1);
    let Operation::Gate { agent, action, .. } = &seen[0] else { panic!("{seen:?}") };
    assert_eq!(agent.harness, "my-agent");
    assert_eq!(agent.launched_by.as_deref(), Some("my-client"));
    assert_eq!(action.tool, "shell");
    assert_eq!(action.command.as_deref(), Some("cargo test"));
    assert_eq!(action.cwd.as_deref(), Some("/work/project"));
    assert_eq!(action.args.as_ref().unwrap()["_acp"]["title"], "Run the test suite?");

    // `idle` after `running` is the end of the turn. A second `idle` is a
    // snapshot and is not reported again.
    for _ in 0..2 {
        rig.server_says(&acp("state_update_idle_v2.json"));
        assert_eq!(text(&rig.client_hears()), text(&acp("state_update_idle_v2.json")));
    }
    let seen = gates(&daemon, 2);
    let Operation::Notify { agent, notice: Notice::RunComplete { summary }, .. } = &seen[1] else { panic!("{seen:?}") };
    assert_eq!(agent.session_id, SESSION);
    assert_eq!(summary.outcome, "completed");
    rig.nothing_more_for_client();
    std::thread::sleep(acp_support::QUIET);
    assert_eq!(daemon.operations().len(), 2, "{:?}", daemon.operations());
}

// ---------------------------------------------------------------------------
// Either side going away
// ---------------------------------------------------------------------------

#[test]
fn when_the_editor_closes_the_agent_is_told_and_its_last_output_is_passed_on() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    env.drain_grace = WAIT;
    let mut rig = start(env);

    rig.server_says(&acp("request_permission_execute.json"));
    rig.client_hears();
    desk.gates(1);
    drop(rig.client.take());
    // The agent's input closes, and the open question is taken back.
    assert!(rig.server_hears.recv_timeout(WAIT).is_err(), "the agent's input must be closed");
    desk.wait_for_fate(0, Fate::HungUp);
    rig.server_says(&acp("tool_call.json"));
    assert_eq!(text(&rig.client_hears()), text(&acp("tool_call.json")));
    drop(rig.server.take());
    assert_eq!(rig.ended(), ProxyEnd::ClientClosed);
    assert!(rig.client_hears.recv_timeout(WAIT).is_err(), "the editor's side must be closed");
}

#[test]
fn when_the_agent_closes_the_proxy_ends() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = SHORT_WINDOW;
    let mut rig = start(env);

    rig.server_says(&acp("request_permission_execute.json"));
    rig.client_hears();
    desk.gates(1);
    drop(rig.server.take());
    assert_eq!(rig.ended(), ProxyEnd::AgentClosed);
    assert!(rig.client_hears.recv_timeout(WAIT).is_err(), "the editor's side must be closed");
    desk.wait_for_fate(0, Fate::HungUp);
}

// ---------------------------------------------------------------------------
// The whole command, with a real child process
// ---------------------------------------------------------------------------

/// A stand-in agent as a shell script: answers `initialize`, asks for one
/// permission, and from then on writes back every line it is sent.
const SCRIPTED_AGENT: &str = r#"
IFS= read -r first
printf '%s\n' '{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":1,"agentCapabilities":{},"agentInfo":{"name":"scripted-agent","version":"0.1"}}}'
printf '%s\n' '{"jsonrpc":"2.0","id":41,"method":"session/request_permission","params":{"sessionId":"s1","toolCall":{"toolCallId":"c1","kind":"execute","rawInput":{"command":"ls"}},"options":[{"optionId":"yes","name":"Allow","kind":"allow_once"},{"optionId":"no","name":"Reject","kind":"reject_once"}]}}'
echo 'a log line of the agent' >&2
while IFS= read -r line; do printf 'echo:%s\n' "$line"; done
exit 7
"#;

#[test]
fn the_command_starts_the_agent_and_returns_its_exit_code() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let (from_client, mut client) = std::io::pipe().unwrap();
    let (client_side, to_client) = std::io::pipe().unwrap();
    let client_hears = lines_of(client_side);
    let mut env = env_in(&scratch.path);
    env.early_answer_window = WAIT;
    let command: Vec<OsString> = vec!["/bin/sh".into(), "-c".into(), SCRIPTED_AGENT.into()];
    let wrapper = std::thread::spawn(move || run_acp_wrap(from_client, to_client, &command, &env));

    client.write_all(&acp("initialize.json")).unwrap();
    let response = parsed(&client_hears.recv_timeout(WAIT).unwrap());
    assert_eq!(response["result"]["agentInfo"]["name"], "scripted-agent");
    // Latch answered within the window: the editor gets the tool call's
    // details and the agent gets its answer, which the script writes back.
    let update = parsed(&client_hears.recv_timeout(WAIT).unwrap());
    assert_eq!(update["params"]["update"]["toolCallId"], "c1");
    let echoed = text(&client_hears.recv_timeout(WAIT).unwrap());
    assert!(echoed.starts_with("echo:"), "{echoed}");
    assert_eq!(parsed(&echoed.as_bytes()["echo:".len()..]), selected(json!(41), "yes"));
    let seen = gates(&daemon, 1);
    let Operation::Gate { agent, .. } = &seen[0] else { panic!("{seen:?}") };
    assert_eq!(agent.harness, "scripted-agent");
    assert_eq!(agent.version.as_deref(), Some("0.1"));

    client.write_all(&acp("session_cancel.json")).unwrap();
    assert_eq!(text(&client_hears.recv_timeout(WAIT).unwrap()), format!("echo:{}", text(&acp("session_cancel.json"))));
    drop(client);
    assert_eq!(wrapper.join().unwrap(), 7);
}

#[test]
fn a_command_that_cannot_be_started_is_reported_by_the_exit_code() {
    let scratch = Scratch::new();
    let (from_client, _client) = std::io::pipe().unwrap();
    let (mut client_side, to_client) = std::io::pipe().unwrap();
    let missing: Vec<OsString> = vec![scratch.path.join("no-such-agent").into(), "acp".into()];
    assert_eq!(run_acp_wrap(from_client, to_client, &missing, &env_in(&scratch.path)), EXIT_NOT_STARTED);
    // Nothing that is not protocol was written to the editor.
    let mut written = Vec::new();
    client_side.read_to_end(&mut written).unwrap();
    assert!(written.is_empty(), "{}", text(&written));

    let (from_client, _client) = std::io::pipe().unwrap();
    let (_client_side, to_client) = std::io::pipe().unwrap();
    assert_eq!(run_acp_wrap(from_client, to_client, &[], &env_in(&scratch.path)), EXIT_NOT_STARTED);
}
