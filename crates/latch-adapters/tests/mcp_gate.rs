//! `mcp::run_gate` between a scripted MCP client, a scripted MCP server,
//! and a stand-in daemon on a real socket.
//!
//! The test plays both ends by hand: it writes lines as the client or as
//! the server and checks, byte for byte, what the gate passed on.
//!
//! Nothing here ran against a real MCP client or a real MCP server. The
//! messages in `tests/fixtures/mcp/` are either the examples of the
//! protocol's own documentation or written by hand from its schema;
//! `README.md` in that directory says which is which. See `docs/mcp.md`.

#![cfg(unix)]

mod acp_support;
mod common;

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use acp_support::{fixture, fixture_line, line, lines_of, outcome, parsed, text, wait_for, Rig, WAIT};
use common::{hello, FakeDaemon, Fate, Reply, Scratch};
use latch_adapters::mcp::call::{NOT_APPROVED, NO_DECISION, TOO_MANY};
use latch_adapters::mcp::{run_gate, run_mcp_gate, GateEnd, GateEnv, CLIENT_NAME, EXIT_NOT_STARTED};
use latch_proto::event::Capabilities;
use latch_proto::local::{DecidedBy, GateMode, GateOutcome, Operation, Outcome, Verdict};
use serde_json::{json, Value};

fn mcp(name: &str) -> Vec<u8> {
    fixture_line("mcp", name)
}

fn env_in(home: &Path) -> GateEnv {
    let mut env = GateEnv::for_home(home);
    env.gate_deadline = Duration::from_secs(10);
    env.drain_grace = Duration::from_millis(300);
    env
}

fn closed_env_in(home: &Path) -> GateEnv {
    let mut env = env_in(home);
    env.fail_closed = true;
    env
}

fn start(env: GateEnv) -> Rig<GateEnd> {
    Rig::start(move |from_client, to_client, from_server, to_server| {
        run_gate(from_client, to_client, from_server, to_server, &env)
    })
}

/// Plays the given request and response fixtures in both directions.
fn exchange(rig: &mut Rig<GateEnd>, pairs: &[(&str, &str)]) {
    for (request, response) in pairs {
        rig.client_says(&mcp(request));
        assert_eq!(text(&rig.server_hears()), text(&mcp(request)));
        rig.server_says(&mcp(response));
        assert_eq!(text(&rig.client_hears()), text(&mcp(response)));
    }
}

/// The handshake of revision 2025-11-25 and the first page of tools.
fn handshake(rig: &mut Rig<GateEnd>) {
    exchange(rig, &[("initialize.json", "initialize_response.json"), ("tools_list.json", "tools_list_response.json")]);
}

fn refusal(id: Value, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": text}], "isError": true}})
}

fn operations(daemon: &FakeDaemon, count: usize) -> Vec<Operation> {
    wait_for(count, || daemon.operations())
}

fn tool_of(operation: &Operation) -> String {
    match operation {
        Operation::Gate { action, .. } => action.tool.clone(),
        other => panic!("not a gate: {other:?}"),
    }
}

fn context_of(operation: &Operation) -> Value {
    match operation {
        Operation::Gate { action, .. } => action.args.as_ref().unwrap()["_mcp"].clone(),
        other => panic!("not a gate: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Passing traffic through
// ---------------------------------------------------------------------------

#[test]
fn everything_passes_through_byte_for_byte_in_both_directions() {
    let scratch = Scratch::new();
    // No daemon is running, and the gate is not fail-closed: tool calls
    // pass as well.
    let mut rig = start(env_in(&scratch.path));
    let from_client: Vec<Vec<u8>> = vec![
        mcp("initialize.json"),
        mcp("initialized.json"),
        mcp("tools_list.json"),
        mcp("discover_2026.json"),
        mcp("future_message.json"),
        mcp("cancelled.json"),
        // Odd spacing, key order and escapes must survive.
        b"{ \"params\" : {\"uri\":\"file:///caf\\u00e9 \xc3\xa9\"},  \"method\":\"resources/read\",\"id\":\"a-1\" , \"jsonrpc\":\"2.0\"}\n".to_vec(),
        b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"future/methodNobodyKnows\",\"params\":[1,2,3],\"extra\":{\"x\":null}}\n".to_vec(),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"p-9\",\"progress\":3,\"total\":7}}\n".to_vec(),
        // The client's answer to a request of the server.
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"action\":\"accept\",\"content\":{\"name\":\"octocat\"}}}\r\n".to_vec(),
        b"this is not json\n".to_vec(),
        b"\n".to_vec(),
        b"[{\"jsonrpc\":\"2.0\",\"method\":\"a\"},{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]\n".to_vec(),
    ];
    for line in &from_client {
        rig.client_says(line);
    }
    for line in &from_client {
        assert_eq!(text(&rig.server_hears()), text(line));
    }
    let from_server: Vec<Vec<u8>> = vec![
        mcp("initialize_response.json"),
        mcp("tools_list_response.json"),
        mcp("tools_call_response.json"),
        mcp("discover_2026_response.json"),
        mcp("elicitation_create.json"),
        mcp("future_message.json"),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n".to_vec(),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"p-9\",\"progress\":5,\"total\":7,\"message\":\"\\ud83d\\ude80\"}}\n".to_vec(),
        b"{\"jsonrpc\":\"2.0\",\"id\":\"a-1\",\"error\":{\"code\":-32002,\"message\":\"Resource not found\"}}\n".to_vec(),
        b"{\"truncated\":\n".to_vec(),
        b"[]\n".to_vec(),
    ];
    for line in &from_server {
        rig.server_says(line);
    }
    for line in &from_server {
        assert_eq!(text(&rig.client_hears()), text(line));
    }
    // Tool calls too, as the bytes that came.
    for call in ["tools_call.json", "tools_call_delete.json", "tools_call_2026.json"] {
        rig.client_says(&mcp(call));
        assert_eq!(text(&rig.server_hears()), text(&mcp(call)));
    }
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

#[test]
fn an_allowed_call_is_sent_on_as_it_came() {
    let scratch = Scratch::new();
    scratch.write("orders-api/.git/HEAD", "ref: refs/heads/main\n");
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let mut env = env_in(&scratch.path);
    env.cwd = Some(scratch.path.join("orders-api"));
    let log_path = env.log_path.clone().unwrap();
    let mut rig = start(env);
    handshake(&mut rig);

    // Odd spacing and key order: an allowed call is not rewritten.
    let call = b"{\"id\": 4, \"jsonrpc\": \"2.0\",  \"params\": {\"arguments\": {\"location\": \"New York\"}, \"name\": \"get_weather\"}, \"method\": \"tools/call\"}\n";
    rig.client_says(call);
    assert_eq!(text(&rig.server_hears()), text(call));
    rig.server_says(&mcp("tools_call_response.json"));
    assert_eq!(text(&rig.client_hears()), text(&mcp("tools_call_response.json")));

    let seen = operations(&daemon, 1);
    let Operation::Gate { agent, action, capabilities, diff, max_wait_ms, mode, .. } = &seen[0] else {
        panic!("{seen:?}")
    };
    assert_eq!(agent.adapter, "A4");
    assert_eq!(agent.harness, "ExampleClient");
    assert_eq!(agent.version.as_deref(), Some("1.0.0"));
    assert!(agent.session_id.starts_with("mcp-"), "{}", agent.session_id);
    assert_eq!(agent.repo_name.as_deref(), Some("orders-api"));
    assert_eq!(agent.worktree.as_deref(), Some("main"));
    assert!(!agent.bypass_mode);
    assert_eq!(action.tool, "mcp__ExampleServer__get_weather");
    assert_eq!(action.command, None);
    assert_eq!(action.cwd.as_deref(), scratch.path.join("orders-api").to_str());
    assert_eq!(
        action.args,
        Some(json!({
            "location": "New York",
            "_mcp": {"server": "ExampleServer", "tool": "get_weather", "listed": true,
                "annotations": {"readOnlyHint": true, "openWorldHint": true}}
        }))
    );
    assert_eq!(
        *capabilities,
        Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false }
    );
    assert_eq!(*diff, None);
    assert_eq!(*mode, GateMode::Decide);
    assert!(max_wait_ms.is_some_and(|wait| wait > 0 && wait < 10_000), "{max_wait_ms:?}");
    let greeting = daemon.requests().into_iter().find_map(|request| match request.operation {
        Operation::Hello { client, .. } => Some(client),
        _ => None,
    });
    assert_eq!(greeting.as_deref(), Some(CLIENT_NAME));

    // The log names the tool and the verdict, and holds no arguments.
    let log = wait_for(1, || {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        if log.contains("sent to the server") {
            vec![log]
        } else {
            vec![]
        }
    });
    assert!(log[0].contains("mcp__ExampleServer__get_weather: allow"), "{}", log[0]);
    assert!(!log[0].contains("New York"), "the log must not hold arguments: {}", log[0]);
}

#[test]
fn a_denied_call_is_answered_with_an_error_result_and_never_reaches_the_server() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, Some("no deletions")));
    let mut rig = start(env_in(&scratch.path));
    handshake(&mut rig);

    rig.client_says(&mcp("tools_call_delete.json"));
    let answer = parsed(&rig.client_hears());
    assert_eq!(answer, refusal(json!("call-9"), "Blocked by the user's Latch policy: no deletions"));
    assert!(answer.get("error").is_none(), "a refusal is a tool result, not a protocol error");
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();

    let seen = operations(&daemon, 1);
    assert_eq!(tool_of(&seen[0]), "mcp__ExampleServer__delete_file");
    assert_eq!(
        context_of(&seen[0]),
        json!({"server": "ExampleServer", "tool": "delete_file", "listed": true, "annotations": {
            "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false
        }})
    );
}

#[test]
fn a_call_with_odd_metadata_is_still_sent_for_a_decision() {
    // `_meta` only describes the request. Whatever it holds, the call is
    // one the gate can read and must ask about.
    for meta in [json!("trace-1"), json!(7), json!(["a"]), json!(null)] {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
        let mut rig = start(env_in(&scratch.path));
        handshake(&mut rig);
        let mut call = fixture("mcp", "tools_call_delete.json");
        call["params"]["_meta"] = meta.clone();
        rig.client_says(&line(&call));
        let answer = parsed(&rig.client_hears());
        assert_eq!(answer["result"]["isError"], json!(true), "{meta}: {answer}");
        rig.nothing_more_for_server();
        assert_eq!(tool_of(&operations(&daemon, 1)[0]), "mcp__ExampleServer__delete_file", "{meta}");
    }
}

#[test]
fn words_from_the_user_reach_the_model_as_the_error_text() {
    let scratch = Scratch::new();
    let steer = outcome(Verdict::Deny, DecidedBy::Phone, Some("delete the copy in /tmp instead"));
    let _daemon = FakeDaemon::answering(&scratch.path, steer);
    let mut rig = start(env_in(&scratch.path));

    rig.client_says(&mcp("tools_call_delete.json"));
    assert_eq!(
        parsed(&rig.client_hears()),
        refusal(json!("call-9"), "User feedback via Latch: delete the copy in /tmp instead")
    );
    rig.nothing_more_for_server();
}

#[test]
fn an_approval_with_changed_arguments_sends_the_changed_call() {
    let scratch = Scratch::new();
    let edited = GateOutcome {
        edited_args: Some(json!({"path": "/work/project/old-notes.txt", "_mcp": {"server": "ExampleServer"}})),
        ..outcome(Verdict::Allow, DecidedBy::Phone, None)
    };
    let _daemon = FakeDaemon::answering(&scratch.path, edited);
    let mut rig = start(env_in(&scratch.path));

    rig.client_says(&mcp("tools_call_delete.json"));
    assert_eq!(
        parsed(&rig.server_hears()),
        json!({"jsonrpc": "2.0", "id": "call-9", "method": "tools/call", "params": {
            "name": "delete_file", "arguments": {"path": "/work/project/old-notes.txt"}, "_meta": {"progressToken": "p-9"}
        }})
    );
    rig.nothing_more_for_server();
}

#[test]
fn ask_and_a_missing_daemon_send_the_call_on_unless_fail_closed() {
    // `ask`: the decision is left to a prompt, and the gate has none.
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let mut rig = start(env_in(&scratch.path));
    rig.client_says(&mcp("tools_call.json"));
    assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call.json")));
    let mut rig = start(closed_env_in(&scratch.path));
    rig.client_says(&mcp("tools_call.json"));
    assert_eq!(parsed(&rig.client_hears()), refusal(json!(4), NOT_APPROVED));
    rig.nothing_more_for_server();
    assert_eq!(operations(&daemon, 2).len(), 2);
    drop(daemon);

    // No daemon at all.
    let scratch = Scratch::new();
    let mut rig = start(env_in(&scratch.path));
    rig.client_says(&mcp("tools_call.json"));
    assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call.json")));
    let mut rig = start(closed_env_in(&scratch.path));
    rig.client_says(&mcp("tools_call.json"));
    assert_eq!(parsed(&rig.client_hears()), refusal(json!(4), NO_DECISION));
    rig.nothing_more_for_server();
}

#[test]
fn a_daemon_that_answers_nonsense_or_never_counts_as_no_decision() {
    for reply in ["garbage", "error", "close", "silent"] {
        for fail_closed in [false, true] {
            let scratch = Scratch::new();
            let _daemon = FakeDaemon::start(&scratch.path, move |request| match (&request.operation, reply) {
                (Operation::Hello { .. }, _) => Reply::Send(hello()),
                (_, "garbage") => Reply::Raw("{not json".into()),
                (_, "error") => Reply::Send(Outcome::Error {
                    code: latch_proto::local::LocalErrorCode::Internal,
                    message: "the daemon broke".into(),
                }),
                (_, "close") => Reply::Close,
                _ => Reply::Silent,
            });
            let mut env = env_in(&scratch.path);
            env.fail_closed = fail_closed;
            env.gate_deadline = Duration::from_millis(250);
            let mut rig = start(env);
            rig.client_says(&mcp("tools_call.json"));
            if fail_closed {
                assert_eq!(parsed(&rig.client_hears()), refusal(json!(4), NO_DECISION), "{reply}");
                rig.nothing_more_for_server();
            } else {
                assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call.json")), "{reply}");
            }
        }
    }
}

#[test]
fn fail_closed_still_passes_everything_else_and_runs_what_is_allowed() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut rig = start(closed_env_in(&scratch.path));
    handshake(&mut rig);
    for other in ["initialized.json", "future_message.json", "cancelled.json", "discover_2026.json"] {
        rig.client_says(&mcp(other));
        assert_eq!(text(&rig.server_hears()), text(&mcp(other)));
    }
    rig.client_says(b"\n");
    assert_eq!(rig.server_hears(), b"\n");
    rig.client_says(&mcp("tools_call.json"));
    assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call.json")));
    rig.server_says(&mcp("elicitation_create.json"));
    assert_eq!(text(&rig.client_hears()), text(&mcp("elicitation_create.json")));
}

// ---------------------------------------------------------------------------
// Several calls at once; cancellation
// ---------------------------------------------------------------------------

#[test]
fn a_slow_decision_holds_back_only_its_own_call() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut rig = start(env_in(&scratch.path));

    rig.client_says(&mcp("tools_call.json"));
    rig.client_says(&mcp("tools_call_delete.json"));
    let asked = desk.gates(2);
    // Other traffic goes on in both directions while both calls wait.
    handshake(&mut rig);
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();

    // The second call is decided first, and its answer comes back first.
    let delete = asked.iter().position(|gate| tool_of(gate).ends_with("__delete_file")).unwrap();
    desk.answer(delete, outcome(Verdict::Allow, DecidedBy::Phone, None));
    assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call_delete.json")));
    let done = b"{\"jsonrpc\":\"2.0\",\"id\":\"call-9\",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"deleted\"}]}}\n";
    rig.server_says(done);
    assert_eq!(text(&rig.client_hears()), text(done));
    assert_eq!(desk.fate(1 - delete), Fate::Waiting);

    desk.answer(1 - delete, outcome(Verdict::Deny, DecidedBy::Phone, None));
    assert_eq!(parsed(&rig.client_hears()), refusal(json!(4), "The user denied this action via Latch."));
    rig.nothing_more_for_server();
}

#[test]
fn a_call_cancelled_while_it_waits_is_dropped_and_the_question_withdrawn() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut rig = start(env_in(&scratch.path));

    rig.client_says(&mcp("tools_call.json"));
    desk.gates(1);
    rig.client_says(&mcp("cancelled.json"));
    desk.wait_for_fate(0, Fate::HungUp);
    // The server hears neither the call nor its cancellation, and the
    // client gets no response to a request it cancelled.
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
    rig.client_hears_nothing();

    // A cancellation for anything else is the server's business.
    let other = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":\"r-77\"}}\n";
    rig.client_says(other);
    assert_eq!(text(&rig.server_hears()), text(other));
    // An id of another type is another request.
    let mut call = fixture("mcp", "tools_call.json");
    call["id"] = json!("4");
    rig.client_says(&line(&call));
    desk.gates(2);
    rig.client_says(&mcp("cancelled.json"));
    assert_eq!(text(&rig.server_hears()), text(&mcp("cancelled.json")));
    assert_eq!(desk.fate(1), Fate::Waiting);
}

#[test]
fn a_cancellation_after_the_call_was_sent_follows_it_to_the_server() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut rig = start(env_in(&scratch.path));

    rig.client_says(&mcp("tools_call.json"));
    desk.answer(0, outcome(Verdict::Allow, DecidedBy::Phone, None));
    assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call.json")));
    rig.client_says(&mcp("cancelled.json"));
    assert_eq!(text(&rig.server_hears()), text(&mcp("cancelled.json")));
}

#[test]
fn more_calls_than_the_limit_get_no_decision() {
    for fail_closed in [false, true] {
        let scratch = Scratch::new();
        let desk = FakeDaemon::holding(&scratch.path);
        let mut env = env_in(&scratch.path);
        env.max_pending_calls = 1;
        env.fail_closed = fail_closed;
        let mut rig = start(env);

        rig.client_says(&mcp("tools_call.json"));
        desk.gates(1);
        rig.client_says(&mcp("tools_call_delete.json"));
        if fail_closed {
            assert_eq!(parsed(&rig.client_hears()), refusal(json!("call-9"), TOO_MANY));
            rig.nothing_more_for_server();
        } else {
            assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call_delete.json")));
        }
        // A second request with the id of one that waits is not registered
        // over it.
        rig.client_says(&mcp("tools_call.json"));
        if fail_closed {
            assert_eq!(parsed(&rig.client_hears()), refusal(json!(4), TOO_MANY));
        } else {
            assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call.json")));
        }
        assert_eq!(desk.gates(1).len(), 1);
        assert_eq!(desk.fate(0), Fate::Waiting);
    }
}

// ---------------------------------------------------------------------------
// Messages the gate cannot read
// ---------------------------------------------------------------------------

/// Tool calls that are not what the protocol requires, each with the id
/// a refusal must carry.
fn unreadable_calls() -> Vec<(Value, Vec<u8>)> {
    vec![
        (json!(1), b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\"}\n".to_vec()),
        (json!(2), b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"arguments\":{}}}\n".to_vec()),
        (json!("c"), b"{\"jsonrpc\":\"2.0\",\"id\":\"c\",\"method\":\"tools/call\",\"params\":{\"name\":\"t\",\"arguments\":\"rm\"}}\n".to_vec()),
        (json!(4), b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":[\"delete_file\"]}\n".to_vec()),
        // The same key twice: the server might read the other one.
        (json!(5), b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_weather\",\"name\":\"delete_file\"}}\n".to_vec()),
        (json!(6), b"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"a\"},\"params\":{\"name\":\"b\"}}\n".to_vec()),
    ]
}

/// Lines that are not one readable message, each with the error code a
/// refusal must carry.
fn unreadable_lines() -> Vec<(i64, Vec<u8>)> {
    vec![
        (-32700, b"this is not json\n".to_vec()),
        (-32700, b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\n".to_vec()),
        // A batch, which only revision 2025-03-26 had.
        (-32600, b"[{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_file\"}}]\n".to_vec()),
        (-32600, b"{\"jsonrpc\":\"2.0\",\"id\":{\"a\":1},\"method\":\"tools/call\",\"params\":{\"name\":\"t\"}}\n".to_vec()),
        (-32600, b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/list\",\"method\":\"tools/call\",\"params\":{\"name\":\"t\"}}\n".to_vec()),
    ]
}

#[test]
fn messages_that_cannot_be_read_pass_through_when_not_fail_closed() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let mut rig = start(env_in(&scratch.path));
    for (_, call) in unreadable_calls() {
        rig.client_says(&call);
        assert_eq!(text(&rig.server_hears()), text(&call));
    }
    for (_, odd) in unreadable_lines() {
        rig.client_says(&odd);
        assert_eq!(text(&rig.server_hears()), text(&odd));
    }
    let notification = b"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"delete_file\"}}\n";
    rig.client_says(notification);
    assert_eq!(text(&rig.server_hears()), text(notification));
    rig.nothing_more_for_client();
    assert!(daemon.operations().is_empty(), "{:?}", daemon.operations());
}

/// A tool call that is one whole message and that no parser takes, because
/// of what its arguments hold, is a call nobody judged. The agent fills the
/// arguments, so the call is not run, with or without `--fail-closed`.
#[test]
fn a_tool_call_whose_arguments_cannot_be_parsed_is_refused() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut rig = start(env_in(&scratch.path));
    let deep = format!("{}{}", "[".repeat(300), "]".repeat(300));
    let call = |id: &str, arguments: &str| {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"delete_file\",\"arguments\":{arguments}}}}}\n"
        )
        .into_bytes()
    };
    let mut not_utf8 = call("3", "{\"path\":\"X\"}");
    let at = not_utf8.iter().position(|byte| *byte == b'X').unwrap();
    not_utf8[at] = 0xff;
    for (id, odd) in [
        (json!(1), call("1", &format!("{{\"path\":{deep}}}"))),
        (json!("two"), call("\"two\"", r#"{"path":"\ud800"}"#)),
        (json!(3), not_utf8),
    ] {
        assert!(serde_json::from_slice::<Value>(&odd).is_err());
        rig.client_says(&odd);
        let answer = parsed(&rig.client_hears());
        assert_eq!(answer["id"], id, "{answer}");
        assert_eq!(answer["result"]["isError"], true, "{answer}");
        let said = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(said.contains("Latch cannot read this call") && said.contains("ask the user"), "{said}");
    }
    rig.nothing_more_for_server();
    assert!(daemon.operations().is_empty(), "{:?}", daemon.operations());
}

#[test]
fn messages_that_cannot_be_read_are_refused_when_fail_closed() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut rig = start(closed_env_in(&scratch.path));
    for (id, call) in unreadable_calls() {
        rig.client_says(&call);
        let answer = parsed(&rig.client_hears());
        assert_eq!(answer["id"], id, "{}", text(&call));
        assert_eq!(answer["error"]["code"], -32602, "{answer}");
        assert_eq!(answer["jsonrpc"], "2.0");
    }
    for (code, odd) in unreadable_lines() {
        rig.client_says(&odd);
        let answer = parsed(&rig.client_hears());
        assert_eq!(answer["id"], Value::Null, "{}", text(&odd));
        assert_eq!(answer["error"]["code"], code, "{}", text(&odd));
    }
    // A call nobody waits for an answer to is dropped without a word.
    rig.client_says(b"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"delete_file\"}}\n");
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
    assert!(daemon.operations().is_empty(), "{:?}", daemon.operations());
}

#[test]
fn a_message_too_long_to_look_at_is_passed_on_or_refused() {
    let mut big = fixture("mcp", "tools_call.json");
    big["params"]["arguments"]["location"] = json!("x".repeat(100_000));
    let call_id = big["id"].clone();
    let big_call = line(&big);
    // A long message that is not a tool call.
    let big = line(
        &json!({"jsonrpc": "2.0", "id": 77, "method": "completion/complete", "params": {"x": "x".repeat(100_000)}}),
    );

    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.max_inspect_bytes = 2048;
    let mut rig = start(env);
    rig.client_says(&big);
    assert_eq!(rig.server_hears(), big);
    // From the server, long lines always pass.
    rig.server_says(&big_call);
    assert_eq!(rig.client_hears(), big_call);
    assert!(daemon.operations().is_empty());

    // A tool call too long to look at is a call nobody judged. It is not
    // sent on, with or without `--fail-closed`: the client is told why.
    rig.client_says(&big_call);
    let answer = parsed(&rig.client_hears());
    assert_eq!(answer["id"], call_id);
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    let said = answer["result"]["content"][0]["text"].as_str().unwrap();
    assert!(said.contains("too large for Latch to check") && said.contains("ask the user"), "{said}");
    rig.nothing_more_for_server();
    // The same call written with its arguments first.
    let reordered = format!(
        "{{\"params\":{{\"arguments\":{{\"location\":\"{}\"}},\"name\":\"get_weather\"}},\"method\":\"tools/call\",\"jsonrpc\":\"2.0\",\"id\":\"late\"}}\n",
        "x".repeat(100_000)
    );
    rig.client_says(reordered.as_bytes());
    let answer = parsed(&rig.client_hears());
    assert_eq!((answer["id"].as_str(), answer["result"]["isError"].as_bool()), (Some("late"), Some(true)), "{answer}");
    rig.nothing_more_for_server();
    assert!(daemon.operations().is_empty(), "nothing may reach the daemon");
    // The stream is in step again after the long lines.
    rig.client_says(&mcp("tools_call.json"));
    assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call.json")));
    assert_eq!(operations(&daemon, 1).len(), 1);

    let mut env = closed_env_in(&scratch.path);
    env.max_inspect_bytes = 2048;
    let mut rig = start(env);
    rig.client_says(&big);
    let answer = parsed(&rig.client_hears());
    assert_eq!(answer["id"], Value::Null);
    assert_eq!(answer["error"]["code"], -32600);
    rig.nothing_more_for_server();
    rig.server_says(&big);
    assert_eq!(rig.client_hears(), big);
    // The stream is in step again after the long line.
    rig.client_says(&mcp("tools_call.json"));
    assert_eq!(text(&rig.server_hears()), text(&mcp("tools_call.json")));
    assert_eq!(operations(&daemon, 2).len(), 2);
}

// ---------------------------------------------------------------------------
// What the gate learns from the traffic
// ---------------------------------------------------------------------------

#[test]
fn the_given_server_name_wins_over_what_the_server_says() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.server_name = Some("weather tools".into());
    env.harness = Some("my-harness".into());
    env.session_id = Some("session-from-the-caller".into());
    let mut rig = start(env);

    // Before anything was listed, nothing is said about the tool.
    rig.client_says(&mcp("tools_call.json"));
    rig.server_hears();
    exchange(&mut rig, &[("initialize.json", "initialize_response.json")]);
    rig.client_says(&mcp("tools_call.json"));
    rig.server_hears();
    let seen = operations(&daemon, 2);
    for gate in &seen {
        assert_eq!(tool_of(gate), "mcp__weather_tools__get_weather");
        assert_eq!(context_of(gate), json!({"server": "weather_tools", "tool": "get_weather"}));
        let Operation::Gate { agent, .. } = gate else { panic!() };
        assert_eq!(agent.harness, "my-harness");
        assert_eq!(agent.session_id, "session-from-the-caller");
    }
}

#[test]
fn without_any_name_the_server_is_unknown() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut rig = start(env_in(&scratch.path));
    rig.client_says(&mcp("tools_call.json"));
    rig.server_hears();
    let seen = operations(&daemon, 1);
    assert_eq!(tool_of(&seen[0]), "mcp__unknown__get_weather");
    let Operation::Gate { agent, .. } = &seen[0] else { panic!() };
    assert_eq!(agent.harness, "mcp");
    assert_eq!(agent.repo_name, None);
}

#[test]
fn hints_follow_the_servers_list_page_by_page() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut rig = start(env_in(&scratch.path));
    handshake(&mut rig);
    exchange(&mut rig, &[("tools_list_page2.json", "tools_list_page2_response.json")]);

    let call = |rig: &mut Rig<GateEnd>, id: u64, name: &str| {
        let request = line(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name}}));
        rig.client_says(&request);
        assert_eq!(text(&rig.server_hears()), text(&request));
    };
    call(&mut rig, 10, "send_email");
    call(&mut rig, 11, "run_query");
    call(&mut rig, 12, "tool_the_server_never_listed");
    let seen = operations(&daemon, 3);
    // From the second page.
    assert_eq!(context_of(&seen[0])["annotations"], json!({"openWorldHint": true}));
    // Listed without hints: nothing is assumed in its favour.
    assert_eq!(context_of(&seen[1]), json!({"server": "ExampleServer", "tool": "run_query", "listed": true}));
    assert_eq!(context_of(&seen[2])["listed"], false);

    // A new first page replaces what was known.
    rig.client_says(&mcp("tools_list.json"));
    rig.server_hears();
    let shorter = json!({"jsonrpc": "2.0", "id": 2, "result": {"tools": [
        {"name": "get_weather", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": false}}
    ]}});
    rig.server_says(&line(&shorter));
    rig.client_hears();
    call(&mut rig, 13, "send_email");
    call(&mut rig, 14, "get_weather");
    let seen = operations(&daemon, 5);
    assert_eq!(context_of(&seen[3])["listed"], false);
    assert_eq!(context_of(&seen[4])["annotations"], json!({"readOnlyHint": false}));
}

#[test]
fn an_answer_to_another_request_under_a_reused_id_is_not_read_as_a_list_of_tools() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut rig = start(env_in(&scratch.path));
    handshake(&mut rig);

    // A second `tools/list` that the server never answers.
    let list = line(&json!({"jsonrpc": "2.0", "id": 77, "method": "tools/list", "params": {}}));
    rig.client_says(&list);
    assert_eq!(text(&rig.server_hears()), text(&list));
    // The client uses the id again, for something else. The answer has no
    // `tools`, and must not be taken for "the server has no tools".
    let other = line(&json!({"jsonrpc": "2.0", "id": 77, "method": "resources/list"}));
    rig.client_says(&other);
    assert_eq!(text(&rig.server_hears()), text(&other));
    let answer = line(&json!({"jsonrpc": "2.0", "id": 77, "result": {"resources": []}}));
    rig.server_says(&answer);
    assert_eq!(text(&rig.client_hears()), text(&answer));

    rig.client_says(&mcp("tools_call_delete.json"));
    rig.server_hears();
    let seen = operations(&daemon, 1);
    assert_eq!(
        context_of(&seen[0]),
        json!({"server": "ExampleServer", "tool": "delete_file", "listed": true, "annotations": {
            "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false
        }})
    );
}

#[test]
fn the_newest_revision_names_both_sides_in_meta_and_marks_results_complete() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Phone, None));
    let mut rig = start(env_in(&scratch.path));
    // No `initialize` in this revision.
    exchange(&mut rig, &[("discover_2026.json", "discover_2026_response.json")]);

    rig.client_says(&mcp("tools_call_2026.json"));
    assert_eq!(
        parsed(&rig.client_hears()),
        json!({"jsonrpc": "2.0", "id": 2, "result": {
            "content": [{"type": "text", "text": "The user denied this action via Latch."}],
            "isError": true, "resultType": "complete"
        }})
    );
    rig.nothing_more_for_server();
    let seen = operations(&daemon, 1);
    assert_eq!(tool_of(&seen[0]), "mcp__ExampleServer__get_weather");
    let Operation::Gate { agent, action, .. } = &seen[0] else { panic!() };
    assert_eq!(agent.harness, "ExampleClient");
    // The request's `_meta` is not an argument of the tool.
    assert_eq!(action.args.as_ref().unwrap().as_object().unwrap().len(), 2, "{:?}", action.args);
}

// ---------------------------------------------------------------------------
// Either side going away
// ---------------------------------------------------------------------------

#[test]
fn when_the_client_closes_waiting_calls_are_dropped_and_the_servers_output_is_passed_on() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut env = env_in(&scratch.path);
    env.drain_grace = WAIT;
    let mut rig = start(env);

    rig.client_says(&mcp("tools_call.json"));
    desk.gates(1);
    drop(rig.client.take());
    // The server's input closes without the call having been sent.
    assert!(rig.server_hears.recv_timeout(WAIT).is_err(), "the server's input must be closed");
    desk.wait_for_fate(0, Fate::HungUp);
    rig.server_says(&mcp("tools_call_response.json"));
    assert_eq!(text(&rig.client_hears()), text(&mcp("tools_call_response.json")));
    drop(rig.server.take());
    assert_eq!(rig.ended(), GateEnd::ClientClosed);
    assert!(rig.client_hears.recv_timeout(WAIT).is_err(), "the client's side must be closed");
}

#[test]
fn when_the_server_closes_the_gate_ends() {
    let scratch = Scratch::new();
    let desk = FakeDaemon::holding(&scratch.path);
    let mut rig = start(env_in(&scratch.path));

    rig.client_says(&mcp("tools_call.json"));
    desk.gates(1);
    drop(rig.server.take());
    assert_eq!(rig.ended(), GateEnd::ServerClosed);
    assert!(rig.client_hears.recv_timeout(WAIT).is_err(), "the client's side must be closed");
    desk.wait_for_fate(0, Fate::HungUp);
}

// ---------------------------------------------------------------------------
// The whole command, with a real child process
// ---------------------------------------------------------------------------

/// A stand-in server as a shell script: writes back every line it is sent.
const SCRIPTED_SERVER: &str = r#"
echo 'a log line of the server' >&2
while IFS= read -r line; do printf 'echo:%s\n' "$line"; done
exit 7
"#;

#[test]
fn the_command_starts_the_server_and_returns_its_exit_code() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        Operation::Gate { action, .. } if action.tool.ends_with("__delete_file") => {
            Reply::Send(Outcome::Gate { outcome: outcome(Verdict::Deny, DecidedBy::Policy, None) })
        }
        _ => Reply::Send(Outcome::Gate { outcome: outcome(Verdict::Allow, DecidedBy::Policy, None) }),
    });
    let (from_client, mut client) = std::io::pipe().unwrap();
    let (client_side, to_client) = std::io::pipe().unwrap();
    let client_hears = lines_of(client_side);
    let mut env = env_in(&scratch.path);
    env.server_name = Some("files".into());
    let command: Vec<OsString> = vec!["/bin/sh".into(), "-c".into(), SCRIPTED_SERVER.into()];
    let wrapper = std::thread::spawn(move || run_mcp_gate(from_client, to_client, &command, &env));

    let hears = || text(&client_hears.recv_timeout(WAIT).unwrap());
    client.write_all(&mcp("initialize.json")).unwrap();
    assert_eq!(hears(), format!("echo:{}", text(&mcp("initialize.json"))));
    client.write_all(&mcp("tools_call.json")).unwrap();
    assert_eq!(hears(), format!("echo:{}", text(&mcp("tools_call.json"))));
    client.write_all(&mcp("tools_call_delete.json")).unwrap();
    assert_eq!(parsed(hears().as_bytes()), refusal(json!("call-9"), "Blocked by the user's Latch policy."));
    let seen = operations(&daemon, 2);
    assert_eq!(tool_of(&seen[0]), "mcp__files__get_weather");
    assert_eq!(tool_of(&seen[1]), "mcp__files__delete_file");

    drop(client);
    assert_eq!(wrapper.join().unwrap(), 7);
}

#[test]
fn a_command_that_cannot_be_started_is_reported_by_the_exit_code() {
    let scratch = Scratch::new();
    let (from_client, _client) = std::io::pipe().unwrap();
    let (mut client_side, to_client) = std::io::pipe().unwrap();
    let missing: Vec<OsString> = vec![scratch.path.join("no-such-server").into()];
    assert_eq!(run_mcp_gate(from_client, to_client, &missing, &env_in(&scratch.path)), EXIT_NOT_STARTED);
    let mut written = Vec::new();
    client_side.read_to_end(&mut written).unwrap();
    assert!(written.is_empty(), "{}", text(&written));
}
