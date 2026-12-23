//! `codex::appserver::run_proxy` between a scripted front end, a scripted
//! stand-in for `codex app-server`, and a stand-in daemon on a real socket.
//!
//! The test plays both ends by hand: it writes lines as the front end or as
//! the app-server and checks, byte for byte, what the proxy passed on.
//!
//! The messages in `tests/fixtures/codex/appserver/` were written by hand
//! from Codex's generated protocol schema; none was captured from a running
//! Codex. See `docs/codex.md`.

#![cfg(unix)]

mod common;

use std::ffi::OsString;
use std::io::{BufRead, BufReader, PipeWriter, Read, Write};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use common::{hello, FakeDaemon, Reply, Scratch};
use latch_adapters::codex::appserver::{
    run_codex_server, run_proxy, ProxyEnd, ProxyEnv, CLIENT_NAME, EXIT_NOT_STARTED,
};
use latch_proto::event::{Capabilities, RunSummary};
use latch_proto::local::{DecidedBy, GateOutcome, Notice, Operation, Outcome, Verdict, LOCAL_PROTOCOL_VERSION};
use serde_json::{json, Value};

const THREAD: &str = "019b6f2e-7a41-7c20-9d53-2f6f1c0a4e11";
const WAIT: Duration = Duration::from_secs(5);

/// One fixture as a single line of JSON ending in a line break.
fn fixture_line(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/codex/appserver").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()));
    let mut line = serde_json::to_vec(&value).unwrap();
    line.push(b'\n');
    line
}

fn env_in(home: &Path) -> ProxyEnv {
    let mut env = ProxyEnv::for_home(home);
    env.gate_deadline = Duration::from_secs(10);
    env.notify_deadline = Duration::from_secs(10);
    env.drain_grace = Duration::from_millis(300);
    env
}

/// Sends every line read from `reader` down a channel, with its line break.
/// The channel closes when the stream ends.
fn lines_of(reader: impl Read + Send + 'static) -> Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        loop {
            let mut line = Vec::new();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if sender.send(line).is_err() {
                        return;
                    }
                }
            }
        }
    });
    receiver
}

/// A running proxy with the test holding both far ends.
struct Rig {
    client: Option<PipeWriter>,
    client_hears: Receiver<Vec<u8>>,
    server: Option<PipeWriter>,
    server_hears: Receiver<Vec<u8>>,
    end: Receiver<ProxyEnd>,
}

impl Rig {
    fn start(env: ProxyEnv) -> Rig {
        let (from_client, client) = std::io::pipe().unwrap();
        let (client_side, to_client) = std::io::pipe().unwrap();
        let (from_server, server) = std::io::pipe().unwrap();
        let (server_side, to_server) = std::io::pipe().unwrap();
        let (ended, end) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = ended.send(run_proxy(from_client, to_client, from_server, to_server, &env));
        });
        Rig {
            client: Some(client),
            client_hears: lines_of(client_side),
            server: Some(server),
            server_hears: lines_of(server_side),
            end,
        }
    }

    fn client_says(&mut self, line: &[u8]) {
        self.client.as_mut().unwrap().write_all(line).unwrap();
    }

    fn server_says(&mut self, line: &[u8]) {
        self.server.as_mut().unwrap().write_all(line).unwrap();
    }

    fn client_hears(&self) -> Vec<u8> {
        self.client_hears.recv_timeout(WAIT).expect("the front end was sent nothing")
    }

    fn server_hears(&self) -> Vec<u8> {
        self.server_hears.recv_timeout(WAIT).expect("the app-server was sent nothing")
    }

    /// Sends a marker from the front end and checks it is the next thing the
    /// app-server gets: nothing else was sent to it before.
    fn nothing_more_for_server(&mut self) {
        let marker = b"{\"method\":\"test/markerFromClient\"}\n";
        self.client_says(marker);
        assert_eq!(text(&self.server_hears()), text(marker));
    }

    /// The same in the other direction.
    fn nothing_more_for_client(&mut self) {
        let marker = b"{\"method\":\"test/markerFromServer\"}\n";
        self.server_says(marker);
        assert_eq!(text(&self.client_hears()), text(marker));
    }
}

/// The proxy's log under a Latch home directory, or an empty string.
fn kit_log(home: &Path) -> String {
    std::fs::read_to_string(home.join("logs").join("hooks.log")).unwrap_or_default()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn parsed(line: &[u8]) -> Value {
    assert_eq!(line.last(), Some(&b'\n'), "a written line must end with a line break");
    serde_json::from_slice(line).unwrap_or_else(|e| panic!("not JSON: {e}: {}", text(line)))
}

fn outcome(verdict: Verdict, decided_by: DecidedBy, reason: Option<&str>) -> GateOutcome {
    GateOutcome {
        verdict,
        decided_by,
        reason: reason.map(str::to_owned),
        edited_args: None,
        event_id: None,
        stop_run: false,
    }
}

/// A fixture with changes, as one line.
fn changed(name: &str, change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(&fixture_line(name)).unwrap();
    change(&mut value);
    let mut line = serde_json::to_vec(&value).unwrap();
    line.push(b'\n');
    line
}

/// Waits until the daemon has seen `count` operations other than `hello`.
fn operations(daemon: &FakeDaemon, count: usize) -> Vec<Operation> {
    let started = Instant::now();
    loop {
        let seen = daemon.operations();
        if seen.len() >= count || started.elapsed() > WAIT {
            assert_eq!(seen.len(), count, "{seen:?}");
            return seen;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------
// Passing traffic through
// ---------------------------------------------------------------------------

#[test]
fn everything_passes_through_byte_for_byte_in_both_directions() {
    let scratch = Scratch::new();
    let mut rig = Rig::start(env_in(&scratch.path));
    let from_client: Vec<Vec<u8>> = vec![
        fixture_line("initialize.json"),
        b"{\"method\":\"initialized\"}\n".to_vec(),
        // Odd spacing, key order and escapes must survive.
        b"{ \"params\" : {\"input\":[{\"type\":\"text\",\"text\":\"caf\\u00e9 \xc3\xa9 \\n\"}]},  \"method\":\"turn/start\",\"id\":\"a-1\" }\n".to_vec(),
        b"{\"id\":2,\"method\":\"future/methodNobodyKnows\",\"params\":[1,2,3],\"extra\":{\"x\":null}}\n".to_vec(),
        b"this is not json\n".to_vec(),
        b"\n".to_vec(),
        b"{\"id\":2,\"result\":{}}\r\n".to_vec(),
    ];
    for line in &from_client {
        rig.client_says(line);
    }
    for line in &from_client {
        assert_eq!(text(&rig.server_hears()), text(line));
    }
    let from_server: Vec<Vec<u8>> = vec![
        fixture_line("initialize_response.json"),
        fixture_line("future_message.json"),
        fixture_line("permissions_approval.json"),
        b"{\"method\":\"item/agentMessage/delta\",\"params\":{\"delta\":\"\\ud83d\\ude80 done\"}}\n".to_vec(),
        b"{\"id\":\"a-1\",\"error\":{\"code\":-32001,\"message\":\"Server overloaded; retry later.\"}}\n".to_vec(),
        b"{\"truncated\":\n".to_vec(),
        b"[]\n".to_vec(),
    ];
    for line in &from_server {
        rig.server_says(line);
    }
    for line in &from_server {
        assert_eq!(text(&rig.client_hears()), text(line));
    }
}

#[test]
fn a_line_too_long_to_look_at_is_still_passed_on_whole() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut env = env_in(&scratch.path);
    env.max_inspect_bytes = 4096;
    let mut rig = Rig::start(env);

    // An approval request that is too long is not looked at, so not gated.
    let mut request: Value = serde_json::from_slice(&fixture_line("command_approval.json")).unwrap();
    request["params"]["command"] = json!("x".repeat(300_000));
    let mut long = serde_json::to_vec(&request).unwrap();
    long.push(b'\n');
    rig.server_says(&long);
    assert_eq!(rig.client_hears(), long);
    rig.nothing_more_for_client();

    let mut reply = format!("{{\"id\":7,\"result\":{{\"data\":\"{}\"}}}}", "y".repeat(200_000)).into_bytes();
    reply.push(b'\n');
    rig.client_says(&reply);
    assert_eq!(rig.server_hears(), reply);
    rig.nothing_more_for_server();
    assert!(daemon.requests().is_empty(), "nothing may be asked about a line that was not read");
}

// ---------------------------------------------------------------------------
// Approval requests
// ---------------------------------------------------------------------------

#[test]
fn allow_answers_codex_and_tells_the_front_end_it_is_resolved() {
    let scratch = Scratch::new();
    scratch.write("orders-api/.git/HEAD", "ref: refs/heads/fix/retry-backoff\n");
    let cwd = scratch.path.join("orders-api");
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let mut env = env_in(&scratch.path);
    env.harness_version = Some("0.142.0".into());
    let mut rig = Rig::start(env);

    rig.client_says(&fixture_line("initialize.json"));
    rig.server_hears();
    let mut request: Value = serde_json::from_slice(&fixture_line("command_approval.json")).unwrap();
    request["params"]["cwd"] = json!(cwd.to_str().unwrap());
    let mut line = serde_json::to_vec(&request).unwrap();
    line.push(b'\n');
    rig.server_says(&line);

    // The front end gets the request, unchanged. Codex gets Latch's answer.
    assert_eq!(rig.client_hears(), line);
    assert_eq!(parsed(&rig.server_hears()), json!({"id": 41, "result": {"decision": "accept"}}));
    // The proxy itself tells the front end nothing. Codex does: after any
    // answer it sends this notice, and the proxy passes it on.
    let resolved = format!(
        "{{\"method\":\"serverRequest/resolved\",\"params\":{{\"threadId\":\"{THREAD}\",\"requestId\":41}}}}\n"
    );
    rig.server_says(resolved.as_bytes());
    assert_eq!(text(&rig.client_hears()), resolved);

    // If the front end answers anyway, its answer does not reach Codex.
    rig.client_says(b"{\"id\":41,\"result\":{\"decision\":\"decline\"}}\n");
    rig.nothing_more_for_server();
    // That was dropped once. A later answer with the same id is not Latch's business.
    rig.client_says(b"{\"id\":41,\"result\":{\"decision\":\"decline\"}}\n");
    assert_eq!(parsed(&rig.server_hears()), json!({"id": 41, "result": {"decision": "decline"}}));

    let requests = daemon.requests();
    assert_eq!(
        requests[0].operation,
        Operation::Hello { client: CLIENT_NAME.into(), local_protocol_version: LOCAL_PROTOCOL_VERSION }
    );
    let Operation::Gate { agent, action, capabilities, diff, max_wait_ms, .. } = &requests[1].operation else {
        panic!("expected gate, got {:?}", requests[1].operation);
    };
    assert_eq!((agent.adapter.as_str(), agent.harness.as_str()), ("A2", "codex"));
    assert_eq!(agent.session_id, THREAD);
    assert_eq!(agent.version.as_deref(), Some("0.142.0"));
    assert_eq!(agent.launched_by.as_deref(), Some("example-ide"), "taken from the front end's initialize");
    assert_eq!(agent.repo_name.as_deref(), Some("orders-api"));
    assert_eq!(agent.worktree.as_deref(), Some("fix/retry-backoff"));
    assert_eq!(action.tool, "Bash");
    assert_eq!(action.command.as_deref(), Some("pnpm prisma migrate deploy"));
    assert_eq!(
        action.args,
        Some(json!({"command": "pnpm prisma migrate deploy", "reason": "Needs network access to reach the database"}))
    );
    assert_eq!(action.cwd.as_deref(), cwd.to_str());
    assert_eq!(
        capabilities,
        &Capabilities { can_block: true, can_steer: false, can_edit_args: false, can_cancel: true }
    );
    assert_eq!(diff, &None);
    assert!(max_wait_ms.is_some_and(|ms| ms > 5_000 && ms < 10_000), "{max_wait_ms:?}");
}

#[test]
fn an_id_latch_answered_is_free_again_for_any_later_request_from_codex() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let mut rig = Rig::start(env_in(&scratch.path));

    // Latch answers request 41. The front end never does.
    rig.server_says(&fixture_line("command_approval.json"));
    rig.client_hears();
    assert_eq!(parsed(&rig.server_hears()), json!({"id": 41, "result": {"decision": "accept"}}));

    // Codex uses the id again, for a request Latch does not answer. The
    // front end's reply to that one belongs to Codex.
    let reused = changed("permissions_approval.json", |request| request["id"] = json!(41));
    rig.server_says(&reused);
    assert_eq!(rig.client_hears(), reused);
    let reply = b"{\"id\":41,\"result\":{\"permissions\":{},\"scope\":\"turn\"}}\n";
    rig.client_says(reply);
    assert_eq!(text(&rig.server_hears()), text(reply));

    // The same with a request of a kind nobody here has heard of.
    rig.server_says(&changed("command_approval.json", |request| request["id"] = json!("r-7")));
    rig.client_hears();
    assert_eq!(parsed(&rig.server_hears()), json!({"id": "r-7", "result": {"decision": "accept"}}));
    let unknown = b"{\"id\":\"r-7\",\"method\":\"future/askSomething\",\"params\":{}}\n";
    rig.server_says(unknown);
    assert_eq!(text(&rig.client_hears()), text(unknown));
    let reply = b"{\"id\":\"r-7\",\"error\":{\"code\":-32601,\"message\":\"not supported\"}}\n";
    rig.client_says(reply);
    assert_eq!(text(&rig.server_hears()), text(reply));
}

#[test]
fn deny_declines_a_current_request_and_rejects_an_older_one_with_the_reason() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::answering(
        &scratch.path,
        outcome(Verdict::Deny, DecidedBy::Phone, Some("Amend the last commit instead.")),
    );
    let mut rig = Rig::start(env_in(&scratch.path));

    rig.server_says(&fixture_line("file_change_approval.json"));
    assert_eq!(rig.client_hears(), fixture_line("file_change_approval.json"));
    assert_eq!(parsed(&rig.server_hears()), json!({"id": 43, "result": {"decision": "decline"}}));

    rig.server_says(&fixture_line("exec_command_approval_v1.json"));
    assert_eq!(rig.client_hears(), fixture_line("exec_command_approval_v1.json"));
    assert_eq!(
        parsed(&rig.server_hears()),
        json!({"id": "srv-7", "result": {"decision": {"denied": {
            "rejection": "User feedback via Latch: Amend the last commit instead."
        }}}})
    );
    // Nothing was written to the front end but the two requests.
    rig.nothing_more_for_client();
}

#[test]
fn an_older_patch_approval_is_sent_with_its_changes() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Policy, None));
    let mut rig = Rig::start(env_in(&scratch.path));
    rig.server_says(&fixture_line("apply_patch_approval_v1.json"));
    rig.client_hears();
    assert_eq!(parsed(&rig.server_hears()), json!({"id": "srv-8", "result": {"decision": "approved"}}));
    let seen = operations(&daemon, 1);
    let Operation::Gate { action, capabilities, diff, .. } = &seen[0] else { panic!("expected gate") };
    assert_eq!(action.tool, "apply_patch");
    assert_eq!(action.command, None);
    assert!(action.args.as_ref().unwrap()["fileChanges"].as_object().unwrap().len() == 2);
    assert!(capabilities.can_steer);
    let diff = diff.as_ref().unwrap();
    assert_eq!((diff.files_changed, diff.insertions, diff.deletions), (2, 4, 1));
}

#[test]
fn ask_leaves_the_request_to_the_front_end() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let mut rig = Rig::start(env_in(&scratch.path));
    rig.server_says(&fixture_line("command_approval.json"));
    assert_eq!(rig.client_hears(), fixture_line("command_approval.json"));
    operations(&daemon, 1);
    std::thread::sleep(Duration::from_millis(100));
    // Latch said nothing to either side.
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
    // The front end's own answer goes through unchanged.
    let answer = b"{\"result\":{\"decision\":\"acceptForSession\"},\"id\":41}\n";
    rig.client_says(answer);
    assert_eq!(text(&rig.server_hears()), text(answer));
}

#[test]
fn the_front_end_wins_when_it_answers_first() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        _ => Reply::SendAfter(
            Duration::from_millis(1000),
            Outcome::Gate { outcome: outcome(Verdict::Deny, DecidedBy::Phone, None) },
        ),
    });
    let mut rig = Rig::start(env_in(&scratch.path));
    rig.server_says(&fixture_line("command_approval.json"));
    rig.client_hears();
    let answer = b"{\"id\":41,\"result\":{\"decision\":\"accept\"}}\n";
    rig.client_says(answer);
    assert_eq!(text(&rig.server_hears()), text(answer));
    // Latch's later denial is used for nothing.
    std::thread::sleep(Duration::from_millis(1400));
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
}

/// When somebody else answers an approval, the question Latch sent to the
/// phone is taken back at once: the phone stops showing it and no decision
/// can be given for an action that has already run or been refused.
#[test]
fn a_request_answered_elsewhere_is_taken_back_from_the_daemon() {
    for answered_by_front_end in [true, false] {
        let scratch = Scratch::new();
        let daemon = FakeDaemon::holding(&scratch.path);
        let mut rig = Rig::start(env_in(&scratch.path));
        rig.server_says(&fixture_line("command_approval.json"));
        rig.client_hears();
        let Operation::Gate { withdraw_key: Some(key), .. } = daemon.gates(1).remove(0) else {
            panic!("the gate carries no withdraw key")
        };
        assert!(latch_proto::local::is_valid_withdraw_key(&key));
        if answered_by_front_end {
            let answer = b"{\"id\":41,\"result\":{\"decision\":\"accept\"}}\n";
            rig.client_says(answer);
            assert_eq!(text(&rig.server_hears()), text(answer));
        } else {
            let resolved = format!(
                "{{\"method\":\"serverRequest/resolved\",\"params\":{{\"threadId\":\"{THREAD}\",\"requestId\":41}}}}\n"
            );
            rig.server_says(resolved.as_bytes());
            assert_eq!(text(&rig.client_hears()), resolved);
        }
        // The daemon is told, with the key of that one request and nothing else.
        assert_eq!(daemon.others(1), [Operation::Withdraw { event_id: None, withdraw_key: Some(key.clone()) }]);
        // The daemon then ends the gate the way the real one does.
        daemon.answer(0, outcome(Verdict::Ask, DecidedBy::Withdrawn, None));
        rig.nothing_more_for_server();
        rig.nothing_more_for_client();
        // The key is a secret: the proxy's log does not hold it.
        assert!(!kit_log(&scratch.path).contains(&key));
    }
}

/// Each approval has a key of its own.
#[test]
fn every_approval_has_its_own_withdraw_key() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::holding(&scratch.path);
    let mut rig = Rig::start(env_in(&scratch.path));
    rig.server_says(&fixture_line("command_approval.json"));
    rig.client_hears();
    daemon.gates(1);
    rig.server_says(&fixture_line("file_change_approval.json"));
    rig.client_hears();
    let keys: Vec<String> = daemon
        .gates(2)
        .into_iter()
        .map(|gate| match gate {
            Operation::Gate { withdraw_key: Some(key), .. } => key,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_ne!(keys[0], keys[1]);
    // The second is answered by the front end: only its question is taken back.
    let answer = b"{\"id\":43,\"result\":{\"decision\":\"accept\"}}\n";
    rig.client_says(answer);
    assert_eq!(text(&rig.server_hears()), text(answer));
    assert_eq!(daemon.others(1), [Operation::Withdraw { event_id: None, withdraw_key: Some(keys[1].clone()) }]);
    daemon.answer(0, outcome(Verdict::Allow, DecidedBy::Phone, None));
    assert_eq!(parsed(&rig.server_hears()), json!({"id": 41, "result": {"decision": "accept"}}));
}

#[test]
fn two_approvals_wait_at_the_same_time_and_each_gets_its_own_answer() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::holding(&scratch.path);
    let mut rig = Rig::start(env_in(&scratch.path));
    rig.server_says(&fixture_line("command_approval.json"));
    rig.client_hears();
    // Each question travels on its own thread: wait for the first to
    // arrive, so that the test knows which is which.
    daemon.gates(1);
    rig.server_says(&fixture_line("file_change_approval.json"));
    rig.client_hears();
    // Both questions are with the daemon before either is answered.
    let gates = daemon.gates(2);
    let tools: Vec<&str> = gates
        .iter()
        .map(|gate| match gate {
            Operation::Gate { action, .. } => action.tool.as_str(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(tools, ["Bash", "apply_patch"]);
    // The second is answered first, and the answer goes to its request.
    daemon.answer(1, outcome(Verdict::Deny, DecidedBy::Phone, None));
    assert_eq!(parsed(&rig.server_hears()), json!({"id": 43, "result": {"decision": "decline"}}));
    daemon.answer(0, outcome(Verdict::Allow, DecidedBy::Phone, None));
    assert_eq!(parsed(&rig.server_hears()), json!({"id": 41, "result": {"decision": "accept"}}));
    rig.nothing_more_for_server();
}

#[test]
fn a_request_resolved_by_codex_is_not_answered_later() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        _ => Reply::SendAfter(
            Duration::from_millis(1000),
            Outcome::Gate { outcome: outcome(Verdict::Allow, DecidedBy::Phone, None) },
        ),
    });
    let mut rig = Rig::start(env_in(&scratch.path));
    rig.server_says(&fixture_line("command_approval.json"));
    rig.client_hears();
    let resolved = format!(
        "{{\"method\":\"serverRequest/resolved\",\"params\":{{\"threadId\":\"{THREAD}\",\"requestId\":41}}}}\n"
    );
    rig.server_says(resolved.as_bytes());
    assert_eq!(text(&rig.client_hears()), resolved);
    std::thread::sleep(Duration::from_millis(1400));
    rig.nothing_more_for_server();
    rig.nothing_more_for_client();
}

#[test]
fn requests_latch_does_not_answer_never_reach_the_daemon() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Deny, DecidedBy::Policy, None));
    let mut rig = Rig::start(env_in(&scratch.path));
    let mut broken: Value = serde_json::from_slice(&fixture_line("command_approval.json")).unwrap();
    broken["params"] = json!({"threadId": 7, "command": ["not", "a", "string"]});
    let mut broken_line = serde_json::to_vec(&broken).unwrap();
    broken_line.push(b'\n');
    let lines = [
        fixture_line("command_approval_human.json"),
        fixture_line("permissions_approval.json"),
        fixture_line("future_message.json"),
        broken_line,
        b"{\"id\":50,\"method\":\"item/commandExecution/requestApproval\"}\n".to_vec(),
        b"{\"id\":51,\"method\":\"item/commandExecution/requestApproval\",\"params\":{\"threadId\":\"t\",\"kind\":\"writeStdin\"}}\n"
            .to_vec(),
    ];
    for line in &lines {
        rig.server_says(line);
        assert_eq!(text(&rig.client_hears()), text(line));
    }
    std::thread::sleep(Duration::from_millis(100));
    rig.nothing_more_for_server();
    assert!(daemon.requests().is_empty(), "{:?}", daemon.requests());
}

#[test]
fn turn_completed_is_passed_on_and_reported() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let mut rig = Rig::start(env_in(&scratch.path));
    rig.server_says(&fixture_line("turn_completed.json"));
    assert_eq!(rig.client_hears(), fixture_line("turn_completed.json"));
    let seen = operations(&daemon, 1);
    let Operation::Notify { agent, notice, .. } = &seen[0] else { panic!("expected notify, got {seen:?}") };
    assert_eq!((agent.adapter.as_str(), agent.session_id.as_str()), ("A2", THREAD));
    assert_eq!(
        notice,
        &Notice::RunComplete {
            summary: RunSummary { outcome: "completed".into(), message: None, duration_ms: Some(60250) }
        }
    );
}

#[test]
fn a_failed_or_interrupted_turn_is_reported_as_such() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let mut rig = Rig::start(env_in(&scratch.path));
    let mut turn: Value = serde_json::from_slice(&fixture_line("turn_completed.json")).unwrap();
    let cases = [
        ("failed", json!({"message": "stream disconnected"}), "failed", Some("stream disconnected")),
        ("interrupted", json!(null), "cancelled", None),
    ];
    for (index, (status, error, expected, message)) in cases.into_iter().enumerate() {
        turn["params"]["turn"]["status"] = json!(status);
        turn["params"]["turn"]["error"] = error;
        let mut line = serde_json::to_vec(&turn).unwrap();
        line.push(b'\n');
        rig.server_says(&line);
        rig.client_hears();
        // One at a time, so the order the daemon sees them in is known.
        let seen = operations(&daemon, index + 1);
        let Some(Operation::Notify { notice: Notice::RunComplete { summary }, .. }) = seen.last() else {
            panic!("expected run_complete")
        };
        assert_eq!((summary.outcome.as_str(), summary.message.as_deref()), (expected, message));
    }
    // A turn that is still running is not an end.
    turn["params"]["turn"]["status"] = json!("inProgress");
    let mut line = serde_json::to_vec(&turn).unwrap();
    line.push(b'\n');
    rig.server_says(&line);
    rig.client_hears();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(daemon.operations().len(), 2);
}

#[test]
fn a_turn_whose_duration_does_not_fit_is_still_reported() {
    // Codex's schema gives `durationMs` as a signed 64-bit integer or null.
    // A value the adapter cannot use must not cost the whole notice.
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Ask, DecidedBy::Present, None));
    let mut rig = Rig::start(env_in(&scratch.path));
    let odd = [json!(-1), json!(i64::MIN), json!(1.5), json!("60250"), json!(null), json!({"ms": 3})];
    for (index, duration) in odd.into_iter().enumerate() {
        let line = changed("turn_completed.json", |turn| turn["params"]["turn"]["durationMs"] = duration.clone());
        rig.server_says(&line);
        assert_eq!(rig.client_hears(), line);
        let seen = operations(&daemon, index + 1);
        let Some(Operation::Notify { notice, .. }) = seen.last() else { panic!("{duration}: expected notify") };
        assert_eq!(
            notice,
            &Notice::RunComplete {
                summary: RunSummary { outcome: "completed".into(), message: None, duration_ms: None }
            },
            "{duration}"
        );
    }
}

#[test]
fn an_odd_value_beside_the_command_does_not_stop_the_approval_from_being_sent() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let mut rig = Rig::start(env_in(&scratch.path));
    let line = changed("command_approval.json", |request| {
        let params = &mut request["params"];
        params["turnId"] = json!(12);
        params["itemId"] = json!({"id": "call_1"});
        params["reason"] = json!(["network"]);
        params["cwd"] = json!(false);
    });
    rig.server_says(&line);
    assert_eq!(rig.client_hears(), line);
    assert_eq!(parsed(&rig.server_hears()), json!({"id": 41, "result": {"decision": "accept"}}));
    let seen = operations(&daemon, 1);
    let Operation::Gate { agent, action, .. } = &seen[0] else { panic!("expected gate, got {seen:?}") };
    assert_eq!(agent.session_id, THREAD);
    assert_eq!(action.command.as_deref(), Some("pnpm prisma migrate deploy"));
    assert_eq!(action.args, Some(json!({"command": "pnpm prisma migrate deploy"})));
    assert_eq!(action.cwd, None);

    // The command itself is different: if it cannot be read there is nothing
    // to show, and the request stays with the front end.
    let line = changed("command_approval.json", |request| {
        request["id"] = json!(42);
        request["params"]["command"] = json!(["pnpm", "prisma"]);
    });
    rig.server_says(&line);
    assert_eq!(rig.client_hears(), line);
    rig.nothing_more_for_server();
    assert_eq!(daemon.operations().len(), 1);
}

// ---------------------------------------------------------------------------
// Failing open
// ---------------------------------------------------------------------------

#[test]
fn without_a_daemon_the_proxy_is_a_plain_pipe() {
    let scratch = Scratch::new();
    let mut rig = Rig::start(env_in(&scratch.path));
    for name in ["command_approval.json", "file_change_approval.json", "turn_completed.json"] {
        rig.server_says(&fixture_line(name));
        assert_eq!(rig.client_hears(), fixture_line(name));
    }
    let answer = b"{\"id\":41,\"result\":{\"decision\":\"decline\"}}\n";
    rig.client_says(answer);
    assert_eq!(text(&rig.server_hears()), text(answer));
    rig.nothing_more_for_client();
    rig.nothing_more_for_server();
}

#[test]
fn a_slow_or_broken_daemon_never_delays_or_answers() {
    type MakeReply = fn() -> Reply;
    let replies: Vec<(&str, MakeReply)> = vec![
        ("silent", || Reply::Silent),
        ("closes", || Reply::Close),
        ("garbage", || Reply::Raw("this is not json".into())),
        ("wrong kind", || Reply::Send(Outcome::Ok)),
    ];
    for (name, reply) in replies {
        let scratch = Scratch::new();
        let _daemon = FakeDaemon::start(&scratch.path, move |request| match &request.operation {
            Operation::Hello { .. } => Reply::Send(hello()),
            _ => reply(),
        });
        let mut env = env_in(&scratch.path);
        env.gate_deadline = Duration::from_millis(1500);
        let mut rig = Rig::start(env);
        let started = Instant::now();
        rig.server_says(&fixture_line("command_approval.json"));
        assert_eq!(rig.client_hears(), fixture_line("command_approval.json"));
        // Other traffic flows while the daemon is being waited for.
        rig.nothing_more_for_client();
        rig.nothing_more_for_server();
        assert!(started.elapsed() < Duration::from_millis(1000), "{name}: traffic waited for the daemon");
        // Once Latch has given up, the front end can still answer. Only the
        // silent daemon is waited for until Latch's own deadline.
        std::thread::sleep(Duration::from_millis(if name == "silent" { 1900 } else { 300 }));
        let answer = b"{\"id\":41,\"result\":{\"decision\":\"accept\"}}\n";
        rig.client_says(answer);
        assert_eq!(text(&rig.server_hears()), text(answer), "{name}");
        rig.nothing_more_for_client();
    }
}

#[test]
fn approvals_beyond_the_limit_are_left_to_the_front_end() {
    let scratch = Scratch::new();
    let daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        _ => Reply::Silent,
    });
    let mut env = env_in(&scratch.path);
    env.max_pending_gates = 1;
    let log_path = env.log_path.clone().unwrap();
    let mut rig = Rig::start(env);
    rig.server_says(&fixture_line("command_approval.json"));
    rig.server_says(&fixture_line("file_change_approval.json"));
    assert_eq!(rig.client_hears(), fixture_line("command_approval.json"));
    assert_eq!(rig.client_hears(), fixture_line("file_change_approval.json"));
    // The first is with the daemon; the second was never sent to it.
    let seen = operations(&daemon, 1);
    assert!(matches!(&seen[0], Operation::Gate { action, .. } if action.tool == "Bash"), "{seen:?}");
    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(log.contains("item/fileChange/requestApproval: left to the front end: too many approvals"), "{log}");
    // The log never holds what Codex wanted to run.
    assert!(!log.contains("prisma"), "{log}");
    // Both can still be answered by the front end.
    for answer in [
        &b"{\"id\":43,\"result\":{\"decision\":\"accept\"}}\n"[..],
        b"{\"id\":41,\"result\":{\"decision\":\"accept\"}}\n",
    ] {
        rig.client_says(answer);
        assert_eq!(text(&rig.server_hears()), text(answer));
    }
}

// ---------------------------------------------------------------------------
// Shutdown
// ---------------------------------------------------------------------------

#[test]
fn when_the_front_end_closes_codex_sees_the_end_of_its_input() {
    let scratch = Scratch::new();
    let mut rig = Rig::start(env_in(&scratch.path));
    rig.client_says(b"{\"method\":\"initialized\"}\n");
    rig.server_hears();
    drop(rig.client.take());
    assert_eq!(rig.server_hears.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
    // What Codex still writes before it exits reaches the front end.
    rig.server_says(b"{\"method\":\"thread/closed\"}\n");
    assert_eq!(text(&rig.client_hears()), "{\"method\":\"thread/closed\"}\n");
    drop(rig.server.take());
    assert_eq!(rig.end.recv_timeout(WAIT).unwrap(), ProxyEnd::ClientClosed);
    assert_eq!(rig.client_hears.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
}

#[test]
fn a_codex_that_ignores_the_end_of_its_input_does_not_keep_the_proxy_alive() {
    let scratch = Scratch::new();
    let mut rig = Rig::start(env_in(&scratch.path));
    drop(rig.client.take());
    // The app-server side stays open and silent.
    let started = Instant::now();
    assert_eq!(rig.end.recv_timeout(WAIT).unwrap(), ProxyEnd::ClientClosed);
    assert!(started.elapsed() >= Duration::from_millis(250), "the remaining output was not waited for");
    assert_eq!(rig.client_hears.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
}

#[test]
fn when_codex_exits_the_front_end_sees_the_end_of_its_input() {
    let scratch = Scratch::new();
    let mut rig = Rig::start(env_in(&scratch.path));
    // The last line has no line break; it is still passed on.
    rig.server_says(b"{\"method\":\"thread/closed\"}\n{\"method\":\"last\"}");
    drop(rig.server.take());
    assert_eq!(text(&rig.client_hears()), "{\"method\":\"thread/closed\"}\n");
    assert_eq!(text(&rig.client_hears()), "{\"method\":\"last\"}");
    assert_eq!(rig.end.recv_timeout(WAIT).unwrap(), ProxyEnd::ServerClosed);
    assert_eq!(rig.client_hears.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
    assert_eq!(rig.server_hears.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
}

#[test]
fn a_pending_approval_does_not_keep_the_proxy_alive() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::start(&scratch.path, |request| match &request.operation {
        Operation::Hello { .. } => Reply::Send(hello()),
        _ => Reply::Silent,
    });
    let mut rig = Rig::start(env_in(&scratch.path));
    rig.server_says(&fixture_line("command_approval.json"));
    rig.client_hears();
    drop(rig.server.take());
    assert_eq!(rig.end.recv_timeout(WAIT).unwrap(), ProxyEnd::ServerClosed);
}

// ---------------------------------------------------------------------------
// With a child process as the app-server
// ---------------------------------------------------------------------------

/// A stand-in app-server: sends one approval request, then echoes every
/// line it is sent, and exits with 7 when its input ends.
const SCRIPTED_SERVER: &str = r#"
printf '%s\n' '{"id":41,"method":"item/commandExecution/requestApproval","params":{"threadId":"thr","turnId":"t","itemId":"i","startedAtMs":1,"command":"make deploy"}}'
while IFS= read -r line; do printf 'echo:%s\n' "$line"; done
exit 7
"#;

#[test]
fn the_wrapper_runs_the_app_server_and_returns_its_exit_code() {
    let scratch = Scratch::new();
    let _daemon = FakeDaemon::answering(&scratch.path, outcome(Verdict::Allow, DecidedBy::Phone, None));
    let (from_client, mut client) = std::io::pipe().unwrap();
    let (client_side, to_client) = std::io::pipe().unwrap();
    let client_hears = lines_of(client_side);
    let env = env_in(&scratch.path);
    let command: Vec<OsString> = vec!["/bin/sh".into(), "-c".into(), SCRIPTED_SERVER.into()];
    let wrapper = std::thread::spawn(move || run_codex_server(from_client, to_client, &command, &env));

    // The request, then Latch's answer echoed back by the stand-in.
    let request = text(&client_hears.recv_timeout(WAIT).unwrap());
    assert!(request.contains("\"method\":\"item/commandExecution/requestApproval\""), "{request}");
    let echoed = text(&client_hears.recv_timeout(WAIT).unwrap());
    assert!(echoed.starts_with("echo:"), "{echoed}");
    assert_eq!(parsed(&echoed.as_bytes()["echo:".len()..]), json!({"id": 41, "result": {"decision": "accept"}}));

    client.write_all(b"{\"method\":\"initialized\"}\n").unwrap();
    assert_eq!(text(&client_hears.recv_timeout(WAIT).unwrap()), "echo:{\"method\":\"initialized\"}\n");
    drop(client);
    assert_eq!(wrapper.join().unwrap(), 7);
}

#[test]
fn a_command_that_cannot_be_started_is_reported_by_the_exit_code() {
    let scratch = Scratch::new();
    let (from_client, _client) = std::io::pipe().unwrap();
    let mut written = Vec::new();
    let missing: Vec<OsString> = vec![scratch.path.join("no-such-codex").into(), "app-server".into()];
    let (_unused, to_client) = std::io::pipe().unwrap();
    assert_eq!(run_codex_server(from_client, to_client, &missing, &env_in(&scratch.path)), EXIT_NOT_STARTED);
    let (from_client, _client) = std::io::pipe().unwrap();
    let (mut reader, to_client) = std::io::pipe().unwrap();
    assert_eq!(run_codex_server(from_client, to_client, &[], &env_in(&scratch.path)), EXIT_NOT_STARTED);
    reader.read_to_end(&mut written).unwrap();
    assert!(written.is_empty(), "nothing may be written to the front end");
}
