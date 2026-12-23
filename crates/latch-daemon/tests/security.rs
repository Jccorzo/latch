//! What another program of the same user, a revoked phone or an oversized
//! request must not be able to do. The daemon, the reference relay and the
//! test phone are real and run in this process.
//!
//! The requests that matter here are written as raw lines on the socket, the
//! way a program that is not one of ours would send them.

#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use common::{blocking, Gate, World, STEP};
use latch_proto::decision::DecisionKind;
use latch_proto::local::{DecidedBy, Operation, Outcome, Request, Verdict};
use latch_testphone::DecideOptions;
use serde_json::{json, Value};

/// High risk with the default policy.
const HIGH: &str = "git push origin main";

/// A connection that sends raw lines.
struct Raw {
    stream: BufReader<UnixStream>,
    /// Answers that were read while waiting for another one.
    read: Vec<Value>,
}

impl Raw {
    fn open(socket: &Path) -> Raw {
        let stream = UnixStream::connect(socket).expect("the daemon's socket");
        stream.set_read_timeout(Some(STEP)).unwrap();
        Raw { stream: BufReader::new(stream), read: Vec::new() }
    }

    fn send(&mut self, line: &Value) {
        let mut bytes = serde_json::to_vec(line).unwrap();
        bytes.push(b'\n');
        self.stream.get_mut().write_all(&bytes).unwrap();
    }

    /// The answer with `id`. Answers come in any order.
    fn answer(&mut self, id: &str) -> Value {
        loop {
            if let Some(at) = self.read.iter().position(|answer| answer["id"] == id) {
                return self.read.remove(at);
            }
            let mut line = String::new();
            assert!(self.stream.read_line(&mut line).unwrap() > 0, "the daemon closed the connection");
            self.read.push(serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}")));
        }
    }

    fn call(&mut self, line: Value) -> Value {
        let id = line["id"].as_str().expect("the line has an id").to_owned();
        self.send(&line);
        self.answer(&id)
    }
}

/// The `gate` line for `gate`, as JSON, with a withdraw key when one is given.
fn gate_line(id: &str, gate: &Gate, withdraw_key: Option<&str>) -> Value {
    let mut line = serde_json::to_value(Request { id: id.into(), operation: gate.operation() }).unwrap();
    if let Some(key) = withdraw_key {
        line["withdraw_key"] = json!(key);
    }
    line
}

fn error_code(answer: &Value) -> Option<&str> {
    (answer["result"] == "error").then(|| answer["code"].as_str().unwrap_or_default())
}

/// A key as an adapter makes one: random, never written anywhere.
fn key() -> String {
    let random = [latch_proto::ids::new_id(""), latch_proto::ids::new_id("")].concat();
    random.chars().filter(char::is_ascii_alphanumeric).collect()
}

/// A waiting request in a session without permission prompts is listed by
/// `status` for every program of the user. Another program must not be able
/// to end it with "no decision", which such a harness reads as "run it".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_caller_that_raised_a_request_can_take_it_back() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let socket = world.socket();
    let secret = key();

    // The adapter raises a request and keeps its connection open.
    let (mut adapter, line) = (Raw::open(&socket), gate_line("g1", &Gate::bash(HIGH).bypass(), Some(&secret)));
    let mut adapter = blocking(move || {
        adapter.send(&line);
        adapter
    })
    .await;
    let event = phone.next_event().await;
    let event_id = event.event_id.clone();
    // Any program can learn the identifier.
    assert_eq!(world.status().await.pending[0].event_id, event_id);

    // Another program names the event: refused, and the request still waits.
    let (path, id, wrong) = (socket.clone(), event_id.clone(), key());
    blocking(move || {
        let mut other = Raw::open(&path);
        let by_id = other.call(json!({"id": "w1", "op": "withdraw", "event_id": id}));
        assert_eq!(error_code(&by_id), Some("not_allowed"), "{by_id}");
        // A key that is not the request's is no better, with or without the
        // identifier, and the answer does not say which keys exist.
        let wrong_key = other.call(json!({"id": "w2", "op": "withdraw", "event_id": id, "withdraw_key": wrong}));
        assert_eq!(error_code(&wrong_key), Some("not_allowed"), "{wrong_key}");
        let only_wrong_key = other.call(json!({"id": "w3", "op": "withdraw", "withdraw_key": wrong}));
        assert_eq!(error_code(&only_wrong_key), Some("not_found"), "{only_wrong_key}");
        // Neither field, or a key of the wrong form, is not a request.
        for line in [
            json!({"id": "w4", "op": "withdraw"}),
            json!({"id": "w4", "op": "withdraw", "withdraw_key": "short"}),
            json!({"id": "w4", "op": "withdraw", "event_id": id, "withdraw_key": "has a space in it, and is long"}),
        ] {
            let answer = other.call(line);
            assert_eq!(error_code(&answer), Some("bad_request"), "{answer}");
        }
    })
    .await;
    assert_eq!(world.status().await.pending.len(), 1);

    // The person decides, and the adapter gets that answer.
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    let (mut adapter, answer) = blocking(move || {
        let answer = adapter.answer("g1");
        (adapter, answer)
    })
    .await;
    assert_eq!(answer["outcome"]["verdict"], "deny", "{answer}");
    assert_eq!(answer["outcome"]["decided_by"], "phone", "{answer}");

    // The key never shows: not in `status`, not in the log, not in an error.
    let status = serde_json::to_string(&world.status().await).unwrap();
    world.wait_for_log(&["event.ended", &event_id]).await;
    assert!(!status.contains(&secret) && !world.log().contains(&secret));

    // The adapter itself takes a request back on another connection, with
    // the key, while its `gate` still waits and it does not know the event.
    let second = key();
    let line = gate_line("g2", &Gate::bash(HIGH).bypass(), Some(&second));
    let mut adapter = blocking(move || {
        adapter.send(&line);
        adapter
    })
    .await;
    let event = phone.next_event().await;
    let (path, with_key) = (socket.clone(), second.clone());
    blocking(move || {
        let taken = Raw::open(&path).call(json!({"id": "w5", "op": "withdraw", "withdraw_key": with_key}));
        assert_eq!(taken["result"], "ok", "{taken}");
    })
    .await;
    let (mut adapter, answer) = blocking(move || {
        let answer = adapter.answer("g2");
        (adapter, answer)
    })
    .await;
    assert_eq!(answer["outcome"]["verdict"], "ask", "{answer}");
    assert_eq!(answer["outcome"]["decided_by"], "withdrawn", "{answer}");
    phone.wait_resolved(&event.event_id).await;

    // Without a key, the connection that raised the request can still name
    // its event.
    let line = gate_line("g3", &Gate::bash(HIGH), None);
    let mut adapter = blocking(move || {
        adapter.send(&line);
        adapter
    })
    .await;
    let event = phone.next_event().await;
    let id = event.event_id.clone();
    blocking(move || {
        let taken = adapter.call(json!({"id": "w6", "op": "withdraw", "event_id": id}));
        assert_eq!(taken["result"], "ok", "{taken}");
        let answer = adapter.answer("g3");
        assert_eq!(answer["outcome"]["decided_by"], "withdrawn", "{answer}");
        // It is gone now, for everybody.
        let again = adapter.call(json!({"id": "w7", "op": "withdraw", "event_id": id}));
        assert_eq!(error_code(&again), Some("not_found"), "{again}");
    })
    .await;
    phone.wait_resolved(&event.event_id).await;
    assert!(!world.log().contains(&second));

    world.stop().await;
}

/// Medium risk with the default policy: asked about, and a grant is offered.
const MEDIUM: &str = "npm install left-pad";
/// Another command of the same kind.
const MEDIUM_TOO: &str = "npm install is-odd";

/// Asks about `command`, lets `phone` answer "allow similar", and checks
/// that the next call of the command needs nobody.
async fn give_grant(world: &World, phone: &common::Phone, others: &[&common::Phone], command: &str) {
    let gate = world.gate(Gate::bash(command));
    let event = phone.next_event().await;
    for other in others {
        other.next_event().await;
    }
    let grant = event.suggested_grants.first().expect("a grant is suggested").clone();
    let options = DecideOptions { pattern_grant: Some(grant), ..DecideOptions::default() };
    phone.decide(&event, DecisionKind::ApprovePattern, options).await.unwrap();
    assert_eq!(gate.await.unwrap().decided_by, DecidedBy::Phone);
    let again = world.gate(Gate::bash(command)).await.unwrap();
    assert_eq!((again.verdict, again.decided_by), (Verdict::Allow, DecidedBy::Policy), "the grant is in force");
}

/// The patterns of the grants on disk, with the device each came from.
fn grants_on_disk(world: &World) -> Vec<(String, String)> {
    let Ok(text) = std::fs::read_to_string(world.home.path().join("grants.json")) else { return Vec::new() };
    let file: Value = serde_json::from_str(&text).unwrap();
    file["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            (record["grant"]["pattern"].as_str().unwrap().to_owned(), record["device_id"].as_str().unwrap().to_owned())
        })
        .collect()
}

/// "Allow similar" is an approval that keeps working. When the phone that
/// gave it is revoked, it must stop working: at once, and after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_a_phone_ends_the_grants_it_gave() {
    let mut world = World::start().await;
    let revoked = world.pair("Phone to revoke").await;
    let kept = world.pair("Phone that stays").await;
    give_grant(&world, &revoked, &[&kept], MEDIUM).await;
    give_grant(&world, &kept, &[&revoked], MEDIUM_TOO).await;
    let revoke = Operation::DevicesRevoke { device_id: revoked.device_id.clone() };
    assert_eq!(world.call(revoke).await, Outcome::Ok);

    // The revoked phone's command is asked about again, on the phone that
    // is left. The other phone's grant is untouched.
    let asked_again = |world: &World| world.gate(Gate::bash(MEDIUM));
    let mut gate = asked_again(&world);
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut gate).await;
    assert!(early.is_err(), "the revoked phone's grant still decides: {early:?}");
    let event = kept.next_event().await;
    kept.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    let outcome = gate.await.unwrap();
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Phone));
    let other = world.gate(Gate::bash(MEDIUM_TOO)).await.unwrap();
    assert_eq!((other.verdict, other.decided_by), (Verdict::Allow, DecidedBy::Policy));
    // On disk too: what is left is stored with the device that gave it.
    // The log says what ended.
    assert_eq!(grants_on_disk(&world), [(MEDIUM_TOO.to_owned(), kept.device_id.clone())]);
    let ended = world.wait_for_log(&["grants.ended", &revoked.device_id]).await;
    assert!(ended.contains("\"count\":1"), "{ended}");

    // A restart reads the file: the ended grant does not come back.
    world.stop_daemon().await;
    let settings = common::settings(world.home.path(), Some(&world.relay.base_url));
    world.daemon = Some(latch_daemon::Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    let gate = asked_again(&world);
    let event = kept.next_event().await;
    kept.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(gate.await.unwrap().decided_by, DecidedBy::Phone);
    let other = world.gate(Gate::bash(MEDIUM_TOO)).await.unwrap();
    assert_eq!((other.verdict, other.decided_by), (Verdict::Allow, DecidedBy::Policy));

    world.stop().await;
}

/// A grant in `grants.json` whose device is not paired is not put back in
/// force when the daemon starts: the file is no way around a revoke.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_grant_of_a_device_that_is_not_paired_is_not_restored() {
    let mut world = World::start().await;
    let phone = world.pair("Test phone").await;
    give_grant(&world, &phone, &[], MEDIUM).await;
    world.stop_daemon().await;

    // The file as it would be when a revoke could not write it, or when
    // somebody put a grant there by hand under another device's name.
    let path = world.home.path().join("grants.json");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(&phone.device_id));
    std::fs::write(&path, text.replace(&phone.device_id, "dev_0000000000000000000000000000000000000000")).unwrap();

    let settings = common::settings(world.home.path(), Some(&world.relay.base_url));
    world.daemon = Some(latch_daemon::Daemon::start(settings).await.unwrap());
    world.wait_connected(true).await;
    let gate = world.gate(Gate::bash(MEDIUM));
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(gate.await.unwrap().decided_by, DecidedBy::Phone);
    world.stop().await;
}

/// A `gate` line with `id` and `op` first, as every client writes it, and
/// the rest of `gate` after them.
fn gate_text(id: &str, gate: &Gate) -> String {
    let mut rest = gate_line(id, gate, None);
    let fields = rest.as_object_mut().unwrap();
    fields.remove("id");
    fields.remove("op");
    format!("{{\"id\":\"{id}\",\"op\":\"gate\",{}", &serde_json::to_string(&rest).unwrap()[1..])
}

/// What the daemon cannot read, it cannot judge. A `gate` it cannot read is
/// answered `deny`, in every mode, with words for the agent. An error
/// would be read as "no decision" by the hook, and in a session without
/// permission prompts that runs the action; the agent chooses how large
/// its command is and what its arguments hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gate_request_the_daemon_cannot_read_is_denied_in_every_mode() {
    const LIMIT: usize = 64 * 1024;
    let world = World::start_with(latch_dev_relay::Config::default(), |settings| {
        settings.max_request_bytes = LIMIT;
    })
    .await;
    let _phone = world.pair("Test phone").await;
    let socket = world.socket();

    let mut cases: Vec<(String, Vec<u8>, &str)> = Vec::new();
    for bypass in [false, true] {
        let mut gate = Gate::bash("ls");
        gate.bypass_mode = bypass;
        let text = gate_text("g", &gate);
        // The command of the action itself, which comes before `tool`.
        assert!(text.contains("\"command\":\"ls\",\"tool\""), "{text}");
        let with_command =
            |command: &str| text.replacen("\"command\":\"ls\",\"tool\"", &format!("\"command\":{command},\"tool\""), 1);
        let mode = if bypass { "no prompts" } else { "prompts" };
        let mut add =
            |what: &str, line: Vec<u8>, reason: &'static str| cases.push((format!("{mode}: {what}"), line, reason));
        let long = format!("\"{}\"", "a".repeat(LIMIT));
        add("a command over the size limit", with_command(&long).into_bytes(), "too large for Latch to check");
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(text.contains("\"args\":{\"command\":\"ls\"}"), "{text}");
        let deep_args = text.replacen("\"args\":{\"command\":\"ls\"}", &format!("\"args\":{deep}"), 1);
        add("arguments nested too deeply", deep_args.into_bytes(), "Latch cannot read this call");
        add("half a surrogate pair", with_command(r#""ls \ud800""#).into_bytes(), "Latch cannot read this call");
        let mut bytes = with_command("\"ls X\"").into_bytes();
        let at = bytes.iter().position(|byte| *byte == b'X').unwrap();
        bytes[at] = 0xff;
        add("bytes that are not UTF-8", bytes, "Latch cannot read this call");
        add("a command that is not text", with_command("{\"a\":1}").into_bytes(), "Latch cannot read this call");
    }
    let path = socket.clone();
    blocking(move || {
        let mut raw = Raw::open(&path);
        for (what, mut line, reason) in cases {
            line.push(b'\n');
            raw.stream.get_mut().write_all(&line).unwrap();
            let answer = raw.answer("g");
            assert_eq!(answer["result"], "gate", "{what}: {answer}");
            let outcome = &answer["outcome"];
            assert_eq!((&outcome["verdict"], &outcome["decided_by"]), (&json!("deny"), &json!("policy")), "{what}");
            let said = outcome["reason"].as_str().unwrap_or_default();
            assert!(said.contains(reason) && said.contains("ask the user"), "{what}: {said}");
            // The words do not repeat the request.
            assert!(!said.contains("aaaa") && !said.contains("ud800"), "{what}: {said}");
        }
        // A request that is not `gate` asks for no decision. It keeps its
        // error, and the connection goes on.
        let padded = format!("{{\"id\":\"s\",\"op\":\"status\",\"pad\":\"{}\"}}", "x".repeat(LIMIT));
        let answer = raw.call(serde_json::from_str(&padded).unwrap());
        assert_eq!(error_code(&answer), Some("bad_request"), "{answer}");
        let answer = raw.call(json!({"id": "n", "op": "notify"}));
        assert_eq!(error_code(&answer), Some("bad_request"), "{answer}");
        assert_eq!(raw.call(json!({"id": "ok", "op": "status"}))["result"], "status");
    })
    .await;
    let log = world.log();
    assert!(log.contains("gate.unreadable") && !log.contains("aaaa"), "the log names the event and not the content");
    // Each of them has its line in the decision record, with nothing of
    // the request in it.
    let lines = decision_record(&world);
    assert_eq!(lines.len(), 10, "{lines:?}");
    for line in &lines {
        assert_eq!((&line["verdict"], &line["how"]), (&json!("deny"), &json!("unreadable")), "{line}");
        assert_eq!((&line["tool"], &line["session_id"]), (&Value::Null, &Value::Null), "{line}");
    }
    world.stop().await;
}

/// The same through a real hook: a command that the hook can read and
/// whose request is over the daemon's limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_denies_a_call_whose_request_is_too_large_for_the_daemon() {
    const LIMIT: usize = 64 * 1024;
    let world = World::start_with(latch_dev_relay::Config::default(), |settings| {
        settings.max_request_bytes = LIMIT;
    })
    .await;
    let home = world.home.path().to_owned();
    for mode in ["default", "bypassPermissions"] {
        let input = json!({
            "session_id": "s1", "cwd": "/", "permission_mode": mode, "hook_event_name": "PreToolUse",
            "tool_name": "Bash", "tool_input": {"command": format!("echo {}", "a".repeat(LIMIT))},
        });
        let env = latch_adapters::claude::HookEnv::for_home(&home);
        let printed = blocking(move || {
            let mut stdout = Vec::new();
            let input = std::io::Cursor::new(serde_json::to_vec(&input).unwrap());
            assert_eq!(latch_adapters::claude::run_hook(input, &mut stdout, &env), 0);
            String::from_utf8(stdout).unwrap()
        })
        .await;
        let printed: Value = serde_json::from_str(&printed).unwrap_or_else(|e| panic!("{mode}: {e}: {printed:?}"));
        let decision = &printed["hookSpecificOutput"];
        assert_eq!(decision["permissionDecision"], "deny", "{mode}: {printed}");
        let reason = decision["permissionDecisionReason"].as_str().unwrap();
        assert!(reason.contains("too large for Latch to check"), "{mode}: {reason}");
    }
    world.stop().await;
}

/// A policy check that does not finish is a call nobody judged. When the
/// daemon had its full time for it, the cause is the call, and the call is
/// denied in every mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_the_policy_check_cannot_finish_is_denied_in_every_mode() {
    let world = World::start_with(latch_dev_relay::Config::default(), |settings| {
        settings.policy_check_limit = std::time::Duration::from_millis(50);
    })
    .await;
    let _phone = world.pair("Test phone").await;
    // Two million words: far more than the check gets through in that time.
    let command = format!("echo {}", "a b ".repeat(1 << 20));
    for bypass in [false, true] {
        let mut gate = Gate::bash(&command);
        gate.bypass_mode = bypass;
        let outcome = world.gate(gate).await.unwrap();
        assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Policy), "{outcome:?}");
        assert!(outcome.reason.unwrap().contains("could not finish checking this call"));
    }
    // A caller that itself leaves no time gets "no decision", as before.
    let outcome = world.gate(Gate::bash(&command).max_wait(1)).await.unwrap();
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Ask, DecidedBy::Offline), "{outcome:?}");
    world.stop().await;
}

/// A decision with the presence that a high risk needs.
fn biometric() -> DecideOptions {
    DecideOptions { presence: latch_proto::decision::UserPresence::Biometric, ..DecideOptions::default() }
}

/// The lines of the decision record, oldest first.
fn decision_record(world: &World) -> Vec<Value> {
    let path = world.home.path().join("decisions").join("decisions.jsonl");
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    text.lines().map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line:?}"))).collect()
}

/// Lower-case hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Who decided what is the question a user asks afterwards. Every request
/// that ended leaves one line that answers it, and no line holds what the
/// action was: the record is a plain file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_ended_request_leaves_one_line_in_the_decision_record() {
    use std::os::unix::fs::PermissionsExt;

    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let device_id = world.status().await.devices[0].device_id.clone();
    let secret = common::fake_secret();

    // 1. Policy allows.
    let low = world.gate(Gate::bash("ls -la")).await.unwrap();
    assert_eq!((low.verdict, low.decided_by), (Verdict::Allow, DecidedBy::Policy));
    // The line is there before the answer: nothing else has to happen.
    assert_eq!(decision_record(&world).len(), 1, "the line is written before the answer is given");
    // 2. The built-in rule denies.
    let tamper = world.gate(Gate::bash("latch away off").bypass()).await.unwrap();
    assert_eq!((tamper.verdict, tamper.decided_by), (Verdict::Deny, DecidedBy::Policy));
    // 3. The phone approves an action that holds a secret, in a directory
    //    with a name.
    let risky = format!("git push https://example.com/private.git main --push-option 'token={secret}'");
    let mut gate = Gate::bash(&risky);
    gate.cwd = Some("/srv/private-project".into());
    let digest = hex(&latch_daemon::core::action_digest(&gate.action()));
    let gate = world.gate(gate);
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(gate.await.unwrap().decided_by, DecidedBy::Phone);
    // 4. The phone gives a grant, and the grant lets the next call run.
    give_grant(&world, &phone, &[], MEDIUM).await;
    // 5. Somebody at the workstation denies, with words of their own.
    let gate = world.gate(Gate::bash(HIGH));
    let local = phone.next_event().await;
    let deny = Operation::Resolve { event_id: None, allow: false, reason: Some(format!("not with {secret}")) };
    assert!(matches!(world.call(deny).await, Outcome::Ok));
    assert_eq!(gate.await.unwrap().decided_by, DecidedBy::Local);
    // 6. Nobody answers in the caller's time.
    let silent = world.gate(Gate::bash(HIGH).bypass().max_wait(300)).await.unwrap();
    assert_eq!((silent.verdict, silent.decided_by), (Verdict::Deny, DecidedBy::Timeout));
    // 7. The adapter takes its request back.
    let key = key();
    let mut gate = Gate::bash(HIGH);
    gate.withdraw_key = Some(key.clone());
    let gate = world.gate(gate);
    let withdrawn = phone.next_event().await;
    let take_back = Operation::Withdraw { event_id: None, withdraw_key: Some(key.clone()) };
    assert!(matches!(world.call(take_back).await, Outcome::Ok));
    assert_eq!(gate.await.unwrap().decided_by, DecidedBy::Withdrawn);

    let lines = decision_record(&world);
    let seen: Vec<(&str, &str, &str)> = lines
        .iter()
        .map(|line| {
            (line["verdict"].as_str().unwrap(), line["decided_by"].as_str().unwrap(), line["how"].as_str().unwrap())
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("allow", "policy", "policy"),
            ("deny", "policy", "policy"),
            ("allow", "phone", "APPROVE"),
            ("allow", "phone", "APPROVE_PATTERN"),
            ("allow", "policy", "policy"),
            ("deny", "local", "local"),
            ("deny", "timeout", "expired"),
            ("ask", "withdrawn", "withdrawn"),
        ],
        "{lines:#?}"
    );
    for line in &lines {
        assert_eq!(
            (&line["v"], &line["harness"], &line["session_id"]),
            (&json!(1), &json!("claude-code"), &json!("session-1"))
        );
        assert_eq!((&line["tool"], &line["adapter"]), (&json!("Bash"), &json!("test-adapter")));
        assert!(line["t"].as_u64().unwrap() > 1_600_000_000_000, "{line}");
        assert_eq!(line["action_sha256"].as_str().unwrap().len(), 64, "{line}");
    }
    // The label is the program's name and nothing after it.
    let labels: Vec<&str> = lines.iter().map(|line| line["label"].as_str().unwrap()).collect();
    assert_eq!(labels, ["ls", "latch", "git", "npm", "npm", "git", "git", "git"]);
    // What the risk was, also where policy decided alone.
    assert_eq!(lines[0]["risk_level"], "LOW");
    assert_eq!(lines[1]["risk_reasons"], json!(["latch_tampering"]), "{}", lines[1]);
    assert_eq!(lines[1]["bypass_mode"], true);
    assert!(lines[2]["risk_reasons"].as_array().is_some_and(|reasons| !reasons.is_empty()), "{}", lines[2]);
    // Which request, which phone, which grant.
    assert_eq!((&lines[2]["event_id"], &lines[2]["device_id"]), (&json!(event.event_id), &json!(device_id)));
    assert_eq!(lines[2]["action_sha256"], json!(digest));
    assert_eq!((&lines[3]["grant"], &lines[3]["device_id"]), (&json!("created"), &json!(device_id)));
    assert_eq!((&lines[4]["grant"], &lines[4]["event_id"]), (&json!("used"), &Value::Null));
    assert_eq!((&lines[5]["event_id"], &lines[5]["device_id"]), (&json!(local.event_id), &Value::Null));
    assert_eq!(lines[7]["event_id"], json!(withdrawn.event_id));
    for line in [&lines[0], &lines[1], &lines[2], &lines[5]] {
        assert_eq!(line["grant"], Value::Null, "{line}");
    }

    // Nothing of the action itself: no argument, no directory, no secret,
    // no words a person typed, no key.
    let text = std::fs::read_to_string(world.home.path().join("decisions").join("decisions.jsonl")).unwrap();
    let hidden = [
        &secret,
        "token",
        "example.com",
        "private",
        "push-option",
        "left-pad",
        "origin",
        "-la",
        "away off",
        "not with",
        &key,
    ];
    for hidden in hidden {
        assert!(!text.contains(hidden), "the record holds {hidden:?}");
    }

    // Only the owner reads it.
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let dir = world.home.path().join("decisions");
    assert_eq!((mode(&dir), mode(&dir.join("decisions.jsonl"))), (0o700, 0o600));
    world.stop().await;
}

/// A decision that cannot be recorded is not a decision to let something
/// run. Latch says so, and lets it run again once the record works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_let_through_while_the_decision_record_cannot_be_written() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let dir = world.home.path().join("decisions");
    assert_eq!(world.gate(Gate::bash("ls")).await.unwrap().verdict, Verdict::Allow);

    // Something is in the way of the record. (A file where the directory
    // was: this stops every user, the superuser included.)
    std::fs::rename(&dir, world.home.path().join("moved-away")).unwrap();
    std::fs::write(&dir, b"").unwrap();
    for bypass in [false, true] {
        let mut gate = Gate::bash("ls");
        gate.bypass_mode = bypass;
        let outcome = world.gate(gate).await.unwrap();
        assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Policy), "{outcome:?}");
        let reason = outcome.reason.unwrap();
        assert!(reason.contains("decision record") && reason.contains("latch doctor"), "{reason}");
    }
    // An approval on the phone lets nothing run either.
    let gate = world.gate(Gate::bash(HIGH));
    let event = phone.next_event().await;
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    let outcome = gate.await.unwrap();
    assert_eq!(outcome.verdict, Verdict::Deny, "{outcome:?}");
    assert!(outcome.reason.unwrap().contains("decision record"));
    // A denial stays a denial, and "no decision" stays the harness's own
    // prompt: neither lets anything run on Latch's word.
    let tamper = world.gate(Gate::bash("latch away off")).await.unwrap();
    assert_eq!(tamper.verdict, Verdict::Deny);
    assert!(!tamper.reason.unwrap().contains("decision record"));
    let off = Operation::Away { mode: latch_proto::local::AwayMode::Off, duration_ms: None };
    assert!(!matches!(world.call(off).await, Outcome::Error { .. }));
    let unsent = world.gate(Gate::bash(HIGH)).await.unwrap();
    assert_eq!((unsent.verdict, unsent.decided_by), (Verdict::Ask, DecidedBy::Present), "{unsent:?}");
    world.wait_for_log(&["record.failed"]).await;

    // The way is clear again.
    std::fs::remove_file(&dir).unwrap();
    assert_eq!(world.gate(Gate::bash("ls")).await.unwrap().verdict, Verdict::Allow);
    assert_eq!(decision_record(&world).len(), 1, "a new file is started");
    world.stop().await;
}

/// The record does not grow without end, and nothing of it is deleted
/// unless a setting says how much to keep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_decision_record_is_rotated_and_old_files_stay_unless_a_setting_says_otherwise() {
    let files = |world: &World| {
        let mut names: Vec<String> = std::fs::read_dir(world.home.path().join("decisions"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    // Every file takes two lines here.
    let world = World::start_with(latch_dev_relay::Config::default(), |settings| settings.record_max_bytes = 700).await;
    for _ in 0..7 {
        assert_eq!(world.gate(Gate::bash("ls")).await.unwrap().verdict, Verdict::Allow);
    }
    let kept = files(&world);
    assert!(kept.len() >= 4 && kept.contains(&"decisions.jsonl".to_owned()), "{kept:?}");
    let lines: usize = kept
        .iter()
        .map(|name| std::fs::read_to_string(world.home.path().join("decisions").join(name)).unwrap().lines().count())
        .sum();
    assert_eq!(lines, 7, "no line is lost in a rotation: {kept:?}");
    world.stop().await;

    let world = World::start_with(latch_dev_relay::Config::default(), |settings| {
        settings.record_max_bytes = 700;
        settings.record_keep_files = Some(1);
    })
    .await;
    for _ in 0..7 {
        assert_eq!(world.gate(Gate::bash("ls")).await.unwrap().verdict, Verdict::Allow);
    }
    assert_eq!(files(&world).len(), 2, "the file in use and one before it: {:?}", files(&world));
    world.stop().await;
}

/// A caller that goes away gets no answer. Its request ended all the same,
/// and the record says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_whose_caller_went_away_is_in_the_decision_record() {
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let (mut adapter, line) = (Raw::open(&world.socket()), gate_line("g1", &Gate::bash(HIGH).bypass(), None));
    let adapter = blocking(move || {
        adapter.send(&line);
        adapter
    })
    .await;
    let event = phone.next_event().await;
    assert!(decision_record(&world).is_empty(), "the request still waits");
    drop(adapter);
    world.wait_for_log(&["gate.abandoned"]).await;
    let mut lines = Vec::new();
    for _ in 0..100 {
        lines = decision_record(&world);
        if !lines.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert_eq!((&line["how"], &line["event_id"]), (&json!("abandoned"), &json!(event.event_id)), "{line}");
    assert_eq!(
        (&line["verdict"], &line["decided_by"], &line["label"]),
        (&json!("ask"), &json!("withdrawn"), &json!("git"))
    );
    world.stop().await;
}

/// A setting that is accepted and does nothing is a guard the user thinks
/// is there. The daemon says so where the user looks: in its log, when it
/// starts and when the file changes, and in `status`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_that_do_nothing_are_shown_in_the_log_and_in_status() {
    const GRACE: &str = "`local_grace_sec`: the grace period is not built yet, so this has no effect";
    const LOOPS: &str = "`max_identical_failures`: loop detection is not built yet, so this has no effect";
    let world = World::start_with(latch_dev_relay::Config::default(), |settings| {
        std::fs::write(settings.home.join("config.toml"), "[general]\nlocal_grace_sec = 10\n").unwrap();
    })
    .await;
    let _phone = world.pair("Test phone").await;
    // At start.
    let log = world.wait_for_log(&["policy.setting_without_effect", "local_grace_sec"]).await;
    assert!(log.contains(GRACE) && log.contains("line 2"), "{log}");
    // In status, in words for the user, and without the claim that the
    // policy is now strict: it is not.
    let problem = world.status().await.config_problem.expect("status names the setting");
    assert!(problem.contains(GRACE) && problem.contains("config.toml, line 2"), "{problem}");
    assert!(!problem.contains("asked about"), "{problem}");
    assert_eq!(world.gate(Gate::bash("ls")).await.unwrap().verdict, Verdict::Allow, "the policy is not strict");
    assert_eq!(world.log().matches("policy.setting_without_effect").count(), 1, "said once, not with every request");

    // The file changes: the policy files are read for every request, and
    // what is new in them is said then.
    std::fs::write(world.home.path().join("config.toml"), "[loop_detection]\nmax_identical_failures = 3\n").unwrap();
    world.gate(Gate::bash("ls")).await.unwrap();
    let log = world.wait_for_log(&["policy.setting_without_effect", "max_identical_failures"]).await;
    assert!(log.contains(LOOPS), "{log}");
    let problem = world.status().await.config_problem.expect("status names the setting");
    assert!(problem.contains(LOOPS) && !problem.contains("local_grace_sec"), "{problem}");

    // A time limit that a hook never waits for. The caller here waits ten
    // minutes at most, like the hooks, and the user set forty.
    let timeout = "[general]\napproval_timeout_min = 40\ndefault_timeout_action = \"fallback_local\"\n";
    std::fs::write(world.home.path().join("config.toml"), timeout).unwrap();
    assert_eq!(world.status().await.config_problem, None, "no caller is known yet: nothing to say");
    let gate = world.gate(Gate::bash(HIGH).max_wait(600_000));
    world.wait_for_log(&["gate.sent"]).await;
    let log = world.wait_for_log(&["policy.unreachable_timeout", "approval_timeout_min = 40"]).await;
    assert!(log.contains("claude-code") && log.contains("has no effect here"), "{log}");
    let problem = world.status().await.config_problem.expect("status names the limit");
    assert!(problem.contains("`approval_timeout_min = 40`") && problem.contains("claude-code"), "{problem}");
    assert!(problem.contains("The longest limit that works is 9."), "{problem}");
    assert!(matches!(world.call(Operation::Resolve { event_id: None, allow: false, reason: None }).await, Outcome::Ok));
    gate.await.unwrap();

    // The defaults are not a setting of the user's: nothing is said of them.
    std::fs::write(world.home.path().join("config.toml"), "").unwrap();
    world.gate(Gate::bash("ls").max_wait(600_000)).await.unwrap();
    assert_eq!(world.status().await.config_problem, None);
    world.stop().await;
}

/// A daemon without a relay must not tell anybody that "the relay cannot be
/// reached": there is none, and the network is not the place to look.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_without_a_relay_says_so_and_does_not_blame_the_network() {
    let mut world = World::start().await;
    let _phone = world.pair("Test phone").await;
    world.stop_daemon().await;
    let settings = common::settings(world.home.path(), None);
    world.daemon = Some(latch_daemon::Daemon::start(settings).await.unwrap());

    let outcome = world.gate(Gate::bash(HIGH).bypass()).await.unwrap();
    assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Offline));
    let reason = outcome.reason.expect("a denial in bypass mode says why");
    assert!(reason.contains("no relay is set"), "{reason}");
    assert!(!reason.contains("cannot be reached"), "{reason}");
    world.wait_for_log(&["gate.not_sent", "no relay is set"]).await;
    world.stop().await;
}

const CRITICAL: &str = "echo bHM= | base64 -d | sh";

/// A record of what is, not of what should be. Any program that runs as the
/// user can send these requests, and the threat model says so. This test
/// pins down what each of them does to a request that is waiting, so that a
/// change to any of it is seen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_local_program_can_do_to_a_waiting_request() {
    use latch_proto::local::AwayMode;
    let world = World::start().await;
    let phone = world.pair("Test phone").await;
    let waiting = |gate: &tokio::task::JoinHandle<_>| !gate.is_finished();
    let answer = |outcome: latch_proto::local::GateOutcome| (outcome.verdict, outcome.decided_by);

    // 0. How an agent gets to send them. `latch approve` as a command is
    //    denied whatever the mode. The same words written to a file that is
    //    then run are a file change and a script, both of medium risk. By
    //    default a session without prompts is asked about medium risk, so a
    //    person sees it. With `bypass_ask_threshold = "high"` it would run
    //    unasked: policy does not read what a script holds.
    let direct = world.gate(Gate::bash("latch approve").bypass()).await.unwrap();
    assert_eq!(answer(direct), (Verdict::Deny, DecidedBy::Policy));
    let hidden = world.gate(Gate::bash("printf 'latch approve\\n' > fix.sh && sh fix.sh").bypass());
    let asked = phone.next_event().await;
    phone.decide(&asked, DecisionKind::Deny, DecideOptions::default()).await.unwrap();
    assert_eq!(answer(hidden.await.unwrap()), (Verdict::Deny, DecidedBy::Phone));

    // 1. `away off` leaves a waiting request waiting, in a session without
    //    prompts too: it is not let through, and the phone can still answer
    //    it. Requests that come after it never reach the phone.
    let held = world.gate(Gate::bash(HIGH).bypass());
    let event = phone.next_event().await;
    assert_eq!(world.call(Operation::Away { mode: AwayMode::Off, duration_ms: None }).await, Outcome::Ok);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(waiting(&held), "switching away mode off does not end a waiting request");
    assert_eq!(world.status().await.pending.len(), 1);
    assert_eq!(answer(world.gate(Gate::bash(HIGH).bypass()).await.unwrap()), (Verdict::Deny, DecidedBy::Present));
    assert_eq!(answer(world.gate(Gate::bash(HIGH)).await.unwrap()), (Verdict::Ask, DecidedBy::Present));
    phone.decide(&event, DecisionKind::Approve, biometric()).await.unwrap();
    assert_eq!(answer(held.await.unwrap()), (Verdict::Allow, DecidedBy::Phone));
    assert_eq!(world.call(Operation::Away { mode: AwayMode::Auto, duration_ms: None }).await, Outcome::Ok);

    // 2. `resolve` lets a waiting request through: high or critical risk,
    //    with or without prompts, and with nothing that shows a person.
    for command in [HIGH, CRITICAL] {
        let held = world.gate(Gate::bash(command).bypass());
        let event = phone.next_event().await;
        let resolve = Operation::Resolve { event_id: Some(event.event_id.clone()), allow: true, reason: None };
        assert_eq!(world.call(resolve).await, Outcome::Ok);
        assert_eq!(answer(held.await.unwrap()), (Verdict::Allow, DecidedBy::Local), "{command}");
    }
    let last = decision_record(&world).pop().unwrap();
    assert_eq!((last["risk_level"].as_str(), last["how"].as_str()), (Some("CRITICAL"), Some("local")), "{last}");

    // 3. Revoking the only phone ends what waits for it as "no decision":
    //    the harness's own prompt, or a denial where there is none.
    let prompts = world.gate(Gate::bash(HIGH));
    phone.next_event().await;
    let bypass = world.gate(Gate::bash("git push origin release").bypass());
    phone.next_event().await;
    let revoke = Operation::DevicesRevoke { device_id: phone.device_id.clone() };
    assert_eq!(world.call(revoke).await, Outcome::Ok);
    assert_eq!(answer(prompts.await.unwrap()), (Verdict::Ask, DecidedBy::Offline));
    assert_eq!(answer(bypass.await.unwrap()), (Verdict::Deny, DecidedBy::Offline));

    // 4. The policy file is read for every request. One line in it lets a
    //    high risk through from then on, with no restart and no question.
    assert_eq!(answer(world.gate(Gate::bash(HIGH).bypass()).await.unwrap()), (Verdict::Deny, DecidedBy::NoDevice));
    let loose = "[general]\nask_threshold = \"critical\"\nbypass_ask_threshold = \"critical\"\n";
    std::fs::write(world.home.path().join("config.toml"), loose).unwrap();
    assert_eq!(answer(world.gate(Gate::bash(HIGH).bypass()).await.unwrap()), (Verdict::Allow, DecidedBy::Policy));
    assert_eq!(answer(world.gate(Gate::bash(HIGH)).await.unwrap()), (Verdict::Allow, DecidedBy::Policy));
    world.stop().await;
}
