//! The JSON lines, without any input or output.
//!
//! Reading is lenient on purpose: a word or field that a newer daemon adds
//! must not turn a whole answer into an error. An unknown verdict becomes
//! "no opinion".

use serde_json::{json, Map, Value};

use crate::interim;
use crate::types::*;

/// The versions of the local protocol this crate speaks, newest first.
pub(crate) const VERSIONS: &[u32] = &[1];

/// Longest answer accepted, in bytes.
pub(crate) const MAX_LINE: usize = 32 * 1024 * 1024;

fn line(id: u64, op: &str, mut fields: Map<String, Value>) -> Vec<u8> {
    // The daemon reads the `id` from the start of a line that is too long.
    // The map is not ordered, so the first two fields are written by hand.
    fields.remove("id");
    let rest = Value::Object(fields).to_string();
    let mut out = format!(r#"{{"id":"{id}","op":"{op}""#).into_bytes();
    if rest.len() > 2 {
        out.push(b',');
        out.extend_from_slice(&rest.as_bytes()[1..]);
    } else {
        out.push(b'}');
    }
    out.push(b'\n');
    out
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// Removes fields without a value.
fn compact(value: Value) -> Value {
    Value::Object(object(value).into_iter().filter(|(_, v)| !v.is_null()).collect())
}

pub(crate) fn hello(id: u64, embedder: &Embedder, version: u32) -> Vec<u8> {
    let client = format!("{}/{}", embedder.name, embedder.version);
    line(id, "hello", object(json!({"client": client, "local_protocol_version": version})))
}

fn agent_object(embedder: &Embedder, agent: &Agent) -> Value {
    compact(json!({
        "adapter": "embed",
        "harness": agent.harness.as_deref().unwrap_or(&embedder.name),
        "version": match agent.harness {
            Some(_) => agent.harness_version.as_deref(),
            None => Some(embedder.version.as_str()),
        },
        "session_id": agent.session_id,
        "repo_name": agent.repo_name,
        "worktree": agent.worktree,
        "launched_by": interim::launched_by(embedder, agent),
        "bypass_mode": agent.without_own_prompt,
    }))
}

/// The `gate` request. `max_wait_ms` is the time left for an answer.
pub(crate) fn gate(id: u64, embedder: &Embedder, request: &ApprovalRequest, max_wait_ms: u64) -> Vec<u8> {
    let diff = request.diff.as_ref().map(|diff| {
        compact(json!({
            "files_changed": diff.files_changed,
            "insertions": diff.insertions,
            "deletions": diff.deletions,
            "inline_hunks": diff.text.as_deref().map(|text| {
                json!({"encoding": "plain", "data": base64url(text.as_bytes())})
            }),
        }))
    });
    let fields = compact(json!({
        "agent": agent_object(embedder, &request.agent),
        "action": compact(json!({
            "tool": request.tool,
            "command": request.command,
            "args": request.args,
            "cwd": request.cwd,
        })),
        "capabilities": {
            "can_block": true,
            "can_steer": true,
            "can_edit_args": request.accepts_edited_args && request.args.is_some(),
            "can_cancel": false,
        },
        "diff": diff,
        "max_wait_ms": max_wait_ms,
    }));
    line(id, "gate", object(fields))
}

pub(crate) fn notify(id: u64, embedder: &Embedder, agent: &Agent, notice: &Notice) -> Vec<u8> {
    let notice = match notice {
        Notice::Finished { outcome, message, duration } => json!({
            "kind": "run_complete",
            "summary": compact(json!({
                "outcome": match outcome {
                    RunOutcome::Completed => "completed",
                    RunOutcome::Failed => "failed",
                    RunOutcome::Cancelled => "cancelled",
                },
                "message": message,
                "duration_ms": duration.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            })),
        }),
        Notice::Attention { message } => json!({"kind": "attention", "message": message}),
        Notice::Stuck { kind, detail } => json!({
            "kind": "loop_detected",
            "info": {
                "kind": match kind {
                    StuckKind::Repeat => "repeat",
                    StuckKind::Hang => "hang",
                    StuckKind::Budget => "burn",
                },
                "detail": detail,
            },
        }),
    };
    line(id, "notify", object(json!({"agent": agent_object(embedder, agent), "notice": notice})))
}

pub(crate) fn status(id: u64) -> Vec<u8> {
    line(id, "status", Map::new())
}

/// Reads one line. `None` when it answers another request.
pub(crate) fn answer_to(id: u64, line: &[u8]) -> Result<Option<Value>, Unavailable> {
    let value: Value =
        serde_json::from_slice(line).map_err(|e| Unavailable::Failed(format!("the answer could not be read: {e}")))?;
    let theirs = value.get("id").and_then(Value::as_str);
    // The daemon answers with an empty `id` when it could not find ours.
    let ours = theirs == Some(id.to_string().as_str()) || (theirs == Some("") && value["result"] == "error");
    Ok(ours.then_some(value))
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn unexpected(value: &Value) -> Unavailable {
    if value["result"] == "error" {
        let message = text(value, "message").unwrap_or_default();
        return Unavailable::Failed(format!("the daemon refused the request: {message}"));
    }
    Unavailable::Failed(format!("the daemon gave an unexpected answer: {}", value["result"]))
}

/// What the daemon said to `hello`.
pub(crate) enum Greeting {
    /// Both sides speak this version. Holds the daemon's version.
    Welcome(String),
    /// It does not speak the version offered. Holds its message.
    OtherVersion(String),
}

pub(crate) fn read_greeting(value: &Value) -> Result<Greeting, Unavailable> {
    if value["result"] == "error" && value["code"] == "unsupported_version" {
        return Ok(Greeting::OtherVersion(text(value, "message").unwrap_or_default()));
    }
    if value["result"] != "hello" {
        return Err(unexpected(value));
    }
    let version = value["local_protocol_version"].as_u64();
    if !VERSIONS.iter().any(|v| Some(u64::from(*v)) == version) {
        return Ok(Greeting::OtherVersion(format!("it speaks version {}", value["local_protocol_version"])));
    }
    Ok(Greeting::Welcome(text(value, "daemon_version").unwrap_or_default()))
}

pub(crate) fn read_ok(value: &Value) -> Result<(), Unavailable> {
    if value["result"] == "ok" {
        Ok(())
    } else {
        Err(unexpected(value))
    }
}

pub(crate) fn read_decision(value: &Value, accepts_edited_args: bool) -> Decision {
    let outcome = &value["outcome"];
    if value["result"] != "gate" || !outcome.is_object() {
        return Decision::no_opinion(Source::Unavailable(unexpected(value)));
    }
    let verdict = match (outcome["verdict"].as_str(), outcome.get("edited_args").filter(|a| !a.is_null())) {
        (Some("allow"), None) => Verdict::Allow,
        (Some("allow"), Some(args)) if accepts_edited_args => Verdict::AllowEdited { args: args.clone() },
        (Some("deny"), _) => Verdict::Deny { message: text(outcome, "reason") },
        // `ask`; a verdict this crate does not know; or an approval of other
        // arguments than the caller would run.
        _ => Verdict::NoOpinion,
    };
    let source = match outcome["decided_by"].as_str().unwrap_or_default() {
        "policy" => Source::Policy,
        "phone" => Source::Phone,
        "local" => Source::Local,
        "present" => Source::Present,
        "timeout" => Source::Timeout,
        "offline" => Source::Offline,
        "no_device" => Source::NoDevice,
        "quota" => Source::Quota,
        "withdrawn" => Source::Withdrawn,
        "cannot_block" => Source::CannotBlock,
        other => Source::Other(other.to_owned()),
    };
    Decision { verdict, source, event_id: text(outcome, "event_id") }
}

pub(crate) fn read_status(value: &Value) -> Result<Status, Unavailable> {
    let status = &value["status"];
    if value["result"] != "status" {
        return Err(unexpected(value));
    }
    let bad = |what: &str| Unavailable::Failed(format!("the daemon's status has no usable `{what}`"));
    let list = |key: &str| status[key].as_array().cloned().unwrap_or_default();
    let field = |item: &Value, key: &str| text(item, key).unwrap_or_default();
    Ok(Status {
        daemon_version: field(status, "daemon_version"),
        relay_connected: status["relay_connected"].as_bool().ok_or_else(|| bad("relay_connected"))?,
        away_mode: match status["away_mode"].as_str().unwrap_or_default() {
            "on" => AwayMode::On,
            "off" => AwayMode::Off,
            "auto" => AwayMode::Auto,
            other => AwayMode::Other(other.to_owned()),
        },
        away: status["away"].as_bool().ok_or_else(|| bad("away"))?,
        devices: list("devices")
            .iter()
            .map(|device| PairedDevice {
                device_id: field(device, "device_id"),
                label: field(device, "label"),
                platform: field(device, "platform"),
            })
            .collect(),
        pending: list("pending")
            .iter()
            .map(|item| PendingRequest {
                event_id: field(item, "event_id"),
                harness: field(item, "harness"),
                tool: field(item, "tool"),
                command: text(item, "command"),
                risk_level: field(item, "risk_level"),
                expires_at_unix_ms: item["expires_at_unix_ms"].as_u64().unwrap_or_default(),
            })
            .collect(),
    })
}

/// Base64url without padding, the protocol's encoding for bytes. Written
/// here because it is the only place that needs it.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (at, byte)| word | (u32::from(*byte) << (16 - 8 * at)));
        for at in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(word >> (18 - 6 * at)) as usize & 63]));
        }
    }
    out
}

/// Every message is checked against the reference types of the protocol, so
/// that this copy of its field names cannot drift.
#[cfg(test)]
mod tests {
    use latch_proto::event::{InlineHunks, LoopKind};
    use latch_proto::local as reference;

    use super::*;

    fn read(line: &[u8]) -> reference::Request {
        assert_eq!(line.last(), Some(&b'\n'));
        assert_eq!(line.iter().filter(|b| **b == b'\n').count(), 1);
        let request: reference::Request = serde_json::from_slice(line).unwrap();
        assert!(line.starts_with(format!(r#"{{"id":"{}","op":""#, request.id).as_bytes()));
        // Nothing sent may be unknown to the protocol: what the reference
        // type keeps must be everything that was in the line.
        assert_eq!(serde_json::to_value(&request).unwrap(), serde_json::from_slice::<Value>(line).unwrap());
        request
    }

    fn embedder() -> Embedder {
        Embedder::new("example-ade", "1.4.0")
    }

    fn answer(response: reference::Outcome) -> Value {
        let line = serde_json::to_vec(&reference::Response { id: "3".into(), outcome: response }).unwrap();
        answer_to(3, &line).unwrap().expect("the answer has our id")
    }

    #[test]
    fn the_protocol_version_of_this_repository_is_spoken() {
        assert!(
            VERSIONS.contains(&reference::LOCAL_PROTOCOL_VERSION),
            "the local protocol is now version {}: check the messages in this file and in \
             integrations/embed-js/src/wire.ts against it, then add it to both version lists",
            reference::LOCAL_PROTOCOL_VERSION
        );
        let reference::Operation::Hello { client, local_protocol_version } =
            read(&hello(1, &embedder(), VERSIONS[0])).operation
        else {
            panic!()
        };
        assert_eq!((client.as_str(), local_protocol_version), ("example-ade/1.4.0", reference::LOCAL_PROTOCOL_VERSION));
    }

    #[test]
    fn a_full_gate_request_reads_back_as_the_reference_type() {
        let agent = Agent::new("ses_1")
            .label("left pane")
            .harness("claude-code")
            .harness_version("2.0")
            .repository("orders")
            .worktree("feat/x")
            .without_own_prompt();
        let request = ApprovalRequest::new(&agent, "bash")
            .command("line one\nline two")
            .args(json!({"command": "x", "timeout": 60}))
            .directory("/src/orders")
            .diff(Diff { files_changed: 1, insertions: 2, deletions: 3, text: Some("+é\n-b\n".into()) })
            .accept_edited_args();
        let reference::Operation::Gate { agent, action, capabilities, diff, max_wait_ms, mode, withdraw_key, run } =
            read(&gate(2, &embedder(), &request, 5000)).operation
        else {
            panic!()
        };
        assert_eq!(agent.adapter, "embed");
        assert_eq!(agent.harness, "claude-code");
        assert_eq!(agent.version.as_deref(), Some("2.0"));
        assert_eq!(agent.session_id, "ses_1");
        assert_eq!(agent.launched_by.as_deref(), Some("example-ade (left pane)"));
        assert!(agent.bypass_mode);
        assert_eq!(action.command.as_deref(), Some("line one\nline two"));
        assert_eq!(action.cwd.as_deref(), Some("/src/orders"));
        assert!(capabilities.can_block && capabilities.can_steer && capabilities.can_edit_args);
        assert_eq!(max_wait_ms, Some(5000));
        assert_eq!(mode, reference::GateMode::Decide);
        // This crate withdraws by closing the connection, so it sends no key.
        assert_eq!((withdraw_key, run), (None, None));
        let hunks = diff.unwrap().inline_hunks.unwrap();
        assert_eq!(hunks, InlineHunks::Plain("+é\n-b\n".as_bytes().to_vec()));
    }

    #[test]
    fn a_small_gate_request_leaves_out_what_was_not_given() {
        let request = ApprovalRequest::new(&Agent::new("s"), "deploy").accept_edited_args();
        let line = gate(2, &embedder(), &request, 1);
        read(&line);
        let text = String::from_utf8(line).unwrap();
        assert!(!text.contains("null"), "{text}");
        assert!(text.contains(r#""harness":"example-ade""#), "{text}");
        assert!(text.contains(r#""can_edit_args":false"#), "there are no arguments to edit: {text}");
    }

    #[test]
    fn notices_read_back_as_the_reference_types() {
        let sent = |notice: Notice| match read(&notify(4, &embedder(), &Agent::new("s"), &notice)).operation {
            reference::Operation::Notify { notice, .. } => notice,
            other => panic!("{other:?}"),
        };
        let duration = Some(std::time::Duration::from_secs(2));
        match sent(Notice::Finished { outcome: RunOutcome::Failed, message: Some("m".into()), duration }) {
            reference::Notice::RunComplete { summary } => {
                assert_eq!((summary.outcome.as_str(), summary.duration_ms), ("failed", Some(2000)));
                assert_eq!(summary.message.as_deref(), Some("m"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            sent(Notice::Attention { message: "hey".into() }),
            reference::Notice::Attention { message: "hey".into() }
        );
        for (kind, wire) in [
            (StuckKind::Repeat, LoopKind::Repeat),
            (StuckKind::Hang, LoopKind::Hang),
            (StuckKind::Budget, LoopKind::Burn),
        ] {
            match sent(Notice::Stuck { kind, detail: "d".into() }) {
                reference::Notice::LoopDetected { info } => assert_eq!((info.kind, info.detail.as_str()), (wire, "d")),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(read(&status(9)).operation, reference::Operation::Status);
    }

    #[test]
    fn every_reference_source_has_a_name_here() {
        use reference::DecidedBy::*;
        for by in [Policy, Phone, Local, Present, Timeout, Offline, NoDevice, Quota, Withdrawn, CannotBlock] {
            let outcome = reference::GateOutcome {
                verdict: reference::Verdict::Allow,
                decided_by: by,
                reason: None,
                edited_args: None,
                event_id: Some("evt_1".into()),
                stop_run: false,
            };
            let decision = read_decision(&answer(reference::Outcome::Gate { outcome }), false);
            assert_eq!(decision.verdict, Verdict::Allow);
            assert_eq!(format!("{:?}", decision.source), format!("{by:?}"));
            assert_eq!(decision.event_id.as_deref(), Some("evt_1"));
        }
    }

    #[test]
    fn what_is_not_a_clear_yes_or_no_is_no_opinion() {
        let read = |outcome: Value| read_decision(&json!({"id": "3", "result": "gate", "outcome": outcome}), false);
        let new_word = read(json!({"verdict": "allow_later", "decided_by": "watch", "extra": 1}));
        assert_eq!((new_word.verdict, new_word.source), (Verdict::NoOpinion, Source::Other("watch".into())));
        // Arguments the caller did not say it can use: running its own would
        // run something the user did not approve.
        let edited = json!({"verdict": "allow", "decided_by": "phone", "edited_args": {"n": 1}});
        assert_eq!(read(edited.clone()).verdict, Verdict::NoOpinion);
        let accepted = read_decision(&json!({"result": "gate", "outcome": edited}), true);
        assert_eq!(accepted.verdict, Verdict::AllowEdited { args: json!({"n": 1}) });
        for broken in
            [json!({"result": "gate"}), json!({"result": "ok"}), json!({"result": "gate", "outcome": "allow"})]
        {
            let decision = read_decision(&broken, true);
            assert_eq!(decision.verdict, Verdict::NoOpinion);
            assert!(matches!(decision.source, Source::Unavailable(Unavailable::Failed(_))));
        }
    }

    #[test]
    fn status_reads_the_reference_type() {
        let status = reference::DaemonStatus {
            daemon_version: "0.0.1".into(),
            workstation_id: "wks_1".into(),
            relay: "https://relay.example".into(),
            relay_connected: true,
            relay_disconnect_reason: None,
            relay_disconnected_since_unix_ms: None,
            relay_problems: Vec::new(),
            away_mode: reference::AwayMode::Auto,
            away: true,
            away_reason: reference::AwayReason::Idle,
            away_until_unix_ms: None,
            quota: Some(reference::QuotaStatus { used: 3, limit: Some(100), resets_at_unix_ms: 9 }),
            config_problem: None,
            devices: vec![reference::DeviceSummary {
                device_id: "dev_1".into(),
                label: "Phone".into(),
                platform: latch_proto::pairing::DevicePlatform::Ios,
                paired_at_unix_ms: 1,
                broken_since_unix_ms: None,
                card_needs_pairing: false,
            }],
            pending: vec![reference::PendingSummary {
                event_id: "evt_1".into(),
                harness: "h".into(),
                tool: "bash".into(),
                command: None,
                risk_level: latch_proto::event::RiskLevel::High,
                expires_at_unix_ms: 7,
                repository: Some("orders".into()),
                cwd: Some("/src/orders".into()),
            }],
            agents: None,
            not_followed: Vec::new(),
        };
        let read = read_status(&answer(reference::Outcome::Status { status: Box::new(status) })).unwrap();
        assert!(read.asks_phone() && read.is_paired());
        assert_eq!(read.away_mode, AwayMode::Auto);
        assert_eq!((read.devices[0].label.as_str(), read.devices[0].platform.as_str()), ("Phone", "ios"));
        assert_eq!((read.pending[0].risk_level.as_str(), read.pending[0].expires_at_unix_ms), ("HIGH", 7));
        assert!(read_status(&json!({"result": "status", "status": {}})).is_err());
    }

    #[test]
    fn a_refused_version_is_told_apart_from_other_errors() {
        let error = |code| answer(reference::Outcome::Error { code, message: "why".into() });
        let refused = read_greeting(&error(reference::LocalErrorCode::UnsupportedVersion));
        assert!(matches!(refused, Ok(Greeting::OtherVersion(why)) if why == "why"));
        assert!(read_greeting(&error(reference::LocalErrorCode::Internal)).is_err());
        let welcome = reference::Outcome::Hello { daemon_version: "9".into(), local_protocol_version: VERSIONS[0] };
        assert!(matches!(read_greeting(&answer(welcome)), Ok(Greeting::Welcome(v)) if v == "9"));
        let odd = json!({"result": "hello", "daemon_version": "9", "local_protocol_version": 77});
        assert!(matches!(read_greeting(&odd), Ok(Greeting::OtherVersion(_))));
    }

    #[test]
    fn answers_to_other_requests_are_skipped() {
        assert!(answer_to(3, br#"{"id":"2","result":"ok"}"#).unwrap().is_none());
        assert!(answer_to(3, br#"{"id":"","result":"error","code":"bad_request"}"#).unwrap().is_some());
        assert!(answer_to(3, b"not json").is_err());
    }
}
