//! Example messages for the documentation, built from the real types.
//!
//! Every JSON example is a value of a `latch-proto` type, serialised by that
//! type. An example therefore cannot show a field the type does not have.

use latch_crypto::session::{deflate_for_vectors, deflated_envelope_len, Role};
use latch_proto::card::{
    CardComputer, CardContent, CardEntry, CardPush, CardQuestion, CardState, CardWork, CARD_SHORT_PLAINTEXT_LEN,
};
use latch_proto::decision::{
    DecisionKind, SignedDecision, MAX_COMMENTS, MAX_COMMENTS_TEXT_BYTES, MAX_COMMENT_TEXT_BYTES, MAX_GRANT_TTL_SECONDS,
};
use latch_proto::event::{Capabilities, Event, EventType, LoopInfo, LoopKind, RiskLevel, RunSummary};
use latch_proto::local::{
    ActionInput, AnswerSign, AwayMode, AwayReason, DaemonStatus, DecidedBy, DeviceSummary, GateMode, GateOutcome,
    LocalErrorCode, Notice, Operation, Outcome, PendingSummary, QuotaStatus, RelayDisconnectReason, RelayProblem,
    Request, Response, RunRef, RunReport, TurnEnd, Verdict, LOCAL_PROTOCOL_VERSION,
};
use latch_proto::pairing::DevicePlatform;
use latch_proto::phone::{
    http_status, DecisionRequest, DeviceEventsResponse, EntryType, ErrorBody, LiveActivityTokens, LiveActivityUpdate,
    MessageRequest, PairCompleteRequest, PhoneMessage, PushEnvironment, PushRegistration, QueuedEvent,
    SessionBrokenRequest, WebPushKey, WorkstationMessage, MESSAGE_SIGNATURE_LEN,
};
use latch_proto::relay::{
    Delivery, DeliveryKind, DeviceCardState, ErrorCode, Quota, RelayDevice, RelayFrame, Urgency, WorkstationFrame,
    FEATURE_COMMANDS, FEATURE_DECISION_ACK, FEATURE_LIVE_ACTIVITY, FEATURE_MESSAGES, FEATURE_RESULTS,
    RESULT_LIFETIME_MS,
};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::fixtures;
use crate::json::{line, pretty, sorted_pretty};
use crate::parts::{render, unhex, Part, Parts};
use crate::vectors::blob;
use crate::vectors::card::{self, CardFile};
use crate::vectors::command::CommandFile;
use crate::vectors::decision::DecisionFile;
use crate::vectors::digest::DigestFile;
use crate::vectors::envelope::{self, EnvelopeFile};
use crate::vectors::notice::NoticeFile;
use crate::vectors::pairing::PairingFile;
use crate::vectors::signing::{PhoneRequestFile, RelayHelloFile};

/// The vector files the examples take their bytes from, so that an example
/// and a vector never disagree.
pub struct Sources<'a> {
    /// `vectors/pairing.json`.
    pub pairing: &'a PairingFile,
    /// `vectors/envelope.json`.
    pub envelope: &'a EnvelopeFile,
    /// `vectors/decision.json`.
    pub decision: &'a DecisionFile,
    /// `vectors/command.json`.
    pub command: &'a CommandFile,
    /// `vectors/action-digest.json`.
    pub digest: &'a DigestFile,
    /// `vectors/relay-hello.json`.
    pub relay_hello: &'a RelayHelloFile,
    /// `vectors/phone-request.json`.
    pub phone_request: &'a PhoneRequestFile,
    /// `vectors/notice.json`.
    pub notice: &'a NoticeFile,
    /// `vectors/card.json`.
    pub card: &'a CardFile,
}

/// The body of the example `POST /v1/events/{event_id}/decision`: the phone's
/// decision envelope from the pairing vector, as compact JSON.
pub fn decision_request_body(pairing: &PairingFile) -> String {
    let envelope = &pairing.vectors[0].expected.envelopes[2];
    assert_eq!(envelope.sender, "phone");
    let request = DecisionRequest { ciphertext: unhex(&envelope.envelope_hex).expect("vector hex") };
    serde_json::to_string(&request).expect("request serialises")
}

/// The body of the example `POST /v1/devices/{device_id}/messages`: the
/// phone's stop from the pairing vector, as compact JSON.
pub fn message_request_body(pairing: &PairingFile) -> String {
    let envelope = &pairing.vectors[0].expected.envelopes[3];
    assert_eq!(envelope.sender, "phone");
    let request = MessageRequest {
        message_id: fixtures::phone_message_id(),
        expires_at_unix_ms: crate::vectors::command::stop().expires_at_unix_ms,
        ciphertext: unhex(&envelope.envelope_hex).expect("vector hex"),
    };
    serde_json::to_string(&request).expect("request serialises")
}

/// The example registration of an iPhone, with a Live Activity on show.
fn apns_registration() -> PushRegistration {
    PushRegistration::Apns {
        token: Some("00".repeat(32)),
        app_id: Some("com.example.latch".into()),
        live_activity: Some(LiveActivityTokens {
            start_token: Some("11".repeat(32)),
            updates: vec![LiveActivityUpdate { activity_id: "example-activity-1".into(), token: "22".repeat(32) }],
        }),
        environment: Some(PushEnvironment::Production),
    }
}

/// A table of envelope sizes: for each number of padding blocks, the
/// largest payload, the envelope length and its base64url length; then the
/// same for the example messages of the pairing vector.
/// How many padding blocks a payload of this length takes.
pub fn blocks_for(payload_len: usize) -> usize {
    (5 + payload_len).div_ceil(crate::manual::PAD_BLOCK)
}

/// The message that carries `event`, as the workstation writes it.
pub fn event_message(event: Event) -> Vec<u8> {
    serde_json::to_vec(&WorkstationMessage::Event { event: Box::new(event) }).expect("an event serialises")
}

fn envelope_sizes(pairing: &PairingFile) -> String {
    let base64_len = |bytes: usize| (bytes * 4).div_ceil(3);
    let envelope_len = |blocks: usize| 31 + 24 + blocks * crate::manual::PAD_BLOCK + 16;
    let mut out = String::from("blocks  largest payload  envelope bytes  base64url characters\n");
    for blocks in 1..=8 {
        let envelope = envelope_len(blocks);
        out.push_str(&format!(
            "{blocks:>6}  {:>15}  {envelope:>14}  {:>20}\n",
            blocks * crate::manual::PAD_BLOCK - 5,
            base64_len(envelope)
        ));
    }
    out.push_str(
        "\nexample message                                            payload bytes  blocks  base64url characters\n",
    );
    let mut row = |name: &str, payload_len: usize| {
        let blocks = blocks_for(payload_len);
        out.push_str(&format!(
            "{name:<57}  {payload_len:>13}  {blocks:>6}  {:>20}\n",
            base64_len(envelope_len(blocks))
        ));
    };
    let names = [
        "paired",
        "event (the approval request example)",
        "decision (the approve example)",
        "command (the stop example)",
    ];
    for (name, envelope) in names.iter().zip(&pairing.vectors[0].expected.envelopes) {
        let payload_len = envelope.payload_hex.len() / 2;
        assert_eq!(envelope.envelope_hex.len() / 2, envelope_len(blocks_for(payload_len)));
        row(name, payload_len);
    }
    let with_diff = event_message(fixtures::approval_event_with_long_inline_diff());
    // The payload is the workstation's signature, then the message.
    row("event (that request with a diff of 40 changed lines)", MESSAGE_SIGNATURE_LEN + with_diff.len());
    // Compressed: the signature in a stored block, whose header is 5 bytes,
    // then the stream.
    let stream = 5 + MESSAGE_SIGNATURE_LEN + deflate_for_vectors(&with_diff).len();
    assert_eq!(envelope_len(blocks_for(stream)), deflated_envelope_len(&with_diff));
    row("event (the same, compressed)", stream);
    out
}

/// Compact JSON text written over several lines, members in the order they
/// have in the text. For examples whose order is part of what they show.
fn indent_json(compact: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    };
    for c in compact.chars() {
        if in_string {
            out.push(c);
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '{' | '[' => {
                depth += 1;
                out.push(c);
                newline(&mut out, depth);
            }
            '}' | ']' => {
                depth -= 1;
                newline(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            other => out.push(other),
        }
    }
    out.push('\n');
    out
}

/// The examples of the push body: the body, where it sits in each service's
/// message, what a relay sets by urgency, and how the size limit is derived.
fn push_examples(out: &mut Out, envelope: &[u8], refused: &[u8], accepted: &[u8]) {
    use crate::vectors::push_body::{service_case, ServiceCase};
    use latch_proto::push::{self, PushBody, PushKind, PushSubject};

    let (event_id, device_id) = (fixtures::event_id(), fixtures::device_id());
    let event = PushSubject::Event(&event_id);
    let alert = PushBody::new(PushKind::Alert, event, &device_id, 4, fixtures::EXPIRES_AT, Some(envelope));
    assert!(alert.envelope.is_some(), "the example envelope fits in a push");
    // The same three deliveries as in the example of the events answer.
    let message_id = fixtures::message_id();
    let about_message = PushBody::new(
        PushKind::Alert,
        PushSubject::Message(&message_id),
        &device_id,
        5,
        fixtures::DECIDED_AT + 3_600_000,
        Some(refused),
    );
    let clear =
        PushBody::new(PushKind::Clear, event, &device_id, 7, fixtures::DECIDED_AT + RESULT_LIFETIME_MS, Some(accepted));
    assert!(about_message.envelope.is_some() && clear.envelope.is_some(), "results fit in a push");
    out.json("phone/push-body.json", &alert);
    out.json("phone/push-body-clear.json", &clear);
    out.json("phone/push-body-message.json", &about_message);

    let sent = service_case("alert", &alert, Urgency::High);
    let cleared = service_case("clear", &clear, Urgency::High);
    let apns = |case: &ServiceCase| {
        format!(
            "apns-push-type: {}\napns-priority: {}\napns-expiration: {}\napns-collapse-id: {}\n\n{}",
            case.apns.push_type,
            case.apns.priority,
            case.apns.expiration,
            case.apns.collapse_id,
            indent_json(&case.apns.payload)
        )
    };
    out.text("phone/push-apns-alert.txt", apns(&sent));
    out.text("phone/push-apns-clear.txt", apns(&cleared));
    out.text(
        "phone/push-fcm.txt",
        format!(
            "priority: {}\nttl: {}s\n\ndata:\n{}",
            sent.fcm.priority,
            sent.fcm.ttl_seconds,
            indent_json(&serde_json::to_string(&sent.fcm.data).expect("a data map serialises"))
        ),
    );
    let web_push = sent.web_push.as_ref().expect("an alert goes to a browser");
    assert!(cleared.web_push.is_none(), "a clearing does not go to a browser");
    out.text(
        "phone/push-web-push.txt",
        format!(
            "TTL: {}\nUrgency: {}\nTopic: {}\n\nthe text inside the RFC 8291 encryption:\n{}\n",
            web_push.ttl, web_push.urgency, web_push.topic, web_push.plaintext
        ),
    );

    // What a relay sets, by kind and urgency.
    let mut table = String::from(
        "kind        urgency   apns-push-type  apns-priority  interruption-level  sound    FCM priority  Web Push Urgency\n",
    );
    let mut row = |kind: PushKind, urgency: Option<Urgency>| {
        let settings = push::service_settings(&kind, urgency.unwrap_or(Urgency::Normal));
        table.push_str(&format!(
            "{:<10}  {:<8}  {:<14}  {:>13}  {:<18}  {:<7}  {:<12}  {}\n",
            kind.as_wire(),
            urgency.map(|u| wire_name(&u)).unwrap_or_else(|| "(any)".into()),
            settings.apns_push_type,
            settings.apns_priority,
            settings.apns_interruption_level.unwrap_or("-"),
            if settings.apns_sound { "default" } else { "-" },
            settings.fcm_priority,
            settings.web_push_urgency.unwrap_or("(not sent)"),
        ));
    };
    for urgency in [Urgency::Low, Urgency::Normal, Urgency::High, Urgency::Critical] {
        row(PushKind::Alert, Some(urgency));
    }
    row(PushKind::Background, None);
    row(PushKind::Clear, None);
    out.text("phone/push-settings.txt", table);

    // The derivation of the limit, from the constants.
    let chars = push::base64url_len(push::PUSH_ENVELOPE_MAX_BYTES);
    let next = push::envelope_len(push::PUSH_ENVELOPE_MAX_BLOCKS + 1);
    let mut limit = String::new();
    let mut line = |text: &str, number: Option<usize>| match number {
        Some(number) => limit.push_str(&format!("{text:<69}{number:>6}\n")),
        None => limit.push_str(&format!("{text}\n")),
    };
    line("APNs: the assumed limit of a payload, in bytes", Some(push::APNS_PAYLOAD_MAX_BYTES));
    line("  less the `aps` object, at most", Some(push::PUSH_APS_MAX_BYTES));
    line("  less its name and the comma after it", Some(push::APNS_APS_NAME_BYTES));
    line("  less the other members, each at its longest, and the punctuation", Some(push::PUSH_BODY_OVERHEAD_BYTES));
    line("  leaves, for the envelope as base64url, in characters", Some(push::APNS_ENVELOPE_MAX_CHARS));
    line("FCM: the assumed limit of the keys and values of `data`, in bytes", Some(push::FCM_DATA_MAX_BYTES));
    line("  less seven keys and the other values, each at its longest", Some(push::FCM_DATA_OVERHEAD_BYTES));
    line("  leaves, for the envelope", Some(push::FCM_ENVELOPE_MAX_CHARS));
    line("Web Push: the plaintext of one message (RFC 8291, section 4)", Some(push::WEB_PUSH_PLAINTEXT_MAX_BYTES));
    line("  less the other members, each at its longest, and the punctuation", Some(push::PUSH_BODY_OVERHEAD_BYTES));
    line("  leaves, for the envelope", Some(push::WEB_PUSH_ENVELOPE_MAX_CHARS));
    line("the smallest of the three", Some(push::PUSH_ENVELOPE_MAX_CHARS));
    line("", None);
    line("an envelope is 31 + 24 + 512 n + 16 bytes; the largest n that fits", Some(push::PUSH_ENVELOPE_MAX_BLOCKS));
    line("  that envelope, in bytes", Some(push::PUSH_ENVELOPE_MAX_BYTES));
    line("  as base64url without padding, in characters", Some(chars));
    line("  one block more, in bytes", Some(next));
    line("  as base64url, in characters: too many for each service", Some(push::base64url_len(next)));
    line("", None);
    line(
        "the framed plaintext of the largest envelope, in bytes",
        Some(push::PUSH_ENVELOPE_MAX_BLOCKS * push::ENVELOPE_PAD_BLOCK),
    );
    line("  less the compression marker and the length", Some(push::ENVELOPE_FRAME_PREFIX_LEN));
    line("leaves, for the payload", Some(push::PUSH_PAYLOAD_IN_ENVELOPE_MAX_BYTES));
    line("  less the workstation's signature", Some(latch_proto::phone::MESSAGE_SIGNATURE_LEN));
    line("leaves, for the message: PUSH_PLAINTEXT_MAX_BYTES", Some(push::PUSH_PLAINTEXT_MAX_BYTES));
    out.text("phone/push-limit.txt", limit);
}

/// The wire name of an enumeration value: its JSON text without the quotes.
fn wire_name<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("enumeration serialises").trim_matches('"').to_owned()
}

/// Which optional field each decision kind carries, from the functions
/// `decision::check` uses.
fn decision_fields() -> String {
    let cell = |taken: bool| if taken { "required" } else { "refused" };
    let mut out = String::from("decision         steer_text  pattern_grant  edited_args  comments\n");
    for kind in DecisionKind::ALL {
        out.push_str(&format!(
            "{:<15}  {:<10}  {:<13}  {:<11}  {}\n",
            kind.as_wire(),
            cell(kind.takes_steer_text()),
            cell(kind.takes_pattern_grant()),
            cell(kind.takes_edited_args()),
            if kind.takes_comments() { "allowed" } else { "refused" }
        ));
    }
    out.push_str(&format!("\nlongest pattern grant: {MAX_GRANT_TTL_SECONDS} seconds\n"));
    out.push_str(&format!(
        "most comments: {MAX_COMMENTS}; longest comment text: {MAX_COMMENT_TEXT_BYTES} bytes; most comment text in \
         all: {MAX_COMMENTS_TEXT_BYTES} bytes\n"
    ));
    out
}

/// The decisions each event type accepts, for the capability sets that
/// change the answer.
fn accepted_decisions() -> String {
    let event_of = |event_type: EventType| match event_type {
        EventType::ApprovalRequest => fixtures::approval_event(RiskLevel::Medium),
        EventType::DiffReview => fixtures::diff_event_inline(),
        EventType::LoopDetected => fixtures::loop_event(),
        EventType::RunComplete => fixtures::run_complete_event(),
        EventType::Attention => fixtures::attention_event(),
        EventType::Unknown(name) => fixtures::unknown_event(&name),
    };
    let none = Capabilities::default();
    // Two rows change the event and not its capabilities.
    const NO_GRANT: &str = "all; no suggested grant";
    const CRITICAL: &str = "all; risk CRITICAL";
    let rows: [(EventType, &str, Capabilities); 14] = [
        (EventType::ApprovalRequest, "none", none),
        (
            EventType::ApprovalRequest,
            "all but can_block",
            Capabilities { can_block: false, ..fixtures::all_capabilities() },
        ),
        (EventType::ApprovalRequest, "can_block", Capabilities { can_block: true, ..none }),
        (EventType::ApprovalRequest, "can_block, can_steer", Capabilities { can_block: true, can_steer: true, ..none }),
        (EventType::ApprovalRequest, "all", fixtures::all_capabilities()),
        (EventType::ApprovalRequest, NO_GRANT, fixtures::all_capabilities()),
        (EventType::ApprovalRequest, CRITICAL, fixtures::all_capabilities()),
        (EventType::DiffReview, "none", none),
        (EventType::LoopDetected, "none", none),
        (EventType::LoopDetected, "can_steer", Capabilities { can_steer: true, ..none }),
        (EventType::LoopDetected, "all", fixtures::all_capabilities()),
        (EventType::RunComplete, "all", fixtures::all_capabilities()),
        (EventType::Attention, "all", fixtures::all_capabilities()),
        (EventType::Unknown("(any unknown type)".into()), "all", fixtures::all_capabilities()),
    ];
    let mut out = String::from("event type        capabilities             accepted decisions\n");
    for (event_type, label, capabilities) in rows {
        let mut event = event_of(event_type.clone());
        assert_eq!(event.event_type, event_type);
        event.capabilities = capabilities;
        if label == NO_GRANT {
            event.suggested_grants.clear();
        }
        if label == CRITICAL {
            event = Event { capabilities, ..fixtures::approval_event(RiskLevel::Critical) };
        }
        let kinds: Vec<&str> = event.accepted_decisions().iter().map(|kind| kind.as_wire()).collect();
        let kinds = if kinds.is_empty() { "(none)".to_owned() } else { kinds.join(", ") };
        out.push_str(&format!("{:<16}  {label:<23}  {kinds}\n", wire_name(&event_type)));
    }
    out
}

/// The HTTP status of each error code, from `phone::http_status`.
fn error_statuses() -> String {
    let mut out = String::from("code                 status\n");
    for code in ErrorCode::ALL {
        out.push_str(&format!("{:<19}  {}\n", wire_name(&code), http_status(&code)));
    }
    out
}

/// Relay URLs and the `relay_host` each gives, from the vector file.
fn signing_hosts(hello: &RelayHelloFile) -> String {
    let width = hello.signing_hosts.iter().map(|h| h.url.len()).max().unwrap_or(0).max(3);
    let mut out = format!("{:<width$}  relay_host\n", "URL");
    for host in &hello.signing_hosts {
        out.push_str(&format!("{:<width$}  {}\n", host.url, host.relay_host));
    }
    out
}

/// WebSocket addresses and the workstation each names, then the ones that
/// name none, from the vector file.
fn websocket_addresses(hello: &RelayHelloFile) -> String {
    let width = hello
        .websocket_addresses
        .iter()
        .map(|a| a.path_and_query.len())
        .chain(hello.websocket_address_rejections.iter().map(|r| r.text.len().min(60)))
        .max()
        .unwrap_or(0);
    let mut out = format!(
        "{:<width$}  workstation
",
        "path and query"
    );
    for address in &hello.websocket_addresses {
        out.push_str(&format!(
            "{:<width$}  {}
",
            address.path_and_query, address.workstation_id
        ));
    }
    for refused in &hello.websocket_address_rejections {
        let text: String =
            if refused.text.len() > 60 { format!("{}...", &refused.text[..57]) } else { refused.text.clone() };
        out.push_str(&format!(
            "{text:<width$}  refused: {}
",
            refused.description
        ));
    }
    out
}

struct Out(Vec<(String, String)>);

impl Out {
    /// A pretty-printed JSON example. Panics if the value does not read back
    /// as the same value, which would mean the example misleads.
    fn json<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(&mut self, path: &str, value: &T) {
        let text = pretty(value);
        let back: T = serde_json::from_str(&text).expect("example parses as its own type");
        assert_eq!(&back, value, "{path} does not round-trip");
        self.0.push((format!("examples/{path}"), text));
    }

    /// A one-line JSON example, for the line-delimited local protocol.
    fn line<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(&mut self, path: &str, value: &T) {
        let text = line(value);
        let back: T = serde_json::from_str(&text).expect("example parses as its own type");
        assert_eq!(&back, value, "{path} does not round-trip");
        self.0.push((format!("examples/{path}"), text));
    }

    fn text(&mut self, path: &str, text: String) {
        self.0.push((format!("examples/{path}"), text));
    }

    fn table(&mut self, path: &str, parts: &[Part]) {
        self.text(path, render(parts));
    }
}

/// Every status of a state, one to a line, as compact JSON.
fn card_states() -> String {
    let (running_count, work_began_at_unix_ms) = (1, fixtures::ISSUED_AT - 600_000);
    let since_unix_ms = fixtures::ISSUED_AT;
    [
        CardWork::WaitingForYou {
            pending_count: 1,
            first_expires_at_unix_ms: fixtures::EXPIRES_AT,
            running_count,
            work_began_at_unix_ms,
            question: CardQuestion::NotHere,
        },
        CardWork::Blocked { running_count, work_began_at_unix_ms },
        CardWork::Running { running_count, work_began_at_unix_ms },
        CardWork::Unknown { since_unix_ms, work_began_at_unix_ms: Some(work_began_at_unix_ms) },
        CardWork::Done { since_unix_ms },
    ]
    .map(|work| {
        let state = CardState { said_at_unix_ms: fixtures::ISSUED_AT + 120_000, work };
        serde_json::to_string(&state).expect("a state serialises") + "\n"
    })
    .concat()
}

fn quota() -> Quota {
    Quota { pushes_used: 41, pushes_limit: Some(200), period_ends_unix_ms: 1_801_440_000_000 }
}

fn relay_device() -> RelayDevice {
    RelayDevice { device_id: fixtures::device_id(), auth_key: fixtures::phone_auth().public().to_vec() }
}

fn device_summary() -> DeviceSummary {
    DeviceSummary {
        device_id: fixtures::device_id(),
        label: fixtures::DEVICE_LABEL.into(),
        platform: DevicePlatform::Ios,
        paired_at_unix_ms: fixtures::ISSUED_AT - 86_400_000,
        broken_since_unix_ms: None,
        card_needs_pairing: false,
    }
}

fn request(id: &str, operation: Operation) -> Request {
    Request { id: id.into(), operation }
}

fn response(id: &str, outcome: Outcome) -> Response {
    Response { id: id.into(), outcome }
}

/// Builds every example: path under `docs/protocol/`, and contents.
pub fn generate(src: &Sources<'_>) -> Vec<(String, String)> {
    let mut out = Out(Vec::new());
    let pairing = &src.pairing.vectors[0];
    let envelopes = &pairing.expected.envelopes;
    let envelope_bytes = |index: usize| unhex(&envelopes[index].envelope_hex).expect("vector hex");
    let handshake = unhex(&pairing.expected.handshake_hex).expect("vector hex");
    let blob_ciphertext = blob::sample_ciphertext();
    let blob_sha256: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(&blob_ciphertext).into()
    };
    let approval = fixtures::approval_event(RiskLevel::High);
    let decision = |name: &str| -> SignedDecision {
        src.decision.vectors.iter().find(|v| v.name == name).expect("decision vector exists").signed.clone()
    };

    // Pairing.
    out.text("pairing/link.txt", format!("{}\n{}\n", pairing.expected.app_url, pairing.expected.web_url));
    out.table("pairing/prologue.txt", &pairing.expected.prologue_parts);
    out.table("pairing/handshake.txt", &pairing.expected.handshake_parts);
    out.json("pairing/device-description.json", &pairing.inputs.device);

    // Relay frames sent by the workstation.
    let hello = &src.relay_hello.vectors[0];
    out.table("relay/hello-signing-input.txt", &hello.signing_input_parts);
    out.text("relay/signing-hosts.txt", signing_hosts(src.relay_hello));
    out.text("relay/websocket-addresses.txt", websocket_addresses(src.relay_hello));
    out.json("relay/challenge.json", &hello.challenge);
    out.json("relay/hello.json", &hello.hello);
    out.json("relay/pair.init.json", &WorkstationFrame::PairInit { request_id: "req_1".into() });
    out.json(
        "relay/pair.accept.json",
        &WorkstationFrame::PairAccept { slot_id: fixtures::slot_id(), device: relay_device() },
    );
    out.json("relay/pair.reject.json", &WorkstationFrame::PairReject { slot_id: fixtures::slot_id() });
    out.json(
        "relay/pair.reveal.json",
        &WorkstationFrame::PairReveal { slot_id: fixtures::slot_id(), value: fixtures::PAIRING_REVEAL.to_vec() },
    );
    out.table("pairing/commitment-input.txt", &pairing.expected.commitment_parts);
    out.table("pairing/code-input.txt", &pairing.expected.code_parts);
    out.json(
        "relay/event.send.json",
        &WorkstationFrame::EventSend {
            event_id: fixtures::event_id(),
            kind: DeliveryKind::Alert,
            urgency: Urgency::High,
            expires_at_unix_ms: fixtures::EXPIRES_AT,
            deliveries: vec![Delivery { device_id: fixtures::device_id(), ciphertext: envelope_bytes(1) }],
        },
    );
    let [card_full, card_short] = card::example_sealed();
    let device_card =
        || DeviceCardState { device_id: fixtures::device_id(), full: card_full.clone(), short: card_short.clone() };
    out.json(
        "relay/live_activity.update.json",
        &WorkstationFrame::LiveActivityUpdate { needed: true, states: vec![device_card()] },
    );
    // A second example of a frame has another ending: there is one `.json`
    // for each frame type.
    out.text(
        "relay/live_activity.update-not-needed.txt",
        crate::json::pretty(&WorkstationFrame::LiveActivityUpdate { needed: false, states: Vec::new() }),
    );
    out.json(
        "relay/live_activity.wanted.json",
        &RelayFrame::LiveActivityWanted { device_ids: vec![fixtures::device_id()] },
    );
    let card_state = card::example_state();
    out.json("phone/card-state.json", &card_state);
    out.text("phone/card-state-short.json", {
        let short: CardState = serde_json::from_str(&card_state.short_text()).expect("a state");
        pretty(&short)
    });
    out.text("phone/card-states.txt", card_states());
    let card_entry = |state: &[u8], away_since_unix_ms| CardEntry { state: state.to_vec(), away_since_unix_ms };
    out.json(
        "phone/card-content.json",
        &CardContent {
            computers: vec![
                CardComputer { device_id: fixtures::device_id(), entry: card_entry(&card_full, None) },
                CardComputer {
                    device_id: fixtures::other_device_id(),
                    entry: card_entry(&card_short, Some(fixtures::ISSUED_AT + 90_000)),
                },
            ],
        },
    );
    let push = CardPush { device_id: fixtures::device_id(), entry: Some(card_entry(&card_full, None)) };
    out.json(
        "phone/card-push.json",
        &serde_json::from_str::<serde_json::Value>(&push.to_json()).expect("a push is JSON"),
    );
    out.table("envelope/card-associated-data.txt", &src.card.associated_data_parts);
    let framed = crate::manual::frame_card(card_state.short_text().as_bytes(), CARD_SHORT_PLAINTEXT_LEN);
    let text_len = card_state.short_text().len();
    out.table(
        "envelope/card-plaintext.txt",
        &Parts::new()
            .raw("text length", &framed[..2])
            .raw("text", &framed[2..2 + text_len])
            .raw("zeros", &framed[2 + text_len..])
            .into_vec(),
    );
    out.table(
        "envelope/card-layout.txt",
        &Parts::new()
            .raw("version", &card_short[..1])
            .raw("step", &card_short[1..5])
            .raw("nonce", &card_short[5..29])
            .raw("ciphertext", &card_short[29..card_short.len() - 16])
            .raw("tag", &card_short[card_short.len() - 16..])
            .into_vec(),
    );
    // The results come from `vectors/envelope.json`: the envelopes that
    // hold an accepted and a refused decision.
    let result_vector = |name: &str| {
        src.envelope.signed_messages.messages.iter().find(|m| m.name == name).expect("result vector exists")
    };
    let result_envelope = |name: &str| unhex(&result_vector(name).envelope_hex).expect("vector hex");
    let result_message = |name: &str| result_vector(name).message.clone();
    out.json(
        "relay/event.resolved.json",
        &WorkstationFrame::EventResolved {
            event_id: fixtures::event_id(),
            deliveries: vec![Delivery {
                device_id: fixtures::device_id(),
                ciphertext: result_envelope("decision_accepted"),
            }],
        },
    );
    out.json("relay/decision.ack.json", &WorkstationFrame::DecisionAck { seq: 17 });
    out.json(
        "relay/message.ack.json",
        &WorkstationFrame::MessageAck { device_id: fixtures::device_id(), message_id: fixtures::phone_message_id() },
    );
    out.json(
        "relay/message.send.json",
        &WorkstationFrame::MessageSend {
            message_id: fixtures::message_id(),
            device_id: fixtures::device_id(),
            expires_at_unix_ms: fixtures::DECIDED_AT + 3_600_000,
            alert: true,
            ciphertext: result_envelope("decision_refused"),
        },
    );
    out.json(
        "relay/blob.request.json",
        &WorkstationFrame::BlobRequest {
            request_id: "req_2".into(),
            size: blob_ciphertext.len() as u64,
            ciphertext_sha256: blob_sha256,
        },
    );
    out.json("relay/device.revoke.json", &WorkstationFrame::DeviceRevoke { device_id: fixtures::device_id() });
    let from_workstation =
        src.notice.vectors.iter().find(|v| v.name == "from_workstation").expect("notice vector exists");
    let from_phone = src.notice.vectors.iter().find(|v| v.name == "from_phone").expect("notice vector exists");
    out.json(
        "relay/session.broken.send.json",
        &WorkstationFrame::SessionBrokenSend {
            device_id: fixtures::device_id(),
            notice: from_workstation.notice.clone(),
        },
    );
    out.json("relay/ping.json", &WorkstationFrame::Ping { t: fixtures::ISSUED_AT });

    // Relay frames sent by the relay.
    out.json(
        "relay/hello_ack.json",
        &RelayFrame::HelloAck {
            account_id: "acct_example".into(),
            tier: "example-tier".into(),
            quota: quota(),
            features: vec![
                FEATURE_DECISION_ACK.into(),
                FEATURE_RESULTS.into(),
                FEATURE_MESSAGES.into(),
                FEATURE_COMMANDS.into(),
                FEATURE_LIVE_ACTIVITY.into(),
                "example_feature".into(),
            ],
            server_time_unix_ms: fixtures::ISSUED_AT,
            devices: vec![relay_device()],
            backlog: 2,
        },
    );
    out.json(
        "relay/pair.slot.json",
        &RelayFrame::PairSlot {
            request_id: "req_1".into(),
            slot_id: fixtures::slot_id(),
            expires_at_unix_ms: fixtures::ISSUED_AT + 300_000,
        },
    );
    out.json(
        "relay/pair.completed.json",
        &RelayFrame::PairCompleted {
            slot_id: fixtures::slot_id(),
            device: relay_device(),
            handshake: handshake.clone(),
        },
    );
    out.json(
        "relay/event.accepted.json",
        &RelayFrame::EventAccepted { event_id: fixtures::event_id(), quota: quota() },
    );
    out.json(
        "relay/decision.json",
        &RelayFrame::Decision {
            event_id: fixtures::event_id(),
            device_id: fixtures::device_id(),
            seq: Some(17),
            ciphertext: envelope_bytes(2),
        },
    );
    out.json(
        "relay/message.json",
        &RelayFrame::Message {
            device_id: fixtures::device_id(),
            message_id: fixtures::phone_message_id(),
            ciphertext: envelope_bytes(3),
        },
    );
    out.json("relay/message.accepted.json", &RelayFrame::MessageAccepted { message_id: fixtures::message_id() });
    out.json(
        "relay/blob.ticket.json",
        &RelayFrame::BlobTicket {
            request_id: "req_2".into(),
            blob_id: fixtures::blob_id(),
            upload_url: format!("{}/v1/blobs/{}", fixtures::RELAY_URL, fixtures::blob_id()),
            expires_at_unix_ms: fixtures::ISSUED_AT + 600_000,
        },
    );
    out.json(
        "relay/quota.update.json",
        &RelayFrame::QuotaUpdate {
            tier: "example-tier".into(),
            quota: Quota { pushes_used: 200, ..quota() },
            features: vec!["example_feature".into()],
        },
    );
    out.json("relay/device.revoked.json", &RelayFrame::DeviceRevoked { device_id: fixtures::device_id() });
    out.json(
        "relay/session.broken.json",
        &RelayFrame::SessionBroken { device_id: fixtures::device_id(), notice: from_phone.notice.clone() },
    );
    out.json(
        "relay/error.json",
        &RelayFrame::Error {
            code: ErrorCode::QuotaExceeded,
            message: "push quota for this period is used up".into(),
            reference: Some(fixtures::event_id()),
        },
    );
    out.json("relay/pong.json", &RelayFrame::Pong { t: fixtures::ISSUED_AT });

    // Envelopes.
    let seal = &src.envelope.seal[0];
    let sealed = unhex(&seal.envelope_hex).expect("vector hex");
    let mut layout = Parts::new();
    for part in &seal.header_parts {
        layout = layout.raw(&part.field, &unhex(&part.hex).expect("vector hex"));
    }
    let layout = layout
        .raw("nonce", &sealed[31..55])
        .raw("ciphertext", &sealed[55..sealed.len() - 16])
        .raw("tag", &sealed[sealed.len() - 16..]);
    out.table("envelope/layout.txt", &layout.into_vec());
    out.table("envelope/associated-data.txt", &seal.associated_data_parts);
    let framed = crate::manual::frame(&unhex(&seal.payload_hex).expect("vector hex"));
    let payload_len = unhex(&seal.payload_hex).expect("vector hex").len();
    out.table(
        "envelope/framed-plaintext.txt",
        &Parts::new()
            .raw("compression", &framed[..1])
            .raw("payload length", &framed[1..5])
            .raw("payload", &framed[5..5 + payload_len])
            .raw("zero padding", &framed[5 + payload_len..])
            .into_vec(),
    );
    // What a workstation puts into an envelope: the signature, then the
    // message.
    let signed = &src.envelope.signed_messages.messages[0];
    out.table("envelope/message-signing-input.txt", &signed.signing_input_parts);
    let signed_payload = unhex(&signed.payload_hex).expect("vector hex");
    out.table(
        "envelope/signed-payload.txt",
        &Parts::new().raw("signature", &signed_payload[..64]).raw("message", &signed_payload[64..]).into_vec(),
    );
    // A stored session, after the receiver took message 2 before 0 and 1.
    let mut phone = envelope::session(
        Role::Phone,
        &fixtures::workstation_id(),
        &fixtures::device_id(),
        &fixtures::SESSION_ID,
        &fixtures::CHAIN_WORKSTATION_TO_PHONE,
        &fixtures::CHAIN_PHONE_TO_WORKSTATION,
    );
    phone.open_payload(&unhex(&src.envelope.seal[2].envelope_hex).expect("vector hex")).expect("vector envelope opens");
    phone.open_payload(&unhex(&src.envelope.seal[0].envelope_hex).expect("vector hex")).expect("vector envelope opens");
    let state: serde_json::Value = serde_json::from_slice(&phone.to_bytes()).expect("state is JSON");
    out.text("envelope/session-state.json", sorted_pretty(&state));

    // Events.
    out.json("events/approval-request.json", &approval);
    out.json("events/diff-review-inline.json", &fixtures::diff_event_inline());
    out.json(
        "events/diff-review-blob.json",
        &fixtures::diff_event_blob(blob::KEY, blob_sha256, blob_ciphertext.len() as u64),
    );
    out.json("events/loop-detected.json", &fixtures::loop_event());
    out.json("events/run-complete.json", &fixtures::run_complete_event());
    out.json("events/attention.json", &fixtures::attention_event());
    out.json("events/approval-request-redacted.json", &fixtures::approval_event_redacted());
    out.json("events/diff-review-omitted.json", &fixtures::diff_event_omitted());
    let full = src.digest.actions.iter().find(|a| a.name == "full").expect("digest vector exists");
    out.table("events/action-digest-input.txt", &full.digest_input_parts);

    // Decisions.
    for name in ["approve", "steer", "approve_pattern", "edit_args", "loop_kill"] {
        out.json(&format!("decisions/{}.json", name.replace('_', "-")), &decision(name));
    }
    let steer = src.decision.vectors.iter().find(|v| v.name == "steer").expect("decision vector exists");
    out.table("decisions/steer-signing-input.txt", &steer.signing_input_parts);
    let pattern = src.decision.vectors.iter().find(|v| v.name == "approve_pattern").expect("decision vector exists");
    out.table("decisions/approve-pattern-signing-input.txt", &pattern.signing_input_parts);
    out.text("decisions/fields-by-kind.txt", decision_fields());
    let stop = src.command.vectors.iter().find(|v| v.name == "stop").expect("command vector exists");
    out.json("decisions/stop.json", &stop.signed);
    out.table("decisions/stop-signing-input.txt", &stop.signing_input_parts);
    out.text("events/accepted-decisions.txt", accepted_decisions());

    // Phone API.
    out.json(
        "phone/pair-complete-request.json",
        &PairCompleteRequest { device: relay_device(), handshake, push: Some(apns_registration()) },
    );
    out.json(
        "phone/push-registration.json",
        &PushRegistration::Fcm {
            token: Some("example-fcm-registration-token".into()),
            app_id: Some("com.example.latch".into()),
            live_activity: true,
        },
    );
    out.json("phone/push-registration-apns.json", &apns_registration());
    out.json(
        "phone/push-registration-web-push.json",
        &serde_json::from_value::<PushRegistration>(crate::vectors::push::web_push_example())
            .expect("the example registration is valid"),
    );
    out.json("phone/push-registration-none.json", &PushRegistration::None);
    out.json(
        "phone/web-push-key.json",
        &WebPushKey::new(fixtures::WEB_PUSH_KEY_ID.into(), fixtures::web_push_public_key())
            .expect("the example key is valid"),
    );
    let queued = QueuedEvent {
        seq: 4,
        entry: EntryType::Event,
        event_id: fixtures::event_id(),
        message_id: None,
        kind: DeliveryKind::Alert,
        expires_at_unix_ms: fixtures::EXPIRES_AT,
        ciphertext: envelope_bytes(1),
    };
    out.json("phone/queued-event.json", &queued);
    out.json(
        "phone/device-events-response.json",
        &DeviceEventsResponse {
            events: vec![
                queued,
                QueuedEvent {
                    seq: 5,
                    entry: EntryType::Message,
                    event_id: String::new(),
                    message_id: Some(fixtures::message_id()),
                    kind: DeliveryKind::Alert,
                    expires_at_unix_ms: fixtures::DECIDED_AT + 3_600_000,
                    ciphertext: result_envelope("decision_refused"),
                },
                QueuedEvent {
                    seq: 7,
                    entry: EntryType::Resolved,
                    event_id: fixtures::event_id(),
                    message_id: None,
                    kind: DeliveryKind::Background,
                    expires_at_unix_ms: fixtures::DECIDED_AT + RESULT_LIFETIME_MS,
                    ciphertext: result_envelope("decision_accepted"),
                },
            ],
            more: true,
            paired: true,
            pairing_reveal: None,
            session_broken: None,
            live_activity: Some(card_entry(&card_full, None)),
        },
    );
    out.json(
        "phone/device-events-response-pairing.json",
        &DeviceEventsResponse {
            events: Vec::new(),
            more: false,
            paired: false,
            pairing_reveal: Some(fixtures::PAIRING_REVEAL.to_vec()),
            session_broken: None,
            live_activity: None,
        },
    );
    out.json(
        "phone/device-events-response-session-broken.json",
        &DeviceEventsResponse {
            events: Vec::new(),
            more: false,
            paired: true,
            pairing_reveal: None,
            session_broken: Some(from_workstation.notice.clone()),
            live_activity: None,
        },
    );
    out.json("phone/session-broken-request.json", &SessionBrokenRequest { notice: from_phone.notice.clone() });
    out.table("envelope/session-broken-signing-input.txt", &from_workstation.signing_input_parts);
    out.json(
        "phone/decision-request.json",
        &serde_json::from_str::<DecisionRequest>(&decision_request_body(src.pairing)).expect("body parses"),
    );
    out.json(
        "phone/message-request.json",
        &serde_json::from_str::<MessageRequest>(&message_request_body(src.pairing)).expect("body parses"),
    );
    let post = src.phone_request.vectors.iter().find(|v| v.name == "post_decision").expect("request vector exists");
    out.table("phone/request-signing-input.txt", &post.signing_input_parts);
    let mut headers = format!("{} {} HTTP/1.1\n", post.method, post.path_and_query);
    headers.push_str("content-type: application/json\n");
    for header in &post.headers {
        headers.push_str(&format!("{}: {}\n", header.name, header.value));
    }
    out.text("phone/request-headers.txt", headers);
    out.text("phone/envelope-sizes.txt", envelope_sizes(src.pairing));
    push_examples(
        &mut out,
        &envelope_bytes(1),
        &result_envelope("decision_refused"),
        &result_envelope("decision_accepted"),
    );
    out.json(
        "phone/error.json",
        &ErrorBody { code: ErrorCode::NotFound, message: "no pending event with this id for this device".into() },
    );
    out.text("phone/error-statuses.txt", error_statuses());
    out.json(
        "phone/workstation-message-paired.json",
        &serde_json::from_str::<WorkstationMessage>(&envelopes[0].message).expect("vector payload parses"),
    );
    out.json(
        "phone/workstation-message-event.json",
        &serde_json::from_str::<WorkstationMessage>(&envelopes[1].message).expect("vector payload parses"),
    );
    out.json(
        "phone/workstation-message-decision-refused.json",
        &serde_json::from_str::<WorkstationMessage>(&result_message("decision_refused")).expect("a result parses"),
    );
    out.json(
        "phone/workstation-message-decision-accepted.json",
        &serde_json::from_str::<WorkstationMessage>(&result_message("decision_accepted")).expect("a result parses"),
    );
    out.json(
        "phone/workstation-message-event-over.json",
        &serde_json::from_str::<WorkstationMessage>(&result_message("event_over")).expect("a result parses"),
    );
    out.json(
        "phone/phone-message-decision.json",
        &serde_json::from_str::<PhoneMessage>(&envelopes[2].message).expect("vector payload parses"),
    );
    out.json(
        "phone/phone-message-command.json",
        &serde_json::from_str::<PhoneMessage>(&envelopes[3].message).expect("vector payload parses"),
    );
    for name in ["command_kept", "command_stopped", "command_refused"] {
        out.json(
            &format!("phone/workstation-message-{}.json", name.replace('_', "-")),
            &serde_json::from_str::<WorkstationMessage>(&result_message(name)).expect("a result parses"),
        );
    }

    // Local socket protocol: one line per message.
    let agent = fixtures::agent();
    let action = fixtures::action(RiskLevel::High);
    let action_input = ActionInput {
        tool: action.tool.clone(),
        command: action.command.clone(),
        args: action.args.as_ref().map(latch_proto::json_text::JsonText::to_value),
        cwd: action.cwd.clone(),
    };
    out.line(
        "local/request-hello.json",
        &request(
            "1",
            Operation::Hello { client: "latch-hook/0.0.1".into(), local_protocol_version: LOCAL_PROTOCOL_VERSION },
        ),
    );
    out.line(
        "local/request-gate-observe-only.json",
        &request(
            "2",
            Operation::Gate {
                agent: agent.clone(),
                action: action_input.clone(),
                capabilities: Capabilities::default(),
                diff: None,
                max_wait_ms: None,
                mode: GateMode::ObserveOnly,
                withdraw_key: None,
                run: None,
            },
        ),
    );
    // A key as a caller makes one: 32 bytes, base64url. This one is not
    // random, so that the examples stay the same.
    let withdraw_key = latch_proto::encoding::b64_encode(&[7u8; 32]);
    out.line(
        "local/request-gate-withdraw-key.json",
        &request(
            "2",
            Operation::Gate {
                agent: agent.clone(),
                action: action_input.clone(),
                capabilities: Capabilities {
                    can_block: true,
                    can_steer: true,
                    can_edit_args: false,
                    can_cancel: false,
                },
                diff: None,
                max_wait_ms: Some(55_000),
                mode: Default::default(),
                withdraw_key: Some(withdraw_key.clone()),
                run: None,
            },
        ),
    );
    out.line(
        "local/request-gate.json",
        &request(
            "2",
            Operation::Gate {
                agent: agent.clone(),
                action: action_input,
                capabilities: Capabilities {
                    can_block: true,
                    can_steer: true,
                    can_edit_args: false,
                    can_cancel: false,
                },
                diff: None,
                max_wait_ms: Some(55_000),
                mode: Default::default(),
                withdraw_key: None,
                run: None,
            },
        ),
    );
    out.line(
        "local/request-notify-run-complete.json",
        &request(
            "3",
            Operation::Notify {
                agent: agent.clone(),
                notice: Notice::RunComplete {
                    summary: RunSummary { outcome: "completed".into(), message: None, duration_ms: Some(184_000) },
                },
                capabilities: Default::default(),
                run: None,
            },
        ),
    );
    out.line(
        "local/request-notify-loop-detected.json",
        &request(
            "4",
            Operation::Notify {
                agent: agent.clone(),
                notice: Notice::LoopDetected {
                    info: LoopInfo {
                        kind: LoopKind::Hang,
                        detail: "No output for 10 minutes.".into(),
                        repeat_count: None,
                    },
                },
                // This adapter can stop the run and pass text to the agent.
                capabilities: Capabilities { can_steer: true, can_cancel: true, ..Capabilities::default() },
                run: None,
            },
        ),
    );
    out.line(
        "local/request-notify-attention.json",
        &request(
            "5",
            Operation::Notify {
                agent: agent.clone(),
                notice: Notice::Attention { message: "Waiting for input.".into() },
                capabilities: Default::default(),
                run: None,
            },
        ),
    );
    // What a run does. `followed` says that the end of it will be reported
    // too.
    let run = RunRef { turn_id: Some("turn_example_1".into()), followed: true };
    for (name, report) in [
        ("turn-started", RunReport::TurnStarted),
        ("question-shown", RunReport::QuestionShown { answered_by: AnswerSign::StepEnd }),
        ("turn-ended", RunReport::TurnEnded { how: TurnEnd::Interrupted, still_working: Some(Vec::new()) }),
    ] {
        out.line(
            &format!("local/request-run-{name}.json"),
            &request("16", Operation::Run { agent: agent.clone(), run: run.clone(), report }),
        );
    }
    out.line("local/request-status.json", &request("6", Operation::Status));
    out.line("local/request-away.json", &request("7", Operation::Away { mode: AwayMode::Auto, duration_ms: None }));
    out.line(
        "local/request-away-for.json",
        &request("7", Operation::Away { mode: AwayMode::On, duration_ms: Some(7_200_000) }),
    );
    out.line(
        "local/request-withdraw.json",
        &request("15", Operation::Withdraw { event_id: Some(fixtures::event_id()), withdraw_key: None }),
    );
    out.line(
        "local/request-withdraw-key.json",
        &request("15", Operation::Withdraw { event_id: None, withdraw_key: Some(withdraw_key) }),
    );
    out.line(
        "local/request-resolve.json",
        &request(
            "8",
            Operation::Resolve { event_id: Some(fixtures::event_id()), allow: false, reason: Some("Not now.".into()) },
        ),
    );
    out.line("local/request-pair-start.json", &request("9", Operation::PairStart { referrer: None }));
    out.line("local/request-pair-wait.json", &request("10", Operation::PairWait { slot_id: fixtures::slot_id() }));
    out.line(
        "local/request-pair-confirm.json",
        &request("11", Operation::PairConfirm { slot_id: fixtures::slot_id(), accept: true }),
    );
    out.line("local/request-devices-list.json", &request("12", Operation::DevicesList));
    out.line(
        "local/request-devices-revoke.json",
        &request("13", Operation::DevicesRevoke { device_id: fixtures::device_id() }),
    );
    out.line("local/request-shutdown.json", &request("14", Operation::Shutdown));

    out.line(
        "local/response-hello.json",
        &response(
            "1",
            Outcome::Hello { daemon_version: "0.0.1".into(), local_protocol_version: LOCAL_PROTOCOL_VERSION },
        ),
    );
    out.line(
        "local/response-gate-allow.json",
        &response(
            "2",
            Outcome::Gate {
                outcome: GateOutcome {
                    event_id: Some(fixtures::event_id()),
                    ..GateOutcome::new(Verdict::Allow, DecidedBy::Phone)
                },
            },
        ),
    );
    out.line(
        "local/response-gate-deny.json",
        &response(
            "2",
            Outcome::Gate {
                outcome: GateOutcome {
                    reason: Some("Make the column nullable and add a backfill script.".into()),
                    event_id: Some(fixtures::event_id()),
                    ..GateOutcome::new(Verdict::Deny, DecidedBy::Phone)
                },
            },
        ),
    );
    out.line(
        "local/response-gate-ask.json",
        &response(
            "2",
            Outcome::Gate {
                outcome: GateOutcome {
                    event_id: Some(fixtures::event_id()),
                    ..GateOutcome::new(Verdict::Ask, DecidedBy::Timeout)
                },
            },
        ),
    );
    out.line(
        "local/response-gate-stop-run.json",
        &response(
            "2",
            Outcome::Gate {
                outcome: GateOutcome {
                    reason: Some("The user stopped this run from their phone.".into()),
                    stop_run: true,
                    ..GateOutcome::new(Verdict::Deny, DecidedBy::Phone)
                },
            },
        ),
    );
    out.line(
        "local/response-gate-cannot-block.json",
        &response(
            "2",
            Outcome::Gate {
                outcome: GateOutcome {
                    event_id: Some(fixtures::event_id()),
                    ..GateOutcome::new(Verdict::Ask, DecidedBy::CannotBlock)
                },
            },
        ),
    );
    out.line(
        "local/response-gate-observed.json",
        &response("2", Outcome::Gate { outcome: GateOutcome::new(Verdict::Ask, DecidedBy::Policy) }),
    );
    out.line("local/response-ok.json", &response("7", Outcome::Ok));
    out.line(
        "local/response-status.json",
        &response(
            "6",
            Outcome::Status {
                status: Box::new(DaemonStatus {
                    daemon_version: "0.0.1".into(),
                    workstation_id: fixtures::workstation_id(),
                    relay: fixtures::RELAY_URL.into(),
                    relay_connected: true,
                    relay_disconnect_reason: None,
                    relay_disconnected_since_unix_ms: None,
                    relay_problems: Vec::new(),
                    away_mode: AwayMode::On,
                    away: true,
                    away_reason: AwayReason::ManualOn,
                    away_until_unix_ms: Some(fixtures::ISSUED_AT + 7_200_000),
                    quota: Some(QuotaStatus {
                        used: 42,
                        limit: Some(1000),
                        resets_at_unix_ms: fixtures::ISSUED_AT + 86_400_000,
                    }),
                    config_problem: None,
                    devices: vec![device_summary()],
                    pending: vec![PendingSummary {
                        event_id: fixtures::event_id(),
                        harness: "example-harness".into(),
                        tool: action.tool.clone(),
                        command: action.command.clone(),
                        risk_level: RiskLevel::High,
                        expires_at_unix_ms: fixtures::EXPIRES_AT,
                        repository: Some("billing-service".into()),
                        cwd: action.cwd.clone(),
                    }],
                    agents: Some(CardState {
                        said_at_unix_ms: fixtures::ISSUED_AT,
                        work: CardWork::WaitingForYou {
                            pending_count: 1,
                            first_expires_at_unix_ms: fixtures::EXPIRES_AT,
                            running_count: 2,
                            work_began_at_unix_ms: fixtures::ISSUED_AT - 600_000,
                            question: CardQuestion::NotHere,
                        },
                    }),
                    not_followed: Vec::new(),
                }),
            },
        ),
    );
    out.line(
        "local/response-status-trouble.json",
        &response(
            "6",
            Outcome::Status {
                status: Box::new(DaemonStatus {
                    daemon_version: "0.0.1".into(),
                    workstation_id: fixtures::workstation_id(),
                    relay: fixtures::RELAY_URL.into(),
                    relay_connected: false,
                    relay_disconnect_reason: Some(RelayDisconnectReason::Unreachable),
                    relay_disconnected_since_unix_ms: Some(fixtures::ISSUED_AT - 60_000),
                    relay_problems: vec![RelayProblem::BacklogUnfinished],
                    away_mode: AwayMode::Auto,
                    away: false,
                    away_reason: AwayReason::Active,
                    away_until_unix_ms: None,
                    quota: None,
                    config_problem: Some(
                        "config.toml, line 3, column 1: unknown key `ask_treshold`. Until this is fixed, every \
                         action is asked about"
                            .into(),
                    ),
                    devices: vec![DeviceSummary {
                        broken_since_unix_ms: Some(fixtures::ISSUED_AT - 3_600_000),
                        ..device_summary()
                    }],
                    pending: Vec::new(),
                    agents: None,
                    not_followed: vec!["example-harness".into()],
                }),
            },
        ),
    );
    out.line(
        "local/response-pair-started.json",
        &response(
            "9",
            Outcome::PairStarted {
                slot_id: fixtures::slot_id(),
                app_url: pairing.expected.app_url.clone(),
                expires_at_unix_ms: fixtures::ISSUED_AT + 300_000,
            },
        ),
    );
    out.line(
        "local/response-pair-code.json",
        &response(
            "10",
            Outcome::PairCode {
                slot_id: fixtures::slot_id(),
                code: pairing.expected.code.clone(),
                device_label: fixtures::DEVICE_LABEL.into(),
                platform: DevicePlatform::Ios,
                replaces: None,
            },
        ),
    );
    out.line(
        "local/response-pair-done.json",
        &response("11", Outcome::PairDone { device: device_summary(), replaced_device_id: None }),
    );
    out.line("local/response-devices.json", &response("12", Outcome::Devices { devices: vec![device_summary()] }));
    out.line(
        "local/response-error.json",
        &response("13", Outcome::Error { code: LocalErrorCode::NotFound, message: "no such device".into() }),
    );
    out.line(
        "local/response-error-not-allowed.json",
        &response(
            "15",
            Outcome::Error {
                code: LocalErrorCode::NotAllowed,
                message: "only the caller that raised this event can take it back: send `withdraw` on the \
                          connection that sent the `gate`, or give the `withdraw_key` that `gate` carried"
                    .into(),
            },
        ),
    );
    out.line(
        "local/response-error-pairing-refused.json",
        &response(
            "11",
            Outcome::Error {
                code: LocalErrorCode::PairingRefused,
                message: "a device with this identifier is already paired".into(),
            },
        ),
    );

    out.0
}
