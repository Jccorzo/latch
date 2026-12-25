//! Vectors for values a reader does not know: one for each open
//! enumeration, which a reader must keep, and the cases that stay refused.

use latch_proto::command::{CommandOutcome, CommandRefusal};
use latch_proto::decision::{DecisionKind, UserPresence};
use latch_proto::event::{Event, EventType, InlineHunks, RiskLevel};
use latch_proto::pairing::{DeviceDescription, DevicePlatform};
use latch_proto::phone::{
    DecisionOutcome, DeviceEventsResponse, EndedBy, EntryType, ErrorBody, PhoneMessage, QueuedEvent, RefusalReason,
    WorkstationMessage,
};
use latch_proto::relay::{DeliveryKind, ErrorCode, RelayFrame, WorkstationFrame};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::fixtures;

/// Contents of `vectors/unknown-values.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// The risk levels from lowest to highest, ending with one this version
    /// does not know. A reader MUST order them this way.
    pub risk_order: Vec<String>,
    /// JSON texts with a value the reader does not know.
    pub cases: Vec<UnknownCase>,
}

/// What a reader does with a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    /// The text MUST be read without error, and writing what was read MUST
    /// give the same JSON value.
    Kept,
    /// The text MUST be refused as a whole.
    Refused,
}

/// The type a case is read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadAs {
    /// An event (`schemas/event.json`).
    Event,
    /// A device description (`schemas/device-description.json`).
    DeviceDescription,
    /// The body of a refused phone request (`schemas/error-body.json`).
    ErrorBody,
    /// A frame from the relay (`schemas/relay-frame.json`).
    RelayFrame,
    /// A frame from a workstation (`schemas/workstation-frame.json`).
    WorkstationFrame,
    /// The answer to the events request
    /// (`schemas/device-events-response.json`).
    DeviceEventsResponse,
    /// The plaintext of an envelope from a workstation.
    WorkstationMessage,
    /// The plaintext of an envelope from a phone.
    PhoneMessage,
}

/// One case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownCase {
    /// Short name.
    pub name: String,
    /// The enumeration and the field that holds the value.
    pub enumeration: String,
    /// The value this version does not know.
    pub unknown_value: String,
    /// What a reader does with the value.
    pub reader: String,
    /// The type the text is read as.
    pub read_as: ReadAs,
    /// What MUST happen.
    pub expect: Expect,
    /// The JSON text.
    pub input: String,
}

const UNKNOWN_EVENT_TYPE: &str = "BUDGET_WARNING";
const UNKNOWN_RISK_LEVEL: &str = "CATASTROPHIC";
const UNKNOWN_ENCODING: &str = "zstd";
const UNKNOWN_PLATFORM: &str = "visionos";
const UNKNOWN_ERROR_CODE: &str = "maintenance";
const UNKNOWN_DECISION_KIND: &str = "APPROVE_FOREVER";
const UNKNOWN_COMMAND: &str = "REWIND";
const UNKNOWN_ENTRY_TYPE: &str = "receipt";
const UNKNOWN_DECISION_OUTCOME: &str = "held_for_review";
const UNKNOWN_COMMAND_OUTCOME: &str = "paused";
const UNKNOWN_REASON: &str = "second_person_needed";

fn text<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("a fixture serialises")
}

fn case(
    name: &str,
    enumeration: &str,
    unknown: &str,
    reader: &str,
    read_as: ReadAs,
    expect: Expect,
    input: String,
) -> UnknownCase {
    UnknownCase {
        name: name.into(),
        enumeration: enumeration.into(),
        unknown_value: unknown.into(),
        reader: reader.into(),
        read_as,
        expect,
        input,
    }
}

fn risky_event() -> Event {
    let mut event = fixtures::approval_event(RiskLevel::Unknown(UNKNOWN_RISK_LEVEL.into()));
    event.event_id = fixtures::id(latch_proto::ids::EVENT_PREFIX, 16);
    event
}

fn encoded_event() -> Event {
    let mut event = fixtures::diff_event_inline();
    event.event_id = fixtures::id(latch_proto::ids::EVENT_PREFIX, 17);
    let hunks = event.diff_summary.as_mut().and_then(|d| d.inline_hunks.as_mut()).expect("the fixture has a patch");
    // As a later version might write it, with a member of its own.
    let later = serde_json::json!({ "encoding": UNKNOWN_ENCODING, "data": "AAEC" });
    *hunks = serde_json::from_value::<InlineHunks>(later).expect("an unknown encoding is read");
    event
}

/// A decision message as a phone sends it, with its kind replaced by one
/// no version has. Nothing else is wrong with its form.
fn decision_of_unknown_kind() -> String {
    let event = fixtures::approval_event(RiskLevel::Medium);
    let decision = fixtures::decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    let signed = fixtures::decision_key().sign(decision);
    let mut value = serde_json::to_value(PhoneMessage::Decision { decision: Box::new(signed) })
        .expect("a decision message serialises");
    assert_eq!(value["decision"]["decision"], DecisionKind::Approve.as_wire());
    value["decision"]["decision"] = UNKNOWN_DECISION_KIND.into();
    text(&value)
}

/// A command message as a phone sends it, with a command no version has.
fn command_of_unknown_kind() -> String {
    let signed = fixtures::decision_key().sign_command(super::command::stop());
    let mut value = serde_json::to_value(PhoneMessage::Command { command: Box::new(signed) })
        .expect("a command message serialises");
    assert_eq!(value["command"]["command"], "STOP");
    value["command"]["command"] = UNKNOWN_COMMAND.into();
    text(&value)
}

/// Builds the file.
pub fn generate() -> UnknownFile {
    use Expect::{Kept, Refused};
    let cases = vec![
        case(
            "event_type",
            "EventType, in `event.event_type`",
            UNKNOWN_EVENT_TYPE,
            "The event is read. It accepts no decision. A phone shows it as an event its version cannot show.",
            ReadAs::Event,
            Kept,
            text(&fixtures::unknown_event(UNKNOWN_EVENT_TYPE)),
        ),
        case(
            "risk_level",
            "RiskLevel, in `event.action.risk_level`",
            UNKNOWN_RISK_LEVEL,
            "The event is read. The level counts as above CRITICAL wherever levels are compared: a decision that \
             lets the action run needs `biometric`, and a phone shows the action as the most dangerous kind.",
            ReadAs::Event,
            Kept,
            text(&risky_event()),
        ),
        case(
            "hunk_encoding",
            "HunkEncoding, in `event.diff_summary.inline_hunks.encoding`",
            UNKNOWN_ENCODING,
            "The event is read, and the object is kept as it is. A phone shows the diff summary and says that it \
             cannot show the patch.",
            ReadAs::Event,
            Kept,
            text(&encoded_event()),
        ),
        case(
            "device_platform",
            "DevicePlatform, in `platform` of a device description",
            UNKNOWN_PLATFORM,
            "The description is read and the pairing goes on. The platform is shown as its text.",
            ReadAs::DeviceDescription,
            Kept,
            text(&DeviceDescription {
                platform: DevicePlatform::Unknown(UNKNOWN_PLATFORM.into()),
                ..fixtures::device_description()
            }),
        ),
        case(
            "error_code_in_a_frame",
            "ErrorCode, in `code` of an `error` frame",
            UNKNOWN_ERROR_CODE,
            "The frame is read. What `reference` names was refused, and nothing is assumed about why: the \
             workstation does not treat it as \"later\".",
            ReadAs::RelayFrame,
            Kept,
            text(&RelayFrame::Error {
                code: ErrorCode::Unknown(UNKNOWN_ERROR_CODE.into()),
                message: "The relay is being moved. Try again in a minute.".into(),
                reference: Some(fixtures::event_id()),
            }),
        ),
        case(
            "error_code_in_a_body",
            "ErrorCode, in `code` of the body of a refused phone request",
            UNKNOWN_ERROR_CODE,
            "The body is read. The phone goes by the HTTP status of the answer, as when there is no body.",
            ReadAs::ErrorBody,
            Kept,
            text(&ErrorBody {
                code: ErrorCode::Unknown(UNKNOWN_ERROR_CODE.into()),
                message: "The relay is being moved. Try again in a minute.".into(),
            }),
        ),
        case(
            "relay_frame",
            "RelayFrame, in `type` of a frame from the relay",
            "maintenance.notice",
            "The workstation ignores the frame, notes it in its log and keeps the connection.",
            ReadAs::RelayFrame,
            Kept,
            r#"{"type":"maintenance.notice","starts_at_unix_ms":1800000600000,"regions":["eu","us"]}"#.into(),
        ),
        case(
            "workstation_frame",
            "WorkstationFrame, in `type` of a frame from a workstation",
            "presence.update",
            "The relay does not act on the frame and keeps the connection. It answers with an `error` frame of \
             code `bad_request`.",
            ReadAs::WorkstationFrame,
            Kept,
            r#"{"type":"presence.update","away":true,"since_unix_ms":1800000000000}"#.into(),
        ),
        case(
            "workstation_message",
            "WorkstationMessage, in `type` of the plaintext of an envelope to a phone",
            "settings_changed",
            "The phone ignores the message. The envelope was opened, so the session has advanced.",
            ReadAs::WorkstationMessage,
            Kept,
            r#"{"type":"settings_changed","settings":{"quiet_hours":{"from":22,"to":7}}}"#.into(),
        ),
        case(
            "entry_type",
            "EntryType, in `type` of an entry of the events answer",
            UNKNOWN_ENTRY_TYPE,
            "The phone skips the entry and counts its `seq` as read.",
            ReadAs::DeviceEventsResponse,
            Kept,
            text(&DeviceEventsResponse {
                events: vec![QueuedEvent {
                    seq: 9,
                    entry: EntryType::Unknown(UNKNOWN_ENTRY_TYPE.into()),
                    event_id: fixtures::event_id(),
                    message_id: None,
                    kind: DeliveryKind::Background,
                    expires_at_unix_ms: fixtures::ISSUED_AT + 60_000,
                    ciphertext: Vec::new(),
                }],
                more: false,
                paired: true,
                pairing_reveal: None,
                session_broken: None,
                live_activity: None,
            }),
        ),
        case(
            "decision_result",
            "DecisionOutcome, RefusalReason and EndedBy, in `outcome`, `reason` and `decided_by` of a \
             `decision_result` message",
            UNKNOWN_DECISION_OUTCOME,
            "The message is read. The phone goes by `event_over`: this event still waits. It says nothing about why.",
            ReadAs::WorkstationMessage,
            Kept,
            text(&WorkstationMessage::DecisionResult {
                event_id: fixtures::event_id(),
                outcome: DecisionOutcome::Unknown(UNKNOWN_DECISION_OUTCOME.into()),
                reason: Some(RefusalReason::Unknown(UNKNOWN_REASON.into())),
                event_over: false,
                decided_by: Some(EndedBy::Unknown("nobody_yet".into())),
                about: None,
            }),
        ),
        case(
            "command_result",
            "CommandOutcome and CommandRefusal, in `outcome` and `reason` of a `command_result` message",
            UNKNOWN_COMMAND_OUTCOME,
            "The message is read. The phone does not say that the agent was stopped.",
            ReadAs::WorkstationMessage,
            Kept,
            text(&WorkstationMessage::CommandResult {
                command_id: fixtures::command_id(),
                outcome: CommandOutcome::Unknown(UNKNOWN_COMMAND_OUTCOME.into()),
                reason: Some(CommandRefusal::Unknown(UNKNOWN_REASON.into())),
                until_unix_ms: None,
            }),
        ),
        case(
            "phone_message",
            "PhoneMessage, in `type` of the plaintext of an envelope to a workstation",
            "stop_request",
            "The workstation ignores the message and notes it in its log. The envelope was opened, so the \
             session has advanced.",
            ReadAs::PhoneMessage,
            Kept,
            r#"{"type":"stop_request","session_id":"sess_42","nonce":"AAECAwQFBgcICQoLDA0ODw"}"#.into(),
        ),
        case(
            "decision_kind",
            "DecisionKind, in `decision.decision.decision` of a `decision` message. A closed enumeration",
            UNKNOWN_DECISION_KIND,
            "The message is refused as a whole. A workstation never acts on a decision of a kind it does not know.",
            ReadAs::PhoneMessage,
            Refused,
            decision_of_unknown_kind(),
        ),
        case(
            "command_kind",
            "CommandKind, in `command.command` of a `command` message. A closed enumeration",
            UNKNOWN_COMMAND,
            "The message is refused as a whole. The workstation carries out nothing, and answers with the reason \
             `unsupported` when it can read the `command_id`.",
            ReadAs::PhoneMessage,
            Refused,
            command_of_unknown_kind(),
        ),
        case(
            "known_type_with_a_missing_field",
            "RelayFrame, a `pong` without its field",
            "pong",
            "The frame is refused. A known type that cannot be read is a broken frame, not an unknown one.",
            ReadAs::RelayFrame,
            Refused,
            r#"{"type":"pong"}"#.into(),
        ),
        case(
            "a_value_that_is_not_text",
            "RiskLevel, in `event.action.risk_level`",
            "5",
            "The event is refused. An unknown value is a text; a number where a text belongs is a broken event.",
            ReadAs::Event,
            Refused,
            text(&risky_event()).replace(&format!("\"{UNKNOWN_RISK_LEVEL}\""), "5"),
        ),
    ];
    UnknownFile {
        description: "Values a reader does not know. One case for each open enumeration, which a reader keeps, and \
                      the cases a reader still refuses."
            .into(),
        notes: vec![
            "The rule is in README.md (Versioning) and 00-conventions.md (Open enumerations).".into(),
            "For a case with `expect: kept`, read `input` as the type `read_as` names. This MUST succeed, and \
             writing what was read MUST give a JSON value equal to `input`."
                .into(),
            "For a case with `expect: refused`, reading MUST fail.".into(),
            "The unknown values here are invented. A later version may give any of them a meaning.".into(),
        ],
        risk_order: vec!["LOW".into(), "MEDIUM".into(), "HIGH".into(), "CRITICAL".into(), UNKNOWN_RISK_LEVEL.into()],
        cases,
    }
}

fn read<T: DeserializeOwned + Serialize>(case: &UnknownCase) -> Result<Option<T>, String> {
    let read: Result<T, _> = serde_json::from_str(&case.input);
    match (case.expect, read) {
        (Expect::Refused, Ok(_)) => Err(format!("{}: read, and must be refused", case.name)),
        (Expect::Refused, Err(_)) => Ok(None),
        (Expect::Kept, Err(e)) => Err(format!("{}: not read: {e}", case.name)),
        (Expect::Kept, Ok(value)) => {
            let written = serde_json::to_value(&value).map_err(|e| e.to_string())?;
            let input: serde_json::Value = serde_json::from_str(&case.input).map_err(|e| e.to_string())?;
            if written != input {
                return Err(format!("{}: written again as {written}", case.name));
            }
            Ok(Some(value))
        }
    }
}

/// Checks a loaded file against `latch-proto`.
pub fn verify(file: &UnknownFile) -> Result<(), String> {
    let fail = |name: &str, what: &str| Err(format!("{name}: {what}"));
    let levels: Vec<RiskLevel> = file
        .risk_order
        .iter()
        .map(|level| serde_json::from_value(serde_json::Value::String(level.clone())).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    if !levels.windows(2).all(|pair| pair[0] < pair[1]) || !matches!(levels.last(), Some(RiskLevel::Unknown(_))) {
        return Err("risk_order: the levels are not in rising order, ending with an unknown one".into());
    }
    for case in &file.cases {
        let name = case.name.as_str();
        match case.read_as {
            ReadAs::Event => {
                let Some(event) = read::<Event>(case)? else { continue };
                if let EventType::Unknown(_) = event.event_type {
                    if !event.accepted_decisions().is_empty() {
                        return fail(name, "an event of an unknown type accepts a decision");
                    }
                }
                if let Some(RiskLevel::Unknown(_)) = event.action.as_ref().map(|a| &a.risk_level) {
                    if event.risk_level() <= RiskLevel::Critical || !event.requires_biometric(DecisionKind::Approve) {
                        return fail(name, "an unknown risk level is not above CRITICAL");
                    }
                }
            }
            ReadAs::DeviceDescription => {
                read::<DeviceDescription>(case)?;
            }
            ReadAs::ErrorBody => match read::<ErrorBody>(case)? {
                None | Some(ErrorBody { code: ErrorCode::Unknown(_), .. }) => {}
                Some(_) => return fail(name, "read as a code this version knows"),
            },
            ReadAs::RelayFrame => match read::<RelayFrame>(case)? {
                None | Some(RelayFrame::Unknown(_)) | Some(RelayFrame::Error { code: ErrorCode::Unknown(_), .. }) => {}
                Some(_) => return fail(name, "read as a frame this version knows"),
            },
            ReadAs::WorkstationFrame => match read::<WorkstationFrame>(case)? {
                None | Some(WorkstationFrame::Unknown(_)) => {}
                Some(_) => return fail(name, "read as a frame this version knows"),
            },
            ReadAs::DeviceEventsResponse => {
                let answer = read::<DeviceEventsResponse>(case)?;
                if answer.is_some_and(|a| a.events.iter().any(|e| !matches!(e.entry, EntryType::Unknown(_)))) {
                    return fail(name, "an entry is read as one this version knows");
                }
            }
            ReadAs::WorkstationMessage => match read::<WorkstationMessage>(case)? {
                None
                | Some(WorkstationMessage::Unknown(_))
                | Some(WorkstationMessage::DecisionResult { outcome: DecisionOutcome::Unknown(_), .. })
                | Some(WorkstationMessage::CommandResult { outcome: CommandOutcome::Unknown(_), .. }) => {}
                Some(_) => return fail(name, "read as a message this version knows"),
            },
            ReadAs::PhoneMessage => match read::<PhoneMessage>(case)? {
                Some(PhoneMessage::Unknown(_)) => {}
                Some(_) => return fail(name, "read as a message this version knows"),
                None => {
                    // The refusal is for the unknown value and nothing
                    // else: with a known kind in its place the text reads.
                    let is_command = case.unknown_value == UNKNOWN_COMMAND;
                    let known = if is_command { "STOP" } else { DecisionKind::Approve.as_wire() };
                    let known = case.input.replace(&case.unknown_value, known);
                    if known == case.input || serde_json::from_str::<PhoneMessage>(&known).is_err() {
                        return fail(name, "refused for another reason than the unknown value");
                    }
                }
            },
        }
    }
    Ok(())
}
