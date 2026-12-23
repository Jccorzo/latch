//! Opening envelopes from the workstation, and the typed view of an event.
//!
//! An event crosses the boundary twice over: as JSON text, and as an
//! [`EventSummary`]. The JSON is the event exactly as this library read it,
//! written out again from the checked type, so the app can show any field
//! without a second hand-written model. The summary holds the fields the
//! app's logic depends on, as real types, so that logic does not parse
//! strings.

use latch_proto::decision::DecisionKind as ProtoDecisionKind;
use latch_proto::event::{Event, EventType as ProtoEventType, RiskLevel as ProtoRiskLevel};
use latch_proto::phone::{RefusalReason as ProtoRefusalReason, WorkstationMessage};
use zeroize::Zeroizing;

use crate::decision::{GrantScope, PatternGrant};
use crate::error::{guard, LatchError};
use crate::relay::{path_segment, RelayRequest};
use crate::state::PhoneState;

/// What an event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum EventType {
    /// A tool call needs a decision.
    ApprovalRequest,
    /// A diff is ready for review.
    DiffReview,
    /// The loop, hang or burn detector fired.
    LoopDetected,
    /// The agent stopped. Takes no decision.
    RunComplete,
    /// An earlier event was decided elsewhere. Takes no decision.
    EventResolved,
    /// The agent needs its user: it waits for input or has something to
    /// say. Takes no decision. The text is `attention.message` in the
    /// event's JSON.
    Attention,
    /// A type this version does not know. Takes no decision. Show it as an
    /// event this version of the app cannot show; the type's text is
    /// `event_type` in the event's JSON.
    Unknown,
}

/// How risky the pending action is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum RiskLevel {
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High. A decision that lets the action run needs biometrics.
    High,
    /// Critical. A decision that lets the action run needs biometrics.
    Critical,
    /// A level this version does not know. It counts as above critical:
    /// show it as the most dangerous case. The level's text is
    /// `action.risk_level` in the event's JSON.
    Unknown,
}

/// What the user can answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum DecisionKind {
    /// Let the action run, or accept the diff. On an event that is
    /// `acknowledge_only` it means "seen".
    Approve,
    /// Approve, and allow matching actions for a limited time. Needs a
    /// pattern grant.
    ApprovePattern,
    /// Block the action. Carries no text; a denial with a message for the
    /// agent is `Steer`.
    Deny,
    /// Deny, and return text to the agent. Needs steer text.
    Steer,
    /// Approve with changed tool arguments. Needs edited arguments.
    EditArgs,
    /// Needs steer text.
    RequestChanges,
    /// Undo the diff.
    Revert,
    /// Hold the agent.
    Pause,
    /// Stop the agent.
    Kill,
    /// Let the agent go on.
    Continue,
}

impl DecisionKind {
    pub(crate) fn from_proto(kind: ProtoDecisionKind) -> Self {
        match kind {
            ProtoDecisionKind::Approve => DecisionKind::Approve,
            ProtoDecisionKind::ApprovePattern => DecisionKind::ApprovePattern,
            ProtoDecisionKind::Deny => DecisionKind::Deny,
            ProtoDecisionKind::Steer => DecisionKind::Steer,
            ProtoDecisionKind::EditArgs => DecisionKind::EditArgs,
            ProtoDecisionKind::RequestChanges => DecisionKind::RequestChanges,
            ProtoDecisionKind::Revert => DecisionKind::Revert,
            ProtoDecisionKind::Pause => DecisionKind::Pause,
            ProtoDecisionKind::Kill => DecisionKind::Kill,
            ProtoDecisionKind::Continue => DecisionKind::Continue,
        }
    }

    pub(crate) fn into_proto(self) -> ProtoDecisionKind {
        match self {
            DecisionKind::Approve => ProtoDecisionKind::Approve,
            DecisionKind::ApprovePattern => ProtoDecisionKind::ApprovePattern,
            DecisionKind::Deny => ProtoDecisionKind::Deny,
            DecisionKind::Steer => ProtoDecisionKind::Steer,
            DecisionKind::EditArgs => ProtoDecisionKind::EditArgs,
            DecisionKind::RequestChanges => ProtoDecisionKind::RequestChanges,
            DecisionKind::Revert => ProtoDecisionKind::Revert,
            DecisionKind::Pause => ProtoDecisionKind::Pause,
            DecisionKind::Kill => ProtoDecisionKind::Kill,
            DecisionKind::Continue => ProtoDecisionKind::Continue,
        }
    }
}

/// A diff stored encrypted on the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct BlobSummary {
    /// The blob's identifier on the relay.
    pub blob_id: String,
    /// Size the event states, in bytes.
    pub size: u64,
    /// The request that downloads it. Sign it, send it, and give the answer
    /// to `open_blob` together with the event.
    pub request: RelayRequest,
}

/// The fields of an event that the app's logic depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct EventSummary {
    /// The event's identifier.
    pub event_id: String,
    /// What the event is about.
    pub event_type: EventType,
    /// The workstation that sent the event. Always the session's own.
    pub workstation_id: String,
    /// The workstation's name for itself.
    pub workstation_label: String,
    /// Risk of the pending action; `Low` when the event has none.
    pub risk_level: RiskLevel,
    /// The decisions the workstation will take for this event. Offer only
    /// these. Empty for an event that only informs.
    pub accepted_decisions: Vec<DecisionKind>,
    /// True for an approval request whose agent cannot be held back: the
    /// action does not wait for an answer. The event is a notice. The one
    /// decision it accepts is `Approve`, which then means "seen" and lets
    /// nothing run. Show it as something to acknowledge, not as something
    /// to approve or deny.
    pub acknowledge_only: bool,
    /// Those of `accepted_decisions` that must carry
    /// `UserPresence.Biometric`: `Revert`, and the ones that let a high or
    /// critical action run. An event that names no risk counts as high
    /// here. Every other accepted decision needs `DeviceUnlocked` or more.
    pub biometric_decisions: Vec<DecisionKind>,
    /// True when the workstation scrubbed what the event shows: a secret
    /// replaced by a marker, long text cut, or a part left out. Say so next
    /// to the event. The hashes in the event are over the real action and
    /// files, never over what is shown: do not compute a hash from the
    /// event's JSON and compare.
    pub redacted: bool,
    /// When the workstation sent the event.
    pub issued_at_unix_ms: u64,
    /// After this time, by the workstation's clock, no decision is taken.
    pub expires_at_unix_ms: u64,
    /// For `EventResolved`: the event that was decided elsewhere.
    pub resolves_event_id: Option<String>,
    /// The event's diff, when it is too large to travel inside the event.
    pub blob: Option<BlobSummary>,
    /// The grants the user may give with `ApprovePattern`, narrowest
    /// first. Pass the chosen one back unchanged in
    /// `DecisionOptions.pattern_grant`. Empty when the workstation offers
    /// none; `accepted_decisions` then has no `ApprovePattern`, and the app
    /// shows no "allow similar" button.
    pub suggested_grants: Vec<PatternGrant>,
    /// Those of `accepted_decisions` that may carry line comments. Empty
    /// when the event has no path to comment on.
    pub comment_decisions: Vec<DecisionKind>,
    /// The files of the event's diff that a line comment may name, each
    /// exactly as `LineComment.path` must give it. Empty when the event
    /// has no diff or lists no paths: offer no line comments then. To let
    /// the user comment on a file of the patch, match the file's header to
    /// one of these; a file that matches none takes no comments.
    pub comment_paths: Vec<String>,
}

/// Builds the summary, or says why this library will not handle the event.
pub(crate) fn summarize(event: &Event) -> Result<EventSummary, &'static str> {
    // Identifiers end up in request paths.
    if path_segment(&event.event_id).is_none() {
        return Err("the event identifier is not valid");
    }
    let blob = match event.diff_summary.as_ref().and_then(|d| d.external_blob.as_ref()) {
        None => None,
        Some(blob) => {
            let id = path_segment(&blob.blob_id).ok_or("the blob identifier is not valid")?;
            Some(BlobSummary {
                blob_id: blob.blob_id.clone(),
                size: blob.size,
                request: RelayRequest { method: "GET".into(), path: format!("/v1/blobs/{id}"), body: Vec::new() },
            })
        }
    };
    let accepted = event.accepted_decisions();
    let biometric: Vec<DecisionKind> = accepted
        .iter()
        .filter(|kind| event.requires_biometric(**kind))
        .map(|kind| DecisionKind::from_proto(*kind))
        .collect();
    // Exactly the paths the decision check accepts.
    let comment_paths: Vec<String> = event.comment_paths().into_iter().map(str::to_owned).collect();
    let comment_decisions: Vec<DecisionKind> = accepted
        .iter()
        .filter(|kind| kind.takes_comments() && !comment_paths.is_empty())
        .map(|kind| DecisionKind::from_proto(*kind))
        .collect();
    let suggested_grants = event
        .grant_suggestions()
        .into_iter()
        .map(|grant| PatternGrant {
            pattern: grant.pattern.clone(),
            ttl_seconds: grant.ttl_seconds,
            scope: GrantScope::from_proto(grant.scope),
        })
        .collect();
    Ok(EventSummary {
        suggested_grants,
        comment_decisions,
        comment_paths,
        event_id: event.event_id.clone(),
        event_type: match event.event_type {
            ProtoEventType::ApprovalRequest => EventType::ApprovalRequest,
            ProtoEventType::DiffReview => EventType::DiffReview,
            ProtoEventType::LoopDetected => EventType::LoopDetected,
            ProtoEventType::RunComplete => EventType::RunComplete,
            ProtoEventType::EventResolved => EventType::EventResolved,
            ProtoEventType::Attention => EventType::Attention,
            ProtoEventType::Unknown(_) => EventType::Unknown,
        },
        workstation_id: event.workstation.id.clone(),
        workstation_label: event.workstation.label.clone(),
        risk_level: match event.risk_level() {
            ProtoRiskLevel::Low => RiskLevel::Low,
            ProtoRiskLevel::Medium => RiskLevel::Medium,
            ProtoRiskLevel::High => RiskLevel::High,
            ProtoRiskLevel::Critical => RiskLevel::Critical,
            ProtoRiskLevel::Unknown(_) => RiskLevel::Unknown,
        },
        accepted_decisions: accepted.into_iter().map(DecisionKind::from_proto).collect(),
        acknowledge_only: event.is_acknowledge_only(),
        biometric_decisions: biometric,
        redacted: event.redacted || event.action.as_ref().is_some_and(|action| action.redacted),
        issued_at_unix_ms: event.integrity.issued_at_unix_ms,
        expires_at_unix_ms: event.integrity.expires_at_unix_ms,
        resolves_event_id: event.resolves_event_id.clone(),
        blob,
    })
}

/// Reads event JSON that an earlier call returned.
pub(crate) fn parse_event(event_json: &str) -> Result<Event, LatchError> {
    serde_json::from_str(event_json).map_err(|_| LatchError::InvalidArgument("the text is not an event"))
}

/// Builds the summary of an event from its JSON, for an event the app
/// stored earlier.
///
/// Errors: `InvalidArgument` (the text is not an event this library reads).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn event_summary(event_json: String) -> Result<EventSummary, LatchError> {
    guard(|| summarize(&parse_event(&event_json)?).map_err(LatchError::InvalidArgument))
}

/// Why the workstation refused a decision this phone sent. The values are
/// the protocol's; see `docs/protocol/04-decisions.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum RefusalReason {
    /// The decision names another event, workstation or device.
    WrongTarget,
    /// The signature does not verify under the key for the decision's user
    /// presence.
    BadSignature,
    /// The action the workstation holds is not the one the decision was
    /// signed over.
    ActionChanged,
    /// The files changed since the event was made.
    FilesChanged,
    /// The decision arrived after the event's time to answer.
    Expired,
    /// The event does not take this kind of decision.
    NotAccepted,
    /// The decision needed a biometric check and did not carry one.
    PresenceRequired,
    /// The decision lacks a field its kind needs.
    Incomplete,
    /// The decision carries a field its kind does not take.
    UnexpectedField,
    /// The pattern grant is not one the event suggested, or is outside
    /// the limits.
    InvalidGrant,
    /// A line comment is not about the event's diff, or the comments are
    /// over a limit.
    InvalidComments,
}

impl RefusalReason {
    fn from_proto(reason: ProtoRefusalReason) -> Self {
        match reason {
            ProtoRefusalReason::WrongTarget => RefusalReason::WrongTarget,
            ProtoRefusalReason::BadSignature => RefusalReason::BadSignature,
            ProtoRefusalReason::ActionChanged => RefusalReason::ActionChanged,
            ProtoRefusalReason::FilesChanged => RefusalReason::FilesChanged,
            ProtoRefusalReason::Expired => RefusalReason::Expired,
            ProtoRefusalReason::NotAccepted => RefusalReason::NotAccepted,
            ProtoRefusalReason::PresenceRequired => RefusalReason::PresenceRequired,
            ProtoRefusalReason::Incomplete => RefusalReason::Incomplete,
            ProtoRefusalReason::UnexpectedField => RefusalReason::UnexpectedField,
            ProtoRefusalReason::InvalidGrant => RefusalReason::InvalidGrant,
            ProtoRefusalReason::InvalidComments => RefusalReason::InvalidComments,
        }
    }
}

/// What an envelope held.
// One value is made per envelope and handed straight to the caller, so the
// size difference between the cases costs nothing worth a `Box`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum IncomingMessage {
    /// The workstation accepted the pairing. The first message of a session.
    Paired {
        /// The session's workstation.
        workstation_id: String,
        /// The workstation's name for itself.
        workstation_label: String,
    },
    /// An event.
    Event {
        /// The fields the app's logic depends on.
        summary: EventSummary,
        /// The whole event as JSON, in the protocol's event schema.
        event_json: String,
    },
    /// The workstation refused a decision this phone sent. The event still
    /// waits: show it as unanswered again, with the reason, so the user does
    /// not believe the decision counted.
    DecisionRefused {
        /// The event the refused decision was for.
        event_id: String,
        /// Why it was refused.
        reason: RefusalReason,
    },
    /// The envelope was authentic, but this version of the library cannot
    /// use what was inside. The session moved all the same: store
    /// `new_state`, then ignore the message.
    Unsupported {
        /// A fixed English sentence for logs.
        reason: String,
    },
}

/// The result of opening an envelope.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct OpenedEnvelope {
    /// **Store this in place of the state passed in, before using
    /// `message`.**
    pub new_state: Vec<u8>,
    /// What the envelope held.
    pub message: IncomingMessage,
}

fn read_message(plaintext: &[u8], workstation_id: &str) -> IncomingMessage {
    let unsupported = |reason: &str| IncomingMessage::Unsupported { reason: reason.to_owned() };
    match serde_json::from_slice::<WorkstationMessage>(plaintext) {
        Err(_) => unsupported("the message is not one this version reads"),
        // A newer workstation may send message types this version does not
        // know. The session has moved on; the app ignores the message.
        Ok(WorkstationMessage::Unknown(_)) => unsupported("the message is of a type this version does not know"),
        Ok(WorkstationMessage::Paired { workstation_id: id, workstation_label }) => {
            if id != workstation_id {
                return unsupported("the message names another workstation");
            }
            IncomingMessage::Paired { workstation_id: id, workstation_label }
        }
        Ok(WorkstationMessage::Event { event }) => {
            if event.workstation.id != workstation_id {
                return unsupported("the message names another workstation");
            }
            match (summarize(&event), serde_json::to_string(&event)) {
                (Ok(summary), Ok(event_json)) => IncomingMessage::Event { summary, event_json },
                (Err(reason), _) => unsupported(reason),
                (_, Err(_)) => unsupported("the event could not be written as JSON"),
            }
        }
        Ok(WorkstationMessage::DecisionRefused { event_id, reason }) => {
            if path_segment(&event_id).is_none() {
                return unsupported("the event identifier is not valid");
            }
            IncomingMessage::DecisionRefused { event_id, reason: RefusalReason::from_proto(reason) }
        }
    }
}

/// Opens one envelope from the workstation.
///
/// Every message from the workstation is signed by the workstation's
/// identity key, the one in the pairing link. This call verifies that
/// signature before it reads the message and before the session moves, so a
/// message it returns is one the workstation sent, for this place in this
/// session. `ForgedMessage` means the envelope decrypted and the signature
/// is missing or wrong: show nothing from it and report a possible attack.
///
/// On success the session has moved: store `new_state` before doing
/// anything with the message. On an error the session has not moved: keep
/// the state you have. An envelope that fails will fail every time, so do
/// not ask the relay for it again.
///
/// Two errors mean that this phone cannot use the session the envelope
/// names: `UnknownSession` and `TooFarAhead`. For those, pass the same
/// envelope to [`crate::session_broken_request`], which says whether to tell
/// the workstation.
///
/// Errors: `InvalidState`, `MalformedEnvelope`, `WrongSession`,
/// `UnknownSession`, `AuthenticationFailed`, `ForgedMessage`, `Replay`,
/// `TooOld`, `TooFarAhead`, `TooLarge`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn open_envelope(state: Vec<u8>, envelope: Vec<u8>) -> Result<OpenedEnvelope, LatchError> {
    guard(|| {
        let mut state = PhoneState::from_bytes(state)?;
        let identity_key = state.workstation_identity_key;
        let plaintext = Zeroizing::new(state.session.open_signed(&envelope, &identity_key)?);
        state.advance();
        let message = read_message(&plaintext, state.session.workstation_id());
        Ok(OpenedEnvelope { new_state: state.to_bytes(), message })
    })
}
