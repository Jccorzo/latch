//! Making a decision in two steps, with the signature made outside.
//!
//! The decision key lives in the phone's hardware keystore, so this library
//! cannot sign. [`prepare_decision`] builds the decision and returns the
//! bytes to sign; the app signs them in the keystore; [`finish_decision`]
//! checks the signature and only then seals the envelope.

use crate::signature::{p256_signature_der_to_raw, p256_signature_raw_to_der};
use latch_crypto::decision::{check, check_unsigned, DecisionError};
use latch_crypto::keys::random_bytes;
use latch_proto::decision::{
    Decision, DecisionSignature, DiffSide as ProtoDiffSide, GrantScope as ProtoGrantScope,
    LineComment as ProtoLineComment, PatternGrant as ProtoPatternGrant, SignatureAlg, SignedDecision,
    UserPresence as ProtoUserPresence, MAX_COMMENTS, MAX_COMMENTS_TEXT_BYTES, MAX_COMMENT_TEXT_BYTES,
    MAX_GRANT_TTL_SECONDS,
};
use latch_proto::encoding::b64_encode;
use latch_proto::event::Event;
use latch_proto::json_text::JsonText;
use latch_proto::phone::{DecisionRequest, PhoneMessage};
use serde::{Deserialize, Serialize};

use crate::error::{guard, LatchError};
use crate::message::{parse_event, DecisionKind};
use crate::relay::{path_segment, RelayRequest};
use crate::state::PhoneState;

const PREPARED_VERSION: u8 = 1;

/// How the phone made sure its owner took the decision. Report what really
/// happened: this is the app's own statement, it is signed with the
/// decision, and nothing else proves it.
///
/// The workstation takes no decision that says `NotVerified`. It takes a
/// `Revert`, and a decision that lets a high or critical action run, only
/// with `Biometric`; `EventSummary.biometric_decisions` lists those for an
/// event. Every other decision needs `DeviceUnlocked` or more. The rule is
/// `latch_proto::event::required_presence`, the same function the
/// workstation uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum UserPresence {
    /// Nothing was checked: decided from a notification without unlocking.
    NotVerified,
    /// The device was unlocked.
    DeviceUnlocked,
    /// Face, fingerprint or the device passcode was checked for this
    /// decision.
    Biometric,
}

impl UserPresence {
    pub(crate) fn into_proto(self) -> ProtoUserPresence {
        match self {
            UserPresence::NotVerified => ProtoUserPresence::None,
            UserPresence::DeviceUnlocked => ProtoUserPresence::DeviceUnlocked,
            UserPresence::Biometric => ProtoUserPresence::Biometric,
        }
    }
}

/// How far a pattern grant reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum GrantScope {
    /// The agent session that raised the event.
    Session,
    /// Every working tree of the same repository.
    Repository,
    /// The one working tree the action ran in.
    Worktree,
}

impl GrantScope {
    pub(crate) fn into_proto(self) -> ProtoGrantScope {
        match self {
            GrantScope::Session => ProtoGrantScope::Session,
            GrantScope::Repository => ProtoGrantScope::Repository,
            GrantScope::Worktree => ProtoGrantScope::Worktree,
        }
    }

    pub(crate) fn from_proto(scope: ProtoGrantScope) -> Self {
        match scope {
            ProtoGrantScope::Session => GrantScope::Session,
            ProtoGrantScope::Repository => GrantScope::Repository,
            ProtoGrantScope::Worktree => GrantScope::Worktree,
        }
    }
}

/// A temporary rule: matching commands run without asking for a while.
///
/// The workstation proposes grants; the app does not build one. Take a
/// value from `EventSummary.suggested_grants` and pass it back unchanged
/// in `DecisionOptions.pattern_grant`. A grant with any part changed is
/// refused with `InvalidGrant`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PatternGrant {
    /// Command pattern, in the syntax of the workstation's allow rules.
    /// Show it to the user as it is.
    pub pattern: String,
    /// How long the rule lasts, in seconds: from 1 to
    /// [`max_grant_ttl_seconds`], and 900 or less unless the workstation's
    /// owner configured more. Show it to the user.
    pub ttl_seconds: u32,
    /// How far the rule reaches.
    pub scope: GrantScope,
}

/// Which side of a diff a line number counts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum DiffSide {
    /// The file before the change: a removed line, or context counted in
    /// the old file.
    Old,
    /// The file after the change: an added line, or context counted in the
    /// new file.
    New,
}

/// Words for the agent about one line of the event's diff.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct LineComment {
    /// One of `EventSummary.comment_paths`, exactly as given there.
    pub path: String,
    /// The side `line` counts in.
    pub side: DiffSide,
    /// The line in the file on that side. The first line is 1.
    pub line: u32,
    /// The comment: not blank, at most `CommentLimits.max_text_bytes`
    /// bytes of UTF-8, and no control characters but tab and line ends.
    pub text: String,
}

/// The limits on the line comments of one decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CommentLimits {
    /// Most comments in one decision.
    pub max_comments: u32,
    /// Longest text of one comment, in bytes of UTF-8.
    pub max_text_bytes: u32,
    /// Most text in all comments of one decision together, in bytes of
    /// UTF-8.
    pub max_total_text_bytes: u32,
}

/// The limits on line comments. Check them while the user types;
/// `prepare_decision` refuses a decision that is over one.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn comment_limits() -> CommentLimits {
    CommentLimits {
        max_comments: MAX_COMMENTS as u32,
        max_text_bytes: MAX_COMMENT_TEXT_BYTES as u32,
        max_total_text_bytes: MAX_COMMENTS_TEXT_BYTES as u32,
    }
}

/// The parts of a decision besides its kind.
///
/// Each of the three optional fields belongs to the kinds named on it. A
/// kind needs the field it takes, and every other kind must leave it out: a
/// field that is present on the wrong kind is refused, even an empty text.
/// `comments` may be given or left empty on the kinds that take it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct DecisionOptions {
    /// What the app checked before this decision.
    pub user_presence: UserPresence,
    /// Text for the agent, not blank. For `Steer` and `RequestChanges` only.
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub steer_text: Option<String>,
    /// For `ApprovePattern` only: one of `EventSummary.suggested_grants`,
    /// unchanged.
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub pattern_grant: Option<PatternGrant>,
    /// Replacement tool arguments as JSON text: any JSON value except
    /// `null`, which counts as left out. For `EditArgs` only.
    ///
    /// The decision carries exactly this text and the signature covers its
    /// bytes, so write it once and pass it as it is. Text that is not JSON,
    /// that has the same key twice in one object, or that is nested deeper
    /// than 64 levels is refused with `InvalidArgument`.
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub edited_args_json: Option<String>,
    /// Comments on lines of the event's diff, for the agent. For `Steer`
    /// and `RequestChanges` only, next to `steer_text`, which is still
    /// needed. Empty for none. Each must name one of
    /// `EventSummary.comment_paths`; see [`comment_limits`].
    #[cfg_attr(feature = "uniffi", uniffi(default = []))]
    pub comments: Vec<LineComment>,
}

/// The longest lifetime a pattern grant can have, in seconds: eight hours.
/// A workstation suggests less: the lifetime to show is the one in the
/// suggested grant.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn max_grant_ttl_seconds() -> u32 {
    MAX_GRANT_TTL_SECONDS
}

/// A decision that waits for its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PreparedDecision {
    /// Sign exactly these bytes with the decision key: ECDSA over P-256 with
    /// SHA-256. Give the keystore the message, not a hash of it.
    pub signing_input: Vec<u8>,
    /// Hand this back to [`finish_decision`] unchanged. It may be stored with
    /// its signature, as the session state is stored, until that call
    /// (`docs/bindings.md`, "An answer given without a connection").
    /// Without its signature it stays in memory.
    pub prepared: Vec<u8>,
}

/// Which form the signature is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SignatureEncoding {
    /// ASN.1 DER, also called X9.62: a sequence of the two integers. About
    /// 70 to 72 bytes.
    Der,
    /// The two integers side by side, 32 bytes each: `r || s`, 64 bytes.
    /// Also called IEEE P1363.
    Raw,
}

/// A sealed decision.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SealedDecision {
    /// **Store this in place of the state passed in, before sending
    /// `request`.**
    pub new_state: Vec<u8>,
    /// The event this decision answers.
    pub event_id: String,
    /// Tells this decision from any other of this phone. The workstation's
    /// result repeats it (`DecisionRef.decision_nonce`): keep it with the
    /// answer.
    pub decision_nonce: String,
    /// The envelope on its own. `request` already holds it.
    pub envelope: Vec<u8>,
    /// `POST /v1/events/{event_id}/decision`. Sign it with `sign_request`
    /// and send it; the relay answers 204. If no answer comes, send this
    /// same request again with a fresh signature; do not seal the decision a
    /// second time. If the relay refuses it, `parse_error_response` says
    /// whether to send it again. When the user stops the agent or answers
    /// the event again, this request is dropped and not sent again.
    pub request: RelayRequest,
}

/// What travels from [`prepare_decision`] to [`finish_decision`].
#[derive(Serialize, Deserialize)]
struct Prepared {
    v: u8,
    decision: Decision,
    event: Event,
}

/// The binding's error for each way the protocol's check refuses a
/// decision. `prepare_decision` and `finish_decision` both use it, so the
/// two give the same error for the same fault.
fn refusal(error: DecisionError) -> LatchError {
    match error {
        DecisionError::WrongTarget => LatchError::WrongSession,
        DecisionError::BadSignature => LatchError::InvalidSignature,
        // The hashes are copied from the event in `prepare_decision`.
        DecisionError::ActionChanged | DecisionError::FilesChanged => {
            LatchError::InvalidArgument("the prepared decision is damaged")
        }
        DecisionError::Expired => LatchError::EventExpired,
        DecisionError::DecidedBeforeIssued => LatchError::ClockBehind,
        DecisionError::NotAccepted => LatchError::DecisionNotAccepted,
        DecisionError::PresenceRequired => LatchError::PresenceRequired,
        DecisionError::Incomplete => LatchError::DecisionIncomplete,
        DecisionError::UnexpectedField => LatchError::DecisionUnexpectedField,
        DecisionError::InvalidGrant => LatchError::InvalidGrant,
        DecisionError::InvalidComments => LatchError::InvalidComments,
    }
}

/// Builds a decision on an event and returns the bytes to sign.
///
/// The session state is read, not changed: there is no new state to store.
/// Call this before asking the user for a fingerprint or face, so that a
/// decision the workstation would refuse is refused first. The check is the
/// protocol's own (`latch_crypto::decision::check_unsigned`): every rule the
/// workstation applies except the signature.
///
/// - `event_json`: the event as `open_envelope` returned it.
///
/// Errors: `InvalidState`, `InvalidArgument` (the event or the edited
/// arguments are not valid JSON), `WrongSession` (the event is from another
/// workstation), `EventExpired`, `ClockBehind`, `DecisionNotAccepted`,
/// `PresenceRequired`, `DecisionIncomplete`, `DecisionUnexpectedField`,
/// `InvalidGrant`, `InvalidComments`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn prepare_decision(
    state: Vec<u8>,
    event_json: String,
    kind: DecisionKind,
    options: DecisionOptions,
) -> Result<PreparedDecision, LatchError> {
    prepare_decision_at(state, event_json, kind, options, crate::clock::now_unix_ms())
}

/// As [`prepare_decision`], with the time given by the caller instead of
/// read from the system clock: `now_unix_ms` is the device's clock now. It
/// becomes the decision's `decided_at_unix_ms`, and the event's expiry is
/// judged by it.
///
/// [`prepare_decision`] is this call with the system clock. This form is not
/// exported to Swift and Kotlin. It is what the JavaScript binding calls,
/// with the browser's clock: `wasm32-unknown-unknown` has no system clock.
///
/// Errors: as [`prepare_decision`].
pub fn prepare_decision_at(
    state: Vec<u8>,
    event_json: String,
    kind: DecisionKind,
    options: DecisionOptions,
    now_unix_ms: u64,
) -> Result<PreparedDecision, LatchError> {
    guard(|| {
        let state = PhoneState::from_bytes(state)?;
        let event = parse_event(&event_json)?;
        if event.workstation.id != state.session.workstation_id() {
            return Err(LatchError::WrongSession);
        }
        prepare(&state, event, kind, options, now_unix_ms)
    })
}

/// Builds and checks the decision. The one place where a decision is made,
/// from an event the phone opened or from what the card knows of one.
pub(crate) fn prepare(
    state: &PhoneState,
    event: Event,
    kind: DecisionKind,
    options: DecisionOptions,
    now_unix_ms: u64,
) -> Result<PreparedDecision, LatchError> {
    if path_segment(&event.event_id).is_none() {
        return Err(LatchError::InvalidArgument("the event identifier is not valid"));
    }
    let edited_args = match options.edited_args_json {
        None => None,
        // The text is kept as the app wrote it: the decision carries it
        // and the signature covers its bytes. The value `null` is not
        // arguments and counts as left out.
        Some(text) => Some(
            JsonText::new(text).map_err(|_| LatchError::InvalidArgument("the edited arguments are not JSON text"))?,
        )
        .filter(|text| !text.is_null()),
    };
    let decision = Decision {
        event_id: event.event_id.clone(),
        workstation_id: event.workstation.id.clone(),
        device_id: state.session.device_id().to_owned(),
        decision: kind.into_proto(),
        steer_text: options.steer_text,
        pattern_grant: options.pattern_grant.map(|grant| ProtoPatternGrant {
            pattern: grant.pattern,
            ttl_seconds: grant.ttl_seconds,
            scope: grant.scope.into_proto(),
        }),
        edited_args,
        comments: options
            .comments
            .into_iter()
            .map(|comment| ProtoLineComment {
                path: comment.path,
                side: match comment.side {
                    DiffSide::Old => ProtoDiffSide::Old,
                    DiffSide::New => ProtoDiffSide::New,
                },
                line: comment.line,
                text: comment.text,
            })
            .collect(),
        action_sha256: event.integrity.action_sha256,
        pre_image_tree_sha256: event.integrity.pre_image_tree_sha256,
        decided_at_unix_ms: now_unix_ms,
        nonce: random_bytes::<16>().to_vec(),
        user_presence: options.user_presence.into_proto(),
    };
    // Every rule of the workstation's check except the signature.
    check_unsigned(&event, &decision, state.session.device_id(), decision.decided_at_unix_ms).map_err(refusal)?;
    let signing_input = decision.signing_input();
    let prepared =
        serde_json::to_vec(&Prepared { v: PREPARED_VERSION, decision, event }).map_err(|_| LatchError::Internal)?;
    Ok(PreparedDecision { signing_input, prepared })
}

/// Reads a signature in the stated encoding and returns it as DER, the form
/// the protocol carries.
pub(crate) fn signature_to_der(signature: &[u8], encoding: SignatureEncoding) -> Result<Vec<u8>, LatchError> {
    match encoding {
        // Through the raw form and back: what comes out is the one DER
        // encoding, and anything else was refused on the way.
        SignatureEncoding::Der => p256_signature_raw_to_der(&p256_signature_der_to_raw(signature)?),
        SignatureEncoding::Raw => p256_signature_raw_to_der(signature),
    }
}

/// Checks the signature on a prepared decision and seals it.
///
/// - `state`: the session state as stored now, not a copy kept from before
///   the user was asked.
/// - `prepared`: from [`prepare_decision`].
/// - `signature`: what the keystore returned for `signing_input`.
/// - `encoding`: `Der` for iOS `SecKeyCreateSignature` with
///   `ecdsaSignatureMessageX962SHA256` and for Android `SHA256withECDSA`;
///   `Raw` for CryptoKit's `rawRepresentation`.
///
/// Before anything is sealed, the decision goes through the same check the
/// workstation runs, against the decision public key given at pairing. If it
/// fails, the session has not moved and the state passed in is still
/// current.
///
/// Errors: `InvalidState`, `InvalidArgument` (`prepared` is damaged),
/// `InvalidSignature`, `WrongSession` (`state` is another session's),
/// `EventExpired`, `ClockBehind`, `DecisionNotAccepted`,
/// `PresenceRequired`, `DecisionIncomplete`, `DecisionUnexpectedField`,
/// `InvalidGrant`, `TooLarge`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn finish_decision(
    state: Vec<u8>,
    prepared: Vec<u8>,
    signature: Vec<u8>,
    encoding: SignatureEncoding,
) -> Result<SealedDecision, LatchError> {
    finish_decision_at(state, prepared, signature, encoding, crate::clock::now_unix_ms())
}

/// As [`finish_decision`], with the time given by the caller instead of
/// read from the system clock: `now_unix_ms` is the device's clock now, by
/// which the event's expiry is judged once more.
///
/// [`finish_decision`] is this call with the system clock. This form is not
/// exported to Swift and Kotlin. It is what the JavaScript binding calls,
/// with the browser's clock: `wasm32-unknown-unknown` has no system clock.
///
/// Errors: as [`finish_decision`].
pub fn finish_decision_at(
    state: Vec<u8>,
    prepared: Vec<u8>,
    signature: Vec<u8>,
    encoding: SignatureEncoding,
    now_unix_ms: u64,
) -> Result<SealedDecision, LatchError> {
    guard(|| {
        let mut state = PhoneState::from_bytes(state)?;
        let damaged = LatchError::InvalidArgument("the prepared decision is damaged");
        let prepared: Prepared = serde_json::from_slice(&prepared).map_err(|_| damaged)?;
        if prepared.v != PREPARED_VERSION {
            return Err(damaged);
        }
        let Prepared { decision, event, .. } = prepared;
        let event_id = path_segment(&event.event_id).ok_or(damaged)?.to_owned();
        if event.workstation.id != state.session.workstation_id() {
            return Err(LatchError::WrongSession);
        }
        let signed = SignedDecision {
            decision,
            signature: DecisionSignature { alg: SignatureAlg::Es256, sig: signature_to_der(&signature, encoding)? },
        };
        check(&event, &signed, state.session.device_id(), &state.decision_public_key, now_unix_ms).map_err(refusal)?;

        let decision_nonce = b64_encode(&signed.decision.nonce);
        let message = PhoneMessage::Decision { decision: Box::new(signed) };
        let plaintext = serde_json::to_vec(&message).map_err(|_| LatchError::Internal)?;
        let envelope = state.session.seal(&plaintext)?;
        state.advance();
        let body =
            serde_json::to_vec(&DecisionRequest { ciphertext: envelope.clone() }).map_err(|_| LatchError::Internal)?;
        Ok(SealedDecision {
            new_state: state.to_bytes(),
            request: RelayRequest { method: "POST".into(), path: format!("/v1/events/{event_id}/decision"), body },
            event_id,
            decision_nonce,
            envelope,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DER signature can be 64 bytes long, the length of a raw one. The
    /// encoding is therefore stated by the caller and never guessed.
    #[test]
    fn raw_and_der_are_not_interchangeable() {
        let mut raw = [0u8; 64];
        raw[31] = 1;
        raw[63] = 2;
        let der = signature_to_der(&raw, SignatureEncoding::Raw).unwrap();
        assert_eq!(der, [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
        assert_eq!(signature_to_der(&der, SignatureEncoding::Der).unwrap(), der);
        assert_eq!(signature_to_der(&der, SignatureEncoding::Raw), Err(LatchError::InvalidSignature));
        assert_eq!(signature_to_der(&raw, SignatureEncoding::Der), Err(LatchError::InvalidSignature));
    }

    #[test]
    fn malformed_signatures_are_refused() {
        // Zero is not a valid integer of a signature.
        assert_eq!(signature_to_der(&[0u8; 64], SignatureEncoding::Raw), Err(LatchError::InvalidSignature));
        // An integer at or above the group order.
        assert_eq!(signature_to_der(&[0xff; 64], SignatureEncoding::Raw), Err(LatchError::InvalidSignature));
        for len in [0, 63, 65] {
            assert_eq!(signature_to_der(&vec![1u8; len], SignatureEncoding::Raw), Err(LatchError::InvalidSignature));
        }
        // DER with bytes after the end, and DER cut short.
        let good = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let mut trailing = good.to_vec();
        trailing.push(0);
        assert_eq!(signature_to_der(&trailing, SignatureEncoding::Der), Err(LatchError::InvalidSignature));
        assert_eq!(signature_to_der(&good[..7], SignatureEncoding::Der), Err(LatchError::InvalidSignature));
        assert_eq!(signature_to_der(&[], SignatureEncoding::Der), Err(LatchError::InvalidSignature));
    }
}
