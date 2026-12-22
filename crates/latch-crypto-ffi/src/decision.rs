//! Making a decision in two steps, with the signature made outside.
//!
//! The phone's two signing keys live in its hardware keystore, so this
//! library cannot sign. [`prepare_decision`] builds the decision and returns
//! the bytes to sign and which of the two keys must sign them; the app signs
//! in the keystore; [`finish_decision`] checks the signature and only then
//! seals the envelope.

use latch_crypto::decision::{check, check_unsigned, DecisionError};
use latch_crypto::keys::random_bytes;
use latch_proto::decision::{
    Decision, DecisionSignature, GrantScope as ProtoGrantScope, PatternGrant as ProtoPatternGrant, SignatureAlg,
    SignedDecision, UserPresence as ProtoUserPresence, MAX_GRANT_TTL_SECONDS,
};
use latch_proto::event::Event;
use latch_proto::ids::unix_ms;
use latch_proto::phone::{DecisionRequest, PhoneMessage};
use p256::ecdsa::{DerSignature, Signature};
use serde::{Deserialize, Serialize};

use crate::error::{guard, LatchError};
use crate::message::{parse_event, DecisionKind};
use crate::relay::{path_segment, RelayRequest};
use crate::state::PhoneState;

const PREPARED_VERSION: u8 = 1;

/// How the phone made sure its owner took the decision. The workstation
/// refuses a decision that lets a high or critical action run unless this is
/// `Biometric`. Report what really happened.
///
/// This value also chooses the signing key: a `Biometric` decision must be
/// signed with the presence key, which the keystore releases only after a
/// biometric check, and every other decision with the decision key. So a
/// decision cannot say `Biometric` without the check having happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UserPresence {
    /// Nothing was checked: decided from a notification without unlocking.
    NotVerified,
    /// The device was unlocked.
    DeviceUnlocked,
    /// Face or fingerprint was checked for this decision, by the keystore,
    /// when it released the presence key.
    Biometric,
}

/// Which of the phone's two hardware keys signs a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DecisionSigningKey {
    /// The decision key: usable while the device is unlocked.
    Decision,
    /// The presence key: the keystore asks for a biometric check each time
    /// it is used.
    Presence,
}

/// How far a pattern grant reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GrantScope {
    /// The agent session that raised the event.
    Session,
    /// Every session in the same repository.
    Repository,
}

/// A temporary rule made by `ApprovePattern`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PatternGrant {
    /// Command pattern, in the syntax of the workstation's allow rules. Not
    /// blank.
    pub pattern: String,
    /// How long the rule lasts, in seconds: from 1 to
    /// [`max_grant_ttl_seconds`]. The workstation does not shorten a longer
    /// one; it refuses the decision.
    pub ttl_seconds: u32,
    /// How far the rule reaches.
    pub scope: GrantScope,
}

/// The parts of a decision besides its kind.
///
/// Each of the three optional fields belongs to the kinds named on it. A
/// kind needs the field it takes, and every other kind must leave it out: a
/// field that is present on the wrong kind is refused, even an empty text.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DecisionOptions {
    /// What the app checked before this decision.
    pub user_presence: UserPresence,
    /// Text for the agent, not blank. For `Steer` and `RequestChanges` only.
    #[uniffi(default = None)]
    pub steer_text: Option<String>,
    /// For `ApprovePattern` only.
    #[uniffi(default = None)]
    pub pattern_grant: Option<PatternGrant>,
    /// Replacement tool arguments as JSON text: any JSON value except
    /// `null`, which counts as left out. For `EditArgs` only.
    #[uniffi(default = None)]
    pub edited_args_json: Option<String>,
}

/// The longest lifetime of a pattern grant, in seconds: eight hours. Do not
/// offer the user more.
#[uniffi::export]
pub fn max_grant_ttl_seconds() -> u32 {
    MAX_GRANT_TTL_SECONDS
}

/// A decision that waits for its signature.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreparedDecision {
    /// Sign exactly these bytes with the key `signing_key` names: ECDSA over
    /// P-256 with SHA-256. Give the keystore the message, not a hash of it.
    pub signing_input: Vec<u8>,
    /// The key that must sign. `Presence` when the decision's user presence
    /// is `Biometric`, otherwise `Decision`. A signature by the other key is
    /// refused by `finish_decision`, and would be refused by the
    /// workstation.
    pub signing_key: DecisionSigningKey,
    /// Hand this back to [`finish_decision`] unchanged. Keep it in memory
    /// only; it is of no use after that call.
    pub prepared: Vec<u8>,
}

/// Which form the signature is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SignatureEncoding {
    /// ASN.1 DER, also called X9.62: a sequence of the two integers. About
    /// 70 to 72 bytes.
    Der,
    /// The two integers side by side, 32 bytes each: `r || s`, 64 bytes.
    /// Also called IEEE P1363.
    Raw,
}

/// A sealed decision.
#[derive(uniffi::Record)]
pub struct SealedDecision {
    /// **Store this in place of the state passed in, before sending
    /// `request`.**
    pub new_state: Vec<u8>,
    /// The event this decision answers.
    pub event_id: String,
    /// The envelope on its own. `request` already holds it.
    pub envelope: Vec<u8>,
    /// `POST /v1/events/{event_id}/decision`. Sign it with `sign_request`
    /// and send it; the relay answers 204. If no answer comes, send this
    /// same request again with a fresh signature; do not seal the decision a
    /// second time. If the relay refuses it, `parse_error_response` says
    /// whether to send it again or to take the seal back.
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
        DecisionError::NotAccepted => LatchError::DecisionNotAccepted,
        DecisionError::PresenceRequired => LatchError::BiometricRequired,
        DecisionError::Incomplete => LatchError::DecisionIncomplete,
        DecisionError::UnexpectedField => LatchError::DecisionUnexpectedField,
        DecisionError::InvalidGrant => LatchError::InvalidGrant,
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
/// workstation), `EventExpired`, `DecisionNotAccepted`, `BiometricRequired`,
/// `DecisionIncomplete`, `DecisionUnexpectedField`, `InvalidGrant`.
#[uniffi::export]
pub fn prepare_decision(
    state: Vec<u8>,
    event_json: String,
    kind: DecisionKind,
    options: DecisionOptions,
) -> Result<PreparedDecision, LatchError> {
    guard(|| {
        let state = PhoneState::from_bytes(state)?;
        let event = parse_event(&event_json)?;
        if path_segment(&event.event_id).is_none() {
            return Err(LatchError::InvalidArgument("the event identifier is not valid"));
        }
        if event.workstation.id != state.session.workstation_id() {
            return Err(LatchError::WrongSession);
        }
        let edited_args = match options.edited_args_json {
            None => None,
            // In the decision's JSON a `null` is the same as no field at all.
            Some(text) => Some(
                serde_json::from_str::<serde_json::Value>(&text)
                    .map_err(|_| LatchError::InvalidArgument("the edited arguments are not JSON"))?,
            )
            .filter(|value| !value.is_null()),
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
                scope: match grant.scope {
                    GrantScope::Session => ProtoGrantScope::Session,
                    GrantScope::Repository => ProtoGrantScope::Repository,
                },
            }),
            edited_args,
            action_sha256: event.integrity.action_sha256,
            pre_image_tree_sha256: event.integrity.pre_image_tree_sha256,
            decided_at_unix_ms: unix_ms(),
            nonce: random_bytes::<16>().to_vec(),
            user_presence: match options.user_presence {
                UserPresence::NotVerified => ProtoUserPresence::None,
                UserPresence::DeviceUnlocked => ProtoUserPresence::DeviceUnlocked,
                UserPresence::Biometric => ProtoUserPresence::Biometric,
            },
        };
        // Every rule of the workstation's check except the signature.
        check_unsigned(&event, &decision, state.session.device_id(), decision.decided_at_unix_ms).map_err(refusal)?;
        let signing_input = decision.signing_input();
        let signing_key = match decision.user_presence {
            ProtoUserPresence::Biometric => DecisionSigningKey::Presence,
            ProtoUserPresence::None | ProtoUserPresence::DeviceUnlocked => DecisionSigningKey::Decision,
        };
        let prepared =
            serde_json::to_vec(&Prepared { v: PREPARED_VERSION, decision, event }).map_err(|_| LatchError::Internal)?;
        Ok(PreparedDecision { signing_input, signing_key, prepared })
    })
}

/// Reads a signature in the stated encoding and returns it as DER, the form
/// the protocol carries.
fn signature_to_der(signature: &[u8], encoding: SignatureEncoding) -> Result<Vec<u8>, LatchError> {
    let der = match encoding {
        SignatureEncoding::Der => DerSignature::from_bytes(signature).map_err(|_| LatchError::InvalidSignature)?,
        // `from_slice` takes exactly 64 bytes and refuses a zero or
        // out-of-range integer.
        SignatureEncoding::Raw => Signature::from_slice(signature).map_err(|_| LatchError::InvalidSignature)?.to_der(),
    };
    Ok(der.as_bytes().to_vec())
}

/// Checks the signature on a prepared decision and seals it.
///
/// - `state`: the session state as stored now, not a copy kept from before
///   the user was asked.
/// - `prepared`: from [`prepare_decision`].
/// - `signature`: what the keystore returned for `signing_input`, signed
///   with the key the prepared decision's `signing_key` names.
/// - `encoding`: `Der` for iOS `SecKeyCreateSignature` with
///   `ecdsaSignatureMessageX962SHA256` and for Android `SHA256withECDSA`;
///   `Raw` for CryptoKit's `rawRepresentation`.
///
/// Before anything is sealed, the decision goes through the same check the
/// workstation runs, against the two public keys given at pairing: the
/// presence key for a decision whose user presence is `Biometric`, the
/// decision key for any other. If it fails, the session has not moved and
/// the state passed in is still current.
///
/// Errors: `InvalidState`, `InvalidArgument` (`prepared` is damaged),
/// `InvalidSignature`, `WrongSession` (`state` is another session's),
/// `EventExpired`, `DecisionNotAccepted`, `BiometricRequired`,
/// `DecisionIncomplete`, `DecisionUnexpectedField`, `InvalidGrant`,
/// `TooLarge`.
#[uniffi::export]
pub fn finish_decision(
    state: Vec<u8>,
    prepared: Vec<u8>,
    signature: Vec<u8>,
    encoding: SignatureEncoding,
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
        check(&event, &signed, state.session.device_id(), state.keys.as_keys(), unix_ms()).map_err(refusal)?;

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
