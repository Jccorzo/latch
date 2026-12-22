//! Checks on a decision returned by a phone.

#[cfg(feature = "software-signer")]
use latch_proto::decision::DecisionSignature;
use latch_proto::decision::{Decision, SignatureAlg, SignedDecision, UserPresence};
use latch_proto::event::Event;
use latch_proto::phone::RefusalReason;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};

use crate::CryptoError;

/// Checks that `decision_key` is a usable P-256 public key in the one form
/// the protocol uses: 65 bytes, the byte `04` followed by the two
/// coordinates of a point on the curve.
///
/// A compressed point (33 bytes), a point that is not on the curve and the
/// point at infinity are refused. P-256 has no small subgroups, so a point on
/// the curve needs no further check.
pub fn validate_decision_key(decision_key: &[u8]) -> Result<(), CryptoError> {
    if decision_key.len() != 65 || decision_key[0] != 0x04 {
        return Err(CryptoError::Key);
    }
    VerifyingKey::from_sec1_bytes(decision_key).map(|_| ()).map_err(|_| CryptoError::Key)
}

/// Checks that `key` is a usable P-256 public key and verifies the ES256
/// signature on a decision under it. This does not choose the key: see
/// [`DecisionKeys::key_for`] and [`check`].
pub fn verify_signature(signed: &SignedDecision, key: &[u8]) -> Result<(), CryptoError> {
    let SignatureAlg::Es256 = signed.signature.alg;
    let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| CryptoError::Key)?;
    let signature = DerSignature::from_bytes(&signed.signature.sig).map_err(|_| CryptoError::Signature)?;
    key.verify(&signed.decision.signing_input(), &signature).map_err(|_| CryptoError::Signature)
}

/// The two public keys a device gave at pairing, each a 65-byte SEC1 point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionKeys<'a> {
    /// Signs decisions whose `user_presence` is `none` or `device_unlocked`.
    pub decision_key: &'a [u8],
    /// Signs decisions whose `user_presence` is `biometric`. The phone's
    /// hardware releases it only after a biometric check.
    pub presence_key: &'a [u8],
}

impl<'a> DecisionKeys<'a> {
    /// The key that must have signed a decision with this `user_presence`.
    pub fn key_for(&self, user_presence: UserPresence) -> &'a [u8] {
        match user_presence {
            UserPresence::Biometric => self.presence_key,
            UserPresence::None | UserPresence::DeviceUnlocked => self.decision_key,
        }
    }
}

/// The two public keys of a device, owned. See [`DecisionKeys`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublicKeys {
    /// 65-byte SEC1 point.
    pub decision_key: Vec<u8>,
    /// 65-byte SEC1 point.
    pub presence_key: Vec<u8>,
}

impl DevicePublicKeys {
    /// The two keys a device named in its description at pairing.
    pub fn of(device: &latch_proto::pairing::DeviceDescription) -> DevicePublicKeys {
        DevicePublicKeys { decision_key: device.decision_key.clone(), presence_key: device.presence_key.clone() }
    }

    /// The keys in the form [`check`] takes.
    pub fn as_keys(&self) -> DecisionKeys<'_> {
        DecisionKeys { decision_key: &self.decision_key, presence_key: &self.presence_key }
    }
}

/// Checks the two keys of a device description: each must pass
/// [`validate_decision_key`], and they must differ. The error names the
/// field at fault, `decision_key` or `presence_key`.
pub fn validate_device_keys(keys: DecisionKeys<'_>) -> Result<(), CryptoError> {
    validate_decision_key(keys.decision_key).map_err(|_| CryptoError::DeviceKey("decision_key"))?;
    validate_decision_key(keys.presence_key).map_err(|_| CryptoError::DeviceKey("presence_key"))?;
    if keys.decision_key == keys.presence_key {
        return Err(CryptoError::DeviceKey("presence_key"));
    }
    Ok(())
}

/// Why a decision was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecisionError {
    #[error("decision is for a different event, workstation or device")]
    WrongTarget,
    /// The signature does not verify under the key that signs decisions with
    /// this `user_presence`. A `biometric` decision signed with the decision
    /// key fails here, and so does any other decision signed with the
    /// presence key.
    #[error("signature does not verify against the key for this user presence")]
    BadSignature,
    #[error("the action changed after the event was sent")]
    ActionChanged,
    #[error("the files changed after the event was sent")]
    FilesChanged,
    #[error("the event expired")]
    Expired,
    #[error("this event does not accept that decision")]
    NotAccepted,
    #[error("a high-risk approval needs biometric confirmation")]
    PresenceRequired,
    #[error("the decision is missing a required field")]
    Incomplete,
    /// The decision carries `steer_text`, `pattern_grant` or `edited_args`
    /// and its kind does not use that field.
    #[error("the decision carries a field its kind does not use")]
    UnexpectedField,
    /// The pattern grant has a blank pattern, or a lifetime of zero or of
    /// more than `latch_proto::decision::MAX_GRANT_TTL_SECONDS`.
    #[error("the pattern grant is blank or its lifetime is out of range")]
    InvalidGrant,
}

impl DecisionError {
    /// The value a workstation sends to the phone in a `decision_refused`
    /// message.
    pub fn reason(&self) -> RefusalReason {
        match self {
            DecisionError::WrongTarget => RefusalReason::WrongTarget,
            DecisionError::BadSignature => RefusalReason::BadSignature,
            DecisionError::ActionChanged => RefusalReason::ActionChanged,
            DecisionError::FilesChanged => RefusalReason::FilesChanged,
            DecisionError::Expired => RefusalReason::Expired,
            DecisionError::NotAccepted => RefusalReason::NotAccepted,
            DecisionError::PresenceRequired => RefusalReason::PresenceRequired,
            DecisionError::Incomplete => RefusalReason::Incomplete,
            DecisionError::UnexpectedField => RefusalReason::UnexpectedField,
            DecisionError::InvalidGrant => RefusalReason::InvalidGrant,
        }
    }
}

fn check_target(event: &Event, d: &Decision, device_id: &str) -> Result<(), DecisionError> {
    if d.event_id != event.event_id || d.workstation_id != event.workstation.id || d.device_id != device_id {
        return Err(DecisionError::WrongTarget);
    }
    Ok(())
}

/// Every check of [`check`] except the signature, in the same order.
///
/// A phone runs this before it asks its hardware to sign, so that a decision
/// the workstation would refuse is refused before the user is asked for a
/// fingerprint. A workstation uses [`check`], never this alone: without the
/// signature nothing here says who made the decision.
///
/// `device_id` is the device the decision came from, or is about to be sent
/// by.
pub fn check_unsigned(event: &Event, d: &Decision, device_id: &str, now_unix_ms: u64) -> Result<(), DecisionError> {
    check_target(event, d, device_id)?;
    if d.action_sha256 != event.integrity.action_sha256 {
        return Err(DecisionError::ActionChanged);
    }
    if d.pre_image_tree_sha256 != event.integrity.pre_image_tree_sha256 {
        return Err(DecisionError::FilesChanged);
    }
    if now_unix_ms > event.integrity.expires_at_unix_ms {
        return Err(DecisionError::Expired);
    }
    if !event.accepted_decisions().contains(&d.decision) {
        return Err(DecisionError::NotAccepted);
    }
    if event.requires_biometric(d.decision) && d.user_presence != UserPresence::Biometric {
        return Err(DecisionError::PresenceRequired);
    }
    let kind = d.decision;
    // JSON `null` is not arguments. It also does not survive a round trip:
    // a reader takes `"edited_args": null` for an absent field, and the
    // signing input of the two differs.
    let has_edited_args = d.edited_args.as_ref().is_some_and(|args| !args.is_null());
    let complete = d.nonce.len() >= 16
        && (!kind.takes_steer_text() || d.steer_text.as_deref().is_some_and(|t| !t.trim().is_empty()))
        && (!kind.takes_pattern_grant() || d.pattern_grant.is_some())
        && (!kind.takes_edited_args() || has_edited_args);
    if !complete {
        return Err(DecisionError::Incomplete);
    }
    let unexpected = (d.steer_text.is_some() && !kind.takes_steer_text())
        || (d.pattern_grant.is_some() && !kind.takes_pattern_grant())
        || (d.edited_args.is_some() && !kind.takes_edited_args());
    if unexpected {
        return Err(DecisionError::UnexpectedField);
    }
    if d.pattern_grant.as_ref().is_some_and(|grant| !grant.is_within_limits()) {
        return Err(DecisionError::InvalidGrant);
    }
    Ok(())
}

/// Checks a decision against the event it answers.
///
/// A decision is accepted only if every check passes:
///
/// 1. it names this event, this workstation and the device it came from;
/// 2. its signature verifies against the key of that device that signs
///    decisions with this `user_presence`: the presence key for `biometric`,
///    the decision key for anything else ([`DecisionKeys::key_for`]);
/// 3. its hashes equal the ones in the event;
/// 4. the event has not expired;
/// 5. the event type and the adapter's capabilities accept the decision;
/// 6. a decision that lets a high or critical action run carries biometric
///    user presence (an acknowledge-only event is exempt:
///    `Event::requires_biometric`);
/// 7. it carries the fields its kind needs (`edited_args` that is JSON
///    `null` counts as missing);
/// 8. it carries no field its kind does not use;
/// 9. a pattern grant has a pattern and a lifetime of at most eight hours.
///
/// Checks 2 and 6 together mean that a high-risk approval is valid only
/// when it was signed by the key the phone's hardware releases after a
/// biometric check.
///
/// Which kind takes which field is in `latch_proto::decision::DecisionKind`:
/// `takes_steer_text`, `takes_pattern_grant` and `takes_edited_args`. A kind
/// requires the field it takes and refuses the others.
///
/// The caller is responsible for two further checks, which need state this
/// function does not have: that the event has not already been decided, and
/// that the action and files on disk still match the event's hashes at the
/// moment the action is released.
pub fn check(
    event: &Event,
    signed: &SignedDecision,
    device_id: &str,
    keys: DecisionKeys<'_>,
    now_unix_ms: u64,
) -> Result<(), DecisionError> {
    let d: &Decision = &signed.decision;
    check_target(event, d, device_id)?;
    verify_signature(signed, keys.key_for(d.user_presence)).map_err(|_| DecisionError::BadSignature)?;
    check_unsigned(event, d, device_id, now_unix_ms)
}

/// A P-256 signing key held in process memory.
///
/// Real phones keep their two signing keys in the Secure Enclave or the
/// Android keystore and never export them. This type exists for tests and
/// the command-line test phone.
#[cfg(feature = "software-signer")]
pub struct SoftwareDecisionKey(p256::ecdsa::SigningKey);

#[cfg(feature = "software-signer")]
impl std::fmt::Debug for SoftwareDecisionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SoftwareDecisionKey(..)")
    }
}

#[cfg(feature = "software-signer")]
impl SoftwareDecisionKey {
    pub fn generate() -> Self {
        loop {
            let mut bytes = crate::keys::random_bytes::<32>();
            let key = p256::ecdsa::SigningKey::from_slice(&bytes);
            zeroize::Zeroize::zeroize(&mut bytes);
            if let Ok(key) = key {
                return SoftwareDecisionKey(key);
            }
        }
    }

    pub fn from_bytes(secret: &[u8; 32]) -> Result<Self, CryptoError> {
        p256::ecdsa::SigningKey::from_slice(secret).map(SoftwareDecisionKey).map_err(|_| CryptoError::Key)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes().into()
    }

    /// The public key as an uncompressed SEC1 point, 65 bytes.
    pub fn public_sec1(&self) -> Vec<u8> {
        self.0.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }

    /// Signs with this key, whatever the decision's `user_presence`. Use
    /// [`SoftwareDecisionKeys::sign`] to sign with the key the protocol
    /// asks for.
    pub fn sign(&self, decision: Decision) -> SignedDecision {
        use p256::ecdsa::signature::Signer;
        let signature: DerSignature = self.0.sign(&decision.signing_input());
        SignedDecision {
            decision,
            signature: DecisionSignature { alg: SignatureAlg::Es256, sig: signature.as_bytes().to_vec() },
        }
    }
}

/// The two signing keys of a device, held in process memory: what a real
/// phone keeps in hardware. For tests and the command-line test phone.
///
/// Nothing here checks a fingerprint. Software that holds both keys can sign
/// `biometric` decisions at will, which is exactly what a real phone's
/// hardware prevents.
#[cfg(feature = "software-signer")]
#[derive(Debug)]
pub struct SoftwareDecisionKeys {
    decision: SoftwareDecisionKey,
    presence: SoftwareDecisionKey,
}

#[cfg(feature = "software-signer")]
impl SoftwareDecisionKeys {
    /// Two new keys. They differ, as pairing requires.
    pub fn generate() -> Self {
        loop {
            let keys = SoftwareDecisionKeys {
                decision: SoftwareDecisionKey::generate(),
                presence: SoftwareDecisionKey::generate(),
            };
            if keys.decision.to_bytes() != keys.presence.to_bytes() {
                return keys;
            }
        }
    }

    /// Reads the two secret keys. Fails with [`CryptoError::Key`] when one
    /// is not a P-256 secret key or the two are the same.
    pub fn from_bytes(decision: &[u8; 32], presence: &[u8; 32]) -> Result<Self, CryptoError> {
        if decision == presence {
            return Err(CryptoError::Key);
        }
        Ok(SoftwareDecisionKeys {
            decision: SoftwareDecisionKey::from_bytes(decision)?,
            presence: SoftwareDecisionKey::from_bytes(presence)?,
        })
    }

    /// The key for decisions made with the device unlocked.
    pub fn decision_key(&self) -> &SoftwareDecisionKey {
        &self.decision
    }

    /// The key for decisions made after a biometric check.
    pub fn presence_key(&self) -> &SoftwareDecisionKey {
        &self.presence
    }

    /// The two public keys, as a device description carries them.
    pub fn public(&self) -> DevicePublicKeys {
        DevicePublicKeys { decision_key: self.decision.public_sec1(), presence_key: self.presence.public_sec1() }
    }

    /// Signs with the key the protocol asks for: the presence key when the
    /// decision's `user_presence` is `biometric`, the decision key
    /// otherwise.
    pub fn sign(&self, decision: Decision) -> SignedDecision {
        match decision.user_presence {
            UserPresence::Biometric => self.presence.sign(decision),
            UserPresence::None | UserPresence::DeviceUnlocked => self.decision.sign(decision),
        }
    }
}

#[cfg(all(test, feature = "software-signer"))]
mod tests {
    use latch_proto::decision::{DecisionKind, GrantScope, PatternGrant, MAX_GRANT_TTL_SECONDS};
    use latch_proto::event::{Action, Capabilities, EventType, Integrity, RiskLevel, WorkstationRef};

    use super::*;

    fn event(risk: RiskLevel) -> Event {
        let action = Action {
            tool: "bash".into(),
            command: Some("rm -rf build".into()),
            args: None,
            cwd: Some("/src/app".into()),
            risk_level: risk,
            risk_reasons: vec![],
            redacted: false,
        };
        Event {
            schema_version: latch_proto::SCHEMA_VERSION.into(),
            event_id: "evt_1".into(),
            event_type: EventType::ApprovalRequest,
            workstation: WorkstationRef { id: "wks_1".into(), label: "laptop".into() },
            agent: None,
            integrity: Integrity {
                action_sha256: Some(action.digest()),
                pre_image_tree_sha256: Some([7; 32]),
                issued_at_unix_ms: 1_000,
                expires_at_unix_ms: 2_000,
            },
            action: Some(action),
            diff_summary: None,
            loop_info: None,
            run_summary: None,
            resolves_event_id: None,
            capabilities: Capabilities { can_block: true, can_steer: true, can_edit_args: false, can_cancel: true },
            attention: None,
            redacted: false,
        }
    }

    fn decision(event: &Event, kind: DecisionKind, presence: UserPresence) -> Decision {
        Decision {
            event_id: event.event_id.clone(),
            workstation_id: event.workstation.id.clone(),
            device_id: "dev_1".into(),
            decision: kind,
            steer_text: None,
            pattern_grant: None,
            edited_args: None,
            action_sha256: event.integrity.action_sha256,
            pre_image_tree_sha256: event.integrity.pre_image_tree_sha256,
            decided_at_unix_ms: 1_500,
            nonce: vec![1; 16],
            user_presence: presence,
        }
    }

    #[test]
    fn valid_decision_is_accepted() {
        let key = SoftwareDecisionKeys::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &signed, "dev_1", key.public().as_keys(), 1_500), Ok(()));
        assert_eq!(key.public().decision_key.len(), 65);
        assert_eq!(key.public().presence_key.len(), 65);
    }

    #[test]
    fn signature_from_another_key_is_rejected() {
        let key = SoftwareDecisionKeys::generate();
        let other = SoftwareDecisionKeys::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &signed, "dev_1", other.public().as_keys(), 1_500), Err(DecisionError::BadSignature));
    }

    #[test]
    fn altered_decision_is_rejected() {
        let key = SoftwareDecisionKeys::generate();
        let event = event(RiskLevel::Medium);
        let mut signed = key.sign(decision(&event, DecisionKind::Deny, UserPresence::DeviceUnlocked));
        signed.decision.decision = DecisionKind::Approve;
        assert_eq!(check(&event, &signed, "dev_1", key.public().as_keys(), 1_500), Err(DecisionError::BadSignature));
    }

    #[test]
    fn decision_for_another_target_is_rejected() {
        let key = SoftwareDecisionKeys::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &signed, "dev_2", key.public().as_keys(), 1_500), Err(DecisionError::WrongTarget));
        let mut other_event = event.clone();
        other_event.event_id = "evt_2".into();
        assert_eq!(
            check(&other_event, &signed, "dev_1", key.public().as_keys(), 1_500),
            Err(DecisionError::WrongTarget)
        );
    }

    #[test]
    fn changed_action_or_files_void_the_decision() {
        let key = SoftwareDecisionKeys::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));

        let mut changed_action = event.clone();
        changed_action.action.as_mut().unwrap().command = Some("rm -rf /".into());
        changed_action.integrity.action_sha256 = Some(changed_action.action.as_ref().unwrap().digest());
        assert_eq!(
            check(&changed_action, &signed, "dev_1", key.public().as_keys(), 1_500),
            Err(DecisionError::ActionChanged)
        );

        let mut changed_files = event.clone();
        changed_files.integrity.pre_image_tree_sha256 = Some([8; 32]);
        assert_eq!(
            check(&changed_files, &signed, "dev_1", key.public().as_keys(), 1_500),
            Err(DecisionError::FilesChanged)
        );
    }

    #[test]
    fn expired_event_is_rejected() {
        let key = SoftwareDecisionKeys::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &signed, "dev_1", key.public().as_keys(), 2_000), Ok(()));
        assert_eq!(check(&event, &signed, "dev_1", key.public().as_keys(), 2_001), Err(DecisionError::Expired));
    }

    #[test]
    fn high_risk_approval_needs_biometrics_but_denial_does_not() {
        let key = SoftwareDecisionKeys::generate();
        let event = event(RiskLevel::High);
        let approve = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(
            check(&event, &approve, "dev_1", key.public().as_keys(), 1_500),
            Err(DecisionError::PresenceRequired)
        );
        let approve = key.sign(decision(&event, DecisionKind::Approve, UserPresence::Biometric));
        assert_eq!(check(&event, &approve, "dev_1", key.public().as_keys(), 1_500), Ok(()));
        let deny = key.sign(decision(&event, DecisionKind::Deny, UserPresence::None));
        assert_eq!(check(&event, &deny, "dev_1", key.public().as_keys(), 1_500), Ok(()));
    }

    #[test]
    fn unsupported_or_incomplete_decisions_are_rejected() {
        let key = SoftwareDecisionKeys::generate();
        let event = event(RiskLevel::Low);
        let pk = key.public();

        let edit = key.sign(decision(&event, DecisionKind::EditArgs, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &edit, "dev_1", pk.as_keys(), 1_500), Err(DecisionError::NotAccepted));
        let revert = key.sign(decision(&event, DecisionKind::Revert, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &revert, "dev_1", pk.as_keys(), 1_500), Err(DecisionError::NotAccepted));

        let steer = key.sign(decision(&event, DecisionKind::Steer, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &steer, "dev_1", pk.as_keys(), 1_500), Err(DecisionError::Incomplete));
        let mut d = decision(&event, DecisionKind::Steer, UserPresence::DeviceUnlocked);
        d.steer_text = Some("use a transaction".into());
        assert_eq!(check(&event, &key.sign(d), "dev_1", pk.as_keys(), 1_500), Ok(()));

        let pattern = key.sign(decision(&event, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &pattern, "dev_1", pk.as_keys(), 1_500), Err(DecisionError::Incomplete));
        let mut d = decision(&event, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked);
        d.pattern_grant =
            Some(PatternGrant { pattern: "npm test*".into(), ttl_seconds: 900, scope: GrantScope::Session });
        assert_eq!(check(&event, &key.sign(d), "dev_1", pk.as_keys(), 1_500), Ok(()));

        let mut d = decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
        d.nonce = vec![1; 8];
        assert_eq!(check(&event, &key.sign(d), "dev_1", pk.as_keys(), 1_500), Err(DecisionError::Incomplete));
    }

    fn grant(pattern: &str, ttl_seconds: u32) -> PatternGrant {
        PatternGrant { pattern: pattern.into(), ttl_seconds, scope: GrantScope::Session }
    }

    /// An event of the right type for `kind`, with every capability.
    fn event_for(kind: DecisionKind) -> Event {
        let mut event = event(RiskLevel::Low);
        event.capabilities = Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true };
        event.event_type = match kind {
            DecisionKind::RequestChanges | DecisionKind::Revert => EventType::DiffReview,
            DecisionKind::Pause | DecisionKind::Kill | DecisionKind::Continue => EventType::LoopDetected,
            _ => EventType::ApprovalRequest,
        };
        event
    }

    /// A decision of `kind` with exactly the field that kind needs.
    fn complete(event: &Event, kind: DecisionKind) -> Decision {
        let mut d = decision(event, kind, UserPresence::DeviceUnlocked);
        if kind.takes_steer_text() {
            d.steer_text = Some("use a transaction".into());
        }
        if kind.takes_pattern_grant() {
            d.pattern_grant = Some(grant("npm test*", 900));
        }
        if kind.takes_edited_args() {
            d.edited_args = Some(serde_json::json!({"command": "ls"}));
        }
        d
    }

    #[test]
    fn every_kind_is_accepted_with_exactly_its_own_field() {
        let key = SoftwareDecisionKeys::generate();
        let pk = key.public();
        for kind in DecisionKind::ALL {
            let event = event_for(kind);
            assert_eq!(
                check(&event, &key.sign(complete(&event, kind)), "dev_1", pk.as_keys(), 1_500),
                Ok(()),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_field_the_kind_does_not_use_is_refused() {
        let key = SoftwareDecisionKeys::generate();
        let pk = key.public();
        for kind in DecisionKind::ALL {
            let event = event_for(kind);
            if !kind.takes_steer_text() {
                let mut d = complete(&event, kind);
                d.steer_text = Some("and also this".into());
                assert_eq!(
                    check(&event, &key.sign(d), "dev_1", pk.as_keys(), 1_500),
                    Err(DecisionError::UnexpectedField),
                    "steer_text on {kind:?}"
                );
                // Present but empty is still present.
                let mut d = complete(&event, kind);
                d.steer_text = Some(String::new());
                assert_eq!(
                    check(&event, &key.sign(d), "dev_1", pk.as_keys(), 1_500),
                    Err(DecisionError::UnexpectedField)
                );
            }
            if !kind.takes_pattern_grant() {
                let mut d = complete(&event, kind);
                d.pattern_grant = Some(grant("npm test*", 900));
                assert_eq!(
                    check(&event, &key.sign(d), "dev_1", pk.as_keys(), 1_500),
                    Err(DecisionError::UnexpectedField),
                    "pattern_grant on {kind:?}"
                );
            }
            if !kind.takes_edited_args() {
                let mut d = complete(&event, kind);
                d.edited_args = Some(serde_json::json!({"command": "rm -rf /"}));
                assert_eq!(
                    check(&event, &key.sign(d), "dev_1", pk.as_keys(), 1_500),
                    Err(DecisionError::UnexpectedField),
                    "edited_args on {kind:?}"
                );
            }
        }
    }

    #[test]
    fn a_kind_without_its_field_is_incomplete() {
        let key = SoftwareDecisionKeys::generate();
        let pk = key.public();
        for kind in DecisionKind::ALL {
            if !(kind.takes_steer_text() || kind.takes_pattern_grant() || kind.takes_edited_args()) {
                continue;
            }
            let event = event_for(kind);
            let bare = key.sign(decision(&event, kind, UserPresence::DeviceUnlocked));
            assert_eq!(check(&event, &bare, "dev_1", pk.as_keys(), 1_500), Err(DecisionError::Incomplete), "{kind:?}");
        }
        let event = event_for(DecisionKind::Steer);
        let mut blank = complete(&event, DecisionKind::Steer);
        blank.steer_text = Some("  \n".into());
        assert_eq!(check(&event, &key.sign(blank), "dev_1", pk.as_keys(), 1_500), Err(DecisionError::Incomplete));
    }

    #[test]
    fn a_pattern_grant_has_a_pattern_and_a_bounded_lifetime() {
        let key = SoftwareDecisionKeys::generate();
        let pk = key.public();
        let event = event_for(DecisionKind::ApprovePattern);
        let with = |g: PatternGrant| {
            let mut d = complete(&event, DecisionKind::ApprovePattern);
            d.pattern_grant = Some(g);
            check(&event, &key.sign(d), "dev_1", pk.as_keys(), 1_500)
        };
        assert_eq!(with(grant("npm test*", 1)), Ok(()));
        assert_eq!(with(grant("npm test*", MAX_GRANT_TTL_SECONDS)), Ok(()));
        assert_eq!(with(grant("npm test*", MAX_GRANT_TTL_SECONDS + 1)), Err(DecisionError::InvalidGrant));
        assert_eq!(with(grant("npm test*", u32::MAX)), Err(DecisionError::InvalidGrant));
        assert_eq!(with(grant("npm test*", 0)), Err(DecisionError::InvalidGrant));
        assert_eq!(with(grant("", 900)), Err(DecisionError::InvalidGrant));
        assert_eq!(with(grant("   ", 900)), Err(DecisionError::InvalidGrant));
    }

    #[test]
    fn an_event_that_cannot_block_accepts_only_an_acknowledgement() {
        let key = SoftwareDecisionKeys::generate();
        let pk = key.public();
        let mut event = event_for(DecisionKind::Approve);
        event.capabilities.can_block = false;
        let approve = key.sign(complete(&event, DecisionKind::Approve));
        assert_eq!(check(&event, &approve, "dev_1", pk.as_keys(), 1_500), Ok(()));
        for kind in [DecisionKind::Deny, DecisionKind::ApprovePattern, DecisionKind::Steer, DecisionKind::EditArgs] {
            let signed = key.sign(complete(&event, kind));
            assert_eq!(
                check(&event, &signed, "dev_1", pk.as_keys(), 1_500),
                Err(DecisionError::NotAccepted),
                "{kind:?}"
            );
        }
    }

    /// The presence rule: the key that signed must be the key for the
    /// presence the decision claims.
    #[test]
    fn a_biometric_decision_must_be_signed_by_the_presence_key() {
        let key = SoftwareDecisionKeys::generate();
        let public = key.public();
        let event = event(RiskLevel::High);
        let biometric = decision(&event, DecisionKind::Approve, UserPresence::Biometric);

        // Signed by the right key.
        assert_eq!(check(&event, &key.sign(biometric.clone()), "dev_1", public.as_keys(), 1_500), Ok(()));
        // An app that only has the unlocked-device key claims a fingerprint.
        let claimed = key.decision_key().sign(biometric.clone());
        assert_eq!(check(&event, &claimed, "dev_1", public.as_keys(), 1_500), Err(DecisionError::BadSignature));
        // The claim cannot be changed after signing either.
        let mut upgraded = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        upgraded.decision.user_presence = UserPresence::Biometric;
        assert_eq!(check(&event, &upgraded, "dev_1", public.as_keys(), 1_500), Err(DecisionError::BadSignature));

        // The presence key signs nothing but biometric decisions.
        for presence in [UserPresence::None, UserPresence::DeviceUnlocked] {
            let deny = decision(&event, DecisionKind::Deny, presence);
            let signed = key.presence_key().sign(deny.clone());
            assert_eq!(check(&event, &signed, "dev_1", public.as_keys(), 1_500), Err(DecisionError::BadSignature));
            assert_eq!(check(&event, &key.sign(deny), "dev_1", public.as_keys(), 1_500), Ok(()));
        }

        // With the two keys swapped at the workstation, nothing verifies.
        let swapped = DecisionKeys { decision_key: &public.presence_key, presence_key: &public.decision_key };
        assert_eq!(check(&event, &key.sign(biometric), "dev_1", swapped, 1_500), Err(DecisionError::BadSignature));
    }

    #[test]
    fn acknowledging_a_notice_needs_no_biometrics_whatever_the_risk() {
        let key = SoftwareDecisionKeys::generate();
        let public = key.public();
        for risk in [RiskLevel::High, RiskLevel::Critical] {
            let mut event = event(risk.clone());
            let approve = key.sign(decision(&event, DecisionKind::Approve, UserPresence::None));
            assert_eq!(
                check(&event, &approve, "dev_1", public.as_keys(), 1_500),
                Err(DecisionError::PresenceRequired),
                "an action that waits"
            );
            assert!(event.requires_biometric(DecisionKind::Approve));

            event.capabilities.can_block = false;
            assert!(event.is_acknowledge_only() && !event.requires_biometric(DecisionKind::Approve));
            for presence in [UserPresence::None, UserPresence::DeviceUnlocked, UserPresence::Biometric] {
                let approve = key.sign(decision(&event, DecisionKind::Approve, presence));
                assert_eq!(check(&event, &approve, "dev_1", public.as_keys(), 1_500), Ok(()), "{risk:?} {presence:?}");
            }
        }
    }

    #[test]
    fn edited_args_that_are_json_null_are_refused() {
        let key = SoftwareDecisionKeys::generate();
        let public = key.public();
        let event = event_for(DecisionKind::EditArgs);
        let mut edit = complete(&event, DecisionKind::EditArgs);
        edit.edited_args = Some(serde_json::Value::Null);
        assert_eq!(check(&event, &key.sign(edit), "dev_1", public.as_keys(), 1_500), Err(DecisionError::Incomplete));
        for falsy in [serde_json::json!(false), serde_json::json!(0), serde_json::json!(""), serde_json::json!({})] {
            let mut edit = complete(&event, DecisionKind::EditArgs);
            edit.edited_args = Some(falsy);
            assert_eq!(check(&event, &key.sign(edit), "dev_1", public.as_keys(), 1_500), Ok(()));
        }
        let mut approve = complete(&event, DecisionKind::Approve);
        approve.edited_args = Some(serde_json::Value::Null);
        assert_eq!(
            check(&event, &key.sign(approve), "dev_1", public.as_keys(), 1_500),
            Err(DecisionError::UnexpectedField)
        );
    }

    /// `check_unsigned` gives the same answer as `check` for every decision
    /// whose signature is good, so a phone that runs it first is refused
    /// for the same reason the workstation would give.
    #[test]
    fn the_unsigned_check_agrees_with_the_full_check() {
        let key = SoftwareDecisionKeys::generate();
        let public = key.public();
        let mut cases: Vec<(Event, Decision, &str, u64)> = Vec::new();
        for kind in DecisionKind::ALL {
            let event = event_for(kind);
            cases.push((event.clone(), complete(&event, kind), "dev_1", 1_500));
            cases.push((event.clone(), decision(&event, kind, UserPresence::None), "dev_1", 1_500));
            cases.push((event.clone(), complete(&event, kind), "dev_2", 1_500));
            cases.push((event.clone(), complete(&event, kind), "dev_1", 2_001));
            let mut extra = complete(&event, kind);
            extra.steer_text = Some("text".into());
            extra.edited_args = Some(serde_json::Value::Null);
            cases.push((event.clone(), extra, "dev_1", 1_500));
            let mut other_action = complete(&event, kind);
            other_action.action_sha256 = Some([9; 32]);
            cases.push((event.clone(), other_action, "dev_1", 1_500));
            let mut other_files = complete(&event, kind);
            other_files.pre_image_tree_sha256 = None;
            cases.push((event.clone(), other_files, "dev_1", 1_500));
            let mut high = event.clone();
            high.action.as_mut().unwrap().risk_level = RiskLevel::High;
            cases.push((high.clone(), complete(&high, kind), "dev_1", 1_500));
            high.capabilities.can_block = false;
            cases.push((high.clone(), complete(&high, kind), "dev_1", 1_500));
            let mut bad_grant = complete(&event, kind);
            bad_grant.pattern_grant = Some(grant(" ", 0));
            cases.push((event, bad_grant, "dev_1", 1_500));
        }
        let mut refused = std::collections::BTreeSet::new();
        for (event, d, device_id, now) in cases {
            let unsigned = check_unsigned(&event, &d, device_id, now);
            assert_eq!(check(&event, &key.sign(d), device_id, public.as_keys(), now), unsigned);
            if let Err(e) = unsigned {
                refused.insert(e.reason().as_wire());
            }
        }
        // Every reason but the signature came up.
        let all: std::collections::BTreeSet<&str> =
            RefusalReason::ALL.iter().filter(|r| **r != RefusalReason::BadSignature).map(|r| r.as_wire()).collect();
        assert_eq!(refused, all);
    }

    #[test]
    fn the_two_keys_of_a_device_must_be_valid_and_differ() {
        let keys = SoftwareDecisionKeys::generate();
        let public = keys.public();
        assert_eq!(validate_device_keys(public.as_keys()), Ok(()));
        let same = DecisionKeys { decision_key: &public.decision_key, presence_key: &public.decision_key };
        assert_eq!(validate_device_keys(same), Err(CryptoError::DeviceKey("presence_key")));
        let bad_decision = DecisionKeys { decision_key: &[4; 65], presence_key: &public.presence_key };
        assert_eq!(validate_device_keys(bad_decision), Err(CryptoError::DeviceKey("decision_key")));
        let bad_presence =
            DecisionKeys { decision_key: &public.decision_key, presence_key: &public.presence_key[..64] };
        assert_eq!(validate_device_keys(bad_presence), Err(CryptoError::DeviceKey("presence_key")));

        let secret = keys.decision_key().to_bytes();
        assert!(matches!(SoftwareDecisionKeys::from_bytes(&secret, &secret), Err(CryptoError::Key)));
        let again = SoftwareDecisionKeys::from_bytes(&secret, &keys.presence_key().to_bytes()).unwrap();
        assert_eq!(again.public(), public);
        assert!(!format!("{keys:?}").contains(&hex_of(&secret)));
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn decision_key_validation() {
        let key = SoftwareDecisionKey::generate().public_sec1();
        assert_eq!(validate_decision_key(&key), Ok(()));

        // The same point, compressed: a valid key in a form the protocol does not use.
        let compressed = VerifyingKey::from_sec1_bytes(&key).unwrap().to_sec1_point(true).as_bytes().to_vec();
        assert_eq!(compressed.len(), 33);
        assert_eq!(validate_decision_key(&compressed), Err(CryptoError::Key));

        // One coordinate changed: not on the curve.
        let mut off_curve = key.clone();
        off_curve[64] ^= 1;
        assert_eq!(validate_decision_key(&off_curve), Err(CryptoError::Key));

        // Right length, wrong first byte.
        for tag in [0x00, 0x02, 0x03, 0x05, 0x06, 0x07] {
            let mut wrong_tag = key.clone();
            wrong_tag[0] = tag;
            assert_eq!(validate_decision_key(&wrong_tag), Err(CryptoError::Key), "tag {tag:#04x}");
        }

        assert_eq!(validate_decision_key(&[0x04; 65]), Err(CryptoError::Key));
        assert_eq!(validate_decision_key(&[0u8; 65]), Err(CryptoError::Key));
        assert_eq!(validate_decision_key(&[0x00]), Err(CryptoError::Key), "the point at infinity");
        assert_eq!(validate_decision_key(&key[..64]), Err(CryptoError::Key));
        assert_eq!(validate_decision_key(&[]), Err(CryptoError::Key));
    }

    #[test]
    fn key_round_trips() {
        let key = SoftwareDecisionKey::generate();
        let again = SoftwareDecisionKey::from_bytes(&key.to_bytes()).unwrap();
        assert_eq!(key.public_sec1(), again.public_sec1());
        assert!(verify_signature(
            &key.sign(decision(&event(RiskLevel::Low), DecisionKind::Deny, UserPresence::None)),
            b"not a key"
        )
        .is_err());
    }
}
