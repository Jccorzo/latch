//! Checks on a decision returned by a phone.

#[cfg(feature = "software-signer")]
use latch_proto::decision::DecisionSignature;
use latch_proto::decision::{Decision, SignatureAlg, SignedDecision, UserPresence};
use latch_proto::event::Event;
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

/// Verifies the ES256 signature on a decision against a device's decision
/// key (SEC1-encoded P-256 point).
pub fn verify_signature(signed: &SignedDecision, decision_key: &[u8]) -> Result<(), CryptoError> {
    let SignatureAlg::Es256 = signed.signature.alg;
    let key = VerifyingKey::from_sec1_bytes(decision_key).map_err(|_| CryptoError::Key)?;
    let signature = DerSignature::from_bytes(&signed.signature.sig).map_err(|_| CryptoError::Signature)?;
    key.verify(&signed.decision.signing_input(), &signature).map_err(|_| CryptoError::Signature)
}

/// Why a decision was not accepted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecisionError {
    #[error("decision is for a different event, workstation or device")]
    WrongTarget,
    #[error("signature does not verify against the device's decision key")]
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

/// Checks a decision against the event it answers.
///
/// A decision is accepted only if every check passes:
///
/// 1. it names this event, this workstation and the device it came from;
/// 2. its signature verifies against that device's decision key;
/// 3. its hashes equal the ones in the event;
/// 4. the event has not expired;
/// 5. the event type and the adapter's capabilities accept the decision;
/// 6. a decision that lets a high or critical action run carries biometric
///    user presence;
/// 7. it carries the fields its kind needs;
/// 8. it carries no field its kind does not use;
/// 9. a pattern grant has a pattern and a lifetime of at most eight hours.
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
    decision_key: &[u8],
    now_unix_ms: u64,
) -> Result<(), DecisionError> {
    let d: &Decision = &signed.decision;
    if d.event_id != event.event_id || d.workstation_id != event.workstation.id || d.device_id != device_id {
        return Err(DecisionError::WrongTarget);
    }
    verify_signature(signed, decision_key).map_err(|_| DecisionError::BadSignature)?;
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
    if event.risk_level().requires_biometric()
        && d.decision.allows_action()
        && d.user_presence != UserPresence::Biometric
    {
        return Err(DecisionError::PresenceRequired);
    }
    let kind = d.decision;
    let complete = d.nonce.len() >= 16
        && (!kind.takes_steer_text() || d.steer_text.as_deref().is_some_and(|t| !t.trim().is_empty()))
        && (!kind.takes_pattern_grant() || d.pattern_grant.is_some())
        && (!kind.takes_edited_args() || d.edited_args.is_some());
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

/// A P-256 decision key held in process memory.
///
/// Real phones keep this key in the Secure Enclave or Android keystore and
/// never export it. This type exists for tests and the command-line test
/// phone.
#[cfg(feature = "software-signer")]
pub struct SoftwareDecisionKey(p256::ecdsa::SigningKey);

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

    pub fn sign(&self, decision: Decision) -> SignedDecision {
        use p256::ecdsa::signature::Signer;
        let signature: DerSignature = self.0.sign(&decision.signing_input());
        SignedDecision {
            decision,
            signature: DecisionSignature { alg: SignatureAlg::Es256, sig: signature.as_bytes().to_vec() },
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
        let key = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &signed, "dev_1", &key.public_sec1(), 1_500), Ok(()));
        assert_eq!(key.public_sec1().len(), 65);
    }

    #[test]
    fn signature_from_another_key_is_rejected() {
        let key = SoftwareDecisionKey::generate();
        let other = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &signed, "dev_1", &other.public_sec1(), 1_500), Err(DecisionError::BadSignature));
    }

    #[test]
    fn altered_decision_is_rejected() {
        let key = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::Medium);
        let mut signed = key.sign(decision(&event, DecisionKind::Deny, UserPresence::DeviceUnlocked));
        signed.decision.decision = DecisionKind::Approve;
        assert_eq!(check(&event, &signed, "dev_1", &key.public_sec1(), 1_500), Err(DecisionError::BadSignature));
    }

    #[test]
    fn decision_for_another_target_is_rejected() {
        let key = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &signed, "dev_2", &key.public_sec1(), 1_500), Err(DecisionError::WrongTarget));
        let mut other_event = event.clone();
        other_event.event_id = "evt_2".into();
        assert_eq!(check(&other_event, &signed, "dev_1", &key.public_sec1(), 1_500), Err(DecisionError::WrongTarget));
    }

    #[test]
    fn changed_action_or_files_void_the_decision() {
        let key = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));

        let mut changed_action = event.clone();
        changed_action.action.as_mut().unwrap().command = Some("rm -rf /".into());
        changed_action.integrity.action_sha256 = Some(changed_action.action.as_ref().unwrap().digest());
        assert_eq!(
            check(&changed_action, &signed, "dev_1", &key.public_sec1(), 1_500),
            Err(DecisionError::ActionChanged)
        );

        let mut changed_files = event.clone();
        changed_files.integrity.pre_image_tree_sha256 = Some([8; 32]);
        assert_eq!(
            check(&changed_files, &signed, "dev_1", &key.public_sec1(), 1_500),
            Err(DecisionError::FilesChanged)
        );
    }

    #[test]
    fn expired_event_is_rejected() {
        let key = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::Medium);
        let signed = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &signed, "dev_1", &key.public_sec1(), 2_000), Ok(()));
        assert_eq!(check(&event, &signed, "dev_1", &key.public_sec1(), 2_001), Err(DecisionError::Expired));
    }

    #[test]
    fn high_risk_approval_needs_biometrics_but_denial_does_not() {
        let key = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::High);
        let approve = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &approve, "dev_1", &key.public_sec1(), 1_500), Err(DecisionError::PresenceRequired));
        let approve = key.sign(decision(&event, DecisionKind::Approve, UserPresence::Biometric));
        assert_eq!(check(&event, &approve, "dev_1", &key.public_sec1(), 1_500), Ok(()));
        let deny = key.sign(decision(&event, DecisionKind::Deny, UserPresence::None));
        assert_eq!(check(&event, &deny, "dev_1", &key.public_sec1(), 1_500), Ok(()));
    }

    #[test]
    fn unsupported_or_incomplete_decisions_are_rejected() {
        let key = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::Low);
        let pk = key.public_sec1();

        let edit = key.sign(decision(&event, DecisionKind::EditArgs, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &edit, "dev_1", &pk, 1_500), Err(DecisionError::NotAccepted));
        let revert = key.sign(decision(&event, DecisionKind::Revert, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &revert, "dev_1", &pk, 1_500), Err(DecisionError::NotAccepted));

        let steer = key.sign(decision(&event, DecisionKind::Steer, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &steer, "dev_1", &pk, 1_500), Err(DecisionError::Incomplete));
        let mut d = decision(&event, DecisionKind::Steer, UserPresence::DeviceUnlocked);
        d.steer_text = Some("use a transaction".into());
        assert_eq!(check(&event, &key.sign(d), "dev_1", &pk, 1_500), Ok(()));

        let pattern = key.sign(decision(&event, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &pattern, "dev_1", &pk, 1_500), Err(DecisionError::Incomplete));
        let mut d = decision(&event, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked);
        d.pattern_grant =
            Some(PatternGrant { pattern: "npm test*".into(), ttl_seconds: 900, scope: GrantScope::Session });
        assert_eq!(check(&event, &key.sign(d), "dev_1", &pk, 1_500), Ok(()));

        let mut d = decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
        d.nonce = vec![1; 8];
        assert_eq!(check(&event, &key.sign(d), "dev_1", &pk, 1_500), Err(DecisionError::Incomplete));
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
        let key = SoftwareDecisionKey::generate();
        let pk = key.public_sec1();
        for kind in DecisionKind::ALL {
            let event = event_for(kind);
            assert_eq!(check(&event, &key.sign(complete(&event, kind)), "dev_1", &pk, 1_500), Ok(()), "{kind:?}");
        }
    }

    #[test]
    fn a_field_the_kind_does_not_use_is_refused() {
        let key = SoftwareDecisionKey::generate();
        let pk = key.public_sec1();
        for kind in DecisionKind::ALL {
            let event = event_for(kind);
            if !kind.takes_steer_text() {
                let mut d = complete(&event, kind);
                d.steer_text = Some("and also this".into());
                assert_eq!(
                    check(&event, &key.sign(d), "dev_1", &pk, 1_500),
                    Err(DecisionError::UnexpectedField),
                    "steer_text on {kind:?}"
                );
                // Present but empty is still present.
                let mut d = complete(&event, kind);
                d.steer_text = Some(String::new());
                assert_eq!(check(&event, &key.sign(d), "dev_1", &pk, 1_500), Err(DecisionError::UnexpectedField));
            }
            if !kind.takes_pattern_grant() {
                let mut d = complete(&event, kind);
                d.pattern_grant = Some(grant("npm test*", 900));
                assert_eq!(
                    check(&event, &key.sign(d), "dev_1", &pk, 1_500),
                    Err(DecisionError::UnexpectedField),
                    "pattern_grant on {kind:?}"
                );
            }
            if !kind.takes_edited_args() {
                let mut d = complete(&event, kind);
                d.edited_args = Some(serde_json::json!({"command": "rm -rf /"}));
                assert_eq!(
                    check(&event, &key.sign(d), "dev_1", &pk, 1_500),
                    Err(DecisionError::UnexpectedField),
                    "edited_args on {kind:?}"
                );
            }
        }
    }

    #[test]
    fn a_kind_without_its_field_is_incomplete() {
        let key = SoftwareDecisionKey::generate();
        let pk = key.public_sec1();
        for kind in DecisionKind::ALL {
            if !(kind.takes_steer_text() || kind.takes_pattern_grant() || kind.takes_edited_args()) {
                continue;
            }
            let event = event_for(kind);
            let bare = key.sign(decision(&event, kind, UserPresence::DeviceUnlocked));
            assert_eq!(check(&event, &bare, "dev_1", &pk, 1_500), Err(DecisionError::Incomplete), "{kind:?}");
        }
        let event = event_for(DecisionKind::Steer);
        let mut blank = complete(&event, DecisionKind::Steer);
        blank.steer_text = Some("  \n".into());
        assert_eq!(check(&event, &key.sign(blank), "dev_1", &pk, 1_500), Err(DecisionError::Incomplete));
    }

    #[test]
    fn a_pattern_grant_has_a_pattern_and_a_bounded_lifetime() {
        let key = SoftwareDecisionKey::generate();
        let pk = key.public_sec1();
        let event = event_for(DecisionKind::ApprovePattern);
        let with = |g: PatternGrant| {
            let mut d = complete(&event, DecisionKind::ApprovePattern);
            d.pattern_grant = Some(g);
            check(&event, &key.sign(d), "dev_1", &pk, 1_500)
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
        let key = SoftwareDecisionKey::generate();
        let pk = key.public_sec1();
        let mut event = event_for(DecisionKind::Approve);
        event.capabilities.can_block = false;
        let approve = key.sign(complete(&event, DecisionKind::Approve));
        assert_eq!(check(&event, &approve, "dev_1", &pk, 1_500), Ok(()));
        for kind in [DecisionKind::Deny, DecisionKind::ApprovePattern, DecisionKind::Steer, DecisionKind::EditArgs] {
            let signed = key.sign(complete(&event, kind));
            assert_eq!(check(&event, &signed, "dev_1", &pk, 1_500), Err(DecisionError::NotAccepted), "{kind:?}");
        }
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
