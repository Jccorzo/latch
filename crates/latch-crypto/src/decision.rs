//! Checks on a decision returned by a phone.

use latch_proto::decision::{Decision, DecisionKind, DecisionSignature, SignatureAlg, SignedDecision, UserPresence};
use latch_proto::event::Event;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};

use crate::CryptoError;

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
/// 7. it carries the fields its kind needs.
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
    let complete = d.nonce.len() >= 16
        && match d.decision {
            DecisionKind::Steer | DecisionKind::RequestChanges => {
                d.steer_text.as_deref().is_some_and(|t| !t.trim().is_empty())
            }
            DecisionKind::ApprovePattern => d.pattern_grant.is_some(),
            DecisionKind::EditArgs => d.edited_args.is_some(),
            _ => true,
        };
    if !complete {
        return Err(DecisionError::Incomplete);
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
    use latch_proto::decision::{GrantScope, PatternGrant};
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
