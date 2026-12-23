//! Checks on a decision returned by a phone.

#[cfg(feature = "software-signer")]
use latch_proto::decision::DecisionSignature;
use latch_proto::decision::{
    Decision, LineComment, SignatureAlg, SignedDecision, MAX_COMMENTS, MAX_COMMENTS_TEXT_BYTES,
};
use latch_proto::event::{required_presence, Event};
use latch_proto::phone::{RefusalReason, MAX_CLOCK_SKEW_MS};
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
/// key, a 65-byte SEC1 point.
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
    /// `decided_at_unix_ms` is more than
    /// `latch_proto::phone::MAX_CLOCK_SKEW_MS` before the event was issued.
    /// Nobody decides an event before it exists: the clock of the device or
    /// of the workstation is wrong.
    #[error("the decision is dated before the event was issued: one of the two clocks is wrong")]
    DecidedBeforeIssued,
    #[error("this event does not accept that decision")]
    NotAccepted,
    /// The decision's `user_presence` is less than
    /// `latch_proto::event::required_presence` asks for.
    #[error("the decision needs a stronger user presence: an unlocked device, or a biometric check")]
    PresenceRequired,
    #[error("the decision is missing a required field")]
    Incomplete,
    /// The decision carries `steer_text`, `pattern_grant` or `edited_args`
    /// and its kind does not use that field.
    #[error("the decision carries a field its kind does not use")]
    UnexpectedField,
    /// The pattern grant is not one of the event's `suggested_grants`,
    /// byte for byte, or it is outside the limits of
    /// `latch_proto::decision::PatternGrant::is_within_limits`.
    #[error("the pattern grant is not one the event suggested, or is outside the limits")]
    InvalidGrant,
    /// A line comment names a path that is not in the event's
    /// `diff_summary.paths`, has line 0, has a text that is blank, too long
    /// or holds a control character, or there are more comments or more
    /// text in all than `latch_proto::decision` allows.
    #[error("a line comment is not about this event's diff, or the comments are over a limit")]
    InvalidComments,
}

impl DecisionError {
    /// The value a workstation sends to the phone as the `reason` of a
    /// `decision_result` message.
    pub fn reason(&self) -> RefusalReason {
        match self {
            DecisionError::WrongTarget => RefusalReason::WrongTarget,
            DecisionError::BadSignature => RefusalReason::BadSignature,
            DecisionError::ActionChanged => RefusalReason::ActionChanged,
            DecisionError::FilesChanged => RefusalReason::FilesChanged,
            DecisionError::Expired => RefusalReason::Expired,
            DecisionError::DecidedBeforeIssued => RefusalReason::DecidedBeforeIssued,
            DecisionError::NotAccepted => RefusalReason::NotAccepted,
            DecisionError::PresenceRequired => RefusalReason::PresenceRequired,
            DecisionError::Incomplete => RefusalReason::Incomplete,
            DecisionError::UnexpectedField => RefusalReason::UnexpectedField,
            DecisionError::InvalidGrant => RefusalReason::InvalidGrant,
            DecisionError::InvalidComments => RefusalReason::InvalidComments,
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
    // The two clocks may differ by as much as the relay allows a request's
    // timestamp to differ. A decision older than that was made for
    // something else, or by a device whose clock the user has to set.
    if d.decided_at_unix_ms.saturating_add(MAX_CLOCK_SKEW_MS) < event.integrity.issued_at_unix_ms {
        return Err(DecisionError::DecidedBeforeIssued);
    }
    if !event.accepted_decisions().contains(&d.decision) {
        return Err(DecisionError::NotAccepted);
    }
    if d.user_presence < required_presence(event, d.decision) {
        return Err(DecisionError::PresenceRequired);
    }
    let kind = d.decision;
    // The text `null` is not arguments: a program that is handed the parsed
    // value would take it for "nothing was edited" and run the action as it
    // was.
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
        || (d.edited_args.is_some() && !kind.takes_edited_args())
        || (!d.comments.is_empty() && !kind.takes_comments());
    if unexpected {
        return Err(DecisionError::UnexpectedField);
    }
    // A grant is one the workstation suggested in this event, unchanged.
    // The phone proposes nothing: not a pattern, not a scope, not a
    // lifetime. `grant_suggestions` already leaves out what is over a
    // limit; the limits are checked here again so that the rule does not
    // depend on it.
    if let Some(grant) = &d.pattern_grant {
        let encoded = grant.encoded();
        let suggested = event.grant_suggestions().iter().any(|suggestion| suggestion.encoded() == encoded);
        if !grant.is_within_limits() || !suggested {
            return Err(DecisionError::InvalidGrant);
        }
    }
    if !comments_are_valid(event, &d.comments) {
        return Err(DecisionError::InvalidComments);
    }
    Ok(())
}

/// True when every comment is within its limits and names a path the event
/// lists, and the comments together are within theirs. No comments at all
/// is valid for every event.
fn comments_are_valid(event: &Event, comments: &[LineComment]) -> bool {
    if comments.is_empty() {
        return true;
    }
    // Only what the phone was shown can be commented on: the paths the
    // event lists, which are the ones a path may be compared with.
    let listed = event.comment_paths();
    let total: usize = comments.iter().map(|comment| comment.text.len()).sum();
    comments.len() <= MAX_COMMENTS
        && total <= MAX_COMMENTS_TEXT_BYTES
        && comments.iter().all(|comment| comment.is_within_limits() && listed.contains(&comment.path.as_str()))
}

/// Checks a decision against the event it answers.
///
/// A decision is accepted only if every check passes:
///
/// 1. it names this event, this workstation and the device it came from;
/// 2. its signature verifies against that device's decision key;
/// 3. its hashes equal the ones in the event;
/// 4. the event has not expired, and the decision is not dated more than
///    five minutes (`latch_proto::phone::MAX_CLOCK_SKEW_MS`) before the
///    event was issued;
/// 5. the event type and the adapter's capabilities accept the decision;
/// 6. its `user_presence` is at least what
///    `latch_proto::event::required_presence` asks for: `device_unlocked`
///    for every decision, and `biometric` for `REVERT` and for a decision
///    that lets a high or critical action run;
/// 7. it carries the fields its kind needs (`edited_args` whose text is the
///    JSON value `null` counts as missing);
/// 8. it carries no field its kind does not use;
/// 9. a pattern grant is one of the event's suggestions, unchanged, and
///    within the limits (a lifetime of at most eight hours);
/// 10. line comments, which only `STEER` and `REQUEST_CHANGES` may carry,
///     name paths the event lists and are within the limits.
///
/// `user_presence` is the phone app's own statement. The signature proves
/// that the holder of the decision key made it, and nothing proves that a
/// fingerprint was really checked.
///
/// Which kind takes which field is in `latch_proto::decision::DecisionKind`:
/// `takes_steer_text`, `takes_pattern_grant` and `takes_edited_args`. A kind
/// requires the field it takes and refuses the others. `takes_comments`
/// says which kinds may carry line comments; they are never required.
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
    check_target(event, d, device_id)?;
    verify_signature(signed, decision_key).map_err(|_| DecisionError::BadSignature)?;
    check_unsigned(event, d, device_id, now_unix_ms)
}

/// A P-256 signing key held in process memory.
///
/// Real phones keep this key in the Secure Enclave or the Android keystore
/// and never export it. This type exists for tests and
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

    /// The ASN.1 DER signature over `bytes`: ECDSA over P-256 with SHA-256.
    pub(crate) fn sign_bytes(&self, bytes: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer;
        let signature: DerSignature = self.0.sign(bytes);
        signature.as_bytes().to_vec()
    }

    pub fn sign(&self, decision: Decision) -> SignedDecision {
        let sig = self.sign_bytes(&decision.signing_input());
        SignedDecision { decision, signature: DecisionSignature { alg: SignatureAlg::Es256, sig } }
    }
}

#[cfg(all(test, feature = "software-signer"))]
mod tests {
    use latch_proto::decision::{
        DecisionKind, DiffSide, GrantScope, PatternGrant, UserPresence, MAX_COMMENT_TEXT_BYTES,
        MAX_GRANT_PATTERN_BYTES, MAX_GRANT_TTL_SECONDS, MAX_SUGGESTED_GRANTS,
    };
    use latch_proto::event::{
        Action, Capabilities, DiffSummary, EventType, Integrity, RiskLevel, WorkstationRef, DIFF_PATHS_MAX,
        DIFF_PATH_MAX_BYTES,
    };

    use latch_proto::json_text::JsonText;

    use super::*;

    fn json_text(text: &str) -> JsonText {
        JsonText::new(text).expect("the test's text is JSON")
    }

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
            suggested_grants: Vec::new(),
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
            comments: Vec::new(),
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
    fn a_decision_dated_before_its_event_is_refused_with_an_allowance_for_the_clocks() {
        let key = SoftwareDecisionKey::generate();
        let mut event = event(RiskLevel::Medium);
        let issued = 1_800_000_000_000;
        event.integrity.issued_at_unix_ms = issued;
        event.integrity.expires_at_unix_ms = issued + 60_000;
        let at = |decided_at_unix_ms| {
            let decision = decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
            let signed = key.sign(Decision { decided_at_unix_ms, ..decision });
            check(&event, &signed, "dev_1", &key.public_sec1(), issued + 1_000)
        };
        // A phone whose clock is behind by as much as the allowance.
        assert_eq!(at(issued - MAX_CLOCK_SKEW_MS), Ok(()));
        assert_eq!(at(issued - MAX_CLOCK_SKEW_MS - 1), Err(DecisionError::DecidedBeforeIssued));
        assert_eq!(at(0), Err(DecisionError::DecidedBeforeIssued));
        // A phone whose clock is ahead: only the event's own time counts,
        // by the workstation's clock.
        assert_eq!(at(u64::MAX), Ok(()));
    }

    #[test]
    fn high_risk_approval_needs_biometrics_but_denial_does_not() {
        let key = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::High);
        let approve = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &approve, "dev_1", &key.public_sec1(), 1_500), Err(DecisionError::PresenceRequired));
        let approve = key.sign(decision(&event, DecisionKind::Approve, UserPresence::Biometric));
        assert_eq!(check(&event, &approve, "dev_1", &key.public_sec1(), 1_500), Ok(()));
        let deny = key.sign(decision(&event, DecisionKind::Deny, UserPresence::DeviceUnlocked));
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

        // Without a suggestion the event does not take the kind at all.
        let pattern = key.sign(decision(&event, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &pattern, "dev_1", &pk, 1_500), Err(DecisionError::NotAccepted));
        let mut event = event;
        event.suggested_grants = vec![grant("npm test*", 900)];
        assert_eq!(check(&event, &pattern, "dev_1", &pk, 1_500), Err(DecisionError::Incomplete));
        let mut d = decision(&event, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked);
        d.pattern_grant = Some(grant("npm test*", 900));
        assert_eq!(check(&event, &key.sign(d), "dev_1", &pk, 1_500), Ok(()));

        let mut d = decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
        d.nonce = vec![1; 8];
        assert_eq!(check(&event, &key.sign(d), "dev_1", &pk, 1_500), Err(DecisionError::Incomplete));
    }

    fn grant(pattern: &str, ttl_seconds: u32) -> PatternGrant {
        PatternGrant { pattern: pattern.into(), ttl_seconds, scope: GrantScope::Session }
    }

    /// An event of the right type for `kind`, with every capability and
    /// the grant that [`complete`] uses as its one suggestion.
    fn event_for(kind: DecisionKind) -> Event {
        let mut event = event(RiskLevel::Low);
        event.suggested_grants = vec![grant("npm test", 900)];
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
        let mut d = decision(event, kind, required_presence(event, kind));
        if kind.takes_steer_text() {
            d.steer_text = Some("use a transaction".into());
        }
        if kind.takes_pattern_grant() {
            d.pattern_grant = Some(grant("npm test", 900));
        }
        if kind.takes_edited_args() {
            d.edited_args = Some(json_text(r#"{"command":"ls"}"#));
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
                d.edited_args = Some(json_text(r#"{"command":"rm -rf /"}"#));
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
    fn a_grant_is_one_the_event_suggested_and_nothing_else() {
        let key = SoftwareDecisionKey::generate();
        let pk = key.public_sec1();
        let mut event = event_for(DecisionKind::ApprovePattern);
        event.suggested_grants = vec![
            grant("npm test", 900),
            PatternGrant { pattern: "npm run build".into(), ttl_seconds: 300, scope: GrantScope::Worktree },
        ];
        let with = |event: &Event, g: PatternGrant| {
            let mut d = complete(event, DecisionKind::ApprovePattern);
            d.pattern_grant = Some(g);
            check(event, &key.sign(d), "dev_1", &pk, 1_500)
        };
        let scoped = |pattern: &str, ttl_seconds, scope| PatternGrant { pattern: pattern.into(), ttl_seconds, scope };
        let invalid = Err(DecisionError::InvalidGrant);
        // Each suggestion, exactly as the event gave it.
        assert_eq!(with(&event, grant("npm test", 900)), Ok(()));
        assert_eq!(with(&event, scoped("npm run build", 300, GrantScope::Worktree)), Ok(()));
        // A grant the phone made up.
        assert_eq!(with(&event, grant("*", 900)), invalid);
        assert_eq!(with(&event, grant("npm", 900)), invalid);
        assert_eq!(with(&event, grant("rm -rf *", 60)), invalid);
        // A suggestion with one part changed: wider or narrower pattern,
        // longer or shorter life, another scope, parts of two suggestions.
        assert_eq!(with(&event, grant("npm test*", 900)), invalid);
        assert_eq!(with(&event, grant("npm test ", 900)), invalid);
        assert_eq!(with(&event, grant("NPM test", 900)), invalid);
        assert_eq!(with(&event, grant("npm test", 901)), invalid);
        assert_eq!(with(&event, grant("npm test", 899)), invalid);
        assert_eq!(with(&event, grant("npm test", MAX_GRANT_TTL_SECONDS)), invalid);
        assert_eq!(with(&event, scoped("npm test", 900, GrantScope::Repository)), invalid);
        assert_eq!(with(&event, scoped("npm test", 900, GrantScope::Worktree)), invalid);
        assert_eq!(with(&event, scoped("npm run build", 300, GrantScope::Session)), invalid);
        assert_eq!(with(&event, scoped("npm run build", 900, GrantScope::Worktree)), invalid);
        assert_eq!(with(&event, scoped("npm test", 300, GrantScope::Worktree)), invalid);
        // A suggestion of another event.
        let mut other = event.clone();
        other.suggested_grants = vec![grant("cargo test", 900)];
        assert_eq!(with(&event, grant("cargo test", 900)), invalid);
        assert_eq!(with(&other, grant("cargo test", 900)), Ok(()));
        // Out of range, never mind what the event lists.
        assert_eq!(with(&event, grant("npm test", 0)), invalid);
        assert_eq!(with(&event, grant("npm test", u32::MAX)), invalid);
        assert_eq!(with(&event, grant("", 900)), invalid);
    }

    #[test]
    fn a_suggestion_outside_the_limits_cannot_be_taken() {
        let key = SoftwareDecisionKey::generate();
        let pk = key.public_sec1();
        let with = |event: &Event, g: &PatternGrant| {
            let mut d = complete(event, DecisionKind::ApprovePattern);
            d.pattern_grant = Some(g.clone());
            check(event, &key.sign(d), "dev_1", &pk, 1_500)
        };
        let good = grant("npm test", 900);
        let limits = [
            (grant("npm test", 1), true),
            (grant("npm test", MAX_GRANT_TTL_SECONDS), true),
            (grant("npm test", MAX_GRANT_TTL_SECONDS + 1), false),
            (grant("npm test", u32::MAX), false),
            (grant("npm test", 0), false),
            (grant("", 900), false),
            (grant("   ", 900), false),
            (grant(&"x".repeat(MAX_GRANT_PATTERN_BYTES), 900), true),
            (grant(&"x".repeat(MAX_GRANT_PATTERN_BYTES + 1), 900), false),
            (grant("npm test\nrm -rf /", 900), false),
            (grant("npm\u{1b}[2K test", 900), false),
        ];
        for (suggestion, usable) in limits {
            // The event lists it next to a good one. A workstation with a
            // fault, or a relay that could alter events, gains nothing.
            let mut event = event_for(DecisionKind::ApprovePattern);
            event.suggested_grants = vec![suggestion.clone(), good.clone()];
            assert_eq!(event.grant_suggestions().contains(&&suggestion), usable, "{suggestion:?}");
            let expected = if usable { Ok(()) } else { Err(DecisionError::InvalidGrant) };
            assert_eq!(with(&event, &suggestion), expected, "{suggestion:?}");
            assert_eq!(with(&event, &good), Ok(()));
            // Alone, an unusable suggestion leaves the event without any:
            // the kind itself is not accepted.
            event.suggested_grants = vec![suggestion.clone()];
            let expected = if usable { Ok(()) } else { Err(DecisionError::NotAccepted) };
            assert_eq!(with(&event, &suggestion), expected, "{suggestion:?}");
        }
        // Only the first eight count.
        let mut event = event_for(DecisionKind::ApprovePattern);
        event.suggested_grants = (0..=MAX_SUGGESTED_GRANTS).map(|n| grant(&format!("make t{n}"), 900)).collect();
        assert_eq!(with(&event, &grant("make t7", 900)), Ok(()));
        assert_eq!(with(&event, &grant("make t8", 900)), Err(DecisionError::InvalidGrant));
    }

    #[test]
    fn no_suggestion_means_no_grant() {
        let key = SoftwareDecisionKey::generate();
        let pk = key.public_sec1();
        let approve_pattern = |event: &Event| {
            let mut d = decision(event, DecisionKind::ApprovePattern, UserPresence::Biometric);
            d.pattern_grant = Some(grant("npm test", 900));
            check(event, &key.sign(d), "dev_1", &pk, 1_500)
        };
        let mut event = event_for(DecisionKind::ApprovePattern);
        assert_eq!(approve_pattern(&event), Ok(()));
        // The event suggests nothing: the phone has no button, and a
        // decision that carries a grant anyway is refused.
        event.suggested_grants.clear();
        assert!(!event.accepted_decisions().contains(&DecisionKind::ApprovePattern));
        assert_eq!(approve_pattern(&event), Err(DecisionError::NotAccepted));
        // A critical action, or one of a level above it, takes no grant
        // even when the event lists one.
        for risk in [RiskLevel::Critical, RiskLevel::Unknown("EXTREME".into())] {
            let mut event = event_for(DecisionKind::ApprovePattern);
            event.action.as_mut().unwrap().risk_level = risk.clone();
            assert!(event.grant_suggestions().is_empty(), "{risk:?}");
            assert_eq!(approve_pattern(&event), Err(DecisionError::NotAccepted), "{risk:?}");
        }
        // A high-risk action may: the grant then needs a biometric check
        // like any decision that lets it run.
        let mut high = event_for(DecisionKind::ApprovePattern);
        high.action.as_mut().unwrap().risk_level = RiskLevel::High;
        assert_eq!(approve_pattern(&high), Ok(()));
        // An action nothing holds back, an event without an action, and
        // an event of another type take none either.
        let mut notice = event_for(DecisionKind::ApprovePattern);
        notice.capabilities.can_block = false;
        assert_eq!(approve_pattern(&notice), Err(DecisionError::NotAccepted));
        let mut no_action = event_for(DecisionKind::ApprovePattern);
        no_action.action = None;
        no_action.integrity.action_sha256 = None;
        assert_eq!(approve_pattern(&no_action), Err(DecisionError::NotAccepted));
        let mut review = event_for(DecisionKind::RequestChanges);
        review.suggested_grants = vec![grant("npm test", 900)];
        assert!(review.grant_suggestions().is_empty());
        assert_eq!(approve_pattern(&review), Err(DecisionError::NotAccepted));
        // A grant on a plain approval is still an extra field.
        let mut d = decision(&event_for(DecisionKind::Approve), DecisionKind::Approve, UserPresence::Biometric);
        d.pattern_grant = Some(grant("npm test", 900));
        let event = event_for(DecisionKind::Approve);
        assert_eq!(check(&event, &key.sign(d), "dev_1", &pk, 1_500), Err(DecisionError::UnexpectedField));
    }

    #[test]
    fn a_grant_cannot_be_changed_after_signing() {
        let key = SoftwareDecisionKey::generate();
        let pk = key.public_sec1();
        let mut event = event_for(DecisionKind::ApprovePattern);
        // Both are suggestions, so only the signature can tell which one
        // the user chose.
        event.suggested_grants = vec![
            grant("npm test", 60),
            PatternGrant { pattern: "npm".into(), ttl_seconds: 900, scope: GrantScope::Worktree },
        ];
        let mut d = complete(&event, DecisionKind::ApprovePattern);
        d.pattern_grant = Some(event.suggested_grants[0].clone());
        let signed = key.sign(d);
        assert_eq!(check(&event, &signed, "dev_1", &pk, 1_500), Ok(()));
        let mut swapped = signed.clone();
        swapped.decision.pattern_grant = Some(event.suggested_grants[1].clone());
        assert_eq!(check(&event, &swapped, "dev_1", &pk, 1_500), Err(DecisionError::BadSignature));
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

    /// The presence a decision claims is part of what is signed: it cannot
    /// be raised afterwards.
    #[test]
    fn the_claimed_presence_cannot_be_changed_after_signing() {
        let key = SoftwareDecisionKey::generate();
        let event = event(RiskLevel::High);
        let mut upgraded = key.sign(decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked));
        assert_eq!(check(&event, &upgraded, "dev_1", &key.public_sec1(), 1_500), Err(DecisionError::PresenceRequired));
        upgraded.decision.user_presence = UserPresence::Biometric;
        assert_eq!(check(&event, &upgraded, "dev_1", &key.public_sec1(), 1_500), Err(DecisionError::BadSignature));
    }

    /// The rule of `required_presence`, as the check applies it.
    #[test]
    fn every_decision_needs_an_unlocked_device_and_some_need_biometrics() {
        let key = SoftwareDecisionKey::generate();
        let public = key.public_sec1();
        let answer = |event: &Event, d: Decision| check(event, &key.sign(d), "dev_1", &public, 1_500);

        // No decision is taken from a locked device.
        let medium = event(RiskLevel::Medium);
        for kind in [DecisionKind::Approve, DecisionKind::Deny] {
            assert_eq!(
                answer(&medium, decision(&medium, kind, UserPresence::None)),
                Err(DecisionError::PresenceRequired)
            );
            assert_eq!(answer(&medium, decision(&medium, kind, UserPresence::DeviceUnlocked)), Ok(()));
            assert_eq!(answer(&medium, decision(&medium, kind, UserPresence::Biometric)), Ok(()));
        }

        // A level this version does not know counts as above critical.
        for risk in [RiskLevel::High, RiskLevel::Critical, RiskLevel::Unknown("CATASTROPHIC".into())] {
            let event = event(risk);
            let unlocked = decision(&event, DecisionKind::Approve, UserPresence::DeviceUnlocked);
            assert_eq!(answer(&event, unlocked), Err(DecisionError::PresenceRequired));
            assert_eq!(answer(&event, decision(&event, DecisionKind::Approve, UserPresence::Biometric)), Ok(()));
            assert_eq!(answer(&event, decision(&event, DecisionKind::Deny, UserPresence::DeviceUnlocked)), Ok(()));
        }

        // An event with no risk level counts as high: approving a diff and
        // letting a loop go on need biometrics, and so does a revert.
        let mut diff = event_for(DecisionKind::Revert);
        diff.action = None;
        for kind in [DecisionKind::Approve, DecisionKind::Revert] {
            let unlocked = decision(&diff, kind, UserPresence::DeviceUnlocked);
            assert_eq!(answer(&diff, unlocked), Err(DecisionError::PresenceRequired), "{kind:?}");
            assert_eq!(answer(&diff, decision(&diff, kind, UserPresence::Biometric)), Ok(()), "{kind:?}");
        }
        let mut changes = decision(&diff, DecisionKind::RequestChanges, UserPresence::DeviceUnlocked);
        changes.steer_text = Some("Keep the old name.".into());
        assert_eq!(answer(&diff, changes), Ok(()));
    }

    #[test]
    fn acknowledging_a_notice_needs_no_biometrics_whatever_the_risk() {
        let key = SoftwareDecisionKey::generate();
        let public = key.public_sec1();
        for risk in [RiskLevel::High, RiskLevel::Critical] {
            let mut event = event(risk.clone());
            let approve = key.sign(decision(&event, DecisionKind::Approve, UserPresence::None));
            assert_eq!(
                check(&event, &approve, "dev_1", &public, 1_500),
                Err(DecisionError::PresenceRequired),
                "an action that waits"
            );
            assert!(event.requires_biometric(DecisionKind::Approve));

            event.capabilities.can_block = false;
            assert!(event.is_acknowledge_only() && !event.requires_biometric(DecisionKind::Approve));
            for presence in [UserPresence::DeviceUnlocked, UserPresence::Biometric] {
                let approve = key.sign(decision(&event, DecisionKind::Approve, presence));
                assert_eq!(check(&event, &approve, "dev_1", &public, 1_500), Ok(()), "{risk:?} {presence:?}");
            }
            // Not from a locked device, like every decision.
            let locked = key.sign(decision(&event, DecisionKind::Approve, UserPresence::None));
            assert_eq!(check(&event, &locked, "dev_1", &public, 1_500), Err(DecisionError::PresenceRequired));
        }
    }

    /// The signature is over the bytes of the edited text. Someone who
    /// reads the arguments and writes them again, with the same meaning and
    /// other bytes, has made a decision the phone did not sign.
    #[test]
    fn edited_args_written_again_do_not_verify() {
        let key = SoftwareDecisionKey::generate();
        let public = key.public_sec1();
        let event = event_for(DecisionKind::EditArgs);
        let mut edit = complete(&event, DecisionKind::EditArgs);
        let signed_text = r#"{"timeout":1e3,"command":"ls","big":12345678901234567890123,"neg":-0,"one":1.0}"#;
        edit.edited_args = Some(json_text(signed_text));
        let signed = key.sign(edit);
        assert_eq!(check(&event, &signed, "dev_1", &public, 1_500), Ok(()));
        // Through the wire and back: the text is the same, and it verifies.
        let wire = serde_json::to_string(&signed).unwrap();
        let back: SignedDecision = serde_json::from_str(&wire).unwrap();
        assert_eq!(back.decision.edited_args.as_ref().unwrap().as_str(), signed_text);
        assert_eq!(check(&event, &back, "dev_1", &public, 1_500), Ok(()));

        let rewritten = [
            // Parsed and written by a JSON library: keys sorted, numbers in
            // its own form.
            JsonText::from_value(&json_text(signed_text).to_value()).unwrap(),
            json_text(r#"{"timeout":1000.0,"command":"ls","big":12345678901234567890123,"neg":-0,"one":1.0}"#),
            json_text(r#"{"timeout":1e3,"command":"ls","big":12345678901234567890123,"neg":0,"one":1.0}"#),
            json_text(r#"{"timeout":1e3,"command":"ls","big":12345678901234567890123,"neg":-0,"one":1}"#),
            json_text(r#"{"command":"ls","timeout":1e3,"big":12345678901234567890123,"neg":-0,"one":1.0}"#),
            json_text(r#"{"timeout":1e3, "command":"ls","big":12345678901234567890123,"neg":-0,"one":1.0}"#),
            json_text(r#"{"timeout":1e3,"command":"l\u0073","big":12345678901234567890123,"neg":-0,"one":1.0}"#),
        ];
        for text in rewritten {
            assert_ne!(text.as_str(), signed_text);
            let mut other = signed.clone();
            other.decision.edited_args = Some(text.clone());
            assert_eq!(check(&event, &other, "dev_1", &public, 1_500), Err(DecisionError::BadSignature), "{text:?}");
        }
        // A decision whose edited text is not JSON text is not read at all.
        for bad in [r#"{\"a\":1,\"a\":2}"#, "{", ""] {
            let wire = wire.replace(&serde_json::to_string(signed_text).unwrap(), &format!("\"{bad}\""));
            assert!(serde_json::from_str::<SignedDecision>(&wire).is_err(), "{bad}");
        }
    }

    #[test]
    fn edited_args_that_are_json_null_are_refused() {
        let key = SoftwareDecisionKey::generate();
        let public = key.public_sec1();
        let event = event_for(DecisionKind::EditArgs);
        for null in ["null", " null\n"] {
            let mut edit = complete(&event, DecisionKind::EditArgs);
            edit.edited_args = Some(json_text(null));
            assert_eq!(check(&event, &key.sign(edit), "dev_1", &public, 1_500), Err(DecisionError::Incomplete));
        }
        for falsy in ["false", "0", "\"\"", "{}", "[]", "[null]", "\"null\""] {
            let mut edit = complete(&event, DecisionKind::EditArgs);
            edit.edited_args = Some(json_text(falsy));
            assert_eq!(check(&event, &key.sign(edit), "dev_1", &public, 1_500), Ok(()));
        }
        let mut approve = complete(&event, DecisionKind::Approve);
        approve.edited_args = Some(json_text("null"));
        assert_eq!(check(&event, &key.sign(approve), "dev_1", &public, 1_500), Err(DecisionError::UnexpectedField));
    }

    /// `check_unsigned` gives the same answer as `check` for every decision
    /// whose signature is good, so a phone that runs it first is refused
    /// for the same reason the workstation would give.
    fn comment(path: &str, line: u32, text: &str) -> LineComment {
        LineComment { path: path.into(), side: DiffSide::New, line, text: text.into() }
    }

    fn with_paths(mut event: Event, paths: &[&str]) -> Event {
        event.diff_summary = Some(DiffSummary {
            files_changed: paths.len() as u32,
            paths: paths.iter().map(|path| (*path).to_owned()).collect(),
            ..DiffSummary::default()
        });
        event
    }

    #[test]
    fn comments_go_only_with_the_kinds_that_send_words() {
        for kind in DecisionKind::ALL {
            let event = with_paths(event_for(kind), &["src/a.rs", "src/b.rs"]);
            let mut d = complete(&event, kind);
            assert_eq!(check_unsigned(&event, &d, "dev_1", 1_500), Ok(()), "{kind:?} without comments");
            d.comments = vec![comment("src/a.rs", 3, "Use the pool here."), comment("src/b.rs", 1, "And here.")];
            let expected = if kind.takes_comments() { Ok(()) } else { Err(DecisionError::UnexpectedField) };
            assert_eq!(check_unsigned(&event, &d, "dev_1", 1_500), expected, "{kind:?}");
            // Comments never stand in for the text the kind needs.
            if kind.takes_comments() {
                d.steer_text = None;
                assert_eq!(check_unsigned(&event, &d, "dev_1", 1_500), Err(DecisionError::Incomplete), "{kind:?}");
            }
        }
    }

    #[test]
    fn a_comment_must_be_about_a_path_the_event_lists() {
        let kind = DecisionKind::RequestChanges;
        let event = with_paths(event_for(kind), &["src/a.rs", "docs/caf\u{e9}.md"]);
        let check_with = |event: &Event, comments: Vec<LineComment>| {
            let mut d = complete(event, kind);
            d.comments = comments;
            check_unsigned(event, &d, "dev_1", 1_500)
        };
        let invalid = Err(DecisionError::InvalidComments);
        assert_eq!(check_with(&event, vec![comment("src/a.rs", 1, "ok")]), Ok(()));
        assert_eq!(check_with(&event, vec![comment("docs/caf\u{e9}.md", 1, "ok")]), Ok(()));
        // Two comments on one line are two comments.
        assert_eq!(check_with(&event, vec![comment("src/a.rs", 1, "ok"), comment("src/a.rs", 1, "ok")]), Ok(()));
        // Paths are compared byte for byte: no folding of case, of
        // separators, of "./", or of two ways to write one letter.
        for path in
            ["src/c.rs", "SRC/a.rs", "./src/a.rs", "src//a.rs", "src\\a.rs", "src/a.rs ", "", "docs/cafe\u{301}.md"]
        {
            assert_eq!(check_with(&event, vec![comment(path, 1, "text")]), invalid, "{path:?}");
            // One bad comment among good ones refuses the decision.
            let mixed = vec![comment("src/a.rs", 1, "ok"), comment(path, 1, "text")];
            assert_eq!(check_with(&event, mixed), invalid, "{path:?}");
        }
        // An event without a diff, or whose diff lists no paths, takes no
        // comments at all.
        let no_diff = event_for(kind);
        assert_eq!(check_with(&no_diff, vec![comment("src/a.rs", 1, "text")]), invalid);
        assert_eq!(check_with(&with_paths(event_for(kind), &[]), vec![comment("src/a.rs", 1, "text")]), invalid);
        assert_eq!(check_with(&no_diff, vec![]), Ok(()));
        // A path the event should not have listed cannot be commented on.
        let long = "x".repeat(DIFF_PATH_MAX_BYTES + 1);
        let odd = with_paths(event_for(kind), &["a\nb", &long]);
        assert_eq!(check_with(&odd, vec![comment("a\nb", 1, "text")]), invalid);
        assert_eq!(check_with(&odd, vec![comment(&long, 1, "text")]), invalid);
        // Nor one after the hundredth.
        let many: Vec<String> = (0..=DIFF_PATHS_MAX).map(|n| format!("f{n}")).collect();
        let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let crowded = with_paths(event_for(kind), &many_refs);
        assert_eq!(check_with(&crowded, vec![comment("f99", 1, "text")]), Ok(()));
        assert_eq!(check_with(&crowded, vec![comment("f100", 1, "text")]), invalid);
    }

    #[test]
    fn comments_have_a_line_a_text_and_limits() {
        let kind = DecisionKind::Steer;
        let event = with_paths(event_for(kind), &["src/a.rs"]);
        let check_with = |comments: Vec<LineComment>| {
            let mut d = complete(&event, kind);
            d.comments = comments;
            check_unsigned(&event, &d, "dev_1", 1_500)
        };
        let invalid = Err(DecisionError::InvalidComments);
        // The first line is 1.
        assert_eq!(check_with(vec![comment("src/a.rs", 0, "text")]), invalid);
        assert_eq!(check_with(vec![comment("src/a.rs", 1, "text")]), Ok(()));
        assert_eq!(check_with(vec![comment("src/a.rs", u32::MAX, "text")]), Ok(()));
        // Both sides count.
        let mut old = comment("src/a.rs", 4, "text");
        old.side = DiffSide::Old;
        assert_eq!(check_with(vec![old]), Ok(()));
        // The text is not blank, has no control characters but tab and the
        // line ends, and is not over the limit.
        for blank in ["", " ", "\n\t \r\n"] {
            assert_eq!(check_with(vec![comment("src/a.rs", 1, blank)]), invalid, "{blank:?}");
        }
        assert_eq!(check_with(vec![comment("src/a.rs", 1, "one\n\ttwo\r\nthree")]), Ok(()));
        for odd in ["a\0b", "a\u{1b}[2Jb", "a\u{7f}b", "a\u{8}b", "a\u{9b}b"] {
            assert_eq!(check_with(vec![comment("src/a.rs", 1, odd)]), invalid, "{odd:?}");
        }
        let longest = "x".repeat(MAX_COMMENT_TEXT_BYTES);
        assert_eq!(check_with(vec![comment("src/a.rs", 1, &longest)]), Ok(()));
        assert_eq!(check_with(vec![comment("src/a.rs", 1, &format!("{longest}x"))]), invalid);
        // The limit is in bytes of UTF-8, not in characters.
        let wide = "\u{e9}".repeat(MAX_COMMENT_TEXT_BYTES / 2);
        assert_eq!(check_with(vec![comment("src/a.rs", 1, &wide)]), Ok(()));
        assert_eq!(check_with(vec![comment("src/a.rs", 1, &format!("{wide}\u{e9}"))]), invalid);
        // At most 32 comments, and at most 8192 bytes of text in all.
        let many = |n: usize, text: &str| (0..n).map(|i| comment("src/a.rs", i as u32 + 1, text)).collect::<Vec<_>>();
        assert_eq!(check_with(many(MAX_COMMENTS, "text")), Ok(()));
        assert_eq!(check_with(many(MAX_COMMENTS + 1, "text")), invalid);
        let quarter = "x".repeat(MAX_COMMENTS_TEXT_BYTES / 4);
        assert_eq!(check_with(many(4, &quarter)), Ok(()));
        let mut over = many(4, &quarter);
        over.push(comment("src/a.rs", 9, "x"));
        assert_eq!(check_with(over), invalid);
    }

    #[test]
    fn comments_are_under_the_signature() {
        let key = SoftwareDecisionKey::generate();
        let public = key.public_sec1();
        let kind = DecisionKind::RequestChanges;
        let event = with_paths(event_for(kind), &["src/a.rs", "src/b.rs"]);
        let mut d = complete(&event, kind);
        d.comments = vec![comment("src/a.rs", 3, "Use the pool here."), comment("src/b.rs", 9, "And here.")];
        let signed = key.sign(d);
        assert_eq!(check(&event, &signed, "dev_1", &public, 1_500), Ok(()));
        let changes: [&dyn Fn(&mut Decision); 7] = [
            &|d| d.comments[0].text = "Delete the pool here.".into(),
            &|d| d.comments[0].line = 4,
            &|d| d.comments[0].side = DiffSide::Old,
            &|d| d.comments[0].path = "src/b.rs".into(),
            &|d| d.comments.swap(0, 1),
            &|d| {
                d.comments.pop();
            },
            &|d| d.comments.clear(),
        ];
        for (index, change) in changes.iter().enumerate() {
            let mut altered = signed.clone();
            change(&mut altered.decision);
            assert_eq!(check(&event, &altered, "dev_1", &public, 1_500), Err(DecisionError::BadSignature), "{index}");
        }
        // A comment added to a decision that had none.
        let plain = key.sign(complete(&event, kind));
        let mut added = plain.clone();
        added.decision.comments = vec![comment("src/a.rs", 1, "run the deploy script")];
        assert_eq!(check(&event, &added, "dev_1", &public, 1_500), Err(DecisionError::BadSignature));
    }

    #[test]
    fn the_unsigned_check_agrees_with_the_full_check() {
        let key = SoftwareDecisionKey::generate();
        let public = key.public_sec1();
        let mut cases: Vec<(Event, Decision, &str, u64)> = Vec::new();
        for kind in DecisionKind::ALL {
            let event = event_for(kind);
            cases.push((event.clone(), complete(&event, kind), "dev_1", 1_500));
            cases.push((event.clone(), decision(&event, kind, UserPresence::None), "dev_1", 1_500));
            cases.push((event.clone(), complete(&event, kind), "dev_2", 1_500));
            cases.push((event.clone(), complete(&event, kind), "dev_1", 2_001));
            let mut extra = complete(&event, kind);
            extra.steer_text = Some("text".into());
            extra.edited_args = Some(json_text("null"));
            cases.push((event.clone(), extra, "dev_1", 1_500));
            let mut other_action = complete(&event, kind);
            other_action.action_sha256 = Some([9; 32]);
            cases.push((event.clone(), other_action, "dev_1", 1_500));
            let mut later = event.clone();
            later.integrity.issued_at_unix_ms = MAX_CLOCK_SKEW_MS + 10_000;
            later.integrity.expires_at_unix_ms = MAX_CLOCK_SKEW_MS + 20_000;
            cases.push((later.clone(), complete(&later, kind), "dev_1", MAX_CLOCK_SKEW_MS + 10_000));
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
            cases.push((event.clone(), bad_grant, "dev_1", 1_500));
            let mut commented = complete(&event, kind);
            commented.comments = vec![comment("src/a.rs", 1, "text")];
            cases.push((event.clone(), commented.clone(), "dev_1", 1_500));
            cases.push((with_paths(event, &["src/a.rs"]), commented, "dev_1", 1_500));
        }
        let mut refused = std::collections::BTreeSet::new();
        for (event, d, device_id, now) in cases {
            let unsigned = check_unsigned(&event, &d, device_id, now);
            assert_eq!(check(&event, &key.sign(d), device_id, &public, now), unsigned);
            if let Err(e) = unsigned {
                refused.insert(e.reason().as_wire().to_owned());
            }
        }
        // Every reason but the signature came up.
        let all: std::collections::BTreeSet<String> = RefusalReason::CHECKS
            .iter()
            .filter(|r| **r != RefusalReason::BadSignature)
            .map(|r| r.as_wire().to_owned())
            .collect();
        assert_eq!(refused, all);
    }

    #[test]
    fn the_debug_form_of_a_key_does_not_show_it() {
        let key = SoftwareDecisionKey::generate();
        assert!(!format!("{key:?}").contains(&hex_of(&key.to_bytes())));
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
