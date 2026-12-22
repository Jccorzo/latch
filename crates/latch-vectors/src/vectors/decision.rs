//! Vectors for decision signing and the checks on a returned decision.

use std::collections::BTreeMap;

use latch_crypto::decision::{check, check_unsigned, verify_signature, DecisionKeys, SoftwareDecisionKeys};
use latch_proto::decision::{
    Decision, DecisionKind, DecisionSignature, GrantScope, PatternGrant, SignatureAlg, SignedDecision, UserPresence,
    MAX_GRANT_TTL_SECONDS,
};
use latch_proto::encoding::canonical_json;
use latch_proto::event::{Event, RiskLevel};
use serde::{Deserialize, Serialize};

use crate::fixtures;
use crate::parts::{decision_error_name, join, unhex, unhex_n, Part, Parts};

/// Contents of `vectors/decision.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// P-256 secret decision key of the paired device (fake), 32 bytes. It
    /// signs decisions whose `user_presence` is `none` or `device_unlocked`.
    pub decision_secret_hex: String,
    /// Its public key: SEC1 uncompressed point, 65 bytes.
    pub decision_public_sec1_hex: String,
    /// P-256 secret presence key of the paired device (fake), 32 bytes. It
    /// signs decisions whose `user_presence` is `biometric`.
    pub presence_secret_hex: String,
    /// Its public key: SEC1 uncompressed point, 65 bytes.
    pub presence_public_sec1_hex: String,
    /// Identifier of the paired device.
    pub device_id: String,
    /// The events the decisions answer, by name.
    pub events: BTreeMap<String, Event>,
    /// Decisions that MUST be accepted.
    pub vectors: Vec<DecisionVector>,
    /// Decisions that MUST be refused.
    pub rejections: Vec<DecisionRejection>,
    /// Decisions without a signature that the unsigned check MUST refuse.
    pub unsigned_rejections: Vec<UnsignedRejection>,
}

/// One decision that must be accepted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionVector {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// Name of the event in `events`.
    pub event: String,
    /// The signed bytes, split into named parts.
    pub signing_input_parts: Vec<Part>,
    /// The signed bytes.
    pub signing_input_hex: String,
    /// The ASN.1 DER signature.
    pub signature_der_hex: String,
    /// True when `signature_der_hex` is what a deterministic (RFC 6979)
    /// signer produces for this key and input. Platform keystores are not
    /// deterministic, so an implementation checks this only for its own
    /// software signer.
    pub signature_is_deterministic: bool,
    /// The decision as it travels, with its signature.
    pub signed: SignedDecision,
    /// The time at which the workstation checks it.
    pub now_unix_ms: u64,
}

/// One decision that must be refused.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// Name of the event in `events`.
    pub event: String,
    /// The decision as received.
    pub signed: SignedDecision,
    /// The device the envelope came from.
    pub device_id: String,
    /// The decision key the workstation holds for that device.
    pub decision_key_hex: String,
    /// The presence key the workstation holds for that device.
    pub presence_key_hex: String,
    /// The time at which the workstation checks it.
    pub now_unix_ms: u64,
    /// The check that fails.
    pub expected_error: String,
}

/// One decision that the check without a signature must refuse.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnsignedRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// Name of the event in `events`.
    pub event: String,
    /// The decision body, with no signature.
    pub decision: Decision,
    /// When true, set `edited_args` to JSON `null` in memory before
    /// checking. JSON cannot say this itself: a reader takes
    /// `"edited_args": null` for an absent field.
    pub set_edited_args_to_null: bool,
    /// The device that is about to send it.
    pub device_id: String,
    /// The time of the check.
    pub now_unix_ms: u64,
    /// The check that fails.
    pub expected_error: String,
}

/// The decision signing input, built from the rules in
/// `docs/protocol/04-decisions.md` and not by calling
/// `Decision::signing_input`.
pub fn signing_parts(d: &Decision) -> Parts {
    let grant = d.pattern_grant.as_ref().map(|g| {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(g.pattern.len() as u32).to_be_bytes());
        bytes.extend_from_slice(g.pattern.as_bytes());
        bytes.extend_from_slice(&g.ttl_seconds.to_be_bytes());
        bytes.push(match g.scope {
            GrantScope::Session => 0,
            GrantScope::Repository => 1,
        });
        bytes
    });
    let edited = d.edited_args.as_ref().map(canonical_json);
    Parts::new()
        .raw("tag", b"latch/v0/decision\0")
        .field("event_id", d.event_id.as_bytes())
        .field("workstation_id", d.workstation_id.as_bytes())
        .field("device_id", d.device_id.as_bytes())
        .field("decision", d.decision.as_wire().as_bytes())
        .opt_field("steer_text", d.steer_text.as_deref().map(str::as_bytes))
        .opt_field("pattern_grant", grant.as_deref())
        .opt_field("edited_args (canonical JSON)", edited.as_deref())
        .opt_field("action_sha256", d.action_sha256.as_ref().map(|h| h.as_slice()))
        .opt_field("pre_image_tree_sha256", d.pre_image_tree_sha256.as_ref().map(|h| h.as_slice()))
        .raw("decided_at_unix_ms", &d.decided_at_unix_ms.to_be_bytes())
        .field("nonce", &d.nonce)
        .field("user_presence", d.user_presence.as_wire().as_bytes())
}

/// Returns the other valid encoding of an ECDSA signature: the same `r` with
/// `s` replaced by `n - s`.
pub fn other_s(der: &[u8]) -> Vec<u8> {
    let signature = p256::ecdsa::Signature::from_der(der).expect("fixture signature is valid DER");
    let (r, s) = signature.split_scalars();
    let negated = -*s;
    let flipped = p256::ecdsa::Signature::from_scalars(r, negated).expect("negated scalar is not zero");
    flipped.to_der().as_bytes().to_vec()
}

/// Converts a DER signature to the fixed 64-byte `r || s` form.
pub fn der_to_fixed(der: &[u8]) -> Vec<u8> {
    p256::ecdsa::Signature::from_der(der).expect("fixture signature is valid DER").to_bytes().to_vec()
}

/// Re-encodes a DER signature with one unneeded zero byte in front of `r`.
/// The result names the same numbers and is not valid DER.
fn pad_r(der: &[u8]) -> Vec<u8> {
    // SEQUENCE (30) length, INTEGER (02) length r, INTEGER (02) length s.
    assert!(der[0] == 0x30 && der[2] == 0x02, "fixture signature has the expected shape");
    let r_len = der[3] as usize;
    let mut out = vec![0x30, der[1] + 1, 0x02, (r_len + 1) as u8, 0x00];
    out.extend_from_slice(&der[4..4 + r_len]);
    out.extend_from_slice(&der[4 + r_len..]);
    out
}

struct Builder {
    key: SoftwareDecisionKeys,
    events: BTreeMap<String, Event>,
    vectors: Vec<DecisionVector>,
    rejections: Vec<DecisionRejection>,
}

impl Builder {
    fn accept(&mut self, name: &str, description: &str, event: &str, decision: Decision) -> SignedDecision {
        let parts = signing_parts(&decision);
        let input = parts.bytes();
        let signed = self.key.sign(decision);
        self.vectors.push(DecisionVector {
            name: name.into(),
            description: description.into(),
            event: event.into(),
            signing_input_parts: parts.into_vec(),
            signing_input_hex: hex::encode(input),
            signature_der_hex: hex::encode(&signed.signature.sig),
            signature_is_deterministic: true,
            signed: signed.clone(),
            now_unix_ms: fixtures::DECIDED_AT + 500,
        });
        signed
    }

    fn reject(&mut self, name: &str, description: &str, event: &str, signed: SignedDecision, expected_error: &str) {
        self.rejections.push(DecisionRejection {
            name: name.into(),
            description: description.into(),
            event: event.into(),
            signed,
            device_id: fixtures::device_id(),
            decision_key_hex: hex::encode(self.key.public().decision_key),
            presence_key_hex: hex::encode(self.key.public().presence_key),
            now_unix_ms: fixtures::DECIDED_AT + 500,
            expected_error: expected_error.into(),
        });
    }

    /// Signs with the key that goes with the decision's `user_presence`.
    fn sign(&self, decision: Decision) -> SignedDecision {
        self.key.sign(decision)
    }
}

/// Builds the file.
pub fn generate() -> DecisionFile {
    use fixtures::decision;

    let key = fixtures::decision_keys();
    let other_key = fixtures::other_decision_key();
    let high = fixtures::approval_event(RiskLevel::High);
    let medium = fixtures::approval_event(RiskLevel::Medium);
    let mut no_steer = fixtures::approval_event(RiskLevel::Medium);
    no_steer.capabilities.can_steer = false;
    no_steer.capabilities.can_edit_args = false;
    let diff = fixtures::diff_event_inline();
    let looping = fixtures::loop_event();

    let mut b = Builder { key, events: BTreeMap::new(), vectors: Vec::new(), rejections: Vec::new() };
    b.events.insert("approval_high".into(), high.clone());
    b.events.insert("approval_medium".into(), medium.clone());
    b.events.insert("approval_medium_block_only".into(), no_steer.clone());
    // An adapter that can report the action but cannot hold it back. Every
    // other capability is on, to show that they do not matter then.
    let mut notice = fixtures::approval_event(RiskLevel::Medium);
    notice.capabilities.can_block = false;
    b.events.insert("approval_medium_cannot_block".into(), notice.clone());
    // The same for a high-risk action.
    let mut notice_high = fixtures::approval_event(RiskLevel::High);
    notice_high.capabilities.can_block = false;
    b.events.insert("approval_high_cannot_block".into(), notice_high.clone());
    b.events.insert("diff_review".into(), diff.clone());
    b.events.insert("loop_detected".into(), looping.clone());

    // Accepted decisions.
    let approve_medium = b.accept(
        "approve",
        "A plain approval of a medium-risk action. No optional field is set.",
        "approval_medium",
        decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked),
    );
    let approve_high = b.accept(
        "approve_high_with_biometric",
        "A high-risk action is approved with biometric user presence. Because user_presence is biometric, the \
         signature is made with the presence key and verified under it.",
        "approval_high",
        decision(&high, DecisionKind::Approve, UserPresence::Biometric),
    );
    b.accept(
        "approve_medium_with_biometric",
        "Biometric presence is allowed where it is not required. The presence key signs here too: the key \
         follows user_presence, not the risk level.",
        "approval_medium",
        decision(&medium, DecisionKind::Approve, UserPresence::Biometric),
    );
    b.accept(
        "deny_high_without_presence",
        "A denial needs no user presence, even for a high-risk action.",
        "approval_high",
        decision(&high, DecisionKind::Deny, UserPresence::None),
    );
    let mut steer = decision(&medium, DecisionKind::Steer, UserPresence::DeviceUnlocked);
    steer.steer_text = Some("Make the column nullable and add a backfill script.".into());
    let steer_signed = b.accept("steer", "A steer carries text for the agent.", "approval_medium", steer.clone());
    let mut pattern = decision(&medium, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked);
    pattern.pattern_grant = Some(fixtures::pattern_grant());
    b.accept(
        "approve_pattern",
        "An approval with a temporary rule. The grant is signed as one field: the length-prefixed pattern, the \
         lifetime as four bytes, and one scope byte (0 session, 1 repository).",
        "approval_medium",
        pattern,
    );
    let mut edit = decision(&medium, DecisionKind::EditArgs, UserPresence::DeviceUnlocked);
    edit.edited_args = Some(serde_json::json!({"background": false, "timeout": 120}));
    b.accept(
        "edit_args",
        "An approval with replacement arguments. They are signed in canonical JSON form.",
        "approval_medium",
        edit,
    );
    b.accept(
        "diff_approve",
        "A diff review has no action, so action_sha256 is absent in the event and in the decision. An event \
         without an action counts as low risk.",
        "diff_review",
        decision(&diff, DecisionKind::Approve, UserPresence::None),
    );
    let mut changes = decision(&diff, DecisionKind::RequestChanges, UserPresence::DeviceUnlocked);
    changes.steer_text = Some("Keep the retry count at 3.".into());
    b.accept("diff_request_changes", "REQUEST_CHANGES carries its text in steer_text.", "diff_review", changes);
    b.accept(
        "loop_kill",
        "A loop event has neither hash. Both are signed as absent.",
        "loop_detected",
        decision(&looping, DecisionKind::Kill, UserPresence::DeviceUnlocked),
    );
    let mut longest = decision(&medium, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked);
    longest.pattern_grant = Some(PatternGrant { ttl_seconds: MAX_GRANT_TTL_SECONDS, ..fixtures::pattern_grant() });
    b.accept(
        "approve_pattern_longest_lifetime",
        "A pattern grant of exactly 28800 seconds, eight hours. That is the longest lifetime accepted.",
        "approval_medium",
        longest,
    );
    b.accept(
        "acknowledge_cannot_block",
        "The event's adapter cannot block, so the action is not waiting. APPROVE is the one decision such an \
         event accepts; it acknowledges the notice.",
        "approval_medium_cannot_block",
        decision(&notice, DecisionKind::Approve, UserPresence::DeviceUnlocked),
    );
    b.accept(
        "acknowledge_high_risk_without_biometric",
        "A notice about a high-risk action. Acknowledging lets nothing run, so it needs no biometric check, \
         whatever the risk. Here it is sent from a notification, with user_presence none.",
        "approval_high_cannot_block",
        decision(&notice_high, DecisionKind::Approve, UserPresence::None),
    );
    b.accept(
        "acknowledge_high_risk_with_biometric",
        "The same acknowledgement after a biometric check, signed with the presence key. Also accepted.",
        "approval_high_cannot_block",
        decision(&notice_high, DecisionKind::Approve, UserPresence::Biometric),
    );
    let mut at_expiry = b.vectors[0].clone();
    at_expiry.name = "approve_at_expiry".into();
    at_expiry.description =
        "The same approval checked at exactly expires_at_unix_ms. The event expires only after that instant.".into();
    at_expiry.now_unix_ms = fixtures::EXPIRES_AT;
    b.vectors.push(at_expiry);
    let mut high_s = b.vectors[0].clone();
    high_s.name = "approve_other_s".into();
    high_s.description = "The same approval with the signature's S value replaced by n - S. Both forms verify: the \
                          workstation does not require a low S, because platform keystores do not produce one. A \
                          signature is therefore not a unique name for a decision."
        .into();
    high_s.signature_der_hex = hex::encode(other_s(&approve_medium.signature.sig));
    high_s.signature_is_deterministic = false;
    high_s.signed.signature.sig = other_s(&approve_medium.signature.sig);
    b.vectors.push(high_s);

    // Refused decisions.
    let mut altered = b.sign(decision(&medium, DecisionKind::Deny, UserPresence::DeviceUnlocked));
    altered.decision.decision = DecisionKind::Approve;
    b.reject(
        "altered_decision_kind",
        "Signed as DENY, then changed to APPROVE.",
        "approval_medium",
        altered,
        "bad_signature",
    );
    let mut altered = steer_signed.clone();
    altered.decision.steer_text = Some("Drop the column.".into());
    b.reject("altered_steer_text", "The text was changed after signing.", "approval_medium", altered, "bad_signature");
    let mut altered = approve_medium.clone();
    altered.decision.decided_at_unix_ms += 1;
    b.reject(
        "altered_time",
        "decided_at_unix_ms was changed after signing.",
        "approval_medium",
        altered,
        "bad_signature",
    );
    let mut altered = approve_medium.clone();
    altered.decision.nonce[0] ^= 1;
    b.reject("altered_nonce", "The nonce was changed after signing.", "approval_medium", altered, "bad_signature");
    let mut altered = approve_medium.clone();
    altered.decision.user_presence = UserPresence::Biometric;
    b.reject(
        "altered_user_presence",
        "user_presence was raised from device_unlocked to biometric after signing. The workstation now verifies \
         under the presence key, which did not sign.",
        "approval_medium",
        altered,
        "bad_signature",
    );
    let claimed = b.key.decision_key().sign(decision(&high, DecisionKind::Approve, UserPresence::Biometric));
    b.reject(
        "biometric_signed_by_decision_key",
        "A high-risk approval that says biometric and is signed with the decision key: what an app can produce \
         without a biometric check. The signing input is correct; the key is the wrong one of the two.",
        "approval_high",
        claimed,
        "bad_signature",
    );
    let unlocked = b.key.presence_key().sign(decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked));
    b.reject(
        "unlocked_signed_by_presence_key",
        "A device_unlocked decision signed with the presence key. Each key signs only its own values of \
         user_presence.",
        "approval_medium",
        unlocked,
        "bad_signature",
    );
    b.reject(
        "keys_swapped_at_the_workstation",
        "A good biometric approval, checked by a workstation that stored the device's two keys the wrong way \
         round.",
        "approval_high",
        approve_high.clone(),
        "bad_signature",
    );
    let swapped = b.rejections.last_mut().expect("just pushed");
    std::mem::swap(&mut swapped.decision_key_hex, &mut swapped.presence_key_hex);
    b.reject(
        "signed_by_another_key",
        "A correct decision signed by a key that is not the paired device's.",
        "approval_medium",
        other_key.sign(decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked)),
        "bad_signature",
    );
    let mut fixed = approve_medium.clone();
    fixed.signature.sig = der_to_fixed(&approve_medium.signature.sig);
    b.reject(
        "signature_not_der",
        "The signature is the 64-byte r || s form. Only ASN.1 DER is accepted.",
        "approval_medium",
        fixed,
        "bad_signature",
    );
    let mut truncated = approve_medium.clone();
    truncated.signature.sig.pop();
    b.reject(
        "signature_truncated",
        "The last byte of the signature is missing.",
        "approval_medium",
        truncated,
        "bad_signature",
    );
    let mut trailing = approve_medium.clone();
    trailing.signature.sig.push(0);
    b.reject(
        "signature_trailing_byte",
        "A zero byte follows the DER signature.",
        "approval_medium",
        trailing,
        "bad_signature",
    );
    let mut padded = approve_medium.clone();
    padded.signature.sig = pad_r(&approve_medium.signature.sig);
    b.reject(
        "signature_not_minimal_der",
        "The integer r has an extra leading zero byte. The value is the same, but the encoding is not DER.",
        "approval_medium",
        padded,
        "bad_signature",
    );
    let mut empty = approve_medium.clone();
    empty.signature = DecisionSignature { alg: SignatureAlg::Es256, sig: Vec::new() };
    b.reject("signature_empty", "The signature is empty.", "approval_medium", empty, "bad_signature");

    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.event_id = fixtures::id(latch_proto::ids::EVENT_PREFIX, 9);
    let signed = b.sign(d);
    b.reject("other_event", "Correctly signed, but for another event.", "approval_medium", signed, "wrong_target");
    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.workstation_id = fixtures::id(latch_proto::ids::WORKSTATION_PREFIX, 9);
    let signed = b.sign(d);
    b.reject(
        "other_workstation",
        "Correctly signed, but for another workstation.",
        "approval_medium",
        signed,
        "wrong_target",
    );
    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.device_id = fixtures::other_device_id();
    let signed = b.sign(d);
    b.reject(
        "other_device",
        "The decision names a device other than the one whose session delivered it.",
        "approval_medium",
        signed,
        "wrong_target",
    );
    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.event_id = fixtures::id(latch_proto::ids::EVENT_PREFIX, 9);
    let mut signed = b.sign(d);
    signed.signature.sig[8] ^= 1;
    b.reject(
        "other_event_and_bad_signature",
        "Two faults. The target is checked before the signature, so the result is wrong_target.",
        "approval_medium",
        signed,
        "wrong_target",
    );

    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.action_sha256 = Some([0x99; 32]);
    let signed = b.sign(d);
    b.reject("other_action_hash", "action_sha256 is not the event's.", "approval_medium", signed, "action_changed");
    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.action_sha256 = None;
    let signed = b.sign(d);
    b.reject(
        "missing_action_hash",
        "The event has an action hash and the decision has none.",
        "approval_medium",
        signed,
        "action_changed",
    );
    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.pre_image_tree_sha256 = Some([0x99; 32]);
    let signed = b.sign(d);
    b.reject(
        "other_tree_hash",
        "pre_image_tree_sha256 is not the event's.",
        "approval_medium",
        signed,
        "files_changed",
    );
    let mut d = decision(&looping, DecisionKind::Kill, UserPresence::DeviceUnlocked);
    d.pre_image_tree_sha256 = Some([0x2c; 32]);
    let signed = b.sign(d);
    b.reject(
        "unexpected_tree_hash",
        "The event has no tree hash and the decision has one. Absent must match absent.",
        "loop_detected",
        signed,
        "files_changed",
    );

    let expired = approve_medium.clone();
    b.reject("expired", "Checked one millisecond after expires_at_unix_ms.", "approval_medium", expired, "expired");
    b.rejections.last_mut().expect("just pushed").now_unix_ms = fixtures::EXPIRES_AT + 1;

    let signed = b.sign(decision(&medium, DecisionKind::Revert, UserPresence::DeviceUnlocked));
    b.reject(
        "kind_not_for_event_type",
        "REVERT does not answer an APPROVAL_REQUEST.",
        "approval_medium",
        signed,
        "not_accepted",
    );
    let mut d = decision(&no_steer, DecisionKind::Steer, UserPresence::DeviceUnlocked);
    d.steer_text = Some("Use a transaction.".into());
    let signed = b.sign(d);
    b.reject(
        "kind_not_in_capabilities",
        "STEER answers an APPROVAL_REQUEST, but this event's adapter cannot steer.",
        "approval_medium_block_only",
        signed,
        "not_accepted",
    );

    let signed = b.sign(decision(&high, DecisionKind::Approve, UserPresence::DeviceUnlocked));
    b.reject(
        "high_risk_without_biometric",
        "A high-risk approval with user_presence device_unlocked, correctly signed with the decision key.",
        "approval_high",
        signed,
        "presence_required",
    );
    let mut d = decision(&high, DecisionKind::EditArgs, UserPresence::None);
    d.edited_args = Some(serde_json::json!({"timeout": 120}));
    let signed = b.sign(d);
    b.reject(
        "high_risk_edit_without_biometric",
        "EDIT_ARGS lets the action run, so it needs biometric presence for a high-risk action.",
        "approval_high",
        signed,
        "presence_required",
    );

    let signed = b.sign(decision(&medium, DecisionKind::Steer, UserPresence::DeviceUnlocked));
    b.reject("steer_without_text", "STEER with no steer_text.", "approval_medium", signed, "incomplete");
    let mut d = decision(&medium, DecisionKind::Steer, UserPresence::DeviceUnlocked);
    d.steer_text = Some(" \n\t".into());
    let signed = b.sign(d);
    b.reject("steer_with_blank_text", "STEER whose text is only whitespace.", "approval_medium", signed, "incomplete");
    let signed = b.sign(decision(&medium, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked));
    b.reject(
        "pattern_without_grant",
        "APPROVE_PATTERN with no pattern_grant.",
        "approval_medium",
        signed,
        "incomplete",
    );
    let signed = b.sign(decision(&medium, DecisionKind::EditArgs, UserPresence::DeviceUnlocked));
    b.reject("edit_without_args", "EDIT_ARGS with no edited_args.", "approval_medium", signed, "incomplete");
    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.nonce.truncate(15);
    let signed = b.sign(d);
    b.reject(
        "short_nonce",
        "The nonce is 15 bytes. At least 16 are required.",
        "approval_medium",
        signed,
        "incomplete",
    );

    // A field the kind does not use.
    let extra_text = |kind: DecisionKind, text: &str| {
        let mut d = decision(&medium, kind, UserPresence::DeviceUnlocked);
        d.steer_text = Some(text.into());
        d
    };
    let signed = b.sign(extra_text(DecisionKind::Approve, "Looks fine."));
    b.reject(
        "approve_with_steer_text",
        "A plain APPROVE that carries steer_text. Only STEER and REQUEST_CHANGES take text.",
        "approval_medium",
        signed,
        "unexpected_field",
    );
    let signed = b.sign(extra_text(DecisionKind::Approve, ""));
    b.reject(
        "approve_with_empty_steer_text",
        "The text is the empty string. The field is present, and that is enough to refuse.",
        "approval_medium",
        signed,
        "unexpected_field",
    );
    let signed = b.sign(extra_text(DecisionKind::Deny, "Do not touch the database."));
    b.reject(
        "deny_with_steer_text",
        "DENY takes no text. A denial with a message for the agent is a STEER.",
        "approval_medium",
        signed,
        "unexpected_field",
    );
    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.edited_args = Some(serde_json::json!({"command": "pnpm prisma migrate reset --force"}));
    let signed = b.sign(d);
    b.reject(
        "approve_with_edited_args",
        "A plain APPROVE that carries edited_args. A workstation that applied them would run something the \
         phone showed as a plain approval.",
        "approval_medium",
        signed,
        "unexpected_field",
    );
    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.pattern_grant = Some(fixtures::pattern_grant());
    let signed = b.sign(d);
    b.reject(
        "approve_with_pattern_grant",
        "A plain APPROVE that carries a pattern grant. Only APPROVE_PATTERN creates a rule.",
        "approval_medium",
        signed,
        "unexpected_field",
    );
    let mut d = decision(&medium, DecisionKind::Deny, UserPresence::DeviceUnlocked);
    d.pattern_grant = Some(fixtures::pattern_grant());
    let signed = b.sign(d);
    b.reject(
        "deny_with_pattern_grant",
        "A DENY that carries a pattern grant.",
        "approval_medium",
        signed,
        "unexpected_field",
    );
    let mut d = steer.clone();
    d.edited_args = Some(serde_json::json!({"timeout": 120}));
    let signed = b.sign(d);
    b.reject(
        "steer_with_edited_args",
        "A complete STEER that also carries edited_args.",
        "approval_medium",
        signed,
        "unexpected_field",
    );
    let mut d = decision(&medium, DecisionKind::EditArgs, UserPresence::DeviceUnlocked);
    d.edited_args = Some(serde_json::json!({"timeout": 120}));
    d.steer_text = Some("With a longer timeout.".into());
    let signed = b.sign(d);
    b.reject(
        "edit_args_with_steer_text",
        "A complete EDIT_ARGS that also carries steer_text.",
        "approval_medium",
        signed,
        "unexpected_field",
    );
    let mut d = decision(&looping, DecisionKind::Kill, UserPresence::DeviceUnlocked);
    d.steer_text = Some("Stop.".into());
    let signed = b.sign(d);
    b.reject("kill_with_steer_text", "KILL takes no text.", "loop_detected", signed, "unexpected_field");
    let mut d = decision(&medium, DecisionKind::Steer, UserPresence::DeviceUnlocked);
    d.edited_args = Some(serde_json::json!({"timeout": 120}));
    let signed = b.sign(d);
    b.reject(
        "steer_without_text_with_edited_args",
        "Two faults: the STEER has no text, and it carries edited_args. A missing field is checked before an \
         extra one, so the result is incomplete.",
        "approval_medium",
        signed,
        "incomplete",
    );

    // The contents of a pattern grant.
    let with_grant = |pattern: &str, ttl_seconds: u32| {
        let mut d = decision(&medium, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked);
        d.pattern_grant = Some(PatternGrant { pattern: pattern.into(), ttl_seconds, scope: GrantScope::Session });
        d
    };
    let pattern_text = fixtures::pattern_grant().pattern;
    let signed = b.sign(with_grant(&pattern_text, MAX_GRANT_TTL_SECONDS + 1));
    b.reject(
        "pattern_grant_too_long",
        "The grant asks for 28801 seconds. The longest lifetime is 28800 seconds, eight hours. The workstation \
         refuses; it does not shorten the grant, because the phone showed the user the longer time.",
        "approval_medium",
        signed,
        "invalid_grant",
    );
    let signed = b.sign(with_grant(&pattern_text, u32::MAX));
    b.reject(
        "pattern_grant_longest_number",
        "The grant asks for 4294967295 seconds, the largest value the field can hold.",
        "approval_medium",
        signed,
        "invalid_grant",
    );
    let signed = b.sign(with_grant(&pattern_text, 0));
    b.reject(
        "pattern_grant_no_lifetime",
        "The grant's lifetime is 0 seconds.",
        "approval_medium",
        signed,
        "invalid_grant",
    );
    let signed = b.sign(with_grant("", 900));
    b.reject(
        "pattern_grant_empty_pattern",
        "The grant's pattern is empty.",
        "approval_medium",
        signed,
        "invalid_grant",
    );
    let signed = b.sign(with_grant(" \t", 900));
    b.reject(
        "pattern_grant_blank_pattern",
        "The grant's pattern is only white space.",
        "approval_medium",
        signed,
        "invalid_grant",
    );
    let mut d = with_grant("", 900);
    d.steer_text = Some("Any migration.".into());
    let signed = b.sign(d);
    b.reject(
        "pattern_grant_empty_with_steer_text",
        "Two faults: an extra field and an empty pattern. The extra field is checked first.",
        "approval_medium",
        signed,
        "unexpected_field",
    );

    // An event whose adapter cannot block.
    let signed = b.sign(decision(&notice, DecisionKind::Deny, UserPresence::DeviceUnlocked));
    b.reject(
        "deny_cannot_block",
        "The event's adapter cannot block, so nothing is waiting and nothing can be denied. The workstation \
         does not offer DENY and refuses one that arrives.",
        "approval_medium_cannot_block",
        signed,
        "not_accepted",
    );
    let mut d = decision(&notice, DecisionKind::Steer, UserPresence::DeviceUnlocked);
    d.steer_text = Some("Use a transaction.".into());
    let signed = b.sign(d);
    b.reject(
        "steer_cannot_block",
        "The adapter can steer, but it cannot block. STEER stops the pending action first, so it is refused.",
        "approval_medium_cannot_block",
        signed,
        "not_accepted",
    );
    let mut d = decision(&notice, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked);
    d.pattern_grant = Some(fixtures::pattern_grant());
    let signed = b.sign(d);
    b.reject(
        "approve_pattern_cannot_block",
        "A rule for later actions cannot be attached to a notice.",
        "approval_medium_cannot_block",
        signed,
        "not_accepted",
    );
    let mut d = decision(&notice, DecisionKind::EditArgs, UserPresence::DeviceUnlocked);
    d.edited_args = Some(serde_json::json!({"timeout": 120}));
    let signed = b.sign(d);
    b.reject(
        "edit_args_cannot_block",
        "The action already ran or is running with its own arguments.",
        "approval_medium_cannot_block",
        signed,
        "not_accepted",
    );

    b.reject(
        "wrong_stored_key_length",
        "The workstation's stored decision key is not a valid SEC1 point (64 bytes, no leading 04).",
        "approval_medium",
        approve_medium.clone(),
        "bad_signature",
    );
    let stored = b.rejections.last_mut().expect("just pushed");
    stored.decision_key_hex = stored.decision_key_hex[2..].to_owned();

    // Decisions refused before they are signed.
    let unsigned =
        |name: &str, description: &str, event: &str, decision: Decision, null: bool, error: &str| UnsignedRejection {
            name: name.into(),
            description: description.into(),
            event: event.into(),
            decision,
            set_edited_args_to_null: null,
            device_id: fixtures::device_id(),
            now_unix_ms: fixtures::DECIDED_AT + 500,
            expected_error: error.into(),
        };
    let unsigned_rejections = vec![
        unsigned(
            "edit_args_null",
            "EDIT_ARGS whose edited_args is JSON null. null is not arguments, and it does not survive a round \
             trip: a reader takes it for an absent field.",
            "approval_medium",
            decision(&medium, DecisionKind::EditArgs, UserPresence::DeviceUnlocked),
            true,
            "incomplete",
        ),
        unsigned(
            "approve_with_null_edited_args",
            "A plain APPROVE whose edited_args is JSON null. The field is present in memory, so it is an extra \
             field.",
            "approval_medium",
            decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked),
            true,
            "unexpected_field",
        ),
        unsigned(
            "high_risk_without_biometric",
            "The phone learns before asking for a signature that this approval needs a biometric check.",
            "approval_high",
            decision(&high, DecisionKind::Approve, UserPresence::DeviceUnlocked),
            false,
            "presence_required",
        ),
        unsigned(
            "other_device",
            "The decision names another device than the one about to send it.",
            "approval_medium",
            Decision {
                device_id: fixtures::other_device_id(),
                ..decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked)
            },
            false,
            "wrong_target",
        ),
    ];

    DecisionFile {
        description: "Decision signing and the checks a workstation makes (docs/protocol/04-decisions.md).".into(),
        notes: vec![
            "The signature is ES256: ECDSA over P-256 with SHA-256 of the concatenation of signing_input_parts, \
             encoded as ASN.1 DER."
                .into(),
            "A device has two keys. A decision whose user_presence is biometric is signed with the presence key and \
             verified under it; every other decision is signed with the decision key and verified under that."
                .into(),
            "Every vector is checked with device_id, decision_public_sec1_hex and presence_public_sec1_hex unless \
             the entry gives its own."
                .into(),
            "unsigned_rejections are for the check a phone runs before it signs \
             (latch_crypto::decision::check_unsigned). That check MUST also accept the body of every entry in \
             vectors, and MUST give the same error as the full check for every entry in rejections whose error \
             is not bad_signature."
                .into(),
            "Signatures made by the software signer here are deterministic (RFC 6979). A platform keystore gives a \
             different, equally valid signature each time; verify it, do not compare it."
                .into(),
            "expected_error is the first check that fails, in the order given in the specification.".into(),
            "All keys are fake test values.".into(),
        ],
        decision_secret_hex: hex::encode(fixtures::PHONE_DECISION_SECRET),
        decision_public_sec1_hex: hex::encode(b.key.public().decision_key),
        presence_secret_hex: hex::encode(fixtures::PHONE_PRESENCE_SECRET),
        presence_public_sec1_hex: hex::encode(b.key.public().presence_key),
        device_id: fixtures::device_id(),
        events: b.events,
        vectors: b.vectors,
        rejections: b.rejections,
        unsigned_rejections,
    }
}

/// Checks every case in the file against the libraries.
pub fn verify(file: &DecisionFile) -> Result<(), String> {
    let key =
        SoftwareDecisionKeys::from_bytes(&unhex_n(&file.decision_secret_hex)?, &unhex_n(&file.presence_secret_hex)?)
            .map_err(|e| e.to_string())?;
    let public = key.public();
    if public.decision_key != unhex(&file.decision_public_sec1_hex)?
        || public.presence_key != unhex(&file.presence_public_sec1_hex)?
    {
        return Err("public key differs".into());
    }
    let event = |name: &String| file.events.get(name).ok_or_else(|| format!("no event named {name}"));
    for v in &file.vectors {
        let d = &v.signed.decision;
        let input = d.signing_input();
        if hex::encode(&input) != v.signing_input_hex || join(&v.signing_input_parts)? != input {
            return Err(format!("{}: signing input differs", v.name));
        }
        if hex::encode(&v.signed.signature.sig) != v.signature_der_hex {
            return Err(format!("{}: signature fields disagree", v.name));
        }
        if v.signature_is_deterministic && key.sign(d.clone()) != v.signed {
            return Err(format!("{}: the software signer gives another signature", v.name));
        }
        // The signature is by the key for this user presence, and not by
        // the other one.
        let (signer, other) = match d.user_presence {
            UserPresence::Biometric => (&public.presence_key, &public.decision_key),
            UserPresence::None | UserPresence::DeviceUnlocked => (&public.decision_key, &public.presence_key),
        };
        verify_signature(&v.signed, signer).map_err(|e| format!("{}: signature does not verify: {e}", v.name))?;
        if verify_signature(&v.signed, other).is_ok() {
            return Err(format!("{}: the signature verifies under the wrong one of the two keys", v.name));
        }
        check(event(&v.event)?, &v.signed, &file.device_id, public.as_keys(), v.now_unix_ms)
            .map_err(|e| format!("{}: refused with {}", v.name, decision_error_name(&e)))?;
        check_unsigned(event(&v.event)?, d, &file.device_id, v.now_unix_ms)
            .map_err(|e| format!("{}: the unsigned check refuses with {}", v.name, decision_error_name(&e)))?;
    }
    for r in &file.rejections {
        let (decision_key, presence_key) = (unhex(&r.decision_key_hex)?, unhex(&r.presence_key_hex)?);
        let keys = DecisionKeys { decision_key: &decision_key, presence_key: &presence_key };
        let error = match check(event(&r.event)?, &r.signed, &r.device_id, keys, r.now_unix_ms) {
            Ok(()) => return Err(format!("{}: accepted, but must be refused", r.name)),
            Err(e) => decision_error_name(&e),
        };
        if error != r.expected_error {
            return Err(format!("{}: refused with {error}, expected {}", r.name, r.expected_error));
        }
        // Whatever is wrong besides the signature, the unsigned check finds
        // the same fault.
        if r.expected_error != "bad_signature" {
            let unsigned = check_unsigned(event(&r.event)?, &r.signed.decision, &r.device_id, r.now_unix_ms);
            if unsigned.as_ref().err().map(decision_error_name) != Some(r.expected_error.as_str()) {
                return Err(format!("{}: the unsigned check does not give {}", r.name, r.expected_error));
            }
        }
    }
    for r in &file.unsigned_rejections {
        let mut decision = r.decision.clone();
        if r.set_edited_args_to_null {
            decision.edited_args = Some(serde_json::Value::Null);
        }
        let error = match check_unsigned(event(&r.event)?, &decision, &r.device_id, r.now_unix_ms) {
            Ok(()) => return Err(format!("{}: accepted, but must be refused", r.name)),
            Err(e) => decision_error_name(&e),
        };
        if error != r.expected_error {
            return Err(format!("{}: refused with {error}, expected {}", r.name, r.expected_error));
        }
        // The full check gives the same answer once the decision is signed.
        let signed = key.sign(decision);
        let full = check(event(&r.event)?, &signed, &r.device_id, public.as_keys(), r.now_unix_ms);
        if full.as_ref().err().map(decision_error_name) != Some(r.expected_error.as_str()) {
            return Err(format!("{}: the full check does not give {}", r.name, r.expected_error));
        }
    }
    Ok(())
}
