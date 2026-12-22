//! Vectors for decision signing and the checks on a returned decision.

use std::collections::BTreeMap;

use latch_crypto::decision::{check, check_unsigned, verify_signature, SoftwareDecisionKey};
use latch_proto::decision::{
    Decision, DecisionKind, DecisionSignature, GrantScope, PatternGrant, SignatureAlg, SignedDecision, UserPresence,
    MAX_GRANT_TTL_SECONDS,
};
use latch_proto::event::{Event, RiskLevel};
use latch_proto::json_text::JsonText;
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
    /// signs every decision.
    pub decision_secret_hex: String,
    /// Its public key: SEC1 uncompressed point, 65 bytes.
    pub decision_public_sec1_hex: String,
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
    /// Texts that MUST NOT be read as a signed decision at all.
    pub unreadable: Vec<UnreadableDecision>,
}

/// One text that is not a signed decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadableDecision {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The JSON text a workstation is given.
    pub signed_json: String,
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
    Parts::new()
        .raw("tag", b"latch/v1/decision\0")
        .field("event_id", d.event_id.as_bytes())
        .field("workstation_id", d.workstation_id.as_bytes())
        .field("device_id", d.device_id.as_bytes())
        .field("decision", d.decision.as_wire().as_bytes())
        .opt_field("steer_text", d.steer_text.as_deref().map(str::as_bytes))
        .opt_field("pattern_grant", grant.as_deref())
        .opt_field("edited_args (the text, as UTF-8)", d.edited_args.as_ref().map(JsonText::as_bytes))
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
    key: SoftwareDecisionKey,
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
            decision_key_hex: hex::encode(self.key.public_sec1()),
            now_unix_ms: fixtures::DECIDED_AT + 500,
            expected_error: expected_error.into(),
        });
    }

    fn sign(&self, decision: Decision) -> SignedDecision {
        self.key.sign(decision)
    }
}

fn text(text: &str) -> JsonText {
    JsonText::new(text).expect("the case is JSON text")
}

/// Builds the file.
pub fn generate() -> DecisionFile {
    use fixtures::decision;

    let key = fixtures::decision_key();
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
    b.accept(
        "approve_high_with_biometric",
        "A high-risk action is approved with biometric user presence. The same key signs it as every other \
         decision; user_presence is what the phone app says it checked.",
        "approval_high",
        decision(&high, DecisionKind::Approve, UserPresence::Biometric),
    );
    b.accept(
        "approve_medium_with_biometric",
        "Biometric presence is allowed where it is not required.",
        "approval_medium",
        decision(&medium, DecisionKind::Approve, UserPresence::Biometric),
    );
    b.accept(
        "deny_high_without_biometric",
        "A denial needs an unlocked device and no biometric check, even for a high-risk action.",
        "approval_high",
        decision(&high, DecisionKind::Deny, UserPresence::DeviceUnlocked),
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
    edit.edited_args = Some(text(r#"{"background":false,"timeout":120}"#));
    let edit_signed = b.accept(
        "edit_args",
        "An approval with replacement arguments. The signature covers the bytes of their text.",
        "approval_medium",
        edit.clone(),
    );
    let odd_text = "{ \"timeout\": 1.2e2,\n  \"background\": false, \"limit\": 18446744073709551616, \"ratio\": \
                    1.0, \"zero\": -0, \"note\": \"caf\u{e9} \\u00e9 \\ud83d\\ude00 \u{1F600}\" }";
    let mut odd = edit.clone();
    odd.edited_args = Some(text(odd_text));
    let odd_signed = b.accept(
        "edit_args_text_as_written",
        "Replacement arguments written the way a person or another language might: keys in no order, white \
         space, a number with an exponent, an integer too large for 64 bits, 1.0, a negative zero, and text both \
         as characters outside ASCII and as escapes. The signed bytes are this text as UTF-8, unchanged.",
        "approval_medium",
        odd,
    );
    for (name, description, value) in [
        ("edit_args_scalar", "The replacement is the number 0. Any JSON text but null is arguments.", "0"),
        ("edit_args_empty_object", "The replacement is the empty object.", "{}"),
        (
            "edit_args_null_in_a_string",
            "The replacement is the string \"null\", which is not the value null.",
            "\"null\"",
        ),
    ] {
        let mut d = edit.clone();
        d.edited_args = Some(text(value));
        b.accept(name, description, "approval_medium", d);
    }
    b.accept(
        "diff_approve",
        "A diff review has no action, so action_sha256 is absent in the event and in the decision. An event \
         without a risk level counts as high risk for the presence rule, so approving it needs biometric.",
        "diff_review",
        decision(&diff, DecisionKind::Approve, UserPresence::Biometric),
    );
    b.accept(
        "diff_revert",
        "REVERT always needs biometric.",
        "diff_review",
        decision(&diff, DecisionKind::Revert, UserPresence::Biometric),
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
         whatever the risk. An unlocked device is enough.",
        "approval_high_cannot_block",
        decision(&notice_high, DecisionKind::Approve, UserPresence::DeviceUnlocked),
    );
    b.accept(
        "acknowledge_high_risk_with_biometric",
        "The same acknowledgement after a biometric check. Also accepted.",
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
        "user_presence was raised from device_unlocked to biometric after signing. It is part of the signing \
         input, so the signature no longer verifies.",
        "approval_medium",
        altered,
        "bad_signature",
    );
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
        "A high-risk approval with user_presence device_unlocked, correctly signed.",
        "approval_high",
        signed,
        "presence_required",
    );
    let signed = b.sign(decision(&medium, DecisionKind::Deny, UserPresence::None));
    b.reject(
        "decision_from_a_locked_device",
        "A denial of a medium-risk action with user_presence none. Every decision needs at least \
         device_unlocked.",
        "approval_medium",
        signed,
        "presence_required",
    );
    let signed = b.sign(decision(&notice_high, DecisionKind::Approve, UserPresence::None));
    b.reject(
        "acknowledgement_from_a_locked_device",
        "An acknowledgement needs no biometric check, and still needs an unlocked device.",
        "approval_high_cannot_block",
        signed,
        "presence_required",
    );
    let signed = b.sign(decision(&diff, DecisionKind::Revert, UserPresence::DeviceUnlocked));
    b.reject(
        "revert_without_biometric",
        "REVERT needs biometric, whatever the event says about risk.",
        "diff_review",
        signed,
        "presence_required",
    );
    let signed = b.sign(decision(&diff, DecisionKind::Approve, UserPresence::DeviceUnlocked));
    b.reject(
        "diff_approval_without_biometric",
        "A diff review has no risk level. That counts as high, so approving it needs biometric.",
        "diff_review",
        signed,
        "presence_required",
    );
    let mut d = decision(&high, DecisionKind::EditArgs, UserPresence::None);
    d.edited_args = Some(text(r#"{"timeout":120}"#));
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
    d.edited_args = Some(text(r#"{"command":"pnpm prisma migrate reset --force"}"#));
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
    d.edited_args = Some(text(r#"{"timeout":120}"#));
    let signed = b.sign(d);
    b.reject(
        "steer_with_edited_args",
        "A complete STEER that also carries edited_args.",
        "approval_medium",
        signed,
        "unexpected_field",
    );
    let mut d = decision(&medium, DecisionKind::EditArgs, UserPresence::DeviceUnlocked);
    d.edited_args = Some(text(r#"{"timeout":120}"#));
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
    d.edited_args = Some(text(r#"{"timeout":120}"#));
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
    d.edited_args = Some(text(r#"{"timeout":120}"#));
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

    // The signature covers the text of the edited arguments, not their
    // value. Each of these carries the signature of `edit_args` or of
    // `edit_args_text_as_written` over arguments that mean the same and are
    // written differently.
    let rewritten: [(&str, &str, &SignedDecision, String); 6] = [
        (
            "edited_args_keys_reordered",
            "The arguments of edit_args with their keys in the other order, under the same signature.",
            &edit_signed,
            r#"{"timeout":120,"background":false}"#.into(),
        ),
        (
            "edited_args_with_white_space",
            "The arguments of edit_args with a space after each colon, under the same signature.",
            &edit_signed,
            r#"{"background": false,"timeout": 120}"#.into(),
        ),
        (
            "edited_args_number_rewritten",
            "The arguments of edit_args with 120 written as 120.0, under the same signature.",
            &edit_signed,
            r#"{"background":false,"timeout":120.0}"#.into(),
        ),
        (
            "edited_args_escape_resolved",
            "The arguments of edit_args_text_as_written with the escape \\u00e9 replaced by the character it \
             stands for, under the same signature.",
            &odd_signed,
            odd_text.replace("\\u00e9", "\u{e9}"),
        ),
        (
            "edited_args_parsed_and_written_again",
            "The arguments of edit_args_text_as_written, read by a JSON library and written again: the keys \
             are sorted, the white space is gone, 1.2e2 became 120.0 and the large integer became a float. What \
             the phone signed is not what this says.",
            &odd_signed,
            text(odd_text).to_value().to_string(),
        ),
        (
            "edited_args_trailing_newline",
            "The arguments of edit_args followed by a line feed, under the same signature.",
            &edit_signed,
            "{\"background\":false,\"timeout\":120}\n".into(),
        ),
    ];
    for (name, description, signed, other_text) in rewritten {
        let mut altered = signed.clone();
        assert_ne!(altered.decision.edited_args.as_ref().map(JsonText::as_str), Some(other_text.as_str()));
        altered.decision.edited_args = Some(text(&other_text));
        b.reject(name, description, "approval_medium", altered, "bad_signature");
    }
    for (name, description, kind, error) in [
        (
            "edit_args_null",
            "EDIT_ARGS whose edited_args is the text `null`. null is not arguments: a program that is handed \
             the parsed value would take it for \"nothing was edited\".",
            DecisionKind::EditArgs,
            "incomplete",
        ),
        (
            "approve_with_null_edited_args",
            "A plain APPROVE whose edited_args is the text `null`. The field is present, so it is an extra field.",
            DecisionKind::Approve,
            "unexpected_field",
        ),
    ] {
        let mut d = decision(&medium, kind, UserPresence::DeviceUnlocked);
        d.edited_args = Some(text(" null\n"));
        let signed = b.sign(d);
        b.reject(name, description, "approval_medium", signed, error);
    }

    // Texts that are not a decision. The body of `edit_args` is used, with
    // the string in `edited_args` replaced.
    let edit_json = serde_json::to_string(&edit_signed).expect("a decision serialises");
    let good_string = serde_json::to_string(r#"{"background":false,"timeout":120}"#).expect("a string serialises");
    assert!(edit_json.contains(&good_string));
    let with_args = |replacement: &str| edit_json.replace(&good_string, replacement);
    let unreadable = |name: &str, description: &str, signed_json: String| {
        assert!(serde_json::from_str::<SignedDecision>(&signed_json).is_err(), "{name} is read");
        UnreadableDecision { name: name.into(), description: description.into(), signed_json }
    };
    let unreadable = vec![
        unreadable(
            "edited_args_duplicate_key",
            "The text of edited_args has the same key twice. Parsers disagree on which value counts, so the \
             phone and the agent could see different arguments.",
            with_args(&serde_json::to_string(r#"{"timeout":120,"timeout":86400}"#).expect("a string serialises")),
        ),
        unreadable(
            "edited_args_duplicate_key_by_escape",
            "The same key twice, once written with an escape.",
            with_args(&serde_json::to_string(r#"{"timeout":120,"\u0074imeout":86400}"#).expect("a string serialises")),
        ),
        unreadable("edited_args_not_json", "The text of edited_args is not JSON.", with_args("\"timeout=120\"")),
        unreadable("edited_args_empty_text", "The text of edited_args is empty.", with_args("\"\"")),
        unreadable(
            "edited_args_as_a_json_object",
            "edited_args is a JSON object where the text belongs: the form of earlier drafts.",
            with_args(r#"{"background":false,"timeout":120}"#),
        ),
        unreadable(
            "edited_args_number_too_large",
            "The text of edited_args holds a number no 64-bit float holds.",
            with_args("\"{\\\"timeout\\\":1e400}\""),
        ),
    ];

    // Decisions refused before they are signed.
    let unsigned = |name: &str, description: &str, event: &str, decision: Decision, error: &str| UnsignedRejection {
        name: name.into(),
        description: description.into(),
        event: event.into(),
        decision,
        device_id: fixtures::device_id(),
        now_unix_ms: fixtures::DECIDED_AT + 500,
        expected_error: error.into(),
    };
    let unsigned_rejections = vec![
        unsigned(
            "edit_args_null",
            "EDIT_ARGS whose edited_args is the text `null`.",
            "approval_medium",
            Decision {
                edited_args: Some(text("null")),
                ..decision(&medium, DecisionKind::EditArgs, UserPresence::DeviceUnlocked)
            },
            "incomplete",
        ),
        unsigned(
            "high_risk_without_biometric",
            "The phone learns before asking for a signature that this approval needs a biometric check.",
            "approval_high",
            decision(&high, DecisionKind::Approve, UserPresence::DeviceUnlocked),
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
            "wrong_target",
        ),
    ];

    DecisionFile {
        description: "Decision signing and the checks a workstation makes (docs/protocol/04-decisions.md).".into(),
        notes: vec![
            "The signature is ES256: ECDSA over P-256 with SHA-256 of the concatenation of signing_input_parts, \
             encoded as ASN.1 DER."
                .into(),
            "edited_args is JSON carried as text in a JSON string. The signature covers the bytes of that text. \
             An implementation keeps the text it received and MUST NOT parse it and write it again before it \
             verifies. The entries of unreadable MUST fail when they are read, before any check."
                .into(),
            "A device has one decision key. It signs every decision, whatever the value of user_presence. \
             user_presence is what the phone app says about itself; the signature does not prove it."
                .into(),
            "Every vector is checked with device_id and decision_public_sec1_hex unless the entry gives its own."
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
        decision_public_sec1_hex: hex::encode(b.key.public_sec1()),
        device_id: fixtures::device_id(),
        events: b.events,
        vectors: b.vectors,
        rejections: b.rejections,
        unsigned_rejections,
        unreadable,
    }
}

/// Checks every case in the file against the libraries.
pub fn verify(file: &DecisionFile) -> Result<(), String> {
    let key = SoftwareDecisionKey::from_bytes(&unhex_n(&file.decision_secret_hex)?).map_err(|e| e.to_string())?;
    let public = key.public_sec1();
    if public != unhex(&file.decision_public_sec1_hex)? {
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
        verify_signature(&v.signed, &public).map_err(|e| format!("{}: signature does not verify: {e}", v.name))?;
        check(event(&v.event)?, &v.signed, &file.device_id, &public, v.now_unix_ms)
            .map_err(|e| format!("{}: refused with {}", v.name, decision_error_name(&e)))?;
        check_unsigned(event(&v.event)?, d, &file.device_id, v.now_unix_ms)
            .map_err(|e| format!("{}: the unsigned check refuses with {}", v.name, decision_error_name(&e)))?;
    }
    for r in &file.rejections {
        let decision_key = unhex(&r.decision_key_hex)?;
        let error = match check(event(&r.event)?, &r.signed, &r.device_id, &decision_key, r.now_unix_ms) {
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
        let decision = r.decision.clone();
        let error = match check_unsigned(event(&r.event)?, &decision, &r.device_id, r.now_unix_ms) {
            Ok(()) => return Err(format!("{}: accepted, but must be refused", r.name)),
            Err(e) => decision_error_name(&e),
        };
        if error != r.expected_error {
            return Err(format!("{}: refused with {error}, expected {}", r.name, r.expected_error));
        }
        // The full check gives the same answer once the decision is signed.
        let signed = key.sign(decision);
        let full = check(event(&r.event)?, &signed, &r.device_id, &public, r.now_unix_ms);
        if full.as_ref().err().map(decision_error_name) != Some(r.expected_error.as_str()) {
            return Err(format!("{}: the full check does not give {}", r.name, r.expected_error));
        }
    }
    for u in &file.unreadable {
        if serde_json::from_str::<SignedDecision>(&u.signed_json).is_ok() {
            return Err(format!("{}: read as a decision, but must be refused", u.name));
        }
    }
    // Every decision that carries edited arguments keeps their text through
    // a round trip, so the signature still verifies afterwards.
    for v in &file.vectors {
        let wire = serde_json::to_string(&v.signed).map_err(|e| e.to_string())?;
        let back: SignedDecision = serde_json::from_str(&wire).map_err(|e| format!("{}: {e}", v.name))?;
        if back != v.signed || back.decision.signing_input() != v.signed.decision.signing_input() {
            return Err(format!("{}: the decision changed in a round trip", v.name));
        }
    }
    Ok(())
}
