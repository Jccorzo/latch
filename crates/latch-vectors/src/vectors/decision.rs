//! Vectors for decision signing and the checks on a returned decision.

use std::collections::BTreeMap;

use latch_crypto::decision::{check, check_unsigned, verify_signature, SoftwareDecisionKey};
use latch_proto::decision::{
    Decision, DecisionKind, DecisionSignature, DiffSide, GrantScope, LineComment, PatternGrant, SignatureAlg,
    SignedDecision, UserPresence, MAX_COMMENTS, MAX_COMMENT_TEXT_BYTES, MAX_GRANT_PATTERN_BYTES, MAX_GRANT_TTL_SECONDS,
    MAX_SUGGESTED_GRANTS,
};
use latch_proto::event::{Event, RiskLevel};
use latch_proto::json_text::JsonText;
use latch_proto::phone::MAX_CLOCK_SKEW_MS;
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
    /// What a workstation hands to the agent for a decision with text and
    /// line comments.
    pub agent_text: Vec<AgentText>,
}

/// The text for the agent, built from a decision's text and comments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentText {
    /// Short name of the case.
    pub name: String,
    /// The decision's `steer_text`.
    pub steer_text: String,
    /// The decision's `comments`.
    pub comments: Vec<LineComment>,
    /// The text the agent is given.
    pub text: String,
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
            GrantScope::Worktree => 2,
        });
        bytes
    });
    // Absent when there are none. Otherwise: how many, as four bytes, and
    // for each one its path, one byte for the side, the line as four bytes
    // and its text.
    let comments = (!d.comments.is_empty()).then(|| {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(d.comments.len() as u32).to_be_bytes());
        for c in &d.comments {
            bytes.extend_from_slice(&(c.path.len() as u32).to_be_bytes());
            bytes.extend_from_slice(c.path.as_bytes());
            bytes.push(match c.side {
                DiffSide::Old => 0,
                DiffSide::New => 1,
            });
            bytes.extend_from_slice(&c.line.to_be_bytes());
            bytes.extend_from_slice(&(c.text.len() as u32).to_be_bytes());
            bytes.extend_from_slice(c.text.as_bytes());
        }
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
        .opt_field("comments", comments.as_deref())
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
        "An approval with a temporary rule: the one grant the event suggests, unchanged. The grant is signed as \
         one field: the length-prefixed pattern, the lifetime as four bytes, and one scope byte (0 session, 1 \
         repository, 2 worktree).",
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
    b.accept("diff_request_changes", "REQUEST_CHANGES carries its text in steer_text.", "diff_review", changes.clone());

    // Line comments.
    let comment = |path: &str, side: DiffSide, line: u32, text: &str| LineComment {
        path: path.into(),
        side,
        line,
        text: text.into(),
    };
    let two_comments = vec![
        comment(
            "src/retry.rs",
            DiffSide::New,
            2,
            "Five is too many for the payment calls.\nRead the count from the configuration.",
        ),
        comment("src/retry.rs", DiffSide::Old, 2, "Why did 3 stop being enough? \u{2014} caf\u{e9}"),
    ];
    let mut commented = changes.clone();
    commented.comments = two_comments.clone();
    let commented_signed = b.accept(
        "diff_request_changes_with_comments",
        "REQUEST_CHANGES with two comments on lines of the diff: one on the new side with two lines of text,          one on the old side with characters outside ASCII. The comments are signed as one field: their number          as four bytes, then for each its length-prefixed path, one byte for the side (0 old, 1 new), the line          as four bytes and its length-prefixed text.",
        "diff_review",
        commented.clone(),
    );
    let mut approval_with_diff = medium.clone();
    approval_with_diff.diff_summary = diff.diff_summary.clone();
    b.events.insert("approval_medium_with_diff".into(), approval_with_diff.clone());
    let mut steer_commented = steer.clone();
    steer_commented.comments = vec![comment("src/retry.rs", DiffSide::New, 2, "Keep 3 here.")];
    b.accept(
        "steer_with_comment",
        "A STEER on an approval request that carries a diff may comment on its lines too.",
        "approval_medium_with_diff",
        steer_commented.clone(),
    );
    let blob_event = fixtures::diff_event_blob([0x11; 32], [0x22; 32], 1_000);
    b.events.insert("diff_review_blob".into(), blob_event.clone());
    let mut many = decision(&blob_event, DecisionKind::RequestChanges, UserPresence::DeviceUnlocked);
    many.steer_text = Some("See the lines.".into());
    many.comments = (0..MAX_COMMENTS)
        .map(|n| comment(fixtures::BLOB_DIFF_PATHS[n % 12], DiffSide::New, n as u32 + 1, "x"))
        .collect();
    b.accept(
        "diff_request_changes_with_32_comments",
        "The largest number of comments, on a diff of twelve files. One path has a space and a letter outside          ASCII; a path is compared byte for byte.",
        "diff_review_blob",
        many.clone(),
    );
    let mut longest = changes.clone();
    longest.comments = vec![comment("src/retry.rs", DiffSide::New, 4_294_967_295, &"x".repeat(MAX_COMMENT_TEXT_BYTES))];
    b.accept(
        "comment_with_the_longest_text_and_the_largest_line",
        "A text of exactly 2048 bytes on line 4294967295. The check does not ask whether the file has such a          line.",
        "diff_review",
        longest,
    );

    // Comments that are refused. Each is signed by the paired key, so only
    // the rule named can refuse it.
    let refused_comments: Vec<(&str, &str, Vec<LineComment>)> = vec![
        (
            "comment_on_a_path_not_in_the_event",
            "The path is not one of the event's diff_summary.paths.",
            vec![comment("src/main.rs", DiffSide::New, 1, "And this file?")],
        ),
        (
            "comment_path_in_other_letter_case",
            "The path differs from a listed one in the case of a letter. Paths are compared byte for byte.",
            vec![comment("src/Retry.rs", DiffSide::New, 2, "Keep 3 here.")],
        ),
        (
            "comment_path_with_a_leading_dot",
            "The path names the same file in another way. Paths are not normalised.",
            vec![comment("./src/retry.rs", DiffSide::New, 2, "Keep 3 here.")],
        ),
        (
            "one_bad_comment_among_good_ones",
            "The second of two comments names a path the event does not list. The whole decision is refused.",
            vec![two_comments[0].clone(), comment("src/main.rs", DiffSide::New, 1, "And this file?")],
        ),
        ("comment_on_line_zero", "Lines are counted from 1.", vec![comment("src/retry.rs", DiffSide::New, 0, "Keep 3 here.")]),
        ("comment_with_blank_text", "The text is only white space.", vec![comment("src/retry.rs", DiffSide::New, 2, " \n\t")]),
        ("comment_with_empty_text", "The text is empty.", vec![comment("src/retry.rs", DiffSide::New, 2, "")]),
        (
            "comment_with_a_control_character",
            "The text holds an escape character. Only tab, line feed and carriage return are allowed among the              control characters.",
            vec![comment("src/retry.rs", DiffSide::New, 2, "Keep 3 here.\u{1b}[2J")],
        ),
        (
            "comment_text_one_byte_too_long",
            "A text of 2049 bytes.",
            vec![comment("src/retry.rs", DiffSide::New, 2, &"x".repeat(MAX_COMMENT_TEXT_BYTES + 1))],
        ),
        (
            "thirty_three_comments",
            "One comment more than a decision may carry.",
            (0..=MAX_COMMENTS).map(|n| comment("src/retry.rs", DiffSide::New, n as u32 + 1, "x")).collect(),
        ),
        (
            "comments_with_too_much_text_in_all",
            "Five comments of 2048, 2048, 2048, 2048 and 1 bytes: 8193 bytes of text in all.",
            (0..5)
                .map(|n| {
                    let length = if n < 4 { MAX_COMMENT_TEXT_BYTES } else { 1 };
                    comment("src/retry.rs", DiffSide::New, n + 1, &"x".repeat(length))
                })
                .collect(),
        ),
    ];
    for (name, description, comments) in refused_comments {
        let mut d = changes.clone();
        d.comments = comments;
        let signed = b.sign(d);
        b.reject(name, description, "diff_review", signed, "invalid_comments");
    }
    let mut no_diff = steer.clone();
    no_diff.comments = vec![comment("src/retry.rs", DiffSide::New, 2, "Keep 3 here.")];
    let signed = b.sign(no_diff);
    b.reject(
        "comment_on_an_event_without_a_diff",
        "A STEER with a comment, for an event that has no diff_summary. There is no path it could name.",
        "approval_medium",
        signed,
        "invalid_comments",
    );
    for (name, description, event_name, event, kind) in [
        (
            "approve_with_comments",
            "An approval with a comment. Only STEER and REQUEST_CHANGES carry comments; on any other kind they              are an extra field, however valid each one is.",
            "diff_review",
            &diff,
            DecisionKind::Approve,
        ),
        ("revert_with_comments", "A revert with a comment.", "diff_review", &diff, DecisionKind::Revert),
        (
            "deny_with_comments",
            "A denial with a comment. A denial that says something is a STEER.",
            "approval_medium_with_diff",
            &approval_with_diff,
            DecisionKind::Deny,
        ),
    ] {
        let mut d = decision(event, kind, UserPresence::Biometric);
        d.comments = vec![comment("src/retry.rs", DiffSide::New, 2, "Keep 3 here.")];
        let signed = b.sign(d);
        b.reject(name, description, event_name, signed, "unexpected_field");
    }
    let mut without_text = commented.clone();
    without_text.steer_text = None;
    let signed = b.sign(without_text);
    b.reject(
        "comments_without_steer_text",
        "REQUEST_CHANGES with comments and no steer_text. Comments do not stand in for the text.",
        "diff_review",
        signed,
        "incomplete",
    );
    // Comments changed after the phone signed.
    type Change<'a> = (&'a str, &'a str, &'a dyn Fn(&mut Decision));
    let comment_changes: [Change; 7] = [
        ("comment_text_changed", "The text of the first comment was replaced.", &|d| {
            d.comments[0].text = "Delete the retry.".into()
        }),
        ("comment_line_changed", "The first comment was moved to another line.", &|d| d.comments[0].line = 3),
        ("comment_side_changed", "The first comment was moved to the other side.", &|d| {
            d.comments[0].side = DiffSide::Old
        }),
        ("comments_in_another_order", "The two comments changed places.", &|d| d.comments.swap(0, 1)),
        ("comment_removed", "The second comment was removed.", &|d| {
            d.comments.pop();
        }),
        ("comments_removed", "Both comments were removed.", &|d| d.comments.clear()),
        ("comment_boundary_moved", "One byte moved from the first comment's text to its path.", &|d| {
            d.comments[0].path.push('F');
            d.comments[0].text.remove(0);
        }),
    ];
    for (name, description, change) in comment_changes {
        let mut altered = commented_signed.clone();
        change(&mut altered.decision);
        b.reject(name, description, "diff_review", altered, "bad_signature");
    }
    let mut added = b.sign(changes.clone());
    added.decision.comments = vec![comment("src/retry.rs", DiffSide::New, 2, "Also remove the tests.")];
    b.reject(
        "comment_added_after_signing",
        "A comment was added to a decision that was signed without one.",
        "diff_review",
        added,
        "bad_signature",
    );
    let agent_text = vec![
        AgentText {
            name: "text_only".into(),
            steer_text: changes.steer_text.clone().unwrap_or_default(),
            comments: Vec::new(),
            text: latch_proto::decision::agent_text(changes.steer_text.as_deref().unwrap_or_default(), &[]),
        },
        AgentText {
            name: "text_and_two_comments".into(),
            steer_text: commented.steer_text.clone().unwrap_or_default(),
            comments: two_comments.clone(),
            text: latch_proto::decision::agent_text(commented.steer_text.as_deref().unwrap_or_default(), &two_comments),
        },
        {
            let comments = vec![comment(
                "src/retry.rs",
                DiffSide::New,
                2,
                "First line.\r\n\r\nsrc/other.rs:1 (new)\n    not a comment of its own\n",
            )];
            AgentText {
                name: "a_comment_that_looks_like_another".into(),
                steer_text: "One thing.".into(),
                text: latch_proto::decision::agent_text("One thing.", &comments),
                comments,
            }
        },
    ];
    b.accept(
        "loop_kill",
        "A loop event has neither hash. Both are signed as absent.",
        "loop_detected",
        decision(&looping, DecisionKind::Kill, UserPresence::DeviceUnlocked),
    );
    // An event that suggests several grants, as a workstation whose own
    // configuration allows long grants might. The ninth is one too many.
    let base_grant = fixtures::pattern_grant();
    let many_grants = vec![
        base_grant.clone(),
        PatternGrant { scope: GrantScope::Session, ..base_grant.clone() },
        PatternGrant { scope: GrantScope::Repository, ..base_grant.clone() },
        PatternGrant { ttl_seconds: MAX_GRANT_TTL_SECONDS, ..base_grant.clone() },
        PatternGrant { ttl_seconds: 1, ..base_grant.clone() },
        PatternGrant { pattern: "pnpm prisma migrate".into(), ttl_seconds: 300, scope: GrantScope::Worktree },
        PatternGrant { pattern: "pnpm prisma migrate status".into(), ..base_grant.clone() },
        PatternGrant { pattern: "pnpm prisma generate".into(), ..base_grant.clone() },
        PatternGrant { pattern: "pnpm prisma".into(), ..base_grant.clone() },
    ];
    assert_eq!(many_grants.len(), MAX_SUGGESTED_GRANTS + 1);
    let mut several = medium.clone();
    several.suggested_grants = many_grants.clone();
    b.events.insert("approval_medium_nine_grants".into(), several.clone());
    for (name, description, index) in [
        ("approve_pattern_session_scope", "The second suggestion: the same pattern for the session only.", 1),
        ("approve_pattern_repository_scope", "The third suggestion: the same pattern for the whole repository.", 2),
        (
            "approve_pattern_longest_lifetime",
            "A suggestion of exactly 28800 seconds, eight hours: the longest lifetime there is. A workstation \
             suggests more than 900 seconds only when its own configuration says so.",
            3,
        ),
        ("approve_pattern_one_second", "A suggestion of one second, the shortest lifetime.", 4),
        ("approve_pattern_eighth_suggestion", "The eighth suggestion is the last that counts.", 7),
    ] {
        let mut d = decision(&several, DecisionKind::ApprovePattern, UserPresence::DeviceUnlocked);
        d.pattern_grant = Some(many_grants[index].clone());
        b.accept(name, description, "approval_medium_nine_grants", d);
    }
    let mut high_pattern = decision(&high, DecisionKind::ApprovePattern, UserPresence::Biometric);
    high_pattern.pattern_grant = Some(base_grant.clone());
    b.accept(
        "approve_pattern_high_with_biometric",
        "A high-risk event may suggest a grant. Taking it lets the action run, so it needs biometric presence.",
        "approval_high",
        high_pattern,
    );

    // Grants that are refused. Each decision is signed by the paired key.
    let mut none = medium.clone();
    none.suggested_grants.clear();
    b.events.insert("approval_medium_no_grants".into(), none.clone());
    let critical = fixtures::approval_event(RiskLevel::Critical);
    b.events.insert("approval_critical".into(), critical.clone());
    let mut faulty = medium.clone();
    faulty.suggested_grants = vec![
        PatternGrant { ttl_seconds: MAX_GRANT_TTL_SECONDS + 1, ..base_grant.clone() },
        PatternGrant { ttl_seconds: 0, ..base_grant.clone() },
        PatternGrant { pattern: " ".into(), ..base_grant.clone() },
        PatternGrant { pattern: format!("pnpm {}", "x".repeat(MAX_GRANT_PATTERN_BYTES)), ..base_grant.clone() },
        PatternGrant { pattern: "pnpm prisma\nmigrate deploy".into(), ..base_grant.clone() },
        base_grant.clone(),
    ];
    b.events.insert("approval_medium_faulty_grants".into(), faulty.clone());
    let mut only_faulty = faulty.clone();
    only_faulty.suggested_grants.truncate(5);
    b.events.insert("approval_medium_only_faulty_grants".into(), only_faulty.clone());
    let with_grant_for = |event: &Event, presence: UserPresence, grant: PatternGrant| {
        let mut d = decision(event, DecisionKind::ApprovePattern, presence);
        d.pattern_grant = Some(grant);
        d
    };
    let unlocked = UserPresence::DeviceUnlocked;
    let not_suggested: Vec<(&str, &str, PatternGrant)> = vec![
        (
            "grant_made_up_by_the_phone",
            "A grant for every command. The event did not suggest it. A phone proposes no grant of its own.",
            PatternGrant { pattern: "*".into(), ..base_grant.clone() },
        ),
        (
            "grant_pattern_widened",
            "The suggestion with its last word replaced by a star.",
            PatternGrant { pattern: "pnpm prisma migrate *".into(), ..base_grant.clone() },
        ),
        (
            "grant_pattern_shortened",
            "The suggestion with its last word removed. A pattern is a prefix, so this one reaches further.",
            PatternGrant { pattern: "pnpm prisma migrate".into(), ..base_grant.clone() },
        ),
        (
            "grant_pattern_with_a_trailing_space",
            "The suggested pattern followed by a space. Grants are compared byte for byte.",
            PatternGrant { pattern: "pnpm prisma migrate deploy ".into(), ..base_grant.clone() },
        ),
        (
            "grant_pattern_in_other_letter_case",
            "The suggested pattern with one letter in upper case.",
            PatternGrant { pattern: "pnpm Prisma migrate deploy".into(), ..base_grant.clone() },
        ),
        (
            "grant_lifetime_one_second_longer",
            "The suggestion with 901 seconds in place of 900.",
            PatternGrant { ttl_seconds: 901, ..base_grant.clone() },
        ),
        (
            "grant_lifetime_shorter",
            "The suggestion with 60 seconds in place of 900. A phone does not shorten a suggestion either: the \
             workstation offers the lifetimes it accepts.",
            PatternGrant { ttl_seconds: 60, ..base_grant.clone() },
        ),
        (
            "grant_lifetime_eight_hours",
            "The suggestion with the longest lifetime there is. This event did not offer it.",
            PatternGrant { ttl_seconds: MAX_GRANT_TTL_SECONDS, ..base_grant.clone() },
        ),
        (
            "grant_scope_widened_to_the_repository",
            "The suggestion with the scope repository in place of worktree.",
            PatternGrant { scope: GrantScope::Repository, ..base_grant.clone() },
        ),
        (
            "grant_scope_narrowed_to_the_session",
            "The suggestion with the scope session in place of worktree.",
            PatternGrant { scope: GrantScope::Session, ..base_grant.clone() },
        ),
        (
            "grant_of_another_event",
            "A grant that another event suggests (approval_medium_nine_grants), sent for this one.",
            many_grants[5].clone(),
        ),
    ];
    for (name, description, grant) in not_suggested {
        let signed = b.sign(with_grant_for(&medium, unlocked, grant));
        b.reject(name, description, "approval_medium", signed, "invalid_grant");
    }
    let signed = b.sign(with_grant_for(&several, unlocked, many_grants[8].clone()));
    b.reject(
        "grant_ninth_suggestion",
        "The event lists nine grants. Only the first eight count.",
        "approval_medium_nine_grants",
        signed,
        "invalid_grant",
    );
    for (index, name, description) in [
        (
            0,
            "grant_suggested_for_too_long",
            "The event itself lists a grant of 28801 seconds. No event makes that valid.",
        ),
        (1, "grant_suggested_with_no_lifetime", "The event lists a grant of 0 seconds."),
        (2, "grant_suggested_with_a_blank_pattern", "The event lists a grant whose pattern is one space."),
        (3, "grant_suggested_with_a_pattern_too_long", "The event lists a grant whose pattern is 261 bytes long."),
        (4, "grant_suggested_with_a_line_break", "The event lists a grant whose pattern holds a line feed."),
    ] {
        let signed = b.sign(with_grant_for(&faulty, unlocked, faulty.suggested_grants[index].clone()));
        b.reject(name, description, "approval_medium_faulty_grants", signed, "invalid_grant");
    }
    b.accept(
        "approve_pattern_next_to_faulty_suggestions",
        "The same event's one usable suggestion is accepted.",
        "approval_medium_faulty_grants",
        with_grant_for(&faulty, unlocked, base_grant.clone()),
    );
    let signed = b.sign(with_grant_for(&only_faulty, unlocked, only_faulty.suggested_grants[0].clone()));
    b.reject(
        "approve_pattern_only_faulty_suggestions",
        "Every grant the event lists is outside the limits, so it suggests none and does not accept \
         APPROVE_PATTERN at all.",
        "approval_medium_only_faulty_grants",
        signed,
        "not_accepted",
    );
    let signed = b.sign(with_grant_for(&none, unlocked, base_grant.clone()));
    b.reject(
        "approve_pattern_without_suggestions",
        "The event suggests no grant. It does not accept APPROVE_PATTERN, and the phone shows no button for it.",
        "approval_medium_no_grants",
        signed,
        "not_accepted",
    );
    let signed = b.sign(with_grant_for(&critical, UserPresence::Biometric, base_grant.clone()));
    b.reject(
        "approve_pattern_critical",
        "The event's action is of critical risk. No grant comes from such an event, even though this one \
         lists one.",
        "approval_critical",
        signed,
        "not_accepted",
    );
    let mut hidden = fixtures::approval_event_redacted();
    hidden.suggested_grants = vec![base_grant.clone()];
    b.events.insert("approval_redacted_lists_a_grant".into(), hidden.clone());
    let signed = b.sign(with_grant_for(&hidden, unlocked, base_grant.clone()));
    b.reject(
        "approve_pattern_redacted",
        "The event shows its action in a changed form (action.redacted). No grant comes from such an event, \
         even though this one lists one.",
        "approval_redacted_lists_a_grant",
        signed,
        "not_accepted",
    );
    let mut swapped = b.sign(with_grant_for(&several, unlocked, many_grants[4].clone()));
    swapped.decision.pattern_grant = Some(many_grants[3].clone());
    b.reject(
        "grant_swapped_for_another_suggestion",
        "The phone signed the suggestion of one second. Someone put the suggestion of eight hours in its place. \
         Both are suggestions of the event; the signature tells them apart.",
        "approval_medium_nine_grants",
        swapped,
        "bad_signature",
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

    let mut d = decision(&medium, DecisionKind::Approve, UserPresence::DeviceUnlocked);
    d.decided_at_unix_ms = fixtures::ISSUED_AT - MAX_CLOCK_SKEW_MS - 1;
    let signed = b.sign(d);
    b.reject(
        "decided_before_issued",
        "decided_at_unix_ms is one millisecond more than five minutes before issued_at_unix_ms.",
        "approval_medium",
        signed,
        "decided_before_issued",
    );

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
        "The grant asks for 28801 seconds. The longest lifetime is 28800 seconds, eight hours, and the event \
         suggested 900. The workstation refuses; it does not shorten the grant.",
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
    // Comments that are not comments. The body of
    // `diff_request_changes_with_comments` is used, with one part replaced.
    let commented_json = serde_json::to_string(&commented_signed).expect("a decision serialises");
    let replaced = |from: &str, to: &str| {
        assert!(commented_json.contains(from), "{from} is not in the decision");
        commented_json.replacen(from, to, 1)
    };
    let unreadable = vec![
        unreadable(
            "comment_side_unknown",
            "The side of a comment is neither old nor new. side is a closed enumeration: there is no third side              to show the agent.",
            replaced(r#""side":"new""#, r#""side":"both""#),
        ),
        unreadable(
            "comment_side_in_capitals",
            "The side is written NEW.",
            replaced(r#""side":"new""#, r#""side":"NEW""#),
        ),
        unreadable("comment_line_negative", "The line is below zero.", replaced(r#""line":2"#, r#""line":-2"#)),
        unreadable("comment_line_as_text", "The line is a string.", replaced(r#""line":2"#, r#""line":"2""#)),
        unreadable(
            "comment_line_over_32_bits",
            "The line does not fit 32 bits.",
            replaced(r#""line":2"#, r#""line":4294967296"#),
        ),
        unreadable(
            "comment_without_a_path",
            "A comment has no path.",
            replaced(r#""path":"src/retry.rs","#, ""),
        ),
        unreadable(
            "comments_as_text",
            "comments is a string where the list belongs.",
            {
                let start = commented_json.find(r#""comments":["#).expect("the decision has comments");
                let end = commented_json[start..].find("],").expect("the list ends") + start + 1;
                format!("{}\"comments\":\"src/retry.rs:2 keep 3\"{}", &commented_json[..start], &commented_json[end..])
            },
        ),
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
        agent_text,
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
    for a in &file.agent_text {
        if latch_proto::decision::agent_text(&a.steer_text, &a.comments) != a.text {
            return Err(format!("{}: the text for the agent differs", a.name));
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
