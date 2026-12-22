//! Decisions sent from the phone to the workstation.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::encoding::{put_field, put_opt_field};
use crate::json_text::JsonText;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionKind {
    Approve,
    /// Approve, and allow matching actions without asking for a limited time.
    ApprovePattern,
    Deny,
    /// Deny, and return text to the agent as feedback.
    Steer,
    /// Approve with changed tool arguments.
    EditArgs,
    RequestChanges,
    Revert,
    Pause,
    Kill,
    Continue,
}

impl DecisionKind {
    /// Every kind, in the order of the specification's table.
    pub const ALL: [DecisionKind; 10] = [
        DecisionKind::Approve,
        DecisionKind::ApprovePattern,
        DecisionKind::Deny,
        DecisionKind::Steer,
        DecisionKind::EditArgs,
        DecisionKind::RequestChanges,
        DecisionKind::Revert,
        DecisionKind::Pause,
        DecisionKind::Kill,
        DecisionKind::Continue,
    ];

    pub fn as_wire(self) -> &'static str {
        match self {
            DecisionKind::Approve => "APPROVE",
            DecisionKind::ApprovePattern => "APPROVE_PATTERN",
            DecisionKind::Deny => "DENY",
            DecisionKind::Steer => "STEER",
            DecisionKind::EditArgs => "EDIT_ARGS",
            DecisionKind::RequestChanges => "REQUEST_CHANGES",
            DecisionKind::Revert => "REVERT",
            DecisionKind::Pause => "PAUSE",
            DecisionKind::Kill => "KILL",
            DecisionKind::Continue => "CONTINUE",
        }
    }

    /// True when the decision lets the pending action run.
    pub fn allows_action(self) -> bool {
        matches!(
            self,
            DecisionKind::Approve | DecisionKind::ApprovePattern | DecisionKind::EditArgs | DecisionKind::Continue
        )
    }

    /// True when a decision of this kind carries `steer_text`. A kind that
    /// takes a field requires it; a kind that does not take it must not
    /// carry it. No field is optional.
    pub fn takes_steer_text(self) -> bool {
        matches!(self, DecisionKind::Steer | DecisionKind::RequestChanges)
    }

    /// True when a decision of this kind carries `pattern_grant`.
    pub fn takes_pattern_grant(self) -> bool {
        self == DecisionKind::ApprovePattern
    }

    /// True when a decision of this kind carries `edited_args`.
    pub fn takes_edited_args(self) -> bool {
        self == DecisionKind::EditArgs
    }
}

/// How the phone established that its owner made the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserPresence {
    /// Decided from a notification action without unlocking.
    None,
    /// The device was unlocked.
    DeviceUnlocked,
    /// Face, fingerprint or device passcode was checked for this decision.
    Biometric,
}

impl UserPresence {
    pub fn as_wire(self) -> &'static str {
        match self {
            UserPresence::None => "none",
            UserPresence::DeviceUnlocked => "device_unlocked",
            UserPresence::Biometric => "biometric",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    Session,
    Repository,
}

/// Longest lifetime of a pattern grant: eight hours. A decision that asks
/// for more is refused.
pub const MAX_GRANT_TTL_SECONDS: u32 = 8 * 60 * 60;

/// A temporary rule created by `APPROVE_PATTERN`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PatternGrant {
    /// Command pattern, in the syntax of `.latch.toml` allow rules. Not
    /// blank.
    pub pattern: String,
    /// How long the rule lasts: 1 to [`MAX_GRANT_TTL_SECONDS`].
    pub ttl_seconds: u32,
    pub scope: GrantScope,
}

impl PatternGrant {
    /// True when the pattern is not blank and the lifetime is from one
    /// second to [`MAX_GRANT_TTL_SECONDS`]. The pattern's syntax is not
    /// checked here.
    pub fn is_within_limits(&self) -> bool {
        !self.pattern.trim().is_empty() && (1..=MAX_GRANT_TTL_SECONDS).contains(&self.ttl_seconds)
    }
}

/// Signature algorithm of a decision. Only `ES256` is defined: ECDSA with
/// P-256 and SHA-256, which both phone platforms can hold in hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum SignatureAlg {
    #[serde(rename = "ES256")]
    Es256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DecisionSignature {
    pub alg: SignatureAlg,
    /// ASN.1 DER signature as the platform keystore returns it, base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub sig: Vec<u8>,
}

/// A decision before it is signed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Decision {
    pub event_id: String,
    pub workstation_id: String,
    pub device_id: String,
    pub decision: DecisionKind,
    /// Text for the agent. Required for `STEER` and `REQUEST_CHANGES`, and
    /// refused on every other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steer_text: Option<String>,
    /// Required for `APPROVE_PATTERN`, and refused on every other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern_grant: Option<PatternGrant>,
    /// Replacement tool arguments: JSON, carried as text in a JSON string.
    /// The signature covers the bytes of the text. Required for
    /// `EDIT_ARGS`, and refused on every other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub edited_args: Option<JsonText>,
    /// Copied from the event's `integrity` block.
    #[serde(default, with = "crate::encoding::hex32_opt")]
    #[schemars(with = "Option<String>")]
    pub action_sha256: Option<[u8; 32]>,
    /// Copied from the event's `integrity` block.
    #[serde(default, with = "crate::encoding::hex32_opt")]
    #[schemars(with = "Option<String>")]
    pub pre_image_tree_sha256: Option<[u8; 32]>,
    pub decided_at_unix_ms: u64,
    /// At least 16 random bytes, base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub nonce: Vec<u8>,
    pub user_presence: UserPresence,
}

/// The label that starts [`Decision::signing_input`].
pub const DECISION_LABEL: &[u8] = b"latch/v1/decision\0";

impl Decision {
    /// The exact bytes the phone signs and the workstation verifies.
    ///
    /// Fields are concatenated in a fixed order, each with a four-byte
    /// big-endian length prefix, after a domain-separation tag. Nothing is
    /// parsed back out of these bytes, so the encoding only has to be
    /// unambiguous. The specification is `docs/protocol/04-decisions.md`.
    pub fn signing_input(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(DECISION_LABEL);
        put_field(&mut out, self.event_id.as_bytes());
        put_field(&mut out, self.workstation_id.as_bytes());
        put_field(&mut out, self.device_id.as_bytes());
        put_field(&mut out, self.decision.as_wire().as_bytes());
        put_opt_field(&mut out, self.steer_text.as_deref().map(str::as_bytes));
        let grant = self.pattern_grant.as_ref().map(|g| {
            let mut bytes = Vec::new();
            put_field(&mut bytes, g.pattern.as_bytes());
            bytes.extend_from_slice(&g.ttl_seconds.to_be_bytes());
            bytes.push(match g.scope {
                GrantScope::Session => 0,
                GrantScope::Repository => 1,
            });
            bytes
        });
        put_opt_field(&mut out, grant.as_deref());
        put_opt_field(&mut out, self.edited_args.as_ref().map(JsonText::as_bytes));
        put_opt_field(&mut out, self.action_sha256.as_ref().map(|h| h.as_slice()));
        put_opt_field(&mut out, self.pre_image_tree_sha256.as_ref().map(|h| h.as_slice()));
        out.extend_from_slice(&self.decided_at_unix_ms.to_be_bytes());
        put_field(&mut out, &self.nonce);
        put_field(&mut out, self.user_presence.as_wire().as_bytes());
        out
    }
}

/// A decision with the phone's signature over [`Decision::signing_input`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SignedDecision {
    #[serde(flatten)]
    pub decision: Decision,
    pub signature: DecisionSignature,
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> Decision {
        Decision {
            event_id: "evt_01JFD8K9W2Q7M3N4P5R6S7T8U9".into(),
            workstation_id: "wks_7c1e".into(),
            device_id: "dev_a41f".into(),
            decision: DecisionKind::Steer,
            steer_text: Some("Make it nullable and add a backfill script.".into()),
            pattern_grant: None,
            edited_args: None,
            action_sha256: Some([0x9f; 32]),
            pre_image_tree_sha256: Some([0x2c; 32]),
            decided_at_unix_ms: 1_797_803_551_000,
            nonce: vec![7; 16],
            user_presence: UserPresence::Biometric,
        }
    }

    #[test]
    fn every_field_changes_the_signing_input() {
        let base = sample().signing_input();
        let mut variants: Vec<Decision> = Vec::new();
        let mut d = sample();
        d.event_id.push('x');
        variants.push(d);
        let mut d = sample();
        d.workstation_id.push('x');
        variants.push(d);
        let mut d = sample();
        d.device_id.push('x');
        variants.push(d);
        let mut d = sample();
        d.decision = DecisionKind::Approve;
        variants.push(d);
        let mut d = sample();
        d.steer_text = None;
        variants.push(d);
        let mut d = sample();
        d.steer_text = Some(String::new());
        variants.push(d);
        let mut d = sample();
        d.pattern_grant =
            Some(PatternGrant { pattern: "npm test".into(), ttl_seconds: 900, scope: GrantScope::Session });
        variants.push(d);
        let mut d = sample();
        d.edited_args = Some(JsonText::new(r#"{"a":1}"#).unwrap());
        variants.push(d);
        // The same value as another text is another signing input.
        let mut d = sample();
        d.edited_args = Some(JsonText::new(r#"{"a": 1}"#).unwrap());
        variants.push(d);
        let mut d = sample();
        d.edited_args = Some(JsonText::new(r#"{"a":1.0}"#).unwrap());
        variants.push(d);
        let mut d = sample();
        d.action_sha256 = None;
        variants.push(d);
        let mut d = sample();
        d.pre_image_tree_sha256 = Some([0; 32]);
        variants.push(d);
        let mut d = sample();
        d.decided_at_unix_ms += 1;
        variants.push(d);
        let mut d = sample();
        d.nonce[0] ^= 1;
        variants.push(d);
        let mut d = sample();
        d.user_presence = UserPresence::None;
        variants.push(d);

        let mut seen = std::collections::HashSet::new();
        seen.insert(base);
        for v in variants {
            assert!(seen.insert(v.signing_input()), "two different decisions share a signing input");
        }
    }

    #[test]
    fn signed_decision_is_flat_json() {
        let signed = SignedDecision {
            decision: sample(),
            signature: DecisionSignature { alg: SignatureAlg::Es256, sig: vec![1, 2, 3] },
        };
        let json = serde_json::to_value(&signed).unwrap();
        assert_eq!(json["decision"], "STEER");
        assert_eq!(json["signature"]["alg"], "ES256");
        assert_eq!(json["user_presence"], "biometric");
        let back: SignedDecision = serde_json::from_value(json).unwrap();
        assert_eq!(back, signed);
    }

    #[test]
    fn each_optional_field_belongs_to_the_kinds_that_need_it() {
        use DecisionKind::*;
        for kind in DecisionKind::ALL {
            assert_eq!(kind.takes_steer_text(), matches!(kind, Steer | RequestChanges), "{kind:?}");
            assert_eq!(kind.takes_pattern_grant(), kind == ApprovePattern, "{kind:?}");
            assert_eq!(kind.takes_edited_args(), kind == EditArgs, "{kind:?}");
            let taken = [kind.takes_steer_text(), kind.takes_pattern_grant(), kind.takes_edited_args()];
            assert!(taken.iter().filter(|t| **t).count() <= 1, "{kind:?} takes more than one field");
        }
        // The list has every kind once.
        let names: std::collections::HashSet<&str> = DecisionKind::ALL.iter().map(|k| k.as_wire()).collect();
        assert_eq!(names.len(), DecisionKind::ALL.len());
    }

    #[test]
    fn grant_limits() {
        let grant = |pattern: &str, ttl_seconds: u32| PatternGrant {
            pattern: pattern.into(),
            ttl_seconds,
            scope: GrantScope::Session,
        };
        assert_eq!(MAX_GRANT_TTL_SECONDS, 28_800);
        assert!(grant("npm test", 1).is_within_limits());
        assert!(grant("npm test", MAX_GRANT_TTL_SECONDS).is_within_limits());
        assert!(!grant("npm test", MAX_GRANT_TTL_SECONDS + 1).is_within_limits());
        assert!(!grant("npm test", 0).is_within_limits());
        assert!(!grant("", 900).is_within_limits());
        assert!(!grant(" \t\n", 900).is_within_limits());
    }
}
