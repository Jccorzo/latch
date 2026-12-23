//! Fixed inputs shared by the examples and the test vectors.
//!
//! Every key here is fake: a single byte repeated. Nothing in this file may be
//! used outside tests and documentation.

use latch_crypto::decision::SoftwareDecisionKey;
use latch_crypto::keys::{AgreementKeypair, SigningIdentity};
use latch_proto::decision::{Decision, DecisionKind, GrantScope, PatternGrant, UserPresence};
use latch_proto::event::{
    Action, AgentInfo, Attention, BlobRef, Capabilities, DiffSummary, Event, EventType, InlineHunks,
    Integrity, LoopInfo, LoopKind, RiskLevel, RunSummary, WorkstationRef, INLINE_PATCH_MAX_BYTES,
};
use latch_proto::json_text::JsonText;
use latch_proto::pairing::{DeviceDescription, DevicePlatform};
use latch_proto::SCHEMA_VERSION;

/// Base URL of the relay in every example.
pub const RELAY_URL: &str = "https://relay.example";
/// Host part of [`RELAY_URL`], as signed in the relay login.
pub const RELAY_HOST: &str = "relay.example";
/// Site that serves the web form of the pairing link.
pub const WEB_SITE: &str = "https://latch.example";
/// A label with a space, an ampersand and a non-ASCII letter, so that the
/// pairing link shows how each is encoded.
pub const WORKSTATION_LABEL: &str = "Test laptop & café";
/// Label of the fake phone.
pub const DEVICE_LABEL: &str = "Test phone";

/// 2027-01-15 08:00:00 UTC.
pub const ISSUED_AT: u64 = 1_800_000_000_000;
/// Thirty minutes after [`ISSUED_AT`].
pub const EXPIRES_AT: u64 = ISSUED_AT + 30 * 60 * 1000;
/// Thirty-one seconds after [`ISSUED_AT`].
pub const DECIDED_AT: u64 = ISSUED_AT + 31_000;

/// Ed25519 secret key of the workstation identity.
pub const IDENTITY_SECRET: [u8; 32] = [0x01; 32];
/// X25519 private key of the single-use pairing key.
pub const PAIRING_PRIVATE: [u8; 32] = [0x02; 32];
/// The pairing secret, used as the Noise pre-shared key.
pub const PAIRING_SECRET: [u8; 32] = [0x03; 32];
/// The value the example pairing link commits to.
pub const PAIRING_REVEAL: [u8; 32] = [0x0b; 32];
/// X25519 private key of the phone's long-term agreement key.
pub const PHONE_AGREEMENT_PRIVATE: [u8; 32] = [0x04; 32];
/// X25519 private key of the phone's handshake ephemeral.
pub const PHONE_EPHEMERAL_PRIVATE: [u8; 32] = [0x05; 32];
/// Ed25519 secret key the phone signs relay requests with.
pub const PHONE_AUTH_SECRET: [u8; 32] = [0x06; 32];
/// P-256 secret key the phone signs decisions with.
pub const PHONE_DECISION_SECRET: [u8; 32] = [0x07; 32];
/// A second P-256 secret key, for "wrong key" cases.
pub const OTHER_DECISION_SECRET: [u8; 32] = [0x08; 32];
/// A second Ed25519 secret key, for "wrong key" cases.
pub const OTHER_SIGNING_SECRET: [u8; 32] = [0x09; 32];
/// P-256 secret key of the key pair a relay signs its Web Push messages
/// with.
pub const WEB_PUSH_SECRET: [u8; 32] = [0x0c; 32];
/// The relay's name for that key.
pub const WEB_PUSH_KEY_ID: &str = "wpk_example";
/// Chain key for the workstation-to-phone direction in the envelope vectors.
pub const CHAIN_WORKSTATION_TO_PHONE: [u8; 32] = [0x11; 32];
/// Chain key for the phone-to-workstation direction in the envelope vectors.
pub const CHAIN_PHONE_TO_WORKSTATION: [u8; 32] = [0x22; 32];
/// Session identifier in the envelope vectors.
pub const SESSION_ID: [u8; 16] = [0x5e; 16];
/// A second session identifier, for "another session" cases.
pub const OTHER_SESSION_ID: [u8; 16] = [0x5d; 16];

/// An identifier in the shape `latch_proto::ids` produces: a prefix and 26
/// Crockford base32 characters. The characters here are all zero except the
/// last ones, so the identifier is plainly not a real one.
pub fn id(prefix: &str, n: u32) -> String {
    format!("{prefix}{n:026}")
}

/// The workstation in every example.
pub fn workstation_id() -> String {
    id(latch_proto::ids::WORKSTATION_PREFIX, 1)
}

/// The phone in every example: the identifier its request-signing key
/// gives.
pub fn device_id() -> String {
    latch_proto::ids::device_id_for_key(&phone_auth().public())
}

/// A second phone, for "wrong device" cases: the identifier of
/// [`OTHER_SIGNING_SECRET`]'s public key.
pub fn other_device_id() -> String {
    latch_proto::ids::device_id_for_key(&SigningIdentity::from_bytes(&OTHER_SIGNING_SECRET).public())
}

/// The pairing slot in every example.
pub fn slot_id() -> String {
    id(latch_proto::ids::SLOT_PREFIX, 3)
}

/// The identifier of the example message that is not an event.
pub fn message_id() -> String {
    // The other identifiers here are a prefix and 26 digits; the prefix of
    // a message is its own.
    format!("msg_{:026}", 21)
}

/// The main event in every example.
pub fn event_id() -> String {
    id(latch_proto::ids::EVENT_PREFIX, 4)
}

/// The blob in every example.
pub fn blob_id() -> String {
    id(latch_proto::ids::BLOB_PREFIX, 5)
}

/// The workstation's identity key.
pub fn identity() -> SigningIdentity {
    SigningIdentity::from_bytes(&IDENTITY_SECRET)
}

/// The phone's request-signing key.
pub fn phone_auth() -> SigningIdentity {
    SigningIdentity::from_bytes(&PHONE_AUTH_SECRET)
}

/// The phone's decision key.
pub fn decision_key() -> SoftwareDecisionKey {
    SoftwareDecisionKey::from_bytes(&PHONE_DECISION_SECRET).expect("fixed scalar is in range")
}

/// The public half of the relay's Web Push key: 65 bytes.
pub fn web_push_public_key() -> Vec<u8> {
    SoftwareDecisionKey::from_bytes(&WEB_PUSH_SECRET).expect("fixed scalar is in range").public_sec1()
}

/// A decision key that is not paired.
pub fn other_decision_key() -> SoftwareDecisionKey {
    SoftwareDecisionKey::from_bytes(&OTHER_DECISION_SECRET).expect("fixed scalar is in range")
}

/// The phone's long-term agreement key pair.
pub fn phone_agreement() -> AgreementKeypair {
    AgreementKeypair::from_private(PHONE_AGREEMENT_PRIVATE)
}

/// What the phone says about itself during pairing.
pub fn device_description() -> DeviceDescription {
    DeviceDescription {
        app_version: Some("0.0.1".into()),
        ..DeviceDescription::new(
            DEVICE_LABEL,
            DevicePlatform::Test,
            decision_key().public_sec1(),
            &phone_auth().public(),
        )
    }
}

/// The reference to the workstation that events carry.
pub fn workstation_ref() -> WorkstationRef {
    WorkstationRef { id: workstation_id(), label: WORKSTATION_LABEL.into() }
}

/// The agent in every example event.
pub fn agent() -> AgentInfo {
    AgentInfo {
        adapter: "A1".into(),
        harness: "example-harness".into(),
        version: Some("1.2.3".into()),
        session_id: "ses_example".into(),
        repo_name: Some("billing-service".into()),
        worktree: Some("feat/webhook-retry".into()),
        launched_by: None,
        bypass_mode: false,
        agent_id: None,
        agent_type: None,
    }
}

/// The pending action in the example approval request.
///
/// The argument keys are written in sorted order on purpose: the pretty
/// printed examples then do not depend on whether `serde_json` keeps
/// insertion order.
pub fn action(risk_level: RiskLevel) -> Action {
    Action {
        tool: "bash".into(),
        command: Some("pnpm prisma migrate deploy".into()),
        args: Some(JsonText::new(r#"{"background":false,"timeout":60}"#).expect("the fixture is JSON text")),
        cwd: Some("/src/billing-service".into()),
        risk_level: risk_level.clone(),
        risk_reasons: match risk_level {
            RiskLevel::High | RiskLevel::Critical => vec!["database_migration".into()],
            _ => Vec::new(),
        },
        redacted: false,
    }
}

/// Every capability switched on.
pub fn all_capabilities() -> Capabilities {
    Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true }
}

fn integrity(action: Option<&Action>, pre_image: Option<[u8; 32]>) -> Integrity {
    Integrity {
        action_sha256: action.map(Action::digest),
        pre_image_tree_sha256: pre_image,
        issued_at_unix_ms: ISSUED_AT,
        expires_at_unix_ms: EXPIRES_AT,
    }
}

/// An `APPROVAL_REQUEST` for [`action`] at the given risk level.
pub fn approval_event(risk_level: RiskLevel) -> Event {
    let action = action(risk_level);
    Event {
        schema_version: SCHEMA_VERSION.into(),
        event_id: event_id(),
        event_type: EventType::ApprovalRequest,
        workstation: workstation_ref(),
        agent: Some(agent()),
        integrity: integrity(Some(&action), Some([0x2c; 32])),
        action: Some(action),
        diff_summary: None,
        loop_info: None,
        run_summary: None,
        resolves_event_id: None,
        suggested_grants: vec![pattern_grant()],
        capabilities: all_capabilities(),
        attention: None,
        redacted: false,
    }
}

/// The unified diff used in the diff examples.
pub const SAMPLE_DIFF: &str =
    "--- a/src/retry.rs\n+++ b/src/retry.rs\n@@ -1,3 +1,3 @@\n fn retries() -> u32 {\n-    3\n+    5\n }\n";

/// A unified diff of `lines` changed lines, of the kind an agent's edit
/// makes: several hunks, lines that differ from each other. It is text a
/// compressor finds as much to do with as with a real diff, not one line
/// repeated.
pub fn long_diff(lines: usize) -> String {
    const NAMES: [&str; 8] = ["retries", "timeout", "backoff", "jitter", "deadline", "attempts", "budget", "window"];
    const TYPES: [&str; 4] = ["u32", "u64", "Duration", "f64"];
    let mut diff = String::from("--- a/src/retry.rs\n+++ b/src/retry.rs\n");
    for line in 0..lines {
        if line % 9 == 0 {
            diff.push_str(&format!("@@ -{0},9 +{0},9 @@ impl Policy {{\n", 12 + line * 4));
        }
        let name = NAMES[line % NAMES.len()];
        let kind = TYPES[(line / 3) % TYPES.len()];
        let number = (line * 37 + 11) % 97;
        match line % 3 {
            0 => {
                diff.push_str(&format!("-    pub fn {name}_{line}(&self) -> {kind} {{ self.{name}.max({number}) }}\n"))
            }
            1 => diff.push_str(&format!(
                "+    pub fn {name}_{line}(&self) -> {kind} {{ self.limit({number}, \"{name}\") }}\n"
            )),
            _ => diff.push_str(&format!("     // {name}: at most {number} per {kind}, checked in `validate`\n")),
        }
    }
    diff
}

/// The example approval request with a diff of 40 changed lines: too long
/// for a push as it is, and short enough once compressed.
pub fn approval_event_with_long_inline_diff() -> Event {
    let mut event = approval_event(RiskLevel::High);
    event.diff_summary = Some(DiffSummary {
        files_changed: 1,
        insertions: 13,
        deletions: 14,
        paths: vec!["src/retry.rs".into()],
        inline_hunks: Some(InlineHunks::Text(long_diff(40))),
        ..DiffSummary::default()
    });
    event
}

/// The example approval request with a patch of [`INLINE_PATCH_MAX_BYTES`]
/// bytes that take the most room in JSON: control characters, six
/// characters each. Used to show that the largest event is still a message
/// an envelope can carry.
pub fn approval_event_with_largest_inline_diff() -> Event {
    let patch = "\u{1}".repeat(INLINE_PATCH_MAX_BYTES);
    let mut event = approval_event(RiskLevel::High);
    event.diff_summary = Some(DiffSummary {
        files_changed: 1,
        insertions: 22,
        deletions: 1,
        paths: vec!["src/retry.rs".into()],
        inline_hunks: Some(InlineHunks::Text(patch)),
        ..DiffSummary::default()
    });
    event
}

/// A `DIFF_REVIEW` whose hunks travel inside the event.
pub fn diff_event_inline() -> Event {
    Event {
        schema_version: SCHEMA_VERSION.into(),
        event_id: id(latch_proto::ids::EVENT_PREFIX, 6),
        event_type: EventType::DiffReview,
        workstation: workstation_ref(),
        agent: Some(agent()),
        action: None,
        diff_summary: Some(DiffSummary {
            files_changed: 1,
            insertions: 1,
            deletions: 1,
            paths: vec!["src/retry.rs".into()],
            inline_hunks: Some(InlineHunks::Text(SAMPLE_DIFF.into())),
            external_blob: None,
            hidden_by_repository_rules: 0,
            nested_repositories: Vec::new(),
            patch_omitted: false,
            secrets_hidden: 0,
        }),
        loop_info: None,
        run_summary: None,
        resolves_event_id: None,
        suggested_grants: Vec::new(),
        capabilities: all_capabilities(),
        integrity: integrity(None, Some([0x2c; 32])),
        attention: None,
        redacted: false,
    }
}

/// The files the diff of [`diff_event_blob`] changes.
pub const BLOB_DIFF_PATHS: [&str; 12] = [
    "Cargo.lock",
    "Cargo.toml",
    "docs/caf\u{e9} menu.md",
    "migrations/0007_orders.sql",
    "src/db/mod.rs",
    "src/db/orders.rs",
    "src/db/pool.rs",
    "src/http/orders.rs",
    "src/http/router.rs",
    "src/lib.rs",
    "src/retry.rs",
    "tests/orders.rs",
];

/// A `DIFF_REVIEW` whose diff is stored as a blob. The key and hash are the
/// ones of the blob vector.
pub fn diff_event_blob(key: [u8; 32], ciphertext_sha256: [u8; 32], size: u64) -> Event {
    let mut event = diff_event_inline();
    event.event_id = id(latch_proto::ids::EVENT_PREFIX, 7);
    event.diff_summary = Some(DiffSummary {
        files_changed: 12,
        insertions: 480,
        deletions: 95,
        paths: BLOB_DIFF_PATHS.iter().map(|path| (*path).to_owned()).collect(),
        inline_hunks: None,
        external_blob: Some(BlobRef { blob_id: blob_id(), key: key.to_vec(), ciphertext_sha256, size }),
        secrets_hidden: 2,
        hidden_by_repository_rules: 1,
        nested_repositories: vec!["vendor/payments-sdk".into()],
        patch_omitted: false,
    });
    event.redacted = true;
    event
}

/// A `LOOP_DETECTED` event. It has no action, so its hashes are absent.
pub fn loop_event() -> Event {
    Event {
        schema_version: SCHEMA_VERSION.into(),
        event_id: id(latch_proto::ids::EVENT_PREFIX, 8),
        event_type: EventType::LoopDetected,
        workstation: workstation_ref(),
        agent: Some(agent()),
        action: None,
        diff_summary: None,
        loop_info: Some(LoopInfo {
            kind: LoopKind::Repeat,
            detail: "The same test command failed 6 times in a row.".into(),
            repeat_count: Some(6),
        }),
        run_summary: None,
        resolves_event_id: None,
        suggested_grants: Vec::new(),
        capabilities: all_capabilities(),
        integrity: integrity(None, None),
        attention: None,
        redacted: false,
    }
}

/// An `ATTENTION` event: the agent waits for its user.
pub fn attention_event() -> Event {
    Event {
        schema_version: SCHEMA_VERSION.into(),
        event_id: id(latch_proto::ids::EVENT_PREFIX, 12),
        event_type: EventType::Attention,
        workstation: workstation_ref(),
        // Raised by a sub-agent of the session.
        agent: Some(AgentInfo { agent_id: Some("agent_7".into()), agent_type: Some("reviewer".into()), ..agent() }),
        action: None,
        diff_summary: None,
        loop_info: None,
        run_summary: None,
        attention: Some(Attention { message: "Waiting for your answer: which branch should I rebase onto?".into() }),
        resolves_event_id: None,
        suggested_grants: Vec::new(),
        capabilities: Capabilities::default(),
        integrity: integrity(None, None),
        redacted: false,
    }
}

/// An event of a type this version does not know, as a newer workstation
/// might send it. It accepts no decision.
pub fn unknown_event(event_type: &str) -> Event {
    Event {
        event_id: id(latch_proto::ids::EVENT_PREFIX, 15),
        event_type: EventType::Unknown(event_type.into()),
        agent: Some(agent()),
        attention: None,
        capabilities: all_capabilities(),
        ..attention_event()
    }
}

/// The action that really runs in [`approval_event_redacted`]. Its command
/// holds a password. The words are an example, not a credential.
pub fn action_with_secret() -> Action {
    Action {
        tool: "bash".into(),
        command: Some("psql --host db.internal --password=correct-horse-battery-staple -c 'select 1'".into()),
        args: None,
        cwd: Some("/src/billing-service".into()),
        risk_level: RiskLevel::Medium,
        risk_reasons: Vec::new(),
        redacted: false,
    }
}

/// An `APPROVAL_REQUEST` as the phone gets it when the command held a
/// secret: the shown action has a marker in its place and says `redacted`,
/// and `integrity.action_sha256` is still the digest of
/// [`action_with_secret`], the action that will run.
pub fn approval_event_redacted() -> Event {
    let real = action_with_secret();
    let shown = Action {
        command: Some("psql --host db.internal --password=[REDACTED:password] -c 'select 1'".into()),
        redacted: true,
        ..real.clone()
    };
    Event {
        event_id: id(latch_proto::ids::EVENT_PREFIX, 13),
        integrity: integrity(Some(&real), Some([0x2c; 32])),
        action: Some(shown),
        // Arguments built from a marker would not be the real ones.
        capabilities: Capabilities { can_edit_args: false, ..all_capabilities() },
        // No grant either: a pattern made from the command would show the
        // secret, and one made from the marker would be a rule for text the
        // user was not shown.
        suggested_grants: Vec::new(),
        redacted: true,
        ..approval_event(RiskLevel::Medium)
    }
}

/// A `DIFF_REVIEW` whose patch is too large even for a blob: the counts
/// only, and a flag.
pub fn diff_event_omitted() -> Event {
    let mut event = diff_event_inline();
    event.event_id = id(latch_proto::ids::EVENT_PREFIX, 14);
    event.diff_summary = Some(DiffSummary {
        files_changed: 310,
        insertions: 212_000,
        deletions: 4_100,
        patch_omitted: true,
        ..DiffSummary::default()
    });
    event.redacted = true;
    event
}

/// A `RUN_COMPLETE` event.
pub fn run_complete_event() -> Event {
    Event {
        schema_version: SCHEMA_VERSION.into(),
        event_id: id(latch_proto::ids::EVENT_PREFIX, 10),
        event_type: EventType::RunComplete,
        workstation: workstation_ref(),
        agent: Some(agent()),
        action: None,
        diff_summary: None,
        loop_info: None,
        run_summary: Some(RunSummary {
            outcome: "completed".into(),
            message: Some("All tests pass.".into()),
            duration_ms: Some(184_000),
        }),
        resolves_event_id: None,
        suggested_grants: Vec::new(),
        capabilities: Capabilities::default(),
        integrity: integrity(None, None),
        attention: None,
        redacted: false,
    }
}

/// An `EVENT_RESOLVED` event that clears the example approval request.
pub fn event_resolved_event() -> Event {
    Event {
        schema_version: SCHEMA_VERSION.into(),
        event_id: id(latch_proto::ids::EVENT_PREFIX, 11),
        event_type: EventType::EventResolved,
        workstation: workstation_ref(),
        agent: None,
        action: None,
        diff_summary: None,
        loop_info: None,
        run_summary: None,
        resolves_event_id: Some(event_id()),
        suggested_grants: Vec::new(),
        capabilities: Capabilities::default(),
        integrity: integrity(None, None),
        attention: None,
        redacted: false,
    }
}

/// A decision of the given kind that answers `event`, with no optional
/// fields set.
pub fn decision(event: &Event, kind: DecisionKind, presence: UserPresence) -> Decision {
    Decision {
        event_id: event.event_id.clone(),
        workstation_id: event.workstation.id.clone(),
        device_id: device_id(),
        decision: kind,
        steer_text: None,
        pattern_grant: None,
        edited_args: None,
        comments: Vec::new(),
        action_sha256: event.integrity.action_sha256,
        pre_image_tree_sha256: event.integrity.pre_image_tree_sha256,
        decided_at_unix_ms: DECIDED_AT,
        nonce: (0xa0..0xb0).collect(),
        user_presence: presence,
    }
}

/// The grant the example approval request suggests, and the one the
/// `APPROVE_PATTERN` example takes: the command itself, for fifteen
/// minutes, in the working tree.
pub fn pattern_grant() -> PatternGrant {
    PatternGrant { pattern: "pnpm prisma migrate deploy".into(), ttl_seconds: 900, scope: GrantScope::Worktree }
}

/// `count` bytes that start at `first` and count up, wrapping at 256.
pub fn counting<const N: usize>(first: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = first.wrapping_add(i as u8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_have_the_documented_shape() {
        for value in [workstation_id(), slot_id(), event_id(), blob_id()] {
            let (_, tail) = value.split_once('_').expect("prefix");
            assert_eq!(tail.len(), 26, "{value}");
            assert!(tail.bytes().all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b)), "{value}");
        }
        // Device identifiers come from a key: 40 lowercase hex characters.
        for value in [device_id(), other_device_id()] {
            let tail = value.strip_prefix("dev_").expect("prefix");
            assert_eq!(tail.len(), 40, "{value}");
            assert!(tail.bytes().all(|b| b"0123456789abcdef".contains(&b)), "{value}");
        }
        assert_ne!(device_id(), other_device_id());
    }
}
