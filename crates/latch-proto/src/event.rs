//! Events sent from the workstation to the phone.
//!
//! Every adapter produces these shapes, so the phone and the policy engine do
//! not depend on which harness raised the event.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decision::DecisionKind;
use crate::encoding::{canonical_json, put_field, put_opt_field};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventType {
    /// A tool call needs a human decision.
    ApprovalRequest,
    /// A diff is ready for review.
    DiffReview,
    /// The loop, hang or burn detector fired.
    LoopDetected,
    /// The agent stopped. Informational.
    RunComplete,
    /// An earlier event was decided elsewhere. Clears it on other devices.
    EventResolved,
}

impl EventType {
    /// Every type, in the order of the specification's table.
    pub const ALL: [EventType; 5] = [
        EventType::ApprovalRequest,
        EventType::DiffReview,
        EventType::LoopDetected,
        EventType::RunComplete,
        EventType::EventResolved,
    ];

    /// Decisions the workstation accepts for this event type. An adapter's
    /// capabilities narrow the list further; see [`Event::accepted_decisions`].
    pub fn accepted_decisions(self) -> &'static [DecisionKind] {
        use DecisionKind::*;
        match self {
            EventType::ApprovalRequest => &[Approve, ApprovePattern, Deny, Steer, EditArgs],
            EventType::DiffReview => &[Approve, RequestChanges, Revert],
            EventType::LoopDetected => &[Pause, Steer, Kill, Continue],
            EventType::RunComplete | EventType::EventResolved => &[],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    /// High and critical decisions must carry biometric user presence.
    pub fn requires_biometric(self) -> bool {
        self >= RiskLevel::High
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkstationRef {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentInfo {
    /// Adapter that produced the event: `A1` to `A7`, or `embed`.
    pub adapter: String,
    pub harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<String>,
    /// The ADE or wrapper that launched the harness, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launched_by: Option<String>,
    /// True when the harness runs with its own permission prompts disabled.
    #[serde(default)]
    pub bypass_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Action {
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Structured tool arguments, when the harness provides them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub risk_level: RiskLevel,
    #[serde(default)]
    pub risk_reasons: Vec<String>,
}

impl Action {
    /// SHA-256 over the parts of the action that will be executed: tool,
    /// command, arguments and working directory. Risk fields are excluded,
    /// because they describe the action and do not change what runs.
    pub fn digest(&self) -> [u8; 32] {
        let mut input = Vec::new();
        input.extend_from_slice(b"latch/v0/action\0");
        put_field(&mut input, self.tool.as_bytes());
        put_opt_field(&mut input, self.command.as_deref().map(str::as_bytes));
        let args = self.args.as_ref().map(canonical_json);
        put_opt_field(&mut input, args.as_deref());
        put_opt_field(&mut input, self.cwd.as_deref().map(str::as_bytes));
        Sha256::digest(&input).into()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HunkEncoding {
    /// UTF-8 unified diff.
    Plain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InlineHunks {
    pub encoding: HunkEncoding,
    /// Hunk bytes, base64url without padding.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub data: Vec<u8>,
}

/// A diff too large for a push payload, stored encrypted on the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobRef {
    pub blob_id: String,
    /// Random 32-byte key for this blob only, base64url. It travels inside the
    /// envelope, so the relay never sees it.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub key: Vec<u8>,
    /// SHA-256 of the ciphertext as stored.
    #[serde(with = "crate::encoding::hex32")]
    #[schemars(with = "String")]
    pub ciphertext_sha256: [u8; 32],
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct DiffSummary {
    pub files_changed: u32,
    pub insertions: u32,
    pub deletions: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_hunks: Option<InlineHunks>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_blob: Option<BlobRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoopKind {
    /// The same tool call repeated without progress.
    Repeat,
    /// No output for longer than the configured limit.
    Hang,
    /// Token or cost budget exceeded.
    Burn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoopInfo {
    pub kind: LoopKind,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_count: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunSummary {
    /// `completed`, `failed` or `cancelled`.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// What the adapter that raised the event can carry out. The phone shows only
/// actions the adapter supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Capabilities {
    /// The adapter can hold the action until a decision arrives, and stop it.
    /// Without this an `APPROVAL_REQUEST` is a notice that can only be
    /// acknowledged; see [`Event::is_acknowledge_only`].
    #[serde(default)]
    pub can_block: bool,
    #[serde(default)]
    pub can_steer: bool,
    #[serde(default)]
    pub can_edit_args: bool,
    #[serde(default)]
    pub can_cancel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Integrity {
    /// [`Action::digest`] of the pending action, when the event has one.
    #[serde(default, with = "crate::encoding::hex32_opt")]
    #[schemars(with = "Option<String>")]
    pub action_sha256: Option<[u8; 32]>,
    /// Hash of the files the action or diff applies to, as they were when the
    /// event was issued.
    #[serde(default, with = "crate::encoding::hex32_opt")]
    #[schemars(with = "Option<String>")]
    pub pre_image_tree_sha256: Option<[u8; 32]>,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Event {
    pub schema_version: String,
    pub event_id: String,
    pub event_type: EventType,
    pub workstation: WorkstationRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_summary: Option<DiffSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_info: Option<LoopInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_summary: Option<RunSummary>,
    /// For `EVENT_RESOLVED`: the event that was decided elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolves_event_id: Option<String>,
    #[serde(default)]
    pub capabilities: Capabilities,
    pub integrity: Integrity,
}

impl Event {
    /// Risk level of the pending action, or `Low` when the event has none.
    pub fn risk_level(&self) -> RiskLevel {
        self.action.as_ref().map(|a| a.risk_level).unwrap_or(RiskLevel::Low)
    }

    /// True for an `APPROVAL_REQUEST` whose adapter cannot stop the action
    /// (`capabilities.can_block` is false). The action does not wait for an
    /// answer, so the event is a notice: the only decision it accepts is
    /// `APPROVE`, which then means "seen" and lets nothing run. A phone shows
    /// it as something to acknowledge, not as something to approve or deny.
    pub fn is_acknowledge_only(&self) -> bool {
        self.event_type == EventType::ApprovalRequest && !self.capabilities.can_block
    }

    /// True when a decision of this kind on this event must carry
    /// `user_presence: biometric`, and so must be signed by the device's
    /// presence key: the event is high or critical risk, the kind lets the
    /// action run, and the event is not acknowledge-only. Acknowledging a
    /// notice lets nothing run, so it never needs biometrics, whatever the
    /// risk.
    pub fn requires_biometric(&self, kind: DecisionKind) -> bool {
        self.risk_level().requires_biometric() && kind.allows_action() && !self.is_acknowledge_only()
    }

    /// Decisions the workstation will accept for this event: the list for the
    /// event type, narrowed by what the adapter can carry out.
    ///
    /// - `STEER` needs `can_steer`, `EDIT_ARGS` needs `can_edit_args`, `KILL`
    ///   and `PAUSE` need `can_cancel`.
    /// - An `APPROVAL_REQUEST` whose adapter cannot block keeps `APPROVE`
    ///   only; see [`Event::is_acknowledge_only`]. `DENY`, `STEER`,
    ///   `EDIT_ARGS` and `APPROVE_PATTERN` are never offered for an action
    ///   that nothing holds back.
    pub fn accepted_decisions(&self) -> Vec<DecisionKind> {
        let acknowledge_only = self.is_acknowledge_only();
        self.event_type
            .accepted_decisions()
            .iter()
            .copied()
            .filter(|kind| match kind {
                DecisionKind::Steer => self.capabilities.can_steer,
                DecisionKind::EditArgs => self.capabilities.can_edit_args,
                DecisionKind::Kill | DecisionKind::Pause => self.capabilities.can_cancel,
                _ => true,
            })
            .filter(|kind| !acknowledge_only || *kind == DecisionKind::Approve)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action() -> Action {
        Action {
            tool: "bash".into(),
            command: Some("pnpm prisma migrate deploy".into()),
            args: Some(serde_json::json!({"timeout": 60, "background": false})),
            cwd: Some("/src/billing".into()),
            risk_level: RiskLevel::High,
            risk_reasons: vec!["database_migration".into()],
        }
    }

    #[test]
    fn digest_ignores_risk_fields() {
        let a = action();
        let mut b = action();
        b.risk_level = RiskLevel::Low;
        b.risk_reasons.clear();
        assert_eq!(a.digest(), b.digest());
    }

    #[test]
    fn digest_changes_with_command_args_and_cwd() {
        let base = action().digest();
        let mut a = action();
        a.command = Some("pnpm prisma migrate reset".into());
        assert_ne!(a.digest(), base);
        let mut b = action();
        b.args = Some(serde_json::json!({"timeout": 61, "background": false}));
        assert_ne!(b.digest(), base);
        let mut c = action();
        c.cwd = None;
        assert_ne!(c.digest(), base);
    }

    #[test]
    fn digest_ignores_argument_key_order() {
        let mut a = action();
        a.args = Some(serde_json::from_str(r#"{"background":false,"timeout":60}"#).unwrap());
        assert_eq!(a.digest(), action().digest());
    }

    fn event(event_type: EventType, capabilities: Capabilities) -> Event {
        let action = (event_type == EventType::ApprovalRequest).then(action);
        Event {
            schema_version: crate::SCHEMA_VERSION.into(),
            event_id: "evt_1".into(),
            event_type,
            workstation: WorkstationRef { id: "wks_1".into(), label: "laptop".into() },
            agent: None,
            integrity: Integrity {
                action_sha256: action.as_ref().map(Action::digest),
                pre_image_tree_sha256: None,
                issued_at_unix_ms: 1,
                expires_at_unix_ms: 2,
            },
            action,
            diff_summary: None,
            loop_info: None,
            run_summary: None,
            resolves_event_id: None,
            capabilities,
        }
    }

    #[test]
    fn capabilities_narrow_accepted_decisions() {
        let mut event = event(EventType::ApprovalRequest, Capabilities { can_block: true, ..Default::default() });
        assert_eq!(
            event.accepted_decisions(),
            vec![DecisionKind::Approve, DecisionKind::ApprovePattern, DecisionKind::Deny]
        );
        event.capabilities.can_steer = true;
        assert!(event.accepted_decisions().contains(&DecisionKind::Steer));
    }

    #[test]
    fn an_approval_request_that_cannot_block_can_only_be_acknowledged() {
        let everything_else = Capabilities { can_block: false, can_steer: true, can_edit_args: true, can_cancel: true };
        let notice = event(EventType::ApprovalRequest, everything_else);
        assert!(notice.is_acknowledge_only());
        assert_eq!(notice.accepted_decisions(), vec![DecisionKind::Approve]);

        // No capabilities at all is the default when the field is missing.
        let bare = event(EventType::ApprovalRequest, Capabilities::default());
        assert_eq!(bare.accepted_decisions(), vec![DecisionKind::Approve]);

        let blocking = event(EventType::ApprovalRequest, Capabilities { can_block: true, ..everything_else });
        assert!(!blocking.is_acknowledge_only());
        assert_eq!(
            blocking.accepted_decisions(),
            vec![
                DecisionKind::Approve,
                DecisionKind::ApprovePattern,
                DecisionKind::Deny,
                DecisionKind::Steer,
                DecisionKind::EditArgs
            ]
        );
    }

    #[test]
    fn can_block_only_matters_for_approval_requests() {
        // The other event types have no pending action to hold back.
        for can_block in [false, true] {
            let capabilities = Capabilities { can_block, can_steer: true, can_edit_args: true, can_cancel: true };
            let diff = event(EventType::DiffReview, capabilities);
            assert!(!diff.is_acknowledge_only());
            assert_eq!(
                diff.accepted_decisions(),
                vec![DecisionKind::Approve, DecisionKind::RequestChanges, DecisionKind::Revert]
            );
            let looping = event(EventType::LoopDetected, capabilities);
            assert_eq!(
                looping.accepted_decisions(),
                vec![DecisionKind::Pause, DecisionKind::Steer, DecisionKind::Kill, DecisionKind::Continue]
            );
            assert!(event(EventType::RunComplete, capabilities).accepted_decisions().is_empty());
            assert!(event(EventType::EventResolved, capabilities).accepted_decisions().is_empty());
        }
        let cannot_cancel = Capabilities { can_steer: true, ..Default::default() };
        assert_eq!(
            event(EventType::LoopDetected, cannot_cancel).accepted_decisions(),
            vec![DecisionKind::Steer, DecisionKind::Continue]
        );
    }

    #[test]
    fn event_type_uses_wire_names() {
        assert_eq!(serde_json::to_string(&EventType::ApprovalRequest).unwrap(), "\"APPROVAL_REQUEST\"");
        assert_eq!(serde_json::to_string(&RiskLevel::Critical).unwrap(), "\"CRITICAL\"");
    }
}
