//! Events sent from the workstation to the phone.
//!
//! Every adapter produces these shapes, so the phone and the policy engine do
//! not depend on which harness raised the event.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decision::{DecisionKind, PatternGrant, UserPresence, MAX_SUGGESTED_GRANTS};
use crate::encoding::{b64_decode, b64_encode, put_field, put_opt_field};
use crate::json_text::JsonText;
use crate::ProtoError;

/// Largest patch, in bytes, that travels inside an event as `inline_hunks`.
///
/// This is a ceiling, not a promise that the event travels in its push.
/// Whether it does depends on the whole event and on how well it
/// compresses: the workstation finds out by trying, against
/// [`crate::push::PUSH_PLAINTEXT_MAX_BYTES`] and
/// [`crate::push::PUSH_ENVELOPE_MAX_BYTES`]. A larger patch goes into a
/// blob.
pub const INLINE_PATCH_MAX_BYTES: usize = 8192;

/// Largest blob, in bytes as stored on the relay: nonce, ciphertext and tag.
/// A patch whose sealed form is larger is not sent at all; the event then
/// carries the counts and says that the patch was left out.
pub const BLOB_MAX_BYTES: usize = 5_000_000;

/// What an event is. An open enumeration: a type this version does not know
/// is read as [`EventType::Unknown`]. Such an event accepts no decision, and
/// a phone shows it as an event its version cannot show.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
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
    /// The agent needs its user: it waits for input, or has something to
    /// say. Informational; the text is in [`Event::attention`].
    Attention,
    /// A value this version does not know, kept as it was read.
    #[serde(untagged)]
    Unknown(String),
}

impl EventType {
    /// Every type, in the order of the specification's table.
    pub const ALL: [EventType; 6] = [
        EventType::ApprovalRequest,
        EventType::DiffReview,
        EventType::LoopDetected,
        EventType::RunComplete,
        EventType::EventResolved,
        EventType::Attention,
    ];

    /// Decisions the workstation accepts for this event type. An adapter's
    /// capabilities narrow the list further; see [`Event::accepted_decisions`].
    pub fn accepted_decisions(&self) -> &'static [DecisionKind] {
        use DecisionKind::*;
        match self {
            EventType::ApprovalRequest => &[Approve, ApprovePattern, Deny, Steer, EditArgs],
            EventType::DiffReview => &[Approve, RequestChanges, Revert],
            EventType::LoopDetected => &[Pause, Steer, Kill, Continue],
            EventType::RunComplete | EventType::EventResolved | EventType::Attention => &[],
            // Nobody may decide about something they could not be shown.
            EventType::Unknown(_) => &[],
        }
    }
}

/// How risky an action is. An open enumeration: a level this version does
/// not know is read as [`RiskLevel::Unknown`], and counts as **above
/// `CRITICAL`** wherever levels are compared or acted on. The order of the
/// cases below is that order; two unknown levels have no order that means
/// anything.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
    /// A level this version does not know, kept as it was read. Treated as
    /// the strictest case: above `CRITICAL`.
    #[serde(untagged)]
    Unknown(String),
}

impl RiskLevel {
    /// True for `HIGH` and above. A decision that lets an action of such a
    /// level run must carry biometric user presence: see
    /// [`required_presence`], which is the rule.
    pub fn requires_biometric(&self) -> bool {
        *self >= RiskLevel::High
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
    /// The harness's identifier for the sub-agent that raised the event,
    /// when the event comes from a sub-agent and not from the main agent of
    /// the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// What kind of sub-agent it is, in the harness's own words, such as
    /// `reviewer` or `explorer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Action {
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Structured tool arguments, when the harness provides them: JSON,
    /// carried as text in a JSON string. The digest covers the bytes of the
    /// text, so a receiver keeps the text and never writes it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub args: Option<JsonText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub risk_level: RiskLevel,
    #[serde(default)]
    pub risk_reasons: Vec<String>,
    /// True when `tool`, `command`, `args` or `cwd` here are not the ones
    /// that will run: the workstation replaced secrets with markers, or cut
    /// long text, before it sent the event. `integrity.action_sha256` is
    /// always over the real action, so a phone must never compute a digest
    /// from what it displays and compare the two.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// The label that starts the input of [`Action::digest`].
pub const ACTION_DIGEST_LABEL: &[u8] = b"latch/v1/action\0";

impl Action {
    /// SHA-256 over the parts of the action that will be executed: tool,
    /// command, arguments and working directory. Risk fields are excluded,
    /// because they describe the action and do not change what runs. The
    /// arguments go in as the bytes of their text, exactly as carried.
    pub fn digest(&self) -> [u8; 32] {
        action_digest(
            &self.tool,
            self.command.as_deref(),
            self.args.as_ref().map(JsonText::as_bytes),
            self.cwd.as_deref(),
        )
    }
}

/// The action digest from its parts. `args_text` is the text of the
/// arguments as UTF-8, taken as bytes: this function does not look inside.
///
/// A workstation uses it for the action that will run, whose arguments it
/// wrote as text itself. Everyone else has an [`Action`] and calls
/// [`Action::digest`].
pub fn action_digest(tool: &str, command: Option<&str>, args_text: Option<&[u8]>, cwd: Option<&str>) -> [u8; 32] {
    let mut input = Vec::new();
    input.extend_from_slice(ACTION_DIGEST_LABEL);
    put_field(&mut input, tool.as_bytes());
    put_opt_field(&mut input, command.map(str::as_bytes));
    put_opt_field(&mut input, args_text);
    put_opt_field(&mut input, cwd.map(str::as_bytes));
    Sha256::digest(&input).into()
}

/// How an inline patch is written: the member `encoding` of
/// [`InlineHunks`]. An open enumeration: a phone that meets an encoding it
/// does not know shows the diff summary without the patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HunkEncoding {
    /// A unified diff as a JSON string, in `text`. What a workstation
    /// writes.
    Text,
    /// A UTF-8 unified diff as base64url, in `data`. What version
    /// 0.1.0-alpha.1 wrote; readers still take it.
    Plain,
    /// A value this version does not know, kept as it was read.
    #[serde(untagged)]
    Unknown(String),
}

/// A patch inside an event: `{"encoding": "text", "text": "..."}`.
///
/// `encoding` says which other member holds the patch, so each encoding is
/// a case of its own. One this version does not know is kept as it was
/// read and never makes the event unreadable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "JsonObject", into = "JsonObject")]
pub enum InlineHunks {
    /// `encoding` is `text`: a unified diff, in `text`.
    Text(String),
    /// `encoding` is `plain`: the bytes of a UTF-8 unified diff, base64url
    /// in `data`.
    Plain(Vec<u8>),
    /// Another `encoding`: the whole object.
    Unknown(UnknownInlineHunks),
}

type JsonObject = serde_json::Map<String, serde_json::Value>;

/// An inline patch whose `encoding` this version does not know. Only
/// reading one makes it, so its `encoding` is never a known one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownInlineHunks(JsonObject);

impl UnknownInlineHunks {
    /// The value of `encoding`, as it was read.
    pub fn encoding(&self) -> &str {
        self.0.get("encoding").and_then(serde_json::Value::as_str).unwrap_or_default()
    }

    /// The whole object, as it was read.
    pub fn fields(&self) -> &JsonObject {
        &self.0
    }
}

impl InlineHunks {
    /// The encoding.
    pub fn encoding(&self) -> HunkEncoding {
        match self {
            InlineHunks::Text(_) => HunkEncoding::Text,
            InlineHunks::Plain(_) => HunkEncoding::Plain,
            InlineHunks::Unknown(unknown) => HunkEncoding::Unknown(unknown.encoding().to_owned()),
        }
    }

    /// The unified diff. `None` when the encoding is not known, and when
    /// the bytes of a `plain` patch are not UTF-8: the reader then shows the
    /// summary and says that there is a patch it cannot show.
    pub fn patch(&self) -> Option<&str> {
        match self {
            InlineHunks::Text(text) => Some(text),
            InlineHunks::Plain(bytes) => std::str::from_utf8(bytes).ok(),
            InlineHunks::Unknown(_) => None,
        }
    }
}

impl TryFrom<JsonObject> for InlineHunks {
    type Error = ProtoError;

    fn try_from(object: JsonObject) -> Result<Self, ProtoError> {
        let member = |name: &str| {
            object
                .get(name)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| ProtoError::Encoding(format!("inline_hunks without `{name}`")))
        };
        match member("encoding")? {
            "text" => Ok(InlineHunks::Text(member("text")?.to_owned())),
            "plain" => Ok(InlineHunks::Plain(b64_decode(member("data")?)?)),
            _ => Ok(InlineHunks::Unknown(UnknownInlineHunks(object))),
        }
    }
}

impl From<InlineHunks> for JsonObject {
    fn from(hunks: InlineHunks) -> Self {
        let (encoding, name, value) = match hunks {
            InlineHunks::Text(text) => ("text", "text", text),
            InlineHunks::Plain(bytes) => ("plain", "data", b64_encode(&bytes)),
            InlineHunks::Unknown(unknown) => return unknown.0,
        };
        JsonObject::from_iter([("encoding".to_owned(), encoding.into()), (name.to_owned(), value.into())])
    }
}

// The JSON forms of an `InlineHunks`, for the schema only.
impl JsonSchema for InlineHunks {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "InlineHunks".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A patch inside an event. `encoding` says which other member holds the patch.",
            "oneOf": [
                {
                    "description": "A unified diff as a JSON string. What a workstation writes.",
                    "type": "object",
                    "required": ["encoding", "text"],
                    "properties": {
                        "encoding": { "type": "string", "const": "text" },
                        "text": { "type": "string" }
                    }
                },
                {
                    "description": "A UTF-8 unified diff, base64url without padding. Read, not written any more.",
                    "type": "object",
                    "required": ["encoding", "data"],
                    "properties": {
                        "encoding": { "type": "string", "const": "plain" },
                        "data": { "type": "string" }
                    }
                },
                {
                    "description": "An encoding this version does not know. A reader shows the summary without the patch; it never fails on it.",
                    "type": "object",
                    "required": ["encoding"],
                    "properties": { "encoding": { "type": "string", "not": { "enum": ["text", "plain"] } } }
                }
            ]
        })
    }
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
    /// Size of the blob as stored, in bytes: nonce, ciphertext and tag. The
    /// same number as `size` in `blob.request`, and what a download
    /// returns. The patch inside is 40 bytes shorter. At most
    /// [`BLOB_MAX_BYTES`].
    pub size: u64,
}

/// Most paths a diff summary lists.
pub const DIFF_PATHS_MAX: usize = 100;

/// Longest path a diff summary lists, in bytes of UTF-8.
pub const DIFF_PATH_MAX_BYTES: usize = 512;

/// True when `path` may be listed in [`DiffSummary::paths`]: not empty, at
/// most [`DIFF_PATH_MAX_BYTES`] long and free of control characters, so
/// that it always fits on one line.
pub fn is_listable_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= DIFF_PATH_MAX_BYTES && !path.chars().any(char::is_control)
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct DiffSummary {
    pub files_changed: u32,
    pub insertions: u32,
    pub deletions: u32,
    /// The files the diff changes, by the path each has after the change
    /// (before it, for a deleted file), as the phone is shown them: with
    /// secrets replaced. At most [`DIFF_PATHS_MAX`] entries, each one that
    /// [`is_listable_path`] accepts; a diff with more files lists the first
    /// ones in the order of the patch, and `files_changed` says how many
    /// there are. A decision's line comments may name only these paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_hunks: Option<InlineHunks>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_blob: Option<BlobRef>,
    /// How many secrets the workstation replaced with markers in the patch
    /// and in its paths. Zero when absent.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub secrets_hidden: u32,
    /// How many of `secrets_hidden` were found by a rule that comes from the
    /// repository itself, and not from the user's own configuration. A
    /// hostile repository could use such a rule to hide part of a change, so
    /// a phone points these out. Zero when absent.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hidden_by_repository_rules: u32,
    /// Paths of submodules and other repositories inside the working tree,
    /// with secrets replaced. Changes inside them are not part of this
    /// diff, and the reader must be told so.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_repositories: Vec<String>,
    /// True when there is a patch and it is neither in `inline_hunks` nor in
    /// `external_blob`: it was too large, was not text, or could not be
    /// checked for secrets. The counts still stand. The reader must be told
    /// that there is more to see at the workstation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub patch_omitted: bool,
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

/// What an `ATTENTION` event says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Attention {
    /// The harness's own words, with secrets replaced: "waiting for your
    /// input", for example.
    pub message: String,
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
    /// For `ATTENTION`: what the agent wants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attention: Option<Attention>,
    /// For `EVENT_RESOLVED`: the event that was decided elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolves_event_id: Option<String>,
    #[serde(default)]
    pub capabilities: Capabilities,
    /// The pattern grants the workstation will accept in an
    /// `APPROVE_PATTERN` decision for this event: each a complete grant
    /// with its pattern, scope and lifetime. The decision must carry one of
    /// them unchanged. Empty, the event does not accept `APPROVE_PATTERN`.
    /// Use [`Event::grant_suggestions`], which applies the rules. A
    /// suggestion that cannot be read (its scope is one this version does
    /// not know, for example) is left out when the event is read.
    #[serde(default, deserialize_with = "readable_grants", skip_serializing_if = "Vec::is_empty")]
    pub suggested_grants: Vec<PatternGrant>,
    pub integrity: Integrity,
    /// True when the phone sees a scrubbed form of this event: somewhere in
    /// it the workstation replaced a secret with a marker, cut long text, or
    /// left a part out. For the action alone see [`Action::redacted`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
}

/// Reads a list of grants and keeps those it can read.
fn readable_grants<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<PatternGrant>, D::Error> {
    let entries = Option::<Vec<serde_json::Value>>::deserialize(deserializer)?.unwrap_or_default();
    Ok(entries.into_iter().filter_map(|entry| serde_json::from_value(entry).ok()).collect())
}

/// The least `user_presence` a decision of `kind` on `event` must carry.
/// This is the one place the rule is written: the workstation's check and
/// the phone bindings both call it.
///
/// - Every decision needs at least `device_unlocked`. A decision made from
///   a locked device (`none`) is never accepted.
/// - `REVERT` needs `biometric`.
/// - A decision that lets the action run (`DecisionKind::allows_action`)
///   needs `biometric` when the action's risk is `HIGH` or above. An event
///   with no risk level (it has no action) counts as `HIGH` here, and a
///   level this version does not know counts as above `CRITICAL`.
/// - The `APPROVE` of an acknowledge-only event
///   ([`Event::is_acknowledge_only`]) lets nothing run: it needs
///   `device_unlocked` only, whatever the risk.
///
/// `user_presence` is the phone app's own statement. Nothing in the
/// protocol proves that a fingerprint was checked.
pub fn required_presence(event: &Event, kind: DecisionKind) -> UserPresence {
    if event.is_acknowledge_only() {
        return UserPresence::DeviceUnlocked;
    }
    let risk = event.action.as_ref().map_or(RiskLevel::High, |action| action.risk_level.clone());
    if kind == DecisionKind::Revert || (kind.allows_action() && risk >= RiskLevel::High) {
        UserPresence::Biometric
    } else {
        UserPresence::DeviceUnlocked
    }
}

impl Event {
    /// Risk level of the pending action, or `Low` when the event has none.
    /// For display and sorting; [`required_presence`] counts an event with
    /// no risk level as `HIGH`.
    pub fn risk_level(&self) -> RiskLevel {
        self.action.as_ref().map(|a| a.risk_level.clone()).unwrap_or(RiskLevel::Low)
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
    /// `user_presence: biometric`: [`required_presence`] says so.
    pub fn requires_biometric(&self, kind: DecisionKind) -> bool {
        required_presence(self, kind) == UserPresence::Biometric
    }

    /// The pattern grants an `APPROVE_PATTERN` decision for this event may
    /// carry: those of the first [`MAX_SUGGESTED_GRANTS`] entries of
    /// `suggested_grants` that are within the limits of
    /// [`PatternGrant::is_within_limits`]. Empty when the event is not an
    /// approval request that can be held back, has no action, shows its
    /// action in a changed form (`action.redacted`), or its action's risk
    /// is `CRITICAL` or above: no grant comes from such an event, whatever
    /// it lists. The decision check and a phone's interface both use this
    /// list.
    pub fn grant_suggestions(&self) -> Vec<&PatternGrant> {
        let grantable = self.event_type == EventType::ApprovalRequest
            && self.capabilities.can_block
            && self.action.as_ref().is_some_and(|action| !action.redacted && action.risk_level < RiskLevel::Critical);
        if !grantable {
            return Vec::new();
        }
        self.suggested_grants.iter().take(MAX_SUGGESTED_GRANTS).filter(|grant| grant.is_within_limits()).collect()
    }

    /// The paths a decision's line comments may name: the first
    /// [`DIFF_PATHS_MAX`] of `diff_summary.paths` that
    /// [`is_listable_path`] accepts. Empty for an event without a diff.
    /// The decision check and a phone's interface both use this list.
    pub fn comment_paths(&self) -> Vec<&str> {
        self.diff_summary
            .iter()
            .flat_map(|diff| diff.paths.iter().take(DIFF_PATHS_MAX))
            .map(String::as_str)
            .filter(|path| is_listable_path(path))
            .collect()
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
    /// - `APPROVE_PATTERN` needs a grant to carry: it is accepted only when
    ///   [`Event::grant_suggestions`] is not empty.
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
                // Only the workstation proposes grants.
                DecisionKind::ApprovePattern => !self.grant_suggestions().is_empty(),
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
            args: Some(JsonText::new(r#"{"background":false,"timeout":60}"#).unwrap()),
            cwd: Some("/src/billing".into()),
            risk_level: RiskLevel::High,
            risk_reasons: vec!["database_migration".into()],
            redacted: false,
        }
    }

    #[test]
    fn digest_ignores_risk_fields() {
        let a = action();
        let mut b = action();
        b.risk_level = RiskLevel::Low;
        b.risk_reasons.clear();
        // The flag says something about what is shown, not about what runs.
        b.redacted = true;
        assert_eq!(a.digest(), b.digest());
    }

    #[test]
    fn the_additions_of_version_1_are_absent_unless_set() {
        // An event without any of them serialises as it did before, and an
        // event written before they existed still reads.
        let mut plain = event(EventType::ApprovalRequest, Capabilities::default());
        plain.agent = Some(AgentInfo {
            adapter: "A1".into(),
            harness: "example".into(),
            version: None,
            session_id: "ses_1".into(),
            repo_name: None,
            worktree: None,
            launched_by: None,
            bypass_mode: false,
            agent_id: None,
            agent_type: None,
        });
        plain.diff_summary = Some(DiffSummary { files_changed: 1, ..DiffSummary::default() });
        let text = serde_json::to_string(&plain).unwrap();
        for name in [
            "redacted",
            "attention",
            "agent_id",
            "agent_type",
            "secrets_hidden",
            "hidden_by_repository_rules",
            "nested_repositories",
            "patch_omitted",
        ] {
            assert!(!text.contains(name), "{name} is written though it is not set: {text}");
        }
        assert_eq!(serde_json::from_str::<Event>(&text).unwrap(), plain);

        let mut full = plain.clone();
        full.redacted = true;
        full.action.as_mut().unwrap().redacted = true;
        full.attention = Some(Attention { message: "Waiting for you.".into() });
        let agent = full.agent.as_mut().unwrap();
        agent.agent_id = Some("agent_7".into());
        agent.agent_type = Some("reviewer".into());
        full.diff_summary = Some(DiffSummary {
            files_changed: 1,
            secrets_hidden: 2,
            hidden_by_repository_rules: 1,
            nested_repositories: vec!["vendor/sdk".into()],
            patch_omitted: true,
            ..DiffSummary::default()
        });
        let value = serde_json::to_value(&full).unwrap();
        assert_eq!(value["redacted"], true);
        assert_eq!(value["action"]["redacted"], true);
        assert_eq!(value["attention"]["message"], "Waiting for you.");
        assert_eq!(value["agent"]["agent_id"], "agent_7");
        assert_eq!(value["agent"]["agent_type"], "reviewer");
        assert_eq!(value["diff_summary"]["secrets_hidden"], 2);
        assert_eq!(value["diff_summary"]["hidden_by_repository_rules"], 1);
        assert_eq!(value["diff_summary"]["nested_repositories"][0], "vendor/sdk");
        assert_eq!(value["diff_summary"]["patch_omitted"], true);
        assert_eq!(serde_json::from_value::<Event>(value).unwrap(), full);
    }

    #[test]
    fn an_inline_patch_is_text_and_the_older_form_is_still_read() {
        let read = |value: serde_json::Value| serde_json::from_value::<InlineHunks>(value);
        let patch = "@@ -1 +1 @@\n-\u{e9}\t\"a\"\n+b\n";
        let text = serde_json::json!({"encoding": "text", "text": patch});
        let hunks = read(text.clone()).unwrap();
        assert_eq!(hunks, InlineHunks::Text(patch.into()));
        assert_eq!((hunks.encoding(), hunks.patch()), (HunkEncoding::Text, Some(patch)));
        assert_eq!(serde_json::to_value(&hunks).unwrap(), text);

        let plain = serde_json::json!({"encoding": "plain", "data": b64_encode(patch.as_bytes())});
        let hunks = read(plain.clone()).unwrap();
        assert_eq!((hunks.encoding(), hunks.patch()), (HunkEncoding::Plain, Some(patch)));
        assert_eq!(serde_json::to_value(&hunks).unwrap(), plain);
        // Bytes that are no text are read, and there is no patch to show.
        assert_eq!(InlineHunks::Plain(vec![0xff, 0xfe]).patch(), None);

        // An encoding of a later version keeps every member it came with.
        let later = serde_json::json!({"encoding": "zstd", "data": "KLUv", "dictionary": 7});
        let hunks = read(later.clone()).unwrap();
        assert_eq!((hunks.encoding(), hunks.patch()), (HunkEncoding::Unknown("zstd".into()), None));
        assert_eq!(serde_json::to_value(&hunks).unwrap(), later);

        // A known encoding without its member is a broken message.
        for broken in [
            serde_json::json!({"encoding": "text", "data": "KLUv"}),
            serde_json::json!({"encoding": "text", "text": 7}),
            serde_json::json!({"encoding": "plain", "text": "x"}),
            serde_json::json!({"encoding": "plain", "data": "a b"}),
            serde_json::json!({"text": "x"}),
            serde_json::json!({"encoding": 5, "text": "x"}),
            serde_json::json!("text"),
        ] {
            assert!(read(broken.clone()).is_err(), "{broken}");
        }
    }

    #[test]
    fn the_limits_are_the_documented_ones() {
        assert_eq!(INLINE_PATCH_MAX_BYTES, 8192);
        assert_eq!(BLOB_MAX_BYTES, 5_000_000);
    }

    #[test]
    fn digest_changes_with_command_args_and_cwd() {
        let base = action().digest();
        let mut a = action();
        a.command = Some("pnpm prisma migrate reset".into());
        assert_ne!(a.digest(), base);
        let mut b = action();
        b.args = Some(JsonText::new(r#"{"background":false,"timeout":61}"#).unwrap());
        assert_ne!(b.digest(), base);
        let mut c = action();
        c.cwd = None;
        assert_ne!(c.digest(), base);
    }

    #[test]
    fn the_digest_covers_the_text_of_the_arguments_and_not_their_value() {
        // Each of these is the same value as the arguments of `action()`,
        // written differently. The digest is over the bytes, so each has
        // its own: nobody has to agree on one way to write JSON.
        let same_value = [
            r#"{"timeout":60,"background":false}"#,
            r#"{"background": false, "timeout": 60}"#,
            r#"{"background":false,"timeout":60.0}"#,
            r#"{"background":false,"timeout":6e1}"#,
            r#"{"background":false,"timeout":60} "#,
            r#"{"background":false,"\u0074imeout":60}"#,
        ];
        let mut seen = std::collections::BTreeSet::from([action().digest()]);
        for text in same_value {
            let mut a = action();
            let args = JsonText::new(text).unwrap();
            a.args = Some(args);
            assert!(seen.insert(a.digest()), "{text} has the digest of another text");
        }
        // The same text gives the same digest.
        assert_eq!(action().digest(), action().digest());
    }

    #[test]
    fn an_action_whose_arguments_are_not_json_text_is_not_read() {
        let good = r#"{"tool":"bash","args":"{\"a\":1}","risk_level":"LOW"}"#;
        assert!(serde_json::from_str::<Action>(good).is_ok());
        let refused = [
            // The same key twice.
            r#"{"tool":"bash","args":"{\"a\":1,\"a\":2}","risk_level":"LOW"}"#,
            // Not JSON.
            r#"{"tool":"bash","args":"{","risk_level":"LOW"}"#,
            r#"{"tool":"bash","args":"","risk_level":"LOW"}"#,
            // A JSON value where the text belongs: the form before this one.
            r#"{"tool":"bash","args":{"a":1},"risk_level":"LOW"}"#,
        ];
        for text in refused {
            assert!(serde_json::from_str::<Action>(text).is_err(), "{text}");
        }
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
            suggested_grants: Vec::new(),
            capabilities,
            attention: None,
            redacted: false,
        }
    }

    fn grant(pattern: &str, ttl_seconds: u32) -> PatternGrant {
        PatternGrant { pattern: pattern.into(), ttl_seconds, scope: crate::decision::GrantScope::Worktree }
    }

    #[test]
    fn suggested_grants_are_read_leniently_and_offered_strictly() {
        let able = Capabilities { can_block: true, ..Default::default() };
        let mut event = event(EventType::ApprovalRequest, able);
        assert!(!serde_json::to_string(&event).unwrap().contains("suggested_grants"));
        let mut value = serde_json::to_value(&event).unwrap();
        // One good suggestion among entries a later version might send.
        value["suggested_grants"] = serde_json::json!([
            {"pattern": "npm test", "ttl_seconds": 900, "scope": "worktree"},
            {"pattern": "npm test", "ttl_seconds": 900, "scope": "organisation"},
            {"pattern": "npm test", "ttl_seconds": "long", "scope": "session"},
            {"pattern": "npm test", "scope": "session"},
            "npm test",
            {"pattern": "npm run build", "ttl_seconds": 60, "scope": "session", "note": "a field of a later version"},
        ]);
        let read: Event = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(read.suggested_grants.len(), 2);
        assert_eq!(read.grant_suggestions(), [&grant("npm test", 900), &read.suggested_grants[1]]);
        assert_eq!(read.suggested_grants[1].scope, crate::decision::GrantScope::Session);
        // Absent and null are the empty list.
        value["suggested_grants"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Event>(value).unwrap().suggested_grants.is_empty());

        // Equality is on the encoded form: every part counts.
        let base = grant("npm test", 900);
        assert_eq!(base.encoded(), grant("npm test", 900).encoded());
        assert_eq!(hex::encode(base.encoded()), "000000086e706d20746573740000038402");
        for other in [
            grant("npm test ", 900),
            grant("npm  test", 900),
            grant("Npm test", 900),
            grant("npm test", 901),
            PatternGrant { scope: crate::decision::GrantScope::Session, ..grant("npm test", 900) },
            PatternGrant { scope: crate::decision::GrantScope::Repository, ..grant("npm test", 900) },
        ] {
            assert_ne!(base.encoded(), other.encoded(), "{other:?}");
        }

        // Nothing is offered for a critical action or one of an unknown
        // level, for a notice, or for an event of another type.
        event.suggested_grants = vec![grant("npm test", 900)];
        assert_eq!(event.grant_suggestions().len(), 1);
        for risk in [RiskLevel::Low, RiskLevel::Medium, RiskLevel::High] {
            event.action.as_mut().unwrap().risk_level = risk;
            assert_eq!(event.grant_suggestions().len(), 1);
        }
        for risk in [RiskLevel::Critical, RiskLevel::Unknown("SEVERE".into())] {
            event.action.as_mut().unwrap().risk_level = risk;
            assert!(event.grant_suggestions().is_empty());
            assert!(!event.accepted_decisions().contains(&DecisionKind::ApprovePattern));
        }
        // Nor for an action that is shown in a changed form.
        event.action.as_mut().unwrap().risk_level = RiskLevel::Low;
        assert_eq!(event.grant_suggestions().len(), 1);
        event.action.as_mut().unwrap().redacted = true;
        assert!(event.grant_suggestions().is_empty());
        assert!(!event.accepted_decisions().contains(&DecisionKind::ApprovePattern));
        event.action.as_mut().unwrap().redacted = false;
        // Only the first eight entries are looked at: a ninth does not
        // count, even when an earlier one is outside the limits.
        event.suggested_grants = (0..9).map(|n| grant(&format!("npm run task{n}"), 900)).collect();
        event.suggested_grants[2].ttl_seconds = 0;
        let offered = event.grant_suggestions();
        assert_eq!(offered.len(), 7);
        assert!(!offered.contains(&&event.suggested_grants[2]) && !offered.contains(&&event.suggested_grants[8]));
        let mut review = super::tests::event(EventType::DiffReview, able);
        review.suggested_grants = vec![grant("npm test", 900)];
        assert!(review.grant_suggestions().is_empty());
    }

    /// The whole rule of `required_presence`, one row per case.
    #[test]
    fn required_presence_is_unlocked_for_all_and_biometric_for_what_lets_risk_run() {
        use DecisionKind::*;
        use UserPresence::{Biometric, DeviceUnlocked};
        let able = Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: true };
        let approval = |risk: RiskLevel| {
            let mut event = event(EventType::ApprovalRequest, able);
            event.action.as_mut().unwrap().risk_level = risk;
            event
        };

        // Low and medium risk: an unlocked device for every kind.
        for risk in [RiskLevel::Low, RiskLevel::Medium] {
            for kind in [Approve, ApprovePattern, Deny, Steer, EditArgs] {
                assert_eq!(required_presence(&approval(risk.clone()), kind), DeviceUnlocked, "{risk:?} {kind:?}");
            }
        }
        // High, critical and a level this version does not know: biometric
        // for the kinds that let the action run, and for no other.
        for risk in [RiskLevel::High, RiskLevel::Critical, RiskLevel::Unknown("CATASTROPHIC".into())] {
            let event = approval(risk.clone());
            for kind in [Approve, ApprovePattern, EditArgs] {
                assert_eq!(required_presence(&event, kind), Biometric, "{risk:?} {kind:?}");
                assert!(event.requires_biometric(kind));
            }
            for kind in [Deny, Steer] {
                assert_eq!(required_presence(&event, kind), DeviceUnlocked, "{risk:?} {kind:?}");
                assert!(!event.requires_biometric(kind));
            }
        }
        // No risk level counts as high.
        let diff = event(EventType::DiffReview, able);
        assert!(diff.action.is_none());
        assert_eq!(required_presence(&diff, Approve), Biometric);
        assert_eq!(required_presence(&diff, RequestChanges), DeviceUnlocked);
        let looping = event(EventType::LoopDetected, able);
        assert_eq!(required_presence(&looping, Continue), Biometric);
        for kind in [Pause, Kill, Steer] {
            assert_eq!(required_presence(&looping, kind), DeviceUnlocked, "{kind:?}");
        }
        // A revert always needs biometric, also when the event names a low
        // risk.
        assert_eq!(required_presence(&diff, Revert), Biometric);
        assert_eq!(required_presence(&approval(RiskLevel::Low), Revert), Biometric);
        // An acknowledgement lets nothing run.
        let mut notice = approval(RiskLevel::Critical);
        notice.capabilities.can_block = false;
        assert!(notice.is_acknowledge_only());
        assert_eq!(required_presence(&notice, Approve), DeviceUnlocked);
        // Nothing is ever taken from a locked device.
        for kind in DecisionKind::ALL {
            for event in [approval(RiskLevel::Low), diff.clone(), looping.clone(), notice.clone()] {
                assert!(required_presence(&event, kind) > UserPresence::None);
            }
        }
    }

    #[test]
    fn capabilities_narrow_accepted_decisions() {
        let mut event = event(EventType::ApprovalRequest, Capabilities { can_block: true, ..Default::default() });
        // Without a suggested grant there is no APPROVE_PATTERN.
        assert_eq!(event.accepted_decisions(), vec![DecisionKind::Approve, DecisionKind::Deny]);
        event.suggested_grants = vec![grant("npm test", 900)];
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

        let mut blocking = event(EventType::ApprovalRequest, Capabilities { can_block: true, ..everything_else });
        blocking.suggested_grants = vec![grant("npm test", 900)];
        assert!(!blocking.is_acknowledge_only());
        // A notice takes no grant, whatever it lists.
        let mut listing = event(EventType::ApprovalRequest, everything_else);
        listing.suggested_grants = vec![grant("npm test", 900)];
        assert!(listing.grant_suggestions().is_empty());
        assert_eq!(listing.accepted_decisions(), vec![DecisionKind::Approve]);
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
            let attention = event(EventType::Attention, capabilities);
            assert!(attention.accepted_decisions().is_empty() && !attention.is_acknowledge_only());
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
        assert_eq!(serde_json::to_string(&EventType::Attention).unwrap(), "\"ATTENTION\"");
        assert_eq!(serde_json::to_string(&RiskLevel::Critical).unwrap(), "\"CRITICAL\"");
    }

    #[test]
    fn a_listed_path_fits_on_one_line() {
        for good in ["a", "src/db/pool.rs", "docs/caf\u{e9}.md", "a b/c d.txt", &"x".repeat(DIFF_PATH_MAX_BYTES)] {
            assert!(is_listable_path(good), "{good}");
        }
        for bad in ["", "a\nb", "a\rb", "a\tb", "a\0b", "a\u{1b}[31m", "a\u{85}b", &"x".repeat(DIFF_PATH_MAX_BYTES + 1)]
        {
            assert!(!is_listable_path(bad), "{bad:?}");
        }
        // The list is left out of the JSON when it is empty, and read as
        // empty when it is absent.
        let summary = DiffSummary { files_changed: 1, ..DiffSummary::default() };
        let text = serde_json::to_string(&summary).unwrap();
        assert!(!text.contains("paths"));
        assert_eq!(serde_json::from_str::<DiffSummary>(&text).unwrap(), summary);
    }
}
