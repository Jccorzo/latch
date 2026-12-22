//! The parts of the Codex app-server protocol this adapter reads and writes.
//!
//! These types follow the JSON Schema and TypeScript files Codex generates
//! (`codex-rs/app-server-protocol/schema/` in `openai/codex`, read at commit
//! `5724afb4a6b58ac06794e1cbae1ab4c633555245`). Only the fields the adapter
//! uses are listed. Every field that Codex could leave out, now or in an
//! older version, is optional here, and unknown fields are ignored.
//!
//! The protocol is JSON-RPC without the `"jsonrpc": "2.0"` field. On
//! standard input and output, each message is one line of JSON. Telling
//! requests, notifications and responses apart is done by the code the
//! three protocol bridges share (`bridge::rpc` in this crate).

use serde::Deserialize;
use serde_json::Value;

/// Server request: may this command run? (current API)
pub const COMMAND_APPROVAL: &str = "item/commandExecution/requestApproval";
/// Server request: may these file changes be applied? (current API)
pub const FILE_CHANGE_APPROVAL: &str = "item/fileChange/requestApproval";
/// Server request: may this command run? (older API)
pub const EXEC_COMMAND_APPROVAL_V1: &str = "execCommandApproval";
/// Server request: may this patch be applied? (older API)
pub const APPLY_PATCH_APPROVAL_V1: &str = "applyPatchApproval";
/// Server notification: a turn ended.
pub const TURN_COMPLETED: &str = "turn/completed";
/// Server notification: a request the server sent no longer needs an answer.
pub const SERVER_REQUEST_RESOLVED: &str = "serverRequest/resolved";
/// Client request: the first message of a connection.
pub const INITIALIZE: &str = "initialize";

/// Params of [`COMMAND_APPROVAL`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandApprovalParams {
    pub thread_id: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub turn_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub item_id: Option<String>,
    /// `command` when missing; also `writeStdin` and `humanCommand`.
    #[serde(default)]
    pub kind: Option<String>,
    /// The command line.
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    /// Why Codex asks, for example a request for network access.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub reason: Option<String>,
}

/// Params of [`FILE_CHANGE_APPROVAL`]. The request does not carry the
/// changes themselves.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileChangeApprovalParams {
    pub thread_id: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub turn_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub item_id: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub reason: Option<String>,
    /// A directory Codex asks to write under for the rest of the session.
    #[serde(default)]
    pub grant_root: Option<String>,
}

/// Params of [`EXEC_COMMAND_APPROVAL_V1`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecCommandApprovalParams {
    pub conversation_id: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub call_id: Option<String>,
    /// The program and its arguments.
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub reason: Option<String>,
}

/// Params of [`APPLY_PATCH_APPROVAL_V1`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyPatchApprovalParams {
    pub conversation_id: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub call_id: Option<String>,
    /// Path to change. Each change is `{"type": "add", "content"}`,
    /// `{"type": "delete", "content"}` or `{"type": "update", "unified_diff",
    /// "move_path"}`.
    #[serde(default)]
    pub file_changes: serde_json::Map<String, Value>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub reason: Option<String>,
    #[serde(default)]
    pub grant_root: Option<String>,
}

/// Params of [`TURN_COMPLETED`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnCompletedParams {
    pub thread_id: String,
    pub turn: Turn,
}

/// The parts of a turn the adapter reports.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Turn {
    /// `completed`, `interrupted`, `failed` or `inProgress`.
    pub status: String,
    /// Set for a failed turn: an object with a `message` string. Kept as
    /// JSON because the adapter reads nothing else from it.
    #[serde(default)]
    pub error: Option<Value>,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub duration_ms: Option<u64>,
}

/// Params of [`SERVER_REQUEST_RESOLVED`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRequestResolvedParams {
    pub thread_id: String,
    /// The `id` of the request: a string or an integer.
    pub request_id: Value,
}

/// Params of [`INITIALIZE`], as far as the adapter reads them.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeParams {
    pub client_info: ClientInfo,
}

/// The front end's own description.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ClientInfo {
    pub name: String,
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub version: Option<String>,
}
