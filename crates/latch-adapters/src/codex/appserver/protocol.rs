//! The parts of the Codex app-server protocol this adapter reads and writes.
//!
//! These types follow the JSON Schema and TypeScript files Codex generates
//! (`codex-rs/app-server-protocol/schema/` in `openai/codex`, read at commit
//! `5724afb4a6b58ac06794e1cbae1ab4c633555245`). Only the fields the adapter
//! uses are listed. Every field that Codex could leave out, now or in an
//! older version, is optional here, and unknown fields are ignored.
//!
//! The protocol is JSON-RPC without the `"jsonrpc": "2.0"` field. On
//! standard input and output, each message is one line of JSON.

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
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

/// The `id` of a request and of its response: a string or an integer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    Integer(i64),
    String(String),
}

/// What kind of message a line is. Read from `id`, `method`, `result` and
/// `error` only; `params` and everything else is skipped without being
/// built in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Head {
    /// Has `id` and `method`: the sender expects a response.
    Request { id: RequestId, method: String },
    /// Has `method` and no `id`.
    Notification { method: String },
    /// Has `id` and `result` or `error`: the answer to a request.
    Response { id: RequestId },
    /// A JSON object that is none of the above.
    Other,
}

#[derive(Deserialize)]
struct RawHead {
    #[serde(default)]
    id: Option<RequestId>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    result: Option<IgnoredAny>,
    #[serde(default)]
    error: Option<IgnoredAny>,
}

impl Head {
    /// Reads the kind of message from one line. `None` when the line is not
    /// a JSON object, or its `id` or `method` has the wrong type.
    pub fn parse(line: &[u8]) -> Option<Head> {
        let raw: RawHead = serde_json::from_slice(line).ok()?;
        Some(match (raw.id, raw.method) {
            (Some(id), Some(method)) => Head::Request { id, method },
            (None, Some(method)) => Head::Notification { method },
            (Some(id), None) if raw.result.is_some() || raw.error.is_some() => Head::Response { id },
            _ => Head::Other,
        })
    }
}

/// A whole request or notification, parsed only for the methods the adapter
/// handles.
#[derive(Debug, Clone, Deserialize)]
pub struct Incoming {
    #[serde(default)]
    pub params: Value,
}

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
    pub request_id: RequestId,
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

/// One line answering the request `id` with `result`. No trailing newline.
pub fn response_line(id: &RequestId, result: &Value) -> String {
    serde_json::to_string(&serde_json::json!({"id": id, "result": result})).expect("a response always serialises")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_kind_of_a_message_is_read_from_its_keys() {
        let request = br#"{"id":7,"method":"item/tool/call","params":{"deep":[1,{"x":null}]},"trace":{"a":"b"}}"#;
        assert_eq!(
            Head::parse(request),
            Some(Head::Request { id: RequestId::Integer(7), method: "item/tool/call".into() })
        );
        assert_eq!(
            Head::parse(br#"{"method":"turn/completed","params":{}}"#),
            Some(Head::Notification { method: "turn/completed".into() })
        );
        assert_eq!(
            Head::parse(br#"{"id":"abc","result":{"decision":"accept"}}"#),
            Some(Head::Response { id: RequestId::String("abc".into()) })
        );
        assert_eq!(
            Head::parse(br#"{"id":3,"error":{"code":-32601,"message":"no"}}"#),
            Some(Head::Response { id: RequestId::Integer(3) })
        );
        assert_eq!(Head::parse(br#"{"id":3}"#), Some(Head::Other));
        assert_eq!(Head::parse(br#"{"id":null,"method":"x"}"#), Some(Head::Notification { method: "x".into() }));
        assert_eq!(Head::parse(b"{}"), Some(Head::Other));
        for bad in
            [&b"[1,2]"[..], b"", b"not json", br#"{"id":1.5,"method":"x"}"#, br#"{"id":1,"method":2}"#, b"{\"id\":1"]
        {
            assert_eq!(Head::parse(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn written_lines_have_the_protocols_shape() {
        let line = response_line(&RequestId::Integer(12), &json!({"decision": "accept"}));
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap(), json!({"id": 12, "result": {"decision": "accept"}}));
        assert_eq!(Head::parse(line.as_bytes()), Some(Head::Response { id: RequestId::Integer(12) }));
        assert!(!line.contains('\n') && !line.contains("jsonrpc"));
    }

    #[test]
    fn ids_keep_their_type() {
        assert_ne!(RequestId::Integer(1), RequestId::String("1".into()));
        assert_eq!(serde_json::to_string(&RequestId::String("1".into())).unwrap(), "\"1\"");
        assert_eq!(serde_json::to_string(&RequestId::Integer(1)).unwrap(), "1");
    }
}
