//! The parts of the Agent Client Protocol (ACP) this adapter reads and
//! writes.
//!
//! The names and shapes follow the protocol's JSON Schema and documentation
//! (`schema/v1/schema.json`, `schema/v2/schema.json` and `docs/protocol/` in
//! `agentclientprotocol/agent-client-protocol`, read at commit
//! `5ae7a2a51d74f0856c2d4264db21bd23ef3c93fd`, schema release 1.26.1). Only
//! the fields the adapter uses are listed. Every field an agent could leave
//! out is optional here, and unknown fields are ignored.
//!
//! ACP is JSON-RPC 2.0. On standard input and output, each message is one
//! line of JSON.

use serde::Deserialize;
use serde_json::{json, Map, Value};

/// Agent request: may this tool call go ahead?
pub const REQUEST_PERMISSION: &str = "session/request_permission";
/// Agent notification: something changed in a session.
pub const SESSION_UPDATE: &str = "session/update";
/// Client request: the first message of a connection.
pub const INITIALIZE: &str = "initialize";
/// Client request: start a session. Its params carry `cwd`; its result
/// carries `sessionId`.
pub const SESSION_NEW: &str = "session/new";
/// Client request: load a stored session. Its params carry `sessionId` and
/// `cwd`.
pub const SESSION_LOAD: &str = "session/load";
/// Client request: resume a session without replaying it. Its params carry
/// `sessionId` and `cwd`.
pub const SESSION_RESUME: &str = "session/resume";
/// Client request: send the user's message. In protocol version 1 its
/// response ends the turn.
pub const SESSION_PROMPT: &str = "session/prompt";
/// Client notification: stop the turn that is running in a session.
pub const SESSION_CANCEL: &str = "session/cancel";
/// Client request: close a session, which also stops its work.
pub const SESSION_CLOSE: &str = "session/close";
/// Notification either side may send: stop working on the request with
/// this id. Optional to act on.
pub const CANCEL_REQUEST: &str = "$/cancel_request";

/// Value of `sessionUpdate` for a change to a tool call.
pub const TOOL_CALL_UPDATE: &str = "tool_call_update";
/// Value of `sessionUpdate` for the session's foreground state (version 2).
pub const STATE_UPDATE: &str = "state_update";

/// The highest protocol version this adapter answers permission requests
/// for. Under a higher one it only passes traffic through.
pub const HIGHEST_KNOWN_VERSION: u64 = 2;

/// One choice an agent offers in a permission request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionOption {
    /// The id to answer with.
    pub option_id: String,
    /// `allow_once`, `allow_always`, `reject_once`, `reject_always`, or a
    /// kind this adapter does not know.
    pub kind: String,
}

/// Params of [`REQUEST_PERMISSION`], for protocol versions 1 and 2.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPermissionParams {
    /// The session the request belongs to.
    pub session_id: String,
    /// Version 1: the tool call the permission is for, in the shape of a
    /// `tool_call_update`.
    #[serde(default)]
    pub tool_call: Option<Map<String, Value>>,
    /// Version 2: what the permission is for. `{"type": "tool_call",
    /// "toolCall": {...}}`, `{"type": "command", "command", "cwd"}`, or a
    /// type this adapter does not know.
    #[serde(default)]
    pub subject: Option<Map<String, Value>>,
    /// Version 2: text for the prompt, written by the agent.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub title: Option<String>,
    /// Version 2: more text for the prompt, written by the agent.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub description: Option<String>,
    /// The choices. Entries that are not understood are skipped by
    /// [`RequestPermissionParams::options`].
    #[serde(default, rename = "options", deserialize_with = "crate::lenient::lenient")]
    pub raw_options: Vec<Value>,
}

impl RequestPermissionParams {
    /// The offered choices that have an id and a kind.
    pub fn options(&self) -> Vec<PermissionOption> {
        self.raw_options.iter().filter_map(|option| PermissionOption::deserialize(option).ok()).collect()
    }
}

/// An implementation's own description, in `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Implementation {
    /// The implementation's name, as it calls itself.
    pub name: String,
    /// Its version.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub version: Option<String>,
}

/// Params of [`INITIALIZE`], as far as the adapter reads them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeParams {
    /// The editor, in version 1.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub client_info: Option<Implementation>,
    /// The editor, in version 2.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub info: Option<Implementation>,
}

/// Result of [`INITIALIZE`], as far as the adapter reads it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResult {
    /// The version both sides will speak: a whole number.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub protocol_version: Option<u64>,
    /// The agent, in version 1.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub agent_info: Option<Implementation>,
    /// The agent, in version 2.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub info: Option<Implementation>,
}

/// Params of the session requests, as far as the adapter reads them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionParams {
    /// The session, when the request names one.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub session_id: Option<String>,
    /// The directory the session works in.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub cwd: Option<String>,
}

/// Result of [`SESSION_NEW`], as far as the adapter reads it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSessionResult {
    /// The id the agent gave the new session.
    pub session_id: String,
}

/// Result of [`SESSION_PROMPT`] in version 1. In version 2 the result has
/// no `stopReason` and the end of a turn is a [`STATE_UPDATE`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptResult {
    /// `end_turn`, `max_tokens`, `max_turn_requests`, `refusal` or
    /// `cancelled`.
    pub stop_reason: String,
}

/// A [`SESSION_UPDATE`] notification that carries a [`STATE_UPDATE`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StateUpdateNotification {
    /// The notification's params.
    pub params: StateUpdateParams,
}

/// Params of a [`SESSION_UPDATE`] with a state.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateUpdateParams {
    /// The session the update is about.
    pub session_id: String,
    /// The update itself.
    pub update: StateUpdate,
}

/// The session's foreground state (version 2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateUpdate {
    /// What kind of update this is. Only [`STATE_UPDATE`] is read.
    pub session_update: String,
    /// `running`, `requires_action`, `idle`, `unknown`, or a later addition.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub state: Option<String>,
    /// With `idle`: why the work ended. The version 1 reasons, or `error`.
    #[serde(default, deserialize_with = "crate::lenient::lenient")]
    pub stop_reason: Option<String>,
}

/// Params of [`CANCEL_REQUEST`].
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelRequestParams {
    /// The id of the request that is taken back: a string or a number.
    pub request_id: Value,
}

/// The `result` that selects one of the offered options.
pub fn selected_result(option_id: &str) -> Value {
    json!({"outcome": {"outcome": "selected", "optionId": option_id}})
}

/// The `result` that says no option was selected.
pub fn cancelled_result() -> Value {
    json!({"outcome": {"outcome": "cancelled"}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_that_are_not_understood_are_skipped() {
        let params: RequestPermissionParams = serde_json::from_value(json!({
            "sessionId": "s",
            "toolCall": {"toolCallId": "c"},
            "options": [
                {"optionId": "a", "name": "Allow", "kind": "allow_once", "_meta": {"x": 1}},
                {"optionId": 7, "name": "Broken", "kind": "allow_once"},
                {"name": "No id", "kind": "reject_once"},
                "not an object",
                {"optionId": "later", "name": "New", "kind": "_vendor_kind"}
            ]
        }))
        .unwrap();
        assert_eq!(
            params.options(),
            vec![
                PermissionOption { option_id: "a".into(), kind: "allow_once".into() },
                PermissionOption { option_id: "later".into(), kind: "_vendor_kind".into() },
            ]
        );
    }

    #[test]
    fn both_versions_of_a_permission_request_are_read() {
        let v1: RequestPermissionParams =
            serde_json::from_value(json!({"sessionId": "s", "toolCall": {"toolCallId": "c"}, "options": []})).unwrap();
        assert!(v1.tool_call.is_some() && v1.subject.is_none());
        let v2: RequestPermissionParams = serde_json::from_value(json!({
            "sessionId": "s", "title": "Run?", "subject": null, "options": [], "future": true
        }))
        .unwrap();
        assert!(v2.tool_call.is_none() && v2.subject.is_none());
        assert_eq!(v2.title.as_deref(), Some("Run?"));
        // Without a session there is nothing to answer for.
        assert!(serde_json::from_value::<RequestPermissionParams>(json!({"options": []})).is_err());
        assert!(serde_json::from_value::<RequestPermissionParams>(json!({"sessionId": "s", "toolCall": "x"})).is_err());
    }

    #[test]
    fn answers_have_the_schemas_shape() {
        assert_eq!(selected_result("allow"), json!({"outcome": {"outcome": "selected", "optionId": "allow"}}));
        assert_eq!(cancelled_result(), json!({"outcome": {"outcome": "cancelled"}}));
    }
}
