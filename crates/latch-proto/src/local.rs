//! The local protocol between `latchd` and everything on the same machine
//! that talks to it: `latch hook`, the other adapters, the CLI, and ADEs that
//! embed Latch.
//!
//! Transport: a Unix domain socket at `~/.latch/latchd.sock` (directory mode
//! `0700`, socket mode `0600`), or a named pipe on Windows. The daemon checks
//! the peer's user identifier on every connection.
//!
//! Framing: one JSON object per line, UTF-8, ending in `\n`. A client sends a
//! [`Request`] and reads [`Response`] lines until one carries the same `id`.
//! A connection may carry several requests, one after another or interleaved.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::event::{AgentInfo, Capabilities, DiffSummary, LoopInfo, RunSummary};

/// Version of this local protocol, sent in `hello`.
pub const LOCAL_PROTOCOL_VERSION: u32 = 0;

/// The action an adapter wants a decision on. The daemon adds the risk level.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ActionInput {
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AwayMode {
    /// Always send to the phone.
    On,
    /// Never send to the phone.
    Off,
    /// Decide from keyboard and mouse idle time.
    Auto,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Notice {
    RunComplete {
        summary: RunSummary,
    },
    LoopDetected {
        info: LoopInfo,
    },
    /// The harness is waiting for input or has something to say.
    Attention {
        message: String,
    },
}

// A request is built once and written to the socket. Boxing the large
// fields would change every place that builds or reads one for no gain.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op")]
pub enum Operation {
    #[serde(rename = "hello")]
    Hello { client: String, local_protocol_version: u32 },
    /// Asks whether an action may run. The daemon answers when policy, the
    /// local user or the phone has decided, or when the wait ends.
    #[serde(rename = "gate")]
    Gate {
        agent: AgentInfo,
        action: ActionInput,
        capabilities: Capabilities,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diff: Option<DiffSummary>,
        /// Longest the caller can wait, in milliseconds. The daemon answers
        /// `ask` before this passes, so the harness never hangs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_wait_ms: Option<u64>,
    },
    /// Reports something that needs no decision.
    #[serde(rename = "notify")]
    Notify { agent: AgentInfo, notice: Notice },
    #[serde(rename = "status")]
    Status,
    #[serde(rename = "away")]
    Away { mode: AwayMode },
    /// Decides a pending event from the workstation. Without `event_id`, the
    /// oldest pending event.
    #[serde(rename = "resolve")]
    Resolve {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_id: Option<String>,
        allow: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    #[serde(rename = "pair.start")]
    PairStart {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        referrer: Option<String>,
    },
    /// Waits for a phone to answer the pairing started on this connection.
    #[serde(rename = "pair.wait")]
    PairWait { slot_id: String },
    /// The user compared the codes.
    #[serde(rename = "pair.confirm")]
    PairConfirm { slot_id: String, accept: bool },
    #[serde(rename = "devices.list")]
    DevicesList,
    #[serde(rename = "devices.revoke")]
    DevicesRevoke { device_id: String },
    #[serde(rename = "shutdown")]
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Request {
    pub id: String,
    #[serde(flatten)]
    pub operation: Operation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Let the action run.
    Allow,
    /// Do not run it. `reason` is shown to the agent.
    Deny,
    /// Latch has no decision. The harness should use its own prompt.
    Ask,
}

/// Who or what produced a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DecidedBy {
    Policy,
    Phone,
    /// `latch approve` or `latch deny` on the workstation.
    Local,
    /// The user is at the keyboard, so nothing was sent.
    Present,
    /// Nobody answered in time.
    Timeout,
    /// The relay could not be reached, or no device is paired.
    Offline,
    /// The account's push quota is used up.
    Quota,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GateOutcome {
    pub verdict: Verdict,
    pub decided_by: DecidedBy,
    /// Denial reason or steering text, for the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Replacement arguments, when the phone edited them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_args: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceSummary {
    pub device_id: String,
    pub label: String,
    pub platform: crate::pairing::DevicePlatform,
    pub paired_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PendingSummary {
    pub event_id: String,
    pub harness: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub risk_level: crate::event::RiskLevel,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DaemonStatus {
    pub daemon_version: String,
    pub workstation_id: String,
    pub relay: String,
    pub relay_connected: bool,
    pub away_mode: AwayMode,
    /// Whether the daemon currently considers the user away.
    pub away: bool,
    pub devices: Vec<DeviceSummary>,
    pub pending: Vec<PendingSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalErrorCode {
    BadRequest,
    UnsupportedVersion,
    NotFound,
    RelayUnavailable,
    Expired,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "result")]
pub enum Outcome {
    #[serde(rename = "ok")]
    Ok,
    #[serde(rename = "hello")]
    Hello { daemon_version: String, local_protocol_version: u32 },
    #[serde(rename = "gate")]
    Gate { outcome: GateOutcome },
    #[serde(rename = "status")]
    Status { status: Box<DaemonStatus> },
    #[serde(rename = "pair.started")]
    PairStarted { slot_id: String, app_url: String, expires_at_unix_ms: u64 },
    /// A phone answered. Show `code` and ask the user to compare.
    #[serde(rename = "pair.code")]
    PairCode { slot_id: String, code: String, device_label: String },
    #[serde(rename = "pair.done")]
    PairDone { device: DeviceSummary },
    #[serde(rename = "devices")]
    Devices { devices: Vec<DeviceSummary> },
    #[serde(rename = "error")]
    Error { code: LocalErrorCode, message: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Response {
    pub id: String,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_are_one_flat_object() {
        let request = Request { id: "1".into(), operation: Operation::Away { mode: AwayMode::Auto } };
        assert_eq!(serde_json::to_string(&request).unwrap(), r#"{"id":"1","op":"away","mode":"auto"}"#);
        let response = Response {
            id: "1".into(),
            outcome: Outcome::Gate {
                outcome: GateOutcome {
                    verdict: Verdict::Deny,
                    decided_by: DecidedBy::Phone,
                    reason: Some("use a transaction".into()),
                    edited_args: None,
                    event_id: Some("evt_1".into()),
                },
            },
        };
        let text = serde_json::to_string(&response).unwrap();
        assert!(text.starts_with(r#"{"id":"1","result":"gate","outcome":{"verdict":"deny","decided_by":"phone""#));
        assert_eq!(serde_json::from_str::<Response>(&text).unwrap(), response);
        let parsed: Request = serde_json::from_str(r#"{"id":"7","op":"status"}"#).unwrap();
        assert_eq!(parsed.operation, Operation::Status);
    }
}
