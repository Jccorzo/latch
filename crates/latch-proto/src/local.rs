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

use crate::card::CardState;
use crate::event::{AgentInfo, Capabilities, DiffSummary, LoopInfo, RunSummary};
use crate::pairing::DevicePlatform;

/// Version of this local protocol, sent in `hello`.
///
/// It stays 1 when an operation or an optional field is added. A daemon
/// refuses the `hello` of another version, and then every hook that is newer
/// or older than the running daemon would let its calls through unasked. A
/// daemon that does not know an operation answers `bad_request`, so an
/// addition must be one whose sender can do without the answer: `run` is.
pub const LOCAL_PROTOCOL_VERSION: u32 = 1;

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Shortest withdraw key the daemon takes, in characters: 22 characters of
/// base64url hold 128 bits.
pub const WITHDRAW_KEY_MIN_CHARS: usize = 22;
/// Longest withdraw key the daemon takes, in characters.
pub const WITHDRAW_KEY_MAX_CHARS: usize = 128;

/// Whether `key` has the form of a withdraw key: 22 to 128 characters from
/// `A-Z a-z 0-9 - _`. The form is all that can be checked. That the key is
/// random, and has at least 128 bits of it, is up to the caller that makes it.
pub fn is_valid_withdraw_key(key: &str) -> bool {
    (WITHDRAW_KEY_MIN_CHARS..=WITHDRAW_KEY_MAX_CHARS).contains(&key.len())
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// A new withdraw key for one `gate` request: 256 random bits from the
/// operating system, as 43 characters of base64url.
///
/// The key is a secret between the caller and the daemon. Whoever holds it
/// can take the request back, so it is not logged, not printed, and not put
/// where another program can read it.
pub fn new_withdraw_key() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the operating system gives random bytes");
    crate::encoding::b64_encode(&bytes)
}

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

/// What the adapter wants from a `gate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GateMode {
    /// A decision: policy, then a person if policy says so. The daemon may
    /// send the request to a phone and wait for the answer.
    #[default]
    Decide,
    /// Only what policy says. The action is scored, checked against policy
    /// and logged, but never sent to a phone, and the daemon never waits.
    ObserveOnly,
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

/// What an adapter says about the run a request or a report belongs to.
///
/// A run is what one session of a harness does. It has turns: a prompt
/// starts one, and it ends when the main agent stops, fails or is
/// interrupted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunRef {
    /// The harness's own name for the turn, when it has one. A report about
    /// a turn that is over is told by it from one about the next turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    /// Whether the adapter hears of everything that can end a turn of this
    /// harness as it is set up here. Without that, silence and an end look
    /// the same, and the daemon does not say that the run works or that it
    /// stopped.
    #[serde(default, skip_serializing_if = "is_false")]
    pub followed: bool,
}

/// How a turn ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TurnEnd {
    Completed,
    /// The user stopped it.
    Interrupted,
    /// It could not go on: the model could not be reached, for example.
    Failed,
}

/// What shows that a question on the workstation was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnswerSign {
    /// The next call of the same agent, or `step_ended`.
    NextCall,
    /// Only `step_ended`: several such questions can be open side by side.
    StepEnd,
    /// Nothing, until what was asked about has run. How long that takes
    /// cannot be told from how long nobody answers.
    None,
}

/// What happened to a run. A report asks nothing and holds nothing up: the
/// daemon answers `ok` at once, and an adapter goes on whatever the answer
/// is.
///
/// With `agent_id` in the `agent` of the request, the report is about that
/// sub-agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunReport {
    /// The user gave a prompt. When a turn already runs, the prompt waits.
    TurnStarted,
    /// The main agent's turn is over.
    TurnEnded {
        how: TurnEnd,
        /// The sub-agents that still work, by `agent_id`. Left out when the
        /// harness does not say.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        still_working: Option<Vec<String>>,
    },
    /// The calls the agent made in one step are all over, and what the user
    /// typed meanwhile was taken in.
    StepEnded,
    /// The harness asks its user something, on the workstation.
    QuestionShown { answered_by: AnswerSign },
    /// The sub-agent in `agent` began.
    SubagentStarted,
    /// The sub-agent in `agent` is over.
    SubagentEnded {
        /// The others that still work in the background, as in `turn_ended`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        still_working: Option<Vec<String>>,
    },
    /// The harness has been waiting for a prompt for a while.
    Idle,
    /// The session is over.
    SessionEnded,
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
        /// Whether a person may be asked. Left out, it is `decide`.
        #[serde(default, skip_serializing_if = "is_default")]
        mode: GateMode,
        /// A secret the caller chose for this request, so that it can take
        /// the request back later with `withdraw`, also from another
        /// connection and before it knows the event's identifier. See
        /// [`new_withdraw_key`] and [`is_valid_withdraw_key`]. The daemon
        /// never shows it: not in `status`, not in an answer, not in a log.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        withdraw_key: Option<String>,
        /// The run the action belongs to, from an adapter that reports runs
        /// ([`Operation::Run`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run: Option<RunRef>,
    },
    /// Reports what a run does, so that the phones can be told whether an
    /// agent works. The daemon answers `ok` at once. It decides nothing and
    /// goes to no phone as an event.
    #[serde(rename = "run")]
    Run { agent: AgentInfo, run: RunRef, report: RunReport },
    /// Reports something that needs no decision from the caller. The daemon
    /// answers at once.
    #[serde(rename = "notify")]
    Notify {
        agent: AgentInfo,
        notice: Notice,
        /// What the adapter can do later for this session if the phone
        /// answers the notice: `can_steer` and `can_cancel` are read, and
        /// only for a `loop_detected` notice. The answer comes back with
        /// the session's next `gate`.
        #[serde(default, skip_serializing_if = "is_default")]
        capabilities: Capabilities,
        /// The run the notice is about, from an adapter that reports runs
        /// ([`Operation::Run`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run: Option<RunRef>,
    },
    #[serde(rename = "status")]
    Status,
    #[serde(rename = "away")]
    Away {
        mode: AwayMode,
        /// For `on` and `off`: how long the mode lasts, in milliseconds.
        /// After that the mode is `auto` again. Left out, the daemon's
        /// configured time is used. Not allowed with `auto`, and not zero.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
    },
    /// Takes back an event the daemon sent to the phones for the caller:
    /// the harness got its answer some other way. The event ends on every
    /// phone, and a `gate` that still waits for it is answered `ask`.
    ///
    /// Only the caller that raised the event may do this. It shows that it
    /// is that caller in one of two ways: it sends `withdraw` on the
    /// connection its `gate` was sent on and names the event, or it gives
    /// the `withdraw_key` it sent with that `gate`. At least one of the two
    /// fields is needed.
    #[serde(rename = "withdraw")]
    Withdraw {
        /// The event to take back.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event_id: Option<String>,
        /// The key of the `gate` request to take back. Without `event_id`,
        /// every waiting event raised with this key ends.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        withdraw_key: Option<String>,
    },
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
    /// The request could not be sent or was not taken: the relay cannot be
    /// reached, the daemon is stopping, or the request could not be made
    /// safe to send.
    Offline,
    /// The account's push quota is used up.
    Quota,
    /// The adapter said it cannot hold the action back (`can_block` is
    /// false), so nobody was asked. The phone was told about the action.
    CannotBlock,
    /// No device is paired with this workstation.
    NoDevice,
    /// The adapter took the request back with `withdraw`.
    Withdrawn,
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
    /// The user asked for the whole run to stop, not only this action. Set
    /// only with `deny`. An adapter that can cancel stops the run; one that
    /// cannot treats the answer as a plain `deny`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub stop_run: bool,
}

impl GateOutcome {
    /// An outcome with this verdict and cause and nothing else set.
    pub fn new(verdict: Verdict, decided_by: DecidedBy) -> GateOutcome {
        GateOutcome { verdict, decided_by, reason: None, edited_args: None, event_id: None, stop_run: false }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceSummary {
    pub device_id: String,
    pub label: String,
    pub platform: DevicePlatform,
    pub paired_at_unix_ms: u64,
    /// Set when the device said, in a signed notice, that it can no longer
    /// use this pairing's session: the time the workstation learned it. The
    /// user has to pair the device again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broken_since_unix_ms: Option<u64>,
    /// The device wants to show the state of the agents on its lock screen,
    /// and this pairing is from before there was a key for that. It gets no
    /// state until the user pairs it again.
    #[serde(default, skip_serializing_if = "is_false")]
    pub card_needs_pairing: bool,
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
    /// The repository the agent works in, as the adapter named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// The action's working directory, in the form shown to the phone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

/// Why the daemon does, or does not, consider the user away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AwayReason {
    /// `away on` was set: away, whatever the keyboard says.
    ManualOn,
    /// `away off` was set: never away.
    ManualOff,
    /// Mode `auto`: the keyboard and mouse are idle, or the screen is
    /// locked, or their state is not known.
    Idle,
    /// Mode `auto`: somebody is using the workstation.
    Active,
    /// Mode `auto` on a machine set up as having no keyboard: always away.
    Headless,
}

/// The push quota as the relay last reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QuotaStatus {
    /// Pushes used in the current period.
    pub used: u32,
    /// Pushes allowed in the period. Absent means no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// When the period ends and `used` starts again from zero.
    pub resets_at_unix_ms: u64,
}

/// Why there is no connection to the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayDisconnectReason {
    /// No relay is configured.
    NotConfigured,
    /// The daemon has started and its first attempt is not over yet.
    Connecting,
    /// The relay could not be reached: name lookup, connection, TLS or the
    /// WebSocket handshake failed or took too long.
    Unreachable,
    /// The relay answered and refused the login.
    LoginRefused,
    /// A connection that worked has ended. The daemon is trying again.
    Lost,
}

/// Something that is wrong with the relay although there is a connection, or
/// was when there last was one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayProblem {
    /// The relay did not send everything it announced after the login. A
    /// phone's stop may be missing, so decisions of phones that let an
    /// action run are refused.
    BacklogUnfinished,
    /// At the last login the relay's clock and this computer's were more
    /// than five minutes apart. One of the two is wrong, and requests or
    /// answers can count as too old because of it.
    ClockDiffers,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DaemonStatus {
    pub daemon_version: String,
    pub workstation_id: String,
    pub relay: String,
    pub relay_connected: bool,
    /// Why there is no connection. Absent when connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_disconnect_reason: Option<RelayDisconnectReason>,
    /// Since when there has been no connection. Absent when connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_disconnected_since_unix_ms: Option<u64>,
    /// What is wrong with the relay besides. Absent when nothing is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_problems: Vec<RelayProblem>,
    pub away_mode: AwayMode,
    /// Whether the daemon currently considers the user away.
    pub away: bool,
    /// Why `away` has the value it has.
    pub away_reason: AwayReason,
    /// When a mode of `on` or `off` ends and the mode is `auto` again.
    /// Absent in mode `auto`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub away_until_unix_ms: Option<u64>,
    /// The push quota. Absent until the relay has reported one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<QuotaStatus>,
    /// A problem with a configuration file, in words for the user. While
    /// it lasts the daemon uses its strictest policy. Absent when the
    /// files are fine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_problem: Option<String>,
    pub devices: Vec<DeviceSummary>,
    pub pending: Vec<PendingSummary>,
    /// How the agents are: what the phones are told for the card, whether or
    /// not one wants it. What a request asks is in `pending` and not here.
    /// Absent when there is nothing to say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agents: Option<CardState>,
    /// The harnesses that had a session in the last hour whose end the
    /// daemon would not hear of. What they do is not in `agents`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_followed: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalErrorCode {
    BadRequest,
    UnsupportedVersion,
    NotFound,
    RelayUnavailable,
    Expired,
    /// The daemon refused a pairing: the phone's answer failed a check, the
    /// device is already paired, too many devices are paired, or the relay
    /// refused it. Nothing was paired; start again with `pair.start`.
    PairingRefused,
    /// The caller may not do this. Given to a `withdraw` that names an event
    /// another connection raised and does not give that event's key.
    NotAllowed,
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
    PairCode {
        slot_id: String,
        code: String,
        device_label: String,
        /// What kind of device answered, as the device says.
        platform: DevicePlatform,
        /// The paired device that this pairing will remove when it is
        /// confirmed: the phone said it replaces it. Absent when the phone
        /// named none, or one that is not paired here.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaces: Option<DeviceSummary>,
    },
    #[serde(rename = "pair.done")]
    PairDone {
        device: DeviceSummary,
        /// The device that was removed because the new one replaces it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaced_device_id: Option<String>,
    },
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
        let request =
            Request { id: "1".into(), operation: Operation::Away { mode: AwayMode::Auto, duration_ms: None } };
        assert_eq!(serde_json::to_string(&request).unwrap(), r#"{"id":"1","op":"away","mode":"auto"}"#);
        let response = Response {
            id: "1".into(),
            outcome: Outcome::Gate {
                outcome: GateOutcome {
                    reason: Some("use a transaction".into()),
                    event_id: Some("evt_1".into()),
                    ..GateOutcome::new(Verdict::Deny, DecidedBy::Phone)
                },
            },
        };
        let text = serde_json::to_string(&response).unwrap();
        assert!(text.starts_with(r#"{"id":"1","result":"gate","outcome":{"verdict":"deny","decided_by":"phone""#));
        assert_eq!(serde_json::from_str::<Response>(&text).unwrap(), response);
        let parsed: Request = serde_json::from_str(r#"{"id":"7","op":"status"}"#).unwrap();
        assert_eq!(parsed.operation, Operation::Status);
    }

    fn agent() -> AgentInfo {
        AgentInfo {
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
        }
    }

    #[test]
    fn the_additions_of_version_1_have_the_documented_wire_form() {
        let text = |operation: Operation| serde_json::to_string(&Request { id: "1".into(), operation }).unwrap();
        assert_eq!(
            text(Operation::Away { mode: AwayMode::On, duration_ms: Some(7_200_000) }),
            r#"{"id":"1","op":"away","mode":"on","duration_ms":7200000}"#
        );
        assert_eq!(
            text(Operation::Withdraw { event_id: Some("evt_1".into()), withdraw_key: None }),
            r#"{"id":"1","op":"withdraw","event_id":"evt_1"}"#
        );
        let key = "q".repeat(43);
        assert_eq!(
            text(Operation::Withdraw { event_id: None, withdraw_key: Some(key.clone()) }),
            format!(r#"{{"id":"1","op":"withdraw","withdraw_key":"{key}"}}"#)
        );

        // A gate without `mode` is a request for a decision, and `decide`
        // is not written.
        let action = ActionInput { tool: "bash".into(), command: None, args: None, cwd: None };
        let gate = |mode| Operation::Gate {
            agent: agent(),
            action: action.clone(),
            capabilities: Capabilities::default(),
            diff: None,
            max_wait_ms: None,
            mode,
            withdraw_key: None,
            run: None,
        };
        assert!(!text(gate(GateMode::Decide)).contains(r#""mode""#));
        // A gate without a key does not write the field.
        assert!(!text(gate(GateMode::Decide)).contains("withdraw_key"));
        assert!(text(gate(GateMode::ObserveOnly)).ends_with(r#","mode":"observe_only"}"#));
        let parsed: Request = serde_json::from_str(&text(gate(GateMode::Decide))).unwrap();
        assert_eq!(parsed.operation, gate(GateMode::Decide));

        // A notice without capabilities reads as one that can do nothing.
        let notice = Notice::Attention { message: "Waiting.".into() };
        let plain = Operation::Notify {
            agent: agent(),
            notice: notice.clone(),
            capabilities: Capabilities::default(),
            run: None,
        };
        assert!(!text(plain.clone()).contains("capabilities"));
        assert_eq!(serde_json::from_str::<Request>(&text(plain.clone())).unwrap().operation, plain);
        let able = Capabilities { can_cancel: true, ..Capabilities::default() };
        assert!(text(Operation::Notify { agent: agent(), notice, capabilities: able, run: None })
            .contains(r#""can_cancel":true"#));

        for (cause, name) in [
            (DecidedBy::CannotBlock, "cannot_block"),
            (DecidedBy::NoDevice, "no_device"),
            (DecidedBy::Withdrawn, "withdrawn"),
        ] {
            assert_eq!(serde_json::to_string(&cause).unwrap(), format!("\"{name}\""));
        }
        assert_eq!(serde_json::to_string(&LocalErrorCode::PairingRefused).unwrap(), r#""pairing_refused""#);
        assert_eq!(serde_json::to_string(&LocalErrorCode::NotAllowed).unwrap(), r#""not_allowed""#);

        // A withdraw key has a fixed form, and a new one has it.
        let made = new_withdraw_key();
        assert_eq!(made.len(), 43);
        assert!(is_valid_withdraw_key(&made));
        assert_ne!(made, new_withdraw_key());
        assert!(is_valid_withdraw_key(&"a".repeat(22)) && is_valid_withdraw_key(&"Z9_-".repeat(32)));
        for bad in ["", "short", &"a".repeat(21), &"a".repeat(129), &format!("{} ", "a".repeat(30)), &"é".repeat(30)] {
            assert!(!is_valid_withdraw_key(bad), "{bad:?}");
        }

        // `stop_run` is written only when set.
        let plain = GateOutcome::new(Verdict::Deny, DecidedBy::Phone);
        assert!(!serde_json::to_string(&plain).unwrap().contains("stop_run"));
        let stop = GateOutcome { stop_run: true, ..plain };
        assert!(serde_json::to_string(&stop).unwrap().ends_with(r#","stop_run":true}"#));
        assert_eq!(serde_json::from_str::<GateOutcome>(&serde_json::to_string(&stop).unwrap()).unwrap(), stop);
    }
}
