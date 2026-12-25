//! Frames exchanged between a workstation and the relay.
//!
//! One outbound WebSocket at `<relay>/v1/ws?workstation_id=<id>`. Each WebSocket text message is
//! one JSON object with a `type` field. Ciphertext is base64url without
//! padding. The relay never holds a key that opens it.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::card::{CARD_DEVICES_MAX, SEALED_CARD_FULL_LEN, SEALED_CARD_SHORT_LEN};
use crate::notice::SessionBrokenNotice;

/// How the relay should deliver an event to a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryKind {
    /// A visible notification.
    Alert,
    /// A silent push, for example to clear a resolved event.
    Background,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Urgency {
    Low,
    Normal,
    High,
    Critical,
}

/// How long a relay keeps the word that an event is over, with the result
/// for a device, for a device that does not fetch it: 24 hours from the
/// moment the relay took `event.resolved`.
pub const RESULT_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;

/// For how long after an event's expiry a relay still takes `event.resolved`
/// with deliveries for it: ten minutes at least. A result for an event that
/// has just expired is not lost.
pub const RESULT_GRACE_MS: u64 = 10 * 60 * 1000;

/// The longest life a message that is not an event may ask for
/// (`expires_at_unix_ms` of `message.send` and of a phone's message, counted
/// from the relay's clock): 24 hours. A relay refuses a later time.
pub const MAX_MESSAGE_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;

/// How many different decisions of one device for one event a relay keeps
/// while the workstation has acknowledged none of them. One more is refused
/// with `rate_limited`.
pub const MAX_UNACKNOWLEDGED_DECISIONS: usize = 5;

/// How many different messages of one device
/// (`POST /v1/devices/{device_id}/messages`) a relay keeps while the
/// workstation has acknowledged none of them. One more is refused with
/// `rate_limited`.
pub const MAX_UNACKNOWLEDGED_MESSAGES: usize = 10;

/// The fewest messages a relay takes for one device in one direction on one
/// day of UTC before it may answer `rate_limited`: 200. `message.send` is
/// one direction and `POST /v1/devices/{device_id}/messages` the other. A
/// message sent again with the same identifier counts once.
pub const MIN_MESSAGES_PER_DAY: u32 = 200;

/// Results for events that a relay does not hold (`event.resolved` with
/// deliveries): a relay that limits them in a day takes at least this many
/// for one workstation.
pub const MIN_UNHELD_RESULTS_PER_DAY: u32 = 200;
/// How many frames a relay takes from a workstation at once, at the least,
/// before it may answer `rate_limited`: 200, counted from the login on.
/// After that it takes [`MIN_FRAMES_PER_SECOND`].
pub const MIN_FRAMES_AT_ONCE: u32 = 200;
/// How many frames a relay takes from a workstation in a second, at the
/// least, once [`MIN_FRAMES_AT_ONCE`] are used up: 100.
pub const MIN_FRAMES_PER_SECOND: u32 = 100;
/// How many frames at once a relay reads, at the least, before it may close
/// the connection for their number: 2000. Below that it answers each frame
/// over its limit with `rate_limited`. A correct workstation can be over the
/// limit after the way stood still for a moment.
pub const FRAMES_BEFORE_CLOSE: u32 = 10 * MIN_FRAMES_AT_ONCE;

/// Feature name in `hello_ack`: the relay stores decisions, numbers them
/// (`decision.seq`) and takes `decision.ack`.
pub const FEATURE_DECISION_ACK: &str = "decision_ack";
/// Feature name in `hello_ack`: the relay takes `event.resolved` with
/// `deliveries` and hands them to the devices.
pub const FEATURE_RESULTS: &str = "results";
/// Feature name in `hello_ack`: the relay takes `message.send`.
pub const FEATURE_MESSAGES: &str = "messages";
/// Feature name in `hello_ack`: the relay stores messages of phones, passes
/// them on as `message` frames and takes `message.ack`.
pub const FEATURE_COMMANDS: &str = "commands";
/// Feature name in `hello_ack`: the relay takes `live_activity.update` and
/// says with `live_activity.wanted` which devices want the card.
pub const FEATURE_LIVE_ACTIVITY: &str = "live_activity";

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// One device's copy of an event. Each device has its own session, so the
/// same event is encrypted once per device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Delivery {
    pub device_id: String,
    /// An envelope, base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub ciphertext: Vec<u8>,
}

/// One device's copy of the state of the workstation's agents, for the card:
/// the same state twice, sealed for this device. The relay can open neither.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceCardState {
    pub device_id: String,
    /// The full form, base64url: [`SEALED_CARD_FULL_LEN`] bytes.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub full: Vec<u8>,
    /// The short form, base64url: [`SEALED_CARD_SHORT_LEN`] bytes.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub short: Vec<u8>,
}

/// Checks what a `live_activity.update` says: a card that is not needed has
/// no states, there are at most [`CARD_DEVICES_MAX`], each for a device of
/// its own, and each form has the length it always has.
pub fn validate_card_update(needed: bool, states: &[DeviceCardState]) -> Result<(), crate::ProtoError> {
    let err = crate::ProtoError::CardUpdate;
    if !needed && !states.is_empty() {
        return Err(err("states for a card that is not needed"));
    }
    if states.len() > CARD_DEVICES_MAX {
        return Err(err("more than 16 states"));
    }
    for (index, state) in states.iter().enumerate() {
        if states[..index].iter().any(|earlier| earlier.device_id == state.device_id) {
            return Err(err("a device is named twice"));
        }
        if state.full.len() != SEALED_CARD_FULL_LEN || state.short.len() != SEALED_CARD_SHORT_LEN {
            return Err(err("a sealed state has another length"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Quota {
    pub pushes_used: u32,
    /// Absent means unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushes_limit: Option<u32>,
    pub period_ends_unix_ms: u64,
}

/// A paired device as the relay knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RelayDevice {
    pub device_id: String,
    /// Ed25519 public key that signs the device's requests, base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub auth_key: Vec<u8>,
}

/// Why the relay refused something. Used in the `error` frame and in the
/// body of a refused phone request ([`crate::phone::ErrorBody`]).
///
/// An open enumeration: a code this version does not know is read as
/// [`ErrorCode::Unknown`]. The request failed, and nothing is assumed about
/// why: a workstation treats what an `error` frame names as refused, and a
/// phone goes by the HTTP status of the answer. What a sender does after
/// each code is [`ErrorCode::after_refusal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    Unauthorized,
    UnsupportedVersion,
    NotFound,
    Expired,
    QuotaExceeded,
    RateLimited,
    TooLarge,
    Internal,
    /// A value this version does not know, kept as it was read.
    #[serde(untagged)]
    Unknown(String),
}

impl ErrorCode {
    /// Every code, in the order of the specification's table.
    pub const ALL: [ErrorCode; 9] = [
        ErrorCode::BadRequest,
        ErrorCode::Unauthorized,
        ErrorCode::UnsupportedVersion,
        ErrorCode::NotFound,
        ErrorCode::Expired,
        ErrorCode::QuotaExceeded,
        ErrorCode::RateLimited,
        ErrorCode::TooLarge,
        ErrorCode::Internal,
    ];

    /// What a sender does with the same bytes after this answer: the column
    /// "The same bytes again" of the table in `docs/protocol/03-envelope.md`,
    /// "When the relay refuses". The workstation and the phone library both
    /// ask here.
    pub fn after_refusal(&self) -> AfterRefusal {
        match self {
            // A login or a signature that is made anew can pass: the clock
            // may have been wrong.
            ErrorCode::RateLimited | ErrorCode::Internal | ErrorCode::Unauthorized => AfterRefusal::SendAgain,
            ErrorCode::BadRequest
            | ErrorCode::UnsupportedVersion
            | ErrorCode::NotFound
            | ErrorCode::Expired
            | ErrorCode::QuotaExceeded
            | ErrorCode::TooLarge
            | ErrorCode::Unknown(_) => AfterRefusal::GiveUp,
        }
    }
}

/// What the sender of a frame or an envelope does after the relay refused
/// it. See [`ErrorCode::after_refusal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterRefusal {
    /// Send exactly the same bytes again later, until their time is over.
    /// They may have arrived.
    SendAgain,
    /// The relay does not take these bytes, now or later: do not send them
    /// again.
    GiveUp,
}

/// Frames the workstation sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type")]
pub enum WorkstationFrame {
    /// Answers `challenge`. The signature is Ed25519 over the bytes defined in
    /// `docs/protocol/02-relay.md`: a tag, the nonce, the relay host and the
    /// workstation identifier.
    #[serde(rename = "hello")]
    Hello {
        protocol_version: u32,
        workstation_id: String,
        #[serde(with = "crate::encoding::b64")]
        #[schemars(with = "String")]
        identity_key: Vec<u8>,
        #[serde(with = "crate::encoding::b64")]
        #[schemars(with = "String")]
        signature: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client: Option<String>,
    },
    /// Asks for a single-use pairing slot.
    #[serde(rename = "pair.init")]
    PairInit { request_id: String },
    /// Registers the device after the user confirmed the short code.
    #[serde(rename = "pair.accept")]
    PairAccept { slot_id: String, device: RelayDevice },
    #[serde(rename = "pair.reject")]
    PairReject { slot_id: String },
    /// Hands the relay the value the pairing link committed to, for the
    /// phone that answered the slot. Sent right after the workstation has
    /// read that phone's handshake and found it sound, and never before
    /// (`docs/protocol/01-pairing.md`, "The six-digit code"). Sent again,
    /// the same, when the first frame may have been lost.
    #[serde(rename = "pair.reveal")]
    PairReveal {
        slot_id: String,
        /// 32 bytes, base64url.
        #[serde(with = "crate::encoding::b64")]
        #[schemars(with = "String")]
        value: Vec<u8>,
    },
    #[serde(rename = "event.send")]
    EventSend {
        event_id: String,
        kind: DeliveryKind,
        urgency: Urgency,
        expires_at_unix_ms: u64,
        deliveries: Vec<Delivery>,
    },
    /// The event is over; clear it on every device. `deliveries` holds one
    /// envelope for each device that is told how it ended: the plaintext is
    /// a `decision_result` message. May be left out.
    #[serde(rename = "event.resolved")]
    EventResolved {
        event_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        deliveries: Vec<Delivery>,
    },
    /// The workstation is done with the decision the relay passed it under
    /// this number (`decision.seq`): the relay stops delivering it. It says
    /// nothing about whether the decision was accepted.
    #[serde(rename = "decision.ack")]
    DecisionAck { seq: u64 },
    /// An envelope for one device that is not an event: the result of a
    /// decision while the event stays open, the result of a command. It
    /// counts against no push quota. The relay keeps it until the device
    /// has fetched it or until `expires_at_unix_ms`.
    #[serde(rename = "message.send")]
    MessageSend {
        /// Chosen by the workstation, new for every message, also over all
        /// its devices. A frame sent again with the same identifier is
        /// stored once.
        message_id: String,
        device_id: String,
        /// When the relay drops the message. Not later than
        /// [`MAX_MESSAGE_LIFETIME_MS`] from now, and not later than any
        /// time of expiry inside the envelope.
        expires_at_unix_ms: u64,
        /// Asks the relay to announce the message with an alert push.
        /// Without it the relay sends no push for the message.
        #[serde(default, skip_serializing_if = "is_false")]
        alert: bool,
        #[serde(with = "crate::encoding::b64")]
        #[schemars(with = "String")]
        ciphertext: Vec<u8>,
    },
    /// The workstation is done with the message of a phone that the relay
    /// passed it in a `message` frame: the relay stops delivering it. It
    /// says nothing about what became of the message.
    #[serde(rename = "message.ack")]
    MessageAck { device_id: String, message_id: String },
    /// Asks for somewhere to upload an encrypted diff.
    #[serde(rename = "blob.request")]
    BlobRequest {
        request_id: String,
        size: u64,
        #[serde(with = "crate::encoding::hex32")]
        #[schemars(with = "String")]
        ciphertext_sha256: [u8; 32],
    },
    #[serde(rename = "device.revoke")]
    DeviceRevoke { device_id: String },
    /// Tells a device that the workstation cannot use the session the
    /// device's envelopes name. The relay keeps the newest notice for the
    /// device and hands it out with the device's events.
    #[serde(rename = "session.broken.send")]
    SessionBrokenSend { device_id: String, notice: SessionBrokenNotice },
    /// How the agents are, for the card on the phones: one sealed state for
    /// each device that wants it. The frame is the whole truth: a device it
    /// does not name has no state any more. It is no delivery: it waits in
    /// no queue, counts against no push quota and has no answer when all is
    /// well.
    #[serde(rename = "live_activity.update")]
    LiveActivityUpdate {
        /// Whether a card should be on show. `false`: the last agent stopped
        /// long ago, or nothing is known for long; `states` is then empty.
        needed: bool,
        /// Each device once, [`CARD_DEVICES_MAX`] at the most.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        states: Vec<DeviceCardState>,
    },
    #[serde(rename = "ping")]
    Ping { t: u64 },
    /// A frame of a type this version does not know. A relay does not act
    /// on it and keeps the connection; it answers with an `error` frame of
    /// code `bad_request` so that the sender learns of it.
    #[serde(untagged)]
    Unknown(UnknownWorkstationFrame),
}

/// The `type` values of [`WorkstationFrame`] this version knows.
pub const WORKSTATION_FRAME_TYPES: [&str; 15] = [
    "hello",
    "pair.init",
    "pair.accept",
    "pair.reject",
    "pair.reveal",
    "event.send",
    "event.resolved",
    "decision.ack",
    "message.send",
    "message.ack",
    "blob.request",
    "device.revoke",
    "session.broken.send",
    "live_activity.update",
    "ping",
];

crate::unknown::unknown_typed!(
    /// A frame from a workstation whose `type` this version does not know.
    UnknownWorkstationFrame,
    WORKSTATION_FRAME_TYPES
);

impl WorkstationFrame {
    /// What an `error` about this frame names in `reference`. `None` for a
    /// frame that carries no identifier.
    pub fn reference(&self) -> Option<&str> {
        match self {
            WorkstationFrame::PairInit { request_id } | WorkstationFrame::BlobRequest { request_id, .. } => {
                Some(request_id)
            }
            WorkstationFrame::PairAccept { slot_id, .. }
            | WorkstationFrame::PairReject { slot_id }
            | WorkstationFrame::PairReveal { slot_id, .. } => Some(slot_id),
            WorkstationFrame::MessageSend { message_id, .. } | WorkstationFrame::MessageAck { message_id, .. } => {
                Some(message_id)
            }
            WorkstationFrame::EventSend { event_id, .. } | WorkstationFrame::EventResolved { event_id, .. } => {
                Some(event_id)
            }
            WorkstationFrame::DeviceRevoke { device_id } | WorkstationFrame::SessionBrokenSend { device_id, .. } => {
                Some(device_id)
            }
            WorkstationFrame::Hello { .. }
            | WorkstationFrame::DecisionAck { .. }
            | WorkstationFrame::LiveActivityUpdate { .. }
            | WorkstationFrame::Ping { .. }
            | WorkstationFrame::Unknown(_) => None,
        }
    }
}

/// Frames the relay sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type")]
pub enum RelayFrame {
    /// First frame on every connection.
    #[serde(rename = "challenge")]
    Challenge {
        #[serde(with = "crate::encoding::b64")]
        #[schemars(with = "String")]
        nonce: Vec<u8>,
        /// Versions this relay accepts.
        protocol_versions: Vec<u32>,
    },
    #[serde(rename = "hello_ack")]
    HelloAck {
        account_id: String,
        tier: String,
        quota: Quota,
        /// Entitlement names. Unknown names are ignored.
        features: Vec<String>,
        server_time_unix_ms: u64,
        devices: Vec<RelayDevice>,
        /// How many stored decisions and messages of phones the relay sends
        /// right after this frame, before anything that arrives later.
        /// Left out when there is none.
        #[serde(default, skip_serializing_if = "is_zero")]
        backlog: u32,
    },
    #[serde(rename = "pair.slot")]
    PairSlot { request_id: String, slot_id: String, expires_at_unix_ms: u64 },
    /// A phone answered a pairing slot.
    #[serde(rename = "pair.completed")]
    PairCompleted {
        slot_id: String,
        device: RelayDevice,
        /// The Noise handshake message, base64url.
        #[serde(with = "crate::encoding::b64")]
        #[schemars(with = "String")]
        handshake: Vec<u8>,
    },
    /// The relay accepted an event for delivery.
    #[serde(rename = "event.accepted")]
    EventAccepted { event_id: String, quota: Quota },
    #[serde(rename = "decision")]
    Decision {
        event_id: String,
        device_id: String,
        /// The relay's number for this stored decision, from a counter the
        /// relay keeps for the workstation; `decision.ack` names it. A relay
        /// that does not store decisions leaves it out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u64>,
        /// An envelope, base64url.
        #[serde(with = "crate::encoding::b64")]
        #[schemars(with = "String")]
        ciphertext: Vec<u8>,
    },
    /// A message of a phone that is not a decision
    /// (`POST /v1/devices/{device_id}/messages`). The relay sends it again
    /// after every `hello_ack` until `message.ack`, the end of the message's
    /// time, or the revocation of the device.
    #[serde(rename = "message")]
    Message {
        device_id: String,
        /// The phone's identifier for the message, unique for the device;
        /// `message.ack` names it.
        message_id: String,
        /// An envelope, base64url.
        #[serde(with = "crate::encoding::b64")]
        #[schemars(with = "String")]
        ciphertext: Vec<u8>,
    },
    #[serde(rename = "blob.ticket")]
    BlobTicket { request_id: String, blob_id: String, upload_url: String, expires_at_unix_ms: u64 },
    #[serde(rename = "quota.update")]
    QuotaUpdate { tier: String, quota: Quota, features: Vec<String> },
    #[serde(rename = "device.revoked")]
    DeviceRevoked { device_id: String },
    /// A device says that it cannot use the session the workstation's
    /// envelopes name.
    #[serde(rename = "session.broken")]
    SessionBroken { device_id: String, notice: SessionBrokenNotice },
    /// The relay took a `message.send` and holds the message for its
    /// device.
    #[serde(rename = "message.accepted")]
    MessageAccepted { message_id: String },
    /// Which devices want the card now: the whole list. Sent after every
    /// login, behind the backlog that `hello_ack` announces, and whenever it
    /// changes.
    #[serde(rename = "live_activity.wanted")]
    LiveActivityWanted { device_ids: Vec<String> },
    #[serde(rename = "error")]
    Error {
        code: ErrorCode,
        message: String,
        /// The `request_id`, `event_id`, `slot_id` or `message_id` the error
        /// is about.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
    },
    #[serde(rename = "pong")]
    Pong { t: u64 },
    /// A frame of a type this version does not know. A workstation ignores
    /// it, notes it in its log and keeps the connection.
    #[serde(untagged)]
    Unknown(UnknownRelayFrame),
}

/// The `type` values of [`RelayFrame`] this version knows.
pub const RELAY_FRAME_TYPES: [&str; 15] = [
    "challenge",
    "hello_ack",
    "pair.slot",
    "pair.completed",
    "event.accepted",
    "decision",
    "message",
    "blob.ticket",
    "quota.update",
    "device.revoked",
    "session.broken",
    "message.accepted",
    "live_activity.wanted",
    "error",
    "pong",
];

crate::unknown::unknown_typed!(
    /// A frame from the relay whose `type` this version does not know.
    UnknownRelayFrame,
    RELAY_FRAME_TYPES
);

/// Bytes a workstation signs to answer a `challenge`.
///
/// `relay_host` is the text [`signing_host`] gives for the URL the
/// workstation dials. The relay verifies with the same text for its own name.
pub fn hello_signing_input(nonce: &[u8], relay_host: &str, workstation_id: &str) -> Vec<u8> {
    use crate::encoding::put_field;
    let mut out = Vec::new();
    out.extend_from_slice(b"latch/v0/relay-hello\0");
    put_field(&mut out, nonce);
    put_field(&mut out, relay_host.as_bytes());
    put_field(&mut out, workstation_id.as_bytes());
    out
}

/// The path of the workstation's WebSocket.
pub const WEBSOCKET_PATH: &str = "/v1/ws";

/// The query parameter of the WebSocket address that names the workstation.
pub const WEBSOCKET_WORKSTATION_PARAMETER: &str = "workstation_id";

/// The WebSocket close code a relay uses when `hello` names another
/// workstation than the address the socket was opened at.
pub const CLOSE_WORKSTATION_MISMATCH: u16 = 4001;

/// The path and query a workstation opens its WebSocket at:
/// `/v1/ws?workstation_id=<id>`.
///
/// An identifier has no character that needs escaping, so it is written as
/// it is. An identifier that is not valid is refused: a relay would refuse
/// the address.
pub fn websocket_path(workstation_id: &str) -> Result<String, crate::ProtoError> {
    if !crate::ids::is_valid_id(workstation_id) {
        return Err(crate::ProtoError::WebSocketAddress("workstation_id is not an identifier"));
    }
    Ok(format!("{WEBSOCKET_PATH}?{WEBSOCKET_WORKSTATION_PARAMETER}={workstation_id}"))
}

/// What a relay reads from the query of a WebSocket address: the workstation
/// the socket is for.
///
/// `query` is the text after the `?`, as it arrived and without any
/// decoding, or `None` when the address has no `?`. The rules are in
/// `docs/protocol/02-relay.md`:
///
/// - pairs are separated by `&`, a name from its value by the first `=`;
/// - exactly one pair is named `workstation_id`; the name is compared as
///   written, letter case included;
/// - its value, as written, is an identifier. Nothing is decoded: `%` and
///   `+` are not characters of an identifier, so an escaped value is
///   refused;
/// - pairs with other names are ignored.
///
/// What this returns is **not authenticated**. It says which workstation the
/// caller claims to be, before any key was shown. A relay may use it to
/// choose where the connection is handled, and for nothing else, until a
/// `hello` that names the same workstation has been verified.
pub fn workstation_id_from_query(query: Option<&str>) -> Result<&str, crate::ProtoError> {
    use crate::ProtoError::WebSocketAddress;
    let mut found = None;
    for pair in query.unwrap_or("").split('&') {
        let (name, value) = match pair.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (pair, None),
        };
        if name != WEBSOCKET_WORKSTATION_PARAMETER {
            continue;
        }
        if found.is_some() {
            return Err(WebSocketAddress("workstation_id is given more than once"));
        }
        found = Some(value.unwrap_or(""));
    }
    match found {
        None => Err(WebSocketAddress("no workstation_id")),
        Some(id) if !crate::ids::is_valid_id(id) => Err(WebSocketAddress("workstation_id is not an identifier")),
        Some(id) => Ok(id),
    }
}

/// The `relay_host` of [`hello_signing_input`] for a relay URL.
///
/// It is the host of the URL in lower case, followed by `:` and the port only
/// when the URL names a port that is not the default of its scheme (443 for
/// `https` and `wss`, 80 for `http` and `ws`). An IPv6 address keeps its
/// square brackets. The path, query and fragment are ignored.
///
/// | URL | `relay_host` |
/// |:--|:--|
/// | `https://Relay.Example` | `relay.example` |
/// | `wss://relay.example:443/v1/ws` | `relay.example` |
/// | `https://relay.example:8443` | `relay.example:8443` |
/// | `http://127.0.0.1:8787` | `127.0.0.1:8787` |
/// | `ws://[::1]:80/v1/ws` | `[::1]` |
///
/// The workstation calls this with the relay's base URL, or with the
/// WebSocket URL it dials: both give the same text. A relay calls it with its
/// configured public URL, or builds a URL from its own scheme and the `Host`
/// header it received (`format!("{scheme}://{host_header}")`), so that a
/// default port a client wrote out, or upper-case letters, do not matter.
///
/// The scheme must be `https`, `wss`, `http` or `ws` in lower case, and the
/// URL must not hold a user name or password.
pub fn signing_host(url: &str) -> Result<String, crate::ProtoError> {
    use crate::url::UrlError;
    let parsed = crate::url::parse(url, &["https", "wss", "http", "ws"]).map_err(|e| {
        crate::ProtoError::RelayUrl(
            match e {
                UrlError::Scheme => "the scheme must be https, wss, http or ws",
                UrlError::Characters => "a character a URL may not hold",
                UrlError::UserInfo => "a user name or password is not allowed",
                UrlError::Host => "no usable host",
                UrlError::Port => "bad port",
            }
            .to_owned(),
        )
    })?;
    Ok(match parsed.port {
        Some(port) if port != parsed.default_port() => format!("{}:{port}", parsed.host),
        _ => parsed.host,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_use_dotted_type_names() {
        let frame = WorkstationFrame::PairInit { request_id: "r1".into() };
        assert_eq!(serde_json::to_string(&frame).unwrap(), r#"{"type":"pair.init","request_id":"r1"}"#);
        let parsed: RelayFrame =
            serde_json::from_str(r#"{"type":"pair.slot","request_id":"r1","slot_id":"slot_1","expires_at_unix_ms":5}"#)
                .unwrap();
        assert_eq!(
            parsed,
            RelayFrame::PairSlot { request_id: "r1".into(), slot_id: "slot_1".into(), expires_at_unix_ms: 5 }
        );
    }

    #[test]
    fn a_card_update_names_each_device_once_or_none() {
        let state = |id: usize| DeviceCardState {
            device_id: format!("dev_{id}"),
            full: vec![1; SEALED_CARD_FULL_LEN],
            short: vec![1; SEALED_CARD_SHORT_LEN],
        };
        let states = |count: usize| (0..count).map(state).collect::<Vec<_>>();
        for (needed, good) in [(true, states(CARD_DEVICES_MAX)), (true, states(0)), (false, states(0))] {
            assert!(validate_card_update(needed, &good).is_ok());
        }
        let only = |change: fn(&mut DeviceCardState)| {
            let mut state = state(1);
            change(&mut state);
            vec![state]
        };
        for (needed, bad) in [
            (false, states(1)),
            (true, states(CARD_DEVICES_MAX + 1)),
            (true, vec![state(1), state(1)]),
            (true, only(|state| state.full.truncate(9))),
            (true, only(|state| state.short.push(1))),
            (true, only(|state| std::mem::swap(&mut state.full, &mut state.short))),
        ] {
            assert!(validate_card_update(needed, &bad).is_err(), "{needed} {bad:?}");
        }
        // The open word can't be left out.
        assert!(serde_json::from_str::<WorkstationFrame>(r#"{"type":"live_activity.update"}"#).is_err());
        let frame = WorkstationFrame::LiveActivityUpdate { needed: false, states: Vec::new() };
        assert_eq!(serde_json::to_string(&frame).unwrap(), r#"{"type":"live_activity.update","needed":false}"#);
    }

    #[test]
    fn the_websocket_address_names_one_workstation() {
        assert_eq!(websocket_path("wks_1").unwrap(), "/v1/ws?workstation_id=wks_1");
        for (query, id) in [
            ("workstation_id=wks_1", "wks_1"),
            ("workstation_id=wks_01HZX.a-b_c", "wks_01HZX.a-b_c"),
            // Other parameters are ignored, wherever they stand.
            ("x=1&workstation_id=wks_1", "wks_1"),
            ("workstation_id=wks_1&x=1&y", "wks_1"),
            ("workstation_id=wks_1&", "wks_1"),
            // Another name, however close, is another parameter.
            ("Workstation_ID=wks_2&workstation_id=wks_1&workstation_id2=wks_3", "wks_1"),
        ] {
            assert_eq!(workstation_id_from_query(Some(query)).unwrap(), id, "{query}");
            let written = websocket_path(id).unwrap();
            assert_eq!(workstation_id_from_query(written.split_once('?').map(|(_, q)| q)).unwrap(), id);
        }
    }

    #[test]
    fn a_websocket_address_that_does_not_name_one_workstation_is_refused() {
        let long = format!("workstation_id={}", "a".repeat(65));
        for query in [
            None,
            Some(""),
            Some("x=1"),
            // The name alone, or with nothing after the sign.
            Some("workstation_id"),
            Some("workstation_id="),
            // Letter case matters in the name.
            Some("Workstation_Id=wks_1"),
            Some("WORKSTATION_ID=wks_1"),
            // Twice, even with the same value.
            Some("workstation_id=wks_1&workstation_id=wks_1"),
            Some("workstation_id=wks_1&workstation_id=wks_2"),
            Some("workstation_id=wks_1&workstation_id"),
            // Not an identifier as written. Nothing is decoded.
            Some("workstation_id=wks%5F1"),
            Some("workstation_id=%77ks_1"),
            Some("workstation_id=wks+1"),
            Some("workstation_id=wks 1"),
            Some("workstation_id=wks/1"),
            Some("workstation_id=."),
            Some("workstation_id=.."),
            Some("workstation_id=wks_1=x"),
            Some("workstation_id=wks_1#x"),
            Some("workstation_id=wks_1;workstation_id=wks_2"),
            Some("workstation_id=wks_\u{e9}"),
            Some(long.as_str()),
            // An escaped name is another name.
            Some("workstation%5Fid=wks_1"),
        ] {
            assert!(workstation_id_from_query(query).is_err(), "{query:?}");
        }
        for id in ["", ".", "..", "a b", "a/b", "a%20b", "a&b", "a=b", "a?b", "a#b"] {
            assert!(websocket_path(id).is_err(), "{id:?}");
        }
        assert!(websocket_path(&"a".repeat(65)).is_err());
        assert!(websocket_path(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn hello_input_binds_host_and_workstation() {
        let a = hello_signing_input(b"nonce", "relay.example", "wks_1");
        assert_ne!(a, hello_signing_input(b"nonce", "evil.example", "wks_1"));
        assert_ne!(a, hello_signing_input(b"nonce", "relay.example", "wks_2"));
        assert_ne!(a, hello_signing_input(b"nonc", "erelay.example", "wks_1"));
    }

    #[test]
    fn signing_host_is_lower_case_host_and_non_default_port() {
        for (url, host) in [
            ("https://relay.example", "relay.example"),
            ("https://Relay.Example/", "relay.example"),
            ("wss://relay.example/v1/ws", "relay.example"),
            ("https://relay.example:443", "relay.example"),
            ("wss://relay.example:443/v1/ws", "relay.example"),
            ("https://relay.example:8443", "relay.example:8443"),
            ("https://relay.example:80", "relay.example:80"),
            ("http://relay.example:80", "relay.example"),
            ("http://relay.example:443", "relay.example:443"),
            ("ws://127.0.0.1:8787/v1/ws", "127.0.0.1:8787"),
            ("http://127.0.0.1:08787", "127.0.0.1:8787"),
            ("http://LOCALHOST:8787", "localhost:8787"),
            ("ws://[::1]:8787/v1/ws", "[::1]:8787"),
            ("http://[::1]:80", "[::1]"),
            ("https://[2001:DB8::1]", "[2001:db8::1]"),
            ("https://xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("https://relay.example/base?x=1#frag", "relay.example"),
        ] {
            assert_eq!(signing_host(url).unwrap(), host, "{url}");
        }
    }

    #[test]
    fn base_url_and_dialled_url_give_the_same_host() {
        for base in ["https://relay.example", "https://relay.example:8443", "http://127.0.0.1:8787"] {
            let dialled = format!("{}/v1/ws", base.replacen("http", "ws", 1));
            assert_eq!(signing_host(base).unwrap(), signing_host(&dialled).unwrap());
        }
    }

    #[test]
    fn signing_host_refuses_what_is_not_a_relay_url() {
        for bad in [
            "relay.example",
            "ftp://relay.example",
            "HTTPS://relay.example",
            "https://",
            "https://user@relay.example",
            "https://relay.example:0",
            "https://relay.example:port",
            "https://b\u{fc}cher.example",
            "https://relay example",
        ] {
            assert!(matches!(signing_host(bad), Err(crate::ProtoError::RelayUrl(_))), "{bad}");
        }
    }
}
