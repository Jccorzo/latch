//! Frames exchanged between a workstation and the relay.
//!
//! One outbound WebSocket at `<relay>/v1/ws`. Each WebSocket text message is
//! one JSON object with a `type` field. Ciphertext is base64url without
//! padding. The relay never holds a key that opens it.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// How the relay should deliver an event to a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryKind {
    /// A visible notification.
    Alert,
    /// A silent push, for example to clear a resolved event.
    Background,
    /// A Live Activity update only.
    LiveActivity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Urgency {
    Low,
    Normal,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LiveActivityStatus {
    Running,
    WaitingForYou,
    Blocked,
    Done,
}

/// Cleartext state for a Live Activity.
///
/// The operating system delivers Live Activity content without running app
/// code, so it cannot be end-to-end encrypted. This struct is therefore
/// limited to a status, counts and a time. It must never carry repository
/// names, paths, commands or any other text from the workstation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LiveActivityState {
    pub status: LiveActivityStatus,
    pub pending_count: u32,
    pub running_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_expires_at_unix_ms: Option<u64>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
    #[serde(rename = "event.send")]
    EventSend {
        event_id: String,
        kind: DeliveryKind,
        urgency: Urgency,
        expires_at_unix_ms: u64,
        deliveries: Vec<Delivery>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        live_activity: Option<LiveActivityState>,
    },
    /// The event was decided; clear it on every device.
    #[serde(rename = "event.resolved")]
    EventResolved { event_id: String },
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
    #[serde(rename = "ping")]
    Ping { t: u64 },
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
    #[serde(rename = "error")]
    Error {
        code: ErrorCode,
        message: String,
        /// The `request_id`, `event_id` or `slot_id` the error is about.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
    },
    #[serde(rename = "pong")]
    Pong { t: u64 },
}

/// Bytes a workstation signs to answer a `challenge`.
pub fn hello_signing_input(nonce: &[u8], relay_host: &str, workstation_id: &str) -> Vec<u8> {
    use crate::encoding::put_field;
    let mut out = Vec::new();
    out.extend_from_slice(b"latch/v0/relay-hello\0");
    put_field(&mut out, nonce);
    put_field(&mut out, relay_host.as_bytes());
    put_field(&mut out, workstation_id.as_bytes());
    out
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
    fn hello_input_binds_host_and_workstation() {
        let a = hello_signing_input(b"nonce", "relay.example", "wks_1");
        assert_ne!(a, hello_signing_input(b"nonce", "evil.example", "wks_1"));
        assert_ne!(a, hello_signing_input(b"nonce", "relay.example", "wks_2"));
        assert_ne!(a, hello_signing_input(b"nonc", "erelay.example", "wks_1"));
    }
}
