//! Requests a phone makes to the relay, and what travels inside envelopes.
//!
//! The phone uses HTTPS. Every request after pairing carries three headers:
//!
//! - `Latch-Device`: the device identifier;
//! - `Latch-Timestamp`: Unix milliseconds;
//! - `Latch-Signature`: Ed25519 over [`request_signing_input`], base64url.
//!
//! The relay rejects a timestamp more than five minutes from its own clock.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decision::SignedDecision;
use crate::encoding::put_field;
use crate::event::Event;
use crate::relay::{DeliveryKind, RelayDevice};

pub const HEADER_DEVICE: &str = "latch-device";
pub const HEADER_TIMESTAMP: &str = "latch-timestamp";
pub const HEADER_SIGNATURE: &str = "latch-signature";

/// Largest clock difference the relay accepts on a signed request.
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

/// Bytes a phone signs for one HTTPS request.
pub fn request_signing_input(
    method: &str,
    path_and_query: &str,
    timestamp_unix_ms: u64,
    device_id: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"latch/v0/device-request\0");
    put_field(&mut out, method.to_ascii_uppercase().as_bytes());
    put_field(&mut out, path_and_query.as_bytes());
    out.extend_from_slice(&timestamp_unix_ms.to_be_bytes());
    put_field(&mut out, device_id.as_bytes());
    out.extend_from_slice(&Sha256::digest(body));
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PushService {
    Apns,
    Fcm,
    /// No push service. The device polls. Used by the test phone.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PushEnvironment {
    Sandbox,
    Production,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PushRegistration {
    pub service: PushService,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_activity_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<PushEnvironment>,
}

/// Body of `POST /v1/pair/{slot_id}/complete`. Not signed: the slot
/// identifier is the capability, and the handshake authenticates the phone to
/// the workstation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PairCompleteRequest {
    pub device: RelayDevice,
    /// The Noise handshake message, base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub handshake: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push: Option<PushRegistration>,
}

/// One event waiting for a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QueuedEvent {
    /// The relay's delivery counter for this device, starting at 1. It is not
    /// the envelope's sequence number.
    pub seq: u64,
    pub event_id: String,
    pub kind: DeliveryKind,
    pub expires_at_unix_ms: u64,
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub ciphertext: Vec<u8>,
}

/// Response of `GET /v1/devices/{device_id}/events?after={seq}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceEventsResponse {
    pub events: Vec<QueuedEvent>,
    /// Event identifiers resolved since `after`; the phone clears them.
    pub resolved: Vec<String>,
    /// False until the workstation accepts the pairing.
    pub paired: bool,
}

/// Body of `POST /v1/events/{event_id}/decision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DecisionRequest {
    /// An envelope holding a [`PhoneMessage`], base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub ciphertext: Vec<u8>,
}

/// Plaintext of an envelope from workstation to phone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkstationMessage {
    /// First message of a session. Confirms that pairing was accepted.
    Paired {
        workstation_id: String,
        workstation_label: String,
    },
    Event {
        event: Box<Event>,
    },
}

/// Plaintext of an envelope from phone to workstation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PhoneMessage {
    Decision { decision: Box<SignedDecision> },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_input_binds_every_part() {
        let base = request_signing_input("GET", "/v1/devices/dev_1/events?after=3", 10, "dev_1", b"");
        assert_eq!(base, request_signing_input("get", "/v1/devices/dev_1/events?after=3", 10, "dev_1", b""));
        assert_ne!(base, request_signing_input("POST", "/v1/devices/dev_1/events?after=3", 10, "dev_1", b""));
        assert_ne!(base, request_signing_input("GET", "/v1/devices/dev_1/events?after=4", 10, "dev_1", b""));
        assert_ne!(base, request_signing_input("GET", "/v1/devices/dev_1/events?after=3", 11, "dev_1", b""));
        assert_ne!(base, request_signing_input("GET", "/v1/devices/dev_1/events?after=3", 10, "dev_2", b""));
        assert_ne!(base, request_signing_input("GET", "/v1/devices/dev_1/events?after=3", 10, "dev_1", b"x"));
    }
}
