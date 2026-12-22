//! Requests a phone makes to the relay, and what travels inside envelopes.
//!
//! The phone uses HTTPS. Every request after pairing carries three headers:
//!
//! - `Latch-Device`: the device identifier;
//! - `Latch-Timestamp`: Unix milliseconds as plain decimal digits; see
//!   [`parse_timestamp`];
//! - `Latch-Signature`: Ed25519 over [`request_signing_input`], base64url.
//!
//! The relay rejects a timestamp more than five minutes from its own clock.
//!
//! A refused request is answered with an [`ErrorBody`] and the HTTP status
//! [`http_status`] gives for its code.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decision::SignedDecision;
use crate::encoding::put_field;
use crate::event::Event;
use crate::notice::SessionBrokenNotice;
use crate::relay::{DeliveryKind, ErrorCode, RelayDevice};

pub const HEADER_DEVICE: &str = "latch-device";
pub const HEADER_TIMESTAMP: &str = "latch-timestamp";
pub const HEADER_SIGNATURE: &str = "latch-signature";

/// Largest clock difference the relay accepts on a signed request.
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

/// Reads the value of the `Latch-Timestamp` header.
///
/// The value is Unix milliseconds as plain decimal digits: no sign, no
/// leading zero (the number zero is the single digit `0`), no fraction or
/// exponent, no white space, and at most the largest 64-bit unsigned value.
/// Anything else gives `None`, and a relay refuses the request.
///
/// A phone writes the header with `u64::to_string`, which gives this form.
pub fn parse_timestamp(text: &str) -> Option<u64> {
    let plain = !text.is_empty()
        && text.len() <= 20
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if plain {
        text.parse().ok()
    } else {
        None
    }
}

/// The JSON body of every refused phone request: `{"code": ..., "message": ...}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorBody {
    /// The same codes as the `error` frame on the workstation's WebSocket.
    pub code: ErrorCode,
    /// Text for a developer's log. Not for parsing and not for showing to a
    /// user.
    pub message: String,
}

/// The HTTP status a relay sends with each error code.
///
/// | Code | Status |
/// |:--|:--|
/// | `bad_request`, `unsupported_version` | 400 |
/// | `unauthorized` | 401 |
/// | `not_found` | 404 |
/// | `expired` | 410 |
/// | `too_large` | 413 |
/// | `rate_limited`, `quota_exceeded` | 429 |
/// | `internal` | 500 |
///
/// A phone reads the code from the body and uses the status only when there
/// is no body it can read.
pub fn http_status(code: &ErrorCode) -> u16 {
    match code {
        ErrorCode::BadRequest | ErrorCode::UnsupportedVersion => 400,
        ErrorCode::Unauthorized => 401,
        ErrorCode::NotFound => 404,
        ErrorCode::Expired => 410,
        ErrorCode::TooLarge => 413,
        ErrorCode::RateLimited | ErrorCode::QuotaExceeded => 429,
        // No relay sends a code it does not know. If one had to, 500 says
        // the least.
        ErrorCode::Internal | ErrorCode::Unknown(_) => 500,
    }
}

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
    /// The value the workstation revealed for this device's pairing
    /// (`pair.reveal`), 32 bytes as base64url. Absent until the workstation
    /// has sent it. The phone checks it against the commitment in the
    /// pairing link before it shows the six-digit code.
    #[serde(default, with = "crate::encoding::b64_opt", skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub pairing_reveal: Option<Vec<u8>>,
    /// The newest "session broken" notice the workstation sent for this
    /// device, if any. The relay repeats it in every response until the
    /// device is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_broken: Option<SessionBrokenNotice>,
}

/// Body of `POST /v1/devices/{device_id}/session-broken`: the phone tells
/// the workstation that it cannot use the session the workstation's
/// envelopes name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionBrokenRequest {
    pub notice: SessionBrokenNotice,
}

/// Why a workstation did not accept a decision. One value for each check of
/// `latch_crypto::decision::check`, in the order the checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// The decision names another event, workstation or device.
    WrongTarget,
    /// The signature does not verify under the device's decision key.
    BadSignature,
    /// `action_sha256` is not the event's, or the action the workstation
    /// holds is no longer the one the event described.
    ActionChanged,
    /// `pre_image_tree_sha256` is not the event's.
    FilesChanged,
    /// The event's time to answer was over when the decision arrived.
    Expired,
    /// The event does not accept this kind of decision.
    NotAccepted,
    /// The decision's `user_presence` is less than the event and the kind
    /// need (`latch_proto::event::required_presence`).
    PresenceRequired,
    /// A field the kind needs is missing.
    Incomplete,
    /// A field the kind does not use is present.
    UnexpectedField,
    /// The pattern grant is not one the event suggested, or is outside the
    /// limits.
    InvalidGrant,
    /// A line comment names a path the event does not list, has no line or
    /// no text, or the comments are over a limit.
    InvalidComments,
}

impl RefusalReason {
    pub const ALL: [RefusalReason; 11] = [
        RefusalReason::WrongTarget,
        RefusalReason::BadSignature,
        RefusalReason::ActionChanged,
        RefusalReason::FilesChanged,
        RefusalReason::Expired,
        RefusalReason::NotAccepted,
        RefusalReason::PresenceRequired,
        RefusalReason::Incomplete,
        RefusalReason::UnexpectedField,
        RefusalReason::InvalidGrant,
        RefusalReason::InvalidComments,
    ];

    /// The name on the wire, which is also the name the vector files use.
    pub fn as_wire(self) -> &'static str {
        match self {
            RefusalReason::WrongTarget => "wrong_target",
            RefusalReason::BadSignature => "bad_signature",
            RefusalReason::ActionChanged => "action_changed",
            RefusalReason::FilesChanged => "files_changed",
            RefusalReason::Expired => "expired",
            RefusalReason::NotAccepted => "not_accepted",
            RefusalReason::PresenceRequired => "presence_required",
            RefusalReason::Incomplete => "incomplete",
            RefusalReason::UnexpectedField => "unexpected_field",
            RefusalReason::InvalidGrant => "invalid_grant",
            RefusalReason::InvalidComments => "invalid_comments",
        }
    }
}

/// Body of `POST /v1/events/{event_id}/decision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DecisionRequest {
    /// An envelope holding a [`PhoneMessage`], base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub ciphertext: Vec<u8>,
}

/// The label that starts the signing input of a message from the
/// workstation, with its zero byte.
pub const WORKSTATION_MESSAGE_LABEL: &[u8] = b"latch/v1/workstation-message\0";

/// Length of the Ed25519 signature that starts the payload of every
/// envelope from the workstation.
pub const MESSAGE_SIGNATURE_LEN: usize = 64;

/// The bytes the workstation's identity key signs for one message to a
/// phone.
///
/// ```text
/// "latch/v1/workstation-message" || 0x00
/// || field(workstation_id)
/// || field(device_id)
/// || session_id (16 bytes)
/// || epoch (4 bytes, big-endian)
/// || seq (8 bytes, big-endian)
/// || field(message)
/// ```
///
/// `field(x)` is a four-byte big-endian length followed by `x`.
/// `session_id`, `epoch` and `seq` are the ones in the header of the
/// envelope that carries the message, and `message` is the exact bytes of
/// the [`WorkstationMessage`] as they travel, after the signature. So a
/// signature fits one message, in one session, at one position, and nowhere
/// else. The rules are in `docs/protocol/03-envelope.md`.
pub fn workstation_message_signing_input(
    workstation_id: &str,
    device_id: &str,
    session_id: &[u8; crate::notice::SESSION_ID_LEN],
    epoch: u32,
    seq: u64,
    message: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        WORKSTATION_MESSAGE_LABEL.len() + 12 + workstation_id.len() + device_id.len() + 28 + message.len(),
    );
    out.extend_from_slice(WORKSTATION_MESSAGE_LABEL);
    put_field(&mut out, workstation_id.as_bytes());
    put_field(&mut out, device_id.as_bytes());
    out.extend_from_slice(session_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    put_field(&mut out, message);
    out
}

/// What travels, signed, inside an envelope from workstation to phone.
///
/// The payload of such an envelope is a 64-byte Ed25519 signature by the
/// workstation's identity key followed by the JSON text of one of these
/// ([`workstation_message_signing_input`]). There is no unsigned message in
/// this direction: a phone verifies the signature before it reads the type.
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
    /// The workstation read a decision from this device and did not accept
    /// it. The event is still waiting unless something else ended it; the
    /// phone may send another decision.
    DecisionRefused {
        /// The event the refused decision named.
        event_id: String,
        /// Why. One of a fixed list; there is no free text.
        reason: RefusalReason,
    },
    /// A message of a type this version does not know. The phone ignores
    /// it, or says that the app is older than the workstation. The session
    /// has advanced all the same: the envelope was opened.
    #[serde(untagged)]
    Unknown(UnknownWorkstationMessage),
}

/// The `type` values of [`WorkstationMessage`] this version knows.
pub const WORKSTATION_MESSAGE_TYPES: [&str; 3] = ["paired", "event", "decision_refused"];

crate::unknown::unknown_typed!(
    /// A message from the workstation whose `type` this version does not know.
    UnknownWorkstationMessage,
    WORKSTATION_MESSAGE_TYPES
);

/// Plaintext of an envelope from phone to workstation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PhoneMessage {
    Decision {
        decision: Box<SignedDecision>,
    },
    /// A message of a type this version does not know. The workstation
    /// ignores it and notes it in its log. The session has advanced all the
    /// same: the envelope was opened.
    ///
    /// A `decision` this version cannot read is not this case: it is an
    /// error, and the workstation does not act on it.
    #[serde(untagged)]
    Unknown(UnknownPhoneMessage),
}

/// The `type` values of [`PhoneMessage`] this version knows.
pub const PHONE_MESSAGE_TYPES: [&str; 1] = ["decision"];

crate::unknown::unknown_typed!(
    /// A message from a phone whose `type` this version does not know.
    UnknownPhoneMessage,
    PHONE_MESSAGE_TYPES
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_signature_fits_one_message_session_and_position() {
        let input = |w: &str, d: &str, id: [u8; 16], epoch: u32, seq: u64, m: &[u8]| {
            workstation_message_signing_input(w, d, &id, epoch, seq, m)
        };
        let base = input("wks_1", "dev_1", [7; 16], 0, 5, b"{}");
        assert!(base.starts_with(b"latch/v1/workstation-message\0"));
        assert_eq!(base.len(), 29 + (4 + 5) + (4 + 5) + 16 + 4 + 8 + (4 + 2));
        // Every part changes the bytes, and no two splits of the same text
        // give the same bytes.
        let others = [
            input("wks_2", "dev_1", [7; 16], 0, 5, b"{}"),
            input("wks_1", "dev_2", [7; 16], 0, 5, b"{}"),
            input("wks_1d", "ev_1", [7; 16], 0, 5, b"{}"),
            input("wks_1", "dev_1", [8; 16], 0, 5, b"{}"),
            input("wks_1", "dev_1", [7; 16], 1, 5, b"{}"),
            input("wks_1", "dev_1", [7; 16], 0, 6, b"{}"),
            input("wks_1", "dev_1", [7; 16], 0, 5 << 32, b"{}"),
            input("wks_1", "dev_1", [7; 16], 5, 0, b"{}"),
            input("wks_1", "dev_1", [7; 16], 0, 5, b"{ }"),
            input("wks_1", "dev_1", [7; 16], 0, 5, b""),
        ];
        for (index, other) in others.iter().enumerate() {
            assert_ne!(&base, other, "case {index}");
        }
        // It is no other signing input of the protocol.
        assert!(!base.starts_with(crate::notice::SESSION_BROKEN_LABEL));
        assert!(!base.starts_with(b"latch/v0/device-request\0"));
    }

    #[test]
    fn refusal_reasons_are_written_as_their_wire_names() {
        for reason in RefusalReason::ALL {
            assert_eq!(serde_json::to_value(reason).unwrap(), reason.as_wire());
        }
        let message =
            WorkstationMessage::DecisionRefused { event_id: "evt_1".into(), reason: RefusalReason::PresenceRequired };
        assert_eq!(
            serde_json::to_value(&message).unwrap(),
            serde_json::json!({"type": "decision_refused", "event_id": "evt_1", "reason": "presence_required"})
        );
    }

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

    #[test]
    fn timestamp_is_plain_decimal_digits() {
        for (text, value) in
            [("0", 0), ("7", 7), ("1800000000000", 1_800_000_000_000), ("18446744073709551615", u64::MAX)]
        {
            assert_eq!(parse_timestamp(text), Some(value), "{text}");
            assert_eq!(value.to_string(), text, "the writer gives the same text");
        }
        for bad in [
            "",
            "+1800000000000",
            "-1",
            "01800000000000",
            "00",
            "1.8e12",
            "1800000000000.0",
            " 1800000000000",
            "1800000000000 ",
            "1_800_000_000_000",
            "0x1a3185c5000",
            "18446744073709551616",
            "118446744073709551615",
            "\u{661}\u{668}",
            "soon",
        ] {
            assert_eq!(parse_timestamp(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn error_body_is_code_and_message() {
        let body = ErrorBody { code: ErrorCode::NotFound, message: "unknown slot".into() };
        let text = serde_json::to_string(&body).unwrap();
        assert_eq!(text, r#"{"code":"not_found","message":"unknown slot"}"#);
        assert_eq!(serde_json::from_str::<ErrorBody>(&text).unwrap(), body);
    }

    #[test]
    fn every_error_code_has_a_refusal_status() {
        use ErrorCode::*;
        for code in ErrorCode::ALL {
            let expected = if code == Internal { 500..600 } else { 400..500 };
            assert!(expected.contains(&http_status(&code)), "{code:?}");
        }
        assert_eq!(http_status(&Unauthorized), 401);
        assert_eq!(http_status(&Expired), 410);
        assert_eq!(http_status(&QuotaExceeded), http_status(&RateLimited));
    }
}
