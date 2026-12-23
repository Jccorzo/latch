//! The body of a push, and what fits in one.
//!
//! A relay turns each delivery into one push: to Apple's service (APNs), to
//! Firebase Cloud Messaging (FCM), or to a browser's push service (Web
//! Push). All three carry the same body, [`PushBody`]: seven short members,
//! every one a string, of which the last is the envelope. The body holds no
//! content: the envelope is ciphertext, and the rest is what the relay
//! already knows. A push is about an event (`e`) or about a message of the
//! workstation that is not an event (`m`); this module does not define
//! those messages, only how a push names one.
//!
//! This module is the contract only. Nothing here sends a push, and the
//! reference relay sends none. It holds:
//!
//! - the body and its reader ([`PushBody`]);
//! - where the body sits in each service's message ([`apns_payload`],
//!   [`fcm_data`], [`web_push_body`]) and what a relay sets next to it
//!   ([`service_settings`]);
//! - the sizes ([`PUSH_PLAINTEXT_MAX_BYTES`] and the constants it is
//!   derived from), so that a workstation can tell before it seals whether
//!   an event will travel inside its push.
//!
//! The written rules are in `docs/protocol/05-phone-api.md`, "Push
//! payloads". What Apple's, Google's and the browsers' services accept is
//! assumed there, not known: every such statement is marked "To verify".

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ids::{is_valid_id, MAX_ID_LEN};
use crate::phone::MESSAGE_SIGNATURE_LEN;
use crate::relay::Urgency;
use crate::ProtoError;

/// The value of `v` in a body of this layout.
pub const PUSH_BODY_VERSION: &str = "1";

/// Longest `k` a relay may send, in bytes. The kinds this version knows are
/// shorter; the number bounds a kind a later version adds.
pub const PUSH_KIND_MAX_LEN: usize = 16;

/// Most decimal digits in `s` and `x`: the digits of the largest 64-bit
/// unsigned number.
pub const PUSH_DECIMAL_MAX_LEN: usize = 20;

/// What a push is for: the value of `k`.
///
/// An open enumeration: a kind this version does not know is read as
/// [`PushKind::Unknown`]. A phone handles such a push like
/// [`PushKind::Background`]: it opens the envelope if there is one, asks
/// the relay for its deliveries, and shows nothing on the strength of the
/// push alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PushKind {
    /// Something the user should see: a new event, or a message of the
    /// workstation that is meant for the user's eyes. The push is a visible
    /// notification.
    Alert,
    /// Something for the app and not for the user's eyes: a silent push.
    Background,
    /// The event named by `e` is over. The phone removes its notification.
    /// When there is an envelope, it holds what the workstation says about
    /// how the event ended.
    Clear,
    /// A value this version does not know, kept as it was read.
    #[serde(untagged)]
    Unknown(String),
}

impl PushKind {
    /// The kinds this version knows, in the order of the specification.
    pub const ALL: [PushKind; 3] = [PushKind::Alert, PushKind::Background, PushKind::Clear];

    /// The text of the kind on the wire.
    pub fn as_wire(&self) -> &str {
        match self {
            PushKind::Alert => "alert",
            PushKind::Background => "background",
            PushKind::Clear => "clear",
            PushKind::Unknown(text) => text,
        }
    }
}

/// The body of one push.
///
/// On the wire it is seven members with one-letter names, each a JSON
/// string, because an FCM data message holds strings only. Exactly one of
/// `e` and `m` is present:
///
/// | Member | Field | Value |
/// |:--|:--|:--|
/// | `v` | `version` | `"1"` |
/// | `k` | `kind` | `alert`, `background` or `clear` |
/// | `e` | `event_id` | The event the push is about. Present unless `m` is |
/// | `m` | `message_id` | The message the push is about, when it is not about an event |
/// | `d` | `device_id` | The device the push is for: it selects the session |
/// | `s` | `seq` | The relay's delivery counter for the device, in decimal |
/// | `x` | `expires_at_unix_ms` | When the delivery expires, Unix milliseconds in decimal |
/// | `c` | `envelope` | The envelope, base64url without padding. Left out when the body would not fit |
///
/// Nothing in it is authenticated but the envelope, which authenticates
/// itself. The other members are the relay's word: a phone uses them to
/// find the session and to decide what to fetch, and takes everything it
/// shows from the opened envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PushBody {
    /// The version of this layout: [`PUSH_BODY_VERSION`].
    #[serde(rename = "v")]
    pub version: String,
    /// What the push is for.
    #[serde(rename = "k")]
    pub kind: PushKind,
    /// The event the push is about, as the relay knows it. Absent when the
    /// push is about a message.
    #[serde(rename = "e", default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// The message the push is about: the identifier the workstation gave
    /// the relay in clear with a message that is not an event. Absent when
    /// the push is about an event.
    #[serde(rename = "m", default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// The device the push is for. A phone has one device identifier for
    /// each pairing, so this names the session that opens the envelope.
    #[serde(rename = "d")]
    pub device_id: String,
    /// The relay's delivery counter for this device: the `seq` the same
    /// delivery has in the answer to the events request. Events and
    /// messages share the one counter.
    ///
    /// A phone does not take its `after` from here. A push can arrive
    /// before, or without, the deliveries that came before it, so the
    /// counter a phone asks with moves only with what the events request
    /// itself has answered.
    #[serde(rename = "s", with = "decimal")]
    #[schemars(with = "String")]
    pub seq: u64,
    /// When the relay stops holding the delivery, Unix milliseconds.
    #[serde(rename = "x", with = "decimal")]
    #[schemars(with = "String")]
    pub expires_at_unix_ms: u64,
    /// The envelope. Absent when it is longer than
    /// [`PUSH_ENVELOPE_MAX_BYTES`], and for a push that has none; the phone
    /// then fetches the delivery.
    #[serde(rename = "c", default, with = "crate::encoding::b64_opt", skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub envelope: Option<Vec<u8>>,
}

/// What a push is about: an event, or a message that is not an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushSubject<'a> {
    /// An event, by its identifier: member `e`.
    Event(&'a str),
    /// A message of the workstation that is not an event, by the identifier
    /// the relay holds for it: member `m`.
    Message(&'a str),
}

impl<'a> PushSubject<'a> {
    /// The identifier.
    pub fn id(&self) -> &'a str {
        match self {
            PushSubject::Event(id) | PushSubject::Message(id) => id,
        }
    }

    /// The name of the member that carries the identifier: `e` or `m`.
    pub fn member(&self) -> &'static str {
        match self {
            PushSubject::Event(_) => "e",
            PushSubject::Message(_) => "m",
        }
    }
}

/// Serde adapter: a 64-bit unsigned number as a string of plain decimal
/// digits, in the one form [`crate::phone::parse_timestamp`] accepts.
mod decimal {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let text = String::deserialize(d)?;
        crate::phone::parse_timestamp(&text)
            .ok_or_else(|| serde::de::Error::custom("not a number in plain decimal digits"))
    }
}

impl PushBody {
    /// Builds the body for one delivery.
    ///
    /// `envelope` is the delivery's envelope, or `None` for a push without
    /// one. An envelope longer than [`PUSH_ENVELOPE_MAX_BYTES`] is left
    /// out: the phone fetches the delivery. A relay never shortens or
    /// changes an envelope to make it fit.
    pub fn new(
        kind: PushKind,
        subject: PushSubject<'_>,
        device_id: &str,
        seq: u64,
        expires_at_unix_ms: u64,
        envelope: Option<&[u8]>,
    ) -> Self {
        PushBody {
            version: PUSH_BODY_VERSION.to_owned(),
            kind,
            event_id: matches!(subject, PushSubject::Event(_)).then(|| subject.id().to_owned()),
            message_id: matches!(subject, PushSubject::Message(_)).then(|| subject.id().to_owned()),
            device_id: device_id.to_owned(),
            seq,
            expires_at_unix_ms,
            envelope: envelope.filter(|e| e.len() <= PUSH_ENVELOPE_MAX_BYTES).map(<[u8]>::to_vec),
        }
    }

    /// What the push is about, or `None` for a body that names both an
    /// event and a message, or neither. A body that passed [`check`] names
    /// exactly one.
    ///
    /// [`check`]: PushBody::check
    pub fn subject(&self) -> Option<PushSubject<'_>> {
        match (&self.event_id, &self.message_id) {
            (Some(id), None) => Some(PushSubject::Event(id)),
            (None, Some(id)) => Some(PushSubject::Message(id)),
            _ => None,
        }
    }

    /// Checks the values: the version is this one, exactly one of the event
    /// and the message is named, the identifiers are identifiers, the kind
    /// is 1 to [`PUSH_KIND_MAX_LEN`] bytes, and an envelope that is present
    /// is not empty.
    pub fn check(&self) -> Result<(), ProtoError> {
        let err = ProtoError::PushBody;
        if self.version != PUSH_BODY_VERSION {
            return Err(err("v is not a version this reader knows"));
        }
        let kind = self.kind.as_wire();
        if kind.is_empty() || kind.len() > PUSH_KIND_MAX_LEN {
            return Err(err("k is empty or too long"));
        }
        match self.subject() {
            None => return Err(err("not exactly one of e and m")),
            Some(PushSubject::Event(id)) if !is_valid_id(id) => return Err(err("e is not an identifier")),
            Some(PushSubject::Message(id)) if !is_valid_id(id) => return Err(err("m is not an identifier")),
            Some(_) => {}
        }
        if !is_valid_id(&self.device_id) {
            return Err(err("d is not an identifier"));
        }
        if self.envelope.as_ref().is_some_and(Vec::is_empty) {
            return Err(err("c is empty"));
        }
        Ok(())
    }

    /// Reads a body from JSON text and checks it.
    ///
    /// The text may be the body alone (Web Push), or any JSON object that
    /// holds the seven members next to others (the whole APNs payload with
    /// its `aps` member, an FCM data map written as JSON). Members this
    /// version does not define are ignored.
    ///
    /// A push that cannot be read is not an error to show: it is a push
    /// without a usable body, and the phone asks the relay for its
    /// deliveries.
    pub fn from_json(text: &[u8]) -> Result<Self, ProtoError> {
        let body: PushBody =
            serde_json::from_slice(text).map_err(|_| ProtoError::PushBody("not a push body of this version"))?;
        body.check()?;
        Ok(body)
    }

    /// The body as compact JSON text: what a Web Push message holds inside
    /// its encryption.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a push body serialises")
    }
}

// ----- sizes -----

/// The assumed limit of one APNs push: the largest payload, in bytes of
/// JSON. To verify: the number is Apple's published limit for a regular
/// notification as the authors remember it; it was not checked here.
pub const APNS_PAYLOAD_MAX_BYTES: usize = 4096;

/// The most bytes the `aps` object of an APNs payload may take, as compact
/// JSON, braces included. The reference objects ([`apns_payload`]) are
/// shorter; the rest is room for a relay that writes the generic title and
/// text in another language.
pub const PUSH_APS_MAX_BYTES: usize = 256;

/// The assumed limit of one FCM data message: the bytes of all keys and
/// values of `data` together. To verify: the number is Google's published
/// limit as the authors remember it; neither the number nor how FCM counts
/// was checked here.
pub const FCM_DATA_MAX_BYTES: usize = 4096;

/// The most bytes of plaintext in one Web Push message: RFC 8291, section 4.
/// A push service need not take a body of more than 4096 bytes (RFC 8030,
/// section 7.2); less the header of the `aes128gcm` coding (86 bytes), one
/// byte of padding and the authentication tag (16 bytes), 3993 bytes are
/// left. A message is one record, so this is the limit of the whole text.
pub const WEB_PUSH_PLAINTEXT_MAX_BYTES: usize = 3993;

/// Length of the header of an envelope (`latch_crypto::session::HEADER_LEN`).
pub const ENVELOPE_HEADER_LEN: usize = 31;
/// Length of the nonce of an envelope.
pub const ENVELOPE_NONCE_LEN: usize = 24;
/// Length of the authentication tag of an envelope.
pub const ENVELOPE_TAG_LEN: usize = 16;
/// The framed plaintext of an envelope is padded to a multiple of this.
pub const ENVELOPE_PAD_BLOCK: usize = 512;
/// Bytes of framing before the payload: the compression marker and the
/// four-byte length.
pub const ENVELOPE_FRAME_PREFIX_LEN: usize = 5;

/// Characters of base64url without padding for `bytes` bytes.
pub const fn base64url_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

/// Length of an envelope whose framed plaintext is `blocks` padding blocks.
pub const fn envelope_len(blocks: usize) -> usize {
    ENVELOPE_HEADER_LEN + ENVELOPE_NONCE_LEN + blocks * ENVELOPE_PAD_BLOCK + ENVELOPE_TAG_LEN
}

/// The bytes of a body that are not the characters of the envelope, as
/// compact JSON with every member at its longest. Exactly one of `e` and
/// `m` is present, and both names are one letter, so the count is the same
/// for both:
///
/// ```text
/// {"v":"1"                                  8
/// ,"k":"<16>"                              23
/// ,"e":"<64>"                              71
/// ,"d":"<64>"                              71
/// ,"s":"<20>"                              27
/// ,"x":"<20>"                              27
/// ,"c":"                                    6
/// "}                                        2
/// ```
pub const PUSH_BODY_OVERHEAD_BYTES: usize = (7 + PUSH_BODY_VERSION.len())
    + (7 + PUSH_KIND_MAX_LEN)
    + 2 * (7 + MAX_ID_LEN)
    + 2 * (7 + PUSH_DECIMAL_MAX_LEN)
    + 6
    + 2;

/// What an APNs payload adds to the body besides the `aps` object itself:
/// the member name before it, `"aps":`, and the comma after it.
pub const APNS_APS_NAME_BYTES: usize = 7;

/// The most characters of base64url the envelope may take in an APNs
/// payload: what [`APNS_PAYLOAD_MAX_BYTES`] leaves after the `aps` object
/// at its largest and the rest of the body.
pub const APNS_ENVELOPE_MAX_CHARS: usize =
    APNS_PAYLOAD_MAX_BYTES - PUSH_APS_MAX_BYTES - APNS_APS_NAME_BYTES - PUSH_BODY_OVERHEAD_BYTES;

/// The bytes of the keys and values of an FCM `data` map that are not the
/// envelope, with every member at its longest: seven keys of one byte, and
/// the values of `v`, `k`, `e` or `m`, `d`, `s` and `x`.
pub const FCM_DATA_OVERHEAD_BYTES: usize =
    7 + PUSH_BODY_VERSION.len() + PUSH_KIND_MAX_LEN + 2 * MAX_ID_LEN + 2 * PUSH_DECIMAL_MAX_LEN;

/// The most characters the envelope may take in an FCM data message.
pub const FCM_ENVELOPE_MAX_CHARS: usize = FCM_DATA_MAX_BYTES - FCM_DATA_OVERHEAD_BYTES;

/// The most characters the envelope may take in a Web Push message, whose
/// plaintext is the body and nothing else.
pub const WEB_PUSH_ENVELOPE_MAX_CHARS: usize = WEB_PUSH_PLAINTEXT_MAX_BYTES - PUSH_BODY_OVERHEAD_BYTES;

const fn min(a: usize, b: usize) -> usize {
    if a < b {
        a
    } else {
        b
    }
}

/// The most characters of base64url the envelope may take in a push: the
/// smallest of the three services' numbers. A workstation does not know
/// which service carries a device's pushes, and one limit for all of them
/// is one number to reason about.
pub const PUSH_ENVELOPE_MAX_CHARS: usize =
    min(APNS_ENVELOPE_MAX_CHARS, min(FCM_ENVELOPE_MAX_CHARS, WEB_PUSH_ENVELOPE_MAX_CHARS));

/// How many padding blocks the framed plaintext of the largest envelope
/// that fits in a push has.
pub const PUSH_ENVELOPE_MAX_BLOCKS: usize = {
    let mut blocks = 0;
    while base64url_len(envelope_len(blocks + 1)) <= PUSH_ENVELOPE_MAX_CHARS {
        blocks += 1;
    }
    blocks
};

/// The largest envelope, in bytes, that travels inside a push. A relay puts
/// an envelope of at most this length in `c` and leaves a longer one out.
pub const PUSH_ENVELOPE_MAX_BYTES: usize = envelope_len(PUSH_ENVELOPE_MAX_BLOCKS);

/// The largest payload of an envelope that fits in a push: the framed
/// plaintext less its five bytes of framing. For a compressed envelope it
/// is the limit of the compressed payload.
pub const PUSH_PAYLOAD_IN_ENVELOPE_MAX_BYTES: usize =
    PUSH_ENVELOPE_MAX_BLOCKS * ENVELOPE_PAD_BLOCK - ENVELOPE_FRAME_PREFIX_LEN;

/// The largest message from a workstation that still arrives inside its
/// push, whichever service carries it, when it is sealed without compression: the JSON text of a
/// `WorkstationMessage`, before the workstation's signature, the framing,
/// the padding, the sealing and base64.
///
/// It is [`PUSH_PAYLOAD_IN_ENVELOPE_MAX_BYTES`] less the 64 bytes of the
/// signature that start every payload from a workstation. The derivation,
/// layer by layer, is in `docs/protocol/05-phone-api.md`.
pub const PUSH_PLAINTEXT_MAX_BYTES: usize = PUSH_PAYLOAD_IN_ENVELOPE_MAX_BYTES - MESSAGE_SIGNATURE_LEN;

// ----- where the body sits -----

/// The generic title of a visible push. It says nothing about the event.
pub const PUSH_ALERT_TITLE: &str = "Latch";
/// The generic text of a visible push. It says nothing about the event: the
/// app's notification extension replaces title and text once it has opened
/// the envelope on the device.
pub const PUSH_ALERT_TEXT: &str = "Open Latch to see what is new.";

/// What a relay sets next to the body for one push, by kind and urgency.
/// Texts are the values as the services name them.
///
/// A browser has no silent push: every push it gets must end in a
/// notification the user sees, or the browser's push service may take the
/// subscription away (to verify). So a relay sends to a `web_push`
/// registration pushes of kind `alert` only, and `web_push_urgency` is
/// `None` for every other kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSettings {
    /// True for a push the user sees: an `alert` kind. False for a silent
    /// one.
    pub visible: bool,
    /// APNs header `apns-push-type`: `alert` or `background`.
    pub apns_push_type: &'static str,
    /// APNs header `apns-priority`: 10 or 5.
    pub apns_priority: u8,
    /// `interruption-level` in `aps`, for a visible push.
    pub apns_interruption_level: Option<&'static str>,
    /// Whether `aps` names the default sound.
    pub apns_sound: bool,
    /// The priority of an FCM message for Android: `HIGH` or `NORMAL`.
    pub fcm_priority: &'static str,
    /// The `Urgency` header of a Web Push request (RFC 8030, section 5.3),
    /// or `None` when a push of this kind is not sent to a browser at all.
    pub web_push_urgency: Option<&'static str>,
}

/// What a relay sets for a push of `kind`. `urgency` is what the workstation
/// gave with the event or the message; it matters for [`PushKind::Alert`]
/// only.
///
/// | Kind, urgency | `apns-push-type` | `apns-priority` | `interruption-level` | Sound | FCM priority | Web Push `Urgency` |
/// |:--|:--|:--|:--|:--|:--|:--|
/// | `alert`, `low` | `alert` | 5 | `passive` | no | `NORMAL` | `low` |
/// | `alert`, `normal` | `alert` | 10 | `active` | yes | `HIGH` | `normal` |
/// | `alert`, `high` | `alert` | 10 | `time-sensitive` | yes | `HIGH` | `high` |
/// | `alert`, `critical` | `alert` | 10 | `time-sensitive` | yes | `HIGH` | `high` |
/// | `background` | `background` | 5 | none | no | `NORMAL` | not sent |
/// | `clear` | `background` | 5 | none | no | `NORMAL` | not sent |
///
/// A kind this version does not know is sent like `background`.
pub fn service_settings(kind: &PushKind, urgency: Urgency) -> ServiceSettings {
    let silent = ServiceSettings {
        visible: false,
        apns_push_type: "background",
        apns_priority: 5,
        apns_interruption_level: None,
        apns_sound: false,
        fcm_priority: "NORMAL",
        web_push_urgency: None,
    };
    let visible = |apns_priority, level, apns_sound, fcm_priority, web_push_urgency| ServiceSettings {
        visible: true,
        apns_push_type: "alert",
        apns_priority,
        apns_interruption_level: Some(level),
        apns_sound,
        fcm_priority,
        web_push_urgency: Some(web_push_urgency),
    };
    match (kind, urgency) {
        (PushKind::Alert, Urgency::Low) => visible(5, "passive", false, "NORMAL", "low"),
        (PushKind::Alert, Urgency::Normal) => visible(10, "active", true, "HIGH", "normal"),
        (PushKind::Alert, Urgency::High | Urgency::Critical) => visible(10, "time-sensitive", true, "HIGH", "high"),
        (PushKind::Clear | PushKind::Background | PushKind::Unknown(_), _) => silent,
    }
}

#[derive(Serialize)]
struct ApsAlert {
    title: &'static str,
    body: &'static str,
}

#[derive(Serialize)]
struct Aps {
    #[serde(skip_serializing_if = "Option::is_none")]
    alert: Option<ApsAlert>,
    #[serde(rename = "mutable-content", skip_serializing_if = "Option::is_none")]
    mutable_content: Option<u8>,
    #[serde(rename = "content-available", skip_serializing_if = "Option::is_none")]
    content_available: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sound: Option<&'static str>,
    #[serde(rename = "interruption-level", skip_serializing_if = "Option::is_none")]
    interruption_level: Option<&'static str>,
}

#[derive(Serialize)]
struct ApnsPayload<'a> {
    aps: Aps,
    #[serde(flatten)]
    body: &'a PushBody,
}

/// The payload of an APNs request for `body`, as compact JSON: the `aps`
/// object, and the body's members next to it as custom keys.
///
/// - A visible push has `aps.alert` with the generic title and text,
///   `mutable-content: 1` so that the app's notification service extension
///   runs and can open the envelope before anything is shown, the
///   `interruption-level` of [`service_settings`], and `sound: "default"`
///   unless the urgency is `low`.
/// - A silent push has `aps` with `content-available: 1` and nothing else.
///
/// The `aps` object written here is at most [`PUSH_APS_MAX_BYTES`] long,
/// and a relay that writes its own keeps to that, so that an envelope of
/// [`PUSH_ENVELOPE_MAX_BYTES`] always fits.
pub fn apns_payload(body: &PushBody, urgency: Urgency) -> String {
    let settings = service_settings(&body.kind, urgency);
    let aps = if settings.visible {
        Aps {
            alert: Some(ApsAlert { title: PUSH_ALERT_TITLE, body: PUSH_ALERT_TEXT }),
            mutable_content: Some(1),
            content_available: None,
            sound: settings.apns_sound.then_some("default"),
            interruption_level: settings.apns_interruption_level,
        }
    } else {
        Aps { alert: None, mutable_content: None, content_available: Some(1), sound: None, interruption_level: None }
    };
    serde_json::to_string(&ApnsPayload { aps, body }).expect("an APNs payload serialises")
}

/// The value of the APNs header `apns-expiration` for `body`: its expiry in
/// whole seconds of Unix time, rounded down.
pub fn apns_expiration(body: &PushBody) -> u64 {
    body.expires_at_unix_ms / 1000
}

/// The value of the APNs header `apns-collapse-id` for `body`: the
/// identifier of the event or the message. Two pushes about one event then
/// take one place on the device, and the clearing of an event replaces a
/// notification for it that was not delivered yet. Empty for a body that
/// does not pass [`PushBody::check`].
pub fn apns_collapse_id(body: &PushBody) -> &str {
    body.subject().map_or("", |subject| subject.id())
}

/// The `data` of an FCM message for `body`: one entry for each member, all
/// strings. The message is a data message: it has no `notification` part,
/// so the app's own code runs for every push and builds what the user sees
/// after it has opened the envelope.
pub fn fcm_data(body: &PushBody) -> std::collections::BTreeMap<String, String> {
    let value = serde_json::to_value(body).expect("a push body serialises");
    let serde_json::Value::Object(members) = value else { unreachable!("a push body is an object") };
    members
        .into_iter()
        .map(|(name, value)| (name, value.as_str().expect("every member is a string").to_owned()))
        .collect()
}

/// How long a push service keeps a push for a device that is not
/// reachable: the whole seconds from `now_unix_ms` to the body's expiry,
/// rounded down, and 0 for a body that has expired. It is the FCM `ttl`
/// and the `TTL` header of a Web Push request: a push never outlives what
/// it is about.
pub fn ttl_seconds(body: &PushBody, now_unix_ms: u64) -> u64 {
    body.expires_at_unix_ms.saturating_sub(now_unix_ms) / 1000
}

/// What a Web Push message for `body` holds inside its RFC 8291
/// encryption: the body as compact JSON text in UTF-8, and nothing else.
pub fn web_push_body(body: &PushBody) -> String {
    body.to_json()
}

/// The label of the hash that gives a Web Push `Topic`.
pub const WEB_PUSH_TOPIC_LABEL: &[u8] = b"latch/v1/push-topic\0";

/// The `Topic` header of a Web Push request about `subject` (RFC 8030,
/// section 5.4): 32 characters of base64url, from the first 24 bytes of
/// `SHA-256("latch/v1/push-topic\0" || member || identifier)`, where
/// `member` is the one letter `e` for an event and `m` for a message.
///
/// The identifier is not used as it is: a topic is at most 32 characters
/// of the base64url alphabet, and an identifier may be longer and may hold
/// a `.`. Pushes about one event to one subscription share a topic, so the
/// newest replaces one the push service still holds.
pub fn web_push_topic(subject: PushSubject<'_>) -> String {
    let mut hash = Sha256::new();
    hash.update(WEB_PUSH_TOPIC_LABEL);
    hash.update(subject.member().as_bytes());
    hash.update(subject.id().as_bytes());
    crate::encoding::b64_encode(&hash.finalize()[..24])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(kind: PushKind, envelope: Option<&[u8]>) -> PushBody {
        PushBody::new(kind, PushSubject::Event("evt_1"), "dev_1", 7, 1_800_000_000_000, envelope)
    }

    /// A body with every member at its longest legal value.
    fn longest(envelope_len: usize) -> PushBody {
        PushBody {
            version: PUSH_BODY_VERSION.into(),
            kind: PushKind::Unknown("k".repeat(PUSH_KIND_MAX_LEN)),
            event_id: Some("e".repeat(MAX_ID_LEN)),
            message_id: None,
            device_id: "d".repeat(MAX_ID_LEN),
            seq: u64::MAX,
            expires_at_unix_ms: u64::MAX,
            envelope: Some(vec![0xa5; envelope_len]),
        }
    }

    #[test]
    fn every_member_is_a_string() {
        let text = body(PushKind::Alert, Some(&[1, 2, 3])).to_json();
        assert_eq!(text, r#"{"v":"1","k":"alert","e":"evt_1","d":"dev_1","s":"7","x":"1800000000000","c":"AQID"}"#);
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(value.as_object().unwrap().values().all(serde_json::Value::is_string));
        // Without an envelope the member is left out, not null.
        let text = body(PushKind::Clear, None).to_json();
        assert_eq!(text, r#"{"v":"1","k":"clear","e":"evt_1","d":"dev_1","s":"7","x":"1800000000000"}"#);
        assert_eq!(PushBody::from_json(text.as_bytes()).unwrap(), body(PushKind::Clear, None));
    }

    #[test]
    fn a_push_is_about_an_event_or_about_a_message_and_never_both() {
        let about = PushBody::new(PushKind::Alert, PushSubject::Message("msg_1"), "dev_1", 7, 9, None);
        let text = about.to_json();
        assert_eq!(text, r#"{"v":"1","k":"alert","m":"msg_1","d":"dev_1","s":"7","x":"9"}"#);
        let read = PushBody::from_json(text.as_bytes()).unwrap();
        assert_eq!(read.subject(), Some(PushSubject::Message("msg_1")));
        assert_eq!(read.subject().unwrap().member(), "m");
        assert_eq!(apns_collapse_id(&read), "msg_1");
        assert_eq!(body(PushKind::Alert, None).subject(), Some(PushSubject::Event("evt_1")));
        // An event and a message with the same identifier have two topics.
        assert_ne!(web_push_topic(PushSubject::Event("x_1")), web_push_topic(PushSubject::Message("x_1")));

        for text in [
            r#"{"v":"1","k":"alert","e":"evt_1","m":"msg_1","d":"dev_1","s":"7","x":"9"}"#,
            r#"{"v":"1","k":"alert","d":"dev_1","s":"7","x":"9"}"#,
            r#"{"v":"1","k":"alert","m":"msg/1","d":"dev_1","s":"7","x":"9"}"#,
            r#"{"v":"1","k":"alert","m":"","d":"dev_1","s":"7","x":"9"}"#,
            r#"{"v":"1","k":"alert","m":5,"d":"dev_1","s":"7","x":"9"}"#,
        ] {
            assert!(PushBody::from_json(text.as_bytes()).is_err(), "{text}");
        }
    }

    #[test]
    fn a_body_reads_back_and_an_unknown_kind_does_not_break_the_reader() {
        for kind in PushKind::ALL {
            let sent = body(kind.clone(), Some(b"envelope"));
            assert_eq!(PushBody::from_json(sent.to_json().as_bytes()).unwrap(), sent);
            assert_eq!(serde_json::to_value(&kind).unwrap(), kind.as_wire());
        }
        let text = br#"{"v":"1","k":"digest","e":"evt_1","d":"dev_1","s":"7","x":"1800000000000","later":"member"}"#;
        let read = PushBody::from_json(text).unwrap();
        assert_eq!(read.kind, PushKind::Unknown("digest".into()));
        assert_eq!(read.kind.as_wire(), "digest");
        // It is sent like a silent push.
        assert!(!service_settings(&read.kind, Urgency::Critical).visible);
    }

    #[test]
    fn a_body_is_read_from_a_whole_apns_payload_and_from_a_data_map() {
        let sent = body(PushKind::Alert, Some(b"envelope"));
        let payload = apns_payload(&sent, Urgency::High);
        assert!(payload.starts_with(r#"{"aps":{"alert":{"title":"Latch","#), "{payload}");
        assert_eq!(PushBody::from_json(payload.as_bytes()).unwrap(), sent);
        let data = serde_json::to_vec(&fcm_data(&sent)).unwrap();
        assert_eq!(PushBody::from_json(&data).unwrap(), sent);
        assert_eq!(PushBody::from_json(web_push_body(&sent).as_bytes()).unwrap(), sent);
    }

    #[test]
    fn a_body_that_is_not_this_layout_is_refused() {
        let good = serde_json::to_value(body(PushKind::Alert, Some(b"x"))).unwrap();
        let change = |name: &str, value: serde_json::Value| {
            let mut changed = good.clone();
            if value.is_null() {
                changed.as_object_mut().unwrap().remove(name);
            } else {
                changed[name] = value;
            }
            serde_json::to_vec(&changed).unwrap()
        };
        assert!(PushBody::from_json(&change("later", "fine".into())).is_ok());
        let bad: Vec<(&str, serde_json::Value)> = vec![
            ("v", "2".into()),
            ("v", 1.into()),
            ("v", serde_json::Value::Null),
            ("k", "".into()),
            ("k", "k".repeat(PUSH_KIND_MAX_LEN + 1).into()),
            ("k", serde_json::Value::Null),
            ("e", "a/b".into()),
            ("e", "..".into()),
            ("e", serde_json::Value::Null),
            ("m", "msg_1".into()),
            ("d", "".into()),
            ("d", "d".repeat(MAX_ID_LEN + 1).into()),
            ("s", 7.into()),
            ("s", "07".into()),
            ("s", "+7".into()),
            ("s", "".into()),
            ("s", "18446744073709551616".into()),
            ("s", serde_json::Value::Null),
            ("x", "1.8e12".into()),
            ("x", " 1800000000000".into()),
            ("x", serde_json::Value::Null),
            ("c", "".into()),
            ("c", "AQID=".into()),
            ("c", "A+/D".into()),
            ("c", 5.into()),
        ];
        for (name, value) in bad {
            assert!(PushBody::from_json(&change(name, value.clone())).is_err(), "{name} = {value}");
        }
        for text in ["", "[]", "\"alert\"", "{", "null"] {
            assert!(PushBody::from_json(text.as_bytes()).is_err(), "{text:?}");
        }
    }

    #[test]
    fn an_envelope_too_long_for_a_push_is_left_out() {
        let fits = vec![1u8; PUSH_ENVELOPE_MAX_BYTES];
        let sent = PushBody::new(PushKind::Alert, PushSubject::Event("evt_1"), "dev_1", 1, 2, Some(&fits));
        assert_eq!(sent.envelope.as_deref(), Some(&fits[..]));
        let long = vec![1u8; PUSH_ENVELOPE_MAX_BYTES + 1];
        let sent = PushBody::new(PushKind::Alert, PushSubject::Event("evt_1"), "dev_1", 1, 2, Some(&long));
        assert_eq!(sent.envelope, None);
        assert!(sent.check().is_ok());
    }

    #[test]
    fn the_limit_follows_from_the_services_limits_through_every_layer() {
        // The numbers the specification states.
        assert_eq!(APNS_PAYLOAD_MAX_BYTES, 4096);
        assert_eq!(PUSH_APS_MAX_BYTES, 256);
        assert_eq!(FCM_DATA_MAX_BYTES, 4096);
        assert_eq!(WEB_PUSH_PLAINTEXT_MAX_BYTES, 4096 - 86 - 1 - 16);
        assert_eq!(PUSH_BODY_OVERHEAD_BYTES, 235);
        assert_eq!(APNS_ENVELOPE_MAX_CHARS, 3598);
        assert_eq!(FCM_DATA_OVERHEAD_BYTES, 192);
        assert_eq!(FCM_ENVELOPE_MAX_CHARS, 3904);
        assert_eq!(WEB_PUSH_ENVELOPE_MAX_CHARS, 3758);
        assert_eq!(PUSH_ENVELOPE_MAX_CHARS, 3598);
        assert_eq!(PUSH_ENVELOPE_MAX_BLOCKS, 5);
        assert_eq!(PUSH_ENVELOPE_MAX_BYTES, 2631);
        assert_eq!(base64url_len(PUSH_ENVELOPE_MAX_BYTES), 3508);
        assert_eq!(PUSH_PAYLOAD_IN_ENVELOPE_MAX_BYTES, 2555);
        assert_eq!(PUSH_PLAINTEXT_MAX_BYTES, 2491);
        // One block more fits none of the three services.
        let next = base64url_len(envelope_len(PUSH_ENVELOPE_MAX_BLOCKS + 1));
        for service in [APNS_ENVELOPE_MAX_CHARS, FCM_ENVELOPE_MAX_CHARS, WEB_PUSH_ENVELOPE_MAX_CHARS] {
            assert!(next > service, "{next} against {service}");
        }

        // The overheads are what real messages have: the longest body with
        // the largest envelope, about an event and about a message.
        let envelope_chars = base64url_len(PUSH_ENVELOPE_MAX_BYTES);
        let about_event = longest(PUSH_ENVELOPE_MAX_BYTES);
        let mut about_message = about_event.clone();
        about_message.message_id = about_message.event_id.take();
        for full in [about_event, about_message] {
            assert!(full.check().is_ok());
            // Web Push: the text is the body.
            let text = web_push_body(&full);
            assert_eq!(text.len() - envelope_chars, PUSH_BODY_OVERHEAD_BYTES);
            assert!(text.len() <= WEB_PUSH_PLAINTEXT_MAX_BYTES);
            // FCM: keys and values.
            let data = fcm_data(&full);
            let counted: usize = data.iter().map(|(key, value)| key.len() + value.len()).sum();
            assert_eq!(counted - envelope_chars, FCM_DATA_OVERHEAD_BYTES);
            assert!(counted <= FCM_DATA_MAX_BYTES);
            // APNs: the body's members next to an `aps` object.
            let payload = apns_payload(&full, Urgency::High);
            let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
            let aps = serde_json::to_string(&value["aps"]).unwrap();
            assert_eq!(payload.len() - aps.len() - envelope_chars, APNS_APS_NAME_BYTES + PUSH_BODY_OVERHEAD_BYTES);
            assert!(payload.len() - aps.len() + PUSH_APS_MAX_BYTES <= APNS_PAYLOAD_MAX_BYTES);
        }
    }

    #[test]
    fn the_reference_aps_objects_fit_their_budget_and_the_payload_its_limit() {
        for urgency in [Urgency::Low, Urgency::Normal, Urgency::High, Urgency::Critical] {
            for kind in PushKind::ALL {
                let mut full = longest(PUSH_ENVELOPE_MAX_BYTES);
                full.kind = kind;
                let payload = apns_payload(&full, urgency);
                assert!(payload.len() <= APNS_PAYLOAD_MAX_BYTES, "{} bytes", payload.len());
                let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
                let aps = serde_json::to_string(&value["aps"]).unwrap();
                assert!(aps.len() <= PUSH_APS_MAX_BYTES, "{aps}");
                assert_eq!(PushBody::from_json(payload.as_bytes()).unwrap(), full);
            }
        }
    }

    #[test]
    fn a_visible_push_lets_the_extension_run_and_a_silent_one_shows_nothing() {
        let alert: serde_json::Value =
            serde_json::from_str(&apns_payload(&body(PushKind::Alert, Some(b"x")), Urgency::Normal)).unwrap();
        assert_eq!(alert["aps"]["mutable-content"], 1);
        assert_eq!(alert["aps"]["alert"]["title"], PUSH_ALERT_TITLE);
        assert_eq!(alert["aps"]["alert"]["body"], PUSH_ALERT_TEXT);
        assert_eq!(alert["aps"]["interruption-level"], "active");
        assert_eq!(alert["aps"]["sound"], "default");
        assert!(alert["aps"].get("content-available").is_none());
        let quiet: serde_json::Value =
            serde_json::from_str(&apns_payload(&body(PushKind::Alert, Some(b"x")), Urgency::Low)).unwrap();
        assert_eq!(quiet["aps"]["interruption-level"], "passive");
        assert!(quiet["aps"].get("sound").is_none());
        for kind in [PushKind::Background, PushKind::Clear] {
            let silent: serde_json::Value =
                serde_json::from_str(&apns_payload(&body(kind, None), Urgency::Critical)).unwrap();
            assert_eq!(silent["aps"], serde_json::json!({"content-available": 1}));
        }
    }

    #[test]
    fn settings_follow_the_table() {
        let row = |kind: PushKind, urgency| {
            let s = service_settings(&kind, urgency);
            (s.apns_push_type, s.apns_priority, s.apns_interruption_level, s.fcm_priority, s.web_push_urgency)
        };
        assert_eq!(row(PushKind::Alert, Urgency::Low), ("alert", 5, Some("passive"), "NORMAL", Some("low")));
        assert_eq!(row(PushKind::Alert, Urgency::Normal), ("alert", 10, Some("active"), "HIGH", Some("normal")));
        assert_eq!(row(PushKind::Alert, Urgency::High), ("alert", 10, Some("time-sensitive"), "HIGH", Some("high")));
        assert_eq!(row(PushKind::Alert, Urgency::Critical), row(PushKind::Alert, Urgency::High));
        // A browser gets alerts only: it has no silent push.
        assert_eq!(row(PushKind::Background, Urgency::Critical), ("background", 5, None, "NORMAL", None));
        assert_eq!(row(PushKind::Clear, Urgency::Low), ("background", 5, None, "NORMAL", None));
        assert_eq!(row(PushKind::Unknown("digest".into()), Urgency::High).4, None);
    }

    #[test]
    fn times_and_names_for_the_services() {
        let sent = body(PushKind::Alert, None);
        assert_eq!(apns_expiration(&sent), 1_800_000_000);
        assert_eq!(apns_collapse_id(&sent), "evt_1");
        assert_eq!(ttl_seconds(&sent, 1_800_000_000_000 - 1_800_999), 1_800);
        assert_eq!(ttl_seconds(&sent, 1_800_000_000_001), 0);
        let topic = web_push_topic(PushSubject::Event("evt_1"));
        assert_eq!(topic.len(), 32);
        assert!(topic.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(topic, web_push_topic(PushSubject::Event("evt_1")));
        assert_ne!(topic, web_push_topic(PushSubject::Event("evt_2")));
        // The longest identifier still gives a topic of 32 characters.
        assert_eq!(web_push_topic(PushSubject::Event(&"e.".repeat(32))).len(), 32);
    }
}
