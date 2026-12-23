//! `vectors/push-body.json`: the body of a push, bodies a phone must not
//! use, what a relay sets on each service, and the sizes that decide
//! whether an envelope travels inside its push.

use std::collections::BTreeMap;

use latch_proto::push::{
    self, apns_collapse_id, apns_expiration, apns_payload, fcm_data, service_settings, ttl_seconds, web_push_body,
    web_push_topic, PushBody, PushKind, PushSubject,
};
use latch_proto::relay::Urgency;
use serde::{Deserialize, Serialize};

use crate::fixtures;

/// Contents of `vectors/push-body.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushBodyFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// The sizes, each derived from the one before.
    pub limits: Limits,
    /// Bodies a phone MUST read.
    pub bodies: Vec<BodyCase>,
    /// Texts a phone MUST NOT use as a body. It asks the relay for its
    /// deliveries instead.
    pub rejections: Vec<BodyRejection>,
    /// Whether an envelope travels in the push, by its length.
    pub fit: Vec<FitCase>,
    /// The clock the `services` cases were built at, Unix milliseconds.
    pub now_unix_ms: u64,
    /// What a relay sends to each service for one body and one urgency.
    pub services: Vec<ServiceCase>,
}

/// The sizes of `latch_proto::push`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// `APNS_PAYLOAD_MAX_BYTES`: the assumed limit of an APNs payload.
    pub apns_payload_max_bytes: usize,
    /// `PUSH_APS_MAX_BYTES`: the most the `aps` object may take.
    pub aps_max_bytes: usize,
    /// `FCM_DATA_MAX_BYTES`: the assumed limit of the keys and values of an
    /// FCM data message.
    pub fcm_data_max_bytes: usize,
    /// `WEB_PUSH_PLAINTEXT_MAX_BYTES`: the plaintext of one Web Push
    /// message (RFC 8291, section 4).
    pub web_push_plaintext_max_bytes: usize,
    /// `PUSH_BODY_OVERHEAD_BYTES`: the body as compact JSON without the
    /// characters of the envelope, each member at its longest.
    pub body_overhead_bytes: usize,
    /// `FCM_DATA_OVERHEAD_BYTES`: keys and values of the FCM data without
    /// the envelope, each at its longest.
    pub fcm_data_overhead_bytes: usize,
    /// `APNS_ENVELOPE_MAX_CHARS`: what APNs leaves for the envelope as
    /// base64url.
    pub apns_envelope_max_chars: usize,
    /// `FCM_ENVELOPE_MAX_CHARS`.
    pub fcm_envelope_max_chars: usize,
    /// `WEB_PUSH_ENVELOPE_MAX_CHARS`.
    pub web_push_envelope_max_chars: usize,
    /// `PUSH_ENVELOPE_MAX_CHARS`: the smallest of the three.
    pub envelope_max_chars: usize,
    /// `PUSH_ENVELOPE_MAX_BLOCKS`: padding blocks of the largest envelope
    /// that fits.
    pub envelope_max_blocks: usize,
    /// `PUSH_ENVELOPE_MAX_BYTES`: the largest envelope that fits.
    pub envelope_max_bytes: usize,
    /// Its length as base64url.
    pub envelope_max_bytes_as_base64url: usize,
    /// `PUSH_PAYLOAD_IN_ENVELOPE_MAX_BYTES`: the largest payload of such an
    /// envelope.
    pub payload_in_envelope_max_bytes: usize,
    /// `PUSH_PLAINTEXT_MAX_BYTES`: the largest message from a workstation,
    /// sealed without compression.
    pub plaintext_max_bytes: usize,
}

/// One body a phone reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyCase {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The text a phone is handed.
    pub json: String,
    /// The kind, as the text of `k`.
    pub kind: String,
    /// Whether this version knows the kind.
    pub kind_is_known: bool,
    /// `e`, or null when the push is about a message.
    pub event_id: Option<String>,
    /// `m`, or null when the push is about an event.
    pub message_id: Option<String>,
    /// `d`.
    pub device_id: String,
    /// `s`, as a number.
    pub seq: u64,
    /// `x`, as a number.
    pub expires_at_unix_ms: u64,
    /// The bytes of `c`, or null when the body has none.
    pub envelope_hex: Option<String>,
}

/// One text a phone must not use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The text.
    pub json: String,
    /// Always `push_body`.
    pub expected_error: String,
}

/// Whether an envelope of one length travels inside the push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FitCase {
    /// What the case shows.
    pub description: String,
    /// Length of the workstation's message, before signing.
    pub message_len: usize,
    /// Length of the payload: the 64-byte signature and the message.
    pub payload_len: usize,
    /// Length of the envelope, sealed without compression.
    pub envelope_len: usize,
    /// Whether a relay puts the envelope in `c`.
    pub in_push: bool,
    /// Length of the APNs payload with the envelope in it, every other
    /// member at its longest and an `aps` object of the largest size.
    pub longest_apns_payload_len: usize,
    /// Bytes of the keys and values of the FCM data with the envelope in
    /// it, every other member at its longest.
    pub longest_fcm_data_len: usize,
    /// Length of the Web Push plaintext with the envelope in it, every
    /// other member at its longest.
    pub longest_web_push_plaintext_len: usize,
}

/// What a relay sends for one body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCase {
    /// Short name.
    pub name: String,
    /// The event's urgency, from `event.send`.
    pub urgency: String,
    /// The body, as compact JSON.
    pub body: String,
    /// APNs.
    pub apns: Apns,
    /// FCM.
    pub fcm: Fcm,
    /// Web Push, or null: a push of this kind is not sent to a browser.
    pub web_push: Option<WebPush>,
}

/// The APNs request for a body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Apns {
    /// Header `apns-push-type`.
    pub push_type: String,
    /// Header `apns-priority`.
    pub priority: u8,
    /// Header `apns-expiration`: Unix seconds.
    pub expiration: u64,
    /// Header `apns-collapse-id`.
    pub collapse_id: String,
    /// The request body: the `aps` object and the push body's members.
    pub payload: String,
}

/// The FCM message for a body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fcm {
    /// The Android priority of the message.
    pub priority: String,
    /// The time to live, in seconds.
    pub ttl_seconds: u64,
    /// The `data` of the message. There is no `notification` part.
    pub data: BTreeMap<String, String>,
}

/// The Web Push request for a body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebPush {
    /// Header `TTL`, in seconds.
    pub ttl: u64,
    /// Header `Urgency`.
    pub urgency: String,
    /// Header `Topic`.
    pub topic: String,
    /// The text inside the RFC 8291 encryption.
    pub plaintext: String,
}

/// The clock of the `services` cases: 31 seconds after the example event
/// was issued.
pub const NOW: u64 = fixtures::DECIDED_AT;

/// A short stand-in for an envelope. The bodies here are about the layout
/// of a push; real envelopes are in `envelope.json`.
fn stand_in_envelope() -> Vec<u8> {
    fixtures::counting::<48>(0x40).to_vec()
}

fn urgency_name(urgency: Urgency) -> String {
    serde_json::to_value(urgency).expect("an urgency serialises").as_str().expect("an urgency is text").to_owned()
}

/// The example bodies, by name: an alert with its envelope, an alert
/// without, a silent update and a clearing.
pub fn example(name: &str) -> PushBody {
    let envelope = stand_in_envelope();
    let (kind, seq, envelope) = match name {
        "alert" => (PushKind::Alert, 4, Some(&envelope[..])),
        "alert_about_a_message" => {
            return PushBody::new(
                PushKind::Alert,
                PushSubject::Message(&fixtures::message_id()),
                &fixtures::device_id(),
                8,
                fixtures::EXPIRES_AT,
                Some(&envelope[..]),
            )
        }
        "alert_without_envelope" => (PushKind::Alert, 5, None),
        "background" => (PushKind::Background, 6, Some(&envelope[..])),
        "clear" => (PushKind::Clear, 7, None),
        other => panic!("no example body named {other}"),
    };
    PushBody::new(
        kind,
        PushSubject::Event(&fixtures::event_id()),
        &fixtures::device_id(),
        seq,
        fixtures::EXPIRES_AT,
        envelope,
    )
}

/// What a relay sends for `body` at `urgency`.
pub fn service_case(name: &str, body: &PushBody, urgency: Urgency) -> ServiceCase {
    let settings = service_settings(&body.kind, urgency);
    ServiceCase {
        name: name.into(),
        urgency: urgency_name(urgency),
        body: body.to_json(),
        apns: Apns {
            push_type: settings.apns_push_type.into(),
            priority: settings.apns_priority,
            expiration: apns_expiration(body),
            collapse_id: apns_collapse_id(body).into(),
            payload: apns_payload(body, urgency),
        },
        fcm: Fcm { priority: settings.fcm_priority.into(), ttl_seconds: ttl_seconds(body, NOW), data: fcm_data(body) },
        web_push: settings.web_push_urgency.map(|urgency| WebPush {
            ttl: ttl_seconds(body, NOW),
            urgency: urgency.into(),
            topic: web_push_topic(body.subject().expect("the body names an event or a message")),
            plaintext: web_push_body(body),
        }),
    }
}

/// The length of the APNs payload that carries an envelope of
/// `envelope_len` bytes when every other member is at its longest and the
/// `aps` object is as large as it may be.
pub fn longest_apns_payload_len(envelope_len: usize) -> usize {
    push::APNS_APS_NAME_BYTES
        + push::PUSH_APS_MAX_BYTES
        + push::PUSH_BODY_OVERHEAD_BYTES
        + push::base64url_len(envelope_len)
}

fn fit_case(description: &str, message_len: usize) -> FitCase {
    let payload_len = latch_proto::phone::MESSAGE_SIGNATURE_LEN + message_len;
    let blocks = (push::ENVELOPE_FRAME_PREFIX_LEN + payload_len).div_ceil(push::ENVELOPE_PAD_BLOCK);
    let envelope_len = push::envelope_len(blocks);
    FitCase {
        description: description.into(),
        message_len,
        payload_len,
        envelope_len,
        in_push: envelope_len <= push::PUSH_ENVELOPE_MAX_BYTES,
        longest_apns_payload_len: longest_apns_payload_len(envelope_len),
        longest_fcm_data_len: push::FCM_DATA_OVERHEAD_BYTES + push::base64url_len(envelope_len),
        longest_web_push_plaintext_len: push::PUSH_BODY_OVERHEAD_BYTES + push::base64url_len(envelope_len),
    }
}

/// Builds `vectors/push-body.json`.
pub fn generate() -> PushBodyFile {
    let case = |name: &str, description: &str, json: String| {
        let body = PushBody::from_json(json.as_bytes()).expect("the case is a body");
        BodyCase {
            name: name.into(),
            description: description.into(),
            json,
            kind: body.kind.as_wire().to_owned(),
            kind_is_known: !matches!(body.kind, PushKind::Unknown(_)),
            event_id: body.event_id,
            message_id: body.message_id,
            device_id: body.device_id,
            seq: body.seq,
            expires_at_unix_ms: body.expires_at_unix_ms,
            envelope_hex: body.envelope.map(hex::encode),
        }
    };
    let alert = example("alert");
    let value = |body: &PushBody| serde_json::to_value(body).expect("a body serialises");
    let text = |value: &serde_json::Value| serde_json::to_string(value).expect("JSON values serialise");
    let with = |name: &str, new: serde_json::Value| {
        let mut changed = value(&alert);
        changed[name] = new;
        text(&changed)
    };
    let without = |name: &str| {
        let mut changed = value(&alert);
        changed.as_object_mut().expect("a body is an object").remove(name);
        text(&changed)
    };

    let bodies = vec![
        case("alert", "A new event, with its envelope.", alert.to_json()),
        case(
            "alert_without_envelope",
            "A new event whose envelope did not fit: there is no `c`, and the phone fetches the delivery.",
            example("alert_without_envelope").to_json(),
        ),
        case("background", "A silent update.", example("background").to_json()),
        case("clear", "The event is over. This one carries no envelope.", example("clear").to_json()),
        case(
            "alert_about_a_message",
            "A push about a message of the workstation that is not an event: `m` in the place of `e`.",
            example("alert_about_a_message").to_json(),
        ),
        case(
            "unknown_kind",
            "A kind this version does not know. The body is read; the phone treats the push as a silent one.",
            with("k", "digest".into()),
        ),
        case(
            "unknown_member",
            "A member this version does not define is ignored.",
            with("later", "a value of a later version".into()),
        ),
        case(
            "whole_apns_payload",
            "The whole payload of an APNs push: the members sit next to `aps`, which the reader ignores.",
            apns_payload(&alert, Urgency::High),
        ),
        case(
            "largest_numbers",
            "`s` and `x` at the largest 64-bit value.",
            PushBody { seq: u64::MAX, expires_at_unix_ms: u64::MAX, ..example("clear") }.to_json(),
        ),
    ];

    let rejection = |name: &str, description: &str, json: String| BodyRejection {
        name: name.into(),
        description: description.into(),
        json,
        expected_error: "push_body".into(),
    };
    let rejections = vec![
        rejection("another_version", "`v` is not `1`: the layout is not this one.", with("v", "2".into())),
        rejection("version_as_number", "`v` is a number. Every member is a string.", with("v", 1.into())),
        rejection("no_version", "There is no `v`.", without("v")),
        rejection("no_kind", "There is no `k`.", without("k")),
        rejection("empty_kind", "`k` is empty.", with("k", "".into())),
        rejection("long_kind", "`k` is longer than 16 bytes.", with("k", "k".repeat(17).into())),
        rejection("no_event_and_no_message", "There is neither `e` nor `m`.", without("e")),
        rejection(
            "event_and_message",
            "There is both `e` and `m`. A push is about one of the two.",
            with("m", fixtures::message_id().into()),
        ),
        rejection("message_not_an_identifier", "`m` is not an identifier.", {
            let mut changed = value(&example("alert_about_a_message"));
            changed["m"] = "msg 4".into();
            text(&changed)
        }),
        rejection("event_not_an_identifier", "`e` is not an identifier.", with("e", "evt/4".into())),
        rejection("no_device", "There is no `d`.", without("d")),
        rejection("device_not_an_identifier", "`d` is not an identifier.", with("d", "..".into())),
        rejection("counter_as_number", "`s` is a JSON number.", with("s", 4.into())),
        rejection("counter_with_leading_zero", "`s` has a leading zero.", with("s", "04".into())),
        rejection("counter_too_large", "`s` is 2^64.", with("s", "18446744073709551616".into())),
        rejection("no_counter", "There is no `s`.", without("s")),
        rejection("expiry_with_a_sign", "`x` has a sign.", with("x", "+1800001800000".into())),
        rejection("expiry_with_a_fraction", "`x` has a fraction.", with("x", "1800001800000.0".into())),
        rejection("no_expiry", "There is no `x`.", without("x")),
        rejection("empty_envelope", "`c` is present and empty.", with("c", "".into())),
        rejection("padded_envelope", "`c` has base64 padding.", with("c", "QEFCQw==".into())),
        rejection("envelope_in_the_standard_alphabet", "`c` uses `+` and `/`.", with("c", "QEF+Q/8A".into())),
        rejection("not_an_object", "The text is a JSON array.", "[]".into()),
        rejection("not_json", "The text is not JSON.", "v=1&k=alert".into()),
    ];

    let limit = push::PUSH_PLAINTEXT_MAX_BYTES;
    let fit = vec![
        fit_case("A short message: one padding block.", 100),
        fit_case("A message of exactly the limit: the largest envelope that travels in a push.", limit),
        fit_case("One byte more: the envelope takes another block and is left out of the push.", limit + 1),
    ];

    let services = vec![
        service_case("alert_low", &alert, Urgency::Low),
        service_case("alert_normal", &alert, Urgency::Normal),
        service_case("alert_high", &alert, Urgency::High),
        service_case("alert_critical", &alert, Urgency::Critical),
        service_case("alert_without_envelope", &example("alert_without_envelope"), Urgency::High),
        service_case("background", &example("background"), Urgency::Normal),
        service_case("clear", &example("clear"), Urgency::Normal),
        service_case("alert_about_a_message", &example("alert_about_a_message"), Urgency::Normal),
    ];

    PushBodyFile {
        description: "The body of a push: the seven members a relay sends through APNs, FCM and Web Push, and what \
                      it sets next to them."
            .into(),
        notes: vec![
            "Every member of a body is a JSON string. `s` and `x` are plain decimal digits, in the one form of the \
             `Latch-Timestamp` header. `c` is base64url without padding."
                .into(),
            "The envelopes in `bodies` and `services` are short stand-ins, not real envelopes: these cases are \
             about the layout of a push. Real envelopes are in envelope.json."
                .into(),
            "A phone that cannot read a body does not fail: it asks the relay for its deliveries. \
             `expected_error` names the refusal of the reference reader, `PushBody::from_json`."
                .into(),
            "`limits.apns_payload_max_bytes` and `limits.fcm_data_max_bytes` are assumptions about Apple's and \
             Google's services, not measured facts, and the header names and values under `services` are what \
             this specification asks a relay to set. What each push service accepts was not checked. \
             `limits.web_push_plaintext_max_bytes` is the number of RFC 8291, section 4."
                .into(),
            "A browser gets pushes of kind `alert` only. Where `web_push` is null, a relay sends nothing to a \
             `web_push` registration."
                .into(),
            "In `services`, the time to live is counted from `now_unix_ms`.".into(),
        ],
        limits: Limits {
            apns_payload_max_bytes: push::APNS_PAYLOAD_MAX_BYTES,
            aps_max_bytes: push::PUSH_APS_MAX_BYTES,
            fcm_data_max_bytes: push::FCM_DATA_MAX_BYTES,
            web_push_plaintext_max_bytes: push::WEB_PUSH_PLAINTEXT_MAX_BYTES,
            body_overhead_bytes: push::PUSH_BODY_OVERHEAD_BYTES,
            fcm_data_overhead_bytes: push::FCM_DATA_OVERHEAD_BYTES,
            apns_envelope_max_chars: push::APNS_ENVELOPE_MAX_CHARS,
            fcm_envelope_max_chars: push::FCM_ENVELOPE_MAX_CHARS,
            web_push_envelope_max_chars: push::WEB_PUSH_ENVELOPE_MAX_CHARS,
            envelope_max_chars: push::PUSH_ENVELOPE_MAX_CHARS,
            envelope_max_blocks: push::PUSH_ENVELOPE_MAX_BLOCKS,
            envelope_max_bytes: push::PUSH_ENVELOPE_MAX_BYTES,
            envelope_max_bytes_as_base64url: push::base64url_len(push::PUSH_ENVELOPE_MAX_BYTES),
            payload_in_envelope_max_bytes: push::PUSH_PAYLOAD_IN_ENVELOPE_MAX_BYTES,
            plaintext_max_bytes: push::PUSH_PLAINTEXT_MAX_BYTES,
        },
        bodies,
        rejections,
        fit,
        now_unix_ms: NOW,
        services,
    }
}

/// Checks `vectors/push-body.json` against `latch-proto`.
pub fn verify(file: &PushBodyFile) -> Result<(), String> {
    let limits = &file.limits;
    let derived = [
        (limits.apns_payload_max_bytes, push::APNS_PAYLOAD_MAX_BYTES),
        (limits.aps_max_bytes, push::PUSH_APS_MAX_BYTES),
        (limits.fcm_data_max_bytes, push::FCM_DATA_MAX_BYTES),
        (limits.web_push_plaintext_max_bytes, push::WEB_PUSH_PLAINTEXT_MAX_BYTES),
        (limits.body_overhead_bytes, push::PUSH_BODY_OVERHEAD_BYTES),
        (limits.fcm_data_overhead_bytes, push::FCM_DATA_OVERHEAD_BYTES),
        (
            limits.apns_envelope_max_chars,
            limits.apns_payload_max_bytes - limits.aps_max_bytes - 7 - limits.body_overhead_bytes,
        ),
        (limits.fcm_envelope_max_chars, limits.fcm_data_max_bytes - limits.fcm_data_overhead_bytes),
        (limits.web_push_envelope_max_chars, limits.web_push_plaintext_max_bytes - limits.body_overhead_bytes),
        (
            limits.envelope_max_chars,
            limits.apns_envelope_max_chars.min(limits.fcm_envelope_max_chars).min(limits.web_push_envelope_max_chars),
        ),
        (limits.envelope_max_chars, push::PUSH_ENVELOPE_MAX_CHARS),
        (limits.envelope_max_blocks, push::PUSH_ENVELOPE_MAX_BLOCKS),
        (limits.envelope_max_bytes, push::PUSH_ENVELOPE_MAX_BYTES),
        (limits.envelope_max_bytes, 71 + 512 * limits.envelope_max_blocks),
        (limits.envelope_max_bytes_as_base64url, (limits.envelope_max_bytes * 4).div_ceil(3)),
        (limits.payload_in_envelope_max_bytes, 512 * limits.envelope_max_blocks - 5),
        (limits.plaintext_max_bytes, limits.payload_in_envelope_max_bytes - 64),
        (limits.plaintext_max_bytes, push::PUSH_PLAINTEXT_MAX_BYTES),
    ];
    for (index, (stated, expected)) in derived.iter().enumerate() {
        if stated != expected {
            return Err(format!("limits, check {index}: {stated}, expected {expected}"));
        }
    }
    if limits.envelope_max_bytes_as_base64url > limits.envelope_max_chars
        || (4 * (limits.envelope_max_bytes + 512)).div_ceil(3) <= limits.envelope_max_chars
    {
        return Err("limits: the largest envelope is not the largest that fits".into());
    }

    for case in &file.bodies {
        let body = PushBody::from_json(case.json.as_bytes()).map_err(|e| format!("{}: refused: {e}", case.name))?;
        let read = (
            body.kind.as_wire(),
            !matches!(body.kind, PushKind::Unknown(_)),
            &body.event_id,
            &body.message_id,
            &body.device_id,
            body.seq,
            body.expires_at_unix_ms,
            body.envelope.as_ref().map(hex::encode),
        );
        let stated = (
            case.kind.as_str(),
            case.kind_is_known,
            &case.event_id,
            &case.message_id,
            &case.device_id,
            case.seq,
            case.expires_at_unix_ms,
            case.envelope_hex.clone(),
        );
        if read != stated {
            return Err(format!("{}: read as {read:?}", case.name));
        }
        // Written again, it reads as the same body.
        if PushBody::from_json(body.to_json().as_bytes()).ok().as_ref() != Some(&body) {
            return Err(format!("{}: does not survive writing and reading", case.name));
        }
    }
    for rejection in &file.rejections {
        if PushBody::from_json(rejection.json.as_bytes()).is_ok() {
            return Err(format!("{}: read, but must be refused", rejection.name));
        }
        if rejection.expected_error != "push_body" {
            return Err(format!("{}: unknown expected_error", rejection.name));
        }
    }
    for case in &file.fit {
        if *case != fit_case(&case.description, case.message_len) {
            return Err(format!("fit, {:?}: the lengths do not follow from the message", case.description));
        }
        let envelope = vec![0u8; case.envelope_len];
        let body = PushBody::new(PushKind::Alert, PushSubject::Event("evt_1"), "dev_1", 1, 2, Some(&envelope));
        // An envelope is in the push exactly when it fits all three services.
        let fits = case.longest_apns_payload_len <= limits.apns_payload_max_bytes
            && case.longest_fcm_data_len <= limits.fcm_data_max_bytes
            && case.longest_web_push_plaintext_len <= limits.web_push_plaintext_max_bytes;
        if body.envelope.is_some() != case.in_push || case.in_push != fits {
            return Err(format!("fit, {:?}: in_push is wrong", case.description));
        }
    }
    if file.now_unix_ms != NOW {
        return Err("now_unix_ms changed".into());
    }
    for case in &file.services {
        let body = PushBody::from_json(case.body.as_bytes()).map_err(|e| format!("{}: {e}", case.name))?;
        let urgency: Urgency =
            serde_json::from_value(case.urgency.clone().into()).map_err(|e| format!("{}: urgency: {e}", case.name))?;
        if *case != service_case(&case.name, &body, urgency) {
            return Err(format!("{}: not what the reference functions give", case.name));
        }
        // Each service's form of the body reads back as the body.
        let from_data = serde_json::to_vec(&case.fcm.data).map_err(|e| e.to_string())?;
        let mut forms = vec![("apns", case.apns.payload.as_bytes()), ("fcm", &from_data[..])];
        if let Some(web_push) = &case.web_push {
            forms.push(("web_push", web_push.plaintext.as_bytes()));
            if web_push.topic.len() != 32 || web_push.plaintext.len() > limits.web_push_plaintext_max_bytes {
                return Err(format!("{}: over a limit of Web Push", case.name));
            }
        }
        for (service, text) in forms {
            if PushBody::from_json(text).ok().as_ref() != Some(&body) {
                return Err(format!("{}: the {service} form does not read back", case.name));
            }
        }
        // A browser gets alerts and nothing else.
        if case.web_push.is_some() != (body.kind == PushKind::Alert) {
            return Err(format!("{}: only an alert goes to a browser", case.name));
        }
        if case.apns.payload.len() > limits.apns_payload_max_bytes {
            return Err(format!("{}: over the limit of APNs", case.name));
        }
    }
    Ok(())
}
