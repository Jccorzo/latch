//! `vectors/push-registration.json`: the forms of a push registration, the
//! ones a relay refuses, and the rule that keeps a late request from
//! putting an old registration back.

use latch_proto::phone::{
    push_registration_order, validate_push_endpoint, PushRegistration, PushRegistrationOrder,
    LIVE_ACTIVITY_UPDATES_MAX, PUSH_APP_ID_MAX_BYTES, PUSH_ENDPOINT_MAX_BYTES, PUSH_TOKEN_MAX_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::vectors::signing::RefusedText;

/// Contents of `vectors/push-registration.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushFile {
    /// What the file holds.
    pub description: String,
    /// Things a reader must know to use the file.
    pub notes: Vec<String>,
    /// Bodies a relay MUST read.
    pub registrations: Vec<PushCase>,
    /// Bodies a relay MUST refuse.
    pub rejections: Vec<PushRejection>,
    /// Values of `endpoint` that are valid.
    pub endpoints: Vec<String>,
    /// Values of `endpoint` that MUST be refused.
    pub endpoint_rejections: Vec<RefusedText>,
    /// The order rule: what a relay does with a registration, given the one
    /// it holds.
    pub order: Vec<OrderCase>,
}

/// One registration a relay reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushCase {
    /// Short name.
    pub name: String,
    /// What the case shows.
    pub description: String,
    /// The body, as JSON text.
    pub json: String,
    /// The service it registers.
    pub service: String,
}

/// One body a relay refuses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRejection {
    /// Short name.
    pub name: String,
    /// What is wrong.
    pub description: String,
    /// The body, as JSON text.
    pub json: String,
    /// Always `push_registration`.
    pub expected_error: String,
}

/// One application of the order rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderCase {
    /// What the case shows.
    pub description: String,
    /// The `Latch-Timestamp` of the request that set the registration the
    /// relay holds. 0 for a registration that came with the pairing request,
    /// and for a device that has none.
    pub held_timestamp_unix_ms: u64,
    /// The registration the relay holds, as JSON text, when it holds one.
    pub held: Option<String>,
    /// The `Latch-Timestamp` of the request at hand.
    pub timestamp_unix_ms: u64,
    /// The body of the request at hand.
    pub registration: String,
    /// `newer` (replace, answer 204), `same` (change nothing, answer 204) or
    /// `stale` (change nothing, answer 410 `expired`).
    pub expected: String,
}

/// A fake `p256dh`: 65 bytes that start with `04`. Not a key anyone holds.
fn p256dh() -> String {
    latch_proto::encoding::b64_encode(&[&[0x04][..], &crate::fixtures::counting::<64>(0x10)].concat())
}

/// A fake `auth` secret: 16 bytes.
fn auth() -> String {
    latch_proto::encoding::b64_encode(&crate::fixtures::counting::<16>(0xa0))
}

const APP_ID: &str = "com.example.latch";

/// `count` Live Activities, each with a token of its own.
fn activities(count: usize) -> Vec<serde_json::Value> {
    (1..=count).map(|n| serde_json::json!({"activity_id": format!("act_{n}"), "token": format!("token-{n}")})).collect()
}

const ENDPOINT: &str = "https://push.example.net/wpush/v2/example-subscription-0123456789";

/// The example browser registration, as a JSON value.
pub fn web_push_example() -> serde_json::Value {
    serde_json::json!({
        "service": "web_push", "endpoint": ENDPOINT, "p256dh": p256dh(), "auth": auth(),
        "key_id": crate::fixtures::WEB_PUSH_KEY_ID
    })
}

fn order_name(order: PushRegistrationOrder) -> &'static str {
    match order {
        PushRegistrationOrder::Newer => "newer",
        PushRegistrationOrder::Same => "same",
        PushRegistrationOrder::Stale => "stale",
    }
}

/// Builds `vectors/push-registration.json`.
pub fn generate() -> PushFile {
    let text = |value: &serde_json::Value| serde_json::to_string(value).expect("JSON values serialise");
    let case = |name: &str, description: &str, value: serde_json::Value| PushCase {
        name: name.into(),
        description: description.into(),
        service: value["service"].as_str().expect("examples name a service").to_owned(),
        json: text(&value),
    };
    let registrations = vec![
        case(
            "apns",
            "Apple's push service, with every field.",
            serde_json::json!({
                "service": "apns", "token": "00".repeat(32), "app_id": APP_ID,
                "live_activity": {
                    "start_token": "11".repeat(32),
                    "updates": [{"activity_id": "example-activity-1", "token": "22".repeat(32)}]
                },
                "environment": "production"
            }),
        ),
        case(
            "apns_token_only",
            "Each field of apns may be left out.",
            serde_json::json!({"service": "apns", "token": "00".repeat(32)}),
        ),
        case(
            "apns_live_activity_start",
            "A device that shows no Live Activity: only the token that starts one.",
            serde_json::json!({
                "service": "apns", "token": "00".repeat(32), "app_id": APP_ID,
                "live_activity": {"start_token": "11".repeat(32)}
            }),
        ),
        case(
            "apns_most_live_activities",
            "As many Live Activities as a registration may name.",
            serde_json::json!({
                "service": "apns", "live_activity": {"updates": activities(LIVE_ACTIVITY_UPDATES_MAX)}
            }),
        ),
        case(
            "fcm",
            "Firebase Cloud Messaging.",
            serde_json::json!({"service": "fcm", "token": "example-fcm-registration-token", "app_id": APP_ID}),
        ),
        case(
            "fcm_longest",
            "The longest token and the longest app_id.",
            serde_json::json!({
                "service": "fcm", "token": "t".repeat(PUSH_TOKEN_MAX_BYTES),
                "app_id": "a".repeat(PUSH_APP_ID_MAX_BYTES)
            }),
        ),
        case("web_push", "A browser's push subscription.", web_push_example()),
        case(
            "web_push_with_query",
            "An endpoint may have a query.",
            serde_json::json!({
                "service": "web_push", "endpoint": "https://updates.push.example.org/wpush/v1/abc?c=1",
                "p256dh": p256dh(), "auth": auth(), "key_id": crate::fixtures::WEB_PUSH_KEY_ID
            }),
        ),
        case("none", "No push: the device polls.", serde_json::json!({"service": "none"})),
        case(
            "unknown_member",
            "A member this version does not know is ignored, as everywhere in the protocol.",
            serde_json::json!({"service": "fcm", "token": "example-fcm-registration-token", "added_later": 1}),
        ),
        case(
            "null_member",
            "A member whose value is null counts as left out.",
            serde_json::json!({"service": "fcm", "token": "example-fcm-registration-token", "endpoint": null}),
        ),
        case(
            "apns_card_without_tokens",
            "An app that wants the card and has no token yet: an empty object says so.",
            serde_json::json!({"service": "apns", "token": "00".repeat(32), "live_activity": {}}),
        ),
        case(
            "fcm_with_card",
            "An Android app that wants the card. It draws the card itself, so the object is empty.",
            serde_json::json!({"service": "fcm", "token": "example-fcm-registration-token", "live_activity": {}}),
        ),
        case(
            "null_live_activity",
            "The same inside live_activity: no token that starts one, and no activity on show. The app wants the \
             card.",
            serde_json::json!({
                "service": "apns", "token": "00".repeat(32), "live_activity": {"start_token": null, "updates": null}
            }),
        ),
    ];

    let web = |change: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
        let mut value = web_push_example();
        change(value.as_object_mut().expect("an object"));
        value
    };
    let b64 = |bytes: &[u8]| serde_json::Value::from(latch_proto::encoding::b64_encode(bytes));
    let reject = |name: &str, description: &str, value: serde_json::Value| PushRejection {
        name: name.into(),
        description: description.into(),
        json: text(&value),
        expected_error: "push_registration".into(),
    };
    let rejections = vec![
        reject("no_service", "No service is named.", serde_json::json!({"token": "t"})),
        reject(
            "unknown_service",
            "A service this version does not know. A relay cannot deliver to it.",
            serde_json::json!({"service": "carrier_pigeon", "token": "t"}),
        ),
        reject(
            "apns_with_endpoint",
            "A browser's field in an apns registration.",
            serde_json::json!({"service": "apns", "token": "t", "endpoint": ENDPOINT}),
        ),
        reject(
            "apns_with_keys",
            "A browser's keys in an apns registration.",
            serde_json::json!({"service": "apns", "token": "t", "p256dh": p256dh(), "auth": auth()}),
        ),
        reject(
            "fcm_with_environment",
            "An apns field in an fcm registration.",
            serde_json::json!({"service": "fcm", "token": "t", "environment": "production"}),
        ),
        reject(
            "fcm_with_live_activity",
            "A token in the live_activity of an fcm registration, where there is none.",
            serde_json::json!({"service": "fcm", "token": "t", "live_activity": {"start_token": "l"}}),
        ),
        reject(
            "apns_with_live_activity_token",
            "The field of version 0.1.0-alpha.1, which `live_activity` replaced. It is refused, not ignored: a \
             device that sends it would wait for Live Activities that never come.",
            serde_json::json!({"service": "apns", "token": "t", "live_activity_token": "l"}),
        ),
        reject(
            "fcm_with_key_id",
            "A browser's field in an fcm registration.",
            serde_json::json!({"service": "fcm", "token": "t", "key_id": crate::fixtures::WEB_PUSH_KEY_ID}),
        ),
        reject("empty_token", "A token of no characters.", serde_json::json!({"service": "fcm", "token": ""})),
        reject(
            "token_too_long",
            "One byte over the longest token (4096 bytes).",
            serde_json::json!({"service": "fcm", "token": "t".repeat(PUSH_TOKEN_MAX_BYTES + 1)}),
        ),
        reject(
            "token_with_space",
            "A token is printable ASCII without a space.",
            serde_json::json!({"service": "fcm", "token": "a b"}),
        ),
        reject(
            "token_with_line_break",
            "A line break in a token: it could end a header the relay writes it in.",
            serde_json::json!({"service": "apns", "token": "a\r\nb"}),
        ),
        reject(
            "token_outside_ascii",
            "A token with a character outside ASCII.",
            serde_json::json!({"service": "apns", "token": "t\u{e9}"}),
        ),
        reject(
            "empty_app_id",
            "An app_id of no characters.",
            serde_json::json!({"service": "apns", "token": "t", "app_id": ""}),
        ),
        reject(
            "app_id_too_long",
            "One byte over the longest app_id (155 bytes).",
            serde_json::json!({"service": "apns", "token": "t", "app_id": "a".repeat(PUSH_APP_ID_MAX_BYTES + 1)}),
        ),
        reject(
            "app_id_with_slash",
            "A character an app_id does not have.",
            serde_json::json!({"service": "fcm", "token": "t", "app_id": "com.example/latch"}),
        ),
        reject(
            "nine_live_activities",
            "More Live Activities than a registration may name.",
            serde_json::json!({
                "service": "apns", "live_activity": {"updates": activities(LIVE_ACTIVITY_UPDATES_MAX + 1)}
            }),
        ),
        reject(
            "live_activity_twice",
            "Two tokens for one Live Activity.",
            serde_json::json!({
                "service": "apns", "live_activity": {"updates": [
                    {"activity_id": "act_1", "token": "a"}, {"activity_id": "act_1", "token": "b"}
                ]}
            }),
        ),
        reject(
            "live_activity_without_token",
            "A Live Activity with no token to update it.",
            serde_json::json!({"service": "apns", "live_activity": {"updates": [{"activity_id": "act_1"}]}}),
        ),
        reject(
            "live_activity_bad_id",
            "An activity_id that is not an identifier.",
            serde_json::json!({
                "service": "apns", "live_activity": {"updates": [{"activity_id": "act/1", "token": "a"}]}
            }),
        ),
        reject(
            "fcm_with_endpoint",
            "A browser's field in an fcm registration.",
            serde_json::json!({"service": "fcm", "token": "t", "endpoint": ENDPOINT}),
        ),
        reject(
            "none_with_token",
            "A token with no service to use it.",
            serde_json::json!({"service": "none", "token": "t"}),
        ),
        reject(
            "web_push_with_token",
            "A token in a browser's registration.",
            web(&|v| {
                v.insert("token".into(), "t".into());
            }),
        ),
        reject(
            "web_push_with_environment",
            "An apns field in a browser's registration.",
            web(&|v| {
                v.insert("environment".into(), "sandbox".into());
            }),
        ),
        reject(
            "web_push_without_endpoint",
            "No endpoint.",
            web(&|v| {
                v.remove("endpoint");
            }),
        ),
        reject(
            "web_push_without_p256dh",
            "No key.",
            web(&|v| {
                v.remove("p256dh");
            }),
        ),
        reject(
            "web_push_without_auth",
            "No authentication secret.",
            web(&|v| {
                v.remove("auth");
            }),
        ),
        reject(
            "web_push_without_key_id",
            "The registration does not say for which of the relay's keys the subscription was made.",
            web(&|v| {
                v.remove("key_id");
            }),
        ),
        reject(
            "web_push_bad_key_id",
            "A key_id that is not an identifier.",
            web(&|v| {
                v.insert("key_id".into(), "a key".into());
            }),
        ),
        reject(
            "web_push_with_app_id",
            "An app's field in a browser's registration.",
            web(&|v| {
                v.insert("app_id".into(), APP_ID.into());
            }),
        ),
        reject(
            "web_push_http",
            "The endpoint is not https.",
            web(&|v| {
                v.insert("endpoint".into(), "http://push.example.net/x".into());
            }),
        ),
        reject(
            "web_push_address",
            "The endpoint's host is an address.",
            web(&|v| {
                v.insert("endpoint".into(), "https://169.254.169.254/x".into());
            }),
        ),
        reject(
            "p256dh_64_bytes",
            "The key is one byte short.",
            web(&|v| {
                v.insert("p256dh".into(), b64(&[&[4u8][..], &[7u8; 63]].concat()));
            }),
        ),
        reject(
            "p256dh_66_bytes",
            "The key is one byte long.",
            web(&|v| {
                v.insert("p256dh".into(), b64(&[&[4u8][..], &[7u8; 65]].concat()));
            }),
        ),
        reject(
            "p256dh_compressed",
            "The key is a compressed point (33 bytes).",
            web(&|v| {
                v.insert("p256dh".into(), b64(&[&[2u8][..], &[7u8; 32]].concat()));
            }),
        ),
        reject(
            "p256dh_wrong_first_byte",
            "65 bytes that do not start with 04.",
            web(&|v| {
                v.insert("p256dh".into(), b64(&[7u8; 65]));
            }),
        ),
        reject(
            "auth_15_bytes",
            "The secret is one byte short.",
            web(&|v| {
                v.insert("auth".into(), b64(&[9u8; 15]));
            }),
        ),
        reject(
            "auth_17_bytes",
            "The secret is one byte long.",
            web(&|v| {
                v.insert("auth".into(), b64(&[9u8; 17]));
            }),
        ),
        reject(
            "auth_padded",
            "Base64 with padding.",
            web(&|v| {
                v.insert("auth".into(), "CQkJCQkJCQkJCQkJCQkJCQ==".into());
            }),
        ),
        reject(
            "auth_standard_alphabet",
            "Base64 with + and /, not base64url.",
            web(&|v| {
                v.insert("auth".into(), "/+kJCQkJCQkJCQkJCQkJCQ".into());
            }),
        ),
        reject(
            "auth_spare_bits",
            "Base64url whose last character has bits that belong to no byte. One value has one spelling.",
            web(&|v| {
                let mut text = auth();
                let last = text.pop().expect("not empty");
                assert_eq!(last, 'w', "the example secret ends in the bits 110000");
                text.push('x');
                v.insert("auth".into(), text.into());
            }),
        ),
        reject(
            "auth_hex",
            "Hex, not base64url.",
            web(&|v| {
                v.insert("auth".into(), "09".repeat(16).into());
            }),
        ),
    ];

    let endpoints = vec![
        ENDPOINT.to_owned(),
        "https://updates.push.example.org/wpush/v1/abc?c=1".to_owned(),
        "https://a.b/c".to_owned(),
        "https://PUSH.Example.net/x".to_owned(),
    ];
    let refuse = |description: &str, text: &str| RefusedText { description: description.into(), text: text.into() };
    let endpoint_rejections = vec![
        refuse("Empty.", ""),
        refuse("No scheme.", "push.example.net/x"),
        refuse("Not https.", "http://push.example.net/x"),
        refuse("The scheme in upper case.", "HTTPS://push.example.net/x"),
        refuse("Another scheme.", "wss://push.example.net/x"),
        refuse("No host.", "https:///x"),
        refuse("A user name.", "https://user@push.example.net/x"),
        refuse("A port, even the default one.", "https://push.example.net:443/x"),
        refuse("Another port.", "https://push.example.net:8443/x"),
        refuse("A fragment.", "https://push.example.net/x#frag"),
        refuse("A name of this machine.", "https://localhost/x"),
        refuse("A name with one label.", "https://relay/x"),
        refuse("An IPv4 address.", "https://127.0.0.1/x"),
        refuse("A private IPv4 address.", "https://10.0.0.1/x"),
        refuse("A link-local IPv4 address.", "https://169.254.169.254/latest/meta-data"),
        refuse("An IPv6 address.", "https://[::1]/x"),
        refuse("A name that ends in a number, which some resolvers read as an address.", "https://1.2.3/x"),
        refuse("A name that ends in a hex number.", "https://push.example.0x7f/x"),
        refuse("A label that starts with a hyphen.", "https://-push.example.net/x"),
        refuse("An underscore in the host.", "https://push_1.example.net/x"),
        refuse("An empty label.", "https://push..example.net/x"),
        refuse("A character a URL does not hold raw.", "https://push.example.net/a|b"),
        refuse("A space.", "https://push.example.net/a b"),
        refuse("A character outside ASCII.", "https://push.example.net/\u{e9}"),
        refuse("A line break.", "https://push.example.net/x\n"),
        refuse(
            "One byte over the longest endpoint (2048 bytes).",
            &format!("https://push.example.net/{}", "a".repeat(PUSH_ENDPOINT_MAX_BYTES + 1 - 25)),
        ),
    ];

    let fcm = |token: &str| serde_json::json!({"service": "fcm", "token": token});
    let none = serde_json::json!({"service": "none"});
    let t = crate::fixtures::DECIDED_AT;
    let order_case = |description: &str,
                      held_timestamp_unix_ms: u64,
                      held: Option<&serde_json::Value>,
                      timestamp_unix_ms: u64,
                      registration: &serde_json::Value| {
        let parse = |value: &serde_json::Value| -> PushRegistration {
            serde_json::from_value(value.clone()).expect("order cases hold valid registrations")
        };
        let expected = push_registration_order(
            held_timestamp_unix_ms,
            held.map(parse).as_ref(),
            timestamp_unix_ms,
            &parse(registration),
        );
        OrderCase {
            description: description.into(),
            held_timestamp_unix_ms,
            held: held.map(text),
            timestamp_unix_ms,
            registration: text(registration),
            expected: order_name(expected).into(),
        }
    };
    let order = vec![
        order_case(
            "The first signed request after pairing replaces what the pairing request registered.",
            0,
            Some(&none),
            t,
            &fcm("first"),
        ),
        order_case("A device with no registration.", 0, None, t, &fcm("first")),
        order_case("A later request replaces an earlier one.", t, Some(&fcm("first")), t + 1, &web_push_example()),
        order_case(
            "A request that arrives late: the relay holds a registration from a later request.",
            t + 60_000,
            Some(&fcm("second")),
            t,
            &fcm("first"),
        ),
        order_case("One millisecond older is older.", t + 1, Some(&fcm("second")), t, &fcm("first")),
        order_case(
            "The same request again: nothing changes, and it is not an error.",
            t,
            Some(&fcm("first")),
            t,
            &fcm("first"),
        ),
        order_case(
            "Another registration under the same timestamp is not taken.",
            t,
            Some(&fcm("first")),
            t,
            &fcm("other"),
        ),
        order_case(
            "Push was turned off. An older request does not turn it on again.",
            t + 5_000,
            Some(&none),
            t,
            &fcm("first"),
        ),
        order_case("Turning push off again with the same request.", t + 5_000, Some(&none), t + 5_000, &none),
        order_case("A later request turns it on again.", t + 5_000, Some(&none), t + 5_001, &fcm("third")),
    ];

    PushFile {
        description: "Push registrations: the body of PUT /v1/devices/{device_id}/push-token and the push member of \
                      the pairing request (docs/protocol/05-phone-api.md)."
            .into(),
        notes: vec![
            "A registration is one JSON object. `service` says which form it is; a member that belongs to another \
             service is refused, not ignored."
                .into(),
            "`p256dh` is 65 bytes and `auth` is 16 bytes, both base64url without padding. The keys here are fake: \
             the `p256dh` values are not points anyone holds a key for."
                .into(),
            "`order` is the rule for a signed request. The registration in a pairing request has no timestamp and \
             counts as 0."
                .into(),
        ],
        registrations,
        rejections,
        endpoints,
        endpoint_rejections,
        order,
    }
}

/// Checks `vectors/push-registration.json` against `latch-proto`.
pub fn verify(file: &PushFile) -> Result<(), String> {
    let parse = |json: &str| serde_json::from_str::<PushRegistration>(json);
    for case in &file.registrations {
        let registration = parse(&case.json).map_err(|e| format!("{}: refused: {e}", case.name))?;
        let written = serde_json::to_value(&registration).map_err(|e| e.to_string())?;
        if written["service"] != case.service.as_str() {
            return Err(format!("{}: read as another service", case.name));
        }
        // Written again, it reads as the same registration.
        if serde_json::from_value::<PushRegistration>(written).ok().as_ref() != Some(&registration) {
            return Err(format!("{}: does not survive writing and reading", case.name));
        }
    }
    for rejection in &file.rejections {
        if parse(&rejection.json).is_ok() {
            return Err(format!("{}: read, but must be refused", rejection.name));
        }
        if rejection.expected_error != "push_registration" {
            return Err(format!("{}: unknown expected_error", rejection.name));
        }
    }
    for endpoint in &file.endpoints {
        validate_push_endpoint(endpoint).map_err(|e| format!("endpoint {endpoint:?}: {e}"))?;
    }
    for refused in &file.endpoint_rejections {
        if validate_push_endpoint(&refused.text).is_ok() {
            return Err(format!("endpoint {:?}: accepted, but must be refused", refused.text));
        }
    }
    for case in &file.order {
        let held = match &case.held {
            Some(json) => Some(parse(json).map_err(|e| format!("order: {e}"))?),
            None => None,
        };
        let registration = parse(&case.registration).map_err(|e| format!("order: {e}"))?;
        let order =
            push_registration_order(case.held_timestamp_unix_ms, held.as_ref(), case.timestamp_unix_ms, &registration);
        if order_name(order) != case.expected {
            return Err(format!("order, {:?}: {}, expected {}", case.description, order_name(order), case.expected));
        }
    }
    Ok(())
}
