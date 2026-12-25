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

use crate::card::CardEntry;
use crate::command::{CommandOutcome, CommandRefusal, SignedCommand};
use crate::decision::{DecisionRef, SignedDecision};
use crate::encoding::put_field;
use crate::event::Event;
use crate::ids::is_valid_id;
use crate::notice::SessionBrokenNotice;
use crate::relay::{DeliveryKind, ErrorCode, RelayDevice};
use crate::ProtoError;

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

/// A way to wake a device: the value of `service` in a
/// [`PushRegistration`]. A closed enumeration: a relay cannot deliver to a
/// service it does not know, so a registration that names one is refused.
// No `JsonSchema`: the names are in the schema of `PushRegistration`, one
// per form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushService {
    /// Apple's push service.
    Apns,
    /// Firebase Cloud Messaging.
    Fcm,
    /// The push service of a browser (RFC 8030).
    WebPush,
    /// No push service. The device polls. Used by the test phone.
    None,
}

/// Which of Apple's two push services a token belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PushEnvironment {
    Sandbox,
    Production,
}

/// Longest `endpoint` of a browser's push subscription, in bytes.
pub const PUSH_ENDPOINT_MAX_BYTES: usize = 2048;
/// Length of `p256dh`: a P-256 public key as an uncompressed point.
pub const WEB_PUSH_P256DH_LEN: usize = 65;
/// Length of `auth`, the authentication secret of a push subscription.
pub const WEB_PUSH_AUTH_LEN: usize = 16;
/// Longest token of a push service, in bytes. The services do not state a
/// length; this only bounds what a relay stores.
pub const PUSH_TOKEN_MAX_BYTES: usize = 4096;
/// Longest `app_id`, in bytes.
pub const PUSH_APP_ID_MAX_BYTES: usize = 155;
/// Most Live Activities a registration may hold update tokens for.
pub const LIVE_ACTIVITY_UPDATES_MAX: usize = 8;

/// Checks a token of a push service: 1 to [`PUSH_TOKEN_MAX_BYTES`] bytes of
/// printable ASCII without spaces. A token is opaque in every other way.
pub fn validate_push_token(token: &str) -> Result<(), ProtoError> {
    let fits = (1..=PUSH_TOKEN_MAX_BYTES).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic());
    fits.then_some(()).ok_or(ProtoError::PushRegistration("a token is 1 to 4096 bytes of printable ASCII"))
}

/// Checks an `app_id`: 1 to [`PUSH_APP_ID_MAX_BYTES`] characters from
/// `A-Z a-z 0-9 . - _`.
///
/// It is the name the push service knows the app by: the bundle identifier
/// on iOS, the application identifier on Android. A relay puts it in a
/// header for Apple's service, so nothing else is let through.
pub fn validate_push_app_id(app_id: &str) -> Result<(), ProtoError> {
    let fits = (1..=PUSH_APP_ID_MAX_BYTES).contains(&app_id.len())
        && app_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    fits.then_some(()).ok_or(ProtoError::PushRegistration("app_id is 1 to 155 characters from A-Z a-z 0-9 . - _"))
}

/// The tokens for the Live Activities of an iPhone app: the member
/// `live_activity` of an `apns` registration.
///
/// That the member is there says that the app wants the card
/// ([`crate::card`]), also when it holds no token: the app may be open and
/// about to start one. Like the rest of a registration it is the whole
/// state, not a change to it: an activity that is over is left out of the
/// next one, and an app whose user switched the card off leaves out the
/// member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LiveActivityTokens {
    /// The token that starts an activity while the app is not running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_token: Option<String>,
    /// The activities that are running, each with the token that updates
    /// it. At most [`LIVE_ACTIVITY_UPDATES_MAX`], and each activity once.
    #[serde(default, deserialize_with = "null_is_empty", skip_serializing_if = "Vec::is_empty")]
    pub updates: Vec<LiveActivityUpdate>,
}

/// One running Live Activity and the token that updates it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LiveActivityUpdate {
    /// The identifier the phone gives the activity, which passes
    /// [`crate::ids::is_valid_id`].
    pub activity_id: String,
    /// The token for updates of this activity.
    pub token: String,
}

/// Reads a list whose value `null` counts as left out.
fn null_is_empty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

impl LiveActivityTokens {
    /// True when there is no token at all.
    fn is_empty(&self) -> bool {
        self.start_token.is_none() && self.updates.is_empty()
    }

    fn check(&self) -> Result<(), ProtoError> {
        let err = ProtoError::PushRegistration;
        self.start_token.as_deref().map_or(Ok(()), validate_push_token)?;
        if self.updates.len() > LIVE_ACTIVITY_UPDATES_MAX {
            return Err(err("live_activity has more than 8 updates"));
        }
        for (index, update) in self.updates.iter().enumerate() {
            validate_push_token(&update.token)?;
            if !is_valid_id(&update.activity_id) {
                return Err(err("activity_id is not a valid identifier"));
            }
            if self.updates[..index].iter().any(|earlier| earlier.activity_id == update.activity_id) {
                return Err(err("live_activity names an activity twice"));
            }
        }
        Ok(())
    }
}

/// How the relay reaches a device: one service, with that service's fields
/// and no others.
///
/// On the wire it is one JSON object. `service` says which form it is, and
/// the other members are the fields of that form:
///
/// - `apns`: `token`, `app_id`, `live_activity`, `environment`, each
///   optional;
/// - `fcm`: `token`, `app_id`, `live_activity`, each optional;
/// - `web_push`: `endpoint`, `p256dh`, `auth`, `key_id`, all required;
/// - `none`: nothing.
///
/// A field of another service is refused, not ignored, so that a
/// registration never means two things. `live_activity_token`, which
/// version 0.1.0-alpha.1 had, is refused too: ignoring it would leave a
/// phone waiting for updates that never come. Reading one from JSON applies
/// [`PushRegistration::check`]; a value built in code must be checked by
/// its maker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PushFields", into = "PushFields")]
pub enum PushRegistration {
    /// Apple's push service.
    Apns {
        /// The device token, for alerts and background pushes.
        token: Option<String>,
        /// The app the tokens belong to: its bundle identifier. Without
        /// one, the relay uses the app it is set up for.
        app_id: Option<String>,
        /// Present when the app wants the card: the tokens for its Live
        /// Activities, which may be none.
        live_activity: Option<LiveActivityTokens>,
        /// Which of Apple's two services the tokens belong to.
        environment: Option<PushEnvironment>,
    },
    /// Firebase Cloud Messaging.
    Fcm {
        /// The registration token.
        token: Option<String>,
        /// The app the token belongs to: its application identifier.
        /// Without one, the relay uses the app it is set up for.
        app_id: Option<String>,
        /// Whether the app wants the card. The app draws it itself, so
        /// there is no token: on the wire it is the empty object `{}`, and
        /// left out when the app does not want the card.
        live_activity: bool,
    },
    /// A browser's push subscription (RFC 8030, RFC 8291).
    WebPush {
        /// The subscription's `endpoint`: where the relay sends a push. See
        /// [`validate_push_endpoint`].
        endpoint: String,
        /// The subscription's `p256dh` key: [`WEB_PUSH_P256DH_LEN`] bytes.
        p256dh: Vec<u8>,
        /// The subscription's `auth` secret: [`WEB_PUSH_AUTH_LEN`] bytes.
        auth: Vec<u8>,
        /// The [`WebPushKey::key_id`] of the relay key the subscription was
        /// made with. A push service takes pushes for a subscription only
        /// from the holder of that key.
        key_id: String,
    },
    /// No push. The device polls.
    None,
}

impl PushRegistration {
    /// The service of this registration.
    pub fn service(&self) -> PushService {
        match self {
            PushRegistration::Apns { .. } => PushService::Apns,
            PushRegistration::Fcm { .. } => PushService::Fcm,
            PushRegistration::WebPush { .. } => PushService::WebPush,
            PushRegistration::None => PushService::None,
        }
    }

    /// Whether the device wants the card ([`crate::card`]).
    pub fn wants_live_activity(&self) -> bool {
        match self {
            PushRegistration::Apns { live_activity, .. } => live_activity.is_some(),
            PushRegistration::Fcm { live_activity, .. } => *live_activity,
            PushRegistration::WebPush { .. } | PushRegistration::None => false,
        }
    }

    /// Checks the values. The form itself cannot be wrong: the type has no
    /// place for a field of another service.
    ///
    /// For `apns` and `fcm`: every token passes [`validate_push_token`],
    /// `app_id` passes [`validate_push_app_id`], and `live_activity` holds
    /// at most [`LIVE_ACTIVITY_UPDATES_MAX`] activities, each once and with
    /// a valid identifier.
    ///
    /// For `web_push`: `endpoint` passes [`validate_push_endpoint`],
    /// `p256dh` is 65 bytes that start with `0x04`, `auth` is 16 bytes and
    /// `key_id` is a valid identifier. Whether `p256dh` is a point on the
    /// curve is not checked here; the relay learns that when it encrypts a
    /// push for it.
    pub fn check(&self) -> Result<(), ProtoError> {
        let err = ProtoError::PushRegistration;
        match self {
            PushRegistration::Apns { token, app_id, live_activity, environment: _ } => {
                token.as_deref().map_or(Ok(()), validate_push_token)?;
                app_id.as_deref().map_or(Ok(()), validate_push_app_id)?;
                live_activity.as_ref().map_or(Ok(()), LiveActivityTokens::check)
            }
            PushRegistration::Fcm { token, app_id, live_activity: _ } => {
                token.as_deref().map_or(Ok(()), validate_push_token)?;
                app_id.as_deref().map_or(Ok(()), validate_push_app_id)
            }
            PushRegistration::WebPush { endpoint, p256dh, auth, key_id } => {
                validate_push_endpoint(endpoint)?;
                if p256dh.len() != WEB_PUSH_P256DH_LEN || p256dh[0] != 0x04 {
                    return Err(err("p256dh is not a 65-byte uncompressed P-256 point"));
                }
                if auth.len() != WEB_PUSH_AUTH_LEN {
                    return Err(err("auth is not 16 bytes"));
                }
                if !is_valid_id(key_id) {
                    return Err(err("key_id is not a valid identifier"));
                }
                Ok(())
            }
            PushRegistration::None => Ok(()),
        }
    }

    /// Whether a relay whose current Web Push key is `relay_key_id` can send
    /// to this registration. Only a `web_push` registration depends on the
    /// key; `None` is a relay that has none and sends no pushes to
    /// browsers.
    ///
    /// A relay answers 404 `not_found` when this is false, and stores
    /// nothing. The web app then reads the key again, subscribes with it and
    /// registers the new subscription.
    pub fn fits_web_push_key(&self, relay_key_id: Option<&str>) -> bool {
        match self {
            PushRegistration::WebPush { key_id, .. } => relay_key_id == Some(key_id),
            _ => true,
        }
    }
}

/// The key a relay signs its pushes to browsers with (RFC 8292): the answer
/// to `GET /v1/push/web-key`.
///
/// A web app gives `public_key` to the browser as `applicationServerKey`
/// when it subscribes, and sends `key_id` with the subscription. A relay
/// that changes its key gives the new one a new `key_id`, so that comparing
/// the two texts tells a web app that its subscription is of no use any
/// more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "WebPushKeyFields")]
pub struct WebPushKey {
    /// The relay's name for the key, which passes
    /// [`crate::ids::is_valid_id`]. Opaque: it says nothing about the key.
    pub key_id: String,
    /// The public key: [`WEB_PUSH_P256DH_LEN`] bytes, an uncompressed P-256
    /// point, base64url without padding.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub public_key: Vec<u8>,
}

// A `WebPushKey` on the wire, before it is checked. The text below is the
// schema's description.
/// The key a relay signs its pushes to browsers with.
#[derive(Deserialize, JsonSchema)]
#[schemars(rename = "WebPushKey")]
struct WebPushKeyFields {
    /// The relay's name for the key: a valid identifier, and opaque.
    key_id: String,
    /// An uncompressed P-256 point, 65 bytes, base64url without padding.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    public_key: Vec<u8>,
}

impl TryFrom<WebPushKeyFields> for WebPushKey {
    type Error = ProtoError;

    fn try_from(f: WebPushKeyFields) -> Result<Self, ProtoError> {
        WebPushKey::new(f.key_id, f.public_key)
    }
}

impl WebPushKey {
    /// Makes one, checked: `key_id` is a valid identifier and `public_key`
    /// is 65 bytes that start with `0x04`. Whether it is a point on the
    /// curve is not checked here; the browser does that.
    pub fn new(key_id: String, public_key: Vec<u8>) -> Result<Self, ProtoError> {
        let err = ProtoError::WebPushKey;
        if !is_valid_id(&key_id) {
            return Err(err("key_id is not a valid identifier"));
        }
        if public_key.len() != WEB_PUSH_P256DH_LEN || public_key[0] != 0x04 {
            return Err(err("public_key is not a 65-byte uncompressed P-256 point"));
        }
        Ok(WebPushKey { key_id, public_key })
    }
}

/// Checks the `endpoint` of a browser's push subscription.
///
/// The relay sends requests to this address, and a device chooses it, so the
/// rule is narrow:
///
/// - at most [`PUSH_ENDPOINT_MAX_BYTES`] bytes of printable ASCII;
/// - `https://`, in lower case, and no other scheme;
/// - the host is a DNS name with at least two labels: not an IP address in
///   either form, and not a single name such as `localhost`;
/// - no port, no user name or password, no fragment.
///
/// This does not make an address safe to call. A relay still decides which
/// hosts it sends to (`docs/protocol/05-phone-api.md`).
pub fn validate_push_endpoint(endpoint: &str) -> Result<(), ProtoError> {
    use crate::url::UrlError;
    let err = ProtoError::PushRegistration;
    if endpoint.len() > PUSH_ENDPOINT_MAX_BYTES {
        return Err(err("endpoint is too long"));
    }
    let url = crate::url::parse(endpoint, &["https"]).map_err(|e| {
        err(match e {
            UrlError::Scheme => "endpoint must be an https URL",
            UrlError::Characters => "endpoint has a character a URL may not hold",
            UrlError::UserInfo => "endpoint must not have a user name or password",
            UrlError::Host => "endpoint has no usable host",
            UrlError::Port => "endpoint must not name a port",
        })
    })?;
    if url.port.is_some() {
        return Err(err("endpoint must not name a port"));
    }
    if url.has_fragment {
        return Err(err("endpoint must not have a fragment"));
    }
    let is_address = url.host.starts_with('[') || url.host.parse::<std::net::Ipv4Addr>().is_ok();
    // A name whose last label is all digits is read as an address by some
    // resolvers, whatever its other labels are.
    let numeric_end = url.host.rsplit('.').next().is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()));
    if is_address || numeric_end || url.loopback || !url.host.contains('.') {
        return Err(err("endpoint host must be a DNS name, not an address or a local name"));
    }
    Ok(())
}

/// The members of a [`PushRegistration`] as they are on the wire, before
/// the form is checked.
#[derive(Serialize, Deserialize)]
struct PushFields {
    service: PushService,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live_activity: Option<LiveActivityTokens>,
    /// Read only to be refused.
    #[serde(default, skip_serializing)]
    live_activity_token: Option<serde::de::IgnoredAny>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    environment: Option<PushEnvironment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p256dh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
}

impl TryFrom<PushFields> for PushRegistration {
    type Error = ProtoError;

    fn try_from(f: PushFields) -> Result<Self, ProtoError> {
        let err = ProtoError::PushRegistration;
        if f.live_activity_token.is_some() {
            return Err(err("live_activity_token is not used any more: see live_activity"));
        }
        let browser_field = f.endpoint.is_some() || f.p256dh.is_some() || f.auth.is_some() || f.key_id.is_some();
        let app_field = f.token.is_some() || f.app_id.is_some();
        let card = f.live_activity.is_some();
        let registration = match f.service {
            PushService::Apns if browser_field => {
                return Err(err("an apns registration takes token, app_id, live_activity and environment only"))
            }
            PushService::Apns => PushRegistration::Apns {
                token: f.token,
                app_id: f.app_id,
                live_activity: f.live_activity,
                environment: f.environment,
            },
            PushService::Fcm if browser_field || f.environment.is_some() => {
                return Err(err("an fcm registration takes token, app_id and live_activity only"))
            }
            PushService::Fcm if f.live_activity.is_some_and(|tokens| !tokens.is_empty()) => {
                return Err(err("live_activity of an fcm registration holds no token"))
            }
            PushService::Fcm => PushRegistration::Fcm { token: f.token, app_id: f.app_id, live_activity: card },
            PushService::WebPush if app_field || card || f.environment.is_some() => {
                return Err(err("a web_push registration takes endpoint, p256dh, auth and key_id only"))
            }
            PushService::WebPush => {
                let key = |text: Option<String>, missing| {
                    let text = text.ok_or(err(missing))?;
                    crate::encoding::b64_decode(&text).map_err(|_| err("p256dh and auth are base64url without padding"))
                };
                PushRegistration::WebPush {
                    endpoint: f.endpoint.ok_or(err("a web_push registration needs endpoint"))?,
                    p256dh: key(f.p256dh, "a web_push registration needs p256dh")?,
                    auth: key(f.auth, "a web_push registration needs auth")?,
                    key_id: f.key_id.ok_or(err("a web_push registration needs key_id"))?,
                }
            }
            PushService::None if app_field || browser_field || card || f.environment.is_some() => {
                return Err(err("a registration with service none takes no other field"))
            }
            PushService::None => PushRegistration::None,
        };
        registration.check()?;
        Ok(registration)
    }
}

impl From<PushRegistration> for PushFields {
    fn from(registration: PushRegistration) -> Self {
        let mut fields = PushFields {
            service: registration.service(),
            token: None,
            app_id: None,
            live_activity: None,
            live_activity_token: None,
            environment: None,
            endpoint: None,
            p256dh: None,
            auth: None,
            key_id: None,
        };
        match registration {
            PushRegistration::Apns { token, app_id, live_activity, environment } => {
                fields.token = token;
                fields.app_id = app_id;
                fields.live_activity = live_activity;
                fields.environment = environment;
            }
            PushRegistration::Fcm { token, app_id, live_activity } => {
                fields.token = token;
                fields.app_id = app_id;
                fields.live_activity = live_activity.then(LiveActivityTokens::default);
            }
            PushRegistration::WebPush { endpoint, p256dh, auth, key_id } => {
                fields.key_id = Some(key_id);
                fields.endpoint = Some(endpoint);
                fields.p256dh = Some(crate::encoding::b64_encode(&p256dh));
                fields.auth = Some(crate::encoding::b64_encode(&auth));
            }
            PushRegistration::None => {}
        }
        fields
    }
}

// The JSON forms of a `PushRegistration`, for the schema only. The text
// below is the schema's description.
/// How the relay reaches a device: one object per service, told apart by
/// `service`. A member that belongs to another service is refused.
#[allow(dead_code)]
#[derive(JsonSchema)]
#[serde(tag = "service", rename_all = "snake_case")]
#[schemars(rename = "PushRegistration")]
enum PushRegistrationForms {
    Apns {
        /// 1 to 4096 bytes of printable ASCII.
        token: Option<String>,
        /// The app's bundle identifier: 1 to 155 characters from
        /// `A-Z a-z 0-9 . - _`.
        app_id: Option<String>,
        /// Present when the app wants the card, also without any token.
        live_activity: Option<LiveActivityTokens>,
        environment: Option<PushEnvironment>,
    },
    Fcm {
        /// 1 to 4096 bytes of printable ASCII.
        token: Option<String>,
        /// The app's application identifier: 1 to 155 characters from
        /// `A-Z a-z 0-9 . - _`.
        app_id: Option<String>,
        /// Present when the app wants the card. An object without members:
        /// this service has no tokens for it.
        live_activity: Option<NoTokens>,
    },
    WebPush {
        /// An https URL.
        endpoint: String,
        /// 65 bytes, base64url without padding.
        p256dh: String,
        /// 16 bytes, base64url without padding.
        auth: String,
        /// The `key_id` of the relay key the subscription was made with.
        key_id: String,
    },
    None,
}

/// An object without members.
#[allow(dead_code)]
#[derive(JsonSchema)]
struct NoTokens {}

impl JsonSchema for PushRegistration {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        PushRegistrationForms::schema_name()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        PushRegistrationForms::json_schema(generator)
    }
}

/// What a relay does with a push registration that came in a signed
/// request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushRegistrationOrder {
    /// The request is newer than the registration the relay holds: the new
    /// one replaces it. Answer 204.
    Newer,
    /// The request is the one that set the registration the relay holds,
    /// sent again. Nothing changes. Answer 204.
    Same,
    /// The relay holds a registration from a later request, or from another
    /// request with the same timestamp. Nothing changes. Answer 410
    /// `expired`.
    Stale,
}

/// Decides whether a push registration replaces the one a relay holds, so
/// that a request that arrives late cannot put an old registration back.
///
/// A relay keeps, with a device's registration, the `Latch-Timestamp` of
/// the signed request that set it. `held_timestamp_unix_ms` is that value;
/// it is 0 for a registration that came with the pairing request, and for a
/// device that has none. `timestamp_unix_ms` is the timestamp of the
/// request at hand, after its signature was verified.
pub fn push_registration_order(
    held_timestamp_unix_ms: u64,
    held: Option<&PushRegistration>,
    timestamp_unix_ms: u64,
    registration: &PushRegistration,
) -> PushRegistrationOrder {
    if timestamp_unix_ms > held_timestamp_unix_ms {
        PushRegistrationOrder::Newer
    } else if timestamp_unix_ms == held_timestamp_unix_ms && held == Some(registration) {
        PushRegistrationOrder::Same
    } else {
        PushRegistrationOrder::Stale
    }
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

/// What an entry of the events answer is.
///
/// An open enumeration: a phone skips an entry of a type it does not know,
/// and still counts its `seq` as read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    /// An event. An entry without `type` is one.
    #[default]
    Event,
    /// An envelope that is not an event: the workstation sent it with
    /// `message.send`.
    Message,
    /// An event is over. The entry may carry the result for this device.
    Resolved,
    /// A type this version does not know.
    #[serde(untagged)]
    Unknown(String),
}

impl EntryType {
    /// Every type this version knows.
    pub const ALL: [EntryType; 3] = [EntryType::Event, EntryType::Message, EntryType::Resolved];

    fn is_event(&self) -> bool {
        *self == EntryType::Event
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

/// One entry of [`DeviceEventsResponse`]: an event waiting for a device, a
/// message that is not an event, or the word that an event is over. An
/// entry with an event is also the whole answer to
/// `GET /v1/events/{event_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QueuedEvent {
    /// The relay's delivery counter for this device, starting at 1. It is not
    /// the envelope's sequence number.
    pub seq: u64,
    /// What the entry is. Left out for an event.
    #[serde(rename = "type", default, skip_serializing_if = "EntryType::is_event")]
    pub entry: EntryType,
    /// The event, or the event that is over. Left out for a message.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    /// The message's identifier, for a message only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// How the relay announced the entry. `background` for an entry that
    /// was not announced as an alert.
    pub kind: DeliveryKind,
    /// When the relay drops the entry.
    pub expires_at_unix_ms: u64,
    /// The envelope. Left out for an event that is over when the
    /// workstation gave no result for this device.
    #[serde(default, with = "crate::encoding::b64", skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Option<String>")]
    pub ciphertext: Vec<u8>,
}

/// Response of `GET /v1/devices/{device_id}/events?after={seq}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceEventsResponse {
    /// One page of entries, in rising order of `seq`, from the first after
    /// `after`.
    pub events: Vec<QueuedEvent>,
    /// True when the relay holds more than this answer has room for. The
    /// phone asks again at once, with the last `seq` it was given. False
    /// when absent.
    #[serde(default, skip_serializing_if = "is_false")]
    pub more: bool,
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
    /// The newest state of the workstation for the card, sealed for this
    /// device, in its full form. Left out when the relay holds none: the
    /// device does not want the card, or the workstation has said that none
    /// is needed. A phone that gets no state here takes this workstation off
    /// its card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_activity: Option<CardEntry>,
}

/// Body of `POST /v1/devices/{device_id}/session-broken`: the phone tells
/// the workstation that it cannot use the session the workstation's
/// envelopes name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionBrokenRequest {
    pub notice: SessionBrokenNotice,
}

/// Why a workstation did not accept a decision.
///
/// An open enumeration: a phone that meets a reason it does not know shows
/// the decision as refused without saying why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
    /// The decision says it was made more than [`MAX_CLOCK_SKEW_MS`] before
    /// the event was issued. The device's clock is behind the
    /// workstation's by more than the allowance.
    DecidedBeforeIssued,
    /// The decision passed every check, and a rule on the workstation
    /// denies the action with the arguments the phone edited. The event is
    /// over: the action was denied.
    DeniedByPolicy,
    /// The relay did not send everything it announced after the workstation
    /// logged in. A stop that is newer than the decision may be missing, so
    /// the decision, which lets the action run, was not carried out.
    BacklogUnfinished,
    /// A value this version does not know, kept as it was read.
    #[serde(untagged)]
    Unknown(String),
}

impl RefusalReason {
    /// The reasons `latch_crypto::decision::check` gives, in the order its
    /// checks run. There is a test vector for each.
    pub const CHECKS: [RefusalReason; 12] = [
        RefusalReason::WrongTarget,
        RefusalReason::BadSignature,
        RefusalReason::ActionChanged,
        RefusalReason::FilesChanged,
        RefusalReason::Expired,
        RefusalReason::DecidedBeforeIssued,
        RefusalReason::NotAccepted,
        RefusalReason::PresenceRequired,
        RefusalReason::Incomplete,
        RefusalReason::UnexpectedField,
        RefusalReason::InvalidGrant,
        RefusalReason::InvalidComments,
    ];

    /// Every reason this version knows.
    pub const ALL: [RefusalReason; 14] = [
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
        RefusalReason::DecidedBeforeIssued,
        RefusalReason::DeniedByPolicy,
        RefusalReason::BacklogUnfinished,
    ];

    /// The name on the wire, which is also the name the vector files use.
    pub fn as_wire(&self) -> &str {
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
            RefusalReason::DecidedBeforeIssued => "decided_before_issued",
            RefusalReason::DeniedByPolicy => "denied_by_policy",
            RefusalReason::BacklogUnfinished => "backlog_unfinished",
            RefusalReason::Unknown(text) => text,
        }
    }
}

/// What became of a decision, or of an event, as one device is told it in a
/// [`WorkstationMessage::DecisionResult`]. An open enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    /// The decision this device sent passed every check and was carried
    /// out.
    Accepted,
    /// The decision this device sent was not carried out. `reason` says
    /// why.
    Refused,
    /// The decision this device sent came for an event that was not
    /// waiting: it had its answer, it had ended, or the workstation no
    /// longer knows it. The decision was not looked at further.
    TooLate,
    /// The event is over, and no decision of this device ended it.
    Resolved,
    /// A value this version does not know, kept as it was read.
    #[serde(untagged)]
    Unknown(String),
}

impl DecisionOutcome {
    /// Every outcome this version knows.
    pub const ALL: [DecisionOutcome; 4] =
        [DecisionOutcome::Accepted, DecisionOutcome::Refused, DecisionOutcome::TooLate, DecisionOutcome::Resolved];
}

/// Who or what ended an event, as a device is told it in a
/// [`WorkstationMessage::DecisionResult`]. An open enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EndedBy {
    /// A decision of the device that reads the message, or its command to
    /// stop the agent.
    ThisDevice,
    /// A decision or a stop of another device paired with the workstation.
    OtherDevice,
    /// The user answered on the workstation itself.
    Workstation,
    /// A rule on the workstation.
    Policy,
    /// Nobody answered before the event's time ran out.
    Timeout,
    /// The request was taken back, or could no longer be answered: the
    /// agent got its answer some other way, the program that asked went
    /// away, or the workstation stopped. Nobody decided.
    Withdrawn,
    /// A value this version does not know, kept as it was read.
    #[serde(untagged)]
    Unknown(String),
}

impl EndedBy {
    /// Every value this version knows.
    pub const ALL: [EndedBy; 6] = [
        EndedBy::ThisDevice,
        EndedBy::OtherDevice,
        EndedBy::Workstation,
        EndedBy::Policy,
        EndedBy::Timeout,
        EndedBy::Withdrawn,
    ];
}

/// Body of `POST /v1/events/{event_id}/decision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DecisionRequest {
    /// An envelope holding a [`PhoneMessage`], base64url.
    #[serde(with = "crate::encoding::b64")]
    #[schemars(with = "String")]
    pub ciphertext: Vec<u8>,
}

/// Body of `POST /v1/devices/{device_id}/messages`: a message from a phone
/// that answers no event.
///
/// The relay stores it, passes it to the workstation and answers 204. That
/// says the relay holds the message, not that the workstation has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MessageRequest {
    /// Chosen by the phone. The same request sent again is stored once.
    pub message_id: String,
    /// When the relay drops the message: for a command, the command's own
    /// `expires_at_unix_ms`. Not later than
    /// [`crate::relay::MAX_MESSAGE_LIFETIME_MS`] from now.
    pub expires_at_unix_ms: u64,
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
    /// The result of a decision, or the end of an event.
    ///
    /// A workstation sends it in two cases. When an event is over, every
    /// device the event was sent to gets one, so that each can clear the
    /// event and say how it ended. And when a decision was not carried out,
    /// the device that sent it gets one, alone.
    DecisionResult {
        /// The event.
        event_id: String,
        /// What became of this device's decision, or of the event.
        outcome: DecisionOutcome,
        /// Why, for `refused`. Absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<RefusalReason>,
        /// Whether the event is over. While it is not, the phone may send
        /// another decision. A phone goes by this field and not by
        /// `outcome`: an accepted decision need not end an event.
        event_over: bool,
        /// Who or what ended the event. Absent while the event is not over,
        /// and when the workstation does not know.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decided_by: Option<EndedBy>,
        /// The decision of this device that `outcome` speaks of. Present
        /// for `accepted`, `refused` and `too_late`, absent for `resolved`.
        /// It says what the workstation carried out or refused, whatever
        /// the user tapped last.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        about: Option<DecisionRef>,
    },
    /// The result of a command, for the device that sent it.
    ///
    /// A command that was kept gets a second result when the agent asks its
    /// next question. The newest result counts: `stopped` and `told` are
    /// final, and a `kept` that arrives after one of them is old.
    CommandResult {
        /// The command.
        command_id: String,
        /// What became of it.
        outcome: CommandOutcome,
        /// Why, for `refused`. Absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<CommandRefusal>,
        /// For `kept`: until when the command waits for the agent's next
        /// question, by the workstation's clock. Absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until_unix_ms: Option<u64>,
    },
    /// A message of a type this version does not know. The phone ignores
    /// it, or says that the app is older than the workstation. The session
    /// has advanced all the same: the envelope was opened.
    #[serde(untagged)]
    Unknown(UnknownWorkstationMessage),
}

/// The `type` values of [`WorkstationMessage`] this version knows.
pub const WORKSTATION_MESSAGE_TYPES: [&str; 4] = ["paired", "event", "decision_result", "command_result"];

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
    /// A command that answers no event: stop an agent
    /// ([`crate::command`]).
    Command {
        command: Box<SignedCommand>,
    },
    /// A message of a type this version does not know. The workstation
    /// ignores it and notes it in its log. The session has advanced all the
    /// same: the envelope was opened.
    ///
    /// A `decision` or a `command` this version cannot read is not this
    /// case: it is an error, and the workstation does not act on it.
    #[serde(untagged)]
    Unknown(UnknownPhoneMessage),
}

/// The `type` values of [`PhoneMessage`] this version knows.
pub const PHONE_MESSAGE_TYPES: [&str; 2] = ["decision", "command"];

crate::unknown::unknown_typed!(
    /// A message from a phone whose `type` this version does not know.
    UnknownPhoneMessage,
    PHONE_MESSAGE_TYPES
);

#[cfg(test)]
mod tests {
    use crate::decision::DecisionKind;

    use super::*;

    fn web_push_json(change: impl Fn(&mut serde_json::Value)) -> serde_json::Value {
        let mut value = serde_json::json!({
            "service": "web_push",
            "endpoint": "https://push.example.net/wpush/v2/abc-DEF_123",
            "p256dh": crate::encoding::b64_encode(&[&[4u8][..], &[7u8; 64]].concat()),
            "auth": crate::encoding::b64_encode(&[9u8; 16]),
            "key_id": "wpk_1",
        });
        change(&mut value);
        value
    }

    fn read(value: serde_json::Value) -> Result<PushRegistration, String> {
        serde_json::from_value(value).map_err(|e| e.to_string())
    }

    #[test]
    fn a_registration_holds_the_fields_of_one_service_only() {
        // Every valid form reads, and writes back to the same JSON.
        let valid = [
            serde_json::json!({"service": "none"}),
            serde_json::json!({"service": "fcm", "token": "t"}),
            serde_json::json!({"service": "fcm", "token": "t", "app_id": "com.example.app"}),
            serde_json::json!({"service": "fcm"}),
            serde_json::json!({"service": "apns"}),
            serde_json::json!({"service": "fcm", "token": "t", "live_activity": {}}),
            serde_json::json!({"service": "apns", "token": "t", "live_activity": {}}),
            serde_json::json!({"service": "apns", "live_activity": {"start_token": "s"}}),
            serde_json::json!({
                "service": "apns", "token": "t", "app_id": "com.example.app", "environment": "sandbox",
                "live_activity": {"start_token": "s", "updates": [
                    {"activity_id": "act_1", "token": "u1"}, {"activity_id": "act_2", "token": "u2"}
                ]}
            }),
            web_push_json(|_| {}),
        ];
        for value in valid {
            let registration = read(value.clone()).unwrap_or_else(|e| panic!("{value}: {e}"));
            assert_eq!(serde_json::to_value(&registration).unwrap(), value);
        }
        // A field of another service is refused, whatever its value.
        let browser =
            [("endpoint", "https://push.example.net/x"), ("p256dh", "BA"), ("auth", "AA"), ("key_id", "wpk_1")];
        for service in ["apns", "fcm", "none"] {
            for (field, text) in browser {
                let mut value = serde_json::json!({"service": service});
                value[field] = text.into();
                assert!(read(value.clone()).is_err(), "{value}");
            }
        }
        for service in ["fcm", "none", "web_push"] {
            for (field, member) in [
                ("live_activity", serde_json::json!({"start_token": "s"})),
                ("live_activity", serde_json::json!({})),
                ("environment", "production".into()),
            ] {
                if service == "fcm" && member == serde_json::json!({}) {
                    continue;
                }
                let mut value =
                    if service == "web_push" { web_push_json(|_| {}) } else { serde_json::json!({"service": service}) };
                value[field] = member;
                assert!(read(value.clone()).is_err(), "{value}");
            }
        }
        for (field, text) in [("token", "t"), ("app_id", "com.example.app")] {
            let mut value = serde_json::json!({"service": "none"});
            value[field] = text.into();
            assert!(read(value).is_err(), "{field}");
            assert!(read(web_push_json(|v| v[field] = text.into())).is_err(), "{field}");
        }
        // A service this version does not know cannot be delivered to.
        assert!(read(serde_json::json!({"service": "carrier_pigeon"})).is_err());
        assert!(read(serde_json::json!({"token": "t"})).is_err());
    }

    #[test]
    fn the_live_activity_token_of_the_first_version_is_refused() {
        for service in ["apns", "fcm", "none"] {
            assert!(read(serde_json::json!({"service": service, "live_activity_token": "l"})).is_err(), "{service}");
        }
        assert!(read(web_push_json(|v| v["live_activity_token"] = "l".into())).is_err());
        // As everywhere, null counts as left out.
        assert!(read(serde_json::json!({"service": "apns", "live_activity_token": null})).is_ok());
    }

    #[test]
    fn a_registration_wants_the_card_or_does_not() {
        for service in ["apns", "fcm"] {
            let with = |card: serde_json::Value| {
                read(serde_json::json!({"service": service, "token": "t", "live_activity": card})).unwrap()
            };
            let plain = read(serde_json::json!({"service": service, "token": "t"})).unwrap();
            assert!(!plain.wants_live_activity());
            // As everywhere, null counts as left out.
            assert_eq!(with(serde_json::json!(null)), plain);
            let wants = with(serde_json::json!({}));
            assert!(wants.wants_live_activity(), "without a token too");
            assert_ne!(wants, plain, "the wish alone makes it another registration");
            for same in [serde_json::json!({"updates": []}), serde_json::json!({"start_token": null, "updates": null})]
            {
                assert_eq!(with(same.clone()), wants, "{same}");
            }
            let written = serde_json::json!({"service": service, "token": "t", "live_activity": {}});
            assert_eq!(serde_json::to_value(&wants).unwrap(), written);
        }
        for none in [web_push_json(|_| {}), serde_json::json!({"service": "none"})] {
            assert!(!read(none).unwrap().wants_live_activity());
        }
    }

    #[test]
    fn tokens_and_app_ids_have_a_length_and_an_alphabet() {
        let updates = |count: usize| -> serde_json::Value {
            (0..count).map(|n| serde_json::json!({"activity_id": format!("act_{n}"), "token": "u"})).collect()
        };
        let apns = |live: serde_json::Value| read(serde_json::json!({"service": "apns", "live_activity": live}));
        for good in ["t", "a:b/c+d=", "!~", &"t".repeat(PUSH_TOKEN_MAX_BYTES)] {
            assert!(read(serde_json::json!({"service": "apns", "token": good})).is_ok(), "{good}");
            assert!(read(serde_json::json!({"service": "fcm", "token": good})).is_ok(), "{good}");
            assert!(apns(serde_json::json!({"start_token": good})).is_ok(), "{good}");
            assert!(apns(serde_json::json!({"updates": [{"activity_id": "act_1", "token": good}]})).is_ok(), "{good}");
        }
        for bad in ["", "a b", "a\n", "\u{7f}", "caf\u{e9}", &"t".repeat(PUSH_TOKEN_MAX_BYTES + 1)] {
            assert!(read(serde_json::json!({"service": "apns", "token": bad})).is_err(), "{bad:?}");
            assert!(read(serde_json::json!({"service": "fcm", "token": bad})).is_err(), "{bad:?}");
            assert!(apns(serde_json::json!({"start_token": bad})).is_err(), "{bad:?}");
            assert!(apns(serde_json::json!({"updates": [{"activity_id": "act_1", "token": bad}]})).is_err(), "{bad:?}");
        }
        for service in ["apns", "fcm"] {
            for good in ["a", "com.example.app", "com.example.my-app_2", &"a".repeat(PUSH_APP_ID_MAX_BYTES)] {
                assert!(read(serde_json::json!({"service": service, "app_id": good})).is_ok(), "{good}");
            }
            for bad in ["", "com.example/app", "a b", "a\r\nx: y", "caf\u{e9}", &"a".repeat(PUSH_APP_ID_MAX_BYTES + 1)]
            {
                assert!(read(serde_json::json!({"service": service, "app_id": bad})).is_err(), "{bad:?}");
            }
        }
        assert!(apns(serde_json::json!({"updates": updates(LIVE_ACTIVITY_UPDATES_MAX)})).is_ok());
        assert!(apns(serde_json::json!({"updates": updates(LIVE_ACTIVITY_UPDATES_MAX + 1)})).is_err());
        for (name, bad) in [
            ("no token", serde_json::json!([{"activity_id": "act_1"}])),
            ("no activity", serde_json::json!([{"token": "u"}])),
            ("not an identifier", serde_json::json!([{"activity_id": "a/b", "token": "u"}])),
            ("twice", serde_json::json!([{"activity_id": "a", "token": "u"}, {"activity_id": "a", "token": "v"}])),
        ] {
            assert!(apns(serde_json::json!({"updates": bad})).is_err(), "{name}");
        }
    }

    #[test]
    fn a_browser_registration_is_for_one_key_of_the_relay() {
        let browser = read(web_push_json(|_| {})).unwrap();
        assert!(browser.fits_web_push_key(Some("wpk_1")));
        assert!(!browser.fits_web_push_key(Some("wpk_2")));
        assert!(!browser.fits_web_push_key(None), "a relay without a key sends browsers nothing");
        for other in [PushRegistration::None, read(serde_json::json!({"service": "fcm", "token": "t"})).unwrap()] {
            assert!(other.fits_web_push_key(None) && other.fits_web_push_key(Some("wpk_2")));
        }
    }

    #[test]
    fn a_web_push_key_is_a_name_and_an_uncompressed_point() {
        let point = [&[4u8][..], &[7u8; 64]].concat();
        let key = WebPushKey::new("wpk_1".into(), point.clone()).unwrap();
        let value = serde_json::json!({"key_id": "wpk_1", "public_key": crate::encoding::b64_encode(&point)});
        assert_eq!(serde_json::to_value(&key).unwrap(), value);
        assert_eq!(serde_json::from_value::<WebPushKey>(value).unwrap(), key);
        let read = |id: &str, bytes: &[u8]| {
            serde_json::from_value::<WebPushKey>(
                serde_json::json!({"key_id": id, "public_key": crate::encoding::b64_encode(bytes)}),
            )
        };
        assert!(read("", &point).is_err());
        assert!(read("a b", &point).is_err());
        assert!(read("wpk_1", &point[..64]).is_err());
        assert!(read("wpk_1", &[2u8; 33]).is_err());
        assert!(read("wpk_1", &[7u8; 65]).is_err());
        assert!(read("wpk_1", &[]).is_err());
    }

    #[test]
    fn an_answer_says_when_there_is_more() {
        let read = |text: &str| serde_json::from_str::<DeviceEventsResponse>(text).unwrap();
        let last = read(r#"{"events":[],"resolved":[],"paired":true}"#);
        assert!(!last.more);
        assert!(serde_json::to_value(&last).unwrap().get("more").is_none(), "false is left out");
        assert!(read(r#"{"events":[],"resolved":[],"paired":true,"more":true}"#).more);
    }

    #[test]
    fn a_browser_registration_needs_all_its_fields_in_their_exact_form() {
        let ok = read(web_push_json(|_| {})).unwrap();
        assert_eq!(ok.service(), PushService::WebPush);
        let PushRegistration::WebPush { p256dh, auth, .. } = &ok else { panic!("{ok:?}") };
        assert_eq!((p256dh.len(), auth.len()), (WEB_PUSH_P256DH_LEN, WEB_PUSH_AUTH_LEN));

        let b64 = |bytes: &[u8]| serde_json::Value::from(crate::encoding::b64_encode(bytes));
        let refused: Vec<(&str, serde_json::Value)> = vec![
            (
                "no endpoint",
                web_push_json(|v| {
                    v.as_object_mut().unwrap().remove("endpoint");
                }),
            ),
            (
                "no p256dh",
                web_push_json(|v| {
                    v.as_object_mut().unwrap().remove("p256dh");
                }),
            ),
            (
                "no auth",
                web_push_json(|v| {
                    v.as_object_mut().unwrap().remove("auth");
                }),
            ),
            (
                "no key_id",
                web_push_json(|v| {
                    v.as_object_mut().unwrap().remove("key_id");
                }),
            ),
            ("key_id that is no identifier", web_push_json(|v| v["key_id"] = "a key".into())),
            ("null auth", web_push_json(|v| v["auth"] = serde_json::Value::Null)),
            ("64-byte key", web_push_json(|v| v["p256dh"] = b64(&[&[4u8][..], &[7u8; 63]].concat()))),
            ("66-byte key", web_push_json(|v| v["p256dh"] = b64(&[&[4u8][..], &[7u8; 65]].concat()))),
            ("compressed key", web_push_json(|v| v["p256dh"] = b64(&[&[2u8][..], &[7u8; 32]].concat()))),
            ("65 bytes that do not start with 04", web_push_json(|v| v["p256dh"] = b64(&[7u8; 65]))),
            ("15-byte secret", web_push_json(|v| v["auth"] = b64(&[9u8; 15]))),
            ("17-byte secret", web_push_json(|v| v["auth"] = b64(&[9u8; 17]))),
            ("empty secret", web_push_json(|v| v["auth"] = "".into())),
            ("padded base64", web_push_json(|v| v["auth"] = "CQkJCQkJCQkJCQkJCQkJCQ==".into())),
            ("standard base64", web_push_json(|v| v["auth"] = "/+kJCQkJCQkJCQkJCQkJCQ".into())),
            ("hex", web_push_json(|v| v["auth"] = "09090909090909090909090909090909".into())),
            ("key as an array", web_push_json(|v| v["auth"] = serde_json::json!([9, 9]))),
        ];
        for (name, value) in refused {
            assert!(read(value).is_err(), "{name}");
        }
        // A value built in code is checked by `check`.
        let built = PushRegistration::WebPush {
            endpoint: "http://push.example.net/x".into(),
            p256dh: vec![4; 65],
            auth: vec![0; 16],
            key_id: "wpk_1".into(),
        };
        assert!(built.check().is_err());
    }

    #[test]
    fn a_push_endpoint_is_a_plain_https_address_of_a_named_host() {
        for good in [
            "https://push.example.net/wpush/v2/abc-DEF_123",
            "https://updates.push.example.org/wpush/v1/gAAAA?x=1&y=2",
            "https://a.b/c",
            "https://PUSH.Example.net/x",
        ] {
            assert!(validate_push_endpoint(good).is_ok(), "{good}");
        }
        let long = format!("https://push.example.net/{}", "a".repeat(PUSH_ENDPOINT_MAX_BYTES));
        let fits = &long[..PUSH_ENDPOINT_MAX_BYTES];
        assert!(validate_push_endpoint(fits).is_ok());
        for bad in [
            "",
            "push.example.net/x",
            "http://push.example.net/x",
            "HTTPS://push.example.net/x",
            "wss://push.example.net/x",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://",
            "https:///x",
            "https://user@push.example.net/x",
            "https://user:pass@push.example.net/x",
            "https://push.example.net:443/x",
            "https://push.example.net:8443/x",
            "https://push.example.net/x#frag",
            "https://localhost/x",
            "https://relay/x",
            "https://127.0.0.1/x",
            "https://10.0.0.1/x",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/x",
            "https://[fd00::1]/x",
            "https://example.0x7f.1/x",
            "https://1.2.3/x",
            "https://push.example.net/a b",
            "https://push.example.net/\u{e9}",
            "https://push.example.net/x\n",
            " https://push.example.net/x",
            "https://push..example.net/x",
            "https://-push.example.net/x",
            &long[..PUSH_ENDPOINT_MAX_BYTES + 1],
        ] {
            assert!(matches!(validate_push_endpoint(bad), Err(ProtoError::PushRegistration(_))), "{bad:?}");
        }
    }

    #[test]
    fn a_late_request_cannot_put_an_old_registration_back() {
        use PushRegistrationOrder::*;
        let old = PushRegistration::Fcm { token: Some("old".into()), app_id: None, live_activity: false };
        let new = PushRegistration::Fcm { token: Some("new".into()), app_id: None, live_activity: false };
        let none = PushRegistration::None;
        // After pairing the relay holds a registration with timestamp 0:
        // any signed request replaces it.
        assert_eq!(push_registration_order(0, Some(&none), 1, &new), Newer);
        assert_eq!(push_registration_order(0, None, 1_800_000_000_000, &new), Newer);
        // The newest request wins, whatever order they arrive in.
        assert_eq!(push_registration_order(2_000, Some(&new), 1_999, &old), Stale);
        assert_eq!(push_registration_order(2_000, Some(&new), 2_001, &old), Newer);
        // The same request again changes nothing and is not an error.
        assert_eq!(push_registration_order(2_000, Some(&new), 2_000, &new), Same);
        // Another registration under the same timestamp is not taken.
        assert_eq!(push_registration_order(2_000, Some(&new), 2_000, &old), Stale);
        // Turning push off is a registration like any other: an older
        // request does not turn it on again.
        assert_eq!(push_registration_order(3_000, Some(&none), 2_999, &new), Stale);
        assert_eq!(push_registration_order(3_000, Some(&none), 3_000, &none), Same);
        // A timestamp of 0 never replaces anything.
        assert_eq!(push_registration_order(0, Some(&none), 0, &new), Stale);
        assert_eq!(push_registration_order(0, None, 0, &new), Stale);
    }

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
            assert_eq!(serde_json::to_value(&reason).unwrap(), reason.as_wire());
        }
        assert!(RefusalReason::CHECKS.iter().all(|reason| RefusalReason::ALL.contains(reason)));
        let message = WorkstationMessage::DecisionResult {
            event_id: "evt_1".into(),
            outcome: DecisionOutcome::Refused,
            reason: Some(RefusalReason::PresenceRequired),
            event_over: false,
            decided_by: None,
            about: Some(DecisionRef { decision: DecisionKind::EditArgs, nonce: vec![0xff; 16] }),
        };
        assert_eq!(
            serde_json::to_value(&message).unwrap(),
            serde_json::json!({
                "type": "decision_result",
                "event_id": "evt_1",
                "outcome": "refused",
                "reason": "presence_required",
                "event_over": false,
                "about": {"decision": "EDIT_ARGS", "nonce": "_____________________w"}
            })
        );
    }

    #[test]
    fn a_result_with_values_this_version_does_not_know_is_still_read() {
        let text = r#"{"type":"decision_result","event_id":"evt_1","outcome":"held_for_review",
            "reason":"quorum_pending","event_over":true,"decided_by":"second_approver","later_field":7}"#;
        let message: WorkstationMessage = serde_json::from_str(text).unwrap();
        let WorkstationMessage::DecisionResult { outcome, reason, event_over, decided_by, .. } = &message else {
            panic!("{message:?}")
        };
        assert_eq!(outcome, &DecisionOutcome::Unknown("held_for_review".into()));
        assert_eq!(reason, &Some(RefusalReason::Unknown("quorum_pending".into())));
        assert_eq!(decided_by, &Some(EndedBy::Unknown("second_approver".into())));
        assert!(*event_over);
        // Written again, the values are the ones that were read.
        let written = serde_json::to_value(&message).unwrap();
        assert_eq!(written["outcome"], "held_for_review");
        assert_eq!(written["decided_by"], "second_approver");
        // The names of the known values.
        let names = |values: Vec<serde_json::Value>| -> Vec<String> {
            values.into_iter().map(|v| v.as_str().unwrap().to_owned()).collect()
        };
        assert_eq!(
            names(DecisionOutcome::ALL.iter().map(|o| serde_json::to_value(o).unwrap()).collect()),
            ["accepted", "refused", "too_late", "resolved"]
        );
        assert_eq!(
            names(EndedBy::ALL.iter().map(|o| serde_json::to_value(o).unwrap()).collect()),
            ["this_device", "other_device", "workstation", "policy", "timeout", "withdrawn"]
        );
        // `event_over` is not optional: a result that does not say whether
        // the event is over is not a result.
        assert!(serde_json::from_str::<WorkstationMessage>(
            r#"{"type":"decision_result","event_id":"evt_1","outcome":"accepted"}"#
        )
        .is_err());
    }

    #[test]
    fn a_command_result_says_what_became_of_the_command() {
        let kept = WorkstationMessage::CommandResult {
            command_id: "cmd_1".into(),
            outcome: CommandOutcome::Kept,
            reason: None,
            until_unix_ms: Some(5),
        };
        let json = serde_json::json!({
            "type": "command_result", "command_id": "cmd_1", "outcome": "kept", "until_unix_ms": 5
        });
        assert_eq!(serde_json::to_value(&kept).unwrap(), json);
        // Values of a later version are kept, and claim nothing.
        let text = r#"{"type":"command_result","command_id":"cmd_1","outcome":"paused","reason":"quorum","x":1}"#;
        let later: WorkstationMessage = serde_json::from_str(text).unwrap();
        let WorkstationMessage::CommandResult { outcome, reason, until_unix_ms, .. } = later else { panic!() };
        assert_eq!(outcome, CommandOutcome::Unknown("paused".into()));
        assert_eq!(reason, Some(CommandRefusal::Unknown("quorum".into())));
        assert_eq!(until_unix_ms, None);
    }

    #[test]
    fn a_command_this_version_cannot_read_is_an_error_and_not_an_unknown_message() {
        let text = r#"{"type":"command","command":{"command_id":"cmd_1","command":"PAUSE"}}"#;
        assert!(serde_json::from_str::<PhoneMessage>(text).is_err());
        assert!(matches!(serde_json::from_str(r#"{"type":"later"}"#), Ok(PhoneMessage::Unknown(_))));
    }

    #[test]
    fn the_entries_of_an_events_answer_say_what_they_are() {
        // An event is written as before: no `type`.
        let text = r#"{"events":[{"seq":1,"event_id":"evt_1","kind":"alert","expires_at_unix_ms":9,"ciphertext":"AQID"}],"paired":true}"#;
        let answer: DeviceEventsResponse = serde_json::from_str(text).unwrap();
        assert_eq!(answer.events[0].entry, EntryType::Event);
        assert_eq!(serde_json::to_string(&answer).unwrap(), text);

        let text = r#"[
            {"seq":2,"type":"message","message_id":"msg_1","kind":"background","expires_at_unix_ms":9,"ciphertext":"AQID"},
            {"seq":3,"type":"resolved","event_id":"evt_1","kind":"background","expires_at_unix_ms":9},
            {"seq":4,"type":"later","kind":"background","expires_at_unix_ms":9,"more":1}
        ]"#;
        let entries: Vec<QueuedEvent> = serde_json::from_str(text).unwrap();
        assert_eq!(entries[0].entry, EntryType::Message);
        assert_eq!((entries[0].message_id.as_deref(), entries[0].event_id.as_str()), (Some("msg_1"), ""));
        assert_eq!(entries[1].entry, EntryType::Resolved);
        assert!(entries[1].ciphertext.is_empty());
        assert_eq!(entries[2].entry, EntryType::Unknown("later".into()));
        let written = serde_json::to_value(&entries[..2]).unwrap();
        let read: Vec<serde_json::Value> = serde_json::from_str(text).unwrap();
        assert_eq!(written.as_array().unwrap()[..], read[..2]);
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
