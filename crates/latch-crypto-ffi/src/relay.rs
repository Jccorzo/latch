//! The phone's requests to the relay: what to send, and how to sign it.
//!
//! This library does no network I/O. It says what to send, and the app sends
//! it with its own HTTP client.

use latch_proto::encoding::{b64_decode, b64_encode};
use latch_proto::ids::is_valid_id;
use latch_proto::pairing::validate_relay_url;
use latch_proto::phone::{
    request_signing_input as proto_signing_input, DeviceEventsResponse, EntryType as ProtoEntryType, ErrorBody,
    HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use latch_proto::relay::{DeliveryKind as ProtoDeliveryKind, ErrorCode};

use crate::error::{guard, LatchError};
use crate::keys::auth_identity;
use crate::pairing::PushRegistration;

/// One request to the relay, before it is signed.
///
/// A request stays valid for as long as its content does, so the app can
/// store it and send it again later. Each attempt needs a fresh signature
/// from [`sign_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RelayRequest {
    /// `GET`, `POST` or `PUT`.
    pub method: String,
    /// Path and query below the relay's base URL, starting with `/v1/`.
    pub path: String,
    /// The body to send, byte for byte. Empty for `GET`.
    pub body: Vec<u8>,
}

/// One HTTP header.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct HttpHeader {
    /// The header's name, in lower case.
    pub name: String,
    /// The header's value.
    pub value: String,
}

/// A request ready to send. Send every part unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct HttpRequest {
    /// `GET`, `POST` or `PUT`.
    pub method: String,
    /// The full URL. Use this exact text: the signature covers its path and
    /// query.
    pub url: String,
    /// Every header the request needs.
    pub headers: Vec<HttpHeader>,
    /// The body to send, byte for byte. Empty for `GET`.
    pub body: Vec<u8>,
}

/// Checks an identifier before it becomes one segment of a URL path, with
/// the protocol's one rule for identifiers, `latch_proto::ids::is_valid_id`.
/// Identifiers come from the pairing link and from events, so one that could
/// point a request somewhere else is refused.
pub(crate) fn path_segment(id: &str) -> Option<&str> {
    is_valid_id(id).then_some(id)
}

/// Characters allowed in a request path this library joins to a relay URL.
fn url_text(text: &str) -> bool {
    text.chars().all(|c| c.is_ascii_graphic() && c != '#')
}

/// A relay base URL split into scheme and host, and the path below them.
struct RelayBase<'a> {
    origin: &'a str,
    prefix: &'a str,
}

/// Splits a relay's base URL. What a relay URL may be is the protocol's rule,
/// `latch_proto::pairing::validate_relay_url`: `https`, or `http` for a relay
/// on this machine, and no user name, query or fragment.
fn relay_base(relay_url: &str) -> Result<RelayBase<'_>, LatchError> {
    let bad = LatchError::InvalidArgument("the relay URL is not valid");
    validate_relay_url(relay_url).map_err(|_| bad)?;
    // The rule leaves "<scheme>://<host>[:port]" and then an optional path.
    let host_start = relay_url.find("://").ok_or(bad)? + 3;
    let host_len = relay_url[host_start..].find('/').unwrap_or(relay_url.len() - host_start);
    let (origin, prefix) = relay_url.split_at(host_start + host_len);
    Ok(RelayBase { origin, prefix: prefix.trim_end_matches('/') })
}

/// A request joined to the relay's base URL: what goes on the wire, before
/// the three signing headers.
struct Target {
    method: String,
    /// The full URL.
    url: String,
    /// What goes on the request line, including any path in the relay's
    /// URL. This is the text the signature covers.
    path_and_query: String,
}

fn target(relay_url: &str, request: &RelayRequest) -> Result<Target, LatchError> {
    let base = relay_base(relay_url)?;
    let method = request.method.to_ascii_uppercase();
    if method.is_empty() || !method.chars().all(|c| c.is_ascii_uppercase()) {
        return Err(LatchError::InvalidArgument("the request method is not a word"));
    }
    if !request.path.starts_with('/') || !url_text(&request.path) {
        return Err(LatchError::InvalidArgument("the request path is not a URL path"));
    }
    let path_and_query = format!("{}{}", base.prefix, request.path);
    Ok(Target { method, url: format!("{}{}", base.origin, path_and_query), path_and_query })
}

/// What a signed request adds: who signed, when, and the signature.
struct Signed<'a> {
    device_id: &'a str,
    timestamp_unix_ms: u64,
    signature: [u8; 64],
}

fn assemble(target: Target, request: &RelayRequest, signed: Option<Signed<'_>>) -> HttpRequest {
    let mut headers = Vec::new();
    if !request.body.is_empty() {
        headers.push(HttpHeader { name: "content-type".into(), value: "application/json".into() });
    }
    if let Some(signed) = signed {
        headers.push(HttpHeader { name: HEADER_DEVICE.into(), value: signed.device_id.to_owned() });
        headers.push(HttpHeader { name: HEADER_TIMESTAMP.into(), value: signed.timestamp_unix_ms.to_string() });
        headers.push(HttpHeader { name: HEADER_SIGNATURE.into(), value: b64_encode(&signed.signature) });
    }
    HttpRequest { method: target.method, url: target.url, headers, body: request.body.clone() }
}

/// Who signs a request, and when: the auth key, the device identifier and
/// the time that goes into the signature.
pub(crate) struct Signer<'a> {
    pub auth_key: &'a [u8],
    pub device_id: &'a str,
    pub timestamp_unix_ms: u64,
}

/// Joins a request to the relay's base URL and, given a signer, signs it.
pub(crate) fn http_request(
    relay_url: &str,
    request: &RelayRequest,
    signer: Option<Signer<'_>>,
) -> Result<HttpRequest, LatchError> {
    let target = target(relay_url, request)?;
    let Some(Signer { auth_key, device_id, timestamp_unix_ms }) = signer else {
        return Ok(assemble(target, request, None));
    };
    if path_segment(device_id).is_none() {
        return Err(LatchError::InvalidArgument("the device identifier is not valid"));
    }
    let key = auth_identity(auth_key)?;
    // A device identifier comes from its key. One that does not is a
    // mistake in the app (the keys of another pairing, most likely), and
    // the relay would refuse the request anyway.
    if !latch_proto::ids::device_id_matches_key(device_id, &key.public()) {
        return Err(LatchError::InvalidArgument("the device identifier is not the one this auth key gives"));
    }
    let input = request_signing_input_bytes(&target, device_id, timestamp_unix_ms, request);
    let signature = key.sign(&input);
    Ok(assemble(target, request, Some(Signed { device_id, timestamp_unix_ms, signature })))
}

/// Signs a request with the auth key and joins it to the relay's base URL.
///
/// The result carries the three headers `latch-device`, `latch-timestamp`
/// and `latch-signature`, and `content-type` when there is a body. The
/// timestamp is this device's clock; the relay refuses a request more than
/// five minutes off its own, so sign just before sending and sign again for
/// every retry.
///
/// This call takes the private key. Where the key cannot be read (a
/// browser), use [`request_signing_input`] and [`finish_request`], which
/// give the same request.
///
/// `device_id` must be the identifier of this `auth_key`: the one
/// [`crate::respond_to_pairing`] returned when these keys were used. A phone
/// that is paired with two workstations has two sets of keys and two
/// identifiers, and signs each request with the pair of the workstation it
/// is for.
///
/// Errors: `InvalidKey` (the auth key is not 32 bytes), `InvalidArgument`
/// (the relay URL, the device identifier or the request is malformed, or the
/// device identifier is not the one the auth key gives).
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn sign_request(
    auth_key: Vec<u8>,
    device_id: String,
    relay_url: String,
    request: RelayRequest,
) -> Result<HttpRequest, LatchError> {
    sign_request_at(auth_key, device_id, relay_url, request, crate::clock::now_unix_ms())
}

/// As [`sign_request`], with the time given by the caller instead of read
/// from the system clock: `timestamp_unix_ms` is the device's clock now.
///
/// [`sign_request`] is this call with the system clock. This form is not
/// exported to Swift and Kotlin. It is what the JavaScript binding calls,
/// with the browser's clock: `wasm32-unknown-unknown` has no system clock.
///
/// Errors: as [`sign_request`].
pub fn sign_request_at(
    auth_key: Vec<u8>,
    device_id: String,
    relay_url: String,
    request: RelayRequest,
    timestamp_unix_ms: u64,
) -> Result<HttpRequest, LatchError> {
    guard(|| {
        let auth_key = zeroize::Zeroizing::new(auth_key);
        let signer = Signer { auth_key: &auth_key, device_id: &device_id, timestamp_unix_ms };
        http_request(&relay_url, &request, Some(signer))
    })
}

/// The bytes the auth key signs for one request: the first half of signing
/// where this library does not hold the key.
///
/// Sign the result as it is with the device's Ed25519 request key (in a
/// browser, `crypto.subtle.sign("Ed25519", key, bytes)`), then give the
/// 64-byte signature to [`finish_request`] with the same `relay_url`,
/// `request` and `timestamp_unix_ms`.
///
/// - `device_id`: the identifier of the pairing whose key will sign.
/// - `timestamp_unix_ms`: the device's clock now. The relay refuses a
///   request more than five minutes off its own clock, and keeps this value
///   with a push registration to order it, so take a new one for every
///   request and for every retry.
///
/// Errors: `InvalidArgument` (the relay URL, the device identifier or the
/// request is malformed).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn request_signing_input(
    device_id: String,
    relay_url: String,
    request: RelayRequest,
    timestamp_unix_ms: u64,
) -> Result<Vec<u8>, LatchError> {
    guard(|| {
        if path_segment(&device_id).is_none() {
            return Err(LatchError::InvalidArgument("the device identifier is not valid"));
        }
        let target = target(&relay_url, &request)?;
        Ok(request_signing_input_bytes(&target, &device_id, timestamp_unix_ms, &request))
    })
}

fn request_signing_input_bytes(
    target: &Target,
    device_id: &str,
    timestamp_unix_ms: u64,
    request: &RelayRequest,
) -> Vec<u8> {
    proto_signing_input(&target.method, &target.path_and_query, timestamp_unix_ms, device_id, &request.body)
}

/// Checks a signature made outside this library and returns the request
/// ready to send: the second half of [`request_signing_input`].
///
/// - `auth_public_key`: the public half of the key that signed, 32 bytes.
///   The device identifier in the request is the one this key gives.
/// - `relay_url`, `request`, `timestamp_unix_ms`: exactly what was given to
///   [`request_signing_input`].
/// - `signature`: the Ed25519 signature, 64 bytes.
///
/// The signature is verified here, so a request this returns is one the
/// relay will accept as signed by this device. The result is the same as
/// [`sign_request`] gives for that key and time.
///
/// Errors: `InvalidKey` (the public key is not a usable Ed25519 key),
/// `InvalidSignature` (the signature is not 64 bytes, or was not made by
/// this key over these bytes), `InvalidArgument`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn finish_request(
    auth_public_key: Vec<u8>,
    relay_url: String,
    request: RelayRequest,
    timestamp_unix_ms: u64,
    signature: Vec<u8>,
) -> Result<HttpRequest, LatchError> {
    guard(|| {
        let public = crate::keys::auth_public_key(&auth_public_key)?;
        let device_id = latch_proto::ids::device_id_for_key(&public);
        let target = target(&relay_url, &request)?;
        let input = request_signing_input_bytes(&target, &device_id, timestamp_unix_ms, &request);
        let signature = crate::keys::verified_signature(&public, &input, &signature)?;
        Ok(assemble(target, &request, Some(Signed { device_id: &device_id, timestamp_unix_ms, signature })))
    })
}

/// The request that fetches what the relay holds for this phone.
///
/// `after_seq` is the highest [`QueuedEntry::seq`] the phone has handled,
/// or 0. Read the answer with [`parse_events_response`].
///
/// Errors: `InvalidArgument` (the device identifier is malformed).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn events_request(device_id: String, after_seq: u64) -> Result<RelayRequest, LatchError> {
    guard(|| {
        let id = path_segment(&device_id).ok_or(LatchError::InvalidArgument("the device identifier is not valid"))?;
        Ok(RelayRequest {
            method: "GET".into(),
            path: format!("/v1/devices/{id}/events?after={after_seq}"),
            body: Vec::new(),
        })
    })
}

/// The request that registers this device's way of being woken, or
/// replaces the one the relay holds.
///
/// The registration replaces the earlier one as a whole. The relay orders
/// registrations by the timestamp of the signed request and keeps the
/// newest: a request that arrives late changes nothing and is answered 410
/// (`RelayErrorCode::Expired`). That answer means "the relay holds a newer
/// one", not "try again". So sign each registration when it is sent, and
/// when a registration changes, send the new one in a new request and stop
/// retrying the old one.
///
/// Errors: `InvalidArgument` (the device identifier is malformed, or the
/// registration is not valid: for a browser, the endpoint is not an
/// `https://` URL of a named host, `p256dh` is not 65 bytes starting with
/// `0x04`, or `auth` is not 16 bytes).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn push_token_request(device_id: String, push: PushRegistration) -> Result<RelayRequest, LatchError> {
    guard(|| {
        let id = path_segment(&device_id).ok_or(LatchError::InvalidArgument("the device identifier is not valid"))?;
        let body = serde_json::to_vec(&push.into_proto()?).map_err(|_| LatchError::Internal)?;
        Ok(RelayRequest { method: "PUT".into(), path: format!("/v1/devices/{id}/push-token"), body })
    })
}

/// How the relay delivered an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum DeliveryKind {
    /// A visible notification.
    Alert,
    /// A silent push.
    Background,
    /// A Live Activity update only.
    LiveActivity,
}

/// What an entry of the relay's list is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum EntryType {
    /// An event. `event_id` and `envelope` are present.
    Event,
    /// A message that is not an event: a result. `message_id` and
    /// `envelope` are present.
    Message,
    /// The event `event_id` is over: clear it from the screen. `envelope`
    /// is present when the workstation said how it ended.
    Resolved,
    /// A type this version does not know. Skip the entry, and count its
    /// `seq` as handled.
    Unknown,
}

/// One entry of the relay's list for this phone.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct QueuedEntry {
    /// The relay's delivery counter for this phone, starting at 1. Pass the
    /// highest one handled as `after_seq` next time. It is not the
    /// envelope's own sequence number.
    pub seq: u64,
    /// What the entry is.
    pub entry_type: EntryType,
    /// The event's identifier as the relay knows it. Not authenticated:
    /// trust the one inside the envelope. Absent for a message.
    pub event_id: Option<String>,
    /// The message's identifier as the relay knows it, for a message only.
    pub message_id: Option<String>,
    /// How the relay announced it.
    pub kind: DeliveryKind,
    /// When the relay drops it. Not authenticated: trust the event's own
    /// expiry.
    pub expires_at_unix_ms: u64,
    /// Pass this to `open_envelope`. Absent for an event that is over when
    /// the workstation did not say how it ended.
    pub envelope: Option<Vec<u8>>,
}

/// The relay's answer to [`events_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct EventsResponse {
    /// False until the workstation accepts the pairing. This is the relay's
    /// word; the workstation's own is the `Paired` message.
    pub paired: bool,
    /// What waits for this phone, lowest `seq` first: events, messages that
    /// are not events, and the word that an event is over. Handle them in
    /// this order.
    pub entries: Vec<QueuedEntry>,
    /// During pairing: the value the workstation revealed, once it has read
    /// this phone's pairing message. Pass it to `pairing_code`, which
    /// checks it and gives the six digits to show. Absent before that.
    pub pairing_reveal: Option<Vec<u8>>,
    /// A notice from the workstation that it cannot use this pairing's
    /// session, when the relay holds one. Pass it to
    /// `check_session_broken` before believing it: the relay repeats it in
    /// every answer, and anyone can write one.
    pub session_broken: Option<Vec<u8>>,
}

/// Reads the body of the relay's answer to [`events_request`].
///
/// Errors: `InvalidArgument` (the body is not the JSON the protocol
/// defines).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn parse_events_response(body: Vec<u8>) -> Result<EventsResponse, LatchError> {
    guard(|| {
        let response: DeviceEventsResponse = serde_json::from_slice(&body)
            .map_err(|_| LatchError::InvalidArgument("the body is not an events response"))?;
        let mut entries: Vec<QueuedEntry> = response
            .events
            .into_iter()
            .map(|queued| QueuedEntry {
                seq: queued.seq,
                entry_type: match queued.entry {
                    ProtoEntryType::Event => EntryType::Event,
                    ProtoEntryType::Message => EntryType::Message,
                    ProtoEntryType::Resolved => EntryType::Resolved,
                    ProtoEntryType::Unknown(_) => EntryType::Unknown,
                },
                event_id: Some(queued.event_id).filter(|id| !id.is_empty()),
                message_id: queued.message_id,
                kind: match queued.kind {
                    ProtoDeliveryKind::Alert => DeliveryKind::Alert,
                    ProtoDeliveryKind::Background => DeliveryKind::Background,
                    ProtoDeliveryKind::LiveActivity => DeliveryKind::LiveActivity,
                },
                expires_at_unix_ms: queued.expires_at_unix_ms,
                envelope: Some(queued.ciphertext).filter(|envelope| !envelope.is_empty()),
            })
            .collect();
        entries.sort_by_key(|e| e.seq);
        let session_broken = match &response.session_broken {
            Some(notice) => Some(serde_json::to_vec(notice).map_err(|_| LatchError::Internal)?),
            None => None,
        };
        Ok(EventsResponse {
            paired: response.paired,
            entries,
            pairing_reveal: response.pairing_reveal,
            session_broken,
        })
    })
}

/// Why the relay refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum RelayErrorCode {
    /// The request is malformed. A bug in the app or in this library.
    BadRequest,
    /// Not authenticated, or not allowed: a signature that does not verify,
    /// a clock more than five minutes off, or a device the relay does not
    /// know or has revoked. The relay does not say which. A 403 from a proxy
    /// is read as this.
    Unauthorized,
    /// The relay does not speak this protocol version.
    UnsupportedVersion,
    /// The slot, event or blob does not exist for this phone: never did, has
    /// expired, was resolved, or belongs to someone else.
    NotFound,
    /// The pairing slot was already answered.
    Expired,
    /// The account's quota is used up. Trying again does not help until the
    /// period ends.
    QuotaExceeded,
    /// Too many requests. Try again later.
    RateLimited,
    /// The body is over the relay's limit.
    TooLarge,
    /// The relay failed.
    Internal,
    /// The answer is not one the protocol defines: no error body this
    /// library reads, and a status with no code of its own. This includes a
    /// redirect and an unexpected 2xx status. Treat it as a failure of the
    /// relay.
    Unrecognized,
}

/// What to do with an envelope that was sealed for a request the relay
/// refused. Today that is the decision request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SealedEnvelopeRule {
    /// Keep the sealed request and send the same one again later, with a
    /// fresh signature. Do not seal the message a second time and do not go
    /// back to an earlier state. This is also the rule when no answer came
    /// at all.
    SendAgain,
    /// The relay did not take the envelope and will not take it later. Drop
    /// the request, and store the state from before the seal again, but only
    /// if the stored state is still exactly the `new_state` of that seal.
    TakeBack,
}

/// A refused request, read from the relay's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RelayRefusal {
    /// Why. From the answer's body when it is the protocol's error body,
    /// otherwise from the status alone.
    pub code: RelayErrorCode,
    /// The relay's text, for a developer's log; at most 256 characters. Not
    /// for parsing and not for showing to a user. Absent when the code comes
    /// from the status alone.
    pub message: Option<String>,
    /// What to do if an envelope was sealed for the refused request.
    pub sealed_envelope: SealedEnvelopeRule,
}

/// The code for a status when the body says nothing. 429 is read as
/// `RateLimited`, the one of its two codes that says "try again".
fn code_for_status(status: u16) -> RelayErrorCode {
    match status {
        400 => RelayErrorCode::BadRequest,
        401 | 403 => RelayErrorCode::Unauthorized,
        404 => RelayErrorCode::NotFound,
        410 => RelayErrorCode::Expired,
        413 => RelayErrorCode::TooLarge,
        429 => RelayErrorCode::RateLimited,
        500..=599 => RelayErrorCode::Internal,
        _ => RelayErrorCode::Unrecognized,
    }
}

impl RelayErrorCode {
    fn from_proto(code: ErrorCode) -> Self {
        match code {
            ErrorCode::BadRequest => RelayErrorCode::BadRequest,
            ErrorCode::Unauthorized => RelayErrorCode::Unauthorized,
            ErrorCode::UnsupportedVersion => RelayErrorCode::UnsupportedVersion,
            ErrorCode::NotFound => RelayErrorCode::NotFound,
            ErrorCode::Expired => RelayErrorCode::Expired,
            ErrorCode::QuotaExceeded => RelayErrorCode::QuotaExceeded,
            ErrorCode::RateLimited => RelayErrorCode::RateLimited,
            ErrorCode::TooLarge => RelayErrorCode::TooLarge,
            ErrorCode::Internal => RelayErrorCode::Internal,
            // The caller goes by the HTTP status for such a code; see
            // `parse_error_response`.
            ErrorCode::Unknown(_) => RelayErrorCode::Unrecognized,
        }
    }

    /// The protocol's rule for a sealed envelope after this refusal
    /// (`docs/protocol/03-envelope.md`, "A message that was sealed and not
    /// sent"). It names five codes after which the envelope is dead. For
    /// every other code the envelope is kept: sending the same bytes twice
    /// is harmless, and going back when the relay did take the envelope is
    /// not.
    fn sealed_envelope(self) -> SealedEnvelopeRule {
        match self {
            RelayErrorCode::BadRequest
            | RelayErrorCode::NotFound
            | RelayErrorCode::Expired
            | RelayErrorCode::QuotaExceeded
            | RelayErrorCode::TooLarge => SealedEnvelopeRule::TakeBack,
            RelayErrorCode::Unauthorized
            | RelayErrorCode::UnsupportedVersion
            | RelayErrorCode::RateLimited
            | RelayErrorCode::Internal
            | RelayErrorCode::Unrecognized => SealedEnvelopeRule::SendAgain,
        }
    }
}

/// Longest relay text passed on, in characters.
const MAX_REFUSAL_MESSAGE: usize = 256;

/// Reads the relay's answer to a request it refused.
///
/// Call it for every answer that is not the success the request expects: 204
/// with no body for the pairing, push-token and decision requests, 200 for
/// the events and blob requests. Do not follow a redirect; pass its status
/// here.
///
/// The code comes from the body when the body is the protocol's error body,
/// and from the status alone when it is not, as when a proxy in front of the
/// relay answers.
///
/// Errors: none in normal use (`Internal` on a bug in this library).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn parse_error_response(status: u16, body: Vec<u8>) -> Result<RelayRefusal, LatchError> {
    guard(|| {
        let (code, message) = match serde_json::from_slice::<ErrorBody>(&body) {
            // A code this version does not know says nothing it can act
            // on: the status decides, as when there is no body.
            Ok(ErrorBody { code: ErrorCode::Unknown(_), .. }) | Err(_) => (code_for_status(status), None),
            Ok(body) => {
                (RelayErrorCode::from_proto(body.code), Some(body.message.chars().take(MAX_REFUSAL_MESSAGE).collect()))
            }
        };
        Ok(RelayRefusal { code, message, sealed_envelope: code.sealed_envelope() })
    })
}

/// Decodes base64url without padding, the form the protocol uses for
/// ciphertext in JSON. For an envelope that arrives in a push payload.
///
/// Errors: `InvalidArgument`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn decode_base64url(text: String) -> Result<Vec<u8>, LatchError> {
    guard(|| b64_decode(&text).map_err(|_| LatchError::InvalidArgument("the text is not base64url without padding")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &str) -> RelayRequest {
        RelayRequest { method: "GET".into(), path: path.into(), body: Vec::new() }
    }

    /// The reference phone signs the path and query its HTTP library puts on
    /// the request line. This library works them out itself, so the two are
    /// compared here on the URLs a relay may have.
    #[test]
    fn signed_path_matches_what_an_http_client_sends() {
        let path = "/v1/devices/dev_1/events?after=3";
        for base in [
            "https://relay.example",
            "https://relay.example/",
            "http://127.0.0.1:8787",
            "https://relay.example/latch",
            "https://relay.example/latch/",
            "https://relay.example:8443/a/b//",
        ] {
            let built = http_request(base, &request(path), None).unwrap();
            let uri: http::Uri = built.url.parse().unwrap();
            let on_the_wire = uri.path_and_query().unwrap().as_str();
            let split = relay_base(base).unwrap();
            assert_eq!(format!("{}{path}", split.prefix), on_the_wire, "{base}");
            assert_eq!(built.url, format!("{}{path}", base.trim_end_matches('/')), "{base}");
        }
    }

    #[test]
    fn odd_relay_urls_and_paths_are_refused() {
        for base in [
            "",
            "relay.example",
            "ftp://relay.example",
            "https://",
            "https:///v1",
            "https://user@relay.example",
            "https://relay.example/?x=1",
            "https://relay.example/#top",
            "https://relay.example/a b",
            "HTTPS://relay.example",
            // Plain http is for a relay on this machine only.
            "http://relay.example",
            "http://192.168.1.20:8787",
            " https://relay.example",
        ] {
            assert!(
                matches!(http_request(base, &request("/v1/x"), None), Err(LatchError::InvalidArgument(_))),
                "{base:?} was accepted"
            );
        }
        for path in ["", "v1/x", "/v1/x#y", "/v1/ x", "/v1/\u{e9}"] {
            assert!(
                matches!(
                    http_request("https://relay.example", &request(path), None),
                    Err(LatchError::InvalidArgument(_))
                ),
                "{path:?} was accepted"
            );
        }
        let mut odd = request("/v1/x");
        odd.method = "GET /".into();
        assert!(matches!(http_request("https://relay.example", &odd, None), Err(LatchError::InvalidArgument(_))));
    }

    #[test]
    fn path_segments_cannot_leave_their_place() {
        assert_eq!(path_segment("evt_01JFD8K9W2"), Some("evt_01JFD8K9W2"));
        assert_eq!(path_segment("a.b-c_d"), Some("a.b-c_d"));
        let too_long = "e".repeat(65);
        for bad in ["", ".", "..", "a/b", "a?b", "a#b", "a%2fb", "a b", "\u{e9}", too_long.as_str()] {
            assert_eq!(path_segment(bad), None, "{bad:?} was accepted");
        }
    }

    /// The status this library reads without a body is the status the
    /// protocol fixes for that code.
    #[test]
    fn status_and_code_agree_with_the_protocol() {
        use latch_proto::phone::http_status;
        for code in ErrorCode::ALL {
            let status = http_status(&code);
            let read = code_for_status(status);
            let same_status: Vec<ErrorCode> = ErrorCode::ALL.into_iter().filter(|c| http_status(c) == status).collect();
            assert!(
                same_status.into_iter().any(|c| RelayErrorCode::from_proto(c) == read),
                "{status} is read as {read:?}, which the protocol answers with another status"
            );
        }
        // The two statuses that stand for two codes each.
        assert_eq!(code_for_status(400), RelayErrorCode::BadRequest);
        assert_eq!(code_for_status(429), RelayErrorCode::RateLimited);
        // A proxy's 403 is a 401.
        assert_eq!(code_for_status(403), RelayErrorCode::Unauthorized);
        for status in [502, 503, 599] {
            assert_eq!(code_for_status(status), RelayErrorCode::Internal);
        }
        for status in [0, 200, 204, 301, 302, 307, 405, 418, 600] {
            assert_eq!(code_for_status(status), RelayErrorCode::Unrecognized, "{status}");
        }
    }
}
