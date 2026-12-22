//! The phone's requests to the relay: what to send, and how to sign it.
//!
//! This library does no network I/O. It says what to send, and the app sends
//! it with its own HTTP client.

use latch_proto::encoding::{b64_decode, b64_encode};
use latch_proto::ids::unix_ms;
use latch_proto::phone::{
    request_signing_input, DeviceEventsResponse, HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use latch_proto::relay::DeliveryKind as ProtoDeliveryKind;

use crate::error::{guard, LatchError};
use crate::keys::auth_identity;
use crate::pairing::PushRegistration;

/// One request to the relay, before it is signed.
///
/// A request stays valid for as long as its content does, so the app can
/// store it and send it again later. Each attempt needs a fresh signature
/// from [`sign_request`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayRequest {
    /// `GET`, `POST` or `PUT`.
    pub method: String,
    /// Path and query below the relay's base URL, starting with `/v1/`.
    pub path: String,
    /// The body to send, byte for byte. Empty for `GET`.
    pub body: Vec<u8>,
}

/// One HTTP header.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HttpHeader {
    /// The header's name, in lower case.
    pub name: String,
    /// The header's value.
    pub value: String,
}

/// A request ready to send. Send every part unchanged.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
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

/// Checks that an identifier is safe as one segment of a URL path.
/// Identifiers come from the pairing link and from events, so one that could
/// point a request somewhere else is refused.
pub(crate) fn path_segment(id: &str) -> Option<&str> {
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    (!id.is_empty() && id.chars().all(safe)).then_some(id)
}

/// Characters allowed in the parts of a URL this library puts together.
fn url_text(text: &str) -> bool {
    text.chars().all(|c| c.is_ascii_graphic() && c != '#')
}

/// A relay base URL split into scheme and host, and the path below them.
struct RelayBase<'a> {
    origin: &'a str,
    prefix: &'a str,
}

fn relay_base(relay_url: &str) -> Result<RelayBase<'_>, LatchError> {
    let bad = LatchError::InvalidArgument("the relay URL is not a plain http or https URL");
    let scheme_len = if relay_url.starts_with("https://") {
        8
    } else if relay_url.starts_with("http://") {
        7
    } else {
        return Err(bad);
    };
    let rest = &relay_url[scheme_len..];
    let host_len = rest.find('/').unwrap_or(rest.len());
    let (host, prefix) = rest.split_at(host_len);
    // No user name, query or fragment: the base is joined with a path.
    if host.is_empty() || !url_text(relay_url) || relay_url.contains(['@', '?']) {
        return Err(bad);
    }
    Ok(RelayBase { origin: &relay_url[..scheme_len + host_len], prefix: prefix.trim_end_matches('/') })
}

/// Joins a request to the relay's base URL and, given a signer, signs it.
pub(crate) fn http_request(
    relay_url: &str,
    request: &RelayRequest,
    signer: Option<(&[u8], &str)>,
) -> Result<HttpRequest, LatchError> {
    let base = relay_base(relay_url)?;
    let method = request.method.to_ascii_uppercase();
    if method.is_empty() || !method.chars().all(|c| c.is_ascii_uppercase()) {
        return Err(LatchError::InvalidArgument("the request method is not a word"));
    }
    if !request.path.starts_with('/') || !url_text(&request.path) {
        return Err(LatchError::InvalidArgument("the request path is not a URL path"));
    }
    // What goes on the request line, including any path in the relay's URL.
    let path_and_query = format!("{}{}", base.prefix, request.path);
    let mut headers = Vec::new();
    if !request.body.is_empty() {
        headers.push(HttpHeader { name: "content-type".into(), value: "application/json".into() });
    }
    if let Some((auth_key, device_id)) = signer {
        if path_segment(device_id).is_none() {
            return Err(LatchError::InvalidArgument("the device identifier is not valid"));
        }
        let key = auth_identity(auth_key)?;
        let timestamp = unix_ms();
        let input = request_signing_input(&method, &path_and_query, timestamp, device_id, &request.body);
        headers.push(HttpHeader { name: HEADER_DEVICE.into(), value: device_id.to_owned() });
        headers.push(HttpHeader { name: HEADER_TIMESTAMP.into(), value: timestamp.to_string() });
        headers.push(HttpHeader { name: HEADER_SIGNATURE.into(), value: b64_encode(&key.sign(&input)) });
    }
    Ok(HttpRequest { method, url: format!("{}{}", base.origin, path_and_query), headers, body: request.body.clone() })
}

/// Signs a request with the auth key and joins it to the relay's base URL.
///
/// The result carries the three headers `latch-device`, `latch-timestamp`
/// and `latch-signature`, and `content-type` when there is a body. The
/// timestamp is this device's clock; the relay refuses a request more than
/// five minutes off its own, so sign just before sending and sign again for
/// every retry.
///
/// Errors: `InvalidKey` (the auth key is not 32 bytes), `InvalidArgument`
/// (the relay URL, the device identifier or the request is malformed).
#[uniffi::export]
pub fn sign_request(
    auth_key: Vec<u8>,
    device_id: String,
    relay_url: String,
    request: RelayRequest,
) -> Result<HttpRequest, LatchError> {
    guard(|| {
        let auth_key = zeroize::Zeroizing::new(auth_key);
        http_request(&relay_url, &request, Some((&auth_key, &device_id)))
    })
}

/// The request that fetches what the relay holds for this phone.
///
/// `after_seq` is the highest [`QueuedEnvelope::seq`] the phone has handled,
/// or 0. Read the answer with [`parse_events_response`].
///
/// Errors: `InvalidArgument` (the device identifier is malformed).
#[uniffi::export]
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

/// The request that registers or replaces this phone's push tokens.
///
/// Errors: `InvalidArgument` (the device identifier is malformed).
#[uniffi::export]
pub fn push_token_request(device_id: String, push: PushRegistration) -> Result<RelayRequest, LatchError> {
    guard(|| {
        let id = path_segment(&device_id).ok_or(LatchError::InvalidArgument("the device identifier is not valid"))?;
        let body = serde_json::to_vec(&push.into_proto()).map_err(|_| LatchError::Internal)?;
        Ok(RelayRequest { method: "PUT".into(), path: format!("/v1/devices/{id}/push-token"), body })
    })
}

/// How the relay delivered an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeliveryKind {
    /// A visible notification.
    Alert,
    /// A silent push.
    Background,
    /// A Live Activity update only.
    LiveActivity,
}

/// One envelope waiting for this phone.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QueuedEnvelope {
    /// The relay's delivery counter for this phone, starting at 1. Pass the
    /// highest one handled as `after_seq` next time. It is not the
    /// envelope's own sequence number.
    pub seq: u64,
    /// The event's identifier as the relay knows it. Not authenticated:
    /// trust the one inside the envelope.
    pub event_id: String,
    /// How the relay delivered it.
    pub kind: DeliveryKind,
    /// When the relay drops it. Not authenticated: trust the event's own
    /// expiry.
    pub expires_at_unix_ms: u64,
    /// Pass this to `open_envelope`.
    pub envelope: Vec<u8>,
}

/// The relay's answer to [`events_request`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EventsResponse {
    /// False until the workstation accepts the pairing. This is the relay's
    /// word; the workstation's own is the `Paired` message.
    pub paired: bool,
    /// Waiting envelopes, lowest `seq` first. Open them in this order.
    pub envelopes: Vec<QueuedEnvelope>,
    /// Events decided elsewhere. Clear them from the screen.
    pub resolved: Vec<String>,
}

/// Reads the body of the relay's answer to [`events_request`].
///
/// Errors: `InvalidArgument` (the body is not the JSON the protocol
/// defines).
#[uniffi::export]
pub fn parse_events_response(body: Vec<u8>) -> Result<EventsResponse, LatchError> {
    guard(|| {
        let response: DeviceEventsResponse = serde_json::from_slice(&body)
            .map_err(|_| LatchError::InvalidArgument("the body is not an events response"))?;
        let mut envelopes: Vec<QueuedEnvelope> = response
            .events
            .into_iter()
            .map(|queued| QueuedEnvelope {
                seq: queued.seq,
                event_id: queued.event_id,
                kind: match queued.kind {
                    ProtoDeliveryKind::Alert => DeliveryKind::Alert,
                    ProtoDeliveryKind::Background => DeliveryKind::Background,
                    ProtoDeliveryKind::LiveActivity => DeliveryKind::LiveActivity,
                },
                expires_at_unix_ms: queued.expires_at_unix_ms,
                envelope: queued.ciphertext,
            })
            .collect();
        envelopes.sort_by_key(|e| e.seq);
        Ok(EventsResponse { paired: response.paired, envelopes, resolved: response.resolved })
    })
}

/// Decodes base64url without padding, the form the protocol uses for
/// ciphertext in JSON. For an envelope that arrives in a push payload.
///
/// Errors: `InvalidArgument`.
#[uniffi::export]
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
        for bad in ["", "..", "a/b", "a?b", "a#b", "a%2fb", "a b"] {
            assert_eq!(path_segment(bad), None, "{bad:?} was accepted");
        }
    }
}
