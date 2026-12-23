//! Routes: the workstation's WebSocket upgrade and the phone's HTTP requests.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::header::{ACCESS_CONTROL_EXPOSE_HEADERS, CONTENT_TYPE, HOST};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::map_response;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use http_body_util::BodyExt;
use latch_proto::ids::{is_valid_id, unix_ms};
use latch_proto::phone::{
    http_status, DecisionRequest, ErrorBody, MessageRequest, PairCompleteRequest, PushRegistration,
    SessionBrokenRequest, HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use latch_proto::relay::{signing_host, workstation_id_from_query, ErrorCode};
use serde::Deserialize;

use crate::auth::{self, SignedHeaders};
use crate::rate::TokenBucket;
use crate::state::Refusal;
use crate::{ws, Shared};

/// How much of an oversized body is read and thrown away before answering,
/// so the client gets the answer instead of a broken connection.
const DRAIN_BYTES: usize = 32 * 1024 * 1024;
/// How many per-connection buckets are kept before idle ones are dropped.
const MAX_BUCKETS: usize = 4096;

struct ApiError(Refusal);

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        ApiError(refusal)
    }
}

fn refuse(code: ErrorCode, message: &str) -> ApiError {
    ApiError(Refusal::new(code, message))
}

/// The HTTP status used for each error code: the table in
/// `latch_proto::phone::http_status`.
pub(crate) fn status_for(code: ErrorCode) -> StatusCode {
    StatusCode::from_u16(http_status(&code)).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let ApiError(Refusal { code, message }) = self;
        (status_for(code.clone()), Json(ErrorBody { code, message })).into_response()
    }
}

/// Per-connection request buckets, keyed by the client's address and port.
pub(crate) struct ConnectionRates {
    buckets: HashMap<SocketAddr, TokenBucket>,
}

impl ConnectionRates {
    pub(crate) fn new() -> Self {
        ConnectionRates { buckets: HashMap::new() }
    }

    fn take(&mut self, peer: SocketAddr, per_second: u32, burst: u32) -> bool {
        let now = Instant::now();
        if self.buckets.len() >= MAX_BUCKETS {
            self.buckets.retain(|_, b| now.saturating_duration_since(b.last_used()) < Duration::from_secs(60));
            if self.buckets.len() >= MAX_BUCKETS {
                // Too many live connections to track. Start again rather
                // than grow without bound.
                self.buckets.clear();
            }
        }
        self.buckets.entry(peer).or_insert_with(|| TokenBucket::new(per_second, burst, now)).take(now)
    }
}

pub(crate) fn router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route("/v1/ws", any(ws_upgrade))
        .route("/v1/pair/{slot_id}/complete", post(pair_complete))
        .route("/v1/devices/{device_id}/push-token", put(push_token))
        .route("/v1/devices/{device_id}/events", get(device_events))
        .route("/v1/devices/{device_id}/session-broken", post(session_broken))
        .route("/v1/devices/{device_id}/messages", post(phone_message))
        .route("/v1/events/{event_id}", get(device_event))
        .route("/v1/events/{event_id}/decision", post(decision))
        .route("/v1/push/web-key", get(web_push_key))
        .route("/v1/blobs/{blob_id}", get(blob_download).put(blob_upload))
        .fallback(|| async { refuse(ErrorCode::NotFound, "no such route") })
        .layer(map_response(expose_date))
        .with_state(shared)
}

/// Lets a page of another origin read `Date`. After a 401 a phone needs the
/// relay's time. The HTTP library writes `Date` itself into every answer.
async fn expose_date(mut response: Response) -> Response {
    response.headers_mut().insert(ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue::from_static("date"));
    response
}

/// The host the client believes it is talking to, lower-cased, as it wrote
/// it in the `Host` header.
fn request_host(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| uri.authority().map(|a| a.as_str().to_owned()))
        .map(|host| host.to_ascii_lowercase())
}

/// The relay host a hello signature must cover, and the URL prefix for blob
/// uploads. Both come from `public_url` when it is set, and from the request
/// otherwise.
///
/// The relay host follows `latch_proto::relay::signing_host`: this relay
/// serves plain HTTP, so a port the client wrote is dropped only when it is
/// 80. The upload prefix keeps the host as the client wrote it.
fn public_names(shared: &Shared, headers: &HeaderMap, uri: &Uri) -> Option<(String, String)> {
    if let Some((host, base)) = &shared.public {
        return Some((host.clone(), base.clone()));
    }
    names_for_host(&request_host(headers, uri)?)
}

/// The relay host and the upload prefix for a `Host` header value.
fn names_for_host(host_header: &str) -> Option<(String, String)> {
    if host_header.contains(['/', '?', '#']) {
        return None;
    }
    let base = format!("http://{host_header}");
    let host = signing_host(&base).ok()?;
    Some((host, base))
}

async fn ws_upgrade(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
    upgrade: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    // The address names the workstation. Without that there is no
    // WebSocket: the answer is an ordinary refused request. What it names is
    // a claim, and nothing is done with it here but to compare it with the
    // signed `hello` later.
    let named = workstation_id_from_query(uri.query())
        .map_err(|e| refuse(ErrorCode::BadRequest, &format!("the WebSocket address must name the workstation: {e}")))?
        .to_owned();
    let (host, upload_base) =
        public_names(&shared, &headers, &uri).ok_or_else(|| refuse(ErrorCode::BadRequest, "no usable Host header"))?;
    let max = shared.limits.max_frame_bytes;
    Ok(upgrade
        .max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| ws::serve(socket, shared, named, host, upload_base)))
}

fn check_rate(shared: &Shared, peer: SocketAddr) -> Result<(), ApiError> {
    let limits = &shared.limits;
    let allowed = shared.http_rates.lock().unwrap_or_else(|e| e.into_inner()).take(
        peer,
        limits.rate_per_second,
        limits.rate_burst,
    );
    if allowed {
        Ok(())
    } else {
        Err(refuse(ErrorCode::RateLimited, "too many requests on this connection"))
    }
}

/// Reads a request body of at most `cap` bytes.
///
/// A larger body is read to its end and thrown away (up to a fixed bound)
/// before the request is refused, so nothing oversized is ever held in
/// memory and the client can still read the refusal.
async fn read_body(body: Body, cap: usize) -> Result<Vec<u8>, ApiError> {
    let mut body = body;
    let mut data = Vec::new();
    let mut seen = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| refuse(ErrorCode::BadRequest, "the request body could not be read"))?;
        let Ok(chunk) = frame.into_data() else { continue };
        seen = seen.saturating_add(chunk.len());
        if seen <= cap {
            data.extend_from_slice(&chunk);
        } else {
            data = Vec::new();
            if seen > DRAIN_BYTES {
                break;
            }
        }
    }
    if seen > cap {
        return Err(refuse(ErrorCode::TooLarge, "the request body is too large"));
    }
    Ok(data)
}

fn parse_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|e| refuse(ErrorCode::BadRequest, &format!("the body is not valid: {e}")))
}

fn header<'a>(parts: &'a Parts, name: &str) -> Option<&'a str> {
    parts.headers.get(name).and_then(|v| v.to_str().ok())
}

/// Checks the three `Latch-*` headers and returns the device identifier.
///
/// When the path names a device, it must be the device that signed.
fn signed_device(shared: &Shared, parts: &Parts, body: &[u8], path_device: Option<&str>) -> Result<String, ApiError> {
    signed_request(shared, parts, body, path_device).map(|(device_id, _)| device_id)
}

/// Checks a signed request. Returns the device that signed it and the
/// timestamp it signed.
fn signed_request(
    shared: &Shared,
    parts: &Parts,
    body: &[u8],
    path_device: Option<&str>,
) -> Result<(String, u64), ApiError> {
    let unauthorized = |message: &str| refuse(ErrorCode::Unauthorized, message);
    let headers = SignedHeaders {
        device_id: header(parts, HEADER_DEVICE).ok_or_else(|| unauthorized("the Latch-Device header is missing"))?,
        timestamp: header(parts, HEADER_TIMESTAMP)
            .ok_or_else(|| unauthorized("the Latch-Timestamp header is missing"))?,
        signature: header(parts, HEADER_SIGNATURE)
            .ok_or_else(|| unauthorized("the Latch-Signature header is missing"))?,
    };
    if path_device.is_some_and(|id| id != headers.device_id) {
        return Err(unauthorized("the request is for another device"));
    }
    let now = unix_ms();
    let auth_key =
        shared.state().device_auth_key(now, headers.device_id).ok_or_else(|| unauthorized("unknown device"))?;
    let path_and_query = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let timestamp = auth::check_device_request(&headers, &auth_key, parts.method.as_str(), path_and_query, body, now)?;
    Ok((headers.device_id.to_owned(), timestamp))
}

async fn pair_complete(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(slot_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    let body = read_body(request.into_body(), shared.limits.max_pair_body_bytes).await?;
    let complete: PairCompleteRequest = parse_json(&body)?;
    shared.state().pair_complete(unix_ms(), &slot_id, complete)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn push_token(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(device_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    let (parts, body) = request.into_parts();
    let body = read_body(body, shared.limits.max_push_body_bytes).await?;
    let (device_id, timestamp) = signed_request(&shared, &parts, &body, Some(&device_id))?;
    // A body that is not a valid registration is refused whatever its
    // timestamp. Only then is it compared with the one the relay holds.
    let registration: PushRegistration = parse_json(&body)?;
    shared.state().set_push(unix_ms(), &device_id, timestamp, registration)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after: u64,
}

async fn device_events(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(device_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    let (parts, body) = request.into_parts();
    let body = read_body(body, 0).await?;
    let device_id = signed_device(&shared, &parts, &body, Some(&device_id))?;
    let Query(query) = Query::<EventsQuery>::try_from_uri(&parts.uri)
        .map_err(|_| refuse(ErrorCode::BadRequest, "after must be a whole number"))?;
    let events = shared.state().device_events(unix_ms(), &device_id, query.after)?;
    Ok(Json(events).into_response())
}

async fn device_event(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(event_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    let (parts, body) = request.into_parts();
    let body = read_body(body, 0).await?;
    let device_id = signed_device(&shared, &parts, &body, None)?;
    let event = shared.state().device_event(unix_ms(), &device_id, &event_id)?;
    Ok(Json(event).into_response())
}

/// Not signed: a web app needs the key before it is paired, and it is
/// public.
async fn web_push_key(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    let key = shared.state().web_push_key()?;
    Ok(Json(key).into_response())
}

async fn decision(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(event_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    let (parts, body) = request.into_parts();
    let body = read_body(body, shared.limits.max_decision_body_bytes).await?;
    let device_id = signed_device(&shared, &parts, &body, None)?;
    let decision: DecisionRequest = parse_json(&body)?;
    shared.state().decision(unix_ms(), &device_id, &event_id, decision.ciphertext)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn phone_message(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(device_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    let (parts, body) = request.into_parts();
    let body = read_body(body, shared.limits.max_decision_body_bytes).await?;
    let device_id = signed_device(&shared, &parts, &body, Some(&device_id))?;
    let message: MessageRequest = parse_json(&body)?;
    // 204 says that the relay holds the message for the workstation, and
    // nothing about what became of it.
    shared.state().phone_message(unix_ms(), &device_id, message)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn session_broken(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(device_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    let (parts, body) = request.into_parts();
    let body = read_body(body, shared.limits.max_push_body_bytes).await?;
    let device_id = signed_device(&shared, &parts, &body, Some(&device_id))?;
    let request: SessionBrokenRequest = parse_json(&body)?;
    shared.state().session_broken_from_device(unix_ms(), &device_id, request.notice)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn blob_download(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(blob_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    let (parts, body) = request.into_parts();
    let body = read_body(body, 0).await?;
    let device_id = signed_device(&shared, &parts, &body, None)?;
    let data = shared.state().blob_get(unix_ms(), &device_id, &blob_id)?;
    Ok(([(CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

/// The upload URL handed out in `blob.ticket`. Not signed: the blob
/// identifier is the capability, and only bytes with the size and hash the
/// workstation announced are stored.
async fn blob_upload(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(blob_id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    check_rate(&shared, peer)?;
    if !is_valid_id(&blob_id) {
        return Err(refuse(ErrorCode::NotFound, "unknown or expired blob"));
    }
    let size = shared.state().blob_upload_size(unix_ms(), &blob_id)?;
    let cap = usize::try_from(size).unwrap_or(usize::MAX);
    let data = read_body(request.into_body(), cap).await?;
    shared.state().blob_put(unix_ms(), &blob_id, data)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signed_host_drops_only_the_default_port() {
        let names = names_for_host;
        let pair = |host: &str, base: &str| Some((host.to_owned(), base.to_owned()));
        assert_eq!(names("127.0.0.1:8787"), pair("127.0.0.1:8787", "http://127.0.0.1:8787"));
        assert_eq!(names("relay.example"), pair("relay.example", "http://relay.example"));
        // A client that wrote the default port out signs the same host as
        // one that left it off.
        assert_eq!(names("relay.example:80"), pair("relay.example", "http://relay.example:80"));
        assert_eq!(names("[::1]:8787"), pair("[::1]:8787", "http://[::1]:8787"));
        // A Host header that is not host[:port] names no relay.
        for bad in ["", "user@relay.example", "relay.example:port", "relay example", "relay.example/x", "a?b", "a#b"] {
            assert_eq!(names(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn statuses_follow_the_shared_table() {
        for code in ErrorCode::ALL {
            assert_eq!(status_for(code.clone()).as_u16(), http_status(&code), "{code:?}");
        }
        assert_eq!(status_for(ErrorCode::Expired), StatusCode::GONE);
        assert_eq!(status_for(ErrorCode::TooLarge), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
