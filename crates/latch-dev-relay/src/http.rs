//! Routes: the workstation's WebSocket upgrade and the phone's HTTP requests.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::header::{CONTENT_TYPE, HOST};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use http_body_util::BodyExt;
use latch_proto::ids::unix_ms;
use latch_proto::phone::{
    DecisionRequest, PairCompleteRequest, PushRegistration, HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use latch_proto::relay::ErrorCode;
use serde::{Deserialize, Serialize};

use crate::auth::{self, SignedHeaders};
use crate::rate::TokenBucket;
use crate::state::{valid_id, Refusal};
use crate::{ws, Shared};

/// How much of an oversized body is read and thrown away before answering,
/// so the client gets the answer instead of a broken connection.
const DRAIN_BYTES: usize = 32 * 1024 * 1024;
/// How many per-connection buckets are kept before idle ones are dropped.
const MAX_BUCKETS: usize = 4096;

/// The JSON body of every refused HTTP request.
#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    /// The same codes as the `error` frame on the WebSocket.
    pub code: ErrorCode,
    /// Text for a developer. Not for showing to a user.
    pub message: String,
}

struct ApiError(Refusal);

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        ApiError(refusal)
    }
}

fn refuse(code: ErrorCode, message: &str) -> ApiError {
    ApiError(Refusal::new(code, message))
}

/// The HTTP status used for each error code.
pub(crate) fn status_for(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::BadRequest | ErrorCode::UnsupportedVersion => StatusCode::BAD_REQUEST,
        ErrorCode::Unauthorized => StatusCode::UNAUTHORIZED,
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::Expired => StatusCode::GONE,
        ErrorCode::QuotaExceeded | ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let ApiError(Refusal { code, message }) = self;
        (status_for(code), Json(ErrorBody { code, message })).into_response()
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
        .route("/v1/events/{event_id}/decision", post(decision))
        .route("/v1/blobs/{blob_id}", get(blob_download).put(blob_upload))
        .fallback(|| async { refuse(ErrorCode::NotFound, "no such route") })
        .with_state(shared)
}

/// The host the client believes it is talking to, lower-cased.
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
fn public_names(shared: &Shared, headers: &HeaderMap, uri: &Uri) -> Option<(String, String)> {
    if let Some((host, base)) = &shared.public {
        return Some((host.clone(), base.clone()));
    }
    let host = request_host(headers, uri)?;
    let base = format!("http://{host}");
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
    let (host, upload_base) =
        public_names(&shared, &headers, &uri).ok_or_else(|| refuse(ErrorCode::BadRequest, "no Host header"))?;
    let max = shared.limits.max_frame_bytes;
    Ok(upgrade
        .max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| ws::serve(socket, shared, host, upload_base)))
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
    auth::check_device_request(&headers, &auth_key, parts.method.as_str(), path_and_query, body, now)?;
    Ok(headers.device_id.to_owned())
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
    let device_id = signed_device(&shared, &parts, &body, Some(&device_id))?;
    let registration: PushRegistration = parse_json(&body)?;
    shared.state().set_push(unix_ms(), &device_id, registration)?;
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
    if !valid_id(&blob_id) {
        return Err(refuse(ErrorCode::NotFound, "unknown or expired blob"));
    }
    let size = shared.state().blob_upload_size(unix_ms(), &blob_id)?;
    let cap = usize::try_from(size).unwrap_or(usize::MAX);
    let data = read_body(request.into_body(), cap).await?;
    shared.state().blob_put(unix_ms(), &blob_id, data)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
