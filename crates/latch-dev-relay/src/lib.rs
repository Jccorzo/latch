//! A reference relay for Latch development and tests.
//!
//! The relay passes ciphertext between a workstation and its paired phones.
//! This one keeps everything in memory, has no accounts and no persistence,
//! and sends no push notifications: it writes a log line saying what it
//! would have pushed. It speaks exactly the shapes in [`latch_proto::relay`]
//! (the workstation's WebSocket at `/v1/ws`) and [`latch_proto::phone`] (the
//! phone's HTTP requests). Choices it makes where those types leave behaviour
//! open are listed in `NOTES.md` next to this crate's manifest.
//!
//! It is a development tool. It serves plain HTTP, and anyone who can reach
//! it can register a workstation. Listen on the loopback address, or put a
//! TLS proxy in front and set [`Config::public_url`].
//!
//! # The relay holds no key that opens an envelope
//!
//! This is visible in the code. Outside its tests, this crate uses one item
//! from `latch-crypto`: `latch_crypto::keys::verify_signature`, called from
//! the `auth` module to check a workstation's hello and a phone's request
//! signature. It never names `latch_crypto::session` or
//! `latch_crypto::pairing`, so it has no way to derive a session, open an
//! envelope or seal one. A test in this crate reads the sources and fails if
//! that changes.
//!
//! # The relay host in the hello signature
//!
//! A workstation signs the challenge nonce, the relay host and its own
//! identifier ([`latch_proto::relay::hello_signing_input`]). This relay takes
//! the host from the `Host` header of the WebSocket request and applies the
//! rule of the specification ([`latch_proto::relay::signing_host`]): lower
//! case, and the port only when it is not 80, the default of the plain HTTP
//! this relay serves (`127.0.0.1:8787`, `relay.example`). A client signs
//! `signing_host` of the URL it dials, so a default port that is spelled out
//! in the URL does not matter. When [`Config::public_url`] is set, the same
//! rule is applied to it instead, for deployments behind a proxy that
//! rewrites `Host` or ends TLS.
//!
//! # Tests
//!
//! The rules are tested in this crate without a network (`state`, `auth`).
//! The tests that talk to a running relay need a workstation and a phone, so
//! they live in `latch-conformance`, which also holds the suite this relay
//! must pass.
//!
//! # Use in tests
//!
//! ```no_run
//! # async fn demo() -> std::io::Result<()> {
//! let relay = latch_dev_relay::Relay::spawn(latch_dev_relay::Config::default()).await?;
//! println!("relay at {}", relay.base_url);
//! relay.shutdown().await;
//! # Ok(())
//! # }
//! ```
//!
//! Code that has no async runtime can use [`Relay::spawn_background`].

#![warn(missing_docs)]

mod auth;
mod http;
mod log;
mod memory;
mod messages;
mod rate;
mod state;
mod ws;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use latch_proto::ids::unix_ms;
use latch_proto::phone::WebPushKey;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

pub use latch_proto::phone::ErrorBody;

/// Size and count limits. The defaults suit development; tests lower them to
/// reach a limit quickly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Largest WebSocket message from a workstation, in bytes.
    pub max_frame_bytes: usize,
    /// Largest body of `POST /v1/pair/{slot_id}/complete`.
    pub max_pair_body_bytes: usize,
    /// Largest body of `PUT /v1/devices/{device_id}/push-token` and of
    /// `POST /v1/devices/{device_id}/session-broken`.
    pub max_push_body_bytes: usize,
    /// Largest body of `POST /v1/events/{event_id}/decision` and of
    /// `POST /v1/devices/{device_id}/messages`.
    pub max_decision_body_bytes: usize,
    /// Largest single envelope, after base64url decoding.
    pub max_ciphertext_bytes: usize,
    /// Largest blob.
    pub max_blob_bytes: u64,
    /// Most devices one `event.send` may name.
    pub max_deliveries_per_event: usize,
    /// Most events waiting for one device.
    pub max_queue_per_device: usize,
    /// Most frames held for a workstation that is not connected. Also the
    /// most decisions kept for a workstation that has not acknowledged them,
    /// counted apart from the held frames.
    pub max_held_frames: usize,
    /// Most messages taken for one device in one direction on one day of
    /// UTC: `message.send`, and `POST /v1/devices/{device_id}/messages`. A
    /// relay lets at least `latch_proto::relay::MIN_MESSAGES_PER_DAY` pass.
    pub max_messages_per_day: u32,
    /// Most pairing slots one workstation may have open.
    pub max_open_slots: usize,
    /// Most blobs stored for one workstation.
    pub max_blobs: usize,
    /// Most workstations registered.
    pub max_workstations: usize,
    /// Most devices registered.
    pub max_devices: usize,
    /// Frames or requests per second allowed on one connection. Zero means
    /// the burst is never refilled.
    pub rate_per_second: u32,
    /// Frames or requests one connection may send in a burst.
    pub rate_burst: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_frame_bytes: 1024 * 1024,
            // Both may hold a push registration, whose tokens alone can be
            // ten times 4096 bytes.
            max_pair_body_bytes: 64 * 1024,
            max_push_body_bytes: 64 * 1024,
            max_decision_body_bytes: 128 * 1024,
            max_ciphertext_bytes: 96 * 1024,
            max_blob_bytes: 8 * 1024 * 1024,
            max_deliveries_per_event: 16,
            max_queue_per_device: 1000,
            max_held_frames: 256,
            max_messages_per_day: 1000,
            max_open_slots: 16,
            max_blobs: 16,
            max_workstations: 1024,
            max_devices: 4096,
            rate_per_second: latch_proto::relay::MIN_FRAMES_PER_SECOND,
            rate_burst: latch_proto::relay::MIN_FRAMES_AT_ONCE,
        }
    }
}

/// How to run a relay.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address to listen on. The default is `127.0.0.1:0`: the loopback
    /// address and a free port.
    pub listen: SocketAddr,
    /// When set, a workstation may send this many pushes, after which
    /// `event.send` is refused with `quota_exceeded`. Each delivery in an
    /// accepted `event.send` counts as one push. The count never resets.
    pub pushes_limit: Option<u32>,
    /// Entitlement names reported in `hello_ack`, after the names of what
    /// the relay can do (`decision_ack`, `results`, `messages`, `commands`,
    /// `live_activity`).
    pub features: Vec<String>,
    /// False to behave like a relay from before `decision.ack`,
    /// `message.send`, results, messages of phones and the card: it names
    /// none of these features in `hello_ack`, numbers no decision, answers
    /// `bad_request` to the frames and 404 to a phone's message. For testing
    /// how a workstation and a phone work against such a relay.
    pub new_frames: bool,
    /// The URL clients use to reach this relay, such as
    /// `https://relay.example`, when a proxy sits in front. Its host is the
    /// relay host a hello signature must cover, and it prefixes blob upload
    /// URLs. Without it both come from each request's `Host` header.
    pub public_url: Option<String>,
    /// How long a pairing slot stays open, and how long the workstation then
    /// has to accept or reject. Five minutes.
    pub slot_ttl: Duration,
    /// How long a blob is kept after its ticket is given out. One hour.
    pub blob_ttl: Duration,
    /// How long a new connection has to send `hello`. Ten seconds.
    pub hello_timeout: Duration,
    /// The key this relay names in `GET /v1/push/web-key`. A `web_push`
    /// registration made for another key is refused; without a key every one
    /// is. The default is [`development_web_push_key`].
    pub web_push_key: Option<WebPushKey>,
    /// Size and count limits.
    pub limits: Limits,
    /// Print log lines to standard error. They are kept in memory either way;
    /// see [`RelayHandle::log_lines`].
    pub log_to_stderr: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            pushes_limit: None,
            features: Vec::new(),
            new_frames: true,
            public_url: None,
            slot_ttl: Duration::from_secs(5 * 60),
            blob_ttl: Duration::from_secs(60 * 60),
            hello_timeout: Duration::from_secs(10),
            web_push_key: Some(development_web_push_key()),
            limits: Limits::default(),
            log_to_stderr: false,
        }
    }
}

/// A key for development: a browser takes it, so a web app can subscribe
/// and register. This relay sends no pushes, so it needs no private half and
/// has none: the point is the example of RFC 8292, section 2.4.
pub fn development_web_push_key() -> WebPushKey {
    const POINT: &str = "BA1Hxzyi1RUM1b5wjxsn7nGxAszw2u61m164i3MrAIxHF6YK5h4SDYic-dRuU_RCPCfA5aq9ojSwk5Y2EmClBPs";
    let public_key = latch_proto::encoding::b64_decode(POINT).expect("valid base64url");
    WebPushKey::new("wpk_development".into(), public_key).expect("a valid key")
}

/// What every connection shares.
pub(crate) struct Shared {
    state: Mutex<state::State>,
    pub(crate) log: Arc<log::Log>,
    pub(crate) limits: Limits,
    pub(crate) hello_timeout: Duration,
    /// Host and URL prefix from [`Config::public_url`].
    pub(crate) public: Option<(String, String)>,
    pub(crate) shutdown: watch::Sender<bool>,
    pub(crate) http_rates: Mutex<http::ConnectionRates>,
}

impl Shared {
    /// Locks the state. The lock is never held across an `await`.
    pub(crate) fn state(&self) -> MutexGuard<'_, state::State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Splits `https://host[:port]` into the relay host a hello must sign
/// (`latch_proto::relay::signing_host`: lower case, and the port only when it
/// is not the default of the scheme) and the URL without a trailing slash.
fn parse_public_url(url: &str) -> io::Result<(String, String)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "public_url must be http(s)://host[:port]");
    let trimmed = url.trim_end_matches('/');
    let rest = trimmed.strip_prefix("https://").or_else(|| trimmed.strip_prefix("http://")).ok_or_else(invalid)?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return Err(invalid());
    }
    let scheme = &trimmed[..trimmed.len() - rest.len()];
    let host = latch_proto::relay::signing_host(trimmed).map_err(|_| invalid())?;
    Ok((host, format!("{scheme}{}", rest.to_ascii_lowercase())))
}

/// Entry point: starts relays.
pub struct Relay;

impl Relay {
    /// Starts a relay on the current Tokio runtime and returns once it is
    /// listening.
    pub async fn spawn(config: Config) -> io::Result<RelayHandle> {
        let public = config.public_url.as_deref().map(parse_public_url).transpose()?;
        let listener = tokio::net::TcpListener::bind(config.listen).await?;
        let local_addr = listener.local_addr()?;
        let mut reachable = local_addr;
        if reachable.ip().is_unspecified() {
            reachable.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        let base_url = format!("http://{reachable}");

        let log = Arc::new(log::Log::new(config.log_to_stderr));
        let settings = state::Settings {
            pushes_limit: config.pushes_limit,
            features: config.features.clone(),
            new_frames: config.new_frames,
            slot_ttl_ms: config.slot_ttl.as_millis() as u64,
            blob_ttl_ms: config.blob_ttl.as_millis() as u64,
            web_push_key: config.web_push_key.clone(),
            limits: config.limits.clone(),
        };
        let (shutdown, mut stop) = watch::channel(false);
        let shared = Arc::new(Shared {
            state: Mutex::new(state::State::new(settings, log.clone(), unix_ms())),
            log: log.clone(),
            limits: config.limits,
            hello_timeout: config.hello_timeout,
            public,
            shutdown,
            http_rates: Mutex::new(http::ConnectionRates::new()),
        });
        let app = http::router(shared.clone()).into_make_service_with_connect_info::<SocketAddr>();
        let task = tokio::spawn(async move {
            let served = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = stop.changed().await;
                })
                .await;
            if let Err(e) = served {
                eprintln!("latch-dev-relay: server stopped: {e}");
            }
        });
        log.line(format!("listening on {base_url}"));
        Ok(RelayHandle { base_url, local_addr, shared, task: Some(task) })
    }

    /// Starts a relay on its own thread with its own runtime, for callers
    /// that are not async. The relay stops when the returned value is
    /// dropped.
    pub fn spawn_background(config: Config) -> io::Result<BackgroundRelay> {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let thread = std::thread::Builder::new().name("latch-dev-relay".into()).spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
                Ok(runtime) => runtime,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            runtime.block_on(async move {
                match Relay::spawn(config).await {
                    Ok(handle) => {
                        let _ = ready_tx.send(Ok((handle.base_url.clone(), handle.local_addr, handle.shared.clone())));
                        let _ = stop_rx.await;
                        handle.shutdown().await;
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                    }
                }
            });
        })?;
        let (base_url, local_addr, shared) =
            ready_rx.recv().map_err(|_| io::Error::other("the relay thread stopped before it was ready"))??;
        Ok(BackgroundRelay { base_url, local_addr, shared, stop: Some(stop_tx), thread: Some(thread) })
    }
}

/// A running relay started with [`Relay::spawn`].
///
/// Dropping the handle asks the relay to stop. [`RelayHandle::shutdown`] also
/// waits until it has.
pub struct RelayHandle {
    /// `http://<address>:<port>`, with no trailing slash. The WebSocket is at
    /// the same host; see [`RelayHandle::ws_url`].
    pub base_url: String,
    /// The address the relay is listening on.
    pub local_addr: SocketAddr,
    shared: Arc<Shared>,
    task: Option<JoinHandle<()>>,
}

fn ws_url(base_url: &str) -> String {
    format!("ws{}/v1/ws", base_url.strip_prefix("http").unwrap_or(base_url))
}

impl RelayHandle {
    /// The workstation WebSocket URL without its query:
    /// `ws://<address>:<port>/v1/ws`. A workstation opens it with
    /// `?workstation_id=<id>` added (`latch_proto::relay::websocket_path`).
    pub fn ws_url(&self) -> String {
        ws_url(&self.base_url)
    }

    /// Recent log lines, oldest first. This is where "would push" lines go.
    pub fn log_lines(&self) -> Vec<String> {
        self.shared.log.snapshot()
    }

    /// Stops the relay: closes every WebSocket, stops accepting connections
    /// and waits for the server to finish.
    pub async fn shutdown(mut self) {
        self.shared.shutdown.send_replace(true);
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(Duration::from_secs(5), &mut task).await.is_err() {
                task.abort();
            }
        }
    }
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        self.shared.shutdown.send_replace(true);
    }
}

/// A running relay started with [`Relay::spawn_background`]. It stops when
/// this value is dropped.
pub struct BackgroundRelay {
    /// `http://<address>:<port>`, with no trailing slash.
    pub base_url: String,
    /// The address the relay is listening on.
    pub local_addr: SocketAddr,
    shared: Arc<Shared>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl BackgroundRelay {
    /// The workstation WebSocket URL without its query:
    /// `ws://<address>:<port>/v1/ws`. A workstation opens it with
    /// `?workstation_id=<id>` added (`latch_proto::relay::websocket_path`).
    pub fn ws_url(&self) -> String {
        ws_url(&self.base_url)
    }

    /// Recent log lines, oldest first.
    pub fn log_lines(&self) -> Vec<String> {
        self.shared.log.snapshot()
    }
}

impl Drop for BackgroundRelay {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_url_is_split_into_host_and_prefix() {
        assert_eq!(
            parse_public_url("https://Relay.Example/").unwrap(),
            ("relay.example".to_owned(), "https://relay.example".to_owned())
        );
        assert_eq!(
            parse_public_url("http://127.0.0.1:9000").unwrap(),
            ("127.0.0.1:9000".to_owned(), "http://127.0.0.1:9000".to_owned())
        );
        // A default port that is written out is not part of the signed host.
        assert_eq!(
            parse_public_url("https://relay.example:443").unwrap(),
            ("relay.example".to_owned(), "https://relay.example:443".to_owned())
        );
        assert_eq!(
            parse_public_url("http://Relay.Example:80/").unwrap(),
            ("relay.example".to_owned(), "http://relay.example:80".to_owned())
        );
        assert_eq!(
            parse_public_url("https://relay.example:80").unwrap(),
            ("relay.example:80".to_owned(), "https://relay.example:80".to_owned())
        );
        assert!(parse_public_url("https://relay.example:port").is_err());
        assert!(parse_public_url("relay.example").is_err());
        assert!(parse_public_url("https://relay.example/base").is_err());
        assert!(parse_public_url("https://user@relay.example").is_err());
        assert!(parse_public_url("https://").is_err());
    }

    /// The claim in the crate docs, checked against the sources: outside
    /// tests, the only thing this crate takes from `latch-crypto` is
    /// `keys::verify_signature`.
    #[test]
    fn only_signature_verification_is_used_from_latch_crypto() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut uses = Vec::new();
        for entry in std::fs::read_dir(&src).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            // Test modules sit at the end of each file.
            let code = text.split("#[cfg(test)]").next().unwrap();
            for line in code.lines() {
                let line = line.trim();
                if line.starts_with("//") {
                    continue;
                }
                if line.contains("latch_crypto") {
                    uses.push(format!("{}: {line}", path.file_name().unwrap().to_string_lossy()));
                }
            }
        }
        assert_eq!(uses, vec!["auth.rs: use latch_crypto::keys::verify_signature;".to_owned()]);
    }
}
