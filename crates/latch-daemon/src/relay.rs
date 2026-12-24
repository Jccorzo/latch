//! The one outbound connection to the relay.
//!
//! A single task owns the WebSocket. It connects, answers the relay's
//! challenge, and then passes frames both ways until the connection ends.
//! After that it waits (longer after each failure, up to a cap, with a random
//! part so that many workstations do not come back at the same instant) and
//! connects again.
//!
//! This module knows nothing about events or devices. It reports what happens
//! as [`LinkEvent`]s on a bounded channel, in order, and takes frames to send
//! through [`Link::send`]. What must survive a lost connection is kept by the
//! caller, who sends it again when it sees [`LinkEvent::Connected`]: frames
//! still queued here when a connection ends are dropped.
//!
//! To verify: TLS connections are built the same way as in the conformance
//! suite (rustls with the aws-lc-rs provider and the public web roots), but
//! no test in this crate makes one; the tests use a relay on this machine
//! over plain HTTP.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use latch_proto::local::RelayDisconnectReason;
use latch_proto::relay::{
    hello_signing_input, Quota, RelayDevice, RelayFrame, WorkstationFrame, MIN_FRAMES_AT_ONCE, MIN_FRAMES_PER_SECOND,
};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_rustls::rustls;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::USER_AGENT;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::config::RelayUrl;
use crate::log::Logger;

/// Frames waiting to be written to the relay. After a login these can be the
/// kept frames, and an acknowledgement and a result for each of the few
/// hundred decisions the relay sends again.
const OUT_QUEUE: usize = 1024;
/// How many frames go out at once after a login. A quarter less than a relay
/// has to take, because `hello` and `ping` go out beside them.
const FRAMES_AT_ONCE: u32 = MIN_FRAMES_AT_ONCE * 3 / 4;
/// How many frames go out in a second after that.
const FRAMES_PER_SECOND: u32 = MIN_FRAMES_PER_SECOND * 3 / 4;
/// Largest frame we send. The relay closes the connection for a message
/// above 1 MiB.
pub const MAX_FRAME_BYTES: usize = 1_000_000;
/// Largest frame we read.
const MAX_READ_BYTES: usize = 2 * 1024 * 1024;

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
type Socket = WebSocketStream<Box<dyn Io>>;

/// What the relay said when it accepted the login.
#[derive(Debug, Clone)]
pub struct Welcome {
    /// Name of the plan.
    pub tier: String,
    /// Push quota.
    pub quota: Quota,
    /// The devices the relay knows for this workstation.
    pub devices: Vec<RelayDevice>,
    /// What the relay says it can do, and the plan's entitlements.
    pub features: Vec<String>,
    /// How many stored decisions and messages of phones the relay sends
    /// first.
    pub backlog: u32,
    /// The relay's clock when it answered.
    pub server_time_unix_ms: u64,
}

/// Something that happened on the connection.
#[derive(Debug)]
pub enum LinkEvent {
    /// Logged in. Sent before any frame of the new connection.
    Connected(Welcome),
    /// A frame from the relay.
    Frame(RelayFrame),
    /// An `error` frame that could not be read in full, for example one with
    /// an error code this version does not know. It still refuses whatever
    /// `reference` names.
    UnreadableError {
        /// The identifier the error refers to, when it had one.
        reference: Option<String>,
    },
    /// A `decision` or `message` frame that could not be read. It is one of
    /// those the relay announced (`hello_ack.backlog`), so it counts.
    UnreadableDelivery,
    /// The connection ended. Sent only after `Connected`.
    Disconnected,
}

/// Why a frame was not taken for sending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// There is no connection to the relay right now.
    #[error("the relay is not connected")]
    NotConnected,
    /// The queue of frames to send is full.
    #[error("too many frames are waiting for the relay")]
    Busy,
    /// The frame is larger than the relay accepts.
    #[error("the frame is too large for the relay")]
    TooLarge,
}

/// Signs a message with the workstation's identity key.
pub type Signer = Box<dyn Fn(&[u8]) -> [u8; 64] + Send + Sync>;

/// What the task needs to connect and log in.
pub struct LinkConfig {
    /// The relay.
    pub url: RelayUrl,
    /// Our workstation identifier.
    pub workstation_id: String,
    /// Our Ed25519 public identity key.
    pub identity_key: [u8; 32],
    /// Signs the login with the identity key.
    pub sign: Signer,
    /// TLS settings, built once by [`tls_config`].
    pub tls: Arc<rustls::ClientConfig>,
    /// Limit for each step of connecting and logging in.
    pub connect_timeout: Duration,
    /// First wait before reconnecting.
    pub reconnect_min: Duration,
    /// Longest wait before reconnecting.
    pub reconnect_max: Duration,
    /// How often a `ping` is sent.
    pub ping_interval: Duration,
    /// How long the relay may stay silent after a `ping`.
    pub pong_timeout: Duration,
}

/// Keeps the frames of one connection within what a relay has to take. A
/// relay that gets more may refuse them or close the connection, and after
/// the next login the same frames would go out again, too many once more.
struct Pace {
    /// How many frames may go out right now. The next one waits while this
    /// is under 1.
    ready: f64,
    counted_at: Instant,
}

impl Pace {
    fn new(now: Instant) -> Pace {
        Pace { ready: f64::from(FRAMES_AT_ONCE), counted_at: now }
    }

    /// When the next frame may go out: `now`, or a moment later.
    fn next_turn(&mut self, now: Instant) -> Instant {
        let passed = now.saturating_duration_since(self.counted_at).as_secs_f64();
        self.counted_at = now;
        self.ready = (self.ready + passed * f64::from(FRAMES_PER_SECOND)).min(f64::from(FRAMES_AT_ONCE));
        if self.ready >= 1.0 {
            return now;
        }
        now + Duration::from_secs_f64((1.0 - self.ready) / f64::from(FRAMES_PER_SECOND))
    }

    /// A frame goes out.
    fn count(&mut self) {
        self.ready -= 1.0;
    }
}

/// The next queued frame, not before `turn`.
async fn next_frame(queue: &mut mpsc::Receiver<String>, turn: Instant) -> Option<String> {
    if turn > Instant::now() {
        tokio::time::sleep_until(turn).await;
    }
    queue.recv().await
}

/// The sending side of the connection. Cheap to clone.
#[derive(Clone)]
pub struct Link {
    connected: Arc<AtomicBool>,
    /// Why there is no connection and since when. `None` while connected.
    down: Arc<Mutex<Option<Down>>>,
    out: mpsc::Sender<String>,
    /// When a frame last had to wait for its turn ([`Pace`]).
    held_back: Arc<Mutex<Option<Instant>>>,
    /// Counts requests to start the connection over.
    restart: Arc<watch::Sender<u64>>,
}

/// Why there is no connection, and since when (Unix milliseconds).
pub type Down = (RelayDisconnectReason, u64);

fn down_since_now(reason: RelayDisconnectReason) -> Arc<Mutex<Option<Down>>> {
    Arc::new(Mutex::new(Some((reason, latch_proto::ids::unix_ms()))))
}

impl Link {
    /// A link with no relay behind it: never connected.
    pub fn none() -> Link {
        let (out, _) = mpsc::channel(1);
        Link {
            connected: Arc::new(AtomicBool::new(false)),
            down: down_since_now(RelayDisconnectReason::NotConfigured),
            out,
            held_back: Arc::default(),
            restart: Arc::new(watch::channel(0).0),
        }
    }

    /// Why there is no connection to the relay and since when. `None`
    /// while connected.
    pub fn down(&self) -> Option<Down> {
        *self.down.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Drops the current connection, if there is one, and logs in again.
    /// For a relay that is connected and has stopped answering frames.
    pub fn restart(&self) {
        if self.is_connected() {
            self.restart.send_modify(|count| *count += 1);
        }
    }

    /// From when on the relay can have a frame that was queued at `queued`.
    /// A frame that waits here for its turn is not one that the relay does
    /// not answer.
    pub(crate) fn can_have_since(&self, queued: Instant) -> Instant {
        let held_back = *self.held_back.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        held_back.map_or(queued, |at| at.max(queued))
    }

    /// Whether we are logged in to the relay right now.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// Queues a frame for the relay. Never waits.
    pub fn send(&self, frame: &WorkstationFrame) -> Result<(), SendError> {
        if !self.is_connected() {
            return Err(SendError::NotConnected);
        }
        let text = serde_json::to_string(frame).expect("frames serialise");
        if text.len() > MAX_FRAME_BYTES {
            return Err(SendError::TooLarge);
        }
        self.out.try_send(text).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => SendError::Busy,
            mpsc::error::TrySendError::Closed(_) => SendError::NotConnected,
        })
    }
}

/// Builds the TLS settings: rustls with the aws-lc-rs provider, the public
/// web roots, and the certificates in `extra_roots_pem` when given.
pub fn tls_config(extra_roots_pem: Option<&[u8]>) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_roots_pem {
        let mut added = 0;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|e| format!("cannot read the extra certificates: {e}"))?;
            roots.add(cert).map_err(|e| format!("cannot use an extra certificate: {e}"))?;
            added += 1;
        }
        if added == 0 {
            return Err("the extra certificate file holds no certificate".to_owned());
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("cannot set up TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// How long to wait before connection attempt number `failures + 1`.
///
/// The wait doubles with each failure from `min` up to `max`. `random` picks
/// a point between half of that and all of it.
pub fn backoff_delay(failures: u32, min: Duration, max: Duration, random: u64) -> Duration {
    let min_ms = (min.as_millis() as u64).max(1);
    let max_ms = (max.as_millis() as u64).max(min_ms);
    let full = min_ms.saturating_mul(1u64.checked_shl(failures).unwrap_or(u64::MAX)).min(max_ms);
    let half = full / 2;
    Duration::from_millis(half + random % (full - half + 1))
}

/// Returns when the stop signal is set, or its sender is gone.
pub(crate) async fn wait_stop(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

fn random_u64() -> u64 {
    u64::from_le_bytes(latch_crypto::keys::random_bytes::<8>())
}

/// Starts the connection task. `events` receives what happens, in order.
/// Setting `stop` to true makes the task send what is queued, close the
/// connection and end.
pub fn spawn(
    config: LinkConfig,
    events: mpsc::Sender<LinkEvent>,
    log: Logger,
    stop: watch::Receiver<bool>,
) -> (Link, tokio::task::JoinHandle<()>) {
    let (out, queue) = mpsc::channel(OUT_QUEUE);
    let connected = Arc::new(AtomicBool::new(false));
    let down = down_since_now(RelayDisconnectReason::Connecting);
    let (restart, restarts) = watch::channel(0);
    let held_back = Arc::<Mutex<Option<Instant>>>::default();
    let link = Link {
        connected: connected.clone(),
        down: down.clone(),
        out,
        held_back: held_back.clone(),
        restart: Arc::new(restart),
    };
    let task = Task { config, events, log, stop, queue, held_back, connected, down, restarts };
    (link, tokio::spawn(task.run()))
}

struct Task {
    config: LinkConfig,
    events: mpsc::Sender<LinkEvent>,
    log: Logger,
    stop: watch::Receiver<bool>,
    queue: mpsc::Receiver<String>,
    held_back: Arc<Mutex<Option<Instant>>>,
    connected: Arc<AtomicBool>,
    down: Arc<Mutex<Option<Down>>>,
    restarts: watch::Receiver<u64>,
}

/// How one connection ended.
enum End {
    /// We were asked to stop.
    Stopped,
    /// The connection failed or was closed. The text is for the log.
    Lost(String),
}

impl Task {
    async fn run(mut self) {
        let mut failures: u32 = 0;
        loop {
            if *self.stop.borrow() {
                return;
            }
            let mut logged_in = false;
            let mut why = RelayDisconnectReason::Unreachable;
            let end = self.serve(&mut logged_in, &mut why).await;
            self.connected.store(false, Ordering::SeqCst);
            {
                // The time is that of the first failure: later attempts
                // change the reason and keep the time. A login clears both.
                let mut down = self.down.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let since = down.map_or_else(latch_proto::ids::unix_ms, |(_, since)| since);
                *down = Some((why, since));
            }
            // Whatever was queued for the connection that ended is dropped.
            // The caller sends what matters again after the next login.
            while self.queue.try_recv().is_ok() {}
            if logged_in {
                failures = 0;
                if self.events.send(LinkEvent::Disconnected).await.is_err() {
                    return;
                }
            }
            let reason = match end {
                End::Stopped => return,
                End::Lost(reason) => reason,
            };
            let delay = backoff_delay(failures, self.config.reconnect_min, self.config.reconnect_max, random_u64());
            failures = failures.saturating_add(1);
            self.log.warn(
                "relay.disconnected",
                &[("reason", json!(reason)), ("retry_in_ms", json!(delay.as_millis() as u64))],
            );
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                () = crate::relay::wait_stop(&mut self.stop) => return,
            }
        }
    }

    async fn connect(&self) -> Result<Socket, String> {
        let url = &self.config.url;
        let limit = self.config.connect_timeout;
        let tcp = tokio::time::timeout(limit, TcpStream::connect((url.host(), url.port())))
            .await
            .map_err(|_| "timed out connecting".to_owned())?
            .map_err(|e| format!("cannot connect: {e}"))?;
        let _ = tcp.set_nodelay(true);
        let stream: Box<dyn Io> = if url.tls() {
            let name = rustls::pki_types::ServerName::try_from(url.host().to_owned())
                .map_err(|_| "the relay host is not a TLS name".to_owned())?;
            let connector = tokio_rustls::TlsConnector::from(self.config.tls.clone());
            let stream = tokio::time::timeout(limit, connector.connect(name, tcp))
                .await
                .map_err(|_| "timed out in the TLS handshake".to_owned())?
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
            Box::new(stream)
        } else {
            Box::new(tcp)
        };
        // The `Host` header the library sends is the authority of this URL.
        // It is the same text that `signing_host` returns, and the relay
        // checks the login signature against the header.
        let mut ws = WebSocketConfig::default();
        ws.max_message_size = Some(MAX_READ_BYTES);
        ws.max_frame_size = Some(MAX_READ_BYTES);
        // The address names the workstation; the signed hello names it
        // again, and the relay refuses a login in which the two differ.
        let address = url
            .websocket_url(&self.config.workstation_id)
            .ok_or_else(|| "the workstation identifier cannot be written into the relay address".to_owned())?;
        // Some hosts challenge a client that names no user agent.
        let mut request =
            address.into_client_request().map_err(|e| format!("the relay address cannot be used: {e}"))?;
        request
            .headers_mut()
            .insert(USER_AGENT, HeaderValue::from_static(concat!("latchd/", env!("CARGO_PKG_VERSION"))));
        let handshake = tokio_tungstenite::client_async_with_config(request, stream, Some(ws));
        let (socket, _response) = tokio::time::timeout(limit, handshake)
            .await
            .map_err(|_| "timed out in the WebSocket handshake".to_owned())?
            .map_err(|e| format!("WebSocket handshake failed: {e}"))?;
        Ok(socket)
    }

    /// Reads the next text frame, skipping WebSocket control messages.
    async fn read_text(socket: &mut Socket) -> Result<String, String> {
        loop {
            match socket.next().await {
                None => return Err("the relay closed the connection".to_owned()),
                Some(Err(e)) => return Err(format!("read failed: {e}")),
                Some(Ok(Message::Text(text))) => return Ok(text.as_str().to_owned()),
                Some(Ok(Message::Close(_))) => return Err("the relay closed the connection".to_owned()),
                Some(Ok(Message::Binary(_))) => return Err("the relay sent a binary message".to_owned()),
                Some(Ok(_)) => {}
            }
        }
    }

    /// Logs in. `refused` is set when the relay answered and said no, as
    /// opposed to not answering.
    async fn login(&self, socket: &mut Socket, refused: &mut bool) -> Result<Welcome, String> {
        let limit = self.config.connect_timeout;
        let text = tokio::time::timeout(limit, Self::read_text(socket))
            .await
            .map_err(|_| "no challenge from the relay".to_owned())??;
        let nonce = match serde_json::from_str::<RelayFrame>(&text) {
            Ok(RelayFrame::Challenge { nonce, protocol_versions }) => {
                if !protocol_versions.contains(&latch_proto::PROTOCOL_VERSION) {
                    *refused = true;
                    return Err("the relay does not speak this protocol version".to_owned());
                }
                nonce
            }
            _ => return Err("the relay did not start with a challenge".to_owned()),
        };
        let input = hello_signing_input(&nonce, self.config.url.signing_host(), &self.config.workstation_id);
        let hello = WorkstationFrame::Hello {
            protocol_version: latch_proto::PROTOCOL_VERSION,
            workstation_id: self.config.workstation_id.clone(),
            identity_key: self.config.identity_key.to_vec(),
            signature: (self.config.sign)(&input).to_vec(),
            client: Some(format!("latchd/{}", env!("CARGO_PKG_VERSION"))),
        };
        let hello = serde_json::to_string(&hello).expect("frames serialise");
        tokio::time::timeout(limit, socket.send(Message::text(hello)))
            .await
            .map_err(|_| "timed out sending the login".to_owned())?
            .map_err(|e| format!("cannot send the login: {e}"))?;
        let text = tokio::time::timeout(limit, Self::read_text(socket))
            .await
            .map_err(|_| "no answer to the login".to_owned())??;
        match serde_json::from_str::<RelayFrame>(&text) {
            Ok(RelayFrame::HelloAck { tier, quota, devices, features, backlog, server_time_unix_ms, .. }) => {
                Ok(Welcome { tier, quota, devices, features, backlog, server_time_unix_ms })
            }
            Ok(RelayFrame::Error { code, .. }) => {
                *refused = true;
                Err(format!("the relay refused the login: {code:?}"))
            }
            _ => Err("the relay did not answer the login with hello_ack".to_owned()),
        }
    }

    /// Runs one connection. `why` is left at the reason to report if it
    /// ends: it changes as the connection gets further.
    async fn serve(&mut self, logged_in: &mut bool, why: &mut RelayDisconnectReason) -> End {
        let mut stop = self.stop.clone();
        let write_limit = self.config.connect_timeout;
        let mut socket = tokio::select! {
            socket = self.connect() => match socket {
                Ok(socket) => socket,
                Err(reason) => return End::Lost(reason),
            },
            () = crate::relay::wait_stop(&mut stop) => return End::Stopped,
        };
        let mut refused = false;
        let welcome = tokio::select! {
            welcome = self.login(&mut socket, &mut refused) => match welcome {
                Ok(welcome) => welcome,
                Err(reason) => {
                    if refused {
                        *why = RelayDisconnectReason::LoginRefused;
                    }
                    return End::Lost(reason);
                }
            },
            () = crate::relay::wait_stop(&mut stop) => return End::Stopped,
        };
        self.log.info("relay.connected", &[("tier", json!(welcome.tier)), ("devices", json!(welcome.devices.len()))]);
        *logged_in = true;
        // A restart asked for before this login was about an older
        // connection.
        let mut restarts = self.restarts.clone();
        restarts.borrow_and_update();
        *why = RelayDisconnectReason::Lost;
        *self.down.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        self.connected.store(true, Ordering::SeqCst);
        if self.events.send(LinkEvent::Connected(welcome)).await.is_err() {
            return End::Stopped;
        }

        let mut pace = Pace::new(Instant::now());
        let mut last_heard = Instant::now();
        let mut ping = tokio::time::interval_at(Instant::now() + self.config.ping_interval, self.config.ping_interval);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let now = Instant::now();
            let turn = pace.next_turn(now);
            tokio::select! {
                incoming = Self::read_text(&mut socket) => {
                    let text = match incoming {
                        Ok(text) => text,
                        Err(reason) => return End::Lost(reason),
                    };
                    last_heard = Instant::now();
                    let event = match serde_json::from_str::<RelayFrame>(&text) {
                        Ok(RelayFrame::Pong { .. }) => continue,
                        Ok(frame) => LinkEvent::Frame(frame),
                        Err(_) => {
                            let event = unreadable(&text);
                            if !matches!(event, Some(LinkEvent::UnreadableError { .. })) {
                                self.log.warn("relay.frame_ignored", &[("bytes", json!(text.len()))]);
                            }
                            let Some(event) = event else { continue };
                            event
                        }
                    };
                    if self.events.send(event).await.is_err() {
                        return End::Stopped;
                    }
                }
                outgoing = next_frame(&mut self.queue, turn) => {
                    let Some(text) = outgoing else { return End::Stopped };
                    pace.count();
                    if turn > now {
                        *self.held_back.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
                    }
                    if let Err(reason) = write(&mut socket, text, write_limit).await {
                        return End::Lost(reason);
                    }
                }
                _ = ping.tick() => {
                    if last_heard.elapsed() > self.config.ping_interval + self.config.pong_timeout {
                        return End::Lost("the relay stopped answering".to_owned());
                    }
                    let frame = WorkstationFrame::Ping { t: latch_proto::ids::unix_ms() };
                    let text = serde_json::to_string(&frame).expect("frames serialise");
                    if let Err(reason) = write(&mut socket, text, write_limit).await {
                        return End::Lost(reason);
                    }
                }
                changed = restarts.changed() => {
                    if changed.is_ok() {
                        return End::Lost("the relay did not answer a frame; starting over".to_owned());
                    }
                    // Every `Link` is gone: nothing more will be sent.
                    return End::Stopped;
                }
                () = crate::relay::wait_stop(&mut stop) => {
                    // Send what is queued, then say goodbye. Bounded, so that
                    // a dead relay cannot hold up the shutdown.
                    let _ = tokio::time::timeout(Duration::from_secs(2), async {
                        while let Ok(text) = self.queue.try_recv() {
                            if socket.send(Message::text(text)).await.is_err() {
                                return;
                            }
                        }
                        let _ = socket.close(None).await;
                    })
                    .await;
                    return End::Stopped;
                }
            }
        }
    }
}

/// Writes one frame. A relay that stops reading must not hold the task: the
/// write has a time limit, and running into it ends the connection.
async fn write(socket: &mut Socket, text: String, limit: Duration) -> Result<(), String> {
    match tokio::time::timeout(limit, socket.send(Message::text(text))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("write failed: {e}")),
        Err(_) => Err("the relay stopped reading".to_owned()),
    }
}

/// Reads what can be read of an `error` frame that does not parse as a
/// whole. Anything else that does not parse gives `None` and is ignored: a
/// newer relay may send frame types this version does not know.
fn unreadable(text: &str) -> Option<LinkEvent> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    match value.get("type")?.as_str()? {
        "error" => {
            let reference = value.get("reference").and_then(|r| r.as_str()).map(str::to_owned);
            Some(LinkEvent::UnreadableError { reference })
        }
        "decision" | "message" => Some(LinkEvent::UnreadableDelivery),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_doubles_up_to_the_cap_and_is_never_under_half() {
        let min = Duration::from_millis(500);
        let max = Duration::from_secs(60);
        let full: Vec<u128> = (0..10).map(|n| backoff_delay(n, min, max, 0).as_millis() * 2).collect();
        assert_eq!(full, [500, 1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000]);
        for failures in [0, 1, 5, 31, 32, 64, u32::MAX] {
            for random in [0, 1, 7, 12345, u64::MAX] {
                let delay = backoff_delay(failures, min, max, random);
                let cap = min.saturating_mul(1u32.checked_shl(failures).unwrap_or(u32::MAX)).min(max);
                assert!(delay <= cap, "{failures} {random}: {delay:?}");
                assert!(delay >= cap / 2, "{failures} {random}: {delay:?}");
            }
        }
        // The random part spreads the waits.
        assert_ne!(backoff_delay(3, min, max, 1), backoff_delay(3, min, max, 2));
        // Odd settings do not panic.
        assert_eq!(backoff_delay(0, Duration::ZERO, Duration::ZERO, 9), Duration::from_millis(1));
    }

    #[test]
    fn an_error_with_an_unknown_code_still_names_what_it_refuses() {
        // A code this version does not know is read, as an unknown code.
        let text = r#"{"type":"error","code":"payment_required","message":"x","reference":"evt_1"}"#;
        assert!(matches!(
            serde_json::from_str::<RelayFrame>(text),
            Ok(RelayFrame::Error { code: latch_proto::relay::ErrorCode::Unknown(_), .. })
        ));
        // An error frame that is broken in another way still refuses what
        // it names.
        let text = r#"{"type":"error","code":7,"reference":"evt_1"}"#;
        assert!(serde_json::from_str::<RelayFrame>(text).is_err());
        match unreadable(text) {
            Some(LinkEvent::UnreadableError { reference }) => assert_eq!(reference.as_deref(), Some("evt_1")),
            other => panic!("{other:?}"),
        }
        assert!(unreadable(r#"{"type":"something.new","reference":"evt_1"}"#).is_none());
        assert!(unreadable("not json").is_none());
        // These two are counted: the relay announced them.
        for frame in [r#"{"type":"decision","event_id":7}"#, r#"{"type":"message"}"#] {
            assert!(matches!(unreadable(frame), Some(LinkEvent::UnreadableDelivery)), "{frame}");
        }
    }

    #[test]
    fn the_pace_stays_under_what_a_relay_has_to_take() {
        let start = Instant::now();
        let mut pace = Pace::new(start);
        let (mut now, mut out) = (start, 0u32);
        // As many frames as there are turns, for ten seconds.
        while now < start + Duration::from_secs(10) {
            now = pace.next_turn(now);
            pace.count();
            out += 1;
            let allowed =
                f64::from(MIN_FRAMES_AT_ONCE) + (now - start).as_secs_f64() * f64::from(MIN_FRAMES_PER_SECOND);
            assert!(f64::from(out) < allowed, "{out} frames after {:?}", now - start);
        }
        assert!(out > FRAMES_AT_ONCE + 9 * FRAMES_PER_SECOND, "{out}");
        // A quiet time gives back the first frames, and no more.
        let later = now + Duration::from_secs(3600);
        for _ in 0..FRAMES_AT_ONCE {
            assert_eq!(pace.next_turn(later), later);
            pace.count();
        }
        assert!(pace.next_turn(later) > later);
    }

    /// After a busy hour a workstation has more frames to send again than a
    /// relay takes at once.
    #[tokio::test]
    async fn many_frames_after_a_login_are_all_taken() {
        let relay = latch_dev_relay::Relay::spawn(latch_dev_relay::Config::default()).await.unwrap();
        let key = latch_crypto::keys::SigningIdentity::generate();
        let config = LinkConfig {
            url: RelayUrl::parse(&relay.base_url).unwrap(),
            workstation_id: latch_proto::ids::new_id("wks_"),
            identity_key: key.public(),
            sign: Box::new(move |message| key.sign(message)),
            tls: tls_config(None).unwrap(),
            connect_timeout: Duration::from_secs(20),
            reconnect_min: Duration::from_millis(100),
            reconnect_max: Duration::from_secs(1),
            ping_interval: Duration::from_secs(30),
            pong_timeout: Duration::from_secs(30),
        };
        let (events, mut seen) = mpsc::channel(1024);
        let (stop, stopped) = watch::channel(false);
        let (link, task) = spawn(config, events, Logger::disabled(), stopped);
        assert!(matches!(seen.recv().await, Some(LinkEvent::Connected(_))));

        let queued = Instant::now();
        for n in 0..300 {
            link.send(&WorkstationFrame::EventResolved { event_id: format!("evt_{n}"), deliveries: Vec::new() })
                .unwrap();
        }
        // The answer to this one comes when all the others were read. None
        // of them has an answer when all is well.
        link.send(&WorkstationFrame::PairInit { request_id: "last".into() }).unwrap();
        loop {
            match tokio::time::timeout(Duration::from_secs(20), seen.recv()).await.unwrap() {
                Some(LinkEvent::Frame(RelayFrame::PairSlot { request_id, .. })) => {
                    break assert_eq!(request_id, "last")
                }
                // Part of the login.
                Some(LinkEvent::Frame(RelayFrame::LiveActivityWanted { .. })) => {}
                other => panic!("a frame was refused, or the connection ended: {other:?}"),
            }
        }
        // The time in the queue does not count as silence of the relay.
        assert!(link.can_have_since(queued) > queued + Duration::from_secs(1));
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn a_link_without_a_relay_refuses_frames() {
        let link = Link::none();
        assert!(!link.is_connected());
        assert!(matches!(link.down(), Some((RelayDisconnectReason::NotConfigured, since)) if since > 0));
        assert_eq!(link.send(&WorkstationFrame::Ping { t: 1 }), Err(SendError::NotConnected));
    }

    #[test]
    fn tls_settings_take_extra_roots_and_refuse_files_without_one() {
        assert!(tls_config(None).is_ok());
        assert!(tls_config(Some(b"not a certificate")).is_err());
    }
}
