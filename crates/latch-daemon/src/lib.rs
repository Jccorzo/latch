//! The Latch workstation daemon, `latchd`.
//!
//! The daemon sits between the agent harnesses on a workstation and the
//! user's phone:
//!
//! - it serves the local socket protocol ([`latch_proto::local`]) that hooks
//!   and the command line speak, at `latchd.sock` in the Latch home
//!   directory;
//! - it applies the user's policy (`latch-policy`) to every action a hook
//!   asks about, and answers at once when a rule decides;
//! - when a person must decide and is away, it takes the secrets out of the
//!   action (`latch-scrub`), seals it for each paired phone (`latch-crypto`)
//!   and sends it through the relay, over one outbound WebSocket;
//! - it checks the signed decision that comes back and applies it;
//! - it keeps the workstation's identity, the paired devices with their
//!   sessions, and the temporary grants on disk.
//!
//! Where things are:
//!
//! | Module | What it holds |
//! |:--|:--|
//! | [`core`] | The life of an event and how decisions are applied. Plain code with the time passed in |
//! | [`display`] | What the phone is shown: scrubbed and cut to size |
//! | [`store`] | The files under the Latch home directory |
//! | [`relay`] | The connection to the relay: login, reconnecting, frames |
//! | [`presence`] | Whether somebody is at the workstation |
//! | [`config`] | The daemon's own settings (`daemon.toml`) |
//! | [`log`] | The log file |
//! | [`record`] | The decision record: one line for every request that ended |
//!
//! The rule that matters most: **the agent never hangs because of Latch.**
//! Every wait has a time limit, and when Latch has no decision it says so
//! (`ask`), so the harness can ask the user itself. The one exception to
//! "`ask` is safe" is a harness that runs without permission prompts; see
//! [`core`] for that rule.
//!
//! The daemon sends nothing anywhere except to the configured relay, and
//! only sealed envelopes and the routing data the relay protocol defines.
//!
//! Not built yet: diff review with file hashes, the local grace period
//! (presence from idle time is there, and off unless the settings ask for
//! it), and loop detection.
//!
//! On Windows the daemon listens on a named pipe (`server_windows.rs`)
//! that only the user it runs as can open. To verify: that code was run
//! under Wine only, never on Windows, and the `latch` command refuses to
//! run on Windows, so nothing there can be set up with it.

#![warn(missing_docs)]

pub mod cards;
pub mod config;
pub mod core;
pub mod display;
mod engine;
pub mod log;
mod pairing;
pub mod presence;
pub mod push_fit;
pub mod record;
pub mod relay;
pub mod runs;
#[cfg(any(unix, windows))]
mod server;
#[cfg(windows)]
mod server_windows;
pub mod stops;
pub mod store;
pub mod suggest;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::config::{FixedPresence, Settings};
use crate::engine::{Engine, State};
use crate::log::{LogOptions, Logger};
use crate::presence::{Fixed, Presence};
use crate::relay::{Link, LinkConfig};
use crate::store::{Store, StoreError};

/// Events from the connection task that wait to be handled.
const LINK_EVENT_QUEUE: usize = 256;
/// How long stopping waits for requests in progress to get their answers.
const DRAIN_LIMIT: Duration = Duration::from_secs(2);
/// How long stopping waits for the last frames to reach the relay.
const LINK_STOP_LIMIT: Duration = Duration::from_secs(3);

/// Why the daemon could not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The home directory or a state file could not be used.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The log file could not be opened.
    #[error("cannot open the log in {path}: {source}")]
    Log {
        /// The log directory.
        path: PathBuf,
        /// The operating system's error.
        source: std::io::Error,
    },
    /// The local socket could not be created.
    #[error("cannot create the socket {path}: {source}")]
    Socket {
        /// The socket path.
        path: PathBuf,
        /// The operating system's error.
        source: std::io::Error,
    },
    /// TLS or the secret scrubber could not be set up.
    #[error("{0}")]
    Setup(String),
    /// This platform has no local socket transport yet.
    #[error("latchd does not run on this platform yet: it has no local socket transport")]
    Unsupported,
}

/// A running daemon.
pub struct Daemon {
    engine: Arc<Engine>,
    socket_path: PathBuf,
    stop: watch::Sender<bool>,
    #[cfg(any(unix, windows))]
    in_flight: Arc<server::InFlight>,
    server: Option<JoinHandle<()>>,
    dispatcher: JoinHandle<()>,
    link_task: Option<JoinHandle<()>>,
}

impl Daemon {
    /// Starts a daemon with the presence source the settings name.
    pub async fn start(settings: Settings) -> Result<Daemon, StartError> {
        let presence: Arc<dyn Presence> = match settings.presence {
            FixedPresence::Away => Arc::new(Fixed::away()),
            FixedPresence::Present => Arc::new(Fixed::present()),
            FixedPresence::System => {
                // The threshold is the user's policy setting. A policy file
                // that cannot be read gives the default.
                let policy = latch_policy::Config::load(Some(&settings.home.join("config.toml")), None);
                let seconds = policy.map(|config| config.general.afk_threshold_sec).unwrap_or(45);
                Arc::new(crate::presence::System::start(std::time::Duration::from_secs(seconds)))
            }
        };
        Daemon::start_with_presence(settings, presence).await
    }

    /// Starts a daemon: locks the home directory, loads the state, connects
    /// to the relay in the background and opens the local socket.
    ///
    /// Must be called inside a Tokio runtime.
    pub async fn start_with_presence(settings: Settings, presence: Arc<dyn Presence>) -> Result<Daemon, StartError> {
        if cfg!(not(any(unix, windows))) {
            return Err(StartError::Unsupported);
        }
        let home = settings.home.clone();
        let store = Arc::new(Store::open(&home)?);
        let log_dir = home.join("logs");
        let log = Logger::open(
            &log_dir,
            LogOptions {
                level: settings.log_level,
                max_bytes: settings.log_max_bytes,
                to_stderr: settings.log_to_stderr,
                ..LogOptions::default()
            },
        )
        .map_err(|source| StartError::Log { path: log_dir, source })?;

        let default_label = settings.label.clone().unwrap_or_else(config::default_label);
        let mut identity = store.load_or_create_identity(&default_label)?;
        if let Some(label) = settings.label.as_ref().filter(|label| **label != identity.label) {
            identity.label = label.clone();
            store.save_identity(&identity)?;
        }

        // One device's bad file loses that device only.
        let (devices, bad_files) = store.load_devices()?;
        for bad in &bad_files {
            log.error("device.unreadable", &[("file", json!(bad.file_name)), ("why", json!(bad.reason))]);
        }
        // Bad grants or a bad state file lose only themselves.
        let grants = store.load_grants().unwrap_or_else(|e| {
            log.error("grants.unreadable", &[("error", json!(e.to_string()))]);
            Vec::new()
        });
        let saved = store.load_state().unwrap_or_else(|e| {
            log.error("state.unreadable", &[("error", json!(e.to_string()))]);
            store::DaemonState::default()
        });
        // A stop that was kept before the daemon went down still counts.
        let wishes = store.load_wishes().unwrap_or_else(|e| {
            log.error("wishes.unreadable", &[("error", json!(e.to_string()))]);
            Vec::new()
        });
        let said = store.load_card_said().unwrap_or_else(|e| {
            log.error("card.unreadable", &[("error", json!(e.to_string()))]);
            0
        });
        let cards = cards::Cards::after(said);
        let state = State::new(devices, &saved, grants, wishes, cards, latch_proto::ids::unix_ms());
        let scrub = latch_scrub::Options::from_workstation(&latch_scrub::WorkstationRules::default())
            .map_err(|e| StartError::Setup(format!("cannot set up the secret scrubber: {e}")))?;

        let (stop, stopped) = watch::channel(false);
        let (events, incoming) = mpsc::channel(LINK_EVENT_QUEUE);
        let (link, link_task) = match &settings.relay {
            Some(url) => {
                let extra_roots = match &settings.relay_ca_file {
                    Some(path) => Some(
                        std::fs::read(path)
                            .map_err(|e| StartError::Setup(format!("cannot read {}: {e}", path.display())))?,
                    ),
                    None => None,
                };
                let tls = relay::tls_config(extra_roots.as_deref()).map_err(StartError::Setup)?;
                let key = latch_crypto::keys::SigningIdentity::from_bytes(&identity.key.to_bytes());
                let config = LinkConfig {
                    url: url.clone(),
                    workstation_id: identity.workstation_id.clone(),
                    identity_key: identity.key.public(),
                    sign: Box::new(move |message| key.sign(message)),
                    tls,
                    connect_timeout: settings.relay_connect_timeout,
                    reconnect_min: settings.reconnect_min,
                    reconnect_max: settings.reconnect_max,
                    ping_interval: settings.ping_interval,
                    pong_timeout: settings.pong_timeout,
                };
                let (link, task) = relay::spawn(config, events, log.clone(), stopped.clone());
                (link, Some(task))
            }
            None => (Link::none(), None),
        };

        log.info(
            "daemon.started",
            &[
                ("version", json!(env!("CARGO_PKG_VERSION"))),
                ("workstation_id", json!(identity.workstation_id)),
                ("relay", json!(settings.relay.as_ref().map(|r| r.signing_host()))),
                ("headless", json!(settings.headless)),
            ],
        );
        let socket_path = home.join("latchd.sock");
        let engine = Engine::new(settings, log, store, identity, presence, link, scrub, state, stop.clone());
        engine.check_policy_at_start().await;
        let dispatcher = tokio::spawn(engine.clone().run(incoming, stopped.clone()));

        #[cfg(any(unix, windows))]
        {
            let listener = server::bind(&socket_path)
                .map_err(|source| StartError::Socket { path: socket_path.clone(), source })?;
            let in_flight = Arc::new(server::InFlight::default());
            let server = tokio::spawn(server::serve(listener, engine.clone(), in_flight.clone(), stopped));
            Ok(Daemon { engine, socket_path, stop, in_flight, server: Some(server), dispatcher, link_task })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = stopped;
            Ok(Daemon { engine, socket_path, stop, server: None, dispatcher, link_task })
        }
    }

    /// The path of the local socket. On Windows, the file that names the pipe.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// This workstation's identifier.
    pub fn workstation_id(&self) -> &str {
        &self.engine.identity.workstation_id
    }

    /// Returns when something asked the daemon to stop: a `shutdown`
    /// request on the socket. The caller then calls [`Daemon::shutdown`].
    pub async fn stop_requested(&self) {
        let mut stopped = self.stop.subscribe();
        let _ = stopped.wait_for(|stop| *stop).await;
    }

    /// Stops the daemon in order: every waiting hook gets its answer, the
    /// relay is told which events ended, the socket is removed and the home
    /// directory is unlocked.
    pub async fn shutdown(mut self) {
        let engine = self.engine.clone();
        engine.log.info("daemon.stopping", &[]);
        engine.end_all();
        // Let the requests in progress write their answers.
        #[cfg(any(unix, windows))]
        let _ = tokio::time::timeout(DRAIN_LIMIT, self.in_flight.wait_idle()).await;
        let _ = self.stop.send(true);
        if let Some(server) = self.server.take() {
            let _ = tokio::time::timeout(DRAIN_LIMIT, server).await;
        }
        if let Some(link_task) = self.link_task.take() {
            let _ = tokio::time::timeout(LINK_STOP_LIMIT, link_task).await;
        }
        let _ = tokio::time::timeout(DRAIN_LIMIT, &mut self.dispatcher).await;
        let _ = std::fs::remove_file(&self.socket_path);
        // Tasks that were cancelled let go of the engine a moment later.
        // Wait for that, so that the lock on the home directory is free
        // when this returns: a new daemon may start right away.
        let released = Instant::now() + DRAIN_LIMIT;
        while (Arc::strong_count(&engine) > 2 || Arc::strong_count(&engine.store) > 1) && Instant::now() < released {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        engine.log.info("daemon.stopped", &[]);
        engine.log.flush();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // A daemon that is dropped without `shutdown` still stops its tasks.
        let _ = self.stop.send(true);
        if let Some(server) = &self.server {
            server.abort();
        }
        if let Some(link_task) = &self.link_task {
            link_task.abort();
        }
        self.dispatcher.abort();
    }
}
