//! The daemon's own settings.
//!
//! Policy (rules, risk levels, timeouts for approvals) is read by
//! `latch-policy` from `config.toml` in the Latch home directory and from a
//! repository's `.latch.toml`. That reader refuses keys it does not know, so
//! the settings that only the daemon uses live in a second file next to it,
//! `daemon.toml`:
//!
//! ```toml
//! relay = "https://relay.example"   # no default: without it nothing is sent
//! label = "Work laptop"             # shown on the phone
//! log_level = "info"                # error, warn, info or debug
//! presence = "away"                 # "away", "present" or "system": see `crate::presence`
//! away_override_min = 720           # how long `latch away on|off` lasts
//! relay_accept_wait_ms = 3000       # how long the relay may take to accept an event
//! relay_ca_file = "/path/ca.pem"    # extra root certificates for the relay
//! compress_events = true            # compress an event when that makes it fit in its push
//! decision_record_keep_files = 20   # closed files of the decision record to keep; without it, all
//! ```
//!
//! Every key is optional. An unknown key is an error, and the daemon does not
//! start with a file it cannot read: a typing mistake should not silently
//! change where events go.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::log::Level;

/// Largest `daemon.toml` that is read.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Why the daemon's settings could not be used.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file exists and could not be read.
    #[error("cannot read {path}: {reason}")]
    Read {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        reason: String,
    },
    /// The file is not valid, or has a key or value that is not known.
    #[error("{path}: {reason}")]
    Invalid {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// The relay URL cannot be used.
    #[error("the relay URL {url:?} cannot be used: {reason}")]
    Relay {
        /// The URL as given.
        url: String,
        /// What is wrong with it.
        reason: String,
    },
}

/// Which presence source the daemon uses. See [`crate::presence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixedPresence {
    /// Nobody is at the workstation: events go to the phone.
    Away,
    /// Somebody is at the workstation: the harness asks them itself.
    Present,
    /// Ask the operating system: idle time and screen lock.
    System,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct File {
    relay: Option<String>,
    label: Option<String>,
    log_level: Option<String>,
    presence: Option<FixedPresence>,
    away_override_min: Option<u64>,
    relay_accept_wait_ms: Option<u64>,
    relay_ca_file: Option<PathBuf>,
    grant_ttl_seconds: Option<u32>,
    decision_record_keep_files: Option<u32>,
    compress_events: Option<bool>,
}

/// Everything the daemon needs to know to run. Tests build one directly and
/// shorten the waits.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The Latch home directory.
    pub home: PathBuf,
    /// The relay to connect to. `None` means the daemon works locally only.
    pub relay: Option<RelayUrl>,
    /// Extra root certificates (PEM) trusted for the relay, besides the
    /// public web roots.
    pub relay_ca_file: Option<PathBuf>,
    /// Name of this workstation, shown on the phone. When `None`, the name
    /// stored at first start is used.
    pub label: Option<String>,
    /// Which presence source is used. The default sends every request to
    /// the phone.
    pub presence: FixedPresence,
    /// Run for a container or a cloud machine: nobody is ever at the
    /// keyboard, so presence is always "away".
    pub headless: bool,
    /// How long a manual `away on` or `away off` lasts before the mode goes
    /// back to `auto`.
    pub away_override: Duration,
    /// How long the relay may take to accept an event. When it takes longer
    /// the request is answered as if the relay were unreachable.
    pub relay_accept_wait: Duration,
    /// How long the relay gets, after the login, for the next frame of what
    /// it said it sends again. After that the connection is started over.
    /// When four times this long was not enough for all of it, decisions of
    /// phones are refused.
    pub backlog_patience: Duration,
    /// How long connecting and logging in to the relay may take.
    pub relay_connect_timeout: Duration,
    /// First wait before reconnecting. It doubles up to `reconnect_max`.
    pub reconnect_min: Duration,
    /// Longest wait before reconnecting.
    pub reconnect_max: Duration,
    /// How often a `ping` is sent on an idle connection.
    pub ping_interval: Duration,
    /// How long the answer to a `ping` may take before the connection is
    /// dropped and opened again.
    pub pong_timeout: Duration,
    /// How long the answer to a pairing frame may take.
    pub relay_request_timeout: Duration,
    /// Largest request line accepted on the local socket, in bytes. A
    /// `gate` request over it is answered `deny`.
    pub max_request_bytes: usize,
    /// How long judging one action may take, the reading of the policy
    /// files included. An action that cannot be judged in this time is
    /// denied.
    pub policy_check_limit: Duration,
    /// Most local connections served at the same time.
    pub max_connections: usize,
    /// Most requests in progress on one local connection.
    pub max_requests_per_connection: usize,
    /// Log level.
    pub log_level: Level,
    /// Also print log lines to standard error.
    pub log_to_stderr: bool,
    /// The log file is rotated before it grows past this size.
    pub log_max_bytes: u64,
    /// A file of the decision record is closed, and a new one begun, before
    /// it grows past this size. See [`crate::record`].
    pub record_max_bytes: u64,
    /// How many closed files of the decision record are kept. `None`, the
    /// default, keeps them all: nothing of the record is deleted unless
    /// `decision_record_keep_files` in `daemon.toml` says how much to keep.
    pub record_keep_files: Option<u32>,
    /// The lifetime of the pattern grants this workstation suggests, in
    /// seconds: 900 unless `daemon.toml` says otherwise, and at most
    /// `latch_proto::decision::MAX_GRANT_TTL_SECONDS`. Zero: no grants are
    /// suggested, so no phone can give one. Only this file sets it; a
    /// repository's `.latch.toml` cannot.
    pub grant_ttl_seconds: u32,
    /// Whether an event that does not fit in its push is compressed when
    /// that makes it fit. On by default. The length of a compressed envelope
    /// tells the relay a little about its content; with this off the phone
    /// fetches such an event. See [`crate::push_fit`].
    pub compress_events: bool,
}

impl Settings {
    /// The defaults for a home directory, with no relay.
    pub fn for_home(home: &Path) -> Settings {
        Settings {
            home: home.to_owned(),
            relay: None,
            relay_ca_file: None,
            label: None,
            presence: FixedPresence::Away,
            headless: false,
            away_override: Duration::from_secs(12 * 60 * 60),
            relay_accept_wait: Duration::from_secs(3),
            backlog_patience: Duration::from_secs(30),
            relay_connect_timeout: Duration::from_secs(10),
            reconnect_min: Duration::from_millis(500),
            reconnect_max: Duration::from_secs(60),
            ping_interval: Duration::from_secs(30),
            pong_timeout: Duration::from_secs(10),
            relay_request_timeout: Duration::from_secs(5),
            max_request_bytes: 24 * 1024 * 1024,
            policy_check_limit: Duration::from_secs(10),
            max_connections: 256,
            max_requests_per_connection: 32,
            log_level: Level::Info,
            log_to_stderr: false,
            log_max_bytes: 5 * 1024 * 1024,
            record_max_bytes: 8 * 1024 * 1024,
            record_keep_files: None,
            grant_ttl_seconds: latch_proto::decision::DEFAULT_GRANT_TTL_SECONDS,
            compress_events: true,
        }
    }

    /// Reads `daemon.toml` from `home`. A missing file gives the defaults.
    pub fn load(home: &Path) -> Result<Settings, ConfigError> {
        let path = home.join("daemon.toml");
        let text = match std::fs::metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(ConfigError::Read { path, reason: e.to_string() }),
            Ok(meta) if meta.len() > MAX_FILE_BYTES => {
                return Err(ConfigError::Read { path, reason: "the file is larger than 256 KiB".into() });
            }
            Ok(_) => Some(
                std::fs::read_to_string(&path)
                    .map_err(|e| ConfigError::Read { path: path.clone(), reason: e.to_string() })?,
            ),
        };
        Settings::from_text(home, text.as_deref(), &path)
    }

    /// As [`Settings::load`], for text already in memory. `path` is only
    /// used in error messages.
    pub fn from_text(home: &Path, text: Option<&str>, path: &Path) -> Result<Settings, ConfigError> {
        let invalid = |reason: String| ConfigError::Invalid { path: path.to_owned(), reason };
        let file: File = match text {
            Some(text) => toml::from_str(text).map_err(|e| invalid(e.message().to_owned()))?,
            None => File::default(),
        };
        let mut settings = Settings::for_home(home);
        if let Some(url) = file.relay.as_deref().map(str::trim).filter(|url| !url.is_empty()) {
            settings.relay = Some(RelayUrl::parse(url)?);
        }
        settings.relay_ca_file = file.relay_ca_file;
        settings.label = file.label.map(|l| l.trim().to_owned()).filter(|l| !l.is_empty());
        if let Some(level) = file.log_level {
            settings.log_level = Level::parse(&level).ok_or_else(|| invalid(format!("unknown log_level {level:?}")))?;
        }
        if let Some(presence) = file.presence {
            settings.presence = presence;
        }
        if let Some(minutes) = file.away_override_min {
            if minutes == 0 {
                return Err(invalid("`away_override_min` must be at least 1".into()));
            }
            settings.away_override = Duration::from_secs(minutes.saturating_mul(60));
        }
        if let Some(ms) = file.relay_accept_wait_ms {
            if !(100..=60_000).contains(&ms) {
                return Err(invalid("`relay_accept_wait_ms` must be between 100 and 60000".into()));
            }
            settings.relay_accept_wait = Duration::from_millis(ms);
        }
        if let Some(seconds) = file.grant_ttl_seconds {
            let max = latch_proto::decision::MAX_GRANT_TTL_SECONDS;
            if seconds > max {
                return Err(invalid(format!("`grant_ttl_seconds` must be at most {max}; 0 turns grants off")));
            }
            settings.grant_ttl_seconds = seconds;
        }
        settings.record_keep_files = file.decision_record_keep_files;
        settings.compress_events = file.compress_events.unwrap_or(settings.compress_events);
        Ok(settings)
    }
}

/// A relay's base URL, split into the parts the daemon needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayUrl {
    tls: bool,
    /// Lower-cased host, without brackets.
    host: String,
    port: u16,
    /// The host as the protocol signs it; see [`RelayUrl::signing_host`].
    signing_host: String,
}

impl RelayUrl {
    /// Reads `https://host[:port]`, or `http://host[:port]` when the host is
    /// this machine. Plain HTTP to any other host is refused: the relay sees
    /// only ciphertext, but the login and the traffic pattern should still
    /// not cross a network in clear.
    pub fn parse(text: &str) -> Result<RelayUrl, ConfigError> {
        let refuse = |reason: &str| ConfigError::Relay { url: text.to_owned(), reason: reason.to_owned() };
        let trimmed = text.trim().trim_end_matches('/');
        // The protocol's own rule first: the same URL goes into pairing
        // links, and a phone refuses a link whose relay breaks it.
        latch_proto::pairing::validate_relay_url(trimmed).map_err(|e| refuse(&e.to_string()))?;
        let (tls, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(refuse("it must start with https:// (or http:// for a relay on this machine)"));
        };
        if rest.is_empty() || rest.contains(['/', '?', '#', '@']) || rest.chars().any(char::is_whitespace) {
            return Err(refuse("it must be a scheme, a host and an optional port, with nothing after"));
        }
        let default_port = if tls { 443 } else { 80 };
        let bad_port = || refuse("the port is not a number between 1 and 65535");
        let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
            let (host, after) = bracketed.split_once(']').ok_or_else(|| refuse("the host is malformed"))?;
            let port = match after.strip_prefix(':') {
                Some(port) => port.parse::<u16>().map_err(|_| bad_port())?,
                None if after.is_empty() => default_port,
                None => return Err(refuse("the host is malformed")),
            };
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(refuse("the bracketed host is not an IPv6 address"));
            }
            (host, port)
        } else if let Some((host, port)) = rest.rsplit_once(':') {
            (host, port.parse::<u16>().map_err(|_| bad_port())?)
        } else {
            (rest, default_port)
        };
        if host.is_empty() || host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(refuse("the host is malformed"));
        }
        if port == 0 {
            return Err(bad_port());
        }
        let signing_host = latch_proto::relay::signing_host(trimmed).map_err(|e| refuse(&e.to_string()))?;
        let url = RelayUrl { tls, host: host.to_ascii_lowercase(), port, signing_host };
        if !tls && !url.is_loopback() {
            return Err(refuse("http:// is only allowed for a relay on this machine; use https://"));
        }
        Ok(url)
    }

    /// Whether the host is this machine: `localhost` or a loopback address.
    pub fn is_loopback(&self) -> bool {
        self.host == "localhost" || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Whether the connection uses TLS.
    pub fn tls(&self) -> bool {
        self.tls
    }

    /// The host to connect to, without brackets.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port to connect to.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The relay host as it is signed in `hello`
    /// (`latch_proto::relay::signing_host`), which is also what the WebSocket
    /// library sends in the `Host` header: the lower-cased host, with `:port`
    /// only when the port is not the default for the scheme. An IPv6 address
    /// keeps its brackets.
    pub fn signing_host(&self) -> &str {
        &self.signing_host
    }

    /// The base URL, as it goes into a pairing link: `https://host[:port]`.
    pub fn base_url(&self) -> String {
        format!("{}://{}", if self.tls { "https" } else { "http" }, self.signing_host())
    }

    /// The WebSocket address a workstation opens:
    /// `wss://host[:port]/v1/ws?workstation_id=<id>`. The relay refuses an
    /// address that does not name the workstation, and a login that names
    /// another one. `None` when `workstation_id` is not an identifier.
    pub fn websocket_url(&self, workstation_id: &str) -> Option<String> {
        let path = latch_proto::relay::websocket_path(workstation_id).ok()?;
        Some(format!("{}://{}{path}", if self.tls { "wss" } else { "ws" }, self.signing_host()))
    }
}

/// A name for this machine, used as the workstation label when none is set.
pub fn default_label() -> String {
    let from_env = ["HOSTNAME", "COMPUTERNAME"].iter().find_map(|name| std::env::var(name).ok());
    let from_file = || std::fs::read_to_string("/etc/hostname").ok();
    from_env
        .or_else(from_file)
        .map(|name| name.trim().chars().filter(|c| !c.is_control()).take(64).collect::<String>())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "workstation".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<RelayUrl, ConfigError> {
        RelayUrl::parse(text)
    }

    #[test]
    fn relay_urls_give_the_signing_host_the_websocket_library_sends() {
        let url = parse("https://Relay.Example/").unwrap();
        assert_eq!(url.signing_host(), "relay.example");
        assert_eq!(url.base_url(), "https://relay.example");
        assert_eq!(url.websocket_url("wks_1").unwrap(), "wss://relay.example/v1/ws?workstation_id=wks_1");
        // A name that could change the address is no address at all.
        for id in ["", "wks 1", "wks_1&workstation_id=wks_2", "wks/1", "wks%201", "wks_1#x", ".."] {
            assert_eq!(url.websocket_url(id), None, "{id:?}");
        }
        assert_eq!((url.host(), url.port(), url.tls()), ("relay.example", 443, true));

        // A default port that is written out is left out again.
        assert_eq!(parse("https://relay.example:443").unwrap().signing_host(), "relay.example");
        assert_eq!(parse("http://localhost:80").unwrap().signing_host(), "localhost");
        assert_eq!(parse("https://relay.example:8443").unwrap().signing_host(), "relay.example:8443");

        let local = parse("http://127.0.0.1:8787").unwrap();
        assert_eq!(local.signing_host(), "127.0.0.1:8787");
        assert_eq!(local.websocket_url("wks_1").unwrap(), "ws://127.0.0.1:8787/v1/ws?workstation_id=wks_1");

        let v6 = parse("http://[::1]:8787").unwrap();
        assert_eq!(v6.host(), "::1");
        assert_eq!(v6.signing_host(), "[::1]:8787");
        assert_eq!(parse("https://[2001:db8::1]").unwrap().signing_host(), "[2001:db8::1]");
    }

    #[test]
    fn plain_http_is_only_for_this_machine() {
        assert!(parse("http://localhost:8787").is_ok());
        assert!(parse("http://127.0.0.2:1").is_ok());
        assert!(parse("http://relay.example").is_err());
        assert!(parse("http://192.168.1.10:8787").is_err());
        assert!(parse("http://[2001:db8::1]:8787").is_err());
    }

    #[test]
    fn odd_relay_urls_are_refused() {
        for bad in [
            "",
            "relay.example",
            "wss://relay.example",
            "https://",
            "https://relay.example/base",
            "https://user@relay.example",
            "https://relay.example?x=1",
            "https://relay.example:0",
            "https://relay.example:99999",
            "https://relay.example:port",
            "https://[::1",
            "https://[relay.example]",
            "https://a b",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn the_file_sets_what_it_names_and_refuses_what_it_does_not_know() {
        let home = Path::new("/latch-home");
        let path = home.join("daemon.toml");
        let settings = Settings::from_text(
            home,
            Some(
                "relay = \"http://127.0.0.1:9000\"\nlabel = \" Laptop \"\nlog_level = \"debug\"\npresence = \
                 \"present\"\naway_override_min = 5\nrelay_accept_wait_ms = 250\n",
            ),
            &path,
        )
        .unwrap();
        assert_eq!(settings.relay.unwrap().signing_host(), "127.0.0.1:9000");
        assert_eq!(settings.label.as_deref(), Some("Laptop"));
        assert_eq!(settings.log_level, Level::Debug);
        assert_eq!(settings.presence, FixedPresence::Present);
        assert_eq!(settings.away_override, Duration::from_secs(300));
        assert_eq!(settings.relay_accept_wait, Duration::from_millis(250));

        // How long a suggested grant lasts: fifteen minutes unless the
        // file says otherwise, never more than the protocol's eight hours.
        let grant_ttl = |text: &str| Settings::from_text(home, Some(text), &path).map(|s| s.grant_ttl_seconds);
        assert_eq!(grant_ttl("").unwrap(), 900);
        assert_eq!(grant_ttl("grant_ttl_seconds = 0").unwrap(), 0);
        assert_eq!(grant_ttl("grant_ttl_seconds = 60").unwrap(), 60);
        assert_eq!(grant_ttl("grant_ttl_seconds = 28800").unwrap(), 28_800);
        assert!(grant_ttl("grant_ttl_seconds = 28801").is_err());
        assert!(grant_ttl("grant_ttl_seconds = -1").is_err());

        let defaults = Settings::from_text(home, None, &path).unwrap();
        assert!(defaults.compress_events);
        assert!(!Settings::from_text(home, Some("compress_events = false"), &path).unwrap().compress_events);
        assert!(defaults.relay.is_none());
        assert_eq!(defaults.presence, FixedPresence::Away);

        for bad in [
            "relays = \"https://relay.example\"",
            "relay = \"http://relay.example\"",
            "log_level = \"loud\"",
            "presence = \"maybe\"",
            "away_override_min = 0",
            "relay_accept_wait_ms = 5",
            "[general]\nafk_threshold_sec = 3",
        ] {
            assert!(Settings::from_text(home, Some(bad), &path).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn a_missing_file_gives_the_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings::load(dir.path()).unwrap();
        assert!(settings.relay.is_none());
        std::fs::write(dir.path().join("daemon.toml"), "label = \"x\"").unwrap();
        assert_eq!(Settings::load(dir.path()).unwrap().label.as_deref(), Some("x"));
    }
}
