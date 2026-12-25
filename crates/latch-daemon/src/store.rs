//! State on disk, under the Latch home directory.
//!
//! ```text
//! <home>/                 mode 0700
//!   latchd.lock           held while a daemon runs, so two cannot share a home
//!   identity.json         workstation identifier, label and identity key
//!   devices/<id>.json     one paired device: its public keys and the session
//!   grants.json           temporary allow rules from APPROVE_PATTERN
//!   state.json            the manual away mode and revocations not yet sent
//!   stops.json            what phones asked for whole agent sessions
//! ```
//!
//! On Windows there are no modes. The home directory gets access rules that let
//! in only the user, the system and the administrators, unless the rules it
//! inherits already say that, and the files inherit them. While a daemon runs,
//! Windows lets no other process read or write the content of `latchd.lock`.
//!
//! Every file is JSON with a `version` field, has mode `0600`, and is replaced
//! by writing a temporary file, syncing it, and renaming it over the old one,
//! so after a crash a file holds either the old content or the new, never a
//! part of either.
//!
//! `identity.json` and the device files hold secret keys. Nothing in this
//! module logs or formats their content, and the types that hold them do not
//! implement `Debug` with the secrets shown.
//!
//! Each device has its own file so that a damaged file loses one device, not
//! all of them: [`Store::load_devices`] returns the ones that load and the
//! names of the ones that do not.
//!
//! To verify: the identity key is meant to live in the operating system's
//! keychain. This version keeps it in a file that only the user can read.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use latch_crypto::keys::SigningIdentity;
use latch_crypto::session::Session;
use latch_proto::decision::PatternGrant;
use latch_proto::encoding::b64;
use latch_proto::event::RiskLevel;
use latch_proto::ids::{new_id, unix_ms, WORKSTATION_PREFIX};
use latch_proto::local::{AwayMode, DeviceSummary};
use latch_proto::pairing::DevicePlatform;
use serde::{Deserialize, Serialize};

use crate::stops::{SessionName, Wish};

/// Version written into every file. A file with another version is refused.
pub const STATE_VERSION: u32 = 1;

const LOCK_FILE: &str = "latchd.lock";
const IDENTITY_FILE: &str = "identity.json";
const GRANTS_FILE: &str = "grants.json";
const STATE_FILE: &str = "state.json";
const STOPS_FILE: &str = "stops.json";
const CARD_FILE: &str = "card.json";
const DEVICES_DIR: &str = "devices";

/// Largest state file that is read.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Why state could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Another daemon holds the lock of this home directory.
    #[error("another latchd is already running with the home directory {0}")]
    InUse(PathBuf),
    /// The home directory is not usable: not a directory, or not ours.
    #[error("the home directory {path} cannot be used: {reason}")]
    Home {
        /// The directory.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The operating system's error.
        source: std::io::Error,
    },
    /// A file was read and its content is not usable.
    #[error("{path}: {reason}")]
    Corrupt {
        /// The file.
        path: PathBuf,
        /// What is wrong. Never quotes the file's content.
        reason: String,
    },
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> StoreError + '_ {
    move |source| StoreError::Io { path: path.to_owned(), source }
}

/// The workstation's identity.
pub struct Identity {
    /// The `wks_` identifier.
    pub workstation_id: String,
    /// Name shown on the phone.
    pub label: String,
    /// The Ed25519 key that signs the relay login.
    pub key: SigningIdentity,
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    version: u32,
    workstation_id: String,
    label: String,
    created_at_unix_ms: u64,
    /// The Ed25519 secret key, base64url.
    #[serde(with = "b64")]
    identity_secret: Vec<u8>,
}

/// Everything kept about one paired device. Holds the session's chain keys.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    version: u32,
    /// The identifier of the device: the one its `auth_key` gives.
    pub device_id: String,
    /// Name the phone gave itself. Untrusted text.
    pub label: String,
    /// What kind of device it is.
    pub platform: DevicePlatform,
    /// P-256 public key that verifies its decisions.
    #[serde(with = "b64")]
    pub decision_key: Vec<u8>,
    /// Ed25519 public key that signs its requests to the relay.
    #[serde(with = "b64")]
    pub auth_key: Vec<u8>,
    /// Its long-term X25519 public key from the pairing handshake.
    #[serde(with = "b64")]
    pub agreement_key: Vec<u8>,
    /// Version of the app, when it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    /// When the pairing was confirmed.
    pub paired_at_unix_ms: u64,
    /// When the device said, in a signed notice, that it cannot use this
    /// pairing's session any more. The user has to pair it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broken_since_unix_ms: Option<u64>,
    /// When the key for the card last moved on, or its day began again.
    /// Left out: not since the pairing. The key itself, with its step, is in
    /// the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_key_since_unix_ms: Option<u64>,
    /// The session, as `Session::to_bytes` writes it.
    session: serde_json::Value,
}

impl DeviceRecord {
    /// Builds the record for a newly paired device.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        device_id: String,
        label: String,
        platform: DevicePlatform,
        decision_key: Vec<u8>,
        auth_key: Vec<u8>,
        agreement_key: Vec<u8>,
        app_version: Option<String>,
        paired_at_unix_ms: u64,
        session: &Session,
    ) -> DeviceRecord {
        let mut record = DeviceRecord {
            version: STATE_VERSION,
            device_id,
            label,
            platform,
            decision_key,
            auth_key,
            agreement_key,
            app_version,
            paired_at_unix_ms,
            broken_since_unix_ms: None,
            card_key_since_unix_ms: None,
            session: serde_json::Value::Null,
        };
        record.set_session(session);
        record
    }

    /// The stored session.
    pub fn session(&self) -> Result<Session, String> {
        let bytes = serde_json::to_vec(&self.session).map_err(|e| e.to_string())?;
        let session = Session::from_bytes(&bytes).map_err(|e| e.to_string())?;
        if session.device_id() != self.device_id {
            return Err("the session belongs to another device".to_owned());
        }
        Ok(session)
    }

    /// Replaces the stored session.
    pub fn set_session(&mut self, session: &Session) {
        self.session = serde_json::from_slice(&session.to_bytes()).expect("session state is JSON");
    }

    /// The same record with another session.
    pub fn with_session(&self, session: &Session) -> DeviceRecord {
        let mut record = self.clone();
        record.set_session(session);
        record
    }

    /// What the local protocol shows about the device.
    pub fn summary(&self) -> DeviceSummary {
        DeviceSummary {
            device_id: self.device_id.clone(),
            label: self.label.clone(),
            platform: self.platform.clone(),
            paired_at_unix_ms: self.paired_at_unix_ms,
            broken_since_unix_ms: self.broken_since_unix_ms,
            card_needs_pairing: false,
        }
    }
}

/// One temporary allow rule, with what is needed to build it again after a
/// restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    /// The grant as the phone signed it.
    pub grant: PatternGrant,
    /// Harness of the session that was approved.
    pub harness: String,
    /// Session that was approved.
    pub session_id: String,
    /// Repository of the approved action, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_root: Option<String>,
    /// When the grant started.
    pub created_at_unix_ms: u64,
    /// Risk of the action the grant was given for. The grant covers
    /// nothing above it. A record written before this field existed
    /// counts as low.
    #[serde(default = "lowest_risk")]
    pub origin_risk: RiskLevel,
    /// The device whose decision gave the grant. When that device is
    /// revoked, the grant ends. A record written before this field existed
    /// has none; it ends when any device is revoked, because nothing shows
    /// that another device gave it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// Sessions a phone stopped after the grant was given. It lets nothing
    /// of theirs run. Only a grant for a repository has any: a grant of the
    /// stopped session itself ends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_for: Vec<SessionName>,
}

fn lowest_risk() -> RiskLevel {
    RiskLevel::Low
}

#[derive(Serialize, Deserialize)]
struct GrantsFile {
    version: u32,
    grants: Vec<GrantRecord>,
}

#[derive(Serialize, Deserialize)]
struct StopsFile {
    version: u32,
    wishes: Vec<Wish>,
}

/// The time in the newest state for the card. A file of its own: only the
/// task that runs the engine writes it, and several write [`DaemonState`].
#[derive(Serialize, Deserialize)]
struct CardFile {
    version: u32,
    said_at_unix_ms: u64,
}

/// Small state that must survive a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonState {
    version: u32,
    /// The manual away mode.
    pub away_mode: AwayMode,
    /// When the manual mode ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub away_until_unix_ms: Option<u64>,
    /// Devices revoked here whose `device.revoke` the relay has not answered.
    #[serde(default)]
    pub pending_revokes: Vec<String>,
}

impl DaemonState {
    /// Builds the state to save.
    pub fn new(away_mode: AwayMode, away_until_unix_ms: Option<u64>, pending_revokes: Vec<String>) -> DaemonState {
        DaemonState { version: STATE_VERSION, away_mode, away_until_unix_ms, pending_revokes }
    }
}

impl Default for DaemonState {
    fn default() -> Self {
        DaemonState {
            version: STATE_VERSION,
            away_mode: AwayMode::Auto,
            away_until_unix_ms: None,
            pending_revokes: Vec::new(),
        }
    }
}

/// The devices that loaded, each with its session, and the files that did
/// not.
pub type LoadedDevices = (Vec<(DeviceRecord, Session)>, Vec<BadDeviceFile>);

/// A device file that could not be used.
#[derive(Debug)]
pub struct BadDeviceFile {
    /// The file's name inside `devices/`.
    pub file_name: String,
    /// Why it was skipped. Never quotes the file's content.
    pub reason: String,
}

/// Whether a device identifier may be used here: the protocol's rule for
/// identifiers (`latch_proto::ids::is_valid_id`), and not starting with a
/// dot, because the identifier is also a file name in `devices/`.
pub fn valid_device_id(id: &str) -> bool {
    latch_proto::ids::is_valid_id(id) && !id.starts_with('.')
}

/// The locked home directory.
pub struct Store {
    home: PathBuf,
    /// Dropping the file releases the lock.
    _lock: File,
    /// The user that owns the lock file: the user this daemon runs as.
    #[cfg(unix)]
    owner_uid: u32,
}

fn private_file(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Renames a file over another.
///
/// On Windows this fails while another program, such as a virus scanner, has
/// the old file open without allowing that. Such programs let go soon, so it
/// is tried again for a short while.
pub(crate) fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    for wait_ms in [2, 5, 10, 20, 50, 100] {
        match fs::rename(from, to) {
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(SHARING_VIOLATION) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(wait_ms));
            }
            done => return done,
        }
    }
    fs::rename(from, to)
}

/// `ERROR_SHARING_VIOLATION`: another program has the file open.
#[cfg(windows)]
const SHARING_VIOLATION: i32 = 32;

impl Store {
    /// Prepares and locks the home directory.
    ///
    /// The directory is created with mode `0700` when missing. An existing
    /// directory that others can enter is tightened to `0700`. Fails with
    /// [`StoreError::InUse`] when another daemon holds the lock.
    pub fn open(home: &Path) -> Result<Store, StoreError> {
        crate::log::create_private_dir(home).map_err(io(home))?;
        let meta = fs::metadata(home).map_err(io(home))?;
        if !meta.is_dir() {
            return Err(StoreError::Home { path: home.to_owned(), reason: "it is not a directory".into() });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                fs::set_permissions(home, fs::Permissions::from_mode(0o700)).map_err(io(home))?;
            }
        }
        #[cfg(windows)]
        latch_client::windows::make_private(home)
            .map_err(|e| StoreError::Home { path: home.to_owned(), reason: e.to_string() })?;

        let lock_path = home.join(LOCK_FILE);
        let lock = private_file(OpenOptions::new().create(true).truncate(false).write(true))
            .open(&lock_path)
            .map_err(io(&lock_path))?;
        match fs4::FileExt::try_lock(&lock) {
            Ok(()) => {}
            Err(fs4::TryLockError::WouldBlock) => return Err(StoreError::InUse(home.to_owned())),
            Err(fs4::TryLockError::Error(e)) => return Err(io(&lock_path)(e)),
        }
        #[cfg(unix)]
        let owner_uid = {
            use std::os::unix::fs::MetadataExt;
            let uid = lock.metadata().map_err(io(&lock_path))?.uid();
            if meta.uid() != uid {
                return Err(StoreError::Home { path: home.to_owned(), reason: "it belongs to another user".into() });
            }
            uid
        };
        let store = Store {
            home: home.to_owned(),
            _lock: lock,
            #[cfg(unix)]
            owner_uid,
        };
        let devices = store.devices_dir();
        crate::log::create_private_dir(&devices).map_err(io(&devices))?;
        Ok(store)
    }

    /// The home directory.
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// The user this daemon runs as, taken from the owner of the lock file
    /// it created. Connections from any other user are refused.
    #[cfg(unix)]
    pub fn owner_uid(&self) -> u32 {
        self.owner_uid
    }

    fn devices_dir(&self) -> PathBuf {
        self.home.join(DEVICES_DIR)
    }

    fn device_path(&self, device_id: &str) -> PathBuf {
        self.devices_dir().join(format!("{device_id}.json"))
    }

    /// Replaces a file. The temporary file is next to it, so the rename
    /// stays inside one directory.
    fn replace(&self, path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
        let mut temp = path.as_os_str().to_owned();
        temp.push(".tmp");
        let temp = PathBuf::from(temp);
        // A temporary file left by a crash is removed first, so that the new
        // one is always created with our permissions.
        match fs::remove_file(&temp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(&temp)(e)),
            _ => {}
        }
        let written = (|| {
            let mut file = private_file(OpenOptions::new().create_new(true).write(true)).open(&temp)?;
            file.write_all(bytes)?;
            file.sync_all()
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&temp);
            return Err(io(&temp)(e));
        }
        if let Err(e) = rename(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(io(path)(e));
        }
        // Make the rename itself durable.
        #[cfg(unix)]
        if let Some(dir) = path.parent() {
            File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))?;
        }
        Ok(())
    }

    fn read(&self, path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
        match fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(path)(e)),
            Ok(meta) if meta.len() > MAX_FILE_BYTES => {
                return Err(StoreError::Corrupt { path: path.to_owned(), reason: "the file is too large".into() });
            }
            Ok(_) => {}
        }
        match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(path)(e)),
        }
    }

    fn corrupt(path: &Path, reason: impl Into<String>) -> StoreError {
        StoreError::Corrupt { path: path.to_owned(), reason: reason.into() }
    }

    /// Loads the workstation identity, creating it on first use. `label` is
    /// the name to give a new identity.
    ///
    /// A damaged identity file is an error and is left alone: making a new
    /// identity in its place would silently orphan every paired phone.
    pub fn load_or_create_identity(&self, label: &str) -> Result<Identity, StoreError> {
        let path = self.home.join(IDENTITY_FILE);
        if let Some(bytes) = self.read(&path)? {
            // serde's message can quote the input, so it is not passed on.
            let file: IdentityFile =
                serde_json::from_slice(&bytes).map_err(|_| Self::corrupt(&path, "it is not a valid identity file"))?;
            if file.version != STATE_VERSION {
                return Err(Self::corrupt(&path, format!("unsupported version {}", file.version)));
            }
            let secret: [u8; 32] = file
                .identity_secret
                .as_slice()
                .try_into()
                .map_err(|_| Self::corrupt(&path, "the identity key has the wrong length"))?;
            if file.workstation_id.is_empty() {
                return Err(Self::corrupt(&path, "the workstation identifier is empty"));
            }
            return Ok(Identity {
                workstation_id: file.workstation_id,
                label: file.label,
                key: SigningIdentity::from_bytes(&secret),
            });
        }
        let key = SigningIdentity::generate();
        let identity = Identity { workstation_id: new_id(WORKSTATION_PREFIX), label: label.to_owned(), key };
        self.save_identity(&identity)?;
        Ok(identity)
    }

    /// Stores the identity, for example after its label changed.
    pub fn save_identity(&self, identity: &Identity) -> Result<(), StoreError> {
        let path = self.home.join(IDENTITY_FILE);
        let created = match self.read(&path) {
            Ok(Some(bytes)) => serde_json::from_slice::<IdentityFile>(&bytes).ok().map(|f| f.created_at_unix_ms),
            _ => None,
        };
        let file = IdentityFile {
            version: STATE_VERSION,
            workstation_id: identity.workstation_id.clone(),
            label: identity.label.clone(),
            created_at_unix_ms: created.unwrap_or_else(unix_ms),
            identity_secret: identity.key.to_bytes().to_vec(),
        };
        let bytes = serde_json::to_vec_pretty(&file).expect("the identity file serialises");
        self.replace(&path, &bytes)
    }

    /// Loads every device that can be loaded, and names the files that
    /// cannot. A bad file is left where it is.
    pub fn load_devices(&self) -> Result<LoadedDevices, StoreError> {
        let dir = self.devices_dir();
        let mut good = Vec::new();
        let mut bad = Vec::new();
        let mut names: Vec<String> = Vec::new();
        for entry in fs::read_dir(&dir).map_err(io(&dir))? {
            let name = entry.map_err(io(&dir))?.file_name().to_string_lossy().into_owned();
            if name.ends_with(".json") {
                names.push(name);
            }
        }
        names.sort();
        for file_name in names {
            let path = dir.join(&file_name);
            match self.load_device(&path, file_name.trim_end_matches(".json")) {
                Ok(loaded) => good.push(loaded),
                Err(reason) => bad.push(BadDeviceFile { file_name, reason }),
            }
        }
        Ok((good, bad))
    }

    fn load_device(&self, path: &Path, expected_id: &str) -> Result<(DeviceRecord, Session), String> {
        let bytes = match self.read(path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Err("the file disappeared".to_owned()),
            Err(StoreError::Corrupt { reason, .. }) => return Err(reason),
            Err(e) => return Err(format!("it cannot be read ({e})")),
        };
        // serde's message can quote the input, so only its position is kept.
        let record: DeviceRecord = serde_json::from_slice(&bytes)
            .map_err(|e| format!("it is not a valid device file (line {}, column {})", e.line(), e.column()))?;
        if record.version != STATE_VERSION {
            return Err(format!("unsupported version {}", record.version));
        }
        if record.device_id != expected_id || !valid_device_id(&record.device_id) {
            return Err("the device identifier does not match the file name".to_owned());
        }
        if record.auth_key.len() != 32 || latch_crypto::decision::validate_decision_key(&record.decision_key).is_err() {
            return Err("a key cannot be used".to_owned());
        }
        let session = record.session().map_err(|e| format!("the session cannot be used ({e})"))?;
        Ok((record, session))
    }

    /// Stores one device with its session.
    pub fn save_device(&self, record: &DeviceRecord) -> Result<(), StoreError> {
        let path = self.device_path(&record.device_id);
        if !valid_device_id(&record.device_id) {
            return Err(Self::corrupt(&path, "the device identifier cannot be a file name"));
        }
        let bytes = serde_json::to_vec(record).expect("a device record serialises");
        self.replace(&path, &bytes)
    }

    /// Deletes one device's keys and session. A missing file is not an error.
    pub fn delete_device(&self, device_id: &str) -> Result<(), StoreError> {
        let path = self.device_path(device_id);
        if !valid_device_id(device_id) {
            return Ok(());
        }
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io(&path)(e)),
        }
        #[cfg(unix)]
        {
            let dir = self.devices_dir();
            File::open(&dir).and_then(|d| d.sync_all()).map_err(io(&dir))?;
        }
        Ok(())
    }

    /// Loads the stored grants. A missing file gives none.
    pub fn load_grants(&self) -> Result<Vec<GrantRecord>, StoreError> {
        let path = self.home.join(GRANTS_FILE);
        let Some(bytes) = self.read(&path)? else { return Ok(Vec::new()) };
        let file: GrantsFile =
            serde_json::from_slice(&bytes).map_err(|_| Self::corrupt(&path, "it is not a valid grants file"))?;
        if file.version != STATE_VERSION {
            return Err(Self::corrupt(&path, format!("unsupported version {}", file.version)));
        }
        Ok(file.grants)
    }

    /// Replaces the stored grants.
    pub fn save_grants(&self, grants: &[GrantRecord]) -> Result<(), StoreError> {
        let file = GrantsFile { version: STATE_VERSION, grants: grants.to_vec() };
        let bytes = serde_json::to_vec_pretty(&file).expect("grants serialise");
        self.replace(&self.home.join(GRANTS_FILE), &bytes)
    }

    /// Loads what phones asked for whole sessions. A missing file gives
    /// nothing.
    pub fn load_wishes(&self) -> Result<Vec<Wish>, StoreError> {
        let path = self.home.join(STOPS_FILE);
        let Some(bytes) = self.read(&path)? else { return Ok(Vec::new()) };
        let file: StopsFile =
            serde_json::from_slice(&bytes).map_err(|_| Self::corrupt(&path, "it is not a valid stops file"))?;
        if file.version != STATE_VERSION {
            return Err(Self::corrupt(&path, format!("unsupported version {}", file.version)));
        }
        Ok(file.wishes)
    }

    /// Replaces what phones asked for whole sessions.
    pub fn save_wishes(&self, wishes: &[Wish]) -> Result<(), StoreError> {
        let file = StopsFile { version: STATE_VERSION, wishes: wishes.to_vec() };
        let bytes = serde_json::to_vec_pretty(&file).expect("wishes serialise");
        self.replace(&self.home.join(STOPS_FILE), &bytes)
    }

    /// Loads the time in the newest state that was sent for the card. A
    /// missing file gives zero.
    pub fn load_card_said(&self) -> Result<u64, StoreError> {
        let path = self.home.join(CARD_FILE);
        let Some(bytes) = self.read(&path)? else { return Ok(0) };
        let file: CardFile =
            serde_json::from_slice(&bytes).map_err(|_| Self::corrupt(&path, "it is not a valid card file"))?;
        if file.version != STATE_VERSION {
            return Err(Self::corrupt(&path, format!("unsupported version {}", file.version)));
        }
        Ok(file.said_at_unix_ms)
    }

    /// Replaces the time in the newest state that was sent for the card.
    pub fn save_card_said(&self, said_at_unix_ms: u64) -> Result<(), StoreError> {
        let file = CardFile { version: STATE_VERSION, said_at_unix_ms };
        let bytes = serde_json::to_vec(&file).expect("a card file serialises");
        self.replace(&self.home.join(CARD_FILE), &bytes)
    }

    /// Loads the small daemon state. A missing file gives the defaults.
    pub fn load_state(&self) -> Result<DaemonState, StoreError> {
        let path = self.home.join(STATE_FILE);
        let Some(bytes) = self.read(&path)? else { return Ok(DaemonState::default()) };
        let state: DaemonState =
            serde_json::from_slice(&bytes).map_err(|_| Self::corrupt(&path, "it is not a valid state file"))?;
        if state.version != STATE_VERSION {
            return Err(Self::corrupt(&path, format!("unsupported version {}", state.version)));
        }
        Ok(state)
    }

    /// Replaces the small daemon state.
    pub fn save_state(&self, state: &DaemonState) -> Result<(), StoreError> {
        let mut state = state.clone();
        state.version = STATE_VERSION;
        let bytes = serde_json::to_vec_pretty(&state).expect("the state serialises");
        self.replace(&self.home.join(STATE_FILE), &bytes)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use latch_crypto::keys::AgreementKeypair;
    use latch_proto::decision::GrantScope;

    use super::*;

    /// A device record with real keys and a pair of sessions, under a
    /// chosen name. The store keeps what the daemon gives it; that a device
    /// identifier is the one its key gives is checked when the pairing
    /// handshake is opened, before anything reaches the store.
    pub(crate) fn paired(device_id: &str) -> (DeviceRecord, Session, Session) {
        use latch_crypto::session::Role;
        let chains = (latch_crypto::keys::random_bytes::<32>(), latch_crypto::keys::random_bytes::<32>());
        let workstation = Session::from_chain_keys(Role::Workstation, "wks_1", device_id, [5; 16], chains.0, chains.1);
        let phone = Session::from_chain_keys(Role::Phone, "wks_1", device_id, [5; 16], chains.0, chains.1);
        let record = DeviceRecord::new(
            device_id.to_owned(),
            "Test phone".into(),
            DevicePlatform::Test,
            latch_crypto::decision::SoftwareDecisionKey::generate().public_sec1(),
            latch_crypto::keys::SigningIdentity::generate().public().to_vec(),
            AgreementKeypair::generate().public.to_vec(),
            None,
            1_000,
            &workstation,
        );
        (record, workstation, phone)
    }

    #[test]
    fn the_identity_is_created_once_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let first = store.load_or_create_identity("laptop").unwrap();
        assert!(first.workstation_id.starts_with("wks_"));
        let again = store.load_or_create_identity("another name").unwrap();
        assert_eq!(again.workstation_id, first.workstation_id);
        assert_eq!(again.label, "laptop");
        assert_eq!(again.key.public(), first.key.public());
    }

    #[test]
    fn a_damaged_identity_is_an_error_and_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let path = dir.path().join(IDENTITY_FILE);
        fs::write(&path, b"{ not json").unwrap();
        assert!(matches!(store.load_or_create_identity("laptop"), Err(StoreError::Corrupt { .. })));
        assert_eq!(fs::read(&path).unwrap(), b"{ not json");
    }

    #[test]
    fn a_second_daemon_cannot_take_the_same_home() {
        let dir = tempfile::tempdir().unwrap();
        let first = Store::open(dir.path()).unwrap();
        assert!(matches!(Store::open(dir.path()), Err(StoreError::InUse(_))));
        drop(first);
        assert!(Store::open(dir.path()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn directories_and_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        let store = Store::open(&home).unwrap();
        store.load_or_create_identity("laptop").unwrap();
        let (record, _, _) = paired("dev_1");
        store.save_device(&record).unwrap();
        store.save_grants(&[]).unwrap();
        store.save_state(&DaemonState::default()).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home), 0o700);
        assert_eq!(mode(&home.join(DEVICES_DIR)), 0o700);
        for file in [LOCK_FILE, IDENTITY_FILE, GRANTS_FILE, STATE_FILE, "devices/dev_1.json"] {
            assert_eq!(mode(&home.join(file)), 0o600, "{file}");
        }
        // No temporary file is left behind.
        let leftovers: Vec<_> = fs::read_dir(&home)
            .unwrap()
            .chain(fs::read_dir(home.join(DEVICES_DIR)).unwrap())
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn a_device_and_its_session_survive_a_reload() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (record, mut session, mut phone) = paired("dev_1");
        // Advance the session, store it, load it, and carry on from there.
        let identity = latch_crypto::keys::SigningIdentity::generate();
        let sign = |input: &[u8]| identity.sign(input);
        let first = session.seal_signed(b"one", &sign).unwrap();
        store.save_device(&record.with_session(&session)).unwrap();
        drop(store);

        let store = Store::open(dir.path()).unwrap();
        let (devices, bad) = store.load_devices().unwrap();
        assert!(bad.is_empty());
        assert_eq!(devices.len(), 1);
        let (loaded, mut loaded_session) = devices.into_iter().next().unwrap();
        assert_eq!(loaded.summary(), record.summary());
        assert_eq!(loaded.decision_key, record.decision_key);
        let second = loaded_session.seal_signed(b"two", &sign).unwrap();
        assert_eq!(phone.open_signed(&first, &identity.public()).unwrap(), b"one");
        assert_eq!(phone.open_signed(&second, &identity.public()).unwrap(), b"two");
    }

    #[test]
    fn one_damaged_device_file_does_not_take_down_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for id in ["dev_a", "dev_b", "dev_c", "dev_d"] {
            store.save_device(&paired(id).0).unwrap();
        }
        let devices_dir = dir.path().join(DEVICES_DIR);
        // Cut short, as after a bad disk.
        fs::write(devices_dir.join("dev_a.json"), b"{\"version\":1,\"device_id\":\"dev_a\"").unwrap();
        // A file for one device under another device's name.
        fs::copy(devices_dir.join("dev_d.json"), devices_dir.join("dev_c.json")).unwrap();
        // A session that is not a session.
        let mut wrong: serde_json::Value =
            serde_json::from_slice(&fs::read(devices_dir.join("dev_d.json")).unwrap()).unwrap();
        wrong["session"] = serde_json::json!({"state_version": 99});
        fs::write(devices_dir.join("dev_d.json"), serde_json::to_vec(&wrong).unwrap()).unwrap();
        // Not a device file at all.
        fs::write(devices_dir.join("notes.txt"), b"hello").unwrap();

        let (good, bad) = store.load_devices().unwrap();
        assert_eq!(good.iter().map(|(r, _)| r.device_id.as_str()).collect::<Vec<_>>(), ["dev_b"]);
        let mut names: Vec<&str> = bad.iter().map(|b| b.file_name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["dev_a.json", "dev_c.json", "dev_d.json"]);
        // The reasons never quote the file.
        for file in &bad {
            assert!(!file.reason.contains("dev_a\""), "{}", file.reason);
        }
        // The bad files are still there, for a person to look at.
        assert!(devices_dir.join("dev_a.json").exists());
    }

    #[test]
    fn deleting_a_device_removes_its_keys() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.save_device(&paired("dev_1").0).unwrap();
        store.delete_device("dev_1").unwrap();
        store.delete_device("dev_1").unwrap();
        assert!(store.load_devices().unwrap().0.is_empty());
        assert!(!dir.path().join("devices/dev_1.json").exists());
    }

    #[test]
    fn device_identifiers_that_are_not_file_names_are_refused() {
        for bad in ["", ".", "..", ".hidden", "a/b", "a b", "dev\n", &"x".repeat(65)] {
            assert!(!valid_device_id(bad), "{bad:?}");
        }
        for good in ["dev_01JFD8K9W2Q7M3N4P5R6S7T8U9", "a", "a.b-c_d", &"x".repeat(64)] {
            assert!(valid_device_id(good), "{good:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (mut record, _, _) = paired("dev_1");
        record.device_id = "../escape".into();
        assert!(store.save_device(&record).is_err());
        assert!(!dir.path().join("escape.json").exists());
    }

    #[test]
    fn the_time_of_the_last_state_for_the_card_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(store.load_card_said().unwrap(), 0);
        for said in [u64::MAX, 7] {
            store.save_card_said(said).unwrap();
            assert_eq!(store.load_card_said().unwrap(), said);
        }
        for bad in [&b"{"[..], b"[]", br#"{"version":2,"said_at_unix_ms":7}"#] {
            fs::write(dir.path().join(CARD_FILE), bad).unwrap();
            assert!(store.load_card_said().is_err());
        }
    }

    #[test]
    fn grants_and_state_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        assert!(store.load_grants().unwrap().is_empty());
        assert_eq!(store.load_state().unwrap(), DaemonState::default());

        let grant = GrantRecord {
            grant: PatternGrant { pattern: "npm test".into(), ttl_seconds: 900, scope: GrantScope::Session },
            harness: "claude-code".into(),
            session_id: "s1".into(),
            repository_root: None,
            created_at_unix_ms: 5,
            origin_risk: RiskLevel::Medium,
            device_id: Some("dev_a".into()),
            not_for: vec![SessionName::of("claude-code", "s2")],
        };
        store.save_grants(std::slice::from_ref(&grant)).unwrap();
        assert_eq!(store.load_grants().unwrap(), vec![grant.clone()]);
        // A record from before stops ended grants names no session.
        let mut old = serde_json::to_value(&grant).unwrap();
        old.as_object_mut().unwrap().remove("not_for");
        assert_eq!(serde_json::from_value::<GrantRecord>(old).unwrap().not_for, Vec::new());
        // A record from before grants kept their giver has none.
        let mut old = serde_json::to_value(&grant).unwrap();
        old.as_object_mut().unwrap().remove("device_id");
        assert_eq!(serde_json::from_value::<GrantRecord>(old).unwrap().device_id, None);
        // A record from before grants kept the risk they came from covers
        // low risk only.
        let mut old = serde_json::to_value(&grant).unwrap();
        old.as_object_mut().unwrap().remove("origin_risk");
        assert_eq!(serde_json::from_value::<GrantRecord>(old).unwrap().origin_risk, RiskLevel::Low);

        let state = DaemonState {
            away_mode: AwayMode::On,
            away_until_unix_ms: Some(9),
            pending_revokes: vec!["dev_1".into()],
            ..DaemonState::default()
        };
        store.save_state(&state).unwrap();
        assert_eq!(store.load_state().unwrap(), state);

        fs::write(dir.path().join(GRANTS_FILE), b"[]").unwrap();
        assert!(matches!(store.load_grants(), Err(StoreError::Corrupt { .. })));
        fs::write(dir.path().join(STATE_FILE), b"{\"version\":2,\"away_mode\":\"on\"}").unwrap();
        assert!(matches!(store.load_state(), Err(StoreError::Corrupt { .. })));
    }
}
