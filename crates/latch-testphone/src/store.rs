//! The state directory: one JSON file, replaced atomically, and a lock file.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use latch_proto::decision::DecisionKind;
use latch_proto::encoding::b64;
use latch_proto::event::Event;
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

const STATE_FILE: &str = "phone.json";
const TEMP_FILE: &str = "phone.json.tmp";
const LOCK_FILE: &str = "lock";
const STATE_VERSION: u32 = 3;

/// An event the phone has decrypted and that is not resolved or expired yet.
///
/// It is kept on disk because the ratchet can open each envelope only once:
/// a later command could not decrypt it again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingEvent {
    pub event: Event,
    /// The last decision the relay accepted for this event. The event stays
    /// until it is resolved, because the workstation may refuse the decision.
    pub answered: Option<DecisionKind>,
}

/// Everything the phone remembers. The keys are in clear text: this is a
/// development tool, not a place for a real decision key.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct State {
    version: u32,
    pub relay: String,
    pub workstation_id: String,
    pub workstation_label: String,
    #[serde(with = "b64")]
    pub workstation_identity_key: Vec<u8>,
    pub device_id: String,
    pub label: String,
    #[serde(with = "b64")]
    pub agreement_private: Vec<u8>,
    #[serde(with = "b64")]
    pub auth_secret: Vec<u8>,
    #[serde(with = "b64")]
    pub decision_secret: Vec<u8>,
    /// [`latch_crypto::session::Session::to_bytes`].
    #[serde(with = "b64")]
    pub session: Vec<u8>,
    /// Highest relay delivery counter processed.
    pub last_seq: u64,
    /// True once the workstation's `Paired` message was opened.
    pub paired: bool,
    pub pending: Vec<PendingEvent>,
    /// Set when the workstation said, in a signed notice, that it cannot use
    /// this pairing's session: the time the phone learned it.
    #[serde(default)]
    pub broken_since_unix_ms: Option<u64>,
    /// When this phone last sent a "session broken" notice.
    #[serde(default)]
    pub last_notice_unix_ms: Option<u64>,
    /// The agent session of the newest event that named one.
    #[serde(default)]
    pub last_session: Option<AgentSession>,
}

/// One agent session, by the names an event gave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSession {
    /// `agent.harness` of the event.
    pub harness: String,
    /// `agent.session_id` of the event.
    pub session_id: String,
}

impl State {
    pub fn new(
        link: &latch_proto::pairing::PairingLink,
        device_id: String,
        label: String,
        agreement_private: &[u8; 32],
        auth_secret: &[u8; 32],
        decision_key: &latch_crypto::decision::SoftwareDecisionKey,
        session: Vec<u8>,
    ) -> Self {
        State {
            version: STATE_VERSION,
            relay: link.relay.trim_end_matches('/').to_owned(),
            workstation_id: link.workstation_id.clone(),
            workstation_label: link.workstation_label.clone(),
            workstation_identity_key: link.identity_key.to_vec(),
            device_id,
            label,
            agreement_private: agreement_private.to_vec(),
            auth_secret: auth_secret.to_vec(),
            decision_secret: decision_key.to_bytes().to_vec(),
            session,
            last_seq: 0,
            paired: false,
            pending: Vec::new(),
            broken_since_unix_ms: None,
            last_notice_unix_ms: None,
            last_session: None,
        }
    }
}

/// An open state directory. The lock is held for as long as this value lives:
/// two processes advancing the same ratchet would lose messages.
pub(crate) struct Store {
    dir: PathBuf,
    _lock: File,
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io { path: path.to_owned(), source }
}

fn private_file(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        builder.mode(0o700);
        builder.create(dir)?;
        // The directory may have existed with wider permissions.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    builder.create(dir)
}

impl Store {
    /// Prepares a directory for a new phone. Refuses one that holds a paired
    /// phone, or files that are not ours.
    pub fn create(dir: &Path) -> Result<Store> {
        if dir.exists() {
            for entry in fs::read_dir(dir).map_err(io(dir))? {
                let name = entry.map_err(io(dir))?.file_name();
                if ![STATE_FILE, TEMP_FILE, LOCK_FILE].iter().any(|ours| name == *ours) {
                    return Err(Error::ForeignDirectory(dir.to_owned()));
                }
            }
        }
        make_private_dir(dir).map_err(io(dir))?;
        let store = Self::lock(dir)?;
        match store.load() {
            Ok(state) if state.paired => Err(Error::AlreadyPaired(dir.to_owned())),
            // A pairing that was never accepted may be replaced.
            Ok(_) | Err(Error::NoState(_)) => Ok(store),
            Err(e) => Err(e),
        }
    }

    /// Opens a directory that already holds a phone.
    pub fn open(dir: &Path) -> Result<(Store, State)> {
        if !dir.join(STATE_FILE).exists() {
            return Err(Error::NoState(dir.to_owned()));
        }
        let store = Self::lock(dir)?;
        let state = store.load()?;
        Ok((store, state))
    }

    fn lock(dir: &Path) -> Result<Store> {
        let path = dir.join(LOCK_FILE);
        let file =
            private_file(OpenOptions::new().create(true).truncate(false).write(true)).open(&path).map_err(io(&path))?;
        match fs4::FileExt::try_lock(&file) {
            Ok(()) => Ok(Store { dir: dir.to_owned(), _lock: file }),
            Err(fs4::TryLockError::WouldBlock) => Err(Error::InUse(dir.to_owned())),
            Err(fs4::TryLockError::Error(e)) => Err(io(&path)(e)),
        }
    }

    fn load(&self) -> Result<State> {
        let path = self.dir.join(STATE_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::NoState(self.dir.clone())),
            Err(e) => return Err(io(&path)(e)),
        };
        let state: State = serde_json::from_slice(&bytes).map_err(|e| Error::BadState(e.to_string()))?;
        if state.version != STATE_VERSION {
            return Err(Error::BadState(format!("unsupported version {}", state.version)));
        }
        Ok(state)
    }

    /// Deletes the state file: the keys and the session of a pairing that
    /// was abandoned. A missing file is not an error.
    pub fn discard(&self) -> Result<()> {
        for name in [STATE_FILE, TEMP_FILE] {
            let path = self.dir.join(name);
            match fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(&path)(e)),
                _ => {}
            }
        }
        Ok(())
    }

    /// Replaces the state file. After a crash the file holds either the old
    /// state or the new one, never a part of either.
    pub fn save(&self, state: &State) -> Result<()> {
        let path = self.dir.join(STATE_FILE);
        let temp = self.dir.join(TEMP_FILE);
        let bytes = serde_json::to_vec_pretty(state).map_err(|e| Error::BadState(e.to_string()))?;
        // A temporary file left by a crash is removed first, so that the new
        // one is always created with our permissions.
        match fs::remove_file(&temp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(&temp)(e)),
            _ => {}
        }
        let mut file = private_file(OpenOptions::new().create_new(true).write(true)).open(&temp).map_err(io(&temp))?;
        file.write_all(&bytes).and_then(|()| file.sync_all()).map_err(io(&temp))?;
        drop(file);
        fs::rename(&temp, &path).map_err(io(&path))?;
        #[cfg(unix)]
        File::open(&self.dir).and_then(|d| d.sync_all()).map_err(io(&self.dir))?;
        Ok(())
    }
}
