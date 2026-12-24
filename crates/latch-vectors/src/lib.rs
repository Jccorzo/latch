//! Generates and checks the machine-readable half of the protocol
//! specification in `docs/protocol/`:
//!
//! - `schemas/`: JSON Schema for every wire type, from `latch-proto`;
//! - `vectors/`: test vectors with fixed inputs, including cases that must
//!   fail;
//! - `examples/`: the example messages the markdown files show.
//!
//! Everything is built from the real types and the real cryptography, with
//! fixed and plainly fake keys, so two runs give the same bytes. The tests of
//! this crate fail when a committed file differs from what the code produces,
//! which is how the specification is kept from drifting away from the code.
//!
//! Run `cargo run -p latch-vectors` to rewrite the files after a change to
//! `latch-proto` or `latch-crypto`, and `cargo run -p latch-vectors -- --check`
//! to see whether they are current.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub mod examples;
pub mod fixtures;
pub mod json;
pub mod manual;
pub mod markdown;
pub mod parts;
pub mod schemas;
pub mod vectors;

/// Directories under `docs/protocol/` whose whole content is generated.
pub const GENERATED_DIRS: [&str; 3] = ["schemas", "vectors", "examples"];

/// `docs/protocol/` in this workspace.
pub fn docs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/protocol")
}

/// Every vector file, built from the fixed inputs.
pub struct Vectors {
    /// `vectors/pairing.json`.
    pub pairing: vectors::pairing::PairingFile,
    /// `vectors/envelope.json`.
    pub envelope: vectors::envelope::EnvelopeFile,
    /// `vectors/decision.json`.
    pub decision: vectors::decision::DecisionFile,
    /// `vectors/command.json`.
    pub command: vectors::command::CommandFile,
    /// `vectors/action-digest.json`.
    pub digest: vectors::digest::DigestFile,
    /// `vectors/relay-hello.json`.
    pub relay_hello: vectors::signing::RelayHelloFile,
    /// `vectors/phone-request.json`.
    pub phone_request: vectors::signing::PhoneRequestFile,
    /// `vectors/blob.json`.
    pub blob: vectors::blob::BlobFile,
    /// `vectors/identifiers.json`.
    pub identifiers: vectors::identifiers::IdentifiersFile,
    /// `vectors/unknown-values.json`.
    pub unknown: vectors::unknown::UnknownFile,
    /// `vectors/notice.json`.
    pub notice: vectors::notice::NoticeFile,
    /// `vectors/push-registration.json`.
    pub push: vectors::push::PushFile,
    /// `vectors/push-body.json`.
    pub push_body: vectors::push_body::PushBodyFile,
    /// `vectors/card.json`.
    pub card: vectors::card::CardFile,
}

impl Vectors {
    /// Builds every vector file.
    pub fn generate() -> Self {
        let pairing = vectors::pairing::generate();
        let phone_request = vectors::signing::generate_phone_request(
            &examples::decision_request_body(&pairing),
            &examples::message_request_body(&pairing),
            &vectors::push::web_push_example().to_string(),
        );
        Vectors {
            envelope: vectors::envelope::generate(),
            decision: vectors::decision::generate(),
            command: vectors::command::generate(),
            digest: vectors::digest::generate(),
            relay_hello: vectors::signing::generate_relay_hello(),
            blob: vectors::blob::generate(),
            identifiers: vectors::identifiers::generate(),
            unknown: vectors::unknown::generate(),
            notice: vectors::notice::generate(),
            push: vectors::push::generate(),
            push_body: vectors::push_body::generate(),
            card: vectors::card::generate(),
            phone_request,
            pairing,
        }
    }

    /// Checks every vector against `latch-proto` and `latch-crypto`.
    pub fn verify(&self) -> Result<(), String> {
        vectors::pairing::verify(&self.pairing).map_err(|e| format!("pairing.json: {e}"))?;
        vectors::envelope::verify(&self.envelope).map_err(|e| format!("envelope.json: {e}"))?;
        vectors::decision::verify(&self.decision).map_err(|e| format!("decision.json: {e}"))?;
        vectors::command::verify(&self.command).map_err(|e| format!("command.json: {e}"))?;
        vectors::digest::verify(&self.digest).map_err(|e| format!("action-digest.json: {e}"))?;
        vectors::signing::verify_relay_hello(&self.relay_hello).map_err(|e| format!("relay-hello.json: {e}"))?;
        vectors::signing::verify_phone_request(&self.phone_request).map_err(|e| format!("phone-request.json: {e}"))?;
        vectors::blob::verify(&self.blob).map_err(|e| format!("blob.json: {e}"))?;
        vectors::identifiers::verify(&self.identifiers).map_err(|e| format!("identifiers.json: {e}"))?;
        vectors::unknown::verify(&self.unknown).map_err(|e| format!("unknown-values.json: {e}"))?;
        vectors::notice::verify(&self.notice).map_err(|e| format!("notice.json: {e}"))?;
        vectors::push::verify(&self.push).map_err(|e| format!("push-registration.json: {e}"))?;
        vectors::push_body::verify(&self.push_body).map_err(|e| format!("push-body.json: {e}"))?;
        vectors::card::verify(&self.card).map_err(|e| format!("card.json: {e}"))?;
        Ok(())
    }

    /// Reads the committed vector files from `dir` (`docs/protocol/`).
    pub fn load(dir: &Path) -> Result<Self, String> {
        fn read<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> Result<T, String> {
            let path = dir.join("vectors").join(name);
            let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
        }
        Ok(Vectors {
            pairing: read(dir, "pairing.json")?,
            envelope: read(dir, "envelope.json")?,
            decision: read(dir, "decision.json")?,
            command: read(dir, "command.json")?,
            digest: read(dir, "action-digest.json")?,
            relay_hello: read(dir, "relay-hello.json")?,
            phone_request: read(dir, "phone-request.json")?,
            blob: read(dir, "blob.json")?,
            identifiers: read(dir, "identifiers.json")?,
            unknown: read(dir, "unknown-values.json")?,
            notice: read(dir, "notice.json")?,
            push: read(dir, "push-registration.json")?,
            push_body: read(dir, "push-body.json")?,
            card: read(dir, "card.json")?,
        })
    }

    fn files(&self) -> Vec<(String, String)> {
        vec![
            ("vectors/pairing.json".into(), json::pretty(&self.pairing)),
            ("vectors/envelope.json".into(), json::pretty(&self.envelope)),
            ("vectors/decision.json".into(), json::pretty(&self.decision)),
            ("vectors/command.json".into(), json::pretty(&self.command)),
            ("vectors/action-digest.json".into(), json::pretty(&self.digest)),
            ("vectors/relay-hello.json".into(), json::pretty(&self.relay_hello)),
            ("vectors/phone-request.json".into(), json::pretty(&self.phone_request)),
            ("vectors/blob.json".into(), json::pretty(&self.blob)),
            ("vectors/identifiers.json".into(), json::pretty(&self.identifiers)),
            ("vectors/unknown-values.json".into(), json::pretty(&self.unknown)),
            ("vectors/notice.json".into(), json::pretty(&self.notice)),
            ("vectors/push-registration.json".into(), json::pretty(&self.push)),
            ("vectors/push-body.json".into(), json::pretty(&self.push_body)),
            ("vectors/card.json".into(), json::pretty(&self.card)),
        ]
    }
}

/// Every generated file: path under `docs/protocol/` (with `/` separators),
/// and contents.
pub fn generate() -> BTreeMap<String, String> {
    let vectors = Vectors::generate();
    let sources = examples::Sources {
        pairing: &vectors.pairing,
        envelope: &vectors.envelope,
        decision: &vectors.decision,
        command: &vectors.command,
        digest: &vectors.digest,
        relay_hello: &vectors.relay_hello,
        phone_request: &vectors.phone_request,
        notice: &vectors.notice,
        card: &vectors.card,
    };
    let mut files = BTreeMap::new();
    for (path, content) in schemas::generate().into_iter().chain(vectors.files()).chain(examples::generate(&sources)) {
        let previous = files.insert(path.clone(), content);
        assert!(previous.is_none(), "{path} is generated twice");
    }
    files
}

/// One way in which the files on disk differ from what the code generates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// A generated file is not on disk.
    Missing(String),
    /// A file on disk has other contents.
    Changed(String),
    /// A file sits in a generated directory and nothing generates it.
    Stale(String),
    /// A markdown file shows an example that is out of date.
    StaleInclude(String),
    /// A markdown file could not be processed.
    Broken(String, String),
}

impl std::fmt::Display for Difference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Difference::Missing(path) => write!(f, "{path}: missing"),
            Difference::Changed(path) => write!(f, "{path}: differs from what the code generates"),
            Difference::Stale(path) => write!(f, "{path}: no longer generated"),
            Difference::StaleInclude(path) => write!(f, "{path}: shows an example that is out of date"),
            Difference::Broken(path, why) => write!(f, "{path}: {why}"),
        }
    }
}

fn existing_generated(dir: &Path) -> std::io::Result<Vec<String>> {
    fn walk(root: &Path, at: &Path, out: &mut Vec<String>) -> std::io::Result<()> {
        if !at.exists() {
            return Ok(());
        }
        for entry in std::fs::read_dir(at)? {
            let path = entry?.path();
            if path.is_dir() {
                walk(root, &path, out)?;
            } else {
                let relative = path.strip_prefix(root).expect("walk stays under its root");
                let parts: Vec<String> = relative.iter().map(|part| part.to_string_lossy().into_owned()).collect();
                out.push(parts.join("/"));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    for generated in GENERATED_DIRS {
        walk(dir, &dir.join(generated), &mut out)?;
    }
    out.sort();
    Ok(out)
}

fn markdown_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if dir.exists() {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "md") {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn display_name(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Compares the files under `dir` with what the code generates. An empty
/// result means everything is current. Nothing is written.
pub fn check(dir: &Path) -> std::io::Result<Vec<Difference>> {
    let files = generate();
    let mut differences = Vec::new();
    for (path, content) in &files {
        match std::fs::read_to_string(dir.join(path)) {
            Ok(on_disk) if on_disk == *content => {}
            Ok(_) => differences.push(Difference::Changed(path.clone())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => differences.push(Difference::Missing(path.clone())),
            Err(e) => return Err(e),
        }
    }
    for path in existing_generated(dir)? {
        if !files.contains_key(&path) {
            differences.push(Difference::Stale(path));
        }
    }
    for path in markdown_files(dir)? {
        let text = std::fs::read_to_string(&path)?;
        match markdown::embed(&text, &files) {
            Ok(current) if current == text => {}
            Ok(_) => differences.push(Difference::StaleInclude(display_name(&path))),
            Err(why) => differences.push(Difference::Broken(display_name(&path), why)),
        }
    }
    Ok(differences)
}

/// Writes every generated file under `dir`, removes files in the generated
/// directories that nothing generates any more, and brings the examples shown
/// in the markdown files up to date. Returns the paths it changed.
pub fn write(dir: &Path) -> std::io::Result<Vec<String>> {
    let files = generate();
    let mut changed = Vec::new();
    for (path, content) in &files {
        let target = dir.join(path);
        if std::fs::read_to_string(&target).is_ok_and(|on_disk| on_disk == *content) {
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, content)?;
        changed.push(path.clone());
    }
    for path in existing_generated(dir)? {
        if !files.contains_key(&path) {
            std::fs::remove_file(dir.join(&path))?;
            changed.push(path);
        }
    }
    for path in markdown_files(dir)? {
        let text = std::fs::read_to_string(&path)?;
        let current = markdown::embed(&text, &files).map_err(|why| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{}: {why}", path.display()))
        })?;
        if current != text {
            std::fs::write(&path, current)?;
            changed.push(display_name(&path));
        }
    }
    Ok(changed)
}
