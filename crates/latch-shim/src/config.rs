//! The settings file inside the shim directory.
//!
//! It is written by [`crate::install`] and read by every active shim, so it
//! is a small JSON file and not the user's `config.toml`. It is also how a
//! directory is known to hold shims: a shim never looks for a real program in
//! a directory that has this file.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Name of the settings file. It starts with a dot, so it is not a command.
pub const FILE_NAME: &str = ".latch-shims.json";

/// Version of the file's format.
pub const VERSION: u32 = 1;

/// Longest a guarded command waits for a decision unless configured. It is
/// just under two minutes because that is a common limit that agents put on
/// one command. To verify per agent: the limits are from memory.
pub const DEFAULT_WAIT: Duration = Duration::from_secs(110);

/// How a shim treats its command.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Report the command and run it.
    #[default]
    Observe,
    /// Ask first, and do not run it when the answer is `deny`.
    Guard,
}

/// Settings of one command.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CommandRule {
    /// How the command is treated.
    pub mode: Mode,
    /// In guard mode, run the command only on `allow`: a missing daemon, a
    /// late answer and `ask` stop it too. Ignored in observe mode.
    pub fail_closed: bool,
}

/// The whole file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimConfig {
    /// See [`VERSION`].
    pub version: u32,
    /// Longest a guarded command waits for a decision, in milliseconds.
    pub wait_ms: u64,
    /// The commands that have a shim.
    pub commands: BTreeMap<String, CommandRule>,
}

impl Default for ShimConfig {
    fn default() -> Self {
        ShimConfig { version: VERSION, wait_ms: DEFAULT_WAIT.as_millis() as u64, commands: BTreeMap::new() }
    }
}

impl ShimConfig {
    /// Settings that treat all `commands` the same.
    pub fn for_commands<S: Into<String>>(commands: impl IntoIterator<Item = S>, rule: CommandRule) -> Self {
        ShimConfig { commands: commands.into_iter().map(|c| (c.into(), rule)).collect(), ..Default::default() }
    }

    /// Reads the file in `dir`.
    pub fn load(dir: &Path) -> std::io::Result<ShimConfig> {
        let config: ShimConfig = serde_json::from_slice(&std::fs::read(dir.join(FILE_NAME))?)?;
        if config.version != VERSION {
            let message = format!("the shim settings have version {}, not {VERSION}", config.version);
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, message));
        }
        Ok(config)
    }
}
