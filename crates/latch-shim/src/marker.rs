//! The environment marker that says "this process belongs to an agent session
//! that Latch manages".
//!
//! | Variable | Value |
//! |:--|:--|
//! | `LATCH_AGENT_SESSION` | Identifier of the session. Set and not empty: shims are active |
//! | `LATCH_AGENT_HARNESS` | Name of the agent, for display. Optional |
//!
//! Who sets it:
//!
//! - `latch run`, for the program it starts and so for everything below it.
//! - A hook environment, for agents that let a hook at the start of a session
//!   add variables to the commands the agent runs later. To verify: Claude
//!   Code documents a file named by `CLAUDE_ENV_FILE` for this. Nothing in
//!   this repository writes it yet.
//! - Anyone who starts an agent by hand:
//!   `LATCH_AGENT_SESSION=$(uuidgen) PATH="$HOME/.latch/shims:$PATH" agent`.
//!
//! Do not set it in a shell start-up file. It would make every shell of the
//! user look like an agent.

use std::ffi::OsString;

/// Holds the session identifier. Its presence turns the shims on.
pub const SESSION_VARIABLE: &str = "LATCH_AGENT_SESSION";
/// Holds the name of the agent.
pub const HARNESS_VARIABLE: &str = "LATCH_AGENT_HARNESS";

/// The agent session a process belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Identifier of the session.
    pub session_id: String,
    /// Name of the agent, or `unknown`.
    pub harness: String,
}

impl Session {
    /// Reads the marker with `get`, which looks up one environment variable.
    /// An empty session identifier counts as no marker.
    pub fn read(get: impl Fn(&str) -> Option<OsString>) -> Option<Session> {
        let text = |name| get(name).map(|v| v.to_string_lossy().into_owned()).filter(|v| !v.is_empty());
        Some(Session {
            session_id: text(SESSION_VARIABLE)?,
            harness: text(HARNESS_VARIABLE).unwrap_or_else(|| "unknown".to_owned()),
        })
    }

    /// Reads the marker of this process.
    pub fn from_env() -> Option<Session> {
        Session::read(|name| std::env::var_os(name))
    }

    /// The variables to set for a program that starts this session.
    pub fn variables(&self) -> [(&'static str, &str); 2] {
        [(SESSION_VARIABLE, &self.session_id), (HARNESS_VARIABLE, &self.harness)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_session_identifier_makes_a_session() {
        let read = |session: Option<&'static str>, harness: Option<&'static str>| {
            Session::read(|name| if name == SESSION_VARIABLE { session } else { harness }.map(OsString::from))
        };
        assert_eq!(read(None, Some("aider")), None);
        assert_eq!(read(Some(""), Some("aider")), None);
        assert_eq!(read(Some("s"), None), Some(Session { session_id: "s".into(), harness: "unknown".into() }));
        let session = read(Some("s"), Some("aider")).unwrap();
        assert_eq!(session.variables(), [("LATCH_AGENT_SESSION", "s"), ("LATCH_AGENT_HARNESS", "aider")]);
    }
}
