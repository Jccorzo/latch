//! Stand-ins for things the local protocol does not have yet.
//!
//! PROPOSED: each function here covers one of the "Proposed additions" in
//! `docs/embed.md`. When the protocol gains the real thing, only this file
//! changes; the public API stays as it is.

use std::time::Duration;

use crate::types::{Agent, Embedder};

/// PROPOSED `agent.session_label`: the protocol has no field for the name of
/// a pane or session. Until it does, the label travels at the end of
/// `launched_by`, which phones are given with every event.
pub(crate) fn launched_by(embedder: &Embedder, agent: &Agent) -> String {
    match agent.label.as_deref().map(str::trim).filter(|label| !label.is_empty()) {
        Some(label) => format!("{} ({label})", embedder.name),
        None => embedder.name.clone(),
    }
}

/// PROPOSED `subscribe`: the daemon cannot tell a client that something
/// changed. Until it can, `wait_for_change` asks again this often.
pub(crate) const POLL_EVERY: Duration = Duration::from_millis(1000);
