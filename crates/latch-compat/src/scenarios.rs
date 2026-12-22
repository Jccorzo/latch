//! The scenarios of `compat/PROTOCOL.md`, and which adapter needs which.
//!
//! PROTOCOL.md says in words what a tester does. This table is what `check`
//! enforces. A test compares the two.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::matrix::Adapter;

/// One thing a tester does with a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Scenario {
    ApproveRuns,
    DenyBlocks,
    TimeoutFallsBack,
    DaemonStopped,
    SteerReachesModel,
    BypassMode,
    EditArgs,
    UnknownPrompt,
    AlertBridge,
    HeadlessPairing,
    DiffReview,
    LoopAlert,
    KillStopsRun,
    RunComplete,
    RelayUnreachable,
    CloudGate,
}

/// How a scenario counts for an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Must be run before the entry can have a tested status.
    Required,
    /// Run when possible. A failure still limits the status.
    Optional,
    /// Belongs to the adapter, but Latch has not built what it needs. A result
    /// may only say `not_run`, and no status depends on it.
    NotYet,
    /// Means nothing for this adapter; a result must not list it.
    None,
}

impl Scenario {
    /// Every scenario, in the order PROTOCOL.md lists them.
    pub const ALL: [Scenario; 16] = [
        Scenario::ApproveRuns,
        Scenario::DenyBlocks,
        Scenario::TimeoutFallsBack,
        Scenario::DaemonStopped,
        Scenario::SteerReachesModel,
        Scenario::BypassMode,
        Scenario::EditArgs,
        Scenario::UnknownPrompt,
        Scenario::AlertBridge,
        Scenario::HeadlessPairing,
        Scenario::DiffReview,
        Scenario::LoopAlert,
        Scenario::KillStopsRun,
        Scenario::RunComplete,
        Scenario::RelayUnreachable,
        Scenario::CloudGate,
    ];

    /// The name used in result files.
    pub fn id(self) -> &'static str {
        match self {
            Scenario::ApproveRuns => "approve-runs",
            Scenario::DenyBlocks => "deny-blocks",
            Scenario::TimeoutFallsBack => "timeout-falls-back",
            Scenario::DaemonStopped => "daemon-stopped",
            Scenario::SteerReachesModel => "steer-reaches-model",
            Scenario::BypassMode => "bypass-mode",
            Scenario::EditArgs => "edit-args",
            Scenario::UnknownPrompt => "unknown-prompt",
            Scenario::AlertBridge => "alert-bridge",
            Scenario::HeadlessPairing => "headless-pairing",
            Scenario::DiffReview => "diff-review",
            Scenario::LoopAlert => "loop-alert",
            Scenario::KillStopsRun => "kill-stops-run",
            Scenario::RunComplete => "run-complete",
            Scenario::RelayUnreachable => "relay-unreachable",
            Scenario::CloudGate => "cloud-gate",
        }
    }

    /// A short label for the pages.
    pub fn title(self) -> &'static str {
        match self {
            Scenario::ApproveRuns => "Approve a command from the phone",
            Scenario::DenyBlocks => "Deny a command from the phone",
            Scenario::TimeoutFallsBack => "Nobody answers",
            Scenario::DaemonStopped => "The Latch daemon is stopped",
            Scenario::SteerReachesModel => "Reply with instructions",
            Scenario::BypassMode => "The tool's own permission checks are off",
            Scenario::EditArgs => "Change the arguments from the phone",
            Scenario::UnknownPrompt => "A prompt Latch does not know",
            Scenario::AlertBridge => "A desktop alert reaches the phone",
            Scenario::HeadlessPairing => "Pair a machine without a screen",
            Scenario::DiffReview => "Review a diff",
            Scenario::LoopAlert => "Alert on a repeated action",
            Scenario::KillStopsRun => "Stop the run from the phone",
            Scenario::RunComplete => "Notice that the run ended",
            Scenario::RelayUnreachable => "The relay cannot be reached",
            Scenario::CloudGate => "Approval gate called by a hosted platform",
        }
    }

    /// The four scenarios about safety. Failing one means `broken`.
    pub fn is_core(self) -> bool {
        matches!(
            self,
            Scenario::ApproveRuns | Scenario::DenyBlocks | Scenario::TimeoutFallsBack | Scenario::DaemonStopped
        )
    }

    /// How this scenario counts for `adapter`.
    pub fn need(self, adapter: Adapter) -> Need {
        use Adapter::*;
        use Need::{None as Not, NotYet, Optional, Required};
        if adapter == A8 {
            // A8 is a migration guide. There is nothing to intercept.
            return Not;
        }
        match self {
            s if s.is_core() => Required,
            Scenario::SteerReachesModel if matches!(adapter, A1 | A2 | A3 | A4) => Required,
            Scenario::BypassMode if matches!(adapter, A1 | A2) => Required,
            Scenario::EditArgs => match adapter {
                A3 => Required,
                A1 | A4 => Optional,
                _ => Not,
            },
            Scenario::UnknownPrompt if adapter == A6 => Required,
            Scenario::AlertBridge if adapter == A5 => NotYet,
            Scenario::HeadlessPairing | Scenario::CloudGate if adapter == A7 => NotYet,
            Scenario::UnknownPrompt | Scenario::AlertBridge | Scenario::HeadlessPairing | Scenario::CloudGate => Not,
            Scenario::DiffReview | Scenario::KillStopsRun => NotYet,
            // The terminal wrapper reports a repeated block. Nothing else counts repeats.
            Scenario::LoopAlert if adapter != A6 => NotYet,
            _ => Optional,
        }
    }
}

/// The commands an adapter needs that this version of Latch does not have.
/// Nobody can have tested an adapter that cannot be started.
pub fn missing_command(adapter: Adapter) -> Option<&'static str> {
    match adapter {
        Adapter::A2 => Some("`latch codex-server`"),
        Adapter::A4 => Some("`latch acp-wrap` and `latch mcp-gate`"),
        _ => None,
    }
}
