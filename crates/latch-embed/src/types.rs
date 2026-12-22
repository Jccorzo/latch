//! What an embedder says about itself, and what it gets back.

use std::time::Duration;

use serde_json::Value;

/// How long an approval waits when the request does not say.
pub(crate) const DEFAULT_WAIT: Duration = Duration::from_secs(15 * 60);
/// Longest wait accepted. It keeps clock arithmetic from overflowing.
const MAX_WAIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The application that embeds Latch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Embedder {
    pub(crate) name: String,
    pub(crate) version: String,
}

impl Embedder {
    /// Name and version of your application, such as `("example-ade", "1.4.0")`.
    /// The name is shown on the phone.
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Embedder { name: name.into(), version: version.into() }
    }
}

/// One agent the embedder runs: a session, a pane or a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    pub(crate) session_id: String,
    pub(crate) label: Option<String>,
    pub(crate) harness: Option<String>,
    pub(crate) harness_version: Option<String>,
    pub(crate) repo_name: Option<String>,
    pub(crate) worktree: Option<String>,
    pub(crate) without_own_prompt: bool,
}

impl Agent {
    /// `session_id` must be stable for as long as the agent's session lives
    /// and different for every session: when the user allows a pattern "for
    /// this session" on the phone, Latch remembers it under this value and
    /// the harness name.
    pub fn new(session_id: impl Into<String>) -> Self {
        Agent {
            session_id: session_id.into(),
            label: None,
            harness: None,
            harness_version: None,
            repo_name: None,
            worktree: None,
            without_own_prompt: false,
        }
    }

    /// What the user calls this agent in your application, such as the title
    /// of its pane.
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// The agent program, such as `claude-code`. Without it, the embedder's
    /// own name is used.
    pub fn harness(mut self, name: impl Into<String>) -> Self {
        self.harness = Some(name.into());
        self
    }

    /// Version of the agent program.
    pub fn harness_version(mut self, version: impl Into<String>) -> Self {
        self.harness_version = Some(version.into());
        self
    }

    /// Name of the repository the agent works in.
    pub fn repository(mut self, name: impl Into<String>) -> Self {
        self.repo_name = Some(name.into());
        self
    }

    /// Worktree or branch the agent works in.
    pub fn worktree(mut self, worktree: impl Into<String>) -> Self {
        self.worktree = Some(worktree.into());
        self
    }

    /// Says that nobody is asked in your application when Latch has no
    /// answer. Latch then asks the phone even when the user may be at the
    /// workstation, and answers "deny" instead of "no opinion" when the phone
    /// cannot be asked. When Latch itself cannot be reached the answer is
    /// still [`Verdict::NoOpinion`], and your application must then not run
    /// the action.
    pub fn without_own_prompt(mut self) -> Self {
        self.without_own_prompt = true;
        self
    }
}

/// A summary of the change an action would make.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Number of files changed.
    pub files_changed: u32,
    /// Lines added.
    pub insertions: u32,
    /// Lines removed.
    pub deletions: u32,
    /// The unified diff. Latch removes secrets from it and leaves out one
    /// that is too large for the phone.
    pub text: Option<String>,
}

/// An action an agent wants to take.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalRequest {
    pub(crate) agent: Agent,
    pub(crate) tool: String,
    pub(crate) command: Option<String>,
    pub(crate) args: Option<Value>,
    pub(crate) cwd: Option<String>,
    pub(crate) diff: Option<Diff>,
    pub(crate) accepts_edited_args: bool,
    pub(crate) wait: Duration,
}

impl ApprovalRequest {
    /// `tool` is the name of the tool the agent wants to use, such as `bash`.
    pub fn new(agent: &Agent, tool: impl Into<String>) -> Self {
        ApprovalRequest {
            agent: agent.clone(),
            tool: tool.into(),
            command: None,
            args: None,
            cwd: None,
            diff: None,
            accepts_edited_args: false,
            wait: DEFAULT_WAIT,
        }
    }

    /// The command line, exactly as it will run. Policy rules match on it.
    pub fn command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }

    /// The tool's arguments.
    pub fn args(mut self, args: Value) -> Self {
        self.args = Some(args);
        self
    }

    /// The directory the action runs in, as an absolute path. Latch finds
    /// the repository's own policy file from it.
    pub fn directory(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// The change the action would make.
    pub fn diff(mut self, diff: Diff) -> Self {
        self.diff = Some(diff);
        self
    }

    /// Lets the phone change the arguments before it allows the action. Call
    /// this only if you handle [`Verdict::AllowEdited`]. It needs
    /// [`ApprovalRequest::args`].
    pub fn accept_edited_args(mut self) -> Self {
        self.accepts_edited_args = true;
        self
    }

    /// How long to wait for a decision. The default is 15 minutes, the most
    /// is 7 days. After it, the answer is [`Verdict::NoOpinion`].
    ///
    /// The user's own approval timeout applies too (30 minutes unless they
    /// changed it). When it is the shorter one, what happens at its end is
    /// the user's choice, and the answer can be a [`Verdict::Deny`] with
    /// [`Source::Timeout`].
    pub fn wait_at_most(mut self, wait: Duration) -> Self {
        self.wait = wait.min(MAX_WAIT);
        self
    }
}

/// What to do with the action.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Verdict {
    /// Run it.
    Allow,
    /// Run it with these arguments in place of the ones in the request. Only
    /// given to requests that called [`ApprovalRequest::accept_edited_args`].
    AllowEdited {
        /// The new arguments, complete.
        args: Value,
    },
    /// Do not run it.
    Deny {
        /// What the user wrote, or why a rule denies it. Give it to the
        /// agent: it is often an instruction.
        message: Option<String>,
    },
    /// Latch has no decision. Do what you would do without Latch: show, or
    /// keep showing, your own prompt.
    NoOpinion,
}

/// Where a decision came from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Source {
    /// One of the user's rules.
    Policy,
    /// The user, on a paired phone.
    Phone,
    /// The user, with `latch approve` or `latch deny` on the workstation.
    Local,
    /// Latch did not ask the phone: the user is at the workstation, or has
    /// switched sending to the phone off.
    Present,
    /// Nobody answered in time.
    Timeout,
    /// Latch runs but has no connection to its relay.
    Offline,
    /// No phone is paired.
    NoDevice,
    /// The account's push quota is used up.
    Quota,
    /// The request was taken back at the daemon before anyone decided.
    Withdrawn,
    /// The daemon did not ask, because it was told that the action cannot be
    /// held back. This crate never says that.
    CannotBlock,
    /// Latch could not be asked.
    Unavailable(Unavailable),
    /// The request was cancelled here.
    Cancelled,
    /// A source this version of the crate does not know.
    Other(String),
}

/// The answer to an approval request.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Decision {
    /// What to do.
    pub verdict: Verdict,
    /// Who or what decided, or why nobody did.
    pub source: Source,
    /// Latch's identifier for the request, when it was sent to a phone.
    pub event_id: Option<String>,
}

impl Decision {
    pub(crate) fn no_opinion(source: Source) -> Self {
        Decision { verdict: Verdict::NoOpinion, source, event_id: None }
    }
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunOutcome {
    /// The agent finished its work.
    Completed,
    /// The agent stopped on an error.
    Failed,
    /// The user stopped the agent.
    Cancelled,
}

/// Why an agent looks stuck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StuckKind {
    /// It repeats the same call without progress.
    Repeat,
    /// It has printed nothing for a long time.
    Hang,
    /// It has used more tokens or money than its budget.
    Budget,
}

/// Something the user should know that needs no decision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notice {
    /// The agent stopped.
    Finished {
        /// How the run ended.
        outcome: RunOutcome,
        /// A short text for the phone.
        message: Option<String>,
        /// How long the run took.
        duration: Option<Duration>,
    },
    /// The agent waits for input or has something to say.
    Attention {
        /// What to tell the user.
        message: String,
    },
    /// The agent looks stuck.
    Stuck {
        /// In what way.
        kind: StuckKind,
        /// What was seen.
        detail: String,
    },
}

/// Why Latch cannot be used right now.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unavailable {
    /// There is no sign of Latch on this machine: no home directory, and no
    /// `latch` or `latchd` program on `PATH`. The programs may be installed
    /// where `PATH` does not reach, so treat this as "looks not installed".
    NotInstalled,
    /// Latch is there, but its daemon is not running.
    NotRunning,
    /// The daemon runs and speaks no protocol version this crate knows. The
    /// text is the daemon's own message.
    Incompatible(String),
    /// The daemon did not answer in time.
    NotResponding,
    /// Latch has no local transport on this operating system yet.
    NotSupported,
    /// Anything else, for a log.
    Failed(String),
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unavailable::NotInstalled => f.write_str("Latch does not seem to be installed"),
            Unavailable::NotRunning => f.write_str("the Latch daemon is not running"),
            Unavailable::Incompatible(why) => {
                write!(f, "the Latch daemon speaks a different protocol version: {why}")
            }
            Unavailable::NotResponding => f.write_str("the Latch daemon did not answer in time"),
            Unavailable::NotSupported => f.write_str("Latch cannot be reached on this operating system yet"),
            Unavailable::Failed(why) => write!(f, "Latch cannot be used: {why}"),
        }
    }
}

impl std::error::Error for Unavailable {}

/// How the daemon chooses between the workstation and the phone.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AwayMode {
    /// The user said they are away: always the phone.
    On,
    /// The user said never to use the phone.
    Off,
    /// The daemon works it out.
    Auto,
    /// A mode this version of the crate does not know.
    Other(String),
}

/// A phone paired with this workstation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PairedDevice {
    /// Identifier of the device.
    pub device_id: String,
    /// Its name, as text chosen on the phone. Treat it as untrusted text.
    pub label: String,
    /// `ios`, `android` or `web`.
    pub platform: String,
}

/// A request, from any program, that waits for a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingRequest {
    /// Latch's identifier. It equals [`Decision::event_id`] of the answer.
    pub event_id: String,
    /// The agent program that asks.
    pub harness: String,
    /// The tool it wants to use.
    pub tool: String,
    /// The command line, when there is one. Untrusted text.
    pub command: Option<String>,
    /// `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`.
    pub risk_level: String,
    /// When the request ends, in milliseconds since 1970.
    pub expires_at_unix_ms: u64,
}

/// The state of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// Version of the daemon.
    pub daemon_version: String,
    /// Whether the daemon is connected to its relay.
    pub relay_connected: bool,
    /// The mode the user chose.
    pub away_mode: AwayMode,
    /// Whether the daemon considers the user away right now.
    pub away: bool,
    /// Paired phones.
    pub devices: Vec<PairedDevice>,
    /// Requests that wait for a decision, from all programs.
    pub pending: Vec<PendingRequest>,
}

impl Status {
    /// Whether a phone is paired.
    pub fn is_paired(&self) -> bool {
        !self.devices.is_empty()
    }

    /// Whether a request made now would normally be sent to a phone: the
    /// user is away, a phone is paired and the relay is connected. A rule can
    /// still decide first, and the push quota is not visible here.
    pub fn asks_phone(&self) -> bool {
        self.away && self.is_paired() && self.relay_connected
    }
}
