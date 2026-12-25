//! The daemon's working part: it answers local requests and handles what the
//! relay sends.
//!
//! The rules of how an event lives and ends are in [`crate::core`]. This
//! module does the input and output around them: loading policy, sealing,
//! saving state, sending frames and waiting with deadlines.
//!
//! # Order of saving and sending
//!
//! - A session is saved to disk before an envelope sealed with it is handed
//!   to the relay, and before anything is done with a message opened with
//!   it. When saving fails, the envelope is not sent and the message is not
//!   acted on.
//! - Events are sealed one at a time (`send_lock`), so envelopes reach the
//!   relay in the order of their sequence numbers.
//! - What the relay has not acknowledged is kept in memory and sent again
//!   after every login: `event.send` frames, `event.resolved` until the
//!   event's expiry, `device.revoke` until the relay confirms it (this one
//!   is also kept on disk).
//! - A stop command is the exception to the first rule. It is carried out
//!   and written to disk *before* the session that opened it is saved: a
//!   daemon that goes down in between is sent the command again, can open it
//!   again, and finds that it was carried out. The other order would lose a
//!   stop. Its result is sent until the relay has it, also after a restart.
//!
//! # A stop is not overtaken
//!
//! After a login the relay sends again what the daemon has not acknowledged,
//! and says first how much that is. Until all of it is in, stops are carried
//! out as they come and decisions wait ([`Backlog`]), so an approval given
//! before a stop releases nothing after it. Requests that come in meanwhile
//! wait too, for a short time.
//!
//! A stop reaches a request in one place, [`Engine::asked_for`], which a
//! request passes four times: when it comes in, in the same step that
//! starts to wait for a phone, before its line of the decision record is
//! written, and when nothing is left to do but to answer. The last one
//! decides. A stop that is read after it finds nothing waiting, and the
//! session's next request gets it.
//!
//! # A sealed envelope and its sequence number
//!
//! Sealing uses up a sequence number, and a phone gives up on a session
//! after too many numbers that never arrive. So:
//!
//! - Nothing is sealed unless it can be sent now: the relay is connected and
//!   knows the device, the quota is not known to be used up, the event has
//!   time left, the payload fits, and no earlier frame is still without an
//!   answer.
//! - A frame the relay did not answer, or answered with "later", is sent
//!   again as it is, the same bytes, until the relay answers or the event
//!   expires. It is never sealed a second time. The hook does not wait for
//!   this: it gets "no decision" when the relay takes too long.
//! - When the relay refuses a frame for good, and the frame was sent only
//!   once, and the session was not used for anything else since, the session
//!   goes back to what it was before the seal. Any other use of the session
//!   in between (a seal or an open) leaves the number used: going back then
//!   could let an envelope be accepted twice.
//!
//! # Never hang the agent
//!
//! Every wait in this module has a time limit: policy loading, saving, the
//! relay's acceptance of an event, the decision itself. When a limit is hit
//! the request is answered with "no decision" ([`crate::core::no_decision`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use latch_crypto::notice::{calls_for_notice, check_session_broken, notice_allowed, sign_session_broken};
use latch_crypto::session::{EnvelopeHeader, Role, Session};
use latch_policy::{Config as PolicyConfig, Context, Feature, General, GrantStore, Policy, PolicyDecision};
use latch_proto::card::{CardState, CardWork};
use latch_proto::command::{CommandOutcome, CommandRefusal, SignedCommand};
use latch_proto::decision::{GrantScope, PatternGrant};
use latch_proto::event::{
    Action, AgentInfo, Attention, Capabilities, DiffSummary, Event, EventType, Integrity, RiskLevel, RunSummary,
    WorkstationRef,
};
use latch_proto::ids::{new_id, unix_ms, EVENT_PREFIX, MESSAGE_PREFIX};
use latch_proto::local::{
    ActionInput, AwayMode, AwayReason, DaemonStatus, DecidedBy, GateMode, GateOutcome, LocalErrorCode, Notice,
    Operation, Outcome, QuotaStatus, RelayProblem, Verdict, LOCAL_PROTOCOL_VERSION,
};
use latch_proto::notice::SessionBrokenNotice;
use latch_proto::phone::{PhoneMessage, WorkstationMessage, MAX_CLOCK_SKEW_MS};
use latch_proto::relay::{
    AfterRefusal, Delivery, DeliveryKind, DeviceCardState, ErrorCode, Quota, RelayFrame, Urgency, WorkstationFrame,
    FEATURE_COMMANDS, FEATURE_DECISION_ACK, FEATURE_MESSAGES, FEATURE_RESULTS,
};
use latch_scrub::Options as ScrubOptions;
use serde_json::json;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::cards::{Cards, KeyInUse, KeyMove, Update};
use crate::config::Settings;
use crate::core::{
    action_digest, no_decision, timeout_outcome, Core, Directive, Ending, LocalRefusal, OnTimeout, Pending, Raiser,
    Resolution, Stops, TakeBackRefusal, WithdrawKey, KILL_TEXT,
};
use crate::display::{self, Shown};
use crate::log::Logger;
use crate::pairing::Slot;
use crate::presence::{AwayState, Presence, Whereabouts};
use crate::push_fit;
use crate::record::{command_label, Entry, Recorder, RECORD_FAILED};
use crate::relay::{Link, LinkEvent, SendError, Welcome, MAX_FRAME_BYTES};
use crate::runs::Runs;
use crate::stops::{SessionName, Wish, Wishes};
use crate::store::{DaemonState, DeviceRecord, GrantRecord, Identity, Store, StoreError};
use crate::suggest::suggest_grants;

/// Most devices one workstation pairs with. The relay takes at most this
/// many deliveries in one `event.send`.
pub(crate) const MAX_DEVICES: usize = 16;
/// The parts of Latch that have settings in the policy files and that this
/// daemon has the code for. None yet: the grace period, loop detection, the
/// shim's settings and a second approver are not built. A setting for one of
/// them is accepted and does nothing, and the user is told so.
const BUILT_FEATURES: &[Feature] = &[];
/// Most notes about settings that are remembered as said.
const MAX_NOTES_KEPT: usize = 256;
/// Most harnesses whose wait is remembered.
const MAX_CALLERS_KEPT: usize = 16;

/// The accepted settings in `config` that do nothing in this daemon, each
/// in words for the user.
fn settings_without_effect(config: &PolicyConfig) -> Vec<String> {
    config.settings_without_effect(BUILT_FEATURES).iter().map(ToString::to_string).collect()
}

/// Says, in words for the user, that the user's time limit for approvals
/// is never reached for a harness whose requests wait `wait_ms` at most.
/// `None` when the limit is reached, and for the defaults: those are not a
/// setting of the user's, and the documentation says what they do.
fn unreachable_timeout(general: &General, harness: &str, wait_ms: u64) -> Option<String> {
    let default = General::default();
    let is_default = general.approval_timeout_min == default.approval_timeout_min
        && general.default_timeout_action == default.default_timeout_action;
    let found = general.unreachable_timeout(Duration::from_millis(wait_ms)).filter(|_| !is_default)?;
    Some(format!("for {}: {found}", display::show_name(harness)))
}

/// What the agent is told when the policy check of its call did not end.
const NOT_JUDGED: &str = "Latch could not finish checking this call. Make it smaller or simpler, or ask the user.";
/// How long one write to the state directory may take.
const SAVE_LIMIT: Duration = Duration::from_secs(5);
/// How long after a failed write of the grants or the wishes the next try
/// follows.
const SAVE_AGAIN: Duration = Duration::from_secs(5);
/// How long a `Paired` message and a notice stay on the relay.
const NOTICE_LIFETIME_MS: u64 = 30 * 60 * 1000;
/// After the relay says the quota is used up, nothing is sent for this long
/// unless the relay reports a new quota first.
const QUOTA_PAUSE_MS: u64 = 60 * 1000;
/// Most `event.resolved` frames kept for sending again.
const MAX_RESOLVED_KEPT: usize = 1024;
/// How long an `event.resolved` frame is kept for sending again after a new
/// login, at least: the results it carries are still wanted when the event's
/// own time is over.
const RESULT_KEEP_MS: u64 = 10 * 60 * 1000;
/// Most `message.send` frames kept until the relay has taken them.
const MAX_MESSAGES_KEPT: usize = 256;
/// How long a `message.send` frame the relay has not taken is kept for
/// sending again.
const MESSAGE_KEEP_MS: u64 = 60 * 60 * 1000;
/// How long the relay keeps the result of a command for a phone that does
/// not fetch it: twelve hours.
const COMMAND_RESULT_LIFETIME_MS: u64 = 12 * 60 * 60 * 1000;
/// Longest wait before a message the relay answered "later" is sent again.
/// "Later" can mean tomorrow, when the day's messages are used up.
const MESSAGE_RETRY_MAX: Duration = Duration::from_secs(600);
/// How long the daemon does not try to tell phones about their commands
/// after it could not seal or save a result.
const TELL_PAUSE: Duration = Duration::from_secs(10);
/// Longest a request waits for the relay to send again what was not
/// acknowledged, before it is judged.
const BACKLOG_WAIT: Duration = Duration::from_secs(2);
/// How long decisions wait for the rest of what the relay announced, all
/// logins together that did not bring it, in times
/// [`Settings::backlog_patience`]. Then they are refused: a stop may be
/// missing, and nobody is helped by a wait without an end.
const BACKLOG_ROUNDS: u32 = 4;
/// Most devices whose last "session broken" notice is remembered. While
/// the table is full of entries younger than ten minutes, no notice is sent
/// about a device that is not in it.
const MAX_NOTICE_TIMES: usize = 256;
/// Longest time one frame gets before the connection is started over.
const MAX_ACCEPT_PATIENCE: Duration = Duration::from_secs(300);
/// How many kept frames go out right after a login. A relay takes at least
/// twice as many at once, so a new request has room beside them.
const KEPT_FRAMES_AT_LOGIN: usize = 100;
/// How many of the others go out in each second after that. The connection
/// carries three times as many.
const KEPT_FRAMES_PER_SECOND: u32 = 25;
/// First wait before a frame the relay answered "later" is sent again.
const RETRY_MIN: Duration = Duration::from_secs(2);
/// Longest such wait.
const RETRY_MAX: Duration = Duration::from_secs(60);

/// A paired device as the running daemon holds it.
pub(crate) struct Device {
    /// Keys and description. The session inside is the one that was loaded;
    /// the live one is in `chain`.
    pub(crate) record: DeviceRecord,
    pub(crate) chain: tokio::sync::Mutex<Chain>,
    /// The key that seals the card's states. `None` when the device was
    /// paired before there was one. It changes only while `chain` is held,
    /// and after the file has the new one: see [`Engine::move_card_key`].
    card_key: Option<Mutex<KeyInUse>>,
    /// Set when the device is revoked, so that a task that still holds it
    /// does not write its file again.
    pub(crate) revoked: AtomicBool,
    /// When the device said that its session is broken, in milliseconds
    /// since 1970; 0 while it has not. Starts from the record and is written
    /// back with it.
    broken_since: AtomicU64,
}

/// A session and a counter that changes with every use of it.
pub(crate) struct Chain {
    session: Session,
    version: u64,
}

impl Device {
    pub(crate) fn new(record: DeviceRecord, session: Session) -> Arc<Device> {
        let since_unix_ms = record.card_key_since_unix_ms.unwrap_or(record.paired_at_unix_ms);
        let in_use = |key| Mutex::new(KeyInUse { key, since_unix_ms, again_at: None });
        Arc::new(Device {
            broken_since: AtomicU64::new(record.broken_since_unix_ms.unwrap_or(0)),
            record,
            card_key: session.card_key().map(in_use),
            chain: tokio::sync::Mutex::new(Chain { session, version: 0 }),
            revoked: AtomicBool::new(false),
        })
    }

    /// When the device said that its session is broken, if it did.
    pub(crate) fn broken_since(&self) -> Option<u64> {
        Some(self.broken_since.load(Ordering::SeqCst)).filter(|at| *at != 0)
    }

    /// The key that seals the card's states now.
    fn card_key(&self) -> Option<MutexGuard<'_, KeyInUse>> {
        Some(self.card_key.as_ref()?.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// The record to store: the description, the broken mark and the day of
    /// the card's key as they are now, and `session`. For a caller that holds
    /// `chain`.
    fn record_with(&self, session: &Session) -> DeviceRecord {
        let mut record = self.record.with_session(session);
        record.broken_since_unix_ms = self.broken_since();
        record.card_key_since_unix_ms = self.card_key().map(|in_use| in_use.since_unix_ms);
        record
    }

    /// What the local protocol shows about the device.
    pub(crate) fn summary(&self) -> latch_proto::local::DeviceSummary {
        let mut summary = self.record.summary();
        summary.broken_since_unix_ms = self.broken_since();
        summary
    }
}

/// What is needed to take back a seal that the relay refused.
struct Rollback {
    device: Arc<Device>,
    /// The chain's version right after the seal.
    version: u64,
    /// The session as it was before the seal.
    before: Session,
}

/// An `event.send` frame that may have to be sent again.
///
/// The sealed bytes are kept until the relay has said what it did with
/// them. A frame that got no answer is sent again as it is, never sealed
/// again: the first copy may have arrived.
struct Outgoing {
    frame: WorkstationFrame,
    accepted: bool,
    expires_at_unix_ms: u64,
    sends: u32,
    rollback: Vec<Rollback>,
    /// The event ended here before the relay accepted the frame.
    over: bool,
    /// The relay did not answer this frame in time, or said "later". While
    /// one such frame is waiting, nothing new is sealed.
    unanswered: bool,
    last_sent: Instant,
    /// When to send the frame again on this connection.
    retry_at: Option<Instant>,
}

/// How long the relay gets to answer a frame that was sent `sends` times
/// before the connection is started over. It grows with each try.
fn patience(sends: u32, accept_wait: Duration) -> Duration {
    let doubled = accept_wait.saturating_mul(1 << sends.saturating_sub(1).min(8));
    doubled.min(MAX_ACCEPT_PATIENCE).max(accept_wait)
}

/// How far `theirs` is ahead of `ours`, in whole seconds, rounded: the time
/// an answer needs on its way does not turn an hour into 3599 seconds.
/// Negative when it is behind.
fn seconds_ahead(theirs_unix_ms: u64, ours_unix_ms: u64) -> i64 {
    let seconds = theirs_unix_ms.abs_diff(ours_unix_ms).saturating_add(500) / 1000;
    let seconds = i64::try_from(seconds).unwrap_or(i64::MAX);
    if theirs_unix_ms < ours_unix_ms {
        -seconds
    } else {
        seconds
    }
}

/// Whether the same bytes go out again after the relay refused them. A code
/// that could not be read is one this version does not know.
fn goes_out_again(code: Option<&ErrorCode>) -> bool {
    code.is_some_and(|code| code.after_refusal() == AfterRefusal::SendAgain)
}

/// How long after the `times`th "later" of the relay the same frame goes
/// out again.
fn later(times: u32, longest: Duration) -> Duration {
    RETRY_MIN.saturating_mul(1 << times.saturating_sub(1).min(16)).min(longest)
}

/// How long after a login the kept frame with `before` others before it goes
/// out. `None`: at once.
fn wait_after_login(before: usize) -> Option<Duration> {
    let behind = u32::try_from(before.checked_sub(KEPT_FRAMES_AT_LOGIN)?).unwrap_or(u32::MAX);
    Some(Duration::from_secs(1) / KEPT_FRAMES_PER_SECOND * behind.saturating_add(1))
}

/// When a frame that the relay put off goes out again. It starts empty: the
/// frame was not put off.
#[derive(Default)]
pub(crate) struct Again {
    times: u32,
    at: Option<Instant>,
}

impl Again {
    /// The relay said "later" once more.
    pub(crate) fn put_off(&mut self) {
        self.times = self.times.saturating_add(1);
        self.at = Some(Instant::now() + later(self.times, RETRY_MAX));
    }

    /// Whether the frame goes out now. True once for each "later".
    pub(crate) fn is_due(&mut self) -> bool {
        self.at.take_if(|at| *at <= Instant::now()).is_some()
    }

    /// Whether the relay said "later" at least once.
    pub(crate) fn was_put_off(&self) -> bool {
        self.times > 0
    }
}

impl Outgoing {
    fn sent_again(&mut self) {
        self.sends += 1;
        self.accepted = false;
        self.last_sent = Instant::now();
        self.retry_at = None;
    }
}

/// An `event.resolved` frame, kept for sending again. The sealed results in
/// it are never sealed a second time.
struct Resolved {
    frame: WorkstationFrame,
    keep_until_unix_ms: u64,
    /// How often the relay answered "later".
    put_off: u32,
    /// When to send the frame again on this connection. The frame has no
    /// answer when all is well, so nothing else brings it out again before
    /// the next login.
    retry_at: Option<Instant>,
}

impl Resolved {
    /// The frame as this relay takes it: one that does not carry results
    /// hears only that the event is over.
    fn frame_for(&self, relay_can: RelayCan) -> WorkstationFrame {
        match &self.frame {
            WorkstationFrame::EventResolved { event_id, .. } if !relay_can.results => {
                WorkstationFrame::EventResolved { event_id: event_id.clone(), deliveries: Vec::new() }
            }
            frame => frame.clone(),
        }
    }
}

/// What the relay of the current connection said it can do
/// (`hello_ack.features`). All false until a relay has said so: against a
/// relay that names nothing the daemon sends only the frames every relay
/// knows.
#[derive(Debug, Clone, Copy, Default)]
struct RelayCan {
    /// It numbers decisions and takes `decision.ack`.
    decision_ack: bool,
    /// It takes `event.resolved` with deliveries.
    results: bool,
    /// It takes `message.send`.
    messages: bool,
    /// It passes on messages of phones and takes `message.ack`.
    commands: bool,
}

/// A `message.send` frame the relay has not taken.
struct OutMessage {
    frame: WorkstationFrame,
    device_id: String,
    keep_until_unix_ms: u64,
    /// The command the message is the result of, and that result.
    about: Option<(String, WorkstationMessage)>,
    /// How often the relay answered "later".
    put_off: u32,
    /// When to send the frame again on this connection.
    retry_at: Option<Instant>,
    /// How often it was sent, and when last. A relay that gives no answer
    /// at all gets a new connection.
    sends: u32,
    last_sent: Instant,
}

impl OutMessage {
    fn sent_again(&mut self) {
        self.sends += 1;
        self.last_sent = Instant::now();
        self.retry_at = None;
    }
}

/// A `decision` frame.
struct IncomingDecision {
    event_id: String,
    device_id: String,
    seq: Option<u64>,
    ciphertext: Vec<u8>,
}

/// What the relay sends again after a login, while it comes in.
///
/// It exists from the login until the last of the announced frames. A
/// request that waits for its end holds a receiver of `over`, whose sender
/// goes with the backlog, however it ends.
struct Backlog {
    /// How many announced frames are still to come.
    left: u32,
    /// The decisions that came, not looked at yet.
    decisions: Vec<IncomingDecision>,
    began: Instant,
    last_frame: Instant,
    stage: BacklogStage,
    over: watch::Sender<()>,
}

/// What the daemon does with a decision while announced frames are missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BacklogStage {
    /// It is held.
    Waiting,
    /// It is held. No frame came for [`Settings::backlog_patience`], and the
    /// connection is being started over: what is held here comes again.
    StartingOver,
    /// It is refused. This has lasted for [`BACKLOG_ROUNDS`].
    GivenUp,
}

/// What is to be done about a backlog that does not end.
enum BacklogStep {
    Nothing,
    StartOver,
    /// Deal with the decisions that were held as with [`Due::Incomplete`].
    GiveUp(Vec<IncomingDecision>),
}

/// The decisions that can be dealt with now, oldest first.
enum Due {
    /// To be looked at. Everything the relay announced is here.
    Apply(Vec<IncomingDecision>),
    /// To be looked at although something the relay announced is still
    /// missing, which may be a stop: none of them lets an action run.
    Incomplete(Vec<IncomingDecision>),
}

impl Backlog {
    fn new(announced: u32) -> Backlog {
        let now = Instant::now();
        Backlog {
            left: announced,
            decisions: Vec::new(),
            began: now,
            last_frame: now,
            stage: BacklogStage::Waiting,
            over: watch::Sender::new(()),
        }
    }
}

/// A request, as far as a phone's stop is concerned with it.
struct Asker {
    session: SessionName,
    /// The caller can carry out a stop: it holds the action back, or ends
    /// the run.
    obeys: bool,
    /// The harness lets Latch end the run.
    ends_run: bool,
}

/// An event to seal and send. See [`Engine::send_event`].
pub(crate) struct Sending {
    pub(crate) event_id: String,
    pub(crate) kind: DeliveryKind,
    pub(crate) urgency: Urgency,
    pub(crate) expires_at_unix_ms: u64,
    pub(crate) plaintext: Vec<u8>,
    pub(crate) devices: Vec<Arc<Device>>,
    /// Sent just before, in the same breath: pairing uses it for
    /// `pair.accept`, which must reach the relay before the first envelope.
    pub(crate) first: Option<WorkstationFrame>,
    /// Send only if the event still waits in the core when its turn comes.
    pub(crate) only_while_pending: bool,
}

/// Why the relay did not take an event.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Refused {
    pub(crate) cause: DecidedBy,
    pub(crate) why: &'static str,
}

/// The relay's answer to `pair.init`: the slot and its expiry, or why not.
pub(crate) type SlotAnswer = Result<(String, u64), &'static str>;

/// A `pair.init` the relay has not answered.
pub(crate) struct SlotRequest {
    pub(crate) answer: oneshot::Sender<SlotAnswer>,
    pub(crate) again: Again,
}

/// The answer to a waiting request, with what the decision record says of
/// how it came about.
struct Answered {
    outcome: GateOutcome,
    /// How the event ended: the kind of a phone's decision, `local`,
    /// `expired` or `withdrawn`.
    how: &'static str,
    /// The phone that decided.
    device_id: Option<String>,
    /// The decision gave a temporary grant, and it was stored.
    grant_created: bool,
}

impl Answered {
    /// Notes in the entry of the decision record how the answer came
    /// about, and gives the answer.
    fn noted_in(self, entry: &mut Entry) -> GateOutcome {
        entry.how = self.how.to_owned();
        entry.device_id = self.device_id;
        if self.grant_created {
            entry.grant = Some("created");
        }
        self.outcome
    }
}

/// A hook that waits for the answer to an event.
struct Waiter {
    answer: oneshot::Sender<Answered>,
    /// The policy the request was judged with, for judging edited arguments.
    policy: Arc<Policy>,
    context: Context,
}

/// Why a request does not wait for a phone.
enum NotWaiting {
    /// A phone stopped its run. This is the answer.
    Stopped(GateOutcome),
    /// Too many requests are waiting already.
    TooMany,
}

pub(crate) struct State {
    pub(crate) core: Core,
    waiters: HashMap<String, Waiter>,
    /// Who waits for the relay to accept an event.
    pub(crate) acks: HashMap<String, oneshot::Sender<Result<(), Refused>>>,
    outbox: BTreeMap<String, Outgoing>,
    /// Events that ended here: the `event.resolved` frame to send, and to
    /// send again after every login for as long as it is kept.
    resolved: BTreeMap<String, Resolved>,
    /// `message.send` frames the relay has not taken yet, by `message_id`.
    messages: BTreeMap<String, OutMessage>,
    /// Results of commands, with the command's identifier, that this
    /// connection's relay refused for good. Empty after a login.
    refused_results: Vec<(String, WorkstationMessage)>,
    relay_can: RelayCan,
    pub(crate) devices: HashMap<String, Arc<Device>>,
    /// The devices the relay has for this workstation.
    pub(crate) relay_knows: HashSet<String>,
    quota: Option<Quota>,
    quota_refused_until_unix_ms: u64,
    away: AwayState,
    pub(crate) pending_revokes: Vec<String>,
    /// The temporary permissions in force, oldest first. The one list of
    /// them: what a request may use is built from it
    /// ([`State::grants_for`]). Also on disk.
    grant_records: Vec<GrantRecord>,
    /// Counts the changes of `grant_records`.
    grants_version: u64,
    /// The version of `grant_records` that is on disk.
    grants_saved: u64,
    pub(crate) slots: HashMap<String, Slot>,
    pub(crate) slot_requests: HashMap<String, SlotRequest>,
    /// What phones asked for whole sessions: stops, and answers to loop
    /// notices. Also on disk.
    wishes: Wishes,
    /// Events that ended with something for the session's next request,
    /// which could not be written to disk. Their phones are told how they
    /// ended when it is: until then a restart would lose it.
    unsettled: Vec<Resolution>,
    /// When to try again to write what could not be written.
    save_again_at: Option<Instant>,
    /// What the relay sends again after the login, while it comes in.
    backlog: Option<Backlog>,
    /// How long the connections lasted that ended before their backlog did.
    /// Zero once a backlog came in whole.
    backlog_waited: Duration,
    /// At the last login the relay's clock was not the clock of this
    /// computer, by more than the protocol allows for.
    clock_differs: bool,
    /// The repository policy file of the last request whose policy files
    /// could not be read. `status` reads it again to say what is wrong.
    troubled_repo_file: Option<PathBuf>,
    /// What the log was told about settings that have no effect, so that
    /// each is said once and not with every request.
    notes_said: HashSet<String>,
    /// The longest wait each harness's requests gave, in milliseconds, by
    /// harness. `status` checks the user's time limit against them.
    caller_waits: BTreeMap<String, u64>,
    /// When a "session broken" notice was last sent about a device, by
    /// device identifier. Bounded by [`MAX_NOTICE_TIMES`].
    notice_times: HashMap<String, u64>,
    /// What the agents on this workstation do, as far as it was reported.
    runs: Runs,
    /// What the relay was told about them for the card.
    cards: Cards,
}

impl State {
    /// Builds the state from what was loaded from disk.
    pub(crate) fn new(
        devices: Vec<(DeviceRecord, Session)>,
        saved: &DaemonState,
        grant_records: Vec<GrantRecord>,
        wishes: Vec<Wish>,
        cards: Cards,
        now_unix_ms: u64,
    ) -> State {
        // A stored grant or wish counts only while the device that gave it
        // is paired: the file must not bring back what a revoke ended.
        let paired: HashSet<&str> = devices.iter().map(|(record, _)| record.device_id.as_str()).collect();
        let from_paired = grant_records
            .into_iter()
            .filter(|record| record.device_id.as_deref().is_none_or(|device| paired.contains(device)))
            .collect();
        let grant_records = live_grants(from_paired, now_unix_ms).1;
        let wishes = Wishes::restore(wishes, |device| paired.contains(device), now_unix_ms);
        State {
            core: Core::new(),
            waiters: HashMap::new(),
            acks: HashMap::new(),
            outbox: BTreeMap::new(),
            resolved: BTreeMap::new(),
            messages: BTreeMap::new(),
            refused_results: Vec::new(),
            relay_can: RelayCan::default(),
            devices: devices.into_iter().map(|(r, s)| (r.device_id.clone(), Device::new(r, s))).collect(),
            relay_knows: HashSet::new(),
            quota: None,
            quota_refused_until_unix_ms: 0,
            away: AwayState::restore(saved.away_mode, saved.away_until_unix_ms),
            pending_revokes: saved.pending_revokes.clone(),
            grant_records,
            grants_version: 0,
            grants_saved: 0,
            slots: HashMap::new(),
            slot_requests: HashMap::new(),
            wishes,
            unsettled: Vec::new(),
            save_again_at: None,
            backlog: None,
            backlog_waited: Duration::ZERO,
            clock_differs: false,
            troubled_repo_file: None,
            notes_said: HashSet::new(),
            caller_waits: BTreeMap::new(),
            notice_times: HashMap::new(),
            runs: Runs::new(now_unix_ms),
            cards,
        }
    }

    /// How the agents are, as `device_id` is told it.
    fn work_for(&self, device_id: &str, now: u64) -> Option<CardWork> {
        self.runs.work(self.core.waiting(device_id).as_ref(), now)
    }

    /// What the card should say on the phones now. Nothing while the user
    /// has switched the phones off: a state they can't act on is not sent
    /// either.
    fn card_update(&self, now: u64) -> Update {
        if self.away.mode(now) == AwayMode::Off {
            return Update::default();
        }
        let gets_one = |id: &&String| self.devices.get(*id).is_some_and(|device| device.card_key.is_some());
        let ids = self.cards.wanted().iter().filter(gets_one);
        let states: Vec<_> = ids.filter_map(|id| self.work_for(id, now).map(|work| (id.clone(), work))).collect();
        Update { needed: !states.is_empty(), states }
    }

    /// Whether the event ended here and its end is not settled yet.
    fn is_unsettled(&self, event_id: &str) -> bool {
        self.unsettled.iter().any(|resolution| resolution.event_id == event_id)
    }

    /// Whether the relay has yet to hear how the event ends.
    fn is_open(&self, event_id: &str) -> bool {
        self.core.is_pending(event_id) || self.is_unsettled(event_id)
    }

    /// Counts a `decision` or `message` frame that came in, and returns the
    /// decisions to deal with now: `decision` itself when nothing is being
    /// sent again, none while more is announced, and all of them, oldest
    /// first, with the last announced frame. A message was handled before
    /// it is counted here, and a frame that cannot be read is counted too.
    fn arrived(&mut self, decision: Option<IncomingDecision>) -> Due {
        let Some(backlog) = &mut self.backlog else { return Due::Apply(decision.into_iter().collect()) };
        backlog.decisions.extend(decision);
        backlog.left = backlog.left.saturating_sub(1);
        backlog.last_frame = Instant::now();
        if backlog.left == 0 {
            let held = self.backlog.take().map(|backlog| backlog.decisions).unwrap_or_default();
            self.backlog_waited = Duration::ZERO;
            return Due::Apply(held);
        }
        match backlog.stage {
            BacklogStage::GivenUp => Due::Incomplete(std::mem::take(&mut backlog.decisions)),
            BacklogStage::Waiting | BacklogStage::StartingOver => Due::Apply(Vec::new()),
        }
    }

    /// A login. `announced` is how many decisions and messages the relay
    /// says it sends again.
    fn backlog_begins(&mut self, announced: u32) {
        self.backlog_lost();
        if announced == 0 {
            self.backlog_waited = Duration::ZERO;
        } else {
            self.backlog = Some(Backlog::new(announced));
        }
    }

    /// The connection ended. Decisions that were held come again.
    fn backlog_lost(&mut self) {
        if let Some(backlog) = self.backlog.take() {
            self.backlog_waited += backlog.began.elapsed();
        }
    }

    /// Whether the relay has not brought what it announced for so long that
    /// decisions are refused.
    fn backlog_unfinished(&self, patience: Duration) -> bool {
        let here = self.backlog.as_ref().map_or(Duration::ZERO, |backlog| backlog.began.elapsed());
        self.backlog_waited + here >= patience * BACKLOG_ROUNDS
    }

    /// What the user should know about the relay besides whether there is a
    /// connection.
    fn relay_problems(&self, settings: &Settings) -> Vec<RelayProblem> {
        let mut problems = Vec::new();
        if self.backlog_unfinished(settings.backlog_patience) {
            problems.push(RelayProblem::BacklogUnfinished);
        }
        if self.clock_differs {
            problems.push(RelayProblem::ClockDiffers);
        }
        problems
    }

    /// Looks at a backlog that does not end, and moves its stage.
    fn check_backlog(&mut self, patience: Duration) -> BacklogStep {
        let too_long = self.backlog_unfinished(patience);
        let Some(backlog) = &mut self.backlog else { return BacklogStep::Nothing };
        let quiet = backlog.last_frame.elapsed();
        // Also after the limit each new connection gets its time: the relay
        // may have recovered.
        let gave_time = quiet >= patience || backlog.began.elapsed() >= patience * BACKLOG_ROUNDS;
        match backlog.stage {
            BacklogStage::Waiting if too_long && gave_time => {
                backlog.stage = BacklogStage::GivenUp;
                BacklogStep::GiveUp(std::mem::take(&mut backlog.decisions))
            }
            BacklogStage::Waiting if quiet >= patience => {
                backlog.stage = BacklogStage::StartingOver;
                BacklogStep::StartOver
            }
            BacklogStage::GivenUp if quiet >= MAX_ACCEPT_PATIENCE => {
                backlog.stage = BacklogStage::StartingOver;
                BacklogStep::StartOver
            }
            _ => BacklogStep::Nothing,
        }
    }

    fn quota_used_up(&self, now_unix_ms: u64) -> bool {
        if now_unix_ms < self.quota_refused_until_unix_ms {
            return true;
        }
        self.quota.as_ref().is_some_and(|q| {
            q.pushes_limit.is_some_and(|limit| q.pushes_used >= limit) && now_unix_ms < q.period_ends_unix_ms
        })
    }

    /// Whether the relay has left a frame without an answer. Nothing new is
    /// sealed then: each seal uses up a sequence number, and a phone gives
    /// up on a session after too many numbers that never arrive.
    fn relay_stalled(&self, now_unix_ms: u64) -> bool {
        self.outbox.values().any(|sent| sent.unanswered && !sent.accepted && now_unix_ms <= sent.expires_at_unix_ms)
    }

    /// The devices an event can be sent to right now, in a stable order.
    fn sendable(&self) -> Vec<Arc<Device>> {
        let mut devices: Vec<Arc<Device>> =
            self.devices.values().filter(|d| self.relay_knows.contains(&d.record.device_id)).cloned().collect();
        devices.sort_by(|a, b| a.record.device_id.cmp(&b.record.device_id));
        devices
    }

    pub(crate) fn saved(&self, now_unix_ms: u64) -> DaemonState {
        DaemonState::new(self.away.mode(now_unix_ms), self.away.until(now_unix_ms), self.pending_revokes.clone())
    }
}

impl State {
    /// The grants that count for `session`, for judging one of its requests.
    fn grants_for(&self, session: &SessionName, now_unix_ms: u64) -> GrantStore {
        let records = self.grant_records.iter().filter(|record| !record.not_for.contains(session));
        live_grants(records.cloned().collect(), now_unix_ms).0
    }

    /// Stores the grant that came with a decision of `device_id`. The
    /// device's right to give one ends with its pairing, which may have
    /// ended since the decision was checked.
    fn add_grant(
        &mut self,
        grant: PatternGrant,
        context: Context,
        origin_risk: RiskLevel,
        device_id: &str,
        now_unix_ms: u64,
    ) -> Result<(), String> {
        if !self.devices.contains_key(device_id) {
            return Err("the device is not paired any more".to_owned());
        }
        let context = Context { now_unix_ms, ..context };
        GrantStore::new().add_from(&grant, &context, &origin_risk).map_err(|e| e.to_string())?;
        let record = GrantRecord {
            grant,
            harness: context.harness,
            session_id: context.session_id,
            repository_root: context.repository_root,
            created_at_unix_ms: now_unix_ms,
            origin_risk,
            device_id: Some(device_id.to_owned()),
            not_for: Vec::new(),
        };
        self.change_grants(now_unix_ms, |records| records.push(record));
        Ok(())
    }

    /// Changes the grants. The one place that does, so that
    /// [`Engine::save_grants`] sees every change.
    fn change_grants(&mut self, now_unix_ms: u64, change: impl FnOnce(&mut Vec<GrantRecord>)) {
        change(&mut self.grant_records);
        self.grant_records = live_grants(std::mem::take(&mut self.grant_records), now_unix_ms).1;
        self.grants_version += 1;
    }

    /// Ends every grant that `device_id` gave, and every grant whose giver
    /// is not recorded. Returns how many ended.
    ///
    /// A grant is a decision that keeps working. It is worth what the
    /// device that gave it is worth, so it ends when that device is revoked
    /// or replaced by a new pairing. A pairing that is only marked as
    /// broken keeps its grants: the daemon still takes that device's signed
    /// decisions, so its earlier ones count as well.
    fn end_grants_of(&mut self, device_id: &str, now_unix_ms: u64) -> usize {
        let given_by_it = |record: &GrantRecord| record.device_id.as_deref().is_none_or(|giver| giver == device_id);
        let ended = self.grant_records.iter().filter(|record| given_by_it(record)).count();
        if ended > 0 {
            self.change_grants(now_unix_ms, |records| records.retain(|record| !given_by_it(record)));
        }
        ended
    }

    /// A phone stopped `session`: nothing that was allowed before lets it go
    /// on. The grants that were given in it end, whatever they cover, and
    /// the others, which were given in another session of the same
    /// repository, no longer count for it. Returns how many changed.
    fn end_grants_for(&mut self, session: &SessionName, now_unix_ms: u64) -> usize {
        let given_in_it = |record: &GrantRecord| SessionName::of(&record.harness, &record.session_id) == *session;
        let concerns = |record: &GrantRecord| {
            given_in_it(record) || (record.grant.scope != GrantScope::Session && !record.not_for.contains(session))
        };
        let changed = self.grant_records.iter().filter(|record| concerns(record)).count();
        if changed > 0 {
            self.change_grants(now_unix_ms, |records| {
                records.retain(|record| !given_in_it(record));
                for record in records.iter_mut().filter(|record| concerns(record)) {
                    record.not_for.push(session.clone());
                }
            });
        }
        changed
    }
}

/// Builds the grants in force from their records, oldest first, and returns
/// them with the records that are still in force. A grant that was stored
/// once is valid; one that no longer parses, or that has run out, is
/// dropped.
fn live_grants(mut records: Vec<GrantRecord>, now_unix_ms: u64) -> (GrantStore, Vec<GrantRecord>) {
    let mut grants = GrantStore::new();
    let mut kept = Vec::new();
    records.sort_by_key(|r| r.created_at_unix_ms);
    for record in records {
        let context = grant_context(&record);
        if let Ok(active) = grants.add_from(&record.grant, &context, &record.origin_risk) {
            if active.is_live(now_unix_ms) {
                kept.push(record);
            }
        }
    }
    (grants, kept)
}

fn grant_context(record: &GrantRecord) -> Context {
    Context {
        harness: record.harness.clone(),
        session_id: record.session_id.clone(),
        repository_root: record.repository_root.clone(),
        now_unix_ms: record.created_at_unix_ms,
        ..Context::default()
    }
}

pub(crate) struct Engine {
    pub(crate) settings: Settings,
    pub(crate) log: Logger,
    pub(crate) store: Arc<Store>,
    pub(crate) identity: Identity,
    presence: Arc<dyn Presence>,
    pub(crate) link: Link,
    scrub: Arc<ScrubOptions>,
    /// Writes the decision record.
    recorder: Arc<Recorder>,
    state: Mutex<State>,
    /// Held while envelopes are sealed and queued, so that they reach the
    /// relay in sealing order.
    pub(crate) send_lock: tokio::sync::Mutex<()>,
    /// Held while the wishes or the grants are written to disk, so that no
    /// file goes back to an older list.
    saving: tokio::sync::Mutex<()>,
    /// Held while phones are told about their commands, so that each result
    /// is sealed once. Holds the time before which it is not tried again.
    telling: tokio::sync::Mutex<Instant>,
    /// Set to true to ask the daemon to stop.
    stop: watch::Sender<bool>,
    /// This engine, for work that goes on in a task of its own after the
    /// call that started it has returned.
    myself: std::sync::Weak<Engine>,
}

/// Why an action could not be prepared for a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrepareFailure {
    /// The time ran out, or the work broke, before the action itself was
    /// looked at: while the policy files were read.
    BeforeTheAction,
    /// The work on the action broke.
    Broke,
    /// The work on the action did not end in time.
    TookTooLong,
}

/// One `gate` request: its fields, and who sent it.
struct GateCall {
    agent: AgentInfo,
    action: ActionInput,
    capabilities: Capabilities,
    diff: Option<DiffSummary>,
    max_wait_ms: Option<u64>,
    mode: GateMode,
    raiser: Raiser,
}

/// Longest text of a configuration problem in `status`.
const MAX_PROBLEM_CHARS: usize = 500;
/// The answer to a withdraw key of the wrong form. It never repeats the key.
const BAD_WITHDRAW_KEY: &str = "`withdraw_key` must be 22 to 128 characters from A-Z, a-z, 0-9, `-` and `_`";

/// What a request was judged to be, before anything is sent.
struct Prepared {
    decision: PolicyDecision,
    policy: Arc<Policy>,
    context: Context,
    general: General,
    shown: Result<Shown, display::ShowError>,
    /// The pattern grants to suggest, when the request asks the phone.
    suggested: Vec<PatternGrant>,
    diff: Option<DiffSummary>,
    /// The repository's settings that were not applied, and whether the
    /// policy files could not be read.
    ignored_settings: usize,
    locked_down: bool,
    /// What is wrong with the policy files, for the log.
    problems: Vec<String>,
    /// The repository's policy file, when the request came from one.
    repo_file: Option<PathBuf>,
    /// The accepted settings that do nothing, and the files they are from.
    notes: Vec<String>,
    files: Vec<String>,
    /// For the decision record: the action's digest, the name of the
    /// program a command starts with, the risk policy gave the action, and
    /// whether a temporary grant is what let it run.
    digest: [u8; 32],
    label: Option<String>,
    risk: (RiskLevel, Vec<String>),
    grant_used: bool,
}

/// Writes the line of a request whose caller went away before the answer,
/// so that such a request leaves its line too.
struct Unrecorded<'a> {
    engine: &'a Engine,
    entry: Entry,
    started: Instant,
    done: bool,
}

impl Drop for Unrecorded<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut entry = std::mem::replace(&mut self.entry, Entry::unread());
        entry.t = unix_ms();
        entry.waited_ms = self.started.elapsed().as_millis() as u64;
        let (recorder, log) = (self.engine.recorder.clone(), self.engine.log.clone());
        let write = move || {
            if let Err(e) = recorder.write(&entry) {
                log.error("record.failed", &[("error", json!(e.to_string()))]);
            }
        };
        // Off the async threads when there is a runtime to take it.
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(write)),
            Err(_) => write(),
        }
    }
}

/// Withdraws a waiting event when the request that waits on it goes away,
/// for example because the hook's connection closed.
struct GateGuard<'a> {
    engine: &'a Engine,
    event_id: &'a str,
    armed: bool,
}

impl Drop for GateGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let ended = self.engine.withdraw(self.event_id, DecidedBy::Offline, "the caller went away");
            if let Some(resolution) = ended {
                self.engine.log.info("gate.abandoned", &[("event_id", json!(self.event_id))]);
                self.engine.settle(resolution);
            }
        }
    }
}

/// Why an envelope from a device was not opened.
enum OpenFailed {
    /// These bytes will never open: they are not for this session, they were
    /// opened before, or the device is revoked. Trying again cannot help.
    ForGood,
    /// The envelope opens, but the session could not be saved, so nothing
    /// was done with it. The same bytes can be opened later.
    NotSaved,
}

fn error(code: LocalErrorCode, message: impl Into<String>) -> Outcome {
    Outcome::Error { code, message: message.into() }
}

/// The directory that holds `.git`, at or above `start`.
fn repository_root(start: &Path) -> Option<PathBuf> {
    if !start.is_absolute() {
        return None;
    }
    start.ancestors().take(64).find(|dir| dir.join(".git").exists()).map(Path::to_owned)
}

fn user_home() -> Option<String> {
    std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).ok().filter(|h| !h.is_empty())
}

/// Largest event plaintext when it goes to `devices` devices: every sealed
/// copy must fit, base64-encoded, in one relay frame.
fn payload_limit(devices: usize) -> usize {
    let per_device = (MAX_FRAME_BYTES - 4096) / devices.max(1);
    // Base64 turns three bytes into four; padding and the header add a block.
    (per_device * 3 / 4).saturating_sub(1024)
}

/// How long to wait for a decision, and what the end of the wait means.
///
/// Two limits apply: the caller's (`max_wait_ms`, less a small margin so
/// that the answer arrives before the caller stops listening) and the user's
/// approval timeout. The shorter one ends the wait. When it is the caller's,
/// the decision goes back to the harness; when it is the user's, the
/// configured timeout action applies.
fn wait_plan(max_wait_ms: Option<u64>, general: &General) -> (Duration, OnTimeout) {
    let approval = Duration::from_secs(general.approval_timeout_min.saturating_mul(60));
    let by_approval = (approval, OnTimeout::Approval(general.default_timeout_action));
    let Some(caller) = max_wait_ms.map(Duration::from_millis) else { return by_approval };
    let margin = (caller / 20).clamp(Duration::from_millis(20), Duration::from_secs(1));
    let caller = caller.saturating_sub(margin);
    if caller <= approval {
        (caller, OnTimeout::CallerLimit)
    } else {
        by_approval
    }
}

fn urgency_for(risk: &RiskLevel) -> Urgency {
    match risk {
        RiskLevel::Low | RiskLevel::Medium => Urgency::Normal,
        RiskLevel::High => Urgency::High,
        // A level this version does not know counts as above critical.
        RiskLevel::Critical | RiskLevel::Unknown(_) => Urgency::Critical,
    }
}

impl Engine {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        settings: Settings,
        log: Logger,
        store: Arc<Store>,
        identity: Identity,
        presence: Arc<dyn Presence>,
        link: Link,
        scrub: ScrubOptions,
        state: State,
        stop: watch::Sender<bool>,
    ) -> Arc<Engine> {
        let recorder = Recorder::new(&settings.home, settings.record_max_bytes, settings.record_keep_files);
        Arc::new_cyclic(|myself| Engine {
            myself: myself.clone(),
            recorder: Arc::new(recorder),
            settings,
            log,
            store,
            identity,
            presence,
            link,
            scrub: Arc::new(scrub),
            state: Mutex::new(state),
            send_lock: tokio::sync::Mutex::new(()),
            saving: tokio::sync::Mutex::new(()),
            telling: tokio::sync::Mutex::new(Instant::now()),
            stop,
        })
    }

    /// The shared state. Never held across an `await`. A panic while it was
    /// held does not make it unusable: every change to it is small and
    /// leaves it consistent.
    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Runs a write to the state directory off the async threads, with a
    /// time limit. Returns `None`, and logs, when it fails or takes too long.
    pub(crate) async fn save<T: Send + 'static>(
        &self,
        what: &'static str,
        write: impl FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
    ) -> Option<T> {
        let store = self.store.clone();
        let task = tokio::task::spawn_blocking(move || write(&store));
        match tokio::time::timeout(SAVE_LIMIT, task).await {
            Ok(Ok(Ok(value))) => Some(value),
            Ok(Ok(Err(e))) => {
                self.log.error("store.failed", &[("what", json!(what)), ("error", json!(e.to_string()))]);
                None
            }
            Ok(Err(_)) => {
                self.log.error("store.failed", &[("what", json!(what)), ("error", json!("the write panicked"))]);
                None
            }
            Err(_) => {
                self.log.error("store.failed", &[("what", json!(what)), ("error", json!("the write took too long"))]);
                None
            }
        }
    }

    /// Shapes an event that goes to `devices` devices. See
    /// [`display::fit_event`].
    fn fit_event(&self, event: &mut Event, devices: usize) -> Option<Vec<u8>> {
        display::fit_event(event, payload_limit(devices), self.settings.compress_events)
    }

    /// Signs `plaintext` with the workstation's identity key and seals it
    /// for one device: the session is saved first, then the envelope is
    /// returned. Everything the daemon sends to a phone goes through here,
    /// so nothing leaves unsigned.
    async fn seal_one(&self, device: &Arc<Device>, plaintext: &[u8]) -> Option<(Vec<u8>, Rollback)> {
        let mut chain = device.chain.lock().await;
        if device.revoked.load(Ordering::SeqCst) {
            return None;
        }
        let before = chain.session.clone();
        let mut next = before.clone();
        let sign = |input: &[u8]| self.identity.key.sign(input);
        let envelope = match push_fit::seal(&mut next, plaintext, self.settings.compress_events, &sign) {
            Ok(envelope) => envelope,
            Err(e) => {
                let id = &device.record.device_id;
                self.log.error("seal.failed", &[("device_id", json!(id)), ("error", json!(e.to_string()))]);
                return None;
            }
        };
        let record = device.record_with(&next);
        self.save("device", move |store| store.save_device(&record)).await?;
        chain.session = next;
        chain.version += 1;
        Some((envelope, Rollback { device: device.clone(), version: chain.version, before }))
    }

    /// Opens an envelope from one device: the session is saved first, then
    /// the plaintext is returned.
    async fn open_one(&self, device: &Arc<Device>, envelope: &[u8]) -> Result<Vec<u8>, OpenFailed> {
        let mut chain = device.chain.lock().await;
        if device.revoked.load(Ordering::SeqCst) {
            return Err(OpenFailed::ForGood);
        }
        let mut next = chain.session.clone();
        let plaintext = match next.open(envelope) {
            Ok(plaintext) => plaintext,
            Err(e) => {
                let id = &device.record.device_id;
                self.log.warn("open.failed", &[("device_id", json!(id)), ("error", json!(e.to_string()))]);
                if calls_for_notice(&e) {
                    self.send_session_broken(id, envelope);
                }
                return Err(OpenFailed::ForGood);
            }
        };
        let record = device.record_with(&next);
        self.save("device", move |store| store.save_device(&record)).await.ok_or(OpenFailed::NotSaved)?;
        chain.session = next;
        chain.version += 1;
        Ok(plaintext)
    }

    /// Takes back seals whose envelope the relay refused, where nothing else
    /// has used the session since. Without this, every refused event would
    /// leave a gap in the sequence numbers.
    async fn roll_back(&self, rollback: Vec<Rollback>) {
        let _sending = self.send_lock.lock().await;
        self.roll_back_locked(rollback).await;
    }

    /// As [`Engine::roll_back`], for a caller that holds the send lock.
    async fn roll_back_locked(&self, rollback: Vec<Rollback>) {
        for item in rollback {
            let mut chain = item.device.chain.lock().await;
            if chain.version != item.version || item.device.revoked.load(Ordering::SeqCst) {
                continue;
            }
            let record = item.device.record_with(&item.before);
            if self.save("device", move |store| store.save_device(&record)).await.is_some() {
                chain.session = item.before.clone();
                chain.version += 1;
                self.log.info("seal.taken_back", &[("device_id", json!(item.device.record.device_id))]);
            }
        }
    }

    /// Seals an event for each device and hands it to the relay. On success
    /// the frame is kept until the relay has answered for it.
    ///
    /// The work runs in a task of its own. A caller that stops waiting (its
    /// deadline passed, or its connection closed) does not stop it half way,
    /// which would leave a seal without a frame.
    pub(crate) async fn send_event(self: &Arc<Self>, sending: Sending) -> Result<(), &'static str> {
        let engine = self.clone();
        let sent = tokio::spawn(async move { engine.send_now(sending).await });
        sent.await.unwrap_or(Err("the request could not be sent"))
    }

    async fn send_now(&self, sending: Sending) -> Result<(), &'static str> {
        let Sending { event_id, kind, urgency, expires_at_unix_ms, plaintext, devices, first, only_while_pending } =
            sending;
        let (event_id, plaintext, devices) = (event_id.as_str(), plaintext.as_slice(), devices.as_slice());
        let _sending = self.send_lock.lock().await;
        // Checked before anything is sealed, and again before it is sent.
        if only_while_pending && !self.state().core.is_pending(event_id) {
            return Err("the request ended before it was sent");
        }
        let mut deliveries = Vec::new();
        let mut rollback = Vec::new();
        for device in devices {
            if let Some((ciphertext, undo)) = self.seal_one(device, plaintext).await {
                deliveries.push(Delivery { device_id: device.record.device_id.clone(), ciphertext });
                rollback.push(undo);
            }
        }
        if deliveries.is_empty() {
            return Err("the request could not be sealed and saved");
        }
        let frame = WorkstationFrame::EventSend {
            event_id: event_id.to_owned(),
            kind,
            urgency,
            expires_at_unix_ms,
            deliveries,
        };
        if let Some(first) = first {
            if self.link.send(&first).is_err() {
                // Nothing left this machine: the seals are taken back.
                self.roll_back_locked(rollback).await;
                return Err("the relay cannot be reached");
            }
        }
        if only_while_pending && !self.state().core.is_pending(event_id) {
            // The caller gave up while the seals were being saved.
            self.roll_back_locked(rollback).await;
            return Err("the request ended before it was sent");
        }
        // Kept before it is sent, so that the relay's answer always finds it.
        let outgoing = Outgoing {
            frame: frame.clone(),
            accepted: false,
            expires_at_unix_ms,
            sends: 1,
            rollback,
            over: false,
            unanswered: false,
            last_sent: Instant::now(),
            retry_at: None,
        };
        self.state().outbox.insert(event_id.to_owned(), outgoing);
        let refused = match self.link.send(&frame) {
            // The connection went away a moment ago: the same bytes go out
            // after the next login, and whoever waits has its own time
            // limit.
            Ok(()) | Err(SendError::NotConnected) => return Ok(()),
            Err(SendError::Busy) => "too many frames are waiting for the relay",
            Err(SendError::TooLarge) => "the request is too large for the relay",
        };
        // The frame was not handed to the connection at all.
        let unsent = self.state().outbox.remove(event_id);
        if let Some(unsent) = unsent {
            self.roll_back_locked(unsent.rollback).await;
        }
        Err(refused)
    }

    /// Does everything that follows from an event's end: tells the relay
    /// and the event's devices, stores a grant in memory, and answers the
    /// hook. Returns whether the grants changed and have to be saved.
    fn settle(&self, resolution: Resolution) -> bool {
        self.settle_with(resolution, true)
    }

    /// As [`Engine::settle`]. With `results` false the devices are not told
    /// how the event ended and the relay is told at once, without waiting
    /// for anything: for when the daemon stops.
    fn settle_with(&self, resolution: Resolution, results: bool) -> bool {
        let now = unix_ms();
        // One result for each device of the event, written before the
        // resolution is taken apart.
        // A relay that does not carry results gets none.
        let messages: Vec<(String, WorkstationMessage)> = if results && self.state().relay_can.results {
            resolution.devices.iter().map(|id| (id.clone(), resolution.result_for(id))).collect()
        } else {
            Vec::new()
        };
        let Resolution { event_id, outcome, ending, grant, .. } = resolution;
        let mut granted = false;
        let mut bad_grant = None;
        let (waiter, tell_relay) = {
            let mut state = self.state();
            state.acks.remove(&event_id);
            // A frame the relay has not answered stays: it may have to be
            // sent again, as it is, so that its sequence number is not lost.
            let sent = match state.outbox.get_mut(&event_id) {
                Some(sent) if !sent.accepted => {
                    sent.over = true;
                    Some(sent.expires_at_unix_ms)
                }
                Some(_) => state.outbox.remove(&event_id).map(|sent| sent.expires_at_unix_ms),
                None => None,
            };
            if let (Some((grant, context, origin_risk)), Ending::Decision { device_id, .. }) = (grant, &ending) {
                match state.add_grant(grant, context, origin_risk, device_id, now) {
                    Ok(()) => granted = true,
                    Err(e) => bad_grant = Some(e),
                }
            }
            (state.waiters.remove(&event_id), sent)
        };
        // Only an event that went to the relay is announced there.
        if let Some(expires_at_unix_ms) = tell_relay {
            let keep_until_unix_ms = expires_at_unix_ms.max(now + RESULT_KEEP_MS);
            match (messages.is_empty(), tokio::runtime::Handle::try_current()) {
                // The results are sealed, and each session saved, off this
                // call: the hook must not wait for a disk.
                (false, Ok(runtime)) => {
                    if let Some(engine) = self.myself.upgrade() {
                        let event_id = event_id.clone();
                        runtime.spawn(async move { engine.announce_end(event_id, keep_until_unix_ms, messages).await });
                    }
                }
                _ => self.keep_and_send_resolved(
                    WorkstationFrame::EventResolved { event_id: event_id.clone(), deliveries: Vec::new() },
                    keep_until_unix_ms,
                ),
            }
        }
        if let Some(e) = bad_grant {
            self.log.warn("grant.refused", &[("event_id", json!(event_id)), ("error", json!(e))]);
        }
        let (how, device) = match &ending {
            Ending::Decision { device_id, about } => (about.decision.as_wire(), Some(device_id.as_str())),
            Ending::Stopped { device_id } => ("stopped", Some(device_id.as_str())),
            Ending::Local => ("local", None),
            Ending::Expired => ("expired", None),
            Ending::Withdrawn => ("withdrawn", None),
        };
        self.log.info(
            "event.ended",
            &[
                ("event_id", json!(event_id)),
                ("how", json!(how)),
                ("device_id", json!(device)),
                ("verdict", json!(outcome.verdict)),
                ("decided_by", json!(outcome.decided_by)),
                ("grant_stored", json!(granted)),
            ],
        );
        if let Some(waiter) = waiter {
            let device_id = device.map(str::to_owned);
            let _ = waiter.answer.send(Answered { outcome, how, device_id, grant_created: granted });
        }
        granted
    }

    /// Seals the result of an event for each of its devices and sends
    /// `event.resolved` with them. A device whose result cannot be sealed
    /// and saved gets none; the event is cleared for it all the same.
    async fn announce_end(
        &self,
        event_id: String,
        keep_until_unix_ms: u64,
        results: Vec<(String, WorkstationMessage)>,
    ) {
        let mut deliveries = Vec::new();
        for (device_id, message) in results {
            let Some(device) = self.state().devices.get(&device_id).cloned() else { continue };
            let plaintext = serde_json::to_vec(&message).expect("the message serialises");
            // A result that never arrives leaves a gap in the sequence
            // numbers, which a session carries: nothing is taken back.
            if let Some((ciphertext, _)) = self.seal_one(&device, &plaintext).await {
                deliveries.push(Delivery { device_id, ciphertext });
            }
        }
        self.keep_and_send_resolved(WorkstationFrame::EventResolved { event_id, deliveries }, keep_until_unix_ms);
    }

    /// Keeps an `event.resolved` frame for sending again and sends it now.
    /// When this fails the frame goes out after the next login.
    fn keep_and_send_resolved(&self, frame: WorkstationFrame, keep_until_unix_ms: u64) {
        let WorkstationFrame::EventResolved { event_id, .. } = &frame else { return };
        {
            let mut state = self.state();
            if state.resolved.len() >= MAX_RESOLVED_KEPT {
                state.resolved.pop_first();
            }
            let kept = Resolved { frame: frame.clone(), keep_until_unix_ms, put_off: 0, retry_at: None };
            state.resolved.insert(event_id.clone(), kept);
        }
        self.send_kept(&frame);
    }

    /// Sends a frame that is kept until the relay has it. When too many
    /// frames wait for the connection already, this one goes out a little
    /// later.
    fn send_kept(&self, frame: &WorkstationFrame) {
        if self.link.send(frame) != Err(SendError::Busy) {
            return;
        }
        let at = Some(Instant::now() + RETRY_MIN);
        let mut state = self.state();
        match frame {
            WorkstationFrame::EventSend { event_id, .. } => {
                if let Some(sent) = state.outbox.get_mut(event_id) {
                    sent.retry_at = at;
                }
            }
            WorkstationFrame::EventResolved { event_id, .. } => {
                if let Some(kept) = state.resolved.get_mut(event_id) {
                    kept.retry_at = at;
                }
            }
            WorkstationFrame::MessageSend { message_id, .. } => {
                if let Some(kept) = state.messages.get_mut(message_id) {
                    kept.retry_at = at;
                }
            }
            // The others go out after the next login.
            _ => {}
        }
    }

    /// Seals a message that is not an event for one device and hands it to
    /// the relay with `message.send`. The frame is kept, and sent again
    /// after a new login, until the relay has taken or refused it. Best
    /// effort beyond that: a message that cannot be sealed or saved is not
    /// sent.
    ///
    /// A result that leaves its event open asks for an alert: the user
    /// believes the answer arrived, and the agent still waits. So does the
    /// refusal of a command: the user believes the agent stops.
    ///
    /// A relay that does not take `message.send` gets such a result the
    /// way it was sent before there were messages, as an event of kind
    /// `background` that names nothing else; other results are not sent
    /// to it.
    async fn send_message(&self, device: &Arc<Device>, message: &WorkstationMessage) -> bool {
        let still_open = matches!(message, WorkstationMessage::DecisionResult { event_over: false, .. });
        let refused = matches!(message, WorkstationMessage::CommandResult { outcome: CommandOutcome::Refused, .. });
        let (about, lifetime_ms) = match message {
            WorkstationMessage::CommandResult { command_id, .. } => {
                (Some((command_id.clone(), message.clone())), COMMAND_RESULT_LIFETIME_MS)
            }
            _ => (None, MESSAGE_KEEP_MS),
        };
        let plaintext = serde_json::to_vec(message).expect("the message serialises");
        if !self.state().relay_can.messages {
            if !still_open {
                return true;
            }
            let sending = Sending {
                event_id: new_id(EVENT_PREFIX),
                kind: DeliveryKind::Background,
                urgency: Urgency::Low,
                expires_at_unix_ms: unix_ms() + NOTICE_LIFETIME_MS,
                plaintext,
                devices: vec![device.clone()],
                first: None,
                only_while_pending: false,
            };
            return self.send_now(sending).await.is_ok();
        }
        let Some((ciphertext, _)) = self.seal_one(device, &plaintext).await else {
            return false;
        };
        let message_id = new_id(MESSAGE_PREFIX);
        let device_id = device.record.device_id.clone();
        let now = unix_ms();
        let keep_until_unix_ms = now + MESSAGE_KEEP_MS;
        let frame = WorkstationFrame::MessageSend {
            message_id: message_id.clone(),
            device_id: device_id.clone(),
            expires_at_unix_ms: now + lifetime_ms,
            alert: still_open || refused,
            ciphertext,
        };
        {
            let mut state = self.state();
            if state.messages.len() >= MAX_MESSAGES_KEPT {
                state.messages.pop_first();
            }
            let kept = OutMessage {
                frame: frame.clone(),
                device_id,
                keep_until_unix_ms,
                about,
                put_off: 0,
                retry_at: None,
                sends: 1,
                last_sent: Instant::now(),
            };
            state.messages.insert(message_id, kept);
        }
        self.send_kept(&frame);
        true
    }

    /// Writes the grants to disk as they are now, unless they are there
    /// already. Returns whether they are.
    async fn save_grants(&self) -> bool {
        let _saving = self.saving.lock().await;
        self.write_grants().await
    }

    /// Writes the wishes to disk as they are now. Returns whether that
    /// worked.
    ///
    /// The grants go first. So when a stop is in its file, the grants that
    /// it ended are not in theirs, also when the daemon goes down in
    /// between: a stop that comes again is known then, and nothing would
    /// look at the grants a second time.
    async fn save_wishes(&self) -> bool {
        let _saving = self.saving.lock().await;
        // Read before the grants are: a stop that comes in between is not in
        // this file yet.
        let wishes = self.state().wishes.records();
        let saved =
            self.write_grants().await && self.save("stops", move |store| store.save_wishes(&wishes)).await.is_some();
        self.state().save_again_at = (!saved).then(|| Instant::now() + SAVE_AGAIN);
        saved
    }

    /// For [`Engine::save_grants`] and [`Engine::save_wishes`], which hold
    /// `saving`.
    async fn write_grants(&self) -> bool {
        let (version, grants) = {
            let state = self.state();
            if state.grants_saved == state.grants_version {
                return true;
            }
            (state.grants_version, state.grant_records.clone())
        };
        let saved = self.save("grants", move |store| store.save_grants(&grants)).await.is_some();
        let mut state = self.state();
        if saved {
            state.grants_saved = version;
        } else {
            state.save_again_at = Some(Instant::now() + SAVE_AGAIN);
        }
        saved
    }

    /// Sends every phone the result of its commands that the relay does not
    /// hold yet: after a command, after a kept stop was given, after a
    /// login, and once a second while one is due.
    async fn tell_commands(&self) {
        let mut not_before = self.telling.lock().await;
        if Instant::now() < *not_before || !self.link.is_connected() {
            return;
        }
        let due = {
            let state = self.state();
            if !state.relay_can.messages {
                return;
            }
            let tried = |command_id: &str, result: &WorkstationMessage| {
                let on_its_way = state.messages.values().filter_map(|kept| kept.about.as_ref());
                on_its_way.chain(&state.refused_results).any(|(id, sent)| id == command_id && sent == result)
            };
            let due = state.wishes.untold().into_iter().filter(|(_, id, result)| !tried(id, result));
            due.filter_map(|(device_id, _, result)| Some((state.devices.get(&device_id)?.clone(), result)))
                .collect::<Vec<_>>()
        };
        for (device, result) in due {
            if !self.send_message(&device, &result).await {
                let id = &device.record.device_id;
                self.log.warn("command.result_not_sent", &[("device_id", json!(id))]);
                *not_before = Instant::now() + TELL_PAUSE;
                return;
            }
        }
    }

    /// The relay is done with a message: it holds it for the device
    /// (`taken`), or will never take it. When it was the result of a
    /// command, that is noted. A phone counts as told only when the relay
    /// has the result. One it refused is tried again after the next login:
    /// the cause can be gone by then, a wrong clock for example.
    async fn message_settled(&self, message_id: &str, taken: bool) {
        let noted = {
            let mut state = self.state();
            let Some(sent) = state.messages.remove(message_id) else { return };
            match sent.about {
                Some((command_id, result)) if taken => state.wishes.set_told(&sent.device_id, &command_id, &result),
                Some(result) => {
                    state.refused_results.push(result);
                    false
                }
                None => false,
            }
        };
        if noted {
            // When this fails, the phone may get the same result twice.
            self.save_wishes().await;
        }
    }

    /// The answer to a request whose session a phone stopped, or gave some
    /// words, before. The one place where that reaches a request.
    fn asked_for(&self, state: &mut State, asker: &Asker, entry: &mut Entry) -> Option<GateOutcome> {
        if !asker.obeys {
            // It cannot carry it out, and leaves it for a request that can.
            return None;
        }
        let given = state.wishes.for_request(&asker.session, asker.ends_run, unix_ms())?;
        self.log.info(
            "gate.stopped",
            &[
                ("harness", json!(asker.session.harness)),
                ("device_id", json!(given.device_id)),
                ("stop_run", json!(given.stop_run)),
            ],
        );
        entry.how = "stopped".to_owned();
        entry.device_id = Some(given.device_id);
        if let Some(engine) = self.myself.upgrade().filter(|_| given.changed) {
            // The answer does not wait for the disk. Should the daemon go
            // down before this is written, the next request is stopped too.
            tokio::spawn(async move {
                engine.save_wishes().await;
                engine.tell_commands().await;
            });
        }
        Some(GateOutcome {
            reason: given.reason,
            stop_run: given.stop_run,
            ..GateOutcome::new(Verdict::Deny, DecidedBy::Phone)
        })
    }

    /// Starts to wait for a phone's answer to a request, unless a stop came
    /// in while it was judged. One step: a stop that comes later finds the
    /// request waiting and ends it.
    fn start_waiting(
        &self,
        pending: Pending,
        waiter: Waiter,
        ack: oneshot::Sender<Result<(), Refused>>,
        asker: &Asker,
        entry: &mut Entry,
    ) -> Result<(), NotWaiting> {
        let event_id = pending.event.event_id.clone();
        let mut state = self.state();
        if let Some(stopped) = self.asked_for(&mut state, asker, entry) {
            return Err(NotWaiting::Stopped(stopped));
        }
        if !state.core.register(pending) {
            return Err(NotWaiting::TooMany);
        }
        state.waiters.insert(event_id.clone(), waiter);
        state.acks.insert(event_id, ack);
        Ok(())
    }

    /// Waits, for a short time, while the relay sends again what was not
    /// acknowledged: a stop may be in it.
    async fn wait_for_backlog(&self, max_wait_ms: Option<u64>) {
        // One that was given up is not waited for: `latch status` says that
        // stops may be missing.
        let over = {
            let state = self.state();
            let coming = state.backlog.as_ref().filter(|backlog| backlog.stage != BacklogStage::GivenUp);
            coming.map(|backlog| backlog.over.subscribe())
        };
        let Some(mut over) = over else { return };
        let limit = max_wait_ms.map_or(BACKLOG_WAIT, |ms| BACKLOG_WAIT.min(Duration::from_millis(ms / 10)));
        // The sender sends nothing: it goes when the backlog ends.
        if tokio::time::timeout(limit, over.changed()).await.is_err() {
            self.log.warn("gate.backlog_late", &[]);
        }
    }

    fn withdraw(&self, event_id: &str, cause: DecidedBy, why: &str) -> Option<Resolution> {
        self.state().core.withdraw(event_id, cause, why)
    }

    fn expire(&self, event_id: &str, now_unix_ms: u64) -> Option<Resolution> {
        self.state().core.expire(event_id, now_unix_ms)
    }

    /// As [`Engine::settle`], and writes to disk what the answer changed.
    /// Returns false when the end of the event is not settled yet, because
    /// what it asks of the session's next request could not be written: it
    /// is settled when that has worked ([`Engine::save_again`]).
    async fn finish(&self, mut resolution: Resolution) -> bool {
        let now = unix_ms();
        let directive = resolution.directive.take();
        let ended = {
            let mut state = self.state();
            let ended = resolution.stops.take().is_some_and(|session| state.end_grants_for(&session, now) > 0);
            // The right to ask something of a session ends with the pairing,
            // which may have ended since the decision was checked.
            if let Some(Directive { session, device_id, stop_run, reason }) =
                directive.clone().filter(|directive| state.devices.contains_key(&directive.device_id))
            {
                state.wishes.keep(session, &device_id, stop_run, reason, now);
            }
            ended
        };
        if directive.is_some() && !self.save_wishes().await {
            // It holds for as long as the daemon runs. The phones are told
            // that the answer was accepted when it also holds after that.
            self.log.warn("event.not_settled", &[("event_id", json!(resolution.event_id))]);
            self.state().unsettled.push(resolution);
            return false;
        }
        if self.settle(resolution) || ended {
            self.save_grants().await;
        }
        true
    }

    /// Tries again to write the grants and the wishes, and settles the
    /// events that waited for it.
    async fn save_again(&self) {
        // Taken before the write: what is added meanwhile was not in it.
        let waiting = std::mem::take(&mut self.state().unsettled);
        if !self.save_wishes().await {
            let mut state = self.state();
            let newer = std::mem::replace(&mut state.unsettled, waiting);
            state.unsettled.extend(newer);
            return;
        }
        let mut granted = false;
        for resolution in waiting {
            granted |= self.settle(resolution);
        }
        if granted {
            self.save_grants().await;
        }
    }

    /// Answers one local request. `connection` numbers the local connection
    /// the request came in on: an event can be taken back on the connection
    /// that raised it.
    pub(crate) async fn handle(self: &Arc<Self>, operation: Operation, connection: u64) -> Outcome {
        match operation {
            Operation::Hello { client, local_protocol_version } => {
                if local_protocol_version != LOCAL_PROTOCOL_VERSION {
                    return error(
                        LocalErrorCode::UnsupportedVersion,
                        format!("this daemon speaks local protocol version {LOCAL_PROTOCOL_VERSION}"),
                    );
                }
                self.log.debug("hello", &[("client", json!(display::show_name(&client)))]);
                Outcome::Hello {
                    daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
                    local_protocol_version: LOCAL_PROTOCOL_VERSION,
                }
            }
            Operation::Gate { agent, action, capabilities, diff, max_wait_ms, mode, withdraw_key, run } => {
                self.state().runs.call(&agent, run.as_ref(), unix_ms());
                let asker = agent.clone();
                // The key is checked before anything else, and the answer
                // does not repeat it.
                let withdraw_key = match withdraw_key.as_deref().map(WithdrawKey::new) {
                    Some(None) => return error(LocalErrorCode::BadRequest, BAD_WITHDRAW_KEY),
                    Some(key) => key,
                    None => None,
                };
                let raiser = Raiser { connection: Some(connection), withdraw_key };
                let call = GateCall { agent, action, capabilities, diff, max_wait_ms, mode, raiser };
                let outcome = self.gate(call).await;
                self.state().runs.answered(&asker, unix_ms());
                Outcome::Gate { outcome }
            }
            Operation::Run { agent, run, report } => {
                self.state().runs.report(&agent, &run, &report, unix_ms());
                Outcome::Ok
            }
            Operation::Notify { agent, notice, capabilities, run } => {
                self.state().runs.notice(&agent, run.as_ref(), unix_ms());
                self.notify(agent, notice, capabilities, connection).await;
                Outcome::Ok
            }
            Operation::Status => Outcome::Status { status: Box::new(self.status().await) },
            Operation::Away { mode, duration_ms } => self.away(mode, duration_ms).await,
            Operation::Withdraw { event_id, withdraw_key } => {
                let key = match withdraw_key.as_deref().map(WithdrawKey::new) {
                    Some(None) => return error(LocalErrorCode::BadRequest, BAD_WITHDRAW_KEY),
                    Some(key) => key,
                    None => None,
                };
                let taken_back = self.state().core.take_back(event_id.as_deref(), key.as_ref(), connection);
                match taken_back {
                    Ok(resolutions) => {
                        for resolution in resolutions {
                            self.log.info("gate.withdrawn", &[("event_id", json!(resolution.event_id))]);
                            self.finish(resolution).await;
                        }
                        Outcome::Ok
                    }
                    Err(TakeBackRefusal::Unnamed) => {
                        error(LocalErrorCode::BadRequest, "`withdraw` needs `event_id` or `withdraw_key`")
                    }
                    Err(TakeBackRefusal::NotFound) => error(LocalErrorCode::NotFound, "no such event is waiting"),
                    Err(TakeBackRefusal::NotAllowed) => {
                        // Logged with the event, never with a key.
                        self.log.warn("gate.withdraw_refused", &[("event_id", json!(event_id))]);
                        error(
                            LocalErrorCode::NotAllowed,
                            "only the caller that raised this event can take it back: send `withdraw` on the \
                             connection that sent the `gate`, or give the `withdraw_key` that `gate` carried",
                        )
                    }
                }
            }
            Operation::Resolve { event_id, allow, reason } => {
                let resolved = self.state().core.resolve_local(event_id.as_deref(), allow, reason, unix_ms());
                match resolved {
                    Ok(resolution) => {
                        self.finish(resolution).await;
                        Outcome::Ok
                    }
                    Err(LocalRefusal::NotFound) => error(LocalErrorCode::NotFound, "no such event is waiting"),
                    Err(LocalRefusal::Expired) => error(LocalErrorCode::Expired, "the event is past its time"),
                }
            }
            Operation::PairStart { referrer } => self.pair_start(referrer).await,
            Operation::PairWait { slot_id } => self.pair_wait(&slot_id).await,
            Operation::PairConfirm { slot_id, accept } => {
                // In a task of its own: a caller that goes away in the
                // middle must not leave a pairing half done.
                let engine = self.clone();
                let confirmed = tokio::spawn(async move { engine.pair_confirm(&slot_id, accept).await });
                confirmed.await.unwrap_or_else(|_| error(LocalErrorCode::Internal, "the pairing could not be finished"))
            }
            Operation::DevicesList => Outcome::Devices { devices: self.device_summaries() },
            Operation::DevicesRevoke { device_id } => self.revoke(&device_id).await,
            Operation::Shutdown => {
                self.log.info("shutdown.requested", &[]);
                let _ = self.stop.send(true);
                Outcome::Ok
            }
        }
    }

    /// Writes to the log the settings that do nothing, each once. `notes`
    /// are those of the policy files `files`, as just read: a note of these
    /// files that no longer holds is forgotten, so that it is said again
    /// should the setting come back.
    fn say_notes(&self, files: &[String], notes: &[String]) {
        let new: Vec<&String> = {
            let mut state = self.state();
            state.notes_said.retain(|said| notes.contains(said) || !files.iter().any(|file| said.starts_with(file)));
            if state.notes_said.len() >= MAX_NOTES_KEPT {
                state.notes_said.clear();
            }
            notes.iter().filter(|note| state.notes_said.insert((*note).clone())).collect()
        };
        for note in new {
            self.log.warn("policy.setting_without_effect", &[("note", json!(note))]);
        }
    }

    /// Remembers how long a harness's requests wait, and writes to the log,
    /// once, when the user's time limit is longer than that.
    fn note_caller_wait(&self, harness: &str, wait_ms: u64, general: &General) {
        let note = unreachable_timeout(general, harness, wait_ms);
        let new = {
            let mut state = self.state();
            if state.caller_waits.len() < MAX_CALLERS_KEPT || state.caller_waits.contains_key(harness) {
                let longest = state.caller_waits.entry(harness.to_owned()).or_insert(0);
                *longest = (*longest).max(wait_ms);
            }
            if state.notes_said.len() >= MAX_NOTES_KEPT {
                state.notes_said.clear();
            }
            note.filter(|note| state.notes_said.insert(note.clone()))
        };
        if let Some(note) = new {
            self.log.warn("policy.unreachable_timeout", &[("note", json!(note))]);
        }
    }

    /// Reads the user's policy file when the daemon starts, and writes to
    /// the log what is wrong with it and which of its settings do nothing.
    /// The files are read again for every request; this is so that the log
    /// says it before the first one.
    pub(crate) async fn check_policy_at_start(&self) {
        let user_file = self.settings.home.join("config.toml");
        let name = user_file.display().to_string();
        let read = tokio::task::spawn_blocking(move || {
            PolicyConfig::load(Some(&user_file), None).map(|config| settings_without_effect(&config))
        });
        match read.await {
            Ok(Ok(notes)) => self.say_notes(&[name], &notes),
            Ok(Err(e)) => self.log.warn(
                "policy.config",
                &[("locked_down", json!(true)), ("problems", json!([e.to_string()])), ("at_start", json!(true))],
            ),
            Err(_) => {}
        }
    }

    fn device_summaries(&self) -> Vec<latch_proto::local::DeviceSummary> {
        let state = self.state();
        let wants_the_card = |id: &String| state.cards.wanted().contains(id);
        let summary = |device: &Arc<Device>| latch_proto::local::DeviceSummary {
            card_needs_pairing: device.card_key.is_none() && wants_the_card(&device.record.device_id),
            ..device.summary()
        };
        let mut devices: Vec<_> = state.devices.values().map(summary).collect();
        devices.sort_by(|a, b| (a.paired_at_unix_ms, &a.device_id).cmp(&(b.paired_at_unix_ms, &b.device_id)));
        devices
    }

    fn whereabouts(&self, state: &State, now: u64) -> Whereabouts {
        state.away.whereabouts(now, &*self.presence, self.settings.headless)
    }

    async fn status(&self) -> DaemonStatus {
        let now = unix_ms();
        // The policy files are read again: the user's own, so that a
        // mistake in it shows here before the next request trips over it,
        // and the repository file that the last request could not use.
        let user_file = self.settings.home.join("config.toml");
        let repo_file = self.state().troubled_repo_file.clone();
        let read = tokio::task::spawn_blocking(move || PolicyConfig::load(Some(&user_file), repo_file.as_deref()));
        // A file that cannot be used comes first. With the files in order,
        // the settings in them that do nothing are named.
        let (problem, notes) = match read.await {
            Ok(Err(e)) => (Some(e.to_string()), Vec::new()),
            Ok(Ok(config)) => {
                let mut notes = settings_without_effect(&config);
                let waits = self.state().caller_waits.clone();
                notes.extend(
                    waits.iter().filter_map(|(harness, ms)| unreachable_timeout(&config.general, harness, *ms)),
                );
                (None, notes)
            }
            Err(_) => (None, Vec::new()),
        };
        let devices = self.device_summaries();
        let state = self.state();
        let mode = state.away.mode(now);
        let whereabouts = self.whereabouts(&state, now);
        let away_reason = match (mode, whereabouts) {
            (AwayMode::On, _) => AwayReason::ManualOn,
            (AwayMode::Off, _) => AwayReason::ManualOff,
            (AwayMode::Auto, _) if self.settings.headless => AwayReason::Headless,
            (AwayMode::Auto, Whereabouts::Away) => AwayReason::Idle,
            (AwayMode::Auto, _) => AwayReason::Active,
        };
        let down = if self.link.is_connected() { None } else { self.link.down() };
        let problem = match (problem, notes.split_first()) {
            // Deny rules that can still be read keep denying, and so does
            // the built-in rule that protects Latch: see `load_tightened`.
            (Some(problem), _) => Some(format!(
                "{problem}. Until this is fixed, every action that a deny rule does not deny is asked about"
            )),
            (None, Some((first, []))) => Some(first.clone()),
            (None, Some((first, more))) => {
                Some(format!("{first} ({} more of this kind: `latch doctor` lists them)", more.len()))
            }
            (None, None) => None,
        };
        let problem =
            problem.map(|text| text.chars().filter(|c| !c.is_control()).take(MAX_PROBLEM_CHARS).collect::<String>());
        DaemonStatus {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            workstation_id: self.identity.workstation_id.clone(),
            relay: self.settings.relay.as_ref().map(|r| r.base_url()).unwrap_or_default(),
            relay_connected: down.is_none(),
            relay_disconnect_reason: down.map(|(reason, _)| reason),
            relay_disconnected_since_unix_ms: down.map(|(_, since)| since),
            relay_problems: state.relay_problems(&self.settings),
            away_mode: mode,
            away: whereabouts == Whereabouts::Away,
            away_reason,
            away_until_unix_ms: state.away.until(now),
            quota: state.quota.as_ref().map(|quota| QuotaStatus {
                used: quota.pushes_used,
                limit: quota.pushes_limit,
                resets_at_unix_ms: quota.period_ends_unix_ms,
            }),
            config_problem: problem,
            devices,
            pending: state.core.summaries(),
            // No device has this name, so what a request asks is left out.
            agents: state.work_for("", now).map(|work| CardState { said_at_unix_ms: now, work }),
            not_followed: state.runs.not_followed(now),
        }
    }

    async fn away(&self, mode: AwayMode, duration_ms: Option<u64>) -> Outcome {
        match (mode, duration_ms) {
            (AwayMode::Auto, Some(_)) => {
                return error(LocalErrorCode::BadRequest, "`duration_ms` has no meaning with mode `auto`");
            }
            (_, Some(0)) => return error(LocalErrorCode::BadRequest, "`duration_ms` must be more than zero"),
            _ => {}
        }
        let now = unix_ms();
        let lasts_ms = duration_ms.unwrap_or(self.settings.away_override.as_millis() as u64);
        let (saved, until) = {
            let mut state = self.state();
            state.away.set(mode, now, lasts_ms);
            (state.saved(now), state.away.until(now))
        };
        self.log.info("away.set", &[("mode", json!(mode)), ("until_unix_ms", json!(until))]);
        // The mode is in force even when it could not be written: it then
        // lasts until the daemon stops.
        self.save("state", move |store| store.save_state(&saved)).await;
        Outcome::Ok
    }

    pub(crate) async fn revoke(&self, device_id: &str) -> Outcome {
        let now = unix_ms();
        let (device, ended, saved, grants_ended, had_wishes) = {
            let mut state = self.state();
            let Some(device) = state.devices.remove(device_id) else {
                return error(LocalErrorCode::NotFound, "no such device is paired");
            };
            device.revoked.store(true, Ordering::SeqCst);
            state.relay_knows.remove(device_id);
            // Nothing more is sent to it.
            state.messages.retain(|_, kept| kept.device_id != device_id);
            if !state.pending_revokes.iter().any(|d| d == device_id) {
                state.pending_revokes.push(device_id.to_owned());
            }
            // What the device allowed "for similar commands" ends with it,
            // in memory here and on disk below.
            // The same for the stops it asked for.
            let grants_ended = state.end_grants_of(device_id, now);
            let had_wishes = state.wishes.drop_device(device_id);
            (device, state.core.drop_device(device_id), state.saved(now), grants_ended, had_wishes)
        };
        self.log.info("device.revoked", &[("device_id", json!(device_id))]);
        if grants_ended > 0 {
            self.log.info("grants.ended", &[("device_id", json!(device_id)), ("count", json!(grants_ended))]);
            // When the file cannot be written, the grants are still ended
            // for as long as the daemon runs, and a restart does not bring
            // them back: a stored grant of a device that is not paired is
            // not restored.
            self.save_grants().await;
        }
        if had_wishes {
            self.log.info("stops.ended", &[("device_id", json!(device_id))]);
            // As for the grants, when the file cannot be written.
            self.save_wishes().await;
        }
        for resolution in ended {
            self.finish(resolution).await;
        }
        // Wait for a task that is using the session right now, so that it
        // cannot write the device's file again after it is deleted.
        drop(device.chain.lock().await);
        let id = device_id.to_owned();
        let deleted = self.save("device", move |store| store.delete_device(&id)).await;
        self.save("state", move |store| store.save_state(&saved)).await;
        // When this fails the frame goes out after the next login.
        let _ = self.link.send(&WorkstationFrame::DeviceRevoke { device_id: device_id.to_owned() });
        match deleted {
            Some(()) => Outcome::Ok,
            None => error(
                LocalErrorCode::Internal,
                "the device is no longer used, but its key file could not be deleted; see the log",
            ),
        }
    }

    /// Loads policy, judges the action and builds what the phone may see.
    /// File reads and pattern matching run off the async threads.
    async fn prepare(
        &self,
        agent: &AgentInfo,
        action: &ActionInput,
        diff: Option<&DiffSummary>,
        now: u64,
        limit: Duration,
    ) -> Result<Prepared, PrepareFailure> {
        let home = self.settings.home.clone();
        // Set once the policy files are read and the work on the action
        // itself begins.
        let judging = Arc::new(AtomicBool::new(false));
        let reached_action = judging.clone();
        let scrub = self.scrub.clone();
        let grants = self.state().grants_for(&SessionName::of(&agent.harness, &agent.session_id), now);
        let grant_ttl_seconds = self.settings.grant_ttl_seconds;
        let (agent, action, diff) = (agent.clone(), action.clone(), diff.cloned());
        let task = tokio::task::spawn_blocking(move || {
            let start = action.cwd.as_deref().or(agent.worktree.as_deref()).map(Path::new);
            let root = start.and_then(repository_root);
            let repo_file = root.as_ref().map(|root| root.join(".latch.toml"));
            let user_file = home.join("config.toml");
            // A policy file that cannot be read must not weaken the policy.
            let (config, problems) = PolicyConfig::load_tightened(Some(&user_file), repo_file.as_deref());
            let locked_down = !problems.is_empty();
            let problems: Vec<String> = problems.iter().map(ToString::to_string).collect();
            let general = config.general.clone();
            let ignored_settings = config.ignored.len();
            let notes = settings_without_effect(&config);
            let files: Vec<String> =
                [Some(&user_file), repo_file.as_ref()].into_iter().flatten().map(|f| f.display().to_string()).collect();
            let context = Context {
                working_directory: action.cwd.clone().or_else(|| agent.worktree.clone()),
                repository_root: root.map(|r| r.to_string_lossy().into_owned()),
                home: user_home(),
                session_id: agent.session_id.clone(),
                harness: agent.harness.clone(),
                bypass_mode: agent.bypass_mode,
                deleted_lines: diff.as_ref().map(|d| d.deletions),
                now_unix_ms: now,
            };
            let policy = Arc::new(Policy::new(config).with_latch_home(home.to_string_lossy()));
            reached_action.store(true, Ordering::SeqCst);
            let decision = policy.evaluate_with_grants(&action, &context, &grants);
            // For the decision record. The risk comes with `Ask`; for the
            // other answers it is worked out here. A grant was used when
            // the action runs with the grants and would not without them.
            let digest = action_digest(&action);
            let risk = match &decision {
                PolicyDecision::Ask { risk_level, risk_reasons } => (risk_level.clone(), risk_reasons.clone()),
                _ => {
                    let assessment = policy.assess(&action, &context);
                    (assessment.risk_level, assessment.reasons.iter().map(|r| r.as_str().to_owned()).collect())
                }
            };
            let grant_used = matches!(decision, PolicyDecision::Allow { .. })
                && grants.active(&context).next().is_some()
                && !matches!(policy.evaluate(&action, &context), PolicyDecision::Allow { .. });
            // A name the scrubber would change is not kept.
            let label = action.command.as_deref().and_then(command_label).filter(|label| {
                display::show_text(label, Some(&*scrub), usize::MAX).is_ok_and(|shown| shown == *label)
            });
            let options = general.redact_secrets.then_some(&*scrub);
            // Only an action that will be sent needs to be made showable.
            let shown = match decision {
                PolicyDecision::Ask { .. } => display::show_action(&action, options),
                _ => Ok(Shown {
                    tool: String::new(),
                    command: None,
                    args: None,
                    cwd: None,
                    altered: false,
                    redactions: 0,
                }),
            };
            let suggested = match (&decision, &shown) {
                (PolicyDecision::Ask { risk_level, .. }, Ok(shown)) => {
                    suggest_grants(&policy, &action, &context, risk_level, !shown.altered, grant_ttl_seconds)
                }
                _ => Vec::new(),
            };
            let diff = diff.as_ref().map(|d| display::show_diff(d, options));
            Prepared {
                decision,
                policy,
                context,
                general,
                shown,
                suggested,
                diff,
                ignored_settings,
                locked_down,
                problems,
                repo_file,
                notes,
                files,
                digest,
                label,
                risk,
                grant_used,
            }
        });
        let (error, failure) = match tokio::time::timeout(limit, task).await {
            Ok(Ok(prepared)) => return Ok(prepared),
            Ok(Err(_)) => ("the policy check panicked", PrepareFailure::Broke),
            Err(_) => ("the policy check took too long", PrepareFailure::TookTooLong),
        };
        let on_action = judging.load(Ordering::SeqCst);
        self.log.error("gate.prepare_failed", &[("error", json!(error)), ("on_the_action", json!(on_action))]);
        Err(if on_action { failure } else { PrepareFailure::BeforeTheAction })
    }

    /// Answers one `gate` request. The line of the decision record is
    /// written before the answer is returned; see [`crate::record`].
    async fn gate(self: &Arc<Self>, call: GateCall) -> GateOutcome {
        let started = Instant::now();
        let entry = Entry::begin(&call.agent, &call.action.tool, call.mode == GateMode::ObserveOnly);
        let mut unrecorded = Unrecorded { engine: self, entry, started, done: false };
        let asker = Asker {
            session: SessionName::of(&call.agent.harness, &call.agent.session_id),
            // A caller that only observes carries out nothing.
            obeys: call.mode != GateMode::ObserveOnly && (call.capabilities.can_block || call.capabilities.can_cancel),
            ends_run: call.capabilities.can_cancel,
        };
        let mut outcome = self.decide(call, &asker, &mut unrecorded.entry).await;
        // A stop that came while the request was judged counts too, whatever
        // the answer would have been: nothing runs after it. This look is
        // for the record, so that its line says what happened.
        let stopped = self.asked_for(&mut self.state(), &asker, &mut unrecorded.entry);
        if let Some(stopped) = stopped {
            outcome = GateOutcome { event_id: outcome.event_id, ..stopped };
        }
        let mut entry = std::mem::replace(&mut unrecorded.entry, Entry::unread());
        unrecorded.done = true;
        entry.event_id = entry.event_id.take().or_else(|| outcome.event_id.clone());
        entry.answered(&outcome, started.elapsed());
        let recorded = self.record(entry.clone()).await;
        if outcome.stop_run {
            return outcome;
        }
        // Writing the line can take a while, and a stop may have come in
        // that time. This look decides: nothing is waited for between it
        // and the answer.
        let stopped = self.asked_for(&mut self.state(), &asker, &mut entry);
        if let Some(stopped) = stopped {
            let outcome = GateOutcome { event_id: outcome.event_id, ..stopped };
            entry.correction = true;
            entry.answered(&outcome, started.elapsed());
            self.record(entry).await;
            return outcome;
        }
        if recorded || outcome.verdict != Verdict::Allow {
            return outcome;
        }
        // Nothing runs on Latch's word without its line: `RECORD_FAILED`
        // says why.
        GateOutcome {
            reason: Some(RECORD_FAILED.to_owned()),
            event_id: outcome.event_id,
            ..GateOutcome::new(Verdict::Deny, DecidedBy::Policy)
        }
    }

    /// Writes one line of the decision record, off the async threads and
    /// with a time limit. `false`, and a line in the log, when it could not
    /// be written.
    pub(crate) async fn record(&self, entry: Entry) -> bool {
        let recorder = self.recorder.clone();
        let task = tokio::task::spawn_blocking(move || recorder.write(&entry));
        let error = match tokio::time::timeout(SAVE_LIMIT, task).await {
            Ok(Ok(Ok(()))) => return true,
            Ok(Ok(Err(e))) => e.to_string(),
            Ok(Err(_)) => "the write panicked".to_owned(),
            Err(_) => "the write took too long".to_owned(),
        };
        self.log.error("record.failed", &[("error", json!(error))]);
        false
    }

    /// Decides one `gate` request, and notes in `entry` what the decision
    /// record says of it besides the answer.
    async fn decide(self: &Arc<Self>, call: GateCall, asker: &Asker, entry: &mut Entry) -> GateOutcome {
        let GateCall { agent, action, capabilities, diff, max_wait_ms, mode, raiser } = call;
        let started = Instant::now();
        let bypass = agent.bypass_mode;
        let observe_only = mode == GateMode::ObserveOnly;
        if !observe_only {
            self.wait_for_backlog(max_wait_ms).await;
        }
        // What a phone asked for this session comes first: a run that was
        // stopped runs nothing more.
        if let Some(stopped) = self.asked_for(&mut self.state(), asker, entry) {
            return stopped;
        }
        let now = unix_ms();
        // The caller's limit also covers the time spent before anything is
        // sent.
        let own_limit = self.settings.policy_check_limit;
        let prepare_limit = max_wait_ms.map_or(own_limit, |ms| own_limit.min(Duration::from_millis(ms) * 4 / 5));
        let prepared = match self.prepare(&agent, &action, diff.as_ref(), now, prepare_limit).await {
            Ok(prepared) => prepared,
            // The check broke on this action, or had the daemon's full time
            // for it and did not end. The agent chose the action, and an
            // action that cannot be judged does not run, in any mode.
            Err(failure)
                if failure == PrepareFailure::Broke
                    || (failure == PrepareFailure::TookTooLong && prepare_limit >= own_limit) =>
            {
                entry.how = "not_judged".to_owned();
                return GateOutcome {
                    reason: Some(NOT_JUDGED.to_owned()),
                    ..GateOutcome::new(Verdict::Deny, DecidedBy::Policy)
                };
            }
            // The policy files could not be read in time, or the caller
            // left too little time: Latch's own failure, with the answer
            // such a failure always had.
            Err(_) => {
                entry.how = "check_failed".to_owned();
                return no_decision(DecidedBy::Offline, bypass, None, "the policy check failed");
            }
        };
        entry.set_digest(&prepared.digest);
        entry.label = prepared.label.clone();
        entry.risk_level = Some(prepared.risk.0.clone());
        entry.risk_reasons = prepared.risk.1.clone();
        entry.grant = prepared.grant_used.then_some("used");
        entry.how = "policy".to_owned();
        if prepared.locked_down || prepared.ignored_settings > 0 {
            self.log.warn(
                "policy.config",
                &[
                    ("locked_down", json!(prepared.locked_down)),
                    ("problems", json!(prepared.problems)),
                    ("ignored_repository_settings", json!(prepared.ignored_settings)),
                ],
            );
        }
        // Remembered so that `status` can say what is wrong with it.
        self.state().troubled_repo_file = prepared.locked_down.then(|| prepared.repo_file.clone()).flatten();
        self.say_notes(&prepared.files, &prepared.notes);
        // A caller that holds the action back waits `max_wait_ms` at most.
        // A time limit of the user's that is longer never ends a request.
        if let Some(wait_ms) = max_wait_ms.filter(|_| capabilities.can_block && !observe_only) {
            self.note_caller_wait(&agent.harness, wait_ms, &prepared.general);
        }
        let by_policy = |verdict, reason| GateOutcome { reason, ..GateOutcome::new(verdict, DecidedBy::Policy) };
        let (risk_level, risk_reasons) = match prepared.decision {
            PolicyDecision::Allow { .. } => {
                self.log.info("gate.policy", &[("verdict", json!("allow")), ("harness", json!(agent.harness))]);
                return by_policy(Verdict::Allow, None);
            }
            PolicyDecision::Deny { reason } => {
                self.log.info("gate.policy", &[("verdict", json!("deny")), ("harness", json!(agent.harness))]);
                return by_policy(Verdict::Deny, Some(reason));
            }
            PolicyDecision::Ask { risk_level, risk_reasons } => (risk_level, risk_reasons),
        };
        if observe_only {
            // The caller asked what policy says and nothing more. Nobody is
            // asked, nothing is sent, and the bypass rule does not apply:
            // the answer is a report, not a release.
            self.log.info(
                "gate.observed",
                &[
                    ("verdict", json!("ask")),
                    ("harness", json!(agent.harness)),
                    ("risk_level", json!(risk_level)),
                    ("reasons", json!(risk_reasons)),
                ],
            );
            entry.how = "observed".to_owned();
            return by_policy(Verdict::Ask, None);
        }
        // Until an event is made, every answer from here on means that a
        // person had to decide and no phone was asked.
        entry.how = "not_sent".to_owned();

        // Policy says a person must decide. Can a phone be asked?
        let local = |cause: DecidedBy, why: &str| {
            self.log
                .info("gate.not_sent", &[("cause", json!(cause)), ("why", json!(why)), ("bypass_mode", json!(bypass))]);
            no_decision(cause, bypass, None, why)
        };
        let (whereabouts, paired, devices, quota_used_up, stalled) = {
            let state = self.state();
            (
                self.whereabouts(&state, now),
                state.devices.len(),
                state.sendable(),
                state.quota_used_up(now),
                state.relay_stalled(now),
            )
        };
        match whereabouts {
            Whereabouts::PhoneOff => return local(DecidedBy::Present, "sending to the phone is switched off"),
            // In bypass mode the harness has no prompt to fall back on, so
            // the phone is asked even when somebody may be at the keyboard.
            Whereabouts::Present if !bypass => return local(DecidedBy::Present, "you are at the workstation"),
            Whereabouts::Present | Whereabouts::Away => {}
        }
        if paired == 0 {
            return local(DecidedBy::NoDevice, "no phone is paired");
        }
        // Without a relay there is nothing to reach, and the network is
        // not what the user has to look at.
        if self.settings.relay.is_none() {
            return local(DecidedBy::Offline, "no relay is set, so no phone can be asked");
        }
        if !self.link.is_connected() {
            return local(DecidedBy::Offline, "the relay cannot be reached");
        }
        if devices.is_empty() {
            return local(DecidedBy::Offline, "the relay does not know the paired phone");
        }
        if stalled {
            return local(DecidedBy::Offline, "the relay has not answered an earlier request");
        }
        if quota_used_up {
            return local(DecidedBy::Quota, "the push quota is used up");
        }
        let shown = match prepared.shown {
            Ok(shown) => shown,
            Err(_) => {
                return local(DecidedBy::Offline, "the action could not be checked for secrets, so it was not sent")
            }
        };

        let (wait, on_timeout) = wait_plan(max_wait_ms, &prepared.general);
        if started.elapsed() >= wait {
            // No time is left to ask anyone.
            self.log.info("gate.not_sent", &[("cause", json!("timeout")), ("bypass_mode", json!(bypass))]);
            entry.how = "expired".to_owned();
            return timeout_outcome(on_timeout, bypass, None);
        }
        let deadline = started + wait;
        // An adapter that cannot hold the action back does not wait for the
        // phone. Its request goes out as a notice: the phone can only
        // acknowledge it, and the caller is answered at once.
        let notice_only = !capabilities.can_block;
        let expires_at = now + if notice_only { NOTICE_LIFETIME_MS } else { wait.as_millis() as u64 };

        let event_id = new_id(EVENT_PREFIX);
        let redacted = shown.altered || prepared.diff.as_ref().is_some_and(display::diff_is_redacted);
        let mut event = Event {
            schema_version: latch_proto::SCHEMA_VERSION.to_owned(),
            event_id: event_id.clone(),
            event_type: EventType::ApprovalRequest,
            workstation: self.workstation_ref(),
            agent: Some(shown_agent(&agent)),
            action: Some(Action {
                tool: shown.tool,
                command: shown.command,
                args: shown.args,
                cwd: shown.cwd,
                risk_level: risk_level.clone(),
                risk_reasons,
                // The phone is told when it does not see the real action.
                redacted: shown.altered,
            }),
            diff_summary: prepared.diff,
            loop_info: None,
            run_summary: None,
            // A notice takes no grant: nothing waits for the answer.
            suggested_grants: if notice_only { Vec::new() } else { prepared.suggested },
            // Arguments edited on the phone would be built from what the
            // phone was shown. When that is not the real action, editing is
            // not offered.
            capabilities: Capabilities { can_edit_args: capabilities.can_edit_args && !shown.altered, ..capabilities },
            integrity: Integrity {
                // Over the real action, not the shown one: this is what
                // binds a decision to what will run.
                action_sha256: Some(prepared.digest),
                pre_image_tree_sha256: None,
                issued_at_unix_ms: now,
                expires_at_unix_ms: expires_at,
            },
            attention: None,
            redacted,
        };
        let Some(plaintext) = self.fit_event(&mut event, devices.len()) else {
            return local(DecidedBy::Offline, "the request is too large to send");
        };

        let sending = Sending {
            event_id: event_id.clone(),
            kind: DeliveryKind::Alert,
            urgency: urgency_for(&risk_level),
            expires_at_unix_ms: expires_at,
            plaintext,
            devices: devices.clone(),
            first: None,
            only_while_pending: true,
        };
        let sent_bytes = sending.plaintext.len();
        let pending = Pending {
            event,
            held_action: Some(action),
            devices: devices.iter().map(|d| d.record.device_id.clone()).collect(),
            context: prepared.context.clone(),
            has_waiter: !notice_only,
            on_timeout,
            raiser,
        };
        if notice_only {
            if !self.state().core.register(pending) {
                return local(DecidedBy::Offline, "too many requests are waiting");
            }
            let sent = tokio::time::timeout_at(deadline, self.send_event(sending)).await;
            self.log.info(
                "gate.notice",
                &[
                    ("event_id", json!(event_id)),
                    ("harness", json!(agent.harness)),
                    ("risk_level", json!(risk_level)),
                    ("sent", json!(matches!(sent, Ok(Ok(()))))),
                ],
            );
            if !matches!(sent, Ok(Ok(()))) {
                if let Some(resolution) = self.withdraw(&event_id, DecidedBy::Offline, "the notice was not sent") {
                    self.finish(resolution).await;
                }
            }
            let why = "the adapter cannot hold this action, so the phone was only told about it";
            entry.how = "notice".to_owned();
            return no_decision(DecidedBy::CannotBlock, bypass, Some(event_id), why);
        }

        let (answer, mut answered) = oneshot::channel();
        let (ack, mut acked) = oneshot::channel();
        let waiter = Waiter { answer, policy: prepared.policy, context: prepared.context };
        match self.start_waiting(pending, waiter, ack, asker, entry) {
            Ok(()) => {}
            Err(NotWaiting::Stopped(stopped)) => return stopped,
            Err(NotWaiting::TooMany) => return local(DecidedBy::Offline, "too many requests are waiting"),
        }
        let mut guard = GateGuard { engine: self, event_id: &event_id, armed: true };
        // The event exists. Should the caller go away now, the line names it.
        entry.event_id = Some(event_id.clone());
        entry.how = "abandoned".to_owned();
        self.log.info(
            "gate.sent",
            &[
                ("event_id", json!(event_id)),
                ("harness", json!(agent.harness)),
                ("risk_level", json!(risk_level)),
                ("devices", json!(devices.len())),
                ("bytes", json!(sent_bytes)),
                ("redactions", json!(shown.redactions)),
                ("wait_ms", json!(wait.as_millis() as u64)),
                ("bypass_mode", json!(bypass)),
            ],
        );

        // From here on the answer always comes through `answered`: each
        // branch below only ends the event, and `settle` answers.
        // Sealing saves to disk, and a disk can be slow: the deadline covers
        // this too.
        let ended = match tokio::time::timeout_at(deadline, self.send_event(sending)).await {
            Err(_) => self.expire(&event_id, unix_ms().max(expires_at)),
            Ok(Err(why)) => self.withdraw(&event_id, DecidedBy::Offline, why),
            Ok(Ok(())) => {
                let accept_by = tokio::time::sleep(self.settings.relay_accept_wait);
                let end_at = tokio::time::sleep_until(deadline);
                tokio::pin!(accept_by, end_at);
                let mut accepted = false;
                loop {
                    tokio::select! {
                        biased;
                        answer = &mut answered => {
                            guard.armed = false;
                            return match answer {
                                Ok(answer) => answer.noted_in(entry),
                                Err(_) => {
                                    entry.how = "withdrawn".to_owned();
                                    let why = "the Latch daemon is stopping";
                                    no_decision(DecidedBy::Offline, bypass, Some(event_id.clone()), why)
                                }
                            };
                        }
                        ack = &mut acked, if !accepted => match ack {
                            Ok(Err(refused)) => break self.withdraw(&event_id, refused.cause, refused.why),
                            // Accepted. (When the sender is gone the event
                            // has ended and the answer is on its way.)
                            Ok(Ok(())) | Err(_) => accepted = true,
                        },
                        _ = &mut accept_by, if !accepted => {
                            if let Some(sent) = self.state().outbox.get_mut(&event_id) {
                                sent.unanswered = true;
                            }
                            let why = "the relay did not take the request in time";
                            break self.withdraw(&event_id, DecidedBy::Offline, why);
                        }
                        _ = &mut end_at => {
                            // The timer is the judge here, not the wall
                            // clock, which may have been set back meanwhile.
                            break self.expire(&event_id, unix_ms().max(expires_at));
                        }
                    }
                }
            }
        };
        guard.armed = false;
        if let Some(resolution) = ended {
            self.finish(resolution).await;
        }
        // Either we ended the event just now, or something else did at the
        // same moment and is about to answer.
        match tokio::time::timeout(Duration::from_secs(2), answered).await {
            Ok(Ok(answer)) => answer.noted_in(entry),
            _ => {
                entry.how = "expired".to_owned();
                no_decision(DecidedBy::Timeout, bypass, Some(event_id.clone()), "nobody answered in time")
            }
        }
    }

    fn workstation_ref(&self) -> WorkstationRef {
        WorkstationRef { id: self.identity.workstation_id.clone(), label: self.identity.label.clone() }
    }

    /// Sends a notice to the phones. Nothing waits for an answer, and a
    /// notice that cannot be sent now is dropped.
    async fn notify(self: &Arc<Self>, agent: AgentInfo, notice: Notice, capabilities: Capabilities, connection: u64) {
        let now = unix_ms();
        let kind = match &notice {
            Notice::RunComplete { .. } => "run_complete",
            Notice::LoopDetected { .. } => "loop_detected",
            Notice::Attention { .. } => "attention",
        };
        let dropped = |why: &str| self.log.info("notice.dropped", &[("kind", json!(kind)), ("why", json!(why))]);
        let (whereabouts, devices, quota_used_up, stalled) = {
            let state = self.state();
            (self.whereabouts(&state, now), state.sendable(), state.quota_used_up(now), state.relay_stalled(now))
        };
        if whereabouts != Whereabouts::Away {
            return dropped("the user is at the workstation");
        }
        if devices.is_empty() || !self.link.is_connected() || stalled {
            return dropped("no phone can be reached");
        }
        if quota_used_up {
            return dropped("the push quota is used up");
        }
        let options = Some(&*self.scrub);
        // Each notice has its own event type. `redacted` says whether the
        // text the phone gets is the text the harness gave.
        let mut redacted = false;
        let mut text = |original: &str| {
            let shown = display::show_text(original, options, display::MAX_TEXT_CHARS)?;
            redacted |= shown != original;
            Ok::<_, display::ShowError>(shown)
        };
        let (mut run_summary, mut loop_info, mut attention) = (None, None, None);
        let built = match notice {
            Notice::RunComplete { summary } => summary.message.as_deref().map(&mut text).transpose().map(|message| {
                run_summary = Some(RunSummary { outcome: display::show_name(&summary.outcome), message, ..summary });
                (EventType::RunComplete, Urgency::Low)
            }),
            Notice::Attention { message } => text(&message).map(|message| {
                attention = Some(Attention { message });
                (EventType::Attention, Urgency::Normal)
            }),
            Notice::LoopDetected { info } => text(&info.detail).map(|detail| {
                loop_info = Some(latch_proto::event::LoopInfo { detail, ..info });
                (EventType::LoopDetected, Urgency::High)
            }),
        };
        let Ok((event_type, urgency)) = built else {
            return dropped("the text could not be checked for secrets");
        };
        // Nobody waits for the answer to a notice. A loop notice can still
        // be answered when the adapter says what it can do later: the
        // answer is kept and carried out at the session's next request.
        // The other notices accept no decision, whatever the adapter says.
        let is_loop = event_type == EventType::LoopDetected;
        let notice_capabilities = if is_loop {
            Capabilities {
                can_steer: capabilities.can_steer,
                can_cancel: capabilities.can_cancel,
                ..Default::default()
            }
        } else {
            Capabilities::default()
        };
        let event_id = new_id(EVENT_PREFIX);
        let expires_at = now + NOTICE_LIFETIME_MS;
        let mut event = Event {
            schema_version: latch_proto::SCHEMA_VERSION.to_owned(),
            event_id: event_id.clone(),
            event_type,
            workstation: self.workstation_ref(),
            agent: Some(shown_agent(&agent)),
            action: None,
            diff_summary: None,
            loop_info,
            run_summary,
            suggested_grants: Vec::new(),
            capabilities: notice_capabilities,
            integrity: Integrity {
                action_sha256: None,
                pre_image_tree_sha256: None,
                issued_at_unix_ms: now,
                expires_at_unix_ms: expires_at,
            },
            attention,
            redacted,
        };
        let Some(plaintext) = self.fit_event(&mut event, devices.len()) else {
            return dropped("the notice is too large to send");
        };
        let count = devices.len();
        if is_loop {
            // A loop notice waits for a decision, like a request that
            // cannot be blocked: it is registered, and nobody waits on it.
            let pending = Pending {
                event,
                held_action: None,
                devices: devices.iter().map(|d| d.record.device_id.clone()).collect(),
                context: Context {
                    working_directory: agent.worktree.clone(),
                    repository_root: None,
                    home: None,
                    session_id: agent.session_id.clone(),
                    harness: agent.harness.clone(),
                    bypass_mode: agent.bypass_mode,
                    deleted_lines: None,
                    now_unix_ms: now,
                },
                has_waiter: false,
                on_timeout: OnTimeout::CallerLimit,
                raiser: Raiser { connection: Some(connection), withdraw_key: None },
            };
            if !self.state().core.register(pending) {
                return dropped("too many requests are waiting");
            }
        }
        let sending = Sending {
            event_id: event_id.clone(),
            kind: DeliveryKind::Alert,
            urgency,
            expires_at_unix_ms: expires_at,
            plaintext,
            devices,
            first: None,
            only_while_pending: is_loop,
        };
        match self.send_event(sending).await {
            Ok(()) => self.log.info(
                "notice.sent",
                &[("event_id", json!(event_id)), ("kind", json!(kind)), ("devices", json!(count))],
            ),
            Err(why) => {
                if let Some(resolution) = self.withdraw(&event_id, DecidedBy::Offline, "the notice was not sent") {
                    self.finish(resolution).await;
                }
                dropped(why)
            }
        }
    }

    /// Seals and sends the `Paired` message, the first envelope to a new
    /// device, right after `pair.accept`. Returns the channel that reports
    /// whether the relay took it.
    pub(crate) async fn send_paired(
        self: &Arc<Self>,
        device: &Arc<Device>,
        accept: WorkstationFrame,
    ) -> Result<(String, oneshot::Receiver<Result<(), Refused>>), &'static str> {
        let message = WorkstationMessage::Paired {
            workstation_id: self.identity.workstation_id.clone(),
            workstation_label: self.identity.label.clone(),
        };
        let plaintext = serde_json::to_vec(&message).expect("the message serialises");
        // The protocol has no frame of its own for this message. It goes as
        // an event with an identifier that names nothing else.
        let event_id = new_id(EVENT_PREFIX);
        let (ack, acked) = oneshot::channel();
        self.state().acks.insert(event_id.clone(), ack);
        let sending = Sending {
            event_id: event_id.clone(),
            kind: DeliveryKind::Background,
            urgency: Urgency::Low,
            expires_at_unix_ms: unix_ms() + NOTICE_LIFETIME_MS,
            plaintext,
            devices: vec![device.clone()],
            first: Some(accept),
            only_while_pending: false,
        };
        if let Err(why) = self.send_event(sending).await {
            self.state().acks.remove(&event_id);
            return Err(why);
        }
        Ok((event_id, acked))
    }

    /// Forgets an event that was sent but will not be waited for any more.
    pub(crate) fn forget_sent(&self, event_id: &str) {
        let mut state = self.state();
        state.outbox.remove(event_id);
        state.acks.remove(event_id);
    }

    /// Handles what the connection task reports, one thing at a time, and
    /// cleans up once a second. Ends when `stop` becomes true.
    pub(crate) async fn run(self: Arc<Self>, mut events: mpsc::Receiver<LinkEvent>, mut stop: watch::Receiver<bool>) {
        use futures_util::FutureExt;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                event = events.recv() => {
                    let Some(event) = event else { return };
                    // A fault in handling one frame must not stop the rest.
                    let handled = std::panic::AssertUnwindSafe(self.on_link_event(event)).catch_unwind().await;
                    if handled.is_err() {
                        self.log.error("relay.handler_panicked", &[]);
                    }
                }
                _ = tick.tick() => self.housekeeping().await,
                () = crate::relay::wait_stop(&mut stop) => return,
            }
        }
    }

    async fn housekeeping(&self) {
        let now = unix_ms();
        let mut resend = Vec::new();
        let mut restart = false;
        let mut given_up = None;
        let commands_to_tell;
        let save_again;
        let overdue = {
            let mut state = self.state();
            let expired: Vec<String> =
                state.outbox.iter().filter(|(_, o)| now > o.expires_at_unix_ms).map(|(id, _)| id.clone()).collect();
            for id in expired {
                // An event a hook waits on is ended by its own timer.
                if !state.is_open(&id) {
                    state.outbox.remove(&id);
                    state.acks.remove(&id);
                }
            }
            // Frames the relay has not answered.
            if self.link.is_connected() {
                let accept_wait = self.settings.relay_accept_wait;
                let silent = |sent_at| self.link.can_have_since(sent_at).elapsed();
                for sent in state.outbox.values_mut() {
                    if sent.accepted || now > sent.expires_at_unix_ms {
                        continue;
                    }
                    match sent.retry_at {
                        // The relay said "later": the same bytes again.
                        Some(at) if at <= Instant::now() => {
                            sent.sent_again();
                            resend.push(sent.frame.clone());
                        }
                        Some(_) => {}
                        // No answer at all: the connection is not to be
                        // trusted. After the next login everything that is
                        // unanswered goes out again.
                        None if silent(sent.last_sent) >= patience(sent.sends, accept_wait) => {
                            sent.unanswered = true;
                            restart = true;
                        }
                        None => {}
                    }
                }
                if state.relay_can.messages {
                    for kept in state.messages.values_mut() {
                        match kept.retry_at {
                            Some(at) if at <= Instant::now() => {
                                kept.sent_again();
                                resend.push(kept.frame.clone());
                            }
                            Some(_) => {}
                            None if silent(kept.last_sent) >= patience(kept.sends, accept_wait) => restart = true,
                            None => {}
                        }
                    }
                }
                let can = state.relay_can;
                for kept in state.resolved.values_mut() {
                    if kept.retry_at.is_some_and(|at| at <= Instant::now()) {
                        kept.retry_at = None;
                        resend.push(kept.frame_for(can));
                    }
                }
                for (request_id, request) in &mut state.slot_requests {
                    if request.again.is_due() {
                        resend.push(WorkstationFrame::PairInit { request_id: request_id.clone() });
                    }
                }
                for (slot_id, slot) in &mut state.slots {
                    resend.extend(slot.reveal_when_due(slot_id));
                }
                // The relay stopped in the middle of what it said it sends
                // again. The decisions that came were not acknowledged, so
                // they come again with the rest after the next login. Until
                // the connection is down they stay held.
                match state.check_backlog(self.settings.backlog_patience) {
                    BacklogStep::Nothing => {}
                    BacklogStep::StartOver => restart = true,
                    BacklogStep::GiveUp(held) => given_up = Some(held),
                }
            }
            state.wishes.forget_done(now);
            commands_to_tell = !state.wishes.untold().is_empty();
            save_again = state.save_again_at.is_some_and(|at| at <= Instant::now());
            state.resolved.retain(|_, kept| now <= kept.keep_until_unix_ms);
            state.messages.retain(|_, kept| now <= kept.keep_until_unix_ms);
            state.slots.retain(|_, slot| now <= slot.expires_at_unix_ms.saturating_add(60_000));
            // Events without a hook have no timer of their own.
            let overdue: Vec<String> = state
                .core
                .overdue(now)
                .into_iter()
                .filter(|id| state.core.get(id).is_some_and(|p| !p.has_waiter))
                .collect();
            overdue.iter().filter_map(|id| state.core.expire(id, now)).collect::<Vec<_>>()
        };
        if restart {
            self.log.warn("relay.not_answering", &[]);
            self.link.restart();
        } else {
            for frame in resend {
                self.send_kept(&frame);
            }
        }
        for resolution in overdue {
            self.finish(resolution).await;
        }
        if let Some(held) = given_up {
            self.log.warn("relay.backlog_unfinished", &[("decisions_held", json!(held.len()))]);
            self.on_decisions(Due::Incomplete(held)).await;
        }
        if save_again {
            self.save_again().await;
        }
        if commands_to_tell {
            self.tell_commands().await;
        }
        self.move_card_keys(now).await;
        self.update_cards(now).await;
    }

    /// Moves the keys for the card on, each when its day is over. It does so
    /// for every phone that has one, also when none wants the card now: what
    /// was recorded before is closed by it.
    async fn move_card_keys(&self, now: u64) {
        let is_due = |device: &&Arc<Device>| device.card_key().is_some_and(|key| key.due(now) != KeyMove::Stay);
        let due: Vec<Arc<Device>> = self.state().devices.values().filter(is_due).cloned().collect();
        for device in due {
            self.move_card_key(&device, now).await;
        }
    }

    /// The one place that changes the key for a phone's card: the file gets
    /// the new key first, and only then is anything sealed with it. If the
    /// file cannot be written, the old key goes on, and it is tried again. A
    /// crash in between leaves a file that is a step ahead of what was
    /// sealed, and the phone follows that.
    async fn move_card_key(&self, device: &Arc<Device>, now: u64) {
        // The session is in use: the next look is a second away.
        let Ok(mut chain) = device.chain.try_lock() else { return };
        if device.revoked.load(Ordering::SeqCst) {
            return;
        }
        let Some(due) = device.card_key().map(|key| key.due(now)) else { return };
        let mut next = chain.session.clone();
        match due {
            KeyMove::Stay => return,
            KeyMove::Step => _ = next.step_card_key(),
            KeyMove::CountAgain => {}
        }
        let mut record = device.record_with(&next);
        record.card_key_since_unix_ms = Some(now);
        let saved = self.save("device", move |store| store.save_device(&record)).await.is_some();
        let (Some(mut in_use), Some(key)) = (device.card_key(), next.card_key()) else { return };
        if !saved {
            in_use.again_at = Some(Instant::now() + SAVE_AGAIN);
            return;
        }
        let ids = [("device_id", json!(device.record.device_id)), ("step", json!(key.step()))];
        *in_use = KeyInUse { key, since_unix_ms: now, again_at: None };
        drop(in_use);
        // A seal from before this is not taken back any more
        // ([`Engine::roll_back_locked`]): that would bring the old key back.
        chain.session = next;
        chain.version += 1;
        self.log.info("card.key_moved", &ids);
    }

    /// Tells the relay how the agents are, when it is time to
    /// ([`crate::cards`]). It goes past the outbox and the quota, and is not
    /// sent again: the next one says it all. Only the task that runs the
    /// engine does this, so nothing about the card changes while it writes.
    async fn update_cards(&self, now: u64) {
        let (update, said, keys) = {
            let mut state = self.state();
            let update = state.card_update(now);
            if !state.cards.is_due(&update, now) {
                return;
            }
            let device = |(id, _): &(String, CardWork)| state.devices.get(id).cloned();
            let keys: Vec<Option<Arc<Device>>> = update.states.iter().map(device).collect();
            (update, state.cards.next_said(now), keys)
        };
        // First the file: after a restart the times have to go on from here,
        // or the phones take what comes then for old. When it cannot be
        // written the card goes on, because that is only lost if the clock is
        // set back too.
        self.save("card", move |store| store.save_card_said(said)).await;
        let seal = |(work, device): (&(String, CardWork), &Option<Arc<Device>>)| {
            let state = CardState { said_at_unix_ms: said, work: work.1.clone() };
            let sealed = device.as_ref()?.card_key()?.key.seal(&state).ok()?;
            Some(DeviceCardState { device_id: work.0.clone(), full: sealed.full, short: sealed.short })
        };
        let states = update.states.iter().zip(&keys).filter_map(seal).collect();
        let frame = WorkstationFrame::LiveActivityUpdate { needed: update.needed, states };
        match self.link.send(&frame) {
            Ok(()) => self.state().cards.told(update, now),
            Err(error) => self.log.debug("card.not_sent", &[("why", json!(error.to_string()))]),
        }
    }

    async fn on_link_event(&self, event: LinkEvent) {
        match event {
            LinkEvent::Connected(welcome) => {
                self.on_connected(welcome);
                self.tell_commands().await;
            }
            LinkEvent::Disconnected => {
                // Decisions that were not looked at come again.
                let mut state = self.state();
                state.backlog_lost();
                state.cards.reset();
                drop(state);
                self.log.info("relay.offline", &[]);
            }
            LinkEvent::UnreadableError { reference } => self.on_refusal(reference, None).await,
            // It cannot be acknowledged, so the relay sends it again after
            // each login until its time is over.
            LinkEvent::UnreadableDelivery => {
                let due = self.state().arrived(None);
                self.on_decisions(due).await;
            }
            LinkEvent::Frame(frame) => match frame {
                RelayFrame::EventAccepted { event_id, quota } => {
                    let ended_meanwhile = {
                        let mut state = self.state();
                        state.quota = Some(quota);
                        state.quota_refused_until_unix_ms = 0;
                        let ended_meanwhile = if state.is_open(&event_id) {
                            if let Some(sent) = state.outbox.get_mut(&event_id) {
                                sent.accepted = true;
                                sent.unanswered = false;
                                sent.retry_at = None;
                                sent.rollback.clear();
                            }
                            false
                        } else {
                            // A notice, the `Paired` message, or an event
                            // that ended while the relay was slow: nothing
                            // more will happen to it here.
                            state.outbox.remove(&event_id).is_some_and(|sent| sent.over)
                        };
                        if let Some(ack) = state.acks.remove(&event_id) {
                            let _ = ack.send(Ok(()));
                        }
                        ended_meanwhile
                    };
                    if ended_meanwhile {
                        // The relay has the event now, and it is over. The
                        // frame is the one that was kept, with its results;
                        // when they are still being sealed, the frame goes
                        // out as soon as they are.
                        let frame = {
                            let state = self.state();
                            state.resolved.get(&event_id).map(|kept| kept.frame_for(state.relay_can))
                        };
                        if let Some(frame) = frame {
                            self.send_kept(&frame);
                        }
                    }
                }
                RelayFrame::Decision { event_id, device_id, seq, ciphertext } => {
                    let decision = IncomingDecision { event_id, device_id, seq, ciphertext };
                    let due = self.state().arrived(Some(decision));
                    self.on_decisions(due).await;
                }
                RelayFrame::Message { device_id, message_id, ciphertext } => {
                    self.on_message(device_id, message_id, ciphertext).await;
                    let due = self.state().arrived(None);
                    self.on_decisions(due).await;
                }
                RelayFrame::MessageAccepted { message_id } => {
                    self.message_settled(&message_id, true).await;
                }
                RelayFrame::Error { code, reference, .. } => self.on_refusal(reference, Some(code)).await,
                RelayFrame::PairSlot { request_id, slot_id, expires_at_unix_ms } => {
                    if let Some(request) = self.state().slot_requests.remove(&request_id) {
                        let _ = request.answer.send(Ok((slot_id, expires_at_unix_ms)));
                    }
                }
                RelayFrame::PairCompleted { slot_id, device, handshake } => {
                    self.on_pair_completed(slot_id, device, handshake);
                }
                RelayFrame::QuotaUpdate { quota, .. } => {
                    let mut state = self.state();
                    state.quota = Some(quota);
                    state.quota_refused_until_unix_ms = 0;
                }
                RelayFrame::DeviceRevoked { device_id } => self.on_device_revoked(device_id).await,
                RelayFrame::SessionBroken { device_id, notice } => self.on_session_broken(device_id, notice).await,
                RelayFrame::LiveActivityWanted { device_ids } => {
                    let devices = {
                        let mut state = self.state();
                        let State { cards, devices, .. } = &mut *state;
                        // A device is here before the relay hears of it.
                        cards.set_wanted(device_ids.into_iter().filter(|id| devices.contains_key(id)));
                        cards.wanted().len()
                    };
                    self.log.info("card.wanted", &[("devices", json!(devices))]);
                    self.update_cards(unix_ms()).await;
                }
                // Not asked for by this version, or only part of the login.
                RelayFrame::BlobTicket { .. }
                | RelayFrame::Challenge { .. }
                | RelayFrame::HelloAck { .. }
                | RelayFrame::Pong { .. } => {}
                // A newer relay may send frame types this version does not
                // know. They are noted and change nothing.
                RelayFrame::Unknown(frame) => {
                    let name = display::show_name(frame.type_name());
                    self.log.info("relay.unknown_frame", &[("type", json!(name))]);
                }
            },
        }
    }

    /// After a login: learn what the relay knows, and send again everything
    /// it has not acknowledged.
    fn on_connected(&self, welcome: Welcome) {
        let now = unix_ms();
        let mut frames = Vec::new();
        let mut unknown = Vec::new();
        let mut orphaned = Vec::new();
        // Kept frames that do not go out at once.
        let mut waiting = 0;
        {
            let mut state = self.state();
            // What this relay can do. A frame it does not name is not sent:
            // an older relay answers `bad_request` to it.
            let names = |name: &str| welcome.features.iter().any(|f| f == name);
            state.relay_can = RelayCan {
                decision_ack: names(FEATURE_DECISION_ACK),
                results: names(FEATURE_RESULTS),
                messages: names(FEATURE_MESSAGES),
                commands: names(FEATURE_COMMANDS),
            };
            // This one has yet to say who wants the card.
            state.cards.reset();
            state.backlog_begins(welcome.backlog);
            state.refused_results.clear();
            // With two clocks that differ, the relay takes what is still
            // good for expired, or a phone's answers are refused here.
            state.clock_differs = welcome.server_time_unix_ms.abs_diff(now) > MAX_CLOCK_SKEW_MS;
            if state.clock_differs {
                let ahead = seconds_ahead(welcome.server_time_unix_ms, now);
                self.log.warn("relay.clock_differs", &[("relay_ahead_s", json!(ahead))]);
            }
            let mut known = HashSet::new();
            for device in &welcome.devices {
                match state.devices.get(&device.device_id) {
                    // The relay must hold the key we paired with. A relay
                    // that lists another key for a device is not believed.
                    Some(ours) if ours.record.auth_key == device.auth_key => {
                        known.insert(device.device_id.clone());
                    }
                    _ => unknown.push(device.device_id.clone()),
                }
            }
            state.relay_knows = known;
            state.quota = Some(welcome.quota);
            state.quota_refused_until_unix_ms = 0;
            for device_id in &state.pending_revokes {
                frames.push(WorkstationFrame::DeviceRevoke { device_id: device_id.clone() });
            }
            // An event whose devices the relay no longer has cannot be
            // answered by anyone.
            let State { outbox, core, relay_knows, .. } = &mut *state;
            let lost: Vec<String> = outbox
                .keys()
                .filter(|id| core.get(id).is_some_and(|p| !p.devices.iter().any(|d| relay_knows.contains(d))))
                .cloned()
                .collect();
            for event_id in lost {
                outbox.remove(&event_id);
                let why = "the relay no longer knows the paired phone";
                orphaned.extend(core.withdraw(&event_id, DecidedBy::Offline, why));
            }
            for sent in outbox.values_mut() {
                // Sent again, the same bytes, whether or not it was accepted
                // before: a relay that restarted may have lost it, and one
                // that still has it answers `event.accepted` again. Until it
                // does, an error that names the event is a refusal of it.
                if now <= sent.expires_at_unix_ms {
                    sent.sent_again();
                    frames.push(sent.frame.clone());
                }
            }
            // A phone that answered a pairing link shows no code before it
            // has this value, and the first copy may be lost.
            let answered = state.slots.iter().filter(|(_, slot)| now <= slot.expires_at_unix_ms);
            frames.extend(answered.filter_map(|(slot_id, slot)| slot.reveal(slot_id)));
            // The same bytes again: a relay stores the results of an event
            // and a message once, however often it is sent them.
            // What was made for a relay that could take it is not sent to
            // one that cannot. There can be many. What is over the first
            // hundred goes out over the next seconds, so that the relay
            // takes it all and a new request does not wait behind it.
            let (can, login) = (state.relay_can, Instant::now());
            if can.messages {
                for kept in state.messages.values_mut() {
                    match wait_after_login(frames.len() + waiting) {
                        Some(wait) => {
                            kept.retry_at = Some(login + wait);
                            waiting += 1;
                        }
                        None => {
                            kept.sent_again();
                            frames.push(kept.frame.clone());
                        }
                    }
                }
            }
            for kept in state.resolved.values_mut() {
                let wait = wait_after_login(frames.len() + waiting);
                kept.retry_at = wait.map(|wait| login + wait);
                match wait {
                    Some(_) => waiting += 1,
                    None => frames.push(kept.frame_for(can)),
                }
            }
        }
        let resent = frames.len();
        for frame in frames {
            self.send_kept(&frame);
        }
        for resolution in orphaned {
            self.settle(resolution);
        }
        self.log.info(
            "relay.synced",
            &[
                ("relay_devices", json!(welcome.devices.len())),
                ("not_ours", json!(unknown.len())),
                ("frames_resent", json!(resent)),
                ("frames_waiting", json!(waiting)),
                ("backlog", json!(welcome.backlog)),
            ],
        );
    }

    /// A `decision` frame from the relay. The relay delivers a decision
    /// again after every login until it is acknowledged, so this
    /// acknowledges every frame the daemon is done with: a decision that was
    /// applied, one that was refused, one whose envelope will never open
    /// (which is what a repeat is: its sequence number is used up, so it is
    /// not acted on twice), and one from a device this daemon does not hold.
    /// The one frame it does not acknowledge is a decision it could not save
    /// its session for: that one must come again.
    async fn on_decisions(&self, due: Due) {
        let (decisions, stops) = match due {
            Due::Apply(decisions) => (decisions, Stops::AllRead),
            Due::Incomplete(decisions) => (decisions, Stops::MayBeMissing),
        };
        for decision in decisions {
            self.on_decision(decision, stops).await;
        }
    }

    async fn on_decision(&self, decision: IncomingDecision, stops: Stops) {
        let IncomingDecision { event_id: frame_event_id, device_id, seq, ciphertext } = decision;
        let Some(answer) = self.take_decision(&frame_event_id, &device_id, &ciphertext, stops).await else {
            return;
        };
        // Everything this decision changed is saved by now. When the frame
        // cannot be sent, the relay delivers the decision again after the
        // next login, and it is acknowledged then. A relay that does not
        // number its decisions does not store them: there is nothing to
        // acknowledge.
        if let Some(seq) = seq.filter(|_| self.state().relay_can.decision_ack) {
            let _ = self.link.send(&WorkstationFrame::DecisionAck { seq });
        }
        // The acknowledgement goes first, so that the relay holds as few
        // decisions of this device as it can when the phone answers again.
        if let Some((device, result)) = answer {
            if !self.send_message(&device, &result).await {
                let id = &device.record.device_id;
                self.log.warn("decision.result_not_sent", &[("device_id", json!(id))]);
            }
        }
    }

    /// Opens, checks and applies one decision. Returns `None` when the
    /// daemon is not done with these bytes and the relay must deliver them
    /// again. Otherwise it returns what to tell the device alone, if the
    /// decision was not carried out. (A decision that ended its event is
    /// answered with the event's result, which every device of the event
    /// gets.)
    async fn take_decision(
        &self,
        frame_event_id: &str,
        device_id: &str,
        ciphertext: &[u8],
        stops: Stops,
    ) -> Option<Option<(Arc<Device>, WorkstationMessage)>> {
        let ids = [("event_id", json!(frame_event_id)), ("device_id", json!(device_id))];
        let Some(device) = self.state().devices.get(device_id).cloned() else {
            // The phone thinks it is paired and this workstation holds
            // nothing for it. It is told, so that its user pairs again.
            self.send_session_broken(device_id, ciphertext);
            self.log.warn("decision.unknown_device", &ids);
            return Some(None);
        };
        let plaintext = match self.open_one(&device, ciphertext).await {
            Ok(plaintext) => plaintext,
            // The decision that ended this event may be the one that comes
            // again here. Until what it asked for is on disk, the relay has
            // to keep it. The end of the event acknowledges it.
            Err(OpenFailed::ForGood) if self.state().is_unsettled(frame_event_id) => {
                return None;
            }
            Err(OpenFailed::ForGood) => {
                self.log.warn("decision.unreadable", &ids);
                return Some(None);
            }
            Err(OpenFailed::NotSaved) => {
                self.log.warn("decision.not_saved", &ids);
                return None;
            }
        };
        let signed = match serde_json::from_slice::<PhoneMessage>(&plaintext) {
            Ok(PhoneMessage::Decision { decision }) => *decision,
            // A command has a request and a frame of its own.
            Ok(PhoneMessage::Command { .. }) => {
                self.log.warn("message.misplaced", &ids);
                return Some(None);
            }
            // A newer phone may send message types this version does not
            // know. The envelope was opened, so the session moved on;
            // nothing else is done with it.
            Ok(PhoneMessage::Unknown(message)) => {
                let name = display::show_name(message.type_name());
                self.log.warn("message.unknown", &[("device_id", json!(device_id)), ("type", json!(name))]);
                return Some(None);
            }
            // This includes a decision of a kind this version does not
            // know: it is never acted on.
            Err(_) => {
                self.log.warn("decision.malformed", &ids);
                return Some(None);
            }
        };
        // The identifier on the frame is the relay's word. The one inside
        // the signed decision is the phone's, and is the one that counts.
        let event_id = signed.decision.event_id.clone();
        let result = {
            let mut state = self.state();
            let State { core, waiters, .. } = &mut *state;
            let waiter = waiters.get(&event_id);
            core.decide(device_id, &device.record.decision_key, &signed, unix_ms(), stops, |edited| {
                let waiter = waiter?;
                match waiter.policy.evaluate(edited, &waiter.context) {
                    PolicyDecision::Deny { reason } => Some(reason),
                    _ => None,
                }
            })
        };
        match result {
            Ok(resolution) => self.finish(resolution).await.then_some(None),
            // The event keeps waiting. A later valid decision can answer it.
            Err(refusal) => {
                self.log.warn(
                    "decision.refused",
                    &[
                        ("event_id", json!(event_id)),
                        ("frame_event_id", json!(frame_event_id)),
                        ("device_id", json!(device_id)),
                        ("kind", json!(signed.decision.decision.as_wire())),
                        ("why", json!(refusal.to_string())),
                    ],
                );
                Some(refusal.result(&signed.decision).map(|result| (device, result)))
            }
        }
    }

    /// A `message` frame from the relay: a message of a phone that is not a
    /// decision. As a decision, it comes again after every login until it is
    /// acknowledged, and every message the daemon is done with is
    /// acknowledged, whatever became of it.
    async fn on_message(&self, device_id: String, message_id: String, ciphertext: Vec<u8>) {
        let Some(refused) = self.take_message(&device_id, &message_id, &ciphertext).await else {
            return;
        };
        if self.state().relay_can.commands {
            let _ = self.link.send(&WorkstationFrame::MessageAck { device_id, message_id });
        }
        if let Some((device, refused)) = refused {
            if !self.send_message(&device, &refused).await {
                let id = &device.record.device_id;
                self.log.warn("command.result_not_sent", &[("device_id", json!(id))]);
            }
        }
        // The result of a command that was carried out is kept until the
        // relay has it.
        self.tell_commands().await;
    }

    /// Opens a message and carries out the command in it. Returns `None`
    /// when the daemon is not done with these bytes and the relay must
    /// deliver them again. Otherwise it returns what to tell the device
    /// about a command that was refused.
    ///
    /// The session is saved last, after what the command changed: see
    /// "Order of saving and sending" at the top of this module.
    async fn take_message(
        &self,
        device_id: &str,
        message_id: &str,
        ciphertext: &[u8],
    ) -> Option<Option<(Arc<Device>, WorkstationMessage)>> {
        let ids = [("message_id", json!(message_id)), ("device_id", json!(device_id))];
        let Some(device) = self.state().devices.get(device_id).cloned() else {
            self.send_session_broken(device_id, ciphertext);
            self.log.warn("message.unknown_device", &ids);
            return Some(None);
        };
        let mut chain = device.chain.lock().await;
        if device.revoked.load(Ordering::SeqCst) {
            return Some(None);
        }
        let mut next = chain.session.clone();
        let plaintext = match next.open(ciphertext) {
            Ok(plaintext) => plaintext,
            Err(e) => {
                self.log.warn("open.failed", &[ids[1].clone(), ("error", json!(e.to_string()))]);
                if calls_for_notice(&e) {
                    self.send_session_broken(device_id, ciphertext);
                }
                return Some(None);
            }
        };
        let refused = match serde_json::from_slice::<PhoneMessage>(&plaintext) {
            Ok(PhoneMessage::Command { command }) => self.take_command(&device, &command).await?,
            // A decision has a request and a frame of its own.
            Ok(PhoneMessage::Decision { .. }) => {
                self.log.warn("message.misplaced", &ids);
                None
            }
            Ok(PhoneMessage::Unknown(message)) => {
                let name = display::show_name(message.type_name());
                self.log.warn("message.unknown", &[ids[1].clone(), ("type", json!(name))]);
                None
            }
            Err(_) => {
                self.log.warn("message.malformed", &ids);
                unread_command(&plaintext).map(|command_id| refused_command(command_id, CommandRefusal::Unsupported))
            }
        };
        let record = device.record_with(&next);
        if self.save("device", move |store| store.save_device(&record)).await.is_none() {
            self.log.warn("message.not_saved", &ids);
            return None;
        }
        chain.session = next;
        chain.version += 1;
        drop(chain);
        Some(refused.map(|refused| (device, refused)))
    }

    /// Checks a command and carries it out. Returns `None` when it could not
    /// be saved, and otherwise the result to send when it was refused. The
    /// result of a command that was carried out is sent by
    /// [`Engine::tell_commands`].
    async fn take_command(&self, device: &Arc<Device>, signed: &SignedCommand) -> Option<Option<WorkstationMessage>> {
        let (device_id, command) = (&device.record.device_id, &signed.command);
        let ids = [("command_id", json!(command.command_id)), ("device_id", json!(device_id))];
        let now = unix_ms();
        // Before the checks: a command that was carried out in time is not
        // refused for its age when it is delivered again.
        let known = self.state().wishes.of_command(device_id, &command.command_id).is_some();
        if !known {
            let (workstation_id, key) = (&self.identity.workstation_id, &device.record.decision_key);
            if let Err(why) = latch_crypto::command::check(signed, workstation_id, device_id, key, now) {
                self.log.warn("command.refused", &[ids[0].clone(), ids[1].clone(), ("why", json!(why.as_wire()))]);
                return Some(Some(refused_command(command.command_id.clone(), why)));
            }
            let (stopped, grants_ended) = {
                let mut state = self.state();
                // The device's right to stop anything ends with its pairing,
                // which may have ended since the envelope was opened.
                if !state.devices.contains_key(device_id) {
                    return Some(None);
                }
                let session = SessionName { harness: command.harness.clone(), session_id: command.session_id.clone() };
                let stopped = state.core.stop_session(&session, device_id);
                state.wishes.take_stop(signed, KILL_TEXT.to_owned(), stopped.given, now);
                (stopped, state.end_grants_for(&session, now))
            };
            self.log.info(
                "command.taken",
                &[
                    ids[0].clone(),
                    ids[1].clone(),
                    ("command", json!(command.command.as_wire())),
                    ("events_ended", json!(stopped.ended.len())),
                    ("given", json!(stopped.given.is_some())),
                    ("grants_ended", json!(grants_ended)),
                ],
            );
            // The agent gets its answer at once, before anything is saved.
            for resolution in stopped.ended {
                self.finish(resolution).await;
            }
        }
        // Also for a command that is known: the first try may have failed
        // here.
        self.save_wishes().await.then_some(None)
    }

    /// The relay refused `reference`. When that is a message this daemon
    /// keeps: how long until the same bytes go out again, or `Some(None)`
    /// when the answer is for good, as the same bytes would get it again.
    fn put_off_message(&self, reference: &str, code: Option<&ErrorCode>) -> Option<Option<Duration>> {
        let mut state = self.state();
        let kept = state.messages.get_mut(reference)?;
        if !goes_out_again(code) {
            return Some(None);
        }
        // "Later". It can be a long while, when the day's messages are used
        // up.
        kept.put_off = kept.put_off.saturating_add(1);
        let wait = later(kept.put_off, MESSAGE_RETRY_MAX);
        kept.retry_at = Some(Instant::now() + wait);
        Some(Some(wait))
    }

    /// The relay refused something. `reference` says what.
    async fn on_refusal(&self, reference: Option<String>, code: Option<ErrorCode>) {
        let code_name = code.as_ref().map(|c| json!(c)).unwrap_or(json!("unknown"));
        let Some(reference) = reference else {
            return self.log.warn("relay.error", &[("code", code_name)]);
        };
        self.log.debug("relay.error", &[("reference", json!(reference)), ("code", code_name.clone())]);
        match self.put_off_message(&reference, code.as_ref()) {
            Some(Some(wait)) => {
                let retry = ("retry_in_ms", json!(wait.as_millis() as u64));
                return self.log.warn("relay.later", &[("message_id", json!(reference)), ("code", code_name), retry]);
            }
            Some(None) => {
                self.log.warn("relay.refused_message", &[("message_id", json!(reference)), ("code", code_name)]);
                self.message_settled(&reference, false).await;
                return;
            }
            None => {}
        }
        let now = unix_ms();
        let (rollback, refused) = {
            let mut state = self.state();
            if let Some(request) = state.slot_requests.get_mut(&reference) {
                if goes_out_again(code.as_ref()) {
                    request.again.put_off();
                } else if let Some(request) = state.slot_requests.remove(&reference) {
                    let _ = request.answer.send(Err("the relay refused to open a pairing slot"));
                }
                return;
            }
            if let Some(slot) = state.slots.get_mut(&reference) {
                match code {
                    // "Later" ends nothing: the user is still at it.
                    _ if goes_out_again(code.as_ref()) => slot.put_off(),
                    Some(ErrorCode::Expired) => {
                        slot.fail_with(LocalErrorCode::Expired, "the pairing link expired before a phone answered")
                    }
                    _ => slot.fail("the relay refused the pairing"),
                }
                return;
            }
            // "Later" can be about the `event.resolved` as well: it names
            // the same event.
            if goes_out_again(code.as_ref()) {
                if let Some(kept) = state.resolved.get_mut(&reference) {
                    kept.put_off = kept.put_off.saturating_add(1);
                    kept.retry_at = Some(Instant::now() + later(kept.put_off, RETRY_MAX));
                }
            }
            // An error about an event the relay had accepted is about
            // something else, such as an `event.resolved` for an event the
            // relay already dropped.
            let Some(waiting) = state.outbox.get_mut(&reference).filter(|sent| !sent.accepted) else {
                return;
            };
            // "Later", or a fault in the relay that leaves open whether it
            // took the frame: the sealed bytes are kept and sent again. The
            // sequence number is not taken back, and nothing is sealed anew.
            if goes_out_again(code.as_ref()) {
                let wait = later(waiting.sends, RETRY_MAX);
                waiting.unanswered = true;
                waiting.retry_at = Some(Instant::now() + wait);
                self.log.warn(
                    "relay.later",
                    &[
                        ("event_id", json!(reference)),
                        ("code", code_name),
                        ("retry_in_ms", json!(wait.as_millis() as u64)),
                    ],
                );
                return;
            }
            let sent = state.outbox.remove(&reference).expect("checked above");
            self.log.warn("relay.refused_event", &[("event_id", json!(reference)), ("code", code_name)]);
            let refused = match code {
                Some(ErrorCode::QuotaExceeded) => {
                    state.quota_refused_until_unix_ms = now + QUOTA_PAUSE_MS;
                    Refused { cause: DecidedBy::Quota, why: "the push quota is used up" }
                }
                _ => Refused { cause: DecidedBy::Offline, why: "the relay refused the request" },
            };
            // A frame that was sent once and refused never reached a phone.
            // A code this version does not know does not say that it was
            // not taken.
            let known = !matches!(code, None | Some(ErrorCode::Unknown(_)));
            (if known && sent.sends == 1 { sent.rollback } else { Vec::new() }, refused)
        };
        // First take the seals back, then let the request go on: its caller
        // may send the next request at once, and that one should find the
        // session as it was.
        if !rollback.is_empty() {
            self.roll_back(rollback).await;
        }
        let ack = self.state().acks.remove(&reference);
        match ack {
            Some(ack) => {
                let _ = ack.send(Err(refused));
            }
            // Nothing waits for the relay's answer any more: the event was
            // accepted once and is refused now, after a new login.
            None => {
                if let Some(resolution) = self.withdraw(&reference, refused.cause, refused.why) {
                    self.finish(resolution).await;
                }
            }
        }
    }

    /// Tells a device, with a signed notice, that this workstation cannot
    /// use the session `envelope` names. At most one notice per device in
    /// ten minutes, so that envelopes somebody made up cannot be turned into
    /// a stream of signatures.
    fn send_session_broken(&self, device_id: &str, envelope: &[u8]) {
        // Only an envelope that is well formed and comes from the phone's
        // side names a session.
        let Ok(header) = EnvelopeHeader::parse(envelope) else { return };
        if header.direction != 1 || !latch_proto::ids::is_valid_id(device_id) {
            return;
        }
        let now = unix_ms();
        {
            let mut state = self.state();
            if !notice_allowed(state.notice_times.get(device_id).copied(), now) {
                return;
            }
            if state.notice_times.len() >= MAX_NOTICE_TIMES {
                // Entries old enough to allow a notice again say nothing.
                state.notice_times.retain(|_, sent| !notice_allowed(Some(*sent), now));
            }
            if state.notice_times.len() >= MAX_NOTICE_TIMES {
                return;
            }
            state.notice_times.insert(device_id.to_owned(), now);
        }
        let notice = sign_session_broken(
            &self.identity.key,
            Role::Workstation,
            &self.identity.workstation_id,
            device_id,
            header.session_id,
            now,
        );
        let session_id: String = header.session_id.iter().map(|b| format!("{b:02x}")).collect();
        self.log.warn("session.broken.sent", &[("device_id", json!(device_id)), ("session_id", json!(session_id))]);
        // Best effort: when the frame cannot be sent, the next unusable
        // envelope after ten minutes causes another.
        let _ = self.link.send(&WorkstationFrame::SessionBrokenSend { device_id: device_id.to_owned(), notice });
    }

    /// A device says that it cannot use its session. When the notice is
    /// genuine and about the session held now, the pairing is marked as
    /// broken, and nothing else happens: no key is deleted, nothing is
    /// revoked, no event ends. A notice that does not verify is ignored.
    async fn on_session_broken(&self, device_id: String, notice: SessionBrokenNotice) {
        let ids = [("device_id", json!(device_id))];
        let Some(device) = self.state().devices.get(&device_id).cloned() else {
            return self.log.warn("session.broken.ignored", &[ids[0].clone(), ("why", json!("no such device"))]);
        };
        let chain = device.chain.lock().await;
        if device.revoked.load(Ordering::SeqCst) {
            return;
        }
        // The device named by the relay's frame and the one in the signed
        // notice must be the same: the check compares the notice with the
        // session of the device the frame named.
        if let Err(e) = check_session_broken(&notice, &chain.session, &device.record.auth_key) {
            return self.log.warn("session.broken.ignored", &[ids[0].clone(), ("why", json!(e.to_string()))]);
        }
        let now = unix_ms();
        if device.broken_since.compare_exchange(0, now.max(1), Ordering::SeqCst, Ordering::SeqCst).is_err() {
            // Marked before. A second notice changes nothing.
            return;
        }
        let record = device.record_with(&chain.session);
        self.save("device", move |store| store.save_device(&record)).await;
        drop(chain);
        self.log.warn(
            "session.broken",
            &[
                ids[0].clone(),
                ("sent_at_unix_ms", json!(notice.sent_at_unix_ms)),
                ("label", json!(device.record.label)),
            ],
        );
    }

    async fn on_device_revoked(&self, device_id: String) {
        let now = unix_ms();
        let (was_ours, saved) = {
            let mut state = self.state();
            let before = state.pending_revokes.len();
            state.pending_revokes.retain(|d| *d != device_id);
            // Not asked for by us: the relay stops delivering to the device.
            // Its keys stay here until the user revokes it too.
            state.relay_knows.remove(&device_id);
            (state.pending_revokes.len() != before, state.saved(now))
        };
        self.log.info("relay.device_revoked", &[("device_id", json!(device_id)), ("asked_by_us", json!(was_ours))]);
        if was_ours {
            self.save("state", move |store| store.save_state(&saved)).await;
        }
    }

    /// Ends every waiting event, for when the daemon stops. The hooks get
    /// their answers and the relay is told.
    pub(crate) fn end_all(&self) {
        let ended = self.state().core.shutdown();
        for resolution in ended {
            // Nothing is sealed while the daemon stops: the relay is told
            // that the events are over, and the phones are not told how.
            self.settle_with(resolution, false);
        }
    }
}

/// The result of a command that was not carried out.
fn refused_command(command_id: String, reason: CommandRefusal) -> WorkstationMessage {
    let outcome = CommandOutcome::Refused;
    WorkstationMessage::CommandResult { command_id, outcome, reason: Some(reason), until_unix_ms: None }
}

/// The identifier of a command this version cannot read, such as one of a
/// kind it does not know, so that its phone can be told. `None` when the
/// message is no command or names itself badly.
fn unread_command(plaintext: &[u8]) -> Option<String> {
    let message: serde_json::Value = serde_json::from_slice(plaintext).ok()?;
    let is_command = message.get("type").and_then(serde_json::Value::as_str) == Some("command");
    let id = message.get("command").filter(|_| is_command)?.get("command_id")?.as_str()?;
    latch_proto::ids::is_valid_id(id).then(|| id.to_owned())
}

/// The agent as the phone sees it: names cut to a sane length.
fn shown_agent(agent: &AgentInfo) -> AgentInfo {
    AgentInfo {
        adapter: display::show_name(&agent.adapter),
        harness: display::show_name(&agent.harness),
        version: agent.version.as_deref().map(display::show_name),
        session_id: display::show_name(&agent.session_id),
        repo_name: agent.repo_name.as_deref().map(display::show_name),
        worktree: agent.worktree.as_deref().map(display::show_name),
        launched_by: agent.launched_by.as_deref().map(display::show_name),
        bypass_mode: agent.bypass_mode,
        agent_id: agent.agent_id.as_deref().map(display::show_name),
        agent_type: agent.agent_type.as_deref().map(display::show_name),
    }
}

#[cfg(test)]
mod tests {
    use latch_crypto::decision::SoftwareDecisionKey;
    use latch_proto::command::{Command, CommandKind};
    use latch_proto::decision::{DecisionKind, DecisionRef, UserPresence};

    use super::*;

    /// A runtime with one thread for blocking work. Every policy check and
    /// every write to disk needs that thread, one after the other, so a test
    /// that has it ([`Held`]) stops the daemon at that point.
    fn with_one_blocking_thread<T>(test: impl std::future::Future<Output = T>) -> T {
        let runtime =
            tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
        runtime.block_on(test)
    }

    /// Holds the blocking thread from the moment its turn comes until it is
    /// dropped.
    struct Held(#[allow(dead_code)] std::sync::mpsc::Sender<()>);

    impl Held {
        fn queue() -> Held {
            let (release, released) = std::sync::mpsc::channel::<()>();
            tokio::task::spawn_blocking(move || {
                let _ = released.recv();
            });
            Held(release)
        }
    }

    /// A daemon without a relay.
    async fn daemon(home: &Path) -> crate::Daemon {
        let mut settings = Settings::for_home(home);
        settings.label = Some("test".into());
        crate::Daemon::start(settings).await.unwrap()
    }

    fn agent() -> AgentInfo {
        serde_json::from_value(json!({"adapter": "test", "harness": "claude-code", "session_id": "s1"})).unwrap()
    }

    /// A call of `ls`, which the default policy allows.
    fn harmless_call() -> GateCall {
        GateCall {
            agent: agent(),
            action: ActionInput { tool: "Bash".into(), command: Some("ls -la".into()), args: None, cwd: None },
            capabilities: Capabilities { can_block: true, can_cancel: true, ..Capabilities::default() },
            diff: None,
            max_wait_ms: None,
            mode: GateMode::Decide,
            raiser: Raiser::default(),
        }
    }

    fn stop(engine: &Engine) {
        let session = SessionName::of("claude-code", "s1");
        engine.state().wishes.keep(session, "dev_1", true, Some(KILL_TEXT.into()), unix_ms());
    }

    fn records(home: &Path) -> Vec<(String, String, bool)> {
        let text = std::fs::read_to_string(home.join("decisions/decisions.jsonl")).unwrap();
        let lines = text.lines().map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap());
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
        lines.map(|l| (text(&l["verdict"]), text(&l["how"]), l["correction"] == true)).collect()
    }

    fn logged(home: &Path, name: &str) -> bool {
        std::fs::read_to_string(home.join("logs/latchd.log")).unwrap_or_default().contains(name)
    }

    async fn wait_for_log(home: &Path, name: &str) {
        for _ in 0..2_000 {
            if logged(home, name) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{name} was never logged");
    }

    /// A paired device, the phone's side of its session, and the key it
    /// signs with.
    fn pair(engine: &Engine) -> (Arc<Device>, Session, SoftwareDecisionKey) {
        let (mut record, session, phone) = crate::store::tests::paired("dev_1");
        let key = SoftwareDecisionKey::generate();
        record.decision_key = key.public_sec1();
        let device = Device::new(record, session);
        engine.state().devices.insert("dev_1".into(), device.clone());
        (device, phone, key)
    }

    /// The user takes a phone's rights away while something it sent waits
    /// for its session. The session is not used any more, and its file does
    /// not come back.
    #[test]
    fn an_envelope_that_waited_while_its_device_was_revoked_is_not_opened() {
        with_one_blocking_thread(async {
            let home = tempfile::tempdir().unwrap();
            let daemon = daemon(home.path()).await;
            let (device, mut phone, _) = pair(&daemon.engine);
            let envelope = phone.seal(b"{}").unwrap();

            let in_use = device.chain.lock().await;
            let open = tokio::spawn({
                let (engine, device) = (daemon.engine.clone(), device.clone());
                async move { engine.open_one(&device, &envelope).await }
            });
            tokio::task::yield_now().await;
            let revoke = tokio::spawn({
                let engine = daemon.engine.clone();
                async move { engine.revoke("dev_1").await }
            });
            tokio::task::yield_now().await;
            assert!(device.revoked.load(Ordering::SeqCst), "both wait for the session now");
            drop(in_use);
            assert!(matches!(open.await.unwrap(), Err(OpenFailed::ForGood)));
            assert!(matches!(revoke.await.unwrap(), Outcome::Ok));
            daemon.shutdown().await;
        });
    }

    /// The same between the opening of the envelope and the command in it.
    #[test]
    fn a_stop_of_a_device_that_was_just_revoked_is_not_carried_out() {
        with_one_blocking_thread(async {
            let home = tempfile::tempdir().unwrap();
            let daemon = daemon(home.path()).await;
            let (device, _, key) = pair(&daemon.engine);
            let now = unix_ms();
            let signed = key.sign_command(Command {
                command_id: "cmd_1".into(),
                workstation_id: daemon.engine.identity.workstation_id.clone(),
                device_id: "dev_1".into(),
                command: CommandKind::Stop,
                harness: "claude-code".into(),
                session_id: "s1".into(),
                issued_at_unix_ms: now,
                expires_at_unix_ms: now + 60_000,
                nonce: vec![7; 16],
                user_presence: UserPresence::DeviceUnlocked,
            });
            daemon.engine.revoke("dev_1").await;
            assert_eq!(daemon.engine.take_command(&device, &signed).await, Some(None));
            assert!(daemon.engine.state().wishes.records().is_empty());
            let outcome = daemon.engine.gate(harmless_call()).await;
            assert_eq!((outcome.verdict, outcome.stop_run), (Verdict::Allow, false));

            // Paired, the same command counts.
            daemon.engine.state().devices.insert("dev_1".into(), device.clone());
            assert_eq!(daemon.engine.take_command(&device, &signed).await, Some(None));
            let outcome = daemon.engine.gate(harmless_call()).await;
            assert_eq!((outcome.verdict, outcome.stop_run), (Verdict::Deny, true));
            daemon.shutdown().await;
        });
    }

    const DAY: u64 = latch_proto::card::CARD_STEP_MS;

    /// A device with a key for the card, paired at `T0`.
    fn pair_with_card(engine: &Engine) -> Arc<Device> {
        let (mut record, session, _) = crate::store::tests::paired("dev_1");
        let session = session.with_card_key([0x31; 32]);
        record.paired_at_unix_ms = T0;
        let device = Device::new(record, session);
        engine.state().devices.insert("dev_1".into(), device.clone());
        device
    }

    const T0: u64 = 1_000 * DAY;

    /// The step in use, the step in the file, and since when by the file.
    fn steps(engine: &Engine, device: &Device) -> (u32, u32, Option<u64>) {
        let (record, session) = engine.store.load_devices().unwrap().0.pop().expect("the file is there");
        let in_use = device.card_key().unwrap().key.step();
        (in_use, session.card_key().unwrap().step(), record.card_key_since_unix_ms)
    }

    #[tokio::test]
    async fn the_key_for_the_card_moves_once_a_day_and_never_back() {
        let home = tempfile::tempdir().unwrap();
        let daemon = daemon(home.path()).await;
        let engine = &daemon.engine;
        let device = pair_with_card(engine);
        engine.move_card_keys(T0 + DAY - 1).await;
        assert!(engine.store.load_devices().unwrap().0.is_empty(), "nothing was due, so nothing was written");
        engine.move_card_keys(T0 + DAY).await;
        assert_eq!(steps(engine, &device), (1, 1, Some(T0 + DAY)));
        engine.move_card_keys(T0 + 2 * DAY - 1).await;
        assert_eq!(steps(engine, &device), (1, 1, Some(T0 + DAY)));
        // A year ahead: one step. Then the clock is right again: no step, and
        // the day begins anew, or the key would stay for a year.
        let ahead = T0 + 365 * DAY;
        engine.move_card_keys(ahead).await;
        engine.move_card_keys(ahead + 1).await;
        assert_eq!(steps(engine, &device), (2, 2, Some(ahead)));
        let right = T0 + 3 * DAY;
        engine.move_card_keys(right).await;
        assert_eq!(steps(engine, &device), (2, 2, Some(right)));
        engine.move_card_keys(right + DAY - 1).await;
        assert_eq!(steps(engine, &device), (2, 2, Some(right)));
        engine.move_card_keys(right + DAY).await;
        assert_eq!(steps(engine, &device), (3, 3, Some(right + DAY)));

        // The next start goes on from the file.
        let (record, session) = engine.store.load_devices().unwrap().0.pop().unwrap();
        let again = Device::new(record, session);
        assert_eq!(again.card_key().unwrap().key.to_bytes(), device.card_key().unwrap().key.to_bytes());
        assert_eq!(again.card_key().unwrap().due(right + 2 * DAY - 1), KeyMove::Stay);
        // So does whatever else writes the file.
        assert!(engine.seal_one(&device, b"{}").await.is_some());
        assert_eq!(steps(engine, &device), (3, 3, Some(right + DAY)));
        daemon.shutdown().await;
    }

    /// A relay takes an update with a device in it twice for a broken one, and
    /// drops it whole. So a list that names one twice must not make one.
    #[tokio::test]
    async fn a_hostile_list_makes_an_update_with_each_phone_once() {
        let home = tempfile::tempdir().unwrap();
        let daemon = daemon(home.path()).await;
        let engine = &daemon.engine;
        pair_with_card(engine);
        let mut hostile = vec!["dev_1".to_owned(); 50_000];
        hostile.extend((0..50_000).map(|n| format!("dev_x{n}")));
        engine.on_link_event(LinkEvent::Frame(RelayFrame::LiveActivityWanted { device_ids: hostile })).await;
        let now = unix_ms();
        let update = {
            let mut state = engine.state();
            assert!(state.cards.wanted().len() <= latch_proto::card::CARD_DEVICES_MAX);
            state.runs.call(&agent(), None, now);
            let run = latch_proto::local::RunRef { turn_id: Some("t1".into()), followed: true };
            state.runs.report(&agent(), &run, &latch_proto::local::RunReport::TurnStarted, now);
            state.card_update(now)
        };
        assert_eq!(update.states.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["dev_1"]);
        daemon.shutdown().await;
    }

    /// What is sealed with a key that is not on disk could not be sealed
    /// again after a crash, and the phone would have moved on.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_key_for_the_card_that_is_not_on_disk_seals_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let daemon = daemon(home.path()).await;
        let engine = &daemon.engine;
        let device = pair_with_card(engine);
        assert!(engine.seal_one(&device, b"{}").await.is_some());
        let allow = |mode| std::fs::set_permissions(home.path().join("devices"), PermissionsExt::from_mode(mode));
        allow(0o500).unwrap();
        engine.move_card_keys(T0 + DAY).await;
        assert!(device.card_key().unwrap().again_at.is_some(), "it is tried again, and not every second");
        allow(0o700).unwrap();
        assert_eq!(steps(engine, &device), (0, 0, Some(T0)));
        engine.move_card_keys(T0 + DAY).await;
        assert_eq!(steps(engine, &device), (0, 0, Some(T0)));
        device.card_key().unwrap().again_at = None;
        engine.move_card_keys(T0 + DAY + 1).await;
        assert_eq!(steps(engine, &device), (1, 1, Some(T0 + DAY + 1)));
        daemon.shutdown().await;
    }

    /// A seal that the relay refused is taken back with the session as it was
    /// before it. The key for the card must not come back with it.
    #[tokio::test]
    async fn a_seal_that_is_taken_back_does_not_bring_back_the_card_key_of_yesterday() {
        let home = tempfile::tempdir().unwrap();
        let daemon = daemon(home.path()).await;
        let engine = &daemon.engine;
        let device = pair_with_card(engine);
        let (_, rollback) = engine.seal_one(&device, b"{}").await.unwrap();
        engine.move_card_keys(T0 + DAY).await;
        engine.roll_back(vec![rollback]).await;
        assert_eq!(steps(engine, &device), (1, 1, Some(T0 + DAY)));
        // The other way round the seal is taken back, and the key stays.
        let (_, rollback) = engine.seal_one(&device, b"{}").await.unwrap();
        engine.roll_back(vec![rollback]).await;
        assert_eq!(steps(engine, &device), (1, 1, Some(T0 + DAY)));

        // A revoked device's file does not come back, and a session in use is
        // left alone.
        let in_use = device.chain.lock().await;
        engine.move_card_keys(T0 + 2 * DAY).await;
        drop(in_use);
        assert_eq!(steps(engine, &device), (1, 1, Some(T0 + DAY)));
        engine.revoke("dev_1").await;
        engine.move_card_key(&device, T0 + 2 * DAY).await;
        assert!(engine.store.load_devices().unwrap().0.is_empty());
        daemon.shutdown().await;
    }

    #[test]
    fn a_stop_that_waits_is_found_before_anything_is_judged() {
        with_one_blocking_thread(async {
            let home = tempfile::tempdir().unwrap();
            let daemon = daemon(home.path()).await;
            stop(&daemon.engine);
            let outcome = daemon.engine.gate(harmless_call()).await;
            assert_eq!((outcome.verdict, outcome.stop_run), (Verdict::Deny, true));
            assert_eq!(records(home.path()), [("deny".into(), "stopped".into(), false)]);
            daemon.shutdown().await;
            assert!(!logged(home.path(), "gate.policy"), "the call was judged");
        });
    }

    #[test]
    fn a_stop_that_comes_while_a_call_is_judged_is_its_answer_and_its_record() {
        with_one_blocking_thread(async {
            let home = tempfile::tempdir().unwrap();
            let daemon = daemon(home.path()).await;
            let judging = Held::queue();
            let gate = tokio::spawn({
                let engine = daemon.engine.clone();
                async move { engine.gate(harmless_call()).await }
            });
            // The call runs until it waits for its policy check.
            tokio::task::yield_now().await;
            stop(&daemon.engine);
            drop(judging);
            let outcome = gate.await.unwrap();
            assert_eq!((outcome.verdict, outcome.stop_run), (Verdict::Deny, true));
            assert_eq!(records(home.path()), [("deny".into(), "stopped".into(), false)]);
            daemon.shutdown().await;
            assert!(logged(home.path(), "gate.policy"), "the stop came before the call was judged");
        });
    }

    #[test]
    fn a_stop_that_comes_while_the_record_is_written_is_the_answer_too() {
        with_one_blocking_thread(async {
            let home = tempfile::tempdir().unwrap();
            let daemon = daemon(home.path()).await;
            let judging = Held::queue();
            let gate = tokio::spawn({
                let engine = daemon.engine.clone();
                async move { engine.gate(harmless_call()).await }
            });
            tokio::task::yield_now().await;
            // Its turn comes after the policy check, and the record's line
            // comes after it.
            let writing = Held::queue();
            drop(judging);
            // With one thread for everything else, nothing runs between this
            // line of the log and the wait for the record.
            wait_for_log(home.path(), "gate.policy").await;
            stop(&daemon.engine);
            assert!(!gate.is_finished());
            drop(writing);
            let outcome = gate.await.unwrap();
            assert_eq!((outcome.verdict, outcome.decided_by), (Verdict::Deny, DecidedBy::Phone));
            assert!(outcome.stop_run);
            // The record says what was the answer in the end.
            let lines = [("allow".into(), "policy".into(), false), ("deny".into(), "stopped".into(), true)];
            assert_eq!(records(home.path()), lines);
            daemon.shutdown().await;
        });
    }

    #[test]
    fn a_stop_that_came_before_a_call_waits_for_a_phone_ends_it_there() {
        with_one_blocking_thread(async {
            let home = tempfile::tempdir().unwrap();
            let daemon = daemon(home.path()).await;
            let engine = &daemon.engine;
            let asker = Asker { session: SessionName::of("claude-code", "s1"), obeys: true, ends_run: true };
            let start = || {
                let event: Event =
                    serde_json::from_str(include_str!("../../../docs/protocol/examples/events/approval-request.json"))
                        .unwrap();
                let pending = Pending {
                    event,
                    held_action: None,
                    devices: vec!["dev_1".into()],
                    context: Context::default(),
                    has_waiter: true,
                    on_timeout: OnTimeout::CallerLimit,
                    raiser: Raiser::default(),
                };
                let policy = Arc::new(Policy::new(PolicyConfig::default()));
                let waiter = Waiter { answer: oneshot::channel().0, policy, context: Context::default() };
                engine.start_waiting(pending, waiter, oneshot::channel().0, &asker, &mut Entry::unread())
            };
            stop(engine);
            assert!(matches!(start(), Err(NotWaiting::Stopped(outcome)) if outcome.stop_run));
            assert_eq!(engine.state().core.len(), 0, "no phone is asked for a run that was stopped");
            // The stop was given. The next call waits.
            assert!(start().is_ok());
            assert_eq!(engine.state().core.len(), 1);
            daemon.shutdown().await;
        });
    }

    /// What a phone gave works only as long as the phone is paired. A
    /// decision can be checked a moment before its device is revoked, and
    /// carried out a moment after.
    #[test]
    fn a_decision_of_a_device_that_was_just_revoked_leaves_nothing_behind() {
        with_one_blocking_thread(async {
            let home = tempfile::tempdir().unwrap();
            let daemon = daemon(home.path()).await;
            let engine = &daemon.engine;
            let session = SessionName::of("claude-code", "s1");
            let grant = PatternGrant { pattern: "npm test".into(), ttl_seconds: 600, scope: GrantScope::Session };
            let context = Context { harness: "claude-code".into(), session_id: "s1".into(), ..Context::default() };
            let decided = |decision| Resolution {
                event_id: "evt_1".into(),
                outcome: GateOutcome::new(Verdict::Allow, DecidedBy::Phone),
                ending: Ending::Decision {
                    device_id: "dev_gone".into(),
                    about: DecisionRef { decision, nonce: vec![1; 16] },
                },
                had_waiter: false,
                devices: Vec::new(),
                grant: None,
                directive: None,
                stops: None,
            };
            let similar = Some((grant, context, RiskLevel::Medium));
            engine.finish(Resolution { grant: similar, ..decided(DecisionKind::ApprovePattern) }).await;
            let directive =
                Directive { session, device_id: "dev_gone".into(), stop_run: true, reason: Some("stop".into()) };
            engine.finish(Resolution { directive: Some(directive), ..decided(DecisionKind::Kill) }).await;
            assert_eq!(engine.state().grant_records, []);
            assert_eq!(engine.state().wishes.records(), []);
            daemon.shutdown().await;
        });
    }

    #[tokio::test]
    async fn after_a_login_many_kept_frames_go_out_little_by_little() {
        assert_eq!(wait_after_login(0), None);
        assert_eq!(wait_after_login(KEPT_FRAMES_AT_LOGIN - 1), None);
        assert_eq!(wait_after_login(KEPT_FRAMES_AT_LOGIN), Some(Duration::from_millis(40)));

        let home = tempfile::tempdir().unwrap();
        let daemon = daemon(home.path()).await;
        let engine = daemon.engine.clone();
        let keep_until_unix_ms = unix_ms() + 600_000;
        for n in 0..300 {
            let event_id = format!("evt_{n:03}");
            let frame = WorkstationFrame::EventResolved { event_id: event_id.clone(), deliveries: Vec::new() };
            let kept = Resolved { frame, keep_until_unix_ms, put_off: 0, retry_at: None };
            engine.state().resolved.insert(event_id, kept);
        }
        let quota = Quota { pushes_used: 0, pushes_limit: None, period_ends_unix_ms: u64::MAX };
        let features = [FEATURE_RESULTS, FEATURE_MESSAGES].map(str::to_owned).to_vec();
        let welcome =
            Welcome { tier: "t".into(), quota, devices: vec![], features, backlog: 0, server_time_unix_ms: unix_ms() };
        let login = Instant::now();
        engine.on_connected(welcome);
        let waits: Vec<Duration> =
            engine.state().resolved.values().filter_map(|kept| Some(kept.retry_at? - login)).collect();
        assert_eq!(waits.len(), 300 - KEPT_FRAMES_AT_LOGIN, "the first hundred went out at once");
        assert!(waits.is_sorted());
        for second in 0..8 {
            let (from, to) = (Duration::from_secs(second), Duration::from_secs(second + 1));
            let due = waits.iter().filter(|wait| (from..to).contains(*wait)).count();
            assert!(due <= KEPT_FRAMES_PER_SECOND as usize, "{due} in second {second}");
        }
        daemon.shutdown().await;
    }

    #[test]
    fn the_difference_of_two_clocks_is_rounded() {
        let ours = 1_800_000_000_000;
        assert_eq!(seconds_ahead(ours + 3_600_000, ours + 1), 3600, "an answer that took a millisecond");
        assert_eq!(seconds_ahead(ours + 3_600_000, ours), 3600);
        assert_eq!(seconds_ahead(ours, ours + 3_600_400), -3600);
        assert_eq!(seconds_ahead(ours, ours), 0);
        assert_eq!(seconds_ahead(u64::MAX, 0), (u64::MAX / 1000) as i64);
    }

    #[test]
    fn many_devices_leave_less_room_for_each_copy() {
        // One copy may use the whole envelope.
        assert!(payload_limit(1) > latch_crypto::session::MAX_PAYLOAD);
        // Sixteen copies must fit in one frame together.
        let limit = payload_limit(MAX_DEVICES);
        assert!(limit > 16 * 1024, "{limit}");
        let sealed = limit + 1024;
        assert!(MAX_DEVICES * (sealed * 4 / 3 + 200) < MAX_FRAME_BYTES);
    }

    #[test]
    fn the_shorter_limit_ends_the_wait() {
        use latch_policy::TimeoutAction;
        let general = General { approval_timeout_min: 2, ..General::default() };
        let approval = Duration::from_secs(120);
        // No limit from the caller: the user's timeout, and its action.
        assert_eq!(wait_plan(None, &general), (approval, OnTimeout::Approval(TimeoutAction::Deny)));
        // The caller gives up first: a little before its limit.
        assert_eq!(wait_plan(Some(60_000), &general), (Duration::from_secs(59), OnTimeout::CallerLimit));
        assert_eq!(wait_plan(Some(1_000), &general), (Duration::from_millis(950), OnTimeout::CallerLimit));
        assert_eq!(wait_plan(Some(100), &general), (Duration::from_millis(80), OnTimeout::CallerLimit));
        assert_eq!(wait_plan(Some(0), &general), (Duration::ZERO, OnTimeout::CallerLimit));
        // The user's timeout comes first.
        assert_eq!(wait_plan(Some(600_000), &general), (approval, OnTimeout::Approval(TimeoutAction::Deny)));
        let fallback = General { default_timeout_action: TimeoutAction::FallbackLocal, ..general };
        assert_eq!(wait_plan(Some(u64::MAX), &fallback), (approval, OnTimeout::Approval(TimeoutAction::FallbackLocal)));
    }

    #[test]
    fn the_repository_root_is_where_dot_git_is() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        let deep = root.join("a/b/c");
        std::fs::create_dir_all(&deep).unwrap();
        assert_eq!(repository_root(&deep), None);
        std::fs::create_dir(root.join(".git")).unwrap();
        assert_eq!(repository_root(&deep), Some(root.clone()));
        assert_eq!(repository_root(&root), Some(root));
        assert_eq!(repository_root(Path::new("relative/path")), None);
    }

    #[test]
    fn decisions_wait_until_everything_that_was_announced_is_in() {
        let decision = |event_id: &str| IncomingDecision {
            event_id: event_id.into(),
            device_id: "dev_1".into(),
            seq: Some(1),
            ciphertext: Vec::new(),
        };
        let names = |due: Due| match due {
            Due::Apply(decisions) => decisions.into_iter().map(|d| d.event_id).collect::<Vec<_>>(),
            Due::Incomplete(_) => panic!("refused before the limit"),
        };
        let mut state =
            State::new(Vec::new(), &DaemonState::default(), Vec::new(), Vec::new(), Cards::default(), 1_000);
        // Nothing announced: looked at when it comes.
        assert_eq!(names(state.arrived(Some(decision("evt_0")))), ["evt_0"]);

        state.backlog_begins(3);
        let waiting = state.backlog.as_ref().unwrap().over.subscribe();
        assert!(names(state.arrived(Some(decision("evt_1")))).is_empty());
        // A message is counted too. It was handled before.
        assert!(names(state.arrived(None)).is_empty());
        assert!(waiting.has_changed().is_ok(), "a request goes on waiting");
        assert_eq!(names(state.arrived(Some(decision("evt_2")))), ["evt_1", "evt_2"]);
        assert!(waiting.has_changed().is_err(), "the wait is over with the last frame");
        assert_eq!(names(state.arrived(Some(decision("evt_3")))), ["evt_3"]);
    }

    /// The daemon cannot tell a relay that is slow from one that announced
    /// too much. It never carries a held decision out before the rest is
    /// here, and after a time it refuses it.
    #[test]
    fn a_backlog_that_does_not_end_is_given_up_and_its_decisions_are_refused() {
        let decision = |seq: u64| {
            let (event_id, device_id) = (format!("evt_{seq}"), "dev_1".to_owned());
            Some(IncomingDecision { event_id, device_id, seq: Some(seq), ciphertext: Vec::new() })
        };
        let settings = Settings::for_home(Path::new("unused"));
        let patience = settings.backlog_patience;
        let ago = |time: Duration| Instant::now().checked_sub(time).expect("the computer runs for longer than this");
        let mut state =
            State::new(Vec::new(), &DaemonState::default(), Vec::new(), Vec::new(), Cards::default(), 1_000);
        // Three connections on which the relay goes quiet half way.
        for round in 1..=3 {
            state.backlog_begins(3);
            assert!(matches!(state.arrived(decision(round)), Due::Apply(due) if due.is_empty()));
            assert!(matches!(state.check_backlog(patience), BacklogStep::Nothing), "the relay gets its time");
            let backlog = state.backlog.as_mut().unwrap();
            (backlog.began, backlog.last_frame) = (ago(patience), ago(patience));
            assert!(matches!(state.check_backlog(patience), BacklogStep::StartOver));
            // The connection is asked for once, and until it is down a
            // decision is still held: the missing frame can be a stop.
            assert!(matches!(state.check_backlog(patience), BacklogStep::Nothing));
            assert!(matches!(state.arrived(decision(10 + round)), Due::Apply(due) if due.is_empty()));
            assert!(state.relay_problems(&settings).is_empty());
            state.backlog_lost();
        }
        // The fourth reaches the limit.
        state.backlog_begins(4);
        assert!(matches!(state.arrived(decision(4)), Due::Apply(due) if due.is_empty()));
        let backlog = state.backlog.as_mut().unwrap();
        (backlog.began, backlog.last_frame) = (ago(patience), ago(patience));
        assert!(matches!(state.check_backlog(patience), BacklogStep::GiveUp(held) if held.len() == 1));
        assert_eq!(state.relay_problems(&settings), [RelayProblem::BacklogUnfinished]);
        assert!(matches!(state.arrived(decision(5)), Due::Incomplete(due) if due.len() == 1));
        // Also when nothing is connected the user can see it.
        state.backlog_lost();
        assert_eq!(state.relay_problems(&settings), [RelayProblem::BacklogUnfinished]);

        // The next connection is held and not refused at once. This time
        // everything comes, and all is well.
        state.backlog_begins(2);
        assert!(matches!(state.arrived(decision(6)), Due::Apply(due) if due.is_empty()));
        assert!(matches!(state.arrived(None), Due::Apply(due) if due.len() == 1));
        assert!(state.relay_problems(&settings).is_empty());

        // A relay that sends a frame now and then does not go on for ever.
        state.backlog_begins(1000);
        state.backlog.as_mut().unwrap().began = ago(patience * BACKLOG_ROUNDS);
        assert!(matches!(state.arrived(decision(7)), Due::Apply(due) if due.is_empty()));
        assert!(matches!(state.check_backlog(patience), BacklogStep::GiveUp(held) if held.len() == 1));
    }

    #[test]
    fn stored_grants_come_back_and_expired_ones_do_not() {
        let record = |pattern: &str, created: u64, ttl: u32| GrantRecord {
            grant: PatternGrant { pattern: pattern.into(), ttl_seconds: ttl, scope: GrantScope::Session },
            harness: "claude-code".into(),
            session_id: "s1".into(),
            repository_root: None,
            created_at_unix_ms: created,
            origin_risk: RiskLevel::Low,
            device_id: None,
            not_for: Vec::new(),
        };
        let records = vec![record("npm test", 2_000, 60), record("cargo test", 1_000, 1), record("", 1_500, 60)];
        // A grant of a device that is not paired does not come back.
        let stranger = GrantRecord { device_id: Some("dev_gone".into()), ..record("make", 2_500, 60) };
        let records = [records, vec![stranger]].concat();
        let state = State::new(Vec::new(), &DaemonState::default(), records, Vec::new(), Cards::default(), 10_000);
        assert_eq!(state.grant_records.len(), 1);
        assert_eq!(state.grant_records[0].grant.pattern, "npm test");
        let context = Context {
            harness: "claude-code".into(),
            session_id: "s1".into(),
            now_unix_ms: 10_000,
            ..Context::default()
        };
        let grants = state.grants_for(&SessionName::of("claude-code", "s1"), 10_000);
        let live: Vec<_> = grants.active(&context).map(|g| g.pattern().as_str().to_owned()).collect();
        assert_eq!(live, ["npm test"]);
        // The risk it was given for comes back with it.
        assert_eq!(grants.active(&context).next().unwrap().max_risk(), &RiskLevel::Low);
        let other_session = Context { session_id: "s2".into(), ..context };
        let grants = state.grants_for(&SessionName::of("claude-code", "s2"), 10_000);
        assert_eq!(grants.active(&other_session).count(), 0);
    }

    #[test]
    fn the_grants_of_a_device_end_with_it_and_so_do_grants_of_no_known_device() {
        let record = |pattern: &str, device: Option<&str>| GrantRecord {
            grant: PatternGrant { pattern: pattern.into(), ttl_seconds: 600, scope: GrantScope::Session },
            harness: "claude-code".into(),
            session_id: "s1".into(),
            repository_root: None,
            created_at_unix_ms: 1_000,
            origin_risk: RiskLevel::Medium,
            device_id: device.map(str::to_owned),
            not_for: Vec::new(),
        };
        let context = Context {
            harness: "claude-code".into(),
            session_id: "s1".into(),
            now_unix_ms: 2_000,
            ..Context::default()
        };
        let live = |state: &State| {
            let grants = state.grants_for(&SessionName::of("claude-code", "s1"), 2_000);
            let mut live: Vec<_> = grants.active(&context).map(|g| g.pattern().as_str().to_owned()).collect();
            live.sort();
            live
        };
        let mut state =
            State::new(Vec::new(), &DaemonState::default(), Vec::new(), Vec::new(), Cards::default(), 2_000);
        state.grant_records = vec![
            record("npm test", Some("dev_a")),
            record("cargo test", Some("dev_b")),
            record("make check", Some("dev_a")),
            record("go test", None),
        ];
        assert_eq!(live(&state), ["cargo test", "go test", "make check", "npm test"]);

        // A device that gave nothing, while every giver is known: no change.
        let mut known =
            State::new(Vec::new(), &DaemonState::default(), Vec::new(), Vec::new(), Cards::default(), 2_000);
        known.grant_records = vec![record("cargo test", Some("dev_b"))];
        assert_eq!(known.end_grants_of("dev_c", 2_000), 0);
        assert_eq!((known.grant_records.len(), known.grants_version), (1, 0));

        // `dev_a` goes: its two grants end, and the one nobody can place.
        assert_eq!(state.end_grants_of("dev_a", 2_000), 3);
        assert_eq!(state.grant_records, [record("cargo test", Some("dev_b"))]);
        assert_eq!(live(&state), ["cargo test"]);
        assert_eq!(state.end_grants_of("dev_a", 2_000), 0);
        assert_eq!(state.grants_version, 1, "one change to be saved");
    }

    #[test]
    fn a_stop_ends_what_was_allowed_for_its_session() {
        let record = |pattern: &str, session_id: &str, scope: GrantScope| GrantRecord {
            grant: PatternGrant { pattern: pattern.into(), ttl_seconds: 600, scope },
            harness: "claude-code".into(),
            session_id: session_id.into(),
            repository_root: Some("/work/repo".into()),
            created_at_unix_ms: 1_000,
            origin_risk: RiskLevel::Medium,
            device_id: Some("dev_a".into()),
            not_for: Vec::new(),
        };
        let live = |state: &State, session_id: &str| {
            let context = Context {
                harness: "claude-code".into(),
                session_id: session_id.into(),
                repository_root: Some("/work/repo".into()),
                now_unix_ms: 2_000,
                ..Context::default()
            };
            let grants = state.grants_for(&SessionName::of("claude-code", session_id), 2_000);
            let mut live: Vec<_> = grants.active(&context).map(|g| g.pattern().as_str().to_owned()).collect();
            live.sort();
            live
        };
        let mut state =
            State::new(Vec::new(), &DaemonState::default(), Vec::new(), Vec::new(), Cards::default(), 2_000);
        state.grant_records = vec![
            record("npm test", "s1", GrantScope::Session),
            record("cargo test", "s1", GrantScope::Repository),
            record("make check", "s2", GrantScope::Session),
            record("go test", "s2", GrantScope::Repository),
        ];
        assert_eq!(live(&state, "s1"), ["cargo test", "go test", "npm test"]);
        assert_eq!(live(&state, "s2"), ["cargo test", "go test", "make check"]);

        let stopped = SessionName::of("claude-code", "s1");
        assert_eq!(state.end_grants_for(&stopped, 2_000), 3);
        assert_eq!(live(&state, "s1"), Vec::<String>::new(), "nothing that was allowed before the stop counts");
        // What a phone allowed in the other session goes on there.
        assert_eq!(live(&state, "s2"), ["go test", "make check"]);
        assert_eq!(state.end_grants_for(&stopped, 2_000), 0, "once");
        // The user starts the session again and allows something: that
        // counts.
        state.change_grants(2_000, |records| records.push(record("npm run lint", "s1", GrantScope::Session)));
        assert_eq!(live(&state, "s1"), ["npm run lint"]);
        assert_eq!(state.grants_version, 2);
    }
}
