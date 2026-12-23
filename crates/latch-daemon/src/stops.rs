//! What phones asked for whole agent sessions, as plain code: no sockets, no
//! files, no clock.
//!
//! A phone can ask something of a session in two ways. It sends a stop
//! command at any time, or it answers a loop notice with "stop", "pause" or
//! some words. Both become a [`Wish`]: something the session's next request
//! is answered with.
//!
//! ```text
//!            a request of the session            HOLD_MS later
//!   Kept ─────────────────────────────▶ Given ─────────────────▶ forgotten
//!     │
//!     └── KEEP_MS later, nothing was asked ────────────────────▶ forgotten
//! ```
//!
//! A stop command that finds a request of the session waiting starts as
//! `Given`. For [`HOLD_MS`] after it was given, every further request of the
//! session gets it too: agents ask for several calls at once, and all of
//! them belong to the run that was stopped. The answer to a loop notice is
//! given once.
//!
//! A wish belongs to the device that made it and ends when that device is
//! revoked. Wishes are written to disk ([`crate::store::Store::save_wishes`])
//! before the relay is told that the daemon is done with the message that
//! brought them, so a crash loses no stop.
//!
//! The record of a stop command stays for as long as the command could still
//! be delivered again, so that it is carried out once, and until the relay
//! holds the result for the phone.

use latch_proto::command::{CommandOutcome, SignedCommand};
use latch_proto::phone::WorkstationMessage;
use serde::{Deserialize, Serialize};

use crate::display::show_name;

/// How long a wish waits for the session's next request: one hour. After
/// that the run has most likely ended.
pub const KEEP_MS: u64 = 60 * 60 * 1000;
/// For how long after a stop command was given every further request of the
/// session gets it too: half a minute.
pub const HOLD_MS: u64 = 30 * 1000;
/// How long the daemon goes on trying to tell a phone what became of its
/// command, after the command's own time is over.
const TELL_MS: u64 = 60 * 60 * 1000;
/// Most wishes kept.
const MAX_WISHES: usize = 256;

/// One agent session, by the names the phone was shown.
///
/// A phone knows a session only by what an event said, and an event cuts
/// long names. So a session is compared by its shown names everywhere. Two
/// sessions whose names are equal after the cut are stopped together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionName {
    /// The shown name of the harness.
    pub harness: String,
    /// The shown session identifier.
    pub session_id: String,
}

impl SessionName {
    /// The name of the session a harness gave.
    pub fn of(harness: &str, session_id: &str) -> SessionName {
        SessionName { harness: show_name(harness), session_id: show_name(session_id) }
    }
}

/// Where a wish is in its life. The one place that says so: what a phone is
/// told about its command is worked out from this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum Stage {
    /// It waits for the session's next request.
    Kept {
        /// When it stops waiting.
        until_unix_ms: u64,
    },
    /// A request of the session was answered with it.
    Given {
        /// When the first request got it.
        at_unix_ms: u64,
        /// The harness can end the run, and was told to.
        ends_run: bool,
    },
}

/// The command a wish came with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRecord {
    /// The phone's identifier of the command.
    pub command_id: String,
    /// The last moment at which the command could be delivered again and
    /// still count.
    pub counts_until_unix_ms: u64,
    /// The relay holds the result of the present stage for the phone.
    pub told: bool,
}

/// Something a phone asked for a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wish {
    /// The session.
    pub session: SessionName,
    /// The device that asked. The wish ends with its pairing.
    pub device_id: String,
    /// The run should end, not only one action.
    pub stop_run: bool,
    /// Text for the agent.
    pub reason: Option<String>,
    /// Where the wish is in its life.
    #[serde(flatten)]
    pub stage: Stage,
    /// The command it came with. `None` for the answer to a loop notice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<CommandRecord>,
}

impl Wish {
    /// Whether a request that arrives now is answered with this wish.
    fn applies(&self, now_unix_ms: u64) -> bool {
        now_unix_ms < self.applies_until()
    }

    fn applies_until(&self) -> u64 {
        match self.stage {
            Stage::Kept { until_unix_ms } => until_unix_ms,
            Stage::Given { at_unix_ms, .. } if self.command.is_some() => at_unix_ms.saturating_add(HOLD_MS),
            Stage::Given { at_unix_ms, .. } => at_unix_ms,
        }
    }

    /// Whether nothing needs this wish any more.
    fn is_done(&self, now_unix_ms: u64) -> bool {
        if self.applies(now_unix_ms) {
            return false;
        }
        let Some(command) = &self.command else { return true };
        let needed_until = self.applies_until().max(command.counts_until_unix_ms);
        now_unix_ms > if command.told { needed_until } else { needed_until.saturating_add(TELL_MS) }
    }

    /// What the phone is told about its command, as things are now.
    pub fn result(&self) -> Option<WorkstationMessage> {
        let command = self.command.as_ref()?;
        let (outcome, until_unix_ms) = match self.stage {
            Stage::Kept { until_unix_ms } => (CommandOutcome::Kept, Some(until_unix_ms)),
            Stage::Given { ends_run: true, .. } => (CommandOutcome::Stopped, None),
            Stage::Given { ends_run: false, .. } => (CommandOutcome::Told, None),
        };
        let command_id = command.command_id.clone();
        Some(WorkstationMessage::CommandResult { command_id, outcome, reason: None, until_unix_ms })
    }
}

/// What a request is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    /// The device that asked for it.
    pub device_id: String,
    /// The run should end.
    pub stop_run: bool,
    /// Text for the agent.
    pub reason: Option<String>,
    /// A wish changed its stage: it has to be written down, and its phone
    /// told.
    pub changed: bool,
}

/// Every wish the daemon holds.
#[derive(Debug, Default)]
pub struct Wishes(Vec<Wish>);

impl Wishes {
    /// The wishes from disk that still count: a wish of a device that is no
    /// longer paired does not.
    pub fn restore(saved: Vec<Wish>, is_paired: impl Fn(&str) -> bool, now_unix_ms: u64) -> Wishes {
        let mut wishes = Wishes(saved.into_iter().filter(|wish| is_paired(&wish.device_id)).collect());
        wishes.forget_done(now_unix_ms);
        wishes
    }

    /// A copy of everything, to be written to disk.
    pub fn records(&self) -> Vec<Wish> {
        self.0.clone()
    }

    /// Drops what nothing needs any more. Returns whether something went.
    pub fn forget_done(&mut self, now_unix_ms: u64) -> bool {
        let before = self.0.len();
        self.0.retain(|wish| !wish.is_done(now_unix_ms));
        self.0.len() != before
    }

    fn push(&mut self, wish: Wish, now_unix_ms: u64) {
        self.forget_done(now_unix_ms);
        if self.0.len() >= MAX_WISHES {
            // The table is full of wishes that still count, which no user
            // makes by hand. The oldest goes.
            self.0.remove(0);
        }
        self.0.push(wish);
    }

    /// Keeps what a phone asked for a session when it answered a notice
    /// nobody waits on.
    pub fn keep(
        &mut self,
        session: SessionName,
        device_id: &str,
        stop_run: bool,
        reason: Option<String>,
        now_unix_ms: u64,
    ) {
        let stage = Stage::Kept { until_unix_ms: now_unix_ms.saturating_add(KEEP_MS) };
        self.push(
            Wish { session, device_id: device_id.to_owned(), stop_run, reason, stage, command: None },
            now_unix_ms,
        );
    }

    /// Takes a stop command that passed every check. `given` says whether a
    /// request of the session was waiting and was answered with the stop
    /// just now, and if so, whether its harness can end the run.
    pub fn take_stop(&mut self, signed: &SignedCommand, reason: String, given: Option<bool>, now_unix_ms: u64) {
        let command = &signed.command;
        let stage = match given {
            Some(ends_run) => Stage::Given { at_unix_ms: now_unix_ms, ends_run },
            None => Stage::Kept { until_unix_ms: now_unix_ms.saturating_add(KEEP_MS) },
        };
        let wish = Wish {
            // The command names the session as an event showed it.
            session: SessionName { harness: command.harness.clone(), session_id: command.session_id.clone() },
            device_id: command.device_id.clone(),
            stop_run: true,
            reason: Some(reason),
            stage,
            command: Some(CommandRecord {
                command_id: command.command_id.clone(),
                counts_until_unix_ms: command.counts_until_unix_ms(),
                told: false,
            }),
        };
        self.push(wish, now_unix_ms);
    }

    /// The wish that came with a command, when the command was carried out
    /// before.
    pub fn of_command(&self, device_id: &str, command_id: &str) -> Option<&Wish> {
        self.0.iter().find(|wish| {
            wish.device_id == device_id && wish.command.as_ref().is_some_and(|command| command.command_id == command_id)
        })
    }

    /// What a request of `session` that arrives now is answered with, if a
    /// phone asked for something. `ends_run` says whether the caller can end
    /// the run.
    ///
    /// Everything that is kept for the session counts as given from here on.
    /// When there is more than one wish, a stop comes before words for the
    /// agent, and the newest before older ones.
    pub fn for_request(&mut self, session: &SessionName, ends_run: bool, now_unix_ms: u64) -> Option<Given> {
        let mut answer: Option<Given> = None;
        let mut changed = false;
        for wish in self.0.iter_mut().filter(|wish| wish.session == *session && wish.applies(now_unix_ms)) {
            if answer.as_ref().is_none_or(|earlier| wish.stop_run || !earlier.stop_run) {
                answer = Some(Given {
                    device_id: wish.device_id.clone(),
                    stop_run: wish.stop_run,
                    reason: wish.reason.clone(),
                    changed: false,
                });
            }
            if matches!(wish.stage, Stage::Kept { .. }) {
                wish.stage = Stage::Given { at_unix_ms: now_unix_ms, ends_run };
                if let Some(command) = &mut wish.command {
                    command.told = false;
                }
                changed = true;
            }
        }
        answer.map(|answer| Given { changed, ..answer })
    }

    /// The commands whose phone has not been told the present state:
    /// device, command and result.
    pub fn untold(&self) -> Vec<(String, String, WorkstationMessage)> {
        self.0
            .iter()
            .filter_map(|wish| {
                let command = wish.command.as_ref().filter(|command| !command.told)?;
                Some((wish.device_id.clone(), command.command_id.clone(), wish.result()?))
            })
            .collect()
    }

    /// The relay holds `result` for the phone. Counts only when it still is
    /// the present state. Returns whether something changed.
    pub fn set_told(&mut self, device_id: &str, command_id: &str, result: &WorkstationMessage) -> bool {
        for wish in &mut self.0 {
            if wish.device_id != device_id || wish.result().as_ref() != Some(result) {
                continue;
            }
            if let Some(command) = wish.command.as_mut().filter(|c| c.command_id == command_id && !c.told) {
                command.told = true;
                return true;
            }
        }
        false
    }

    /// Ends every wish of a device. Returns whether there was one.
    pub fn drop_device(&mut self, device_id: &str) -> bool {
        let before = self.0.len();
        self.0.retain(|wish| wish.device_id != device_id);
        self.0.len() != before
    }
}

#[cfg(test)]
mod tests {
    use latch_proto::command::{Command, CommandKind, MAX_COMMAND_LIFETIME_MS};
    use latch_proto::decision::{DecisionSignature, SignatureAlg, UserPresence};
    use latch_proto::phone::MAX_CLOCK_SKEW_MS;

    use super::*;

    const T0: u64 = 1_800_000_000_000;

    fn stop(command_id: &str, device_id: &str, session_id: &str) -> SignedCommand {
        SignedCommand {
            command: Command {
                command_id: command_id.into(),
                workstation_id: "wks_1".into(),
                device_id: device_id.into(),
                command: CommandKind::Stop,
                harness: "claude-code".into(),
                session_id: session_id.into(),
                issued_at_unix_ms: T0,
                expires_at_unix_ms: T0 + MAX_COMMAND_LIFETIME_MS,
                nonce: vec![1; 16],
                user_presence: UserPresence::DeviceUnlocked,
            },
            signature: DecisionSignature { alg: SignatureAlg::Es256, sig: Vec::new() },
        }
    }

    fn session(id: &str) -> SessionName {
        SessionName::of("claude-code", id)
    }

    fn outcome(wishes: &Wishes, device_id: &str, command_id: &str) -> CommandOutcome {
        match wishes.of_command(device_id, command_id).and_then(Wish::result) {
            Some(WorkstationMessage::CommandResult { outcome, .. }) => outcome,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_kept_stop_is_given_to_the_next_request_and_the_ones_right_after_it() {
        let mut wishes = Wishes::default();
        wishes.take_stop(&stop("cmd_1", "dev_1", "s1"), "stop".into(), None, T0);
        assert_eq!(outcome(&wishes, "dev_1", "cmd_1"), CommandOutcome::Kept);
        // Another session goes on.
        assert_eq!(wishes.for_request(&session("s2"), true, T0 + 1), None);

        let asked = T0 + KEEP_MS - 1;
        let first = wishes.for_request(&session("s1"), true, asked).unwrap();
        let expected = Given { device_id: "dev_1".into(), stop_run: true, reason: Some("stop".into()), changed: true };
        assert_eq!(first, expected);
        assert_eq!(outcome(&wishes, "dev_1", "cmd_1"), CommandOutcome::Stopped);
        // A call the agent asked for at the same time.
        let second = wishes.for_request(&session("s1"), true, asked + HOLD_MS - 1).unwrap();
        assert_eq!(second, Given { changed: false, ..first });
        // The user started the session again: the stop is over.
        assert_eq!(wishes.for_request(&session("s1"), true, asked + HOLD_MS), None);
    }

    #[test]
    fn a_stop_nobody_asked_after_ends_by_itself() {
        let mut wishes = Wishes::default();
        wishes.take_stop(&stop("cmd_1", "dev_1", "s1"), "stop".into(), None, T0);
        assert_eq!(wishes.for_request(&session("s1"), true, T0 + KEEP_MS), None);
    }

    #[test]
    fn a_harness_that_cannot_end_a_run_is_not_called_stopped() {
        let mut wishes = Wishes::default();
        wishes.take_stop(&stop("cmd_1", "dev_1", "s1"), "stop".into(), None, T0);
        assert!(wishes.for_request(&session("s1"), false, T0 + 1).is_some());
        assert_eq!(outcome(&wishes, "dev_1", "cmd_1"), CommandOutcome::Told);
        wishes.take_stop(&stop("cmd_2", "dev_1", "s1"), "stop".into(), Some(true), T0 + 2);
        assert_eq!(outcome(&wishes, "dev_1", "cmd_2"), CommandOutcome::Stopped);
    }

    #[test]
    fn a_command_is_remembered_for_as_long_as_it_could_come_again() {
        let mut wishes = Wishes::default();
        let signed = stop("cmd_1", "dev_1", "s1");
        wishes.take_stop(&signed, "stop".into(), Some(true), T0);
        let result = wishes.of_command("dev_1", "cmd_1").and_then(Wish::result).unwrap();
        assert!(wishes.set_told("dev_1", "cmd_1", &result));
        let last = T0 + MAX_COMMAND_LIFETIME_MS + MAX_CLOCK_SKEW_MS;
        assert!(!wishes.forget_done(last));
        assert!(wishes.of_command("dev_1", "cmd_1").is_some());
        // The same identifier from another device is another command.
        assert!(wishes.of_command("dev_2", "cmd_1").is_none());
        assert!(wishes.forget_done(last + 1));
        assert!(wishes.of_command("dev_1", "cmd_1").is_none());
    }

    #[test]
    fn a_phone_is_told_each_stage_once() {
        let mut wishes = Wishes::default();
        wishes.take_stop(&stop("cmd_1", "dev_1", "s1"), "stop".into(), None, T0);
        let [(_, _, kept)] = &wishes.untold()[..] else { panic!("one result is due") };
        let kept = kept.clone();
        // The stop is given while the first result is on its way: the relay
        // holding the first result says nothing about the second.
        wishes.for_request(&session("s1"), true, T0 + 1);
        assert!(!wishes.set_told("dev_1", "cmd_1", &kept));
        let [(_, _, stopped)] = &wishes.untold()[..] else { panic!("the second result is due") };
        let stopped = stopped.clone();
        assert_ne!(kept, stopped);
        assert!(wishes.set_told("dev_1", "cmd_1", &stopped));
        assert!(wishes.untold().is_empty());
        assert!(!wishes.set_told("dev_1", "cmd_1", &stopped), "nothing changes a second time");
    }

    #[test]
    fn a_result_nobody_took_is_kept_longer_than_the_command() {
        let mut wishes = Wishes::default();
        wishes.take_stop(&stop("cmd_1", "dev_1", "s1"), "stop".into(), Some(true), T0);
        let last = T0 + MAX_COMMAND_LIFETIME_MS + MAX_CLOCK_SKEW_MS;
        assert!(!wishes.forget_done(last + TELL_MS));
        assert!(wishes.forget_done(last + TELL_MS + 1));
    }

    #[test]
    fn a_stop_ends_with_the_pairing_of_its_device() {
        let mut wishes = Wishes::default();
        wishes.take_stop(&stop("cmd_1", "dev_1", "s1"), "stop".into(), None, T0);
        wishes.keep(session("s2"), "dev_2", true, None, T0);
        let saved = wishes.records();
        assert!(wishes.drop_device("dev_1"));
        assert_eq!(wishes.for_request(&session("s1"), true, T0 + 1), None);
        // The file does not bring back what a revoke ended.
        let mut restored = Wishes::restore(saved, |device| device == "dev_2", T0 + 1);
        assert_eq!(restored.for_request(&session("s1"), true, T0 + 1), None);
        assert!(restored.for_request(&session("s2"), true, T0 + 1).is_some());
    }

    #[test]
    fn a_stop_comes_before_words_and_the_newest_words_count() {
        let mut wishes = Wishes::default();
        wishes.keep(session("s1"), "dev_1", false, Some("use the cache".into()), T0);
        wishes.keep(session("s1"), "dev_1", false, Some("skip the tests".into()), T0 + 1);
        wishes.keep(session("s2"), "dev_1", true, Some("stop".into()), T0);
        wishes.keep(session("s2"), "dev_1", false, Some("go on".into()), T0 + 1);
        let words = wishes.for_request(&session("s1"), true, T0 + 2).unwrap();
        assert_eq!((words.stop_run, words.reason.as_deref()), (false, Some("skip the tests")));
        // Words are said once.
        assert_eq!(wishes.for_request(&session("s1"), true, T0 + 2), None);
        let stop = wishes.for_request(&session("s2"), true, T0 + 2).unwrap();
        assert_eq!((stop.stop_run, stop.reason.as_deref()), (true, Some("stop")));
    }

    #[test]
    fn a_session_is_known_by_its_shown_name() {
        let long = "s".repeat(1000);
        let shown = SessionName::of("claude-code", &long);
        assert!(shown.session_id.len() < long.len());
        let mut wishes = Wishes::default();
        wishes.take_stop(&stop("cmd_1", "dev_1", &shown.session_id), "stop".into(), None, T0);
        assert!(wishes.for_request(&SessionName::of("claude-code", &long), true, T0 + 1).is_some());
    }

    #[test]
    fn the_file_form_is_read_back() {
        let mut wishes = Wishes::default();
        wishes.take_stop(&stop("cmd_1", "dev_1", "s1"), "stop".into(), None, T0);
        wishes.keep(session("s2"), "dev_1", false, None, T0);
        wishes.for_request(&session("s2"), true, T0 + 1);
        let text = serde_json::to_string(&wishes.records()).unwrap();
        assert_eq!(serde_json::from_str::<Vec<Wish>>(&text).unwrap(), wishes.records());
        assert!(text.contains(r#""stage":"kept""#), "{text}");
    }
}
