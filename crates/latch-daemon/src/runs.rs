//! What the agents on this workstation are doing.
//!
//! The harnesses' adapters report what happens in each session: a prompt, a
//! question, the end of a turn. This module keeps one row for each session,
//! in memory, and [`Runs::work`] reads from all of them how the agents are.
//! Every reader goes through that one function: the states for the phones
//! and `latch status`.
//!
//! Three rules decide the rest:
//!
//! - **Silence is never an end.** An end is said only when it was reported.
//!   A run without a sign for [`SILENCE_MS`] is not known any more.
//! - **Only a run that can be followed says anything.** A harness whose
//!   ends the daemon would not hear of keeps the daemon from saying that
//!   nobody works, and nothing more.
//! - **Time is judged when it is read.** A row holds what happened and when,
//!   never a verdict that a later moment would make false.

use std::collections::BTreeMap;

use latch_proto::card::{CardQuestion, CardWork};
use latch_proto::event::AgentInfo;
use latch_proto::local::{AnswerSign, RunRef, RunReport, TurnEnd};

use crate::stops::SessionName;

const MINUTE_MS: u64 = 60 * 1000;

/// A run without any sign for this long is not known any more. A long
/// command looks the same; the next sign puts it right.
const SILENCE_MS: u64 = 15 * MINUTE_MS;
/// The same for a run that asked something on the workstation: it is silent
/// because nobody answers.
const SILENCE_WHILE_ASKING_MS: u64 = 60 * MINUTE_MS;
/// A question whose answer nothing shows is taken for answered this long.
/// Then it may be open, or what it was about still runs, and that is not
/// known.
const ANSWER_LIKELY_MS: u64 = MINUTE_MS;
/// How long "not known" is said. After that no phone shows it any more.
const UNKNOWN_SAID_MS: u64 = 45 * MINUTE_MS;
/// How long a run that may still work keeps the daemon from saying that
/// nobody does.
const DOUBT_MS: u64 = 60 * MINUTE_MS;
/// How long the end of the last run is said.
const DONE_SAID_MS: u64 = 15 * MINUTE_MS;
/// A run that has just ended counts as working for this long. Another hook
/// of the user's may send the agent on, and the end of a sub-agent wakes the
/// main one a moment later.
const SETTLE_MS: u64 = 5 * 1000;
/// Most sessions that are kept.
const MAX_ROWS: usize = 256;
/// Most sub-agents and open questions a run is followed with, together. Many
/// more than anybody runs: they come from reports, and a program that a
/// project starts can send any number.
const MAX_PARTS: usize = 256;
/// Longest name of a turn or a sub-agent, in bytes.
const MAX_NAME_LEN: usize = 256;
/// Most turns that are over a session remembers.
const MAX_PAST_TURNS: usize = 8;

/// Requests that hold an agent and that a phone can answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// How many. Not zero.
    pub count: u32,
    /// How many sessions they are from.
    pub sessions: u32,
    /// When the first of them runs out.
    pub first_expires_at_unix_ms: u64,
    /// When the oldest was asked.
    pub oldest_issued_at_unix_ms: u64,
    /// What the oldest asks.
    pub question: CardQuestion,
}

/// What the main agent of a session does.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Main {
    /// It works on a prompt.
    Turn {
        /// The harness's name for the turn. `None` until the first sign of
        /// a turn that began without a report.
        id: Option<String>,
        /// The user typed another prompt, which the agent has not seen yet.
        prompt_waits: bool,
    },
    /// Its last turn ended, or it never had one.
    Idle { since: u64 },
    /// The session is over. Only a new prompt opens it again.
    Closed { at: u64 },
}

/// Where a sub-agent works.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Inside the main agent's turn, and it ends with it.
    InTurn,
    /// Beside it. It goes on when the turn ends.
    Background,
}

/// A question the harness shows on the workstation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Question {
    /// The sub-agent that asks. `None`: the main agent.
    by: Option<String>,
    answered_by: AnswerSign,
    at: u64,
}

/// A run the daemon hears all of.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    main: Main,
    subagents: BTreeMap<String, Place>,
    questions: Vec<Question>,
    /// When this stretch of work began.
    began: u64,
    last_sign: u64,
    /// Turns the user stopped, and turns that another one came after. The
    /// hooks are programs of their own: what one sent before can arrive
    /// after, and it must neither bring a turn back nor end the next one.
    past_turns: Vec<String>,
}

/// One session.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Row {
    Followed(Run),
    /// Its adapter says that it can be followed, and no prompt was seen yet:
    /// the daemon started in the middle of the turn, or the session is older
    /// than the hooks. An end could have been missed.
    Unproven {
        began: u64,
        last_sign: u64,
    },
    /// Its harness, or the way it is set up, does not report every end.
    NotFollowed {
        last_sign: u64,
    },
}

/// A row read at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    Works {
        began: u64,
    },
    Asks {
        began: u64,
    },
    Unknown {
        since: u64,
        began: u64,
    },
    Ended {
        at: u64,
    },
    /// Nothing to say about it, but it may still work.
    Doubt,
    /// Too long ago to count.
    Forgotten,
}

/// The runs of all sessions.
#[derive(Debug)]
pub struct Runs {
    started_at: u64,
    rows: BTreeMap<(String, String), Row>,
    /// The newest end of a session whose row is gone.
    last_end: Option<u64>,
}

impl Run {
    fn new(turn_id: Option<&str>, now: u64) -> Run {
        Run {
            main: Main::Turn { id: turn_id.map(str::to_owned), prompt_waits: false },
            subagents: BTreeMap::new(),
            questions: Vec::new(),
            began: now,
            last_sign: now,
            past_turns: Vec::new(),
        }
    }

    /// When the run ended, while nothing of it works.
    fn ended_at(&self) -> Option<u64> {
        match self.main {
            Main::Turn { .. } => None,
            Main::Idle { .. } if !self.subagents.is_empty() => None,
            Main::Idle { since } => Some(since),
            Main::Closed { at } => Some(at),
        }
    }

    /// Whether it says more of itself than is kept. Nothing of it can be left
    /// out: the run would seem to stop while that part works.
    fn is_too_much(&self) -> bool {
        let turn = match &self.main {
            Main::Turn { id, .. } => id.as_ref(),
            Main::Idle { .. } | Main::Closed { .. } => None,
        };
        let asking = self.questions.iter().filter_map(|question| question.by.as_ref());
        let mut names = turn.into_iter().chain(&self.past_turns).chain(self.subagents.keys()).chain(asking);
        self.subagents.len() + self.questions.len() > MAX_PARTS || names.any(|name| name.len() > MAX_NAME_LEN)
    }

    fn is_past(&self, turn_id: Option<&str>) -> bool {
        turn_id.is_some_and(|id| self.past_turns.iter().any(|past| past == id))
    }

    fn set_past(&mut self, turn_id: Option<&str>) {
        self.past_turns.extend(turn_id.map(str::to_owned));
        let extra = self.past_turns.len().saturating_sub(MAX_PAST_TURNS);
        self.past_turns.drain(..extra);
    }

    /// The main agent leaves the turn it is in, for `next` or because that
    /// one is over already. What was inside the turn ends with it.
    fn leave_for(&mut self, next: Option<&str>) {
        if let Main::Turn { id: Some(left), .. } = &self.main {
            let left = left.clone();
            if Some(left.as_str()) != next {
                self.set_past(Some(&left));
            }
        }
        self.subagents.retain(|_, place| *place == Place::Background);
        self.drop_questions(None, true);
        let there = &self.subagents;
        self.questions.retain(|q| q.by.as_ref().is_none_or(|id| there.contains_key(id)));
    }

    /// Something of the run works from now on. After an end that is a new
    /// stretch of work.
    fn wake(&mut self, now: u64) {
        if self.ended_at().is_some_and(|at| now >= at.saturating_add(SETTLE_MS)) {
            self.began = now;
        }
    }

    /// The main agent is in the turn `id` from now on.
    fn enter(&mut self, id: Option<&str>, now: u64) {
        self.wake(now);
        self.leave_for(id);
        self.main = Main::Turn { id: id.map(str::to_owned), prompt_waits: false };
    }

    /// A sign of the main agent in the turn `id`. `false`: it comes too
    /// late, from a turn that is over for good or from a closed session.
    fn main_sign(&mut self, id: Option<&str>, now: u64) -> bool {
        if matches!(self.main, Main::Closed { .. }) || self.is_past(id) {
            return false;
        }
        match (&mut self.main, id) {
            (Main::Turn { id: Some(running), .. }, Some(id)) if running == id => {}
            (Main::Turn { id: running @ None, .. }, Some(id)) => *running = Some(id.to_owned()),
            // A turn that begins with a prompt that waited has no report of
            // its own. The same when a hook sent the agent on after its end.
            (_, Some(id)) => self.enter(Some(id), now),
            (Main::Idle { .. }, None) => self.enter(None, now),
            (_, None) => {}
        }
        true
    }

    fn drop_questions(&mut self, by: Option<&str>, also_at_step_end: bool) {
        self.questions.retain(|q| q.by.as_deref() != by || (q.answered_by == AnswerSign::StepEnd && !also_at_step_end));
    }

    /// Takes the harness's list of what works in the background.
    fn set_background(&mut self, still_working: Option<&[String]>) {
        let Some(list) = still_working else { return };
        self.subagents.retain(|id, place| *place == Place::InTurn || list.contains(id));
        for id in list {
            self.subagents.insert(id.clone(), Place::Background);
        }
    }

    /// A call of an agent, or its request.
    fn call(&mut self, agent: &AgentInfo, turn_id: Option<&str>, now: u64) {
        if agent.agent_id.is_none() && !self.main_sign(turn_id, now) {
            return;
        }
        self.last_sign = now;
        self.drop_questions(agent.agent_id.as_deref(), false);
    }

    fn report(&mut self, agent: &AgentInfo, turn_id: Option<&str>, report: &RunReport, now: u64) {
        let by = agent.agent_id.as_deref();
        match report {
            RunReport::TurnStarted => {
                let past = self.is_past(turn_id);
                match &mut self.main {
                    Main::Turn { id, prompt_waits } if id.as_deref() == turn_id => *prompt_waits = true,
                    // The prompt that waited, and its turn runs already.
                    Main::Turn { .. } if past => return,
                    // Typed in the moment in which the turn was stopped: its
                    // own name comes with the first sign.
                    _ if past => self.enter(None, now),
                    _ => self.enter(turn_id, now),
                }
            }
            RunReport::TurnEnded { how, still_working } => {
                if matches!(self.main, Main::Closed { .. }) || self.is_past(turn_id) {
                    return;
                }
                let prompt_waits = matches!(self.main, Main::Turn { prompt_waits: true, .. });
                self.set_background(still_working.as_deref());
                self.leave_for(turn_id);
                if *how == TurnEnd::Interrupted {
                    self.set_past(turn_id);
                }
                self.main = match prompt_waits {
                    true => Main::Turn { id: None, prompt_waits: false },
                    false => Main::Idle { since: now },
                };
            }
            RunReport::StepEnded => {
                if by.is_none() {
                    if !self.main_sign(turn_id, now) {
                        return;
                    }
                    if let Main::Turn { prompt_waits, .. } = &mut self.main {
                        *prompt_waits = false;
                    }
                    // The call that started them is over, and they are not.
                    self.subagents.values_mut().for_each(|place| *place = Place::Background);
                }
                self.drop_questions(by, true);
            }
            RunReport::QuestionShown { answered_by } => {
                if by.is_none() && !self.main_sign(turn_id, now) {
                    return;
                }
                // The same again is one question, open since the first time:
                // what answers one answers all.
                if !self.questions.iter().any(|q| q.by.as_deref() == by && q.answered_by == *answered_by) {
                    self.questions.push(Question { by: by.map(str::to_owned), answered_by: *answered_by, at: now });
                }
            }
            RunReport::SubagentStarted => {
                if let Some(id) = by.filter(|_| !matches!(self.main, Main::Closed { .. })) {
                    self.wake(now);
                    self.subagents.insert(id.to_owned(), Place::InTurn);
                }
            }
            RunReport::SubagentEnded { still_working } => {
                let worked = self.ended_at().is_none();
                if let Some(id) = by {
                    self.subagents.remove(id);
                    self.questions.retain(|q| q.by.as_deref() != Some(id));
                }
                if matches!(self.main, Main::Closed { .. }) {
                    return;
                }
                self.set_background(still_working.as_deref());
                if let (Main::Idle { since }, true) = (&mut self.main, worked) {
                    *since = now;
                }
            }
            RunReport::Idle => {
                // It waited for a while already, so its last sign is nearer
                // to the end than this moment.
                if matches!(self.main, Main::Turn { .. }) {
                    self.main = Main::Idle { since: self.last_sign };
                    self.drop_questions(None, true);
                }
                return;
            }
            RunReport::SessionEnded => {
                let at = self.ended_at().unwrap_or(now);
                self.main = Main::Closed { at };
                self.subagents.clear();
                self.questions.clear();
            }
        }
        self.last_sign = now;
    }

    fn read(&self, now: u64) -> Reading {
        let began = self.began;
        if let Some(at) = self.ended_at() {
            return if now < at.saturating_add(SETTLE_MS) { Reading::Works { began } } else { Reading::Ended { at } };
        }
        let (seen, unseen): (Vec<&Question>, Vec<&Question>) =
            self.questions.iter().partition(|q| q.answered_by != AnswerSign::None);
        let since = if !seen.is_empty() {
            let until = self.last_sign.saturating_add(SILENCE_WHILE_ASKING_MS);
            if now < until {
                return Reading::Asks { began };
            }
            until
        } else if let Some(at) =
            unseen.iter().map(|q| q.at).filter(|at| now >= at.saturating_add(ANSWER_LIKELY_MS)).min()
        {
            at
        } else if now < self.last_sign.saturating_add(SILENCE_MS) {
            return Reading::Works { began };
        } else {
            self.last_sign
        };
        unknown(since, began, now)
    }
}

/// How a run reads whose state was last known at `since`.
fn unknown(since: u64, began: u64, now: u64) -> Reading {
    if now < since.saturating_add(UNKNOWN_SAID_MS) {
        Reading::Unknown { since, began }
    } else {
        doubt(since, now)
    }
}

fn doubt(last_sign: u64, now: u64) -> Reading {
    if now < last_sign.saturating_add(DOUBT_MS) {
        Reading::Doubt
    } else {
        Reading::Forgotten
    }
}

impl Row {
    fn read(&self, now: u64) -> Reading {
        match self {
            Row::Followed(run) => run.read(now),
            Row::Unproven { began, last_sign } => unknown(*last_sign, *began, now),
            Row::NotFollowed { last_sign } => doubt(*last_sign, now),
        }
    }

    fn last_sign(&self) -> u64 {
        match self {
            Row::Followed(run) => run.last_sign,
            Row::Unproven { last_sign, .. } | Row::NotFollowed { last_sign } => *last_sign,
        }
    }
}

fn key(agent: &AgentInfo) -> (String, String) {
    let name = SessionName::of(&agent.harness, &agent.session_id);
    (name.harness, name.session_id)
}

impl Runs {
    /// No run is known yet. `started_at` is the start of the daemon.
    pub fn new(started_at: u64) -> Runs {
        Runs { started_at, rows: BTreeMap::new(), last_end: None }
    }

    /// An agent makes a call, which came as a request.
    pub fn call(&mut self, agent: &AgentInfo, run: Option<&RunRef>, now: u64) {
        let Some(run) = run else { return self.seen(agent, now) };
        if let Some(followed) = self.row(agent, run.followed, now) {
            followed.call(agent, run.turn_id.as_deref(), now);
            self.keep_small(&key(agent));
        }
    }

    /// A run that says too much of itself is not known any more, until its
    /// next prompt.
    fn keep_small(&mut self, key: &(String, String)) {
        let Some(row) = self.rows.get_mut(key) else { return };
        if let Row::Followed(run) = row {
            if run.is_too_much() {
                *row = Row::Unproven { began: run.began, last_sign: run.last_sign };
            }
        }
    }

    /// The request of an agent was answered, however long that took.
    pub fn answered(&mut self, agent: &AgentInfo, now: u64) {
        if self.rows.contains_key(&key(agent)) {
            self.seen(agent, now);
        }
    }

    /// A harness told something for the phones, for example that it
    /// finished. One that reports its runs says that apart from the notice.
    pub fn notice(&mut self, agent: &AgentInfo, run: Option<&RunRef>, now: u64) {
        match run {
            Some(run) if run.followed => {}
            Some(_) => drop(self.row(agent, false, now)),
            None => self.seen(agent, now),
        }
    }

    /// A sign of a session from something that knows nothing about runs. A
    /// session that is followed is not less so for it: it can come through
    /// a tool's own gate too.
    fn seen(&mut self, agent: &AgentInfo, now: u64) {
        self.make_room(now);
        match self.rows.entry(key(agent)).or_insert(Row::NotFollowed { last_sign: now }) {
            Row::Followed(run) if run.ended_at().is_some() => {}
            Row::Followed(Run { last_sign, .. }) | Row::Unproven { last_sign, .. } | Row::NotFollowed { last_sign } => {
                *last_sign = now
            }
        }
    }

    /// An adapter reports what a run does.
    pub fn report(&mut self, agent: &AgentInfo, run: &RunRef, report: &RunReport, now: u64) {
        let key = key(agent);
        let turn_id = run.turn_id.as_deref();
        let is_followed = matches!(self.rows.get(&key), Some(Row::Followed(_)));
        if run.followed && !is_followed {
            match report {
                RunReport::TurnStarted => {
                    self.make_room(now);
                    self.rows.insert(key.clone(), Row::Followed(Run::new(turn_id, now)));
                    self.keep_small(&key);
                    return;
                }
                // This end was seen, whatever was missed before.
                RunReport::TurnEnded { still_working, .. } if still_working.as_ref().is_none_or(Vec::is_empty) => {
                    self.forget(&key, now);
                    return;
                }
                RunReport::SessionEnded => {
                    if self.rows.contains_key(&key) {
                        self.forget(&key, now);
                    }
                    return;
                }
                RunReport::Idle => {
                    self.rows.remove(&key);
                    return;
                }
                _ => {}
            }
        }
        if let Some(followed) = self.row(agent, run.followed, now) {
            followed.report(agent, turn_id, report, now);
            self.keep_small(&key);
        }
    }

    /// Removes a session whose end was seen.
    fn forget(&mut self, key: &(String, String), at: u64) {
        self.rows.remove(key);
        self.last_end = self.last_end.max(Some(at));
    }

    /// The row of a session after a sign of it, when it is followed.
    fn row(&mut self, agent: &AgentInfo, followed: bool, now: u64) -> Option<&mut Run> {
        self.make_room(now);
        let row = self.rows.entry(key(agent)).or_insert(Row::NotFollowed { last_sign: now });
        if !followed {
            *row = Row::NotFollowed { last_sign: now };
        } else if matches!(row, Row::NotFollowed { .. }) {
            *row = Row::Unproven { began: now, last_sign: now };
        }
        match row {
            Row::Followed(run) => Some(run),
            Row::Unproven { last_sign, .. } | Row::NotFollowed { last_sign } => {
                *last_sign = now;
                None
            }
        }
    }

    /// Drops what does not count any more. When that is not enough, the row
    /// that was silent for longest.
    fn make_room(&mut self, now: u64) {
        let mut last_end = self.last_end;
        self.rows.retain(|_, row| match row.read(now) {
            Reading::Forgotten => false,
            Reading::Ended { at } => {
                last_end = last_end.max(Some(at));
                now < at.saturating_add(DOUBT_MS)
            }
            _ => true,
        });
        self.last_end = last_end;
        while self.rows.len() >= MAX_ROWS {
            let oldest = self.rows.iter().min_by_key(|(_, row)| row.last_sign()).map(|(key, _)| key.clone());
            let Some(oldest) = oldest else { break };
            self.rows.remove(&oldest);
        }
    }

    /// How the agents are at `now`. The first of these that is true counts:
    /// a request waits for a phone, an agent asked on the workstation, an
    /// agent works, it is not known, all were seen to stop. `None`: there is
    /// nothing to say.
    pub fn work(&self, waiting: Option<&Waiting>, now: u64) -> Option<CardWork> {
        let readings: Vec<Reading> = self.rows.values().map(|row| row.read(now)).collect();
        let at_work = readings.iter().filter_map(|reading| match reading {
            Reading::Works { began } | Reading::Asks { began } => Some(*began),
            _ => None,
        });
        let running_count = u32::try_from(at_work.clone().count()).unwrap_or(u32::MAX);
        let began = at_work.min();
        if let Some(waiting) = waiting {
            return Some(CardWork::WaitingForYou {
                pending_count: waiting.count.max(1),
                first_expires_at_unix_ms: waiting.first_expires_at_unix_ms,
                running_count: running_count.max(waiting.sessions).max(1),
                work_began_at_unix_ms: began
                    .unwrap_or(waiting.oldest_issued_at_unix_ms)
                    .min(waiting.oldest_issued_at_unix_ms),
                question: waiting.question.clone(),
            });
        }
        if let Some(work_began_at_unix_ms) = began {
            return Some(if readings.iter().any(|reading| matches!(reading, Reading::Asks { .. })) {
                CardWork::Blocked { running_count, work_began_at_unix_ms }
            } else {
                CardWork::Running { running_count, work_began_at_unix_ms }
            });
        }
        let unknown = readings.iter().filter_map(|reading| match reading {
            Reading::Unknown { since, began } => Some((*since, *began)),
            _ => None,
        });
        if let Some(since_unix_ms) = unknown.clone().map(|(since, _)| since).max() {
            return Some(CardWork::Unknown { since_unix_ms, work_began_at_unix_ms: unknown.map(|(_, at)| at).min() });
        }
        let ends = readings.iter().filter_map(|reading| match reading {
            Reading::Ended { at } => Some(*at),
            _ => None,
        });
        let last_end = ends.max().max(self.last_end);
        // An agent that began before the daemon did may work without having
        // given a sign.
        if last_end.is_none() && now < self.started_at.saturating_add(SILENCE_MS) {
            return Some(CardWork::Unknown { since_unix_ms: self.started_at, work_began_at_unix_ms: None });
        }
        if readings.contains(&Reading::Doubt) {
            return None;
        }
        last_end
            .filter(|at| now < at.saturating_add(DONE_SAID_MS))
            .map(|since_unix_ms| CardWork::Done { since_unix_ms })
    }

    /// The harnesses with a session that may work and that is not followed,
    /// each once.
    pub fn not_followed(&self, now: u64) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for ((harness, _), row) in &self.rows {
            let counts =
                matches!(row, Row::NotFollowed { .. } | Row::Unproven { .. }) && row.read(now) != Reading::Forgotten;
            if counts && names.last() != Some(harness) {
                names.push(harness.clone());
            }
        }
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: u64 = 1_000_000_000;
    const SECOND: u64 = 1000;

    /// The runs of one workstation and a clock that only the test moves.
    struct Desk {
        runs: Runs,
        now: u64,
    }

    fn agent(session: &str, subagent: Option<&str>) -> AgentInfo {
        serde_json::from_value(serde_json::json!({
            "adapter": "A1", "harness": "claude-code", "session_id": session, "agent_id": subagent,
        }))
        .unwrap()
    }

    fn run_ref(turn: &str) -> RunRef {
        RunRef { turn_id: Some(turn.to_owned()).filter(|turn| !turn.is_empty()), followed: true }
    }

    fn ended(how: TurnEnd, still_working: &[&str]) -> RunReport {
        let still_working = Some(still_working.iter().map(|id| (*id).to_owned()).collect());
        RunReport::TurnEnded { how, still_working }
    }

    fn interrupted() -> RunReport {
        RunReport::TurnEnded { how: TurnEnd::Interrupted, still_working: None }
    }

    fn asks(answered_by: AnswerSign) -> RunReport {
        RunReport::QuestionShown { answered_by }
    }

    impl Desk {
        /// The daemon runs for a while already.
        fn new() -> Desk {
            Desk { runs: Runs::new(START - SILENCE_MS), now: START }
        }

        fn wait(&mut self, ms: u64) -> &mut Desk {
            self.now += ms;
            self
        }

        /// A report about session `a`, or about a sub-agent of it, a tenth of
        /// a second after the one before.
        fn report(&mut self, turn: &str, subagent: Option<&str>, report: RunReport) -> &mut Desk {
            self.now += 100;
            self.runs.report(&agent("a", subagent), &run_ref(turn), &report, self.now);
            self
        }

        fn main(&mut self, turn: &str, report: RunReport) -> &mut Desk {
            self.report(turn, None, report)
        }

        fn call(&mut self, turn: &str, subagent: Option<&str>) -> &mut Desk {
            self.now += 100;
            self.runs.call(&agent("a", subagent), Some(&run_ref(turn)), self.now);
            self
        }

        fn work(&self) -> Option<CardWork> {
            self.runs.work(None, self.now)
        }

        fn word(&self) -> &'static str {
            match self.work() {
                Some(CardWork::WaitingForYou { .. }) => "waiting",
                Some(CardWork::Blocked { .. }) => "blocked",
                Some(CardWork::Running { .. }) => "running",
                Some(CardWork::Unknown { .. }) => "unknown",
                Some(CardWork::Done { .. }) => "done",
                None => "nothing",
            }
        }

        /// The word once a run that has just ended counts as ended.
        fn settled(&mut self) -> &'static str {
            self.wait(SETTLE_MS).word()
        }
    }

    #[test]
    fn a_turn_works_until_its_end_was_seen() {
        for how in [TurnEnd::Completed, TurnEnd::Interrupted, TurnEnd::Failed] {
            let mut desk = Desk::new();
            assert_eq!(desk.word(), "nothing");
            desk.main("t1", RunReport::TurnStarted);
            let began = desk.now;
            desk.wait(MINUTE_MS).call("t1", None).main("t1", RunReport::StepEnded);
            assert_eq!(desk.work(), Some(CardWork::Running { running_count: 1, work_began_at_unix_ms: began }));
            desk.main("t1", ended(how, &[]));
            let end = desk.now;
            assert_eq!(desk.word(), "running", "a hook of the user's may send it on");
            assert_eq!(desk.settled(), "done");
            assert_eq!(desk.work(), Some(CardWork::Done { since_unix_ms: end }));
            desk.now = end + DONE_SAID_MS - 1;
            assert_eq!(desk.word(), "done");
            assert_eq!(desk.wait(1).word(), "nothing");
        }
    }

    #[test]
    fn silence_is_never_an_end() {
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted).call("t1", None);
        let last = desk.now;
        desk.now = last + SILENCE_MS - 1;
        assert_eq!(desk.word(), "running");
        desk.wait(1);
        let began = Some(last - 100);
        assert_eq!(
            desk.work(),
            Some(CardWork::Unknown { since_unix_ms: last, work_began_at_unix_ms: began }),
            "a killed program and a long command look the same"
        );
        // The long command is over.
        desk.main("t1", RunReport::StepEnded);
        assert_eq!(desk.word(), "running");
        // Killed: not known for a while, then nothing, and never "done".
        let last = desk.now;
        for minute in 15..200 {
            desk.now = last + minute * MINUTE_MS;
            assert_eq!(desk.word(), if minute < 45 { "unknown" } else { "nothing" }, "minute {minute}");
        }
    }

    #[test]
    fn a_new_stretch_of_work_begins_after_an_end() {
        let mut desk = Desk::new();
        let began = |desk: &Desk| match desk.work() {
            Some(CardWork::Running { work_began_at_unix_ms, .. }) => work_began_at_unix_ms,
            other => panic!("{other:?}"),
        };
        desk.main("t1", RunReport::TurnStarted);
        let first = began(&desk);
        // Within the same breath it goes on.
        desk.main("t1", ended(TurnEnd::Completed, &[])).wait(SECOND).main("t2", RunReport::TurnStarted);
        assert_eq!(began(&desk), first);
        desk.main("t2", ended(TurnEnd::Completed, &[])).wait(MINUTE_MS).main("t3", RunReport::TurnStarted);
        assert_eq!(began(&desk), desk.now);
    }

    /// Reports come from programs that a project can start. However many
    /// agents and questions they name, the daemon keeps few, and it does not
    /// say that somebody stopped who may still work.
    #[test]
    fn what_a_session_says_of_itself_is_kept_within_bounds() {
        fn kept(desk: &Desk) -> usize {
            let kept = |row: &Row| match row {
                Row::Followed(run) => run.subagents.len() + run.questions.len(),
                Row::Unproven { .. } | Row::NotFollowed { .. } => 0,
            };
            desk.runs.rows.values().map(kept).sum()
        }
        const FEW: usize = 1_000;
        // The same question again and again is one question.
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted);
        for _ in 0..5_000 {
            desk.main("t1", asks(AnswerSign::StepEnd));
        }
        assert!(kept(&desk) < FEW, "{}", kept(&desk));
        assert_eq!(desk.word(), "blocked");
        desk.main("t1", RunReport::StepEnded);
        assert_eq!(desk.word(), "running", "and one answer ends it");
        // The first time of a question that nothing answers counts.
        desk.main("t1", asks(AnswerSign::None)).wait(ANSWER_LIKELY_MS - 100);
        desk.main("t1", asks(AnswerSign::None));
        assert_eq!(desk.word(), "unknown");

        // A name can be long too.
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted);
        desk.report("t1", Some(&"a".repeat(100_000)), RunReport::SubagentStarted);
        assert_eq!((kept(&desk), desk.word()), (0, "unknown"));
        desk.main(&"t".repeat(100_000), RunReport::TurnStarted);
        assert_eq!((kept(&desk), desk.word()), (0, "unknown"));

        type Say = fn(&mut Desk, String);
        let many: [(&str, Say); 3] = [
            ("sub-agents", |desk, id| {
                desk.report("t1", Some(&id), RunReport::SubagentStarted);
            }),
            ("questions", |desk, id| {
                desk.report("t1", Some(&id), asks(AnswerSign::StepEnd));
            }),
            ("a list", |desk, id| {
                let ids: Vec<String> = (0..5_000).map(|n| format!("{id}-{n}")).collect();
                let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
                desk.main("t1", ended(TurnEnd::Completed, &ids));
            }),
        ];
        for (name, say) in many {
            let mut desk = Desk::new();
            desk.main("t1", RunReport::TurnStarted);
            for n in 0..2_000 {
                say(&mut desk, format!("agent-{n}"));
                assert!(kept(&desk) < FEW, "{name}: {}", kept(&desk));
            }
            assert_eq!(desk.word(), "unknown", "{name}: too many to follow");
            desk.main("t1", ended(TurnEnd::Completed, &["agent-7"]));
            assert_ne!(desk.settled(), "done", "{name}: one still works");
            // The next prompt begins anew.
            desk.main("t2", RunReport::TurnStarted);
            assert_eq!(desk.word(), "running", "{name}");
            desk.main("t2", ended(TurnEnd::Completed, &[]));
            assert_eq!(desk.settled(), "done", "{name}");
        }
    }

    #[test]
    fn a_question_on_the_workstation_is_open_until_its_answer_was_seen() {
        for sign in [AnswerSign::NextCall, AnswerSign::StepEnd] {
            let mut desk = Desk::new();
            desk.main("t1", RunReport::TurnStarted).main("t1", asks(sign));
            assert_eq!(desk.word(), "blocked");
            assert_eq!(desk.wait(59 * MINUTE_MS).word(), "blocked", "nobody is at the workstation");
            desk.main("t1", RunReport::StepEnded);
            assert_eq!(desk.word(), "running");
        }
        // Another call says that a file was allowed or refused. It says
        // nothing about a question that can be open beside it.
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted).main("t1", asks(AnswerSign::NextCall)).call("t1", None);
        assert_eq!(desk.word(), "running");
        desk.main("t1", asks(AnswerSign::StepEnd)).call("t1", None);
        assert_eq!(desk.word(), "blocked");
        // The end of the turn ends it too.
        desk.main("t1", interrupted());
        assert_eq!(desk.settled(), "done");
        // Nobody answers for an hour.
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted).main("t1", asks(AnswerSign::StepEnd));
        let since_unix_ms = desk.now + SILENCE_WHILE_ASKING_MS;
        desk.now = since_unix_ms;
        let work_began_at_unix_ms = Some(START + 100);
        assert_eq!(desk.work(), Some(CardWork::Unknown { since_unix_ms, work_began_at_unix_ms }));
    }

    #[test]
    fn a_question_whose_answer_nothing_shows_is_not_known_after_a_minute() {
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted).main("t1", asks(AnswerSign::None));
        let asked = desk.now;
        assert_eq!(desk.wait(ANSWER_LIKELY_MS - 1).word(), "running", "most are answered at once");
        desk.wait(1);
        assert!(matches!(desk.work(), Some(CardWork::Unknown { since_unix_ms, .. }) if since_unix_ms == asked));
        // The command ran, so somebody said yes.
        assert_eq!(desk.main("t1", RunReport::StepEnded).word(), "running");
    }

    #[test]
    fn a_question_belongs_to_the_agent_that_asks() {
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted)
            .report("t1", Some("s1"), RunReport::SubagentStarted)
            .main("t1", RunReport::StepEnded)
            .report("t1", Some("s1"), asks(AnswerSign::NextCall))
            .call("t1", None)
            .main("t1", RunReport::StepEnded);
        assert_eq!(desk.word(), "blocked", "the main agent goes on beside it");
        assert_eq!(desk.call("t1", Some("s1")).word(), "running");
        desk.report("t1", Some("s1"), asks(AnswerSign::StepEnd));
        assert_eq!(desk.report("t1", Some("s1"), RunReport::SubagentEnded { still_working: None }).word(), "running");
    }

    #[test]
    fn a_sub_agent_in_the_background_keeps_the_run_at_work() {
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted)
            .report("t1", Some("s1"), RunReport::SubagentStarted)
            .main("t1", RunReport::StepEnded)
            .main("t1", ended(TurnEnd::Completed, &["s1"]));
        assert_eq!(desk.wait(MINUTE_MS).word(), "running");
        // Its end wakes the main agent, with no gap in between.
        desk.report("t1", Some("s1"), RunReport::SubagentEnded { still_working: Some(vec![]) });
        assert_eq!(desk.word(), "running");
        desk.main("t2", RunReport::TurnStarted).wait(MINUTE_MS);
        assert_eq!(desk.word(), "running");
        desk.main("t2", ended(TurnEnd::Completed, &[]));
        assert_eq!(desk.settled(), "done");
        // One that wakes nobody ends the run.
        desk.main("t3", RunReport::TurnStarted).main("t3", ended(TurnEnd::Completed, &["s2"])).wait(MINUTE_MS);
        assert_eq!(desk.word(), "running", "the list alone names it");
        desk.report("t3", Some("s2"), RunReport::SubagentEnded { still_working: Some(vec![]) });
        let end = desk.now;
        desk.settled();
        assert_eq!(desk.work(), Some(CardWork::Done { since_unix_ms: end }));
    }

    #[test]
    fn stopping_a_turn_ends_what_was_inside_it_and_nothing_else() {
        // Inside: the harness reports no end of the sub-agent.
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted)
            .report("t1", Some("s1"), RunReport::SubagentStarted)
            .report("t1", Some("s1"), asks(AnswerSign::StepEnd))
            .main("t1", interrupted());
        assert_eq!(desk.settled(), "done");
        // Beside it: it goes on.
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted)
            .report("t1", Some("s1"), RunReport::SubagentStarted)
            .main("t1", RunReport::StepEnded)
            .main("t1", interrupted());
        assert_eq!(desk.settled(), "running");
        desk.report("t1", Some("s1"), RunReport::SubagentEnded { still_working: Some(vec![]) });
        assert_eq!(desk.settled(), "done");
    }

    #[test]
    fn a_stopped_turn_does_not_come_back() {
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted).main("t1", interrupted());
        // These were on their way when the user pressed the key.
        desk.call("t1", None)
            .main("t1", RunReport::StepEnded)
            .main("t1", asks(AnswerSign::StepEnd))
            .main("t1", ended(TurnEnd::Completed, &[]));
        assert_eq!(desk.settled(), "done");
        // A turn that a hook sent on after its end does.
        desk.main("t2", RunReport::TurnStarted).main("t2", ended(TurnEnd::Completed, &[])).wait(MINUTE_MS);
        assert_eq!(desk.word(), "done");
        assert_eq!(desk.call("t2", None).word(), "running");
        desk.main("t2", ended(TurnEnd::Completed, &[]));
        assert_eq!(desk.settled(), "done");
    }

    #[test]
    fn a_prompt_that_waits_is_the_next_turn() {
        for end in [ended(TurnEnd::Completed, &[]), interrupted()] {
            let mut desk = Desk::new();
            desk.main("t1", RunReport::TurnStarted).main("t1", RunReport::TurnStarted).main("t1", end.clone());
            assert_eq!(desk.settled(), "running", "{end:?}: the next turn has no report of its own");
            desk.call("t2", None).main("t2", ended(TurnEnd::Completed, &[]));
            assert_eq!(desk.settled(), "done", "{end:?}");
            // The user took the prompt back: nothing comes, and the harness
            // says so after a while.
            let mut desk = Desk::new();
            desk.main("t1", RunReport::TurnStarted).main("t1", RunReport::TurnStarted).main("t1", end.clone());
            let since_unix_ms = desk.now;
            desk.wait(MINUTE_MS).main("t1", RunReport::Idle);
            assert_eq!(desk.work(), Some(CardWork::Done { since_unix_ms }), "{end:?}");
        }
        // Taken in with the next step: then one end is the end.
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted)
            .main("t1", RunReport::TurnStarted)
            .main("t1", RunReport::StepEnded)
            .main("t1", ended(TurnEnd::Completed, &[]));
        assert_eq!(desk.settled(), "done");
        // Typed in the moment in which the turn was stopped.
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted).main("t1", interrupted()).main("t1", RunReport::TurnStarted);
        assert_eq!(desk.settled(), "running");
        desk.main("t2", ended(TurnEnd::Completed, &[]));
        assert_eq!(desk.settled(), "done");
    }

    #[test]
    fn a_report_of_the_turn_before_does_not_touch_the_next() {
        // A prompt waits, the user stops the turn, and the next one begins
        // 40 ms later: its first call can overtake the report.
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted)
            .report("t1", Some("s1"), RunReport::SubagentStarted)
            .report("t1", Some("s1"), asks(AnswerSign::StepEnd))
            .main("t1", asks(AnswerSign::StepEnd))
            .main("t1", RunReport::TurnStarted)
            .call("t2", None);
        assert_eq!(desk.word(), "running", "what was open in the turn before is over");
        desk.main("t1", interrupted());
        assert_eq!(desk.settled(), "running");
        desk.main("t1", RunReport::TurnStarted).main("t2", ended(TurnEnd::Completed, &[]));
        assert_eq!(desk.settled(), "done", "the late word of the prompt is not another prompt");
        // A turn nothing was heard of before its end has ended all the same.
        desk.main("t3", RunReport::TurnStarted).main("t4", ended(TurnEnd::Completed, &[]));
        assert_eq!(desk.settled(), "done");
    }

    #[test]
    fn a_session_that_is_over_is_opened_by_a_prompt_only() {
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted)
            .report("t1", Some("s1"), RunReport::SubagentStarted)
            .main("t1", RunReport::StepEnded)
            .main("t1", RunReport::SessionEnded);
        let since_unix_ms = desk.now;
        desk.report("t1", Some("s1"), RunReport::SubagentEnded { still_working: Some(vec!["s2".into()]) })
            .report("t1", Some("s2"), RunReport::SubagentStarted)
            .call("t1", None)
            .main("t1", ended(TurnEnd::Completed, &["s2"]))
            .settled();
        assert_eq!(desk.work(), Some(CardWork::Done { since_unix_ms }));
        assert_eq!(desk.main("t2", RunReport::TurnStarted).word(), "running", "resumed under the same name");
        // The end of an idle session is not the end of the work.
        desk.main("t2", ended(TurnEnd::Completed, &[]));
        let since_unix_ms = desk.now;
        desk.wait(MINUTE_MS).main("t2", RunReport::SessionEnded);
        assert_eq!(desk.work(), Some(CardWork::Done { since_unix_ms }));
    }

    #[test]
    fn what_cannot_be_followed_never_works_and_never_stops() {
        let mut desk = Desk::new();
        let not_followed = RunRef { turn_id: Some("t1".into()), followed: false };
        desk.runs.report(&agent("a", None), &not_followed, &RunReport::TurnStarted, desk.now);
        assert_eq!((desk.word(), desk.runs.not_followed(desk.now)), ("nothing", vec!["claude-code".to_owned()]));
        // Another harness, which says nothing about runs.
        let codex = AgentInfo { harness: "codex".into(), ..agent("c", None) };
        desk.runs.call(&codex, None, desk.now);
        desk.runs.notice(&codex, None, desk.now);
        assert_eq!(desk.runs.not_followed(desk.now), ["claude-code", "codex"]);
        // They keep the daemon from saying that nobody works, for an hour.
        let quiet = desk.now + DOUBT_MS;
        desk.now = quiet - MINUTE_MS;
        desk.runs.report(&agent("b", None), &run_ref("t1"), &RunReport::TurnStarted, desk.now);
        assert_eq!(desk.word(), "running");
        desk.runs.report(&agent("b", None), &run_ref("t1"), &ended(TurnEnd::Completed, &[]), desk.now);
        assert_eq!(desk.settled(), "nothing");
        desk.now = quiet;
        assert_eq!((desk.word(), desk.runs.not_followed(desk.now)), ("done", vec![]));
    }

    #[test]
    fn something_that_knows_nothing_about_runs_does_not_end_the_following() {
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted).wait(SILENCE_MS - SECOND);
        // The same session, through the gate of one of its tools.
        desk.runs.call(&agent("a", None), None, desk.now);
        assert_eq!(desk.wait(MINUTE_MS).word(), "running");
        assert!(desk.runs.not_followed(desk.now).is_empty());
        // The notice about the end, which comes after the report of it.
        desk.main("t1", ended(TurnEnd::Completed, &[]));
        desk.runs.notice(&agent("a", None), Some(&run_ref("t1")), desk.now);
        assert_eq!(desk.settled(), "done");
        desk.runs.answered(&agent("a", None), desk.now);
        assert_eq!(desk.word(), "done", "an answer that comes too late is no work");
        // A session nothing was known of before its end leaves nothing.
        desk.runs.report(&agent("b", None), &run_ref("t1"), &ended(TurnEnd::Completed, &[]), desk.now);
        desk.runs.notice(&agent("b", None), Some(&run_ref("t1")), desk.now);
        assert_eq!((desk.word(), desk.runs.not_followed(desk.now)), ("done", vec![]));
    }

    #[test]
    fn a_run_is_followed_from_its_first_prompt_on() {
        // The daemon started in the middle of a turn, or the session has the
        // hooks of an older version.
        let mut desk = Desk::new();
        desk.call("t1", None);
        let since_unix_ms = desk.now;
        desk.wait(MINUTE_MS);
        assert!(matches!(desk.work(), Some(CardWork::Unknown { since_unix_ms: at, .. }) if at == since_unix_ms));
        assert_eq!(desk.runs.not_followed(desk.now), ["claude-code"]);
        // An end that was reported was an end.
        desk.main("t1", ended(TurnEnd::Completed, &[]));
        assert_eq!((desk.word(), desk.runs.not_followed(desk.now)), ("done", vec![]));
        // With something in the background it is not over.
        desk.call("t2", None).main("t2", ended(TurnEnd::Completed, &["s1"]));
        assert_eq!(desk.word(), "unknown");
        assert_eq!(desk.main("t3", RunReport::TurnStarted).word(), "running");
        // The hooks were taken out while it worked.
        let not_followed = RunRef { turn_id: Some("t3".into()), followed: false };
        desk.runs.call(&agent("a", None), Some(&not_followed), desk.now);
        assert_eq!(desk.word(), "nothing");
    }

    #[test]
    fn a_daemon_that_has_just_started_does_not_know_until_it_has_seen_an_end() {
        let mut desk = Desk { runs: Runs::new(START), now: START };
        let since_start = Some(CardWork::Unknown { since_unix_ms: START, work_began_at_unix_ms: None });
        assert_eq!(desk.work(), since_start);
        desk.wait(MINUTE_MS).main("t1", RunReport::TurnStarted);
        assert_eq!(desk.word(), "running");
        desk.main("t1", ended(TurnEnd::Completed, &[]));
        let since_unix_ms = desk.now;
        desk.settled();
        assert_eq!(desk.work(), Some(CardWork::Done { since_unix_ms }));
        // An older session gives its first sign.
        desk.runs.call(&agent("b", None), Some(&run_ref("t1")), desk.now);
        assert_eq!(desk.word(), "unknown");
        let desk = Desk { runs: Runs::new(START), now: START + SILENCE_MS };
        assert_eq!(desk.work(), None, "nobody was heard of all this time");
    }

    #[test]
    fn a_request_for_the_phone_comes_first() {
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted);
        let began = desk.now;
        desk.main("t1", asks(AnswerSign::StepEnd));
        let waiting = Waiting {
            count: 3,
            sessions: 2,
            first_expires_at_unix_ms: desk.now + MINUTE_MS,
            oldest_issued_at_unix_ms: desk.now,
            question: CardQuestion::NotHere,
        };
        let work = |work_began_at_unix_ms| {
            Some(CardWork::WaitingForYou {
                pending_count: 3,
                first_expires_at_unix_ms: waiting.first_expires_at_unix_ms,
                running_count: 2,
                work_began_at_unix_ms,
                question: CardQuestion::NotHere,
            })
        };
        assert_eq!(desk.runs.work(Some(&waiting), desk.now), work(began));
        // From a harness that is not followed: it works at least since then.
        assert_eq!(Desk::new().runs.work(Some(&waiting), desk.now), work(waiting.oldest_issued_at_unix_ms));
        // The answer is a sign, however late it comes.
        desk.wait(SILENCE_MS - MINUTE_MS);
        desk.runs.answered(&agent("a", None), desk.now);
        desk.main("t1", RunReport::StepEnded);
        assert_eq!(desk.wait(SILENCE_MS - MINUTE_MS).word(), "running");
    }

    #[test]
    fn the_rows_are_bounded_and_the_last_end_is_kept() {
        let mut desk = Desk::new();
        for n in 0..MAX_ROWS + 20 {
            desk.now += 1;
            desk.runs.report(&agent(&format!("s{n}"), None), &run_ref("t"), &RunReport::TurnStarted, desk.now);
        }
        assert!(desk.runs.rows.len() <= MAX_ROWS);
        let mut desk = Desk::new();
        desk.main("t1", RunReport::TurnStarted).main("t1", ended(TurnEnd::Completed, &[])).wait(DOUBT_MS);
        desk.runs.report(&agent("b", None), &run_ref("t"), &RunReport::TurnStarted, desk.now);
        assert_eq!(desk.runs.rows.len(), 1);
    }
}
