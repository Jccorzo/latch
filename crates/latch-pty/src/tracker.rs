//! Decides when to tell the user something and when an answer may be typed.
//!
//! This is a plain state machine. It has no thread, no clock and no
//! input or output: it is told what the screen shows, how often the user has
//! typed and what time it is, and it returns what to do.
//!
//! # Prompts
//!
//! A prompt *appears* when the screen starts to match an entry of the table.
//! At that moment the number of times the user has typed is noted. If the
//! user types after that, no answer is typed for this prompt any more, also
//! when what they typed was deleted again and the screen looks as before.
//!
//! When nothing on the screen has changed for a while, the prompt is
//! announced: as a question that can be answered, if the entry allows it and
//! the user turned answering on, and otherwise as a notice. While a question
//! is open, any change of the screen and any typing withdraws it.

use std::time::{Duration, Instant};

use latch_proto::event::{LoopInfo, LoopKind};
use latch_proto::local::{DecidedBy, GateOutcome, Verdict};

use crate::keys;
use crate::patterns::{CursorRule, PatternTable, PromptKind, PromptPattern};
use crate::screen::Snapshot;

/// How often one prompt is asked about again when the screen around it
/// changes, before it is only a notice. A clock on the screen would otherwise
/// send a question a minute.
const MAX_QUESTIONS: u32 = 5;

/// Lines of the screen that go with a notice.
const EXCERPT_LINES: usize = 12;

/// The times that matter.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// How long the screen must not change before a prompt is announced.
    pub quiet: Duration,
    /// How long without output and input counts as a hang.
    pub hang_after: Duration,
    /// How long to wait before trying again when the user was not away or
    /// the daemon was not there.
    pub recheck: Duration,
}

/// Something to do.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Tell the user that the program waits.
    Announce {
        /// To be given back with the result.
        id: u64,
        /// Name of the entry that matched.
        prompt: String,
        /// The end of the screen, not scrubbed.
        excerpt: String,
    },
    /// Ask the user for an answer to type.
    Ask {
        /// To be given back with the result.
        id: u64,
        /// Name of the entry that matched.
        prompt: String,
        /// The end of the screen, not scrubbed.
        excerpt: String,
        /// A message can be typed, not only yes or no.
        free_text: bool,
    },
    /// Take the open question back.
    Withdraw,
    /// Report a hang.
    Hang {
        /// To be given back with the result.
        id: u64,
        /// What to report. The text is not scrubbed.
        info: LoopInfo,
    },
}

/// How telling the user went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The daemon took it, and the user is away.
    Sent,
    /// Not sent: the user is at the workstation, or there is no daemon.
    NotNow,
}

/// What to type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Typed first.
    pub keys: Vec<u8>,
    /// Typed a moment later. Programs read a message and Enter that arrive
    /// together as pasted text.
    pub then: Option<Vec<u8>>,
}

/// What to do with the outcome of a question.
#[derive(Debug, PartialEq, Eq)]
pub enum Verified {
    /// Type this, if the last checks also pass.
    Type(Answer),
    /// The user answered, but the answer does not fit any more.
    TooLate,
    /// Nothing to do.
    Nothing,
}

/// How often the user has typed, and how often a line was sent off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Typed {
    /// Counts reads from the keyboard that held typing.
    pub count: u64,
    /// Counts reads with Enter in them, and answers typed by Latch.
    pub enters: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Waiting for the screen to be quiet, and for this time.
    Waiting(Instant),
    /// A notice is on its way.
    Announcing(u64),
    /// A question is open.
    Asking(u64),
    /// Nothing more to do for this prompt.
    Done,
}

#[derive(Debug, Clone)]
struct Prompt {
    pattern: PromptPattern,
    /// The text that matched, for prompts that end at the cursor.
    text: String,
    typed: Typed,
    state: State,
    questions: u32,
    announced: bool,
}

/// See the module's documentation.
pub struct Tracker {
    table: PatternTable,
    program: String,
    timing: Timing,
    answers: bool,
    screen: Snapshot,
    changed: Instant,
    /// Last output, input or resumption.
    active: Instant,
    prompt: Option<Prompt>,
    previous: Option<Prompt>,
    hang: State,
    next_id: u64,
}

impl Tracker {
    /// `answers` is the user's choice to have answers typed.
    pub fn new(table: PatternTable, program: &str, timing: Timing, answers: bool, now: Instant) -> Tracker {
        Tracker {
            table,
            program: program.to_owned(),
            timing,
            answers,
            screen: Snapshot::default(),
            changed: now,
            active: now,
            prompt: None,
            previous: None,
            hang: State::Waiting(now),
            next_id: 0,
        }
    }

    /// The program printed something, or the user typed, or the program was
    /// resumed.
    pub fn activity(&mut self, now: Instant) {
        self.active = now;
        self.hang = State::Waiting(now);
    }

    /// The screen as it is after some output. `typed` is how often the user
    /// had typed when that output was read.
    pub fn screen(&mut self, screen: Snapshot, typed: Typed, now: Instant) -> Vec<Action> {
        if screen == self.screen {
            return Vec::new();
        }
        self.screen = screen;
        self.changed = now;
        let mut actions = Vec::new();
        if let Some(prompt) = &mut self.prompt {
            if matches!(prompt.state, State::Asking(_)) {
                prompt.state = State::Waiting(now);
                actions.push(Action::Withdraw);
            }
        }

        let found = self.table.find(&self.program, &self.screen).cloned();
        let text = self.screen.last_lines(1);
        let same = |old: &Prompt, new: &PromptPattern| {
            old.pattern.name == new.name && (new.cursor == CursorRule::Any || old.text == text)
        };
        self.prompt = match (self.prompt.take(), found) {
            // An Enter since then, typed by the user or by Latch, means that
            // the old question was answered and this is a new one.
            (Some(old), Some(new)) if same(&old, &new) && old.typed.enters == typed.enters => Some(old),
            (old, Some(new)) => {
                let before = old.or(self.previous.take());
                match before {
                    Some(before) if same(&before, &new) && before.typed.enters == typed.enters => Some(before),
                    _ => Some(Prompt {
                        pattern: new,
                        text,
                        typed,
                        state: State::Waiting(now),
                        questions: 0,
                        announced: false,
                    }),
                }
            }
            (old, None) => {
                self.previous = old.or(self.previous.take());
                None
            }
        };
        actions
    }

    /// Time has passed, or the user has typed.
    pub fn tick(&mut self, typed: Typed, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let quiet = now.saturating_duration_since(self.changed) >= self.timing.quiet;
        let excerpt = || self.screen.last_lines(EXCERPT_LINES);
        let mut id = || {
            self.next_id += 1;
            self.next_id
        };
        if let Some(prompt) = &mut self.prompt {
            let touched = prompt.typed.count != typed.count;
            if touched && matches!(prompt.state, State::Asking(_)) {
                // Somebody is at the keyboard. A notice can wait.
                prompt.state = State::Waiting(now + self.timing.recheck);
                actions.push(Action::Withdraw);
            }
            if let State::Waiting(until) = prompt.state {
                if quiet && now >= until {
                    let id = id();
                    let ask =
                        self.answers && !touched && prompt.pattern.is_answerable() && prompt.questions < MAX_QUESTIONS;
                    let name = prompt.pattern.name.clone();
                    if ask {
                        prompt.questions += 1;
                        prompt.state = State::Asking(id);
                        let free_text = prompt.pattern.kind == PromptKind::Text;
                        actions.push(Action::Ask { id, prompt: name, excerpt: excerpt(), free_text });
                    } else if prompt.announced {
                        prompt.state = State::Done;
                    } else {
                        prompt.state = State::Announcing(id);
                        actions.push(Action::Announce { id, prompt: name, excerpt: excerpt() });
                    }
                }
            }
        } else if let State::Waiting(until) = self.hang {
            let silent = now.saturating_duration_since(self.active);
            if silent >= self.timing.hang_after && now >= until {
                let id = id();
                self.hang = State::Announcing(id);
                let detail = format!(
                    "No output and no input for {} while the program is running. The end of the screen:\n{}",
                    duration_text(silent),
                    excerpt()
                );
                let info = LoopInfo { kind: LoopKind::Hang, detail, repeat_count: None };
                actions.push(Action::Hang { id, info });
            }
        }
        actions
    }

    /// When [`Tracker::tick`] has something to do next, if nothing happens
    /// before.
    pub fn next_tick(&self) -> Option<Instant> {
        match (&self.prompt, self.hang) {
            (Some(Prompt { state: State::Waiting(until), .. }), _) => {
                Some((self.changed + self.timing.quiet).max(*until))
            }
            (None, State::Waiting(until)) => Some((self.active + self.timing.hang_after).max(until)),
            _ => None,
        }
    }

    /// A notice was sent, or was not.
    pub fn delivered(&mut self, id: u64, delivery: Delivery, now: Instant) {
        let next = match delivery {
            Delivery::Sent => State::Done,
            Delivery::NotNow => State::Waiting(now + self.timing.recheck),
        };
        match &mut self.prompt {
            Some(prompt) if prompt.state == State::Announcing(id) => {
                prompt.state = next;
                prompt.announced = delivery == Delivery::Sent;
            }
            _ if self.hang == State::Announcing(id) => self.hang = next,
            _ => {}
        }
    }

    /// A question ended. `None`: the daemon could not be asked.
    ///
    /// Only what a person decided is ever typed. A policy rule, the action
    /// for a timeout and the like judge an action, and here nobody but the
    /// person who read the screen knows what the action is.
    pub fn answered(&mut self, id: u64, outcome: Option<GateOutcome>, typed: Typed, now: Instant) -> Verified {
        let person = outcome.as_ref().is_some_and(|outcome| {
            matches!(outcome.decided_by, DecidedBy::Phone | DecidedBy::Local) && outcome.verdict != Verdict::Ask
        });
        let prompt = match &mut self.prompt {
            Some(prompt) if prompt.state == State::Asking(id) => prompt,
            _ => return if person { Verified::TooLate } else { Verified::Nothing },
        };
        if !person {
            // Nobody was asked. That can change while the prompt is there.
            let later = outcome.is_none_or(|o| matches!(o.decided_by, DecidedBy::Present | DecidedBy::Offline));
            if later {
                prompt.questions -= 1;
            }
            prompt.state = if later { State::Waiting(now + self.timing.recheck) } else { State::Done };
            return Verified::Nothing;
        }
        prompt.state = State::Done;
        if prompt.typed.count != typed.count {
            return Verified::TooLate;
        }
        let outcome = outcome.expect("a person's decision has an outcome");
        let pattern = &prompt.pattern;
        let plain = |keys: &Option<Vec<u8>>| keys.clone().map(|keys| Answer { keys, then: None });
        let answer = match (pattern.kind, outcome.verdict) {
            (PromptKind::Approval, Verdict::Allow) => plain(&pattern.approve),
            (PromptKind::Approval, Verdict::Deny) => plain(&pattern.deny),
            // A message arrives as the reason of a "no". A bare yes or no
            // has nothing to type here.
            (PromptKind::Text, Verdict::Deny) => {
                let Some(reason) = outcome.reason else { return Verified::Nothing };
                match (keys::safe_message(&reason), &pattern.submit) {
                    (Some(text), Some(submit)) => Some(Answer { keys: text.into_bytes(), then: Some(submit.clone()) }),
                    _ => return Verified::TooLate,
                }
            }
            _ => None,
        };
        answer.map_or(Verified::Nothing, Verified::Type)
    }
}

fn duration_text(duration: Duration) -> String {
    match duration.as_secs() {
        seconds @ 0..=119 => format!("{seconds} seconds"),
        seconds => format!("{} minutes", seconds / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::Model;

    const MS: Duration = Duration::from_millis(1);
    const ASK: &str = "Create new file? (Y)es/(N)o [Yes]: ";

    /// A tracker with a screen, a clock and a keyboard.
    struct Desk {
        tracker: Tracker,
        model: Model,
        now: Instant,
        typed: Typed,
    }

    impl Desk {
        fn new(program: &str, answers: bool) -> Desk {
            let now = Instant::now();
            let timing = Timing { quiet: 100 * MS, hang_after: 5000 * MS, recheck: 1000 * MS };
            let tracker = Tracker::new(PatternTable::built_in(), program, timing, answers, now);
            Desk { tracker, model: Model::new(24, 80), now, typed: Typed::default() }
        }

        fn prints(&mut self, output: &str) -> Vec<Action> {
            self.model.feed(output.as_bytes());
            self.tracker.activity(self.now);
            self.tracker.screen(self.model.snapshot(), self.typed, self.now)
        }

        fn types(&mut self, enter: bool) -> Vec<Action> {
            self.typed.count += 1;
            self.typed.enters += u64::from(enter);
            self.tracker.activity(self.now);
            self.tracker.tick(self.typed, self.now)
        }

        fn wait(&mut self, ms: u32) -> Vec<Action> {
            self.now += ms * MS;
            self.tracker.tick(self.typed, self.now)
        }

        /// Shows a prompt, waits, and returns the question's identifier.
        fn asks(&mut self, output: &str) -> u64 {
            self.prints(output);
            match self.wait(100).as_slice() {
                [Action::Ask { id, .. }] => *id,
                other => panic!("no question: {other:?}"),
            }
        }

        fn decide(&mut self, id: u64, verdict: Verdict, decided_by: DecidedBy, reason: Option<&str>) -> Verified {
            let reason = reason.map(str::to_owned);
            let outcome =
                GateOutcome { verdict, decided_by, reason, edited_args: None, event_id: None, stop_run: false };
            self.tracker.answered(id, Some(outcome), self.typed, self.now)
        }
    }

    fn types(keys: &str) -> Verified {
        Verified::Type(Answer { keys: keys.into(), then: None })
    }

    #[test]
    fn a_prompt_is_announced_once_after_quiet() {
        let mut desk = Desk::new("other", true);
        desk.prints("Proceed? [Y/n] ");
        assert_eq!(desk.wait(99), []);
        let id = match desk.wait(1).as_slice() {
            // Not an answerable entry, so a notice even with answers on.
            [Action::Announce { id, prompt, excerpt }] => {
                assert_eq!((prompt.as_str(), excerpt.as_str()), ("yes-no", "Proceed? [Y/n]"));
                *id
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(desk.wait(10_000), []);
        desk.tracker.delivered(id, Delivery::Sent, desk.now);
        assert_eq!(desk.wait(10_000), []);
        // Output above the prompt does not announce it again.
        desk.prints("\r\x1b[Lmore\r\nProceed? [Y/n] ");
        assert_eq!(desk.wait(10_000), []);
    }

    #[test]
    fn a_notice_that_was_not_sent_is_tried_again_while_the_prompt_is_there() {
        let mut desk = Desk::new("other", false);
        desk.prints("Proceed? [Y/n] ");
        let [Action::Announce { id, .. }] = desk.wait(100)[..] else { panic!() };
        desk.tracker.delivered(id, Delivery::NotNow, desk.now);
        assert_eq!(desk.wait(999), []);
        assert!(matches!(desk.wait(1)[..], [Action::Announce { .. }]));
        desk.prints("y\r\ndone\r\n");
        assert_eq!(desk.wait(2000), []);
    }

    #[test]
    fn a_persons_answer_is_typed_and_no_other() {
        for (verdict, decided_by, expected) in [
            (Verdict::Allow, DecidedBy::Phone, types("y\r")),
            (Verdict::Deny, DecidedBy::Phone, types("n\r")),
            (Verdict::Allow, DecidedBy::Local, types("y\r")),
            (Verdict::Allow, DecidedBy::Policy, Verified::Nothing),
            (Verdict::Deny, DecidedBy::Policy, Verified::Nothing),
            (Verdict::Deny, DecidedBy::Timeout, Verified::Nothing),
            (Verdict::Ask, DecidedBy::Present, Verified::Nothing),
        ] {
            let mut desk = Desk::new("aider", true);
            let id = desk.asks(ASK);
            assert_eq!(desk.decide(id, verdict, decided_by, None), expected, "{verdict:?} {decided_by:?}");
            // The same answer cannot be used twice.
            assert_ne!(desk.decide(id, Verdict::Allow, DecidedBy::Phone, None), types("y\r"));
        }
    }

    #[test]
    fn answering_is_off_by_default_and_needs_an_answerable_entry() {
        let mut desk = Desk::new("aider", false);
        desk.prints(ASK);
        assert!(matches!(desk.wait(100)[..], [Action::Announce { .. }]));
    }

    #[test]
    fn typing_or_any_change_withdraws_the_question() {
        let mut desk = Desk::new("aider", true);
        let id = desk.asks(ASK);
        assert_eq!(desk.types(false), [Action::Withdraw]);
        assert_eq!(desk.decide(id, Verdict::Allow, DecidedBy::Phone, None), Verified::TooLate);

        let mut desk = Desk::new("aider", true);
        let id = desk.asks(ASK);
        // Something above the prompt changed. The prompt is still there, so
        // it is asked about again, with the new screen.
        assert_eq!(desk.prints(&format!("\r\x1b[Kbackground job failed\r\n{ASK}")), [Action::Withdraw]);
        assert_eq!(desk.decide(id, Verdict::Allow, DecidedBy::Phone, None), Verified::TooLate);
        assert!(matches!(desk.wait(100)[..], [Action::Ask { .. }]));
    }

    #[test]
    fn deleting_what_was_typed_does_not_make_the_prompt_answerable_again() {
        let mut desk = Desk::new("aider", true);
        desk.prints(ASK);
        desk.types(false);
        desk.prints("x");
        desk.types(false);
        desk.prints("\x08 \x08");
        assert!(matches!(desk.wait(100)[..], [Action::Announce { .. }]));
    }

    #[test]
    fn typing_between_appearing_and_the_question_counts() {
        let mut desk = Desk::new("aider", true);
        desk.prints(ASK);
        desk.wait(50);
        desk.types(false);
        assert!(matches!(desk.wait(100)[..], [Action::Announce { .. }]));
    }

    #[test]
    fn the_next_question_is_a_new_prompt() {
        let mut desk = Desk::new("aider", true);
        desk.asks(ASK);
        // The user answers at the keyboard, and the same question comes for
        // the next file, all seen as one change.
        desk.types(true);
        desk.prints(&format!("y\r\n{ASK}"));
        let [Action::Ask { id, .. }] = desk.wait(100)[..] else { panic!() };
        assert_eq!(desk.decide(id, Verdict::Allow, DecidedBy::Phone, None), types("y\r"));
        // And after an answer that Latch typed.
        desk.typed.enters += 1;
        desk.prints(&format!("y\r\n{ASK}"));
        assert!(matches!(desk.wait(100)[..], [Action::Ask { .. }]));
    }

    #[test]
    fn a_prompt_with_a_restless_screen_is_asked_about_a_few_times_only() {
        let mut desk = Desk::new("aider", true);
        desk.prints(&format!("\x1b[10;1H{ASK}"));
        let mut asked = 0;
        for minute in 0..20 {
            asked += desk.wait(100).iter().filter(|a| matches!(a, Action::Ask { .. })).count();
            desk.prints(&format!("\x1b7\x1b[5;1H12:{minute:02}\x1b8"));
        }
        assert_eq!(asked, MAX_QUESTIONS as usize);
    }

    #[test]
    fn a_question_nobody_got_is_asked_again_later() {
        let mut desk = Desk::new("aider", true);
        let mut id = desk.asks(ASK);
        for _ in 0..20 {
            desk.decide(id, Verdict::Ask, DecidedBy::Present, None);
            assert_eq!(desk.wait(999), []);
            let [Action::Ask { id: next, .. }] = desk.wait(1)[..] else { panic!() };
            id = next;
        }
        desk.decide(id, Verdict::Deny, DecidedBy::Timeout, None);
        assert_eq!(desk.wait(100_000), []);
    }

    #[test]
    fn a_message_is_typed_only_into_a_prompt_for_text() {
        let mut desk = Desk::new("aider", true);
        let id = desk.asks("> ");
        let typed = desk.decide(id, Verdict::Deny, DecidedBy::Phone, Some("add tests\nplease"));
        let answer = Answer { keys: b"add tests please".to_vec(), then: Some(b"\r".to_vec()) };
        assert_eq!(typed, Verified::Type(answer));
        for (verdict, reason, expected) in [
            (Verdict::Allow, None, Verified::Nothing),
            (Verdict::Deny, None, Verified::Nothing),
            (Verdict::Deny, Some("!rm -rf ."), Verified::TooLate),
        ] {
            let mut desk = Desk::new("aider", true);
            let id = desk.asks("> ");
            assert_eq!(desk.decide(id, verdict, DecidedBy::Phone, reason), expected);
        }
        let mut desk = Desk::new("aider", true);
        let id = desk.asks(ASK);
        // At a yes or no question the text is not typed, only "no".
        assert_eq!(desk.decide(id, Verdict::Deny, DecidedBy::Phone, Some("use a map")), types("n\r"));
    }

    #[test]
    fn a_hang_is_reported_once_and_not_while_a_prompt_waits() {
        let mut desk = Desk::new("other", false);
        desk.prints("compiling\r\n");
        assert_eq!(desk.wait(4999), []);
        let actions = desk.wait(1);
        let [Action::Hang { id, info }] = &actions[..] else { panic!("{actions:?}") };
        assert_eq!(info.kind, LoopKind::Hang);
        assert!(info.detail.contains("5 seconds") && info.detail.contains("compiling"), "{}", info.detail);
        desk.tracker.delivered(*id, Delivery::Sent, desk.now);
        assert_eq!(desk.wait(100_000), []);
        desk.types(false);
        assert_eq!(desk.wait(4999), []);
        assert!(matches!(desk.wait(1)[..], [Action::Hang { .. }]));

        let mut desk = Desk::new("other", false);
        desk.prints("Proceed? [Y/n] ");
        let [Action::Announce { id, .. }] = desk.wait(100)[..] else { panic!() };
        desk.tracker.delivered(id, Delivery::Sent, desk.now);
        assert_eq!(desk.wait(100_000), []);
    }
}
