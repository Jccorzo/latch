//! When the states for the card go to the relay.
//!
//! What a state says comes from [`crate::runs`]. This module holds what the
//! relay has been told on the current connection, and decides whether it is
//! time to tell it something: at once after a login, when something
//! changed, and now and then when nothing did, so that a phone can tell a
//! quiet workstation from a broken one.
//!
//! Every update is the whole truth, so nothing is kept to be sent again: an
//! update that is lost is made good by the next one.
//!
//! It also says when the key that seals a phone's states moves on
//! ([`KeyInUse`]).

use std::collections::BTreeSet;

use latch_crypto::card::CardKey;
use latch_proto::card::{CardWork, CARD_DEVICES_MAX, CARD_REPEAT_MS, CARD_STEP_MS, MIN_CARD_UPDATES_PER_MINUTE};
use latch_proto::ids::is_valid_id;
use latch_proto::phone::MAX_CLOCK_SKEW_MS;
use tokio::time::Instant;

/// The least time between two updates. Every relay takes this many.
const SPACING_MS: u64 = 60_000 / MIN_CARD_UPDATES_PER_MINUTE as u64;

/// What an update says, before it is sealed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Update {
    /// Whether a card should be on show.
    pub needed: bool,
    /// The state of each device that gets one, in identifier order.
    pub states: Vec<(String, CardWork)>,
}

/// The key that seals the states for one phone. It is always the one that
/// the device's file has: the engine writes the file first and changes this
/// after it ([`crate::engine`]).
#[derive(Debug)]
pub struct KeyInUse {
    /// The key.
    pub key: CardKey,
    /// Since when it is in use, by this computer's clock.
    pub since_unix_ms: u64,
    /// The last try to move it could not be written: not again before this.
    pub again_at: Option<Instant>,
}

/// What to do with a key that is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMove {
    /// Go on with it.
    Stay,
    /// Its day is over: take the next one.
    Step,
    /// The clock was set back behind the time the key came into use. Its day
    /// begins again now, or it could be in use for as long as the clock was
    /// wrong.
    CountAgain,
}

impl KeyInUse {
    /// What is due at `now`. A clock that jumped a year ahead makes one step
    /// due and not 365: a step is a counter, not a date.
    pub fn due(&self, now: u64) -> KeyMove {
        if self.again_at.is_some_and(|at| Instant::now() < at) {
            return KeyMove::Stay;
        }
        match now.checked_sub(self.since_unix_ms) {
            None => KeyMove::CountAgain,
            Some(in_use) if in_use >= CARD_STEP_MS => KeyMove::Step,
            Some(_) => KeyMove::Stay,
        }
    }
}

/// What the relay of the current connection said, and what it was told.
#[derive(Debug, Default)]
enum Line {
    /// Not connected, or the relay has not said yet who wants the card. One
    /// that does not know the card never does.
    #[default]
    Quiet,
    Open {
        /// The devices that want the card, each once, in identifier order.
        wanted: Vec<String>,
        told: Told,
    },
}

/// What the relay was told on this connection, as far as it still holds it.
#[derive(Debug, Default)]
enum Told {
    #[default]
    Nothing,
    /// An update at this time. The relay has named the devices anew since: it
    /// forgets the states of one that stops wanting the card, and one list
    /// can stand for a phone that stopped and began again. So what it holds
    /// is not known.
    Before { at: u64 },
    /// This update, at this time.
    This { at: u64, update: Update },
}

/// The sending side of the card.
#[derive(Debug, Default)]
pub struct Cards {
    line: Line,
    /// The time in the newest state that was sent, by this process or an
    /// earlier one: the engine keeps it in a file of its own.
    last_said: u64,
}

impl Cards {
    /// Goes on after the state that was said last at `last_said`.
    pub fn after(last_said: u64) -> Cards {
        Cards { line: Line::Quiet, last_said }
    }

    /// The connection ended, or a new one began.
    pub fn reset(&mut self) {
        self.line = Line::Quiet;
    }

    /// The relay says which devices want the card. It is not trusted to keep
    /// to the form: each counts once, and no more than there can be.
    pub fn set_wanted(&mut self, device_ids: impl IntoIterator<Item = String>) {
        let mut wanted = BTreeSet::new();
        for id in device_ids.into_iter().filter(|id| is_valid_id(id)) {
            if wanted.len() == CARD_DEVICES_MAX {
                break;
            }
            wanted.insert(id);
        }
        let told = match &self.line {
            Line::Quiet | Line::Open { told: Told::Nothing, .. } => Told::Nothing,
            Line::Open { told: Told::Before { at } | Told::This { at, .. }, .. } => Told::Before { at: *at },
        };
        self.line = Line::Open { wanted: wanted.into_iter().collect(), told };
    }

    /// The devices that want the card, as far as the relay has said.
    pub fn wanted(&self) -> &[String] {
        match &self.line {
            Line::Open { wanted, .. } => wanted,
            Line::Quiet => &[],
        }
    }

    /// Whether `update` should go out now.
    pub fn is_due(&self, update: &Update, now: u64) -> bool {
        let Line::Open { wanted, told } = &self.line else { return false };
        if wanted.is_empty() {
            return false;
        }
        let (at, is_known) = match told {
            Told::Nothing => return true,
            Told::Before { at } => (*at, false),
            Told::This { at, update: told } => (*at, told == update),
        };
        // A clock that was set back must not stop the updates.
        let Some(since) = now.checked_sub(at) else { return true };
        if is_known {
            update.needed && since >= CARD_REPEAT_MS
        } else {
            since >= SPACING_MS
        }
    }

    /// The time to write into the states of the next update: later than in
    /// all before it, also when the clock was set back.
    ///
    /// Not when the last one lies further ahead than clocks may differ: no
    /// phone takes a state from there, nor lets one it has from there stand
    /// in the way (`latch_proto::card::CardNews`). Then the clock counts.
    pub fn next_said(&mut self, now: u64) -> u64 {
        self.last_said = match self.last_said.saturating_add(1) {
            next if next > now.saturating_add(MAX_CLOCK_SKEW_MS) => now,
            next => next.max(now),
        };
        self.last_said
    }

    /// `update` went out.
    pub fn told(&mut self, update: Update, now: u64) {
        if let Line::Open { told, .. } = &mut self.line {
            *told = Told::This { at: now, update };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_000_000_000;

    fn update(since_unix_ms: u64) -> Update {
        Update { needed: true, states: vec![("dev_1".into(), CardWork::Done { since_unix_ms })] }
    }

    #[test]
    fn a_key_stays_a_day_by_the_clock_there_is() {
        let key = CardKey::from_parts("wks_1", "dev_1", [5; 16], 0, [6; 32]);
        let mut in_use = KeyInUse { key, since_unix_ms: T0, again_at: None };
        assert_eq!(in_use.due(T0), KeyMove::Stay);
        assert_eq!(in_use.due(T0 + CARD_STEP_MS - 1), KeyMove::Stay);
        assert_eq!(in_use.due(T0 + CARD_STEP_MS), KeyMove::Step);
        assert_eq!(in_use.due(u64::MAX), KeyMove::Step);
        assert_eq!(in_use.due(T0 - 1), KeyMove::CountAgain);
        // It could not be written a moment ago.
        in_use.again_at = Some(Instant::now() + std::time::Duration::from_secs(60));
        assert_eq!((in_use.due(T0 - 1), in_use.due(u64::MAX)), (KeyMove::Stay, KeyMove::Stay));
    }

    #[test]
    fn a_change_goes_out_at_most_every_two_seconds_and_no_change_every_ten_minutes() {
        let mut cards = Cards::default();
        assert!(!cards.is_due(&update(1), T0), "the relay has not said who wants it");
        cards.set_wanted(Vec::new());
        assert!(!cards.is_due(&update(1), T0), "nobody does");
        cards.set_wanted(vec!["dev_1".into()]);
        assert!(cards.is_due(&update(1), T0));
        // Not sent, for example because the line is busy: still due.
        assert!(cards.is_due(&update(1), T0));
        cards.told(update(1), T0);
        assert!(!cards.is_due(&update(1), T0 + CARD_REPEAT_MS - 1));
        assert!(cards.is_due(&update(1), T0 + CARD_REPEAT_MS));
        assert!(!cards.is_due(&update(2), T0 + 1999));
        assert!(cards.is_due(&update(2), T0 + 2000));
        assert!(cards.is_due(&update(1), T0 - 60_000), "the clock was set back");
        // "Not needed" is said once.
        cards.told(Update::default(), T0);
        assert!(!cards.is_due(&Update::default(), T0 + 10 * CARD_REPEAT_MS));
        assert!(cards.is_due(&update(1), T0 + 2000));
        // More devices do not start the count again; a login does.
        cards.set_wanted(vec!["dev_1".into(), "dev_2".into()]);
        assert!(!cards.is_due(&update(1), T0 + 1));
        cards.reset();
        assert!(cards.wanted().is_empty() && !cards.is_due(&update(1), T0 + 2000));
        cards.set_wanted(vec!["dev_1".into()]);
        assert!(cards.is_due(&Update::default(), T0 + 1), "the relay may hold an older state");
    }

    /// A relay forgets the states of a phone that turns the card off. When it
    /// is on again, the same state is news to the relay, and it is due as soon
    /// as any other: not ten minutes later.
    #[test]
    fn a_phone_that_turns_the_card_off_and_on_is_told_again() {
        for between in [vec![], vec!["dev_2".to_owned()], vec!["dev_1".to_owned()]] {
            let mut cards = Cards::default();
            cards.set_wanted(vec!["dev_1".into()]);
            cards.told(update(1), T0);
            assert!(!cards.is_due(&update(1), T0 + 60_000));
            // The last case is a relay that was quick, and says only how it is
            // in the end.
            cards.set_wanted(between.clone());
            cards.set_wanted(vec!["dev_1".into()]);
            assert!(!cards.is_due(&update(1), T0 + 1999), "{between:?}: a list does not make the daemon talk faster");
            assert!(cards.is_due(&update(1), T0 + 2000), "{between:?}");
        }
    }

    /// The list comes from the relay, which nobody has to trust.
    #[test]
    fn a_list_of_devices_names_each_once_and_no_more_than_there_can_be() {
        let mut cards = Cards::default();
        let twice = ["dev_2", "dev_1", "dev_2", "dev_1", "", "no name", "dev_2"].map(str::to_owned).to_vec();
        cards.set_wanted(twice);
        assert_eq!(cards.wanted(), ["dev_1", "dev_2"]);
        cards.set_wanted((0..100_000).map(|n| format!("dev_{n:06}")));
        assert_eq!(cards.wanted().len(), latch_proto::card::CARD_DEVICES_MAX);
    }

    #[test]
    fn every_state_is_later_than_the_one_before() {
        let mut cards = Cards::default();
        assert_eq!(cards.next_said(T0), T0);
        assert_eq!(cards.next_said(T0), T0 + 1);
        assert_eq!(cards.next_said(T0 - 5000), T0 + 2);
        cards.reset();
        assert_eq!(cards.next_said(T0 + 1), T0 + 3);
        assert_eq!(cards.next_said(T0 + 9), T0 + 9);
        // After a restart too.
        assert_eq!(Cards::after(T0 + 60_000).next_said(T0), T0 + 60_001);
        // The clock was ahead by more than a phone puts up with, and is right
        // now.
        assert_eq!(Cards::after(T0 + MAX_CLOCK_SKEW_MS).next_said(T0), T0);
        assert_eq!(Cards::after(T0 + MAX_CLOCK_SKEW_MS - 1).next_said(T0), T0 + MAX_CLOCK_SKEW_MS);
        assert_eq!(Cards::after(u64::MAX).next_said(T0), T0);
    }
}
