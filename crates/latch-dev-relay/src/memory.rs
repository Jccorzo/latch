//! What the relay has taken: a decision, a message, the end of an event. The
//! same thing sent again is answered as the first time, and does nothing.

use std::collections::HashMap;

use latch_proto::relay::{RESULT_GRACE_MS, RESULT_LIFETIME_MS};

/// Most things remembered of one sender. With one more, the one that would be
/// forgotten next goes. The limit is per sender, so that one sender cannot
/// make the relay forget what it took from another.
const MAX_REMEMBERED_PER_SENDER: usize = 8192;

/// The things of one kind that were taken, by sender (a device or a
/// workstation), each with the time after which it is forgotten.
#[derive(Default)]
pub(crate) struct Memory(HashMap<String, HashMap<String, u64>>);

impl Memory {
    /// Whether `what` of `sender` was taken before.
    pub(crate) fn holds(&self, sender: &str, what: &str) -> bool {
        self.0.get(sender).is_some_and(|taken| taken.contains_key(what))
    }

    /// Remembers `what` until `forget_at`.
    pub(crate) fn remember(&mut self, sender: &str, what: String, forget_at: u64) {
        let taken = self.0.entry(sender.to_owned()).or_default();
        if taken.len() >= MAX_REMEMBERED_PER_SENDER && !taken.contains_key(&what) {
            if let Some(next) = taken.iter().min_by_key(|(_, at)| **at).map(|(what, _)| what.clone()) {
                taken.remove(&next);
            }
        }
        taken.insert(what, forget_at);
    }

    /// Forgets everything whose time is over.
    pub(crate) fn prune(&mut self, now: u64) {
        self.0.retain(|_, taken| {
            taken.retain(|_, forget_at| now <= *forget_at);
            !taken.is_empty()
        });
    }
}

/// Until when the relay remembers something it took about an event: for a
/// day, and until ten minutes after the event's expiry at least, which can be
/// later. `None` for an event the relay does not hold.
pub(crate) fn remember_until(now: u64, event_expires_at: Option<u64>) -> u64 {
    let day = now.saturating_add(RESULT_LIFETIME_MS);
    event_expires_at.map_or(day, |expires_at| day.max(expires_at.saturating_add(RESULT_GRACE_MS)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;

    #[test]
    fn a_full_memory_forgets_only_for_its_own_sender() {
        let mut memory = Memory::default();
        memory.remember("dev_a", "decision".into(), T0);
        for n in 0..=MAX_REMEMBERED_PER_SENDER {
            memory.remember("dev_b", format!("{n}"), T0 + 1 + n as u64);
        }
        assert!(memory.holds("dev_a", "decision"), "another device cannot push it out");
        assert!(!memory.holds("dev_b", "0"), "the one that would go next");
        assert!(memory.holds("dev_b", "1") && memory.holds("dev_b", &MAX_REMEMBERED_PER_SENDER.to_string()));
        // What is known already takes no new place.
        memory.remember("dev_b", "1".into(), T0 + 9);
        assert!(memory.holds("dev_b", "2"));

        memory.prune(T0);
        assert!(memory.holds("dev_a", "decision"));
        memory.prune(T0 + 1);
        assert!(!memory.holds("dev_a", "decision"));
        assert!(!memory.0.contains_key("dev_a"));
    }

    #[test]
    fn what_concerns_an_event_is_remembered_past_its_expiry() {
        let day = T0 + RESULT_LIFETIME_MS;
        assert_eq!(remember_until(T0, None), day);
        assert_eq!(remember_until(T0, Some(T0 + 60_000)), day);
        let long = T0 + 3 * RESULT_LIFETIME_MS;
        assert_eq!(remember_until(T0, Some(long)), long + RESULT_GRACE_MS);
    }
}
