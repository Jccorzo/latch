//! Counts over the matrix.

use std::collections::BTreeMap;
use std::fmt::Write;

use serde::Serialize;

use crate::check::Lab;
use crate::matrix::{Adapter, Status, Tier, Wave};

/// Counts by status, tier, adapter and wave. Zero counts are listed too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub total: usize,
    /// Entries with a verdict from a test: `works`, `works_with_limits` or `broken`.
    pub tested: usize,
    pub by_status: BTreeMap<&'static str, usize>,
    pub by_tier: BTreeMap<&'static str, usize>,
    /// Entries whose first adapter is this one.
    pub by_primary_adapter: BTreeMap<&'static str, usize>,
    /// Entries that list this adapter at all, so the sum is higher than the total.
    pub by_any_adapter: BTreeMap<&'static str, usize>,
    pub by_wave: BTreeMap<&'static str, usize>,
}

const NO_ADAPTER: &str = "none";

impl Summary {
    pub fn new(lab: &Lab) -> Summary {
        let entries = &lab.entries;
        let count = |keep: &dyn Fn(&crate::matrix::Entry) -> bool| entries.iter().filter(|e| keep(e)).count();
        let mut by_primary_adapter: BTreeMap<_, _> =
            Adapter::ALL.iter().map(|a| (a.as_str(), count(&|e| e.primary_adapter() == Some(*a)))).collect();
        by_primary_adapter.insert(NO_ADAPTER, count(&|e| e.adapters.is_empty()));
        Summary {
            total: entries.len(),
            tested: lab.tested(),
            by_status: Status::ALL.iter().map(|s| (s.as_str(), count(&|e| e.lab_status == *s))).collect(),
            by_tier: Tier::ALL.iter().map(|t| (t.as_str(), count(&|e| e.tier == *t))).collect(),
            by_primary_adapter,
            by_any_adapter: Adapter::ALL.iter().map(|a| (a.as_str(), count(&|e| e.adapters.contains(a)))).collect(),
            by_wave: Wave::ALL.iter().map(|w| (w.as_str(), count(&|e| e.lab_wave == *w))).collect(),
        }
    }

    pub fn to_text(&self) -> String {
        let mut text = format!("{} of {} tested\n", self.tested, self.total);
        for (title, counts) in [
            ("status", &self.by_status),
            ("tier", &self.by_tier),
            ("primary adapter", &self.by_primary_adapter),
            ("any adapter", &self.by_any_adapter),
            ("wave", &self.by_wave),
        ] {
            let _ = write!(text, "\n{title}\n");
            for (name, count) in counts {
                let _ = writeln!(text, "  {name:<18}{count:>5}");
            }
        }
        text
    }
}
