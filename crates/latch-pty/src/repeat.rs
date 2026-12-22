//! Notices that a program prints the same block of lines again and again,
//! such as one failing test run after another.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashSet, VecDeque};
use std::hash::{Hash, Hasher};

use latch_policy::normalise_output;
use latch_proto::event::{LoopInfo, LoopKind};

/// Shortest and longest block that is looked for, in lines. A block must
/// also have at least this many different lines: three equal lines in a row
/// are ordinary progress output.
const MIN_BLOCK: usize = 3;
const MAX_BLOCK: usize = 80;

/// Follows finished lines of output.
pub struct RepeatDetector {
    lines: VecDeque<(u64, String)>,
    limit: usize,
    /// Length of the block that was reported. Nothing is reported again
    /// until the repetition has ended.
    reported: Option<usize>,
}

impl RepeatDetector {
    /// Reports a block printed `limit` times in a row (at least twice).
    pub fn new(limit: usize) -> Self {
        RepeatDetector { lines: VecDeque::new(), limit: limit.max(2), reported: None }
    }

    /// Adds a line. Times, temporary paths and similar are ignored, so that
    /// two runs of one command look the same. Empty lines do not count.
    pub fn line(&mut self, text: &str) -> Option<LoopInfo> {
        let normal = normalise_output(text);
        if normal.trim().is_empty() {
            return None;
        }
        let mut hasher = DefaultHasher::new();
        normal.hash(&mut hasher);
        self.lines.push_back((hasher.finish(), text.trim_end().to_owned()));
        if self.lines.len() > MAX_BLOCK * self.limit {
            self.lines.pop_front();
        }
        if let Some(block) = self.reported {
            if self.repeats(block, 2) {
                return None;
            }
            self.reported = None;
        }
        let block = (MIN_BLOCK..=MAX_BLOCK).find(|block| self.repeats(*block, self.limit))?;
        let tail: Vec<&(u64, String)> = self.lines.iter().rev().take(block).collect();
        if tail.iter().map(|line| line.0).collect::<HashSet<_>>().len() < MIN_BLOCK {
            return None;
        }
        self.reported = Some(block);
        let shown: Vec<&str> = tail.iter().rev().take(5).map(|line| line.1.as_str()).collect();
        Some(LoopInfo {
            kind: LoopKind::Repeat,
            detail: format!("The same {block} lines were printed {} times in a row:\n{}", self.limit, shown.join("\n")),
            repeat_count: Some(self.limit as u32),
        })
    }

    /// Whether the last lines are one block of this length, `times` over.
    fn repeats(&self, block: usize, times: usize) -> bool {
        let count = self.lines.len();
        count >= block * times
            && (count - block * (times - 1)..count).rev().all(|at| self.lines[at].0 == self.lines[at - block].0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(detector: &mut RepeatDetector, text: &str) -> Vec<LoopInfo> {
        text.lines().filter_map(|line| detector.line(line)).collect()
    }

    fn failure(run: usize) -> String {
        format!("$ npm test\n\nFAIL cart.test.js {run}{run}ms\n  expected 2, got 3\nTests: 1 failed\n")
    }

    #[test]
    fn a_block_printed_three_times_is_reported_once() {
        let mut detector = RepeatDetector::new(3);
        feed(&mut detector, "starting\nreading files\n");
        assert!(feed(&mut detector, &(failure(1) + &failure(2))).is_empty());
        let found = feed(&mut detector, &failure(3));
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].kind, found[0].repeat_count), (LoopKind::Repeat, Some(3)));
        assert!(found[0].detail.contains("expected 2, got 3"), "{}", found[0].detail);
        assert!(feed(&mut detector, &(failure(4) + &failure(5))).is_empty());
        // Something else in between: a new loop is reported again.
        feed(&mut detector, "editing cart.js\nsaved\nnow what\n");
        assert_eq!(feed(&mut detector, &failure(6).repeat(3)).len(), 1);
    }

    #[test]
    fn changing_or_dull_output_is_not_a_loop() {
        let mut detector = RepeatDetector::new(3);
        let moving: String = (1..40).map(|n| format!("compiling part{n}.c\nok\n")).collect();
        assert!(feed(&mut detector, &moving).is_empty());
        assert!(feed(&mut detector, &"waiting...\n".repeat(500)).is_empty());
        assert!(feed(&mut detector, &"a\nb\n".repeat(500)).is_empty());
    }
}
