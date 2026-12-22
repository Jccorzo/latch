//! A small log: recent lines are kept in memory, and printed when asked.

use std::collections::VecDeque;
use std::sync::Mutex;

/// How many recent lines are kept for [`crate::RelayHandle::log_lines`].
const KEPT_LINES: usize = 2000;

pub(crate) struct Log {
    to_stderr: bool,
    lines: Mutex<VecDeque<String>>,
}

impl Log {
    pub(crate) fn new(to_stderr: bool) -> Self {
        Log { to_stderr, lines: Mutex::new(VecDeque::new()) }
    }

    pub(crate) fn line(&self, text: String) {
        if self.to_stderr {
            eprintln!("latch-dev-relay: {text}");
        }
        let mut lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        if lines.len() == KEPT_LINES {
            lines.pop_front();
        }
        lines.push_back(text);
    }

    pub(crate) fn snapshot(&self) -> Vec<String> {
        self.lines.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
    }
}
