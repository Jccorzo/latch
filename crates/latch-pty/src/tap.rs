//! The mailbox between the pass-through and the watcher.
//!
//! The thread that copies the program's output to the user puts a copy in
//! here after the user has it. Putting something in never waits for the
//! watcher: the lock is held only for as long as it takes to copy the bytes
//! or to take them all out.

use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use latch_proto::local::GateOutcome;

use crate::tracker::{Delivery, Typed};

/// Output that may wait to be looked at. When the watcher is further behind,
/// the waiting output is dropped.
const MAX_WAITING: usize = 16 * 1024 * 1024;

/// Output that was read while `typed` was the state of the keyboard.
#[derive(Debug)]
pub(crate) struct Chunk {
    pub bytes: Vec<u8>,
    pub typed: Typed,
}

/// News from the threads that talk to the daemon.
#[derive(Debug)]
pub(crate) enum News {
    Delivered(u64, Delivery),
    Answered(u64, Option<GateOutcome>),
}

/// Everything that happened since the last look.
#[derive(Debug, Default)]
pub(crate) struct Batch {
    pub chunks: Vec<Chunk>,
    pub news: Vec<News>,
    pub resized: Option<(u16, u16)>,
    /// The user typed, or the program was resumed.
    pub active: bool,
    /// Output was dropped before `chunks`.
    pub lost: bool,
    pub closed: bool,
    waiting: usize,
}

#[derive(Default)]
pub(crate) struct Tap {
    batch: Mutex<Batch>,
    arrived: Condvar,
}

impl Tap {
    fn change(&self, change: impl FnOnce(&mut Batch)) {
        change(&mut self.lock());
        self.arrived.notify_one();
    }

    fn lock(&self) -> MutexGuard<'_, Batch> {
        self.batch.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn output(&self, bytes: &[u8], typed: Typed) {
        self.change(|batch| {
            if batch.closed {
                return;
            }
            if batch.waiting + bytes.len() > MAX_WAITING {
                batch.chunks.clear();
                batch.waiting = 0;
                batch.lost = true;
            }
            batch.waiting += bytes.len();
            match batch.chunks.last_mut() {
                Some(last) if last.typed == typed && last.bytes.len() < 256 * 1024 => {
                    last.bytes.extend_from_slice(bytes)
                }
                _ => batch.chunks.push(Chunk { bytes: bytes.to_vec(), typed }),
            }
        });
    }

    pub fn news(&self, news: News) {
        self.change(|batch| batch.news.push(news));
    }

    pub fn resized(&self, rows: u16, columns: u16) {
        self.change(|batch| batch.resized = Some((rows, columns)));
    }

    pub fn active(&self) {
        self.change(|batch| batch.active = true);
    }

    /// Nothing more will be looked at.
    pub fn close(&self) {
        self.change(|batch| {
            batch.closed = true;
            batch.chunks.clear();
        });
    }

    /// Takes everything out. Waits until there is something, at most until
    /// `until`.
    pub fn take(&self, until: Option<Instant>) -> Batch {
        let mut batch = self.lock();
        loop {
            let left = until.map(|until| until.saturating_duration_since(Instant::now()));
            let empty = batch.chunks.is_empty() && batch.news.is_empty() && batch.resized.is_none() && !batch.active;
            if !empty || batch.closed || left == Some(Duration::ZERO) {
                let closed = batch.closed;
                return std::mem::replace(&mut *batch, Batch { closed, ..Batch::default() });
            }
            batch = match left {
                Some(left) => self.arrived.wait_timeout(batch, left).unwrap_or_else(|e| e.into_inner()).0,
                None => self.arrived.wait(batch).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_with_the_same_stamp_is_one_chunk_and_too_much_is_dropped() {
        let tap = Tap::default();
        let later = Typed { count: 1, enters: 0 };
        tap.output(b"a", Typed::default());
        tap.output(b"b", Typed::default());
        tap.output(b"c", later);
        let batch = tap.take(None);
        let seen: Vec<_> = batch.chunks.iter().map(|c| (c.bytes.as_slice(), c.typed)).collect();
        assert_eq!(seen, [(b"ab".as_slice(), Typed::default()), (b"c", later)]);
        assert!(!batch.lost);

        let big = vec![b'x'; MAX_WAITING / 2 + 1];
        tap.output(&big, later);
        tap.output(&big, later);
        let batch = tap.take(None);
        assert!(batch.lost);
        assert_eq!(batch.chunks.iter().map(|c| c.bytes.len()).sum::<usize>(), big.len());
        assert!(tap.take(Some(Instant::now())).chunks.is_empty());
    }
}
