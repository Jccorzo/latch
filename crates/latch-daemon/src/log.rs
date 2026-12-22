//! The daemon's log file.
//!
//! One JSON object per line, written to `<home>/logs/latchd.log`. When the
//! file would grow past its size limit it is renamed to `latchd.log.1`
//! (older files move to `.2`, `.3`), and a new file is started.
//!
//! What is logged: identifiers, sizes, counts and outcomes. What is never
//! logged, at any level: command text, tool arguments, diffs, steering text,
//! pairing links, keys and session state. Callers pass fields one by one, so
//! this rule is kept at each call, not by a filter here.
//!
//! Lines go through a bounded queue to a writer thread. A slow or full disk
//! therefore never delays a request: when the queue is full, the line is
//! dropped and counted.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};

use serde_json::Value;

/// Lines waiting for the writer thread.
const QUEUE_LINES: usize = 1024;

/// How much a log line says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Something failed and a request or a device is affected.
    Error,
    /// Something unexpected that the daemon worked around.
    Warn,
    /// Normal operation: requests, decisions, connections.
    Info,
    /// Detail for finding problems.
    Debug,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }

    /// Reads a level name as written in the configuration.
    pub fn parse(text: &str) -> Option<Level> {
        match text {
            "error" => Some(Level::Error),
            "warn" => Some(Level::Warn),
            "info" => Some(Level::Info),
            "debug" => Some(Level::Debug),
            _ => None,
        }
    }
}

/// Where and how the log is written.
#[derive(Debug, Clone)]
pub struct LogOptions {
    /// Lines above this level are not written.
    pub level: Level,
    /// The file is rotated before it grows past this size.
    pub max_bytes: u64,
    /// How many rotated files are kept.
    pub keep_files: u32,
    /// Also print each line to standard error.
    pub to_stderr: bool,
}

impl Default for LogOptions {
    fn default() -> Self {
        LogOptions { level: Level::Info, max_bytes: 5 * 1024 * 1024, keep_files: 3, to_stderr: false }
    }
}

enum Message {
    Line(String),
    /// Answered once everything before it is on disk.
    Flush(SyncSender<()>),
}

struct Inner {
    level: Level,
    queue: Option<SyncSender<Message>>,
    dropped: AtomicU64,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// A handle for writing log lines. Cheap to clone.
#[derive(Clone)]
pub struct Logger {
    inner: Arc<Inner>,
}

impl Logger {
    /// Opens the log in `dir`, creating the directory (mode `0700`) and the
    /// file (mode `0600`) when missing.
    pub fn open(dir: &Path, options: LogOptions) -> std::io::Result<Logger> {
        create_private_dir(dir)?;
        let path = dir.join("latchd.log");
        let file = open_append(&path)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        let (queue, lines) = sync_channel(QUEUE_LINES);
        let mut writer = Writer { path, file, size, options: options.clone() };
        let thread = std::thread::Builder::new().name("latchd-log".into()).spawn(move || writer.run(lines))?;
        Ok(Logger {
            inner: Arc::new(Inner {
                level: options.level,
                queue: Some(queue),
                dropped: AtomicU64::new(0),
                writer: Mutex::new(Some(thread)),
            }),
        })
    }

    /// A logger that writes nothing.
    pub fn disabled() -> Logger {
        Logger {
            inner: Arc::new(Inner {
                level: Level::Error,
                queue: None,
                dropped: AtomicU64::new(0),
                writer: Mutex::new(None),
            }),
        }
    }

    /// Writes one line: the time, the level, a short event name and the
    /// given fields. Never blocks.
    pub fn log(&self, level: Level, event: &str, fields: &[(&str, Value)]) {
        let Some(queue) = &self.inner.queue else { return };
        if level > self.inner.level {
            return;
        }
        let mut line = String::with_capacity(96);
        line.push_str("{\"t\":");
        line.push_str(&latch_proto::ids::unix_ms().to_string());
        line.push_str(",\"level\":\"");
        line.push_str(level.as_str());
        line.push_str("\",\"event\":");
        line.push_str(&Value::from(event).to_string());
        let dropped = self.inner.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            line.push_str(",\"dropped_lines\":");
            line.push_str(&dropped.to_string());
        }
        for (name, value) in fields {
            line.push(',');
            line.push_str(&Value::from(*name).to_string());
            line.push(':');
            line.push_str(&value.to_string());
        }
        line.push_str("}\n");
        if let Err(TrySendError::Full(_)) = queue.try_send(Message::Line(line)) {
            self.inner.dropped.fetch_add(dropped + 1, Ordering::Relaxed);
        }
    }

    /// Writes a line at [`Level::Error`].
    pub fn error(&self, event: &str, fields: &[(&str, Value)]) {
        self.log(Level::Error, event, fields);
    }

    /// Writes a line at [`Level::Warn`].
    pub fn warn(&self, event: &str, fields: &[(&str, Value)]) {
        self.log(Level::Warn, event, fields);
    }

    /// Writes a line at [`Level::Info`].
    pub fn info(&self, event: &str, fields: &[(&str, Value)]) {
        self.log(Level::Info, event, fields);
    }

    /// Writes a line at [`Level::Debug`].
    pub fn debug(&self, event: &str, fields: &[(&str, Value)]) {
        self.log(Level::Debug, event, fields);
    }

    /// Waits until every line logged so far is written, for at most two
    /// seconds. Used at shutdown and by tests that read the file.
    pub fn flush(&self) {
        let Some(queue) = &self.inner.queue else { return };
        let (done, wait) = sync_channel(1);
        if queue.send(Message::Flush(done)).is_ok() {
            let _ = wait.recv_timeout(std::time::Duration::from_secs(2));
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Closing the queue ends the writer thread once it has written what
        // was queued.
        self.queue = None;
        if let Some(thread) = self.writer.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = thread.join();
        }
    }
}

struct Writer {
    path: PathBuf,
    file: File,
    size: u64,
    options: LogOptions,
}

impl Writer {
    fn run(&mut self, lines: Receiver<Message>) {
        while let Ok(message) = lines.recv() {
            match message {
                Message::Line(line) => self.write(&line),
                Message::Flush(done) => {
                    let _ = self.file.flush();
                    let _ = done.send(());
                }
            }
        }
        let _ = self.file.flush();
    }

    /// Writes one line. Errors are ignored: there is nowhere to report them.
    fn write(&mut self, line: &str) {
        if self.options.to_stderr {
            eprint!("latchd: {line}");
        }
        if self.size > 0 && self.size + line.len() as u64 > self.options.max_bytes {
            self.rotate();
        }
        if self.file.write_all(line.as_bytes()).is_ok() {
            self.size += line.len() as u64;
        }
    }

    fn rotated(&self, number: u32) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".{number}"));
        PathBuf::from(name)
    }

    fn rotate(&mut self) {
        let _ = self.file.flush();
        let keep = self.options.keep_files;
        if keep == 0 {
            // Nothing is kept: start the same file again.
            if let Ok(file) = OpenOptions::new().write(true).truncate(true).open(&self.path) {
                self.file = file;
                self.size = 0;
            }
            return;
        }
        let _ = std::fs::remove_file(self.rotated(keep));
        for number in (1..keep).rev() {
            let _ = std::fs::rename(self.rotated(number), self.rotated(number + 1));
        }
        if std::fs::rename(&self.path, self.rotated(1)).is_err() {
            return;
        }
        if let Ok(file) = open_append(&self.path) {
            self.file = file;
            self.size = 0;
        }
    }
}

fn open_append(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Creates a directory that only its owner can enter.
pub(crate) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn lines(path: &Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("every log line is JSON"))
            .collect()
    }

    #[test]
    fn lines_are_json_with_time_level_event_and_fields() {
        let dir = tempfile::tempdir().unwrap();
        let log = Logger::open(dir.path(), LogOptions::default()).unwrap();
        log.info("gate.answered", &[("event_id", json!("evt_1")), ("bytes", json!(12))]);
        log.debug("not.written", &[]);
        log.error("with \"quotes\"\n", &[("text", json!("a\nb"))]);
        log.flush();
        let written = lines(&dir.path().join("latchd.log"));
        assert_eq!(written.len(), 2);
        assert_eq!(written[0]["event"], "gate.answered");
        assert_eq!(written[0]["level"], "info");
        assert_eq!(written[0]["event_id"], "evt_1");
        assert_eq!(written[0]["bytes"], 12);
        assert!(written[0]["t"].as_u64().unwrap() > 0);
        assert_eq!(written[1]["event"], "with \"quotes\"\n");
        assert_eq!(written[1]["text"], "a\nb");
    }

    #[test]
    fn the_file_is_rotated_by_size_and_old_files_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let options = LogOptions { max_bytes: 400, keep_files: 2, ..LogOptions::default() };
        let log = Logger::open(dir.path(), options).unwrap();
        for number in 0..40 {
            log.info("line", &[("number", json!(number)), ("padding", json!("x".repeat(40)))]);
            // The queue is bounded; keep the writer up to date so that no
            // line is dropped in this test.
            log.flush();
        }
        let current = dir.path().join("latchd.log");
        assert!(std::fs::metadata(&current).unwrap().len() <= 400);
        assert!(dir.path().join("latchd.log.1").exists());
        assert!(dir.path().join("latchd.log.2").exists());
        assert!(!dir.path().join("latchd.log.3").exists());
        // The newest line is in the current file, and files hold whole lines.
        let newest = lines(&current);
        assert_eq!(newest.last().unwrap()["number"], 39);
        let older = lines(&dir.path().join("latchd.log.1"));
        assert!(older.last().unwrap()["number"].as_u64().unwrap() < newest[0]["number"].as_u64().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn the_log_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        let log = Logger::open(&logs, LogOptions::default()).unwrap();
        log.info("x", &[]);
        log.flush();
        assert_eq!(std::fs::metadata(&logs).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(logs.join("latchd.log")).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn a_disabled_logger_does_nothing() {
        let log = Logger::disabled();
        log.error("x", &[]);
        log.flush();
    }
}
