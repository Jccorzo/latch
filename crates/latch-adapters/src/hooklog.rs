//! The diagnostics log for hook processes.
//!
//! A harness reads a hook's standard output as the hook's answer, so
//! diagnostics must never go there. They go to one append-only file under the
//! Latch home directory instead. Writing the log must not be able to break
//! the hook either: every error here is swallowed.
//!
//! Lines look like this:
//!
//! ```text
//! 2026-12-22T09:15:02.118Z 4242 WARN claude: PreToolUse: no decision: latchd is not reachable
//! ```
//!
//! Callers must not log tool arguments, commands or message text. Those can
//! hold secrets, and the log is a plain file.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The log is rotated when it grows past this size.
pub const MAX_LOG_BYTES: u64 = 1024 * 1024;

/// Longest message kept on one line, in characters.
pub const MAX_MESSAGE_CHARS: usize = 2000;

/// Where hook processes log, for a given Latch home directory.
pub fn default_log_path(latch_home: &Path) -> PathBuf {
    latch_home.join("logs").join("hooks.log")
}

/// How serious a log line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

/// Appends lines to the hook log. Cheap to create: the file is opened for
/// each line, so a hook that logs nothing touches nothing.
#[derive(Debug, Clone)]
pub struct HookLog {
    path: Option<PathBuf>,
    component: String,
}

impl HookLog {
    /// A log that appends to `path`. `component` names the adapter and is put
    /// on every line.
    pub fn new(path: impl Into<PathBuf>, component: &str) -> Self {
        HookLog { path: Some(path.into()), component: component.to_owned() }
    }

    /// A log that drops everything.
    pub fn disabled() -> Self {
        HookLog { path: None, component: String::new() }
    }

    /// Logs something expected, such as the verdict of a call.
    pub fn info(&self, message: &str) {
        self.write(Level::Info, message);
    }

    /// Logs a failure that made the hook give no answer.
    pub fn warn(&self, message: &str) {
        self.write(Level::Warn, message);
    }

    /// Logs a bug, such as a panic.
    pub fn error(&self, message: &str) {
        self.write(Level::Error, message);
    }

    /// Appends one line. Never fails and never panics.
    pub fn write(&self, level: Level, message: &str) {
        let Some(path) = &self.path else { return };
        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let line = format!(
            "{} {} {} {}: {}\n",
            format_utc(now_ms),
            std::process::id(),
            level.label(),
            self.component,
            one_line(message)
        );
        let _ = append(path, line.as_bytes());
    }
}

fn append(path: &Path, line: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            create_private_dir(parent)?;
        }
    }
    if std::fs::metadata(path).map(|m| m.len() > MAX_LOG_BYTES).unwrap_or(false) {
        // Keep one old file. Two hooks may both try this; the loser's rename
        // fails or moves a short file, and neither case matters.
        let _ = std::fs::rename(path, rotated_path(path));
    }
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // One write call per line, so lines from hooks running at the same time
    // do not mix.
    options.open(path)?.write_all(line)
}

/// The name a full log is moved to.
pub fn rotated_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Replaces line breaks and control characters, and cuts very long text, so
/// a message always stays on one line.
fn one_line(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(MAX_MESSAGE_CHARS));
    for (count, c) in message.chars().enumerate() {
        if count == MAX_MESSAGE_CHARS {
            out.push('…');
            break;
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

/// Formats milliseconds since the Unix epoch as UTC, `2026-12-22T09:15:02.118Z`.
pub fn format_utc(unix_ms: u64) -> String {
    let millis = unix_ms % 1000;
    let seconds = unix_ms / 1000;
    let (hour, minute, second) = ((seconds / 3600) % 24, (seconds / 60) % 60, seconds % 60);
    let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Converts days since 1970-01-01 to a calendar date in the Gregorian
/// calendar. Works in whole 400-year cycles of 146,097 days that start on
/// 1 March, so the leap day is the last day of a cycle's year.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468; // days since 0000-03-01
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153; // 0 is March
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 { month_index + 3 } else { month_index - 9 } as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("latch-hooklog-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn dates_are_formatted_in_utc() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_utc(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(format_utc(951_868_799_999), "2000-02-29T23:59:59.999Z");
        assert_eq!(format_utc(1_797_803_520_000), "2026-12-20T21:52:00.000Z");
        assert_eq!(format_utc(4_102_444_800_000), "2100-01-01T00:00:00.000Z");
        assert_eq!(format_utc(4_107_542_399_000), "2100-02-28T23:59:59.000Z");
        assert_eq!(format_utc(4_107_542_400_000), "2100-03-01T00:00:00.000Z");
    }

    #[test]
    fn lines_are_appended_with_level_and_component() {
        let dir = temp_dir("append");
        let path = default_log_path(&dir);
        let log = HookLog::new(&path, "claude");
        log.info("first");
        log.warn("second\nwith a line break");
        log.error("third");
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        let pid = std::process::id();
        assert!(lines[0].ends_with(&format!(" {pid} INFO claude: first")), "{}", lines[0]);
        assert!(lines[1].ends_with(&format!(" {pid} WARN claude: second with a line break")), "{}", lines[1]);
        assert!(lines[2].ends_with(&format!(" {pid} ERROR claude: third")), "{}", lines[2]);
        assert!(lines[0].starts_with("20") && lines[0].as_bytes()[23] == b'Z', "{}", lines[0]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_log_is_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("mode");
        let path = default_log_path(&dir);
        HookLog::new(&path, "claude").info("x");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_full_log_is_rotated_once() {
        let dir = temp_dir("rotate");
        let path = default_log_path(&dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, vec![b'x'; MAX_LOG_BYTES as usize + 1]).unwrap();
        let log = HookLog::new(&path, "claude");
        log.info("after rotation");
        assert_eq!(std::fs::metadata(rotated_path(&path)).unwrap().len(), MAX_LOG_BYTES + 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("after rotation"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn long_messages_are_cut() {
        let dir = temp_dir("long");
        let path = default_log_path(&dir);
        HookLog::new(&path, "claude").info(&"é".repeat(MAX_MESSAGE_CHARS + 50));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.chars().filter(|c| *c == 'é').count(), MAX_MESSAGE_CHARS);
        assert!(text.trim_end().ends_with('…'));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_log_that_cannot_be_written_is_ignored() {
        let dir = temp_dir("unwritable");
        std::fs::create_dir_all(&dir).unwrap();
        // The parent of the log path is a file, so the log cannot be created.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"").unwrap();
        HookLog::new(blocker.join("logs").join("hooks.log"), "claude").error("dropped");
        HookLog::disabled().error("dropped");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
