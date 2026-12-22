//! Finds agents that repeat themselves or run away.
//!
//! Everything here is a pure function over a history that the caller keeps.
//! Nothing reads a clock or starts a timer. The check for a process that waits
//! for terminal input needs process state, so only its limit is here.

use latch_proto::event::{LoopInfo, LoopKind};
use sha2::{Digest, Sha256};

/// How many recent calls [`detect_repeat`] looks at.
pub const HISTORY_WINDOW: usize = 10;

/// The `[loop_detection]` section of the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopLimits {
    pub enabled: bool,
    pub max_identical_failures: u64,
    pub stdin_deadlock_sec: u64,
    pub max_files_per_turn: u64,
    pub max_deleted_lines_per_turn: u64,
    /// Length of the window for the limits below.
    pub window_sec: u64,
    pub max_files_per_window: u64,
    /// No limit unless configured.
    pub max_tokens_per_window: Option<u64>,
    /// No limit unless configured.
    pub max_turns_per_window: Option<u64>,
}

impl Default for LoopLimits {
    fn default() -> Self {
        LoopLimits {
            enabled: true,
            max_identical_failures: 3,
            stdin_deadlock_sec: 45,
            max_files_per_turn: 25,
            max_deleted_lines_per_turn: 500,
            window_sec: 300,
            max_files_per_window: 30,
            max_tokens_per_window: None,
            max_turns_per_window: None,
        }
    }
}

/// One finished tool call, reduced to what is compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRecord {
    /// For the message to the user.
    pub label: String,
    /// `None` when the harness does not report it.
    pub exit_code: Option<i32>,
    call: [u8; 32],
    result: [u8; 32],
}

impl CallRecord {
    /// `input` is the command line or the arguments as text. `output` is the
    /// error output for a failure, or whatever else describes the result.
    /// Parts that change on every run are removed from both.
    pub fn new(tool: &str, input: &str, exit_code: Option<i32>, output: &str) -> Self {
        let digest = |parts: &[&str]| {
            let mut hash = Sha256::new();
            for part in parts {
                hash.update((part.len() as u64).to_be_bytes());
                hash.update(part.as_bytes());
            }
            hash.finalize().into()
        };
        CallRecord {
            label: format!("{tool}: {}", input.lines().next().unwrap_or("").chars().take(80).collect::<String>()),
            exit_code,
            call: digest(&[&tool.to_lowercase(), &normalise_output(input)]),
            result: digest(&[&format!("{exit_code:?}"), &normalise_output(output)]),
        }
    }

    /// Whether the call is known to have failed.
    pub fn failed(&self) -> bool {
        self.exit_code.is_some_and(|code| code != 0)
    }
}

/// Reports the newest call when it ran `limit` times with the same result
/// within the last [`HISTORY_WINDOW`] calls. Other calls may lie between. A
/// different result of the same call means progress, and restarts the count.
/// `history` is oldest first.
pub fn detect_repeat(history: &[CallRecord], limit: u64) -> Option<LoopInfo> {
    let newest = history.last()?;
    let count = history
        .iter()
        .rev()
        .take(HISTORY_WINDOW)
        .filter(|record| record.call == newest.call)
        .take_while(|record| record.result == newest.result)
        .count();
    (count as u64 >= limit.max(1)).then(|| LoopInfo {
        kind: LoopKind::Repeat,
        detail: format!("ran {count} times with the same result: {}", newest.label),
        repeat_count: Some(count as u32),
    })
}

/// [`detect_repeat`] for calls that fail, with the configured limit. Repeating
/// a successful call, such as a status check, is often fine.
pub fn detect_repeated_failure(history: &[CallRecord], limits: &LoopLimits) -> Option<LoopInfo> {
    let fails = history.last().is_some_and(CallRecord::failed);
    detect_repeat(history, limits.max_identical_failures).filter(|_| limits.enabled && fails)
}

/// What an agent used or changed at one moment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Activity {
    pub at_unix_ms: u64,
    pub files_changed: u64,
    pub tokens: u64,
    pub turns: u64,
    /// A test run passed. Work before it no longer counts.
    pub tests_passed: bool,
}

/// Checks the budgets for the time window that ends at `now_unix_ms`.
/// `history` is oldest first.
pub fn check_budget(history: &[Activity], now_unix_ms: u64, limits: &LoopLimits) -> Option<LoopInfo> {
    if !limits.enabled {
        return None;
    }
    let start = now_unix_ms.saturating_sub(limits.window_sec.saturating_mul(1000));
    let recent = || history.iter().rev().take_while(|a| !a.tests_passed).filter(|a| a.at_unix_ms >= start);
    let total = |count: fn(&Activity) -> u64| recent().map(count).fold(0u64, u64::saturating_add);
    let checks = [
        ("files changed", total(|a| a.files_changed), Some(limits.max_files_per_window)),
        ("tokens used", total(|a| a.tokens), limits.max_tokens_per_window),
        ("turns taken", total(|a| a.turns), limits.max_turns_per_window),
    ];
    checks.into_iter().find_map(|(what, used, limit)| {
        let limit = limit.filter(|limit| used > *limit)?;
        Some(burn(format!(
            "{used} {what} in {} seconds without a passing test run; the limit is {limit}",
            limits.window_sec
        )))
    })
}

/// Checks one turn for a change that is too large to be intended.
/// `deleted_lines` should leave out test fixtures.
pub fn check_turn(files_changed: u64, deleted_lines: u64, limits: &LoopLimits) -> Option<LoopInfo> {
    if !limits.enabled {
        return None;
    }
    if files_changed > limits.max_files_per_turn {
        return Some(burn(format!(
            "one turn changed {files_changed} files; the limit is {}",
            limits.max_files_per_turn
        )));
    }
    (deleted_lines > limits.max_deleted_lines_per_turn).then(|| {
        burn(format!("one turn deleted {deleted_lines} lines; the limit is {}", limits.max_deleted_lines_per_turn))
    })
}

fn burn(detail: String) -> LoopInfo {
    LoopInfo { kind: LoopKind::Burn, detail, repeat_count: None }
}

/// Removes what differs between two runs of the same command: terminal
/// colours, temporary paths, addresses, and numbers with a time, date, process
/// ID or duration in them. Line and column numbers after a file name stay,
/// because a moved error means that something changed.
pub fn normalise_output(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in strip_colours(text).lines() {
        let mut previous = String::new();
        let words: Vec<String> = line
            .split_whitespace()
            .map(|word| {
                let replaced = normalise_word(word, &previous);
                previous = word.to_lowercase();
                replaced
            })
            .collect();
        if !words.is_empty() {
            out.push_str(&words.join(" "));
            out.push('\n');
        }
    }
    out
}

fn strip_colours(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn normalise_word(word: &str, previous: &str) -> String {
    let core = word.trim_matches(|c: char| !c.is_alphanumeric() && !matches!(c, '/' | '$' | '~'));
    if core.is_empty() {
        return word.to_owned();
    }
    let replacement = if ["/tmp/", "/var/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"]
        .iter()
        .any(|p| core.contains(p))
    {
        "<temp>"
    } else if core.len() > 4 && core.starts_with("0x") && core[2..].chars().all(|c| c.is_ascii_hexdigit()) {
        "<address>"
    } else if is_time(core) {
        "<time>"
    } else if is_duration(core) {
        "<duration>"
    } else if core.chars().all(|c| c.is_ascii_digit())
        && (core.len() >= 10
            || matches!(previous.trim_matches(|c: char| !c.is_alphanumeric()), "pid" | "process" | "port"))
    {
        "<number>"
    } else if let Some(name) = pid_assignment(core) {
        return format!("{name}<number>");
    } else {
        return word.to_owned();
    };
    word.replacen(core, replacement, 1)
}

/// `12:30:05`, `2026-01-31`, `2026-01-31T12:30:05.123Z`.
fn is_time(word: &str) -> bool {
    let allowed =
        word.chars().all(|c| c.is_ascii_digit() || matches!(c, ':' | '-' | '.' | ',' | 'T' | 'Z' | '+' | '/'));
    let shape: String = word.chars().map(|c| if c.is_ascii_digit() { '9' } else { c }).collect();
    allowed && (shape.contains("99:99:99") || shape.starts_with("9999-99-99") || shape.starts_with("9999/99/99"))
}

/// `1.2s`, `350ms`.
fn is_duration(word: &str) -> bool {
    ["ms", "µs", "us", "ns", "s", "m"].iter().any(|unit| {
        word.strip_suffix(unit).is_some_and(|number| {
            number.starts_with(|c: char| c.is_ascii_digit()) && number.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
    })
}

/// `pid=123`, `name[123]`.
fn pid_assignment(word: &str) -> Option<&str> {
    let digits = word.trim_end_matches(|c: char| c.is_ascii_digit());
    let is_pid = digits.len() < word.len()
        && (digits.to_lowercase().ends_with("pid=") || digits.to_lowercase().ends_with("pid:"));
    is_pid.then_some(digits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(command: &str, error: &str) -> CallRecord {
        CallRecord::new("bash", command, Some(1), error)
    }

    #[test]
    fn the_same_failure_three_times_is_a_loop() {
        let limits = LoopLimits::default();
        let mut history = vec![
            failure("npm test", "12:00:01 failed in 1.2s, pid 311 at /tmp/a1/x"),
            failure("npm test", "12:05:44 failed in 3.9s, pid 902 at /tmp/b7/x"),
        ];
        assert_eq!(detect_repeated_failure(&history, &limits), None);
        // Something else in between does not hide the loop.
        history.push(CallRecord::new("edit", "src/a.rs", None, "ok"));
        history.push(failure("npm test", "12:09:09 failed in 2s, pid 17 at /tmp/c/x"));
        let found = detect_repeated_failure(&history, &limits).unwrap();
        assert_eq!((found.kind, found.repeat_count), (LoopKind::Repeat, Some(3)));
        assert!(found.detail.contains("npm test"));
    }

    #[test]
    fn a_changed_result_restarts_the_count() {
        let history = [
            failure("make", "error on line 3"),
            failure("make", "error on line 3"),
            failure("make", "error on line 9"),
            failure("make", "error on line 3"),
        ];
        assert_eq!(detect_repeat(&history, 2), None);
        assert!(detect_repeat(&history[..2], 2).is_some());
    }

    #[test]
    fn successes_and_old_calls_do_not_count_as_failures() {
        let limits = LoopLimits::default();
        let same = CallRecord::new("bash", "git status", Some(0), "clean");
        let history = vec![same; 5];
        assert_eq!(detect_repeated_failure(&history, &limits), None);
        assert_eq!(detect_repeat(&history, 5).unwrap().repeat_count, Some(5));

        let mut old = vec![failure("x", "e"), failure("x", "e")];
        old.extend((0..9).map(|i| CallRecord::new("read", &format!("file{i}.rs"), Some(0), "")));
        old.push(failure("x", "e"));
        assert_eq!(detect_repeated_failure(&old, &limits), None);
        assert_eq!(detect_repeat(&[], 1), None);
    }

    #[test]
    fn detection_can_be_turned_off() {
        let limits = LoopLimits { enabled: false, ..Default::default() };
        let history = vec![failure("x", "e"); 5];
        assert_eq!(detect_repeated_failure(&history, &limits), None);
        assert_eq!(check_turn(1_000, 1_000, &limits), None);
    }

    #[test]
    fn normalising_keeps_what_matters() {
        assert_eq!(normalise_output("\u{1b}[31merror\u{1b}[0m at 0x7ffe12ab"), "error at <address>\n");
        assert_eq!(normalise_output("2026-01-31T12:30:05Z took (350ms)"), "<time> took (<duration>)\n");
        assert_eq!(normalise_output("src/a.rs:12:5: expected 3 found 4"), "src/a.rs:12:5: expected 3 found 4\n");
        assert_eq!(
            normalise_output("pid=77 process 88 at 1712345678901"),
            "pid=<number> process <number> at <number>\n"
        );
    }

    #[test]
    fn budgets_count_the_window_and_stop_at_a_passing_test() {
        let limits = LoopLimits { max_tokens_per_window: Some(1_000), ..Default::default() };
        let work = |second: u64, files_changed: u64, tokens: u64| Activity {
            at_unix_ms: second * 1000,
            files_changed,
            tokens,
            ..Default::default()
        };
        let now = 1_000_000;
        assert_eq!(check_budget(&[work(900, 15, 0), work(950, 15, 0)], now, &limits), None);
        let found = check_budget(&[work(900, 15, 0), work(950, 16, 0)], now, &limits).unwrap();
        assert_eq!(found.kind, LoopKind::Burn);
        assert!(found.detail.contains("31 files changed"), "{}", found.detail);
        // Outside the window of 300 seconds.
        assert_eq!(check_budget(&[work(600, 15, 0), work(950, 16, 0)], now, &limits), None);
        let passed = Activity { at_unix_ms: 920_000, tests_passed: true, ..Default::default() };
        assert_eq!(check_budget(&[work(900, 15, 0), passed, work(950, 16, 0)], now, &limits), None);
        assert!(check_budget(&[work(950, 0, 1_001)], now, &limits).unwrap().detail.contains("tokens"));
        assert_eq!(check_budget(&[work(950, 0, 1_001)], now, &LoopLimits::default()), None);
    }

    #[test]
    fn one_large_turn() {
        let limits = LoopLimits::default();
        assert_eq!(check_turn(25, 500, &limits), None);
        assert!(check_turn(26, 0, &limits).is_some());
        assert!(check_turn(1, 501, &limits).unwrap().detail.contains("501 lines"));
    }
}
