//! Printing, asking, and failing.
//!
//! Text that comes from elsewhere (device names, commands, error messages)
//! goes through [`safe`] before it is printed, so it cannot move the cursor,
//! change colours or reorder what is on the screen.

use std::io::{IsTerminal, Write};
use std::time::Duration;

use latch_adapters::failopen::{run_with_deadline, Guarded};
use serde::Serialize;
use serde_json::{json, Value};

/// Why a command did not do what was asked.
#[derive(Debug)]
pub struct Failure {
    /// A fixed name for scripts, in snake case.
    pub code: String,
    pub message: String,
    /// What to do next.
    pub hint: Option<String>,
}

impl Failure {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Failure { code: code.into(), message: message.into(), hint: None }
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn to_json(&self) -> Value {
        let mut error = json!({ "code": self.code, "message": self.message });
        if let Some(hint) = &self.hint {
            error["hint"] = json!(hint);
        }
        json!({ "error": error })
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Tone {
    Good,
    Warn,
    Bad,
    Strong,
}

/// Where a command prints. Write errors are ignored: a closed pipe must not
/// stop a command half way.
pub struct Ui {
    /// Whether standard output may carry colour.
    pub color: bool,
    /// Whether standard output is a terminal.
    pub terminal: bool,
}

/// The answer to a yes or no question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    /// Standard input ended.
    NoInput,
    TimedOut,
}

impl Ui {
    pub fn from_process() -> Self {
        let terminal = std::io::stdout().is_terminal();
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
        let dumb = std::env::var_os("TERM").is_some_and(|value| value == "dumb");
        Ui { color: terminal && !no_color && !dumb, terminal }
    }

    pub fn line(&self, text: impl AsRef<str>) {
        let _ = writeln!(std::io::stdout(), "{}", text.as_ref());
    }

    /// Prints one JSON value on one line.
    pub fn json(&self, value: &impl Serialize) {
        self.line(serde_json::to_string(value).unwrap_or_else(|_| "null".into()));
    }

    pub fn failure(&self, failure: &Failure) {
        let mut stderr = std::io::stderr();
        let _ = writeln!(stderr, "error: {}", failure.message);
        if let Some(hint) = &failure.hint {
            let _ = writeln!(stderr, "{hint}");
        }
    }

    pub fn paint(&self, tone: Tone, text: &str) -> String {
        if !self.color {
            return text.to_owned();
        }
        let code = match tone {
            Tone::Good => "32",
            Tone::Warn => "33",
            Tone::Bad => "31",
            Tone::Strong => "1",
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }

    /// Asks a yes or no question. Input typed before the question was shown
    /// does not count. Anything but a clear yes or no is asked again, and
    /// counts as no the third time.
    pub fn ask(&self, question: &str, limit: Option<Duration>) -> Answer {
        drop_typed_ahead();
        for _ in 0..3 {
            let _ = write!(std::io::stdout(), "{question} [y/n] ");
            let _ = std::io::stdout().flush();
            let line = match read_line(limit) {
                Line::Text(line) => line,
                Line::End => {
                    self.line("");
                    return Answer::NoInput;
                }
                Line::TimedOut => {
                    self.line("");
                    return Answer::TimedOut;
                }
            };
            match line.trim().to_ascii_lowercase().as_str() {
                "y" | "yes" => return Answer::Yes,
                "n" | "no" => return Answer::No,
                _ => {}
            }
        }
        Answer::No
    }
}

pub enum Line {
    Text(String),
    /// Standard input ended or could not be read.
    End,
    TimedOut,
}

/// Reads one line from standard input.
pub fn read_line(limit: Option<Duration>) -> Line {
    fn read() -> Option<String> {
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(count) if count > 0 => Some(line),
            _ => None,
        }
    }
    let line = match limit {
        None => read(),
        Some(limit) => match run_with_deadline(limit, read) {
            Guarded::Done(line) => line,
            Guarded::TimedOut => return Line::TimedOut,
            Guarded::Failed(_) => None,
        },
    };
    line.map_or(Line::End, Line::Text)
}

/// Throws away what was typed at the terminal before a question was shown, so
/// an early key press cannot answer it.
fn drop_typed_ahead() {
    #[cfg(unix)]
    {
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            let _ = rustix::termios::tcflush(&stdin, rustix::termios::QueueSelector::IFlush);
        }
    }
}

/// Columns and rows of the terminal on standard output, when known.
pub fn window_size() -> Option<(usize, usize)> {
    #[cfg(unix)]
    {
        let size = rustix::termios::tcgetwinsize(std::io::stdout()).ok()?;
        (size.ws_col > 0 && size.ws_row > 0).then_some((size.ws_col.into(), size.ws_row.into()))
    }
    #[cfg(not(unix))]
    None
}

/// Makes text from elsewhere safe to print on one line: control characters
/// and characters that are invisible or change the direction of text are
/// written as escapes.
pub fn safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = matches!(c,
            '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}');
        match c {
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() || hidden => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out
}

/// [`safe`], cut to `max` characters with a mark where it was cut.
pub fn safe_short(text: &str, max: usize) -> String {
    let safe = safe(text);
    if safe.chars().count() <= max {
        return safe;
    }
    let cut: String = safe.chars().take(max).collect();
    format!("{cut}… (cut)")
}

/// The name a protocol value has on the wire, for example `HIGH` or `ios`.
pub fn wire_name(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(name)) => name,
        _ => "unknown".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_elsewhere_cannot_control_the_terminal() {
        assert_eq!(safe("Ana's phone é 電話"), "Ana's phone é 電話");
        assert_eq!(safe("a\x1b[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(safe("one\ntwo\r\u{9b}m"), "one\\ntwo\\r\\u{9b}m");
        assert_eq!(safe("abc\u{202e}cba\u{200b}"), "abc\\u{202e}cba\\u{200b}");
    }

    #[test]
    fn a_cut_is_marked() {
        assert_eq!(safe_short("abcdef", 6), "abcdef");
        assert_eq!(safe_short("abcdefg", 6), "abcdef… (cut)");
    }
}
