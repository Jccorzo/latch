//! Finds secrets in command lines and diffs and replaces them, so that a secret
//! never leaves the workstation, not even encrypted.
//!
//! [`scrub`] takes any text and returns it with each secret replaced by a marker
//! such as `[REDACTED:aws_access_key]`. This crate does no I/O.
//!
//! ```
//! let out = latch_scrub::scrub("DB_PASSWORD=swordfish ./run", &Default::default()).unwrap();
//! assert_eq!(out.text, "DB_PASSWORD=[REDACTED:password] ./run");
//! assert_eq!(out.findings[0].line, 1);
//! ```
//!
//! # What it does not find
//!
//! Detection works on known formats, names and randomness, so it cannot be complete:
//!
//! - A secret with no known format, no telling name and no random look, such as
//!   a password of plain words in a sentence.
//! - A hexadecimal key that is not next to a telling name. It looks the same as
//!   a commit id or a checksum, and those must stay readable.
//! - The rest of an unquoted value after its first space, in files that allow that.
//! - The middle of a private key in a diff hunk that shows neither its first nor
//!   its last line.
//!
//! In the other direction, a UUID or a hash is redacted when its name says it is
//! a secret, as in `API_KEY=<uuid>`.

mod assign;
mod layout;
mod network;
mod options;
mod pem;
mod tokens;
mod value;

use std::ops::Range;

pub use options::{ExtraPattern, Options, WorkstationRules, MAX_PATTERNS, MAX_PATTERN_LEN};

/// Largest input [`scrub`] accepts, in bytes (16 MiB).
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Most matches of one extra pattern on one line. Past this, the rest of the
/// line is redacted. It bounds the cost of a hostile pattern.
const MAX_EXTRA_MATCHES: usize = 1000;

/// Why text could not be scrubbed or options could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScrubError {
    /// The input is larger than [`MAX_INPUT_BYTES`]. Nothing was scrubbed, so nothing may be sent.
    #[error("the text is too large to scrub: {size} bytes, the limit is {limit}")]
    TooLarge {
        /// Size of the input in bytes.
        size: usize,
        /// The limit in bytes.
        limit: usize,
    },
    /// A regular expression does not compile, or is too long or too complex.
    #[error("pattern `{name}` is not valid: {reason}")]
    InvalidPattern {
        /// Name of the pattern.
        name: String,
        /// What is wrong with it.
        reason: String,
    },
    /// An extra pattern's name is empty, too long or has characters that are not allowed.
    #[error("a pattern name must be 1 to 40 characters from a-z, 0-9, `_` and `-`")]
    InvalidName,
    /// More than [`MAX_PATTERNS`] patterns from one place.
    #[error("too many patterns: {count}, the limit is {MAX_PATTERNS}")]
    TooManyPatterns {
        /// How many were given.
        count: usize,
    },
}

/// Where the rule behind a finding comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// A detector of this crate.
    BuiltIn,
    /// An extra pattern of the workstation's owner.
    Workstation,
    /// An extra pattern from a repository. A hostile repository could use one to
    /// hide part of a command, so an approval screen should point these out.
    Repository,
}

/// One redacted piece of text. It never holds the secret itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// What was found, as in the marker: `aws_access_key`, `password`, `repo:<name>`, ...
    pub kind: String,
    /// Byte range in the original text. It never crosses a line; a secret over
    /// several lines gives one finding per line.
    pub range: Range<usize>,
    /// Line number in the original text, from 1.
    pub line: usize,
    /// Which rule set found it.
    pub source: Source,
}

/// Text that is safe to send, and what was taken out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scrubbed {
    /// The text with a marker in place of each secret. It has as many lines as the original.
    pub text: String,
    /// What was replaced, in order of position.
    pub findings: Vec<Finding>,
}

/// A candidate from a detector. A lower rank gives the finding its name where candidates overlap.
#[derive(Debug, Clone)]
pub(crate) struct Span {
    pub kind: String,
    pub range: Range<usize>,
    pub rank: u8,
    pub source: Source,
}

impl Span {
    pub fn new(kind: &str, range: Range<usize>, rank: u8) -> Self {
        Self { kind: kind.into(), range, rank, source: Source::BuiltIn }
    }
}

/// Replaces every secret found in `text` with `[REDACTED:<kind>]`.
///
/// `text` may be plain text, a command line or a unified diff. In a diff, the
/// `+`, `-` and space prefixes and the `@@ -1,2 +1,2 @@` ranges are never changed.
///
/// The time taken grows linearly with the size of the input.
pub fn scrub(text: &str, options: &Options) -> Result<Scrubbed, ScrubError> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(ScrubError::TooLarge { size: text.len(), limit: MAX_INPUT_BYTES });
    }
    let lines = layout::lines(text);
    let mut spans = Vec::new();
    pem::detect(text, &lines, &mut spans);
    tokens::detect(text, &mut spans);
    tokens::detect_aws_secret(text, &lines, &mut spans);
    network::detect(text, &lines, &mut spans);
    assign::detect(text, &lines, options.entropy_fallback, &mut spans);
    extra_patterns(text, &lines, options, &mut spans);
    spans.retain(|s| !options.allows(&text[s.range.clone()]));
    Ok(redact(text, &lines, merge(spans)))
}

fn extra_patterns(text: &str, lines: &[layout::Line], options: &Options, out: &mut Vec<Span>) {
    for p in &options.patterns {
        for l in lines {
            let body = &text[l.body.clone()];
            let mut push = |range: Range<usize>| {
                let range = l.body.start + range.start..l.body.start + range.end;
                out.push(Span { kind: p.kind.clone(), range, rank: 4, source: p.source });
            };
            for (n, m) in p.regex.find_iter(body).enumerate() {
                if n == MAX_EXTRA_MATCHES {
                    push(m.start()..body.len());
                    break;
                }
                if !m.is_empty() {
                    push(m.range());
                }
            }
        }
    }
}

/// Joins overlapping spans, so that no part of any of them is left.
fn merge(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by_key(|s| (s.range.start, s.rank));
    let mut out: Vec<Span> = Vec::with_capacity(spans.len());
    for s in spans {
        match out.last_mut() {
            Some(last) if s.range.start < last.range.end => {
                last.range.end = last.range.end.max(s.range.end);
                if s.rank < last.rank {
                    (last.kind, last.rank, last.source) = (s.kind, s.rank, s.source);
                }
            }
            _ => out.push(s),
        }
    }
    out
}

fn redact(text: &str, lines: &[layout::Line], spans: Vec<Span>) -> Scrubbed {
    let mut out = String::with_capacity(text.len());
    let mut findings = Vec::new();
    let mut copied = 0;
    let mut line = 0;
    for s in spans {
        while line < lines.len() && lines[line].body.end <= s.range.start {
            line += 1;
        }
        // A span may cover several lines, or start in a diff prefix; each line keeps what is outside its body.
        for (i, l) in lines.iter().enumerate().skip(line).take_while(|(_, l)| l.body.start < s.range.end) {
            let range = s.range.start.max(l.body.start)..s.range.end.min(l.body.end);
            if range.start >= range.end {
                continue;
            }
            out.push_str(&text[copied..range.start]);
            out.push_str("[REDACTED:");
            out.push_str(&s.kind);
            out.push(']');
            copied = range.end;
            findings.push(Finding { kind: s.kind.clone(), range, line: i + 1, source: s.source });
        }
    }
    out.push_str(&text[copied..]);
    Scrubbed { text: out, findings }
}
