//! What the caller can change about scrubbing, and who may change it.

use regex::{Regex, RegexBuilder};

use crate::{ScrubError, Source};

/// Most extra patterns accepted from one place.
pub const MAX_PATTERNS: usize = 64;
/// Longest regular expression accepted, in bytes.
pub const MAX_PATTERN_LEN: usize = 1024;

/// A named regular expression for a secret format the built-in detectors do not know.
///
/// The pattern is applied to each line on its own, without the diff prefix. It
/// uses the syntax of the `regex` crate, which has no look-around and no back
/// references. The whole match is redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraPattern {
    /// Shown in the marker: 1 to 40 characters from `a-z`, `0-9`, `_` and `-`.
    pub name: String,
    /// The regular expression.
    pub regex: String,
}

impl ExtraPattern {
    /// Builds a pattern. It is checked when it is given to [`Options`].
    pub fn new(name: impl Into<String>, regex: impl Into<String>) -> Self {
        Self { name: name.into(), regex: regex.into() }
    }
}

/// Rules from the person who owns the workstation. These may weaken scrubbing,
/// so they must never be filled in from a file inside a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkstationRules {
    /// More secret formats to look for.
    pub patterns: Vec<ExtraPattern>,
    /// Values never to redact, compared with the whole detected value.
    pub allow_exact: Vec<String>,
    /// Regular expressions for values never to redact. Each must match the
    /// whole detected value, not a part of it.
    pub allow_patterns: Vec<String>,
    /// Whether long random-looking strings are redacted when no other detector knows them.
    pub entropy_fallback: bool,
}

impl Default for WorkstationRules {
    fn default() -> Self {
        Self { patterns: Vec::new(), allow_exact: Vec::new(), allow_patterns: Vec::new(), entropy_fallback: true }
    }
}

/// Compiled scrubbing options.
///
/// There are two constructors, because the two sources of settings are not
/// equally trusted:
///
/// - [`Options::from_workstation`] takes settings of the workstation's owner. It
///   can add patterns, allow values and turn off the entropy fallback.
/// - [`Options::from_repository`] takes settings found in a repository, which
///   anyone who can write to that repository controls. It can only add patterns.
///
/// To use both, build the workstation options and call
/// [`Options::with_repository_patterns`]. No option turns off a built-in detector.
#[derive(Debug, Clone)]
pub struct Options {
    pub(crate) patterns: Vec<Compiled>,
    allow_exact: Vec<String>,
    allow_patterns: Vec<Regex>,
    pub(crate) entropy_fallback: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Compiled {
    pub kind: String,
    pub regex: Regex,
    pub source: Source,
}

impl Default for Options {
    /// All built-in detectors and the entropy fallback, nothing added or allowed.
    fn default() -> Self {
        Self { patterns: Vec::new(), allow_exact: Vec::new(), allow_patterns: Vec::new(), entropy_fallback: true }
    }
}

impl Options {
    /// For trusted settings: the workstation owner's own configuration.
    pub fn from_workstation(rules: &WorkstationRules) -> Result<Self, ScrubError> {
        let mut options = Self { entropy_fallback: rules.entropy_fallback, ..Self::default() };
        options.add_patterns(&rules.patterns, Source::Workstation)?;
        options.allow_exact = rules.allow_exact.clone();
        for (i, pattern) in rules.allow_patterns.iter().enumerate() {
            let name = format!("allow pattern {}", i + 1);
            // Compiled alone first, so that an unbalanced group cannot escape the anchors.
            compile(&name, pattern)?;
            options.allow_patterns.push(compile(&name, &format!(r"\A(?:{pattern}\n?)\z"))?);
        }
        Ok(options)
    }

    /// For untrusted settings: patterns read from a repository's own files.
    /// Everything else keeps its safe default.
    pub fn from_repository(patterns: &[ExtraPattern]) -> Result<Self, ScrubError> {
        Self::default().with_repository_patterns(patterns)
    }

    /// Adds patterns read from a repository to existing options. Nothing already set is weakened.
    pub fn with_repository_patterns(mut self, patterns: &[ExtraPattern]) -> Result<Self, ScrubError> {
        self.add_patterns(patterns, Source::Repository)?;
        Ok(self)
    }

    fn add_patterns(&mut self, patterns: &[ExtraPattern], source: Source) -> Result<(), ScrubError> {
        if patterns.len() > MAX_PATTERNS {
            return Err(ScrubError::TooManyPatterns { count: patterns.len() });
        }
        for p in patterns {
            let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-';
            if p.name.is_empty() || p.name.len() > 40 || !p.name.bytes().all(ok) {
                return Err(ScrubError::InvalidName);
            }
            // The origin is part of the kind, so a repository's pattern cannot
            // pass itself off as a built-in detector on the approval screen.
            let origin = if source == Source::Repository { "repo" } else { "user" };
            let regex = compile(&p.name, &p.regex)?;
            self.patterns.push(Compiled { kind: format!("{origin}:{}", p.name), regex, source });
        }
        Ok(())
    }

    pub(crate) fn allows(&self, value: &str) -> bool {
        self.allow_exact.iter().any(|a| a == value) || self.allow_patterns.iter().any(|r| r.is_match(value))
    }
}

fn compile(name: &str, pattern: &str) -> Result<Regex, ScrubError> {
    // The slack is for the anchors added around an allow pattern.
    if pattern.len() > MAX_PATTERN_LEN + 16 {
        return Err(ScrubError::InvalidPattern { name: name.into(), reason: "the pattern is too long".into() });
    }
    RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|e| ScrubError::InvalidPattern { name: name.into(), reason: e.to_string() })
}
