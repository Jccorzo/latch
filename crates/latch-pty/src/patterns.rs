//! The table of prompts, and matching a screen against it.
//!
//! The built-in table is `patterns.toml` next to this file. Its comments
//! describe the format and say, entry by entry, what it is based on.

use std::path::Path;

use regex::Regex;
use serde::Deserialize;

use crate::screen::Snapshot;

const BUILT_IN: &str = include_str!("patterns.toml");

/// Longest answer that may be typed. Terminals in line mode drop input lines
/// of more than about 4000 bytes, and on macOS of more than 1024.
const MAX_KEYS: usize = 200;

/// What a prompt waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptKind {
    /// A yes or no question.
    Approval,
    /// A free message.
    Text,
    /// Something Latch only tells the user about.
    Notice,
}

/// Where the cursor must stand.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CursorRule {
    /// Right behind the last line.
    #[default]
    End,
    /// Anywhere.
    Any,
}

/// What an entry is based on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// Seen on a real screen of the program.
    Observed,
    /// The text is in the program's files; the screen was not seen.
    Strings,
    /// General knowledge.
    #[default]
    Memory,
}

/// One prompt.
#[derive(Debug, Clone)]
pub struct PromptPattern {
    /// Identifies the entry.
    pub name: String,
    /// Programs it is for. Empty: any.
    pub programs: Vec<String>,
    /// What it waits for.
    pub kind: PromptKind,
    /// Where the cursor must stand.
    pub cursor: CursorRule,
    /// What the entry is based on.
    pub basis: Basis,
    /// Keys for "yes". Only set when an answer may be typed.
    pub approve: Option<Vec<u8>>,
    /// Keys for "no". Only set when an answer may be typed.
    pub deny: Option<Vec<u8>>,
    /// Keys after a message. Only set when a message may be typed.
    pub submit: Option<Vec<u8>>,
    lines: usize,
    regex: Regex,
}

impl PromptPattern {
    /// Whether an answer may be typed into this prompt at all.
    pub fn is_answerable(&self) -> bool {
        self.approve.is_some() || self.submit.is_some()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    prompt: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    #[serde(default)]
    programs: Vec<String>,
    #[serde(rename = "match")]
    regex: Option<String>,
    #[serde(default = "one")]
    lines: usize,
    #[serde(default)]
    cursor: CursorRule,
    kind: Option<PromptKind>,
    #[serde(default)]
    answerable: bool,
    approve: Option<String>,
    deny: Option<String>,
    submit: Option<String>,
    #[serde(default)]
    basis: Basis,
    #[serde(default = "yes")]
    enabled: bool,
}

fn one() -> usize {
    1
}

fn yes() -> bool {
    true
}

/// Why a table could not be used.
#[derive(Debug, thiserror::Error)]
pub enum PatternError {
    /// The file could not be read.
    #[error("the prompt table could not be read: {0}")]
    Io(#[from] std::io::Error),
    /// The file is not a prompt table.
    #[error("the prompt table is not valid: {0}")]
    Syntax(#[from] toml::de::Error),
    /// One entry makes no sense.
    #[error("the prompt `{name}` is not valid: {reason}")]
    Entry {
        /// Name of the entry.
        name: String,
        /// What is wrong.
        reason: String,
    },
}

/// The prompts to look for, in order of preference.
#[derive(Debug, Clone)]
pub struct PatternTable {
    patterns: Vec<PromptPattern>,
}

impl PatternTable {
    /// The built-in table.
    pub fn built_in() -> PatternTable {
        PatternTable { patterns: parse(BUILT_IN).expect("the built-in table is valid").0 }
    }

    /// The built-in table with the entries of `text` before it. An entry
    /// replaces the built-in one with the same name, or turns it off.
    pub fn with_user_entries(text: &str) -> Result<PatternTable, PatternError> {
        let (mut patterns, named) = parse(text)?;
        patterns.extend(PatternTable::built_in().patterns.into_iter().filter(|p| !named.contains(&p.name)));
        Ok(PatternTable { patterns })
    }

    /// The built-in table with the user's file, if there is one.
    pub fn load(user_file: &Path) -> Result<PatternTable, PatternError> {
        match std::fs::read_to_string(user_file) {
            Ok(text) => PatternTable::with_user_entries(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PatternTable::built_in()),
            Err(e) => Err(e.into()),
        }
    }

    /// The entries, in order of preference.
    pub fn patterns(&self) -> &[PromptPattern] {
        &self.patterns
    }

    /// The prompt on this screen of `program`. An entry for the program wins
    /// over one for any program.
    pub fn find(&self, program: &str, screen: &Snapshot) -> Option<&PromptPattern> {
        let matches = |p: &&PromptPattern| {
            (p.cursor == CursorRule::Any || screen.cursor_at_end) && p.regex.is_match(&screen.last_lines(p.lines))
        };
        let own = self.patterns.iter().filter(|p| p.programs.iter().any(|name| name == program));
        let general = self.patterns.iter().filter(|p| p.programs.is_empty());
        own.chain(general).find(matches)
    }
}

/// The usable entries, and the names of all entries.
fn parse(text: &str) -> Result<(Vec<PromptPattern>, Vec<String>), PatternError> {
    let file: File = toml::from_str(text)?;
    let named = file.prompt.iter().map(|e| e.name.clone()).collect();
    let patterns = file.prompt.into_iter().filter(|e| e.enabled).map(build).collect::<Result<_, _>>()?;
    Ok((patterns, named))
}

fn build(entry: Entry) -> Result<PromptPattern, PatternError> {
    let wrong = |reason: String| PatternError::Entry { name: entry.name.clone(), reason };
    let kind = entry.kind.ok_or_else(|| wrong("`kind` is missing".into()))?;
    let source = entry.regex.as_deref().ok_or_else(|| wrong("`match` is missing".into()))?;
    let regex = regex::RegexBuilder::new(source).size_limit(1 << 20).build().map_err(|e| wrong(e.to_string()))?;
    if regex.is_match("") {
        return Err(wrong("`match` also matches an empty screen".into()));
    }
    if entry.lines == 0 {
        return Err(wrong("`lines` must be at least 1".into()));
    }
    let keys = |name: &str, value: &Option<String>| -> Result<Option<Vec<u8>>, PatternError> {
        match value {
            Some(keys) if keys.is_empty() || keys.len() > MAX_KEYS => {
                Err(wrong(format!("`{name}` must have 1 to {MAX_KEYS} bytes")))
            }
            Some(keys) => Ok(Some(keys.as_bytes().to_vec())),
            None => Err(wrong(format!("an answerable prompt of this kind needs `{name}`"))),
        }
    };
    let (mut approve, mut deny, mut submit) = (None, None, None);
    match (entry.answerable, kind) {
        (true, PromptKind::Approval) => {
            approve = keys("approve", &entry.approve)?;
            deny = keys("deny", &entry.deny)?;
        }
        (true, PromptKind::Text) => submit = keys("submit", &entry.submit)?,
        (true, PromptKind::Notice) => return Err(wrong("a notice cannot be answerable".into())),
        (false, _) => {}
    }
    Ok(PromptPattern {
        programs: entry.programs,
        kind,
        cursor: entry.cursor,
        basis: entry.basis,
        approve,
        deny,
        submit,
        lines: entry.lines,
        regex,
        name: entry.name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::Model;

    fn found(program: &str, output: &str) -> Option<String> {
        let mut model = Model::new(24, 80);
        model.feed(output.as_bytes());
        PatternTable::built_in().find(program, &model.snapshot()).map(|p| p.name.clone())
    }

    #[test]
    fn prompts_are_found() {
        for (output, name) in [
            ("Delete 3 files? (y/n) ", "yes-no"),
            ("Proceed [Y/n]", "yes-no"),
            ("Continue? [yes/no]: ", "yes-no"),
            ("Are you sure you want to continue connecting (yes/no/[fingerprint])? ", "yes-no"),
            ("\x1b[1;33mOverwrite\x1b[0m config.yml? \x1b[2m[y/N]\x1b[0m ", "yes-no"),
            ("Allow?", "question"),
            ("log line\r\nDo you want to proceed? ", "question"),
            ("[sudo] password for dev: ", "password"),
            ("Press Enter to continue...", "press-a-key"),
            ("Pick one\r\n\r\n\x1b[36m❯ 1. Yes\x1b[0m\r\n  2. No\r\n\r\nEsc to cancel\r\n", "yes-menu"),
        ] {
            assert_eq!(found("other", output).as_deref(), Some(name), "{output:?}");
        }
        let aider = "Create new file? (Y)es/(N)o [Yes]: ";
        assert_eq!(found("aider", aider).as_deref(), Some("aider-confirm"));
        assert_eq!(found("other", aider), None);
        assert_eq!(found("aider", "architect> ").as_deref(), Some("aider-message"));
    }

    /// Output of aider's own prompt code, recorded in a terminal of 24 by 80:
    /// a question about shell commands, "n" and the next question, and "y"
    /// and the prompt for a message.
    #[test]
    fn recorded_screens_of_aider_are_recognised() {
        let table = PatternTable::built_in();
        let mut model = Model::new(24, 80);
        for (recording, name) in [
            (include_bytes!("../tests/fixtures/aider-0.86.2-confirm-group.bin").as_slice(), "aider-confirm"),
            (include_bytes!("../tests/fixtures/aider-0.86.2-confirm-after-no.bin"), "aider-confirm"),
            (include_bytes!("../tests/fixtures/aider-0.86.2-message-after-yes.bin"), "aider-message"),
        ] {
            model.feed(recording);
            assert_eq!(table.find("aider", &model.snapshot()).map(|p| p.name.as_str()), Some(name));
        }
        // A narrow window: aider breaks the long question over two lines.
        let mut narrow = Model::new(24, 40);
        narrow.feed(b"Run shell command? (Y)es/(N)o/(S)kip all\r\n/(D)on't ask again [Yes]: ");
        assert_eq!(table.find("aider", &narrow.snapshot()).unwrap().name, "aider-confirm");
    }

    #[test]
    fn other_output_is_not_a_prompt() {
        for output in [
            "",
            "Building (y/n flag ignored)\r\n",
            // Answered, or followed by more output.
            "Proceed? [Y/n] y",
            "Proceed? [Y/n] \r\ninstalling...",
            // The question is in the text, and the cursor is not behind it.
            "Do you want to proceed?\r\n",
            "Proceed? [Y/n]\x1b[5D",
            "$ ",
            "> ",
            "What is your name? ",
            "password policy updated",
        ] {
            assert_eq!(found("other", output), None, "{output:?}");
        }
    }

    /// Only prompts that were seen on a real screen may be answered.
    #[test]
    fn built_in_answers_are_for_observed_prompts_only() {
        let table = PatternTable::built_in();
        let answerable: Vec<&str> =
            table.patterns().iter().filter(|p| p.is_answerable()).map(|p| p.name.as_str()).collect();
        assert_eq!(answerable, ["aider-confirm", "aider-message"]);
        assert!(table.patterns().iter().all(|p| !p.is_answerable() || p.basis == Basis::Observed));
    }

    #[test]
    fn user_entries_come_first_replace_and_turn_off() {
        let table = PatternTable::with_user_entries(
            r#"
            [[prompt]]
            name = "mine"
            match = "ready\\?$"
            kind = "approval"
            answerable = true
            approve = "\u001b[B\r"
            deny = "n"
            [[prompt]]
            name = "question"
            enabled = false
            "#,
        )
        .unwrap();
        assert_eq!(table.patterns()[0].approve.as_deref(), Some(b"\x1b[B\r".as_slice()));
        assert!(table.patterns().iter().all(|p| p.name != "question"));
        assert!(table.patterns().iter().any(|p| p.name == "yes-no"));
    }

    #[test]
    fn entries_that_make_no_sense_are_refused() {
        for (body, reason) in [
            ("match = 'x'", "`kind`"),
            ("kind = 'notice'", "`match`"),
            ("match = 'x*'\nkind = 'notice'", "empty screen"),
            ("match = '('\nkind = 'notice'", "regex"),
            ("match = 'x'\nkind = 'approval'\nanswerable = true\napprove = 'y'", "`deny`"),
            ("match = 'x'\nkind = 'text'\nanswerable = true", "`submit`"),
            ("match = 'x'\nkind = 'notice'\nanswerable = true", "cannot be answerable"),
            ("match = 'x'\nkind = 'notice'\nlines = 0", "at least 1"),
            ("match = 'x'\nkind = 'notice'\ntypo = 1", "unknown field"),
        ] {
            let error = PatternTable::with_user_entries(&format!("[[prompt]]\nname = 'p'\n{body}")).unwrap_err();
            assert!(error.to_string().contains(reason), "{error}");
        }
    }
}
