//! What the phone is shown: the action with secrets taken out and long text
//! cut, small enough for one envelope.
//!
//! Two different things are made from a request:
//!
//! - the **digest** of the action, over exactly what will run, secrets and
//!   all. It binds a decision to that action and is computed elsewhere;
//! - the **shown** action, built here. Secrets are replaced by markers, and
//!   text too long for a phone screen and an envelope is cut.
//!
//! When the shown action differs from the real one, the phone cannot be
//! allowed to send back edited arguments: they would be built from the
//! markers and the cut text. [`Shown::altered`] says so, and the caller then
//! removes `can_edit_args` from the event.
//!
//! When text cannot be scrubbed (the scrubber's size limit), nothing is
//! sent at all: [`ShowError::CannotScrub`].

use latch_crypto::session::MAX_SIGNED_MESSAGE;
use latch_proto::event::{is_listable_path, DiffSummary, Event, InlineHunks, DIFF_PATHS_MAX};
use latch_proto::json_text::JsonText;
use latch_proto::local::ActionInput;
use latch_proto::phone::WorkstationMessage;
use latch_scrub::{scrub, Options, ScrubError};
use serde_json::Value;

use crate::push_fit::form_for;

/// Longest command shown, in characters.
pub const MAX_COMMAND_CHARS: usize = 4000;
/// Longest single string shown inside the arguments, in characters.
pub const MAX_ARG_STRING_CHARS: usize = 2000;
/// Largest arguments shown, as JSON bytes. Larger ones are replaced by a
/// short description.
pub const MAX_ARGS_BYTES: usize = 16 * 1024;
/// Largest inline diff shown, in bytes: the protocol's limit. A larger one
/// is left out, and the summary says so.
pub const MAX_HUNK_BYTES: usize = latch_proto::event::INLINE_PATCH_MAX_BYTES;
/// Most bytes of paths a diff summary lists, all paths together. The
/// protocol allows more; this keeps an event with a diff small.
pub const MAX_PATHS_BYTES: usize = 4096;

/// Most nested repositories named in a diff summary.
pub const MAX_NESTED_REPOSITORIES: usize = 32;
/// Longest notice text, tool name, directory or agent field shown.
pub const MAX_TEXT_CHARS: usize = 2000;
/// Longest short field (names, identifiers) shown, in characters.
pub const MAX_NAME_CHARS: usize = 256;
/// A value with a telling name is looked at together with its name only when
/// it is at most this long and has one line.
const MAX_NAMED_VALUE_BYTES: usize = 4096;

/// Why nothing may be shown.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShowError {
    /// The scrubber could not check the text, so it must not leave the
    /// workstation.
    #[error("the text could not be checked for secrets: {0}")]
    CannotScrub(String),
}

impl From<ScrubError> for ShowError {
    fn from(error: ScrubError) -> Self {
        ShowError::CannotScrub(error.to_string())
    }
}

/// The parts of an action as the phone will see them.
#[derive(Debug, Clone, PartialEq)]
pub struct Shown {
    /// The tool name, cut when very long.
    pub tool: String,
    /// The command with secrets replaced.
    pub command: Option<String>,
    /// The arguments with secrets replaced, as the text the event carries.
    pub args: Option<JsonText>,
    /// The working directory, cut when very long.
    pub cwd: Option<String>,
    /// True when anything differs from the real action.
    pub altered: bool,
    /// How many secrets were replaced.
    pub redactions: usize,
}

struct Counter<'a> {
    /// `None` when the user turned redaction off.
    options: Option<&'a Options>,
    altered: bool,
    redactions: usize,
}

/// Cuts text to `max` characters and says how much is missing.
fn cut(text: &str, max: usize) -> Option<String> {
    let (end, _) = text.char_indices().nth(max)?;
    Some(format!("{}… [{} more bytes not shown]", &text[..end], text.len() - end))
}

impl Counter<'_> {
    fn scrub(&mut self, text: &str) -> Result<String, ShowError> {
        let Some(options) = self.options else { return Ok(text.to_owned()) };
        let out = scrub(text, options)?;
        if !out.findings.is_empty() {
            self.altered = true;
            self.redactions += out.findings.len();
        }
        Ok(out.text)
    }

    /// Scrubs a value that has a name, such as `{"password": "..."}`. The
    /// scrubber knows telling names only when they stand next to the value,
    /// so a short value is also looked at as `name=value`.
    fn scrub_named(&mut self, name: Option<&str>, text: &str) -> Result<String, ShowError> {
        let Some(options) = self.options else { return Ok(text.to_owned()) };
        let simple = |n: &&str| {
            !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        };
        if let Some(name) = name.filter(simple) {
            if !text.is_empty() && text.len() <= MAX_NAMED_VALUE_BYTES && !text.contains('\n') {
                let prefix = format!("{name}=");
                let out = scrub(&format!("{prefix}{text}"), options)?;
                // A finding that starts where the value starts was found
                // because of the name, or covers the start of the value
                // anyway. The whole value goes: a pass phrase of several
                // words would otherwise keep its tail.
                if let Some(found) = out.findings.iter().find(|f| f.range.start == prefix.len()) {
                    self.altered = true;
                    self.redactions += 1;
                    return Ok(format!("[REDACTED:{}]", found.kind));
                }
            }
        }
        self.scrub(text)
    }

    fn cut(&mut self, text: String, max: usize) -> String {
        match cut(&text, max) {
            Some(shorter) => {
                self.altered = true;
                shorter
            }
            None => text,
        }
    }

    fn value(&mut self, name: Option<&str>, value: &Value) -> Result<Value, ShowError> {
        Ok(match value {
            Value::String(text) => {
                let scrubbed = self.scrub_named(name, text)?;
                Value::String(self.cut(scrubbed, MAX_ARG_STRING_CHARS))
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.value(name, item)).collect::<Result<_, _>>()?)
            }
            Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (key, item) in map {
                    out.insert(key.clone(), self.value(Some(key), item)?);
                }
                Value::Object(out)
            }
            other => other.clone(),
        })
    }
}

/// A note that stands in for arguments, as text. A note is a small, flat
/// object, so it is always JSON text.
fn note_text(note: &Value) -> JsonText {
    JsonText::from_value(note).unwrap_or_else(|_| JsonText::new("{}").expect("an empty object is JSON text"))
}

/// Stands in for arguments that are too large to show.
fn args_note(args: &Value, bytes: usize) -> Value {
    let mut note = serde_json::Map::new();
    note.insert("latch_note".into(), Value::from("The arguments are too large to show."));
    note.insert("bytes".into(), Value::from(bytes));
    if let Value::Object(map) = args {
        let keys: Vec<Value> =
            map.keys().take(20).map(|key| Value::from(cut(key, 64).unwrap_or_else(|| key.clone()))).collect();
        note.insert("keys".into(), Value::Array(keys));
    }
    Value::Object(note)
}

/// Builds what the phone sees of an action. `options` is `None` when the
/// user turned redaction off; text is then only cut.
pub fn show_action(action: &ActionInput, options: Option<&Options>) -> Result<Shown, ShowError> {
    let mut counter = Counter { options, altered: false, redactions: 0 };
    let tool = counter.cut(action.tool.clone(), MAX_NAME_CHARS);
    let command = match &action.command {
        Some(command) => {
            let scrubbed = counter.scrub(command)?;
            Some(counter.cut(scrubbed, MAX_COMMAND_CHARS))
        }
        None => None,
    };
    let args = match &action.args {
        Some(args) => {
            let shown = counter.value(None, args)?;
            let text = shown.to_string();
            if text.len() > MAX_ARGS_BYTES {
                counter.altered = true;
                Some(note_text(&args_note(&shown, text.len())))
            } else {
                // The protocol limits how deep JSON text may be nested.
                // Arguments beyond that are not shown.
                Some(JsonText::new(text).unwrap_or_else(|_| {
                    counter.altered = true;
                    note_text(&serde_json::json!({
                        "latch_note": "The arguments are nested too deeply to show.",
                    }))
                }))
            }
        }
        None => None,
    };
    // A path can hold a secret too, and it is also shown in `status`.
    let cwd = match &action.cwd {
        Some(cwd) => {
            let scrubbed = counter.scrub(cwd)?;
            Some(counter.cut(scrubbed, MAX_TEXT_CHARS))
        }
        None => None,
    };
    Ok(Shown { tool, command, args, cwd, altered: counter.altered, redactions: counter.redactions })
}

/// Scrubs and cuts free text, such as a notice or a run summary.
pub fn show_text(text: &str, options: Option<&Options>, max_chars: usize) -> Result<String, ShowError> {
    let mut counter = Counter { options, altered: false, redactions: 0 };
    let scrubbed = counter.scrub(text)?;
    Ok(counter.cut(scrubbed, max_chars))
}

/// Cuts a short field, such as a repository name. Not scrubbed: these fields
/// are names, and a marker in place of one would only confuse.
pub fn show_name(text: &str) -> String {
    cut(text, MAX_NAME_CHARS).unwrap_or_else(|| text.to_owned())
}

/// Builds what the phone sees of a diff summary an adapter sent.
///
/// The counts are kept. Inline hunks are scrubbed, and left out when they
/// are not text, cannot be scrubbed, or are too large. A blob reference is
/// always left out: only the daemon can store a blob on the relay, so a
/// reference made by an adapter points at nothing. When a patch was there
/// and is not sent, the summary says `patch_omitted`. Secrets replaced here
/// are added to the adapter's own count, and the names of nested
/// repositories are scrubbed like any other text.
pub fn show_diff(diff: &DiffSummary, options: Option<&Options>) -> DiffSummary {
    let mut counter = Counter { options, altered: false, redactions: 0 };
    let hunks = diff.inline_hunks.as_ref().and_then(|hunks| {
        // A patch in an encoding this version does not know, or that is not
        // text, cannot be checked for secrets, so it is not sent.
        let text = hunks.patch()?;
        let before = counter.redactions;
        let scrubbed = counter.scrub(text).ok()?;
        if scrubbed.len() > MAX_HUNK_BYTES {
            // Markers in a patch that is not sent hide nothing.
            counter.redactions = before;
            return None;
        }
        Some(InlineHunks::Text(scrubbed))
    });
    // A name that cannot be checked for secrets is not sent.
    let nested: Vec<String> = diff
        .nested_repositories
        .iter()
        .take(MAX_NESTED_REPOSITORIES)
        .filter_map(|name| counter.scrub(name).ok())
        .map(|name| show_name(&name))
        .collect();
    // The paths a comment may name. One that cannot be checked for secrets,
    // or cannot be listed, is left out; the list stops when it would grow
    // past its limits.
    let mut paths: Vec<String> = Vec::new();
    let mut paths_bytes = 0;
    for path in &diff.paths {
        let Ok(shown) = counter.scrub(path) else { continue };
        if !is_listable_path(&shown) || paths.contains(&shown) {
            continue;
        }
        if paths.len() == DIFF_PATHS_MAX || paths_bytes + shown.len() > MAX_PATHS_BYTES {
            break;
        }
        paths_bytes += shown.len();
        paths.push(shown);
    }
    let had_patch = diff.inline_hunks.is_some() || diff.external_blob.is_some();
    let secrets_hidden = diff.secrets_hidden.saturating_add(counter.redactions as u32);
    DiffSummary {
        files_changed: diff.files_changed,
        insertions: diff.insertions,
        deletions: diff.deletions,
        paths,
        patch_omitted: diff.patch_omitted || (had_patch && hunks.is_none()),
        inline_hunks: hunks,
        external_blob: None,
        secrets_hidden,
        hidden_by_repository_rules: diff.hidden_by_repository_rules.min(secrets_hidden),
        nested_repositories: nested,
    }
}

/// True when the summary shows less than the real diff, or shows it with
/// secrets replaced.
pub fn diff_is_redacted(diff: &DiffSummary) -> bool {
    diff.secrets_hidden > 0 || diff.patch_omitted
}

/// The plaintext of the envelope that carries `event`.
pub fn event_plaintext(event: &Event) -> Vec<u8> {
    serde_json::to_vec(&WorkstationMessage::Event { event: Box::new(event.clone()) }).expect("an event serialises")
}

/// The event without its inline patch, which it then says it left out.
/// `None` when it has none.
fn without_patch(event: &Event) -> Option<Event> {
    let mut event = event.clone();
    let diff = event.diff_summary.as_mut()?;
    diff.inline_hunks.take()?;
    diff.patch_omitted = true;
    event.redacted = true;
    Some(event)
}

/// Shapes an event so that it fits in one envelope. Returns the plaintext to
/// seal with [`crate::push_fit::seal`], or `None` when the event cannot be
/// made to fit in `max_bytes` (or in [`MAX_SIGNED_MESSAGE`], the envelope's
/// own limit less the signature, when that is smaller).
///
/// The first of these that works:
///
/// 1. it fits in a push, as it is or (unless `compress` is false)
///    compressed: it travels inside;
/// 2. it fits in an envelope: it is sent whole, and the phone fetches it;
/// 3. it is larger than that: it loses its inline patch, and nothing else;
/// 4. it is too large without the patch as well: it loses the arguments too,
///    then most of the command. Its arguments can then not be edited, and
///    the parts that changed are marked as redacted.
///
/// Nothing is left out for the sake of the push. A person would then be
/// asked about a change that only this machine can show.
pub fn fit_event(event: &mut Event, max_bytes: usize, compress: bool) -> Option<Vec<u8>> {
    let max_bytes = max_bytes.min(MAX_SIGNED_MESSAGE);
    let fits = |event: &Event| {
        let plaintext = event_plaintext(event);
        let fits = plaintext.len() <= max_bytes || form_for(&plaintext, compress).in_push();
        fits.then_some(plaintext)
    };
    if let Some(plaintext) = fits(event) {
        return Some(plaintext);
    }
    if let Some(smaller) = without_patch(event) {
        *event = smaller;
        if let Some(plaintext) = fits(event) {
            return Some(plaintext);
        }
    }
    event.capabilities.can_edit_args = false;
    event.redacted = true;
    // A grant is suggested only for a command the phone sees whole.
    event.suggested_grants.clear();
    if let Some(diff) = event.diff_summary.as_mut() {
        // Without its paths the event takes no line comments.
        diff.paths.clear();
    }
    if let Some(action) = event.action.as_mut() {
        action.redacted = true;
        if let Some(args) = action.args.take() {
            let bytes = args.as_bytes().len();
            action.args = Some(note_text(&serde_json::json!({
                "latch_note": "The arguments are too large to show.",
                "bytes": bytes,
            })));
        }
        if let Some(command) = action.command.take() {
            action.command = Some(cut(&command, 500).unwrap_or(command));
        }
    }
    fits(event)
}

#[cfg(test)]
mod tests {
    use latch_proto::event::{Action, BlobRef, Capabilities, EventType, Integrity, RiskLevel, WorkstationRef};
    use latch_scrub::WorkstationRules;
    use serde_json::json;

    use super::*;
    use crate::push_fit::Form;

    fn options() -> Options {
        Options::from_workstation(&WorkstationRules::default()).unwrap()
    }

    /// A password that only its name gives away, built from parts so that no
    /// secret-looking text is in the source.
    fn password() -> String {
        ["sword", "fish", "-", "tuesday"].concat()
    }

    fn action(command: Option<&str>, args: Option<Value>) -> ActionInput {
        ActionInput { tool: "Bash".into(), command: command.map(str::to_owned), args, cwd: Some("/work/app".into()) }
    }

    #[test]
    fn a_plain_action_is_shown_unchanged() {
        let input = action(Some("cargo test --workspace"), Some(json!({"command": "cargo test --workspace", "n": 3})));
        let shown = show_action(&input, Some(&options())).unwrap();
        assert!(!shown.altered);
        assert_eq!(shown.redactions, 0);
        assert_eq!(shown.command, input.command);
        // The event carries the arguments as text: the same text the
        // digest of the real action covers, since nothing was changed.
        let text = shown.args.as_ref().unwrap();
        assert_eq!(text.as_str(), crate::core::args_text(input.args.as_ref().unwrap()));
        assert_eq!(Some(text.to_value()), input.args);
        assert_eq!(shown.cwd, input.cwd);
        let event_action = latch_proto::event::Action {
            tool: shown.tool.clone(),
            command: shown.command.clone(),
            args: shown.args.clone(),
            cwd: shown.cwd.clone(),
            risk_level: latch_proto::event::RiskLevel::Low,
            risk_reasons: vec![],
            redacted: false,
        };
        assert_eq!(event_action.digest(), crate::core::action_digest(&input));
    }

    #[test]
    fn arguments_nested_too_deeply_are_described_and_still_have_a_digest() {
        let mut deep = json!("x");
        for _ in 0..80 {
            deep = json!([deep]);
        }
        let input = action(None, Some(deep));
        let shown = show_action(&input, Some(&options())).unwrap();
        assert!(shown.altered, "the phone is told that it does not see the real arguments");
        let note = shown.args.unwrap().to_value();
        assert_eq!(note["latch_note"], "The arguments are nested too deeply to show.");
        // The real action still has a digest, over the text the daemon wrote.
        let mut other = input.clone();
        other.args = Some(json!("x"));
        assert_ne!(crate::core::action_digest(&input), crate::core::action_digest(&other));
    }

    #[test]
    fn secrets_are_replaced_in_the_command_and_in_the_arguments() {
        let secret = password();
        let command = format!("DB_PASSWORD={secret} ./migrate");
        let input = action(
            Some(&command),
            Some(json!({
                "command": command,
                "env": {"API_TOKEN": secret, "DEBUG": "1"},
                "nested": [{"password": secret}],
            })),
        );
        let shown = show_action(&input, Some(&options())).unwrap();
        assert!(shown.altered);
        assert!(shown.redactions >= 4, "{}", shown.redactions);
        let text = serde_json::to_string(&(&shown.command, &shown.args)).unwrap();
        assert!(!text.contains(&secret), "{text}");
        assert!(text.contains("[REDACTED:"), "{text}");
        // What is not a secret stays readable.
        assert!(shown.command.as_deref().unwrap().ends_with(" ./migrate"));
        assert_eq!(shown.args.as_ref().unwrap().to_value()["env"]["DEBUG"], "1");
    }

    #[test]
    fn redaction_can_be_turned_off_but_long_text_is_still_cut() {
        let secret = password();
        let input = action(Some(&format!("DB_PASSWORD={secret} ./migrate")), None);
        let shown = show_action(&input, None).unwrap();
        assert!(!shown.altered);
        assert!(shown.command.unwrap().contains(&secret));

        let long = action(Some(&"é".repeat(MAX_COMMAND_CHARS + 50)), None);
        let shown = show_action(&long, None).unwrap();
        assert!(shown.altered);
        let command = shown.command.unwrap();
        assert!(command.starts_with(&"é".repeat(MAX_COMMAND_CHARS)));
        assert!(command.ends_with("… [100 more bytes not shown]"), "{}", &command[command.len() - 40..]);
    }

    #[test]
    fn large_arguments_are_cut_or_described() {
        let megabyte = "line of a file\n".repeat(70_000);
        let input = action(None, Some(json!({"file_path": "/work/app/src/big.rs", "content": megabyte})));
        let shown = show_action(&input, Some(&options())).unwrap();
        assert!(shown.altered);
        let args = shown.args.unwrap().to_value();
        assert_eq!(args["file_path"], "/work/app/src/big.rs");
        let content = args["content"].as_str().unwrap();
        assert!(content.chars().count() < MAX_ARG_STRING_CHARS + 60);
        assert!(content.contains("more bytes not shown"));

        // Many strings that are each short enough: described instead.
        let many: Vec<String> = (0..400).map(|n| format!("item {n} {}", "x".repeat(60))).collect();
        let shown = show_action(&action(None, Some(json!({"items": many, "other": 1}))), Some(&options())).unwrap();
        assert!(shown.altered);
        let note = shown.args.unwrap().to_value();
        assert_eq!(note["latch_note"], "The arguments are too large to show.");
        assert_eq!(note["keys"], json!(["items", "other"]));
        assert!(note["bytes"].as_u64().unwrap() > MAX_ARGS_BYTES as u64);
    }

    #[test]
    fn text_the_scrubber_refuses_is_never_shown() {
        let huge = "a".repeat(latch_scrub::MAX_INPUT_BYTES + 1);
        let refused = show_action(&action(Some(&huge), None), Some(&options()));
        assert!(matches!(refused, Err(ShowError::CannotScrub(_))));
        let refused = show_action(&action(None, Some(json!({"content": huge}))), Some(&options()));
        assert!(matches!(refused, Err(ShowError::CannotScrub(_))));
        assert!(show_text(&huge, Some(&options()), 100).is_err());
    }

    #[test]
    fn a_diff_keeps_its_counts_and_loses_what_cannot_be_shown() {
        let secret = password();
        let hunk = format!("@@ -1,1 +1,1 @@\n-DB_PASSWORD=old\n+DB_PASSWORD={secret}\n");
        let blob = BlobRef { blob_id: "blob_1".into(), key: vec![1; 32], ciphertext_sha256: [2; 32], size: 9 };
        let diff = DiffSummary {
            files_changed: 2,
            insertions: 1,
            deletions: 1,
            inline_hunks: Some(InlineHunks::Text(hunk.clone())),
            external_blob: Some(blob),
            // What an adapter that scrubbed on its own would report.
            secrets_hidden: 3,
            hidden_by_repository_rules: 9,
            nested_repositories: vec!["vendor/sdk".into(), format!("DB_PASSWORD={secret}"), "x".repeat(5000)],
            patch_omitted: false,
            paths: Vec::new(),
        };
        let shown = show_diff(&diff, Some(&options()));
        assert_eq!((shown.files_changed, shown.insertions, shown.deletions), (2, 1, 1));
        assert_eq!(shown.external_blob, None);
        // One secret in the patch and one in a name, added to the adapter's
        // three. No more can come from repository rules than were hidden.
        assert_eq!((shown.secrets_hidden, shown.hidden_by_repository_rules), (5, 5));
        assert!(!shown.patch_omitted);
        assert!(diff_is_redacted(&shown));
        assert_eq!(shown.nested_repositories[0], "vendor/sdk");
        assert!(!shown.nested_repositories[1].contains(&secret));
        assert!(shown.nested_repositories[2].chars().count() < 400);
        let Some(InlineHunks::Text(text)) = &shown.inline_hunks else { panic!("{:?}", shown.inline_hunks) };
        assert!(text.starts_with("@@ -1,1 +1,1 @@\n-DB_PASSWORD="), "{text}");
        assert!(!text.contains(&secret));
        // An adapter of the first version still sends base64url. The phone
        // gets the same text.
        let older = DiffSummary { inline_hunks: Some(InlineHunks::Plain(hunk.into_bytes())), ..diff.clone() };
        assert_eq!(show_diff(&older, Some(&options())), shown);

        let binary = DiffSummary { inline_hunks: Some(InlineHunks::Plain(vec![0xff, 0xfe, 0x00])), ..diff.clone() };
        let shown = show_diff(&binary, Some(&options()));
        assert_eq!(shown.inline_hunks, None);
        // The reader is told that there was a patch.
        assert!(shown.patch_omitted);
        let later = json!({"encoding": "zstd", "data": "KLUv"});
        let unknown = DiffSummary { inline_hunks: serde_json::from_value(later).unwrap(), ..diff.clone() };
        let shown = show_diff(&unknown, Some(&options()));
        assert!(shown.inline_hunks.is_none() && shown.patch_omitted);
        let large = DiffSummary { inline_hunks: Some(InlineHunks::Text("+".repeat(MAX_HUNK_BYTES + 1))), ..diff };
        let shown = show_diff(&large, Some(&options()));
        assert_eq!(shown.inline_hunks, None);
        assert!(shown.patch_omitted && diff_is_redacted(&shown));
        // Counts alone are not a redaction.
        let counts = DiffSummary { files_changed: 1, ..DiffSummary::default() };
        assert_eq!(show_diff(&counts, Some(&options())), counts);
        assert!(!diff_is_redacted(&counts));
    }

    #[test]
    fn a_diff_lists_only_paths_that_can_be_shown() {
        let secret = password();
        let diff = DiffSummary {
            files_changed: 7,
            paths: vec![
                "src/a.rs".into(),
                "docs/caf\u{e9} menu.md".into(),
                // Listed twice: once is enough.
                "src/a.rs".into(),
                // Cannot be shown on one line.
                "src/odd\nname.rs".into(),
                String::new(),
                "x".repeat(latch_proto::event::DIFF_PATH_MAX_BYTES + 1),
                // A secret in a path is replaced, as it is in the patch.
                format!("conf/DB_PASSWORD={secret}.env"),
            ],
            ..DiffSummary::default()
        };
        let shown = show_diff(&diff, Some(&options()));
        assert_eq!(shown.files_changed, 7);
        assert_eq!(shown.paths.len(), 3, "{:?}", shown.paths);
        assert_eq!(&shown.paths[..2], ["src/a.rs", "docs/caf\u{e9} menu.md"]);
        assert!(shown.paths[2].starts_with("conf/") && !shown.paths[2].contains(&secret));
        assert_eq!(shown.secrets_hidden, 1);

        // No more than the protocol's number of paths, nor than this
        // daemon's own limit on their size.
        let many = DiffSummary { paths: (0..150).map(|n| format!("f{n}")).collect(), ..DiffSummary::default() };
        let shown = show_diff(&many, Some(&options()));
        assert_eq!(shown.paths.len(), DIFF_PATHS_MAX);
        assert_eq!(shown.paths[99], "f99");
        let long = DiffSummary { paths: (0..20).map(|n| format!("{n:0>500}")).collect(), ..DiffSummary::default() };
        let shown = show_diff(&long, Some(&options()));
        assert_eq!(shown.paths.len(), MAX_PATHS_BYTES / 500);

        // An event that had to be cut to fit loses its paths, and with them
        // its line comments.
        let mut large = event("x".repeat(70_000), json!({}));
        large.diff_summary = Some(DiffSummary { paths: vec!["src/a.rs".into()], ..DiffSummary::default() });
        assert!(fit_event(&mut large, MAX_SIGNED_MESSAGE, false).is_some());
        assert!(large.diff_summary.unwrap().paths.is_empty());
    }

    fn event(command: String, args: Value) -> Event {
        Event {
            schema_version: latch_proto::SCHEMA_VERSION.into(),
            event_id: "evt_1".into(),
            event_type: EventType::ApprovalRequest,
            workstation: WorkstationRef { id: "wks_1".into(), label: "laptop".into() },
            agent: None,
            action: Some(Action {
                tool: "Bash".into(),
                command: Some(command),
                args: Some(JsonText::from_value(&args).unwrap()),
                cwd: None,
                risk_level: RiskLevel::Medium,
                risk_reasons: vec![],
                redacted: false,
            }),
            diff_summary: None,
            loop_info: None,
            run_summary: None,
            resolves_event_id: None,
            suggested_grants: Vec::new(),
            capabilities: Capabilities { can_block: true, can_steer: true, can_edit_args: true, can_cancel: false },
            integrity: Integrity {
                action_sha256: Some([7; 32]),
                pre_image_tree_sha256: None,
                issued_at_unix_ms: 1,
                expires_at_unix_ms: 2,
            },
            attention: None,
            redacted: false,
        }
    }

    #[test]
    fn an_event_that_fits_is_left_alone() {
        let mut small = event("ls".into(), json!({"command": "ls"}));
        let before = small.clone();
        let plaintext = fit_event(&mut small, MAX_SIGNED_MESSAGE, true).unwrap();
        assert_eq!(small, before);
        assert_eq!(plaintext, event_plaintext(&before));
    }

    #[test]
    fn an_event_that_is_too_large_is_reduced_until_it_fits() {
        // Control characters take six bytes each in JSON, so text within the
        // character limits can still be too large for an envelope.
        let command = "\u{1}".repeat(MAX_COMMAND_CHARS);
        let long = || "\u{1}".repeat(2000);
        let mut large = event(command, json!({"a": long(), "b": long(), "c": long(), "d": long()}));
        large.diff_summary = Some(DiffSummary {
            files_changed: 1,
            insertions: 1,
            deletions: 0,
            inline_hunks: Some(InlineHunks::Text("+".repeat(MAX_HUNK_BYTES))),
            ..DiffSummary::default()
        });
        // Step 4: too large also without the patch.
        assert!(event_plaintext(&without_patch(&large).unwrap()).len() > MAX_SIGNED_MESSAGE);
        let plaintext = fit_event(&mut large, MAX_SIGNED_MESSAGE, false).unwrap();
        assert!(plaintext.len() <= MAX_SIGNED_MESSAGE);
        assert!(!large.capabilities.can_edit_args);
        assert_eq!(large.diff_summary.as_ref().unwrap().inline_hunks, None);
        assert_eq!(large.diff_summary.as_ref().unwrap().files_changed, 1);
        // The event says that it shows less than the real thing.
        assert!(large.redacted && large.diff_summary.as_ref().unwrap().patch_omitted);
        let action = large.action.as_ref().unwrap();
        assert!(action.redacted);
        assert_eq!(action.args.as_ref().unwrap().to_value()["latch_note"], "The arguments are too large to show.");
        assert!(action.command.as_ref().unwrap().contains("more bytes not shown"));
        // The digest still names the real action.
        assert_eq!(large.integrity.action_sha256, Some([7; 32]));

        // Something that no reduction can fix is not sent.
        let mut hopeless = event("ls".into(), json!({}));
        hopeless.workstation.label = "x".repeat(MAX_SIGNED_MESSAGE);
        assert_eq!(fit_event(&mut hopeless, MAX_SIGNED_MESSAGE, false), None);
        // A smaller limit, as used when the event goes to many devices.
        let mut small = event("x".repeat(9000), json!({}));
        assert!(event_plaintext(&small).len() > 8192);
        assert!(fit_event(&mut small, 8192, false).unwrap().len() <= 8192);
    }

    /// The signature takes 64 bytes of the envelope. An event that is one
    /// byte too long with it is reduced, and not kept whole and then refused
    /// when it is sealed.
    #[test]
    fn the_limit_leaves_room_for_the_signature() {
        let command = MAX_SIGNED_MESSAGE - event_plaintext(&event(String::new(), json!({}))).len();
        for compress in [true, false] {
            let fits = event("x".repeat(command), json!({}));
            assert_eq!(fit(&fits, MAX_SIGNED_MESSAGE, compress).0, fits);
            let (reduced, _) = fit(&event("x".repeat(command + 1), json!({})), MAX_SIGNED_MESSAGE, compress);
            assert!(event_plaintext(&reduced).len() <= MAX_SIGNED_MESSAGE && reduced.redacted);
        }
    }

    /// Lines of a patch that hardly compress, `len` bytes of them.
    fn dense_patch(len: usize) -> String {
        let text = crate::push_fit::noise(len);
        let mut patch: String =
            text.as_bytes().chunks(40).map(|c| format!("+{}\n", std::str::from_utf8(c).expect("base64url"))).collect();
        patch.truncate(len);
        patch
    }

    fn with_patch(command: &str, args: Value, patch: String) -> Event {
        let mut event = event(command.into(), args);
        event.diff_summary = Some(DiffSummary {
            files_changed: 1,
            insertions: 9,
            paths: vec!["src/a.rs".into()],
            inline_hunks: Some(InlineHunks::Text(patch)),
            ..DiffSummary::default()
        });
        event
    }

    /// What [`fit_event`] makes of an event, and how that is sealed.
    fn fit(event: &Event, max_bytes: usize, compress: bool) -> (Event, Form) {
        let mut fitted = event.clone();
        let plaintext = fit_event(&mut fitted, max_bytes, compress).unwrap();
        assert_eq!(plaintext, event_plaintext(&fitted), "what is sealed is what was kept");
        assert!(plaintext.len() <= max_bytes);
        let form = form_for(&plaintext, compress);
        (fitted, form)
    }

    /// Steps 1 and 2: what an envelope can carry stays whole. A person never
    /// decides about a diff that only the workstation has because it did not
    /// fit in a push.
    #[test]
    fn nothing_is_left_out_to_make_an_event_fit_in_its_push() {
        use latch_proto::push::PUSH_PLAINTEXT_MAX_BYTES;

        let request = |patch| with_patch("cargo test", json!({"command": "cargo test"}), patch);
        // It fits as it is.
        let small = request("+a\n".repeat(100));
        assert_eq!(fit(&small, MAX_SIGNED_MESSAGE, true), (small.clone(), Form::Plain));
        // It fits compressed. With the setting off the phone fetches it.
        let lines: String = (0..160).map(|n| format!("+    let value_{n} = read(input)?;\n")).collect();
        let medium = request(lines);
        assert!(event_plaintext(&medium).len() > PUSH_PLAINTEXT_MAX_BYTES);
        assert_eq!(fit(&medium, MAX_SIGNED_MESSAGE, true), (medium.clone(), Form::Deflated));
        assert_eq!(fit(&medium, MAX_SIGNED_MESSAGE, false), (medium.clone(), Form::Fetched));
        // A small command with a diff that does not fit: whole, and fetched.
        for len in [4096, 6000, MAX_HUNK_BYTES] {
            let large = request(dense_patch(len));
            for compress in [true, false] {
                assert_eq!(
                    fit(&large, MAX_SIGNED_MESSAGE, compress),
                    (large.clone(), Form::Fetched),
                    "{len} {compress}"
                );
            }
        }
        // The same for an event without a diff.
        let no_patch = event(dense_patch(3900), json!({}));
        assert_eq!(fit(&no_patch, MAX_SIGNED_MESSAGE, true), (no_patch.clone(), Form::Fetched));
    }

    /// Step 3: above the limit of an envelope the patch goes first, and when
    /// that is enough, nothing else does.
    #[test]
    fn above_the_limit_of_an_envelope_the_patch_goes_first() {
        // Control characters take six bytes each in JSON.
        let args = json!({"command": "cargo test", "input": dense_patch(20_000)});
        let mut large = with_patch("cargo test", args, "\u{1}".repeat(MAX_HUNK_BYTES));
        large.suggested_grants = vec![latch_proto::decision::PatternGrant {
            pattern: "cargo test".into(),
            ttl_seconds: 900,
            scope: latch_proto::decision::GrantScope::Session,
        }];
        assert!(event_plaintext(&large).len() > MAX_SIGNED_MESSAGE);
        let reduced = without_patch(&large).unwrap();
        let diff = reduced.diff_summary.as_ref().unwrap();
        assert!(diff.inline_hunks.is_none() && diff.patch_omitted && reduced.redacted);
        // The action is the real one and can be edited, the files are still
        // named, and the grant is still offered.
        assert_eq!((&reduced.action, &reduced.capabilities), (&large.action, &large.capabilities));
        assert_eq!((&diff.paths[..], diff.insertions), (&["src/a.rs".to_owned()][..], 9));
        assert_eq!(reduced.suggested_grants, large.suggested_grants);
        for compress in [true, false] {
            assert_eq!(fit(&large, MAX_SIGNED_MESSAGE, compress), (reduced.clone(), Form::Fetched));
        }
        // The smaller limit of an event for many devices.
        let small = with_patch("cargo test", json!({}), dense_patch(MAX_HUNK_BYTES));
        assert_eq!(fit(&small, 8192, true), (without_patch(&small).unwrap(), Form::Plain));
    }
}
