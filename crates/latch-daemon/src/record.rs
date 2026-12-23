//! The decision record: one line for every `gate` request that ended.
//!
//! The log (`logs/latchd.log`) is for finding faults: it is rotated away,
//! and a line can be dropped when the disk is slow. The record is for the
//! question a user asks afterwards: what did the agent ask for while I was
//! away, and who let it run? So it is kept apart, in `decisions/` in the
//! Latch home directory, and it follows other rules:
//!
//! - **One line per request, written before the answer.** The daemon writes
//!   the line and only then answers the adapter. A request whose caller
//!   went away gets its line too. When a phone stops the run in the moment
//!   the line is being written, a second line corrects it.
//! - **Never dropped silently.** When the line cannot be written, a verdict
//!   of `allow` becomes `deny`, with a reason that says so. See
//!   [`RECORD_FAILED`] for why.
//! - **Nothing of the action itself.** A line holds the tool's name, the
//!   name of the program a command starts with, and the SHA-256 digest of
//!   the action. It never holds a command line, arguments, a path, a
//!   reason somebody typed, or a key. With the digest a command that is
//!   already known can be recognised; the command cannot be read from it.
//! - **Nothing is deleted unless a setting says so.** The file in use,
//!   `decisions.jsonl`, is closed and renamed before it grows past a size
//!   (8 MiB), and the closed files stay until `decision_record_keep_files`
//!   in `daemon.toml` says how many to keep.
//! - **Only the owner reads it**: the directory has mode `0700` and the
//!   files `0600`.
//!
//! The record is not proof against tampering. A program that runs as the
//! same user, the agent included, can change or delete these files; the
//! built-in policy rule only stops an agent's tool calls that name the
//! Latch home directory. A line is in the file when the answer is given,
//! and is not forced to the disk: a power failure can lose the last lines.
//!
//! # A line
//!
//! One JSON object. Fields that do not apply are left out.
//!
//! | Field | Meaning |
//! |:--|:--|
//! | `v` | The version of this format: 1 |
//! | `t` | When the request ended, in milliseconds since 1970 |
//! | `event_id` | The event, when a phone was asked |
//! | `harness`, `session_id`, `adapter`, `repo` | Who asked, as the adapter said |
//! | `tool` | The tool's name |
//! | `label` | For a command: the name of the program it starts with |
//! | `action_sha256` | The digest of the action ([`crate::core::action_digest`]) |
//! | `risk_level`, `risk_reasons` | What policy made of the action |
//! | `verdict` | `allow`, `deny` or `ask` |
//! | `decided_by` | `policy`, `phone`, `local`, `timeout`, `withdrawn`, or why nobody decided |
//! | `how` | How the request ended: see [`Entry::how`] |
//! | `device_id` | The phone that decided |
//! | `grant` | `used`: a temporary grant let the action run. `created`: the decision gave one |
//! | `bypass_mode` | `true` when the session runs without permission prompts |
//! | `observe_only` | `true` when the caller only asked what policy says |
//! | `waited_ms` | How long the request took |
//! | `correction` | `true` when this line takes the place of the one before it about the same request: a phone stopped the run while that one was being written |

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use latch_proto::event::{AgentInfo, RiskLevel};
use latch_proto::local::{DecidedBy, GateOutcome, Verdict};
use serde::Serialize;

use crate::log::create_private_dir;

/// The directory of the record, in the Latch home directory.
pub const DIR: &str = "decisions";
/// The file in use.
pub const FILE: &str = "decisions.jsonl";
/// The version of the line format.
pub const VERSION: u32 = 1;

/// What the agent is told when an action was to be let through and the
/// record could not be written.
///
/// Denying is the right answer here. The record exists so that nothing
/// runs on Latch's word without a trace. An agent can make the record
/// unwritable, for example by filling the disk through actions that are
/// allowed, and if that turned the record off the agent could choose when
/// Latch stops remembering. So Latch releases nothing that it cannot write
/// down. A denial stays a denial. "No decision" stays what it was: there
/// the harness's own prompt decides, or the action is denied already when
/// there is no prompt, and nothing runs on Latch's word.
pub const RECORD_FAILED: &str = "Latch could not write its decision record, so it lets nothing through. Tell the \
    user: `latch doctor` shows what is wrong with the record.";

/// Longest identifier or name kept, in characters.
const MAX_NAME_CHARS: usize = 96;
/// Longest label, in characters.
const MAX_LABEL_CHARS: usize = 24;

/// One line of the record.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    /// The version of the format.
    pub v: u32,
    /// When the request ended.
    pub t: u64,
    /// The event, when one was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// The harness, as the adapter named it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// The agent's session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// The adapter that asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter: Option<String>,
    /// The repository's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// The tool's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// For a command, the name of the program it starts with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The digest of the action, in hexadecimal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_sha256: Option<String>,
    /// The risk policy gave the action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<RiskLevel>,
    /// The names of the reasons for that risk.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub risk_reasons: Vec<String>,
    /// The answer the adapter got.
    pub verdict: Verdict,
    /// Who decided, or why nobody did.
    pub decided_by: DecidedBy,
    /// How the request ended. `policy`: a rule or the risk level decided.
    /// A phone's decision by its kind (`APPROVE`, `DENY`, ...). `local`:
    /// `latch approve` or `latch deny`. `expired`: the time ran out.
    /// `withdrawn`: the request was taken back, or could not be sent on.
    /// `abandoned`: the caller went away. `not_sent`: a person had to
    /// decide and no phone was asked. `notice`: the caller cannot hold the
    /// action, so the phone was only told. `stopped`: the phone had
    /// stopped this run before. `unreadable`: the request could not be
    /// read. `not_judged`: the policy check did not end. `check_failed`:
    /// the policy check could not be made. `observed`: the caller only
    /// asked what policy says.
    pub how: String,
    /// The phone that decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// `used` or `created`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant: Option<&'static str>,
    /// The session runs without permission prompts.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub bypass_mode: bool,
    /// The caller only asked what policy says.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub observe_only: bool,
    /// How long the request took.
    pub waited_ms: u64,
    /// The line takes the place of the one before it about the same
    /// request: a phone stopped the run while that one was being written.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub correction: bool,
}

impl Entry {
    /// An entry for a request from `agent` about the tool `tool`, with the
    /// answer still open. Until [`Entry::answered`] is called it describes
    /// a request whose caller went away.
    pub fn begin(agent: &AgentInfo, tool: &str, observe_only: bool) -> Entry {
        Entry {
            harness: Some(name(&agent.harness)),
            session_id: Some(name(&agent.session_id)),
            adapter: Some(name(&agent.adapter)),
            repo: agent.repo_name.as_deref().map(name),
            tool: Some(name(tool)),
            bypass_mode: agent.bypass_mode,
            observe_only,
            ..Entry::unread()
        }
    }

    /// An entry for a request that could not be read, so that nothing is
    /// known of who asked and for what.
    pub fn unread() -> Entry {
        Entry {
            v: VERSION,
            t: 0,
            event_id: None,
            harness: None,
            session_id: None,
            adapter: None,
            repo: None,
            tool: None,
            label: None,
            action_sha256: None,
            risk_level: None,
            risk_reasons: Vec::new(),
            verdict: Verdict::Ask,
            decided_by: DecidedBy::Withdrawn,
            how: "abandoned".to_owned(),
            device_id: None,
            grant: None,
            bypass_mode: false,
            observe_only: false,
            waited_ms: 0,
            correction: false,
        }
    }

    /// Notes the answer the request got, `waited` after it came in.
    pub fn answered(&mut self, outcome: &GateOutcome, waited: Duration) {
        self.verdict = outcome.verdict;
        self.decided_by = outcome.decided_by;
        self.t = latch_proto::ids::unix_ms();
        self.waited_ms = waited.as_millis() as u64;
    }

    /// Sets the digest of the action.
    pub fn set_digest(&mut self, digest: &[u8; 32]) {
        self.action_sha256 = Some(digest.iter().map(|byte| format!("{byte:02x}")).collect());
    }
}

/// An identifier or a name as it is kept: without control characters, and
/// cut.
fn name(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect()
}

/// The name of the program a command line starts with, when the line
/// starts with a plain name: `git` for `git push`, `rm` for `/bin/rm -rf x`.
/// `None` when it starts with anything else, such as an assignment, a
/// quote or a substitution, or when the name is long: what cannot be told
/// from a secret at a glance is not kept.
pub fn command_label(command: &str) -> Option<String> {
    let first = command.split_whitespace().next()?;
    let program = first.rsplit('/').next()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-');
    let fits = !program.is_empty() && program.chars().count() <= MAX_LABEL_CHARS && program.chars().all(plain);
    // The part before the name must be a path and nothing else.
    let path = &first[..first.len() - program.len()];
    let path_is_plain = path.chars().all(|c| plain(c) || c == '/' || c == '~');
    (fits && path_is_plain && program.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()))
        .then(|| program.to_owned())
}

/// Writes the record. One for a daemon.
#[derive(Debug)]
pub struct Recorder {
    dir: PathBuf,
    max_bytes: u64,
    keep_files: Option<u32>,
    /// One writer at a time, so that a rotation never splits two lines.
    writing: Mutex<()>,
}

impl Recorder {
    /// A recorder for the Latch home directory `home`. Nothing is opened
    /// or created until the first line is written.
    pub fn new(home: &Path, max_bytes: u64, keep_files: Option<u32>) -> Recorder {
        Recorder { dir: home.join(DIR), max_bytes, keep_files, writing: Mutex::new(()) }
    }

    /// The file in use.
    pub fn path(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    /// Adds one line. The file is opened for each line: a file that was
    /// moved or deleted meanwhile is begun again, and a line never goes
    /// into a file that no name leads to.
    pub fn write(&self, entry: &Entry) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(entry).map_err(std::io::Error::other)?;
        line.push(b'\n');
        let _one_at_a_time = self.writing.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        create_private_dir(&self.dir)?;
        let path = self.path();
        let size = match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => meta.len(),
            Ok(_) => return Err(std::io::Error::other("the decision record is not a regular file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        if size > 0 && size + line.len() as u64 > self.max_bytes {
            self.rotate(&path, entry.t)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        // One write for the whole line: lines of two writers never mix.
        options.open(&path)?.write_all(&line)
    }

    /// Closes the file in use by giving it a name of its own, then deletes
    /// the oldest closed files when a setting says how many to keep.
    fn rotate(&self, path: &Path, now_unix_ms: u64) -> std::io::Result<()> {
        // The time makes the name; a number is added when the name is taken.
        let mut closed = self.dir.join(format!("decisions-{now_unix_ms:013}.jsonl"));
        let mut number = 1;
        while closed.symlink_metadata().is_ok() {
            closed = self.dir.join(format!("decisions-{now_unix_ms:013}-{number}.jsonl"));
            number += 1;
        }
        std::fs::rename(path, &closed)?;
        let Some(keep) = self.keep_files else { return Ok(()) };
        let mut old = closed_files(&self.dir)?;
        let extra = old.len().saturating_sub(keep as usize);
        for path in old.drain(..extra) {
            // A file that cannot be deleted is kept: that loses nothing.
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }
}

/// The closed files of the record in `dir`, oldest first. The names sort
/// by the time each file was closed.
pub fn closed_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("decisions-") && name.ends_with(".jsonl") {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_label_is_a_program_name_or_nothing() {
        for (command, label) in [
            ("git push origin main", Some("git")),
            ("  ls", Some("ls")),
            ("/usr/bin/rm -rf /", Some("rm")),
            ("~/bin/deploy.sh now", Some("deploy.sh")),
            ("python3.12 -c 'x'", Some("python3.12")),
            ("g++ a.cc", Some("g++")),
            // Not a plain name: nothing is kept.
            ("TOKEN=abc123 curl example.com", None),
            ("'rm' -rf /", None),
            ("$(echo rm) -rf /", None),
            ("`id`", None),
            ("$HOME/bin/tool", None),
            ("a;b", None),
            ("ls|sh", None),
            ("-rf", None),
            ("", None),
            ("   ", None),
            // Long enough to be a key.
            ("abcdefghijklmnopqrstuvwxyz0123456789", None),
        ] {
            assert_eq!(command_label(command).as_deref(), label, "{command:?}");
        }
    }

    #[test]
    fn names_are_cut_and_lose_control_characters() {
        let agent = AgentInfo {
            adapter: "a\nb".into(),
            harness: "h".repeat(500),
            version: None,
            session_id: "s\u{1b}[31m".into(),
            repo_name: Some("r\tr".into()),
            worktree: Some("/secret/place".into()),
            launched_by: Some("somebody".into()),
            bypass_mode: true,
            agent_id: None,
            agent_type: None,
        };
        let entry = Entry::begin(&agent, "Tool\r\n", false);
        assert_eq!(entry.adapter.as_deref(), Some("ab"));
        assert_eq!(entry.harness.as_ref().map(String::len), Some(MAX_NAME_CHARS));
        assert_eq!(entry.session_id.as_deref(), Some("s[31m"));
        assert_eq!((entry.repo.as_deref(), entry.tool.as_deref()), (Some("rr"), Some("Tool")));
        let line = serde_json::to_string(&entry).unwrap();
        assert!(!line.contains("secret") && !line.contains("somebody"), "{line}");
        // Until it is answered, an entry tells of a caller that went away.
        assert_eq!(
            (entry.verdict, entry.decided_by, entry.how.as_str()),
            (Verdict::Ask, DecidedBy::Withdrawn, "abandoned")
        );
    }

    #[test]
    fn a_file_is_closed_before_it_is_too_large_and_kept() {
        let home = tempfile::tempdir().unwrap();
        let entry = Entry { t: 1_700_000_000_000, ..Entry::unread() };
        let size = serde_json::to_vec(&entry).unwrap().len() as u64 + 1;
        let recorder = Recorder::new(home.path(), size * 2, None);
        for _ in 0..5 {
            recorder.write(&entry).unwrap();
        }
        // Two lines a file, and the same time in every name.
        let closed = closed_files(&home.path().join(DIR)).unwrap();
        let names: Vec<String> =
            closed.iter().map(|path| path.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["decisions-1700000000000-1.jsonl", "decisions-1700000000000.jsonl"]);
        let lines = |path: &Path| std::fs::read_to_string(path).unwrap().lines().count();
        assert_eq!((lines(&closed[0]), lines(&closed[1]), lines(&recorder.path())), (2, 2, 1));

        // With a setting, the oldest go.
        let recorder = Recorder::new(home.path(), size * 2, Some(1));
        for t in 1..=4 {
            recorder.write(&Entry { t: 1_700_000_000_000 + t, ..Entry::unread() }).unwrap();
        }
        let closed = closed_files(&home.path().join(DIR)).unwrap();
        assert_eq!(closed.len(), 1, "{closed:?}");
        assert!(closed[0].to_string_lossy().contains("1700000000004"), "{closed:?}");
    }

    #[test]
    fn a_record_that_is_not_a_file_of_its_own_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let recorder = Recorder::new(home.path(), 1024, None);
        recorder.write(&Entry::unread()).unwrap();
        // A file that was deleted is begun again.
        std::fs::remove_file(recorder.path()).unwrap();
        recorder.write(&Entry::unread()).unwrap();
        assert_eq!(std::fs::read_to_string(recorder.path()).unwrap().lines().count(), 1);
        // A link in its place could lead the lines anywhere.
        #[cfg(unix)]
        {
            std::fs::remove_file(recorder.path()).unwrap();
            let elsewhere = home.path().join("elsewhere");
            std::os::unix::fs::symlink(&elsewhere, recorder.path()).unwrap();
            assert!(recorder.write(&Entry::unread()).is_err());
            assert!(!elsewhere.exists());
        }
    }
}
