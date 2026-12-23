//! `latch log`: the decision record.
//!
//! The daemon writes one line for every request that ended to `decisions/`
//! in the Latch home directory (`latch_daemon::record` describes the
//! lines). This command reads those files. It does not ask the daemon, so
//! it also works when the daemon is stopped.
//!
//! The files are plain text that any program of the user can write. What is
//! printed is made safe for a terminal first, and a line that is not a
//! record is counted and not shown.

use std::path::{Path, PathBuf};

use latch_adapters::hooklog::format_utc;
use latch_client::latch_home;
use serde_json::Value;

use crate::ui::{safe_short, Failure, Tone, Ui};

/// The directory of the record, in the Latch home directory.
const DIR: &str = "decisions";
/// The file in use.
const FILE: &str = "decisions.jsonl";
/// Longest name or identifier printed, in characters.
const NAME_CHARS: usize = 64;

pub fn run(ui: &Ui, lines: usize, all: bool, json: bool) -> Result<(), Failure> {
    let dir = latch_home().join(DIR);
    let wanted = if all { usize::MAX } else { lines };
    let (kept, unreadable) = last_lines(&dir, wanted)?;
    if json {
        // The lines as they are in the file, oldest first.
        for line in &kept {
            ui.line(line.to_string());
        }
        return Ok(());
    }
    if kept.is_empty() {
        ui.line(format!("No decisions are recorded in {}.", safe_short(&dir.display().to_string(), 400)));
    }
    for line in &kept {
        ui.line(row(ui, line));
    }
    if unreadable > 0 {
        ui.line(ui.paint(Tone::Warn, &format!("{unreadable} lines are not records and are not shown.")));
    }
    Ok(())
}

/// The files of the record, oldest first: the closed ones, whose names sort
/// by time, then the one in use.
fn files(dir: &Path) -> Result<Vec<PathBuf>, Failure> {
    let listing = match std::fs::read_dir(dir) {
        Ok(listing) => listing,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(cannot_read(dir, &error)),
    };
    let mut closed = Vec::new();
    for entry in listing {
        let entry = entry.map_err(|error| cannot_read(dir, &error))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("decisions-") && name.ends_with(".jsonl") {
            closed.push(entry.path());
        }
    }
    closed.sort();
    let current = dir.join(FILE);
    if current.is_file() {
        closed.push(current);
    }
    Ok(closed)
}

fn cannot_read(path: &Path, error: &std::io::Error) -> Failure {
    let shown = safe_short(&path.display().to_string(), 400);
    Failure::new("record_unreadable", format!("cannot read the decision record at {shown}: {error}"))
}

/// The last `wanted` records, oldest first, and how many lines among them
/// were not records. Files are read from the newest back, and only as many
/// as are needed.
fn last_lines(dir: &Path, wanted: usize) -> Result<(Vec<Value>, usize), Failure> {
    let mut kept: Vec<Value> = Vec::new();
    let mut unreadable = 0;
    for path in files(dir)?.iter().rev() {
        if kept.len() >= wanted {
            break;
        }
        let bytes = std::fs::read(path).map_err(|error| cannot_read(path, &error))?;
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines().rev() {
            if kept.len() >= wanted {
                break;
            }
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(line) {
                Ok(record) if record.is_object() => kept.push(record),
                _ => unreadable += 1,
            }
        }
    }
    kept.reverse();
    Ok((kept, unreadable))
}

/// One record as a line for a person.
fn row(ui: &Ui, record: &Value) -> String {
    let text = |key: &str| record[key].as_str().map(|value| safe_short(value, NAME_CHARS));
    let time = match record["t"].as_u64() {
        // To the second, in UTC.
        Some(t) => format_utc(t).replace('T', " ").split('.').next().unwrap_or_default().to_owned() + "Z",
        None => "(no time)".to_owned(),
    };
    let verdict = text("verdict").unwrap_or_else(|| "?".into());
    let tone = match verdict.as_str() {
        "allow" => Tone::Good,
        "deny" => Tone::Bad,
        _ => Tone::Warn,
    };
    let by = match (text("decided_by"), text("device_id")) {
        (Some(by), Some(device)) => format!("{by} {device}"),
        (Some(by), None) => by,
        (None, _) => "?".into(),
    };
    let what = match (text("tool"), text("label")) {
        (Some(tool), Some(label)) => format!("{tool}: {label}"),
        (Some(tool), None) => tool,
        (None, _) => "(not read)".into(),
    };
    let mut out = format!("{time}  {}  {by}  {what}", ui.paint(tone, &format!("{verdict:<5}")));
    let mut note = |part: String| {
        out.push_str("  ");
        out.push_str(&part);
    };
    if let Some(risk) = text("risk_level") {
        note(risk);
    }
    match text("how").as_deref() {
        // Said already by the verdict and who gave it.
        None | Some("policy") | Some("local") => {}
        Some(how) => note(how.to_owned()),
    }
    if let Some(grant) = text("grant") {
        note(format!("grant {grant}"));
    }
    if record["correction"] == true {
        note("corrects the line before".into());
    }
    if record["bypass_mode"] == true {
        note("no prompts".into());
    }
    match (text("harness"), text("repo")) {
        (Some(harness), Some(repo)) => note(format!("{harness} in {repo}")),
        (Some(harness), None) => note(harness),
        (None, _) => {}
    }
    if let Some(event) = text("event_id") {
        note(event);
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn write(dir: &Path, name: &str, lines: &[Value]) {
        std::fs::create_dir_all(dir).unwrap();
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        std::fs::write(dir.join(name), text).unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("latch-cli-log-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn the_last_lines_come_from_the_newest_files_in_order() {
        let dir = scratch("order");
        write(&dir, "decisions-0000000000100.jsonl", &[json!({"n": 1}), json!({"n": 2})]);
        write(&dir, "decisions-0000000000200.jsonl", &[json!({"n": 3})]);
        write(&dir, FILE, &[json!({"n": 4}), json!({"n": 5})]);
        write(&dir, "notes.txt", &[json!({"n": 99})]);
        let numbers = |wanted| {
            let (kept, unreadable) = last_lines(&dir, wanted).unwrap();
            assert_eq!(unreadable, 0);
            kept.iter().map(|line| line["n"].as_u64().unwrap()).collect::<Vec<_>>()
        };
        assert_eq!(numbers(2), [4, 5]);
        assert_eq!(numbers(4), [2, 3, 4, 5]);
        assert_eq!(numbers(usize::MAX), [1, 2, 3, 4, 5]);
        assert_eq!(numbers(0), [0u64; 0]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_record_and_broken_lines_are_not_errors() {
        let dir = scratch("broken");
        assert_eq!(last_lines(&dir, 10).unwrap(), (Vec::new(), 0));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(FILE), b"{\"n\":1}\nnot json\n\n[1,2]\n\xff\xfe\n{\"n\":2}\n").unwrap();
        let (kept, unreadable) = last_lines(&dir, 10).unwrap();
        assert_eq!((kept.len(), unreadable), (2, 3));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_row_says_who_decided_what_and_cannot_control_the_terminal() {
        let ui = Ui { color: false, terminal: false };
        let record = json!({
            "v": 1, "t": 1_798_020_902_118u64, "event_id": "evt_1", "harness": "claude-code", "repo": "orders-api",
            "tool": "Bash", "label": "git", "risk_level": "HIGH", "verdict": "allow", "decided_by": "phone",
            "how": "APPROVE_PATTERN", "device_id": "dev_1", "grant": "created", "bypass_mode": true,
        });
        assert_eq!(
            row(&ui, &record),
            "2026-12-23 10:15:02Z  allow  phone dev_1  Bash: git  HIGH  APPROVE_PATTERN  grant created  no prompts  \
             claude-code in orders-api  evt_1"
        );
        let plain = json!({"t": 1_798_020_902_118u64, "tool": "Read", "verdict": "deny", "decided_by": "policy", "how": "policy"});
        assert_eq!(row(&ui, &plain), "2026-12-23 10:15:02Z  deny   policy  Read");
        let corrected =
            json!({"tool": "Read", "verdict": "deny", "decided_by": "phone", "how": "stopped", "correction": true});
        assert_eq!(row(&ui, &corrected), "(no time)  deny   phone  Read  stopped  corrects the line before");
        let unread = json!({"verdict": "deny", "decided_by": "policy", "how": "unreadable"});
        assert_eq!(row(&ui, &unread), "(no time)  deny   policy  (not read)  unreadable");
        // Text in the file is somebody else's.
        let hostile = json!({"t": 0, "tool": "a\u{1b}[2Jb", "verdict": "allow\n", "decided_by": "x".repeat(100)});
        let shown = row(&ui, &hostile);
        assert!(!shown.contains('\u{1b}') && !shown.contains('\n'), "{shown:?}");
        assert!(shown.contains("… (cut)"), "{shown}");
    }
}
