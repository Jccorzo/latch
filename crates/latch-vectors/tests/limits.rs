//! The table "Limits and times in one place" in `02-relay.md` is written by
//! hand. This compares it with the constants.

use latch_proto::{command, event, ids, notice, phone, push, relay};
use latch_vectors::docs_dir;

/// `4096` as `4,096`.
fn grouped(number: usize) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn time(ms: u64) -> String {
    let minutes = ms / 60_000;
    assert_eq!(minutes * 60_000, ms);
    if minutes.is_multiple_of(60) {
        format!("{} hours", minutes / 60)
    } else {
        format!("{minutes} minutes")
    }
}

#[test]
fn the_table_of_limits_says_what_the_code_does() {
    let bytes = |number: usize| format!("{} bytes", grouped(number));
    let wanted = [
        ("MAX_UNACKNOWLEDGED_DECISIONS", relay::MAX_UNACKNOWLEDGED_DECISIONS.to_string()),
        ("MAX_UNACKNOWLEDGED_MESSAGES", relay::MAX_UNACKNOWLEDGED_MESSAGES.to_string()),
        ("MIN_MESSAGES_PER_DAY", relay::MIN_MESSAGES_PER_DAY.to_string()),
        ("MIN_FRAMES_AT_ONCE", relay::MIN_FRAMES_AT_ONCE.to_string()),
        ("MIN_FRAMES_PER_SECOND", relay::MIN_FRAMES_PER_SECOND.to_string()),
        ("FRAMES_BEFORE_CLOSE", grouped(relay::FRAMES_BEFORE_CLOSE as usize)),
        ("MIN_UNHELD_RESULTS_PER_DAY", relay::MIN_UNHELD_RESULTS_PER_DAY.to_string()),
        ("MAX_MESSAGE_LIFETIME_MS", time(relay::MAX_MESSAGE_LIFETIME_MS)),
        ("RESULT_LIFETIME_MS", time(relay::RESULT_LIFETIME_MS)),
        ("RESULT_GRACE_MS", time(relay::RESULT_GRACE_MS)),
        ("MAX_COMMAND_LIFETIME_MS", time(command::MAX_COMMAND_LIFETIME_MS)),
        ("MAX_CLOCK_SKEW_MS", time(phone::MAX_CLOCK_SKEW_MS)),
        ("SESSION_BROKEN_MIN_INTERVAL_MS", time(notice::SESSION_BROKEN_MIN_INTERVAL_MS)),
        ("BLOB_MAX_BYTES", bytes(event::BLOB_MAX_BYTES)),
        ("PUSH_TOKEN_MAX_BYTES", bytes(phone::PUSH_TOKEN_MAX_BYTES)),
        ("PUSH_APP_ID_MAX_BYTES", bytes(phone::PUSH_APP_ID_MAX_BYTES)),
        ("PUSH_ENDPOINT_MAX_BYTES", bytes(phone::PUSH_ENDPOINT_MAX_BYTES)),
        ("LIVE_ACTIVITY_UPDATES_MAX", phone::LIVE_ACTIVITY_UPDATES_MAX.to_string()),
        ("PUSH_ENVELOPE_MAX_BYTES", bytes(push::PUSH_ENVELOPE_MAX_BYTES)),
        ("MAX_ID_LEN", format!("{} characters", ids::MAX_ID_LEN)),
    ];
    let text = std::fs::read_to_string(docs_dir().join("02-relay.md")).unwrap();
    let table = text.split("## Limits and times in one place").nth(1).expect("the section is there");
    let table = table.split("These are not fixed").next().unwrap();
    let rows: Vec<Vec<&str>> = table
        .lines()
        .filter(|line| line.starts_with("| ") && line.contains('`'))
        .map(|line| line.trim_matches('|').split('|').map(str::trim).collect())
        .collect();
    for (name, value) in &wanted {
        let name = format!("`{name}`");
        let row = rows.iter().find(|row| row.get(2) == Some(&name.as_str()));
        assert_eq!(row.map(|row| row[1]), Some(value.as_str()), "{name}");
    }
    assert_eq!(rows.len(), wanted.len(), "a row has no constant here");
}
