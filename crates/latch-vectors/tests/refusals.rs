//! The table "When the relay refuses" in `03-envelope.md` is written by hand.
//! This compares it with the rule that the workstation and the phone library
//! follow.

use latch_proto::relay::{AfterRefusal, ErrorCode};
use latch_vectors::docs_dir;

#[test]
fn the_table_of_refusals_says_what_the_code_does() {
    let text = std::fs::read_to_string(docs_dir().join("03-envelope.md")).unwrap();
    let section = text.split("### When the relay refuses").nth(1).expect("the section is there");
    let table = section.split("\n- ").next().unwrap();
    let rows: Vec<Vec<&str>> = table
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| line.trim_matches('|').split('|').map(str::trim).collect())
        .collect();
    for code in ErrorCode::ALL {
        let name = serde_json::to_value(&code).unwrap();
        let name = format!("`{}`", name.as_str().unwrap());
        let row = rows.iter().find(|row| row[0] == name).unwrap_or_else(|| panic!("no row for {name}"));
        let said = match code.after_refusal() {
            AfterRefusal::SendAgain => row[1].starts_with("Yes"),
            AfterRefusal::GiveUp => row[1] == "No",
        };
        assert!(said, "{name}: the table says {:?}", row[1]);
        assert!(!row[2].is_empty(), "{name}: nothing for the user");
    }
    assert_eq!(rows.len(), ErrorCode::ALL.len(), "a row has no code");
    // A code of a later version is not one of the rows. Nobody can know
    // that it means "later".
    assert_eq!(ErrorCode::Unknown("payment_required".into()).after_refusal(), AfterRefusal::GiveUp);
}
