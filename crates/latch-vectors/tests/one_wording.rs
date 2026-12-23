//! One rule is written out in four documents, because each has readers who
//! do not open the others: which decisions a phone no longer sends after a
//! stop or a newer answer. It has to say the same in all of them.

use latch_vectors::docs_dir;

const START: &str = "**When the user stops an agent, the phone sends no older decision";

/// The paragraph that begins with [`START`], on one line.
fn rule_in(document: &str) -> String {
    // Git on Windows checks some of these files out with other line ends.
    let text = std::fs::read_to_string(docs_dir().join(document)).unwrap().replace("\r\n", "\n");
    let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let paragraphs: Vec<String> = text.split("\n\n").map(words).filter(|text| text.starts_with(START)).collect();
    assert_eq!(paragraphs.len(), 1, "{document} has the rule once");
    paragraphs.into_iter().next().unwrap()
}

#[test]
fn the_rule_for_answers_taken_back_is_the_same_everywhere() {
    let rule = rule_in("04-decisions.md");
    for part in
        ["of that session again", "of that event again", "sealed or not", "stay used", "waiting for their results"]
    {
        assert!(rule.contains(part), "the rule no longer says {part:?}");
    }
    for document in ["03-envelope.md", "05-phone-api.md", "../bindings.md"] {
        assert_eq!(rule_in(document), rule, "{document}");
    }
}
