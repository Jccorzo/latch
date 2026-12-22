//! The JSON lines in `docs/embed.md` are what the reference types read and
//! write.

use std::path::Path;

use latch_proto::local::{Operation, Outcome, Request, Response, LOCAL_PROTOCOL_VERSION};
use serde_json::Value;

#[test]
fn the_examples_in_the_documentation_match_the_protocol() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/embed.md");
    let text = std::fs::read_to_string(path).unwrap();
    let mut inside = false;
    let mut seen = 0;
    for line in text.lines() {
        match line {
            "```json" => inside = true,
            "```" => inside = false,
            _ if inside => {
                seen += 1;
                let given: Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
                let mut known = if given.get("op").is_some() {
                    let request: Request = serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
                    if let Operation::Hello { local_protocol_version, .. } = &request.operation {
                        assert_eq!(
                            *local_protocol_version, LOCAL_PROTOCOL_VERSION,
                            "docs/embed.md names an old version"
                        );
                    }
                    serde_json::to_value(request).unwrap()
                } else {
                    let response: Response = serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
                    assert!(!matches!(response.outcome, Outcome::Error { .. }));
                    serde_json::to_value(response).unwrap()
                };
                // The reference type writes this default out.
                if given["agent"].get("bypass_mode").is_none() {
                    if let Some(agent) = known.get_mut("agent").and_then(Value::as_object_mut) {
                        agent.remove("bypass_mode");
                    }
                }
                assert_eq!(known, given, "the protocol does not know every field of: {line}");
            }
            _ => {}
        }
    }
    assert!(seen >= 9, "only {seen} JSON lines were found");
}
