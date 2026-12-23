//! Every wire type in `latch-proto` must be covered by a published schema.

use std::collections::BTreeSet;
use std::path::Path;

/// Names of the types in `latch-proto` that derive `JsonSchema`, read from
/// its source. A type is a wire type exactly when it derives it.
fn wire_types() -> BTreeSet<String> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../latch-proto/src");
    let mut names = BTreeSet::new();
    for entry in std::fs::read_dir(&src).expect("latch-proto sources are next to this crate") {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut derives_schema = false;
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("#[derive(") {
                derives_schema = line.contains("JsonSchema");
            } else if let Some(rest) = line.strip_prefix("pub struct ").or_else(|| line.strip_prefix("pub enum ")) {
                if derives_schema {
                    let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                    names.insert(name);
                }
                derives_schema = false;
            }
        }
    }
    names
}

#[test]
fn every_wire_type_has_a_schema() {
    let wire = wire_types();
    assert!(wire.len() > 40, "found only {} wire types; has the source layout changed?", wire.len());
    for expected in ["Event", "SignedDecision", "WorkstationFrame", "RelayFrame", "Request", "Response"] {
        assert!(wire.contains(expected), "{expected} was not found in the latch-proto sources");
    }
    let defined = latch_vectors::schemas::defined_names();
    let missing: Vec<&String> = wire.difference(&defined).collect();
    assert!(
        missing.is_empty(),
        "these latch-proto types are in no schema file; add them to latch_vectors::schemas::all: {missing:?}"
    );
}

#[test]
fn schemas_describe_the_examples() {
    // A light structural check without a JSON Schema validator: every
    // property an example frame uses must be a property the schema of its
    // variant lists, and every required property must be present.
    let files = latch_vectors::generate();
    let schema: serde_json::Value = serde_json::from_str(&files["schemas/relay-frame.json"]).unwrap();
    let workstation: serde_json::Value = serde_json::from_str(&files["schemas/workstation-frame.json"]).unwrap();
    let mut checked = 0;
    for (path, content) in &files {
        let Some(name) = path.strip_prefix("examples/relay/").and_then(|p| p.strip_suffix(".json")) else { continue };
        let example: serde_json::Value = serde_json::from_str(content).unwrap();
        let frame_type = example["type"].as_str().expect("frames have a type");
        assert_eq!(frame_type, name, "the example file is named after the frame type");
        let variant = [&schema, &workstation]
            .iter()
            .flat_map(|s| s["anyOf"].as_array().expect("frames are an anyOf").iter())
            .find(|variant| variant["properties"]["type"]["const"] == frame_type)
            .unwrap_or_else(|| panic!("no schema variant for frame type {frame_type}"));
        let properties = variant["properties"].as_object().unwrap();
        for key in example.as_object().unwrap().keys() {
            assert!(properties.contains_key(key), "{path}: {key} is not in the schema");
        }
        for required in variant["required"].as_array().unwrap() {
            assert!(example.get(required.as_str().unwrap()).is_some(), "{path}: {required} is required");
        }
        checked += 1;
    }
    let known = latch_proto::relay::WORKSTATION_FRAME_TYPES.len() + latch_proto::relay::RELAY_FRAME_TYPES.len();
    assert_eq!(checked, known, "one example for each workstation frame and each relay frame");
}
