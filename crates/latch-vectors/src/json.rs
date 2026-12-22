//! JSON output that does not depend on build features.
//!
//! `serde_json` keeps object keys sorted by default and in insertion order
//! when another crate in the build switches on its `preserve_order` feature.
//! The generated files must be the same either way, so every value that
//! passes through `serde_json::Value` is written with its keys sorted here.

use serde::Serialize;
use serde_json::Value;

fn sort(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(sort).collect()),
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            Value::Object(entries.into_iter().map(|(k, v)| (k.clone(), sort(v))).collect())
        }
        other => other.clone(),
    }
}

/// Pretty JSON with sorted keys and a final newline.
pub fn sorted_pretty(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(&sort(value)).expect("JSON value serialises");
    text.push('\n');
    text
}

/// Pretty JSON with fields in the order the type declares them, and a final
/// newline. The value is written straight from the type, not through
/// `serde_json::Value`.
pub fn pretty<T: Serialize>(value: &T) -> String {
    let mut text = serde_json::to_string_pretty(value).expect("value serialises");
    text.push('\n');
    text
}

/// One line of JSON with fields in the order the type declares them, and a
/// final newline.
pub fn line<T: Serialize>(value: &T) -> String {
    let mut text = serde_json::to_string(value).expect("value serialises");
    text.push('\n');
    text
}
