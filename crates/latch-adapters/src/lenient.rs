//! Reading one field of a message without letting it spoil the rest.
//!
//! The types in this crate that describe a harness's messages were written
//! by hand from documentation and schemas. A field can turn out wider than
//! the type chosen for it: Codex's `durationMs` is a signed integer, so a
//! negative value does not fit `u64`; a list can arrive as `null`. Without
//! care such a value fails the whole message, and the adapter then loses
//! everything else the message said.
//!
//! [`lenient`] is used with `#[serde(default, deserialize_with = ...)]` on
//! fields the adapter can do without: numbers, flags and lists that only
//! describe an event. A value that does not fit reads as the field's
//! default, as if the field were missing.
//!
//! It is not used on fields that say which message this is or what is
//! being approved: an event name, a tool name, a command, the arguments of
//! a tool call. If one of those cannot be read the message is not
//! understood, and the adapter leaves the decision to the harness: asking
//! the user about an action without showing it would be worse than not
//! asking.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// Reads a field as `T`, or as `T::default()` when the value is `null` or
/// does not fit `T`.
pub(crate) fn lenient<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    let value = Value::deserialize(deserializer)?;
    Ok(T::deserialize(value).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::lenient;

    #[derive(Debug, Default, PartialEq, Deserialize)]
    struct Sample {
        name: String,
        #[serde(default, deserialize_with = "lenient")]
        count: Option<u64>,
        #[serde(default, deserialize_with = "lenient")]
        flag: Option<bool>,
        #[serde(default, deserialize_with = "lenient")]
        words: Vec<String>,
    }

    fn read(text: &str) -> Sample {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn values_that_fit_are_read() {
        let sample = read(r#"{"name":"n","count":7,"flag":true,"words":["a","b"]}"#);
        assert_eq!(
            sample,
            Sample { name: "n".into(), count: Some(7), flag: Some(true), words: vec!["a".into(), "b".into()] }
        );
    }

    #[test]
    fn a_value_that_does_not_fit_reads_as_missing_and_the_rest_is_kept() {
        for count in ["-1", "1.5", "18446744073709551616", "\"7\"", "null", "{}", "[1]"] {
            let sample = read(&format!(r#"{{"name":"kept","count":{count},"flag":true}}"#));
            assert_eq!((sample.name.as_str(), sample.count, sample.flag), ("kept", None, Some(true)), "{count}");
        }
        let sample = read(r#"{"name":"kept","flag":"yes","words":null}"#);
        assert_eq!(sample, Sample { name: "kept".into(), ..Sample::default() });
        let sample = read(r#"{"name":"kept","words":["a",2]}"#);
        assert_eq!(sample.words, Vec::<String>::new());
        assert_eq!(read(r#"{"name":"kept"}"#), Sample { name: "kept".into(), ..Sample::default() });
    }

    #[test]
    fn a_field_without_the_helper_still_decides_whether_the_message_is_read() {
        assert!(serde_json::from_str::<Sample>(r#"{"name":7}"#).is_err());
        assert!(serde_json::from_str::<Sample>(r#"{"count":7}"#).is_err());
    }
}
