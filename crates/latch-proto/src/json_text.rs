//! JSON that is carried, hashed and signed as text.
//!
//! Tool arguments are free-form JSON. Two programs that parse the same JSON
//! and write it again do not always write the same bytes: numbers, key order
//! and escapes differ between languages. So nothing in this protocol hashes
//! or signs a JSON *value*. Arguments travel as a JSON string that holds
//! JSON text, and a hash or signature covers exactly the bytes of that text.
//! A receiver parses the text only to show it or to act on it, and only
//! after it has verified what covers it.
//!
//! [`JsonText`] is that text. A value of this type always holds text that
//! passed [`check`], because every way to make one runs it: there is no
//! second place where the rule could be applied differently. The rule is in
//! `docs/protocol/00-conventions.md`, "JSON text".

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

/// How deep arrays and objects may be nested in a JSON text. A scalar alone
/// has depth 0; `[]` has depth 1.
pub const JSON_TEXT_MAX_DEPTH: usize = 64;

/// Why a text is not accepted as JSON text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JsonTextError {
    /// The text is not one JSON value: a syntax error, something after the
    /// value, an escape that is half of a surrogate pair, or a number too
    /// large for a 64-bit float.
    #[error("the text is not valid JSON")]
    NotJson,
    /// An object has two members with the same key.
    #[error("an object in the JSON text has the same key twice")]
    DuplicateKey,
    /// Arrays and objects are nested deeper than [`JSON_TEXT_MAX_DEPTH`].
    #[error("the JSON text is nested too deeply")]
    TooDeep,
}

impl JsonTextError {
    /// The name of this error in the vector files.
    pub fn name(&self) -> &'static str {
        match self {
            JsonTextError::NotJson => "not_json",
            JsonTextError::DuplicateKey => "duplicate_key",
            JsonTextError::TooDeep => "too_deep",
        }
    }
}

/// Walks one JSON value and looks at nothing but its shape.
struct Shape<'a> {
    depth: usize,
    why: &'a Cell<Option<JsonTextError>>,
}

impl Shape<'_> {
    fn deeper<E: de::Error>(&self) -> Result<Shape<'_>, E> {
        if self.depth >= JSON_TEXT_MAX_DEPTH {
            self.why.set(Some(JsonTextError::TooDeep));
            return Err(E::custom("nested too deeply"));
        }
        Ok(Shape { depth: self.depth + 1, why: self.why })
    }
}

impl<'de> DeserializeSeed<'de> for Shape<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Shape<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        let inner = self.deeper::<A::Error>()?;
        while items.next_element_seed(Shape { depth: inner.depth, why: inner.why })?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<(), A::Error> {
        let inner = self.deeper::<A::Error>()?;
        // Keys arrive with their escapes resolved, so `"a"` and `"\u0061"`
        // are the same key here, as they are for every parser.
        let mut seen = BTreeSet::new();
        while let Some(key) = members.next_key::<String>()? {
            if !seen.insert(key) {
                self.why.set(Some(JsonTextError::DuplicateKey));
                return Err(de::Error::custom("duplicate key"));
            }
            members.next_value_seed(Shape { depth: inner.depth, why: inner.why })?;
        }
        Ok(())
    }
}

/// Checks that `text` is JSON text as this protocol accepts it: exactly one
/// JSON value, no object with the same key twice, and nesting of at most
/// [`JSON_TEXT_MAX_DEPTH`].
pub fn check(text: &str) -> Result<(), JsonTextError> {
    let why = Cell::new(None);
    let mut reader = serde_json::Deserializer::from_str(text);
    let walked = Shape { depth: 0, why: &why }.deserialize(&mut reader).and_then(|()| reader.end());
    match walked {
        Ok(()) => Ok(()),
        Err(_) => Err(why.take().unwrap_or(JsonTextError::NotJson)),
    }
}

/// JSON text that passed [`check`]. On the wire it is a JSON string.
///
/// Two values are equal when their texts are equal byte for byte. `{"a":1}`
/// and `{ "a": 1 }` are different texts, with different hashes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct JsonText(String);

impl JsonText {
    /// Takes `text` as it is, when it passes [`check`].
    pub fn new(text: impl Into<String>) -> Result<JsonText, JsonTextError> {
        let text = text.into();
        check(&text)?;
        Ok(JsonText(text))
    }

    /// Writes `value` as text, compactly. This is for the party that
    /// creates the text. A party that received text never writes it again:
    /// it keeps the text it received.
    ///
    /// Errors: [`JsonTextError::TooDeep`].
    pub fn from_value(value: &serde_json::Value) -> Result<JsonText, JsonTextError> {
        JsonText::new(value.to_string())
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The bytes a hash or a signature covers: the text as UTF-8.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// True when the text is the JSON value `null`, with or without white
    /// space around it.
    pub fn is_null(&self) -> bool {
        // The text is valid JSON, so anything around the value is JSON
        // white space.
        self.0.trim_matches([' ', '\t', '\n', '\r']) == "null"
    }

    /// The text, parsed. Use it only to show the value or to act on it,
    /// after what covers the text was verified.
    pub fn to_value(&self) -> serde_json::Value {
        // `check` read the same text with the same parser.
        serde_json::from_str(&self.0).unwrap_or(serde_json::Value::Null)
    }
}

impl fmt::Debug for JsonText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JsonText({:?})", self.0)
    }
}

impl Serialize for JsonText {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for JsonText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        JsonText::new(text).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_that_is_not_one_json_value_is_refused() {
        let refused = [
            "",
            " ",
            "{",
            "{\"a\":1,}",
            "[1,]",
            "{'a':1}",
            "{a:1}",
            "{\"a\":1} {\"b\":2}",
            "{\"a\":1}x",
            "1 2",
            "// note\n{}",
            "NaN",
            "Infinity",
            "-",
            "01",
            "1.",
            ".5",
            "+1",
            "0x10",
            "1e400",
            "-1e400",
            "[1e309]",
            "\"\\ud83d\"",
            "\"\\ude00\"",
            "\"\\x41\"",
            "\"tab\there\"",
            "\"unterminated",
            "\u{feff}{}",
            "nul",
            "True",
            "undefined",
        ];
        for text in refused {
            assert_eq!(check(text), Err(JsonTextError::NotJson), "{text:?}");
            assert!(JsonText::new(text).is_err());
        }
    }

    #[test]
    fn an_object_with_the_same_key_twice_is_refused_at_any_depth() {
        let refused = [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1,"a":1}"#,
            r#"{"a":1,"b":2,"a":3}"#,
            r#"{"x":{"a":1,"a":2}}"#,
            r#"[{"a":1},{"b":[{"c":1,"c":2}]}]"#,
            // The same key, written with an escape.
            r#"{"a":1,"\u0061":2}"#,
            r#"{"é":1,"\u00e9":2}"#,
            r#"{"":1,"":2}"#,
        ];
        for text in refused {
            assert_eq!(check(text), Err(JsonTextError::DuplicateKey), "{text}");
        }
        // The same key in two different objects is not a duplicate, and
        // keys that only look alike are different keys.
        for text in [r#"[{"a":1},{"a":2}]"#, r#"{"a":{"a":1}}"#, r#"{"a":1,"A":2}"#, "{\"e\u{301}\":1,\"\u{e9}\":2}"] {
            assert_eq!(check(text), Ok(()), "{text}");
        }
    }

    #[test]
    fn nesting_has_a_limit() {
        let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        assert_eq!(check(&nested(JSON_TEXT_MAX_DEPTH)), Ok(()));
        assert_eq!(check(&nested(JSON_TEXT_MAX_DEPTH + 1)), Err(JsonTextError::TooDeep));
        assert_eq!(check(&nested(1000)), Err(JsonTextError::TooDeep));
        let objects = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
        assert_eq!(check(&objects(JSON_TEXT_MAX_DEPTH)), Ok(()));
        assert_eq!(check(&objects(JSON_TEXT_MAX_DEPTH + 1)), Err(JsonTextError::TooDeep));
        // A value made here that is too deep is refused too.
        let mut value = serde_json::json!(1);
        for _ in 0..=JSON_TEXT_MAX_DEPTH {
            value = serde_json::json!([value]);
        }
        assert_eq!(JsonText::from_value(&value), Err(JsonTextError::TooDeep));
    }

    #[test]
    fn the_text_is_kept_byte_for_byte() {
        let texts = [
            "{}",
            "null",
            "0",
            "-0",
            "1.0",
            "1e3",
            "1E3",
            "1.50",
            "123456789012345678901234567890",
            "-9223372036854775809",
            "0.1000000000000000055511151231257827",
            r#"{"b":1,"a":2}"#,
            " { \"a\" : [ 1 , 2 ] }\n",
            "\"caf\u{e9} \\u00e9 \\ud83d\\ude00 \u{1F600} \\/ \\n\"",
            "[1.7976931348623157e308]",
        ];
        for text in texts {
            let kept = JsonText::new(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(kept.as_str(), text);
            assert_eq!(kept.as_bytes(), text.as_bytes());
            // On the wire it is a string, and it comes back unchanged.
            let wire = serde_json::to_string(&kept).unwrap();
            assert!(wire.starts_with('"'));
            let back: JsonText = serde_json::from_str(&wire).unwrap();
            assert_eq!(back.as_str(), text);
        }
        // Texts with one meaning are still different texts.
        assert_ne!(JsonText::new("1.0").unwrap(), JsonText::new("1").unwrap());
        assert_ne!(JsonText::new(r#"{"a":1,"b":2}"#).unwrap(), JsonText::new(r#"{"b":2,"a":1}"#).unwrap());
    }

    #[test]
    fn reading_refuses_what_new_refuses_and_anything_that_is_not_a_string() {
        for wire in [r#""{\"a\":1,\"a\":2}""#, r#""{""#, r#""""#, r#"{"a":1}"#, "null", "1", "[]"] {
            assert!(serde_json::from_str::<JsonText>(wire).is_err(), "{wire}");
        }
        let read: JsonText = serde_json::from_str(r#""{\"a\":1}""#).unwrap();
        assert_eq!(read.as_str(), r#"{"a":1}"#);
        assert_eq!(read.to_value(), serde_json::json!({"a": 1}));
        assert!(!read.is_null());
        for null in ["null", " null", "null\n", "\t null \r\n"] {
            assert!(JsonText::new(null).unwrap().is_null(), "{null:?}");
        }
        for other in ["\"null\"", "[null]", "{}", "0", "false", "\"\""] {
            assert!(!JsonText::new(other).unwrap().is_null(), "{other}");
        }
    }
}
