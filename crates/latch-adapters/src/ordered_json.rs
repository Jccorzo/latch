//! A JSON value that keeps object keys in the order they were written.
//!
//! Installers edit settings files that belong to the user. Rewriting such a
//! file must not shuffle its keys, and `serde_json::Value` sorts them unless
//! a crate feature is turned on for the whole build. That feature would also
//! change key order for every other crate built together with this one, so
//! this module has its own small value type instead.
//!
//! Limits: a number is kept as `serde_json` reads it, so `1e2` is written
//! back as `100.0`, and an integer too large for 64 bits becomes a
//! floating-point number.

use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::Number;

/// One JSON value. Objects are lists of key and value pairs in file order.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Node>),
    Object(Vec<(String, Node)>),
}

impl Node {
    /// Parses JSON text.
    pub fn parse(text: &str) -> Result<Node, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// Writes the value with two-space indentation and a final line break.
    pub fn to_pretty_string(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).expect("a JSON value always serialises");
        text.push('\n');
        text
    }

    /// A string value.
    pub fn string(text: impl Into<String>) -> Node {
        Node::String(text.into())
    }

    /// A whole-number value.
    pub fn integer(value: u64) -> Node {
        Node::Number(Number::from(value))
    }

    /// An object with the given entries, in order.
    pub fn object<K: Into<String>>(entries: impl IntoIterator<Item = (K, Node)>) -> Node {
        Node::Object(entries.into_iter().map(|(key, value)| (key.into(), value)).collect())
    }

    /// The text of a string value.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Node::String(text) => Some(text),
            _ => None,
        }
    }

    /// The items of an array value.
    pub fn as_array(&self) -> Option<&Vec<Node>> {
        match self {
            Node::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The items of an array value, for changing.
    pub fn as_array_mut(&mut self) -> Option<&mut Vec<Node>> {
        match self {
            Node::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The entries of an object value.
    pub fn as_object(&self) -> Option<&Vec<(String, Node)>> {
        match self {
            Node::Object(entries) => Some(entries),
            _ => None,
        }
    }

    /// The entries of an object value, for changing.
    pub fn as_object_mut(&mut self) -> Option<&mut Vec<(String, Node)>> {
        match self {
            Node::Object(entries) => Some(entries),
            _ => None,
        }
    }

    /// The value under `key`, when this is an object that has it. With
    /// duplicate keys the last one is returned, which is the one JSON readers
    /// normally use.
    pub fn get(&self, key: &str) -> Option<&Node> {
        self.as_object()?.iter().rev().find(|(k, _)| k == key).map(|(_, value)| value)
    }

    /// Like [`Node::get`], for changing.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Node> {
        self.as_object_mut()?.iter_mut().rev().find(|(k, _)| k == key).map(|(_, value)| value)
    }

    /// Sets `key` in an object: replaces the value in place when the key
    /// exists, and adds it at the end otherwise. Does nothing to other kinds
    /// of value.
    pub fn set(&mut self, key: &str, value: Node) {
        let Some(entries) = self.as_object_mut() else { return };
        match entries.iter_mut().rev().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value,
            None => entries.push((key.to_owned(), value)),
        }
    }

    /// Removes every entry named `key` from an object. Returns whether any
    /// was there.
    pub fn remove(&mut self, key: &str) -> bool {
        let Some(entries) = self.as_object_mut() else { return false };
        let before = entries.len();
        entries.retain(|(k, _)| k != key);
        entries.len() != before
    }
}

impl Serialize for Node {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Node::Null => serializer.serialize_unit(),
            Node::Bool(value) => serializer.serialize_bool(*value),
            Node::Number(value) => value.serialize(serializer),
            Node::String(value) => serializer.serialize_str(value),
            Node::Array(items) => serializer.collect_seq(items),
            Node::Object(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (key, value) in entries {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Node, D::Error> {
        struct NodeVisitor;

        impl<'de> Visitor<'de> for NodeVisitor {
            type Value = Node;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_unit<E>(self) -> Result<Node, E> {
                Ok(Node::Null)
            }

            fn visit_bool<E>(self, value: bool) -> Result<Node, E> {
                Ok(Node::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Node, E> {
                Ok(Node::Number(Number::from(value)))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Node, E> {
                Ok(Node::Number(Number::from(value)))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Node, E> {
                Number::from_f64(value).map(Node::Number).ok_or_else(|| E::custom("number is not finite"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Node, E> {
                Ok(Node::String(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Node, E> {
                Ok(Node::String(value))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Node::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry::<String, Node>()? {
                    entries.push(entry);
                }
                Ok(Node::Object(entries))
            }
        }

        deserializer.deserialize_any(NodeVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_order_survives_a_round_trip() {
        let text = r#"{"zeta":1,"alpha":{"m":true,"b":null},"list":[3,"x",-2,1.5],"big":18446744073709551615}"#;
        let node = Node::parse(text).unwrap();
        assert_eq!(serde_json::to_string(&node).unwrap(), text);
        let keys: Vec<&str> = node.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["zeta", "alpha", "list", "big"]);
    }

    #[test]
    fn pretty_output_uses_two_spaces_and_ends_with_a_line_break() {
        let node = Node::parse(r#"{"b":{"a":[1]},"c":"é \" \n"}"#).unwrap();
        assert_eq!(
            node.to_pretty_string(),
            "{\n  \"b\": {\n    \"a\": [\n      1\n    ]\n  },\n  \"c\": \"é \\\" \\n\"\n}\n"
        );
        assert_eq!(Node::Object(Vec::new()).to_pretty_string(), "{}\n");
    }

    #[test]
    fn set_replaces_in_place_and_appends_new_keys() {
        let mut node = Node::parse(r#"{"a":1,"b":2}"#).unwrap();
        node.set("a", Node::string("x"));
        node.set("c", Node::integer(3));
        assert_eq!(serde_json::to_string(&node).unwrap(), r#"{"a":"x","b":2,"c":3}"#);
        assert!(node.remove("b"));
        assert!(!node.remove("b"));
        assert_eq!(serde_json::to_string(&node).unwrap(), r#"{"a":"x","c":3}"#);
        assert_eq!(node.get("c"), Some(&Node::integer(3)));
        assert_eq!(node.get("missing"), None);
    }

    #[test]
    fn duplicate_keys_are_kept_and_the_last_one_is_read() {
        let mut node = Node::parse(r#"{"a":1,"a":2}"#).unwrap();
        assert_eq!(node.get("a"), Some(&Node::integer(2)));
        assert_eq!(serde_json::to_string(&node).unwrap(), r#"{"a":1,"a":2}"#);
        node.get_mut("a").unwrap().clone_from(&Node::Null);
        assert_eq!(serde_json::to_string(&node).unwrap(), r#"{"a":1,"a":null}"#);
    }

    #[test]
    fn invalid_json_is_an_error() {
        for text in ["", "{", r#"{"a":1,}"#, "{'a':1}", r#"{"a":1} x"#, "// comment\n{}", "\u{feff}{}"] {
            assert!(Node::parse(text).is_err(), "accepted: {text:?}");
        }
    }

    #[test]
    fn accessors_ignore_other_kinds_of_value() {
        let mut node = Node::string("text");
        node.set("a", Node::Null);
        assert_eq!(node, Node::string("text"));
        assert!(!node.remove("a"));
        assert_eq!(node.as_str(), Some("text"));
        assert!(node.as_array().is_none() && node.as_object().is_none());
    }
}
