//! Values this version does not know.
//!
//! Some enumerations are *open*: a reader that meets a value it does not
//! know keeps it and carries on. The rule, and what a reader does with each
//! one, is in `docs/protocol/README.md` ("Versioning") and
//! `docs/protocol/00-conventions.md` ("Open enumerations").
//!
//! - An enumeration that is a single text (an event type, a risk level, an
//!   error code, a platform, a hunk encoding) has a case `Unknown(String)`
//!   that holds the text as it was read.
//! - An enumeration of objects told apart by `type` (relay frames, and the
//!   messages inside envelopes) has a case `Unknown` that holds the whole
//!   object, so writing it again gives what was read.
//!
//! `DecisionKind` is closed on purpose: a workstation must never act on a
//! decision it does not understand.

/// Defines the holder of an object whose `type` is not one of `$known`.
macro_rules! unknown_typed {
    ($(#[$doc:meta])* $name:ident, $known:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name(serde_json::Map<String, serde_json::Value>);

        impl $name {
            /// The value of `type`, as it was read.
            pub fn type_name(&self) -> &str {
                self.0.get("type").and_then(serde_json::Value::as_str).unwrap_or_default()
            }

            /// The whole object, as it was read.
            pub fn fields(&self) -> &serde_json::Map<String, serde_json::Value> {
                &self.0
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.serialize(serializer)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                use serde::de::Error;
                let fields = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
                match fields.get("type").and_then(serde_json::Value::as_str) {
                    // A known type whose fields could not be read is a
                    // broken message, not an unknown one.
                    Some(name) if $known.contains(&name) => {
                        Err(D::Error::custom(format!("a `{name}` with missing or invalid fields")))
                    }
                    Some(_) => Ok($name(fields)),
                    None => Err(D::Error::custom("no `type`")),
                }
            }
        }

        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({
                    "description": "An object whose `type` this version does not know. A reader keeps or ignores it; it never fails on it.",
                    "type": "object",
                    "required": ["type"],
                    "properties": { "type": { "type": "string", "not": { "enum": $known } } }
                })
            }
        }
    };
}

pub(crate) use unknown_typed;

/// Collects the `type` values a generated schema names. For the tests that
/// keep each list of known types equal to its enumeration.
#[cfg(test)]
pub(crate) fn schema_type_names(schema: &schemars::Schema) -> Vec<String> {
    fn walk(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(name) = map.get("properties").and_then(|p| p.get("type")).and_then(|t| t.get("const")) {
                    out.push(name.as_str().expect("a type name is text").to_owned());
                }
                map.values().for_each(|v| walk(v, out));
            }
            serde_json::Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(schema.as_value(), &mut out);
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;
    use serde::Serialize;
    use serde_json::{json, Value};

    use super::schema_type_names;
    use crate::decision::DecisionKind;
    use crate::event::{EventType, HunkEncoding, RiskLevel};
    use crate::pairing::DevicePlatform;
    use crate::phone::{PhoneMessage, WorkstationMessage, PHONE_MESSAGE_TYPES, WORKSTATION_MESSAGE_TYPES};
    use crate::relay::{ErrorCode, RelayFrame, WorkstationFrame, RELAY_FRAME_TYPES, WORKSTATION_FRAME_TYPES};

    /// Reads `value` and writes it again: the result must be what was read.
    fn round_trip<T: Serialize + DeserializeOwned>(value: Value) -> T {
        let read: T = serde_json::from_value(value.clone()).expect("an unknown value is read");
        assert_eq!(serde_json::to_value(&read).unwrap(), value);
        read
    }

    #[test]
    fn an_unknown_text_is_kept_as_it_was_read() {
        assert_eq!(round_trip::<EventType>(json!("BUDGET_WARNING")), EventType::Unknown("BUDGET_WARNING".into()));
        assert_eq!(round_trip::<RiskLevel>(json!("CATASTROPHIC")), RiskLevel::Unknown("CATASTROPHIC".into()));
        assert_eq!(round_trip::<HunkEncoding>(json!("zstd")), HunkEncoding::Unknown("zstd".into()));
        assert_eq!(round_trip::<DevicePlatform>(json!("watchos")), DevicePlatform::Unknown("watchos".into()));
        assert_eq!(round_trip::<ErrorCode>(json!("maintenance")), ErrorCode::Unknown("maintenance".into()));
        // A known value is never read as unknown.
        assert_eq!(round_trip::<EventType>(json!("ATTENTION")), EventType::Attention);
        assert_eq!(round_trip::<DevicePlatform>(json!("web")), DevicePlatform::Web);
        // Something that is not text is not an unknown value: it is a
        // broken message.
        assert!(serde_json::from_value::<RiskLevel>(json!(5)).is_err());
        assert!(serde_json::from_value::<EventType>(json!(null)).is_err());
    }

    #[test]
    fn an_unknown_risk_level_is_above_critical() {
        let unknown = RiskLevel::Unknown("CATASTROPHIC".into());
        assert!(unknown > RiskLevel::Critical);
        assert!(unknown.requires_biometric());
        let mut levels = [unknown.clone(), RiskLevel::Low, RiskLevel::Critical, RiskLevel::High, RiskLevel::Medium];
        levels.sort();
        assert_eq!(levels.last(), Some(&unknown));
    }

    #[test]
    fn an_unknown_event_type_accepts_no_decision() {
        assert!(EventType::Unknown("BUDGET_WARNING".into()).accepted_decisions().is_empty());
    }

    #[test]
    fn a_decision_kind_is_never_unknown() {
        assert!(serde_json::from_value::<DecisionKind>(json!("APPROVE_FOREVER")).is_err());
        let message = json!({"type": "decision", "decision": {"decision": "APPROVE_FOREVER"}});
        assert!(serde_json::from_value::<PhoneMessage>(message).is_err());
    }

    #[test]
    fn an_unknown_frame_or_message_is_kept_whole() {
        let frame =
            json!({"type": "maintenance.notice", "starts_at_unix_ms": 1_800_000_000_000u64, "nested": {"a": [1]}});
        match round_trip::<RelayFrame>(frame.clone()) {
            RelayFrame::Unknown(unknown) => {
                assert_eq!(unknown.type_name(), "maintenance.notice");
                assert_eq!(unknown.fields().len(), 3);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(round_trip::<WorkstationFrame>(frame.clone()), WorkstationFrame::Unknown(_)));
        assert!(matches!(round_trip::<WorkstationMessage>(frame.clone()), WorkstationMessage::Unknown(_)));
        assert!(matches!(round_trip::<PhoneMessage>(frame), PhoneMessage::Unknown(_)));
    }

    #[test]
    fn a_known_type_with_bad_fields_is_an_error_and_not_unknown() {
        assert!(serde_json::from_value::<RelayFrame>(json!({"type": "pong"})).is_err());
        assert!(serde_json::from_value::<RelayFrame>(json!({"type": "pong", "t": "soon"})).is_err());
        assert!(serde_json::from_value::<WorkstationFrame>(json!({"type": "event.send"})).is_err());
        assert!(serde_json::from_value::<WorkstationMessage>(json!({"type": "event"})).is_err());
        assert!(serde_json::from_value::<PhoneMessage>(json!({"type": "decision"})).is_err());
        // No `type`, or one that is not text, is an error too.
        assert!(serde_json::from_value::<RelayFrame>(json!({"t": 1})).is_err());
        assert!(serde_json::from_value::<RelayFrame>(json!({"type": 7})).is_err());
        assert!(serde_json::from_value::<RelayFrame>(json!("pong")).is_err());
    }

    /// Each list of known types names exactly the cases of its enumeration.
    /// A case added without its name would let a broken message of that
    /// type pass as an unknown one.
    #[test]
    fn the_lists_of_known_types_match_the_enumerations() {
        fn sorted(names: &[&str]) -> Vec<String> {
            let mut names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
            names.sort();
            names
        }
        assert_eq!(schema_type_names(&schemars::schema_for!(WorkstationFrame)), sorted(&WORKSTATION_FRAME_TYPES));
        assert_eq!(schema_type_names(&schemars::schema_for!(RelayFrame)), sorted(&RELAY_FRAME_TYPES));
        assert_eq!(schema_type_names(&schemars::schema_for!(WorkstationMessage)), sorted(&WORKSTATION_MESSAGE_TYPES));
        assert_eq!(schema_type_names(&schemars::schema_for!(PhoneMessage)), sorted(&PHONE_MESSAGE_TYPES));
    }
}
