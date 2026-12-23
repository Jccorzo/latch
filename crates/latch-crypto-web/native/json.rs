//! The types of `latch-crypto-ffi` as JSON, for the native comparison
//! program (`examples/peer.rs`).
//!
//! This is the native twin of `src/convert.rs`: the same names with the same
//! meaning, over `serde_json::Value` in place of a JavaScript value, so
//! that `src/types.rs` and `src/macros.rs` are compiled unchanged for both.
//! What JSON cannot say is written as an object with one property:
//!
//! - bytes: `{"$bytes": "<hex>"}`
//! - a 64-bit value: `{"$u64": "<decimal>"}`
//!
//! A value that is absent is `null` or a missing property. The package's
//! tests have the other half of this (`test/support/peer.ts`).

use serde_json::{json, Map};

/// A value of the other side: here, JSON.
pub(crate) type Value = serde_json::Value;

/// Reads a value. `None` when it is not of this type.
pub(crate) trait FromJs: Sized {
    fn from_js(value: &Value) -> Option<Self>;

    /// What a record field of this type holds when the property is missing.
    fn when_missing() -> Option<Self> {
        None
    }
}

/// Writes a value.
pub(crate) trait ToJs {
    fn to_js(&self) -> Value;

    /// False when a record leaves the property out.
    fn is_present(&self) -> bool {
        true
    }
}

impl FromJs for String {
    fn from_js(value: &Value) -> Option<Self> {
        value.as_str().map(str::to_owned)
    }
}

impl ToJs for String {
    fn to_js(&self) -> Value {
        json!(self)
    }
}

impl FromJs for bool {
    fn from_js(value: &Value) -> Option<Self> {
        value.as_bool()
    }
}

impl ToJs for bool {
    fn to_js(&self) -> Value {
        json!(self)
    }
}

impl FromJs for Vec<u8> {
    fn from_js(value: &Value) -> Option<Self> {
        hex::decode(value.as_object()?.get("$bytes")?.as_str()?).ok()
    }
}

impl ToJs for Vec<u8> {
    fn to_js(&self) -> Value {
        json!({ "$bytes": hex::encode(self) })
    }
}

impl FromJs for u64 {
    fn from_js(value: &Value) -> Option<Self> {
        value.as_object()?.get("$u64")?.as_str()?.parse().ok()
    }
}

impl ToJs for u64 {
    fn to_js(&self) -> Value {
        json!({ "$u64": self.to_string() })
    }
}

impl FromJs for u32 {
    fn from_js(value: &Value) -> Option<Self> {
        u32::try_from(value.as_u64()?).ok()
    }
}

impl ToJs for u32 {
    fn to_js(&self) -> Value {
        json!(self)
    }
}

impl FromJs for u16 {
    fn from_js(value: &Value) -> Option<Self> {
        u16::try_from(value.as_u64()?).ok()
    }
}

impl<T: FromJs> FromJs for Option<T> {
    fn from_js(value: &Value) -> Option<Self> {
        if value.is_null() {
            return Some(None);
        }
        T::from_js(value).map(Some)
    }

    fn when_missing() -> Option<Self> {
        Some(None)
    }
}

impl<T: ToJs> ToJs for Option<T> {
    fn to_js(&self) -> Value {
        self.as_ref().map_or(Value::Null, ToJs::to_js)
    }

    fn is_present(&self) -> bool {
        self.is_some()
    }
}

pub(crate) fn list_out<'a, T: ToJs + 'a>(items: impl Iterator<Item = &'a T>) -> Value {
    Value::Array(items.map(ToJs::to_js).collect())
}

pub(crate) fn list_in<T: FromJs>(value: &Value) -> Option<Vec<T>> {
    value.as_array()?.iter().map(T::from_js).collect()
}

pub(crate) fn text(text: &str) -> Value {
    json!(text)
}

pub(crate) fn as_text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

/// `relay_url` is `relayUrl`.
pub(crate) fn camel_case(snake: &str) -> String {
    let mut out = String::with_capacity(snake.len());
    let mut upper = false;
    for c in snake.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.push(c.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// `ApprovePattern` is `approvePattern`.
pub(crate) fn case_name(pascal: &str) -> String {
    let mut chars = pascal.chars();
    match chars.next() {
        Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// A new object to fill.
pub(crate) struct Out(std::cell::RefCell<Map<String, Value>>);

impl Out {
    pub fn new() -> Self {
        Out(Default::default())
    }

    pub fn field(&self, field: &str, value: &impl ToJs) {
        if value.is_present() {
            self.set(&camel_case(field), &value.to_js());
        }
    }

    pub fn set(&self, name: &str, value: &Value) {
        self.0.borrow_mut().insert(name.to_owned(), value.clone());
    }

    pub fn done(self) -> Value {
        Value::Object(self.0.into_inner())
    }
}

/// An object to read fields from.
pub(crate) struct In<'a>(&'a Map<String, Value>);

impl<'a> In<'a> {
    pub fn new(value: &'a Value, fields: &[&str], extra: &[&str]) -> Option<Self> {
        let object = value.as_object()?;
        // Bytes and 64-bit values are objects in this JSON, and no record.
        if object.contains_key("$bytes") || object.contains_key("$u64") {
            return None;
        }
        let known: Vec<String> = fields.iter().map(|field| camel_case(field)).collect();
        object.keys().all(|key| known.contains(key) || extra.contains(&key.as_str())).then_some(In(object))
    }

    pub fn field<T: FromJs>(&self, field: &str) -> Option<T> {
        self.get(&camel_case(field))
    }

    pub fn get<T: FromJs>(&self, name: &str) -> Option<T> {
        match self.0.get(name) {
            None => T::when_missing(),
            Some(value) => T::from_js(value),
        }
    }
}
