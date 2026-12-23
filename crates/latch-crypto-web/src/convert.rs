//! Values on their way between JavaScript and Rust.
//!
//! The rules, which the TypeScript declarations state as types:
//!
//! | Rust | JavaScript |
//! |:--|:--|
//! | `Vec<u8>` | `Uint8Array` |
//! | `String` | `string` |
//! | `u64` | `bigint`, from 0 to 2^64 - 1 |
//! | `u32`, `u16` | `number`, a whole number in range |
//! | `bool` | `boolean` |
//! | `Option<T>` | `T`, or `undefined` (a missing property); `null` is read as `undefined` |
//! | `Vec<T>` | an array |
//! | a record | a plain object with the fields in camel case |
//! | an enumeration without fields | a string: the case in camel case |
//! | an enumeration with fields | an object with `type` and the fields |
//!
//! Reading is strict: a value of another type is refused, a number is never
//! read as a `bigint` or the other way round, and an object with a property
//! that is not a field of the record is refused, so that a misspelt
//! optional field is an error and not a field left out.
//!
//! Reading is also bounded: the byte arrays and strings of one call may add
//! up to [`MAX_INPUT_BYTES`] and no more.
//!
//! The package's loader hands this code plain values only: before it calls
//! into the module it copies every argument, so that no getter and no proxy
//! of the caller's runs while Rust code is on the stack.

use std::sync::atomic::{AtomicUsize, Ordering};

use js_sys::{Array, JsString, Object, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};

/// A value of the other side: here, a JavaScript value. `types.rs` and
/// `macros.rs` are written against this name and the items below, so that
/// the same lists of fields and cases serve the native program that the
/// package's tests compare this module with (`native/json.rs`).
pub(crate) type Value = JsValue;

/// Reads a value that JavaScript gave. `None` when it is not of this type.
pub(crate) trait FromJs: Sized {
    fn from_js(value: &Value) -> Option<Self>;

    /// What a record field of this type holds when the property is missing.
    /// `None` for every type but an optional one: the field is required.
    fn when_missing() -> Option<Self> {
        None
    }
}

/// Writes a value for JavaScript.
pub(crate) trait ToJs {
    fn to_js(&self) -> Value;

    /// False when a record leaves the property out instead of writing this
    /// value: an optional field that holds nothing.
    fn is_present(&self) -> bool {
        true
    }
}

/// How much one call may take in, in bytes: the sum over every byte array
/// and every string among its arguments, counted before any of it is
/// copied into the module.
///
/// A module that cannot get memory traps, and a trap ends it. With this
/// limit a call asks for a bounded amount whatever a caller passes. The
/// largest thing the protocol has is an encrypted blob of 5,000,000 bytes;
/// the answer to the events request, with a full queue, is smaller.
pub(crate) const MAX_INPUT_BYTES: usize = 32 * 1024 * 1024;

/// What is left of [`MAX_INPUT_BYTES`] for the call that is running.
static INPUT_LEFT: AtomicUsize = AtomicUsize::new(0);

/// Starts counting the input of a new call.
pub(crate) fn start_call() {
    INPUT_LEFT.store(MAX_INPUT_BYTES, Ordering::Relaxed);
}

/// Takes `bytes` from what the call may still take in. `None` when that is
/// more than is left.
fn take_input(bytes: usize) -> Option<()> {
    let left = INPUT_LEFT.load(Ordering::Relaxed).checked_sub(bytes)?;
    INPUT_LEFT.store(left, Ordering::Relaxed);
    Some(())
}

impl FromJs for String {
    fn from_js(value: &Value) -> Option<Self> {
        let text: &JsString = value.dyn_ref()?;
        // `length` counts UTF-16 units, and one unit is at most three bytes
        // of UTF-8.
        take_input((text.length() as usize).checked_mul(3)?)?;
        let read = value.as_string()?;
        // A JavaScript string may hold half of a surrogate pair, which is
        // no character. The conversion replaces it with U+FFFD instead of
        // failing, so the text is written back and compared: a string that
        // does not come back the same is not text, and is refused. Without
        // this, text the caller meant to sign could be changed on the way.
        (JsValue::from_str(&read) == *value).then_some(read)
    }
}

impl ToJs for String {
    fn to_js(&self) -> Value {
        JsValue::from_str(self)
    }
}

impl FromJs for bool {
    fn from_js(value: &Value) -> Option<Self> {
        value.as_bool()
    }
}

impl ToJs for bool {
    fn to_js(&self) -> Value {
        JsValue::from_bool(*self)
    }
}

impl FromJs for Vec<u8> {
    fn from_js(value: &Value) -> Option<Self> {
        let bytes: &Uint8Array = value.dyn_ref()?;
        take_input(bytes.length() as usize)?;
        Some(bytes.to_vec())
    }
}

impl ToJs for Vec<u8> {
    fn to_js(&self) -> Value {
        Uint8Array::new_from_slice(self).into()
    }
}

impl FromJs for u64 {
    fn from_js(value: &Value) -> Option<Self> {
        // Only a `bigint` in range: `try_from` refuses a number, a negative
        // value and one that does not fit in 64 bits.
        u64::try_from(value.clone()).ok()
    }
}

impl ToJs for u64 {
    fn to_js(&self) -> Value {
        JsValue::from(*self)
    }
}

/// A JavaScript number that is a whole number from 0 to `max`.
fn whole_number(value: &JsValue, max: f64) -> Option<f64> {
    let number = value.as_f64()?;
    (number.fract() == 0.0 && (0.0..=max).contains(&number)).then_some(number)
}

impl FromJs for u32 {
    fn from_js(value: &Value) -> Option<Self> {
        whole_number(value, u32::MAX as f64).map(|number| number as u32)
    }
}

impl ToJs for u32 {
    fn to_js(&self) -> Value {
        JsValue::from(*self)
    }
}

impl FromJs for u16 {
    fn from_js(value: &Value) -> Option<Self> {
        whole_number(value, u16::MAX as f64).map(|number| number as u16)
    }
}

impl<T: FromJs> FromJs for Option<T> {
    fn from_js(value: &Value) -> Option<Self> {
        if value.is_null_or_undefined() {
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
        match self {
            Some(value) => value.to_js(),
            None => JsValue::UNDEFINED,
        }
    }

    fn is_present(&self) -> bool {
        self.is_some()
    }
}

/// Writes a list.
pub(crate) fn list_out<'a, T: ToJs + 'a>(items: impl Iterator<Item = &'a T>) -> Value {
    let array = Array::new();
    for item in items {
        array.push(&item.to_js());
    }
    array.into()
}

/// Reads a list. `None` when `value` is not an array.
pub(crate) fn list_in<T: FromJs>(value: &Value) -> Option<Vec<T>> {
    if !Array::is_array(value) {
        return None;
    }
    let array: &Array = value.unchecked_ref();
    // An item costs at least this much, so that a long list of empty items
    // is counted too.
    take_input((array.length() as usize).checked_mul(64)?)?;
    (0..array.length()).map(|index| T::from_js(&array.get(index))).collect()
}

/// A string.
pub(crate) fn text(text: &str) -> Value {
    JsValue::from_str(text)
}

/// The string `value` is, if it is one. For the names of cases, which are
/// short: a string that is an argument goes through `String::from_js`.
pub(crate) fn as_text(value: &Value) -> Option<String> {
    String::from_js(value)
}

/// The name of a record field in JavaScript: `relay_url` is `relayUrl`.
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

/// The name of an enumeration's case in JavaScript: `ApprovePattern` is
/// `approvePattern`.
pub(crate) fn case_name(pascal: &str) -> String {
    let mut chars = pascal.chars();
    match chars.next() {
        Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// A new plain object to fill.
pub(crate) struct Out(Object);

impl Out {
    pub fn new() -> Self {
        Out(Object::new())
    }

    /// Sets properties of an object that exists: an `Error`.
    pub fn over(object: JsValue) -> Self {
        Out(object.unchecked_into())
    }

    /// Sets the property for the Rust field `field`, unless the value is an
    /// optional that holds nothing.
    pub fn field(&self, field: &str, value: &impl ToJs) {
        if value.is_present() {
            self.set(&camel_case(field), &value.to_js());
        }
    }

    /// Sets a property by its JavaScript name.
    pub fn set(&self, name: &str, value: &Value) {
        // Setting a property of a new plain object does not fail.
        let _ = Reflect::set(&self.0, &JsValue::from_str(name), value);
    }

    pub fn done(self) -> Value {
        self.0.into()
    }
}

/// A plain object to read fields from.
pub(crate) struct In<'a>(&'a JsValue);

impl<'a> In<'a> {
    /// `None` when `value` is not an object, is an array or bytes, or has a
    /// property that is none of `fields` (Rust names) or `extra`
    /// (JavaScript names).
    pub fn new(value: &'a Value, fields: &[&str], extra: &[&str]) -> Option<Self> {
        if !value.is_object() || Array::is_array(value) || value.is_instance_of::<Uint8Array>() {
            return None;
        }
        let object: &Object = value.unchecked_ref();
        let known: Vec<String> = fields.iter().map(|field| camel_case(field)).collect();
        for key in Object::keys(object).iter() {
            let key = key.as_string()?;
            if !known.contains(&key) && !extra.contains(&key.as_str()) {
                return None;
            }
        }
        Some(In(value))
    }

    /// Reads the property for the Rust field `field`.
    pub fn field<T: FromJs>(&self, field: &str) -> Option<T> {
        self.get(&camel_case(field))
    }

    /// Reads a property by its JavaScript name.
    pub fn get<T: FromJs>(&self, name: &str) -> Option<T> {
        let value = Reflect::get(self.0, &JsValue::from_str(name)).ok()?;
        if value.is_undefined() {
            return T::when_missing();
        }
        T::from_js(&value)
    }
}
