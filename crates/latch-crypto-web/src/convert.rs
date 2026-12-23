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

/// Reads a value that JavaScript gave. `None` when it is not of this type.
pub(crate) trait FromJs: Sized {
    fn from_js(value: &JsValue) -> Option<Self>;

    /// What a record field of this type holds when the property is missing.
    /// `None` for every type but an optional one: the field is required.
    fn when_missing() -> Option<Self> {
        None
    }
}

/// Writes a value for JavaScript.
pub(crate) trait ToJs {
    fn to_js(&self) -> JsValue;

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
    fn from_js(value: &JsValue) -> Option<Self> {
        let text: &JsString = value.dyn_ref()?;
        // `length` counts UTF-16 units, and one unit is at most three bytes
        // of UTF-8.
        take_input((text.length() as usize).checked_mul(3)?)?;
        value.as_string()
    }
}

impl ToJs for String {
    fn to_js(&self) -> JsValue {
        JsValue::from_str(self)
    }
}

impl FromJs for bool {
    fn from_js(value: &JsValue) -> Option<Self> {
        value.as_bool()
    }
}

impl ToJs for bool {
    fn to_js(&self) -> JsValue {
        JsValue::from_bool(*self)
    }
}

impl FromJs for Vec<u8> {
    fn from_js(value: &JsValue) -> Option<Self> {
        let bytes: &Uint8Array = value.dyn_ref()?;
        take_input(bytes.length() as usize)?;
        Some(bytes.to_vec())
    }
}

impl ToJs for Vec<u8> {
    fn to_js(&self) -> JsValue {
        Uint8Array::new_from_slice(self).into()
    }
}

impl FromJs for u64 {
    fn from_js(value: &JsValue) -> Option<Self> {
        // Only a `bigint` in range: `try_from` refuses a number, a negative
        // value and one that does not fit in 64 bits.
        u64::try_from(value.clone()).ok()
    }
}

impl ToJs for u64 {
    fn to_js(&self) -> JsValue {
        JsValue::from(*self)
    }
}

/// A JavaScript number that is a whole number from 0 to `max`.
fn whole_number(value: &JsValue, max: f64) -> Option<f64> {
    let number = value.as_f64()?;
    (number.fract() == 0.0 && (0.0..=max).contains(&number)).then_some(number)
}

impl FromJs for u32 {
    fn from_js(value: &JsValue) -> Option<Self> {
        whole_number(value, u32::MAX as f64).map(|number| number as u32)
    }
}

impl ToJs for u32 {
    fn to_js(&self) -> JsValue {
        JsValue::from(*self)
    }
}

impl FromJs for u16 {
    fn from_js(value: &JsValue) -> Option<Self> {
        whole_number(value, u16::MAX as f64).map(|number| number as u16)
    }
}

impl<T: FromJs> FromJs for Option<T> {
    fn from_js(value: &JsValue) -> Option<Self> {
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
    fn to_js(&self) -> JsValue {
        match self {
            Some(value) => value.to_js(),
            None => JsValue::UNDEFINED,
        }
    }

    fn is_present(&self) -> bool {
        self.is_some()
    }
}

/// Counts a list of `items` against what the call may take in.
pub(crate) fn take_list(items: u32) -> Option<()> {
    take_input((items as usize).checked_mul(64)?)
}

/// A list: `out` writes it for JavaScript, `in` reads it. `Vec<u8>` is not
/// a list: it is bytes, and has its own implementation above.
macro_rules! list_of {
    (out $($item:ty),* $(,)?) => {$(
        impl crate::convert::ToJs for Vec<$item> {
            fn to_js(&self) -> wasm_bindgen::JsValue {
                let array = js_sys::Array::new();
                for item in self {
                    array.push(&crate::convert::ToJs::to_js(item));
                }
                array.into()
            }
        }
    )*};
    (in $($item:ty),* $(,)?) => {$(
        impl crate::convert::FromJs for Vec<$item> {
            fn from_js(value: &wasm_bindgen::JsValue) -> Option<Self> {
                if !js_sys::Array::is_array(value) {
                    return None;
                }
                let array: &js_sys::Array = wasm_bindgen::JsCast::unchecked_ref(value);
                // An item costs at least this much, so that a long list of
                // empty items is counted too.
                crate::convert::take_list(array.length())?;
                (0..array.length()).map(|index| <$item as crate::convert::FromJs>::from_js(&array.get(index))).collect()
            }
        }
    )*};
}
pub(crate) use list_of;

list_of!(out String);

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
    pub fn set(&self, name: &str, value: &JsValue) {
        // Setting a property of a new plain object does not fail.
        let _ = Reflect::set(&self.0, &JsValue::from_str(name), value);
    }

    pub fn done(self) -> JsValue {
        self.0.into()
    }
}

/// A plain object to read fields from.
pub(crate) struct In<'a>(&'a JsValue);

impl<'a> In<'a> {
    /// `None` when `value` is not an object, is an array or bytes, or has a
    /// property that is none of `fields` (Rust names) or `extra`
    /// (JavaScript names).
    pub fn new(value: &'a JsValue, fields: &[&str], extra: &[&str]) -> Option<Self> {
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

/// A record: a plain object with one property for each field.
///
/// `out` writes it for JavaScript, `in` reads it from JavaScript, and a
/// type that goes both ways has both. The pattern and the literal below
/// name every field of the Rust type, so a field added to a record in
/// `latch-crypto-ffi` does not compile here until it is listed.
macro_rules! record {
    (out $name:ident { $($field:ident),* $(,)? }) => {
        impl crate::convert::ToJs for $name {
            fn to_js(&self) -> wasm_bindgen::JsValue {
                let $name { $($field),* } = self;
                let out = crate::convert::Out::new();
                $( out.field(stringify!($field), $field); )*
                out.done()
            }
        }
    };
    (in $name:ident { $($field:ident),* $(,)? }) => {
        impl crate::convert::FromJs for $name {
            fn from_js(value: &wasm_bindgen::JsValue) -> Option<Self> {
                let object = crate::convert::In::new(value, &[$(stringify!($field)),*], &[])?;
                Some($name { $($field: object.field(stringify!($field))?),* })
            }
        }
    };
    (both $name:ident { $($field:ident),* $(,)? }) => {
        crate::convert::record!(out $name { $($field),* });
        crate::convert::record!(in $name { $($field),* });
    };
}
pub(crate) use record;

/// An enumeration without fields: a string.
///
/// `out`, `in` and `both` as for [`record`]. The `match` names every case
/// of the Rust type, so a case added in `latch-crypto-ffi` does not compile
/// here until it is listed.
macro_rules! cases {
    (out $name:ident { $($case:ident),* $(,)? }) => {
        impl crate::convert::ToJs for $name {
            fn to_js(&self) -> wasm_bindgen::JsValue {
                let case = match self {
                    $( $name::$case => stringify!($case), )*
                };
                wasm_bindgen::JsValue::from_str(&crate::convert::case_name(case))
            }
        }
    };
    (in $name:ident { $($case:ident),* $(,)? }) => {
        impl crate::convert::FromJs for $name {
            fn from_js(value: &wasm_bindgen::JsValue) -> Option<Self> {
                let text = value.as_string()?;
                // Naming the type's cases here keeps this list complete.
                let _complete = |case: $name| match case {
                    $( $name::$case => (), )*
                };
                $(
                    if text == crate::convert::case_name(stringify!($case)) {
                        return Some($name::$case);
                    }
                )*
                None
            }
        }
    };
    (both $name:ident { $($case:ident),* $(,)? }) => {
        crate::convert::cases!(out $name { $($case),* });
        crate::convert::cases!(in $name { $($case),* });
    };
}
pub(crate) use cases;
