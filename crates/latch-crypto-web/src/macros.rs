//! The macros that say how a type crosses to the other side.
//!
//! They use only what `crate::convert` offers, so `types.rs` reads the same
//! for JavaScript values (`src/convert.rs`) and for the JSON of the native
//! comparison program (`native/json.rs`).

/// A record: an object with one property for each field.
///
/// `out` writes it, `in` reads it, and a type that goes both ways has
/// `both`. The pattern and the literal below name every field of the Rust
/// type, so a field added to a record in `latch-crypto-ffi` does not compile
/// here until it is listed.
macro_rules! record {
    (out $name:ident { $($field:ident),* $(,)? }) => {
        impl crate::convert::ToJs for $name {
            fn to_js(&self) -> crate::convert::Value {
                let $name { $($field),* } = self;
                let out = crate::convert::Out::new();
                $( out.field(stringify!($field), $field); )*
                out.done()
            }
        }
    };
    (in $name:ident { $($field:ident),* $(,)? }) => {
        impl crate::convert::FromJs for $name {
            fn from_js(value: &crate::convert::Value) -> Option<Self> {
                let object = crate::convert::In::new(value, &[$(stringify!($field)),*], &[])?;
                Some($name { $($field: object.field(stringify!($field))?),* })
            }
        }
    };
    (both $name:ident { $($field:ident),* $(,)? }) => {
        crate::macros::record!(out $name { $($field),* });
        crate::macros::record!(in $name { $($field),* });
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
            fn to_js(&self) -> crate::convert::Value {
                let case = match self {
                    $( $name::$case => stringify!($case), )*
                };
                crate::convert::text(&crate::convert::case_name(case))
            }
        }
    };
    (in $name:ident { $($case:ident),* $(,)? }) => {
        impl crate::convert::FromJs for $name {
            fn from_js(value: &crate::convert::Value) -> Option<Self> {
                let text = crate::convert::as_text(value)?;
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
        crate::macros::cases!(out $name { $($case),* });
        crate::macros::cases!(in $name { $($case),* });
    };
}
pub(crate) use cases;

/// A list: `out` writes it, `in` reads it. `Vec<u8>` is not a list: it is
/// bytes.
macro_rules! list_of {
    (out $($item:ty),* $(,)?) => {$(
        impl crate::convert::ToJs for Vec<$item> {
            fn to_js(&self) -> crate::convert::Value {
                crate::convert::list_out(self.iter())
            }
        }
    )*};
    (in $($item:ty),* $(,)?) => {$(
        impl crate::convert::FromJs for Vec<$item> {
            fn from_js(value: &crate::convert::Value) -> Option<Self> {
                crate::convert::list_in(value)
            }
        }
    )*};
}
pub(crate) use list_of;
