//! One module per vector file. Each has the file's shape, a `generate`
//! function that builds it from fixed inputs, and a `verify` function that
//! checks a loaded file against `latch-proto` and `latch-crypto`.

pub mod blob;
pub mod card;
pub mod command;
pub mod decision;
pub mod digest;
pub mod envelope;
pub mod identifiers;
pub mod notice;
pub mod pairing;
pub mod push;
pub mod push_body;
pub mod signing;
pub mod unknown;
