//! Wire protocol for Latch.
//!
//! This crate holds data shapes only: events, decisions, relay frames and the
//! pairing link. It performs no encryption and no network I/O. The written
//! specification is in `docs/protocol/` and this crate is its reference
//! implementation.

pub mod card;
pub mod command;
pub mod decision;
pub mod encoding;
pub mod event;
pub mod ids;
pub mod json_text;
pub mod local;
pub mod notice;
pub mod pairing;
pub mod phone;
pub mod push;
pub mod relay;
pub mod text;
pub mod unknown;
mod url;

/// Version exchanged in the first relay frame. Bumped on any incompatible
/// change to frames, envelopes or signing inputs.
pub const PROTOCOL_VERSION: u32 = 1;

/// Version of the event and decision JSON bodies.
pub const SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("invalid pairing link: {0}")]
    PairingLink(String),
    #[error("invalid encoding: {0}")]
    Encoding(String),
    /// A relay URL that [`relay::signing_host`] cannot use.
    #[error("invalid relay URL: {0}")]
    RelayUrl(String),
    /// A WebSocket address that does not name one workstation
    /// ([`relay::workstation_id_from_query`]).
    #[error("invalid WebSocket address: {0}")]
    WebSocketAddress(&'static str),
    /// A push registration that mixes the fields of two services, lacks a
    /// field its service needs, or holds a value that is not valid
    /// ([`phone::PushRegistration::check`]).
    #[error("invalid push registration: {0}")]
    PushRegistration(&'static str),
    /// A relay's Web Push key that is not in the form this version reads
    /// ([`phone::WebPushKey::new`]).
    #[error("invalid Web Push key: {0}")]
    WebPushKey(&'static str),
    /// A push whose body is not the layout this version reads
    /// ([`push::PushBody::from_json`]).
    #[error("invalid push body: {0}")]
    PushBody(&'static str),
    #[error("the states for the card are not valid: {0}")]
    CardUpdate(&'static str),
}
