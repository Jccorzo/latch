//! Whether a message travels inside its push, and how it is sealed for it.
//!
//! An envelope longer than [`PUSH_ENVELOPE_MAX_BYTES`] does not fit in a
//! push: the phone then has to fetch it from the relay. The daemon cannot
//! know which push service reaches a device, so there is one limit for all.
//!
//! A message is sealed as it is whenever that fits. It is compressed only
//! where compression is what makes it fit, because the length of a
//! compressed envelope says a little about its content, and because there is
//! nothing to win once the phone has to fetch it anyway
//! (`docs/protocol/03-envelope.md`, "When a workstation compresses").
//! [`form_for`] is the one place that decides, for the code that shapes an
//! event and for the code that seals it.

use latch_crypto::session::{deflated_envelope_len, Session, MAX_SIGNED_MESSAGE};
use latch_crypto::CryptoError;
use latch_proto::push::{PUSH_ENVELOPE_MAX_BYTES, PUSH_PLAINTEXT_MAX_BYTES};

/// How a message is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// As it is. It fits in a push.
    Plain,
    /// Compressed. It fits in a push, and would not without that.
    Deflated,
    /// As it is. It does not fit in a push: the phone fetches it.
    Fetched,
}

impl Form {
    /// Whether the envelope travels inside its push.
    pub fn in_push(self) -> bool {
        self != Form::Fetched
    }
}

/// The form of one message. `compress` is the setting `compress_events`.
pub fn form_for(message: &[u8], compress: bool) -> Form {
    if message.len() <= PUSH_PLAINTEXT_MAX_BYTES {
        Form::Plain
    } else if compress
        && message.len() <= MAX_SIGNED_MESSAGE
        && deflated_envelope_len(message) <= PUSH_ENVELOPE_MAX_BYTES
    {
        Form::Deflated
    } else {
        Form::Fetched
    }
}

/// Signs and seals one message in the form [`form_for`] gives.
pub fn seal(
    session: &mut Session,
    message: &[u8],
    compress: bool,
    sign: &dyn Fn(&[u8]) -> [u8; 64],
) -> Result<Vec<u8>, CryptoError> {
    match form_for(message, compress) {
        Form::Deflated => session.seal_signed_deflated(message, sign),
        Form::Plain | Form::Fetched => session.seal_signed(message, sign),
    }
}

/// Text of `len` characters that hardly compresses, the same each time: a
/// xorshift generator's bits as base64url, six in a character.
#[cfg(test)]
pub(crate) fn noise(len: usize) -> String {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let bytes: Vec<u8> = (0..len).map(|_| (next() >> 32) as u8).collect();
    let mut text = latch_proto::encoding::b64_encode(&bytes);
    text.truncate(len);
    text
}

#[cfg(test)]
mod tests {
    use latch_crypto::session::signed_envelope_len;

    use super::*;

    #[test]
    fn compression_is_used_only_where_it_makes_a_message_fit() {
        let text = |len: usize| b"approve this ".iter().copied().cycle().take(len).collect::<Vec<u8>>();
        // The largest message that fits as it is, and one byte more.
        assert_eq!(form_for(&text(PUSH_PLAINTEXT_MAX_BYTES), true), Form::Plain);
        assert_eq!(signed_envelope_len(PUSH_PLAINTEXT_MAX_BYTES), PUSH_ENVELOPE_MAX_BYTES);
        assert_eq!(form_for(&text(PUSH_PLAINTEXT_MAX_BYTES + 1), true), Form::Deflated);
        // Turned off, and where it does not help.
        assert_eq!(form_for(&text(PUSH_PLAINTEXT_MAX_BYTES + 1), false), Form::Fetched);
        assert_eq!(form_for(noise(PUSH_PLAINTEXT_MAX_BYTES * 2).as_bytes(), true), Form::Fetched);
        // A message that is mostly repetition fits at any length an
        // envelope can carry.
        assert_eq!(form_for(&text(MAX_SIGNED_MESSAGE), true), Form::Deflated);
        assert_eq!(form_for(&text(MAX_SIGNED_MESSAGE + 1), true), Form::Fetched);
    }
}
