//! The "session broken" notice, from the phone's side.
//!
//! Two calls. [`check_session_broken`] reads a notice the relay handed out
//! and says whether it counts. [`session_broken_request`] looks at an
//! envelope that did not open and says whether the phone tells the
//! workstation, and with what request. Both apply the rules of
//! `docs/protocol/03-envelope.md` through `latch_crypto::notice`, which the
//! workstation uses too.

use latch_crypto::notice::{calls_for_notice, notice_allowed, sign_session_broken};
use latch_crypto::session::{EnvelopeHeader, Role};
use latch_proto::notice::SessionBrokenNotice;
use latch_proto::phone::SessionBrokenRequest;
use zeroize::Zeroizing;

use crate::error::{guard, LatchError};
use crate::keys::auth_identity;
use crate::relay::{path_segment, RelayRequest};
use crate::state::PhoneState;

/// A notice that counts.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SessionBroken {
    /// The workstation that sent it: the one of this pairing.
    pub workstation_id: String,
    /// This phone's identifier in this pairing.
    pub device_id: String,
    /// The workstation's clock when it signed the notice.
    pub sent_at_unix_ms: u64,
}

/// Checks a notice from [`crate::EventsResponse::session_broken`] against
/// the session state of the pairing it arrived for.
///
/// When this returns a value, the workstation of this pairing has said, in a
/// message signed with its identity key, that it cannot use the session
/// this phone holds. **Do one thing: mark the pairing as broken and tell the
/// user to pair again.** Delete no key because of it, and send nothing back.
/// The relay repeats the notice in every answer, so expect it again.
///
/// Errors: `NoticeIgnored` (the notice is not signed by this workstation, or
/// is about another pairing or another session, or cannot be read: ignore
/// it, mark nothing, show nothing), `InvalidState`.
#[uniffi::export]
pub fn check_session_broken(state: Vec<u8>, notice: Vec<u8>) -> Result<SessionBroken, LatchError> {
    guard(|| {
        let state = PhoneState::from_bytes(state)?;
        let notice: SessionBrokenNotice = serde_json::from_slice(&notice).map_err(|_| LatchError::NoticeIgnored)?;
        // Whatever fails, the answer for the app is the same: ignore it.
        latch_crypto::notice::check_session_broken(&notice, &state.session, &state.workstation_identity_key)
            .map_err(|_| LatchError::NoticeIgnored)?;
        Ok(SessionBroken {
            workstation_id: notice.workstation_id,
            device_id: notice.device_id,
            sent_at_unix_ms: notice.sent_at_unix_ms,
        })
    })
}

/// Decides whether the phone tells the workstation that it cannot use the
/// session an envelope names, and builds the request that does.
///
/// Call it with every envelope for which [`crate::open_envelope`] failed
/// with `UnknownSession` or `TooFarAhead`. It is harmless to call it for
/// any other envelope: the answer is then "nothing to send".
///
/// - `state`: the session state of the pairing the envelope arrived for. It
///   is not changed.
/// - `auth_key`: the request key of that pairing. It signs the notice.
/// - `last_notice_unix_ms`: when this phone last sent a notice for this
///   pairing, or nothing. The app stores it.
/// - `now_unix_ms`: the phone's clock.
///
/// Returns nothing when no notice is to be sent: the envelope opens or fails
/// for a reason that says nothing about the session, or a notice was sent
/// less than ten minutes ago. Otherwise returns the request. Sign it with
/// [`crate::sign_request`], send it, and when the relay answers 204 store
/// `now_unix_ms` as the time of the last notice.
///
/// Errors: `InvalidState`, `InvalidKey`, `InvalidArgument` (the auth key is
/// not the key of this pairing's device identifier).
#[uniffi::export]
pub fn session_broken_request(
    state: Vec<u8>,
    auth_key: Vec<u8>,
    envelope: Vec<u8>,
    last_notice_unix_ms: Option<u64>,
    now_unix_ms: u64,
) -> Result<Option<RelayRequest>, LatchError> {
    guard(|| {
        let auth_key = Zeroizing::new(auth_key);
        let state = PhoneState::from_bytes(state)?;
        let key = auth_identity(&auth_key)?;
        let device_id = state.session.device_id().to_owned();
        if !latch_proto::ids::device_id_matches_key(&device_id, &key.public()) {
            return Err(LatchError::InvalidArgument("the auth key is not the key of this pairing"));
        }
        // Opened on a copy: the state the app holds does not move.
        let mut session = state.session.clone();
        let Err(error) = session.open_signed(&envelope, &state.workstation_identity_key) else { return Ok(None) };
        if !calls_for_notice(&error) || !notice_allowed(last_notice_unix_ms, now_unix_ms) {
            return Ok(None);
        }
        let header = EnvelopeHeader::parse(&envelope)?;
        let notice = sign_session_broken(
            &key,
            Role::Phone,
            state.session.workstation_id(),
            &device_id,
            header.session_id,
            now_unix_ms,
        );
        let id = path_segment(&device_id).ok_or(LatchError::InvalidState)?;
        Ok(Some(RelayRequest {
            method: "POST".into(),
            path: format!("/v1/devices/{id}/session-broken"),
            body: serde_json::to_vec(&SessionBrokenRequest { notice }).map_err(|_| LatchError::Internal)?,
        }))
    })
}
