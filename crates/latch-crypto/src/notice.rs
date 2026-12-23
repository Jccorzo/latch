//! Making and checking the "session broken" notice.
//!
//! The type and its signing input are in [`latch_proto::notice`]. This
//! module holds every rule about the notice, so that the workstation and the
//! phone apply the same ones:
//!
//! - which failures of [`Session::open`] are answered with a notice
//!   ([`calls_for_notice`]),
//! - how often a notice may be sent ([`notice_allowed`]),
//! - and when a received notice counts ([`check_session_broken`]).
//!
//! A notice that passes the check has one effect: the receiver marks the
//! pairing as broken and tells the user to pair again. A notice that fails
//! is ignored.

use latch_proto::notice::{NoticeSender, SessionBrokenNotice, SESSION_BROKEN_MIN_INTERVAL_MS};

use crate::keys::{verify_signature, SigningIdentity};
use crate::session::{Role, Session, SESSION_ID_LEN};
use crate::CryptoError;

/// True for the failures of [`Session::open`] that mean "this side cannot
/// use the session the envelope names", and for no other:
///
/// - [`CryptoError::UnknownSession`]: the envelope names a session this side
///   does not hold.
/// - [`CryptoError::TooFarAhead`]: the envelope is further ahead than this
///   side will ever walk its chain, so no later envelope can be opened
///   either.
///
/// Every other failure says something about one envelope, not about the
/// session: a forged or damaged envelope fails authentication, and a
/// repeated one is a replay. None of those is answered with a notice.
pub fn calls_for_notice(error: &CryptoError) -> bool {
    matches!(error, CryptoError::UnknownSession | CryptoError::TooFarAhead)
}

/// Whether a party may send a notice about one device now, given when it
/// last sent one about that device. At most one notice in
/// [`SESSION_BROKEN_MIN_INTERVAL_MS`], whatever arrives in between.
///
/// A last time that lies in the future (the clock was set back) does not
/// hold a notice back.
pub fn notice_allowed(last_sent_unix_ms: Option<u64>, now_unix_ms: u64) -> bool {
    match last_sent_unix_ms {
        None => true,
        Some(last) => now_unix_ms < last || now_unix_ms - last >= SESSION_BROKEN_MIN_INTERVAL_MS,
    }
}

fn sender_of(role: Role) -> NoticeSender {
    match role {
        Role::Workstation => NoticeSender::Workstation,
        Role::Phone => NoticeSender::Phone,
    }
}

/// Signs a notice.
///
/// `signer` is the sender's long-lived key: the workstation's identity key,
/// or the phone's request key for this pairing. `session_id` is the one in
/// the header of the envelope the sender could not use.
pub fn sign_session_broken(
    signer: &SigningIdentity,
    sender: Role,
    workstation_id: &str,
    device_id: &str,
    session_id: [u8; SESSION_ID_LEN],
    sent_at_unix_ms: u64,
) -> SessionBrokenNotice {
    let mut notice = unsigned_session_broken(sender, workstation_id, device_id, session_id, sent_at_unix_ms);
    notice.signature = signer.sign(&notice.signing_input()).to_vec();
    notice
}

/// A notice with an empty signature, for a sender whose key signs outside
/// this process (a browser's key that page code cannot read).
///
/// The caller has [`SessionBrokenNotice::signing_input`] signed by the
/// sender's long-lived key, verifies the result with [`verify_signature`],
/// and puts it into `signature`. Until then the notice counts for nobody.
pub fn unsigned_session_broken(
    sender: Role,
    workstation_id: &str,
    device_id: &str,
    session_id: [u8; SESSION_ID_LEN],
    sent_at_unix_ms: u64,
) -> SessionBrokenNotice {
    SessionBrokenNotice {
        workstation_id: workstation_id.to_owned(),
        device_id: device_id.to_owned(),
        sender: sender_of(sender),
        session_id,
        sent_at_unix_ms,
        signature: Vec::new(),
    }
}

/// Checks a received notice against the session it claims to be about.
///
/// `session` is the receiver's own session for the pairing, and `peer_key`
/// the long-lived key of the other side as the receiver learned it at
/// pairing: for a phone the workstation's identity key, for a workstation
/// the device's `auth_key`.
///
/// The checks, in this order:
///
/// 1. the notice names this pairing's workstation and device
///    ([`CryptoError::Notice`]),
/// 2. its sender is the other side, not the receiver itself
///    ([`CryptoError::Notice`]),
/// 3. it names the receiver's current session identifier
///    ([`CryptoError::Notice`]): a notice about any other session says
///    nothing about this one,
/// 4. the signature verifies under `peer_key` ([`CryptoError::Signature`]).
///
/// The time in the notice is not checked. A session identifier is never used
/// for a second session, so an old notice shown again can only repeat what
/// it said the first time.
pub fn check_session_broken(
    notice: &SessionBrokenNotice,
    session: &Session,
    peer_key: &[u8],
) -> Result<(), CryptoError> {
    if notice.workstation_id != session.workstation_id() || notice.device_id != session.device_id() {
        return Err(CryptoError::Notice("it names another pairing"));
    }
    if notice.sender != sender_of(session.role()).peer() {
        return Err(CryptoError::Notice("it is not from the other side"));
    }
    if notice.session_id != session.session_id() {
        return Err(CryptoError::Notice("it names another session"));
    }
    verify_signature(peer_key, &notice.signing_input(), &notice.signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: [u8; 16] = [0x5e; 16];

    fn sessions() -> (Session, Session) {
        (
            Session::from_chain_keys(Role::Workstation, "wks_1", "dev_1", ID, [1; 32], [2; 32]),
            Session::from_chain_keys(Role::Phone, "wks_1", "dev_1", ID, [1; 32], [2; 32]),
        )
    }

    #[test]
    fn only_two_failures_call_for_a_notice() {
        assert!(calls_for_notice(&CryptoError::UnknownSession));
        assert!(calls_for_notice(&CryptoError::TooFarAhead));
        for other in [
            CryptoError::Authentication,
            CryptoError::Replay(3),
            CryptoError::TooOld(3),
            CryptoError::WrongSession,
            CryptoError::Envelope("too short"),
            CryptoError::TooLarge,
            CryptoError::State,
            CryptoError::Signature,
        ] {
            assert!(!calls_for_notice(&other), "{other:?}");
        }
    }

    #[test]
    fn one_notice_in_ten_minutes() {
        let t = 1_800_000_000_000;
        assert!(notice_allowed(None, t));
        assert!(!notice_allowed(Some(t), t));
        assert!(!notice_allowed(Some(t), t + SESSION_BROKEN_MIN_INTERVAL_MS - 1));
        assert!(notice_allowed(Some(t), t + SESSION_BROKEN_MIN_INTERVAL_MS));
        // A clock that was set back does not silence the party for good.
        assert!(notice_allowed(Some(t), t - 1));
    }

    #[test]
    fn a_notice_from_the_other_side_about_this_session_is_accepted() {
        let (workstation, phone) = sessions();
        let identity = SigningIdentity::from_bytes(&[7; 32]);
        let auth = SigningIdentity::from_bytes(&[8; 32]);

        let from_workstation = sign_session_broken(&identity, Role::Workstation, "wks_1", "dev_1", ID, 5);
        assert_eq!(check_session_broken(&from_workstation, &phone, &identity.public()), Ok(()));
        let from_phone = sign_session_broken(&auth, Role::Phone, "wks_1", "dev_1", ID, 5);
        assert_eq!(check_session_broken(&from_phone, &workstation, &auth.public()), Ok(()));
    }

    #[test]
    fn a_notice_that_does_not_fit_is_refused() {
        let (workstation, phone) = sessions();
        let identity = SigningIdentity::from_bytes(&[7; 32]);
        let auth = SigningIdentity::from_bytes(&[8; 32]);
        let good = sign_session_broken(&identity, Role::Workstation, "wks_1", "dev_1", ID, 5);

        // Signed by a key that is not the workstation's.
        assert_eq!(check_session_broken(&good, &phone, &auth.public()), Err(CryptoError::Signature));
        assert_eq!(check_session_broken(&good, &phone, &[0; 5]), Err(CryptoError::Key));

        // Changed after signing: every field is covered.
        let changes: [fn(&mut SessionBrokenNotice); 3] =
            [|n| n.sent_at_unix_ms += 1, |n| n.signature[0] ^= 1, |n| n.signature.truncate(63)];
        for change in changes {
            let mut notice = good.clone();
            change(&mut notice);
            assert_eq!(check_session_broken(&notice, &phone, &identity.public()), Err(CryptoError::Signature));
        }

        // Correctly signed, and about something else.
        let other_workstation = sign_session_broken(&identity, Role::Workstation, "wks_2", "dev_1", ID, 5);
        let other_device = sign_session_broken(&identity, Role::Workstation, "wks_1", "dev_2", ID, 5);
        let other_session = sign_session_broken(&identity, Role::Workstation, "wks_1", "dev_1", [0x5f; 16], 5);
        for notice in [other_workstation, other_device, other_session] {
            assert!(matches!(check_session_broken(&notice, &phone, &identity.public()), Err(CryptoError::Notice(_))));
        }

        // A party's own notice, sent back to it, does nothing: the sender
        // must be the other side. Here the phone's key signs as the phone
        // and the notice is shown to the phone, then the same with a
        // workstation notice shown to the workstation.
        let own = sign_session_broken(&auth, Role::Phone, "wks_1", "dev_1", ID, 5);
        assert!(matches!(check_session_broken(&own, &phone, &auth.public()), Err(CryptoError::Notice(_))));
        assert!(matches!(check_session_broken(&good, &workstation, &identity.public()), Err(CryptoError::Notice(_))));

        // The sender byte is signed: a phone's notice cannot be relabelled
        // as the workstation's.
        let mut relabelled = own.clone();
        relabelled.sender = NoticeSender::Workstation;
        assert_eq!(check_session_broken(&relabelled, &phone, &auth.public()), Err(CryptoError::Signature));
    }
}
