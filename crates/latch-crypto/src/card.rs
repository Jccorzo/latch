//! The sealed state for the card on a phone's lock screen.
//!
//! A phone draws the card where it may not reach its sessions: on iOS, in
//! an extension without the keychain. So the card has a key of its own. It
//! comes from the pairing handshake, like the session, opens the states of
//! one workstation for one phone, and is good for nothing else: no envelope
//! opens with it, no message can be sealed with it, and no decision can be
//! signed with it.
//!
//! **The key is a one-way chain.** What is stored is a chain key and the
//! number of its step. The next chain key and the key that seals are both
//! derived from it, each with a label of its own, and nothing leads back. The
//! workstation moves on once a day and forgets the key before. The step
//! stands in clear in every sealed state, so the phone follows, and no two
//! clocks have to agree. Whoever takes a key opens no state of an earlier
//! step with it.
//!
//! ```text
//! offset  size  field
//!      0     1  version (1)
//!      1     4  step of the key (big-endian)
//!      5    24  nonce
//!     29     n  ciphertext and 16-byte tag
//! ```
//!
//! The plaintext is two bytes for the length of the text (big-endian), the
//! JSON text of a [`CardState`], and zeros: 1152 bytes in the full form, 256
//! in the short one. The associated data is `"latch/v1/card\0"`, the version
//! byte, the step, the session identifier, and the length-prefixed
//! identifiers of the workstation and the device.
//!
//! `docs/protocol/03-envelope.md`, "The sealed state of the card", has the
//! rules for both sides.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use latch_proto::card::{
    CardState, CARD_FULL_PLAINTEXT_LEN, CARD_SHORT_PLAINTEXT_LEN, CARD_STEPS_AHEAD_MAX, SEALED_CARD_FULL_LEN,
    SEALED_CARD_SHORT_LEN,
};
use latch_proto::encoding::put_field;

use crate::keys::random_bytes;
use crate::session::{id_hex, key_b64, NONCE_LEN, SESSION_ID_LEN};
use crate::CryptoError;

/// The label the chain key of step 0 is derived with in a pairing.
pub const CARD_KEY_LABEL: &[u8] = b"latch/v1/card-key";
/// The label the chain key of the next step is derived with.
pub const CARD_NEXT_LABEL: &[u8] = b"latch/v1/card-next";
/// The label the key that seals is derived with.
pub const CARD_SEAL_LABEL: &[u8] = b"latch/v1/card-seal";
/// The label that starts the associated data of a sealed state.
pub const CARD_LABEL: &[u8] = b"latch/v1/card\0";
/// The first byte of a sealed state.
pub const SEALED_CARD_VERSION: u8 = 1;

/// Where the nonce of a sealed state begins, and where the ciphertext does.
const NONCE_AT: usize = 1 + 4;
const BODY_AT: usize = NONCE_AT + NONCE_LEN;

/// Version of the stored form of a [`CardKey`].
const STATE_VERSION: u8 = 1;

/// The chain key of one step. The only place that knows how the next one and
/// the key that seals come from it.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CardChain {
    step: u32,
    #[serde(with = "key_b64")]
    key: [u8; 32],
}

impl Drop for CardChain {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl CardChain {
    pub(crate) fn new(step: u32, key: [u8; 32]) -> Self {
        CardChain { step, key }
    }

    pub(crate) fn step(&self) -> u32 {
        self.step
    }

    fn derive(&self, label: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let hkdf = Hkdf::<Sha256>::from_prk(&self.key).expect("32 bytes are a valid PRK");
        hkdf.expand(label, &mut out).expect("32 bytes is a valid HKDF length");
        out
    }

    /// The key that seals the states of this step.
    fn seal_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.derive(CARD_SEAL_LABEL))
    }

    /// The chain of the next step. `None` at the last number there is.
    pub(crate) fn next(&self) -> Option<CardChain> {
        Some(CardChain { step: self.step.checked_add(1)?, key: self.derive(CARD_NEXT_LABEL) })
    }

    /// The chain at `step`: this one or a later one, up to
    /// [`CARD_STEPS_AHEAD_MAX`] steps ahead. There is no way to an earlier
    /// one.
    pub(crate) fn at(&self, step: u32) -> Result<CardChain, CryptoError> {
        let ahead = step.checked_sub(self.step).ok_or(CryptoError::TooOld(step.into()))?;
        if ahead > CARD_STEPS_AHEAD_MAX {
            return Err(CryptoError::TooFarAhead);
        }
        let mut chain = self.clone();
        for _ in 0..ahead {
            chain = chain.next().expect("`step` is a number, so there is one more");
        }
        Ok(chain)
    }
}

/// The key for the states of one workstation for one phone, at one step,
/// with the names it is bound to.
///
/// It is wiped when the value is dropped, and `Debug` does not print it. A
/// phone keeps it where the code that draws the card can read it, and
/// nothing else there.
#[derive(Clone, Serialize, Deserialize)]
pub struct CardKey {
    state_version: u8,
    workstation_id: String,
    device_id: String,
    #[serde(with = "id_hex")]
    session_id: [u8; SESSION_ID_LEN],
    chain: CardChain,
}

/// One state in both of its forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCard {
    /// The full form, with the question if there is one and it fits.
    pub full: Vec<u8>,
    /// The short form, always without.
    pub short: Vec<u8>,
}

/// A state that opened. Only [`CardKey::open`] makes one, so its step is
/// proven: it is not just what stood in clear beside the state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedCard {
    /// The state.
    pub state: CardState,
    step: u32,
    session_id: [u8; SESSION_ID_LEN],
}

impl OpenedCard {
    /// The step of the key it was sealed with. When it is later than that of
    /// the key it was opened with, the workstation has moved on, and the
    /// phone follows: [`crate::session::Session::follow_card_key`].
    pub fn step(&self) -> u32 {
        self.step
    }

    /// The session whose key opened it.
    pub(crate) fn session_id(&self) -> [u8; SESSION_ID_LEN] {
        self.session_id
    }
}

impl std::fmt::Debug for CardKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardKey")
            .field("workstation_id", &self.workstation_id)
            .field("device_id", &self.device_id)
            .field("session_id", &hex::encode(self.session_id))
            .field("step", &self.chain.step)
            .finish_non_exhaustive()
    }
}

impl CardKey {
    pub(crate) fn new(
        workstation_id: &str,
        device_id: &str,
        session_id: [u8; SESSION_ID_LEN],
        chain: CardChain,
    ) -> Self {
        CardKey {
            state_version: STATE_VERSION,
            workstation_id: workstation_id.to_owned(),
            device_id: device_id.to_owned(),
            session_id,
            chain,
        }
    }

    /// A key from its parts. For test vectors: an application gets one from
    /// [`crate::session::Session::card_key`].
    #[doc(hidden)]
    pub fn from_parts(
        workstation_id: &str,
        device_id: &str,
        session_id: [u8; SESSION_ID_LEN],
        step: u32,
        key: [u8; 32],
    ) -> Self {
        Self::new(workstation_id, device_id, session_id, CardChain::new(step, key))
    }

    pub fn workstation_id(&self) -> &str {
        &self.workstation_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The step the key is at.
    pub fn step(&self) -> u32 {
        self.chain.step
    }

    /// The bytes to store. They contain the key.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a card key serialises")
    }

    /// Reads what [`CardKey::to_bytes`] wrote.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let key: CardKey = serde_json::from_slice(bytes).map_err(|_| CryptoError::State)?;
        // `key` is dropped, and wiped, when the version is another one.
        if key.state_version != STATE_VERSION {
            return Err(CryptoError::State);
        }
        Ok(key)
    }

    /// Whether `self` has to take the place of `stored`, the bytes that lie
    /// where the code that draws the card reads them. Not when this very key
    /// is there already, or the one it becomes at a later step: that copy
    /// never goes back. Everything else that can lie there is replaced:
    /// nothing, the key of an earlier step or of another pairing, bytes that
    /// are no key, and a key that only says it is this one. That a copy
    /// names a later step proves nothing, so this key is moved there and
    /// compared.
    pub fn replaces(&self, stored: Option<&[u8]>) -> bool {
        let there = stored.and_then(|bytes| CardKey::from_bytes(bytes).ok());
        !there.is_some_and(|there| {
            self.is_same_pairing(&there) && self.chain.at(there.step()).is_ok_and(|ours| ours.key == there.chain.key)
        })
    }

    fn is_same_pairing(&self, other: &CardKey) -> bool {
        (&self.workstation_id, &self.device_id, self.session_id)
            == (&other.workstation_id, &other.device_id, other.session_id)
    }

    fn associated_data(&self, step: u32) -> Vec<u8> {
        let mut aad = CARD_LABEL.to_vec();
        aad.push(SEALED_CARD_VERSION);
        aad.extend_from_slice(&step.to_be_bytes());
        aad.extend_from_slice(&self.session_id);
        put_field(&mut aad, self.workstation_id.as_bytes());
        put_field(&mut aad, self.device_id.as_bytes());
        aad
    }

    /// Seals one state in both of its forms, with the key of the step this
    /// one is at. Only a workstation does this, and only with a key that is
    /// stored.
    pub fn seal(&self, state: &CardState) -> Result<SealedCard, CryptoError> {
        self.seal_with_nonces(state, [random_bytes(), random_bytes()])
    }

    /// As [`CardKey::seal`], with caller-chosen nonces, for the full form
    /// and for the short one. For test vectors only.
    #[doc(hidden)]
    pub fn seal_with_nonces(
        &self,
        state: &CardState,
        [full, short]: [[u8; NONCE_LEN]; 2],
    ) -> Result<SealedCard, CryptoError> {
        Ok(SealedCard {
            full: self.seal_text(state.full_text().as_bytes(), CARD_FULL_PLAINTEXT_LEN, full)?,
            short: self.seal_text(state.short_text().as_bytes(), CARD_SHORT_PLAINTEXT_LEN, short)?,
        })
    }

    /// Seals a text as it is. For test vectors only.
    #[doc(hidden)]
    pub fn seal_text(&self, text: &[u8], plaintext_len: usize, nonce: [u8; NONCE_LEN]) -> Result<Vec<u8>, CryptoError> {
        if text.len() + 2 > plaintext_len {
            return Err(CryptoError::TooLarge);
        }
        let mut plaintext = Vec::with_capacity(plaintext_len);
        plaintext.extend_from_slice(&(text.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(text);
        plaintext.resize(plaintext_len, 0);
        Ok(self.seal_framed(&plaintext, nonce))
    }

    fn seal_framed(&self, plaintext: &[u8], nonce: [u8; NONCE_LEN]) -> Vec<u8> {
        let step = self.step();
        let body = XChaCha20Poly1305::new((&*self.chain.seal_key()).into())
            .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: &self.associated_data(step) })
            .expect("encryption of an in-memory buffer cannot fail");
        [&[SEALED_CARD_VERSION][..], &step.to_be_bytes(), &nonce, &body].concat()
    }

    /// Opens a sealed state in either form, of this step or a later one. The
    /// keys in between are derived in memory, and `self` does not change:
    /// what draws the card only reads.
    ///
    /// A state that does not open is no news: the phone goes on with what it
    /// has, which gets old. One of an earlier step is
    /// [`CryptoError::TooOld`], one of more than [`CARD_STEPS_AHEAD_MAX`]
    /// steps ahead [`CryptoError::TooFarAhead`]. A phone compares
    /// `said_at_unix_ms` and keeps the later state.
    pub fn open(&self, sealed: &[u8]) -> Result<OpenedCard, CryptoError> {
        if sealed.len() != SEALED_CARD_FULL_LEN && sealed.len() != SEALED_CARD_SHORT_LEN {
            return Err(CryptoError::Envelope("a sealed state has another length"));
        }
        if sealed[0] != SEALED_CARD_VERSION {
            return Err(CryptoError::Envelope("unsupported version"));
        }
        let step = u32::from_be_bytes(sealed[1..NONCE_AT].try_into().expect("4 bytes"));
        let nonce: [u8; NONCE_LEN] = sealed[NONCE_AT..BODY_AT].try_into().expect("24 bytes");
        let key = self.chain.at(step)?.seal_key();
        let plaintext = XChaCha20Poly1305::new((&*key).into())
            .decrypt(&XNonce::from(nonce), Payload { msg: &sealed[BODY_AT..], aad: &self.associated_data(step) })
            .map_err(|_| CryptoError::Authentication)?;
        let (len, rest) = plaintext.split_at(2);
        let len = usize::from(u16::from_be_bytes(len.try_into().expect("split at 2")));
        let text = rest.get(..len).ok_or(CryptoError::Envelope("bad plaintext framing"))?;
        if rest[len..].iter().any(|byte| *byte != 0) {
            return Err(CryptoError::Envelope("bad plaintext framing"));
        }
        let state = serde_json::from_slice(text).map_err(|_| CryptoError::Envelope("not a state of the card"))?;
        Ok(OpenedCard { state, step, session_id: self.session_id })
    }
}

#[cfg(test)]
mod tests {
    use latch_proto::card::CardWork;

    use super::*;
    use crate::session::{Role, Session};

    const STEP: u32 = 7;

    fn key() -> CardKey {
        at(STEP)
    }

    /// The same first key, on its way since step 7.
    fn at(step: u32) -> CardKey {
        let first = CardKey::from_parts("wks_1", "dev_1", [0x5d; 16], STEP, [0x31; 32]);
        CardKey { chain: first.chain.at(step).unwrap(), ..first }
    }

    fn state(said_at_unix_ms: u64) -> CardState {
        CardState { said_at_unix_ms, work: CardWork::Running { running_count: 1, work_began_at_unix_ms: 1 } }
    }

    fn opened(state: CardState, step: u32) -> OpenedCard {
        OpenedCard { state, step, session_id: [0x5d; 16] }
    }

    fn session() -> Session {
        Session::from_chain_keys(Role::Phone, "wks_1", "dev_1", [0x5d; 16], [1; 32], [2; 32])
    }

    #[test]
    fn a_state_opens_in_both_forms_and_has_one_length() {
        let states =
            [state(5_000), CardState { said_at_unix_ms: u64::MAX, work: CardWork::Done { since_unix_ms: u64::MAX } }];
        for state in states {
            let sealed = key().seal(&state).unwrap();
            assert_eq!((sealed.full.len(), sealed.short.len()), (1197, 301));
            let opened = opened(state, STEP);
            assert_eq!(key().open(&sealed.full).unwrap(), opened);
            assert_eq!(key().open(&sealed.short).unwrap(), opened);
        }
        assert_ne!(key().seal(&state(1)).unwrap(), key().seal(&state(1)).unwrap(), "a new nonce each time");
    }

    #[test]
    fn a_changed_or_foreign_state_does_not_open() {
        let sealed = key().seal(&state(5_000)).unwrap().short;
        // The last byte of the step makes it a later one, which is derived.
        for at in [4, NONCE_AT, BODY_AT, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[at] ^= 8;
            assert_eq!(key().open(&changed), Err(CryptoError::Authentication), "byte {at}");
        }
        for other in [
            CardKey::from_parts("wks_2", "dev_1", [0x5d; 16], STEP, [0x31; 32]),
            CardKey::from_parts("wks_1", "dev_2", [0x5d; 16], STEP, [0x31; 32]),
            CardKey::from_parts("wks_1", "dev_1", [0x5e; 16], STEP, [0x31; 32]),
            CardKey::from_parts("wks_1", "dev_1", [0x5d; 16], STEP, [0x32; 32]),
        ] {
            assert_eq!(other.open(&sealed), Err(CryptoError::Authentication), "{other:?}");
        }
        let mut version = sealed.clone();
        version[0] = 2;
        assert!(key().open(&version).is_err());
        assert!(key().open(&sealed[..sealed.len() - 1]).is_err());
        assert!(key().open(&[]).is_err());
    }

    /// What the chain is for. Whoever takes the key of step n has the states
    /// of n and all that follow, and none from before.
    #[test]
    fn a_stolen_key_opens_nothing_of_an_earlier_step() {
        let sealed = |step| at(step).seal(&state(5_000)).unwrap().full;
        let stolen = CardKey::from_bytes(&at(STEP + 3).to_bytes()).unwrap();
        for step in [STEP + 3, STEP + 4, STEP + 300] {
            assert_eq!(stolen.open(&sealed(step)).unwrap().step(), step);
        }
        for step in [STEP, STEP + 2] {
            assert_eq!(stolen.open(&sealed(step)), Err(CryptoError::TooOld(step.into())));
            // The refusal is not only a comparison of numbers. The thief
            // writes any step on the key, or on the state, and has nothing.
            let renamed = CardKey::from_parts("wks_1", "dev_1", [0x5d; 16], step, stolen.chain.key);
            assert_eq!(renamed.open(&sealed(step)), Err(CryptoError::Authentication));
            let mut moved = sealed(step);
            moved[1..NONCE_AT].copy_from_slice(&(STEP + 3).to_be_bytes());
            assert_eq!(stolen.open(&moved), Err(CryptoError::Authentication));
        }
        // The key that seals leads to neither, and the three differ.
        let chain = key().chain;
        let keys = [chain.key, *chain.seal_key(), chain.next().unwrap().key, *chain.next().unwrap().seal_key()];
        for (index, key) in keys.iter().enumerate() {
            assert!(!keys[..index].contains(key));
        }
    }

    #[test]
    fn a_phone_follows_up_to_the_limit_and_not_past_it() {
        let last = STEP + CARD_STEPS_AHEAD_MAX;
        let sealed = |step: u32| {
            let chain = at(last).chain;
            let chain = if step > last { chain.next().unwrap() } else { chain };
            CardKey { chain, ..key() }.seal(&state(5_000)).unwrap().short
        };
        assert_eq!(key().open(&sealed(last)), Ok(opened(state(5_000), last)));
        assert_eq!(key().open(&sealed(last + 1)), Err(CryptoError::TooFarAhead));
        // One that has followed in the meantime opens it.
        assert_eq!(at(STEP + 1).open(&sealed(last + 1)).unwrap().step(), last + 1);
        // The numbers end, and do not begin again.
        let end = CardKey::from_parts("wks_1", "dev_1", [0x5d; 16], u32::MAX, [0x31; 32]);
        assert!(end.chain.next().is_none());
        assert_eq!(end.open(&end.seal(&state(1)).unwrap().full).unwrap().step(), u32::MAX);
        assert_eq!(end.open(&key().seal(&state(1)).unwrap().full), Err(CryptoError::TooOld(STEP.into())));
    }

    #[test]
    fn a_session_moves_its_key_forward_and_never_back() {
        let mut workstation = session().with_card_key([0x31; 32]);
        let before = workstation.card_key().unwrap();
        assert!(workstation.step_card_key());
        let sealed = workstation.card_key().unwrap().seal(&state(5_000)).unwrap().full;
        assert!(before.step() == 0 && workstation.card_key().unwrap().step() == 1);

        let mut phone = session().with_card_key([0x31; 32]);
        let first = phone.card_key().unwrap().open(&sealed).unwrap();
        assert_eq!(phone.card_key().unwrap().step(), 0, "opening changes nothing");
        assert_eq!(phone.follow_card_key(&first), Ok(true));
        assert_eq!(phone.card_key().unwrap().to_bytes(), workstation.card_key().unwrap().to_bytes());
        // Again, back, and too far: nothing changes. The old key is in
        // nothing that is stored.
        let stored = phone.to_bytes();
        let at_step = |step| opened(state(1), step);
        assert_eq!(phone.follow_card_key(&at_step(1)), Ok(false));
        assert_eq!(phone.follow_card_key(&at_step(0)), Ok(false));
        assert_eq!(phone.follow_card_key(&at_step(2 + CARD_STEPS_AHEAD_MAX)), Err(CryptoError::TooFarAhead));
        let foreign = OpenedCard { session_id: [0x5e; 16], ..at_step(5) };
        assert_eq!(phone.follow_card_key(&foreign), Err(CryptoError::WrongSession));
        assert_eq!(phone.to_bytes(), stored);
        let old = latch_proto::encoding::b64_encode(&before.chain.key);
        assert!(!String::from_utf8(stored).unwrap().contains(&old));

        // At the last number a workstation stays where it is.
        let end = serde_json::to_vec(&{
            let mut stored: serde_json::Value = serde_json::from_slice(&workstation.to_bytes()).unwrap();
            stored["card_chain"]["step"] = u32::MAX.into();
            stored
        });
        let mut end = Session::from_bytes(&end.unwrap()).unwrap();
        assert!(!end.step_card_key() && end.card_key().unwrap().step() == u32::MAX);
        // And a pairing without a key has none afterwards.
        let mut without = session();
        assert!(!without.step_card_key() && without.follow_card_key(&first) == Ok(false));
        assert!(without.card_key().is_none());
    }

    /// The copy for the code that draws, as the app writes it: whatever lies
    /// there, a crash included, the next look at it leaves the right one.
    #[test]
    fn a_stored_copy_is_replaced_by_a_later_one_only() {
        let (old, new) = (at(STEP).to_bytes(), at(STEP + 1));
        assert!(new.replaces(None) && new.replaces(Some(b"half a fi")));
        assert!(new.replaces(Some(&old)));
        assert!(!new.replaces(Some(&new.to_bytes())));
        assert!(!at(STEP).replaces(Some(&new.to_bytes())), "it never goes back");
        for other in [
            CardKey::from_parts("wks_1", "dev_1", [0x5e; 16], 900, [0x31; 32]),
            CardKey::from_parts("wks_1", "dev_2", [0x5d; 16], 900, [0x31; 32]),
        ] {
            assert!(new.replaces(Some(&other.to_bytes())), "paired again: {other:?}");
        }
    }

    /// A copy that opens nothing must not stay for ever because it says that it
    /// is further on.
    #[test]
    fn a_copy_that_holds_a_wrong_key_is_replaced() {
        let ours = at(STEP + 1);
        let damaged = |step: u32| {
            let key = CardKey::from_parts("wks_1", "dev_1", [0x5d; 16], step, [0x77; 32]);
            key.to_bytes()
        };
        for step in
            [STEP, STEP + 1, STEP + 2, STEP + 1 + CARD_STEPS_AHEAD_MAX, STEP + 2 + CARD_STEPS_AHEAD_MAX, u32::MAX]
        {
            assert!(ours.replaces(Some(&damaged(step))), "step {step}");
        }
        // The right one is as far as a phone can follow, and stays.
        assert!(!ours.replaces(Some(&at(STEP + 2).to_bytes())));
        let far = CardKey { chain: ours.chain.at(STEP + 1 + CARD_STEPS_AHEAD_MAX).unwrap(), ..ours.clone() };
        assert!(!ours.replaces(Some(&far.to_bytes())));
    }

    #[test]
    fn a_plaintext_has_one_form() {
        let text = serde_json::to_vec(&state(5_000)).unwrap();
        assert!(key().open(&key().seal_text(&text, 256, [1; 24]).unwrap()).is_ok());
        assert_eq!(key().seal_text(&[b' '; 255], 256, [1; 24]), Err(CryptoError::TooLarge));
        // Something behind the text, and no state at all.
        let raw = |plaintext: Vec<u8>| key().seal_framed(&plaintext, [1; 24]);
        let mut plaintext = [&(text.len() as u16).to_be_bytes()[..], &text].concat();
        plaintext.resize(256, 0);
        assert!(key().open(&raw(plaintext.clone())).is_ok());
        plaintext[255] = 1;
        assert!(key().open(&raw(plaintext.clone())).is_err());
        plaintext[..2].copy_from_slice(&[0xff, 0xff]);
        assert!(key().open(&raw(plaintext)).is_err());
        assert!(key().open(&raw(vec![0; 256])).is_err());
    }

    #[test]
    fn a_key_is_stored_and_never_printed() {
        let key = key();
        let sealed = key.seal(&state(5_000)).unwrap();
        let bytes = key.to_bytes();
        assert_eq!(CardKey::from_bytes(&bytes).unwrap().open(&sealed.full).unwrap().state, state(5_000));
        let other = String::from_utf8(bytes).unwrap().replace(r#""state_version":1"#, r#""state_version":2"#);
        assert_eq!(CardKey::from_bytes(other.as_bytes()).unwrap_err(), CryptoError::State);
        assert_eq!(CardKey::from_bytes(b"{}").unwrap_err(), CryptoError::State);
        for text in [format!("{key:?}"), format!("{key:#?}")] {
            assert!(!text.contains("3131") && !text.contains("49, 49"), "{text}");
        }
    }
}
