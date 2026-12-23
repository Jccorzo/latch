//! Checks on a command from a phone.

use latch_proto::command::{Command, CommandRefusal, SignedCommand, MAX_COMMAND_LIFETIME_MS, MAX_COMMAND_NAME_BYTES};
use latch_proto::decision::{SignatureAlg, UserPresence};
use latch_proto::ids::is_valid_id;
use latch_proto::phone::MAX_CLOCK_SKEW_MS;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};

/// Verifies the ES256 signature on a command against a device's decision
/// key, a 65-byte SEC1 point.
pub fn verify_signature(signed: &SignedCommand, decision_key: &[u8]) -> Result<(), crate::CryptoError> {
    let SignatureAlg::Es256 = signed.signature.alg;
    let key = VerifyingKey::from_sec1_bytes(decision_key).map_err(|_| crate::CryptoError::Key)?;
    let signature = DerSignature::from_bytes(&signed.signature.sig).map_err(|_| crate::CryptoError::Signature)?;
    key.verify(&signed.command.signing_input(), &signature).map_err(|_| crate::CryptoError::Signature)
}

fn check_target(command: &Command, workstation_id: &str, device_id: &str) -> Result<(), CommandRefusal> {
    if command.workstation_id != workstation_id || command.device_id != device_id {
        return Err(CommandRefusal::WrongTarget);
    }
    Ok(())
}

/// Every check of [`check`] except the signature, in the same order.
///
/// A phone runs this before it asks its hardware to sign. A workstation uses
/// [`check`], never this alone: without the signature nothing here says who
/// gave the command.
pub fn check_unsigned(
    command: &Command,
    workstation_id: &str,
    device_id: &str,
    now_unix_ms: u64,
) -> Result<(), CommandRefusal> {
    check_target(command, workstation_id, device_id)?;
    if now_unix_ms > command.counts_until_unix_ms() {
        return Err(CommandRefusal::Expired);
    }
    if command.issued_at_unix_ms > now_unix_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(CommandRefusal::IssuedInFuture);
    }
    let life = command.expires_at_unix_ms.checked_sub(command.issued_at_unix_ms);
    if !life.is_some_and(|life| life > 0 && life <= MAX_COMMAND_LIFETIME_MS) {
        return Err(CommandRefusal::InvalidLifetime);
    }
    // Stopping an agent releases nothing, so an unlocked device is enough
    // for every command there is.
    if command.user_presence < UserPresence::DeviceUnlocked {
        return Err(CommandRefusal::PresenceRequired);
    }
    let named = |name: &str| !name.is_empty() && name.len() <= MAX_COMMAND_NAME_BYTES;
    if command.nonce.len() < 16
        || !is_valid_id(&command.command_id)
        || !named(&command.harness)
        || !named(&command.session_id)
    {
        return Err(CommandRefusal::Incomplete);
    }
    Ok(())
}

/// Checks a command that a device sent.
///
/// `device_id` is the device whose session opened the envelope, and
/// `decision_key` is the key that device registered at pairing. A command is
/// accepted only if every check passes:
///
/// 1. it names this workstation and the device it came from;
/// 2. its signature verifies against that device's decision key;
/// 3. its time is not over, with an allowance of five minutes for clocks
///    that differ (`latch_proto::phone::MAX_CLOCK_SKEW_MS`);
/// 4. it was not given in the future, with the same allowance;
/// 5. it ends after it begins, and lives at most
///    `latch_proto::command::MAX_COMMAND_LIFETIME_MS`;
/// 6. its `user_presence` is at least `device_unlocked`;
/// 7. its nonce has 16 bytes or more, its identifier is valid, and it names
///    a harness and a session.
///
/// The caller is responsible for one further check, which needs state this
/// function does not have: a command whose `command_id` was carried out
/// before is not carried out again.
pub fn check(
    signed: &SignedCommand,
    workstation_id: &str,
    device_id: &str,
    decision_key: &[u8],
    now_unix_ms: u64,
) -> Result<(), CommandRefusal> {
    check_target(&signed.command, workstation_id, device_id)?;
    verify_signature(signed, decision_key).map_err(|_| CommandRefusal::BadSignature)?;
    check_unsigned(&signed.command, workstation_id, device_id, now_unix_ms)
}

#[cfg(feature = "software-signer")]
impl crate::decision::SoftwareDecisionKey {
    /// Signs a command, as a phone's keystore does.
    pub fn sign_command(&self, command: Command) -> SignedCommand {
        let sig = self.sign_bytes(&command.signing_input());
        SignedCommand {
            command,
            signature: latch_proto::decision::DecisionSignature { alg: SignatureAlg::Es256, sig },
        }
    }
}

#[cfg(all(test, feature = "software-signer"))]
mod tests {
    use latch_proto::command::CommandKind;

    use super::*;
    use crate::decision::SoftwareDecisionKey;

    const NOW: u64 = 1_800_000_000_000;

    fn command() -> Command {
        Command {
            command_id: "cmd_1".into(),
            workstation_id: "wks_1".into(),
            device_id: "dev_1".into(),
            command: CommandKind::Stop,
            harness: "claude-code".into(),
            session_id: "s1".into(),
            issued_at_unix_ms: NOW,
            expires_at_unix_ms: NOW + MAX_COMMAND_LIFETIME_MS,
            nonce: vec![7; 16],
            user_presence: UserPresence::DeviceUnlocked,
        }
    }

    fn at(command: Command, now: u64) -> Result<(), CommandRefusal> {
        let key = SoftwareDecisionKey::generate();
        let signed = key.sign_command(command.clone());
        let full = check(&signed, "wks_1", "dev_1", &key.public_sec1(), now);
        assert_eq!(full, check_unsigned(&command, "wks_1", "dev_1", now), "both checks give the same answer");
        full
    }

    #[test]
    fn a_stop_counts_for_its_life_and_the_allowance_for_the_clocks() {
        let life = MAX_COMMAND_LIFETIME_MS;
        assert_eq!(at(command(), NOW), Ok(()));
        // The phone's clock is ahead by the allowance, and no more.
        assert_eq!(at(command(), NOW - MAX_CLOCK_SKEW_MS), Ok(()));
        assert_eq!(at(command(), NOW - MAX_CLOCK_SKEW_MS - 1), Err(CommandRefusal::IssuedInFuture));
        // The phone's clock is behind by the allowance, and no more.
        assert_eq!(at(command(), NOW + life + MAX_CLOCK_SKEW_MS), Ok(()));
        assert_eq!(at(command(), NOW + life + MAX_CLOCK_SKEW_MS + 1), Err(CommandRefusal::Expired));
        // A phone cannot ask for a longer life, or for none.
        let long = Command { expires_at_unix_ms: NOW + life + 1, ..command() };
        assert_eq!(at(long, NOW), Err(CommandRefusal::InvalidLifetime));
        for expires_at_unix_ms in [NOW, NOW - 1] {
            assert_eq!(at(Command { expires_at_unix_ms, ..command() }, NOW), Err(CommandRefusal::InvalidLifetime));
        }
    }

    #[test]
    fn a_stop_needs_an_unlocked_phone_and_nothing_more() {
        for (user_presence, answer) in [
            (UserPresence::None, Err(CommandRefusal::PresenceRequired)),
            (UserPresence::DeviceUnlocked, Ok(())),
            (UserPresence::Biometric, Ok(())),
        ] {
            assert_eq!(at(Command { user_presence, ..command() }, NOW), answer);
        }
    }

    #[test]
    fn a_stop_that_names_nothing_or_too_much_is_refused() {
        let long = "x".repeat(MAX_COMMAND_NAME_BYTES + 1);
        let bad = [
            Command { harness: String::new(), ..command() },
            Command { harness: long.clone(), ..command() },
            Command { session_id: String::new(), ..command() },
            Command { session_id: long, ..command() },
            Command { command_id: "a/b".into(), ..command() },
            Command { command_id: String::new(), ..command() },
            Command { nonce: vec![7; 15], ..command() },
        ];
        for command in bad {
            assert_eq!(at(command.clone(), NOW), Err(CommandRefusal::Incomplete), "{command:?}");
        }
    }

    #[test]
    fn only_the_paired_device_can_give_a_command() {
        let key = SoftwareDecisionKey::generate();
        let other = SoftwareDecisionKey::generate();
        let signed = key.sign_command(command());
        let answer = |signed: &SignedCommand, wks: &str, dev: &str, key: &SoftwareDecisionKey| {
            check(signed, wks, dev, &key.public_sec1(), NOW)
        };
        assert_eq!(answer(&signed, "wks_1", "dev_1", &key), Ok(()));
        assert_eq!(answer(&signed, "wks_1", "dev_1", &other), Err(CommandRefusal::BadSignature));
        assert_eq!(answer(&signed, "wks_2", "dev_1", &key), Err(CommandRefusal::WrongTarget));
        assert_eq!(answer(&signed, "wks_1", "dev_2", &key), Err(CommandRefusal::WrongTarget));
        // Changed after it was signed: another session is not stopped.
        let mut changed = signed.clone();
        changed.command.session_id = "s2".into();
        assert_eq!(answer(&changed, "wks_1", "dev_1", &key), Err(CommandRefusal::BadSignature));
        // A stored key that is no key verifies nothing.
        assert_eq!(check(&signed, "wks_1", "dev_1", &[4; 65], NOW), Err(CommandRefusal::BadSignature));
    }
}
