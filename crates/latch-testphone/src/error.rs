use std::path::PathBuf;

use latch_crypto::CryptoError;
use latch_proto::ProtoError;

/// Anything that can go wrong on the phone side.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Proto(#[from] ProtoError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The relay could not be reached, or the connection failed.
    #[error("cannot reach the relay: {0}")]
    Network(String),
    /// The relay answered with a status other than 2xx.
    #[error("the relay answered {status}: {body}")]
    Relay { status: u16, body: String },
    /// The relay answered 2xx with a body that is not what the protocol says.
    #[error("the relay sent an unexpected response: {0}")]
    BadResponse(String),
    /// An identifier holds characters that cannot go in a URL path.
    #[error("{0:?} cannot be used in a request path")]
    BadId(String),
    /// A push for another device identifier: another pairing of this phone,
    /// whose session this state directory does not hold.
    #[error("the push is for {0:?}, which is not this pairing's device")]
    OtherDevice(String),
    /// An answer that a phone must not give on the card.
    #[error("the card does not take this answer; decide with the event itself")]
    NotOnTheCard,
    #[error("the downloaded blob does not match its hash")]
    BlobHash,
    /// The value handed over as the workstation's reveal is not the one
    /// the pairing link committed to. The pairing was abandoned: no code,
    /// and the keys and the session of this attempt were deleted.
    #[error(
        "the pairing was stopped: the value the relay passed on is not the one the workstation's link committed \
         to. Somebody may be interfering with this pairing. No code is shown; start again with a new link"
    )]
    RevealMismatch,
    /// The workstation sent no value in time, so there is no code to show.
    #[error("the workstation did not answer the pairing in time; no code can be shown. Start again with a new link")]
    NoReveal,
    #[error("no paired phone in {}", .0.display())]
    NoState(PathBuf),
    #[error("{} already holds a paired phone; use another directory or delete it", .0.display())]
    AlreadyPaired(PathBuf),
    #[error("{} is not empty and holds no test phone; use a directory of its own", .0.display())]
    ForeignDirectory(PathBuf),
    #[error("another process is using the test phone in {}", .0.display())]
    InUse(PathBuf),
    #[error("the saved state is damaged: {0}")]
    BadState(String),
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: std::io::Error },
}

impl Error {
    /// True when the same request may succeed later: the relay was not
    /// reached, or it answered that it is busy or broken.
    pub fn is_temporary(&self) -> bool {
        match self {
            Error::Network(_) => true,
            Error::Relay { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }
}

/// Result of a phone operation.
pub type Result<T> = std::result::Result<T, Error>;
