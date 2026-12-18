//! The error of every crate call.

use std::fmt;

/// An error of the VSS client. No variant holds a key, a token or a payload.
#[derive(Debug)]
pub enum Error {
    /// The stored version is not the expected one.
    Conflict { details: String },
    /// The server refused the authorization.
    Auth { details: String },
    /// The server refused the request, or the crate refused it before sending.
    InvalidRequest { details: String },
    /// The server reported an internal error.
    Server { details: String },
    /// A body that does not decode, an unknown code or a malformed reply.
    InvalidResponse { status: u16, details: String },
    /// A transport failure or a timeout.
    Network { details: String },
    /// The own error of a [`crate::KvStore`], unchanged.
    Store(Box<dyn std::error::Error>),
    /// A value, a response or a list over its limit.
    TooLarge { details: String },
    /// A blob that is not valid.
    InvalidBlob,
    /// A blob version that the crate does not know.
    UnsupportedVersion { version: u8 },
    /// The blob carries another fingerprint.
    FingerprintMismatch,
    /// The AEAD refused the blob.
    Decryption,
    /// The random source failed.
    Rng { details: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict { details } => write!(f, "version conflict: {details}"),
            Self::Auth { details } => write!(f, "auth error: {details}"),
            Self::InvalidRequest { details } => write!(f, "Invalid request: {details}"),
            Self::Server { details } => write!(f, "Server error: {details}"),
            Self::InvalidResponse { details, .. } => f.write_str(details),
            Self::Network { details } => f.write_str(details),
            Self::Store(e) => write!(f, "{e}"),
            Self::TooLarge { details } => f.write_str(details),
            Self::InvalidBlob => f.write_str("invalid backup"),
            Self::UnsupportedVersion { version } => {
                write!(f, "unsupported backup version {version}")
            }
            Self::FingerprintMismatch => f.write_str("fingerprint mismatch"),
            Self::Decryption => {
                f.write_str("Decryption failed: wrong encryption key or corrupted data")
            }
            Self::Rng { details } => write!(f, "RNG unavailable: {details}"),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// The code of the C library and the JS addon: 2 conflict, 3 auth, 4 network, 5 invalid
    /// backup, 6 other.
    pub fn code(&self) -> i32 {
        match self {
            Error::Conflict { .. } => 2,
            Error::Auth { .. } => 3,
            Error::InvalidResponse {
                status: 401 | 403, ..
            } => 3,
            Error::Network { .. } => 4,
            Error::InvalidBlob
            | Error::UnsupportedVersion { .. }
            | Error::FingerprintMismatch
            | Error::Decryption => 5,
            _ => 6,
        }
    }
}
