//! What can go wrong parsing keys, signatures and addresses, and verifying a signature for an
//! address.

use std::fmt;

use crate::authority::DenyReason;
use crate::scheme::SigScheme;

/// A key, signature or address couldn't be parsed or built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The scheme identifier isn't one this version knows.
    UnknownScheme(u16),
    /// The bytes aren't a valid public key for the scheme.
    InvalidKey {
        /// The scheme the key was for.
        scheme: SigScheme,
        /// Why it was refused.
        reason: &'static str,
    },
    /// The bytes aren't a validly encoded signature for the scheme.
    InvalidSignature {
        /// The scheme the signature was for.
        scheme: SigScheme,
        /// Why it was refused.
        reason: &'static str,
    },
    /// The binary form ended early.
    Truncated,
    /// The binary form had bytes left over after the value.
    TrailingBytes,
    /// The string isn't an Algorand address.
    InvalidAddress(&'static str),
    /// The multisig account isn't valid.
    InvalidMultisig(&'static str),
    /// The serde form isn't valid base64.
    #[cfg(feature = "serde")]
    InvalidBase64,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownScheme(id) => write!(f, "unknown signature scheme 0x{id:04x}"),
            Error::InvalidKey { scheme, reason } => {
                write!(f, "invalid {scheme} public key: {reason}")
            }
            Error::InvalidSignature { scheme, reason } => {
                write!(f, "invalid {scheme} signature: {reason}")
            }
            Error::Truncated => write!(f, "the value ends early"),
            Error::TrailingBytes => write!(f, "unexpected bytes after the value"),
            Error::InvalidAddress(reason) => write!(f, "invalid Algorand address: {reason}"),
            Error::InvalidMultisig(reason) => write!(f, "invalid multisig account: {reason}"),
            #[cfg(feature = "serde")]
            Error::InvalidBase64 => write!(f, "invalid base64"),
        }
    }
}

impl std::error::Error for Error {}

/// Why a signature wasn't accepted as made for an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The signature's scheme isn't the signer key's scheme.
    SchemeMismatch {
        /// The signer key's scheme.
        key: SigScheme,
        /// The signature's scheme.
        signature: SigScheme,
    },
    /// The signature doesn't verify under the signer's key.
    BadSignature,
    /// The signature verifies, but the authority doesn't accept the key for the address.
    NotAuthorised(DenyReason),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::SchemeMismatch { key, signature } => {
                write!(
                    f,
                    "a {signature} signature can't be checked with a {key} key"
                )
            }
            VerifyError::BadSignature => write!(f, "the signature doesn't verify"),
            VerifyError::NotAuthorised(reason) => {
                write!(f, "the key may not sign for the address: {reason}")
            }
        }
    }
}

impl std::error::Error for VerifyError {}
