//! Signature schemes, named by 16-bit identifiers.

use std::fmt;

use crate::error::Error;

/// A signature scheme this crate can verify.
///
/// The identifier is the IANA TLS SignatureScheme codepoint where one exists, so the numbers mean
/// the same as they do in TLS. A scheme with no codepoint gets a documented private-use value when
/// it is added. Each scheme fixes its hash, so there is no separate hash identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigScheme {
    /// Ed25519 (RFC 8032), TLS codepoint `0x0807`. 32-byte public keys and 64-byte signatures.
    Ed25519,
    /// ECDSA over P-256 with SHA-256 (`ecdsa_secp256r1_sha256`), TLS codepoint `0x0403`. Public
    /// keys are SEC1 points, held compressed (33 bytes); signatures are the fixed 64-byte `r || s`
    /// form. The message is hashed with SHA-256 as part of verification.
    EcdsaP256Sha256,
}

impl SigScheme {
    /// Every scheme this version knows, in identifier order.
    pub const ALL: [SigScheme; 2] = [SigScheme::EcdsaP256Sha256, SigScheme::Ed25519];

    /// The scheme's 16-bit identifier.
    pub const fn id(self) -> u16 {
        match self {
            SigScheme::Ed25519 => 0x0807,
            SigScheme::EcdsaP256Sha256 => 0x0403,
        }
    }

    /// The scheme for identifier `id`, or [`Error::UnknownScheme`] if this version doesn't know it.
    pub fn from_id(id: u16) -> Result<Self, Error> {
        match id {
            0x0807 => Ok(SigScheme::Ed25519),
            0x0403 => Ok(SigScheme::EcdsaP256Sha256),
            other => Err(Error::UnknownScheme(other)),
        }
    }

    /// The scheme's name, as in the TLS SignatureScheme registry.
    pub const fn name(self) -> &'static str {
        match self {
            SigScheme::Ed25519 => "ed25519",
            SigScheme::EcdsaP256Sha256 => "ecdsa_secp256r1_sha256",
        }
    }

    /// The length of a signature in this scheme's encoding, in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            SigScheme::Ed25519 => 64,
            SigScheme::EcdsaP256Sha256 => 64,
        }
    }
}

impl fmt::Display for SigScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (0x{:04x})", self.name(), self.id())
    }
}
