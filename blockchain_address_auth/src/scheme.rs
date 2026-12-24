//! Signature schemes, named by 16-bit identifiers.

use std::fmt;

use crate::error::{Error, VerifyError};

/// A signature scheme: one this crate implements, or one registered from outside it.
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
    /// A test-only scheme implemented outside this crate (`RegisteredScheme`, under the
    /// `test-support` feature), and known only to the [`Schemes`](crate::Schemes) it was
    /// registered with. [`SigScheme::from_id`] doesn't return it, and without `test-support` no key
    /// or signature can be built for it.
    Registered {
        /// The scheme's identifier.
        id: u16,
        /// The scheme's name.
        name: &'static str,
    },
}

impl SigScheme {
    /// Every scheme this crate implements, in identifier order.
    pub const ALL: [SigScheme; 2] = [SigScheme::EcdsaP256Sha256, SigScheme::Ed25519];

    /// The scheme's 16-bit identifier.
    pub const fn id(self) -> u16 {
        match self {
            SigScheme::Ed25519 => 0x0807,
            SigScheme::EcdsaP256Sha256 => 0x0403,
            SigScheme::Registered { id, .. } => id,
        }
    }

    /// The scheme this crate implements for identifier `id`, or [`Error::UnknownScheme`]. A
    /// registered scheme is found through its [`Schemes`](crate::Schemes) instead.
    pub fn from_id(id: u16) -> Result<Self, Error> {
        match id {
            0x0807 => Ok(SigScheme::Ed25519),
            0x0403 => Ok(SigScheme::EcdsaP256Sha256),
            other => Err(Error::UnknownScheme(other)),
        }
    }

    /// The scheme's name, as in the TLS SignatureScheme registry for the schemes this crate
    /// implements.
    pub const fn name(self) -> &'static str {
        match self {
            SigScheme::Ed25519 => "ed25519",
            SigScheme::EcdsaP256Sha256 => "ecdsa_secp256r1_sha256",
            SigScheme::Registered { name, .. } => name,
        }
    }

    /// The length of a signature in this scheme's encoding, in bytes. `0` for a registered scheme,
    /// which checks its own encoding.
    pub const fn signature_len(self) -> usize {
        match self {
            SigScheme::Ed25519 => 64,
            SigScheme::EcdsaP256Sha256 => 64,
            SigScheme::Registered { .. } => 0,
        }
    }
}

impl fmt::Display for SigScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (0x{:04x})", self.name(), self.id())
    }
}

/// A signature scheme implemented outside this crate, for tests only (public under the
/// `test-support` feature): a test adds a dummy scheme to show that code reading keys and
/// signatures through [`Schemes`](crate::Schemes) handles a new scheme with no other change.
/// Register it with `Schemes::with`; the keys and signatures that registry builds then verify
/// through it everywhere a [`TypedPublicKey`](crate::TypedPublicKey) does,
/// [`verify_for_address`](crate::verify_for_address) included.
///
/// A production scheme belongs in this crate, as a [`SigScheme`] variant, so every verifier
/// (Bingle, Sidewinder, the relays) knows it.
#[cfg_attr(feature = "test-support", visibility::make(pub))]
pub(crate) trait RegisteredScheme: Send + Sync + fmt::Debug {
    /// The scheme's identifier and name, as [`SigScheme::Registered`]. The identifier must not be
    /// one this crate implements.
    fn scheme(&self) -> SigScheme;

    /// Checks an encoded public key and returns its canonical encoding, so two equal keys compare
    /// equal however they arrived. Refuses an invalid key with [`Error::InvalidKey`].
    fn canonical_key(&self, bytes: &[u8]) -> Result<Vec<u8>, Error>;

    /// Checks a signature's encoding (for example its length). Refuses it with
    /// [`Error::InvalidSignature`].
    fn check_signature(&self, bytes: &[u8]) -> Result<(), Error>;

    /// Checks `signature` over `message` with the canonical key `key`.
    fn verify(&self, key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), VerifyError>;
}
