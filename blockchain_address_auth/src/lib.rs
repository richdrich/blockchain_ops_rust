//! Was this signed for this address, by a key the address authorises?
//!
//! An Algorand address is the 32-byte Ed25519 public key of the account that created it, so the
//! simplest check, and the one most code makes, treats the address as the key. That stops being
//! true when:
//!
//! - the address is **rekeyed**: Algorand then records an authorised address (`auth-addr`), whose
//!   key, or a multisig or logic signature behind it, signs instead, and the original key no longer
//!   counts;
//! - an **application** authorises other keys for the address, for example a device key listed
//!   against it on chain;
//! - the signer uses **another scheme**: ECDSA P-256 from platform hardware, or later a
//!   post-quantum scheme.
//!
//! This crate makes the check in two steps:
//!
//! 1. the signature is verified with the signer's key under the scheme both name
//!    ([`TypedPublicKey::verify`]); an unknown scheme is an error, never a guess;
//! 2. an [`AddressAuthority`] decides whether that key may sign for the address. The rules
//!    provided read a cached snapshot of each address's rekey state ([`AuthStates`]):
//!    [`AuthAddr`] accepts the rekeyed signer or a member of a 1-of-N multisig, and [`OwnKey`]
//!    accepts the address's own key only while it isn't rekeyed. Applications add their own rules
//!    in front with [`Authorities`].
//!
//! [`verify_for_address`] does both. Nothing here reads the chain: the caller keeps the snapshots
//! current (`algo_ops` can read one), so the check is pure in-memory work.
//!
//! Modules:
//!
//! - [`scheme`] has the signature schemes and their identifiers, and, under the test-only
//!   `test-support` feature, `RegisteredScheme`, for a dummy scheme a test adds from outside.
//! - [`schemes`] has [`Schemes`], the schemes a reader accepts: this crate's, plus registered ones
//!   in tests.
//! - [`key`] and [`signature`] have typed public keys and signatures, with a binary form
//!   (`scheme | length | bytes`) and, with the `serde` feature, a base64 serde form.
//! - [`address`] has Algorand addresses and multisig accounts.
//! - [`authority`] has snapshots, rules and their composition.
//! - [`verify`] has [`verify_for_address`].

#![warn(missing_docs)]

pub mod address;
pub mod authority;
pub mod error;
pub mod key;
pub mod scheme;
pub mod schemes;
pub mod signature;
pub mod verify;

mod wire;

pub use address::{AlgorandAddress, AlgorandMultisigAccount};
pub use authority::{
    AddressAuthority, AuthAddr, AuthRule, AuthSnapshot, AuthState, AuthStates, Authorisation,
    Authorities, Clock, Decision, DenyReason, MemoryAuthStates, OwnKey,
};
pub use error::{Error, VerifyError};
pub use key::TypedPublicKey;
#[cfg(feature = "test-support")]
pub use scheme::RegisteredScheme;
pub use scheme::SigScheme;
pub use schemes::Schemes;
pub use signature::TypedSignature;
pub use verify::verify_for_address;
