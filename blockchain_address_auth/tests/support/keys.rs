//! Deterministic test keys and signing helpers.

use blockchain_address_auth::{AlgorandAddress, TypedPublicKey, TypedSignature};
use ed25519_dalek::Signer as _;

/// An Ed25519 signing key from a one-byte seed pattern.
pub fn ed25519_signing(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

/// The typed public key of [`ed25519_signing`]`(seed)`.
pub fn ed25519_key(seed: u8) -> TypedPublicKey {
    TypedPublicKey::ed25519(ed25519_signing(seed).verifying_key().to_bytes()).unwrap()
}

/// The Algorand address of [`ed25519_signing`]`(seed)`.
pub fn ed25519_address(seed: u8) -> AlgorandAddress {
    AlgorandAddress::from_bytes(ed25519_signing(seed).verifying_key().to_bytes())
}

/// An Ed25519 signature over `message` by [`ed25519_signing`]`(seed)`.
pub fn ed25519_sign(seed: u8, message: &[u8]) -> TypedSignature {
    TypedSignature::ed25519(ed25519_signing(seed).sign(message).to_bytes())
}

/// A P-256 signing key from a one-byte seed pattern.
pub fn p256_signing(seed: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).unwrap()
}

/// The typed public key of [`p256_signing`]`(seed)`.
pub fn p256_key(seed: u8) -> TypedPublicKey {
    TypedPublicKey::p256_sec1(
        p256_signing(seed)
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes(),
    )
    .unwrap()
}

/// A P-256 signature over `message` by [`p256_signing`]`(seed)`, in its DER form, as platform
/// keystores return it.
pub fn p256_sign_der(seed: u8, message: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::Signer as _;
    let signature: p256::ecdsa::Signature = p256_signing(seed).sign(message);
    signature.to_der().as_bytes().to_vec()
}
