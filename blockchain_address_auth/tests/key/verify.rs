//! Signature verification under each scheme.

use blockchain_address_auth::{TypedSignature, VerifyError};
use ed25519_dalek::Verifier as _;

use crate::support_keys::{ed25519_key, ed25519_sign, ed25519_signing, p256_key, p256_sign_der};

#[test]
fn ed25519_verifies_exactly_as_ed25519_dalek_does() {
    let message = b"the canonical fields";
    let signature = ed25519_sign(1, message);
    let direct = ed25519_signing(1).verifying_key().verify(
        message,
        &ed25519_dalek::Signature::from_slice(signature.as_bytes()).unwrap(),
    );
    assert!(direct.is_ok());
    assert_eq!(ed25519_key(1).verify(message, &signature), Ok(()));
    assert_eq!(
        ed25519_key(1).verify(b"other fields", &signature),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(
        ed25519_key(2).verify(message, &signature),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn p256_verifies_a_platform_der_signature() {
    let message = b"a device-signed message";
    let signature = TypedSignature::p256_der(&p256_sign_der(3, message)).unwrap();
    assert_eq!(p256_key(3).verify(message, &signature), Ok(()));
    assert_eq!(
        p256_key(4).verify(message, &signature),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn a_signature_of_another_scheme_is_a_mismatch() {
    let signature = ed25519_sign(1, b"m");
    assert!(matches!(
        p256_key(1).verify(b"m", &signature),
        Err(VerifyError::SchemeMismatch { .. })
    ));
}
