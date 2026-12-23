//! Typed signatures: length checks, DER conversion and the binary and serde forms.

use blockchain_address_auth::{Error, SigScheme, TypedSignature};

use crate::support_keys::{ed25519_sign, p256_sign_der};

#[test]
fn wrong_length_is_refused() {
    assert!(matches!(
        TypedSignature::new(SigScheme::Ed25519, &[0; 63]),
        Err(Error::InvalidSignature { .. })
    ));
    assert!(matches!(
        TypedSignature::new(SigScheme::EcdsaP256Sha256, &[0; 65]),
        Err(Error::InvalidSignature { .. })
    ));
}

#[test]
fn p256_der_is_held_in_the_fixed_form() {
    let signature = TypedSignature::p256_der(&p256_sign_der(1, b"m")).unwrap();
    assert_eq!(signature.scheme(), SigScheme::EcdsaP256Sha256);
    assert_eq!(signature.as_bytes().len(), 64);
    assert!(TypedSignature::p256_der(&[0x30, 0x01, 0x00]).is_err());
}

#[test]
fn binary_and_serde_forms_round_trip() {
    for signature in [
        ed25519_sign(1, b"m"),
        TypedSignature::p256_der(&p256_sign_der(2, b"m")).unwrap(),
    ] {
        assert_eq!(
            TypedSignature::from_bytes(&signature.to_bytes()),
            Ok(signature.clone())
        );
        let json = serde_json::to_string(&signature).unwrap();
        assert_eq!(
            serde_json::from_str::<TypedSignature>(&json).unwrap(),
            signature
        );
    }
}
