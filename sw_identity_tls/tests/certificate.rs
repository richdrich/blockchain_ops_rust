//! Minting identity certificates through a `Signer`.

use algo_ops::blockchain_address_auth::{SigScheme, TypedPublicKey, TypedSignature};
use algo_ops::{PassphraseSigner, Signer, TxnAuthorization};
use anyhow::Result;
use sw_identity_tls::{generate, generate_with_signer, verify_identity_cert};

use crate::support::{allow, identity};

#[test]
fn a_signer_mints_a_certificate_that_verifies_to_its_address() {
    let signer = PassphraseSigner::from_seed([21; 32]);
    let cert = generate_with_signer(&signer).expect("generate through a signer");
    assert_eq!(cert.address, signer.address().to_string());
    let allowed = allow([cert.address.clone()]);
    assert_eq!(
        verify_identity_cert(&cert.cert, &*allowed).expect("verifies"),
        cert.address
    );
}

#[test]
fn generate_from_a_signing_key_binds_the_same_identity() {
    let key = identity(22);
    let from_key = generate(&key).expect("generate from a key");
    let from_signer = generate_with_signer(&PassphraseSigner::from_seed(key.to_bytes()))
        .expect("generate through a signer");
    assert_eq!(from_key.address, from_signer.address);
}

/// A signer that reports `public_key` and signs with `scheme`, for the refusal cases.
#[derive(Debug)]
struct OtherScheme {
    public_key: TypedPublicKey,
    scheme: SigScheme,
}

impl Signer for OtherScheme {
    fn public_key(&self) -> TypedPublicKey {
        self.public_key.clone()
    }

    fn key_type(&self) -> SigScheme {
        self.public_key.scheme()
    }

    fn sign(&self, _message: &[u8]) -> Result<TypedSignature> {
        Ok(TypedSignature::new(self.scheme, &[1; 64])?)
    }

    fn authorization(&self) -> TxnAuthorization {
        TxnAuthorization::Single
    }
}

/// The P-256 generator point, compressed: a valid P-256 public key.
const P256_GENERATOR: [u8; 33] = [
    0x03, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96,
];

#[test]
fn a_non_ed25519_identity_key_is_refused() {
    let signer = OtherScheme {
        public_key: TypedPublicKey::p256_sec1(&P256_GENERATOR).unwrap(),
        scheme: SigScheme::EcdsaP256Sha256,
    };
    assert!(generate_with_signer(&signer).is_err());
}

#[test]
fn a_non_ed25519_signature_is_refused() {
    let signer = OtherScheme {
        public_key: PassphraseSigner::from_seed([23; 32]).public_key(),
        scheme: SigScheme::EcdsaP256Sha256,
    };
    assert!(generate_with_signer(&signer).is_err());
}
