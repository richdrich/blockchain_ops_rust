//! Test signers: an Ed25519 key with a chosen authorisation (a multisig member), and a P-256 key
//! (signing through a logic signature).

use algo_ops::blockchain_address_auth::{SigScheme, TypedPublicKey, TypedSignature};
use algo_ops::{PassphraseSigner, Signer, TxnAuthorization};
use anyhow::Result;

/// An Ed25519 key that signs with `authorization`.
#[derive(Debug)]
pub struct Ed25519Signer {
    pub key: PassphraseSigner,
    pub authorization: TxnAuthorization,
}

impl Signer for Ed25519Signer {
    fn public_key(&self) -> TypedPublicKey {
        self.key.public_key()
    }

    fn key_type(&self) -> SigScheme {
        self.key.key_type()
    }

    fn sign(&self, message: &[u8]) -> Result<TypedSignature> {
        self.key.sign(message)
    }

    fn authorization(&self) -> TxnAuthorization {
        self.authorization.clone()
    }
}

/// A P-256 key (ECDSA with SHA-256) that signs with `authorization`.
#[derive(Debug)]
pub struct P256Signer {
    pub key: p256::ecdsa::SigningKey,
    pub authorization: TxnAuthorization,
}

impl P256Signer {
    /// A deterministic key from `seed`.
    pub fn from_seed(seed: u8, authorization: TxnAuthorization) -> Self {
        let mut bytes = [seed; 32];
        bytes[0] = 1;
        P256Signer {
            key: p256::ecdsa::SigningKey::from_slice(&bytes).expect("a valid P-256 scalar"),
            authorization,
        }
    }

    /// The uncompressed public point's coordinates, as a TEAL program takes them.
    pub fn point(&self) -> ([u8; 32], [u8; 32]) {
        let point = self.key.verifying_key().to_encoded_point(false);
        let x: [u8; 32] = point.x().expect("x").as_slice().try_into().unwrap();
        let y: [u8; 32] = point.y().expect("y").as_slice().try_into().unwrap();
        (x, y)
    }
}

impl Signer for P256Signer {
    fn public_key(&self) -> TypedPublicKey {
        TypedPublicKey::p256_sec1(&self.key.verifying_key().to_sec1_bytes()).unwrap()
    }

    fn key_type(&self) -> SigScheme {
        SigScheme::EcdsaP256Sha256
    }

    fn sign(&self, message: &[u8]) -> Result<TypedSignature> {
        use p256::ecdsa::signature::Signer as _;
        let signature: p256::ecdsa::Signature = self.key.sign(message);
        let signature = signature.normalize_s().unwrap_or(signature);
        Ok(TypedSignature::new(
            SigScheme::EcdsaP256Sha256,
            &signature.to_bytes(),
        )?)
    }

    fn authorization(&self) -> TxnAuthorization {
        self.authorization.clone()
    }
}
