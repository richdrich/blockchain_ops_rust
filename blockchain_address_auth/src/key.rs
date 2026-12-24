//! Public keys that carry their signature scheme.

// `ed25519_dalek` and `p256` both re-export the `signature` crate's `Verifier` trait, so this one
// import covers both schemes.
use ed25519_dalek::Verifier as _;

use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::error::{Error, VerifyError};
use crate::scheme::{RegisteredScheme, SigScheme};
use crate::signature::TypedSignature;
use crate::wire;

/// A public key and the scheme it verifies under.
///
/// The bytes are validated and held in one canonical encoding per scheme (32 bytes for Ed25519, a
/// compressed 33-byte SEC1 point for P-256), so two equal keys compare equal however they arrived.
/// A key for a registered scheme comes from its [`Schemes`](crate::Schemes) and carries the
/// scheme's implementation, so it verifies wherever it goes.
#[derive(Clone)]
pub struct TypedPublicKey {
    scheme: SigScheme,
    bytes: Vec<u8>,
    registered: Option<Arc<dyn RegisteredScheme>>,
}

impl PartialEq for TypedPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.scheme == other.scheme && self.bytes == other.bytes
    }
}

impl Eq for TypedPublicKey {}

impl Hash for TypedPublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.scheme.hash(state);
        self.bytes.hash(state);
    }
}

impl fmt::Debug for TypedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypedPublicKey")
            .field("scheme", &self.scheme)
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl TypedPublicKey {
    /// A key for the registered scheme `scheme` from its encoded bytes, checked and made canonical
    /// by the scheme. [`Schemes`](crate::Schemes) builds these.
    pub(crate) fn registered(
        scheme: Arc<dyn RegisteredScheme>,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        let canonical = scheme.canonical_key(bytes)?;
        Ok(Self {
            scheme: scheme.scheme(),
            bytes: canonical,
            registered: Some(scheme),
        })
    }

    /// An Ed25519 key from its 32 bytes. Refused if they aren't a valid curve point.
    pub fn ed25519(bytes: [u8; 32]) -> Result<Self, Error> {
        ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| Error::InvalidKey {
            scheme: SigScheme::Ed25519,
            reason: "not a valid Ed25519 point",
        })?;
        Ok(Self {
            scheme: SigScheme::Ed25519,
            bytes: bytes.to_vec(),
            registered: None,
        })
    }

    /// A P-256 key from a SEC1 point, compressed (33 bytes) or uncompressed (65 bytes). Held
    /// compressed.
    pub fn p256_sec1(bytes: &[u8]) -> Result<Self, Error> {
        let key =
            p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes).map_err(|_| Error::InvalidKey {
                scheme: SigScheme::EcdsaP256Sha256,
                reason: "not a valid SEC1 P-256 point",
            })?;
        Ok(Self {
            scheme: SigScheme::EcdsaP256Sha256,
            bytes: key.to_encoded_point(true).as_bytes().to_vec(),
            registered: None,
        })
    }

    /// A key for `scheme` from its encoded bytes, as [`ed25519`](Self::ed25519) or
    /// [`p256_sec1`](Self::p256_sec1) take them. A registered scheme's key needs its
    /// [`Schemes`](crate::Schemes): here it is refused with [`Error::UnknownScheme`].
    pub fn new(scheme: SigScheme, bytes: &[u8]) -> Result<Self, Error> {
        match scheme {
            SigScheme::Ed25519 => {
                let array: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidKey {
                    scheme,
                    reason: "an Ed25519 key is 32 bytes",
                })?;
                Self::ed25519(array)
            }
            SigScheme::EcdsaP256Sha256 => Self::p256_sec1(bytes),
            SigScheme::Registered { id, .. } => Err(Error::UnknownScheme(id)),
        }
    }

    /// The scheme this key verifies under.
    pub fn scheme(&self) -> SigScheme {
        self.scheme
    }

    /// The key's canonical encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The 32 key bytes if this is an Ed25519 key. For an Algorand account key these are also its
    /// address bytes.
    pub fn ed25519_bytes(&self) -> Option<[u8; 32]> {
        match self.scheme {
            SigScheme::Ed25519 => self.bytes.as_slice().try_into().ok(),
            SigScheme::EcdsaP256Sha256 | SigScheme::Registered { .. } => None,
        }
    }

    /// Checks `signature` over `message` with this key. The signature's scheme must be the key's.
    pub fn verify(&self, message: &[u8], signature: &TypedSignature) -> Result<(), VerifyError> {
        if signature.scheme() != self.scheme {
            return Err(VerifyError::SchemeMismatch {
                key: self.scheme,
                signature: signature.scheme(),
            });
        }
        match self.scheme {
            SigScheme::Ed25519 => {
                let key_bytes: [u8; 32] = self
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| VerifyError::BadSignature)?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
                    .map_err(|_| VerifyError::BadSignature)?;
                let sig = ed25519_dalek::Signature::from_slice(signature.as_bytes())
                    .map_err(|_| VerifyError::BadSignature)?;
                key.verify(message, &sig)
                    .map_err(|_| VerifyError::BadSignature)
            }
            SigScheme::EcdsaP256Sha256 => {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&self.bytes)
                    .map_err(|_| VerifyError::BadSignature)?;
                let sig = p256::ecdsa::Signature::from_slice(signature.as_bytes())
                    .map_err(|_| VerifyError::BadSignature)?;
                key.verify(message, &sig)
                    .map_err(|_| VerifyError::BadSignature)
            }
            SigScheme::Registered { .. } => match &self.registered {
                Some(scheme) => scheme.verify(&self.bytes, message, signature.as_bytes()),
                None => Err(VerifyError::BadSignature),
            },
        }
    }

    /// The binary form: `scheme:u16 | len:u16 | bytes`, big-endian.
    pub fn to_bytes(&self) -> Vec<u8> {
        wire::write(self.scheme, &self.bytes)
    }

    /// Parses exactly one binary-form key from `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (key, used) = Self::read_from(bytes)?;
        if used != bytes.len() {
            return Err(Error::TrailingBytes);
        }
        Ok(key)
    }

    /// Parses one binary-form key from the front of `input`, returning it and how many bytes it
    /// took, for records that carry a key among other fields.
    pub fn read_from(input: &[u8]) -> Result<(Self, usize), Error> {
        let (scheme, bytes, used) = wire::read(input)?;
        Ok((Self::new(scheme, bytes)?, used))
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::TypedPublicKey;

    impl serde::Serialize for TypedPublicKey {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&STANDARD.encode(self.to_bytes()))
        }
    }

    impl<'de> serde::Deserialize<'de> for TypedPublicKey {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let text = <String as serde::Deserialize>::deserialize(deserializer)?;
            let bytes = STANDARD
                .decode(text)
                .map_err(|_| serde::de::Error::custom(crate::Error::InvalidBase64))?;
            TypedPublicKey::from_bytes(&bytes).map_err(serde::de::Error::custom)
        }
    }
}
