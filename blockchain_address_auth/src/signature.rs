//! Signatures that carry their signature scheme.

use crate::error::Error;
use crate::scheme::{RegisteredScheme, SigScheme};
use crate::wire;

/// A signature and the scheme it was made under.
///
/// Its length is checked against the scheme when it is built; whether it verifies is a question
/// for [`TypedPublicKey::verify`](crate::TypedPublicKey::verify).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypedSignature {
    scheme: SigScheme,
    bytes: Vec<u8>,
}

impl TypedSignature {
    /// A signature for `scheme` from its encoded bytes: 64 bytes for Ed25519, the fixed 64-byte
    /// `r || s` form for ECDSA P-256. A registered scheme's signature needs its
    /// [`Schemes`](crate::Schemes): here it is refused with [`Error::UnknownScheme`].
    pub fn new(scheme: SigScheme, bytes: &[u8]) -> Result<Self, Error> {
        if let SigScheme::Registered { id, .. } = scheme {
            return Err(Error::UnknownScheme(id));
        }
        if bytes.len() != scheme.signature_len() {
            return Err(Error::InvalidSignature {
                scheme,
                reason: "wrong length for the scheme",
            });
        }
        Ok(Self {
            scheme,
            bytes: bytes.to_vec(),
        })
    }

    /// A signature for the registered scheme `scheme`, its encoding checked by the scheme.
    /// [`Schemes`](crate::Schemes) builds these.
    pub(crate) fn registered(scheme: &dyn RegisteredScheme, bytes: &[u8]) -> Result<Self, Error> {
        scheme.check_signature(bytes)?;
        Ok(Self {
            scheme: scheme.scheme(),
            bytes: bytes.to_vec(),
        })
    }

    /// An Ed25519 signature from its 64 bytes.
    pub fn ed25519(bytes: [u8; 64]) -> Self {
        Self {
            scheme: SigScheme::Ed25519,
            bytes: bytes.to_vec(),
        }
    }

    /// An ECDSA P-256 signature from its DER (ASN.1) encoding, as platform keystores such as the
    /// Secure Enclave and the Android Keystore return it. Held in the fixed 64-byte form.
    pub fn p256_der(der: &[u8]) -> Result<Self, Error> {
        let sig = p256::ecdsa::Signature::from_der(der).map_err(|_| Error::InvalidSignature {
            scheme: SigScheme::EcdsaP256Sha256,
            reason: "not a DER-encoded ECDSA signature",
        })?;
        Ok(Self {
            scheme: SigScheme::EcdsaP256Sha256,
            bytes: sig.to_bytes().to_vec(),
        })
    }

    /// The scheme the signature was made under.
    pub fn scheme(&self) -> SigScheme {
        self.scheme
    }

    /// The signature's encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The binary form: `scheme:u16 | len:u16 | bytes`, big-endian.
    pub fn to_bytes(&self) -> Vec<u8> {
        wire::write(self.scheme, &self.bytes)
    }

    /// Parses exactly one binary-form signature from `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (signature, used) = Self::read_from(bytes)?;
        if used != bytes.len() {
            return Err(Error::TrailingBytes);
        }
        Ok(signature)
    }

    /// Parses one binary-form signature from the front of `input`, returning it and how many bytes
    /// it took.
    pub fn read_from(input: &[u8]) -> Result<(Self, usize), Error> {
        let (scheme, bytes, used) = wire::read(input)?;
        Ok((Self::new(scheme, bytes)?, used))
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::TypedSignature;

    impl serde::Serialize for TypedSignature {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&STANDARD.encode(self.to_bytes()))
        }
    }

    impl<'de> serde::Deserialize<'de> for TypedSignature {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let text = <String as serde::Deserialize>::deserialize(deserializer)?;
            let bytes = STANDARD
                .decode(text)
                .map_err(|_| serde::de::Error::custom(crate::Error::InvalidBase64))?;
            TypedSignature::from_bytes(&bytes).map_err(serde::de::Error::custom)
        }
    }
}
