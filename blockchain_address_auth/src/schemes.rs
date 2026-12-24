//! The schemes a reader accepts: this crate's, plus, in tests, any registered from outside it.

use std::fmt;
use std::sync::Arc;

use crate::error::Error;
use crate::key::TypedPublicKey;
use crate::scheme::{RegisteredScheme, SigScheme};
use crate::signature::TypedSignature;
use crate::wire;

/// The signature schemes a reader accepts: every scheme this crate implements, plus, in tests, the
/// schemes added with `Schemes::with` (under the `test-support` feature).
///
/// Production code reads keys and signatures through [`Schemes::new`], which reads exactly what
/// [`TypedPublicKey::from_bytes`] and [`TypedSignature::from_bytes`] read. A test hands the same
/// code a `Schemes` with a dummy scheme registered, to show it handles a new scheme with no other
/// change. The keys it builds carry their scheme's implementation, so they verify through
/// [`TypedPublicKey::verify`] and [`verify_for_address`](crate::verify_for_address) like any other.
#[derive(Clone, Default)]
pub struct Schemes {
    registered: Vec<Arc<dyn RegisteredScheme>>,
}

impl fmt::Debug for Schemes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(SigScheme::ALL)
            .entries(self.registered.iter().map(|scheme| scheme.scheme()))
            .finish()
    }
}

impl Schemes {
    /// The schemes this crate implements, and no others.
    pub fn new() -> Self {
        Self::default()
    }

    /// These schemes and `scheme`. Test-only: under the `test-support` feature.
    ///
    /// # Panics
    ///
    /// If `scheme` doesn't describe itself as [`SigScheme::Registered`], or its identifier is one
    /// these schemes already have. Registration is set up once, so this is a programming error.
    #[cfg(feature = "test-support")]
    pub fn with(mut self, scheme: Arc<dyn RegisteredScheme>) -> Self {
        let id = match scheme.scheme() {
            SigScheme::Registered { id, .. } => id,
            other => panic!("a registered scheme must be SigScheme::Registered, not {other}"),
        };
        assert!(
            self.scheme(id).is_err(),
            "signature scheme 0x{id:04x} is already known"
        );
        self.registered.push(scheme);
        self
    }

    /// The scheme for identifier `id`, or [`Error::UnknownScheme`].
    pub fn scheme(&self, id: u16) -> Result<SigScheme, Error> {
        match self.find(id) {
            Some(scheme) => Ok(scheme.scheme()),
            None => SigScheme::from_id(id),
        }
    }

    /// A key for scheme `id` from its encoded bytes.
    pub fn key(&self, id: u16, bytes: &[u8]) -> Result<TypedPublicKey, Error> {
        match self.find(id) {
            Some(scheme) => TypedPublicKey::registered(Arc::clone(scheme), bytes),
            None => TypedPublicKey::new(SigScheme::from_id(id)?, bytes),
        }
    }

    /// A signature for scheme `id` from its encoded bytes.
    pub fn signature(&self, id: u16, bytes: &[u8]) -> Result<TypedSignature, Error> {
        match self.find(id) {
            Some(scheme) => TypedSignature::registered(scheme.as_ref(), bytes),
            None => TypedSignature::new(SigScheme::from_id(id)?, bytes),
        }
    }

    /// Parses exactly one binary-form key (`scheme:u16 | len:u16 | bytes`) from `bytes`.
    pub fn key_from_bytes(&self, bytes: &[u8]) -> Result<TypedPublicKey, Error> {
        let (key, used) = self.read_key(bytes)?;
        if used != bytes.len() {
            return Err(Error::TrailingBytes);
        }
        Ok(key)
    }

    /// Parses one binary-form key from the front of `input`, returning it and how many bytes it
    /// took.
    pub fn read_key(&self, input: &[u8]) -> Result<(TypedPublicKey, usize), Error> {
        let (id, bytes, used) = wire::read_id(input)?;
        Ok((self.key(id, bytes)?, used))
    }

    /// Parses exactly one binary-form signature from `bytes`.
    pub fn signature_from_bytes(&self, bytes: &[u8]) -> Result<TypedSignature, Error> {
        let (signature, used) = self.read_signature(bytes)?;
        if used != bytes.len() {
            return Err(Error::TrailingBytes);
        }
        Ok(signature)
    }

    /// Parses one binary-form signature from the front of `input`, returning it and how many bytes
    /// it took.
    pub fn read_signature(&self, input: &[u8]) -> Result<(TypedSignature, usize), Error> {
        let (id, bytes, used) = wire::read_id(input)?;
        Ok((self.signature(id, bytes)?, used))
    }

    fn find(&self, id: u16) -> Option<&Arc<dyn RegisteredScheme>> {
        self.registered
            .iter()
            .find(|scheme| scheme.scheme().id() == id)
    }
}
