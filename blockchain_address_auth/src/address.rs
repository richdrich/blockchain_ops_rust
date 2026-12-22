//! Algorand addresses and multisig accounts.

use std::fmt;
use std::str::FromStr;

use sha2::{Digest, Sha512_256};

use crate::error::Error;
use crate::key::TypedPublicKey;

/// Length of an address in bytes.
pub const ADDRESS_LEN: usize = 32;
/// Length of the checksum on the end of an address string's decoded bytes.
const CHECKSUM_LEN: usize = 4;
/// Length of an address in its string form.
const ADDRESS_STRING_LEN: usize = 58;
/// The domain prefix Algorand hashes a multisig account's parameters under.
const MULTISIG_PREFIX: &[u8] = b"MultisigAddr";

/// An Algorand address: 32 bytes, written as 58 base32 characters with a checksum.
///
/// For an account that hasn't been rekeyed, the bytes are its Ed25519 public key. A multisig
/// account's address is a hash of its parameters ([`MultisigAccount::address`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address([u8; ADDRESS_LEN]);

impl Address {
    /// The address with these 32 bytes.
    pub const fn from_bytes(bytes: [u8; ADDRESS_LEN]) -> Self {
        Self(bytes)
    }

    /// The address's 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; ADDRESS_LEN] {
        &self.0
    }

    /// The address of an account whose key is `key`, if it is an Ed25519 key. Other schemes don't
    /// have an Algorand address of their own.
    pub fn of_key(key: &TypedPublicKey) -> Option<Self> {
        key.ed25519_bytes().map(Self)
    }

    /// Parses the 58-character string form, checking its checksum.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() != ADDRESS_STRING_LEN {
            return Err(Error::InvalidAddress("an address is 58 characters"));
        }
        let decoded = data_encoding::BASE32_NOPAD
            .decode(text.as_bytes())
            .map_err(|_| Error::InvalidAddress("not base32"))?;
        if decoded.len() != ADDRESS_LEN + CHECKSUM_LEN {
            return Err(Error::InvalidAddress("wrong decoded length"));
        }
        let mut bytes = [0u8; ADDRESS_LEN];
        bytes.copy_from_slice(&decoded[..ADDRESS_LEN]);
        if decoded[ADDRESS_LEN..] != checksum(&bytes) {
            return Err(Error::InvalidAddress("bad checksum"));
        }
        Ok(Self(bytes))
    }
}

/// The last four bytes of SHA-512/256 of the address bytes.
fn checksum(bytes: &[u8; ADDRESS_LEN]) -> [u8; CHECKSUM_LEN] {
    let digest = Sha512_256::digest(bytes);
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[digest.len() - CHECKSUM_LEN..]);
    out
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut raw = Vec::with_capacity(ADDRESS_LEN + CHECKSUM_LEN);
        raw.extend_from_slice(&self.0);
        raw.extend_from_slice(&checksum(&self.0));
        f.write_str(&data_encoding::BASE32_NOPAD.encode(&raw))
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({self})")
    }
}

impl FromStr for Address {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::parse(text)
    }
}

/// An Algorand multisig account: a version, a threshold and an ordered list of Ed25519 keys.
///
/// The chain stores only its address (a hash of these parameters), so whoever checks a signature
/// against a multisig must be told the parameters and checks them against the address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MultisigAccount {
    version: u8,
    threshold: u8,
    keys: Vec<[u8; 32]>,
}

impl MultisigAccount {
    /// The only multisig version Algorand defines.
    pub const VERSION: u8 = 1;

    /// A multisig account. `version` must be [`VERSION`](Self::VERSION), and `threshold` between 1
    /// and the number of keys, which must be at least one. Key order matters: it is part of the
    /// address.
    pub fn new(version: u8, threshold: u8, keys: Vec<[u8; 32]>) -> Result<Self, Error> {
        if version != Self::VERSION {
            return Err(Error::InvalidMultisig("unsupported version"));
        }
        if keys.is_empty() {
            return Err(Error::InvalidMultisig("no keys"));
        }
        if threshold == 0 || usize::from(threshold) > keys.len() {
            return Err(Error::InvalidMultisig(
                "threshold must be between 1 and the number of keys",
            ));
        }
        Ok(Self {
            version,
            threshold,
            keys,
        })
    }

    /// The multisig version.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// How many member signatures a transaction from this account needs.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The member keys, in order.
    pub fn keys(&self) -> &[[u8; 32]] {
        &self.keys
    }

    /// Whether `key` is one of the members.
    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.keys.iter().any(|member| member == key)
    }

    /// The account's address: SHA-512/256 of `"MultisigAddr" | version | threshold | keys`.
    pub fn address(&self) -> Address {
        let mut hasher = Sha512_256::new();
        hasher.update(MULTISIG_PREFIX);
        hasher.update([self.version, self.threshold]);
        for key in &self.keys {
            hasher.update(key);
        }
        let digest = hasher.finalize();
        let mut bytes = [0u8; ADDRESS_LEN];
        bytes.copy_from_slice(&digest);
        Address(bytes)
    }
}
