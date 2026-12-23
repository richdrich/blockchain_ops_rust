//! Algorand addresses and multisig accounts. The string form and the multisig address hash come
//! from `algonaut_core`; these types add the key handling the rules need.

use std::fmt;
use std::str::FromStr;

use crate::error::Error;
use crate::key::TypedPublicKey;

/// Length of an address in bytes.
pub const ADDRESS_LEN: usize = 32;

/// An Algorand address: 32 bytes, written as 58 base32 characters with a checksum.
///
/// For an account that hasn't been rekeyed, the bytes are its Ed25519 public key. A multisig
/// account's address is a hash of its parameters ([`AlgorandMultisigAccount::address`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AlgorandAddress([u8; ADDRESS_LEN]);

impl AlgorandAddress {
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
        algonaut_core::Address::from_str(text)
            .map(|address| Self(address.0))
            .map_err(|_| Error::InvalidAddress("not a valid Algorand address string"))
    }
}

impl fmt::Display for AlgorandAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&algonaut_core::Address::new(self.0), f)
    }
}

impl fmt::Debug for AlgorandAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AlgorandAddress({self})")
    }
}

impl FromStr for AlgorandAddress {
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
pub struct AlgorandMultisigAccount {
    version: u8,
    threshold: u8,
    keys: Vec<[u8; 32]>,
}

impl AlgorandMultisigAccount {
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
    pub fn address(&self) -> AlgorandAddress {
        let multisig = algonaut_core::MultisigAddress {
            version: self.version,
            threshold: self.threshold,
            public_keys: self
                .keys
                .iter()
                .map(|key| algonaut_crypto::Ed25519PublicKey(*key))
                .collect(),
        };
        AlgorandAddress(multisig.address().0)
    }
}
