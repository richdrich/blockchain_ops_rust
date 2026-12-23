//! Signing through a [`Signer`], so a key other than a passphrase can sign: a hardware key, a
//! member of a multisig account, or a key that a logic signature (TEAL program) checks.
//!
//! [`AlgoOps`](crate::AlgoOps) signs every transaction and message through one. The passphrase
//! constructors build a [`PassphraseSigner`], which signs exactly as before.

use std::fmt;

use algonaut::core::{MultisigSignature, MultisigSubsig};
use algonaut::crypto::{Ed25519PublicKey, Signature};
use algonaut::model::transaction::{
    ApiSignedLogic, ApiSignedLogicArg, ApiSignedTransaction, ApiTransaction,
};
use algonaut::transaction::{SignedTransaction, Transaction};
use anyhow::{Result, anyhow, bail};
use blockchain_address_auth::{
    AlgorandAddress, AlgorandMultisigAccount, SigScheme, TypedPublicKey, TypedSignature,
};
use ed25519_dalek::Signer as _;
use sha2::{Digest, Sha512_256};

/// How a [`Signer`]'s signature authorises a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxnAuthorization {
    /// An Ed25519 signature over the transaction (`"TX" | transaction`), by the account whose
    /// address is the key, or that an account is rekeyed to.
    Single,
    /// One member's Ed25519 subsignature in this multisig account (the signer's key must be a
    /// member). Enough on its own only when the threshold is 1.
    Multisig(AlgorandMultisigAccount),
    /// A logic signature: `program` authorises the transaction, given `args` followed by the
    /// signer's signature over the transaction ID (32 bytes). Any scheme the program can check
    /// works, for example P-256 with `ecdsa_verify Secp256r1`. The program's address must be the
    /// sender, or the address the sender is rekeyed to.
    LogicSig {
        /// The compiled program.
        program: Vec<u8>,
        /// Arguments passed before the signature.
        args: Vec<Vec<u8>>,
    },
}

/// Something that signs for an Algorand account: a software key, a hardware key, a multisig member
/// or a key a program checks.
pub trait Signer: Send + Sync + fmt::Debug {
    /// The signing key, with its scheme.
    fn public_key(&self) -> TypedPublicKey;

    /// The signing key's scheme.
    fn key_type(&self) -> SigScheme;

    /// Signs `message` as given (no prefix is added).
    fn sign(&self, message: &[u8]) -> Result<TypedSignature>;

    /// How the signature attaches to a transaction.
    fn authorization(&self) -> TxnAuthorization;
}

/// The address a signer's authorisation signs as: the key's own address, the multisig account's
/// address, or the program's address.
pub fn signing_address(signer: &dyn Signer) -> Result<AlgorandAddress> {
    match signer.authorization() {
        TxnAuthorization::Single => AlgorandAddress::of_key(&signer.public_key())
            .ok_or_else(|| anyhow!("a single-signature signer needs an Ed25519 key")),
        TxnAuthorization::Multisig(account) => Ok(account.address()),
        TxnAuthorization::LogicSig { program, .. } => Ok(program_address(&program)),
    }
}

/// The address of a logic signature program: SHA-512/256 of `"Program" | program`.
pub fn program_address(program: &[u8]) -> AlgorandAddress {
    let mut hasher = Sha512_256::new();
    hasher.update(b"Program");
    hasher.update(program);
    AlgorandAddress::from_bytes(hasher.finalize().into())
}

/// Signs `transaction` with `signer`. When the signing address isn't the sender (the sender is
/// rekeyed to it), it is recorded as the transaction's authorising address (`sgnr`).
pub fn sign_transaction(
    signer: &dyn Signer,
    transaction: Transaction,
) -> Result<SignedTransaction> {
    let signing = signing_address(signer)?;
    let (sig, msig, lsig) = match signer.authorization() {
        TxnAuthorization::Single => {
            let signature = ed25519_signature(signer, &transaction_bytes(&transaction)?)?;
            (Some(signature), None, None)
        }
        TxnAuthorization::Multisig(account) => {
            let msig = multisig_signature(signer, &account, &transaction)?;
            (None, Some(msig), None)
        }
        TxnAuthorization::LogicSig { program, mut args } => {
            let id = transaction
                .raw_id()
                .map_err(|e| anyhow!("failed to hash the transaction: {e}"))?;
            args.push(signer.sign(&id.0)?.as_bytes().to_vec());
            let lsig = ApiSignedLogic {
                args: args.into_iter().map(ApiSignedLogicArg).collect(),
                logic: program,
                msig: None,
                sig: None,
            };
            (None, None, Some(lsig))
        }
    };
    let sender = AlgorandAddress::from_bytes(transaction.sender().0);
    let auth_address = (signing != sender).then(|| algonaut::core::Address(*signing.as_bytes()));
    let wire = ApiSignedTransaction {
        lsig,
        msig,
        sig,
        transaction: ApiTransaction::try_from(transaction)
            .map_err(|e| anyhow!("failed to encode the transaction: {e}"))?,
        auth_address,
        transaction_id: Default::default(),
    };
    SignedTransaction::try_from(wire)
        .map_err(|e| anyhow!("failed to build the signed transaction: {e}"))
}

/// The bytes an Ed25519 transaction signature covers: `"TX" | transaction`.
fn transaction_bytes(transaction: &Transaction) -> Result<Vec<u8>> {
    transaction
        .bytes_to_sign()
        .map_err(|e| anyhow!("failed to encode the transaction: {e}"))
}

/// `signer`'s signature over `message`, which must be Ed25519 (what Algorand checks natively).
fn ed25519_signature(signer: &dyn Signer, message: &[u8]) -> Result<Signature> {
    let signature = signer.sign(message)?;
    if signature.scheme() != SigScheme::Ed25519 {
        bail!(
            "Algorand checks only Ed25519 signatures directly, not {}; use a logic signature",
            signature.scheme()
        );
    }
    let bytes: [u8; 64] = signature
        .as_bytes()
        .try_into()
        .map_err(|_| anyhow!("an Ed25519 signature is 64 bytes"))?;
    Ok(Signature(bytes))
}

/// The multisig signature with `signer`'s subsignature filled in and the other members' empty.
fn multisig_signature(
    signer: &dyn Signer,
    account: &AlgorandMultisigAccount,
    transaction: &Transaction,
) -> Result<MultisigSignature> {
    let own = signer
        .public_key()
        .ed25519_bytes()
        .ok_or_else(|| anyhow!("a multisig member signs with an Ed25519 key"))?;
    if !account.contains(&own) {
        bail!("the signer's key is not a member of the multisig account");
    }
    if account.threshold() > 1 {
        bail!(
            "the multisig account needs {} signatures; one member can't sign for it alone",
            account.threshold()
        );
    }
    let signature = ed25519_signature(signer, &transaction_bytes(transaction)?)?;
    Ok(MultisigSignature {
        subsigs: account
            .keys()
            .iter()
            .map(|key| MultisigSubsig {
                key: Ed25519PublicKey(*key),
                sig: (*key == own).then_some(signature),
            })
            .collect(),
        threshold: account.threshold(),
        version: account.version(),
    })
}

/// A software Ed25519 key, from a 25-word Algorand mnemonic (or a legacy `b64:` seed), signing
/// with a single signature: what [`AlgoOps`](crate::AlgoOps) has always done.
pub struct PassphraseSigner {
    key: ed25519_dalek::SigningKey,
}

impl PassphraseSigner {
    /// The signer for `passphrase`: a 25-word Algorand mnemonic or a `b64:` seed.
    pub fn from_passphrase(passphrase: &str) -> Result<Self> {
        Ok(Self::from_seed(crate::AlgoOps::seed_from_passphrase(
            passphrase,
        )?))
    }

    /// The signer for a 32-byte Ed25519 seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        PassphraseSigner {
            key: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }

    /// The account's address.
    pub fn address(&self) -> AlgorandAddress {
        AlgorandAddress::from_bytes(self.key.verifying_key().to_bytes())
    }
}

impl fmt::Debug for PassphraseSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassphraseSigner")
            .field("address", &self.address())
            .finish_non_exhaustive()
    }
}

impl Signer for PassphraseSigner {
    fn public_key(&self) -> TypedPublicKey {
        TypedPublicKey::ed25519(self.key.verifying_key().to_bytes())
            .expect("an ed25519-dalek verifying key is a valid point")
    }

    fn key_type(&self) -> SigScheme {
        SigScheme::Ed25519
    }

    fn sign(&self, message: &[u8]) -> Result<TypedSignature> {
        Ok(TypedSignature::ed25519(self.key.sign(message).to_bytes()))
    }

    fn authorization(&self) -> TxnAuthorization {
        TxnAuthorization::Single
    }
}
