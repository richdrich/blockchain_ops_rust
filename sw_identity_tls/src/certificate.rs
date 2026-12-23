//! Mint an identity-bound certificate: an ephemeral self-signed leaf whose `SubjectPublicKeyInfo` is
//! signed by the Algorand identity key and carried in the [`crate::SIDEWINDER_IDENTITY_EXT_OID`]
//! extension.

use algo_ops::blockchain_address_auth::SigScheme;
use algo_ops::{PassphraseSigner, Signer, byte_key_to_address};
use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::SigningKey;
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::{SIDEWINDER_IDENTITY_EXT_OID, encode_signed_key, identity_signing_message};

/// A self-signed certificate bound to an Algorand identity, plus its ephemeral private key, ready to
/// hand to `rustls` as this endpoint's own credential.
#[derive(Debug)]
pub struct IdentityCert {
    /// The DER-encoded self-signed leaf certificate (carries the identity-binding extension).
    pub cert: CertificateDer<'static>,
    /// The ephemeral leaf private key (PKCS#8 DER). Unrelated to the Algorand identity key; safe to
    /// rotate per connection.
    pub key: PrivateKeyDer<'static>,
    /// The Algorand address of the bound identity — the value a peer's verifier derives and authorizes.
    pub address: String,
}

/// Generate an [`IdentityCert`] bound to `identity`. See [`generate_with_signer`].
pub fn generate(identity: &SigningKey) -> Result<IdentityCert> {
    generate_with_signer(&PassphraseSigner::from_seed(identity.to_bytes()))
}

/// Generate an [`IdentityCert`] bound to `identity`'s key, which signs through the [`Signer`] (a
/// software key, or a hardware key that never leaves its keystore).
///
/// The identity is the key's own Algorand address, whatever the signer's transaction
/// authorization. Verifiers check an Ed25519 key in the binding extension, so the key must be
/// Ed25519; other schemes wait for the verifiers to accept them.
///
/// The leaf key is a fresh Elliptic Curve Digital Signature Algorithm (ECDSA) P-256 key (rcgen's
/// default) for broad cipher-suite support; it is independent of the identity key, which signs only
/// the leaf's `SubjectPublicKeyInfo`. Nothing here touches the network.
pub fn generate_with_signer(identity: &dyn Signer) -> Result<IdentityCert> {
    let identity_public_key = identity.public_key().ed25519_bytes().ok_or_else(|| {
        anyhow!(
            "a Sidewinder identity is an Ed25519 key, not {}",
            identity.key_type()
        )
    })?;

    // ephemeral leaf key — deliberately unrelated to the identity key (libp2p TLS spec).
    let leaf = KeyPair::generate().context("generate ephemeral leaf key")?;
    let leaf_spki = leaf.public_key_der();

    // the identity key signs the leaf's SubjectPublicKeyInfo, binding this certificate to the identity.
    let signature = identity
        .sign(&identity_signing_message(&leaf_spki))
        .context("sign the leaf key with the identity key")?;
    if signature.scheme() != SigScheme::Ed25519 {
        bail!(
            "the identity key signed with {}, not Ed25519",
            signature.scheme()
        );
    }
    let signature: [u8; 64] = signature
        .as_bytes()
        .try_into()
        .map_err(|_| anyhow!("an Ed25519 signature is 64 bytes"))?;
    let extension_payload = encode_signed_key(&identity_public_key, &signature);

    let mut params = CertificateParams::new(vec!["node.sidewinder.invalid".to_string()])
        .context("build certificate parameters")?;
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            SIDEWINDER_IDENTITY_EXT_OID,
            extension_payload,
        ));

    let cert = params
        .self_signed(&leaf)
        .context("self-sign identity certificate")?;

    let address = byte_key_to_address(&identity_public_key)
        .context("derive Algorand address from identity key")?;

    Ok(IdentityCert {
        cert: cert.der().clone(),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.serialize_der())),
        address,
    })
}
