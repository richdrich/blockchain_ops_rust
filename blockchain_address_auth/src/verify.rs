//! Checking a signature against an address.

use crate::address::AlgorandAddress;
use crate::authority::{AddressAuthority, Authorisation, Decision};
use crate::error::VerifyError;
use crate::key::TypedPublicKey;
use crate::signature::TypedSignature;

/// Checks that `signature` over `message` was made by `signer`, and that `authority` lets `signer`
/// sign for `address`.
///
/// The signature is checked first, so an authority never decides on a key that didn't sign.
/// Returns the rule that authorised the key and the round of the state it read, so the caller can
/// bound how stale the authorisation may be.
pub fn verify_for_address(
    address: &AlgorandAddress,
    message: &[u8],
    signer: &TypedPublicKey,
    signature: &TypedSignature,
    authority: &dyn AddressAuthority,
) -> Result<Authorisation, VerifyError> {
    signer.verify(message, signature)?;
    match authority.decide(address, signer) {
        Decision::Allow(authorisation) => Ok(authorisation),
        Decision::Deny(reason) => Err(VerifyError::NotAuthorised(reason)),
        Decision::Abstain => Err(VerifyError::NotAuthorised(
            crate::authority::DenyReason::NoRule,
        )),
    }
}
