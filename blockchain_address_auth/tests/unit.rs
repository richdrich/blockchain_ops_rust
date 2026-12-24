//! `unit` test target: every blockchain_address_auth test. None needs an external service.
//!
//! Each file under `tests/<module>/` mirrors a `src` module and is included here as a submodule, so
//! the whole bucket builds as one test binary.

#[path = "support/keys.rs"]
mod support_keys;

#[path = "address/address.rs"]
mod address_address;
#[path = "address/multisig.rs"]
mod address_multisig;
#[path = "authority/composition.rs"]
mod authority_composition;
#[path = "authority/rules.rs"]
mod authority_rules;
#[path = "authority/states.rs"]
mod authority_states;
#[path = "key/encoding.rs"]
mod key_encoding;
#[path = "key/verify.rs"]
mod key_verify;
#[path = "scheme/ids.rs"]
mod scheme_ids;
#[path = "schemes/registered.rs"]
mod schemes_registered;
#[path = "signature/encoding.rs"]
mod signature_encoding;
#[path = "verify/verify_for_address.rs"]
mod verify_verify_for_address;
