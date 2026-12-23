//! The whole check: signature first, then authority.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use blockchain_address_auth::{
    AddressAuthority, AlgorandAddress, AuthRule, AuthSnapshot, AuthState, Authorities, Decision,
    DenyReason, MemoryAuthStates, TypedPublicKey, VerifyError, verify_for_address,
};

use crate::support_keys::{ed25519_address, ed25519_key, ed25519_sign};

const MESSAGE: &[u8] = b"post to the mailbox";

fn states(state: AuthState) -> Arc<MemoryAuthStates> {
    let states = Arc::new(MemoryAuthStates::new(std::time::Duration::from_secs(3600)));
    states.insert(ed25519_address(1), AuthSnapshot { state, round: 7 });
    states
}

#[test]
fn the_own_key_signs_for_an_address_that_is_not_rekeyed() {
    let rules = Authorities::algorand(states(AuthState::NotRekeyed));
    let authorisation = verify_for_address(
        &ed25519_address(1),
        MESSAGE,
        &ed25519_key(1),
        &ed25519_sign(1, MESSAGE),
        &rules,
    )
    .unwrap();
    assert_eq!(authorisation.rule, AuthRule::OwnKey);
    assert_eq!(authorisation.round, Some(7));
}

#[test]
fn after_a_rekey_the_new_key_signs_and_the_old_key_is_refused() {
    let rules = Authorities::algorand(states(AuthState::RekeyedTo {
        auth_addr: ed25519_address(2),
        multisig: None,
    }));
    let address = ed25519_address(1);
    let new_key = verify_for_address(
        &address,
        MESSAGE,
        &ed25519_key(2),
        &ed25519_sign(2, MESSAGE),
        &rules,
    );
    assert_eq!(new_key.map(|a| a.rule), Ok(AuthRule::AuthAccount));
    let old_key = verify_for_address(
        &address,
        MESSAGE,
        &ed25519_key(1),
        &ed25519_sign(1, MESSAGE),
        &rules,
    );
    assert_eq!(
        old_key,
        Err(VerifyError::NotAuthorised(DenyReason::Rekeyed { round: 7 }))
    );
}

/// Counts how often it is asked, so a test can show a bad signature never reaches the authority.
struct Counting {
    asked: AtomicUsize,
}

impl AddressAuthority for Counting {
    fn decide(&self, _address: &AlgorandAddress, _signer: &TypedPublicKey) -> Decision {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Decision::Abstain
    }
}

#[test]
fn a_bad_signature_fails_before_the_authority_is_asked() {
    let counting = Counting {
        asked: AtomicUsize::new(0),
    };
    let result = verify_for_address(
        &ed25519_address(1),
        MESSAGE,
        &ed25519_key(1),
        &ed25519_sign(1, b"something else"),
        &counting,
    );
    assert_eq!(result, Err(VerifyError::BadSignature));
    assert_eq!(counting.asked.load(Ordering::SeqCst), 0);
}

#[test]
fn an_abstaining_authority_denies() {
    let counting = Counting {
        asked: AtomicUsize::new(0),
    };
    let result = verify_for_address(
        &ed25519_address(1),
        MESSAGE,
        &ed25519_key(1),
        &ed25519_sign(1, MESSAGE),
        &counting,
    );
    assert_eq!(result, Err(VerifyError::NotAuthorised(DenyReason::NoRule)));
    assert_eq!(counting.asked.load(Ordering::SeqCst), 1);
}
