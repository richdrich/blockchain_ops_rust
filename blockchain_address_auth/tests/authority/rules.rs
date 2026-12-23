//! The Algorand rules: the address's own key and its rekeyed signer.

use std::sync::Arc;

use blockchain_address_auth::{
    AddressAuthority, AlgorandMultisigAccount, AuthAddr, AuthRule, AuthSnapshot, AuthState,
    Authorisation, Decision, DenyReason, MemoryAuthStates, OwnKey,
};

use crate::support_keys::{ed25519_address, ed25519_key, p256_key};

const ROUND: u64 = 42;

fn states_with(state: AuthState) -> Arc<MemoryAuthStates> {
    let states = Arc::new(MemoryAuthStates::new(std::time::Duration::from_secs(3600)));
    states.insert(
        ed25519_address(1),
        AuthSnapshot {
            state,
            round: ROUND,
        },
    );
    states
}

fn rekeyed_to(seed: u8, multisig: Option<AlgorandMultisigAccount>) -> AuthState {
    AuthState::RekeyedTo {
        auth_addr: ed25519_address(seed),
        multisig,
    }
}

fn multisig(threshold: u8) -> AlgorandMultisigAccount {
    AlgorandMultisigAccount::new(
        1,
        threshold,
        vec![
            *ed25519_address(5).as_bytes(),
            *ed25519_address(6).as_bytes(),
        ],
    )
    .unwrap()
}

fn allowed(rule: AuthRule) -> Decision {
    Decision::Allow(Authorisation {
        rule,
        round: Some(ROUND),
    })
}

#[test]
fn own_key_is_allowed_while_not_rekeyed() {
    let rule = OwnKey::new(states_with(AuthState::NotRekeyed));
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(1)),
        allowed(AuthRule::OwnKey)
    );
}

#[test]
fn own_key_is_refused_once_rekeyed() {
    let rule = OwnKey::new(states_with(rekeyed_to(2, None)));
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(1)),
        Decision::Deny(DenyReason::Rekeyed { round: ROUND })
    );
}

#[test]
fn own_key_is_refused_with_no_snapshot() {
    let rule = OwnKey::new(Arc::new(MemoryAuthStates::new(
        std::time::Duration::from_secs(3600),
    )));
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(1)),
        Decision::Deny(DenyReason::StateUnknown)
    );
}

#[test]
fn own_key_abstains_for_other_keys() {
    let rule = OwnKey::new(states_with(AuthState::NotRekeyed));
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(2)),
        Decision::Abstain
    );
    assert_eq!(
        rule.decide(&ed25519_address(1), &p256_key(1)),
        Decision::Abstain
    );
}

#[test]
fn auth_addr_allows_the_rekeyed_signer() {
    let rule = AuthAddr::new(states_with(rekeyed_to(2, None)));
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(2)),
        allowed(AuthRule::AuthAccount)
    );
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(3)),
        Decision::Abstain
    );
}

#[test]
fn auth_addr_abstains_when_not_rekeyed_or_unknown() {
    let rule = AuthAddr::new(states_with(AuthState::NotRekeyed));
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(1)),
        Decision::Abstain
    );
    let unknown = AuthAddr::new(Arc::new(MemoryAuthStates::new(
        std::time::Duration::from_secs(3600),
    )));
    assert_eq!(
        unknown.decide(&ed25519_address(1), &ed25519_key(2)),
        Decision::Abstain
    );
}

#[test]
fn auth_addr_allows_a_member_of_a_one_of_n_multisig() {
    let account = multisig(1);
    let auth_addr = account.address();
    let states = Arc::new(MemoryAuthStates::new(std::time::Duration::from_secs(3600)));
    states.insert(
        ed25519_address(1),
        AuthSnapshot {
            state: AuthState::RekeyedTo {
                auth_addr,
                multisig: Some(account),
            },
            round: ROUND,
        },
    );
    let rule = AuthAddr::new(states);
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(6)),
        allowed(AuthRule::MultisigMember)
    );
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(7)),
        Decision::Abstain
    );
}

#[test]
fn auth_addr_refuses_one_member_of_a_higher_threshold_multisig() {
    let account = multisig(2);
    let auth_addr = account.address();
    let states = Arc::new(MemoryAuthStates::new(std::time::Duration::from_secs(3600)));
    states.insert(
        ed25519_address(1),
        AuthSnapshot {
            state: AuthState::RekeyedTo {
                auth_addr,
                multisig: Some(account),
            },
            round: ROUND,
        },
    );
    assert_eq!(
        AuthAddr::new(states).decide(&ed25519_address(1), &ed25519_key(5)),
        Decision::Deny(DenyReason::MultisigThreshold { threshold: 2 })
    );
}

#[test]
fn auth_addr_refuses_a_multisig_that_does_not_match_the_auth_addr() {
    let rule = AuthAddr::new(states_with(rekeyed_to(2, Some(multisig(1)))));
    assert_eq!(
        rule.decide(&ed25519_address(1), &ed25519_key(5)),
        Decision::Deny(DenyReason::MultisigMismatch)
    );
}
