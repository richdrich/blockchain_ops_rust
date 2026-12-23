//! The in-memory snapshot store.

use blockchain_address_auth::{
    AlgorandMultisigAccount, AuthSnapshot, AuthState, AuthStates, MemoryAuthStates,
};

use crate::support_keys::ed25519_address;

fn rekeyed(round: u64) -> AuthSnapshot {
    AuthSnapshot {
        state: AuthState::RekeyedTo {
            auth_addr: ed25519_address(2),
            multisig: None,
        },
        round,
    }
}

#[test]
fn holds_the_latest_snapshot() {
    let states = MemoryAuthStates::new();
    let address = ed25519_address(1);
    assert_eq!(states.snapshot(&address), None);
    states.insert(
        address,
        AuthSnapshot {
            state: AuthState::NotRekeyed,
            round: 10,
        },
    );
    states.insert(address, rekeyed(20));
    assert_eq!(states.snapshot(&address), Some(rekeyed(20)));
    assert_eq!(states.len(), 1);
    states.remove(&address);
    assert_eq!(states.snapshot(&address), None);
}

#[test]
fn an_older_snapshot_does_not_roll_back_a_newer_one() {
    let states = MemoryAuthStates::new();
    let address = ed25519_address(1);
    states.insert(address, rekeyed(20));
    states.insert(
        address,
        AuthSnapshot {
            state: AuthState::NotRekeyed,
            round: 15,
        },
    );
    assert_eq!(states.snapshot(&address), Some(rekeyed(20)));
}

#[test]
fn with_multisig_fills_in_a_rekeyed_snapshot_only() {
    let account = AlgorandMultisigAccount::new(1, 1, vec![*ed25519_address(3).as_bytes()]).unwrap();
    let filled = rekeyed(5).with_multisig(account.clone());
    assert_eq!(
        filled.state,
        AuthState::RekeyedTo {
            auth_addr: ed25519_address(2),
            multisig: Some(account.clone()),
        }
    );
    let not_rekeyed = AuthSnapshot {
        state: AuthState::NotRekeyed,
        round: 5,
    };
    assert_eq!(not_rekeyed.clone().with_multisig(account), not_rekeyed);
}
