//! The in-memory snapshot store.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use blockchain_address_auth::{
    AddressAuthority, AlgorandMultisigAccount, AuthSnapshot, AuthState, AuthStates, Decision,
    DenyReason, MemoryAuthStates, OwnKey,
};

use crate::support_keys::{ed25519_address, ed25519_key};

/// A store on a clock the test moves forward, with snapshots trusted for 60 seconds.
fn store_on_test_clock() -> (MemoryAuthStates, Arc<Mutex<Instant>>) {
    let now = Arc::new(Mutex::new(Instant::now()));
    let clock = Arc::clone(&now);
    let states = MemoryAuthStates::with_clock(
        Duration::from_secs(60),
        Arc::new(move || *clock.lock().unwrap()),
    );
    (states, now)
}

fn advance(now: &Mutex<Instant>, secs: u64) {
    *now.lock().unwrap() += Duration::from_secs(secs);
}

#[test]
fn a_snapshot_expires_after_max_age() {
    let (states, now) = store_on_test_clock();
    let address = ed25519_address(1);
    states.insert(address, rekeyed(20));
    advance(&now, 60);
    assert_eq!(states.snapshot(&address), Some(rekeyed(20)));
    advance(&now, 1);
    assert_eq!(states.snapshot(&address), None);
}

#[test]
fn recording_again_restarts_the_age() {
    let (states, now) = store_on_test_clock();
    let address = ed25519_address(1);
    states.insert(address, rekeyed(20));
    advance(&now, 50);
    states.insert(address, rekeyed(20));
    advance(&now, 50);
    assert_eq!(states.snapshot(&address), Some(rekeyed(20)));
}

#[test]
fn an_ignored_older_snapshot_does_not_restart_the_age() {
    let (states, now) = store_on_test_clock();
    let address = ed25519_address(1);
    states.insert(address, rekeyed(20));
    advance(&now, 50);
    states.insert(address, rekeyed(10));
    advance(&now, 11);
    assert_eq!(states.snapshot(&address), None);
}

#[test]
fn own_key_is_refused_once_the_snapshot_expires() {
    let (states, now) = store_on_test_clock();
    let states = Arc::new(states);
    let address = ed25519_address(1);
    states.insert(
        address,
        AuthSnapshot {
            state: AuthState::NotRekeyed,
            round: 5,
        },
    );
    let rule = OwnKey::new(states.clone());
    assert!(matches!(
        rule.decide(&address, &ed25519_key(1)),
        Decision::Allow(_)
    ));
    advance(&now, 61);
    assert_eq!(
        rule.decide(&address, &ed25519_key(1)),
        Decision::Deny(DenyReason::StateUnknown)
    );
}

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
    let states = MemoryAuthStates::new(std::time::Duration::from_secs(3600));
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
    let states = MemoryAuthStates::new(std::time::Duration::from_secs(3600));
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
fn replace_all_forgets_the_rest_and_keeps_a_newer_snapshot() {
    let states = MemoryAuthStates::new(Duration::from_secs(3600));
    let (kept, newer, dropped, added) = (
        ed25519_address(1),
        ed25519_address(2),
        ed25519_address(3),
        ed25519_address(4),
    );
    let not_rekeyed = |round| AuthSnapshot {
        state: AuthState::NotRekeyed,
        round,
    };
    states.insert(kept, not_rekeyed(10));
    states.insert(newer, rekeyed(30));
    states.insert(dropped, not_rekeyed(10));

    states.replace_all([
        (kept, rekeyed(20)),
        (newer, not_rekeyed(20)),
        (added, not_rekeyed(20)),
    ]);

    assert_eq!(states.snapshot(&kept), Some(rekeyed(20)));
    assert_eq!(states.snapshot(&newer), Some(rekeyed(30)));
    assert_eq!(states.snapshot(&dropped), None);
    assert_eq!(states.snapshot(&added), Some(not_rekeyed(20)));
    assert_eq!(states.len(), 3);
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
