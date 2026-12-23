//! Localnet test for `AuthStateScan`: an account opted into an app is filled in as not rekeyed by
//! the first scan, a later rekey reaches the store on an incremental refresh, and an address
//! outside the app is filled in by `lookup`. In the `integration` target; run with
//! `cargo test --test integration`.

use std::time::Duration;

use algo_ops::blockchain_address_auth::{
    AddressAuthority, AuthSnapshot, AuthState, AuthStates, Decision, DenyReason, OwnKey,
    TypedPublicKey,
};
use algo_ops::{AlgoOps, AuthStateScan, QueryMode};
use algonaut::transaction::account::Account;

use crate::auth_snapshot_localnet::{address_of, funded_account, funder, rekey};
use crate::fetch_opted_in_accounts_cached_localnet::{OPTIN_APPROVAL, OPTIN_ARC56, OPTIN_CLEAR};
use crate::support::test_util::{self, localnet_config};

/// Refreshes `scan` until `done` holds for its store, or about 20 seconds pass (the indexer lags
/// algod). Returns whether it held.
fn refresh_until(
    scan: &AuthStateScan,
    ops: &AlgoOps,
    done: impl Fn(&dyn AuthStates) -> bool,
) -> bool {
    let states = scan.states();
    for _ in 0..40 {
        scan.refresh(ops, QueryMode::Refresh)
            .expect("refreshing the auth state scan");
        if done(states.as_ref()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

fn state_of(states: &dyn AuthStates, account: &Account) -> Option<AuthState> {
    states
        .snapshot(&address_of(account))
        .map(|snapshot| snapshot.state)
}

#[test]
#[cfg(not(target_os = "ios"))]
pub fn scan_tracks_a_rekey_and_lookup_fills_an_outsider() {
    let funder = funder();
    let approval = funder
        .compile_teal(OPTIN_APPROVAL)
        .expect("compile approval");
    let clear = funder.compile_teal(OPTIN_CLEAR).expect("compile clear");
    let app_id = funder
        .deploy_app(&approval, &clear, None, None, &[], "noop", OPTIN_ARC56)
        .expect("deploy opt-in app")
        .expect("created app id");

    let member = funded_account(&funder);
    let member_ops = test_util::ops_from_mnemonic(
        &member.address().to_string(),
        &member.mnemonic(),
        localnet_config(),
    );
    member_ops.opt_in_app(app_id).expect("member opt-in");

    let scan = AuthStateScan::new(app_id, None, std::time::Duration::from_secs(3600)).unwrap();
    assert!(
        refresh_until(&scan, &funder, |states| state_of(states, &member)
            == Some(AuthState::NotRekeyed)),
        "the first scan should fill the member in as not rekeyed"
    );
    let first_round = scan.round().unwrap();

    let signer = Account::generate();
    rekey(&member, &address_of(&signer));
    let rekeyed = AuthState::RekeyedTo {
        auth_addr: address_of(&signer),
        multisig: None,
    };
    assert!(
        refresh_until(&scan, &funder, |states| state_of(states, &member)
            == Some(rekeyed.clone())),
        "an incremental refresh should pick up the rekey"
    );
    assert!(scan.round().unwrap() > first_round);
    let own_key = TypedPublicKey::ed25519(member.address().0).unwrap();
    assert!(matches!(
        OwnKey::new(scan.states()).decide(&address_of(&member), &own_key),
        Decision::Deny(DenyReason::Rekeyed { .. })
    ));

    let outsider = funded_account(&funder);
    assert_eq!(scan.states().snapshot(&address_of(&outsider)), None);
    let AuthSnapshot { state, .. } = scan
        .lookup(&funder, &address_of(&outsider))
        .expect("looking up an outsider");
    assert_eq!(state, AuthState::NotRekeyed);
    assert_eq!(
        state_of(scan.states().as_ref(), &outsider),
        Some(AuthState::NotRekeyed)
    );

    funder.delete_app(app_id).expect("delete opt-in app");
}
