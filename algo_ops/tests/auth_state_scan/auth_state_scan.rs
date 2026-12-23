//! Unit tests for `AuthStateScan`'s store handling, with the scan and the algod read stubbed.

use algo_ops::blockchain_address_auth::{
    AddressAuthority, AlgorandAddress, AuthSnapshot, AuthState, AuthStates, Decision, DenyReason,
    OwnKey, TypedPublicKey,
};
use algo_ops::{AccountScanCache, AuthStateScan, ScannedAccount};
use std::sync::Mutex;

fn public_key(seed: u8) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn address(seed: u8) -> AlgorandAddress {
    AlgorandAddress::from_bytes(public_key(seed))
}

/// A stub scan: sets the cache to `entries` at `round`, as a refresh that reached the network.
fn scanned(
    entries: Vec<(AlgorandAddress, AuthState)>,
    round: u64,
) -> impl FnOnce(&Mutex<AccountScanCache<AuthState>>, Option<u64>) -> anyhow::Result<()> {
    move |cache, _lifetime| {
        let mut cache = cache.lock().unwrap();
        cache.entries = entries
            .into_iter()
            .map(|(a, s)| (a.to_string(), s))
            .collect();
        cache.last_round = round;
        cache.last_updated += 1;
        Ok(())
    }
}

/// A stub scan that stays within its freshness window: leaves the cache as it is.
fn fresh(
    _cache: &Mutex<AccountScanCache<AuthState>>,
    _lifetime: Option<u64>,
) -> anyhow::Result<()> {
    Ok(())
}

fn rekeyed_to(seed: u8) -> AuthState {
    AuthState::RekeyedTo {
        auth_addr: address(seed),
        multisig: None,
    }
}

fn snapshot(state: AuthState, round: u64) -> Option<AuthSnapshot> {
    Some(AuthSnapshot { state, round })
}

#[test]
fn a_refresh_fills_the_store_at_the_scan_round() {
    let scan = AuthStateScan::new(7, None, std::time::Duration::from_secs(3600)).unwrap();
    scan.refresh_with(scanned(
        vec![
            (address(1), AuthState::NotRekeyed),
            (address(2), rekeyed_to(9)),
        ],
        100,
    ))
    .unwrap();

    let states = scan.states();
    assert_eq!(
        states.snapshot(&address(1)),
        snapshot(AuthState::NotRekeyed, 100)
    );
    assert_eq!(states.snapshot(&address(2)), snapshot(rekeyed_to(9), 100));
    assert_eq!(scan.round().unwrap(), 100);
}

#[test]
fn the_rules_decide_from_the_filled_store() {
    let scan = AuthStateScan::new(7, None, std::time::Duration::from_secs(3600)).unwrap();
    scan.refresh_with(scanned(
        vec![
            (address(1), AuthState::NotRekeyed),
            (address(2), rekeyed_to(9)),
        ],
        100,
    ))
    .unwrap();
    let rule = OwnKey::new(scan.states());
    let key = |seed| TypedPublicKey::ed25519(public_key(seed)).unwrap();

    assert!(matches!(
        rule.decide(&address(1), &key(1)),
        Decision::Allow(_)
    ));
    assert_eq!(
        rule.decide(&address(2), &key(2)),
        Decision::Deny(DenyReason::Rekeyed { round: 100 })
    );
    assert_eq!(
        rule.decide(&address(3), &key(3)),
        Decision::Deny(DenyReason::StateUnknown)
    );
}

#[test]
fn an_account_that_leaves_the_set_is_dropped() {
    let scan = AuthStateScan::new(7, None, std::time::Duration::from_secs(3600)).unwrap();
    scan.refresh_with(scanned(
        vec![
            (address(1), AuthState::NotRekeyed),
            (address(2), AuthState::NotRekeyed),
        ],
        100,
    ))
    .unwrap();
    scan.refresh_with(scanned(vec![(address(1), rekeyed_to(9))], 110))
        .unwrap();

    let states = scan.states();
    assert_eq!(states.snapshot(&address(1)), snapshot(rekeyed_to(9), 110));
    assert_eq!(states.snapshot(&address(2)), None);
}

#[test]
fn a_lookup_lasts_until_the_next_refresh_that_reaches_the_network() {
    let scan = AuthStateScan::new(7, None, std::time::Duration::from_secs(3600)).unwrap();
    scan.refresh_with(scanned(vec![(address(1), AuthState::NotRekeyed)], 100))
        .unwrap();
    let looked_up = scan
        .lookup_with(&address(5), |text| {
            assert_eq!(text, address(5).to_string());
            Ok(AuthSnapshot {
                state: AuthState::NotRekeyed,
                round: 105,
            })
        })
        .unwrap();
    assert_eq!(Some(looked_up), scan.states().snapshot(&address(5)));

    scan.refresh_with(fresh).unwrap();
    assert!(scan.states().snapshot(&address(5)).is_some());

    scan.refresh_with(scanned(vec![(address(1), AuthState::NotRekeyed)], 110))
        .unwrap();
    assert_eq!(scan.states().snapshot(&address(5)), None);
}

#[test]
fn a_newer_lookup_of_a_scanned_account_survives_an_older_scan() {
    let scan = AuthStateScan::new(7, None, std::time::Duration::from_secs(3600)).unwrap();
    scan.refresh_with(scanned(vec![(address(1), AuthState::NotRekeyed)], 100))
        .unwrap();
    scan.lookup_with(&address(1), |_| {
        Ok(AuthSnapshot {
            state: rekeyed_to(9),
            round: 120,
        })
    })
    .unwrap();
    scan.refresh_with(scanned(vec![(address(1), AuthState::NotRekeyed)], 110))
        .unwrap();

    assert_eq!(
        scan.states().snapshot(&address(1)),
        snapshot(rekeyed_to(9), 120)
    );
}

#[test]
fn a_failed_lookup_adds_nothing() {
    let scan = AuthStateScan::new(7, None, std::time::Duration::from_secs(3600)).unwrap();
    assert!(
        scan.lookup_with(&address(5), |_| Err(anyhow::anyhow!("algod down")))
            .is_err()
    );
    assert_eq!(scan.states().len(), 0);
}

#[test]
fn ingest_reads_the_auth_addr_and_drops_a_malformed_one() {
    let account = |auth_addr: Option<String>| ScannedAccount {
        address: address(1).to_string(),
        local_state: Vec::new(),
        auth_addr,
    };
    assert_eq!(
        AuthStateScan::ingest(&account(None)),
        Some(AuthState::NotRekeyed)
    );
    assert_eq!(
        AuthStateScan::ingest(&account(Some(address(9).to_string()))),
        Some(rekeyed_to(9))
    );
    assert_eq!(
        AuthStateScan::ingest(&account(Some("NOT_AN_ADDRESS".into()))),
        None
    );
}

#[test]
fn max_age_must_exceed_the_cache_lifetime() {
    use std::time::Duration;
    assert!(AuthStateScan::new(7, Some(60), Duration::from_secs(60)).is_err());
    assert!(AuthStateScan::new(7, Some(60), Duration::from_secs(90)).is_ok());
    assert!(AuthStateScan::new(7, None, Duration::from_secs(1)).is_ok());
}

#[test]
fn failing_refreshes_make_the_store_refuse_once_max_age_passes() {
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    let now = Arc::new(Mutex::new(Instant::now()));
    let clock = Arc::clone(&now);
    let scan = AuthStateScan::with_clock(
        7,
        None,
        Duration::from_secs(90),
        Arc::new(move || *clock.lock().unwrap()),
    );
    let advance = |secs| *now.lock().unwrap() += Duration::from_secs(secs);
    let unreachable = |_: &Mutex<AccountScanCache<AuthState>>,
                       _: Option<u64>|
     -> anyhow::Result<()> { Err(anyhow::anyhow!("indexer unreachable")) };

    scan.refresh_with(scanned(vec![(address(1), AuthState::NotRekeyed)], 100))
        .unwrap();
    advance(60);
    assert!(scan.refresh_with(unreachable).is_err());
    assert!(scan.states().snapshot(&address(1)).is_some());
    advance(31);
    assert!(scan.refresh_with(unreachable).is_err());
    assert_eq!(scan.states().snapshot(&address(1)), None);

    scan.refresh_with(scanned(vec![(address(1), AuthState::NotRekeyed)], 130))
        .unwrap();
    assert_eq!(
        scan.states().snapshot(&address(1)),
        snapshot(AuthState::NotRekeyed, 130)
    );
}
