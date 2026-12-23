//! Unit tests for the rekey-watching account scan engine
//! (`AlgoOps::fetch_opted_in_accounts_cached_watching_rekeys_with`), over stubbed fetchers. The
//! shared caching and watermark behaviour is covered in `fetch_opted_in_accounts_cached.rs`; these
//! cover the rekey search it adds.

use algo_ops::{
    AccountScanCache, AccountScanPage, AlgoOps, ChangedAddressesPage, QueryMode, ScannedAccount,
};
use algonaut::model::indexer::Transaction;
use algonaut::model::indexer::transaction::TxType;
use anyhow::Result;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

const LIFETIME: Option<u64> = Some(60);

struct Stub {
    full_pages: RefCell<VecDeque<AccountScanPage>>,
    changed_pages: RefCell<VecDeque<ChangedAddressesPage>>,
    rekeyed_pages: RefCell<VecDeque<ChangedAddressesPage>>,
    lookups: HashMap<String, ScannedAccount>,
    rekeyed_calls: RefCell<Vec<(u64, Option<String>)>>,
    lookup_calls: RefCell<Vec<String>>,
}

impl Stub {
    fn new(
        full_pages: Vec<AccountScanPage>,
        changed_pages: Vec<ChangedAddressesPage>,
        rekeyed_pages: Vec<ChangedAddressesPage>,
        lookups: Vec<ScannedAccount>,
    ) -> Self {
        Stub {
            full_pages: RefCell::new(full_pages.into()),
            changed_pages: RefCell::new(changed_pages.into()),
            rekeyed_pages: RefCell::new(rekeyed_pages.into()),
            lookups: lookups
                .into_iter()
                .map(|a| (a.address.clone(), a))
                .collect(),
            rekeyed_calls: RefCell::new(Vec::new()),
            lookup_calls: RefCell::new(Vec::new()),
        }
    }

    fn run(&self, cache: &Mutex<AccountScanCache<ScannedAccount>>, mode: QueryMode, now: u64) {
        AlgoOps::fetch_opted_in_accounts_cached_watching_rekeys_with(
            cache,
            mode,
            LIFETIME,
            now,
            |a: &ScannedAccount| Some(a.clone()),
            |_next| -> Result<AccountScanPage> {
                Ok(self
                    .full_pages
                    .borrow_mut()
                    .pop_front()
                    .expect("no full-scan page scripted"))
            },
            |_min_round, _next| -> Result<ChangedAddressesPage> {
                Ok(self
                    .changed_pages
                    .borrow_mut()
                    .pop_front()
                    .expect("no change-discovery page scripted"))
            },
            |min_round, next| -> Result<ChangedAddressesPage> {
                self.rekeyed_calls
                    .borrow_mut()
                    .push((min_round, next.map(str::to_string)));
                Ok(self
                    .rekeyed_pages
                    .borrow_mut()
                    .pop_front()
                    .expect("no rekey page scripted"))
            },
            |address| -> Result<Option<ScannedAccount>> {
                self.lookup_calls.borrow_mut().push(address.to_string());
                Ok(self.lookups.get(address).cloned())
            },
        )
        .expect("scan should succeed");
    }
}

fn account(address: &str, auth_addr: Option<&str>) -> ScannedAccount {
    ScannedAccount {
        address: address.to_string(),
        local_state: Vec::new(),
        auth_addr: auth_addr.map(str::to_string),
    }
}

fn full(accounts: Vec<ScannedAccount>, round: u64) -> AccountScanPage {
    AccountScanPage {
        accounts,
        next_token: None,
        current_round: round,
    }
}

fn page(addresses: &[&str], next: Option<&str>, round: u64) -> ChangedAddressesPage {
    ChangedAddressesPage {
        addresses: addresses.iter().map(|a| a.to_string()).collect(),
        next_token: next.map(str::to_string),
        current_round: round,
    }
}

fn auth_addr_of(cache: &Mutex<AccountScanCache<ScannedAccount>>, address: &str) -> Option<String> {
    let cache = cache.lock().unwrap();
    cache
        .entries
        .iter()
        .find(|(a, _)| a == address)
        .and_then(|(_, entry)| entry.auth_addr.clone())
}

#[test]
fn full_scan_reads_auth_addr_without_a_rekey_search() {
    let stub = Stub::new(
        vec![full(
            vec![account("A", None), account("B", Some("SIGNER"))],
            100,
        )],
        vec![],
        vec![],
        vec![],
    );
    let cache = Mutex::new(AccountScanCache::new());
    stub.run(&cache, QueryMode::Refresh, 1_000);

    assert_eq!(auth_addr_of(&cache, "A"), None);
    assert_eq!(auth_addr_of(&cache, "B"), Some("SIGNER".to_string()));
    assert!(stub.rekeyed_calls.borrow().is_empty());
}

#[test]
fn refresh_rereads_a_held_account_that_was_rekeyed() {
    let stub = Stub::new(
        vec![full(vec![account("A", None), account("B", None)], 100)],
        vec![page(&[], None, 110)],
        vec![page(&["A"], None, 110)],
        vec![account("A", Some("SIGNER"))],
    );
    let cache = Mutex::new(AccountScanCache::new());
    stub.run(&cache, QueryMode::Refresh, 1_000);
    stub.run(&cache, QueryMode::Refresh, 2_000);

    assert_eq!(*stub.rekeyed_calls.borrow(), vec![(101, None)]);
    assert_eq!(*stub.lookup_calls.borrow(), vec!["A".to_string()]);
    assert_eq!(auth_addr_of(&cache, "A"), Some("SIGNER".to_string()));
    assert_eq!(auth_addr_of(&cache, "B"), None);
    assert_eq!(cache.lock().unwrap().last_round, 110);
}

#[test]
fn refresh_ignores_rekeys_of_accounts_it_does_not_hold() {
    let stub = Stub::new(
        vec![full(vec![account("A", None)], 100)],
        vec![page(&[], None, 110)],
        vec![page(&["STRANGER"], None, 110)],
        vec![],
    );
    let cache = Mutex::new(AccountScanCache::new());
    stub.run(&cache, QueryMode::Refresh, 1_000);
    stub.run(&cache, QueryMode::Refresh, 2_000);

    assert!(stub.lookup_calls.borrow().is_empty());
    assert_eq!(cache.lock().unwrap().entries.len(), 1);
}

#[test]
fn an_account_found_by_both_searches_is_read_once() {
    let stub = Stub::new(
        vec![full(vec![account("A", None)], 100)],
        vec![page(&["A"], None, 110)],
        vec![page(&["A"], None, 110)],
        vec![account("A", Some("SIGNER"))],
    );
    let cache = Mutex::new(AccountScanCache::new());
    stub.run(&cache, QueryMode::Refresh, 1_000);
    stub.run(&cache, QueryMode::Refresh, 2_000);

    assert_eq!(*stub.lookup_calls.borrow(), vec!["A".to_string()]);
}

#[test]
fn rekey_search_pages_and_the_watermark_is_the_lower_of_the_two_searches() {
    let stub = Stub::new(
        vec![full(vec![account("A", None), account("B", None)], 100)],
        vec![page(&[], None, 120)],
        vec![page(&["A"], Some("t1"), 112), page(&["B"], None, 115)],
        vec![account("A", Some("S1")), account("B", Some("S2"))],
    );
    let cache = Mutex::new(AccountScanCache::new());
    stub.run(&cache, QueryMode::Refresh, 1_000);
    stub.run(&cache, QueryMode::Refresh, 2_000);

    assert_eq!(
        *stub.rekeyed_calls.borrow(),
        vec![(101, None), (101, Some("t1".to_string()))]
    );
    assert_eq!(auth_addr_of(&cache, "B"), Some("S2".to_string()));
    assert_eq!(cache.lock().unwrap().last_round, 115);
}

#[test]
fn a_fresh_refresh_makes_no_rekey_search() {
    let stub = Stub::new(
        vec![full(vec![account("A", None)], 100)],
        vec![],
        vec![],
        vec![],
    );
    let cache = Mutex::new(AccountScanCache::new());
    stub.run(&cache, QueryMode::Refresh, 1_000);
    stub.run(&cache, QueryMode::Refresh, 1_010);

    assert!(stub.rekeyed_calls.borrow().is_empty());
}

fn pay(sender: &str, rekey_to: Option<&str>) -> Transaction {
    let mut txn = Transaction::new(1_000, 1, 1_000, sender.to_string(), TxType::Pay);
    txn.rekey_to = rekey_to.map(str::to_string);
    txn
}

#[test]
fn collect_rekeyed_addresses_takes_rekeying_senders_including_inner_txns() {
    let mut outer = pay("OUTER", None);
    outer.inner_txns = Some(vec![
        pay("INNER_REKEYED", Some("X")),
        pay("INNER_PLAIN", None),
    ]);
    let mut out = Vec::new();
    AlgoOps::collect_rekeyed_addresses(&pay("REKEYED", Some("X")), &mut out);
    AlgoOps::collect_rekeyed_addresses(&outer, &mut out);
    AlgoOps::collect_rekeyed_addresses(&pay("EMPTY", Some("")), &mut out);

    assert_eq!(
        out,
        vec!["REKEYED".to_string(), "INNER_REKEYED".to_string()]
    );
}
