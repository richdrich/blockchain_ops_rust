//! Unit tests for the incremental cached opted-in-account scanner engine
//! (`AlgoOps::fetch_opted_in_accounts_cached_with`). The engine takes its three network operations as
//! injected closures and the wall-clock as `now`, so these exercise the caching / freshness /
//! watermark / revisit logic deterministically with a stubbed, request-counting indexer — no node, no
//! time, no network. Behaviour against a real indexer lives in the `integration` bucket
//! (`fetch_opted_in_accounts_cached_localnet.rs`). The engine is exposed only under the `test-support`
//! feature (enabled for this crate's own test build).

use algo_ops::{
    AccountScanCache, AccountScanPage, AlgoOps, ChangedAddressesPage, QueryMode, ScannedAccount,
};
use anyhow::Result;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

// A stubbed indexer for the three injected operations: it hands back scripted queues of full-scan and
// change-discovery pages (one per call, in order) and a scripted map of per-account re-reads, and
// records every call so a test can assert the min-round watermark was honoured and count requests.
struct StubIndexer {
    full_pages: RefCell<VecDeque<AccountScanPage>>,
    changed_pages: RefCell<VecDeque<ChangedAddressesPage>>,
    lookups: RefCell<HashMap<String, Option<ScannedAccount>>>,
    full_calls: RefCell<Vec<Option<String>>>,
    changed_calls: RefCell<Vec<(u64, Option<String>)>>,
    lookup_calls: RefCell<Vec<String>>,
}

impl StubIndexer {
    fn new(
        full_pages: Vec<AccountScanPage>,
        changed_pages: Vec<ChangedAddressesPage>,
        lookups: Vec<(&str, Option<ScannedAccount>)>,
    ) -> Self {
        StubIndexer {
            full_pages: RefCell::new(full_pages.into()),
            changed_pages: RefCell::new(changed_pages.into()),
            lookups: RefCell::new(
                lookups
                    .into_iter()
                    .map(|(a, r)| (a.to_string(), r))
                    .collect(),
            ),
            full_calls: RefCell::new(Vec::new()),
            changed_calls: RefCell::new(Vec::new()),
            lookup_calls: RefCell::new(Vec::new()),
        }
    }

    fn full_page(&self, next: Option<&str>) -> Result<AccountScanPage> {
        self.full_calls.borrow_mut().push(next.map(str::to_string));
        Ok(self
            .full_pages
            .borrow_mut()
            .pop_front()
            .expect("stub ran out of scripted full-scan pages"))
    }

    fn changed_page(&self, min_round: u64, next: Option<&str>) -> Result<ChangedAddressesPage> {
        self.changed_calls
            .borrow_mut()
            .push((min_round, next.map(str::to_string)));
        Ok(self
            .changed_pages
            .borrow_mut()
            .pop_front()
            .expect("stub ran out of scripted change-discovery pages"))
    }

    fn lookup(&self, address: &str) -> Result<Option<ScannedAccount>> {
        self.lookup_calls.borrow_mut().push(address.to_string());
        Ok(self.lookups.borrow().get(address).cloned().unwrap_or(None))
    }
}

fn acct(address: &str, key: &str, value: &str) -> ScannedAccount {
    ScannedAccount {
        address: address.to_string(),
        local_state: vec![(key.to_string(), value.to_string())],
        auth_addr: None,
    }
}

fn full_page(
    accounts: Vec<ScannedAccount>,
    next: Option<&str>,
    current_round: u64,
) -> AccountScanPage {
    AccountScanPage {
        accounts,
        next_token: next.map(str::to_string),
        current_round,
    }
}

fn changed_page(
    addresses: &[&str],
    next: Option<&str>,
    current_round: u64,
) -> ChangedAddressesPage {
    ChangedAddressesPage {
        addresses: addresses.iter().map(|a| a.to_string()).collect(),
        next_token: next.map(str::to_string),
        current_round,
    }
}

// `ingest` that keeps every account as-is — the default for tests that only care about the
// fetch/cache mechanics.
fn keep_all(a: &ScannedAccount) -> Option<ScannedAccount> {
    Some(a.clone())
}

// Drive the engine over a stub, wiring its three operations to the injected closures.
fn run(
    cache: &Mutex<AccountScanCache<ScannedAccount>>,
    mode: QueryMode,
    lifetime: Option<u64>,
    now: u64,
    stub: &StubIndexer,
    ingest: impl Fn(&ScannedAccount) -> Option<ScannedAccount>,
) {
    AlgoOps::fetch_opted_in_accounts_cached_with(
        cache,
        mode,
        lifetime,
        now,
        ingest,
        |next| stub.full_page(next),
        |min_round, next| stub.changed_page(min_round, next),
        |address| stub.lookup(address),
    )
    .expect("account scan should succeed");
}

#[test]
fn full_scan_bootstrap_populates_empty_cache() {
    let cache = Mutex::new(AccountScanCache::<ScannedAccount>::new());
    let stub = StubIndexer::new(
        vec![full_page(
            vec![acct("A", "bit", "1"), acct("B", "bit", "0")],
            None,
            8,
        )],
        vec![],
        vec![],
    );

    run(&cache, QueryMode::Refresh, Some(60), 1_000, &stub, keep_all);

    // A never-scanned cache does a full scan: one full page, no change-discovery, no re-reads.
    assert_eq!(stub.full_calls.borrow().clone(), vec![None]);
    assert!(stub.changed_calls.borrow().is_empty());
    assert!(stub.lookup_calls.borrow().is_empty());

    let cache = cache.lock().unwrap();
    assert_eq!(
        cache.entries,
        vec![
            ("A".to_string(), acct("A", "bit", "1")),
            ("B".to_string(), acct("B", "bit", "0")),
        ]
    );
    // The watermark advances to the indexer's current-round, stamped fresh.
    assert_eq!(cache.last_round, 8);
    assert_eq!(cache.last_updated, 1_000);
}

#[test]
fn incremental_refresh_rereads_only_changed_accounts() {
    // A cache already scanned through round 10, holding two accounts.
    let cache = Mutex::new(AccountScanCache {
        last_round: 10,
        last_updated: 100,
        entries: vec![
            ("A".to_string(), acct("A", "bit", "0")),
            ("B".to_string(), acct("B", "bit", "0")),
        ],
    });
    // Only B was touched past the watermark; its bit flipped to 1.
    let stub = StubIndexer::new(
        vec![],
        vec![changed_page(&["B"], None, 13)],
        vec![("B", Some(acct("B", "bit", "1")))],
    );

    // No freshness window → the refresh always runs incrementally.
    run(&cache, QueryMode::Refresh, None, 1_000, &stub, keep_all);

    // No full scan; change discovery starts strictly past the watermark (10 → min_round 11); only the
    // one changed account is re-read.
    assert!(stub.full_calls.borrow().is_empty());
    assert_eq!(stub.changed_calls.borrow().clone(), vec![(11, None)]);
    assert_eq!(stub.lookup_calls.borrow().clone(), vec!["B".to_string()]);

    let cache = cache.lock().unwrap();
    // A is left untouched; B is replaced in place (no duplicate entry).
    assert_eq!(
        cache.entries,
        vec![
            ("A".to_string(), acct("A", "bit", "0")),
            ("B".to_string(), acct("B", "bit", "1")),
        ]
    );
    assert_eq!(cache.last_round, 13);
    assert_eq!(cache.last_updated, 1_000);
}

#[test]
fn fresh_refresh_degrades_to_cache_only_with_no_network() {
    // Scanned 5 seconds ago with a 60 s lifetime, so the cache is fresh.
    let cache = Mutex::new(AccountScanCache {
        last_round: 10,
        last_updated: 995,
        entries: vec![("A".to_string(), acct("A", "bit", "1"))],
    });
    let stub = StubIndexer::new(vec![], vec![], vec![]);

    run(&cache, QueryMode::Refresh, Some(60), 1_000, &stub, keep_all);

    // Zero network of any kind, and the cache is left exactly as it was.
    assert!(stub.full_calls.borrow().is_empty());
    assert!(stub.changed_calls.borrow().is_empty());
    assert!(stub.lookup_calls.borrow().is_empty());
    let cache = cache.lock().unwrap();
    assert_eq!(
        cache.entries,
        vec![("A".to_string(), acct("A", "bit", "1"))]
    );
    assert_eq!(cache.last_round, 10);
    assert_eq!(cache.last_updated, 995);
}

#[test]
fn cache_only_never_fetches_even_when_stale() {
    // Old stamp and a tiny lifetime — stale, but CacheOnly still never fetches.
    let cache = Mutex::new(AccountScanCache {
        last_round: 10,
        last_updated: 100,
        entries: vec![("A".to_string(), acct("A", "bit", "1"))],
    });
    let stub = StubIndexer::new(vec![], vec![], vec![]);

    run(
        &cache,
        QueryMode::CacheOnly,
        Some(1),
        1_000,
        &stub,
        keep_all,
    );

    assert!(stub.full_calls.borrow().is_empty());
    assert!(stub.changed_calls.borrow().is_empty());
    assert!(stub.lookup_calls.borrow().is_empty());
    let cache = cache.lock().unwrap();
    assert_eq!(
        cache.entries,
        vec![("A".to_string(), acct("A", "bit", "1"))]
    );
    assert_eq!(cache.last_round, 10);
    assert_eq!(cache.last_updated, 100);
}

#[test]
fn force_full_discards_the_cache_and_rebuilds() {
    // A populated cache scanned through round 50.
    let cache = Mutex::new(AccountScanCache {
        last_round: 50,
        last_updated: 100,
        entries: vec![
            ("OLD1".to_string(), acct("OLD1", "bit", "1")),
            ("OLD2".to_string(), acct("OLD2", "bit", "1")),
        ],
    });
    let stub = StubIndexer::new(
        vec![full_page(vec![acct("A", "bit", "1")], None, 55)],
        vec![],
        vec![],
    );

    run(
        &cache,
        QueryMode::ForceFull,
        Some(60),
        1_000,
        &stub,
        keep_all,
    );

    // Rebuilt with a full scan (no next token), discarding the old entries — even though the cache was
    // fresh (ForceFull ignores freshness).
    assert_eq!(stub.full_calls.borrow().clone(), vec![None]);
    let cache = cache.lock().unwrap();
    assert_eq!(
        cache.entries,
        vec![("A".to_string(), acct("A", "bit", "1"))]
    );
    assert_eq!(cache.last_round, 55);
    assert_eq!(cache.last_updated, 1_000);
}

#[test]
fn incremental_opt_out_removes_the_account() {
    // A was cached; it opts out past the watermark, so its re-read returns None.
    let cache = Mutex::new(AccountScanCache {
        last_round: 10,
        last_updated: 100,
        entries: vec![
            ("A".to_string(), acct("A", "bit", "1")),
            ("B".to_string(), acct("B", "bit", "1")),
        ],
    });
    let stub = StubIndexer::new(
        vec![],
        vec![changed_page(&["A"], None, 12)],
        vec![("A", None)],
    );

    run(&cache, QueryMode::Refresh, None, 1_000, &stub, keep_all);

    assert_eq!(stub.lookup_calls.borrow().clone(), vec!["A".to_string()]);
    let cache = cache.lock().unwrap();
    // A is dropped; B (untouched) remains.
    assert_eq!(
        cache.entries,
        vec![("B".to_string(), acct("B", "bit", "1"))]
    );
    assert_eq!(cache.last_round, 12);
}

#[test]
fn incremental_ingest_returning_none_removes_the_account() {
    // A's re-read succeeds, but the caller's ingest now rejects it (e.g. its membership bit cleared),
    // so it is removed from the set just like an opt-out.
    let cache = Mutex::new(AccountScanCache {
        last_round: 10,
        last_updated: 100,
        entries: vec![("A".to_string(), acct("A", "bit", "1"))],
    });
    let stub = StubIndexer::new(
        vec![],
        vec![changed_page(&["A"], None, 12)],
        vec![("A", Some(acct("A", "bit", "0")))],
    );

    // Keep only accounts whose `bit` is "1".
    run(&cache, QueryMode::Refresh, None, 1_000, &stub, |a| {
        (a.local_state.iter().any(|(k, v)| k == "bit" && v == "1")).then(|| a.clone())
    });

    let cache = cache.lock().unwrap();
    assert!(cache.entries.is_empty(), "a rejected re-read is removed");
    assert_eq!(cache.last_round, 12);
}

#[test]
fn paginated_full_scan_follows_next_token_and_watermarks_the_min_round() {
    let cache = Mutex::new(AccountScanCache::<ScannedAccount>::new());
    let stub = StubIndexer::new(
        vec![
            full_page(vec![acct("A", "bit", "1")], Some("page2"), 20),
            full_page(vec![acct("B", "bit", "1")], None, 22),
        ],
        vec![],
        vec![],
    );

    run(&cache, QueryMode::Refresh, Some(60), 1_000, &stub, keep_all);

    // Two pages: the second call carries the first page's next token.
    assert_eq!(
        stub.full_calls.borrow().clone(),
        vec![None, Some("page2".to_string())]
    );
    let cache = cache.lock().unwrap();
    assert_eq!(cache.entries.len(), 2);
    // A full scan watermarks at the *minimum* current-round across its pages (20, not 22): accounts
    // are mutable and paged by address, so anchoring low lets the next incremental refresh re-catch
    // anything a later page raced past mid-scan.
    assert_eq!(cache.last_round, 20);
}

#[test]
fn full_scan_watermark_lets_next_refresh_recatch_a_mid_scan_change() {
    // A two-page bootstrap where the pages advance the chain (page 1 at round 20, page 2 at 22). The
    // watermark anchors at the minimum (20), so a following stale refresh discovers changes from round
    // 21 on — re-catching an account whose opt-in landed on an already-traversed page during the
    // bootstrap. Anchoring at the max (22) would start the next refresh at 23 and miss it forever.
    let cache = Mutex::new(AccountScanCache::<ScannedAccount>::new());
    let stub = StubIndexer::new(
        vec![
            full_page(vec![acct("A", "bit", "1")], Some("page2"), 20),
            full_page(vec![acct("B", "bit", "1")], None, 22),
        ],
        // The racer C opted in at round 21 (during the bootstrap) but sorted before the cursor, so the
        // full scan missed it; the next refresh's change discovery surfaces it.
        vec![changed_page(&["C"], None, 25)],
        vec![("C", Some(acct("C", "bit", "1")))],
    );

    run(&cache, QueryMode::Refresh, None, 1_000, &stub, keep_all);
    assert_eq!(cache.lock().unwrap().last_round, 20);

    // Stale refresh: change discovery must start at min_round 21 (watermark 20 + 1), catching C.
    run(&cache, QueryMode::Refresh, None, 2_000, &stub, keep_all);
    assert_eq!(stub.changed_calls.borrow().clone(), vec![(21, None)]);
    let cache = cache.lock().unwrap();
    assert!(
        cache.entries.iter().any(|(a, _)| a == "C"),
        "the mid-scan opt-in must be re-caught by the next incremental refresh"
    );
    assert_eq!(cache.last_round, 25);
}

#[test]
fn incremental_change_discovery_paginates_from_watermark_and_dedups_addresses() {
    // A multi-page change-discovery scan: every page carries the same min-round floor, an address
    // repeated across pages is re-read once, and the watermark ends at the greatest current-round.
    let cache = Mutex::new(AccountScanCache {
        last_round: 30,
        last_updated: 100,
        entries: vec![("A".to_string(), acct("A", "bit", "0"))],
    });
    let stub = StubIndexer::new(
        vec![],
        vec![
            changed_page(&["A", "B"], Some("p2"), 40),
            // "A" appears again on the next page — it must not be re-read twice.
            changed_page(&["A"], None, 41),
        ],
        vec![
            ("A", Some(acct("A", "bit", "1"))),
            ("B", Some(acct("B", "bit", "1"))),
        ],
    );

    run(&cache, QueryMode::Refresh, None, 1_000, &stub, keep_all);

    // Both change-discovery pages fetch from the same floor (watermark 30 → min_round 31).
    assert_eq!(
        stub.changed_calls.borrow().clone(),
        vec![(31, None), (31, Some("p2".to_string()))]
    );
    // Each distinct changed address is re-read exactly once (A deduped across the two pages).
    assert_eq!(
        stub.lookup_calls.borrow().clone(),
        vec!["A".to_string(), "B".to_string()]
    );
    let cache = cache.lock().unwrap();
    assert_eq!(
        cache.entries,
        vec![
            ("A".to_string(), acct("A", "bit", "1")),
            ("B".to_string(), acct("B", "bit", "1")),
        ]
    );
    assert_eq!(cache.last_round, 41);
}

#[test]
fn empty_scan_still_stamps_watermark_so_next_refresh_is_incremental() {
    // A full scan that matches nothing must still record it scanned (last_updated > 0) and where the
    // chain was (last_round), so a later stale refresh runs incrementally rather than re-bootstrapping.
    let cache = Mutex::new(AccountScanCache::<ScannedAccount>::new());
    let stub = StubIndexer::new(
        vec![full_page(vec![], None, 15)],
        vec![changed_page(&["A"], None, 21)],
        vec![("A", Some(acct("A", "bit", "1")))],
    );

    // First: full scan, matches nothing, but stamps the watermark.
    run(&cache, QueryMode::Refresh, None, 1_000, &stub, keep_all);
    {
        let cache = cache.lock().unwrap();
        assert!(cache.entries.is_empty());
        assert_eq!(cache.last_round, 15);
        assert_eq!(cache.last_updated, 1_000);
    }

    // Second: a stale refresh discovers changes from the stamped watermark (15 → min_round 16),
    // never re-running the full scan.
    run(&cache, QueryMode::Refresh, None, 2_000, &stub, keep_all);

    assert_eq!(stub.full_calls.borrow().clone(), vec![None]);
    assert_eq!(stub.changed_calls.borrow().clone(), vec![(16, None)]);
    let cache = cache.lock().unwrap();
    assert_eq!(
        cache.entries,
        vec![("A".to_string(), acct("A", "bit", "1"))]
    );
    assert_eq!(cache.last_round, 21);
}

#[test]
fn each_page_and_re_read_is_one_request() {
    // The per-request counter increments once per outbound request; in the engine that means one call
    // per full-scan page, per change-discovery page, and per account re-read. Count them via the stub:
    // a bootstrap here is one full page, then an incremental refresh is one change page + two re-reads.
    let cache = Mutex::new(AccountScanCache::<ScannedAccount>::new());
    let stub = StubIndexer::new(
        vec![full_page(vec![acct("A", "bit", "1")], None, 10)],
        vec![changed_page(&["A", "B"], None, 20)],
        vec![
            ("A", Some(acct("A", "bit", "1"))),
            ("B", Some(acct("B", "bit", "1"))),
        ],
    );

    // Bootstrap (full scan): one request.
    run(&cache, QueryMode::Refresh, None, 1_000, &stub, keep_all);
    // Incremental refresh: one change-discovery page + one re-read per changed account.
    run(&cache, QueryMode::Refresh, None, 2_000, &stub, keep_all);

    let total = stub.full_calls.borrow().len()
        + stub.changed_calls.borrow().len()
        + stub.lookup_calls.borrow().len();
    // 1 full page + 1 change page + 2 re-reads = 4 outbound requests.
    assert_eq!(total, 4);
}

// `collect_changed_addresses` is exposed under `test-support`; build indexer `Transaction` values
// with the algonaut model constructors to guard the address walk directly.
use algonaut::model::indexer::transaction::TxType;
use algonaut::model::indexer::{OnCompletion, Transaction, TransactionApplication};

// An application-call transaction from `sender` against `app_id`, referencing `accounts` as foreign
// accounts (the admin-sets-another-account's-bit shape).
fn appl_txn(sender: &str, app_id: u64, accounts: &[&str]) -> Transaction {
    let mut app = TransactionApplication::new(app_id, OnCompletion::Noop);
    if !accounts.is_empty() {
        app.accounts = Some(accounts.iter().map(|a| a.to_string()).collect());
    }
    let mut txn = Transaction::new(1_000, 1, 1_000, sender.to_string(), TxType::Appl);
    txn.application_transaction = Some(Box::new(app));
    txn
}

#[test]
fn collect_changed_addresses_walks_sender_foreign_accounts_and_inner_txns() {
    // The production path the Bingle membership cache depends on: an *admin* app-call (sender = ADMIN)
    // that sets a *different* account's local-state bit — the changed account rides in the app-call's
    // foreign `accounts` array, not as the sender. The walk must still surface it (plus the sender),
    // and recurse into inner transactions, or the incremental refresh would never re-read it.
    let mut inner = appl_txn("INNER_SENDER", 42, &[]);
    inner.application_transaction = None; // a plain inner payment carrying only its sender

    let mut txn = appl_txn("ADMIN", 42, &["MEMBER_A", "MEMBER_B"]);
    txn.inner_txns = Some(vec![inner]);

    let mut out = Vec::new();
    AlgoOps::collect_changed_addresses(&txn, &mut out);

    // Sender, both foreign accounts, and the inner txn's sender are all surfaced (order preserved:
    // sender, then foreign accounts, then inner).
    assert_eq!(
        out,
        vec![
            "ADMIN".to_string(),
            "MEMBER_A".to_string(),
            "MEMBER_B".to_string(),
            "INNER_SENDER".to_string(),
        ]
    );
    // Specifically, a foreign account that is *not* the sender is discovered — the case no other test
    // covers.
    assert!(out.contains(&"MEMBER_A".to_string()));
    assert_ne!("MEMBER_A", "ADMIN");
}

#[test]
fn incremental_refresh_rereads_a_foreign_account_set_by_an_admin() {
    // End-to-end through the engine: the change-discovery page carries a member changed only as a
    // foreign account of an admin's app-call. Feeding the addresses `collect_changed_addresses`
    // produced (ADMIN + MEMBER) into a `changed_page`, the engine re-reads MEMBER and picks up its new
    // bit — even though MEMBER never sent a transaction. ADMIN is not opted in, so its re-read is a
    // no-op (None).
    let txn = appl_txn("ADMIN", 42, &["MEMBER"]);
    let mut addresses = Vec::new();
    AlgoOps::collect_changed_addresses(&txn, &mut addresses);
    let addr_refs: Vec<&str> = addresses.iter().map(String::as_str).collect();

    let cache = Mutex::new(AccountScanCache {
        last_round: 10,
        last_updated: 100,
        entries: vec![("MEMBER".to_string(), acct("MEMBER", "bit", "0"))],
    });
    let stub = StubIndexer::new(
        vec![],
        vec![changed_page(&addr_refs, None, 15)],
        vec![
            ("ADMIN", None), // the admin is not opted in — re-read is a no-op
            ("MEMBER", Some(acct("MEMBER", "bit", "1"))),
        ],
    );

    run(&cache, QueryMode::Refresh, None, 1_000, &stub, keep_all);

    // Both surfaced addresses are re-read; only the opted-in member ends up in the set, with its bit
    // flipped by the admin's foreign-account call.
    assert_eq!(
        stub.lookup_calls.borrow().clone(),
        vec!["ADMIN".to_string(), "MEMBER".to_string()]
    );
    let cache = cache.lock().unwrap();
    assert_eq!(
        cache.entries,
        vec![("MEMBER".to_string(), acct("MEMBER", "bit", "1"))]
    );
}

#[test]
fn clear_resets_entries_and_watermark() {
    // `clear` drops the accumulated entries and both watermark fields, so the cache is
    // indistinguishable from a fresh `new()` — the next `Refresh` re-bootstraps with a full scan.
    let mut cache = AccountScanCache {
        last_round: 42,
        last_updated: 1_000,
        entries: vec![("A".to_string(), acct("A", "bit", "1"))],
    };

    cache.clear();

    assert_eq!(cache.last_round, 0);
    assert_eq!(cache.last_updated, 0);
    assert!(cache.entries.is_empty());
    assert_eq!(cache, AccountScanCache::<ScannedAccount>::new());
}

#[test]
fn refresh_after_clear_does_a_full_scan() {
    // Because `clear` zeroes the watermark, a subsequent `Refresh` takes the full-scan (bootstrap)
    // path rather than the incremental one — the same behaviour a `new()` cache gets.
    let cache = Mutex::new(AccountScanCache {
        last_round: 42,
        last_updated: 1_000,
        entries: vec![("STALE".to_string(), acct("STALE", "bit", "1"))],
    });
    cache.lock().unwrap().clear();

    let stub = StubIndexer::new(
        vec![full_page(vec![acct("FRESH", "bit", "1")], None, 50)],
        vec![],
        vec![],
    );
    run(&cache, QueryMode::Refresh, None, 2_000, &stub, keep_all);

    // A full-scan page was fetched (bootstrap), no incremental change-discovery, and the stale entry
    // is gone — replaced by the freshly scanned set.
    assert_eq!(stub.full_calls.borrow().len(), 1);
    assert!(stub.changed_calls.borrow().is_empty());
    let cache = cache.lock().unwrap();
    assert_eq!(
        cache.entries,
        vec![("FRESH".to_string(), acct("FRESH", "bit", "1"))]
    );
    assert_eq!(cache.last_round, 50);
}
