//! An [`AuthStates`](blockchain_address_auth::AuthStates) store kept current from the scan of the
//! accounts opted into one application.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use blockchain_address_auth::{AlgorandAddress, AuthSnapshot, AuthState, Clock, MemoryAuthStates};

use crate::ops::{AccountScanCache, AlgoOps, QueryMode, ScannedAccount};

/// Keeps a [`MemoryAuthStates`] filled with the rekey state of every account opted into one
/// application, for the [`blockchain_address_auth`] rules ([`OwnKey`], [`AuthAddr`],
/// [`Authorities::algorand`]) to decide from.
///
/// [`AuthStateScan::refresh`] runs [`AlgoOps::fetch_opted_in_accounts_cached_watching_rekeys`]: the
/// first call reads every opted-in account, later ones re-read only the accounts that made an
/// application call or were rekeyed since the last one. After each refresh that reached the
/// network, the store holds exactly the opted-in accounts, each with a snapshot at the scan's
/// watermark round; an account that opted out is dropped, so the rules refuse it rather than trust
/// a state no longer tracked.
///
/// [`AuthStateScan::lookup`] reads an address outside the scanned set from algod and adds it.
/// Such a snapshot is not tracked for rekeys, so it lasts only until the next refresh replaces the
/// store, which bounds its age to one poll interval.
///
/// Every snapshot expires `max_age` after it was recorded (see [`MemoryAuthStates`]); each refresh
/// that reaches the network records the whole set again. So when refreshes keep failing (the
/// indexer is down or unreachable), the store refuses every address once `max_age` has passed,
/// instead of trusting the last state it saw.
///
/// A snapshot rekeyed to a multisig address carries no member list (the account record holds only
/// the multisig address), so [`AuthAddr`] accepts only the multisig address itself until the caller
/// adds the members with [`AuthSnapshot::with_multisig`].
///
/// [`OwnKey`]: blockchain_address_auth::OwnKey
/// [`AuthAddr`]: blockchain_address_auth::AuthAddr
/// [`Authorities::algorand`]: blockchain_address_auth::Authorities::algorand
pub struct AuthStateScan {
    app_id: u64,
    cache_lifetime_secs: Option<u64>,
    cache: Mutex<AccountScanCache<AuthState>>,
    states: Arc<MemoryAuthStates>,
}

impl AuthStateScan {
    /// A scan of the accounts opted into `app_id`, with an empty store. A refresh within
    /// `cache_lifetime_secs` of the last one makes no network call (`None`: every refresh does).
    /// Snapshots expire `max_age` after they are recorded; set it a little above the poll
    /// interval. It must exceed `cache_lifetime_secs`, or snapshots would expire while a refresh
    /// still counts the cache as fresh and doesn't record them again.
    pub fn new(app_id: u64, cache_lifetime_secs: Option<u64>, max_age: Duration) -> Result<Self> {
        if let Some(lifetime) = cache_lifetime_secs
            && max_age <= Duration::from_secs(lifetime)
        {
            bail!("max_age ({max_age:?}) must exceed cache_lifetime_secs ({lifetime} s)");
        }
        Ok(AuthStateScan {
            app_id,
            cache_lifetime_secs,
            cache: Mutex::new(AccountScanCache::new()),
            states: Arc::new(MemoryAuthStates::new(max_age)),
        })
    }

    /// As [`AuthStateScan::new`], with the store aging snapshots by `clock`. Exposed under
    /// `test-support`.
    #[cfg_attr(feature = "test-support", visibility::make(pub))]
    pub(crate) fn with_clock(
        app_id: u64,
        cache_lifetime_secs: Option<u64>,
        max_age: Duration,
        clock: Clock,
    ) -> Self {
        AuthStateScan {
            app_id,
            cache_lifetime_secs,
            cache: Mutex::new(AccountScanCache::new()),
            states: Arc::new(MemoryAuthStates::with_clock(max_age, clock)),
        }
    }

    /// The store the rules read, shared with this scan: pass it to `OwnKey::new`, `AuthAddr::new` or
    /// `Authorities::algorand`.
    pub fn states(&self) -> Arc<MemoryAuthStates> {
        Arc::clone(&self.states)
    }

    /// The round the scan has read through: snapshots from the last refresh carry it. `0` before the
    /// first refresh.
    pub fn round(&self) -> Result<u64> {
        Ok(self.lock_cache()?.last_round)
    }

    /// Refreshes the scan and, when the refresh reached the network, replaces the store with the
    /// scanned set. See [`AlgoOps::fetch_opted_in_accounts_cached_watching_rekeys`] for `mode`.
    pub fn refresh(&self, ops: &AlgoOps, mode: QueryMode) -> Result<()> {
        self.refresh_with(|cache, lifetime| {
            ops.fetch_opted_in_accounts_cached_watching_rekeys(
                self.app_id,
                cache,
                mode,
                lifetime,
                Self::ingest,
            )
        })
    }

    /// Reads `address`'s rekey state from algod, adds it to the store and returns it. For an
    /// address outside the scanned set; the next refresh that reaches the network drops it again.
    pub fn lookup(&self, ops: &AlgoOps, address: &AlgorandAddress) -> Result<AuthSnapshot> {
        self.lookup_with(address, |text| ops.auth_snapshot(text))
    }

    /// [`AuthStateScan::refresh`] with the scan injected: `scan(cache, cache_lifetime_secs)` refreshes
    /// the cache, as [`AlgoOps::fetch_opted_in_accounts_cached_watching_rekeys`] does. Exposed under
    /// `test-support` so the store handling is unit-tested with a stubbed scan (no node).
    #[cfg_attr(feature = "test-support", visibility::make(pub))]
    pub(crate) fn refresh_with(
        &self,
        scan: impl FnOnce(&Mutex<AccountScanCache<AuthState>>, Option<u64>) -> Result<()>,
    ) -> Result<()> {
        let before = self.stamp()?;
        scan(&self.cache, self.cache_lifetime_secs)?;
        if self.stamp()? != before {
            self.publish()?;
        }
        Ok(())
    }

    /// [`AuthStateScan::lookup`] with the algod read injected: `read(address)` returns the
    /// address's snapshot, as [`AlgoOps::auth_snapshot`] does. Exposed under `test-support`.
    #[cfg_attr(feature = "test-support", visibility::make(pub))]
    pub(crate) fn lookup_with(
        &self,
        address: &AlgorandAddress,
        read: impl FnOnce(&str) -> Result<AuthSnapshot>,
    ) -> Result<AuthSnapshot> {
        let snapshot = read(&address.to_string())?;
        self.states.insert(*address, snapshot.clone());
        Ok(snapshot)
    }

    /// The cache entry for a scanned account: its rekey state, or `None` (left out of the store,
    /// so refused) when its `auth-addr` isn't a valid address.
    #[cfg_attr(feature = "test-support", visibility::make(pub))]
    pub(crate) fn ingest(account: &ScannedAccount) -> Option<AuthState> {
        AlgoOps::auth_state_from(account.auth_addr.as_deref()).ok()
    }

    /// `(last_round, last_updated)`: changes whenever a refresh reaches the network.
    fn stamp(&self) -> Result<(u64, u64)> {
        let cache = self.lock_cache()?;
        Ok((cache.last_round, cache.last_updated))
    }

    /// Replaces the store with the cached set, each at the cache's watermark round. An entry whose
    /// address doesn't parse is left out.
    fn publish(&self) -> Result<()> {
        let cache = self.lock_cache()?;
        let round = cache.last_round;
        self.states
            .replace_all(cache.entries.iter().filter_map(|(text, state)| {
                AlgorandAddress::parse(text).ok().map(|address| {
                    (
                        address,
                        AuthSnapshot {
                            state: state.clone(),
                            round,
                        },
                    )
                })
            }));
        Ok(())
    }

    fn lock_cache(&self) -> Result<std::sync::MutexGuard<'_, AccountScanCache<AuthState>>> {
        self.cache
            .lock()
            .map_err(|_| anyhow!("auth state scan cache mutex poisoned"))
    }
}
