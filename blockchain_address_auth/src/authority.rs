//! Which keys may sign for an address: snapshots of each address's rekey state, the rules that
//! read them, and how rules combine.
//!
//! A rule looks at an address and a signer key and returns a [`Decision`]: allow (with the rule
//! that allowed it), deny (with a reason), or abstain (not its question). [`Authorities`] asks its
//! rules in order and takes the first answer that isn't an abstention; if every rule abstains, the
//! key is denied. Put application rules first, then [`AuthAddr`], then [`OwnKey`]:
//! [`Authorities::algorand`] builds the last two.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::address::{AlgorandAddress, AlgorandMultisigAccount};
use crate::key::TypedPublicKey;

/// An address's rekey state, as the chain records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthState {
    /// The address isn't rekeyed: its own key signs for it.
    NotRekeyed,
    /// The address is rekeyed to `auth_addr`, whose key signs for it instead.
    RekeyedTo {
        /// The authorised address (`auth-addr`).
        auth_addr: AlgorandAddress,
        /// The multisig account behind `auth_addr`, if the caller knows it. The chain stores only
        /// the multisig's address, so this comes from whoever set up the rekey.
        multisig: Option<AlgorandMultisigAccount>,
    },
}

/// An address's rekey state and the round it was read at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSnapshot {
    /// The rekey state.
    pub state: AuthState,
    /// The round the state was read at (or a round no later than the read), so a caller can bound
    /// how stale an authorisation may be.
    pub round: u64,
}

impl AuthSnapshot {
    /// The snapshot with the multisig account behind its `auth-addr` filled in. Has no effect on a
    /// snapshot of an address that isn't rekeyed.
    pub fn with_multisig(mut self, account: AlgorandMultisigAccount) -> Self {
        if let AuthState::RekeyedTo { multisig, .. } = &mut self.state {
            *multisig = Some(account);
        }
        self
    }
}

/// Where rules read address snapshots from. Implementations are in-memory lookups (a cache the
/// caller keeps current), because rules run on hot paths such as transaction admission.
pub trait AuthStates: Send + Sync {
    /// The latest snapshot for `address`, or `None` if none is held.
    fn snapshot(&self, address: &AlgorandAddress) -> Option<AuthSnapshot>;
}

/// The clock a [`MemoryAuthStates`] ages its snapshots by.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// A snapshot and when it was recorded.
#[derive(Debug, Clone)]
struct Held {
    snapshot: AuthSnapshot,
    recorded: Instant,
}

/// An [`AuthStates`] held in memory, filled by the caller.
///
/// Every snapshot expires `max_age` after it was recorded: from then on the store answers `None`
/// for its address, so the rules refuse it ([`DenyReason::StateUnknown`]) until the caller
/// records a newer one. This bounds how long a rekey can go unnoticed when the caller can't
/// reach the chain: refreshes that keep failing make the store refuse, rather than keep trusting
/// the last state it saw. Set `max_age` a little above the caller's refresh interval.
pub struct MemoryAuthStates {
    states: RwLock<HashMap<AlgorandAddress, Held>>,
    max_age: Duration,
    clock: Clock,
}

impl fmt::Debug for MemoryAuthStates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryAuthStates")
            .field("len", &self.len())
            .field("max_age", &self.max_age)
            .finish()
    }
}

impl MemoryAuthStates {
    /// An empty store whose snapshots expire `max_age` after they are recorded.
    pub fn new(max_age: Duration) -> Self {
        Self::with_clock(max_age, Arc::new(Instant::now))
    }

    /// As [`MemoryAuthStates::new`], aging snapshots by `clock` (for tests).
    pub fn with_clock(max_age: Duration, clock: Clock) -> Self {
        Self {
            states: RwLock::new(HashMap::new()),
            max_age,
            clock,
        }
    }

    /// How long a snapshot is trusted after it is recorded.
    pub fn max_age(&self) -> Duration {
        self.max_age
    }

    /// Records `snapshot` for `address`, replacing any older one, and starts its age afresh. A
    /// snapshot read at an earlier round than the one held is ignored, so out-of-order refreshes
    /// can't roll the state back.
    pub fn insert(&self, address: AlgorandAddress, snapshot: AuthSnapshot) {
        let recorded = (self.clock)();
        let mut states = self.states.write().expect("auth state lock poisoned");
        match states.get(&address) {
            Some(held) if held.snapshot.round > snapshot.round => {}
            _ => {
                states.insert(address, Held { snapshot, recorded });
            }
        }
    }

    /// Replaces the whole store with `snapshots`, in one step: an address not among them is
    /// forgotten. Where the store already holds a snapshot read at a later round than the
    /// replacement for the same address, the later one is kept, as with [`MemoryAuthStates::insert`],
    /// along with its age; every other snapshot's age starts afresh.
    pub fn replace_all(
        &self,
        snapshots: impl IntoIterator<Item = (AlgorandAddress, AuthSnapshot)>,
    ) {
        let recorded = (self.clock)();
        let mut states = self.states.write().expect("auth state lock poisoned");
        let mut replacement: HashMap<AlgorandAddress, Held> = HashMap::new();
        for (address, snapshot) in snapshots {
            let newest = match states.remove(&address) {
                Some(held) if held.snapshot.round > snapshot.round => held,
                _ => Held { snapshot, recorded },
            };
            replacement.insert(address, newest);
        }
        *states = replacement;
    }

    /// Forgets `address`.
    pub fn remove(&self, address: &AlgorandAddress) {
        self.states
            .write()
            .expect("auth state lock poisoned")
            .remove(address);
    }

    /// How many addresses are held.
    pub fn len(&self) -> usize {
        self.states.read().expect("auth state lock poisoned").len()
    }
}

impl AuthStates for MemoryAuthStates {
    /// The snapshot for `address`, or `None` if none is held or it has expired.
    fn snapshot(&self, address: &AlgorandAddress) -> Option<AuthSnapshot> {
        let now = (self.clock)();
        let states = self.states.read().expect("auth state lock poisoned");
        let held = states.get(address)?;
        if now.saturating_duration_since(held.recorded) > self.max_age {
            return None;
        }
        Some(held.snapshot.clone())
    }
}

/// The rule that allowed a key to sign for an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthRule {
    /// The address's own key, while the address isn't rekeyed.
    OwnKey,
    /// The key of the account the address is rekeyed to.
    AuthAccount,
    /// A member of a 1-of-N multisig the address is rekeyed to.
    MultisigMember,
    /// An application's rule, by name (for example a device list).
    Application(String),
}

/// A key's authorisation to sign for an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorisation {
    /// The rule that allowed it.
    pub rule: AuthRule,
    /// The round of the state it was decided on, if the rule read one.
    pub round: Option<u64>,
}

/// Why a key may not sign for an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    /// The key is the address's own, but the address is rekeyed.
    Rekeyed {
        /// The round the rekey was seen at.
        round: u64,
    },
    /// No snapshot is held for the address, so its own key can't be accepted.
    StateUnknown,
    /// The key is a member of the multisig the address is rekeyed to, but one member's signature
    /// isn't enough.
    MultisigThreshold {
        /// How many member signatures the multisig needs.
        threshold: u8,
    },
    /// The multisig account given for the address doesn't hash to its `auth-addr`.
    MultisigMismatch,
    /// No rule accepted the key.
    NoRule,
    /// An application's rule refused the key, with its reason.
    Application(String),
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DenyReason::Rekeyed { round } => {
                write!(f, "the address was rekeyed (seen at round {round})")
            }
            DenyReason::StateUnknown => write!(f, "the address's rekey state isn't known"),
            DenyReason::MultisigThreshold { threshold } => {
                write!(f, "the multisig needs {threshold} signatures")
            }
            DenyReason::MultisigMismatch => {
                write!(
                    f,
                    "the multisig account doesn't match the address's auth-addr"
                )
            }
            DenyReason::NoRule => write!(f, "no rule accepts this key"),
            DenyReason::Application(reason) => write!(f, "{reason}"),
        }
    }
}

/// A rule's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The key may sign for the address.
    Allow(Authorisation),
    /// The key may not sign for the address, whatever later rules say.
    Deny(DenyReason),
    /// Not this rule's question: ask the next one.
    Abstain,
}

/// Decides whether a key may sign for an address.
///
/// Implementations must be pure in-memory work (no chain reads), because the check runs on hot
/// paths such as transaction admission.
pub trait AddressAuthority: Send + Sync {
    /// Decides whether `signer` may sign for `address`.
    fn decide(&self, address: &AlgorandAddress, signer: &TypedPublicKey) -> Decision;
}

/// Accepts the address's own Ed25519 key while the address isn't rekeyed, and refuses it once it
/// is. Refuses it too when no snapshot is held, so a missing refresh fails closed. Abstains for any
/// other key.
pub struct OwnKey {
    states: Arc<dyn AuthStates>,
}

impl OwnKey {
    /// The rule, reading snapshots from `states`.
    pub fn new(states: Arc<dyn AuthStates>) -> Self {
        Self { states }
    }
}

impl AddressAuthority for OwnKey {
    fn decide(&self, address: &AlgorandAddress, signer: &TypedPublicKey) -> Decision {
        if AlgorandAddress::of_key(signer) != Some(*address) {
            return Decision::Abstain;
        }
        match self.states.snapshot(address) {
            Some(AuthSnapshot {
                state: AuthState::NotRekeyed,
                round,
            }) => Decision::Allow(Authorisation {
                rule: AuthRule::OwnKey,
                round: Some(round),
            }),
            Some(AuthSnapshot {
                state: AuthState::RekeyedTo { .. },
                round,
            }) => Decision::Deny(DenyReason::Rekeyed { round }),
            None => Decision::Deny(DenyReason::StateUnknown),
        }
    }
}

/// Accepts the key of the account the address is rekeyed to, or a member of a 1-of-N multisig it
/// is rekeyed to (when the snapshot carries the multisig account). Refuses a member of a multisig
/// with a higher threshold, and a multisig account that doesn't match the `auth-addr`. Abstains
/// otherwise, including for addresses that aren't rekeyed.
///
/// Rekeying to a logic signature (for example one that checks a P-256 key) isn't covered yet: such
/// addresses abstain here.
pub struct AuthAddr {
    states: Arc<dyn AuthStates>,
}

impl AuthAddr {
    /// The rule, reading snapshots from `states`.
    pub fn new(states: Arc<dyn AuthStates>) -> Self {
        Self { states }
    }
}

impl AddressAuthority for AuthAddr {
    fn decide(&self, address: &AlgorandAddress, signer: &TypedPublicKey) -> Decision {
        let Some(snapshot) = self.states.snapshot(address) else {
            return Decision::Abstain;
        };
        let AuthState::RekeyedTo {
            auth_addr,
            multisig,
        } = &snapshot.state
        else {
            return Decision::Abstain;
        };
        let Some(signer_bytes) = signer.ed25519_bytes() else {
            return Decision::Abstain;
        };
        if signer_bytes == *auth_addr.as_bytes() {
            return Decision::Allow(Authorisation {
                rule: AuthRule::AuthAccount,
                round: Some(snapshot.round),
            });
        }
        let Some(account) = multisig else {
            return Decision::Abstain;
        };
        if account.address() != *auth_addr {
            return Decision::Deny(DenyReason::MultisigMismatch);
        }
        if !account.contains(&signer_bytes) {
            return Decision::Abstain;
        }
        if account.threshold() == 1 {
            Decision::Allow(Authorisation {
                rule: AuthRule::MultisigMember,
                round: Some(snapshot.round),
            })
        } else {
            Decision::Deny(DenyReason::MultisigThreshold {
                threshold: account.threshold(),
            })
        }
    }
}

/// Rules asked in order; the first that doesn't abstain decides. If all abstain, the key is denied
/// with [`DenyReason::NoRule`].
#[derive(Default)]
pub struct Authorities {
    rules: Vec<Box<dyn AddressAuthority>>,
}

impl Authorities {
    /// No rules: every key is denied.
    pub fn new() -> Self {
        Self::default()
    }

    /// [`AuthAddr`] then [`OwnKey`], both reading `states`: Algorand's own rules.
    pub fn algorand(states: Arc<dyn AuthStates>) -> Self {
        Self::new()
            .then(AuthAddr::new(states.clone()))
            .then(OwnKey::new(states))
    }

    /// These rules with `rule` asked after them.
    pub fn then(mut self, rule: impl AddressAuthority + 'static) -> Self {
        self.rules.push(Box::new(rule));
        self
    }

    /// These rules with `rule` asked before them, for an application rule in front of Algorand's.
    pub fn first(mut self, rule: impl AddressAuthority + 'static) -> Self {
        self.rules.insert(0, Box::new(rule));
        self
    }
}

impl AddressAuthority for Authorities {
    fn decide(&self, address: &AlgorandAddress, signer: &TypedPublicKey) -> Decision {
        for rule in &self.rules {
            match rule.decide(address, signer) {
                Decision::Abstain => continue,
                decided => return decided,
            }
        }
        Decision::Deny(DenyReason::NoRule)
    }
}
