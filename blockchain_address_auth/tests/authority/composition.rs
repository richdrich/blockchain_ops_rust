//! Combining rules: order, the first decision wins, and denial when every rule abstains.

use std::sync::Arc;

use blockchain_address_auth::{
    AddressAuthority, AlgorandAddress, AuthRule, AuthSnapshot, AuthState, Authorisation,
    Authorities, Decision, DenyReason, MemoryAuthStates, TypedPublicKey,
};

use crate::support_keys::{ed25519_address, ed25519_key, p256_key};

/// An application rule standing in for a device list: allows the listed keys, and refuses the
/// address's own key once any device is listed.
struct DeviceList {
    devices: Vec<TypedPublicKey>,
}

impl AddressAuthority for DeviceList {
    fn decide(&self, address: &AlgorandAddress, signer: &TypedPublicKey) -> Decision {
        if self.devices.contains(signer) {
            return Decision::Allow(Authorisation {
                rule: AuthRule::Application("device list".to_string()),
                round: None,
            });
        }
        if !self.devices.is_empty() && AlgorandAddress::of_key(signer) == Some(*address) {
            return Decision::Deny(DenyReason::Application(
                "the address key is recovery-only once devices are linked".to_string(),
            ));
        }
        Decision::Abstain
    }
}

fn not_rekeyed_states() -> Arc<MemoryAuthStates> {
    let states = Arc::new(MemoryAuthStates::new(std::time::Duration::from_secs(3600)));
    states.insert(
        ed25519_address(1),
        AuthSnapshot {
            state: AuthState::NotRekeyed,
            round: 1,
        },
    );
    states
}

#[test]
fn no_rules_deny_everything() {
    assert_eq!(
        Authorities::new().decide(&ed25519_address(1), &ed25519_key(1)),
        Decision::Deny(DenyReason::NoRule)
    );
}

#[test]
fn algorand_rules_allow_the_own_key_and_deny_strangers() {
    let rules = Authorities::algorand(not_rekeyed_states());
    assert!(matches!(
        rules.decide(&ed25519_address(1), &ed25519_key(1)),
        Decision::Allow(_)
    ));
    assert_eq!(
        rules.decide(&ed25519_address(1), &ed25519_key(9)),
        Decision::Deny(DenyReason::NoRule)
    );
}

#[test]
fn an_application_rule_in_front_decides_first() {
    let rules = Authorities::algorand(not_rekeyed_states()).first(DeviceList {
        devices: vec![p256_key(3)],
    });
    assert_eq!(
        rules.decide(&ed25519_address(1), &p256_key(3)),
        Decision::Allow(Authorisation {
            rule: AuthRule::Application("device list".to_string()),
            round: None,
        })
    );
    assert!(matches!(
        rules.decide(&ed25519_address(1), &ed25519_key(1)),
        Decision::Deny(DenyReason::Application(_))
    ));
}

#[test]
fn an_abstaining_application_rule_falls_through_to_algorand() {
    let rules = Authorities::algorand(not_rekeyed_states()).first(DeviceList {
        devices: Vec::new(),
    });
    assert!(matches!(
        rules.decide(&ed25519_address(1), &ed25519_key(1)),
        Decision::Allow(Authorisation {
            rule: AuthRule::OwnKey,
            ..
        })
    ));
}
