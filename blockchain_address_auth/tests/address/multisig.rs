//! Multisig accounts, checked against Algorand's own address derivation.

use blockchain_address_auth::{AlgorandMultisigAccount, Error};

use crate::support_keys::ed25519_address;

fn member_keys() -> Vec<[u8; 32]> {
    (1..=3)
        .map(|seed| *ed25519_address(seed).as_bytes())
        .collect()
}

#[test]
fn address_matches_algorand() {
    for threshold in 1..=3 {
        let ours = AlgorandMultisigAccount::new(1, threshold, member_keys()).unwrap();
        let members: Vec<algonaut_core::Address> = member_keys()
            .into_iter()
            .map(algonaut_core::Address::new)
            .collect();
        let theirs = algonaut_core::MultisigAddress::new(1, threshold, &members).unwrap();
        assert_eq!(ours.address().as_bytes(), &theirs.address().0);
    }
}

#[test]
fn key_order_is_part_of_the_address() {
    let forward = AlgorandMultisigAccount::new(1, 1, member_keys()).unwrap();
    let mut reversed_keys = member_keys();
    reversed_keys.reverse();
    let reversed = AlgorandMultisigAccount::new(1, 1, reversed_keys).unwrap();
    assert_ne!(forward.address(), reversed.address());
}

#[test]
fn invalid_parameters_are_refused() {
    assert!(matches!(
        AlgorandMultisigAccount::new(2, 1, member_keys()),
        Err(Error::InvalidMultisig(_))
    ));
    assert!(matches!(
        AlgorandMultisigAccount::new(1, 0, member_keys()),
        Err(Error::InvalidMultisig(_))
    ));
    assert!(matches!(
        AlgorandMultisigAccount::new(1, 4, member_keys()),
        Err(Error::InvalidMultisig(_))
    ));
    assert!(matches!(
        AlgorandMultisigAccount::new(1, 1, Vec::new()),
        Err(Error::InvalidMultisig(_))
    ));
}

#[test]
fn membership() {
    let account = AlgorandMultisigAccount::new(1, 1, member_keys()).unwrap();
    assert!(account.contains(ed25519_address(2).as_bytes()));
    assert!(!account.contains(ed25519_address(9).as_bytes()));
}
