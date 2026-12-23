//! `AlgoOps::auth_state_from`: reading an account's `auth-addr` field. No node needed.

use algo_ops::AlgoOps;
use algo_ops::blockchain_address_auth::{AlgorandAddress, AuthState};

const ADDRESS: &str = "P577PSTDICQ6PQFBR5YMDMJ2YVK7LT5V4GOPNVDLCEDJIL7XGRWC5BRFWA";

#[test]
fn absent_or_empty_auth_addr_means_not_rekeyed() {
    assert_eq!(
        AlgoOps::auth_state_from(None).unwrap(),
        AuthState::NotRekeyed
    );
    assert_eq!(
        AlgoOps::auth_state_from(Some("")).unwrap(),
        AuthState::NotRekeyed
    );
}

#[test]
fn an_auth_addr_means_rekeyed_to_it() {
    assert_eq!(
        AlgoOps::auth_state_from(Some(ADDRESS)).unwrap(),
        AuthState::RekeyedTo {
            auth_addr: AlgorandAddress::parse(ADDRESS).unwrap(),
            multisig: None,
        }
    );
}

#[test]
fn a_malformed_auth_addr_is_an_error_not_not_rekeyed() {
    assert!(AlgoOps::auth_state_from(Some("NOT-AN-ADDRESS")).is_err());
}
