//! Algorand addresses, checked against Algorand's own encoding.

use blockchain_address_auth::{Address, Error};

use crate::support_keys::{ed25519_address, ed25519_key, p256_key};

#[test]
fn string_form_matches_algorand() {
    let address = ed25519_address(7);
    let theirs = algonaut_core::Address::new(*address.as_bytes()).to_string();
    assert_eq!(address.to_string(), theirs);
    assert_eq!(Address::parse(&theirs), Ok(address));
    assert_eq!(theirs.parse::<Address>(), Ok(address));
}

#[test]
fn bad_checksum_and_length_are_refused() {
    let mut text = ed25519_address(7).to_string();
    let last = text.pop().unwrap();
    text.push(if last == 'A' { 'B' } else { 'A' });
    assert!(matches!(
        Address::parse(&text),
        Err(Error::InvalidAddress(_))
    ));
    assert!(matches!(
        Address::parse("SHORT"),
        Err(Error::InvalidAddress(_))
    ));
}

#[test]
fn only_ed25519_keys_have_an_address() {
    assert_eq!(Address::of_key(&ed25519_key(7)), Some(ed25519_address(7)));
    assert_eq!(Address::of_key(&p256_key(7)), None);
}
