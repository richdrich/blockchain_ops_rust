//! Scheme identifiers.

use blockchain_address_auth::{Error, SigScheme};

#[test]
fn identifiers_are_the_tls_codepoints() {
    assert_eq!(SigScheme::Ed25519.id(), 0x0807);
    assert_eq!(SigScheme::EcdsaP256Sha256.id(), 0x0403);
}

#[test]
fn every_scheme_round_trips_through_its_identifier() {
    for scheme in SigScheme::ALL {
        assert_eq!(SigScheme::from_id(scheme.id()), Ok(scheme));
    }
}

#[test]
fn unknown_identifier_is_refused() {
    assert_eq!(
        SigScheme::from_id(0x0905),
        Err(Error::UnknownScheme(0x0905))
    );
}

#[test]
fn display_names_the_scheme_and_its_identifier() {
    assert_eq!(SigScheme::Ed25519.to_string(), "ed25519 (0x0807)");
}
