//! A scheme registered from outside the crate: built, read and verified through `Schemes` with no
//! change to the crate.

use std::sync::Arc;

use blockchain_address_auth::{
    AddressAuthority, AlgorandAddress, AuthRule, Authorisation, Authorities, Decision, Error,
    RegisteredScheme, Schemes, SigScheme, TypedPublicKey, TypedSignature, VerifyError,
    verify_for_address,
};

use crate::support_keys::{ed25519_address, ed25519_key, ed25519_sign};

const DUMMY_ID: u16 = 0xfeff;
const DUMMY: SigScheme = SigScheme::Registered {
    id: DUMMY_ID,
    name: "test-dummy",
};

/// A made-up scheme with no security: an 8-byte key, and a signature that is the key XORed with
/// the message folded into 8 bytes. It only has to tell a right signature from a wrong one.
#[derive(Debug)]
struct Dummy;

fn dummy_signature(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut folded = [0u8; 8];
    for (i, byte) in message.iter().enumerate() {
        folded[i % 8] = folded[i % 8].wrapping_add(*byte);
    }
    key.iter().zip(folded).map(|(k, m)| k ^ m).collect()
}

impl RegisteredScheme for Dummy {
    fn scheme(&self) -> SigScheme {
        DUMMY
    }

    fn canonical_key(&self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        if bytes.len() != 8 {
            return Err(Error::InvalidKey {
                scheme: DUMMY,
                reason: "a dummy key is 8 bytes",
            });
        }
        Ok(bytes.to_vec())
    }

    fn check_signature(&self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() != 8 {
            return Err(Error::InvalidSignature {
                scheme: DUMMY,
                reason: "a dummy signature is 8 bytes",
            });
        }
        Ok(())
    }

    fn verify(&self, key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
        if dummy_signature(key, message) == signature {
            Ok(())
        } else {
            Err(VerifyError::BadSignature)
        }
    }
}

const KEY: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

fn schemes() -> Schemes {
    Schemes::new().with(Arc::new(Dummy))
}

fn key() -> TypedPublicKey {
    schemes().key(DUMMY_ID, &KEY).unwrap()
}

fn sign(message: &[u8]) -> TypedSignature {
    schemes()
        .signature(DUMMY_ID, &dummy_signature(&KEY, message))
        .unwrap()
}

/// An application rule that lets the dummy key sign for any address.
struct AllowDummy;

impl AddressAuthority for AllowDummy {
    fn decide(&self, _address: &AlgorandAddress, signer: &TypedPublicKey) -> Decision {
        if signer.scheme() == DUMMY {
            Decision::Allow(Authorisation {
                rule: AuthRule::Application("dummy".to_string()),
                round: None,
            })
        } else {
            Decision::Abstain
        }
    }
}

#[test]
fn a_registered_scheme_signs_and_verifies() {
    let message = b"a message";
    assert_eq!(key().scheme(), DUMMY);
    assert_eq!(key().verify(message, &sign(message)), Ok(()));
    assert_eq!(
        key().verify(b"another message", &sign(message)),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn a_registered_scheme_verifies_for_an_address() {
    let message = b"for the address";
    let authority = Authorities::new().then(AllowDummy);
    let authorised = verify_for_address(
        &ed25519_address(1),
        message,
        &key(),
        &sign(message),
        &authority,
    )
    .unwrap();
    assert_eq!(authorised.rule, AuthRule::Application("dummy".to_string()));
}

#[test]
fn a_registered_key_and_signature_round_trip_their_binary_form() {
    let message = b"round trip";
    let key_bytes = key().to_bytes();
    let sig_bytes = sign(message).to_bytes();
    assert_eq!(&key_bytes[..4], &[0xfe, 0xff, 0, 8]);

    let read_key = schemes().key_from_bytes(&key_bytes).unwrap();
    let read_sig = schemes().signature_from_bytes(&sig_bytes).unwrap();
    assert_eq!(read_key, key());
    assert_eq!(read_key.verify(message, &read_sig), Ok(()));
}

#[test]
fn a_registered_scheme_is_unknown_without_its_registry() {
    let key_bytes = key().to_bytes();
    let sig_bytes = sign(b"m").to_bytes();
    assert_eq!(
        TypedPublicKey::from_bytes(&key_bytes),
        Err(Error::UnknownScheme(DUMMY_ID))
    );
    assert_eq!(
        TypedSignature::from_bytes(&sig_bytes),
        Err(Error::UnknownScheme(DUMMY_ID))
    );
    assert_eq!(
        Schemes::new().key_from_bytes(&key_bytes),
        Err(Error::UnknownScheme(DUMMY_ID))
    );
    assert_eq!(
        SigScheme::from_id(DUMMY_ID),
        Err(Error::UnknownScheme(DUMMY_ID))
    );
    assert_eq!(
        TypedPublicKey::new(DUMMY, &KEY),
        Err(Error::UnknownScheme(DUMMY_ID))
    );
    assert_eq!(
        TypedSignature::new(DUMMY, &[0; 8]),
        Err(Error::UnknownScheme(DUMMY_ID))
    );
}

#[test]
fn the_registered_scheme_checks_its_encodings() {
    assert!(matches!(
        schemes().key(DUMMY_ID, &[0; 7]),
        Err(Error::InvalidKey { scheme: DUMMY, .. })
    ));
    assert!(matches!(
        schemes().signature(DUMMY_ID, &[0; 9]),
        Err(Error::InvalidSignature { scheme: DUMMY, .. })
    ));
}

#[test]
fn a_registry_still_reads_the_crates_own_schemes() {
    let message = b"ed25519 through the registry";
    let key = schemes().key(0x0807, ed25519_key(2).as_bytes()).unwrap();
    let signature = schemes()
        .signature(0x0807, ed25519_sign(2, message).as_bytes())
        .unwrap();
    assert_eq!(key, ed25519_key(2));
    assert_eq!(key.verify(message, &signature), Ok(()));
    assert_eq!(schemes().scheme(0x0807), Ok(SigScheme::Ed25519));
    assert_eq!(schemes().scheme(DUMMY_ID), Ok(DUMMY));
    assert_eq!(schemes().scheme(0xfefe), Err(Error::UnknownScheme(0xfefe)));
}

#[test]
fn a_registered_signature_does_not_verify_under_another_scheme() {
    let message = b"mismatch";
    assert_eq!(
        ed25519_key(1).verify(message, &sign(message)),
        Err(VerifyError::SchemeMismatch {
            key: SigScheme::Ed25519,
            signature: DUMMY,
        })
    );
}

#[derive(Debug)]
struct PosingAsEd25519;

impl RegisteredScheme for PosingAsEd25519 {
    fn scheme(&self) -> SigScheme {
        SigScheme::Registered {
            id: 0x0807,
            name: "not ed25519",
        }
    }
    fn canonical_key(&self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(bytes.to_vec())
    }
    fn check_signature(&self, _bytes: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    fn verify(&self, _key: &[u8], _message: &[u8], _signature: &[u8]) -> Result<(), VerifyError> {
        Ok(())
    }
}

#[test]
#[should_panic(expected = "already known")]
fn registering_a_built_in_identifier_panics() {
    let _ = Schemes::new().with(Arc::new(PosingAsEd25519));
}

#[test]
#[should_panic(expected = "already known")]
fn registering_an_identifier_twice_panics() {
    let _ = schemes().with(Arc::new(Dummy));
}
