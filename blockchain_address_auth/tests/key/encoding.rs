//! Typed public keys: validation and the binary and serde forms.

use blockchain_address_auth::{Error, SigScheme, TypedPublicKey};

use crate::support_keys::{ed25519_key, p256_key, p256_signing};

#[test]
fn ed25519_key_round_trips_through_the_binary_form() {
    let key = ed25519_key(1);
    let bytes = key.to_bytes();
    assert_eq!(&bytes[..4], &[0x08, 0x07, 0x00, 0x20]);
    assert_eq!(TypedPublicKey::from_bytes(&bytes), Ok(key));
}

#[test]
fn p256_key_round_trips_through_the_binary_form() {
    let key = p256_key(2);
    assert_eq!(key.as_bytes().len(), 33);
    assert_eq!(TypedPublicKey::from_bytes(&key.to_bytes()), Ok(key));
}

#[test]
fn p256_uncompressed_and_compressed_forms_are_the_same_key() {
    let point = p256_signing(3).verifying_key().to_encoded_point(false);
    let from_uncompressed = TypedPublicKey::p256_sec1(point.as_bytes()).unwrap();
    assert_eq!(from_uncompressed, p256_key(3));
}

#[test]
fn invalid_keys_are_refused() {
    assert!(matches!(
        TypedPublicKey::new(SigScheme::Ed25519, &[1; 31]),
        Err(Error::InvalidKey { .. })
    ));
    // 0x08 is not a SEC1 point tag (0x02 and 0x03 compressed, 0x04 uncompressed, 0x05 compact,
    // 0x06 and 0x07 hybrid).
    assert!(matches!(
        TypedPublicKey::p256_sec1(&[8; 33]),
        Err(Error::InvalidKey { .. })
    ));
}

#[test]
fn ed25519_key_bytes_are_only_given_for_ed25519() {
    assert!(ed25519_key(1).ed25519_bytes().is_some());
    assert!(p256_key(1).ed25519_bytes().is_none());
}

#[test]
fn malformed_binary_forms_are_refused() {
    let bytes = ed25519_key(1).to_bytes();
    assert_eq!(
        TypedPublicKey::from_bytes(&bytes[..10]),
        Err(Error::Truncated)
    );
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(
        TypedPublicKey::from_bytes(&longer),
        Err(Error::TrailingBytes)
    );
    let mut unknown = bytes;
    unknown[0] = 0x09;
    unknown[1] = 0x05;
    assert_eq!(
        TypedPublicKey::from_bytes(&unknown),
        Err(Error::UnknownScheme(0x0905))
    );
}

#[test]
fn read_from_leaves_the_rest_of_a_record() {
    let mut record = p256_key(4).to_bytes();
    let key_len = record.len();
    record.extend_from_slice(b"rest");
    let (key, used) = TypedPublicKey::read_from(&record).unwrap();
    assert_eq!(key, p256_key(4));
    assert_eq!(used, key_len);
    assert_eq!(&record[used..], b"rest");
}

#[test]
fn serde_form_is_the_base64_binary_form() {
    let key = p256_key(5);
    let json = serde_json::to_string(&key).unwrap();
    let back: TypedPublicKey = serde_json::from_str(&json).unwrap();
    assert_eq!(back, key);
    assert!(serde_json::from_str::<TypedPublicKey>("\"not base64!\"").is_err());
}
