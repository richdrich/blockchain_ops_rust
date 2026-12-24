# blockchain_address_auth

Check that a signature was made for an Algorand address by a key the address authorises, with any supported signature scheme.

An Algorand address is the Ed25519 public key of the account that created it, so the usual check treats the address as the key. That stops being right when the address is **rekeyed** (its authorised address, `auth-addr`, signs instead, and the original key no longer counts), when an **application** authorises other keys for it (a device key, for example), or when the signer uses **another scheme** (ECDSA P-256 from platform hardware, or later a post-quantum scheme).

This crate makes the check in two steps:

1. **The signature.** `TypedPublicKey::verify` checks it under the scheme the key and signature both name. An unknown scheme is an error, never a guess.
2. **The authority.** An `AddressAuthority` decides whether the key may sign for the address. Rules answer allow, deny or abstain, and `Authorities` asks them in order:
   - application rules first (your own, such as a device list);
   - `AuthAddr`: the rekeyed signer, or a member of a 1-of-N multisig the address is rekeyed to;
   - `OwnKey`: the address's own key, only while the address isn't rekeyed, and not when its state is unknown.

`verify_for_address` does both, and returns which rule allowed the key and the round of the state it read.

Nothing here reads the chain. Rules read snapshots from an `AuthStates` cache the caller keeps current (`MemoryAuthStates` is provided), so the check is in-memory work, fit for hot paths such as transaction admission. `MemoryAuthStates` snapshots expire after a set age, so a caller that stops reaching the chain refuses keys rather than trusting a stale state. `algo_ops`'s `AlgoOps::auth_snapshot` reads a snapshot from algod, and its `AuthStateScan` keeps a `MemoryAuthStates` current for every account opted into an application (a full scan, then incremental refreshes that catch rekeys).

## Schemes

| Scheme | Identifier | Public key | Signature |
|---|---|---|---|
| Ed25519 | `0x0807` | 32 bytes | 64 bytes |
| ECDSA P-256 with SHA-256 | `0x0403` | SEC1 point, held compressed (33 bytes) | 64-byte `r \|\| s` (`TypedSignature::p256_der` converts a platform keystore's DER signature) |

Identifiers are the IANA TLS SignatureScheme codepoints. A scheme with no codepoint gets a documented private-use value when it's added.

### Adding a scheme

A new scheme is added here, as a `SigScheme` variant with its implementation, so every verifier (Bingle, Sidewinder, the relays) knows it. The enum is `#[non_exhaustive]`, so that's not a breaking change.

Code that reads typed keys and signatures can show it handles a new scheme with no other change: read them through `Schemes` (`key`, `signature`, `read_key`, `read_signature`, and the `_from_bytes` forms), which in production is `Schemes::new()`, this crate's schemes only. Under the test-only `test-support` feature, a test implements `RegisteredScheme` for a dummy scheme and passes the same code `Schemes::new().with(Arc::new(dummy))`. The keys that registry builds carry the scheme's implementation, so `TypedPublicKey::verify` and `verify_for_address` handle them like any other. Without the registry, the dummy scheme's identifier is unknown. Enable `test-support` only in dev-dependencies.

## Encodings

Typed keys and signatures share one binary form, `scheme:u16 | len:u16 | bytes` (big-endian), so a record can carry any scheme without a format change. With the `serde` feature, each serialises as the base64 of that form.

## Example

```rust
use std::sync::Arc;
use std::time::Duration;
use blockchain_address_auth::{Authorities, MemoryAuthStates, verify_for_address};

let states = Arc::new(MemoryAuthStates::new(Duration::from_secs(60)));
// keep `states` current: states.insert(address, ops.auth_snapshot(&address.to_string())?);
let rules = Authorities::algorand(states.clone());
// let authorisation = verify_for_address(&address, message, &signer, &signature, &rules)?;
```

## Not yet covered

- Addresses rekeyed to a logic signature (for example one checking a P-256 key): `AuthAddr` abstains for them.
- Multisigs with a threshold above 1: one member's signature is refused.
- Post-quantum schemes (Falcon, ML-DSA): added as new identifiers.
