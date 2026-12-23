//! Localnet tests for `AlgoOps::auth_snapshot` with the address-authority rules: an account that
//! isn't rekeyed, one rekeyed to another account, and one rekeyed to a 1-of-2 multisig. In the
//! `integration` target; run with `cargo test --test integration`.

use std::sync::Arc;

use algo_ops::AlgoOps;
use algo_ops::blockchain_address_auth::{
    AlgorandAddress, AlgorandMultisigAccount, AuthRule, AuthState, Authorities, DenyReason,
    MemoryAuthStates, TypedPublicKey, TypedSignature, VerifyError, verify_for_address,
};
use algonaut::core::ToMsgPack as _;
use algonaut::transaction::account::Account;

use crate::support::setup_localnet;
use crate::support::test_util::{self, ADDRESS_10MIL, PASSPHRASE_10MIL, localnet_config};

const MESSAGE: &[u8] = b"a message signed for the address";

pub(crate) fn funder() -> AlgoOps {
    test_util::assert_localnet_available();
    setup_localnet::ensure_localnet_accounts_funded(&localnet_config(), &[ADDRESS_10MIL])
        .expect("Failed to fund the localnet funder; install algokit and start localnet");
    test_util::ops_from_mnemonic(ADDRESS_10MIL, PASSPHRASE_10MIL, localnet_config())
}

/// A new account, funded with 1 Algo so it can pay a rekey transaction's fee.
pub(crate) fn funded_account(funder: &AlgoOps) -> Account {
    let account = Account::generate();
    funder
        .send_algo(&account.address().to_string(), 1.0)
        .expect("funding a new localnet account");
    account
}

/// Rekeys `account` to `auth_addr`, with a zero payment to itself, and waits for it to confirm.
pub(crate) fn rekey(account: &Account, auth_addr: &AlgorandAddress) {
    let ops = AlgoOps::new_for_algorand(None, None, Some(localnet_config()));
    let client = ops.algod_client().unwrap();
    let params = ops.algod_call(|| client.suggested_params()).unwrap();
    let to = algonaut::core::Address::new(*auth_addr.as_bytes());
    let txn = algonaut::transaction::Pay::new(
        account.address(),
        account.address(),
        algonaut::core::MicroAlgos(0),
    )
    .note(AlgoOps::unique_note())
    .rekey_to(to)
    .build(&params)
    .unwrap();
    let signed = account.sign(txn).unwrap().to_msg_pack().unwrap();
    let tx_id = ops.algod_call(|| client.send_raw(&signed)).unwrap().tx_id;
    ops.wait_for_confirmation(&tx_id, 10).unwrap();
}

fn key_of(account: &Account) -> TypedPublicKey {
    TypedPublicKey::ed25519(account.address().0).unwrap()
}

pub(crate) fn address_of(account: &Account) -> AlgorandAddress {
    AlgorandAddress::from_bytes(account.address().0)
}

/// A plain Ed25519 signature over `message` with the account's key. (algonaut's `generate_sig`
/// prefixes Algorand's `MX` domain tag, so it doesn't sign the bytes as given.)
fn sign(account: &Account, message: &[u8]) -> TypedSignature {
    use ed25519_dalek::Signer as _;
    let key = ed25519_dalek::SigningKey::from_bytes(&account.seed());
    TypedSignature::ed25519(key.sign(message).to_bytes())
}

/// The Algorand rules over a store holding `address`'s snapshot from the chain.
fn rules_for(ops: &AlgoOps, address: &AlgorandAddress) -> Authorities {
    let states = Arc::new(MemoryAuthStates::new(std::time::Duration::from_secs(3600)));
    let snapshot = ops
        .auth_snapshot(&address.to_string())
        .expect("auth_snapshot on localnet");
    states.insert(*address, snapshot);
    Authorities::algorand(states)
}

#[test]
#[cfg(not(target_os = "ios"))]
fn an_account_that_is_not_rekeyed_signs_with_its_own_key() {
    let funder = funder();
    let account = funded_account(&funder);
    let address = address_of(&account);
    let snapshot = funder.auth_snapshot(&address.to_string()).unwrap();
    assert_eq!(snapshot.state, AuthState::NotRekeyed);
    assert!(snapshot.round > 0);

    let rules = rules_for(&funder, &address);
    let authorisation = verify_for_address(
        &address,
        MESSAGE,
        &key_of(&account),
        &sign(&account, MESSAGE),
        &rules,
    )
    .unwrap();
    assert_eq!(authorisation.rule, AuthRule::OwnKey);
}

#[test]
#[cfg(not(target_os = "ios"))]
fn after_a_rekey_to_another_account_only_that_account_signs() {
    let funder = funder();
    let account = funded_account(&funder);
    let new_signer = Account::generate();
    let address = address_of(&account);
    rekey(&account, &address_of(&new_signer));

    let snapshot = funder.auth_snapshot(&address.to_string()).unwrap();
    assert_eq!(
        snapshot.state,
        AuthState::RekeyedTo {
            auth_addr: address_of(&new_signer),
            multisig: None,
        }
    );

    let rules = rules_for(&funder, &address);
    let by_new = verify_for_address(
        &address,
        MESSAGE,
        &key_of(&new_signer),
        &sign(&new_signer, MESSAGE),
        &rules,
    );
    assert_eq!(by_new.map(|a| a.rule), Ok(AuthRule::AuthAccount));
    let by_old = verify_for_address(
        &address,
        MESSAGE,
        &key_of(&account),
        &sign(&account, MESSAGE),
        &rules,
    );
    assert!(matches!(
        by_old,
        Err(VerifyError::NotAuthorised(DenyReason::Rekeyed { .. }))
    ));
}

#[test]
#[cfg(not(target_os = "ios"))]
fn after_a_rekey_to_a_one_of_two_multisig_either_member_signs() {
    let funder = funder();
    let account = funded_account(&funder);
    let first = Account::generate();
    let second = Account::generate();
    let multisig =
        AlgorandMultisigAccount::new(1, 1, vec![first.address().0, second.address().0]).unwrap();
    let address = address_of(&account);
    rekey(&account, &multisig.address());

    let snapshot = funder
        .auth_snapshot(&address.to_string())
        .unwrap()
        .with_multisig(multisig.clone());
    let states = Arc::new(MemoryAuthStates::new(std::time::Duration::from_secs(3600)));
    states.insert(address, snapshot);
    let rules = Authorities::algorand(states);

    for member in [&first, &second] {
        let result = verify_for_address(
            &address,
            MESSAGE,
            &key_of(member),
            &sign(member, MESSAGE),
            &rules,
        );
        assert_eq!(result.map(|a| a.rule), Ok(AuthRule::MultisigMember));
    }
    let by_old = verify_for_address(
        &address,
        MESSAGE,
        &key_of(&account),
        &sign(&account, MESSAGE),
        &rules,
    );
    assert!(matches!(
        by_old,
        Err(VerifyError::NotAuthorised(DenyReason::Rekeyed { .. }))
    ));
}
