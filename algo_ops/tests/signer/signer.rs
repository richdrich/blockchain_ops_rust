//! Unit tests for `algo_ops::signer`: each signature form is checked against algonaut's own
//! signing, offline.

use std::sync::Arc;

use algo_ops::blockchain_address_auth::{AlgorandAddress, AlgorandMultisigAccount, SigScheme};
use algo_ops::signer::{program_address, sign_transaction, signing_address};
use algo_ops::{AlgoOps, PassphraseSigner, TxnAuthorization};
use algonaut::core::{MicroAlgos, MultisigAddress, Round, ToMsgPack};
use algonaut::crypto::HashDigest;
use algonaut::model::algod::SuggestedParams;
use algonaut::transaction::account::Account;
use algonaut::transaction::transaction::TransactionSignature;
use algonaut::transaction::{Pay, Transaction};

use crate::support::test_signers::{Ed25519Signer, P256Signer};

fn params() -> SuggestedParams {
    SuggestedParams {
        consensus_version: "future".to_string(),
        fee: MicroAlgos(0),
        genesis_hash: HashDigest([7; 32]),
        genesis_id: "testnet-v1.0".to_string(),
        last_round: Round(1_000),
        min_fee: MicroAlgos(1_000),
    }
}

fn account(seed: u8) -> Account {
    Account::from_seed([seed; 32])
}

/// A zero payment from `sender` to itself.
fn payment(sender: &Account) -> Transaction {
    Pay::new(sender.address(), sender.address(), MicroAlgos(0))
        .note(b"signer test".to_vec())
        .build(&params())
        .unwrap()
}

fn algorand_address(account: &Account) -> AlgorandAddress {
    AlgorandAddress::from_bytes(account.address().0)
}

#[test]
fn a_passphrase_signer_signs_byte_identically_to_algonaut() {
    let sender = account(1);
    let ours = sign_transaction(&PassphraseSigner::from_seed([1; 32]), payment(&sender)).unwrap();
    let theirs = sender.sign(payment(&sender)).unwrap();
    assert_eq!(ours.to_msg_pack().unwrap(), theirs.to_msg_pack().unwrap());
    assert_eq!(ours.auth_address(), None);
}

#[test]
fn algo_ops_from_a_mnemonic_signs_byte_identically_to_algonaut() {
    let sender = account(2);
    let ops = AlgoOps::new_for_algorand(Some(sender.mnemonic()), None, None);
    assert_eq!(ops.address, Some(sender.address().to_string()));
    let ours = ops.sign_transaction(payment(&sender)).unwrap();
    let theirs = sender.sign(payment(&sender)).unwrap();
    assert_eq!(ours.to_msg_pack().unwrap(), theirs.to_msg_pack().unwrap());
}

#[test]
fn a_rekeyed_sender_records_the_signer_as_authorising_address() {
    let sender = account(3);
    let auth = account(4);
    let ours = sign_transaction(&PassphraseSigner::from_seed([4; 32]), payment(&sender)).unwrap();
    let theirs = auth.sign(payment(&sender)).unwrap();
    assert_eq!(ours.to_msg_pack().unwrap(), theirs.to_msg_pack().unwrap());
    assert_eq!(ours.auth_address(), Some(&auth.address()));
}

fn one_of_two(threshold: u8) -> (AlgorandMultisigAccount, MultisigAddress) {
    let members = [account(5).address(), account(6).address()];
    let ours =
        AlgorandMultisigAccount::new(1, threshold, members.iter().map(|a| a.0).collect()).unwrap();
    let theirs = MultisigAddress::new(1, threshold, &members).unwrap();
    (ours, theirs)
}

#[test]
fn a_multisig_member_signs_its_subsignature_as_algonaut_does() {
    let (multisig, theirs) = one_of_two(1);
    let signer = Ed25519Signer {
        key: PassphraseSigner::from_seed([6; 32]),
        authorization: TxnAuthorization::Multisig(multisig.clone()),
    };
    assert_eq!(signing_address(&signer).unwrap(), multisig.address());

    let sender = account(3);
    let signed = sign_transaction(&signer, payment(&sender)).unwrap();
    let expected = account(6)
        .init_transaction_msig(&payment_from(&theirs.address()), &theirs)
        .unwrap();
    let TransactionSignature::Multi(msig) = signed.sig() else {
        panic!("expected a multisig signature");
    };
    // algonaut needs the multisig as sender; the subsignature covers the same bytes when the
    // transaction is the same, so compare on a transaction sent from the multisig itself.
    let from_multisig = sign_transaction(&signer, payment_from(&theirs.address())).unwrap();
    assert_eq!(from_multisig.sig(), &TransactionSignature::Multi(expected));
    assert_eq!(from_multisig.auth_address(), None);
    assert_eq!(msig.subsigs.iter().filter(|s| s.sig.is_some()).count(), 1);
    assert_eq!(
        signed.auth_address().map(|a| a.0),
        Some(*multisig.address().as_bytes())
    );
}

fn payment_from(sender: &algonaut::core::Address) -> Transaction {
    Pay::new(*sender, *sender, MicroAlgos(0))
        .note(b"signer test".to_vec())
        .build(&params())
        .unwrap()
}

#[test]
fn a_multisig_needing_more_than_one_signature_is_refused() {
    let (multisig, _) = one_of_two(2);
    let signer = Ed25519Signer {
        key: PassphraseSigner::from_seed([6; 32]),
        authorization: TxnAuthorization::Multisig(multisig),
    };
    assert!(sign_transaction(&signer, payment(&account(3))).is_err());
}

#[test]
fn a_key_outside_the_multisig_is_refused() {
    let (multisig, _) = one_of_two(1);
    let signer = Ed25519Signer {
        key: PassphraseSigner::from_seed([9; 32]),
        authorization: TxnAuthorization::Multisig(multisig),
    };
    assert!(sign_transaction(&signer, payment(&account(3))).is_err());
}

#[test]
fn a_logic_signature_passes_the_signature_over_the_transaction_id() {
    use p256::ecdsa::signature::Verifier as _;
    let program = vec![0x08, 0x81, 0x01];
    let signer = P256Signer::from_seed(
        3,
        TxnAuthorization::LogicSig {
            program: program.clone(),
            args: vec![b"first".to_vec()],
        },
    );
    assert_eq!(signing_address(&signer).unwrap(), program_address(&program));

    let sender = account(3);
    let transaction = payment(&sender);
    let id = transaction.raw_id().unwrap();
    let signed = sign_transaction(&signer, transaction).unwrap();
    let TransactionSignature::Logic(lsig) = signed.sig() else {
        panic!("expected a logic signature");
    };
    assert_eq!(lsig.logic.0, program);
    assert_eq!(lsig.args.len(), 2);
    assert_eq!(lsig.args[0], b"first".to_vec());
    let signature = p256::ecdsa::Signature::from_slice(&lsig.args[1]).unwrap();
    assert!(signer.key.verifying_key().verify(&id.0, &signature).is_ok());
    assert_eq!(
        signed.auth_address().map(|a| a.0),
        Some(*program_address(&program).as_bytes())
    );
}

#[test]
fn program_address_matches_algonaut() {
    let program = vec![0x08, 0x81, 0x01];
    let theirs = algonaut::transaction::contract_account::ContractAccount::new(
        algonaut::core::CompiledTeal(program.clone()),
    );
    assert_eq!(program_address(&program).as_bytes(), &theirs.address().0);
}

#[test]
fn a_single_signature_needs_an_ed25519_key() {
    let signer = P256Signer::from_seed(3, TxnAuthorization::Single);
    assert!(signing_address(&signer).is_err());
    assert!(sign_transaction(&signer, payment(&account(3))).is_err());
}

#[test]
fn algo_ops_signs_through_a_signer_it_is_given() {
    let signer = Arc::new(P256Signer::from_seed(4, TxnAuthorization::Single));
    // No Ed25519 key, so no address of its own: the account must be named first.
    assert!(
        AlgoOps::new_for_algorand(None, None, None)
            .with_signer(signer.clone())
            .is_err()
    );
    let ops = AlgoOps::new_for_algorand(None, Some(account(3).address().to_string()), None)
        .with_signer(signer)
        .unwrap();
    let typed = ops.sign_typed(b"hello").unwrap();
    assert_eq!(typed.scheme(), SigScheme::EcdsaP256Sha256);
    assert!(ops.sign_bytes(b"hello").is_err());
}

#[test]
fn with_signer_takes_the_signers_address_when_none_is_set() {
    let ops = AlgoOps::new_for_algorand(None, None, None)
        .with_signer(Arc::new(PassphraseSigner::from_seed([5; 32])))
        .unwrap();
    assert_eq!(ops.address, Some(algorand_address(&account(5)).to_string()));
    let ours = ops.sign_transaction(payment(&account(5))).unwrap();
    let theirs = account(5).sign(payment(&account(5))).unwrap();
    assert_eq!(ours.to_msg_pack().unwrap(), theirs.to_msg_pack().unwrap());
}

#[test]
fn signing_without_a_passphrase_or_signer_fails() {
    let ops = AlgoOps::new_for_algorand(None, Some(account(3).address().to_string()), None);
    assert!(ops.signer().is_err());
    assert!(ops.sign_transaction(payment(&account(3))).is_err());
}

#[test]
fn passphrase_signer_debug_shows_only_the_address() {
    let signer = PassphraseSigner::from_seed([5; 32]);
    let text = format!("{signer:?}");
    assert!(text.contains(&algorand_address(&account(5)).to_string()));
    assert!(!text.contains("key"));
}
