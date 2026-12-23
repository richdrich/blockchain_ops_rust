//! Localnet tests for signing through a `Signer`: an account rekeyed to another account, one
//! rekeyed to a 1-of-2 multisig, and one rekeyed to a logic signature that checks a P-256 key. In
//! the `integration` target; run with `cargo test --test integration`.

use std::sync::Arc;

use algo_ops::blockchain_address_auth::AlgorandMultisigAccount;
use algo_ops::signer::program_address;
use algo_ops::{AlgoOps, PassphraseSigner, Signer, TxnAuthorization};
use algonaut::transaction::account::Account;

use crate::auth_snapshot_localnet::{address_of, funded_account, funder, rekey};
use crate::support::test_signers::{Ed25519Signer, P256Signer};
use crate::support::test_util::{ADDRESS_10MIL, localnet_config};

/// An `AlgoOps` for `account` that signs with `signer`.
fn ops_signing_with(account: &Account, signer: Arc<dyn Signer>) -> AlgoOps {
    AlgoOps::new_for_algorand(
        None,
        Some(account.address().to_string()),
        Some(localnet_config()),
    )
    .with_signer(signer)
    .unwrap()
}

#[test]
#[cfg(not(target_os = "ios"))]
pub fn an_account_rekeyed_to_another_signs_through_its_signer() {
    let funder = funder();
    let account = funded_account(&funder);
    let auth = Account::generate();
    rekey(&account, &address_of(&auth));

    let ops = ops_signing_with(&account, Arc::new(PassphraseSigner::from_seed(auth.seed())));
    ops.send_algo(ADDRESS_10MIL, 0.01)
        .expect("a payment signed by the auth account");
}

#[test]
#[cfg(not(target_os = "ios"))]
pub fn an_account_rekeyed_to_a_one_of_two_multisig_signs_with_one_member() {
    let funder = funder();
    let account = funded_account(&funder);
    let (first, second) = (Account::generate(), Account::generate());
    let multisig =
        AlgorandMultisigAccount::new(1, 1, vec![first.address().0, second.address().0]).unwrap();
    rekey(&account, &multisig.address());

    let signer = Ed25519Signer {
        key: PassphraseSigner::from_seed(second.seed()),
        authorization: TxnAuthorization::Multisig(multisig),
    };
    ops_signing_with(&account, Arc::new(signer))
        .send_algo(ADDRESS_10MIL, 0.01)
        .expect("a payment signed by one member of a 1-of-2 multisig");
}

/// A logic signature approving a transaction when its first argument is a P-256 signature, by the
/// key at `(x, y)`, over the transaction ID. Test only: it checks nothing else about the
/// transaction.
fn p256_program(ops: &AlgoOps, (x, y): ([u8; 32], [u8; 32])) -> Vec<u8> {
    let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let source = format!(
        "#pragma version 8\ntxn TxID\nsha256\narg 0\nextract 0 32\narg 0\nextract 32 32\nbyte 0x{}\nbyte 0x{}\necdsa_verify Secp256r1\n",
        hex(x),
        hex(y)
    );
    ops.compile_teal(&source)
        .expect("compile the P-256 logic signature")
}

#[test]
#[cfg(not(target_os = "ios"))]
pub fn an_account_rekeyed_to_a_p256_logic_signature_signs_with_the_p256_key() {
    let funder = funder();
    let account = funded_account(&funder);
    let key = P256Signer::from_seed(7, TxnAuthorization::Single);
    let program = p256_program(&funder, key.point());
    rekey(&account, &program_address(&program));

    let logic_sig = |seed| {
        Arc::new(P256Signer::from_seed(
            seed,
            TxnAuthorization::LogicSig {
                program: program.clone(),
                args: Vec::new(),
            },
        ))
    };
    assert!(
        ops_signing_with(&account, logic_sig(8))
            .send_algo(ADDRESS_10MIL, 0.01)
            .is_err(),
        "a different P-256 key is refused"
    );
    ops_signing_with(&account, logic_sig(7))
        .send_algo(ADDRESS_10MIL, 0.01)
        .expect("a payment signed by the P-256 key");
}
