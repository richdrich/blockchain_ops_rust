//! `unit` test target: AlgoOps tests that need no running node.
//!
//! Each `tests/ops/*.rs` file is included as a submodule so the whole bucket
//! builds as one test binary (after the bingle_rust pattern). The localnet/dapp
//! tests live in the sibling `integration` target instead.

#[path = "support/mod.rs"]
mod support;

#[path = "auth_state_scan/auth_state_scan.rs"]
mod auth_state_scan;
#[path = "signer/signer.rs"]
mod signer;

#[path = "ops/account_balance.rs"]
mod account_balance;
#[path = "ops/address_derivation.rs"]
mod address_derivation;
#[path = "ops/algod_reads.rs"]
mod algod_reads;
#[path = "ops/arc4_frame_args.rs"]
mod arc4_frame_args;
#[path = "ops/asset_holding.rs"]
mod asset_holding;
#[path = "ops/auth_state.rs"]
mod auth_state;
#[path = "ops/block_header_seed.rs"]
mod block_header_seed;
#[path = "ops/call_app_with_accounts.rs"]
mod call_app_with_accounts;
#[path = "ops/change_reserve.rs"]
mod change_reserve;
#[path = "ops/daily_budget.rs"]
mod daily_budget;
#[path = "ops/error_classification.rs"]
mod error_classification;
#[path = "ops/fetch_opted_in_accounts_cached.rs"]
mod fetch_opted_in_accounts_cached;
#[path = "ops/fetch_opted_in_accounts_cached_watching_rekeys.rs"]
mod fetch_opted_in_accounts_cached_watching_rekeys;
#[path = "ops/fetch_transactions_cached.rs"]
mod fetch_transactions_cached;
#[path = "ops/find_transaction_by_note_and_sender.rs"]
mod find_transaction_by_note_and_sender;
#[path = "ops/find_transactions_by_note_prefix.rs"]
mod find_transactions_by_note_prefix;
#[path = "ops/generate_keypair.rs"]
mod generate_keypair;
#[path = "ops/node_errors.rs"]
mod node_errors;
#[path = "ops/rate_limit.rs"]
mod rate_limit;
#[path = "ops/required_extra_pages.rs"]
mod required_extra_pages;

#[path = "ops/extra_pages_for.rs"]
mod extra_pages_for;

#[path = "ops/app_asset_param_reads.rs"]
mod app_asset_param_reads;
#[path = "ops/app_creator_cache.rs"]
mod app_creator_cache;
#[path = "ops/indexer_retry.rs"]
mod indexer_retry;
#[path = "ops/opted_in_closed_account.rs"]
mod opted_in_closed_account;
#[path = "ops/reserve_helpers.rs"]
mod reserve_helpers;
#[path = "ops/retry_logic.rs"]
mod retry_logic;
#[path = "ops/set_asset_clawback.rs"]
mod set_asset_clawback;
#[path = "ops/sign_bytes.rs"]
mod sign_bytes;
#[path = "ops/sign_notify_envelope.rs"]
mod sign_notify_envelope;
#[path = "ops/timeout.rs"]
mod timeout;
#[path = "ops/transaction_group.rs"]
mod transaction_group;
#[path = "ops/txn_submit.rs"]
mod txn_submit;
