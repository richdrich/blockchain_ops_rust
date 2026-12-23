//! Offline tests for the identity-pinned mutual-TLS client transport (#375): a client reaches a node
//! whose identity it pins, and is rejected when the node's identity does not match the resolved one or
//! when the node does not authorize the client. Drives the real `SidewinderClient` mutual-TLS transport
//! against a loopback TLS node — no chain, no discovery scan (that is the integration bucket).

use std::net::SocketAddr;

use algo_ops::AlgoOps;
use ed25519_dalek::SigningKey;
use sidewinder_ops::{
    DiscoveredNode, EndpointRecord, SidewinderClient, SidewinderError, SidewinderErrorKind,
    SidewinderOps,
};

use crate::support::TEST_SEED_B64;
use crate::support::tls_mock_node::{TlsMockNode, identity_address};

/// The client's own identity key — the same account `AlgoOps::new_for_algorand(TEST_SEED_B64)` derives,
/// so `SidewinderClient::connect` presents a certificate the node can authorize.
fn client_key() -> SigningKey {
    let seed = AlgoOps::new_for_algorand(Some(TEST_SEED_B64.to_string()), None, None)
        .private_key_bytes()
        .expect("client seed");
    SigningKey::from_bytes(&seed.try_into().expect("32-byte seed"))
}

/// A `DiscoveredNode` pointing at `addr`, bound to `identity` — as the resolver would yield.
fn discovered(addr: SocketAddr, identity: String) -> DiscoveredNode {
    let SocketAddr::V4(v4) = addr else {
        panic!("loopback is IPv4");
    };
    DiscoveredNode {
        identity,
        endpoint: EndpointRecord::new(Some(v4), None).expect("endpoint record"),
    }
}

fn client_algo() -> AlgoOps {
    AlgoOps::new_for_algorand(Some(TEST_SEED_B64.to_string()), None, None)
}

#[test]
fn a_client_reaches_a_node_whose_identity_it_pins() {
    let client_addr = identity_address(&client_key());
    let node_key = SigningKey::from_bytes(&[200u8; 32]);
    let node_addr = identity_address(&node_key);

    // the node authorizes this client and presents its own identity certificate.
    let node = TlsMockNode::start(&node_key, vec![client_addr]);
    let target = discovered(node.addr(), node_addr);

    let client =
        SidewinderClient::connect(client_algo(), &target).expect("connect over mutual TLS");
    assert!(
        client.health().expect("health over mutual TLS"),
        "the client reaches a node whose on-chain identity it pinned"
    );
}

#[test]
fn a_node_presenting_a_different_identity_is_rejected() {
    let client_addr = identity_address(&client_key());
    let node_key = SigningKey::from_bytes(&[200u8; 32]);
    // the resolver-supplied identity is a DIFFERENT key than the node actually presents (a fake
    // endpoint, or a node impersonating another).
    let resolved_but_wrong = identity_address(&SigningKey::from_bytes(&[201u8; 32]));

    let node = TlsMockNode::start(&node_key, vec![client_addr]);
    let target = discovered(node.addr(), resolved_but_wrong);

    let client = SidewinderClient::connect(client_algo(), &target).expect("client builds");
    let error = client
        .health()
        .expect_err("a node whose identity does not match the pinned one is rejected");
    // this is the client refusing the node, not the node refusing the client — so not `IdentityRefused`
    // — and the reason the client's own verifier gave must survive into the message (#114).
    let unreachable = error
        .downcast_ref::<SidewinderError>()
        .unwrap_or_else(|| panic!("a typed SidewinderError, got: {error:#}"));
    assert_eq!(unreachable.kind, SidewinderErrorKind::HostUnreachable);
    assert!(
        unreachable.message.contains("not authorized"),
        "the underlying cause is reported, not just that the send failed: {}",
        unreachable.message
    );
}

#[test]
fn a_node_that_does_not_authorize_the_client_rejects_it() {
    let node_key = SigningKey::from_bytes(&[200u8; 32]);
    let node_addr = identity_address(&node_key);

    // the node pins the correct identity but authorizes no client — mutual TLS, so the handshake fails.
    let node = TlsMockNode::start(&node_key, Vec::new());
    let target = discovered(node.addr(), node_addr);

    let client = SidewinderClient::connect(client_algo(), &target).expect("client builds");
    assert!(
        client.health().is_err(),
        "a node that does not authorize the client's identity must reject the connection"
    );
}

#[test]
fn a_refused_identity_is_reported_as_such_once_and_not_retried() {
    // #114: the node is reachable and answers — it just does not permit this client. That used to read
    // as "error sending request for url (…)", be retried with backoff as a transient fault, and end as
    // `HostUnreachable`. It must be one attempt and an error that says what happened and to whom.
    let client_addr = identity_address(&client_key());
    let node_key = SigningKey::from_bytes(&[200u8; 32]);
    let node_addr = identity_address(&node_key);
    let node = TlsMockNode::start(&node_key, Vec::new());
    let target = discovered(node.addr(), node_addr);

    let client = SidewinderClient::connect(client_algo(), &target).expect("client builds");
    let error = client.params().expect_err("the node refuses this client");
    let refused = error
        .downcast_ref::<SidewinderError>()
        .unwrap_or_else(|| panic!("a typed SidewinderError, got: {error:#}"));

    assert_eq!(refused.kind, SidewinderErrorKind::IdentityRefused);
    assert_eq!(refused.operation, "params");
    assert!(
        refused.message.contains(&client_addr),
        "the error names the identity the node refused: {}",
        refused.message
    );
    assert!(
        refused.message.contains("permission bit"),
        "the error says what to check: {}",
        refused.message
    );
    assert_eq!(
        node.connections(),
        1,
        "a refusal is an answer, not a transient fault: it is not retried"
    );
}

#[test]
fn connect_pinned_reaches_a_node_by_url_and_raw_gets() {
    // the URL + identity path (no discovery) that the sidewinder-health CLI uses.
    let client_addr = identity_address(&client_key());
    let node_key = SigningKey::from_bytes(&[200u8; 32]);
    let node_addr = identity_address(&node_key);
    let node = TlsMockNode::start(&node_key, vec![client_addr]);

    let client = SidewinderClient::connect_pinned(client_algo(), node.base_url(), &node_addr)
        .expect("connect_pinned");
    let (status, _body) = client.get("/health").expect("raw get over mutual TLS");
    assert_eq!(
        status, 200,
        "reaches a node's raw endpoint over identity-pinned mutual TLS, addressed by URL"
    );
}

#[test]
fn connect_pinned_rejects_a_mismatched_node_identity() {
    let client_addr = identity_address(&client_key());
    let node_key = SigningKey::from_bytes(&[200u8; 32]);
    // pin a different identity than the node presents.
    let wrong = identity_address(&SigningKey::from_bytes(&[201u8; 32]));
    let node = TlsMockNode::start(&node_key, vec![client_addr]);

    let client = SidewinderClient::connect_pinned(client_algo(), node.base_url(), &wrong)
        .expect("client builds");
    assert!(
        client.get("/health").is_err(),
        "a node whose identity does not match the pinned one is rejected at the handshake"
    );
}

#[test]
fn a_client_signing_through_a_signer_reaches_the_node() {
    use std::sync::Arc;

    use algo_ops::PassphraseSigner;

    // no passphrase: the identity comes only from the signer the account was given.
    let signer = PassphraseSigner::from_seed([202u8; 32]);
    let client_addr = signer.address().to_string();
    let algo = AlgoOps::new_for_algorand(None, None, None)
        .with_signer(Arc::new(signer))
        .expect("an Ed25519 signer names its account");
    assert_eq!(algo.passphrase, None);

    let node_key = SigningKey::from_bytes(&[200u8; 32]);
    let node_addr = identity_address(&node_key);
    let node = TlsMockNode::start(&node_key, vec![client_addr]);
    let target = discovered(node.addr(), node_addr);

    let client = SidewinderClient::connect(algo, &target).expect("connect over mutual TLS");
    assert!(
        client.health().expect("health over mutual TLS"),
        "the node authorizes the client by its signer's identity"
    );
}
