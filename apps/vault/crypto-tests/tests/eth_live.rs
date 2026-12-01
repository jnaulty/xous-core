//! Live Sepolia check (ignored by default; needs network, spends nothing).
//!
//! Signs a real transfer from an EMPTY test address with live nonce/fees and
//! submits it. A node can only report "insufficient funds" after it has decoded
//! our RLP and recovered the sender from our signature; a malformed tx or bad
//! signature gives a different error (e.g. "invalid sender", "rlp: ...").

use vault_crypto_tests::crypto::eth::{self, Eip1559Tx, EthNetwork, EthRpcClient, EthSigner, TRANSFER_GAS};
use vault_crypto_tests::crypto::{Chain, ExtendedKey, KeyDerivationType};

#[test]
#[ignore]
fn sepolia_accepts_our_encoding_and_signature() {
    // Fresh, never-funded key (index 9999 of the abandon...about mnemonic).
    let seed = bip39::Mnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap()
    .to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    let signer = EthSigner::new(&master.derive_path(&Chain::Ethereum.standard_path(0, 0, 9999)).unwrap()).unwrap();
    let from = signer.address_checksum();

    let net = EthNetwork::Sepolia;
    let rpc = EthRpcClient::new(net.endpoint());
    assert_eq!(rpc.chain_id().unwrap(), net.chain_id());
    assert_eq!(rpc.balance(&from).unwrap(), 0, "test address unexpectedly funded");
    let base = rpc.base_fee().unwrap();
    let prio = rpc.max_priority_fee().unwrap();
    let tx = Eip1559Tx {
        chain_id: net.chain_id(),
        nonce: rpc.nonce(&from).unwrap(),
        max_priority_fee_per_gas: prio,
        max_fee_per_gas: base * 2 + prio,
        gas_limit: TRANSFER_GAS,
        to: eth::parse_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap(),
        value: 1,
        data: vec![],
        access_list: Vec::new(),
    };
    let signed = eth::sign_transaction(&tx, &signer).unwrap();
    let err = rpc.send_raw_transaction(&signed.raw_hex()).expect_err("an empty account cannot pay");
    let msg = format!("{:?}", err).to_lowercase();
    println!("from {} -> node said: {}", from, msg);
    assert!(msg.contains("insufficient funds"), "expected 'insufficient funds' (proves valid encoding + signature), got: {}", msg);
}
