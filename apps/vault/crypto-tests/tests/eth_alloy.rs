//! Byte-exact cross-check of the vault's hand-rolled Ethereum code against
//! alloy (an independent, widely used implementation). Same key + same tx must
//! give identical signing hash, signature, raw signed tx and tx hash.

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, Bytes, Signature, TxKind, U256, keccak256};
use vault_crypto_tests::crypto::eth::{self, Eip1559Tx, EthSigner};
use vault_crypto_tests::crypto::{Chain, ExtendedKey, KeyDerivationType};

fn signer(mnemonic: &str, index: u32) -> EthSigner {
    let seed = bip39::Mnemonic::parse(mnemonic).unwrap().to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    EthSigner::new(&master.derive_path(&Chain::Ethereum.standard_path(0, 0, index)).unwrap()).unwrap()
}

fn cases() -> Vec<Eip1559Tx> {
    let to = eth::parse_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap();
    vec![
        // typical Sepolia transfer
        Eip1559Tx { chain_id: 11_155_111, nonce: 0, max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 20_000_000_000, gas_limit: 21_000, to, value: 10u128.pow(16), data: vec![], access_list: Vec::new() },
        // mainnet, larger nonce, odd values, contract-call-sized gas
        Eip1559Tx { chain_id: 1, nonce: 1_234_567, max_priority_fee_per_gas: 1,
            max_fee_per_gas: 123_456_789_012, gas_limit: 65_000, to, value: 1, data: vec![], access_list: Vec::new() },
        // zero value + data (exercises long-form RLP string > 55 bytes)
        Eip1559Tx { chain_id: 1, nonce: 0, max_priority_fee_per_gas: 0, max_fee_per_gas: 0,
            gas_limit: 100_000, to, value: 0, data: (0u8..=99).collect(), access_list: Vec::new() },
        // huge value (> u64)
        Eip1559Tx { chain_id: 1, nonce: 42, max_priority_fee_per_gas: 2_000_000_000,
            max_fee_per_gas: 50_000_000_000, gas_limit: 21_000, to, value: 1_000_000u128 * 10u128.pow(18), data: vec![], access_list: Vec::new() },
    ]
}

fn to_alloy(tx: &Eip1559Tx) -> TxEip1559 {
    TxEip1559 {
        chain_id: tx.chain_id,
        nonce: tx.nonce,
        gas_limit: tx.gas_limit,
        max_fee_per_gas: tx.max_fee_per_gas,
        max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
        to: TxKind::Call(Address::from(tx.to)),
        value: U256::from(tx.value),
        access_list: Default::default(),
        input: Bytes::from(tx.data.clone()),
    }
}

#[test]
fn eip1559_matches_alloy_byte_for_byte() {
    for (mn, idx) in [("test test test test test test test test test test test junk", 0),
                      ("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 3)] {
        let s = signer(mn, idx);
        for tx in cases() {
            let atx = to_alloy(&tx);
            // 1. signing hash
            assert_eq!(tx.signing_hash(), atx.signature_hash().0, "signing hash differs for {:?}", tx);
            // 2. sign with our signer, then have alloy encode + recover
            let ours = eth::sign_transaction(&tx, &s).unwrap();
            let sig = s.sign_digest(&tx.signing_hash()).unwrap();
            let asig = Signature::new(
                U256::from_be_bytes(sig.r), U256::from_be_bytes(sig.s), sig.y_parity == 1);
            let signed = atx.clone().into_signed(asig);
            let mut alloy_raw = Vec::new();
            signed.eip2718_encode(&mut alloy_raw);
            assert_eq!(ours.raw, alloy_raw, "raw signed tx differs for {:?}", tx);
            assert_eq!(ours.hash, signed.hash().0, "tx hash differs");
            assert_eq!(ours.hash, keccak256(&alloy_raw).0);
            let recovered = signed.recover_signer().expect("alloy recovers signer");
            assert_eq!(recovered.0.0, s.address(), "alloy recovers a different signer");
        }
    }
}

#[test]
fn personal_sign_matches_alloy() {
    let s = signer("test test test test test test test test test test test junk", 0);
    for msg in [&b"hello"[..], b"", b"Proof of keys: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 @ 2026-11-19",
                &[0xffu8; 300][..]] {
        assert_eq!(eth::signer::personal_message_digest(msg), alloy_primitives::eip191_hash_message(msg).0);
        let rsv = s.sign_personal_message(msg).unwrap();
        let asig = Signature::try_from(&rsv[..]).expect("65-byte rsv parses");
        let recovered = asig.recover_address_from_msg(msg).expect("recover");
        assert_eq!(recovered.0.0, s.address());
    }
}

#[test]
fn checksum_matches_alloy() {
    for i in 0..10 {
        let s = signer("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", i);
        assert_eq!(s.address_checksum(), Address::from(s.address()).to_checksum(None));
    }
}
