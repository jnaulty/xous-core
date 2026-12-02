//! Self-contained Ethereum tests. Byte-exact cross-checks against `alloy`
//! live in the host harness: apps/vault/crypto-tests/tests/eth_alloy.rs.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

use super::*;
use crate::crypto::{Chain, ExtendedKey, KeyDerivationType};

/// Hardhat/Foundry default mnemonic; account 0 is a widely published vector.
const HARDHAT_MNEMONIC: &str = "test test test test test test test test test test test junk";

fn hardhat_signer() -> EthSigner {
    let seed = bip39::Mnemonic::parse(HARDHAT_MNEMONIC).unwrap().to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    let key = master.derive_path(&Chain::Ethereum.standard_path(0, 0, 0)).unwrap();
    assert_eq!(
        hex::encode(key.key.private_key().unwrap()),
        "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    );
    EthSigner::new(&key).unwrap()
}

fn recover(digest: &[u8; 32], sig: &RecoverableSig) -> [u8; 20] {
    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(&sig.r);
    rs[32..].copy_from_slice(&sig.s);
    let signature = Signature::from_slice(&rs).unwrap();
    let recid = RecoveryId::from_byte(sig.y_parity).unwrap();
    let vk = VerifyingKey::recover_from_prehash(digest, &signature, recid).unwrap();
    address::address_from_public_key(&vk.into())
}

#[test]
fn test_hardhat_account0_address() {
    assert_eq!(hardhat_signer().address_checksum(), "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
}

#[test]
fn test_public_key_compressed() {
    let signer = hardhat_signer();
    let pk = signer.public_key_compressed();
    assert_eq!(hex::encode(pk), "038318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed75");
    let parsed = k256::PublicKey::from_sec1_bytes(&pk).unwrap();
    assert_eq!(address::address_from_public_key(&parsed), signer.address());
}

#[test]
fn test_personal_sign_recovers_to_signer() {
    let signer = hardhat_signer();
    let msg = b"Proof of keys: I control this address";
    let rsv = signer.sign_personal_message(msg).unwrap();
    assert!(rsv[64] == 27 || rsv[64] == 28);
    let sig = RecoverableSig {
        r: rsv[..32].try_into().unwrap(),
        s: rsv[32..64].try_into().unwrap(),
        y_parity: rsv[64] - 27,
    };
    assert_eq!(recover(&signer::personal_message_digest(msg), &sig), signer.address());
}

#[test]
fn test_signatures_are_low_s() {
    // secp256k1 n/2; every signature we emit must have s <= n/2 (EIP-2).
    let half_n = hex::decode("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0").unwrap();
    let signer = hardhat_signer();
    for i in 0u8..32 {
        let sig = signer.sign_digest(&[i; 32]).unwrap();
        assert!(sig.s.as_slice() <= half_n.as_slice(), "high-S signature for digest {}", i);
        assert_eq!(recover(&[i; 32], &sig), signer.address());
    }
}

#[test]
fn test_eip1559_sign_recovers_to_signer() {
    let signer = hardhat_signer();
    let tx = Eip1559Tx {
        chain_id: 11_155_111,
        nonce: 7,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: TRANSFER_GAS,
        to: parse_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap(),
        value: parse_eth_to_wei("0.01").unwrap(),
        data: vec![],
        access_list: Vec::new(),
    };
    let digest = tx.signing_hash();
    let signed = sign_transaction(&tx, &signer).unwrap();
    assert_eq!(signed.raw[0], 0x02, "typed tx envelope");
    let sig = signer.sign_digest(&digest).unwrap(); // RFC6979: deterministic
    assert_eq!(recover(&digest, &sig), signer.address());
    assert_eq!(tx.encode_signed(&sig), signed.raw);
    assert_eq!(
        tx.max_total_cost().unwrap(),
        parse_eth_to_wei("0.01").unwrap() + 21_000 * 30_000_000_000
    );
}

#[test]
fn test_rejects_ed25519_key() {
    let seed = bip39::Mnemonic::parse(HARDHAT_MNEMONIC).unwrap().to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519).unwrap();
    assert!(EthSigner::new(&master).is_err());
}
