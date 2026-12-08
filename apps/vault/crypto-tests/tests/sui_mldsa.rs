//! Sui ML-DSA-65 accounts against Mysten's published vectors
//! (MystenLabs/ts-sdks packages/sui/test/unit/cryptography/mldsa65-keypair.test.ts
//! and mldsa65-vectors.json, generated with the Sui keytool and Sui's Rust signer).

use sha2::{Digest, Sha256};
use vault_crypto_tests::crypto::sui::mldsa::{
    self, SuiMlDsa65Signer, personal_message_digest, verify_serialized, SERIALIZED_LEN,
};
use zeroize::Zeroizing;

/// (mnemonic, ML-DSA seed at m/94'/784'/0'/0'/0', address)
const DERIVATION_CASES: [(&str, &str, &str); 3] = [
    (
        "act wing dilemma glory episode region allow mad tourist humble muffin oblige",
        "776e86532c6983454353f4860ae5e3f10c11bd4bcaec9455e1b05c0e14947075",
        "0xd0f33625a23608ac4f3fd938a461ab15ed688af783eb4c54c19ab68e37a420dd",
    ),
    (
        "flag rebel cabbage captain minimum purpose long already valley horn enrich salt",
        "fc8b67af3bdadbd1314772ffcd2ed2fccbe09fe051cc07c3c05d3992edca3a6d",
        "0xd6de2b6e6d68114bbb6c4bbe3af4f174dcf51b27e5393b7606203cda8c933a93",
    ),
    (
        "area renew bar language pudding trial small host remind supreme cabbage era",
        "8d6bb89cf774f0c879648a8eaff68cb9131e0cb1a88c209a13453ea5cc306958",
        "0x48e9fcc44df5766d6be8e824c2781c40dd196f6a6b2e7244b78b02ab05249d66",
    ),
];

fn bip39_seed(words: &str) -> [u8; 64] { bip39::Mnemonic::parse(words).unwrap().to_seed("") }

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("data/sui-mldsa65-vectors.json")).unwrap()
}

#[test]
fn derives_mysten_seeds_and_addresses() {
    for (words, seed_hex, address) in DERIVATION_CASES {
        let seed = mldsa::derive_seed(&bip39_seed(words), 0, 0).unwrap();
        assert_eq!(hex::encode(&seed[..]), seed_hex, "{words}");
        let s = SuiMlDsa65Signer::derive(&bip39_seed(words), 0, 0).unwrap();
        assert_eq!(s.address_string(), address, "{words}");
    }
    assert_eq!(mldsa::path(0, 0), "m/94'/784'/0'/0'/0'");
}

#[test]
fn other_accounts_and_indexes_differ() {
    let b = bip39_seed(DERIVATION_CASES[0].0);
    let a00 = mldsa::derive_seed(&b, 0, 0).unwrap();
    let a10 = mldsa::derive_seed(&b, 1, 0).unwrap();
    let a01 = mldsa::derive_seed(&b, 0, 1).unwrap();
    assert_ne!(a00[..], a10[..]);
    assert_ne!(a00[..], a01[..]);
    assert!(mldsa::derive_seed(&b, 0x8000_0000, 0).is_err());
}

#[test]
fn seed_vector_address() {
    let v = vectors();
    let seed: [u8; 32] = hex::decode(v["seed"].as_str().unwrap()).unwrap().try_into().unwrap();
    let s = SuiMlDsa65Signer::from_seed(Zeroizing::new(seed)).unwrap();
    assert_eq!(s.address_string(), v["address"].as_str().unwrap());
}

#[test]
fn verifies_sui_signers_personal_message_signature() {
    use base64ct::{Base64, Encoding};
    let v = vectors();
    let sig = Base64::decode_vec(v["signature"].as_str().unwrap()).unwrap();
    assert_eq!(sig.len(), SERIALIZED_LEN);
    let digest = personal_message_digest(v["personalMessage"].as_str().unwrap().as_bytes());
    assert!(verify_serialized(&sig, &digest).unwrap());
    // The public key inside is the vector's key.
    let seed: [u8; 32] = hex::decode(v["seed"].as_str().unwrap()).unwrap().try_into().unwrap();
    let s = SuiMlDsa65Signer::from_seed(Zeroizing::new(seed)).unwrap();
    assert_eq!(&sig[1 + mldsa::SIGNATURE_LEN..], &s.public_key()[..]);
    // A different message does not verify.
    assert!(!verify_serialized(&sig, &personal_message_digest(b"bye")).unwrap());
}

#[test]
fn zero_randomness_signature_matches_sui_byte_for_byte() {
    // ts-sdks pins sha256 of the signature Sui's Rust signer and OpenSSL make
    // with zero signing randomness over the vector's personal message.
    let v = vectors();
    let seed: [u8; 32] = hex::decode(v["seed"].as_str().unwrap()).unwrap().try_into().unwrap();
    let s = SuiMlDsa65Signer::from_seed(Zeroizing::new(seed)).unwrap();
    let ser = s
        .sign_personal_message(v["personalMessage"].as_str().unwrap().as_bytes(), Zeroizing::new([0u8; 32]))
        .unwrap();
    assert_eq!(ser.len(), SERIALIZED_LEN);
    assert_eq!(ser[0], 0x07);
    let raw = &ser[1..1 + mldsa::SIGNATURE_LEN];
    assert_eq!(
        hex::encode(Sha256::digest(raw)),
        "f9f8849d8857736c32f1ce3da5b09a303209ab17517185114bbd97a65cd05efb"
    );
}

#[test]
fn hedged_signatures_differ_and_verify() {
    let s = SuiMlDsa65Signer::derive(&bip39_seed(DERIVATION_CASES[1].0), 0, 0).unwrap();
    let tx = b"not a real transaction, any bytes sign";
    let (a, d1) = s.sign_transaction(tx, Zeroizing::new([1u8; 32])).unwrap();
    let (b, d2) = s.sign_transaction(tx, Zeroizing::new([2u8; 32])).unwrap();
    assert_eq!(d1, d2);
    assert_ne!(a, b);
    assert!(verify_serialized(&a, &d1).unwrap());
    assert!(verify_serialized(&b, &d1).unwrap());
    assert_eq!(d1, mldsa::tx_digest(tx));
}

#[test]
fn tx_digest_matches_the_sdk() {
    // The vault's Ed25519 path signs sui-sdk-types' signing digest; ML-DSA must
    // sign the same one.
    use sui_sdk_types::{Address, GasPayment, Transaction, TransactionExpiration, TransactionKind};
    let tx = Transaction {
        kind: TransactionKind::ProgrammableTransaction(sui_sdk_types::ProgrammableTransaction {
            inputs: vec![],
            commands: vec![],
        }),
        sender: Address::new([7; 32]),
        gas_payment: GasPayment { objects: vec![], owner: Address::new([7; 32]), price: 1000, budget: 5_000_000 },
        expiration: TransactionExpiration::None,
    };
    let bytes = bcs::to_bytes(&tx).unwrap();
    assert_eq!(mldsa::tx_digest(&bytes), tx.signing_digest());
}
