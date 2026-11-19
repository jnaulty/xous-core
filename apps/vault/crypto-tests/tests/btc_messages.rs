//! Cross-check the vault's Bitcoin message signatures with rust-bitcoin's
//! verifiers (independent implementations).

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::sign_message::{MessageSignature, signed_msg_hash};
use bitcoin::{Address, Network, PublicKey};
use vault_crypto_tests::crypto::btc::BtcSigner;
use vault_crypto_tests::crypto::btc::message::legacy_message_digest;
use vault_crypto_tests::crypto::{Chain, ExtendedKey, KeyDerivationType};

fn signer(index: u32) -> BtcSigner {
    let seed = bip39::Mnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap()
    .to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    BtcSigner::new(&master.derive_path(&Chain::Bitcoin.standard_path(0, 0, index)).unwrap()).unwrap()
}

const MESSAGES: [&str; 4] = ["", "Hello World", "Proof of keys for Dendritic Technologies, 2026-11-19", "ünïcødé ✓"];

#[test]
fn address_matches_bip84_and_rust_bitcoin() {
    let s = signer(0);
    assert_eq!(s.address().unwrap(), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    let pk = PublicKey::from_slice(&s.public_key()).unwrap();
    let addr = Address::p2wpkh(&bitcoin::CompressedPublicKey(pk.inner), Network::Bitcoin);
    assert_eq!(addr.to_string(), s.address().unwrap());
}

#[test]
fn bip322_simple_verifies_with_bip322_crate() {
    for i in [0, 1, 7] {
        let s = signer(i);
        let addr = s.address().unwrap();
        for m in MESSAGES {
            let sig = s.sign_message_bip322(m.as_bytes()).unwrap();
            bip322::verify_simple_encoded(&addr, m, &sig)
                .unwrap_or_else(|e| panic!("bip322 verify failed for {:?} / {}: {:?}", m, addr, e));
            // and must NOT verify for a different message or address
            assert!(bip322::verify_simple_encoded(&addr, &format!("{}x", m), &sig).is_err());
            assert!(bip322::verify_simple_encoded(&signer(i + 100).address().unwrap(), m, &sig).is_err());
        }
    }
}

#[test]
fn bip322_matches_crate_signer_output() {
    // Same key through the bip322 crate's own signer: both are deterministic
    // RFC6979 over the same sighash, so the witness must be identical.
    let s = signer(0);
    let seed = bip39::Mnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap()
    .to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    let k = master.derive_path(&Chain::Bitcoin.standard_path(0, 0, 0)).unwrap();
    let wif = bitcoin::PrivateKey::new(
        bitcoin::secp256k1::SecretKey::from_slice(k.key.private_key().unwrap()).unwrap(),
        Network::Bitcoin,
    )
    .to_wif();
    for m in MESSAGES {
        let theirs = bip322::sign_simple_encoded(&s.address().unwrap(), m, &[wif.as_str()], None).unwrap();
        // bip322 0.0.12 prefixes its own output with a "smp" format tag; the
        // payload after it is the standard base64 witness, which must match.
        let theirs = theirs.strip_prefix("smp").unwrap_or(&theirs);
        assert_eq!(s.sign_message_bip322(m.as_bytes()).unwrap(), theirs, "witness differs for {:?}", m);
    }
}

#[test]
fn legacy_bip137_recovers_with_rust_bitcoin() {
    let secp = Secp256k1::verification_only();
    for i in [0, 3] {
        let s = signer(i);
        for m in MESSAGES {
            let b64 = s.sign_message_legacy(m.as_bytes()).unwrap();
            let raw = base64_decode(&b64);
            assert!((39..=42).contains(&raw[0]), "P2WPKH header byte, got {}", raw[0]);
            assert_eq!(legacy_message_digest(m.as_bytes()), signed_msg_hash(m).to_byte_array());
            // rust-bitcoin understands headers 27..=34; rewrite to the compressed
            // P2PKH header to recover the key, then compare.
            let mut compat = raw.clone();
            compat[0] = raw[0] - 39 + 31;
            let ms = MessageSignature::from_slice(&compat).unwrap();
            let recovered = ms.recover_pubkey(&secp, signed_msg_hash(m)).unwrap();
            assert_eq!(recovered.to_bytes(), s.public_key().to_vec());
        }
    }
}

fn base64_decode(s: &str) -> Vec<u8> {
    use bitcoin::base64::Engine;
    bitcoin::base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}
