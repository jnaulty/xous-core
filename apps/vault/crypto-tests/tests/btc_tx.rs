//! Cross-check Bitcoin transaction building/signing against rust-bitcoin:
//! it must parse our raw tx, compute the same txid, and its own BIP-143
//! sighash + secp256k1 verifier must accept every input signature.

use bitcoin::consensus::deserialize;
use bitcoin::ecdsa::Signature as BtcSig;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, CompressedPublicKey, ScriptBuf, Transaction};
use vault_crypto_tests::crypto::btc::tx::{Utxo, plan_spend, sign_spend};
use vault_crypto_tests::crypto::btc::{BtcNetwork, BtcSigner, parse_address};
use vault_crypto_tests::crypto::{ExtendedKey, KeyDerivationType};

fn signer(net: BtcNetwork) -> BtcSigner {
    let seed = bip39::Mnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap()
    .to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    BtcSigner::new(&master.derive_path(&net.bip84_path(0, 0)).unwrap()).unwrap()
}

fn check(net: BtcNetwork, utxos: Vec<Utxo>, amount: u64, recipient: &str, feerate: u64) {
    let s = signer(net);
    let plan = plan_spend(&utxos, amount, parse_address(recipient, net).unwrap(), s.script_pubkey(), feerate).unwrap();
    let signed = sign_spend(&plan, &s).unwrap();

    let tx: Transaction = deserialize(&signed.raw).expect("rust-bitcoin parses our tx");
    assert_eq!(tx.compute_txid().to_string(), signed.txid, "txid");
    assert_eq!(bitcoin::consensus::serialize(&tx), signed.raw, "re-serialization round trip");
    assert_eq!(tx.input.len(), plan.inputs.len());
    assert_eq!(tx.output[0].value.to_sat(), amount);
    assert_eq!(tx.output[0].script_pubkey.as_bytes(), parse_address(recipient, net).unwrap().as_slice());

    // fee + vsize sanity: actual vsize must not exceed our estimate
    let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    assert_eq!(plan.total_in() - total_out, plan.fee);
    assert!(tx.vsize() as u64 <= plan.vsize, "estimate {} < actual {}", plan.vsize, tx.vsize());

    // verify every input with rust-bitcoin's BIP-143 sighash
    let secp = Secp256k1::verification_only();
    let pk = CompressedPublicKey::from_slice(&s.public_key()).unwrap();
    let spk = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
    let mut cache = SighashCache::new(&tx);
    for (i, u) in plan.inputs.iter().enumerate() {
        let w = &tx.input[i].witness;
        assert_eq!(w.len(), 2);
        let sig = BtcSig::from_slice(&w.to_vec()[0]).expect("DER+sighash parses");
        assert_eq!(sig.sighash_type, EcdsaSighashType::All);
        assert_eq!(w.to_vec()[1], s.public_key().to_vec());
        let sighash = cache
            .p2wpkh_signature_hash(i, &spk, Amount::from_sat(u.value), EcdsaSighashType::All)
            .unwrap();
        secp.verify_ecdsa(&Message::from_digest(sighash.to_byte_array()), &sig.signature, &pk.0)
            .unwrap_or_else(|e| panic!("input {} signature invalid: {}", i, e));
        assert!(tx.input[i].script_sig.is_empty());
        assert_eq!(tx.input[i].sequence.0, 0xffff_fffd);
    }
}

fn u(byte: u8, vout: u32, value: u64) -> Utxo { Utxo { txid: [byte; 32], vout, value } }

#[test]
fn single_input_with_change_to_p2wpkh() {
    check(BtcNetwork::Mainnet, vec![u(0x11, 0, 250_000)], 100_000, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 5);
}

#[test]
fn multi_input_to_taproot() {
    check(
        BtcNetwork::Mainnet,
        vec![u(0x22, 1, 40_000), u(0x33, 7, 35_000), u(0x44, 2, 30_000)],
        90_000,
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        3,
    );
}

#[test]
fn legacy_and_p2sh_recipients() {
    check(BtcNetwork::Mainnet, vec![u(0x55, 3, 1_000_000)], 123_456, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 12);
    check(BtcNetwork::Mainnet, vec![u(0x66, 0, 1_000_000)], 500_000, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", 1);
}

#[test]
fn testnet_spend_no_change() {
    check(BtcNetwork::Testnet4, vec![u(0x77, 0, 10_400)], 10_000, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", 1);
}

#[test]
fn wallet_addresses_match_rust_bitcoin() {
    for (net, rnet) in [(BtcNetwork::Mainnet, bitcoin::Network::Bitcoin), (BtcNetwork::Testnet4, bitcoin::Network::Testnet4)] {
        let s = signer(net);
        let pk = CompressedPublicKey::from_slice(&s.public_key()).unwrap();
        assert_eq!(s.address_for(net).unwrap(), bitcoin::Address::p2wpkh(&pk, rnet).to_string());
    }
}
