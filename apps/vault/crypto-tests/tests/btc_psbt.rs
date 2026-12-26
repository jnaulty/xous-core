//! sign_psbt: fixtures built by Bitcoin Core (regtest, tests/data/psbt/README.md).
//! Cross-checked with rust-bitcoin (PSBT parse, BIP-143 sighash, signature
//! verify) and, when the fixtures were made, with Bitcoin Core
//! (`finalizepsbt` + `testmempoolaccept`): the expected outputs below are
//! the ones Core accepted.

use base64ct::{Base64, Encoding};
use bitcoin::ecdsa::Signature as BtcSig;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, CompressedPublicKey, ScriptBuf};
use vault_crypto_tests::crypto::btc::psbt::{render, review, sign, OurKeys, Psbt, PsbtError};
use vault_crypto_tests::crypto::btc::{BtcNetwork, BtcSigner};
use vault_crypto_tests::crypto::{ExtendedKey, KeyDerivationType};

const NET: BtcNetwork = BtcNetwork::Regtest;
const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/psbt/");

fn signer(mnemonic: &str) -> BtcSigner {
    let seed = bip39::Mnemonic::parse(mnemonic).unwrap().to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    BtcSigner::new(&master.derive_path(&NET.bip84_path(0, 0)).unwrap()).unwrap()
}
fn hardhat() -> BtcSigner { signer("test test test test test test test test test test test junk") }

fn fixture(name: &str) -> Vec<u8> {
    let b64 = std::fs::read_to_string(format!("{}{}", DIR, name)).unwrap();
    Base64::decode_vec(b64.trim()).unwrap()
}
fn fixture_text(name: &str) -> Option<String> {
    std::fs::read_to_string(format!("{}{}", DIR, name)).ok().map(|s| s.trim().to_string())
}

/// Every signature we added verifies under rust-bitcoin's BIP-143 sighash.
fn verify_with_rust_bitcoin(signed_psbt: &[u8], s: &BtcSigner, inputs: &[usize]) {
    let p = bitcoin::psbt::Psbt::deserialize(signed_psbt).expect("rust-bitcoin parses our PSBT");
    let secp = Secp256k1::verification_only();
    let pk = bitcoin::PublicKey::from_slice(&s.public_key()).unwrap();
    let spk = ScriptBuf::new_p2wpkh(&CompressedPublicKey(pk.inner).wpubkey_hash());
    let mut cache = SighashCache::new(&p.unsigned_tx);
    for &i in inputs {
        let input = &p.inputs[i];
        let value: Amount = input.witness_utxo.as_ref().unwrap().value;
        let sig: BtcSig = match (input.partial_sigs.get(&pk), &input.final_script_witness) {
            (Some(sig), _) => *sig,
            (None, Some(w)) => BtcSig::from_slice(&w.to_vec()[0]).unwrap(),
            _ => panic!("input {} has no signature", i),
        };
        assert_eq!(sig.sighash_type, EcdsaSighashType::All);
        let h = cache.p2wpkh_signature_hash(i, &spk, value, EcdsaSighashType::All).unwrap();
        secp.verify_ecdsa(&Message::from(h), &sig.signature, &pk.inner).expect("signature verifies");
    }
}

#[test]
fn all_ours_review_sign_finalize() {
    let bytes = fixture("all_ours.b64");
    let mut p = Psbt::parse(&bytes).unwrap();
    assert_eq!(p.serialize(), bytes, "byte-exact round trip");
    let s = hardhat();
    let rv = review(&p, &OurKeys::first_only(s.pubkey_hash()), &[], NET).unwrap();
    assert_eq!(rv.to_sign, vec![0, 1]);
    assert_eq!(rv.total_in, 50_000_000);
    assert_eq!(rv.send, 40_000_000);
    assert_eq!(rv.change, 9_997_000);
    assert_eq!(rv.fee, 3_000, "same fee as Bitcoin Core's decodepsbt (0.00003)");
    assert_eq!(rv.warnings, ["Recipient is not your account"], "typed yes: it pays someone else");
    assert_eq!(rv.outputs[0].address.as_deref(), fixture_text("dest.txt").as_deref());
    assert!(rv.outputs[1].change && !rv.outputs[0].change);
    let text = render(&rv, NET);
    println!("---- review ----\n{}----", text);
    assert!(text.contains("You send: 0.4 BTC"));
    assert!(text.contains("Change back to you: 0.09997 BTC"));
    assert!(text.contains("change: back to you"));
    // An output the device recognises (e.g. its Hashi deposit address) is labelled.
    assert!(text.starts_with("WARNING: Recipient is not your account\n"));
    // Paying another wallet on this device stays Yes/No, and says so.
    let own = [fixture_text("dest.txt").unwrap()];
    let mine = review(&p, &OurKeys::first_only(s.pubkey_hash()), &own, NET).unwrap();
    assert!(mine.warnings.is_empty(), "{:?}", mine.warnings);
    assert!(render(&mine, NET).contains(&format!("{}\nyou (another account)", own[0])));
    // Everything to someone else, no change: the drain that got Yes/No.
    let mut drain = p.clone();
    drain.tx.outputs[1].script_pubkey = drain.tx.outputs[0].script_pubkey.clone();
    let d = review(&drain, &OurKeys::first_only(s.pubkey_hash()), &[], NET).unwrap();
    assert_eq!((d.change, d.fee), (0, 3_000));
    assert_eq!(d.warnings, ["Recipient is not your account"]);
    // Only back to us: nothing to warn about.
    let mut back = p.clone();
    back.tx.outputs[0].script_pubkey = back.tx.outputs[1].script_pubkey.clone();
    assert!(review(&back, &OurKeys::first_only(s.pubkey_hash()), &[], NET).unwrap().warnings.is_empty());
    let mut labelled = rv.clone();
    let dest = p.tx.outputs[0].script_pubkey.clone();
    assert_eq!(vault_crypto_tests::crypto::btc::psbt::label_outputs(&mut labelled, &dest, "HASHI-LABEL"), 1);
    assert!(render(&labelled, NET).contains("HASHI-LABEL"));
    assert!(!text.contains("HASHI-LABEL"));

    let signed = sign(&mut p, &rv, &|_, _| Ok(hardhat()), true).unwrap();
    assert_eq!(signed.signed_inputs, vec![0, 1]);
    let tx_hex = signed.tx_hex.clone().expect("finalized");
    println!("TX_HEX {}", tx_hex);
    println!("PSBT {}", Base64::encode_string(&signed.psbt));
    verify_with_rust_bitcoin(&signed.psbt, &s, &[0, 1]);

    // rust-bitcoin extracts the same network tx and txid from our final PSBT.
    let bp = bitcoin::psbt::Psbt::deserialize(&signed.psbt).unwrap();
    let tx = bp.extract_tx_unchecked_fee_rate();
    assert_eq!(hex::encode(bitcoin::consensus::serialize(&tx)), tx_hex);
    assert_eq!(tx.compute_txid().to_string(), signed.txid.clone().unwrap());
    assert!(tx.vsize() as u64 <= rv.vsize, "estimate {} < actual {}", rv.vsize, tx.vsize());

    // Deterministic (RFC 6979): equal to the tx Bitcoin Core accepted.
    if let Some(expected) = fixture_text("all_ours.final_tx.hex") {
        assert_eq!(tx_hex, expected);
    }
}

#[test]
fn foreign_input_signs_ours_only() {
    let bytes = fixture("foreign.b64");
    let mut p = Psbt::parse(&bytes).unwrap();
    assert_eq!(p.serialize(), bytes);
    let s = hardhat();
    let rv = review(&p, &OurKeys::first_only(s.pubkey_hash()), &[], NET).unwrap();
    assert_eq!(rv.to_sign, vec![0]);
    assert!(rv.inputs[0].ours && !rv.inputs[1].ours);
    assert_eq!(rv.fee, 4_000);
    assert!(rv.warnings.iter().any(|w| w.contains("NOT yours")), "typed yes needed: {:?}", rv.warnings);
    assert!(render(&rv, NET).contains("NOT yours (not signed)"));
    let signed = sign(&mut p, &rv, &|_, _| Ok(hardhat()), true).unwrap();
    assert!(signed.tx_hex.is_none(), "not finalized: another input is unsigned");
    verify_with_rust_bitcoin(&signed.psbt, &s, &[0]);
    println!("FOREIGN_SIGNED {}", Base64::encode_string(&signed.psbt));
    if let Some(expected) = fixture_text("foreign.signed.b64") {
        assert_eq!(Base64::encode_string(&signed.psbt), expected);
    }
}

#[test]
fn not_ours_refused() {
    let p = Psbt::parse(&fixture("all_ours.b64")).unwrap();
    let other = signer("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
    assert_eq!(review(&p, &OurKeys::first_only(other.pubkey_hash()), &[], NET).unwrap_err(), PsbtError::NoInputsOurs);
}

fn reparse(p: &Psbt) -> Result<Psbt, PsbtError> { Psbt::parse(&p.serialize()) }

#[test]
fn sighash_other_than_all_refused() {
    let mut p = Psbt::parse(&fixture("all_ours.b64")).unwrap();
    p.input_entries_mut(0).push((vec![0x03], 3u32.to_le_bytes().to_vec())); // SIGHASH_SINGLE
    let p = reparse(&p).unwrap();
    assert_eq!(review(&p, &OurKeys::first_only(hardhat().pubkey_hash()), &[], NET).unwrap_err(), PsbtError::UnsupportedSighash(0));
    let mut ok = Psbt::parse(&fixture("all_ours.b64")).unwrap();
    ok.input_entries_mut(0).push((vec![0x03], 1u32.to_le_bytes().to_vec())); // explicit ALL is fine
    assert!(review(&reparse(&ok).unwrap(), &OurKeys::first_only(hardhat().pubkey_hash()), &[], NET).is_ok());
}

#[test]
fn tampering_is_refused() {
    let bytes = fixture("all_ours.b64");
    // trailing byte
    let mut t = bytes.clone();
    t.push(0);
    assert!(matches!(Psbt::parse(&t), Err(PsbtError::Malformed(_))));
    // duplicate key
    let mut p = Psbt::parse(&bytes).unwrap();
    let first = p.input_entries_mut(0)[0].clone();
    p.input_entries_mut(0).push(first);
    assert_eq!(reparse(&p).unwrap_err(), PsbtError::Malformed("duplicate key"));
    // PSBT version 2
    let mut p = Psbt::parse(&bytes).unwrap();
    p.global_entries_mut().push((vec![0xfb], 2u32.to_le_bytes().to_vec()));
    assert_eq!(reparse(&p).unwrap_err(), PsbtError::Version2);
    // non_witness_utxo that doesn't hash to the prevout
    let mut p = Psbt::parse(&bytes).unwrap();
    let e = p.input_entries_mut(0).iter_mut().find(|(k, _)| k == &vec![0x00]).unwrap();
    let n = e.1.len();
    e.1[n - 10] ^= 1;
    let p = reparse(&p).unwrap();
    assert_eq!(review(&p, &OurKeys::first_only(hardhat().pubkey_hash()), &[], NET).unwrap_err(), PsbtError::BadUtxo(0));
    // missing witness_utxo: the amount comes from the full previous tx
    let mut p = Psbt::parse(&bytes).unwrap();
    p.input_entries_mut(1).retain(|(k, _)| k != &vec![0x01]);
    assert!(review(&reparse(&p).unwrap(), &OurKeys::first_only(hardhat().pubkey_hash()), &[], NET).is_ok());
    // Segwit fee attack: witness_utxo lowered and no full prev tx. Refused,
    // even though BIP-143 would make the signature on the lied-about input
    // invalid: a second session lying about the other input would complete it.
    let mut p = Psbt::parse(&bytes).unwrap();
    for i in 0..2 {
        p.input_entries_mut(i).retain(|(k, _)| k != &vec![0x00]);
        let e = p.input_entries_mut(i).iter_mut().find(|(k, _)| k == &vec![0x01]).unwrap();
        e.1[..8].copy_from_slice(&1000u64.to_le_bytes());
    }
    assert_eq!(review(&reparse(&p).unwrap(), &OurKeys::first_only(hardhat().pubkey_hash()), &[], NET).unwrap_err(), PsbtError::MissingPrevTx(0));
    // Same lie with the full prev tx present: it contradicts witness_utxo.
    let mut p = Psbt::parse(&bytes).unwrap();
    let e = p.input_entries_mut(1).iter_mut().find(|(k, _)| k == &vec![0x01]).unwrap();
    e.1[..8].copy_from_slice(&1000u64.to_le_bytes());
    assert_eq!(review(&reparse(&p).unwrap(), &OurKeys::first_only(hardhat().pubkey_hash()), &[], NET).unwrap_err(), PsbtError::BadUtxo(1));
    // An already-final input of ours also needs its prev tx (its claimed
    // amount would otherwise set the fee shown).
    let mut p = Psbt::parse(&bytes).unwrap();
    p.input_entries_mut(1).retain(|(k, _)| k != &vec![0x00]);
    p.input_entries_mut(1).push((vec![0x08], vec![0x01, 0x01, 0x00]));
    assert_eq!(review(&reparse(&p).unwrap(), &OurKeys::first_only(hardhat().pubkey_hash()), &[], NET).unwrap_err(), PsbtError::MissingPrevTx(1));
}

#[test]
fn unknown_fields_survive() {
    let mut p = Psbt::parse(&fixture("all_ours.b64")).unwrap();
    let prop = (vec![0xfc, 0x05, b'h', b'e', b'l', b'l', b'o', 0x01], vec![1, 2, 3]);
    p.global_entries_mut().push(prop.clone());
    p.input_entries_mut(0).push(prop.clone());
    p.output_entries_mut(0).push(prop.clone());
    let bytes = p.serialize();
    let mut p = Psbt::parse(&bytes).unwrap();
    assert_eq!(p.serialize(), bytes);
    let s = hardhat();
    let rv = review(&p, &OurKeys::first_only(s.pubkey_hash()), &[], NET).unwrap();
    let signed = sign(&mut p, &rv, &|_, _| Ok(hardhat()), true).unwrap();
    let mut back = Psbt::parse(&signed.psbt).unwrap();
    assert!(back.global_entries_mut().contains(&prop));
    assert!(back.input_entries_mut(0).contains(&prop), "finalizer keeps unknown entries");
    assert!(back.output_entries_mut(0).contains(&prop));
}

#[test]
fn no_finalize_keeps_partial_sigs() {
    let mut p = Psbt::parse(&fixture("all_ours.b64")).unwrap();
    let s = hardhat();
    let rv = review(&p, &OurKeys::first_only(s.pubkey_hash()), &[], NET).unwrap();
    let signed = sign(&mut p, &rv, &|_, _| Ok(hardhat()), false).unwrap();
    assert!(signed.tx_hex.is_none());
    verify_with_rust_bitcoin(&signed.psbt, &s, &[0, 1]);
    let bp = bitcoin::psbt::Psbt::deserialize(&signed.psbt).unwrap();
    assert!(bp.inputs.iter().all(|i| i.partial_sigs.len() == 1 && i.final_script_witness.is_none()));
}

/// Keys of the Hardhat regtest account 0 as the device holds them (public).
fn hardhat_account() -> OurKeys {
    use vault_crypto_tests::crypto::btc::xpub::Xpub;
    let seed = bip39::Mnemonic::parse("test test test test test test test test test test test junk").unwrap().to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    let xpub = Xpub::from_private(&master.derive_path("m/84'/1'/0'").unwrap()).unwrap();
    OurKeys {
        first_pkh: xpub.derive_pubkey_hash(0, 0).unwrap(),
        master_fingerprint: master.fingerprint().unwrap(),
        coin_type: 1,
        account: 0,
        account_xpub: Some(xpub),
    }
}

fn hardhat_key(chain: u32, index: u32) -> BtcSigner {
    let seed = bip39::Mnemonic::parse("test test test test test test test test test test test junk").unwrap().to_seed("");
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    BtcSigner::new(&master.derive_path(&format!("m/84'/1'/0'/{}/{}", chain, index)).unwrap()).unwrap()
}

/// Bitcoin Core watch-only descriptor wallet (account tpub): inputs at
/// receive #1 and #3, change to change #0, bip32_derivation on all of them.
#[test]
fn multi_index_from_descriptor_wallet() {
    let bytes = fixture("multi_index.b64");
    let mut p = Psbt::parse(&bytes).unwrap();
    assert_eq!(p.serialize(), bytes, "byte-exact round trip");
    // Without the xpub only /0/0 is recognised: nothing here is ours.
    assert_eq!(review(&p, &OurKeys::first_only(hardhat().pubkey_hash()), &[], NET).unwrap_err(), PsbtError::NoInputsOurs);
    let keys = hardhat_account();
    let rv = review(&p, &keys, &[], NET).unwrap();
    assert_eq!(rv.to_sign.len(), 2);
    let mut paths: Vec<_> = rv.inputs.iter().map(|i| i.path.unwrap()).collect();
    paths.sort();
    assert_eq!(paths, vec![(0, 1), (0, 3)]);
    let change: Vec<_> = rv.outputs.iter().filter(|o| o.change).collect();
    assert_eq!(change.len(), 1);
    assert_eq!(change[0].path, Some((1, 0)));
    assert_eq!(rv.total_in, 50_000_000);
    assert_eq!(rv.send, 45_000_000);
    assert_eq!(rv.fee, 418, "Core's decodepsbt fee 0.00000418");
    assert_eq!(rv.warnings, ["Recipient is not your account"], "typed yes: it pays someone else");
    let text = render(&rv, NET);
    println!("---- review ----\n{}----", text);
    assert!(text.contains("back to you (change address #0)"));
    assert!(text.contains("yours, address #1") && text.contains("yours, address #3"));
    assert_eq!(
        rv.outputs.iter().find(|o| !o.change).unwrap().address.as_deref(),
        fixture_text("multi_index.dest.txt").as_deref()
    );

    // A fingerprint or account that isn't ours is not trusted.
    let mut wrong = hardhat_account();
    wrong.master_fingerprint = [0, 0, 0, 0];
    assert_eq!(review(&p, &wrong, &[], NET).unwrap_err(), PsbtError::NoInputsOurs);
    let mut wrong = hardhat_account();
    wrong.account = 1;
    assert_eq!(review(&p, &wrong, &[], NET).unwrap_err(), PsbtError::NoInputsOurs);

    let signed = sign(&mut p, &rv, &|c, i| Ok(hardhat_key(c, i)), true).unwrap();
    let tx_hex = signed.tx_hex.clone().expect("finalized");
    println!("MULTI_TX_HEX {}", tx_hex);
    println!("MULTI_PSBT {}", Base64::encode_string(&signed.psbt));
    // Every input signed with its own key (unfinalized copy keeps partial sigs).
    let mut unfinal = Psbt::parse(&bytes).unwrap();
    let s2 = sign(&mut unfinal, &rv, &|c, i| Ok(hardhat_key(c, i)), false).unwrap();
    for (i, inp) in rv.inputs.iter().enumerate() {
        let (c, idx) = inp.path.unwrap();
        verify_with_rust_bitcoin(&s2.psbt, &hardhat_key(c, idx), &[i]);
    }
    // A key for the wrong index is refused rather than producing a bad signature.
    let mut q = Psbt::parse(&bytes).unwrap();
    assert!(sign(&mut q, &rv, &|_, _| Ok(hardhat_key(0, 2)), true).is_err());
    if let Some(expected) = fixture_text("multi_index.final_tx.hex") {
        assert_eq!(tx_hex, expected, "Bitcoin Core accepted this exact tx");
    }
}
