//! Account xpubs, public derivation and descriptors (crypto/btc/xpub.rs).
//! Checked against BIP-32 test vector 1, rust-bitcoin, and Bitcoin Core
//! (descriptor checksums recorded from `getdescriptorinfo`, Core 29.0).

use std::str::FromStr;

use vault_crypto_tests::crypto::btc::xpub::{
    account_path, descriptor, descriptor_checksum, Xpub, VERSION_TPUB, VERSION_XPUB,
};
use vault_crypto_tests::crypto::btc::BtcNetwork;
use vault_crypto_tests::crypto::{ExtendedKey, KeyDerivationType};

const HARDHAT: &str = "test test test test test test test test test test test junk";

fn master(seed: &[u8]) -> ExtendedKey { ExtendedKey::from_seed(seed, KeyDerivationType::Secp256k1).unwrap() }

fn hardhat_master() -> ExtendedKey { master(&bip39::Mnemonic::parse(HARDHAT).unwrap().to_seed("")) }

#[test]
fn bip32_test_vector_1() {
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let m = master(&seed);
    let m0h = Xpub::from_private(&m.derive_path("m/0'").unwrap()).unwrap();
    assert_eq!(
        m0h.encode(VERSION_XPUB),
        "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
    );
    // CKDpub from the xpub equals CKDpriv then neuter.
    let m0h1 = m0h.derive_child(1).unwrap();
    assert_eq!(
        m0h1.encode(VERSION_XPUB),
        "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
    );
    assert_eq!(m0h1, Xpub::from_private(&m.derive_path("m/0'/1").unwrap()).unwrap());
    assert!(m0h.derive_child(0x8000_0000).is_err(), "no hardened public derivation");
    let (v, back) = Xpub::decode(&m0h.encode(VERSION_XPUB)).unwrap();
    assert_eq!((v, back), (VERSION_XPUB, m0h));
}

#[test]
fn hardhat_regtest_account_matches_rust_bitcoin() {
    use bitcoin::bip32::{DerivationPath, Xpriv, Xpub as RbXpub};
    use bitcoin::secp256k1::Secp256k1;
    let seed = bip39::Mnemonic::parse(HARDHAT).unwrap().to_seed("");
    let secp = Secp256k1::new();
    let rb_master = Xpriv::new_master(bitcoin::Network::Regtest, &seed).unwrap();
    let rb_acct = RbXpub::from_priv(&secp, &rb_master.derive_priv(&secp, &DerivationPath::from_str("m/84'/1'/0'").unwrap()).unwrap());

    let ours = Xpub::from_private(&hardhat_master().derive_path(&account_path(BtcNetwork::Regtest, 0)).unwrap()).unwrap();
    assert_eq!(ours.encode_for(BtcNetwork::Regtest), rb_acct.to_string());
    assert!(ours.encode_for(BtcNetwork::Regtest).starts_with("tpub"));
    assert_eq!(Xpub::decode(&rb_acct.to_string()).unwrap().0, VERSION_TPUB);
    println!("HARDHAT_REGTEST_XPUB {}", ours.encode_for(BtcNetwork::Regtest));
    println!("HARDHAT_FP {}", hex::encode(hardhat_master().fingerprint().unwrap()));

    // Public derivation of receive and change keys equals private derivation
    // (ours) and rust-bitcoin's public derivation.
    for chain in 0..2u32 {
        for i in [0u32, 1, 2, 3, 19, 999_999] {
            let pk = ours.derive_address_key(chain, i).unwrap();
            let priv_pk = hardhat_master()
                .derive_path(&format!("m/84'/1'/0'/{}/{}", chain, i))
                .unwrap()
                .public_key()
                .unwrap();
            assert_eq!(pk.to_vec(), priv_pk, "{}/{}", chain, i);
            let rb = rb_acct.derive_pub(&secp, &DerivationPath::from_str(&format!("m/{}/{}", chain, i)).unwrap()).unwrap();
            assert_eq!(pk, rb.public_key.serialize());
        }
    }
    assert!(ours.derive_address_key(2, 0).is_err());
    assert!(ours.derive_address_key(0, 1_000_000).is_err());
}

#[test]
fn descriptors_match_bitcoin_core() {
    let m = hardhat_master();
    let fp = m.fingerprint().unwrap();
    let xpub = Xpub::from_private(&m.derive_path(&account_path(BtcNetwork::Regtest, 0)).unwrap()).unwrap();
    let recv = descriptor(fp, BtcNetwork::Regtest, 0, &xpub, 0);
    let change = descriptor(fp, BtcNetwork::Regtest, 0, &xpub, 1);
    println!("RECV {}\nCHANGE {}", recv, change);
    // Checksums as Bitcoin Core 29.0's getdescriptorinfo reports them.
    assert_eq!(descriptor_checksum("raw(deadbeef)").as_deref(), Some("89f8spxm"));
    for (d, core) in [(&recv, CORE_RECV_CHECKSUM), (&change, CORE_CHANGE_CHECKSUM)] {
        let (_, c) = d.split_once('#').unwrap();
        assert_eq!(c, core, "{}", d);
    }
    // Mainnet: xpub, coin type 0.
    let main = Xpub::from_private(&m.derive_path(&account_path(BtcNetwork::Mainnet, 0)).unwrap()).unwrap();
    let d = descriptor(fp, BtcNetwork::Mainnet, 0, &main, 0);
    assert!(d.starts_with(&format!("wpkh([{}/84h/0h/0h]xpub", hex::encode(fp))), "{}", d);
    println!("MAIN {}", d);
    // (A regtest node refuses mainnet keys, so the checksum function is
    // checked against Core with the regtest vectors above.)
    let (body, c) = d.split_once('#').unwrap();
    assert_eq!(descriptor_checksum(body).as_deref(), Some(c));
}

// Recorded from Bitcoin Core (see the test's println output for the bodies).
const CORE_RECV_CHECKSUM: &str = "wm44xmnk";
const CORE_CHANGE_CHECKSUM: &str = "l0s5mwrw";
