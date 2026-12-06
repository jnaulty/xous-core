//! Hashi deposit addresses (crypto/btc/hashi.rs) against Hashi's own test
//! vectors: tests/data/hashi/deposit-address-vectors.json, copied unchanged
//! from MystenLabs/hashi crates/hashi-types/src/bitcoin/fixtures/
//! (Apache-2.0), where `taproot.rs` checks its derivation against them.

use vault_crypto_tests::crypto::btc::hashi::{child_pubkey, deposit_address, deposit_script};
use vault_crypto_tests::crypto::btc::BtcNetwork;

#[test]
fn hashi_vectors() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/hashi/deposit-address-vectors.json")).unwrap();
    let mut n = 0;
    for c in v.as_array().unwrap() {
        let mpc = hex::decode(c["mpc_public_key"].as_str().unwrap()).unwrap();
        let guardian: [u8; 32] = hex::decode(c["guardian_btc_public_key"].as_str().unwrap()).unwrap().try_into().unwrap();
        let path: [u8; 32] =
            hex::decode(c["derivation_path"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
        assert_eq!(hex::encode(child_pubkey(&mpc, &path).unwrap()), c["child_pubkey"].as_str().unwrap());
        for (net, key) in [(BtcNetwork::Mainnet, "mainnet"), (BtcNetwork::Signet, "signet"), (BtcNetwork::Regtest, "regtest")] {
            assert_eq!(deposit_address(&mpc, &guardian, &path, net).unwrap(), c["address"][key].as_str().unwrap(), "{} {}", key, n);
        }
        let s = deposit_script(&mpc, &guardian, &path).unwrap();
        assert_eq!(&s[..2], &[0x51, 0x20]);
        n += 1;
    }
    assert!(n >= 16, "vectors: {}", n);
}

#[test]
fn both_mpc_key_flags_are_covered() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/hashi/deposit-address-vectors.json")).unwrap();
    let flags: std::collections::BTreeSet<String> =
        v.as_array().unwrap().iter().map(|c| c["mpc_public_key"].as_str().unwrap()[64..].to_string()).collect();
    assert!(flags.contains("00") && flags.contains("80"));
}

mod pack_entry {
    use vault_crypto_tests::crypto::btc::hashi::deposit_address;
    use vault_crypto_tests::crypto::btc::BtcNetwork;
    use vault_crypto_tests::crypto::clear::pack::{
        self, Binding, Entry, EntryBody, PackHeader, PackSet, Provenance, TrustedSigner,
    };

    const PACK: &[u8] = include_bytes!("data/packs/hashi-deposit-test.bcs");
    const NOW: u64 = 1_796_083_200 + 86_400;

    fn signer() -> TrustedSigner {
        TrustedSigner { name: pack::TEST_SIGNER_NAME.into(), key: pack::test_signer_key(), user: false }
    }

    /// The Python-built pack (build_pack.py `hashi_deposit` entries) verifies,
    /// re-encodes byte for byte, installs, and yields Hashi's vector addresses.
    #[test]
    fn python_pack_installs_and_derives_vector_addresses() {
        let b = pack::decode_bundle(PACK).unwrap();
        let entries: Vec<Entry> = b.entries.iter().map(|e| e.entry.clone()).collect();
        let again = pack::build_bundle(b.header.header.clone(), entries, &pack::TEST_SIGNER_SEED);
        assert_eq!(bcs::to_bytes(&again).unwrap(), PACK);
        let v = pack::verify_bundle(&b, &[signer()], Some(NOW)).unwrap();
        let mut set = PackSet::default();
        let (plan, ch) = set.plan(&v).unwrap();
        assert_eq!(plan.added, 2);
        assert_eq!(plan.protocols, vec![("Hashi".to_string(), "Bitcoin", 2)]);
        set.apply(ch);
        let path = [1u8; 32];
        // Vector 2 (flag 0x00 key) on regtest; vector 6 (flag 0x80 key) on signet.
        for (code, net, want) in [
            (2u8, BtcNetwork::Regtest, "bcrt1plf0jem4745f5yhu4x3q226q4f34jw6nxysyqvyxjxem0gugqrxnsn6mjae"),
            (1u8, BtcNetwork::Signet, ""),
        ] {
            let se = set.entries.get(&pack::binding_id(&Binding::HashiDeposit { btc_network: code })).unwrap();
            let EntryBody::HashiDepositKeys { mpc_key, guardian_key, .. } = &se.entry.body else { panic!() };
            let a = deposit_address(mpc_key, guardian_key, &path, net).unwrap();
            if want.is_empty() {
                assert!(a.starts_with("tb1p"), "{}", a);
            } else {
                assert_eq!(a, want);
            }
        }
    }

    #[test]
    fn bad_keys_are_refused_at_install() {
        let hdr = PackHeader {
            magic: pack::MAGIC,
            format: pack::FORMAT,
            series: 1,
            seq: 1,
            min_valid_seq: 0,
            issued_at: NOW - 100,
            expires_at: NOW - 100 + pack::VALID_SECS,
            entry_count: 0,
            merkle_root: [0; 32],
            revoked: vec![],
            title: "t".into(),
        };
        let mut mpc = hex::decode("66074d25a751c4743342c90ad8ead9454daa00d9b9aed29bca321036d16c4b4d00").unwrap();
        mpc[32] = 0x40; // arkworks "infinity" flag
        let e = Entry {
            binding: Binding::HashiDeposit { btc_network: 2 },
            protocol: "Hashi".into(),
            body: EntryBody::HashiDepositKeys { package: [5; 32], mpc_key: mpc, guardian_key: [0x1b; 32] },
            expires_at: Some(NOW + 365 * 86_400),
            flags: 0,
            provenance: Provenance { source_hash: [0; 32], reviewers: vec![] },
        };
        let b = pack::build_bundle(hdr.clone(), vec![e.clone()], &pack::TEST_SIGNER_SEED);
        assert!(pack::verify_bundle(&b, &[signer()], Some(NOW)).is_err());
        // Good keys install only with their own expiry (backstop for a
        // redeploy whose revocation never arrives).
        let mut good = e.clone();
        good.body = EntryBody::HashiDepositKeys { package: [5; 32], mpc_key: hex::decode("66074d25a751c4743342c90ad8ead9454daa00d9b9aed29bca321036d16c4b4d00").unwrap(), guardian_key: hex::decode("1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f").unwrap().try_into().unwrap() };
        let b = pack::build_bundle(hdr.clone(), vec![good.clone()], &pack::TEST_SIGNER_SEED);
        assert!(pack::verify_bundle(&b, &[signer()], Some(NOW)).is_ok());
        good.expires_at = None;
        let b = pack::build_bundle(hdr.clone(), vec![good], &pack::TEST_SIGNER_SEED);
        assert!(pack::verify_bundle(&b, &[signer()], Some(NOW)).is_err());
        // A Hashi binding with another body is refused too.
        let mut e2 = e;
        e2.body = EntryBody::Name { name: "x".into() };
        let b = pack::build_bundle(hdr, vec![e2], &pack::TEST_SIGNER_SEED);
        assert!(pack::verify_bundle(&b, &[signer()], Some(NOW)).is_err());
    }
}
