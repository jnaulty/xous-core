//! Display packs (spec §2, test plan §8): the Hashi pack built by
//! `tools/clear-signing-packs/build_pack.py` (independent BCS encoder) is
//! verified and installed by the real Rust code, then used to review real
//! Hashi transactions taken from Sui mainnet.

use std::str::FromStr;

use base64ct::{Base64, Encoding};
use sui_sdk_types::{Address, Command, TransactionKind};
use vault_crypto_tests::crypto::clear::pack::{
    self, Binding, Entry, EntryBody, Freshness, PackBundle, PackError, PackHeader, PackSet, Provenance,
    TrustedSigner,
};
use vault_crypto_tests::crypto::btc::hashi::DepositRecord;
use vault_crypto_tests::crypto::clear::policy::{confirmation, BlindSign, Confirm};
use vault_crypto_tests::crypto::clear::sui_ptb::{decode_tx, review_sui_tx, SuiContext};
use vault_crypto_tests::crypto::clear::{self, Badge, Coverage, Review};
use vault_crypto_tests::crypto::display::{line_px, ROWS_PER_PAGE, TEXT_WIDTH_PX};

const PACK: &[u8] = include_bytes!("data/packs/hashi-test.bcs");
const PACK_INDEX: &str = include_str!("data/packs/hashi-test.json");
const DEPOSIT_KEYS_PACK: &[u8] = include_bytes!("data/packs/hashi-deposit-test.bcs");
const HASHI_PKG: &str = "0xd30fb3f8914efdbeb7b8e85fae1d65dc584b44a1281f66737b92bb9f03a59d06";
/// 2026-12-15, two weeks after the test pack was issued.
const NOW: u64 = 1_796_083_200 + 14 * 86_400;

fn test_signer() -> TrustedSigner {
    TrustedSigner { name: pack::TEST_SIGNER_NAME.into(), key: pack::test_signer_key(), user: false }
}

fn fixture(name: &str) -> Vec<u8> {
    let s = std::fs::read_to_string(format!("tests/data/hashi/{}.b64", name)).unwrap();
    Base64::decode_vec(s.trim()).unwrap()
}

fn installed() -> PackSet {
    let b = pack::decode_bundle(PACK).expect("decode");
    let v = pack::verify_bundle(&b, &[test_signer()], Some(NOW)).expect("verify");
    let mut set = PackSet::default();
    let (plan, ch) = set.plan(&v).unwrap();
    assert_eq!(plan.added, 7);
    set.apply(ch);
    set
}

fn review(tx: &[u8], own: &[Address], own_btc: &[String], packs: &PackSet, now: Option<u64>) -> Review {
    review_dep(tx, own, own_btc, packs, now, &[])
}

fn review_dep(
    tx: &[u8],
    own: &[Address],
    own_btc: &[String],
    packs: &PackSet,
    now: Option<u64>,
    hashi_deposits: &[DepositRecord],
) -> Review {
    let ctx = SuiContext { own_addresses: own, own_btc, packs, now, hashi_deposits, own_pq: &[] };
    review_sui_tx(tx, &[], &ctx).expect("review")
}

/// Review text with page headers and line wraps removed, so assertions can
/// look for whole phrases.
fn text(r: &Review) -> String {
    clear::pages(r).iter().map(|p| p.lines().skip(1).collect::<Vec<_>>().join("\n")).collect::<Vec<_>>().join("\n")
}

fn flat(r: &Review) -> String { text(r).replace('\n', " ") }

fn assert_fits(r: &Review) {
    for p in clear::pages(r) {
        let lines: Vec<&str> = p.lines().collect();
        assert!(lines.len() <= ROWS_PER_PAGE + 1, "page too long:\n{}", p);
        for l in lines {
            assert!(line_px(l) <= TEXT_WIDTH_PX, "line too wide: {:?}", l);
        }
    }
}

fn sender(tx: &[u8]) -> Address { decode_tx(tx).unwrap().sender }

// --- format / verification ---------------------------------------------------

#[test]
fn python_pack_verifies_and_matches_rust_encoding() {
    let b = pack::decode_bundle(PACK).unwrap();
    // Binding ids computed by Python equal the Rust ones.
    let idx: serde_json::Value = serde_json::from_str(PACK_INDEX).unwrap();
    for (ep, ix) in b.entries.iter().zip(idx["entries"].as_array().unwrap()) {
        assert_eq!(hex::encode(pack::binding_id(&ep.entry.binding)), ix["binding_id"].as_str().unwrap());
    }
    // Rebuilding with the Rust builder from the decoded parts gives the same bytes.
    let entries: Vec<Entry> = b.entries.iter().map(|e| e.entry.clone()).collect();
    let again = pack::build_bundle(b.header.header.clone(), entries, &pack::TEST_SIGNER_SEED);
    assert_eq!(bcs::to_bytes(&again).unwrap(), PACK);
    assert_eq!(hex::encode(b.header.sigs[0].key), idx["signer"].as_str().unwrap());
}

#[test]
fn tampering_is_refused() {
    let signers = [test_signer()];
    // Flip each byte of the pack in turn: it must fail to decode or verify,
    // never verify with different content.
    let mut accepted = 0;
    for i in 0..PACK.len() {
        let mut t = PACK.to_vec();
        t[i] ^= 0x01;
        if let Ok(b) = pack::decode_bundle(&t) {
            if pack::verify_bundle(&b, &signers, Some(NOW)).is_ok() {
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 0, "a modified pack verified");

    let b = pack::decode_bundle(PACK).unwrap();
    let stranger = TrustedSigner { name: "x".into(), key: [9; 32], user: true };
    assert_eq!(pack::verify_bundle(&b, &[stranger], Some(NOW)).unwrap_err(), PackError::UnknownSigner);
    // Issued more than 2 days in the future.
    assert_eq!(pack::verify_bundle(&b, &signers, Some(1_796_083_200 - 3 * 86_400)).unwrap_err(), PackError::Clock);
    // More than 180 days after issue.
    assert_eq!(pack::verify_bundle(&b, &signers, Some(1_796_083_200 + 181 * 86_400)).unwrap_err(), PackError::Expired);
    // Clock unset: accepted (entries will show as OLD PACK).
    assert!(pack::verify_bundle(&b, &signers, None).is_ok());

    // Entry swapped for another one with a valid-looking proof of a different index.
    let mut swapped: PackBundle = b.clone();
    swapped.entries[2].index = 3;
    assert_eq!(pack::verify_bundle(&swapped, &signers, Some(NOW)).unwrap_err(), PackError::BadProof);
}

fn header(seq: u64, issued_at: u64) -> PackHeader {
    PackHeader {
        magic: pack::MAGIC,
        format: pack::FORMAT,
        series: 1,
        seq,
        min_valid_seq: 0,
        issued_at,
        expires_at: issued_at + pack::VALID_SECS,
        entry_count: 0,
        merkle_root: [0; 32],
        revoked: vec![],
        title: "t".into(),
    }
}

fn name_entry(addr: [u8; 32], name: &str) -> Entry {
    Entry {
        binding: Binding::SuiName { address: addr },
        protocol: "P".into(),
        body: EntryBody::Name { name: name.into() },
        expires_at: None,
        flags: 0,
        provenance: Provenance { source_hash: [0; 32], reviewers: vec![] },
    }
}

#[test]
fn builtin_collision_rollback_and_revocation() {
    let signers = [test_signer()];
    let seed = pack::TEST_SIGNER_SEED;
    // A pack may not describe the Sui framework.
    let mut two = [0u8; 32];
    two[31] = 2;
    let b = pack::build_bundle(header(1, NOW), vec![name_entry(two, "Sui")], &seed);
    assert_eq!(pack::verify_bundle(&b, &signers, Some(NOW)).unwrap_err(), PackError::BuiltinCollision);

    let mut set = installed();
    let pkg = Address::from_str(HASHI_PKG).unwrap().into_inner();
    let id = pack::binding_id(&Binding::SuiName { address: pkg });

    // Same series, lower seq: refused.
    let old = pack::build_bundle(header(0, NOW - 86_400), vec![name_entry([7; 32], "x")], &seed);
    let v = pack::verify_bundle(&old, &signers, Some(NOW)).unwrap();
    assert_eq!(set.plan(&v).unwrap_err(), PackError::Rollback);

    // seq 2 revokes the package name and renames the shared object. An
    // install replaces the whole series: the other five entries seq 1 had
    // and seq 2 leaves out go too.
    let mut h = header(2, NOW);
    h.revoked = vec![id];
    let bridge = Address::from_str("0x8d110642d9b5133bd661cda4873edf135ab6b91ff6918601015880874b950e5d").unwrap();
    let newer = pack::build_bundle(h, vec![name_entry(bridge.into_inner(), "Hashi state")], &seed);
    let v = pack::verify_bundle(&newer, &signers, Some(NOW)).unwrap();
    let (plan, ch) = set.plan(&v).unwrap();
    assert_eq!((plan.added, plan.replaced, plan.removed), (0, 1, 6));
    set.apply(ch);
    assert!(set.entries.get(&id).is_none());
    assert_eq!(set.entries.len(), 1);

    // min_valid_seq 3 drops everything from earlier packs of this series.
    let mut h = header(3, NOW);
    h.min_valid_seq = 3;
    let b = pack::build_bundle(h, vec![name_entry([5; 32], "y")], &seed);
    let (plan, ch) = set.plan(&pack::verify_bundle(&b, &signers, Some(NOW)).unwrap()).unwrap();
    assert_eq!((plan.added, plan.removed), (1, 1));
    set.apply(ch);
    assert_eq!(set.entries.len(), 1);
    assert_eq!(set.list_json()["series"][0]["seq"], 3);
}

// --- Hashi reviews -----------------------------------------------------------

#[test]
fn hashi_withdrawal_is_fully_decoded() {
    let set = installed();
    let tx = fixture("withdraw_2");
    let me = sender(&tx);

    // Without the pack: generic view.
    let plain = review(&tx, &[me], &[], &PackSet::default(), Some(NOW));
    assert_eq!(plain.coverage, Coverage::Generic);

    let r = review(&tx, &[me], &[], &set, Some(NOW));
    let t = text(&r);
    println!("{}", t);
    assert_eq!(r.coverage, Coverage::Full, "{}", t);
    assert!(flat(&r).contains("#2 Hashi: Withdraw to Bitcoin [pack]"), "{}", t);
    assert!(t.contains("Amount: 0.0004 hBTC"), "{}", t);
    assert!(t.contains("Pack: TEST KEY #1 (exp 2027-01-30)"), "{}", t);
    assert!(flat(&r).contains("Shared Hashi bridge [pack] (MUTABLE)"), "{}", t);

    // The destination equals what rust-bitcoin makes of the same witness program.
    let ptb = match decode_tx(&tx).unwrap().kind {
        TransactionKind::ProgrammableTransaction(p) => p,
        _ => unreachable!(),
    };
    let prog = match &ptb.inputs[2] {
        sui_sdk_types::Input::Pure(b) => b[1..].to_vec(),
        _ => unreachable!(),
    };
    assert!(matches!(ptb.commands[1], Command::MoveCall(_)));
    let wp = bitcoin::WitnessProgram::new(bitcoin::WitnessVersion::V0, &prog).unwrap();
    let addr = bitcoin::Address::from_witness_program(wp, bitcoin::KnownHrp::Mainnet).to_string();
    assert!(addr.starts_with("bc1q"));
    assert!(t.replace('\n', "").contains(&addr), "{} not in\n{}", addr, t);
    assert!(r.badges.contains(&Badge::RecipientNotSelf), "not one of our BTC addresses");

    // Withdrawing to one of our own cached BTC addresses: no recipient badge.
    let r = review(&tx, &[me], &[addr.clone()], &set, Some(NOW));
    assert!(!r.badges.contains(&Badge::RecipientNotSelf));
    assert!(text(&r).contains("(your BTC address)"));
    assert_fits(&r);
}

#[test]
fn hashi_withdrawals_from_mainnet_all_decode() {
    let set = installed();
    for n in 0..3 {
        let tx = fixture(&format!("withdraw_{}", n));
        let r = review(&tx, &[sender(&tx)], &[], &set, Some(NOW));
        let t = text(&r);
        assert!(flat(&r).contains("Hashi: Withdraw to Bitcoin [pack]"), "withdraw_{}:\n{}", n, t);
        assert!(!r.badges.contains(&Badge::PackMismatch), "withdraw_{}:\n{}", n, t);
        assert_fits(&r);
    }
}

/// The Hashi pack plus the Hashi deposit keys (series 9), same signer: the
/// keys anchor the deposit-record comparison (docs/hashi-deposit.md §3).
fn installed_with_keys() -> PackSet {
    let mut set = installed();
    let b = pack::decode_bundle(DEPOSIT_KEYS_PACK).unwrap();
    let (_, ch) = set.plan(&pack::verify_bundle(&b, &[test_signer()], Some(NOW)).unwrap()).unwrap();
    set.apply(ch);
    set
}

#[test]
fn hashi_deposit_is_fully_decoded() {
    let set = installed_with_keys();
    for n in 0..3 {
        let tx = fixture(&format!("deposit_{}", n));
        let ptb = match decode_tx(&tx).unwrap().kind {
            TransactionKind::ProgrammableTransaction(p) => p,
            _ => unreachable!(),
        };
        // Inputs: txid, vout, amount, Option<address> mint target.
        let (txid, amount, mint) = match (&ptb.inputs[0], &ptb.inputs[2], &ptb.inputs[3]) {
            (sui_sdk_types::Input::Pure(a), sui_sdk_types::Input::Pure(b), sui_sdk_types::Input::Pure(c)) => {
                let mut t = a.clone();
                t.reverse();
                let amt = u64::from_le_bytes(b[..8].try_into().unwrap());
                assert_eq!(c[0], 1, "Some(address)");
                (hex::encode(t), amt, Address::new(c[1..].try_into().unwrap()))
            }
            _ => unreachable!(),
        };
        // The minting address is ours: shown as "you".
        let r = review(&tx, &[mint], &[], &set, Some(NOW));
        let t = text(&r);
        if n == 0 {
            println!("{}", t);
        }
        assert_eq!(r.coverage, Coverage::Full, "{}", t);
        assert!(flat(&r).contains("#3 Hashi: Register BTC deposit [pack]"), "{}", t);
        // txid wraps over two lines at 34 columns.
        let joined = t.replace('\n', "");
        assert!(joined.contains(&txid), "txid {} missing:\n{}", txid, t);
        let btc = format!("{}.{:08}", amount / 100_000_000, amount % 100_000_000);
        let btc = btc.trim_end_matches('0').trim_end_matches('.').to_string();
        assert!(t.contains(&format!("Amount: {} BTC", btc)), "{} BTC missing:\n{}", btc, t);
        // An address of this device, but not the sender: named in full.
        assert!(t.replace('\n', "").contains(&format!("you (another account){}", mint)), "{}", t);
        assert!(!r.badges.contains(&Badge::PaysThirdParty));
        assert!(!r.badges.contains(&Badge::RecipientNotSelf));
        assert_fits(&r);

        // Not signed on this device: said so, no warning.
        assert!(flat(&r).contains("BTC side not signed on this device: not checked"), "{}", t);
        assert!(!r.badges.iter().any(|b| matches!(b, Badge::HashiDepositMismatch(_) | Badge::HashiNoRecipient)));

        // Minting to someone else is flagged.
        let r = review(&tx, &[Address::new([0x11; 32])], &[], &set, Some(NOW));
        assert!(r.badges.contains(&Badge::RecipientNotSelf));
        assert!(flat(&r).contains("WARNING: hBTC is minted to someone else"));
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));

        // The device signed this BTC deposit: outpoint, amount and recipient match.
        let vout = match &ptb.inputs[1] {
            sui_sdk_types::Input::Pure(v) => u32::from_le_bytes(v[..4].try_into().unwrap()),
            _ => unreachable!(),
        };
        let signed = DepositRecord { txid: txid.clone(), vout, sats: amount, sui: mint.into_inner(), package: [5; 32] };
        let r = review_dep(&tx, &[mint], &[], &set, Some(NOW), &[signed.clone()]);
        assert!(flat(&r).contains("OK: matches the BTC deposit this device signed"), "{}", text(&r));
        assert!(!r.badges.iter().any(|b| matches!(b, Badge::HashiDepositMismatch(_))));
        assert_fits(&r);

        // Same outpoint, different amount or recipient: a warning that forces "yes".
        let mut other = signed.clone();
        other.sats += 1;
        let r = review_dep(&tx, &[mint], &[], &set, Some(NOW), &[other]);
        assert!(r.badges.iter().any(|b| matches!(b, Badge::HashiDepositMismatch(w) if w.starts_with("amount"))), "{:?}", r.badges);
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));
        assert_fits(&r);
        let mut other = signed.clone();
        other.sui = [0x22; 32];
        let r = review_dep(&tx, &[mint, Address::new([0x22; 32])], &[], &set, Some(NOW), &[other]);
        assert!(r.badges.iter().any(|b| matches!(b, Badge::HashiDepositMismatch(w) if w.contains("recipient"))), "{:?}", r.badges);
        assert!(text(&r).replace('\n', "").contains(&format!("you (another account){}", mint)), "{}", text(&r));
        assert_fits(&r);
        // A record for another outpoint does not apply.
        let mut other = signed.clone();
        other.vout += 1;
        let r = review_dep(&tx, &[mint], &[], &set, Some(NOW), &[other]);
        assert!(flat(&r).contains("not checked"));

        // No recipient: Hashi would mint nothing.
        let mut t2 = decode_tx(&tx).unwrap();
        if let TransactionKind::ProgrammableTransaction(p) = &mut t2.kind {
            p.inputs[3] = sui_sdk_types::Input::Pure(vec![0]);
        }
        let tx2 = bcs::to_bytes(&t2).unwrap();
        let r = review_dep(&tx2, &[mint], &[], &set, Some(NOW), &[signed]);
        assert!(r.badges.contains(&Badge::HashiNoRecipient), "{:?}", r.badges);
        assert!(r.badges.iter().any(|b| matches!(b, Badge::HashiDepositMismatch(w) if w.contains("recipient"))));
        assert!(flat(&r).contains("No recipient: Hashi mints no hBTC"), "{}", text(&r));
        assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));
        assert_fits(&r);
    }
}

/// The deposit-record check keys on the signer of the installed Hashi
/// deposit keys, not on the protocol name (docs/hashi-deposit.md §3): the
/// same Hashi entries re-signed by another trusted signer still decode and
/// warn, but never print "OK: matches".
#[test]
fn hashi_deposit_check_needs_the_deposit_key_signer() {
    let other_seed = [9u8; 32];
    let other_key = ed25519_dalek::SigningKey::from_bytes(&other_seed).verifying_key().to_bytes();
    let other = TrustedSigner { name: "other".into(), key: other_key, user: true };
    let b = pack::decode_bundle(PACK).unwrap();
    let entries: Vec<Entry> = b.entries.iter().map(|e| e.entry.clone()).collect();
    let resigned = pack::build_bundle(b.header.header.clone(), entries, &other_seed);
    let mut set = PackSet::default();
    let (_, ch) = set.plan(&pack::verify_bundle(&resigned, &[other], Some(NOW)).unwrap()).unwrap();
    set.apply(ch);
    let keys = pack::decode_bundle(DEPOSIT_KEYS_PACK).unwrap();
    let (_, ch) = set.plan(&pack::verify_bundle(&keys, &[test_signer()], Some(NOW)).unwrap()).unwrap();
    set.apply(ch);

    let tx = fixture("deposit_0");
    let ptb = match decode_tx(&tx).unwrap().kind {
        TransactionKind::ProgrammableTransaction(p) => p,
        _ => unreachable!(),
    };
    let (txid, vout, sats, mint) = match (&ptb.inputs[0], &ptb.inputs[1], &ptb.inputs[2], &ptb.inputs[3]) {
        (
            sui_sdk_types::Input::Pure(a),
            sui_sdk_types::Input::Pure(v),
            sui_sdk_types::Input::Pure(b),
            sui_sdk_types::Input::Pure(c),
        ) => {
            let mut t = a.clone();
            t.reverse();
            (
                hex::encode(t),
                u32::from_le_bytes(v[..4].try_into().unwrap()),
                u64::from_le_bytes(b[..8].try_into().unwrap()),
                Address::new(c[1..].try_into().unwrap()),
            )
        }
        _ => unreachable!(),
    };
    let signed = DepositRecord { txid, vout, sats, sui: mint.into_inner(), package: [5; 32] };
    let r = review_dep(&tx, &[mint], &[], &set, Some(NOW), &[signed.clone()]);
    let f = flat(&r);
    assert!(f.contains("Hashi: Register BTC deposit [pack]"), "{}", f);
    assert!(!f.contains("OK: matches"), "{}", f);
    assert!(f.contains("BTC side not checked: this entry is not from the signer of your Hashi deposit keys"), "{}", f);
    assert_fits(&r);
    // The warnings still apply to such an entry.
    let r = review_dep(&tx, &[Address::new([0x11; 32])], &[], &set, Some(NOW), &[signed]);
    assert!(flat(&r).contains("WARNING: hBTC is minted to someone else"));
}

#[test]
fn old_and_stale_packs() {
    let set = installed();
    let tx = fixture("withdraw_2");
    let me = sender(&tx);
    let valid_until = 1_796_083_200 + pack::VALID_SECS;

    let r = review(&tx, &[me], &[], &set, Some(valid_until + 10 * 86_400));
    assert!(r.badges.contains(&Badge::OldPack { days: Some(10) }), "{:?}", r.badges);
    assert_eq!(r.coverage, Coverage::Full);
    assert!(text(&r).contains("OLD PACK: expired 10 days ago"));

    let r = review(&tx, &[me], &[], &set, None);
    assert!(r.badges.contains(&Badge::OldPack { days: None }));

    // Past 180 days: the entry is ignored and the generic view comes back.
    let r = review(&tx, &[me], &[], &set, Some(valid_until + pack::OLD_GRACE_SECS + 1));
    assert_eq!(r.coverage, Coverage::Generic);
    assert!(!text(&r).contains("[pack]"));
    assert_eq!(set.entries.values().next().unwrap().freshness(Some(valid_until + pack::OLD_GRACE_SECS + 1)), Freshness::Stale);
}

#[test]
fn deprecated_version_warns() {
    // A Name entry flagged DEPRECATED for the package: "Newer version" badge (D10).
    let signers = [test_signer()];
    let pkg = Address::from_str(HASHI_PKG).unwrap().into_inner();
    let mut e = name_entry(pkg, "Hashi v1");
    e.flags = pack::FLAG_DEPRECATED;
    let b = pack::build_bundle(header(1, NOW), vec![e], &pack::TEST_SIGNER_SEED);
    let mut set = PackSet::default();
    let (_, ch) = set.plan(&pack::verify_bundle(&b, &signers, Some(NOW)).unwrap()).unwrap();
    set.apply(ch);
    let tx = fixture("withdraw_2");
    let r = review(&tx, &[sender(&tx)], &[], &set, Some(NOW));
    assert!(r.badges.contains(&Badge::NewerVersion("P".into())), "{:?}", r.badges);
    assert_eq!(r.coverage, Coverage::Generic, "a Name entry alone does not decode calls");
    assert!(text(&r).contains("Package: Hashi v1 [pack]"));
}

#[test]
fn install_screen_fits() {
    let b = pack::decode_bundle(PACK).unwrap();
    let v = pack::verify_bundle(&b, &[test_signer()], Some(NOW)).unwrap();
    let (plan, _) = PackSet::default().plan(&v).unwrap();
    let s = pack::install_screen(&v, &plan, Some(NOW));
    println!("{}", s);
    assert!(s.contains("Hashi (Sui) 7"));
    for p in vault_crypto_tests::crypto::display::paginate("Install display pack", &s) {
        assert!(p.lines().count() <= ROWS_PER_PAGE + 1);
    }
}

#[test]
fn wrong_coin_type_in_pack_is_a_mismatch() {
    // Same pack, but the withdrawal entry claims the Balance is SUI: the
    // device knows it is hBTC (from redeem_funds), so the entry is not used.
    let signers = [test_signer()];
    let b = pack::decode_bundle(PACK).unwrap();
    let mut entries: Vec<Entry> = b.entries.iter().map(|e| e.entry.clone()).collect();
    for e in entries.iter_mut() {
        if let EntryBody::Call { params, .. } = &mut e.body {
            for p in params.iter_mut() {
                if let pack::ParamType::MoveStruct { type_tag, .. } = p {
                    *type_tag = type_tag.replace(&format!("{}::btc::BTC", HASHI_PKG), "0x2::sui::SUI");
                }
            }
        }
    }
    let bad = pack::build_bundle(b.header.header.clone(), entries, &pack::TEST_SIGNER_SEED);
    let mut set = PackSet::default();
    let (_, ch) = set.plan(&pack::verify_bundle(&bad, &signers, Some(NOW)).unwrap()).unwrap();
    set.apply(ch);
    let tx = fixture("withdraw_2");
    let r = review(&tx, &[sender(&tx)], &[], &set, Some(NOW));
    assert!(r.badges.contains(&Badge::PackMismatch), "{:?}", r.badges);
    assert_eq!(r.coverage, Coverage::Generic);
}

// --- Single-press refresh (owner decision P5) -------------------------------

/// Series 1 with three name entries at seq 1.
fn refresh_base() -> (PackSet, Vec<Entry>) {
    let entries = vec![name_entry([11; 32], "A"), name_entry([12; 32], "B"), name_entry([13; 32], "C")];
    let b = pack::build_bundle(header(1, NOW - 10 * 86_400), entries.clone(), &pack::TEST_SIGNER_SEED);
    let v = pack::verify_bundle(&b, &[test_signer()], Some(NOW)).unwrap();
    let mut set = PackSet::default();
    let (_, ch) = set.plan(&v).unwrap();
    set.apply(ch);
    (set, entries)
}

/// Would `h` + `entries` (signed with `seed`, trusted as `signer`) be a refresh?
fn refresh_of(set: &PackSet, h: PackHeader, entries: Vec<Entry>, seed: &[u8; 32], signer: &TrustedSigner) -> bool {
    let b = pack::build_bundle(h, entries, seed);
    let v = pack::verify_bundle(&b, &[signer.clone()], Some(NOW)).unwrap();
    let (plan, _) = set.plan(&v).unwrap();
    set.is_refresh(&v, &plan, Some(NOW))
}

#[test]
fn refresh_only_when_nothing_but_the_dates_change() {
    let (set, e) = refresh_base();
    let me = test_signer();
    let seed = pack::TEST_SIGNER_SEED;

    // Same entries, newer seq and dates: refresh.
    assert!(refresh_of(&set, header(2, NOW), e.clone(), &seed, &me));
    // Order doesn't matter (same set of bindings).
    let mut rev = e.clone();
    rev.reverse();
    assert!(refresh_of(&set, header(2, NOW), rev, &seed, &me));
    // A raised min_valid_seq (the revocation lever) always gets the full review,
    // even when every entry is re-signed.
    let mut h = header(2, NOW);
    h.min_valid_seq = 2;
    assert!(!refresh_of(&set, h, e.clone(), &seed, &me));

    // One entry's body changed.
    let mut changed = e.clone();
    changed[1] = name_entry([12; 32], "B2");
    assert!(!refresh_of(&set, header(2, NOW), changed, &seed, &me));
    // An entry added.
    let mut added = e.clone();
    added.push(name_entry([14; 32], "D"));
    assert!(!refresh_of(&set, header(2, NOW), added, &seed, &me));
    // An entry left out.
    assert!(!refresh_of(&set, header(2, NOW), e[..2].to_vec(), &seed, &me));
    // Anything revoked.
    let mut h = header(2, NOW);
    h.revoked = vec![pack::binding_id(&Binding::SuiName { address: [99; 32] })];
    assert!(!refresh_of(&set, h, e.clone(), &seed, &me));
    // Same seq as installed (allowed by anti-rollback, but not a refresh).
    assert!(!refresh_of(&set, header(1, NOW), e.clone(), &seed, &me));
    // Another series.
    let mut h = header(2, NOW);
    h.series = 2;
    assert!(!refresh_of(&set, h, e.clone(), &seed, &me));
    // Another signer with the same entries.
    let other_seed = [9u8; 32];
    let other_key = ed25519_dalek::SigningKey::from_bytes(&other_seed).verifying_key().to_bytes();
    let other = TrustedSigner { name: "other".into(), key: other_key, user: true };
    assert!(!refresh_of(&set, header(2, NOW), e.clone(), &other_seed, &other));
    // A header that is already old (past 60 days) gets the full review with
    // its warning; here it is also older than the installed seq 1, which
    // the series refuses outright (issued_at may not go backwards).
    let mut h = header(2, NOW - 70 * 86_400);
    h.expires_at = NOW - 61 * 86_400;
    let b = pack::build_bundle(h.clone(), e.clone(), &seed);
    let v = pack::verify_bundle(&b, &[me.clone()], Some(NOW)).unwrap();
    assert_eq!(set.plan(&v).unwrap_err(), PackError::Rollback);
    let mut old_base = PackSet::default();
    let b1 = pack::build_bundle(header(1, NOW - 80 * 86_400), e.clone(), &seed);
    old_base.apply(old_base.plan(&pack::verify_bundle(&b1, &[me.clone()], Some(NOW)).unwrap()).unwrap().1);
    assert!(!refresh_of(&old_base, h, e.clone(), &seed, &me));
}

#[test]
fn refresh_install_moves_the_dates_and_pack_list_reports_them() {
    let (mut set, e) = refresh_base();
    let b = pack::build_bundle(header(2, NOW), e, &pack::TEST_SIGNER_SEED);
    let v = pack::verify_bundle(&b, &[test_signer()], Some(NOW)).unwrap();
    let (plan, ch) = set.plan(&v).unwrap();
    assert!(set.is_refresh(&v, &plan, Some(NOW)));
    set.apply(ch);
    assert!(set.entries.values().all(|s| s.seq == 2 && s.issued_at == NOW));
    let l = set.list_json();
    let s0 = &l["series"][0];
    assert_eq!(s0["seq"], 2);
    assert_eq!(s0["fresh_until"], NOW + pack::VALID_SECS);
    assert_eq!(s0["old_until"], NOW + pack::VALID_SECS + pack::OLD_GRACE_SECS);
    assert_eq!(l["entries_used"], 3);
    assert_eq!(l["max_entries"], pack::MAX_ENTRIES);
    assert_eq!(l["max_bytes"], pack::MAX_TOTAL_BYTES);
    assert!(l["bytes_used"].as_u64().unwrap() > 0);
    let (title, body) = pack::refresh_screen(&v);
    assert_eq!(title, "Refresh display packs");
    assert!(body.contains("#2: 3 entries, no changes"), "{}", body);
    assert!(body.contains("center key"));
}

/// Every "WARNING:" in the body of a signing review comes with a badge that
/// forces the typed word, even if the pack entry does not mark the recipient.
#[test]
fn body_warnings_always_have_a_badge() {
    let b0 = pack::decode_bundle(PACK).unwrap();
    let mut someone_else = 0;
    for keep_roles in [true, false] {
        let mut entries: Vec<Entry> = b0.entries.iter().map(|e| e.entry.clone()).collect();
        if !keep_roles {
            for e in entries.iter_mut() {
                e.flags = 0;
                if let EntryBody::Call { fields, .. } | EntryBody::Constructor { fields, .. } = &mut e.body {
                    for f in fields.iter_mut().filter(|f| f.role == pack::Role::Recipient) {
                        f.role = pack::Role::Info;
                    }
                }
            }
        }
        let bundle = pack::build_bundle(b0.header.header.clone(), entries, &pack::TEST_SIGNER_SEED);
        let mut set = PackSet::default();
        let v = pack::verify_bundle(&bundle, &[test_signer()], Some(NOW)).unwrap();
        let (_, ch) = set.plan(&v).unwrap();
        set.apply(ch);
        for f in std::fs::read_dir("tests/data/hashi").unwrap() {
            let p = f.unwrap().path();
            if p.extension().map_or(true, |e| e != "b64") {
                continue;
            }
            let tx = Base64::decode_vec(std::fs::read_to_string(&p).unwrap().trim()).unwrap();
            for own in [decode_tx(&tx).unwrap().sender, Address::new([0x99; 32])] {
                let r = review(&tx, &[own], &[], &set, Some(NOW));
                if clear::render(&r).lines().any(|l| l.trim_start().starts_with("WARNING:")) {
                    assert!(r.badges.iter().any(|b| b.is_warning()), "{}: {}", p.display(), text(&r));
                    assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"), "{}", p.display());
                }
                if flat(&r).contains("minted to someone else") {
                    assert!(r.badges.contains(&Badge::PaysThirdParty), "{:?}", r.badges);
                    someone_else += 1;
                }
            }
        }
    }
    assert!(someone_else >= 6, "{}", someone_else);
}
