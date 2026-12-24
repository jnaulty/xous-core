//! Fluid on Sui (spec §5.2): the Fluid pack built by
//! `tools/clear-signing-packs/build_pack.py` from `sources/fluid.json` is
//! installed by the real Rust code and used to review real fluid.io
//! transactions from Sui mainnet (`tests/data/fluid/README.md`).

use base64ct::{Base64, Encoding};
use sui_sdk_types::{Address, Input, TransactionKind};
use vault_crypto_tests::crypto::clear::pack::{self, Entry, EntryBody, PackSet, PackError, TrustedSigner};
use vault_crypto_tests::crypto::clear::sui_ptb::{decode_tx, review_sui_tx, SuiContext};
use vault_crypto_tests::crypto::clear::{self, Badge, Coverage, Review};
use vault_crypto_tests::crypto::display::{line_px, ROWS_PER_PAGE, TEXT_WIDTH_PX};

const PACK: &[u8] = include_bytes!("data/packs/fluid-test.bcs");
const PACK_INDEX: &str = include_str!("data/packs/fluid-test.json");
/// 2026-12-16, two weeks after the test pack was issued.
const NOW: u64 = 1_796_169_600 + 14 * 86_400;

fn test_signer() -> TrustedSigner {
    TrustedSigner { name: pack::TEST_SIGNER_NAME.into(), key: pack::test_signer_key(), user: false }
}

fn fixture(name: &str) -> Vec<u8> {
    let s = std::fs::read_to_string(format!("tests/data/fluid/{}.b64", name)).unwrap();
    Base64::decode_vec(s.trim()).unwrap()
}

fn installed() -> PackSet {
    let b = pack::decode_bundle(PACK).expect("decode");
    let v = pack::verify_bundle(&b, &[test_signer()], Some(NOW)).expect("verify");
    let mut set = PackSet::default();
    let (plan, ch) = set.plan(&v).unwrap();
    assert_eq!(plan.added, b.entries.len());
    set.apply(ch);
    set
}

fn review(tx: &[u8], own: &[Address], packs: &PackSet) -> Review {
    let ctx = SuiContext { own_addresses: own, own_btc: &[], packs, now: Some(NOW), hashi_deposits: &[], own_pq: &[] };
    review_sui_tx(tx, &[], &ctx).expect("review")
}

/// Review text without page headers, lines joined with spaces.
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

/// The u64 in pure input `i`.
fn pure_u64(tx: &[u8], i: usize) -> u64 {
    match decode_tx(tx).unwrap().kind {
        TransactionKind::ProgrammableTransaction(p) => match &p.inputs[i] {
            Input::Pure(b) => u64::from_le_bytes(b[..8].try_into().unwrap()),
            _ => panic!("input {} not pure", i),
        },
        _ => unreachable!(),
    }
}

/// Reviewed by the pack: fully decoded, no generic call, no mismatch.
fn decoded(name: &str) -> (Review, String) { decoded_as(name, Coverage::Full) }

fn decoded_as(name: &str, coverage: Coverage) -> (Review, String) {
    let set = installed();
    let tx = fixture(name);
    let r = review(&tx, &[sender(&tx)], &set);
    let t = text(&r);
    println!("===== {}\n{}", name, t);
    assert_eq!(r.coverage, coverage, "{}:\n{}", name, t);
    assert!(!r.badges.contains(&Badge::PackMismatch), "{}:\n{}", name, t);
    assert!(!r.badges.contains(&Badge::UnknownContract), "{}:\n{}", name, t);
    assert!(!r.badges.contains(&Badge::UnknownToken), "{}:\n{}", name, t);
    assert!(!r.badges.contains(&Badge::RecipientNotSelf), "{}:\n{}", name, t);
    assert!(!t.contains("MoveCall"), "{}:\n{}", name, t);
    assert_fits(&r);
    let f = flat(&r);
    (r, f)
}

#[test]
fn python_pack_verifies_and_matches_rust_encoding() {
    let b = pack::decode_bundle(PACK).unwrap();
    let idx: serde_json::Value = serde_json::from_str(PACK_INDEX).unwrap();
    assert_eq!(b.entries.len(), idx["entries"].as_array().unwrap().len());
    for (ep, ix) in b.entries.iter().zip(idx["entries"].as_array().unwrap()) {
        assert_eq!(hex::encode(pack::binding_id(&ep.entry.binding)), ix["binding_id"].as_str().unwrap());
    }
    let entries: Vec<Entry> = b.entries.iter().map(|e| e.entry.clone()).collect();
    let again = pack::build_bundle(b.header.header.clone(), entries, &pack::TEST_SIGNER_SEED);
    assert_eq!(bcs::to_bytes(&again).unwrap(), PACK);
}

#[test]
fn without_the_pack_fluid_is_generic() {
    let tx = fixture("borrow");
    let r = review(&tx, &[sender(&tx)], &PackSet::default());
    assert_eq!(r.coverage, Coverage::Generic);
    assert!(r.badges.contains(&Badge::UnknownContract));
}

#[test]
fn borrow() {
    let tx = fixture("borrow");
    let usdc = pure_u64(&tx, 7);
    assert_eq!(usdc, 2_000_000);
    let (r, f) = decoded("borrow");
    assert!(f.contains("Fluid: Vault: change position [pack]"), "{}", f);
    assert!(f.contains("Collateral: no change"), "{}", f);
    assert!(f.contains("Debt: borrow 2 USDC"), "{}", f);
    assert!(f.contains("Shared Fluid hBTC/USDC vault [pack] (MUTABLE)"), "{}", f);
    assert!(f.contains("Fluid: Read oracle price [pack]"), "{}", f);
    // The position key goes in and comes back to the sender: nothing leaves.
    assert!(f.contains("(given back)"), "{}", f);
    assert!(f.contains("Nothing leaves your account"), "{}", f);
    assert!(!r.badges.contains(&Badge::HighRisk));
}

#[test]
fn open_position_and_deposit() {
    let tx = fixture("open_deposit");
    assert_eq!(pure_u64(&tx, 2), 3347);
    let (_, f) = decoded("open_deposit");
    assert!(f.contains("Fluid: Vault: open position [pack]"), "{}", f);
    assert!(f.contains("Fluid: Vault: share new position [pack]"), "{}", f);
    assert!(f.contains("Collateral: deposit 0.00003347 hBTC"), "{}", f);
    assert!(f.contains("Debt: no change"), "{}", f);
    assert!(f.contains("Collateral in: 0.00003347 hBTC"), "{}", f);
    // Only the deposit leaves; the new position and its key are not "lost".
    assert!(f.contains("Leaving your account:   0.00003347 hBTC Coin types"), "{}", f);
    assert!(!f.contains("Objects leaving"), "{}", f);
}

#[test]
fn deposit_from_address_balance() {
    let tx = fixture("deposit");
    let sats = pure_u64(&tx, 1);
    let (_, f) = decoded("deposit");
    let btc = format!("{}", sats as f64 / 1e8);
    assert!(f.contains(&format!("Collateral: deposit {} hBTC", btc)), "{} {}", btc, f);
    assert!(f.contains("Leaving your account"), "{}", f);
    assert!(f.contains(&format!("{} hBTC", btc)), "{}", f);
}

#[test]
fn withdraw_collateral() {
    let tx = fixture("withdraw");
    assert_eq!(pure_u64(&tx, 7), 40_000);
    let (_, f) = decoded("withdraw");
    assert!(f.contains("Collateral: withdraw 0.0004 hBTC"), "{}", f);
    assert!(f.contains("Debt: no change"), "{}", f);
    assert!(f.contains("Nothing leaves your account"), "{}", f);
}

#[test]
fn repay_all_debt() {
    let (_, f) = decoded("repay_all");
    assert!(f.contains("Debt: repay all"), "{}", f);
    assert!(f.contains("Collateral: no change"), "{}", f);
    // The repay budget comes from the address balance (FundsWithdrawal).
    assert!(f.contains("Repay funds in:"), "{}", f);
    assert!(f.contains("Leaving your account"), "{}", f);
}

#[test]
fn withdraw_all_and_close() {
    // The fixture has no object contents, so the position key that is given
    // up is [unverified]: every call is decoded, but the device cannot say
    // which position this closes.
    let (r, f) = decoded_as("close", Coverage::Generic);
    assert!(r.badges.contains(&Badge::UnidentifiedObject), "{}", f);
    assert!(f.contains("Generic view: some details are unknown"), "{}", f);
    assert!(f.contains("Collateral: withdraw all"), "{}", f);
    assert!(f.contains("Fluid: Vault: close position [pack]"), "{}", f);
    // The key is destroyed by close_position: shown as leaving.
    assert!(f.contains("Objects leaving"), "{}", f);
}

#[test]
fn lend_usdc() {
    let tx = fixture("lend_deposit");
    let amt = pure_u64(&tx, 8);
    assert_eq!(amt, 85_155_000_000);
    let (_, f) = decoded("lend_deposit");
    assert!(f.contains("Fluid: Lend [pack]"), "{}", f);
    assert!(f.contains("Deposit: 85,155 USDC"), "{}", f);
    assert!(f.contains("Leaving your account:   85,155 USDC Coin types"), "{}", f);
    assert!(f.contains("Min shares out: 0 fUSDC"), "{}", f);
    assert!(f.contains("Coin types [pack]:"), "{}", f);
    // The pack symbol is tied to its full coin type in the summary.
    let joined = text(&decoded("lend_deposit").0).replace('\n', "");
    assert!(joined.contains(
        "fUSDC = 0xc63078660d7e3ed001e565b8bd7e2e6eb7313ef809051165cda901621e1db842::lending_state::FToken<\
         0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC>"
    ), "{}", joined);
}

#[test]
fn stop_lending() {
    let (_, f) = decoded("lend_redeem");
    assert!(f.contains("Fluid: Stop lending (all shares) [pack]"), "{}", f);
    assert!(f.contains("Min out: 0.000001 USDC"), "{}", f);
    assert!(f.contains("fUSDC"), "{}", f);

    let tx = fixture("lend_withdraw");
    assert_eq!(pure_u64(&tx, 4), 3_054_000_000);
    let (_, f) = decoded("lend_withdraw");
    assert!(f.contains("Fluid: Stop lending (amount) [pack]"), "{}", f);
    assert!(f.contains("Withdraw: 3,054 USDC"), "{}", f);
    // The fUSDC shares come from the address balance; unused ones return.
    assert!(f.contains("Shares in: 3,154.688707 fUSDC"), "{}", f);
}

#[test]
fn pack_token_may_not_reuse_a_builtin_symbol() {
    let b = pack::decode_bundle(PACK).unwrap();
    let mut entries: Vec<Entry> = b.entries.iter().map(|e| e.entry.clone()).collect();
    for e in entries.iter_mut() {
        if let EntryBody::Token { symbol, .. } = &mut e.body {
            *symbol = "usdc".into();
        }
    }
    let bad = pack::build_bundle(b.header.header.clone(), entries, &pack::TEST_SIGNER_SEED);
    assert_eq!(pack::verify_bundle(&bad, &[test_signer()], Some(NOW)).unwrap_err(), PackError::BuiltinCollision);
}

#[test]
fn returned_param_must_come_back() {
    // An entry that marks the position key `returned` but returns nothing is refused.
    let b = pack::decode_bundle(PACK).unwrap();
    let mut entries: Vec<Entry> = b.entries.iter().map(|e| e.entry.clone()).collect();
    for e in entries.iter_mut() {
        if let EntryBody::Call { intent, returns, .. } = &mut e.body {
            if intent == "Vault: change position" {
                returns.pop();
            }
        }
    }
    let bad = pack::build_bundle(b.header.header.clone(), entries, &pack::TEST_SIGNER_SEED);
    assert!(matches!(pack::verify_bundle(&bad, &[test_signer()], Some(NOW)), Err(PackError::Malformed(_))));
}

#[test]
fn installs_next_to_the_hashi_pack() {
    // Different series from the same signer: both stay installed.
    let signers = [test_signer()];
    let mut set = PackSet::default();
    for (bytes, n) in [(&include_bytes!("data/packs/hashi-test.bcs")[..], 7), (PACK, 34)] {
        let v = pack::verify_bundle(&pack::decode_bundle(bytes).unwrap(), &signers, Some(NOW)).unwrap();
        let (plan, ch) = set.plan(&v).unwrap();
        assert_eq!(plan.added, n);
        assert_eq!(plan.replaced + plan.removed, 0);
        set.apply(ch);
    }
    assert_eq!(set.entries.len(), 41);

    let v = pack::verify_bundle(&pack::decode_bundle(PACK).unwrap(), &signers, Some(NOW)).unwrap();
    let (plan, _) = PackSet::default().plan(&v).unwrap();
    let s = pack::install_screen(&v, &plan, Some(NOW));
    println!("{}", s);
    assert!(s.contains("Fluid (Sui) 34"), "{}", s);
    for p in vault_crypto_tests::crypto::display::paginate("Install display pack", &s) {
        assert!(p.lines().count() <= ROWS_PER_PAGE + 1);
    }
}

/// Recorded mainnet budgets stay far from the high-fee limit.
#[test]
fn recorded_gas_budgets_are_ordinary() {
    use vault_crypto_tests::crypto::clear::sui_ptb::HIGH_GAS_BUDGET_MIST;
    let mut n = 0;
    for dir in ["tests/data/fluid", "tests/data/hashi"] {
        for f in std::fs::read_dir(dir).unwrap() {
            let p = f.unwrap().path();
            if p.extension().map_or(true, |e| e != "b64") {
                continue;
            }
            let tx = Base64::decode_vec(std::fs::read_to_string(&p).unwrap().trim()).unwrap();
            let budget = decode_tx(&tx).unwrap().gas_payment.budget;
            println!("{}: {}", p.display(), budget);
            assert!(budget <= HIGH_GAS_BUDGET_MIST / 10, "{}: {}", p.display(), budget);
            n += 1;
        }
    }
    assert!(n >= 5);
}
