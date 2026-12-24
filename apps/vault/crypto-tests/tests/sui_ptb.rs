//! Sui clear-signing analyzer (spec §1.5, test plan §8): PTBs built with
//! sui-transaction-builder / sui-sdk-types, reviewed by the real
//! `clear::sui_ptb` code, asserted on key review lines and page fit.

use sui_sdk_types::{
    Address, Digest, GasPayment, Identifier, MoveStruct, Object, ObjectData, ObjectReference, Owner, StructTag,
    Transaction, TransactionExpiration, TransactionKind, TypeTag,
};
use sui_transaction_builder::{Function, ObjectInput, TransactionBuilder};
use vault_crypto_tests::crypto::clear::sui_ptb::{
    review_sui_tx, SuiClearError, SuiContext, MAINNET_CHAIN_ID, MAX_COMMANDS,
};
use vault_crypto_tests::crypto::clear::{self, Badge, Coverage, Review};
use vault_crypto_tests::crypto::display::{line_px, ROWS_PER_PAGE, TEXT_WIDTH_PX, WRAP_CHARS};

const ME: Address = Address::new([0x11; 32]);
const ME2: Address = Address::new([0x12; 32]);
const OTHER: Address = Address::new([0x77; 32]);
const VALIDATOR: Address = Address::new([0x8f; 32]);
const USDC: &str = "0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC";

fn own() -> Vec<Address> { vec![ME, ME2] }

fn sui() -> TypeTag { TypeTag::Struct(Box::new(StructTag::sui())) }
fn usdc() -> TypeTag { USDC.parse().unwrap() }

fn id(b: u8) -> Address { Address::new([b; 32]) }

/// A `Coin<T>` object owned by `owner`, and its reference.
fn coin(object_id: Address, ty: TypeTag, balance: u64, owner: Address) -> (Object, ObjectReference) {
    let mut contents = object_id.inner().to_vec();
    contents.extend_from_slice(&balance.to_le_bytes());
    let ms = MoveStruct::new(StructTag::coin(ty), true, 7, contents).unwrap();
    let obj = Object::new(ObjectData::Struct(ms), Owner::Address(owner), Digest::new([3; 32]), 1000);
    let r = ObjectReference::new(object_id, 7, obj.digest());
    (obj, r)
}

fn staked_sui(object_id: Address, principal: u64, owner: Address) -> (Object, ObjectReference) {
    let mut contents = object_id.inner().to_vec();
    contents.extend_from_slice(&[0x55; 32]); // pool id
    contents.extend_from_slice(&900u64.to_le_bytes()); // activation epoch
    contents.extend_from_slice(&principal.to_le_bytes());
    let ms = MoveStruct::new(StructTag::staked_sui(), true, 9, contents).unwrap();
    let obj = Object::new(ObjectData::Struct(ms), Owner::Address(owner), Digest::new([4; 32]), 1000);
    let r = ObjectReference::new(object_id, 9, obj.digest());
    (obj, r)
}

fn owned(r: &ObjectReference) -> ObjectInput { ObjectInput::owned(*r.object_id(), r.version(), *r.digest()) }

/// Builder with sender ME, one verified 2 SUI gas coin.
fn builder(sender: Address) -> (TransactionBuilder, Object) {
    let (gas, gref) = coin(id(0xa0), sui(), 2_000_000_000, sender);
    let mut b = TransactionBuilder::new();
    b.set_sender(sender);
    b.add_gas_objects(vec![owned(&gref)]);
    b.set_gas_budget(10_000_000);
    b.set_gas_price(1000);
    (b, gas)
}

fn bcs_of(o: &Object) -> Vec<u8> { bcs::to_bytes(o).unwrap() }

fn review(tx: &Transaction, objects: &[&Object]) -> Review {
    let bytes = bcs::to_bytes(tx).unwrap();
    let objs: Vec<Vec<u8>> = objects.iter().map(|o| bcs_of(o)).collect();
    let addrs = own();
    let r = review_sui_tx(&bytes, &objs, &SuiContext::new(&addrs)).unwrap();
    check_pages(&r);
    r
}

fn check_pages(r: &Review) {
    let pages = clear::pages(r);
    assert!(pages.len() <= 30);
    for p in &pages {
        let lines: Vec<&str> = p.lines().collect();
        assert!(lines.len() <= ROWS_PER_PAGE + 1, "page too long: {}", p);
        for l in &lines[1..] {
            assert!(line_px(l) <= TEXT_WIDTH_PX, "line too wide: {:?}", l);
        }
        assert!(lines[0].chars().count() <= WRAP_CHARS, "title too wide");
    }
}

fn text(r: &Review) -> String { clear::render(r) }

fn func(pkg: Address, m: &'static str, f: &'static str, ty: Vec<TypeTag>) -> Function {
    Function::new(pkg, Identifier::from_static(m), Identifier::from_static(f)).with_type_args(ty)
}

#[test]
fn sui_transfer_to_other() {
    let (mut b, gas) = builder(ME);
    let amt = b.pure(&1_500_000_000u64);
    let g = b.gas();
    let parts = b.split_coins(g, vec![amt]);
    let to = b.pure(&OTHER);
    b.transfer_objects(parts, to);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    let t = text(&r);
    println!("{}", clear::pages(&r).join("\n----\n"));
    assert_eq!(r.coverage, Coverage::Full);
    assert_eq!(r.badges, vec![Badge::RecipientNotSelf]);
    assert!(r.needs_typed_confirm());
    assert!(t.starts_with("WARNING: Recipient is not your account\n"), "{}", t);
    assert!(t.contains("Sender: your account\n"));
    assert!(t.contains("-> #1.0: 1.5 SUI"));
    assert!(t.contains(&OTHER.to_string()));
    assert!(t.contains("Leaving your account:\n  1.5 SUI\n"), "{}", t);
    assert!(t.contains("Gas budget: 0.01 SUI"));
    assert!(t.contains("1 gas coin(s), 2 SUI [verified]"));
    assert!(t.contains("Network: not bound in tx"));
    assert!(t.contains(&format!("Tx digest:\n{}", tx.digest().to_base58())) || t.contains(&format!("Tx digest: {}", tx.digest().to_base58())));
    assert!(t.contains(&hex::encode(tx.signing_digest())));
    assert!(t.contains("Fully decoded"));
}

#[test]
fn sui_transfer_to_self_and_unverified_gas() {
    let (mut b, _gas) = builder(ME);
    let amt = b.pure(&5u64);
    let g = b.gas();
    let parts = b.split_coins(g, vec![amt]);
    let to = b.pure(&ME2);
    b.transfer_objects(parts, to);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[]);
    let t = text(&r);
    assert!(r.badges.is_empty(), "{:?}", r.badges);
    // Not the sender but another address of this device: named in full.
    assert!(t.contains(&format!("-> you (another account)\n{}\n", ME2)), "{}", t);
    assert!(t.contains("Nothing leaves your account"));
    assert!(t.contains("balance not verified"));
    assert_eq!(r.coverage, Coverage::Full);
}

#[test]
fn pay_split_and_transfer_usdc() {
    let (mut b, gas) = builder(ME);
    let (c, cref) = coin(id(0xc1), usdc(), 12_500_000, ME);
    let ci = b.object(owned(&cref));
    let amt = b.pure(&5_000_000u64);
    let to = b.pure(&OTHER);
    b.move_call(func(Address::TWO, "pay", "split_and_transfer", vec![usdc()]), vec![ci, amt, to]);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas, &c]);
    let t = text(&r);
    println!("{}", t);
    assert_eq!(r.coverage, Coverage::Full);
    assert!(r.badges.contains(&Badge::RecipientNotSelf));
    assert!(t.contains("Send coins [framework]"));
    assert!(t.contains("Send: 5 USDC"));
    assert!(t.contains("Coin [verified]: 12.5 USDC"));
    assert!(t.contains("Leaving your account:\n  5 USDC\n"));
    assert!(t.contains(&format!("USDC = {}", USDC)), "full coin type shown: {}", t);
}

#[test]
fn merge_coins_nothing_leaves() {
    let (mut b, gas) = builder(ME);
    let (c1, r1) = coin(id(0xc1), usdc(), 1_000_000, ME);
    let (c2, r2) = coin(id(0xc2), usdc(), 2_000_000, ME);
    let a1 = b.object(owned(&r1));
    let a2 = b.object(owned(&r2));
    b.merge_coins(a1, vec![a2]);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas, &c1, &c2]);
    let t = text(&r);
    assert!(t.contains("MergeCoins"));
    assert!(t.contains("Coin [verified]: 2 USDC"));
    assert!(t.contains("Nothing leaves your account"));
    assert!(r.badges.is_empty());
    assert_eq!(r.coverage, Coverage::Full);
}

#[test]
fn stake_sui() {
    let (mut b, gas) = builder(ME);
    let amt = b.pure(&1_000_000_000u64);
    let g = b.gas();
    let parts = b.split_coins(g, vec![amt]);
    let state = b.object(ObjectInput::shared(Address::from_static("0x5"), 1, true));
    let v = b.pure(&VALIDATOR);
    b.move_call(func(Address::THREE, "sui_system", "request_add_stake", vec![]), vec![state, parts[0], v]);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    let t = text(&r);
    println!("{}", clear::pages(&r).join("\n----\n"));
    assert_eq!(r.coverage, Coverage::Full);
    assert!(r.badges.is_empty(), "{:?}", r.badges);
    assert!(t.contains("Stake SUI [framework]"));
    assert!(t.contains("Stake: 1 SUI"));
    assert!(t.contains(&format!("Validator:\n{}", VALIDATOR)));
    assert!(t.contains("Staked (stays yours): 1 SUI"));
    assert!(t.contains("Nothing leaves your account"));
}

#[test]
fn unstake_sui() {
    let (mut b, gas) = builder(ME);
    let (st, sref) = staked_sui(id(0x5a), 25_000_000_000, ME);
    let state = b.object(ObjectInput::shared(Address::from_static("0x5"), 1, true));
    let s = b.object(owned(&sref));
    b.move_call(func(Address::THREE, "sui_system", "request_withdraw_stake", vec![]), vec![state, s]);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas, &st]);
    let t = text(&r);
    assert_eq!(r.coverage, Coverage::Full);
    assert!(t.contains("Unstake SUI [framework]"));
    assert!(t.contains("StakedSui, principal 25 SUI"), "{}", t);
    assert!(t.contains("SUI + rewards return to you"));
}

#[test]
fn generic_cetus_style_swap() {
    let (mut b, gas) = builder(ME);
    let pkg = Address::from_static("0x664e941873ab88f2564ee7a4b1367d4bea554d0a6a6a7328142c02b5fc82fc78");
    let amt = b.pure(&10_000_000_000u64);
    let g = b.gas();
    let parts = b.split_coins(g, vec![amt]);
    let zero = b.move_call(func(Address::TWO, "coin", "zero", vec![usdc()]), vec![]);
    let config = b.object(ObjectInput::shared(id(0xda), 1, false));
    let pool = b.object(ObjectInput::shared(id(0xb8), 1, true));
    let a2b = b.pure(&true);
    let by_in = b.pure(&1_000_000_000u64);
    let clock = b.object(ObjectInput::shared(Address::from_static("0x6"), 1, false));
    let res = b.move_call(
        func(pkg, "pool_script_v2", "swap_a2b", vec![sui(), usdc()]),
        vec![config, pool, parts[0], zero, a2b, by_in, clock],
    );
    let outs = res.to_nested(2);
    let me = b.pure(&ME);
    b.transfer_objects(outs, me);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    let t = text(&r);
    println!("{}", clear::pages(&r).join("\n----\n"));
    assert_eq!(r.coverage, Coverage::Generic);
    assert!(r.badges.contains(&Badge::UnknownContract));
    assert!(!r.badges.contains(&Badge::RecipientNotSelf));
    assert!(t.contains(&pkg.to_string()), "full package id");
    assert!(t.contains("pool_script_v2::swap_a2b"));
    assert!(t.contains("Shared 0x6 Clock (read-only)"));
    assert!(t.contains("Shared, MUTABLE"));
    assert!(t.contains("#1.0: 10 SUI"));
    assert!(t.contains("-> into pool_script_v2::swap_a2b"));
    assert!(t.contains("pure (1 bytes): 01"));
    assert!(t.contains("Leaving your account:\n  10 SUI\n"), "{}", t);
    assert!(t.contains("-> you\n"));
    assert!(t.contains("Generic view"));
}

#[test]
fn generic_call_with_owned_coin_is_open_ended() {
    let (mut b, gas) = builder(ME);
    let (c, cref) = coin(id(0xc1), usdc(), 7_000_000, ME);
    let ci = b.object(owned(&cref));
    b.move_call(func(id(0x99), "vault", "deposit", vec![]), vec![ci]);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas, &c]);
    let t = text(&r);
    assert_eq!(r.coverage, Coverage::Generic);
    assert!(t.contains("may be taken or modified"));
    assert!(t.contains(">= 0 USDC"), "{}", t);
    assert!(t.contains("up to 7 USDC, entire"));
    assert!(t.contains(&format!("coin {}", id(0xc1))));
}

#[test]
fn funds_withdrawal_is_leaving() {
    let (mut b, gas) = builder(ME);
    let c = b.funds_withdrawal_coin(usdc(), 5_000_000);
    let me = b.pure(&ME);
    b.transfer_objects(vec![c], me);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    let t = text(&r);
    println!("{}", t);
    assert_eq!(r.coverage, Coverage::Full);
    assert!(t.contains("Withdraw 5 USDC from your address balance"));
    assert!(t.contains("Redeem withdrawal [framework]"));
    assert!(t.contains("Leaving your account:\n  5 USDC\n"), "{}", t);
}

#[test]
fn funds_withdrawal_sent_away_not_double_counted() {
    let (mut b, gas) = builder(ME);
    let c = b.funds_withdrawal_coin(usdc(), 5_000_000);
    let to = b.pure(&OTHER);
    b.transfer_objects(vec![c], to);
    let tx = b.try_build().unwrap();
    let t = text(&review(&tx, &[&gas]));
    assert!(t.contains("Leaving your account:\n  5 USDC\n"), "{}", t);
}

#[test]
fn sponsored_gas() {
    let (gas, gref) = coin(id(0xa0), sui(), 2_000_000_000, OTHER);
    let mut b = TransactionBuilder::new();
    b.set_sender(ME);
    b.set_sponsor(OTHER);
    b.add_gas_objects(vec![owned(&gref)]);
    b.set_gas_budget(10_000_000);
    b.set_gas_price(1000);
    let amt = b.pure(&1u64);
    let g = b.gas();
    let parts = b.split_coins(g, vec![amt]);
    let me = b.pure(&ME);
    b.transfer_objects(parts, me);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    let t = text(&r);
    assert!(r.badges.contains(&Badge::SponsoredGas));
    assert!(t.contains("Gas owner: SPONSOR"));
    assert!(t.contains(&OTHER.to_string()));
}

#[test]
fn whole_gas_coin_by_value() {
    let (mut b, gas) = builder(ME);
    let g = b.gas();
    let to = b.pure(&OTHER);
    b.transfer_objects(vec![g], to);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    let t = text(&r);
    println!("{}", t);
    assert!(r.badges.contains(&Badge::WholeGasCoin));
    assert!(r.badges.contains(&Badge::RecipientNotSelf));
    // The drainer shape (whole gas coin to an unknown address) still needs
    // the typed word, through WholeGasCoin.
    assert!(r.needs_typed_confirm());
    assert_eq!(
        vault_crypto_tests::crypto::clear::policy::confirmation(
            &r,
            vault_crypto_tests::crypto::clear::policy::BlindSign::Off
        ),
        vault_crypto_tests::crypto::clear::policy::Confirm::Typed("yes")
    );
    assert!(t.contains("up to 2 SUI, entire"), "{}", t);
    assert!(t.contains(&id(0xa0).to_string()), "gas coin id listed");
}

/// Own addresses are "you" / "your account", never a number: the cached
/// list spans every wallet on the device, so a position in it would not
/// match "Account 0" in the extension. A post-quantum sender says so.
#[test]
fn own_accounts_have_no_number() {
    let (mut b, gas) = builder(ME2);
    let amt = b.pure(&5u64);
    let g = b.gas();
    let parts = b.split_coins(g, vec![amt]);
    let to = b.pure(&ME);
    b.transfer_objects(parts, to);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    let t = text(&r);
    assert!(t.contains("Sender: your account\n"), "{}", t);
    assert!(t.contains(&format!("-> you (another account)\n{}\n", ME)), "{}", t);
    assert!(!t.contains("account #"), "{}", t);

    let bytes = bcs::to_bytes(&tx).unwrap();
    let addrs = own();
    let pq = [ME2];
    let mut ctx = SuiContext::new(&addrs);
    ctx.own_pq = &pq;
    let r = review_sui_tx(&bytes, &[bcs_of(&gas)], &ctx).unwrap();
    let t = text(&r);
    assert!(t.contains("Sender: your post-quantum account\n"), "{}", t);
    assert!(t.contains(&format!("-> you (another account)\n{}\n", ME)), "{}", t);
}

#[test]
fn gas_coin_to_self_still_flagged() {
    let (mut b, gas) = builder(ME);
    let g = b.gas();
    let me = b.pure(&ME);
    b.transfer_objects(vec![g], me);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    assert!(r.badges.contains(&Badge::WholeGasCoin));
    assert!(!r.badges.contains(&Badge::RecipientNotSelf));
}

#[test]
fn sender_not_cached() {
    let (mut b, gas) = builder(OTHER);
    let amt = b.pure(&1u64);
    let g = b.gas();
    let parts = b.split_coins(g, vec![amt]);
    let to = b.pure(&ME);
    b.transfer_objects(parts, to);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    assert!(r.badges.contains(&Badge::NotYourAccount));
    assert!(text(&r).contains("Sender: NOT a cached account"));
    assert!(r.needs_typed_confirm());
}

#[test]
fn network_bound_by_valid_during() {
    let (mut b, gas) = builder(ME);
    b.set_expiration(TransactionExpiration::ValidDuring {
        min_epoch: Some(900),
        max_epoch: Some(901),
        min_timestamp: None,
        max_timestamp: None,
        chain: Digest::new(MAINNET_CHAIN_ID),
        nonce: 42,
    });
    let me = b.pure(&ME);
    let g = b.gas();
    let amt = b.pure(&1u64);
    let p = b.split_coins(g, vec![amt]);
    b.transfer_objects(p, me);
    let tx = b.try_build().unwrap();
    let t = text(&review(&tx, &[&gas]));
    assert!(t.contains("Network: mainnet (bound in tx)"));
    assert!(t.contains("Valid epochs: 900 to 901"));
    // Mainnet chain id = genesis checkpoint digest.
    assert_eq!(Digest::new(MAINNET_CHAIN_ID).to_base58(), "4btiuiMPvEENsttpZC7CZ53DruC3MAgfznDbASZ7DR6S");
}

/// Devnet's chain id changes on every reset, so it cannot be recognised:
/// the review says so plainly (no "UNKNOWN chain") and shows the id.
#[test]
fn network_other_chain_is_not_alarming() {
    let (mut b, gas) = builder(ME);
    b.set_expiration(TransactionExpiration::ValidDuring {
        min_epoch: Some(1),
        max_epoch: Some(2),
        min_timestamp: None,
        max_timestamp: None,
        chain: Digest::new([0x5a; 32]),
        nonce: 7,
    });
    let me = b.pure(&ME);
    let g = b.gas();
    let amt = b.pure(&1u64);
    let p = b.split_coins(g, vec![amt]);
    b.transfer_objects(p, me);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    let t = text(&r);
    let want = format!("Network: not mainnet or testnet\n(devnet or local?)\nChain id:\n{}\n", Digest::new([0x5a; 32]));
    assert!(t.contains(&want), "{}", t);
    assert!(!t.contains("UNKNOWN"), "{}", t);
    assert!(r.badges.is_empty(), "{:?}", r.badges);
}

#[test]
fn coin_reservation_type_identified() {
    let (mut b, gas) = builder(ME);
    let st = StructTag::sui();
    let rref = ObjectReference::coin_reservation(&st, 3_000_000_000, 900, Digest::new(MAINNET_CHAIN_ID), ME);
    let c = b.object(ObjectInput::owned(*rref.object_id(), rref.version(), *rref.digest()));
    let to = b.pure(&OTHER);
    b.transfer_objects(vec![c], to);
    let tx = b.try_build().unwrap();
    let t = text(&review(&tx, &[&gas]));
    assert!(t.contains("Coin from address balance: 3 SUI"), "{}", t);
    assert!(t.contains("Leaving your account:\n  3 SUI\n"));
}

#[test]
fn publish_is_blind() {
    let (mut b, gas) = builder(ME);
    let cap = b.publish(vec![vec![0xa1, 0x1c, 0xeb, 0x0b]], vec![Address::from_static("0x1"), Address::TWO]);
    let me = b.pure(&ME);
    b.transfer_objects(vec![cap], me);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    assert_eq!(r.coverage, Coverage::Blind);
    assert_eq!(r.title, "BLIND SIGNING");
    let t = text(&r);
    assert!(t.contains("PUBLISH package"));
    assert!(t.contains("BLIND"));
    assert!(t.contains("Tx digest"));
}

#[test]
fn non_canonical_and_trailing_bytes_rejected() {
    let (mut b, gas) = builder(ME);
    let amt = b.pure(&1u64);
    let g = b.gas();
    let p = b.split_coins(g, vec![amt]);
    let me = b.pure(&ME);
    b.transfer_objects(p, me);
    let tx = b.try_build().unwrap();
    let good = bcs::to_bytes(&tx).unwrap();
    let addrs = own();
    let ctx = SuiContext::new(&addrs);
    let objs = vec![bcs::to_bytes(&gas).unwrap()];
    assert!(review_sui_tx(&good, &objs, &ctx).is_ok());

    let mut trailing = good.clone();
    trailing.push(0);
    assert!(matches!(review_sui_tx(&trailing, &objs, &ctx), Err(SuiClearError::Malformed(_))));

    // Layout: 0x00 (V1) 0x00 (ProgrammableTransaction) uleb128(#inputs) ...
    // Re-encode the input count (2) as a redundant two-byte uleb128.
    assert_eq!(&good[..3], &[0, 0, 2]);
    let mut redundant = vec![0, 0, 0x82, 0x00];
    redundant.extend_from_slice(&good[3..]);
    let e = review_sui_tx(&redundant, &objs, &ctx).unwrap_err();
    assert!(matches!(e, SuiClearError::Malformed(_)), "{:?}", e);
}

#[test]
fn object_digest_mismatch_rejected() {
    let (mut b, gas) = builder(ME);
    let (_c, cref) = coin(id(0xc1), usdc(), 1_000_000, ME);
    let ci = b.object(owned(&cref));
    let me = b.pure(&OTHER);
    b.transfer_objects(vec![ci], me);
    let tx = b.try_build().unwrap();
    let bytes = bcs::to_bytes(&tx).unwrap();
    let addrs = own();
    let ctx = SuiContext::new(&addrs);
    // Host claims the coin holds 1000 USDC: different bytes, different digest.
    let (fake, _) = coin(id(0xc1), usdc(), 1_000_000_000, ME);
    let e = review_sui_tx(&bytes, &[bcs_of(&gas), bcs_of(&fake)], &ctx).unwrap_err();
    assert!(matches!(e, SuiClearError::ObjectMismatch(_)), "{:?}", e);
    assert_eq!(e.code(), "object_mismatch");
    // Unreferenced object.
    let (stray, _) = coin(id(0xee), sui(), 1, ME);
    let e = review_sui_tx(&bytes, &[bcs_of(&stray)], &ctx).unwrap_err();
    assert!(matches!(e, SuiClearError::ObjectMismatch(_)));
    // Duplicate.
    let e = review_sui_tx(&bytes, &[bcs_of(&gas), bcs_of(&gas)], &ctx).unwrap_err();
    assert!(matches!(e, SuiClearError::ObjectMismatch(_)));
    // Without objects the coin is shown unverified, amount open-ended.
    let r = review_sui_tx(&bytes, &[bcs_of(&gas)], &ctx).unwrap();
    let t = text(&r);
    assert!(t.contains("Object [unverified]"));
    assert!(t.contains("object [unverified]"), "{}", t);
}

#[test]
fn too_many_commands() {
    let (mut b, gas) = builder(ME);
    let g = b.gas();
    for _ in 0..=MAX_COMMANDS {
        let a = b.pure(&1u64);
        b.split_coins(g, vec![a]);
    }
    let tx = b.try_build().unwrap();
    let addrs = own();
    let e = review_sui_tx(&bcs::to_bytes(&tx).unwrap(), &[bcs_of(&gas)], &SuiContext::new(&addrs))
        .unwrap_err();
    assert_eq!(e, SuiClearError::TooComplex);
}

#[test]
fn non_programmable_refused() {
    let tx = Transaction {
        kind: TransactionKind::EndOfEpoch(vec![]),
        sender: ME,
        gas_payment: GasPayment { objects: vec![], owner: ME, price: 1, budget: 1 },
        expiration: TransactionExpiration::None,
    };
    let addrs = own();
    let e = review_sui_tx(&bcs::to_bytes(&tx).unwrap(), &[], &SuiContext::new(&addrs)).unwrap_err();
    assert_eq!(e, SuiClearError::NotProgrammable);
    assert_eq!(e.code(), "unsupported_tx_kind");
}

#[test]
fn unknown_token_raw_units_full_type() {
    let (mut b, gas) = builder(ME);
    let ty: TypeTag = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef::meme::MEME".parse().unwrap();
    let (c, cref) = coin(id(0xc3), ty.clone(), 123_456, ME);
    let ci = b.object(owned(&cref));
    let amt = b.pure(&100u64);
    let to = b.pure(&OTHER);
    b.move_call(func(Address::TWO, "pay", "split_and_transfer", vec![ty]), vec![ci, amt, to]);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas, &c]);
    let t = text(&r);
    assert!(r.badges.contains(&Badge::UnknownToken));
    assert!(t.contains("Send: 100 units of 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef::meme::MEME"), "{}", t);
}

/// Live check of the framework signatures the decoders rely on (spec §8).
/// `cargo test --test sui_ptb -- --ignored`
#[test]
#[ignore]
fn framework_signatures_match_mainnet() {
    use vault_crypto_tests::crypto::clear::sui_framework::FRAMEWORK;
    for e in FRAMEWORK {
        let q = format!(
            "{{ package(address: \"0x{}\") {{ module(name: \"{}\") {{ function(name: \"{}\") {{ typeParameters {{ constraints }} parameters {{ repr }} }} }} }} }}",
            e.pkg, e.module, e.function
        );
        let resp: serde_json::Value = ureq::post("https://graphql.mainnet.sui.io/graphql")
            .send_json(serde_json::json!({ "query": q }))
            .unwrap()
            .into_json()
            .unwrap();
        let f = &resp["data"]["package"]["module"]["function"];
        assert!(!f.is_null(), "{}::{}::{} missing: {}", e.pkg, e.module, e.function, resp);
        let mut params: Vec<String> = f["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let mut s = p["repr"].as_str().unwrap().to_string();
                for n in 1..=3 {
                    s = s.replace(&format!("0x{:064x}", n), &format!("0x{}", n));
                }
                s
            })
            .collect();
        let has_ctx = params.last().map(|p| p.ends_with("0x2::tx_context::TxContext")).unwrap_or(false);
        if has_ctx {
            params.pop();
        }
        assert_eq!(has_ctx, e.ctx, "{}::{} TxContext", e.module, e.function);
        let ours: Vec<&str> = e.params.iter().map(|p| p.repr()).collect();
        assert_eq!(params, ours, "{}::{}", e.module, e.function);
        assert_eq!(f["typeParameters"].as_array().unwrap().len(), e.type_args, "{}::{} type args", e.module, e.function);
    }
}

// --- address aliases (post-quantum migration) ---------------------------------

const PQ: Address = Address::new([0x9c; 32]);

fn alias_review(tx: &Transaction, gas: &Object) -> Review {
    let bytes = bcs::to_bytes(tx).unwrap();
    let addrs = own();
    let pq = [PQ];
    let mut ctx = SuiContext::new(&addrs);
    ctx.own_pq = &pq;
    let r = review_sui_tx(&bytes, &[bcs_of(gas)], &ctx).unwrap();
    check_pages(&r);
    r
}

fn aliases_obj(b: &mut TransactionBuilder, owner: Address) -> sui_transaction_builder::Argument {
    let id = vault_crypto_tests::crypto::clear::sui_framework::address_aliases_id(&owner);
    b.object(ObjectInput::shared(id, 5, true))
}

#[test]
fn alias_enable() {
    let (mut b, gas) = builder(ME);
    let state = b.object(ObjectInput::shared(Address::from_static("0xa"), 1, true));
    b.move_call(func(Address::TWO, "address_alias", "enable", vec![]), vec![state]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    let t = text(&r);
    println!("{}", t);
    assert_eq!(r.coverage, Coverage::Full);
    assert!(r.badges.is_empty(), "{:?}", r.badges);
    assert!(t.contains("Enable address aliases [framework]"));
    assert!(t.contains("Nothing changes yet"));
}

#[test]
fn alias_add_own_post_quantum_key() {
    let (mut b, gas) = builder(ME);
    let al = aliases_obj(&mut b, ME);
    let a = b.pure(&PQ);
    b.move_call(func(Address::TWO, "address_alias", "add", vec![]), vec![al, a]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    let t = text(&r);
    println!("{}", clear::pages(&r).join("\n----\n"));
    assert_eq!(r.coverage, Coverage::Full);
    assert!(r.badges.is_empty(), "{:?}", r.badges);
    assert!(t.contains("ADD ACCOUNT SIGNER [framework]"));
    assert!(t.contains("= this account's POST-QUANTUM"));
}

#[test]
fn alias_add_foreign_address_is_flagged() {
    let (mut b, gas) = builder(ME);
    let al = aliases_obj(&mut b, ME);
    let a = b.pure(&OTHER);
    b.move_call(func(Address::TWO, "address_alias", "add", vec![]), vec![al, a]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    assert!(r.badges.contains(&Badge::AliasNotYours), "{:?}", r.badges);
    assert!(text(&r).contains("NOT an address of this device"));
    assert!(r.badges[0] == Badge::AliasNotYours, "most severe first: {:?}", r.badges);
}

#[test]
fn alias_remove_own_key_is_flagged() {
    let (mut b, gas) = builder(ME);
    let al = aliases_obj(&mut b, ME);
    let a = b.pure(&ME);
    b.move_call(func(Address::TWO, "address_alias", "remove", vec![]), vec![al, a]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    let t = text(&r);
    println!("{}", t);
    assert!(r.badges.contains(&Badge::AliasDropsOwnKey), "{:?}", r.badges);
    assert!(!r.badges.contains(&Badge::AliasNotYours));
    assert!(t.contains("the account's own key"));
}

#[test]
fn alias_replace_all() {
    let (mut b, gas) = builder(ME);
    let al = aliases_obj(&mut b, ME);
    let v = b.pure(&vec![PQ, OTHER]);
    b.move_call(func(Address::TWO, "address_alias", "replace_all", vec![]), vec![al, v]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    assert!(r.badges.contains(&Badge::AliasNotYours), "{:?}", r.badges);
    assert!(r.badges.contains(&Badge::AliasDropsOwnKey), "{:?}", r.badges);
    assert!(text(&r).contains("ONLY these sign"));
}

#[test]
fn alias_object_of_another_account_is_not_decoded() {
    // Someone else's AddressAliases object: not the sender's, so not decoded.
    let (mut b, gas) = builder(ME);
    let al = aliases_obj(&mut b, OTHER);
    let a = b.pure(&PQ);
    b.move_call(func(Address::TWO, "address_alias", "add", vec![]), vec![al, a]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    assert!(!text(&r).contains("ADD ACCOUNT SIGNER"));
    assert_ne!(r.coverage, Coverage::Full);
}

#[test]
fn address_aliases_id_matches_sui_types() {
    // sui-types address_alias::address_aliases_object_id, computed by hand:
    // Blake2b(0xf0 || 0xa || u64le(32) || owner || bcs(DerivedObjectKey<AliasKey>)).
    use blake2::{digest::consts::U32, Blake2b, Digest};
    let owner = Address::new([0x42; 32]);
    let key: TypeTag = "0x2::address_alias::AliasKey".parse().unwrap();
    let wrapper = TypeTag::Struct(Box::new(StructTag::new(
        Address::TWO,
        Identifier::from_static("derived_object"),
        Identifier::from_static("DerivedObjectKey"),
        vec![key],
    )));
    let mut h = Blake2b::<U32>::new();
    h.update([0xf0]);
    h.update(Address::from_static("0xa").inner());
    h.update(32u64.to_le_bytes());
    h.update(owner.inner());
    h.update(bcs::to_bytes(&wrapper).unwrap());
    let want = Address::new(h.finalize().into());
    assert_eq!(vault_crypto_tests::crypto::clear::sui_framework::address_aliases_id(&owner), want);
    // Same value from @mysten/sui deriveObjectID and an independent Python
    // computation (chelon packages/sui alias.ts test).
    assert_eq!(want.to_string(), "0x80210f05519a421fe76967ed2fc4d7b67873d6ad6e82a631d022b8175cd48d3c");
}

// --- review findings: values changed by an earlier command ----------------

use vault_crypto_tests::crypto::clear::policy::{confirmation, BlindSign, Confirm};

#[test]
fn alias_list_mutated_by_push_back_is_unknown_and_flagged() {
    // push_back(&mut v, ATTACKER) then replace_all(aliases, v): the device must
    // not show v's original bytes as the new list.
    let (mut b, gas) = builder(ME);
    let al = aliases_obj(&mut b, ME);
    let v = b.pure(&vec![ME, PQ]);
    let atk = b.pure(&OTHER);
    b.move_call(func(Address::from_static("0x1"), "vector", "push_back", vec![TypeTag::Address]), vec![v, atk]);
    b.move_call(func(Address::TWO, "address_alias", "replace_all", vec![]), vec![al, v]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    let t = text(&r);
    println!("{}", clear::pages(&r).join("\n----\n"));
    assert!(r.badges.contains(&Badge::AliasNotYours), "{:?}", r.badges);
    assert!(r.badges.contains(&Badge::AliasMixed), "{:?}", r.badges);
    assert!(!t.contains("= this account's POST-QUANTUM"), "{}", t);
    assert!(t.contains("List computed on chain (UNKNOWN)"));
    assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("control"));
}

#[test]
fn alias_list_from_makemovevec_then_push_back_is_flagged() {
    let (mut b, gas) = builder(ME);
    let al = aliases_obj(&mut b, ME);
    let p = b.pure(&PQ);
    let v = b.make_move_vec(Some(TypeTag::Address), vec![p]);
    let atk = b.pure(&OTHER);
    b.move_call(func(Address::from_static("0x1"), "vector", "push_back", vec![TypeTag::Address]), vec![v, atk]);
    b.move_call(func(Address::TWO, "address_alias", "replace_all", vec![]), vec![al, v]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    assert!(r.badges.contains(&Badge::AliasNotYours), "{:?}", r.badges);
    assert!(!text(&r).contains("= this account's POST-QUANTUM"));
}

#[test]
fn alias_add_after_unknown_call_on_the_address_is_flagged() {
    let (mut b, gas) = builder(ME);
    let al = aliases_obj(&mut b, ME);
    let a = b.pure(&PQ);
    b.move_call(func(Address::new([0x55; 32]), "m", "f", vec![]), vec![a]);
    b.move_call(func(Address::TWO, "address_alias", "add", vec![]), vec![al, a]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    let t = text(&r);
    assert!(r.badges.contains(&Badge::AliasNotYours), "{:?}", r.badges);
    assert!(t.contains("address computed on chain"), "{}", t);
    assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("control"));
}

#[test]
fn alias_add_another_wallets_address_is_flagged() {
    // ME2 is on this device but is not this account's post-quantum key.
    let (mut b, gas) = builder(ME);
    let al = aliases_obj(&mut b, ME);
    let a = b.pure(&ME2);
    b.move_call(func(Address::TWO, "address_alias", "add", vec![]), vec![al, a]);
    let r = alias_review(&b.try_build().unwrap(), &gas);
    assert!(r.badges.contains(&Badge::AliasNotYours), "{:?}", r.badges);
    assert!(text(&r).contains("NOT this account's PQ key"));
}

#[test]
fn recipient_mutated_by_unknown_call_is_not_shown_as_decoded() {
    // The same root cause on an ordinary transfer: a pure recipient changed
    // by an earlier call must not be shown from its original bytes.
    let (mut b, gas) = builder(ME);
    let to = b.pure(&ME);
    b.move_call(func(Address::new([0x55; 32]), "m", "f", vec![]), vec![to]);
    let g = b.gas();
    let amt = b.pure(&1_000u64);
    let parts = b.split_coins(g, vec![amt]);
    b.transfer_objects(vec![parts[0]], to);
    let r = review(&b.try_build().unwrap(), &[&gas]);
    let t = text(&r);
    println!("{}", t);
    assert!(t.contains("recipient computed on chain"), "{}", t);
}

// ---------------------------------------------------------------- adversarial review, 2026-12

fn typed_yes(r: &Review) -> bool {
    use vault_crypto_tests::crypto::clear::policy::{confirmation, BlindSign, Confirm};
    confirmation(r, BlindSign::Off) == Confirm::Typed("yes")
}

fn assert_unidentified(r: &Review) {
    let t = text(r);
    assert!(r.badges.contains(&Badge::UnidentifiedObject), "{}", t);
    assert!(t.contains("WARNING: SENDS AN OBJECT THIS DEVICE COULD NOT IDENTIFY\n"), "{}", t);
    assert_eq!(r.coverage, Coverage::Generic, "{}", t);
    assert!(!t.contains("Fully decoded"), "{}", t);
    assert!(typed_yes(r));
}

/// An owned object the host did not describe must not leave under "Fully
/// decoded", whatever is done to it on the way.
#[test]
fn unidentified_object_leaving_is_flagged() {
    let (secret, sref) = coin(id(0xb1), usdc(), 1_000_000_000_000, ME);
    // Directly.
    let (mut b, gas) = builder(ME);
    let o = b.object(owned(&sref));
    let to = b.pure(&OTHER);
    b.transfer_objects(vec![o], to);
    let tx = b.try_build().unwrap();
    let r = review(&tx, &[&gas]);
    assert_unidentified(&r);
    assert!(text(&r).contains("[unverified]"));
    assert!(!text(&r).contains("contract semantics"), "no contract is called");
    // The same transaction with the object supplied: identified.
    let r = review(&tx, &[&gas, &secret]);
    assert_eq!(r.coverage, Coverage::Full);
    assert_eq!(r.badges, vec![Badge::RecipientNotSelf]);
    assert!(text(&r).contains("1,000,000 USDC"), "{}", text(&r));

    // A piece split off it.
    let (mut b, gas) = builder(ME);
    let o = b.object(owned(&sref));
    let amt = b.pure(&5u64);
    let parts = b.split_coins(o, vec![amt]);
    let to = b.pure(&OTHER);
    b.transfer_objects(parts, to);
    assert_unidentified(&review(&b.try_build().unwrap(), &[&gas]));

    // Merged into a known coin first.
    let (known, kref) = coin(id(0xb2), usdc(), 1_000_000, ME);
    let (mut b, gas) = builder(ME);
    let k = b.object(owned(&kref));
    let o = b.object(owned(&sref));
    b.merge_coins(k, vec![o]);
    let to = b.pure(&OTHER);
    b.transfer_objects(vec![k], to);
    let tx = b.try_build().unwrap();
    assert_unidentified(&review(&tx, &[&gas, &known]));
    let r = review(&tx, &[&gas, &known, &secret]);
    assert_eq!(r.coverage, Coverage::Full);
    assert!(!r.badges.contains(&Badge::UnidentifiedObject));
}

/// Nothing leaves: an undescribed object sent to oneself, or an undescribed
/// gas coin, is not worth a warning.
#[test]
fn unidentified_object_staying_is_not_flagged() {
    let (_, sref) = coin(id(0xb1), usdc(), 5, ME);
    let (mut b, gas) = builder(ME);
    let o = b.object(owned(&sref));
    let to = b.pure(&ME);
    b.transfer_objects(vec![o], to);
    let r = review(&b.try_build().unwrap(), &[&gas]);
    assert!(!r.badges.contains(&Badge::UnidentifiedObject), "{}", text(&r));

    let (mut b, _) = builder(ME);
    let amt = b.pure(&5u64);
    let g = b.gas();
    let parts = b.split_coins(g, vec![amt]);
    let to = b.pure(&OTHER);
    b.transfer_objects(parts, to);
    let r = review(&b.try_build().unwrap(), &[]);
    assert_eq!(r.badges, vec![Badge::RecipientNotSelf]);
    assert_eq!(r.coverage, Coverage::Full);
}

#[test]
fn sui_to_the_zero_address_warns() {
    let (mut b, gas) = builder(ME);
    let amt = b.pure(&1_000_000_000u64);
    let g = b.gas();
    let parts = b.split_coins(g, vec![amt]);
    let to = b.pure(&Address::ZERO);
    b.transfer_objects(parts, to);
    let r = review(&b.try_build().unwrap(), &[&gas]);
    assert!(r.badges.contains(&Badge::ZeroAddress), "{:?}", r.badges);
    assert!(r.badges.contains(&Badge::RecipientNotSelf));
    assert!(typed_yes(&r));
}

#[test]
fn high_gas_budget_warns() {
    let with = |budget: u64, sponsor: Option<Address>| {
        let (mut b, gas) = builder(ME);
        b.set_gas_budget(budget);
        if let Some(s) = sponsor {
            b.set_sponsor(s);
        }
        let amt = b.pure(&5u64);
        let g = b.gas();
        let parts = b.split_coins(g, vec![amt]);
        let to = b.pure(&ME);
        b.transfer_objects(parts, to);
        review(&b.try_build().unwrap(), &[&gas])
    };
    let high = |r: &Review| r.badges.iter().any(|b| matches!(b, Badge::HighFee(_)));
    let r = with(1_000_000_001, None);
    assert!(high(&r) && typed_yes(&r), "{}", text(&r));
    assert!(high(&with(50_000_000_000, None)));
    // At the limit, and at the budgets wallets really use: a plain yes/no.
    for budget in [1_000_000_000, 100_000_000, 10_000_000] {
        let r = with(budget, None);
        assert!(r.badges.is_empty() && !typed_yes(&r), "{} {:?}", budget, r.badges);
    }
    // Someone else's money; but not if the sponsor is on this device.
    assert!(!high(&with(50_000_000_000, Some(OTHER))));
    assert!(high(&with(50_000_000_000, Some(ME2))));
}
