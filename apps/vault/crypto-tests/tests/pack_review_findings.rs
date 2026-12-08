//! Regression tests for the 2026-12 review of Sui clear signing and display
//! packs (findings 1-8, 11). Transactions are built with the Sui transaction
//! builder and reviewed by the real analyzer; packs are built and installed
//! by the real pack code.

use sui_sdk_types::{
    Address, Digest, Identifier, MoveStruct, Object, ObjectData, ObjectReference, Owner, StructTag, Transaction,
    TypeTag,
};
use sui_transaction_builder::{Function, ObjectInput, TransactionBuilder};
use vault_crypto_tests::crypto::clear::pack::{
    self, Binding, Entry, EntryBody, FieldFmt, Format, PackError, PackHeader, PackSet, ParamType, Provenance,
    RefKind, Role, TrustedSigner,
};
use vault_crypto_tests::crypto::clear::policy::{confirmation, BlindSign, Confirm};
use vault_crypto_tests::crypto::clear::sui_ptb::{review_sui_tx, SuiContext};
use vault_crypto_tests::crypto::clear::{self, Badge, Coverage, Review};

const ME: Address = Address::new([0x11; 32]);
const OTHER: Address = Address::new([0x77; 32]);
const NOW: u64 = 1_796_083_200;
const PKG: Address = Address::new([0x55; 32]);
const SUI_1000: u64 = 1_000_000_000_000;

fn sui() -> TypeTag { TypeTag::Struct(Box::new(StructTag::sui())) }

fn id(b: u8) -> Address { Address::new([b; 32]) }

fn object(object_id: Address, tag: StructTag, extra: &[u8], owner: Address) -> (Object, ObjectReference) {
    let mut contents = object_id.inner().to_vec();
    contents.extend_from_slice(extra);
    let ms = MoveStruct::new(tag, true, 7, contents).unwrap();
    let obj = Object::new(ObjectData::Struct(ms), Owner::Address(owner), Digest::new([3; 32]), 1000);
    let r = ObjectReference::new(object_id, 7, obj.digest());
    (obj, r)
}

fn coin(object_id: Address, balance: u64) -> (Object, ObjectReference) {
    object(object_id, StructTag::coin(sui()), &balance.to_le_bytes(), ME)
}

fn owned(r: &ObjectReference) -> ObjectInput { ObjectInput::owned(*r.object_id(), r.version(), *r.digest()) }

fn builder() -> (TransactionBuilder, Object) {
    let (gas, gref) = coin(id(0xa0), 2_000_000_000);
    let mut b = TransactionBuilder::new();
    b.set_sender(ME);
    b.add_gas_objects(vec![owned(&gref)]);
    b.set_gas_budget(10_000_000);
    b.set_gas_price(1000);
    (b, gas)
}

fn review(tx: &Transaction, objects: &[&Object], packs: &PackSet) -> Review {
    let bytes = bcs::to_bytes(tx).unwrap();
    let objs: Vec<Vec<u8>> = objects.iter().map(|o| bcs::to_bytes(o).unwrap()).collect();
    let addrs = vec![ME];
    let ctx = SuiContext { own_addresses: &addrs, own_btc: &[], packs, now: Some(NOW), hashi_deposits: &[], own_pq: &[] };
    review_sui_tx(&bytes, &objs, &ctx).unwrap()
}

/// The "Summary" section, lines joined with spaces.
fn summary(r: &Review) -> String {
    let t = clear::render(r);
    let s = t.split("Summary").nth(1).unwrap_or("");
    s.split("Gas budget").next().unwrap_or("").replace('\n', " ")
}

fn signer() -> TrustedSigner { TrustedSigner { name: "TEST KEY".into(), key: pack::test_signer_key(), user: false } }

fn header(series: u32, seq: u64, issued_at: u64) -> PackHeader {
    PackHeader {
        magic: pack::MAGIC,
        format: pack::FORMAT,
        series,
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

fn prov() -> Provenance { Provenance { source_hash: [0; 32], reviewers: vec![] } }

fn name_entry(addr: [u8; 32], name: &str) -> Entry {
    Entry {
        binding: Binding::SuiName { address: addr },
        protocol: "P".into(),
        body: EntryBody::Name { name: name.into() },
        expires_at: None,
        flags: 0,
        provenance: prov(),
    }
}

fn call_entry(params: Vec<ParamType>, returns: Vec<ParamType>, fields: Vec<FieldFmt>) -> Entry {
    Entry {
        binding: Binding::SuiCall { package: PKG.into_inner(), module: "m".into(), function: "f".into() },
        protocol: "Proto".into(),
        body: EntryBody::Call { intent: "Deposit".into(), type_args: 0, params, returns, fields, note: "".into() },
        expires_at: None,
        flags: 0,
        provenance: prov(),
    }
}

fn install(set: &mut PackSet, b: &pack::PackBundle) -> pack::InstallPlan {
    let v = pack::verify_bundle(b, &[signer()], Some(NOW)).unwrap();
    let (plan, ch) = set.plan(&v).unwrap();
    set.apply(ch);
    plan
}

fn with_entries(entries: Vec<Entry>) -> PackSet {
    let mut set = PackSet::default();
    install(&mut set, &pack::build_bundle(header(1, 1, NOW), entries, &pack::TEST_SIGNER_SEED));
    set
}

fn f() -> Function { Function::new(PKG, Identifier::from_static("m"), Identifier::from_static("f")) }

fn sui_coin_param(by: RefKind) -> ParamType {
    ParamType::MoveStruct { type_tag: "0x2::coin::Coin<0x2::sui::SUI>".into(), by }
}

fn amount_field() -> FieldFmt { FieldFmt { param: 0, label: "Amount".into(), format: Format::CoinAmount, role: Role::Amount } }

// --- 1: already-counted credit and merges ------------------------------------

#[test]
fn merging_into_a_withdrawal_coin_still_counts_the_merged_funds() {
    // 1 MIST from the address balance, then a verified 1000 SUI coin merged
    // into it and the result sent away: 1000.000000001 SUI leaves.
    let (mut b, gas) = builder();
    let (big, bref) = coin(id(0xc1), SUI_1000);
    let w = b.funds_withdrawal_coin(sui(), 1);
    let o = b.object(owned(&bref));
    b.merge_coins(w, vec![o]);
    let to = b.pure(&OTHER);
    b.transfer_objects(vec![w], to);
    let r = review(&b.try_build().unwrap(), &[&gas, &big], &PackSet::default());
    let s = summary(&r);
    assert!(s.contains("1,000.000000001 SUI"), "{}", s);
    assert!(!s.contains(">="), "exact: {}", s);
}

#[test]
fn merged_withdrawal_coin_into_a_pack_call_counts_everything() {
    let set = with_entries(vec![call_entry(vec![sui_coin_param(RefKind::Value)], vec![], vec![amount_field()])]);
    let (mut b, gas) = builder();
    let (big, bref) = coin(id(0xc1), SUI_1000);
    let w = b.funds_withdrawal_coin(sui(), 1);
    let o = b.object(owned(&bref));
    b.merge_coins(w, vec![o]);
    b.move_call(f(), vec![w]);
    let r = review(&b.try_build().unwrap(), &[&gas, &big], &set);
    assert_eq!(r.coverage, Coverage::Full);
    let s = summary(&r);
    assert!(s.contains("1,000.000000001 SUI"), "{}", s);
}

#[test]
fn splitting_a_credited_coin_shares_the_credit_out() {
    // 5 SUI withdrawn + 1000 SUI merged in, then 3 SUI split off; both parts
    // go to someone else. Exactly 1005 SUI leaves (no double counting of the
    // withdrawal, nothing hidden).
    let (mut b, gas) = builder();
    let (big, bref) = coin(id(0xc1), SUI_1000);
    let w = b.funds_withdrawal_coin(sui(), 5_000_000_000);
    let o = b.object(owned(&bref));
    b.merge_coins(w, vec![o]);
    let three = b.pure(&3_000_000_000u64);
    let parts = b.split_coins(w, vec![three]);
    let to = b.pure(&OTHER);
    b.transfer_objects(vec![parts[0], w], to);
    let r = review(&b.try_build().unwrap(), &[&gas, &big], &PackSet::default());
    let s = summary(&r);
    assert!(s.contains("1,005 SUI"), "{}", s);

    // Withdrawal alone, split and sent in two parts: 5 SUI, not 10.
    let (mut b, gas) = builder();
    let w = b.funds_withdrawal_coin(sui(), 5_000_000_000);
    let three = b.pure(&3_000_000_000u64);
    let parts = b.split_coins(w, vec![three]);
    let to = b.pure(&OTHER);
    b.transfer_objects(vec![parts[0], w], to);
    let r = review(&b.try_build().unwrap(), &[&gas], &PackSet::default());
    let s = summary(&r);
    assert!(s.contains(" 5 SUI"), "{}", s);
    assert!(!s.contains("10 SUI"), "{}", s);
}

// --- 2: shared / party inputs by value ---------------------------------------

#[test]
fn transferring_a_shared_input_is_generic_and_listed() {
    let (mut b, gas) = builder();
    let s = b.object(ObjectInput::shared(id(0xd1), 5, true));
    let to = b.pure(&OTHER);
    b.transfer_objects(vec![s], to);
    let r = review(&b.try_build().unwrap(), &[&gas], &PackSet::default());
    assert_eq!(r.coverage, Coverage::Generic);
    let sm = summary(&r);
    assert!(sm.contains("Objects leaving") && sm.contains("shared/party object"), "{}", sm);
    assert!(!sm.contains("Nothing leaves"), "{}", sm);
    assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));
}

#[test]
fn shared_input_where_a_pack_declares_a_coin_is_a_mismatch() {
    let set = with_entries(vec![call_entry(vec![sui_coin_param(RefKind::Value)], vec![], vec![amount_field()])]);
    let (mut b, gas) = builder();
    let s = b.object(ObjectInput::shared(id(0xd1), 5, true));
    b.move_call(f(), vec![s]);
    let r = review(&b.try_build().unwrap(), &[&gas], &set);
    assert!(r.badges.contains(&Badge::PackMismatch), "{:?}", r.badges);
    assert_eq!(r.coverage, Coverage::Generic);
    assert_eq!(confirmation(&r, BlindSign::Off), Confirm::Typed("yes"));
}

#[test]
fn shared_input_a_pack_consumes_by_value_is_listed_as_leaving() {
    let p = ParamType::MoveStruct { type_tag: format!("{}::m::Position", PKG), by: RefKind::Value };
    let set = with_entries(vec![call_entry(vec![p], vec![], vec![])]);
    let (mut b, gas) = builder();
    let s = b.object(ObjectInput::shared(id(0xd1), 5, true));
    b.move_call(f(), vec![s]);
    let r = review(&b.try_build().unwrap(), &[&gas], &set);
    assert_eq!(r.coverage, Coverage::Full);
    let sm = summary(&r);
    assert!(sm.contains("shared/party object"), "{}", sm);
}

// --- 3, 4: install replaces a series; no rollback across series -------------

#[test]
fn a_bundle_missing_entries_is_refused() {
    let seed = pack::TEST_SIGNER_SEED;
    let mut set = PackSet::default();
    install(&mut set, &pack::build_bundle(header(1, 1, NOW - 86_400), vec![name_entry([1; 32], "BAD"), name_entry([2; 32], "B")], &seed));
    // seq 2 corrects entry 1; the host strips that entry from the bundle.
    let mut b2 = pack::build_bundle(header(1, 2, NOW), vec![name_entry([1; 32], "GOOD"), name_entry([2; 32], "B")], &seed);
    b2.entries.remove(0);
    assert!(matches!(pack::verify_bundle(&b2, &[signer()], Some(NOW)), Err(PackError::Malformed(_))));
    // The same entry twice (same index) does not make up the count either.
    let mut b3 = pack::build_bundle(header(1, 2, NOW), vec![name_entry([1; 32], "GOOD"), name_entry([2; 32], "B")], &seed);
    b3.entries[0] = b3.entries[1].clone();
    assert!(pack::verify_bundle(&b3, &[signer()], Some(NOW)).is_err());
}

#[test]
fn an_install_replaces_the_whole_series() {
    let seed = pack::TEST_SIGNER_SEED;
    let mut set = PackSet::default();
    install(&mut set, &pack::build_bundle(header(1, 1, NOW - 86_400), vec![name_entry([1; 32], "BAD"), name_entry([2; 32], "B")], &seed));
    // Another series of the same signer is left alone.
    install(&mut set, &pack::build_bundle(header(2, 1, NOW - 86_400), vec![name_entry([3; 32], "C")], &seed));
    // seq 2 of series 1 drops entry 1 (signed that way): it is removed.
    let p = install(&mut set, &pack::build_bundle(header(1, 2, NOW), vec![name_entry([2; 32], "B")], &seed));
    assert_eq!(p.removed, 1);
    assert!(set.entries.get(&pack::binding_id(&Binding::SuiName { address: [1; 32] })).is_none());
    assert!(set.entries.get(&pack::binding_id(&Binding::SuiName { address: [3; 32] })).is_some());
    // A header-only seq (revocation) empties the series.
    let p = install(&mut set, &pack::build_bundle(header(1, 3, NOW), vec![], &seed));
    assert_eq!(p.removed, 1);
    assert_eq!(set.entries.len(), 1);
    // issued_at may not go backwards within a series.
    let back = pack::build_bundle(header(1, 4, NOW - 10), vec![], &seed);
    let v = pack::verify_bundle(&back, &[signer()], Some(NOW)).unwrap();
    assert_eq!(set.plan(&v).unwrap_err(), PackError::Rollback);
}

#[test]
fn an_older_pack_from_another_series_does_not_replace_a_newer_entry() {
    let seed = pack::TEST_SIGNER_SEED;
    let mut set = PackSet::default();
    install(&mut set, &pack::build_bundle(header(1, 5, NOW), vec![name_entry([1; 32], "GOOD")], &seed));
    let p = install(&mut set, &pack::build_bundle(header(9, 1, NOW - 30 * 86_400), vec![name_entry([1; 32], "BAD")], &seed));
    assert_eq!((p.added, p.replaced), (0, 0));
    let e = set.entries.get(&pack::binding_id(&Binding::SuiName { address: [1; 32] })).unwrap();
    assert_eq!(e.entry.body, EntryBody::Name { name: "GOOD".into() });
    assert_eq!((e.series, e.seq), (1, 5));
    // A newer pack from another series still replaces it.
    install(&mut set, &pack::build_bundle(header(9, 2, NOW + 10), vec![name_entry([1; 32], "NEWER")], &seed));
    let e = set.entries.get(&pack::binding_id(&Binding::SuiName { address: [1; 32] })).unwrap();
    assert_eq!(e.entry.body, EntryBody::Name { name: "NEWER".into() });
}

// --- 5: pack param kinds against known values --------------------------------

#[test]
fn a_coin_in_a_param_the_pack_does_not_declare_as_moving_value_is_a_mismatch() {
    let receipt = format!("{}::m::Receipt", PKG);
    let key = format!("{}::m::Key", PKG);
    for (label, p, rets) in [
        ("Imm coin", sui_coin_param(RefKind::Imm), vec![]),
        ("non-coin type by value", ParamType::MoveStruct { type_tag: receipt.clone(), by: RefKind::Value }, vec![]),
        ("non-coin type by ref", ParamType::MoveStruct { type_tag: receipt.clone(), by: RefKind::Imm }, vec![]),
        (
            "Returned non-coin",
            ParamType::MoveStruct { type_tag: key.clone(), by: RefKind::Returned },
            vec![ParamType::MoveStruct { type_tag: key.clone(), by: RefKind::Value }],
        ),
    ] {
        let set = with_entries(vec![call_entry(vec![p], rets.clone(), vec![])]);
        let (mut b, gas) = builder();
        let (big, bref) = coin(id(0xc1), SUI_1000);
        let o = b.object(owned(&bref));
        let res = b.move_call(f(), vec![o]);
        if !rets.is_empty() {
            let me = b.pure(&ME);
            b.transfer_objects(vec![res], me);
        }
        let r = review(&b.try_build().unwrap(), &[&gas, &big], &set);
        assert!(r.badges.contains(&Badge::PackMismatch), "{}: {:?}", label, r.badges);
        assert_eq!(r.coverage, Coverage::Generic, "{}", label);
        let s = summary(&r);
        assert!(!s.contains("Nothing leaves"), "{}: {}", label, s);
        assert!(s.contains("1,000 SUI"), "{}: {}", label, s);
    }
}

#[test]
fn a_verified_object_of_another_type_is_a_mismatch() {
    let receipt = StructTag::new(PKG, Identifier::from_static("m"), Identifier::from_static("Receipt"), vec![]);
    let (obj, oref) = object(id(0xe1), receipt.clone(), &[], ME);
    for (tag, by, fits) in [
        (format!("{}::m::Receipt", PKG), RefKind::Imm, true),
        (format!("{}::m::Other", PKG), RefKind::Imm, false),
        (format!("{}::m::Other", PKG), RefKind::Value, false),
    ] {
        let set = with_entries(vec![call_entry(vec![ParamType::MoveStruct { type_tag: tag.clone(), by }], vec![], vec![])]);
        let (mut b, gas) = builder();
        let o = b.object(owned(&oref));
        b.move_call(f(), vec![o]);
        let r = review(&b.try_build().unwrap(), &[&gas, &obj], &set);
        assert_eq!(!r.badges.contains(&Badge::PackMismatch), fits, "{} {:?}: {:?}", tag, by, r.badges);
    }
    // A coin declared as a coin and taken by value or &mut still matches.
    for by in [RefKind::Value, RefKind::Mut] {
        let fields = if by == RefKind::Value { vec![amount_field()] } else { vec![] };
        let set = with_entries(vec![call_entry(vec![sui_coin_param(by)], vec![], fields)]);
        let (mut b, gas) = builder();
        let (big, bref) = coin(id(0xc1), SUI_1000);
        let o = b.object(owned(&bref));
        b.move_call(f(), vec![o]);
        let r = review(&b.try_build().unwrap(), &[&gas, &big], &set);
        assert_eq!(r.coverage, Coverage::Full, "{:?}: {:?}", by, r.badges);
    }
}

// --- 6, 7: validation ----------------------------------------------------------

#[test]
fn recipient_fields_need_an_address_format() {
    let field = |format| FieldFmt { param: 0, label: "To".into(), format, role: Role::Recipient };
    let ok = call_entry(vec![ParamType::MoveAddress], vec![], vec![field(Format::Address)]);
    assert!(pack::validate_entry(&ok).is_ok());
    let raw = call_entry(vec![ParamType::MoveAddress], vec![], vec![field(Format::Raw)]);
    assert!(pack::validate_entry(&raw).is_err());
    let oid = call_entry(vec![ParamType::MoveAddress], vec![], vec![field(Format::ObjectId)]);
    assert!(pack::validate_entry(&oid).is_err());
    let btc = call_entry(
        vec![ParamType::MoveVector(Box::new(ParamType::MoveU8))],
        vec![],
        vec![field(Format::BtcWitnessProgram { network: 0 })],
    );
    assert!(pack::validate_entry(&btc).is_ok());
}

#[test]
fn pack_symbols_cannot_imitate_built_in_ones() {
    let token = |symbol: &str| Entry {
        binding: Binding::SuiCoin { coin_type: format!("{}::fake::FAKE", id(0x99)) },
        protocol: "P".into(),
        body: EntryBody::Token { symbol: symbol.into(), decimals: 6, name: "x".into() },
        expires_at: None,
        flags: 0,
        provenance: prov(),
    };
    assert!(pack::validate_entry(&token("fUSDC")).is_ok());
    assert!(pack::validate_entry(&token("USDC ")).is_err(), "trailing space");
    assert!(pack::validate_entry(&token(" USDC")).is_err());
    assert!(pack::validate_entry(&token("US DC")).is_err());
    for s in ["SUl", "Sui", "usdc", "SU1", "DEEP", "dEEp", "WETH", "afSUI"] {
        assert_eq!(pack::validate_entry(&token(s)), Err(PackError::BuiltinCollision), "{}", s);
    }
    assert_eq!(pack::validate_entry(&token("USDC")), Err(PackError::BuiltinCollision));
    // The same rule for Units symbols.
    let units = |symbol: &str| {
        call_entry(
            vec![ParamType::MoveU64],
            vec![],
            vec![FieldFmt { param: 0, label: "A".into(), format: Format::Units { decimals: 8, symbol: symbol.into() }, role: Role::Info }],
        )
    };
    assert!(pack::validate_entry(&units("BTC")).is_ok());
    assert!(pack::validate_entry(&units("SUl")).is_err());
    assert!(pack::validate_entry(&units("USDC ")).is_err());
}

// --- 8: clock floor ------------------------------------------------------------

#[test]
fn clock_floor_keeps_time_from_going_back() {
    assert_eq!(pack::effective_now(Some(NOW - 100 * 86_400), NOW), Some(NOW));
    assert_eq!(pack::effective_now(Some(NOW + 5), NOW), Some(NOW + 5));
    assert_eq!(pack::effective_now(None, NOW), None, "an unset clock stays unknown");
    assert_eq!(pack::effective_now(Some(NOW), 0), Some(NOW));
}

// --- 11: nesting depth before the signature check ------------------------------

#[test]
fn deeply_nested_types_are_refused_while_decoding() {
    let nest = |n: usize| (0..n).fold(ParamType::MoveU8, |t, _| ParamType::MoveVector(Box::new(t)));
    let bundle = |t: ParamType| pack::build_bundle(header(1, 1, NOW), vec![call_entry(vec![t], vec![], vec![])], &pack::TEST_SIGNER_SEED);
    // The deepest type validation allows decodes and installs.
    let ok = bcs::to_bytes(&bundle(nest(pack::MAX_TYPE_DEPTH))).unwrap();
    let b = pack::decode_bundle(&ok).unwrap();
    assert!(pack::verify_bundle(&b, &[signer()], Some(NOW)).is_ok());
    // Hostile nesting fails in the decoder, before any recursion depth that
    // matters on the device.
    for n in [pack::DECODE_DEPTH, 64, 400] {
        let deep = bcs::to_bytes(&bundle(nest(n))).unwrap();
        assert!(matches!(pack::decode_bundle(&deep), Err(PackError::Malformed(_))), "depth {}", n);
    }
}
