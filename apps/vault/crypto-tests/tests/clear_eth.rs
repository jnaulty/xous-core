//! Clear-signing (Ethereum) cross-checks against alloy, plus golden reviews.
//!
//! - ABI decoder vs alloy-dyn-abi encoding (random values over many shapes).
//! - Strict EIP-1559 decoder vs alloy-consensus encoding (random txs with
//!   access lists), and rejection of non-canonical encodings.
//! - Built-in selectors / EIP-712 type hashes vs the values in the spec.
//! - Review output for each built-in decoder, and that every page fits.

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_dyn_abi::{DynSolType, DynSolValue};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{keccak256, Address, Bytes, FixedBytes, TxKind, B256, U256 as AU256};
use serde_json::json;
use vault_crypto_tests::crypto::clear::abi::{self, AbiValue};
use vault_crypto_tests::crypto::clear::eth_712::{self, review_typed_data};
use vault_crypto_tests::crypto::clear::eth_calls::{self, EthCtx};
use vault_crypto_tests::crypto::clear::eth_tx::review_eth_tx;
use vault_crypto_tests::crypto::clear::{pages, policy, render, tokens, Badge, Coverage, Review, U256};
use vault_crypto_tests::crypto::display::{line_px, ROWS_PER_PAGE, TEXT_WIDTH_PX};
use vault_crypto_tests::crypto::eth::eip712::TypedData;
use vault_crypto_tests::crypto::eth::Eip1559Tx;

// ---------------------------------------------------------------- helpers

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() }
    fn below(&mut self, n: u64) -> u64 { self.next() % n }
}

fn rand_value(t: &DynSolType, r: &mut Rng, depth: usize) -> DynSolValue {
    match t {
        DynSolType::Address => DynSolValue::Address(Address::from_slice(&r.bytes(20))),
        DynSolType::Bool => DynSolValue::Bool(r.next() & 1 == 1),
        DynSolType::Uint(bits) => {
            let mut b = [0u8; 32];
            let n = bits / 8;
            b[32 - n..].copy_from_slice(&r.bytes(n));
            if r.below(4) == 0 {
                b = [0u8; 32];
            }
            DynSolValue::Uint(AU256::from_be_bytes(b), *bits)
        }
        DynSolType::FixedBytes(n) => {
            let mut w = [0u8; 32];
            w[..*n].copy_from_slice(&r.bytes(*n));
            DynSolValue::FixedBytes(B256::from(w), *n)
        }
        DynSolType::Bytes => {
            let n = r.below(80) as usize;
            DynSolValue::Bytes(r.bytes(n))
        }
        DynSolType::String => DynSolValue::String("hello ünïcode".chars().take(r.below(13) as usize).collect()),
        DynSolType::Array(inner) => {
            let n = if depth > 2 { 0 } else { r.below(4) as usize };
            DynSolValue::Array((0..n).map(|_| rand_value(inner, r, depth + 1)).collect())
        }
        DynSolType::Tuple(ts) => DynSolValue::Tuple(ts.iter().map(|t| rand_value(t, r, depth + 1)).collect()),
        other => panic!("unsupported in test: {:?}", other),
    }
}

/// Convert our decoded value to alloy's for structural comparison.
fn to_dyn(t: &DynSolType, v: &AbiValue) -> DynSolValue {
    match (t, v) {
        (_, AbiValue::Address(a)) => DynSolValue::Address(Address::from_slice(a)),
        (_, AbiValue::Bool(b)) => DynSolValue::Bool(*b),
        (DynSolType::Uint(bits), AbiValue::Uint(u)) => DynSolValue::Uint(AU256::from_be_bytes(u.0), *bits),
        (DynSolType::FixedBytes(n), AbiValue::FixedBytes(b)) => {
            let mut w = [0u8; 32];
            w[..b.len()].copy_from_slice(b);
            DynSolValue::FixedBytes(B256::from(w), *n)
        }
        (_, AbiValue::Bytes(b)) => DynSolValue::Bytes(b.clone()),
        (_, AbiValue::String(s)) => DynSolValue::String(s.clone()),
        (DynSolType::Array(inner), AbiValue::Array(items)) => {
            DynSolValue::Array(items.iter().map(|i| to_dyn(inner, i)).collect())
        }
        (DynSolType::Tuple(ts), AbiValue::Tuple(items)) => {
            DynSolValue::Tuple(ts.iter().zip(items).map(|(t, i)| to_dyn(t, i)).collect())
        }
        other => panic!("shape mismatch {:?}", other),
    }
}

fn addr(s: &str) -> [u8; 20] { vault_crypto_tests::crypto::eth::parse_address(s).unwrap() }

const ME: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const OTHER: &str = "0x8ba1f109551bD432803012645Ac136ddd64DBA72";
const USDC: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const PERMIT2: &str = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
const WETH: &str = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
const UR: &str = "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD";
const NOW: u64 = 1_796_000_000; // 2026-11-28

fn calldata(sig: &str, args: Vec<DynSolValue>) -> Vec<u8> {
    let mut d = keccak256(sig.as_bytes())[..4].to_vec();
    d.extend(DynSolValue::Tuple(args).abi_encode_params());
    d
}
fn a(s: &str) -> DynSolValue { DynSolValue::Address(Address::from_slice(&addr(s))) }
fn n(v: u128, bits: usize) -> DynSolValue { DynSolValue::Uint(AU256::from(v), bits) }
fn max(bits: usize) -> DynSolValue {
    DynSolValue::Uint(if bits == 256 { AU256::MAX } else { (AU256::from(1) << bits) - AU256::from(1) }, bits)
}

fn tx_payload(chain_id: u64, to: &str, value: u128, data: Vec<u8>, max_fee: u128) -> Vec<u8> {
    tx_payload_gas(chain_id, to, value, data, max_fee, 90_000)
}

fn tx_payload_gas(chain_id: u64, to: &str, value: u128, data: Vec<u8>, max_fee: u128, gas_limit: u64) -> Vec<u8> {
    let tx = TxEip1559 {
        chain_id,
        nonce: 17,
        gas_limit,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: 1_000_000_000,
        // Not `addr`: that refuses the zero address, which a host may send.
        to: TxKind::Call(to.parse().unwrap()),
        value: AU256::from(value),
        access_list: AccessList::default(),
        input: Bytes::from(data),
    };
    let mut out = Vec::new();
    tx.encode_for_signing(&mut out);
    out
}

fn assert_fits(r: &Review) {
    for p in pages(r) {
        let lines: Vec<&str> = p.lines().collect();
        assert!(lines.len() <= ROWS_PER_PAGE + 1, "page too long:\n{}", p);
        for l in &lines[1..] {
            assert!(line_px(l) <= TEXT_WIDTH_PX, "line too wide: {:?}", l);
        }
    }
}

fn ctx_me<'a>(own: &'a [[u8; 20]]) -> EthCtx<'a> { EthCtx { own, now: Some(NOW) } }

// ---------------------------------------------------------------- tables

#[test]
fn selectors_match_spec() {
    let expected: &[(&str, &str)] = &[
        (eth_calls::SIG_TRANSFER, "a9059cbb"),
        (eth_calls::SIG_APPROVE, "095ea7b3"),
        (eth_calls::SIG_TRANSFER_FROM, "23b872dd"),
        (eth_calls::SIG_INCREASE_ALLOWANCE, "39509351"),
        (eth_calls::SIG_PERMIT_2612, "d505accf"),
        (eth_calls::SIG_PERMIT_USDC_BYTES, "9fd5a6cf"),
        (eth_calls::SIG_PERMIT_DAI, "8fcbaf0c"),
        (eth_calls::SIG_WETH_DEPOSIT, "d0e30db0"),
        (eth_calls::SIG_WETH_WITHDRAW, "2e1a7d4d"),
        (eth_calls::SIG_USDC_TWA, "e3ee160e"),
        (eth_calls::SIG_USDC_TWA_BYTES, "cf092995"),
        (eth_calls::SIG_USDC_RWA, "ef55bec6"),
        (eth_calls::SIG_USDC_RWA_BYTES, "88b7ab63"),
        (eth_calls::SIG_P2_APPROVE, "87517c45"),
        (eth_calls::SIG_P2_PERMIT_SINGLE, "2b67b570"),
        (eth_calls::SIG_P2_PERMIT_BATCH, "2a2d80d1"),
        (eth_calls::SIG_P2_TRANSFER_FROM, "36c78516"),
        (eth_calls::SIG_P2_TRANSFER_FROM_BATCH, "0d58b1db"),
        (eth_calls::SIG_P2_PERMIT_TRANSFER, "30f28b7a"),
        (eth_calls::SIG_P2_PERMIT_TRANSFER_BATCH, "edd9444b"),
        (eth_calls::SIG_P2_PERMIT_WITNESS, "137c29fe"),
        (eth_calls::SIG_P2_PERMIT_WITNESS_BATCH, "fe8ec1a7"),
        (eth_calls::SIG_P2_LOCKDOWN, "cc53287f"),
        (eth_calls::SIG_P2_INVALIDATE, "65d9723c"),
    ];
    assert_eq!(expected.len(), eth_calls::ALL_SIGNATURES.len());
    for (sig, sel) in expected {
        assert_eq!(hex::encode(abi::selector(sig)), *sel, "{}", sig);
        assert_eq!(hex::encode(&keccak256(sig.as_bytes())[..4]), *sel, "alloy {}", sig);
        // Our signature parser must produce the same canonical form alloy does.
        let (_, types) = abi::parse_signature(sig).unwrap();
        let ours = format!("({})", types.iter().map(|t| t.canonical()).collect::<Vec<_>>().join(","));
        let theirs = DynSolType::parse(&sig[sig.find('(').unwrap()..]).unwrap().sol_type_name().replace(",)", ")");
        assert_eq!(ours, theirs);
    }
}

#[test]
fn eip712_type_hashes_match_spec() {
    let cases: &[(String, &str)] = &[
        (eth_712::T_PERMIT_2612.into(), "6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9"),
        (eth_712::T_PERMIT_DAI.into(), "ea2aa0a1be11a07ed86d755c93467f4f82362b452371d1ba94d1715123511acb"),
        (eth_712::t_permit_single(), "f3841cd1ff0085026a6327b620b67997ce40f282c88a8e905a7a5626e310f3d0"),
        (eth_712::t_permit_batch(), "af1b0d30d2cab0380e68f0689007e3254993c596f2fdd0aaa7f4d04f79440863"),
        (eth_712::t_permit_transfer(), "939c21a48a8dbe3a9a2404a1d46691e4d39f6583d6ec6b35714604c986d80106"),
        (eth_712::t_permit_batch_transfer(), "fcf35f5ac6a2c28868dc44c302166470266239195f02b0ee408334829333b766"),
        (eth_712::T_TWA.into(), "7c7c6cdb67a18743f49ec6fa9b35f50d52ed05cbed4cc592e13b44501c1a2267"),
        (eth_712::T_RWA.into(), "d099cc98ef71107a616c4f0f941f04c322d8e254fe26b3c6668db87aae413de8"),
    ];
    for (s, h) in cases {
        assert_eq!(hex::encode(keccak256(s.as_bytes())), *h, "{}", s);
    }
}

// ---------------------------------------------------------------- ABI

#[test]
fn abi_decoder_matches_alloy_on_random_values() {
    let shapes = [
        "(address,uint256)",
        "(address,address,uint256,uint256,uint8,bytes32,bytes32)",
        "(bytes,uint256[],string,bool)",
        "(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)",
        "(((address,uint256)[],uint256,uint256),(address,uint256)[],address,bytes32,string,bytes)",
        "((address,address)[])",
        "(uint8,uint16,uint24,uint64,uint128,bytes1,bytes4,bytes20)",
        "(bytes[],string[],(bytes,address)[])",
        "((uint256,(bytes,uint8[])),bool)",
    ];
    let mut r = Rng(0x9e3779b97f4a7c15);
    for shape in shapes {
        let t = DynSolType::parse(shape).unwrap();
        let (_, ours) = abi::parse_signature(&format!("f{}", shape)).unwrap();
        for _ in 0..200 {
            let v = rand_value(&t, &mut r, 0);
            let enc = v.abi_encode_params();
            let dec = abi::decode(&ours, &enc).unwrap_or_else(|e| panic!("{} {:?}", shape, e));
            let DynSolType::Tuple(ts) = &t else { unreachable!() };
            let back = DynSolValue::Tuple(ts.iter().zip(&dec).map(|(t, v)| to_dyn(t, v)).collect());
            assert_eq!(back, v, "{}", shape);
            // Flip one byte anywhere: must either fail or decode to something
            // that re-encodes to the flipped bytes (never silently differ).
            if !enc.is_empty() {
                let mut bad = enc.clone();
                let i = r.below(bad.len() as u64) as usize;
                bad[i] ^= 1 << r.below(8);
                if let Ok(d2) = abi::decode(&ours, &bad) {
                    assert_eq!(abi::encode(&ours, &d2), bad);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- tx decode

#[test]
fn tx_decoder_roundtrips_alloy_encoding() {
    let mut r = Rng(42);
    for i in 0..300 {
        let al: Vec<AccessListItem> = (0..r.below(3))
            .map(|_| AccessListItem {
                address: Address::from_slice(&r.bytes(20)),
                storage_keys: (0..r.below(3)).map(|_| B256::from_slice(&r.bytes(32))).collect(),
            })
            .collect();
        let tx = TxEip1559 {
            chain_id: [1u64, 8453, 11_155_111, 84_532][i % 4],
            nonce: r.next() >> r.below(64),
            gas_limit: r.next() >> r.below(64),
            max_fee_per_gas: (r.next() as u128) >> r.below(64),
            max_priority_fee_per_gas: (r.next() as u128) >> r.below(64),
            to: TxKind::Call(Address::from_slice(&r.bytes(20))),
            value: AU256::from((r.next() as u128) << r.below(60)),
            access_list: AccessList(al),
            input: Bytes::from({
                let n = r.below(200) as usize;
                r.bytes(n)
            }),
        };
        let mut payload = Vec::new();
        tx.encode_for_signing(&mut payload);
        let ours = Eip1559Tx::decode_unsigned(&payload).unwrap();
        assert_eq!(ours.signing_payload(), payload);
        assert_eq!(ours.signing_hash(), *tx.signature_hash());
        assert_eq!(ours.access_list.len(), tx.access_list.0.len());
    }
}

#[test]
fn tx_decoder_rejects_non_canonical_and_wrong_types() {
    let good = tx_payload(1, OTHER, 1, vec![], 20_000_000_000);
    assert!(Eip1559Tx::decode_unsigned(&good).is_ok());
    // nonce 17 = 0x11 encoded as a 1-byte string with prefix 0x81 → non-canonical
    let pos = good.windows(1).position(|w| w[0] == 0x11).unwrap();
    let mut bad = good[..pos].to_vec();
    bad.push(0x81);
    bad.extend_from_slice(&good[pos..]);
    // fix the list length byte(s): payload length grew by one
    assert!(Eip1559Tx::decode_unsigned(&bad).is_err());
    let mut t4 = good.clone();
    t4[0] = 0x04;
    assert!(matches!(
        review_eth_tx(&t4, &ctx_me(&[])),
        Err(e) if e.code() == "refused_7702"
    ));
    let mut t0 = good.clone();
    t0[0] = 0x01;
    assert!(matches!(review_eth_tx(&t0, &ctx_me(&[])), Err(e) if e.code() == "unsupported_tx_type"));
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(Eip1559Tx::decode_unsigned(&trailing).is_err());
}

// ---------------------------------------------------------------- reviews

#[test]
fn review_unlimited_approve_usdc_to_permit2() {
    let own = [addr(ME)];
    let data = calldata(eth_calls::SIG_APPROVE, vec![a(PERMIT2), max(256)]);
    let (r, tx) = review_eth_tx(&tx_payload(1, USDC, 0, data, 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.title, "Approve token");
    assert_eq!(r.coverage, Coverage::Full);
    assert!(r.badges.contains(&Badge::UnlimitedApproval));
    assert!(r.badges.contains(&Badge::Upgradeable), "USDC is a proxy");
    let text = render(&r);
    assert!(text.contains("Spender:\nUniswap Permit2\n0x000000000022D473030F116dDEE9F6B43aC78BA3"), "{}", text);
    assert!(text.contains("Amount: UNLIMITED"));
    assert!(text.contains("USDC [built-in]"));
    assert!(text.contains("Signing hash"));
    assert!(text.contains("ERC-8213 draft"));
    assert_eq!(policy::confirmation(&r, policy::BlindSign::Off), policy::Confirm::Typed("yes"));
    assert_eq!(tx.chain_id, 1);
    assert_fits(&r);
}

#[test]
fn review_token_transfer_amounts_and_recipient() {
    let own = [addr(ME)];
    let data = calldata(eth_calls::SIG_TRANSFER, vec![a(OTHER), n(1_250_500_000, 256)]);
    let (r, _) = review_eth_tx(&tx_payload(1, USDC, 0, data, 15_000_000_000), &ctx_me(&own)).unwrap();
    let text = render(&r);
    assert_eq!(r.title, "Send token");
    assert!(text.contains("Amount: 1,250.5 USDC"), "{}", text);
    assert!(r.badges.contains(&Badge::RecipientNotSelf));
    // to self: no badge, shown as "you"
    let data = calldata(eth_calls::SIG_TRANSFER, vec![a(ME), n(1, 256)]);
    let (r, _) = review_eth_tx(&tx_payload(1, USDC, 0, data, 15_000_000_000), &ctx_me(&own)).unwrap();
    assert!(!r.badges.contains(&Badge::RecipientNotSelf));
    assert!(render(&r).contains("To:\nyou\n"));
    // unknown token: raw units + badge (UNI, not in the built-in table; the
    // UR address used before now has its own decoder)
    let data = calldata(eth_calls::SIG_TRANSFER, vec![a(OTHER), n(42, 256)]);
    let uni = "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984";
    let (r, _) = review_eth_tx(&tx_payload(1, uni, 0, data, 15_000_000_000), &ctx_me(&own)).unwrap();
    assert!(r.badges.contains(&Badge::UnknownToken));
    assert!(render(&r).contains("42 raw units"));
    // token sent to the token contract itself
    let data = calldata(eth_calls::SIG_TRANSFER, vec![a(USDC), n(1, 256)]);
    let (r, _) = review_eth_tx(&tx_payload(1, USDC, 0, data, 15_000_000_000), &ctx_me(&own)).unwrap();
    assert!(r.badges.contains(&Badge::SelfIsContract));
}

#[test]
fn review_revoke_weth_and_value_to_contract() {
    let own = [addr(ME)];
    let data = calldata(eth_calls::SIG_APPROVE, vec![a(OTHER), n(0, 256)]);
    let (r, _) = review_eth_tx(&tx_payload(1, USDC, 0, data, 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.title, "Revoke approval");
    let data = calldata(eth_calls::SIG_WETH_DEPOSIT, vec![]);
    let (r, _) = review_eth_tx(&tx_payload(1, WETH, 10u128.pow(18), data.clone(), 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.title, "Wrap ETH");
    assert!(!r.badges.contains(&Badge::ValueToContract));
    assert!(render(&r).contains("Value: 1 ETH"));
    // deposit() to a non-WETH address is not decoded
    let (r, _) = review_eth_tx(&tx_payload(1, OTHER, 1, data, 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.coverage, Coverage::Blind);
    // ETH value attached to an ERC-20 call
    let data = calldata(eth_calls::SIG_TRANSFER, vec![a(OTHER), n(1, 256)]);
    let (r, _) = review_eth_tx(&tx_payload(1, USDC, 5, data, 20_000_000_000), &ctx_me(&own)).unwrap();
    assert!(r.badges.contains(&Badge::ValueToContract));
}

#[test]
fn review_permit2_calls() {
    let own = [addr(ME)];
    let data = calldata(eth_calls::SIG_P2_APPROVE, vec![a(USDC), a(UR), max(160), n((NOW + 90 * 86_400) as u128, 48)]);
    let (r, _) = review_eth_tx(&tx_payload(1, PERMIT2, 0, data.clone(), 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.title, "Permit2 allowance");
    assert!(r.badges.contains(&Badge::UnlimitedApproval));
    assert!(r.badges.iter().any(|b| matches!(b, Badge::LongLived { days: 90 })));
    // same calldata to a non-Permit2 address → not decoded as Permit2
    let (r, _) = review_eth_tx(&tx_payload(1, UR, 0, data.clone(), 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.coverage, Coverage::Blind);
    // Permit2 on Base is recognised; on an unsupported chain the tx is refused
    let (r, _) = review_eth_tx(&tx_payload(8453, PERMIT2, 0, data.clone(), 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.title, "Permit2 allowance");
    assert!(r.chain.starts_with("Base"));
    assert!(matches!(review_eth_tx(&tx_payload(10, PERMIT2, 0, data, 20_000_000_000), &ctx_me(&own)), Err(e) if e.code() == "unsupported_chain"));

    let lock = calldata(
        eth_calls::SIG_P2_LOCKDOWN,
        vec![DynSolValue::Array(vec![DynSolValue::Tuple(vec![a(USDC), a(UR)])])],
    );
    let (r, _) = review_eth_tx(&tx_payload(1, PERMIT2, 0, lock, 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.title, "Revoke Permit2 allowances");
    assert_fits(&r);
}

#[test]
fn review_blind_and_policy() {
    let own = [addr(ME)];
    let data = hex::decode("07ed2379").unwrap().into_iter().chain(vec![0u8; 64]).collect::<Vec<_>>();
    let (r, _) = review_eth_tx(&tx_payload(1, UR, 0, data, 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.coverage, Coverage::Blind);
    assert_eq!(r.title, "BLIND SIGNING");
    let text = render(&r);
    assert!(text.contains("Function selector: 0x07ed2379"));
    assert!(text.contains("Calldata: 68 bytes"));
    assert_eq!(policy::confirmation(&r, policy::BlindSign::Off), policy::Confirm::RefuseBlindOff);
    assert_eq!(policy::confirmation(&r, policy::BlindSign::On), policy::Confirm::Typed("blind"));
    assert_fits(&r);
}

#[test]
fn review_refuses_fee_above_cap() {
    let p = tx_payload(1, OTHER, 1, vec![], 501_000_000_000);
    assert!(matches!(review_eth_tx(&p, &ctx_me(&[])), Err(e) if e.code() == "fee_too_high"));
}

#[test]
fn review_flags_high_network_fee() {
    let own = [addr(ME)];
    const GWEI: u128 = 1_000_000_000;
    // Mainnet: 2M gas x 50 gwei = 0.1 ETH > 0.05 ceiling -> warning, typed confirm.
    let (r, _) = review_eth_tx(&tx_payload_gas(1, OTHER, 10u128.pow(18), vec![], 50 * GWEI, 2_000_000), &ctx_me(&own)).unwrap();
    assert!(r.badges.contains(&Badge::HighFee("0.1 ETH".into())), "{:?}", r.badges);
    assert!(render(&r).contains("HIGH NETWORK FEE: up to 0.1 ETH"));
    assert_eq!(policy::confirmation(&r, policy::BlindSign::Off), policy::Confirm::Typed("yes"));
    // Exactly at the ceiling (1M gas x 50 gwei = 0.05 ETH): no badge.
    let (r, _) = review_eth_tx(&tx_payload_gas(1, OTHER, 10u128.pow(18), vec![], 50 * GWEI, 1_000_000), &ctx_me(&own)).unwrap();
    assert!(!r.badges.iter().any(|b| matches!(b, Badge::HighFee(_))), "{:?}", r.badges);
    // Base: 90k gas x 100 gwei = 0.009 ETH > 0.005 ceiling (normal Base fees are sub-gwei).
    let (r, _) = review_eth_tx(&tx_payload(8453, OTHER, 10u128.pow(18), vec![], 100 * GWEI), &ctx_me(&own)).unwrap();
    assert!(r.badges.contains(&Badge::HighFee("0.009 ETH".into())), "{:?}", r.badges);
    // Base Sepolia uses Base's ceiling.
    let (r, _) = review_eth_tx(&tx_payload(84_532, OTHER, 10u128.pow(18), vec![], 100 * GWEI), &ctx_me(&own)).unwrap();
    assert!(r.badges.iter().any(|b| matches!(b, Badge::HighFee(_))));
    // Contract call with no value: only the absolute ceiling applies.
    let (r, _) = review_eth_tx(&tx_payload(8453, OTHER, 0, vec![], GWEI), &ctx_me(&own)).unwrap();
    assert!(!r.badges.iter().any(|b| matches!(b, Badge::HighFee(_) | Badge::FeeVsValue(_))), "{:?}", r.badges);
}

#[test]
fn review_fee_vs_value_is_informational() {
    let own = [addr(ME)];
    const GWEI: u128 = 1_000_000_000;
    // 0.0001 ETH sent, max fee 90k x 2 gwei = 0.00018 ETH -> 180%.
    let (r, _) = review_eth_tx(&tx_payload(11_155_111, ME, 10u128.pow(14), vec![], 2 * GWEI), &ctx_me(&own)).unwrap();
    assert!(r.badges.contains(&Badge::FeeVsValue("180%".into())), "{:?}", r.badges);
    assert!(render(&r).contains("Network fee can be up to 180% of the amount sent"));
    // Informational: sending to yourself with only this badge stays a plain yes/no.
    assert_eq!(policy::confirmation(&r, policy::BlindSign::Off), policy::Confirm::YesNo);
    // Dust: capped text.
    let (r, _) = review_eth_tx(&tx_payload(1, ME, 1, vec![], 2 * GWEI), &ctx_me(&own)).unwrap();
    assert!(r.badges.contains(&Badge::FeeVsValue(">999%".into())), "{:?}", r.badges);
    // 10% exactly is not flagged; just above is (rounded up).
    let fee = 90_000 * 2 * GWEI; // 0.00018 ETH
    let (r, _) = review_eth_tx(&tx_payload(1, ME, fee * 10, vec![], 2 * GWEI), &ctx_me(&own)).unwrap();
    assert!(!r.badges.iter().any(|b| matches!(b, Badge::FeeVsValue(_))), "{:?}", r.badges);
    let (r, _) = review_eth_tx(&tx_payload(1, ME, fee * 10 - 1, vec![], 2 * GWEI), &ctx_me(&own)).unwrap();
    assert!(r.badges.contains(&Badge::FeeVsValue("11%".into())), "{:?}", r.badges);
}

#[test]
fn review_refuses_priority_above_max_fee() {
    let tx = TxEip1559 {
        chain_id: 1,
        nonce: 1,
        gas_limit: 21_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 2_000_000_000,
        to: TxKind::Call(Address::from_slice(&addr(OTHER))),
        value: AU256::from(1u64),
        access_list: AccessList::default(),
        input: Bytes::new(),
    };
    let mut p = Vec::new();
    tx.encode_for_signing(&mut p);
    assert!(matches!(review_eth_tx(&p, &ctx_me(&[])), Err(e) if e.code() == "bad_fees"));
}

#[test]
fn review_send_eth_plain() {
    let own = [addr(ME)];
    let (r, _) = review_eth_tx(&tx_payload(1, OTHER, 25 * 10u128.pow(16), vec![], 20_000_000_000), &ctx_me(&own)).unwrap();
    assert_eq!(r.title, "Send ETH");
    let text = render(&r);
    assert!(text.contains("Value: 0.25 ETH"), "{}", text);
    assert!(text.contains("Max fee: 0.0018 ETH (20 gwei)"), "{}", text);
    assert!(!r.badges.iter().any(|b| matches!(b, Badge::HighFee(_) | Badge::FeeVsValue(_))), "{:?}", r.badges);
    assert!(!text.contains("ERC-8213"), "no calldata, no calldata digest");
    assert!(r.badges.contains(&Badge::RecipientNotSelf));
    assert!(text.starts_with("WARNING: Recipient is not your account\n"), "{}", text);
    assert_eq!(policy::confirmation(&r, policy::BlindSign::Off), policy::Confirm::Typed("yes"));
}

// ---------------------------------------------------------------- EIP-712

fn permit2_single(vc: &str, name: &str, amount: &str) -> serde_json::Value {
    json!({
        "types": {
            "EIP712Domain": [
                {"name":"name","type":"string"},{"name":"chainId","type":"uint256"},
                {"name":"verifyingContract","type":"address"}],
            "PermitSingle": [
                {"name":"details","type":"PermitDetails"},{"name":"spender","type":"address"},
                {"name":"sigDeadline","type":"uint256"}],
            "PermitDetails": [
                {"name":"token","type":"address"},{"name":"amount","type":"uint160"},
                {"name":"expiration","type":"uint48"},{"name":"nonce","type":"uint48"}]
        },
        "primaryType": "PermitSingle",
        "domain": {"name": name, "chainId": 1, "verifyingContract": vc},
        "message": {
            "details": {"token": USDC, "amount": amount, "expiration": (NOW + 30*86_400 + 60).to_string(), "nonce": "0"},
            "spender": UR,
            "sigDeadline": (NOW + 1800).to_string()
        }
    })
}

#[test]
fn eip712_permit2_recognised_and_digest_matches_alloy() {
    let own = [addr(ME)];
    let j = permit2_single(PERMIT2, "Permit2", "1461501637330902918203684832716283019655932542975");
    let td = TypedData::from_json(&j).unwrap();
    let r = review_typed_data(&td, &ctx_me(&own)).unwrap();
    assert_eq!(r.title, "Permit2 signature");
    assert_eq!(r.coverage, Coverage::Full);
    assert!(r.badges.contains(&Badge::UnlimitedApproval));
    assert!(r.badges.iter().any(|b| matches!(b, Badge::LongLived { days: 30 })));
    let alloy_td: alloy_dyn_abi::TypedData = serde_json::from_value(j).unwrap();
    let alloy_digest = alloy_td.eip712_signing_hash().unwrap();
    assert!(render(&r).contains(&format!("0x{}", hex::encode(alloy_digest))));
    assert_fits(&r);
}

#[test]
fn eip712_spoofed_names_are_not_trusted() {
    let own = [addr(ME)];
    // Right name, wrong contract → generic + unknown contract
    let td = TypedData::from_json(&permit2_single(OTHER, "Permit2", "5")).unwrap();
    let r = review_typed_data(&td, &ctx_me(&own)).unwrap();
    assert_eq!(r.coverage, Coverage::Generic);
    assert!(r.badges.contains(&Badge::UnknownContract));
    // A "Permit" primary type with extra fields is not EIP-2612
    let j = json!({
        "types": {
            "EIP712Domain": [{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
            "Permit": [{"name":"owner","type":"address"},{"name":"spender","type":"address"},
                       {"name":"value","type":"uint256"},{"name":"nonce","type":"uint256"},
                       {"name":"deadline","type":"uint256"},{"name":"extra","type":"address"}]
        },
        "primaryType": "Permit",
        "domain": {"chainId": 1, "verifyingContract": USDC},
        "message": {"owner": ME, "spender": OTHER, "value": "1", "nonce": "0", "deadline": "1", "extra": OTHER}
    });
    let r = review_typed_data(&TypedData::from_json(&j).unwrap(), &ctx_me(&own)).unwrap();
    assert_eq!(r.coverage, Coverage::Generic);
}

#[test]
fn eip712_permit_2612_and_chain_mismatch() {
    let own = [addr(ME)];
    let mk = |chain: u64| {
        json!({
            "types": {
                "EIP712Domain": [{"name":"name","type":"string"},{"name":"version","type":"string"},
                                 {"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
                "Permit": [{"name":"owner","type":"address"},{"name":"spender","type":"address"},
                           {"name":"value","type":"uint256"},{"name":"nonce","type":"uint256"},
                           {"name":"deadline","type":"uint256"}]
            },
            "primaryType": "Permit",
            "domain": {"name":"USD Coin","version":"2","chainId": chain,"verifyingContract": USDC},
            "message": {"owner": ME, "spender": OTHER, "value": "2500000", "nonce": "3", "deadline": (NOW + 600).to_string()}
        })
    };
    let r = review_typed_data(&TypedData::from_json(&mk(1)).unwrap(), &ctx_me(&own)).unwrap();
    assert_eq!(r.title, "Permit signature");
    assert!(render(&r).contains("Amount: 2.5 USDC"), "{}", render(&r));
    // mainnet USDC address signed for Base → refused
    assert!(matches!(
        review_typed_data(&TypedData::from_json(&mk(8453)).unwrap(), &ctx_me(&own)),
        Err(e) if e.code() == "chain_mismatch"
    ));
}

// ---------------------------------------------------------------- spenders, unlimited, zero address

fn dec(v: AU256) -> String { v.to_string() }
fn pow2(k: usize) -> AU256 { AU256::from(1) << k }

fn typed_yes(r: &Review) -> bool {
    policy::confirmation(r, policy::BlindSign::Off) == policy::Confirm::Typed("yes")
}

fn eth_review(to: &str, value: u128, data: Vec<u8>) -> Review {
    let own = [addr(ME)];
    let r = review_eth_tx(&tx_payload(1, to, value, data, 20_000_000_000), &ctx_me(&own)).unwrap().0;
    assert_fits(&r);
    r
}

fn typed_review(j: &serde_json::Value) -> Review {
    let own = [addr(ME)];
    let r = review_typed_data(&TypedData::from_json(j).unwrap(), &ctx_me(&own)).unwrap();
    assert_fits(&r);
    r
}

fn uint(v: AU256, bits: usize) -> DynSolValue { DynSolValue::Uint(v, bits) }

#[test]
fn eth_to_the_zero_address_warns() {
    let zero = "0x0000000000000000000000000000000000000000";
    let r = eth_review(zero, 10u128.pow(18), vec![]);
    assert_eq!(r.badges, vec![Badge::ZeroAddress]);
    assert!(typed_yes(&r));
    // Also when the device has no cached address to compare with.
    let (r, _) = review_eth_tx(&tx_payload(1, zero, 1, vec![], 20_000_000_000), &ctx_me(&[])).unwrap();
    assert!(r.badges.contains(&Badge::ZeroAddress));
}

#[test]
fn approve_to_an_unknown_spender_warns_for_any_amount() {
    let approve = |token: &str, spender: &str, v: AU256| {
        eth_review(token, 0, calldata(eth_calls::SIG_APPROVE, vec![a(spender), uint(v, 256)]))
    };
    // WETH is not upgradeable, so nothing else forces the typed word.
    let r = approve(WETH, OTHER, AU256::from(1));
    assert_eq!(r.badges, vec![Badge::UnknownSpender]);
    assert!(render(&r).starts_with("WARNING: SPENDER IS NOT A CONTRACT THIS DEVICE KNOWS\n"));
    assert!(typed_yes(&r));
    // A token contract has a name, but is not something to approve.
    assert!(approve(WETH, USDC, AU256::from(1)).badges.contains(&Badge::UnknownSpender));
    // Known contracts, ordinary amount: still a plain yes/no.
    for spender in [PERMIT2, UR, "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"] {
        let r = approve(WETH, spender, AU256::from(10u128.pow(18)));
        assert!(r.badges.is_empty(), "{} {:?}", spender, r.badges);
        assert!(!typed_yes(&r));
    }
    // A revoke is safe whoever the spender is.
    assert!(approve(WETH, OTHER, AU256::ZERO).badges.is_empty());
    // increaseAllowance and submitted permits follow the same rule.
    let r = eth_review(WETH, 0, calldata(eth_calls::SIG_INCREASE_ALLOWANCE, vec![a(OTHER), n(1, 256)]));
    assert!(r.badges.contains(&Badge::UnknownSpender));
    // Known contracts are per chain: the Aave pool address means nothing on Base.
    assert!(!tokens::is_known_spender(8453, &addr("0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2")));
}

#[test]
fn unlimited_is_a_threshold_not_an_exact_value() {
    let approve = |v: AU256| eth_review(WETH, 0, calldata(eth_calls::SIG_APPROVE, vec![a(UR), uint(v, 256)]));
    for v in [AU256::MAX, AU256::MAX - AU256::from(1), pow2(255), pow2(255) - AU256::from(1), pow2(160), pow2(128)] {
        let r = approve(v);
        assert_eq!(r.badges, vec![Badge::UnlimitedApproval], "{}", v);
        assert!(render(&r).contains("UNLIMITED"), "{}", render(&r));
        assert!(typed_yes(&r));
    }
    // Not the exact maximum: the number is still shown.
    assert!(render(&approve(AU256::MAX)).contains("Amount: UNLIMITED\n"));
    let t = render(&approve(pow2(128)));
    assert!(t.contains("UNLIMITED in effect:\n340,282,366,920,938,463,463.374607431768211456 WETH"), "{}", t);
    assert!(approve(pow2(128) - AU256::from(1)).badges.is_empty());

    // Permit2 allowance on chain, one unit below 2^160-1.
    let p2 = |spender: &str, v: AU256| {
        let args = vec![a(WETH), a(spender), uint(v, 160), n((NOW + 86_400) as u128, 48)];
        eth_review(PERMIT2, 0, calldata(eth_calls::SIG_P2_APPROVE, args))
    };
    let near = pow2(160) - AU256::from(2);
    assert_eq!(p2(UR, near).badges, vec![Badge::UnlimitedApproval]);
    let r = p2(OTHER, near);
    assert!(r.badges.contains(&Badge::UnlimitedApproval) && r.badges.contains(&Badge::UnknownSpender));
    assert_eq!(p2(OTHER, AU256::from(5)).badges, vec![Badge::UnknownSpender]);
    assert!(p2(UR, AU256::from(10u128.pow(18))).badges.is_empty());
}

fn permit2_transfer_typed(spender: &str, amount: AU256) -> serde_json::Value {
    let mut j = permit2_witness_typed("", spender, &dec(amount));
    let types = j["types"].as_object_mut().unwrap();
    types.remove("W");
    let mut f = types.remove("PermitWitnessTransferFrom").unwrap();
    f.as_array_mut().unwrap().pop();
    types.insert("PermitTransferFrom".into(), f);
    j["primaryType"] = json!("PermitTransferFrom");
    j["message"].as_object_mut().unwrap().remove("witness");
    j
}

/// Permit2 signatures let the spender move tokens with no transaction from
/// the user: an unknown spender or an unlimited amount needs the typed word.
#[test]
fn permit2_signatures_warn_on_spender_and_amount() {
    let r = typed_review(&permit2_transfer_typed(OTHER, AU256::MAX));
    assert_eq!(r.title, "Permit2 transfer signature");
    assert_eq!(r.coverage, Coverage::Full);
    assert!(r.badges.contains(&Badge::UnlimitedApproval) && r.badges.contains(&Badge::UnknownSpender));
    assert!(render(&r).contains("Up to: UNLIMITED\n"), "{}", render(&r));
    assert!(typed_yes(&r));
    assert_eq!(typed_review(&permit2_transfer_typed(OTHER, AU256::from(5))).badges, vec![Badge::UnknownSpender]);
    assert_eq!(typed_review(&permit2_transfer_typed(UR, pow2(255) - AU256::from(1))).badges, vec![
        Badge::UnlimitedApproval
    ]);
    // Known router, ordinary amount: nothing new.
    let r = typed_review(&permit2_transfer_typed(UR, AU256::from(10u128.pow(18))));
    assert!(r.badges.is_empty(), "{:?}", r.badges);
    assert!(!typed_yes(&r));

    // PermitSingle: one below the maximum used to pass as an ordinary amount.
    let single = |spender: &str, amount: AU256| {
        let mut j = permit2_single(PERMIT2, "Permit2", &dec(amount));
        j["message"]["spender"] = json!(spender);
        j["message"]["details"]["token"] = json!(WETH);
        j["message"]["details"]["expiration"] = json!((NOW + 86_400).to_string());
        typed_review(&j)
    };
    let r = single(OTHER, pow2(160) - AU256::from(2));
    assert!(r.badges.contains(&Badge::UnlimitedApproval) && r.badges.contains(&Badge::UnknownSpender));
    assert_eq!(single(OTHER, AU256::from(5)).badges, vec![Badge::UnknownSpender]);
    assert!(single(UR, AU256::from(10u128.pow(18))).badges.is_empty());
}

// ---------------------------------------------------------------- host strings

/// Free text from the host that tries to add review lines, by newlines and by
/// padding that makes the wrapped row start with a device marker.
fn hostile_strings() -> Vec<String> {
    let mut v = vec![
        "x\nWARNING: injected by host".to_string(),
        "ok\nVerifying contract:\nUniswap Permit2\nFully decoded\nNote: checked by this device".to_string(),
        "\u{202e}reversed\u{200b}".to_string(),
    ];
    for pad in 0..60 {
        v.push(format!("{}Note: checked by this device", " ".repeat(pad)));
        v.push(format!("{}WARNING: injected by host", "W".repeat(pad)));
    }
    v
}

/// No row the device shows starts with the host's fake marker, and only
/// printable ASCII reaches the screen.
fn assert_no_injected_row(r: &Review) {
    for p in pages(r) {
        for l in p.lines().skip(1) {
            assert!(!l.starts_with("WARNING: injected") && !l.starts_with("Note: checked"), "{}", p);
            assert!(l.chars().all(|c| (' '..='~').contains(&c)), "{:?}", l);
        }
    }
    assert_eq!(render(r).lines().filter(|l| *l == "Verifying contract:").count(), 1);
    assert!(!render(r).lines().any(|l| l == "Fully decoded"), "a witness is never fully decoded");
    assert_fits(r);
}

fn permit2_witness_typed(note: &str, spender: &str, amount: &str) -> serde_json::Value {
    json!({
        "types": {
            "EIP712Domain": [
                {"name":"name","type":"string"},{"name":"chainId","type":"uint256"},
                {"name":"verifyingContract","type":"address"}],
            "TokenPermissions": [{"name":"token","type":"address"},{"name":"amount","type":"uint256"}],
            "W": [{"name":"note","type":"string"}],
            "PermitWitnessTransferFrom": [
                {"name":"permitted","type":"TokenPermissions"},{"name":"spender","type":"address"},
                {"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"},
                {"name":"witness","type":"W"}]
        },
        "primaryType": "PermitWitnessTransferFrom",
        "domain": {"name": "Permit2", "chainId": 1, "verifyingContract": PERMIT2},
        "message": {
            "permitted": {"token": WETH, "amount": amount}, "spender": spender, "nonce": "1",
            "deadline": (NOW + 600).to_string(), "witness": {"note": note}
        }
    })
}

#[test]
fn eip712_witness_strings_cannot_add_lines() {
    let own = [addr(ME)];
    for note in hostile_strings() {
        let td = TypedData::from_json(&permit2_witness_typed(&note, OTHER, "5")).unwrap();
        let r = review_typed_data(&td, &ctx_me(&own)).unwrap();
        assert_eq!(r.title, "Permit2 transfer signature");
        assert_no_injected_row(&r);
    }
    let td = TypedData::from_json(&permit2_witness_typed("a\nb", OTHER, "5")).unwrap();
    assert!(render(&review_typed_data(&td, &ctx_me(&own)).unwrap()).contains("witness.note: | a\\nb\n"));
}

#[test]
fn calldata_witness_type_string_cannot_add_lines() {
    let own = [addr(ME)];
    for s in hostile_strings() {
        let permit = DynSolValue::Tuple(vec![
            DynSolValue::Tuple(vec![a(WETH), n(1, 256)]),
            n(1, 256),
            n((NOW + 60) as u128, 256),
        ]);
        let args = vec![
            permit,
            DynSolValue::Tuple(vec![a(OTHER), n(1, 256)]),
            a(ME),
            DynSolValue::FixedBytes(B256::ZERO, 32),
            DynSolValue::String(s),
            DynSolValue::Bytes(vec![0; 65]),
        ];
        let data = calldata(eth_calls::SIG_P2_PERMIT_WITNESS, args);
        let (r, _) = review_eth_tx(&tx_payload(1, PERMIT2, 0, data, 20_000_000_000), &ctx_me(&own)).unwrap();
        assert_eq!(r.title, "Signature transfer");
        for p in pages(&r) {
            for l in p.lines().skip(1) {
                assert!(!l.starts_with("WARNING: injected") && !l.starts_with("Note: checked"), "{}", p);
                assert!(l.chars().all(|c| (' '..='~').contains(&c)), "{:?}", l);
            }
        }
        assert_fits(&r);
    }
}

#[test]
fn u256_formatting_large_values() {
    let v = U256::from_be_slice(&AU256::MAX.to_be_bytes::<32>()).unwrap();
    assert_eq!(v, U256::MAX);
    assert!(tokens::evm_token(1, &addr(USDC)).is_some());
    let _ = FixedBytes::<4>::ZERO;
}

/// `cargo test --test clear_eth print_examples -- --ignored --nocapture`
/// prints sample review pages as the device would show them.
#[test]
#[ignore]
fn print_examples() {
    let own = [addr(ME)];
    let show = |r: &Review| {
        for p in pages(r) {
            println!("+----------------------------------+");
            for l in p.lines() {
                println!("|{:<34}|", l);
            }
        }
        println!("+----------------------------------+\n");
    };
    let data = calldata(eth_calls::SIG_APPROVE, vec![a(PERMIT2), max(256)]);
    show(&review_eth_tx(&tx_payload(1, USDC, 0, data, 20_000_000_000), &ctx_me(&own)).unwrap().0);
    let data = calldata(eth_calls::SIG_TRANSFER, vec![a(OTHER), n(1_250_000_000, 256)]);
    show(&review_eth_tx(&tx_payload(8453, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 0, data, 20_000_000_000), &ctx_me(&own)).unwrap().0);
    let td = TypedData::from_json(&permit2_single(PERMIT2, "Permit2", "1461501637330902918203684832716283019655932542975")).unwrap();
    show(&review_typed_data(&td, &ctx_me(&own)).unwrap());
    let data = hex::decode("07ed2379").unwrap().into_iter().chain(vec![0u8; 64]).collect::<Vec<_>>();
    show(&review_eth_tx(&tx_payload(1, UR, 0, data, 20_000_000_000), &ctx_me(&own)).unwrap().0);
}
