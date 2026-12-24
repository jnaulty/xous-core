//! Universal Router decoder (clear signing phase 2b) tests.
//!
//! - Real mainnet / Base transactions (`tests/data/uniswap/*.json`, fetched from public RPC on 2026-12-02):
//!   each is rebuilt with alloy and its signature re-attached to prove the calldata is the one that was
//!   mined, then reviewed.
//! - Synthetic plans encoded with alloy `sol!` types, independently of our decoder: every supported command
//!   and v4 action, the summary bounds, and every Blind rule (unknown command, allow-revert, non-canonical
//!   bytes, trailing data, wrong chain, unbounded amounts).
//! - Every review must paginate to 34 x 13.

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::aliases::{I24, U24, U48, U160};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256 as AU256, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};
use vault_crypto_tests::crypto::clear::abi;
use vault_crypto_tests::crypto::clear::eth_calls::EthCtx;
use vault_crypto_tests::crypto::clear::eth_tx::review_eth_tx;
use vault_crypto_tests::crypto::clear::uniswap::{self, action as A, command as C};
use vault_crypto_tests::crypto::clear::{Badge, Coverage, Review, pages, policy, render};
use vault_crypto_tests::crypto::display::{line_px, ROWS_PER_PAGE, TEXT_WIDTH_PX};

sol! {
    interface IUniversalRouter {
        function execute(bytes commands, bytes[] inputs, uint256 deadline) external payable;
        function execute(bytes commands, bytes[] inputs) external payable;
    }
    struct PoolKey { address currency0; address currency1; uint24 fee; int24 tickSpacing; address hooks; }
    struct ExactInputSingleParams { PoolKey poolKey; bool zeroForOne; uint128 amountIn; uint128 amountOutMinimum; bytes hookData; }
    struct ExactOutputSingleParams { PoolKey poolKey; bool zeroForOne; uint128 amountOut; uint128 amountInMaximum; bytes hookData; }
    struct PathKey { address intermediateCurrency; uint24 fee; int24 tickSpacing; address hooks; bytes hookData; }
    struct ExactInputParams { address currencyIn; PathKey[] path; uint128 amountIn; uint128 amountOutMinimum; }
    struct ExactOutputParams { address currencyOut; PathKey[] path; uint128 amountOut; uint128 amountInMaximum; }
    struct PermitDetails { address token; uint160 amount; uint48 expiration; uint48 nonce; }
    struct PermitSingle { PermitDetails details; address spender; uint256 sigDeadline; }
    struct PermitBatch { PermitDetails[] details; address spender; uint256 sigDeadline; }
    struct AllowanceTransferDetails { address from; address to; uint160 amount; address token; }
}

// ---------------------------------------------------------------- helpers

const ME: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const OTHER: &str = "0x8ba1f109551bD432803012645Ac136ddd64DBA72";
const USDC: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const USDT: &str = "0xdAC17F958D2ee523a2206206994597C13D831ec7";
const WETH: &str = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
const UNKNOWN_TOKEN: &str = "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984";
const HOOK: &str = "0x0000000000000000000000000000000000004444";
const UR2: &str = "0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af";
const UR12: &str = "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD";
const UR2_BASE: &str = "0x6fF5693b99212Da76ad316178A184AB56D299b43";
const NOW: u64 = 1_796_000_000; // 2026-11-30 00:53 UTC
const ETH: u128 = 1_000_000_000_000_000_000;

fn ad(s: &str) -> Address { s.parse().unwrap() }
fn a20(s: &str) -> [u8; 20] { ad(s).into_array() }
fn u(v: u128) -> AU256 { AU256::from(v) }
fn msg_sender() -> Address { Address::with_last_byte(1) }
fn this() -> Address { Address::with_last_byte(2) }
fn contract_balance() -> AU256 { AU256::from(1) << 255 }

fn tx_payload(chain_id: u64, to: &str, value: u128, data: Vec<u8>) -> Vec<u8> {
    let tx = TxEip1559 {
        chain_id,
        nonce: 3,
        gas_limit: 400_000,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(ad(to)),
        value: u(value),
        access_list: AccessList::default(),
        input: Bytes::from(data),
    };
    let mut out = Vec::new();
    tx.encode_for_signing(&mut out);
    out
}

fn execute(cmds: &[u8], inputs: Vec<Vec<u8>>, deadline: Option<u64>) -> Vec<u8> {
    let inputs: Vec<Bytes> = inputs.into_iter().map(Bytes::from).collect();
    match deadline {
        Some(d) => IUniversalRouter::execute_0Call {
            commands: Bytes::from(cmds.to_vec()),
            inputs,
            deadline: u(d as u128),
        }
        .abi_encode(),
        None => IUniversalRouter::execute_1Call { commands: Bytes::from(cmds.to_vec()), inputs }.abi_encode(),
    }
}

fn v3_path(tokens: &[&str], fees: &[u32]) -> Bytes {
    let mut p = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        p.extend_from_slice(ad(t).as_slice());
        if i < fees.len() {
            p.extend_from_slice(&fees[i].to_be_bytes()[1..]);
        }
    }
    Bytes::from(p)
}

fn v4_input(actions: &[u8], params: Vec<Vec<u8>>) -> Vec<u8> {
    (Bytes::from(actions.to_vec()), params.into_iter().map(Bytes::from).collect::<Vec<_>>())
        .abi_encode_params()
}

fn pool(c0: &str, c1: &str, fee: u32, ts: i32, hooks: &str) -> PoolKey {
    PoolKey {
        currency0: ad(c0),
        currency1: ad(c1),
        fee: U24::from(fee),
        tickSpacing: I24::try_from(ts).unwrap(),
        hooks: ad(hooks),
    }
}

const ZERO: &str = "0x0000000000000000000000000000000000000000";

struct Run {
    review: Review,
    text: String,
}

fn review(chain_id: u64, to: &str, value: u128, data: Vec<u8>) -> Run {
    let own = [a20(ME)];
    let ctx = EthCtx { own: &own, now: Some(NOW) };
    let (r, _) = review_eth_tx(&tx_payload(chain_id, to, value, data), &ctx).unwrap();
    assert_fits(&r);
    let text = render(&r);
    Run { review: r, text }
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

fn full(r: &Run) {
    assert_eq!(r.review.coverage, Coverage::Full, "{}", r.text);
}

fn blind(r: &Run) {
    assert_eq!(r.review.coverage, Coverage::Blind, "{}", r.text);
    assert_eq!(r.review.title, "BLIND SIGNING");
}

fn show(r: &Review) {
    for p in pages(r) {
        println!("+----------------------------------+");
        for l in p.lines() {
            println!("|{:<34}|", l);
        }
    }
    println!("+----------------------------------+\n");
}

// ---------------------------------------------------------------- real txs

#[derive(serde::Deserialize)]
struct RealTx {
    note: String,
    hash: String,
    status: u8,
    chain_id: u64,
    from: String,
    nonce: u64,
    max_priority_fee_per_gas: u128,
    max_fee_per_gas: u128,
    gas: u64,
    to: String,
    value: String,
    access_list: Vec<serde_json::Value>,
    r: String,
    s: String,
    y_parity: u8,
    input: String,
}

/// Load a stored tx, prove it is the mined one (tx hash from fields +
/// signature), and return its unsigned EIP-1559 payload.
fn load(name: &str) -> (RealTx, Vec<u8>) {
    let path = format!("{}/tests/data/uniswap/{}.json", env!("CARGO_MANIFEST_DIR"), name);
    let t: RealTx = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let al: Vec<AccessListItem> = t
        .access_list
        .iter()
        .map(|i| AccessListItem {
            address: i["address"].as_str().unwrap().parse().unwrap(),
            storage_keys: i["storageKeys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| k.as_str().unwrap().parse::<B256>().unwrap())
                .collect(),
        })
        .collect();
    let tx = TxEip1559 {
        chain_id: t.chain_id,
        nonce: t.nonce,
        gas_limit: t.gas,
        max_fee_per_gas: t.max_fee_per_gas,
        max_priority_fee_per_gas: t.max_priority_fee_per_gas,
        to: TxKind::Call(t.to.parse().unwrap()),
        value: t.value.parse().unwrap(),
        access_list: AccessList(al),
        input: Bytes::from(hex::decode(&t.input[2..]).unwrap()),
    };
    let sig = Signature::new(t.r.parse().unwrap(), t.s.parse().unwrap(), t.y_parity == 1);
    let mut payload = Vec::new();
    tx.encode_for_signing(&mut payload);
    let signed = tx.into_signed(sig);
    assert_eq!(format!("{:#x}", signed.hash()), t.hash, "{}: rebuilt tx hash differs", name);
    let from = signed.recover_signer().unwrap();
    assert_eq!(from, t.from.parse::<Address>().unwrap(), "{}: signer", name);
    (t, payload)
}

fn review_real(name: &str) -> Run {
    let (t, payload) = load(name);
    let own = [a20(&t.from)];
    let ctx = EthCtx { own: &own, now: None };
    let (r, _) = review_eth_tx(&payload, &ctx).unwrap();
    assert_fits(&r);
    let text = render(&r);
    Run { review: r, text }
}

pub const REAL: &[&str] = &[
    "v4_eth_in_sweep",
    "permit_v4_take",
    "wrap_v3",
    "permit_v2",
    "mixed_split",
    "transfer_unwrap_v4_wrap",
    "v4_take_portion_wrap",
    "v4_exact_out",
    "permit_v4_balance_check",
    "v4_multi",
    "base_v3_exact_out",
    "base_wrap_v4_unwrap",
];

/// `cargo test --test clear_uniswap print_real -- --ignored --nocapture`
#[test]
#[ignore]
fn print_real() {
    for name in REAL {
        let (t, _) = load(name);
        println!("=== {} {} ({}, status {})", name, t.hash, t.note, t.status);
        let r = review_real(name);
        show(&r.review);
    }
}

#[test]
fn real_transactions() {
    // (vector, Full?, strings the review must contain)
    let cases: &[(&str, bool, &[&str])] = &[
        (
            "wrap_v3",
            true,
            &[
                "You send: 0.0689 ETH",
                "You receive (at least):\n114.839832 USDC",
                "#1 Wrap router's ETH to WETH",
                "To: router (intermediate)",
                "#2 Swap, Uniswap v3, exact in",
                "Paid by: router",
                "Route:\nWETH\n-> USDC (0.3%)",
                "To: you",
            ],
        ),
        (
            "permit_v2",
            true,
            &[
                "You send: 0.25 WETH",
                "#1 Permit2 approval",
                "Amount: 0.25 WETH",
                "#2 Swap, Uniswap v2, exact in",
                "Paid by: you",
            ],
        ),
        (
            "v4_eth_in_sweep",
            true,
            &[
                "You send: 0.199 ETH",
                "#1 Uniswap v4:",
                "#1.1 Swap, exact in",
                "#1.2 Pay pool, from router's ETH",
                "#1.3 Take output, to you",
                "#2 Send all router's ETH",
            ],
        ),
        ("permit_v4_take", true, &["#2.3 Take output", "Amount: all that is owed to router"]),
        (
            "transfer_unwrap_v4_wrap",
            true,
            &[
                "You send:\n0.297610424125491495 WETH",
                "#1 Move token from you (Permit2)",
                "#3.1 Swap, exact out",
                "#4 Wrap router's ETH to WETH",
            ],
        ),
        (
            "v4_take_portion_wrap",
            true,
            &["You receive (at least):\n0.296325083290247301 WETH", "#1.3 Take 100% of output"],
        ),
        (
            "v4_exact_out",
            true,
            &[
                "You send: up to 495.983241 USDC",
                "Route:\nUSDC\n-> USDT (0.01%, tick 1)\n-> 0xE76c5b78f93909d34404E9eb4C1f19e7582a5dE1 (0.25%, tick 25)",
            ],
        ),
        (
            "permit_v4_balance_check",
            true,
            &["You send: up to 500.500691 USDT", "#3 Check balance", "Expires: end of this block"],
        ),
        // An arbitrage loop: the v4 deltas net out, nothing is paid in.
        (
            "v4_multi",
            true,
            &[
                "You send: nothing",
                "You receive (at least):\n0.000100499646614568 ETH",
                "Sell: all USDC from earlier steps",
            ],
        ),
        (
            "base_wrap_v4_unwrap",
            true,
            &[
                "Base (chain 8453)",
                "You send: 0.002852848 ETH",
                "dynamic fee, tick 200",
                "#3 Unwrap all router's WETH to ETH",
            ],
        ),
        // 22-byte "unix" frontend tag appended after the ABI data (the router
        // ignores it); accepted in exactly that shape and shown.
        (
            "mixed_split",
            true,
            &["You send: 5.4912965510735114 ETH", "Extra data:\n22-byte frontend tag, ignored by the router"],
        ),
        // A 6th argument (a UR 2.1-style `uint256[]` the 2.0 router ignores).
        ("base_v3_exact_out", false, &[]),
    ];
    assert_eq!(cases.len(), REAL.len());
    for (name, is_full, needles) in cases {
        let r = review_real(name);
        if *is_full {
            full(&r);
            assert_eq!(r.review.title, "Uniswap swap", "{}", name);
        } else {
            blind(&r);
        }
        for n in *needles {
            assert!(r.text.contains(n), "{}: missing {:?} in\n{}", name, n, r.text);
        }
    }
}

/// The two Blind real txs decode once the extra bytes are removed, so the
/// Blind verdict is about the extra bytes, not the commands.
#[test]
fn real_transactions_without_extra_bytes_decode() {
    let (t, _) = load("mixed_split");
    let mut data = hex::decode(&t.input[2..]).unwrap();
    data.truncate(data.len() - 22);
    let r = review(1, UR2, t.value.parse().unwrap(), data);
    full(&r);
    assert!(r.text.contains("You send: 5.4912965510735114 ETH"), "{}", r.text);
    assert!(r.text.contains("#4 Uniswap v4:"));
    assert!(r.text.contains("#4.1 Pay pool, from router"));
    assert!(r.text.contains("#7 Send all router's USDT"));

    // Re-encode the Base V3_SWAP_EXACT_OUT input with its 5 real arguments.
    let (t, _) = load("base_v3_exact_out");
    let call = IUniversalRouter::execute_1Call::abi_decode(&hex::decode(&t.input[2..]).unwrap()).unwrap();
    let raw = &call.inputs[0];
    let w = |i: usize| AU256::from_be_slice(&raw[32 * i..32 * i + 32]);
    let path = Bytes::from(raw[7 * 32..7 * 32 + 43].to_vec());
    let input = (Address::from_slice(&raw[12..32]), w(1), w(2), path, true).abi_encode_params();
    let r = review(8453, UR2_BASE, 0, execute(&call.commands, vec![input], None));
    full(&r);
    assert!(r.text.contains("#1 Swap, Uniswap v3, exact out"), "{}", r.text);
    assert!(r.text.contains("Deadline: none"));
    assert!(
        r.text.contains("Paid by: you\nRoute:\nUSDC\n-> 0x"),
        "Base USDC is in the token table:\n{}",
        r.text
    );
}

// ---------------------------------------------------------------- synthetic

#[test]
fn selectors_match_alloy() {
    assert_eq!(hex::encode(abi::selector(uniswap::SIG_EXECUTE_DEADLINE)), "3593564c");
    assert_eq!(hex::encode(abi::selector(uniswap::SIG_EXECUTE)), "24856bc3");
    assert_eq!(IUniversalRouter::execute_0Call::SELECTOR, [0x35, 0x93, 0x56, 0x4c]);
    assert_eq!(IUniversalRouter::execute_1Call::SELECTOR, [0x24, 0x85, 0x6b, 0xc3]);
    assert_eq!(&keccak256("execute(bytes,bytes[],uint256)")[..4], &[0x35, 0x93, 0x56, 0x4c]);
}

#[test]
fn routers_only_on_listed_chains() {
    let data = execute(&[C::WRAP_ETH], vec![(msg_sender(), u(ETH)).abi_encode_params()], Some(NOW + 600));
    full(&review(1, UR2, ETH, data.clone()));
    full(&review(1, UR12, ETH, data.clone()));
    full(&review(8453, UR2_BASE, ETH, data.clone()));
    full(&review(8453, UR12, ETH, data.clone()));
    // Same address, other chain (Sepolia): not a known router.
    blind(&review(11_155_111, UR2, ETH, data.clone()));
    // Mainnet v2 address on Base: a different contract there.
    blind(&review(8453, UR2, ETH, data));
    assert!(uniswap::router(1, &a20(UR2)).is_some());
    assert!(uniswap::router(10, &a20(UR12)).is_none());
}

#[test]
fn eth_to_usdc_v3_with_wrap() {
    let path = v3_path(&[WETH, USDC], &[500]);
    let data = execute(
        &[C::WRAP_ETH, C::V3_SWAP_EXACT_IN],
        vec![
            (this(), u(ETH)).abi_encode_params(),
            (msg_sender(), u(ETH), u(3_000_000_000), path, false).abi_encode_params(),
        ],
        Some(NOW + 1800),
    );
    let r = review(1, UR2, ETH, data);
    full(&r);
    assert_eq!(r.review.title, "Uniswap swap");
    assert!(r.review.badges.is_empty(), "{:?}", r.review.badges);
    for n in [
        "Router:\nUniswap Universal Router v2\n0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af",
        "You send: 1 ETH",
        "You receive (at least): 3,000 USDC",
        "Deadline: 2026-11-30 01:23 UTC",
        "#1 Wrap router's ETH to WETH\nAmount: 1 ETH\nTo: router (intermediate)",
        "#2 Swap, Uniswap v3, exact in\nSell: 1 WETH\nPaid by: router\nMin out: 3,000 USDC",
        "Route:\nWETH\n-> USDC (0.05%)\nTo: you",
        "Value: 1 ETH",
        "Fully decoded",
    ] {
        assert!(r.text.contains(n), "missing {:?} in\n{}", n, r.text);
    }
    assert_eq!(policy::confirmation(&r.review, policy::BlindSign::Off), policy::Confirm::YesNo);
}

#[test]
fn usdc_to_eth_with_permit_fee_and_unwrap() {
    let permit = PermitSingle {
        details: PermitDetails {
            token: ad(USDC),
            amount: U160::MAX,
            expiration: U48::from(NOW + 30 * 86_400),
            nonce: U48::from(4),
        },
        spender: ad(UR2),
        sigDeadline: u((NOW + 1800) as u128),
    };
    let data = execute(
        &[C::PERMIT2_PERMIT, C::V3_SWAP_EXACT_IN, C::PAY_PORTION, C::UNWRAP_WETH],
        vec![
            (permit, Bytes::from(vec![7u8; 65])).abi_encode_params(),
            (this(), u(1_000_000_000), u(300_000_000_000_000_000), v3_path(&[USDC, WETH], &[3000]), true)
                .abi_encode_params(),
            (ad(WETH), ad(OTHER), u(25)).abi_encode_params(),
            (msg_sender(), u(299_000_000_000_000_000)).abi_encode_params(),
        ],
        Some(NOW + 1800),
    );
    let r = review(1, UR2, 0, data);
    full(&r);
    for n in [
        "You send: 1,000 USDC",
        // min out 0.3 WETH, 0.25% fee leaves >= 0.29925; unwrap min 0.299
        "You receive (at least):\n0.29925 ETH",
        "#1 Permit2 approval\nToken:\nUSDC [built-in]",
        "Spender:\nUniswap Universal Router v2",
        "Amount: UNLIMITED",
        "Nonce: 4",
        "#3 Fee: 0.25% of router's WETH",
        "Fee to:\n0x8ba1f109551bD432803012645Ac136ddd64DBA72",
        "#4 Unwrap all router's WETH to ETH\nAt least: 0.299 ETH\nTo: you",
    ] {
        assert!(r.text.contains(n), "missing {:?} in\n{}", n, r.text);
    }
    assert!(r.review.badges.contains(&Badge::UnlimitedApproval));
    assert!(!r.review.badges.contains(&Badge::PaysThirdParty), "a <=1% fee is not a payment warning");
    assert!(r.review.badges.contains(&Badge::Fee("0.25%".into())));
    assert!(r.text.contains("\nNote: Pays a 0.25% fee to a third party\n"), "{}", r.text);
    assert!(r.review.badges.contains(&Badge::Upgradeable), "USDC");
    assert!(!r.review.badges.contains(&Badge::ThirdPartySpender));
    assert_eq!(policy::confirmation(&r.review, policy::BlindSign::Off), policy::Confirm::Typed("yes"));
}

#[test]
fn v2_exact_out_and_sweep() {
    let path = vec![ad(USDT), ad(WETH), ad(UNKNOWN_TOKEN)];
    let data = execute(
        &[C::V2_SWAP_EXACT_OUT, C::SWEEP],
        vec![
            (msg_sender(), u(5_000), u(20_000_000), path, true).abi_encode_params(),
            (ad(USDT), msg_sender(), U160::from(0)).abi_encode_params(),
        ],
        None,
    );
    let r = review(1, UR2, 0, data);
    full(&r);
    for n in [
        "You send: up to 20 USDT",
        "You receive (at least):\n5000 raw units (decimals unknown)",
        "Deadline: none",
        "#1 Swap, Uniswap v2, exact out\nBuy:\n5000 raw units (decimals unknown)\nMax in: 20 USDT",
        "Route:\nUSDT\n-> WETH\n-> 0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984",
        "#2 Send all router's USDT",
    ] {
        assert!(r.text.contains(n), "missing {:?} in\n{}", n, r.text);
    }
    assert!(r.review.badges.contains(&Badge::UnknownToken));
}

fn eth_usdc_pool(hooks: &str) -> PoolKey { pool(ZERO, USDC, 500, 10, hooks) }

#[test]
fn v4_eth_to_usdc_single() {
    let swap = ExactInputSingleParams {
        poolKey: eth_usdc_pool(ZERO),
        zeroForOne: true,
        amountIn: ETH,
        amountOutMinimum: 3_000_000_000,
        hookData: Bytes::new(),
    };
    let v4 = v4_input(
        &[A::SWAP_EXACT_IN_SINGLE, A::SETTLE_ALL, A::TAKE_ALL],
        vec![
            swap.abi_encode(),
            (Address::ZERO, u(ETH)).abi_encode_params(),
            (ad(USDC), u(3_000_000_000)).abi_encode_params(),
        ],
    );
    let data = execute(&[C::V4_SWAP], vec![v4.clone()], Some(NOW + 600));
    let r = review(1, UR2, ETH, data);
    full(&r);
    for n in [
        "You send: 1 ETH",
        "You receive (at least): 3,000 USDC",
        "#1 Uniswap v4:\n#1.1 Swap, exact in\nSell: 1 ETH\nMin out: 3,000 USDC\nRoute:\nETH\n-> USDC (0.05%, tick 10)",
        "#1.2 Pay pool, from router's ETH\nToken: ETH (native)\nAt most: 1 ETH",
        "#1.3 Take output, to you",
    ] {
        assert!(r.text.contains(n), "missing {:?} in\n{}", n, r.text);
    }
    assert!(!r.review.badges.contains(&Badge::ValueToContract));
    // V4_SWAP is 0x10 = SEAPORT_V1_5 on the v1.2 router: never decoded there.
    blind(&review(1, UR12, ETH, execute(&[C::V4_SWAP], vec![v4], Some(NOW + 600))));
}

fn path_key(c: &str, fee: u32, ts: i32, hooks: &str) -> PathKey {
    PathKey {
        intermediateCurrency: ad(c),
        fee: U24::from(fee),
        tickSpacing: I24::try_from(ts).unwrap(),
        hooks: ad(hooks),
        hookData: Bytes::new(),
    }
}

#[test]
fn v4_hooks_multi_hop_and_open_delta_settle() {
    let mk = |hooks: &str| {
        let swap = ExactInputParams {
            currencyIn: ad(USDC),
            path: vec![path_key(WETH, 500, 10, ZERO), path_key(USDT, 3000, 60, hooks)],
            amountIn: 2_000_000_000,
            amountOutMinimum: 1_990_000_000,
        };
        let v4 = v4_input(
            &[A::SWAP_EXACT_IN, A::SETTLE, A::TAKE],
            vec![
                swap.abi_encode(),
                (ad(USDC), u(0), true).abi_encode_params(),
                (ad(USDT), msg_sender(), u(0)).abi_encode_params(),
            ],
        );
        execute(&[C::V4_SWAP], vec![v4], Some(NOW + 600))
    };
    let r = review(1, UR2, 0, mk(ZERO));
    full(&r);
    for n in [
        "You send: up to 2,000 USDC",
        "You receive (at least): 1,990 USDT",
        "Route:\nUSDC\n-> WETH (0.05%, tick 10)\n-> USDT (0.3%, tick 60)",
        "#1.2 Pay pool, from you",
        "Amount: all that is owed\nAt most: 2,000 USDC",
        "#1.3 Take output",
    ] {
        assert!(r.text.contains(n), "missing {:?} in\n{}", n, r.text);
    }
    // With a hook on the route, "all that is owed" has no bound: Blind.
    blind(&review(1, UR2, 0, mk(HOOK)));

    // Hooked pool with SETTLE_ALL (checked maximum): decoded, with a badge.
    let swap = ExactInputSingleParams {
        poolKey: eth_usdc_pool(HOOK),
        zeroForOne: false,
        amountIn: 1_000_000,
        amountOutMinimum: 1,
        hookData: Bytes::from(vec![1, 2, 3]),
    };
    let v4 = v4_input(
        &[A::SWAP_EXACT_IN_SINGLE, A::SETTLE_ALL, A::TAKE_ALL],
        vec![
            swap.abi_encode(),
            (ad(USDC), u(1_000_000)).abi_encode_params(),
            (Address::ZERO, u(1)).abi_encode_params(),
        ],
    );
    let r = review(1, UR2, 0, execute(&[C::V4_SWAP], vec![v4], Some(NOW + 600)));
    full(&r);
    assert!(r.review.badges.contains(&Badge::HookContract));
    assert!(
        r.text.contains("hooks: 0x0000000000000000000000000000000000004444\nhook data: 3 bytes"),
        "{}",
        r.text
    );
    assert!(r.text.contains("You send: up to 1 USDC"));
    assert!(
        r.text.contains("Sell: 1 USDC\nMin out: 0.000000000000000001 ETH\nRoute:\nUSDC\n-> ETH"),
        "{}",
        r.text
    );
}

#[test]
fn v4_exact_out_take_portion_and_sub_plan() {
    let swap = ExactOutputParams {
        currencyOut: ad(USDT),
        path: vec![path_key(USDC, 100, 1, ZERO)],
        amountOut: 1_000_000_000,
        amountInMaximum: 1_001_000_000,
    };
    let v4 = v4_input(
        &[A::SWAP_EXACT_OUT, A::SETTLE_ALL, A::TAKE_PORTION, A::TAKE_ALL],
        vec![
            swap.abi_encode(),
            (ad(USDC), u(1_001_000_000)).abi_encode_params(),
            (ad(USDT), ad(OTHER), u(15)).abi_encode_params(),
            (ad(USDT), u(990_000_000)).abi_encode_params(),
        ],
    );
    let sub = (Bytes::from(vec![C::V4_SWAP]), vec![Bytes::from(v4)]).abi_encode_params();
    let r = review(1, UR2, 0, execute(&[C::EXECUTE_SUB_PLAN], vec![sub.clone()], Some(NOW + 60)));
    full(&r);
    for n in [
        "You send: up to 1,001 USDC",
        // exact out 1,000 USDT, 0.15% fee taken: >= 998.5 left for you
        "You receive (at least): 998.5 USDT",
        "#1 Sub-plan:\n#1.1 Uniswap v4:\n#1.1.1 Swap, exact out\nBuy: 1,000 USDT\nMax in: 1,001 USDC",
        "#1.1.3 Fee: 0.15% of output",
        "#1.1.4 Take output, to you",
    ] {
        assert!(r.text.contains(n), "missing {:?} in\n{}", n, r.text);
    }
    assert!(r.review.badges.contains(&Badge::Fee("0.15%".into())));
    assert!(!r.review.badges.contains(&Badge::PaysThirdParty));
    // Sub-plans nest at most once.
    let nested = (Bytes::from(vec![C::EXECUTE_SUB_PLAN]), vec![Bytes::from(sub)]).abi_encode_params();
    blind(&review(1, UR2, 0, execute(&[C::EXECUTE_SUB_PLAN], vec![nested], Some(NOW + 60))));
}

#[test]
fn permit2_transfer_batch_and_third_party_spender() {
    let batch = vec![
        AllowanceTransferDetails {
            from: ad(ME),
            to: ad(UR2),
            amount: U160::from(5_000_000u64),
            token: ad(USDC),
        },
        // Not mapped by the router: address(1) is a literal (burn) address.
        AllowanceTransferDetails {
            from: ad(ME),
            to: msg_sender(),
            amount: U160::from(1u64),
            token: ad(USDC),
        },
    ];
    let permit = PermitBatch {
        details: vec![PermitDetails {
            token: ad(USDC),
            amount: U160::from(5_000_001u64),
            expiration: U48::from(0),
            nonce: U48::from(0),
        }],
        spender: ad(OTHER),
        sigDeadline: u((NOW + 60) as u128),
    };
    let data = execute(
        &[C::PERMIT2_PERMIT_BATCH, C::PERMIT2_TRANSFER_FROM_BATCH],
        vec![(permit, Bytes::from(vec![1u8; 65])).abi_encode_params(), batch.abi_encode()],
        Some(NOW + 60),
    );
    let r = review(1, UR2, 0, data);
    full(&r);
    assert_eq!(r.review.title, "Uniswap router");
    assert!(r.review.badges.contains(&Badge::ThirdPartySpender));
    assert!(r.review.badges.contains(&Badge::PaysThirdParty));
    assert!(r.text.contains("You send: 5.000001 USDC"), "{}", r.text);
    assert!(r.text.contains("To:\n0x0000000000000000000000000000000000000001"), "{}", r.text);
    assert!(r.text.contains("To: router (intermediate)"));
    assert!(r.text.contains("Expires: end of this block"));
}

#[test]
fn value_without_eth_command_and_expired_deadline() {
    let data = execute(
        &[C::SWEEP],
        vec![(ad(USDC), msg_sender(), U160::from(0)).abi_encode_params()],
        Some(NOW - 1),
    );
    let r = review(1, UR2, 5, data);
    full(&r);
    assert!(r.review.badges.contains(&Badge::ValueToContract));
    assert!(r.review.badges.contains(&Badge::ExpiredDeadline));
    let data = execute(
        &[C::TRANSFER],
        vec![(Address::ZERO, Address::ZERO, u(5)).abi_encode_params()],
        Some(NOW + 60),
    );
    let r = review(1, UR2, 5, data);
    full(&r);
    assert!(r.review.badges.contains(&Badge::ZeroAddress));
    assert!(!r.review.badges.contains(&Badge::ValueToContract));
}

// ---------------------------------------------------------------- Blind rules

fn wrap_input() -> Vec<u8> { (msg_sender(), u(ETH)).abi_encode_params() }

#[test]
fn blind_on_unknown_or_flagged_commands() {
    let ok = |cmds: &[u8], inputs: Vec<Vec<u8>>| review(1, UR2, ETH, execute(cmds, inputs, Some(NOW + 60)));
    full(&ok(&[C::WRAP_ETH], vec![wrap_input()]));
    // allow-revert on a value-moving command
    blind(&ok(&[C::WRAP_ETH | 0x80], vec![wrap_input()]));
    // bit 0x40: ignored by the router's mask, so a second spelling
    blind(&ok(&[C::WRAP_ETH | 0x40], vec![wrap_input()]));
    // placeholders, position manager, initialize pool, v1.2 APPROVE_ERC20
    for c in [0x07u8, 0x0f, 0x11, 0x12, 0x13, 0x14, 0x22, 0x3f] {
        blind(&ok(&[c], vec![wrap_input()]));
    }
    // commands / inputs count mismatch, and the empty plan
    blind(&ok(&[C::WRAP_ETH, C::WRAP_ETH], vec![wrap_input()]));
    blind(&ok(&[C::WRAP_ETH], vec![wrap_input(), wrap_input()]));
    blind(&ok(&[], vec![]));
    // allow-revert is fine on an approval, which is then marked optional
    let permit = PermitSingle {
        details: PermitDetails {
            token: ad(USDC),
            amount: U160::from(1u64),
            expiration: U48::from(0),
            nonce: U48::from(0),
        },
        spender: ad(UR2),
        sigDeadline: u((NOW + 60) as u128),
    };
    let r = ok(
        &[C::PERMIT2_PERMIT | 0x80, C::WRAP_ETH],
        vec![(permit, Bytes::new()).abi_encode_params(), wrap_input()],
    );
    full(&r);
    assert!(r.text.contains("#1 Permit2 approval (may fail)"));
    // too many commands
    blind(&ok(&[C::WRAP_ETH; 17], vec![wrap_input(); 17]));
}

#[test]
fn blind_on_non_canonical_bytes() {
    // trailing byte inside an input
    let mut inp = wrap_input();
    inp.push(0);
    blind(&review(1, UR2, ETH, execute(&[C::WRAP_ETH], vec![inp], Some(NOW + 60))));
    // trailing word inside an input
    let mut inp = wrap_input();
    inp.extend_from_slice(&[0u8; 32]);
    blind(&review(1, UR2, ETH, execute(&[C::WRAP_ETH], vec![inp], Some(NOW + 60))));
    // dirty high bits in a recipient address
    let mut inp = wrap_input();
    inp[0] = 1;
    blind(&review(1, UR2, ETH, execute(&[C::WRAP_ETH], vec![inp], Some(NOW + 60))));
    // trailing bytes after the outer call
    let mut data = execute(&[C::WRAP_ETH], vec![wrap_input()], Some(NOW + 60));
    data.extend_from_slice(b"tag");
    blind(&review(1, UR2, ETH, data.clone()));
    // ... the "unix" frontend tag is accepted only in its exact 22-byte shape
    let call = execute(&[C::WRAP_ETH], vec![wrap_input()], Some(NOW + 60));
    let mut tag = b"unix".to_vec();
    tag.extend_from_slice(&[0x5a; 18]);
    let mut ok = call.clone();
    ok.extend_from_slice(&tag);
    let r = review(1, UR2, ETH, ok);
    full(&r);
    assert!(r.text.contains("Extra data:\n22-byte frontend tag"), "{}", r.text);
    for bad in [&tag[..21], &[&tag[..], &[0u8][..]].concat()[..], &[&b"unic"[..], &tag[4..]].concat()[..]] {
        let mut d = call.clone();
        d.extend_from_slice(bad);
        blind(&review(1, UR2, ETH, d));
    }
    // a tag after a call that is itself malformed is still Blind
    let mut d = call[..call.len() - 1].to_vec();
    d.extend_from_slice(&tag);
    blind(&review(1, UR2, ETH, d));
    // SWEEP amountMin wider than the router's uint160
    let inp = (ad(USDC), msg_sender(), AU256::from(1) << 160).abi_encode_params();
    blind(&review(1, UR2, 0, execute(&[C::SWEEP], vec![inp], Some(NOW + 60))));
    // v3 path with a partial trailing hop (the router ignores it)
    let mut path = v3_path(&[WETH, USDC], &[500]).to_vec();
    path.extend_from_slice(&[0u8; 5]);
    let inp = (msg_sender(), u(1), u(1), Bytes::from(path), true).abi_encode_params();
    blind(&review(1, UR2, 0, execute(&[C::V3_SWAP_EXACT_IN], vec![inp], Some(NOW + 60))));
    // v2 path of one token
    let inp = (msg_sender(), u(1), u(1), vec![ad(WETH)], true).abi_encode_params();
    blind(&review(1, UR2, 0, execute(&[C::V2_SWAP_EXACT_IN], vec![inp], Some(NOW + 60))));
}

#[test]
fn blind_on_unbounded_amounts() {
    // v3 exact-in of the router's balance, paid by the user
    let path = v3_path(&[USDC, WETH], &[500]);
    let inp = (msg_sender(), contract_balance(), u(1), path.clone(), true).abi_encode_params();
    blind(&review(1, UR2, 0, execute(&[C::V3_SWAP_EXACT_IN], vec![inp], Some(NOW + 60))));
    // ... fine when the router pays
    let inp = (msg_sender(), contract_balance(), u(1), path, false).abi_encode_params();
    full(&review(1, UR2, 0, execute(&[C::V3_SWAP_EXACT_IN], vec![inp], Some(NOW + 60))));
    // PAY_PORTION above 100%
    let inp = (ad(USDC), msg_sender(), u(10_001)).abi_encode_params();
    blind(&review(1, UR2, 0, execute(&[C::PAY_PORTION], vec![inp], Some(NOW + 60))));
    // ... and 0 on v1.2 (reverts there)
    let inp = (ad(USDC), msg_sender(), u(0)).abi_encode_params();
    full(&review(1, UR2, 0, execute(&[C::PAY_PORTION], vec![inp.clone()], Some(NOW + 60))));
    blind(&review(1, UR12, 0, execute(&[C::PAY_PORTION], vec![inp], Some(NOW + 60))));
    // v4 SETTLE of the router's balance, paid by the user
    let v4 = v4_input(&[A::SETTLE], vec![(ad(USDC), contract_balance(), true).abi_encode_params()]);
    blind(&review(1, UR2, 0, execute(&[C::V4_SWAP], vec![v4], Some(NOW + 60))));
}

#[test]
fn blind_on_unsupported_or_malformed_v4() {
    let swap = ExactInputSingleParams {
        poolKey: eth_usdc_pool(ZERO),
        zeroForOne: true,
        amountIn: ETH,
        amountOutMinimum: 1,
        hookData: Bytes::new(),
    };
    let run = |actions: &[u8], params: Vec<Vec<u8>>| {
        review(1, UR2, ETH, execute(&[C::V4_SWAP], vec![v4_input(actions, params)], Some(NOW + 60)))
    };
    let settle = (Address::ZERO, u(ETH)).abi_encode_params();
    let take = (ad(USDC), u(1)).abi_encode_params();
    let plan = [A::SWAP_EXACT_IN_SINGLE, A::SETTLE_ALL, A::TAKE_ALL];
    full(&run(&plan, vec![swap.abi_encode(), settle.clone(), take.clone()]));
    // V4Router rejects liquidity, DONATE, SETTLE_PAIR, TAKE_PAIR,
    // CLOSE_CURRENCY, CLEAR_OR_TAKE, SWEEP, WRAP, UNWRAP and 6909 actions.
    for a in [0x00u8, 0x02, 0x0a, 0x0d, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x40] {
        blind(&run(
            &[A::SWAP_EXACT_IN_SINGLE, a, A::TAKE_ALL],
            vec![swap.abi_encode(), settle.clone(), take.clone()],
        ));
    }
    // actions / params mismatch
    blind(&run(&plan[..2], vec![swap.abi_encode(), settle.clone(), take.clone()]));
    // trailing byte inside one action's params
    let mut long = settle.clone();
    long.push(0);
    blind(&run(&plan, vec![swap.abi_encode(), long, take.clone()]));
    // struct encoded without its leading offset
    blind(&run(&plan, vec![swap.abi_encode()[32..].to_vec(), settle.clone(), take.clone()]));
    // unsorted pool key
    let mut bad = swap.clone();
    bad.poolKey = pool(USDC, ZERO, 500, 10, ZERO);
    blind(&run(&plan, vec![bad.abi_encode(), settle.clone(), take.clone()]));
    // fee above 100% that is not the dynamic-fee flag
    let mut bad = swap.clone();
    bad.poolKey.fee = U24::from(1_000_001u32);
    blind(&run(&plan, vec![bad.abi_encode(), settle.clone(), take.clone()]));
    // int24 tickSpacing that is not sign-extended (offset word + 3 words)
    let mut dirty = swap.abi_encode();
    let w = 32 + 3 * 32;
    let mut x = [0u8; 32];
    x[29..].copy_from_slice(&[0xff, 0xff, 0xf6]);
    dirty[w..w + 32].copy_from_slice(&x);
    blind(&run(&plan, vec![dirty, settle.clone(), take.clone()]));
    // a properly encoded negative tick spacing is shown as such
    let mut neg = swap.clone();
    neg.poolKey.tickSpacing = I24::try_from(-10).unwrap();
    let r = run(&plan, vec![neg.abi_encode(), settle, take]);
    full(&r);
    assert!(r.text.contains("tick -10"), "{}", r.text);
}

/// `cargo test --test clear_uniswap print_examples -- --ignored --nocapture`
#[test]
#[ignore]
fn print_examples() {
    let path = v3_path(&[WETH, USDC], &[500]);
    let data = execute(
        &[C::WRAP_ETH, C::V3_SWAP_EXACT_IN],
        vec![
            (this(), u(ETH)).abi_encode_params(),
            (msg_sender(), u(ETH), u(3_000_000_000), path, false).abi_encode_params(),
        ],
        Some(NOW + 1800),
    );
    show(&review(1, UR2, ETH, data).review);
    show(&review_real("v4_exact_out").review);
}

/// Bit flips and truncations of real calldata never panic, and whatever is
/// still decoded still paginates.
#[test]
fn mutated_real_calldata_is_handled() {
    let own = [a20(ME)];
    let ctx = EthCtx { own: &own, now: Some(NOW) };
    let mut seed: u64 = 0x2545f4914f6cdd1d;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for name in REAL {
        let (t, _) = load(name);
        let data = hex::decode(&t.input[2..]).unwrap();
        for _ in 0..300 {
            let mut d = data.clone();
            let i = (next() % d.len() as u64) as usize;
            if next() % 8 == 0 {
                d.truncate(i);
            } else {
                d[i] ^= 1 << (next() % 8);
            }
            let (r, _) = review_eth_tx(&tx_payload(t.chain_id, &t.to, 0, d), &ctx).unwrap();
            assert_fits(&r);
        }
    }
}

/// A share of at most 1% paid to someone else is an informational fee (plain
/// Yes/No); above 1% it is a payment to another account (typed "yes").
#[test]
fn small_portion_is_a_fee_large_one_is_a_payment() {
    let plan = |bips: u64| {
        execute(
            &[C::WRAP_ETH, C::PAY_PORTION, C::SWEEP],
            vec![
                (this(), u(ETH)).abi_encode_params(),
                (ad(WETH), ad(OTHER), u(bips as u128)).abi_encode_params(),
                (ad(WETH), msg_sender(), u(0)).abi_encode_params(),
            ],
            Some(NOW + 60),
        )
    };
    let r = review(1, UR2, ETH, plan(100));
    full(&r);
    assert!(r.text.contains("#2 Fee: 1% of router's WETH"), "{}", r.text);
    assert_eq!(r.review.badges, vec![Badge::Fee("1%".into())], "{}", r.text);
    assert_eq!(policy::confirmation(&r.review, policy::BlindSign::Off), policy::Confirm::YesNo);

    let r = review(1, UR2, ETH, plan(101));
    full(&r);
    assert!(r.text.contains("#2 Pay 1.01% of router's WETH"), "{}", r.text);
    assert!(r.review.badges.contains(&Badge::PaysThirdParty));
    assert!(!r.review.badges.iter().any(|b| matches!(b, Badge::Fee(_))));
    assert_eq!(policy::confirmation(&r.review, policy::BlindSign::Off), policy::Confirm::Typed("yes"));
}

/// Two more mainnet trades carrying the 22-byte "unix" tag (both reverted on
/// chain; the calldata is what matters). One pays a 0.01% fee to a third
/// party, shown as a fee rather than a payment warning.
#[test]
fn real_frontend_tagged_trades() {
    for name in ["unix_tag", "unix_tag_fee"] {
        let r = review_real(name);
        full(&r);
        assert!(r.text.contains("Extra data:\n22-byte frontend tag, ignored by the router"), "{}", r.text);
        println!("--- {}\n{}", name, r.text);
    }
    let r = review_real("unix_tag_fee");
    assert!(r.review.badges.contains(&Badge::Fee("0.01%".into())), "{}", r.text);
    assert!(r.text.contains("Fee to:\n0xFb79eBa7fbE8Df42E5e4551BEc542C53Fa817804"), "{}", r.text);
    assert!(!r.review.badges.contains(&Badge::PaysThirdParty), "{}", r.text);
}

/// No real trade leaves funds behind in the router.
#[test]
fn real_transactions_leave_nothing_in_router() {
    let dir = format!("{}/tests/data/uniswap", env!("CARGO_MANIFEST_DIR"));
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let name = e.unwrap().path().file_stem().unwrap().to_string_lossy().to_string();
        let r = review_real(&name);
        assert!(!r.review.badges.contains(&Badge::FundsLeftInRouter), "{}\n{}", name, r.text);
        assert!(!r.text.contains("Left in router"), "{}\n{}", name, r.text);
        n += 1;
    }
    assert!(n >= 10);
}

/// Funds that reach the router and are never swept or refunded can be taken
/// by anyone's next call: always a typed "yes", even when every step decodes.
#[test]
fn funds_left_in_router_force_typed_yes() {
    let typed = |r: &Run| {
        assert!(r.review.badges.contains(&Badge::FundsLeftInRouter), "{}", r.text);
        assert!(r.text.contains("Left in router"), "{}", r.text);
        assert_eq!(policy::confirmation(&r.review, policy::BlindSign::Off), policy::Confirm::Typed("yes"), "{}", r.text);
    };
    // Wrap all the ETH sent, to the router, and stop.
    let r = review(1, UR2, 10 * ETH, execute(&[C::WRAP_ETH], vec![(this(), contract_balance()).abi_encode_params()], Some(NOW + 60)));
    typed(&r);
    assert!(r.text.contains("Left in router: 10 WETH"), "{}", r.text);
    // A 1% "fee" on the ETH sent; the other 99% stays behind.
    let r = review(1, UR2, 10 * ETH, execute(&[C::PAY_PORTION], vec![(ad(ZERO), ad(OTHER), u(100)).abi_encode_params()], Some(NOW + 60)));
    typed(&r);
    assert!(r.text.contains("Left in router: 9.9 ETH"), "{}", r.text);
    // Permit2 pull into the router, never spent.
    let r = review(1, UR2, 0, execute(&[C::PERMIT2_TRANSFER_FROM], vec![(ad(USDC), this(), U160::from(1_000_000_000u64)).abi_encode_params()], Some(NOW + 60)));
    typed(&r);
    // Exact-out from router's WETH without the refund: the unspent rest stays.
    let r = review(
        1,
        UR2,
        ETH,
        execute(
            &[C::WRAP_ETH, C::V3_SWAP_EXACT_OUT],
            vec![
                (this(), u(ETH)).abi_encode_params(),
                (msg_sender(), u(1_000_000), u(ETH), v3_path(&[USDC, WETH], &[500]), false).abi_encode_params(),
            ],
            Some(NOW + 60),
        ),
    );
    typed(&r);
    assert!(r.text.contains("unknown amount of WETH"), "{}", r.text);
}

/// Each portion is at most 1%, but together they take ~13%.
#[test]
fn many_small_fees_are_summed() {
    let mut cmds = vec![C::WRAP_ETH];
    let mut ins = vec![(this(), contract_balance()).abi_encode_params()];
    for _ in 0..14 {
        cmds.push(C::PAY_PORTION);
        ins.push((ad(WETH), ad(OTHER), u(100)).abi_encode_params());
    }
    cmds.push(C::SWEEP);
    ins.push((ad(WETH), msg_sender(), U160::from(0u64)).abi_encode_params());
    let r = review(1, UR2, 10 * ETH, execute(&cmds, ins, Some(NOW + 60)));
    assert!(r.review.badges.contains(&Badge::FeesTotal("14%".into())), "{}", r.text);
    assert!(r.text.contains("Fees total: up to 14% of the trade"), "{}", r.text);
    assert!(!r.review.badges.contains(&Badge::FundsLeftInRouter), "{}", r.text);
    assert_eq!(policy::confirmation(&r.review, policy::BlindSign::Off), policy::Confirm::Typed("yes"));
}

#[test]
fn fees_split_across_eth_and_weth_are_summed() {
    // 1% of the ETH, wrap the rest, 1% of the WETH: about 2% in total.
    let data = execute(
        &[C::PAY_PORTION, C::WRAP_ETH, C::PAY_PORTION, C::SWEEP],
        vec![
            (ad(ZERO), ad(OTHER), u(100)).abi_encode_params(),
            (this(), contract_balance()).abi_encode_params(),
            (ad(WETH), ad(OTHER), u(100)).abi_encode_params(),
            (ad(WETH), msg_sender(), U160::from(0u64)).abi_encode_params(),
        ],
        Some(NOW + 60),
    );
    let r = review(1, UR2, 10 * ETH, data);
    assert!(r.review.badges.contains(&Badge::FeesTotal("2%".into())), "{}", r.text);
    assert!(r.text.contains("up to 2% of the trade"), "{}", r.text);
    assert_eq!(policy::confirmation(&r.review, policy::BlindSign::Off), policy::Confirm::Typed("yes"));
}

#[test]
fn v4_native_exact_in_without_sweep_leaves_nothing() {
    // msg.value == amountIn: SETTLE_ALL pays exactly the swap's input.
    let swap = ExactInputSingleParams {
        poolKey: pool(ZERO, USDC, 500, 10, ZERO),
        zeroForOne: true,
        amountIn: ETH,
        amountOutMinimum: 3_000_000_000,
        hookData: Bytes::new(),
    };
    let actions = [A::SWAP_EXACT_IN_SINGLE, A::SETTLE_ALL, A::TAKE_ALL];
    let params = |max: u128| {
        vec![swap.abi_encode(), (Address::ZERO, u(max)).abi_encode_params(), (ad(USDC), u(3_000_000_000)).abi_encode_params()]
    };
    let r = review(1, UR2, ETH, execute(&[C::V4_SWAP], vec![v4_input(&actions, params(ETH))], Some(NOW + 600)));
    assert!(!r.review.badges.contains(&Badge::FundsLeftInRouter), "{}", r.text);
    // Sending more ETH than the swap uses, with no sweep, is still flagged.
    let r = review(1, UR2, 2 * ETH, execute(&[C::V4_SWAP], vec![v4_input(&actions, params(2 * ETH))], Some(NOW + 600)));
    assert!(r.review.badges.contains(&Badge::FundsLeftInRouter), "{}", r.text);
}

// ---------------------------------------------------------------- minimum output

const DAI: &str = "0x6B175474E89094C44Da98b954EedeAC495271d0F";

fn assert_no_minimum(r: &Run, what: &str) {
    full(r);
    assert!(r.review.badges.contains(&Badge::NoMinimumOut), "{}\n{}", what, r.text);
    assert!(r.text.contains("WARNING: NO REAL MINIMUM: you could get nothing for this swap\n"), "{}", r.text);
    assert_eq!(policy::confirmation(&r.review, policy::BlindSign::Off), policy::Confirm::Typed("yes"), "{}", what);
}

/// 1000 WETH for a minimum of `min` DAI (raw), paid by the user.
fn weth_for_dai(min: u128, to: Address) -> Vec<u8> {
    (to, u(1000 * ETH), u(min), v3_path(&[WETH, DAI], &[10_000]), true).abi_encode_params()
}

#[test]
fn swap_without_a_real_minimum_is_flagged() {
    for min in [0, 1, 1_000_000_000_000] {
        let data = execute(&[C::V3_SWAP_EXACT_IN], vec![weth_for_dai(min, msg_sender())], Some(NOW + 60));
        assert_no_minimum(&review(1, UR2, 0, data), &format!("min {}", min));
    }
    // An ordinary minimum: plain yes/no, as before.
    let data = execute(&[C::V3_SWAP_EXACT_IN], vec![weth_for_dai(3_000_000 * ETH, msg_sender())], Some(NOW + 60));
    let r = review(1, UR2, 0, data);
    full(&r);
    assert!(r.review.badges.is_empty(), "{:?}", r.review.badges);
    assert_eq!(policy::confirmation(&r.review, policy::BlindSign::Off), policy::Confirm::YesNo);
    // Documented limit: a bad price is not detected (1 DAI for 1000 WETH).
    let data = execute(&[C::V3_SWAP_EXACT_IN], vec![weth_for_dai(ETH, msg_sender())], Some(NOW + 60));
    assert!(!review(1, UR2, 0, data).review.badges.contains(&Badge::NoMinimumOut));
    // Token with unknown decimals: raw units.
    let unknown = |min: u128| {
        let i = (msg_sender(), u(ETH), u(min), v3_path(&[WETH, UNKNOWN_TOKEN], &[3000]), true).abi_encode_params();
        review(1, UR2, 0, execute(&[C::V3_SWAP_EXACT_IN], vec![i], Some(NOW + 60)))
    };
    assert_no_minimum(&unknown(1000), "unknown token");
    assert!(!unknown(1001).review.badges.contains(&Badge::NoMinimumOut));
}

/// The minimum may be enforced by the last step instead of the swap, which is
/// how the Uniswap app builds fee-paying routes.
#[test]
fn minimum_checked_by_the_final_step_is_enough() {
    let plan = |sweep_min: u64| {
        let data = execute(
            &[C::V3_SWAP_EXACT_IN, C::PAY_PORTION, C::SWEEP],
            vec![
                (this(), u(ETH), u(0), v3_path(&[WETH, USDC], &[500]), true).abi_encode_params(),
                (ad(USDC), ad(OTHER), u(25)).abi_encode_params(),
                (ad(USDC), msg_sender(), U160::from(sweep_min)).abi_encode_params(),
            ],
            Some(NOW + 60),
        );
        review(1, UR2, 0, data)
    };
    let r = plan(2_990_000_000);
    full(&r);
    assert!(!r.review.badges.contains(&Badge::NoMinimumOut), "{}", r.text);
    assert_no_minimum(&plan(0), "sweep 0");
    // v4: the same with TAKE_ALL.
    let v4 = |min: u128| {
        let swap = ExactInputSingleParams {
            poolKey: eth_usdc_pool(ZERO),
            zeroForOne: true,
            amountIn: ETH,
            amountOutMinimum: 0,
            hookData: Bytes::new(),
        };
        let i = v4_input(
            &[A::SWAP_EXACT_IN_SINGLE, A::SETTLE_ALL, A::TAKE_ALL],
            vec![
                swap.abi_encode(),
                (Address::ZERO, u(ETH)).abi_encode_params(),
                (ad(USDC), u(min)).abi_encode_params(),
            ],
        );
        review(1, UR2, ETH, execute(&[C::V4_SWAP], vec![i], Some(NOW + 600)))
    };
    assert!(!v4(3_000_000_000).review.badges.contains(&Badge::NoMinimumOut));
    assert_no_minimum(&v4(0), "v4 take 0");
}

/// Something else coming back to the user must not hide a swap that
/// guarantees nothing.
#[test]
fn decoy_receipts_do_not_hide_a_missing_minimum() {
    // The user's own 5 DAI, pulled into the router and swept back with it.
    let data = execute(
        &[C::PERMIT2_TRANSFER_FROM, C::V3_SWAP_EXACT_IN, C::SWEEP],
        vec![
            (ad(DAI), this(), U160::from(5 * ETH)).abi_encode_params(),
            weth_for_dai(0, this()),
            (ad(DAI), msg_sender(), U160::from(0u64)).abi_encode_params(),
        ],
        Some(NOW + 60),
    );
    let r = review(1, UR2, 0, data);
    assert!(r.text.contains("You receive (at least): 5 DAI"), "{}", r.text);
    assert_no_minimum(&r, "own DAI returned");
    // 1 ETH wrapped back to the user.
    let data = execute(
        &[C::WRAP_ETH, C::V3_SWAP_EXACT_IN],
        vec![(msg_sender(), u(ETH)).abi_encode_params(), weth_for_dai(0, msg_sender())],
        Some(NOW + 60),
    );
    assert_no_minimum(&review(1, UR2, ETH, data), "wrapped ETH");
    // A second, honest swap that sells a little of the first one's output.
    let small = (msg_sender(), u(ETH), u(990_000), v3_path(&[DAI, USDC], &[100]), true).abi_encode_params();
    let data = execute(&[C::V3_SWAP_EXACT_IN, C::V3_SWAP_EXACT_IN], vec![weth_for_dai(0, msg_sender()), small], Some(NOW + 60));
    assert_no_minimum(&review(1, UR2, 0, data), "second swap");
    // The output goes to someone else.
    let data = execute(&[C::V3_SWAP_EXACT_IN], vec![weth_for_dai(3_000_000 * ETH, ad(OTHER))], Some(NOW + 60));
    let r = review(1, UR2, 0, data);
    assert_no_minimum(&r, "paid to a third party");
    assert!(r.review.badges.contains(&Badge::PaysThirdParty));
}

/// The new warnings hit only recorded mainnet / Base trades that really were
/// signed with nothing guaranteed to the signer, and each of those needed the
/// typed word before too: no recorded trade changes its confirmation.
#[test]
fn real_transactions_do_not_gain_a_confirmation() {
    let (mut full_count, mut hits) = (0, Vec::new());
    for name in REAL {
        let r = review_real(name);
        println!("{}: {:?} {:?}", name, policy::confirmation(&r.review, policy::BlindSign::Off), r.review.badges);
        if r.review.coverage != Coverage::Full {
            continue;
        }
        full_count += 1;
        assert!(!r.review.badges.contains(&Badge::UnknownSpender), "{}\n{}", name, r.text);
        let flagged = r.review.badges.contains(&Badge::NoMinimumOut);
        if flagged {
            assert!(r.text.contains("nothing guaranteed"), "{}\n{}", name, r.text);
            let others = r.review.badges.iter().any(|b| b.is_warning() && *b != Badge::NoMinimumOut);
            assert!(others, "{} newly needs the typed word\n{}", name, r.text);
            hits.push(*name);
        }
    }
    assert!(full_count >= 10);
    hits.sort();
    // One set no minimum; the other pays the output to another address.
    assert_eq!(hits, vec!["permit_v4_take", "v4_eth_in_sweep"]);
}
