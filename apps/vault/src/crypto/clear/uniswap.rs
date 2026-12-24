//! Uniswap Universal Router decoder (spec §2.8 / §6.4, owner decision D11).
//!
//! `execute(bytes commands, bytes[] inputs[, uint256 deadline])` runs a list of
//! one-byte commands, each with its own ABI-encoded input; `V4_SWAP` carries a
//! second list of Uniswap v4 actions. ERC-7730 cannot describe this, so the
//! decoder is firmware.
//!
//! Ground truth is the verified source of the deployed routers (Sourcify;
//! the chain-1 and chain-8453 deployments have identical sources):
//! - UR v2: Uniswap/universal-router tag `2.0.0`, commit 3663f6db6e2fe121753cd2d899699c2dc75dca86, with
//!   v4-periphery at 444c526b77d804590f0d7bc5a481af5a3277c952 (`Actions.sol`, `V4Router.sol`,
//!   `CalldataDecoder.sol`).
//! - UR v1.2: commit 08ec7348b1299410025d3885899314e40ceb66a1. Commands below 0x10 and `EXECUTE_SUB_PLAN`
//!   match v2; 0x10.. are NFT commands (Blind).
//!
//! The router reads its inputs with hand-written assembly that is laxer than
//! the ABI (dirty high bits, masked offsets, ignored trailing bytes). Every
//! input here must instead be the exact canonical ABI encoding
//! (`abi::decode` re-encodes and compares), so anything the router could read
//! differently from us is rejected.
//!
//! Coverage is all-or-nothing: any unknown or unsupported command or action,
//! the allow-revert flag on a value-moving command, a non-canonical command
//! byte, or any argument outside what is understood makes `decode` return
//! `None`, and the whole call is shown as Blind. Nothing is ever partly shown.
//!
//! The "You send / You receive (at least)" summary is a bound the contracts
//! enforce, not an estimate: sends are the tx value plus amounts pulled from
//! the signer (exact, or a checked maximum), receives are checked minimums
//! paid to the signer. Amounts the contracts do not bound are left out of the
//! receive side (it can only under-state) and make the call Blind on the send
//! side.

use super::abi::{self, AbiType as T, AbiValue};
use super::eth_calls::{
    DecodedCall, EthCtx, addr_value, approval, deadline, permit2_expiration, token_amount, token_field,
};
use super::tokens::{evm_token, h20};
use super::u256::U256;
use super::{Badge, Field};
use crate::crypto::eth::address::to_checksum;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrVersion {
    /// `0x3fC9…` (2023): Uniswap v2/v3 + NFT commands.
    V1_2,
    /// `0x66a9…` / `0x6fF5…` (2025): adds Uniswap v4 (`V4_SWAP` = 0x10).
    V2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UniversalRouter {
    pub chain_id: u64,
    pub address: [u8; 20],
    pub version: UrVersion,
    /// The router's `WETH9` immutable (checked in the deployed bytecode).
    pub weth: [u8; 20],
}

const WETH_MAINNET: [u8; 20] = h20("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
const WETH_BASE: [u8; 20] = h20("0x4200000000000000000000000000000000000006");

/// The only contracts this decoder runs for (spec §6.1; Base addresses from
/// Sourcify chain 8453, checked 2026-12-02 together with the WETH9 / Permit2
/// immutables in each router's runtime code).
pub const ROUTERS: &[UniversalRouter] = &[
    UniversalRouter {
        chain_id: 1,
        address: h20("0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af"),
        version: UrVersion::V2,
        weth: WETH_MAINNET,
    },
    UniversalRouter {
        chain_id: 1,
        address: h20("0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD"),
        version: UrVersion::V1_2,
        weth: WETH_MAINNET,
    },
    UniversalRouter {
        chain_id: 8453,
        address: h20("0x6fF5693b99212Da76ad316178A184AB56D299b43"),
        version: UrVersion::V2,
        weth: WETH_BASE,
    },
    UniversalRouter {
        chain_id: 8453,
        address: h20("0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD"),
        version: UrVersion::V1_2,
        weth: WETH_BASE,
    },
];

pub fn router(chain_id: u64, to: &[u8; 20]) -> Option<&'static UniversalRouter> {
    ROUTERS.iter().find(|r| r.chain_id == chain_id && &r.address == to)
}

pub const SIG_EXECUTE_DEADLINE: &str = "execute(bytes,bytes[],uint256)";
pub const SIG_EXECUTE: &str = "execute(bytes,bytes[])";

/// Command bytes (`Commands.sol`), identical in v1.2 and v2 except where noted.
pub mod command {
    pub const FLAG_ALLOW_REVERT: u8 = 0x80;
    pub const COMMAND_TYPE_MASK: u8 = 0x3f;
    pub const V3_SWAP_EXACT_IN: u8 = 0x00;
    pub const V3_SWAP_EXACT_OUT: u8 = 0x01;
    pub const PERMIT2_TRANSFER_FROM: u8 = 0x02;
    pub const PERMIT2_PERMIT_BATCH: u8 = 0x03;
    pub const SWEEP: u8 = 0x04;
    pub const TRANSFER: u8 = 0x05;
    pub const PAY_PORTION: u8 = 0x06;
    pub const V2_SWAP_EXACT_IN: u8 = 0x08;
    pub const V2_SWAP_EXACT_OUT: u8 = 0x09;
    pub const PERMIT2_PERMIT: u8 = 0x0a;
    pub const WRAP_ETH: u8 = 0x0b;
    pub const UNWRAP_WETH: u8 = 0x0c;
    pub const PERMIT2_TRANSFER_FROM_BATCH: u8 = 0x0d;
    pub const BALANCE_CHECK_ERC20: u8 = 0x0e;
    /// v2 only (v1.2: SEAPORT_V1_5).
    pub const V4_SWAP: u8 = 0x10;
    pub const EXECUTE_SUB_PLAN: u8 = 0x21;
}

/// Uniswap v4 actions (`Actions.sol`) that `V4Router` accepts; every other
/// action reverts there with `UnsupportedAction` and is Blind here.
pub mod action {
    pub const SWAP_EXACT_IN_SINGLE: u8 = 0x06;
    pub const SWAP_EXACT_IN: u8 = 0x07;
    pub const SWAP_EXACT_OUT_SINGLE: u8 = 0x08;
    pub const SWAP_EXACT_OUT: u8 = 0x09;
    pub const SETTLE: u8 = 0x0b;
    pub const SETTLE_ALL: u8 = 0x0c;
    pub const TAKE: u8 = 0x0e;
    pub const TAKE_ALL: u8 = 0x0f;
    pub const TAKE_PORTION: u8 = 0x10;
}

/// `ActionConstants` / `Constants`: recipient flags and amount sentinels.
const MSG_SENDER: [u8; 20] = h20("0x0000000000000000000000000000000000000001");
const ADDRESS_THIS: [u8; 20] = h20("0x0000000000000000000000000000000000000002");
fn contract_balance() -> U256 { U256::pow2(255) }

/// Limits that keep a review short enough to read (and bound the work).
const MAX_COMMANDS: usize = 16;
const MAX_ACTIONS: usize = 16;
const MAX_HOPS: usize = 6;
const BIPS: u64 = 10_000;
/// A PAY_PORTION of at most this share (1%) to someone else is shown as a
/// fee, without the "pays out to an address that is not yours" warning. The share is
/// already deducted from "You receive (at least)".
const MAX_FEE_BIPS: u64 = 100;

/// Is `v` of an asset with `decimals` (None: unknown token) too little to be
/// a real minimum output?
///
/// The device has no prices, so this only tells "a minimum was set" from "a
/// token amount was filled in to get past a zero check": at most one
/// millionth of a whole unit (100 satoshi of WBTC, 1e-6 ETH, the smallest
/// unit of USDC), or 1000 raw units when the decimals are unknown. Anything
/// above that passes, however bad the price: 0.01 USDC for 1000 WETH is not
/// caught. The user has to compare "You send" with "You receive".
pub fn is_dust(v: &U256, decimals: Option<u8>) -> bool {
    let limit = match decimals {
        Some(d) => 10u128.checked_pow((d as u32).saturating_sub(6)),
        None => Some(1000),
    };
    // No built-in token has the 45 decimals it would take to overflow.
    limit.map_or(false, |l| *v <= U256::from_u128(l))
}

/// Frontend tag some interfaces append after the ABI data: "unix" plus 18
/// bytes (a millisecond timestamp and 10 more bytes). The router never reads
/// past its arguments, so it cannot change what the call does; owner
/// decision 2026-12-02 accepts exactly this shape and shows that it is there.
const FRONTEND_TAG: &[u8; 4] = b"unix";
const FRONTEND_TAG_LEN: usize = 22;

fn strip_frontend_tag(data: &[u8]) -> (&[u8], bool) {
    if data.len() >= 4 + FRONTEND_TAG_LEN {
        let (call, tag) = data.split_at(data.len() - FRONTEND_TAG_LEN);
        if tag.starts_with(FRONTEND_TAG) {
            return (call, true);
        }
    }
    (data, false)
}
/// V4 LP fees are in pips (1e-6), capped at 100%; this value marks a pool
/// whose hook sets the fee per swap.
const V4_DYNAMIC_FEE: u32 = 0x80_0000;
const V4_MAX_FEE: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asset {
    /// The chain's native ETH (`address(0)` in v4 currencies and in
    /// SWEEP / TRANSFER / PAY_PORTION).
    Native,
    Token([u8; 20]),
}

/// Where a command sends funds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    You,
    /// The router itself: funds wait there for a later command.
    Router,
    Other([u8; 20]),
}

/// One Uniswap v4 pool hop, in route order.
struct Hop {
    to: Asset,
    fee: u32,
    tick_spacing: i64,
    hooks: [u8; 20],
    hook_data: usize,
}

/// Per-asset amounts (lower bounds unless stated otherwise).
#[derive(Default, Clone)]
struct Book(Vec<(Asset, U256)>);

impl Book {
    fn get(&self, a: Asset) -> U256 {
        self.0.iter().find(|(x, _)| *x == a).map(|(_, v)| *v).unwrap_or_default()
    }

    fn set(&mut self, a: Asset, v: U256) {
        match self.0.iter_mut().find(|(x, _)| *x == a) {
            Some(e) => e.1 = v,
            None => self.0.push((a, v)),
        }
    }

    fn add(&mut self, a: Asset, v: &U256) -> Option<()> {
        let n = self.get(a).checked_add(v)?;
        self.set(a, n);
        Some(())
    }

    fn sub(&mut self, a: Asset, v: &U256) {
        let n = self.get(a).saturating_sub(v);
        self.set(a, n);
    }

    /// Take everything (returns the bound, leaves zero).
    fn take(&mut self, a: Asset) -> U256 {
        let v = self.get(a);
        self.set(a, U256::ZERO);
        v
    }
}

/// Bounds on the v4 router's open deltas while walking one action plan:
/// `credit` is a lower bound on what the PoolManager owes the router,
/// `debt` an upper bound on what the router owes (None = unbounded).
#[derive(Default)]
struct V4State {
    credit: Book,
    /// What the router owes the pool: (asset, amount or unknown, the amount
    /// is exact rather than an upper bound).
    debt: Vec<(Asset, Option<U256>, bool)>,
}

impl V4State {
    fn debt(&self, a: Asset) -> Option<U256> {
        self.debt.iter().find(|(x, _, _)| *x == a).map(|(_, v, _)| *v).unwrap_or(Some(U256::ZERO))
    }

    /// The debt, if it is known exactly (exact-in swaps without hooks).
    fn exact_debt(&self, a: Asset) -> Option<U256> {
        match self.debt.iter().find(|(x, _, _)| *x == a) {
            Some((_, v, true)) => *v,
            Some(_) => None,
            None => Some(U256::ZERO),
        }
    }

    fn set_debt(&mut self, a: Asset, v: Option<U256>) {
        // A known zero (settled) is exact; anything else set here is a bound.
        let exact = v.map_or(false, |x| x.is_zero());
        match self.debt.iter_mut().find(|(x, _, _)| *x == a) {
            Some(e) => {
                e.1 = v;
                e.2 = exact;
            }
            None => self.debt.push((a, v, exact)),
        }
    }

    /// `exact`: the swap charges exactly `v` (otherwise at most `v`).
    fn add_debt(&mut self, a: Asset, v: &U256, exact: bool) {
        let was_exact = self.exact_debt(a).is_some();
        let d = self.debt(a).and_then(|d| d.checked_add(v));
        let exact = exact && was_exact && d.is_some();
        match self.debt.iter_mut().find(|(x, _, _)| *x == a) {
            Some(e) => {
                e.1 = d;
                e.2 = exact;
            }
            None => self.debt.push((a, d, exact)),
        }
    }
}

struct Dec<'a, 'b> {
    ur: &'static UniversalRouter,
    ctx: &'a EthCtx<'b>,
    /// Per-command fields and all badges.
    out: DecodedCall,
    /// (asset, amount, amount is only an upper bound).
    send: Vec<(Asset, U256, bool)>,
    /// Lower bounds of what reaches the signer.
    recv: Book,
    /// Lower bound of the router's own balances (it may hold more: anyone
    /// can send it tokens, which only raises what CONTRACT_BALANCE moves).
    held: Book,
    /// Some command spends ETH held by the router (i.e. the tx value).
    uses_router_eth: bool,
    /// Assets whose router balance may exceed `held` (it got a lower-bound
    /// amount, or paid an upper-bound one) and that no later command
    /// empties. Exact balances are tracked in `held` alone.
    loose: Vec<Asset>,
    /// Third-party portions (bips) per asset, summed.
    fees: Vec<(Asset, u64)>,
    swaps: usize,
    commands: usize,
    /// (input, output) of every swap, with WETH counted as ETH.
    traded: Vec<(Asset, Asset)>,
    /// Assets some command pays to the signer, even if nothing is guaranteed
    /// (WETH counted as ETH).
    paid_to_you: Vec<Asset>,
}

fn dec(types: &[T], input: &[u8]) -> Option<Vec<AbiValue>> { abi::decode(types, input).ok() }
fn addr(v: &AbiValue) -> Option<[u8; 20]> { v.as_address() }
fn uint(v: &AbiValue) -> Option<U256> { v.as_uint() }
fn currency(a: [u8; 20]) -> Asset { if a == [0u8; 20] { Asset::Native } else { Asset::Token(a) } }
fn arr(t: T) -> T { T::Array(Box::new(t)) }
fn max(a: U256, b: U256) -> U256 { if a > b { a } else { b } }

/// Fee in hundredths of a basis point (v3 / v4 pips) as a percentage.
fn pips_pct(fee: u32) -> String {
    let frac = format!("{:04}", fee % 10_000);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() { format!("{}%", fee / 10_000) } else { format!("{}.{}%", fee / 10_000, frac) }
}

fn bips_pct(bips: u32) -> String {
    let frac = format!("{:02}", bips % 100);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() { format!("{}%", bips / 100) } else { format!("{}.{}%", bips / 100, frac) }
}

impl<'a, 'b> Dec<'a, 'b> {
    fn chain(&self) -> u64 { self.ur.chain_id }

    fn heading(&mut self, label: &str, text: &str) {
        self.out.fields.push(Field::new("", format!("{} {}", label, text)));
    }

    fn field(&mut self, label: &str, value: String) { self.out.field(label, value); }

    fn name(&self, a: &Asset) -> String {
        match a {
            Asset::Native => "ETH".into(),
            Asset::Token(t) => match evm_token(self.chain(), t) {
                Some(k) => k.symbol.into(),
                None => to_checksum(t),
            },
        }
    }

    fn amount(&mut self, a: &Asset, v: &U256) -> String {
        match a {
            Asset::Native => format!("{} ETH", v.format_units(18)),
            Asset::Token(t) => token_amount(self.chain(), t, v, &mut self.out),
        }
    }

    fn amount_field(&mut self, label: &str, a: &Asset, v: &U256) {
        let s = self.amount(a, v);
        self.field(label, s);
    }

    fn asset_field(&mut self, a: &Asset) {
        match a {
            Asset::Native => self.field("Token", "ETH (native)".into()),
            Asset::Token(t) => token_field(self.chain(), t, &mut self.out),
        }
    }

    /// `mapped`: the command passes the address through the router's
    /// `map()` (MSG_SENDER / ADDRESS_THIS flags). `PERMIT2_TRANSFER_FROM_BATCH`
    /// does not, so there `address(1)` is a real (burn) address.
    fn who(&self, a: &[u8; 20], mapped: bool) -> Who {
        if mapped && *a == MSG_SENDER {
            Who::You
        } else if (mapped && *a == ADDRESS_THIS) || *a == self.ur.address {
            Who::Router
        } else if self.ctx.is_own(a) {
            Who::You
        } else {
            Who::Other(*a)
        }
    }

    fn who_field(&mut self, label: &str, w: Who) {
        let v = match w {
            Who::You => "you".to_string(),
            Who::Router => "router (intermediate)".to_string(),
            Who::Other(a) => {
                self.out.badge(if a == [0u8; 20] { Badge::ZeroAddress } else { Badge::PaysThirdParty });
                addr_value(self.chain(), &a, false)
            }
        };
        self.field(label, v);
    }

    /// PAY_PORTION / TAKE_PORTION: a share of at most 1% to someone else is
    /// shown as a fee (informational badge); anything else as a payment.
    fn portion(&mut self, label: &str, heading: &str, of: &str, asset: Asset, to: Who, bips: u32) {
        if let Who::Other(_) = to {
            match self.fees.iter_mut().find(|(x, _)| *x == asset) {
                Some(e) => e.1 += bips as u64,
                None => self.fees.push((asset, bips as u64)),
            }
        }
        match to {
            Who::Other(a) if bips as u64 <= MAX_FEE_BIPS && a != [0u8; 20] => {
                self.heading(label, &format!("Fee: {} of {}", bips_pct(bips), of));
                self.asset_field(&asset);
                self.field("Fee to", addr_value(self.chain(), &a, false));
                self.out.badge(Badge::Fee(bips_pct(bips)));
            }
            _ => {
                self.heading(label, heading);
                self.asset_field(&asset);
                self.who_field("To", to);
            }
        }
    }

    fn add_send(&mut self, a: Asset, v: &U256, at_most: bool) -> Option<()> {
        match self.send.iter_mut().find(|(x, _, _)| *x == a) {
            Some(e) => {
                e.1 = e.1.checked_add(v)?;
                e.2 |= at_most;
            }
            None => self.send.push((a, *v, at_most)),
        }
        Some(())
    }

    /// Funds (at least `v`) leave the router or the pool for `to`.
    fn deliver(&mut self, to: Who, a: Asset, v: &U256) -> Option<()> { self.deliver_x(to, a, v, false) }

    /// `exact`: exactly `v` arrives (not just at least).
    fn deliver_x(&mut self, to: Who, a: Asset, v: &U256, exact: bool) -> Option<()> {
        match to {
            Who::You => self.receive(a, v),
            Who::Router => {
                if !exact {
                    self.mark_loose(a);
                }
                self.held.add(a, v)
            }
            Who::Other(_) => Some(()),
        }
    }

    /// At least `v` of `a` reaches the signer.
    fn receive(&mut self, a: Asset, v: &U256) -> Option<()> {
        let c = self.merge_weth(a);
        if !self.paid_to_you.contains(&c) {
            self.paid_to_you.push(c);
        }
        self.recv.add(a, v)
    }

    /// ETH and WETH are the same thing for "what did the trade give me":
    /// wrapping is not a trade.
    fn merge_weth(&self, a: Asset) -> Asset {
        if a == Asset::Token(self.ur.weth) { Asset::Native } else { a }
    }

    fn note_swap(&mut self, i: Asset, o: Asset) {
        self.swaps += 1;
        let pair = (self.merge_weth(i), self.merge_weth(o));
        self.traded.push(pair);
    }

    /// Does a swap in this call leave the signer without a real minimum?
    ///
    /// Judged on the whole call, not per swap: routes normally set 0 on the
    /// inner swaps and check the total in the final SWEEP / UNWRAP / TAKE.
    /// Each asset the trade ends in (bought and not sold on, or bought and
    /// paid to the signer) must be guaranteed above dust, less what the
    /// signer put in of it: a token amount of their own going round through
    /// the router is not output.
    fn no_minimum_out(&self) -> bool {
        let total = |list: &mut dyn Iterator<Item = (Asset, U256)>, a: Asset| {
            list.filter(|(x, _)| self.merge_weth(*x) == a)
                .fold(U256::ZERO, |s, (_, v)| s.checked_add(&v).unwrap_or(U256::MAX))
        };
        let sent = |a: Asset| total(&mut self.send.iter().map(|(x, v, _)| (*x, *v)), a);
        let got = |a: Asset| total(&mut self.recv.0.iter().copied(), a);
        // Everything sent is guaranteed to come back (e.g. an arbitrage loop).
        if self.send.iter().all(|(a, _, _)| {
            let a = self.merge_weth(*a);
            got(a) >= sent(a)
        }) {
            return false;
        }
        self.traded.iter().map(|(_, o)| *o).any(|o| {
            let last = !self.traded.iter().any(|(i, _)| *i == o);
            if !last && !self.paid_to_you.contains(&o) {
                return false;
            }
            let decimals = match o {
                Asset::Native => Some(18),
                Asset::Token(t) => evm_token(self.chain(), &t).map(|k| k.decimals),
            };
            is_dust(&got(o).saturating_sub(&sent(o)), decimals)
        })
    }

    fn mark_loose(&mut self, a: Asset) {
        if !self.loose.contains(&a) {
            self.loose.push(a);
        }
    }

    /// A command moves the router's whole balance of `a` (returns the bound).
    fn take_all(&mut self, a: Asset) -> U256 {
        self.loose.retain(|x| *x != a);
        self.held.take(a)
    }

    /// The router spends at most `v` of `a`: what is left is unknown.
    fn spend_up_to(&mut self, a: Asset, v: &U256) {
        self.mark_loose(a);
        self.held.sub(a, v);
    }

    // ------------------------------------------------------------- plan

    fn plan(&mut self, commands: &[u8], inputs: &[AbiValue], depth: u8, prefix: &str) -> Option<()> {
        // `execute` reverts with LengthMismatch otherwise.
        if commands.is_empty() || commands.len() != inputs.len() {
            return None;
        }
        for (i, (&c, input)) in commands.iter().zip(inputs).enumerate() {
            self.commands += 1;
            if self.commands > MAX_COMMANDS {
                return None;
            }
            // Bit 0x40 is ignored by the router's mask: a second spelling of
            // the same command, so not canonical.
            if c & !(command::FLAG_ALLOW_REVERT | command::COMMAND_TYPE_MASK) != 0 {
                return None;
            }
            let allow_revert = c & command::FLAG_ALLOW_REVERT != 0;
            let kind = c & command::COMMAND_TYPE_MASK;
            // A failure that is allowed would silently skip a step the
            // summary counts on. Only approvals and checks may be optional.
            if allow_revert
                && !matches!(
                    kind,
                    command::PERMIT2_PERMIT | command::PERMIT2_PERMIT_BATCH | command::BALANCE_CHECK_ERC20
                )
            {
                return None;
            }
            let label = format!("{}{}", prefix, i + 1);
            self.command(kind, input.as_bytes()?, depth, &label, allow_revert)?;
        }
        Some(())
    }

    fn command(&mut self, kind: u8, input: &[u8], depth: u8, label: &str, allow_revert: bool) -> Option<()> {
        use command::*;
        let optional = if allow_revert { " (may fail)" } else { "" };
        match kind {
            V3_SWAP_EXACT_IN | V3_SWAP_EXACT_OUT | V2_SWAP_EXACT_IN | V2_SWAP_EXACT_OUT => {
                self.swap_v2v3(kind, input, label)
            }
            PERMIT2_TRANSFER_FROM => {
                let v = dec(&[T::Address, T::Address, T::Uint(160)], input)?;
                let token = Asset::Token(addr(&v[0])?);
                let amount = uint(&v[2])?;
                let to = self.who(&addr(&v[1])?, true);
                self.heading(label, "Move token from you (Permit2)");
                self.asset_field(&token);
                self.amount_field("Amount", &token, &amount);
                self.who_field("To", to);
                if to != Who::You {
                    self.add_send(token, &amount, false)?;
                    self.deliver_x(to, token, &amount, true)?;
                }
                Some(())
            }
            PERMIT2_TRANSFER_FROM_BATCH => {
                let v = dec(&[arr(T::Tuple(vec![T::Address, T::Address, T::Uint(160), T::Address]))], input)?;
                let items = v[0].as_array()?;
                if items.is_empty() || items.len() > MAX_HOPS {
                    return None;
                }
                self.heading(label, "Move tokens from you (Permit2)");
                for it in items {
                    let t = it.as_tuple()?;
                    let from = addr(&t[0])?;
                    // The router reverts unless `from` is the signer.
                    if !self.ctx.own.is_empty() && !self.ctx.is_own(&from) {
                        self.out.badge(Badge::NotYourAccount);
                    }
                    let token = Asset::Token(addr(&t[3])?);
                    let amount = uint(&t[2])?;
                    let to = self.who(&addr(&t[1])?, false);
                    self.asset_field(&token);
                    self.amount_field("Amount", &token, &amount);
                    self.field("From", addr_value(self.chain(), &from, self.ctx.is_own(&from)));
                    self.who_field("To", to);
                    if to != Who::You {
                        self.add_send(token, &amount, false)?;
                        self.deliver_x(to, token, &amount, true)?;
                    }
                }
                Some(())
            }
            PERMIT2_PERMIT => {
                let details = T::Tuple(vec![T::Address, T::Uint(160), T::Uint(48), T::Uint(48)]);
                let v = dec(&[T::Tuple(vec![details, T::Address, T::Uint(256)]), T::Bytes], input)?;
                let ps = v[0].as_tuple()?;
                self.heading(label, &format!("Permit2 approval{}", optional));
                self.permit(&[&ps[0]], &addr(&ps[1])?, &uint(&ps[2])?)
            }
            PERMIT2_PERMIT_BATCH => {
                let details = T::Tuple(vec![T::Address, T::Uint(160), T::Uint(48), T::Uint(48)]);
                let v = dec(&[T::Tuple(vec![arr(details), T::Address, T::Uint(256)]), T::Bytes], input)?;
                let pb = v[0].as_tuple()?;
                let items: Vec<&AbiValue> = pb[0].as_array()?.iter().collect();
                if items.is_empty() || items.len() > MAX_HOPS {
                    return None;
                }
                self.heading(label, &format!("Permit2 approvals{}", optional));
                self.permit(&items, &addr(&pb[1])?, &uint(&pb[2])?)
            }
            SWEEP => {
                let v = dec(&[T::Address, T::Address, T::Uint(160)], input)?;
                let asset = currency(addr(&v[0])?);
                let min = uint(&v[2])?;
                let to = self.who(&addr(&v[1])?, true);
                self.uses_router_eth |= asset == Asset::Native;
                self.heading(label, &format!("Send all router's {}", self.name(&asset)));
                self.asset_field(&asset);
                self.amount_field("At least", &asset, &min);
                self.who_field("To", to);
                // Sends the whole balance and reverts below `min`.
                let all = max(min, self.take_all(asset));
                self.deliver(to, asset, &all)
            }
            TRANSFER => {
                let v = dec(&[T::Address, T::Address, T::Uint(256)], input)?;
                let asset = currency(addr(&v[0])?);
                let value = uint(&v[2])?;
                let to = self.who(&addr(&v[1])?, true);
                self.uses_router_eth |= asset == Asset::Native;
                self.heading(label, "Pay from router");
                self.asset_field(&asset);
                if value == contract_balance() {
                    // ETH has no balance sentinel: that send would revert.
                    if asset == Asset::Native {
                        return None;
                    }
                    self.field("Amount", "router's entire balance".into());
                    let all = self.take_all(asset);
                    self.deliver(to, asset, &all)?;
                } else {
                    self.amount_field("Amount", &asset, &value);
                    self.held.sub(asset, &value);
                    self.deliver_x(to, asset, &value, true)?;
                }
                self.who_field("To", to);
                Some(())
            }
            PAY_PORTION => {
                let v = dec(&[T::Address, T::Address, T::Uint(256)], input)?;
                let asset = currency(addr(&v[0])?);
                let bips = uint(&v[2])?.to_u64()?;
                // v2 reverts above 100%, v1.2 also at 0.
                if bips > BIPS || (bips == 0 && self.ur.version == UrVersion::V1_2) {
                    return None;
                }
                let bips = bips as u32;
                let to = self.who(&addr(&v[1])?, true);
                self.uses_router_eth |= asset == Asset::Native;
                let of = format!("router's {}", self.name(&asset));
                self.portion(label, &format!("Pay {} of {}", bips_pct(bips), of), &of, asset, to, bips);
                // floor(balance * bips / 10000) leaves the router; both the
                // share and the rest only grow with the balance.
                let bal = self.held.get(asset);
                let share = bal.mul_div_small(bips, BIPS as u32)?;
                self.held.set(asset, bal.saturating_sub(&share));
                self.deliver(to, asset, &share)
            }
            WRAP_ETH => {
                let v = dec(&[T::Address, T::Uint(256)], input)?;
                let to = self.who(&addr(&v[0])?, true);
                let amount = uint(&v[1])?;
                let weth = Asset::Token(self.ur.weth);
                self.uses_router_eth = true;
                self.heading(label, "Wrap router's ETH to WETH");
                let (wrapped, exact) = if amount == contract_balance() {
                    self.field("Amount", "router's entire ETH balance".into());
                    let exact = !self.loose.contains(&Asset::Native);
                    (self.take_all(Asset::Native), exact)
                } else {
                    self.amount_field("Amount", &Asset::Native, &amount);
                    self.held.sub(Asset::Native, &amount);
                    (amount, true)
                };
                self.who_field("To", to);
                self.deliver_x(to, weth, &wrapped, exact)
            }
            UNWRAP_WETH => {
                let v = dec(&[T::Address, T::Uint(256)], input)?;
                let to = self.who(&addr(&v[0])?, true);
                let min = uint(&v[1])?;
                self.heading(label, "Unwrap all router's WETH to ETH");
                self.amount_field("At least", &Asset::Native, &min);
                self.who_field("To", to);
                let all = max(min, self.take_all(Asset::Token(self.ur.weth)));
                self.deliver(to, Asset::Native, &all)
            }
            BALANCE_CHECK_ERC20 => {
                let v = dec(&[T::Address, T::Address, T::Uint(256)], input)?;
                let owner = addr(&v[0])?;
                let token = Asset::Token(addr(&v[1])?);
                let min = uint(&v[2])?;
                self.heading(label, &format!("Check balance{}", optional));
                self.field("Owner", addr_value(self.chain(), &owner, self.ctx.is_own(&owner)));
                self.asset_field(&token);
                self.amount_field("At least", &token, &min);
                Some(())
            }
            V4_SWAP if self.ur.version == UrVersion::V2 => self.v4(input, label),
            EXECUTE_SUB_PLAN if depth == 0 => {
                let v = dec(&[T::Bytes, arr(T::Bytes)], input)?;
                self.heading(label, "Sub-plan:");
                let cmds = v[0].as_bytes()?.to_vec();
                self.plan(&cmds, v[1].as_array()?, depth + 1, &format!("{}.", label))
            }
            _ => None,
        }
    }

    /// Permit2 `PermitDetails` list + spender + sigDeadline, signed by the
    /// user (the router passes `msgSender()` as owner).
    fn permit(&mut self, details: &[&AbiValue], spender: &[u8; 20], sig_deadline: &U256) -> Option<()> {
        if spender != &self.ur.address {
            self.out.badge(Badge::ThirdPartySpender);
        }
        for det in details {
            let t = det.as_tuple()?;
            approval(self.chain(), self.ctx, &addr(&t[0])?, spender, &uint(&t[1])?, 160, &mut self.out);
            let exp = permit2_expiration(self.ctx, &uint(&t[2])?, &mut self.out);
            self.field("Expires", exp);
            self.field("Nonce", uint(&t[3])?.to_decimal());
        }
        let sd = deadline(self.ctx, sig_deadline, &mut self.out);
        self.field("Sig deadline", sd);
        Some(())
    }

    // ------------------------------------------------------------- v2 / v3

    fn swap_v2v3(&mut self, kind: u8, input: &[u8], label: &str) -> Option<()> {
        use command::*;
        let v3 = kind == V3_SWAP_EXACT_IN || kind == V3_SWAP_EXACT_OUT;
        let exact_in = kind == V3_SWAP_EXACT_IN || kind == V2_SWAP_EXACT_IN;
        let path_type = if v3 { T::Bytes } else { arr(T::Address) };
        let v = dec(&[T::Address, T::Uint(256), T::Uint(256), path_type, T::Bool], input)?;
        let to = self.who(&addr(&v[0])?, true);
        let (a1, a2) = (uint(&v[1])?, uint(&v[2])?);
        let payer_is_user = v[4].as_bool()?;

        // Tokens in trade order (input first) and v3 fees between them.
        let (mut tokens, mut fees) = if v3 {
            let p = v[3].as_bytes()?;
            // token(20) ‖ (fee(3) ‖ token(20))+; the router silently ignores
            // a partial trailing hop, so require the exact length.
            if p.len() < 43 || (p.len() - 20) % 23 != 0 {
                return None;
            }
            let hops = (p.len() - 20) / 23;
            let mut tokens = Vec::new();
            let mut fees = Vec::new();
            for i in 0..=hops {
                let mut t = [0u8; 20];
                t.copy_from_slice(&p[23 * i..23 * i + 20]);
                tokens.push(t);
                if i < hops {
                    let f = &p[23 * i + 20..23 * i + 23];
                    fees.push(Some(((f[0] as u32) << 16) | ((f[1] as u32) << 8) | f[2] as u32));
                }
            }
            (tokens, fees)
        } else {
            let p = v[3].as_array()?;
            let tokens = p.iter().map(addr).collect::<Option<Vec<_>>>()?;
            let fees = vec![None; tokens.len().saturating_sub(1)];
            (tokens, fees)
        };
        if tokens.len() < 2 || tokens.len() > MAX_HOPS + 1 || tokens.contains(&[0u8; 20]) {
            return None;
        }
        // A v3 exact-output path is encoded output first.
        if v3 && !exact_in {
            tokens.reverse();
            fees.reverse();
        }
        let tin = Asset::Token(tokens[0]);
        let tout = Asset::Token(*tokens.last()?);
        self.note_swap(tin, tout);
        self.heading(
            label,
            &format!(
                "Swap, Uniswap {}, exact {}",
                if v3 { "v3" } else { "v2" },
                if exact_in { "in" } else { "out" }
            ),
        );
        let payer = if payer_is_user { "you" } else { "router" };
        let out_min = if exact_in {
            if a1 == contract_balance() {
                // v3 would pull the router's balance *from the user*; v2
                // reverts. Neither is bounded by anything the user signs.
                if payer_is_user {
                    return None;
                }
                let s = format!("router's entire {} balance", self.name(&tin));
                self.field("Sell", s);
                self.take_all(tin);
            } else if a1.is_zero() && !v3 {
                // v2 ALREADY_PAID: input was sent to the pair earlier.
                self.field("Sell", "amount already sent to the pool".into());
            } else {
                self.amount_field("Sell", &tin, &a1);
                if payer_is_user {
                    self.add_send(tin, &a1, false)?;
                } else {
                    self.held.sub(tin, &a1);
                }
            }
            self.field("Paid by", payer.into());
            self.amount_field("Min out", &tout, &a2);
            a2
        } else {
            if a1 >= contract_balance() {
                return None;
            }
            self.amount_field("Buy", &tout, &a1);
            self.amount_field("Max in", &tin, &a2);
            self.field("Paid by", payer.into());
            if payer_is_user {
                self.add_send(tin, &a2, true)?;
            } else {
                self.spend_up_to(tin, &a2);
            }
            a1
        };
        let mut route = self.name(&tin);
        for (t, f) in tokens[1..].iter().zip(&fees) {
            route.push_str(&format!("\n-> {}", self.name(&Asset::Token(*t))));
            if let Some(f) = f {
                route.push_str(&format!(" ({})", pips_pct(*f)));
            }
        }
        self.field("Route", route);
        self.who_field("To", to);
        self.deliver(to, tout, &out_min)
    }

    // ------------------------------------------------------------- v4

    fn v4(&mut self, input: &[u8], label: &str) -> Option<()> {
        // Exactly what `decodeActionsRouterParams` accepts, minus its masking.
        let v = dec(&[T::Bytes, arr(T::Bytes)], input)?;
        let actions = v[0].as_bytes()?;
        let params = v[1].as_array()?;
        if actions.is_empty() || actions.len() != params.len() || actions.len() > MAX_ACTIONS {
            return None;
        }
        self.heading(label, "Uniswap v4:");
        let mut st = V4State::default();
        for (j, (&a, p)) in actions.iter().zip(params).enumerate() {
            let l = format!("{}.{}", label, j + 1);
            self.v4_action(a, p.as_bytes()?, &l, &mut st)?;
        }
        Some(())
    }

    fn pool_key_type() -> T { T::Tuple(vec![T::Address, T::Address, T::Uint(24), T::Int(24), T::Address]) }

    fn path_key_type() -> T { T::Tuple(vec![T::Address, T::Uint(24), T::Int(24), T::Address, T::Bytes]) }

    fn check_fee(fee: u32) -> Option<()> {
        if fee <= V4_MAX_FEE || fee == V4_DYNAMIC_FEE { Some(()) } else { None }
    }

    /// The router pays the PoolManager `amount` of `c` from its own balance.
    /// `upper`: `amount` is only an upper bound (None = unknown amount).
    fn router_pays(&mut self, c: Asset, amount: Option<U256>, upper: bool) {
        match amount {
            Some(a) if upper => self.spend_up_to(c, &a),
            Some(a) => self.held.sub(c, &a),
            None => {
                // Unknown share of the balance: nothing lower-bounded is left.
                self.mark_loose(c);
                self.held.take(c);
            }
        }
    }

    fn v4_action(&mut self, a: u8, p: &[u8], label: &str, st: &mut V4State) -> Option<()> {
        use action::*;
        match a {
            SWAP_EXACT_IN_SINGLE | SWAP_EXACT_OUT_SINGLE => {
                let v = dec(
                    &[T::Tuple(vec![Self::pool_key_type(), T::Bool, T::Uint(128), T::Uint(128), T::Bytes])],
                    p,
                )?;
                let s = v[0].as_tuple()?;
                let k = s[0].as_tuple()?;
                let (c0, c1) = (addr(&k[0])?, addr(&k[1])?);
                // PoolKey currencies are sorted; anything else names no pool.
                if c0 >= c1 {
                    return None;
                }
                let fee = uint(&k[2])?.to_u64()? as u32;
                Self::check_fee(fee)?;
                let zero_for_one = s[1].as_bool()?;
                let (cin, cout) =
                    if zero_for_one { (currency(c0), currency(c1)) } else { (currency(c1), currency(c0)) };
                let hop = Hop {
                    to: cout,
                    fee,
                    tick_spacing: k[3].as_i64()?,
                    hooks: addr(&k[4])?,
                    hook_data: s[4].as_bytes()?.len(),
                };
                self.v4_swap(
                    label,
                    a == SWAP_EXACT_IN_SINGLE,
                    cin,
                    vec![hop],
                    &uint(&s[2])?,
                    &uint(&s[3])?,
                    st,
                )
            }
            SWAP_EXACT_IN | SWAP_EXACT_OUT => {
                let v = dec(
                    &[T::Tuple(vec![T::Address, arr(Self::path_key_type()), T::Uint(128), T::Uint(128)])],
                    p,
                )?;
                let s = v[0].as_tuple()?;
                let edge = currency(addr(&s[0])?);
                let keys = s[1].as_array()?;
                if keys.is_empty() || keys.len() > MAX_HOPS {
                    return None;
                }
                let mut hops = Vec::new();
                let mut ics = Vec::new();
                for key in keys {
                    let k = key.as_tuple()?;
                    let fee = uint(&k[1])?.to_u64()? as u32;
                    Self::check_fee(fee)?;
                    ics.push(currency(addr(&k[0])?));
                    hops.push(Hop {
                        to: Asset::Native, // set below
                        fee,
                        tick_spacing: k[2].as_i64()?,
                        hooks: addr(&k[3])?,
                        hook_data: k[4].as_bytes()?.len(),
                    });
                }
                let n = hops.len();
                let cin = if a == SWAP_EXACT_IN {
                    // currencyIn -(path[0])-> path[0].ic -(path[1])-> path[1].ic …
                    for i in 0..n {
                        hops[i].to = ics[i];
                    }
                    edge
                } else {
                    // path[0].ic -(path[0])-> path[1].ic … -(path[n-1])-> currencyOut
                    for i in 0..n {
                        hops[i].to = if i + 1 < n { ics[i + 1] } else { edge };
                    }
                    ics[0]
                };
                self.v4_swap(label, a == SWAP_EXACT_IN, cin, hops, &uint(&s[2])?, &uint(&s[3])?, st)
            }
            SETTLE_ALL => {
                let v = dec(&[T::Address, T::Uint(256)], p)?;
                let c = currency(addr(&v[0])?);
                let max_amount = uint(&v[1])?;
                if c == Asset::Native {
                    // DeltaResolver settles native currency from the
                    // router's ETH, whoever the payer is.
                    self.uses_router_eth = true;
                    self.heading(label, "Pay pool, from router's ETH");
                    // An exact debt (exact-in swap, no hooks) is what is
                    // paid; the router then holds an exact remainder.
                    match st.exact_debt(c) {
                        Some(d) if d <= max_amount => self.router_pays(c, Some(d), false),
                        _ => self.router_pays(c, Some(max_amount), true),
                    }
                } else {
                    self.heading(label, "Pay pool, from you");
                    self.add_send(c, &max_amount, true)?;
                }
                self.asset_field(&c);
                self.amount_field("At most", &c, &max_amount);
                st.set_debt(c, Some(U256::ZERO));
                Some(())
            }
            SETTLE => {
                let v = dec(&[T::Address, T::Uint(256), T::Bool], p)?;
                let c = currency(addr(&v[0])?);
                let amount = uint(&v[1])?;
                let payer_is_user = v[2].as_bool()? && c != Asset::Native;
                if c == Asset::Native {
                    self.uses_router_eth = true;
                }
                self.heading(
                    label,
                    if payer_is_user { "Pay pool, from you" } else { "Pay pool, from router" },
                );
                self.asset_field(&c);
                if amount == contract_balance() {
                    // The router's balance, pulled from the user: unbounded.
                    if payer_is_user {
                        return None;
                    }
                    self.field("Amount", "router's entire balance".into());
                    self.take_all(c);
                } else if amount.is_zero() {
                    // OPEN_DELTA: whatever the router owes at this point.
                    self.field("Amount", "all that is owed".into());
                    let bound = st.debt(c);
                    if payer_is_user {
                        let bound = bound?;
                        self.amount_field("At most", &c, &bound);
                        self.add_send(c, &bound, true)?;
                    } else if let Some(d) = st.exact_debt(c) {
                        self.router_pays(c, Some(d), false);
                    } else {
                        self.router_pays(c, bound, true);
                    }
                    st.set_debt(c, Some(U256::ZERO));
                } else {
                    self.amount_field("Amount", &c, &amount);
                    if payer_is_user {
                        self.add_send(c, &amount, false)?;
                    } else {
                        self.router_pays(c, Some(amount), false);
                    }
                    let d = st.debt(c).map(|d| d.saturating_sub(&amount));
                    st.set_debt(c, d);
                }
                Some(())
            }
            TAKE_ALL => {
                let v = dec(&[T::Address, T::Uint(256)], p)?;
                let c = currency(addr(&v[0])?);
                let min = uint(&v[1])?;
                self.heading(label, "Take output, to you");
                self.asset_field(&c);
                self.amount_field("At least", &c, &min);
                // Takes the full credit and reverts below `min`.
                let got = max(min, st.credit.take(c));
                self.receive(c, &got)
            }
            TAKE => {
                let v = dec(&[T::Address, T::Address, T::Uint(256)], p)?;
                let c = currency(addr(&v[0])?);
                let to = self.who(&addr(&v[1])?, true);
                let amount = uint(&v[2])?;
                self.heading(label, "Take output");
                self.asset_field(&c);
                let got = if amount.is_zero() {
                    self.field("Amount", "all that is owed to router".into());
                    st.credit.take(c)
                } else {
                    self.amount_field("Amount", &c, &amount);
                    st.credit.sub(c, &amount);
                    // Taking more than the credit leaves a debt to settle.
                    st.add_debt(c, &amount, false);
                    amount
                };
                self.who_field("To", to);
                self.deliver(to, c, &got)
            }
            TAKE_PORTION => {
                let v = dec(&[T::Address, T::Address, T::Uint(256)], p)?;
                let c = currency(addr(&v[0])?);
                let to = self.who(&addr(&v[1])?, true);
                let bips = uint(&v[2])?.to_u64()?;
                if bips > BIPS {
                    return None;
                }
                let bips = bips as u32;
                self.portion(label, &format!("Take {} of output", bips_pct(bips)), "output", c, to, bips);
                let credit = st.credit.get(c);
                let share = credit.mul_div_small(bips, BIPS as u32)?;
                st.credit.set(c, credit.saturating_sub(&share));
                self.deliver(to, c, &share)
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn v4_swap(
        &mut self,
        label: &str,
        exact_in: bool,
        cin: Asset,
        hops: Vec<Hop>,
        amount: &U256,
        limit: &U256,
        st: &mut V4State,
    ) -> Option<()> {
        let cout = hops.last()?.to;
        let hooked = hops.iter().any(|h| h.hooks != [0u8; 20]);
        self.note_swap(cin, cout);
        self.heading(label, &format!("Swap, exact {}", if exact_in { "in" } else { "out" }));
        if exact_in {
            if amount.is_zero() {
                // OPEN_DELTA: the whole credit from an earlier step.
                let s = format!("all {} from earlier steps", self.name(&cin));
                self.field("Sell", s);
                st.credit.take(cin);
                if hooked {
                    st.set_debt(cin, None);
                }
            } else {
                self.amount_field("Sell", &cin, amount);
                st.credit.sub(cin, amount);
                // A hook may charge more than `amountIn` of the input.
                if hooked {
                    st.set_debt(cin, None);
                } else {
                    st.add_debt(cin, amount, true);
                }
            }
            self.amount_field("Min out", &cout, limit);
            // The router checks the output (hook deltas included).
            st.credit.add(cout, limit)?;
        } else {
            if amount.is_zero() {
                let s = format!("all {} owed", self.name(&cout));
                self.field("Buy", s);
                if !hooked {
                    st.set_debt(cout, Some(U256::ZERO));
                }
            } else {
                self.amount_field("Buy", &cout, amount);
                // With hooks the output delta is not checked by the router.
                if !hooked {
                    st.credit.add(cout, amount)?;
                }
            }
            self.amount_field("Max in", &cin, limit);
            // The router checks the input against amountInMaximum.
            st.credit.sub(cin, limit);
            st.add_debt(cin, limit, false);
        }
        // Intermediate currencies of hooked multi-hop routes can end up owed.
        if hooked {
            for h in &hops[..hops.len() - 1] {
                st.set_debt(h.to, None);
            }
        }
        let mut route = self.name(&cin);
        for h in &hops {
            let fee = if h.fee == V4_DYNAMIC_FEE { "dynamic fee".to_string() } else { pips_pct(h.fee) };
            route.push_str(&format!("\n-> {} ({}, tick {})", self.name(&h.to), fee, h.tick_spacing));
            if h.hooks != [0u8; 20] {
                self.out.badge(Badge::HookContract);
                route.push_str(&format!("\nhooks: {}", addr_value(self.chain(), &h.hooks, false)));
            }
            if h.hook_data != 0 {
                route.push_str(&format!("\nhook data: {} bytes", h.hook_data));
            }
        }
        self.field("Route", route);
        Some(())
    }
}

/// Decode a call to a Universal Router. `None` = Blind.
pub fn decode(ur: &'static UniversalRouter, value: u128, data: &[u8], ctx: &EthCtx) -> Option<DecodedCall> {
    let (data, tagged) = strip_frontend_tag(data);
    let (args, dl) = if let Ok(c) = abi::decode_call(SIG_EXECUTE_DEADLINE, data) {
        let dl = c.args[2].as_uint()?;
        (c.args, Some(dl))
    } else {
        (abi::decode_call(SIG_EXECUTE, data).ok()?.args, None)
    };
    let mut d = Dec {
        ur,
        ctx,
        out: DecodedCall::new(""),
        send: Vec::new(),
        recv: Book::default(),
        held: Book::default(),
        uses_router_eth: false,
        loose: Vec::new(),
        fees: Vec::new(),
        swaps: 0,
        commands: 0,
        traded: Vec::new(),
        paid_to_you: Vec::new(),
    };
    if value != 0 {
        let v = U256::from_u128(value);
        d.add_send(Asset::Native, &v, false)?;
        d.held.add(Asset::Native, &v)?;
    }
    let commands = args[0].as_bytes()?.to_vec();
    d.plan(&commands, args[1].as_array()?, 0, "#")?;

    let mut out = DecodedCall::new(if d.swaps > 0 { "Uniswap swap" } else { "Uniswap router" });
    out.field("Router", addr_value(ur.chain_id, &ur.address, false));
    let mut lines = Vec::new();
    for (a, v, at_most) in d.send.clone() {
        let s = d.amount(&a, &v);
        lines.push(if at_most { format!("up to {}", s) } else { s });
    }
    out.field("You send", if lines.is_empty() { "nothing".into() } else { lines.join("\n") });
    let mut lines = Vec::new();
    for (a, v) in d.recv.0.clone() {
        if !v.is_zero() {
            lines.push(d.amount(&a, &v));
        }
    }
    out.field(
        "You receive (at least)",
        if lines.is_empty() { "nothing guaranteed".into() } else { lines.join("\n") },
    );
    if d.no_minimum_out() {
        out.badge(Badge::NoMinimumOut);
    }
    match dl {
        Some(t) => {
            let s = deadline(ctx, &t, &mut out);
            out.field("Deadline", s);
        }
        None => out.field("Deadline", "none".into()),
    }
    if tagged {
        out.field("Extra data", format!("{}-byte frontend tag, ignored by the router", FRONTEND_TAG_LEN));
    }
    // ETH sent along that no command spends stays in the router, where
    // anyone can sweep it.
    if value != 0 && !d.uses_router_eth {
        out.badge(Badge::ValueToContract);
    }
    // Anything the router still holds when the call ends is free for the
    // next caller to take (the router keeps no per-user balances).
    let mut left = Vec::new();
    for (a, v) in d.held.0.clone() {
        if !v.is_zero() {
            let s = d.amount(&a, &v);
            left.push(if d.loose.contains(&a) { format!("at least {}", s) } else { s });
        } else if d.loose.contains(&a) {
            left.push(format!("unknown amount of {}", d.name(&a)));
        }
    }
    for a in d.loose.clone() {
        if !d.held.0.iter().any(|(x, _)| *x == a) {
            left.push(format!("unknown amount of {}", d.name(&a)));
        }
    }
    if !left.is_empty() {
        out.field("Left in router", left.join("\n"));
        out.badge(Badge::FundsLeftInRouter);
    }
    // Several portions of at most 1% each can add up to much more, also when
    // they are split across assets (1% in ETH + 1% in WETH is 2% of the
    // trade). Sum every third-party share, whatever the asset.
    let total: u64 = d.fees.iter().map(|(_, b)| *b).sum();
    if total > MAX_FEE_BIPS {
        let pct = |b: u64| if b > BIPS { "100%".to_string() } else { bips_pct(b as u32) };
        let mut lines = vec![format!("up to {} of the trade", pct(total))];
        if d.fees.len() > 1 {
            for (a, b) in d.fees.clone() {
                lines.push(format!("{} of {}", pct(b), d.name(&a)));
            }
        }
        out.field("Fees total", lines.join("\n"));
        out.badge(Badge::FeesTotal(pct(total)));
    }
    out.fields.extend(d.out.fields);
    for b in d.out.badges {
        out.badge(b);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pct_formatting() {
        assert_eq!(pips_pct(500), "0.05%");
        assert_eq!(pips_pct(3000), "0.3%");
        assert_eq!(pips_pct(10_000), "1%");
        assert_eq!(pips_pct(100), "0.01%");
        assert_eq!(pips_pct(1), "0.0001%");
        assert_eq!(bips_pct(25), "0.25%");
        assert_eq!(bips_pct(10_000), "100%");
        assert_eq!(bips_pct(15), "0.15%");
    }

    #[test]
    fn test_dust_limits() {
        let u = U256::from_u128;
        assert!(is_dust(&u(0), Some(6)) && is_dust(&u(1), Some(6)) && !is_dust(&u(2), Some(6)));
        assert!(is_dust(&u(100), Some(8)) && !is_dust(&u(101), Some(8)));
        assert!(is_dust(&u(1_000_000_000_000), Some(18)) && !is_dust(&u(1_000_000_000_001), Some(18)));
        assert!(is_dust(&u(0), Some(2)) && is_dust(&u(1), Some(0)));
        assert!(is_dust(&u(1000), None) && !is_dust(&u(1001), None));
    }
}
