//! Built-in Ethereum call decoders (spec §1.3): ERC-20, EIP-2612 / DAI /
//! USDC permits, WETH, USDC authorisations, Permit2.
//!
//! A decoder applies only when the selector matches AND the calldata is the
//! exact canonical ABI encoding for that signature (`abi::decode_call`).
//! Contract-specific decoders (WETH, USDC, Permit2) also require `to` to be
//! that contract on that chain. Anything else is left to the caller as Blind.

use super::abi::{AbiValue, decode_call};
use super::tokens::{evm_contract_name, evm_token, is_known_spender, is_permit2, is_usdc, is_weth};
use super::u256::U256;
use super::{Badge, Field, format_utc};
use crate::crypto::eth::address::to_checksum;

/// Facts about the signer the decoders need.
pub struct EthCtx<'a> {
    /// The wallet's own addresses (cached, owner decision D6).
    pub own: &'a [[u8; 20]],
    /// Current UNIX time from the device clock, if set.
    pub now: Option<u64>,
}

impl<'a> EthCtx<'a> {
    pub(super) fn is_own(&self, a: &[u8; 20]) -> bool { self.own.contains(a) }
}

/// A decoded call: title, fields, badges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCall {
    pub title: String,
    pub fields: Vec<Field>,
    pub badges: Vec<Badge>,
}

impl DecodedCall {
    pub(super) fn new(title: &str) -> Self {
        DecodedCall { title: title.into(), fields: Vec::new(), badges: Vec::new() }
    }

    pub(super) fn field(&mut self, label: &str, value: String) { self.fields.push(Field::new(label, value)); }

    pub(super) fn badge(&mut self, b: Badge) {
        if !self.badges.contains(&b) {
            self.badges.push(b);
        }
    }
}

// Signatures (canonical form; selectors are computed and checked in tests
// against the values in spec §1.3).
pub const SIG_TRANSFER: &str = "transfer(address,uint256)";
pub const SIG_APPROVE: &str = "approve(address,uint256)";
pub const SIG_TRANSFER_FROM: &str = "transferFrom(address,address,uint256)";
pub const SIG_INCREASE_ALLOWANCE: &str = "increaseAllowance(address,uint256)";
pub const SIG_PERMIT_2612: &str = "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)";
pub const SIG_PERMIT_USDC_BYTES: &str = "permit(address,address,uint256,uint256,bytes)";
pub const SIG_PERMIT_DAI: &str = "permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)";
pub const SIG_WETH_DEPOSIT: &str = "deposit()";
pub const SIG_WETH_WITHDRAW: &str = "withdraw(uint256)";
pub const SIG_USDC_TWA: &str =
    "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)";
pub const SIG_USDC_TWA_BYTES: &str =
    "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)";
pub const SIG_USDC_RWA: &str =
    "receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)";
pub const SIG_USDC_RWA_BYTES: &str =
    "receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)";
pub const SIG_P2_APPROVE: &str = "approve(address,address,uint160,uint48)";
pub const SIG_P2_PERMIT_SINGLE: &str =
    "permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)";
pub const SIG_P2_PERMIT_BATCH: &str =
    "permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)";
pub const SIG_P2_TRANSFER_FROM: &str = "transferFrom(address,address,uint160,address)";
pub const SIG_P2_TRANSFER_FROM_BATCH: &str = "transferFrom((address,address,uint160,address)[])";
pub const SIG_P2_PERMIT_TRANSFER: &str =
    "permitTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes)";
pub const SIG_P2_PERMIT_TRANSFER_BATCH: &str =
    "permitTransferFrom(((address,uint256)[],uint256,uint256),(address,uint256)[],address,bytes)";
pub const SIG_P2_PERMIT_WITNESS: &str = "permitWitnessTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes32,string,bytes)";
pub const SIG_P2_PERMIT_WITNESS_BATCH: &str = "permitWitnessTransferFrom(((address,uint256)[],uint256,uint256),(address,uint256)[],address,bytes32,string,bytes)";
pub const SIG_P2_LOCKDOWN: &str = "lockdown((address,address)[])";
pub const SIG_P2_INVALIDATE: &str = "invalidateNonces(address,address,uint48)";

/// Every signature a built-in decoder handles (for table tests).
pub const ALL_SIGNATURES: &[&str] = &[
    SIG_TRANSFER,
    SIG_APPROVE,
    SIG_TRANSFER_FROM,
    SIG_INCREASE_ALLOWANCE,
    SIG_PERMIT_2612,
    SIG_PERMIT_USDC_BYTES,
    SIG_PERMIT_DAI,
    SIG_WETH_DEPOSIT,
    SIG_WETH_WITHDRAW,
    SIG_USDC_TWA,
    SIG_USDC_TWA_BYTES,
    SIG_USDC_RWA,
    SIG_USDC_RWA_BYTES,
    SIG_P2_APPROVE,
    SIG_P2_PERMIT_SINGLE,
    SIG_P2_PERMIT_BATCH,
    SIG_P2_TRANSFER_FROM,
    SIG_P2_TRANSFER_FROM_BATCH,
    SIG_P2_PERMIT_TRANSFER,
    SIG_P2_PERMIT_TRANSFER_BATCH,
    SIG_P2_PERMIT_WITNESS,
    SIG_P2_PERMIT_WITNESS_BATCH,
    SIG_P2_LOCKDOWN,
    SIG_P2_INVALIDATE,
];

/// Approvals of 2^128 raw units or more are unlimited in effect. A test for
/// the exact maximum (2^160-1, 2^256-1) is dodged by asking for one unit less.
/// 2^128 is 3.4e38: 3.4e20 whole tokens at 18 decimals, thousands of times
/// the supply of even the tokens with quadrillions in circulation, and far
/// below both maximums, so the same limit serves uint160 and uint256.
/// Smaller amounts can still exceed what the user holds; they are shown.
fn is_unlimited(v: &U256) -> bool { *v >= U256::pow2(128) }

const SECS_PER_DAY: u64 = 86_400;
/// Approvals / signatures valid longer than this get a LongLived badge.
const LONG_LIVED_DAYS: u64 = 30;
/// Anything past year 9999 is shown as "no expiry".
const FAR_FUTURE: u64 = 253_402_300_799;

/// "0xAbC…" with a known name on the line above it.
pub fn addr_value(chain_id: u64, a: &[u8; 20], own: bool) -> String {
    let hex = to_checksum(a);
    match (evm_contract_name(chain_id, a), own) {
        (_, true) => format!("you\n{}", hex),
        (Some(n), _) => format!("{}\n{}", n, hex),
        (None, _) => hex,
    }
}

/// A free-text string from the host, safe to show as a field value: escaped
/// (no line breaks or look-alikes), with every row it takes marked "| ".
/// A plain word, number or address (letters and digits only) can imitate no
/// device line and is shown unmarked.
pub(super) fn host_string(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric()) {
        s.to_string()
    } else {
        crate::crypto::display::quote_rows(&crate::crypto::display::escape_text(s, false))
    }
}

/// Token amount in the token's units when known; raw units otherwise.
pub fn token_amount(chain_id: u64, token: &[u8; 20], amount: &U256, out: &mut DecodedCall) -> String {
    match evm_token(chain_id, token) {
        Some(t) => format!("{} {}", amount.format_units(t.decimals), t.symbol),
        None => {
            out.badge(Badge::UnknownToken);
            format!("{} raw units (decimals unknown)", amount.to_decimal())
        }
    }
}

pub(super) fn token_field(chain_id: u64, token: &[u8; 20], out: &mut DecodedCall) {
    let hex = to_checksum(token);
    match evm_token(chain_id, token) {
        Some(t) => {
            out.field("Token", format!("{} [built-in]\n{}", t.symbol, hex));
            if t.upgradeable {
                out.badge(Badge::Upgradeable);
            }
        }
        None => {
            out.field("Token", hex);
            out.badge(Badge::UnknownToken);
        }
    }
}

pub(super) fn deadline(ctx: &EthCtx, ts: &U256, out: &mut DecodedCall) -> String {
    let ts = match ts.to_u64() {
        Some(t) if t <= FAR_FUTURE => t,
        _ => {
            out.badge(Badge::LongLived { days: 36_500 });
            return "no expiry".into();
        }
    };
    if let Some(now) = ctx.now {
        if ts < now {
            out.badge(Badge::ExpiredDeadline);
        } else if ts - now > LONG_LIVED_DAYS * SECS_PER_DAY {
            out.badge(Badge::LongLived { days: (ts - now) / SECS_PER_DAY });
        }
    }
    format_utc(ts)
}

pub(super) fn recipient(
    chain_id: u64,
    ctx: &EthCtx,
    to: &[u8; 20],
    token: Option<&[u8; 20]>,
    out: &mut DecodedCall,
) {
    let own = ctx.is_own(to);
    out.field("To", addr_value(chain_id, to, own));
    if *to == [0u8; 20] {
        out.badge(Badge::ZeroAddress);
    } else if token == Some(to) {
        out.badge(Badge::SelfIsContract);
    } else if !own && !ctx.own.is_empty() {
        out.badge(Badge::RecipientNotSelf);
    }
}

/// How much a spender may take: "UNLIMITED" (with the badge) for amounts that
/// are unlimited in effect, followed by the number unless it is the maximum
/// of the field's type (`bits`).
pub(super) fn allowance_amount(
    chain_id: u64,
    token: &[u8; 20],
    amount: &U256,
    bits: u32,
    out: &mut DecodedCall,
) -> String {
    if !is_unlimited(amount) {
        return token_amount(chain_id, token, amount, out);
    }
    out.badge(Badge::UnlimitedApproval);
    if *amount == U256::max_bits(bits) {
        return "UNLIMITED".into();
    }
    format!("UNLIMITED in effect:\n{}", token_amount(chain_id, token, amount, out))
}

/// The spender line of something that lets `spender` take tokens. Warns if it
/// is neither the user nor a contract this device knows.
pub(super) fn spender_field(chain_id: u64, ctx: &EthCtx, spender: &[u8; 20], out: &mut DecodedCall) {
    let own = ctx.is_own(spender);
    out.field("Spender", addr_value(chain_id, spender, own));
    if !own && !is_known_spender(chain_id, spender) {
        out.badge(Badge::UnknownSpender);
    }
}

pub(super) fn approval(
    chain_id: u64,
    ctx: &EthCtx,
    token: &[u8; 20],
    spender: &[u8; 20],
    amount: &U256,
    bits: u32,
    out: &mut DecodedCall,
) {
    token_field(chain_id, token, out);
    if amount.is_zero() {
        // A revoke gives the spender nothing: no warning.
        out.field("Spender", addr_value(chain_id, spender, ctx.is_own(spender)));
    } else {
        spender_field(chain_id, ctx, spender, out);
    }
    let a = allowance_amount(chain_id, token, amount, bits, out);
    out.field("Amount", a);
}

pub(super) fn owner_field(chain_id: u64, ctx: &EthCtx, owner: &[u8; 20], out: &mut DecodedCall) {
    let own = ctx.is_own(owner);
    out.field("Owner", addr_value(chain_id, owner, own));
    if !own && !ctx.own.is_empty() {
        out.badge(Badge::NotYourAccount);
    }
}

fn a(v: &AbiValue) -> [u8; 20] { v.as_address().unwrap_or_default() }
fn u(v: &AbiValue) -> U256 { v.as_uint().unwrap_or_default() }

/// Decode `data` sent to `to` on `chain_id`. `None` = not a built-in call
/// (the caller shows the Blind screen).
pub fn decode(chain_id: u64, to: &[u8; 20], value: u128, data: &[u8], ctx: &EthCtx) -> Option<DecodedCall> {
    if data.is_empty() {
        let mut d = DecodedCall::new("Send ETH");
        d.field("To", addr_value(chain_id, to, ctx.is_own(to)));
        if *to == [0u8; 20] {
            d.badge(Badge::ZeroAddress);
        } else if evm_contract_name(chain_id, to).is_some() {
            d.badge(Badge::ValueToContract);
        } else if !ctx.is_own(to) && !ctx.own.is_empty() {
            d.badge(Badge::RecipientNotSelf);
        }
        return Some(d);
    }
    if data.len() < 4 {
        return None;
    }
    // Universal Router: its own decoder, which accounts for `value` itself.
    if let Some(ur) = super::uniswap::router(chain_id, to) {
        return super::uniswap::decode(ur, value, data, ctx);
    }
    let mut d = decode_inner(chain_id, to, data, ctx)?;
    if value != 0 && !(is_weth(chain_id, to) && d.title == "Wrap ETH") {
        d.badge(Badge::ValueToContract);
    }
    Some(d)
}

fn try_call(sig: &str, data: &[u8]) -> Option<Vec<AbiValue>> { decode_call(sig, data).ok().map(|c| c.args) }

fn decode_inner(chain_id: u64, to: &[u8; 20], data: &[u8], ctx: &EthCtx) -> Option<DecodedCall> {
    // Contract-specific decoders first: their selectors can collide with
    // generic ERC-20 ones (Permit2 `approve` has 4 args, ERC-20 has 2, so the
    // selectors differ, but WETH `withdraw(uint256)` must only apply to WETH).
    if is_permit2(chain_id, to) {
        return decode_permit2(chain_id, data, ctx);
    }
    if is_weth(chain_id, to) {
        if let Some(_) = try_call(SIG_WETH_DEPOSIT, data) {
            let mut d = DecodedCall::new("Wrap ETH");
            token_field(chain_id, to, &mut d);
            return Some(d);
        }
        if let Some(args) = try_call(SIG_WETH_WITHDRAW, data) {
            let mut d = DecodedCall::new("Unwrap WETH");
            let amt = token_amount(chain_id, to, &u(&args[0]), &mut d);
            d.field("Amount", amt);
            return Some(d);
        }
    }
    if is_usdc(chain_id, to) {
        for (sig, title) in [
            (SIG_USDC_TWA, "Authorised transfer"),
            (SIG_USDC_TWA_BYTES, "Authorised transfer"),
            (SIG_USDC_RWA, "Authorised receive"),
            (SIG_USDC_RWA_BYTES, "Authorised receive"),
        ] {
            if let Some(args) = try_call(sig, data) {
                let mut d = DecodedCall::new(title);
                token_field(chain_id, to, &mut d);
                d.field("From", addr_value(chain_id, &a(&args[0]), ctx.is_own(&a(&args[0]))));
                recipient(chain_id, ctx, &a(&args[1]), Some(to), &mut d);
                let amt = token_amount(chain_id, to, &u(&args[2]), &mut d);
                d.field("Amount", amt);
                let after = deadline(ctx, &u(&args[3]), &mut d);
                d.field("Valid after", after);
                let before = deadline(ctx, &u(&args[4]), &mut d);
                d.field("Valid before", before);
                return Some(d);
            }
        }
        if let Some(args) = try_call(SIG_PERMIT_USDC_BYTES, data) {
            let mut d = DecodedCall::new("Submit permit");
            owner_field(chain_id, ctx, &a(&args[0]), &mut d);
            approval(chain_id, ctx, to, &a(&args[1]), &u(&args[2]), 256, &mut d);
            let dl = deadline(ctx, &u(&args[3]), &mut d);
            d.field("Deadline", dl);
            return Some(d);
        }
    }
    // Generic ERC-20 (any token address).
    if let Some(args) = try_call(SIG_TRANSFER, data) {
        let mut d = DecodedCall::new("Send token");
        token_field(chain_id, to, &mut d);
        let amt = token_amount(chain_id, to, &u(&args[1]), &mut d);
        d.field("Amount", amt);
        recipient(chain_id, ctx, &a(&args[0]), Some(to), &mut d);
        return Some(d);
    }
    if let Some(args) = try_call(SIG_APPROVE, data) {
        let amount = u(&args[1]);
        let mut d = DecodedCall::new(if amount.is_zero() { "Revoke approval" } else { "Approve token" });
        approval(chain_id, ctx, to, &a(&args[0]), &amount, 256, &mut d);
        return Some(d);
    }
    if let Some(args) = try_call(SIG_INCREASE_ALLOWANCE, data) {
        let mut d = DecodedCall::new("Increase approval");
        approval(chain_id, ctx, to, &a(&args[0]), &u(&args[1]), 256, &mut d);
        return Some(d);
    }
    if let Some(args) = try_call(SIG_TRANSFER_FROM, data) {
        let mut d = DecodedCall::new("Move token");
        token_field(chain_id, to, &mut d);
        d.field("From", addr_value(chain_id, &a(&args[0]), ctx.is_own(&a(&args[0]))));
        recipient(chain_id, ctx, &a(&args[1]), Some(to), &mut d);
        let amt = token_amount(chain_id, to, &u(&args[2]), &mut d);
        d.field("Amount", amt);
        return Some(d);
    }
    if let Some(args) = try_call(SIG_PERMIT_2612, data) {
        let mut d = DecodedCall::new("Submit permit");
        owner_field(chain_id, ctx, &a(&args[0]), &mut d);
        approval(chain_id, ctx, to, &a(&args[1]), &u(&args[2]), 256, &mut d);
        let dl = deadline(ctx, &u(&args[3]), &mut d);
        d.field("Deadline", dl);
        return Some(d);
    }
    if let Some(args) = try_call(SIG_PERMIT_DAI, data) {
        let allowed = args[4].as_bool().unwrap_or(false);
        let mut d = DecodedCall::new(if allowed { "Submit permit" } else { "Revoke permit" });
        owner_field(chain_id, ctx, &a(&args[0]), &mut d);
        token_field(chain_id, to, &mut d);
        if allowed {
            spender_field(chain_id, ctx, &a(&args[1]), &mut d);
            d.badge(Badge::UnlimitedApproval);
            d.field("Amount", "UNLIMITED".into());
        } else {
            d.field("Spender", addr_value(chain_id, &a(&args[1]), ctx.is_own(&a(&args[1]))));
            d.field("Amount", "0 (revoke)".into());
        }
        let dl = deadline(ctx, &u(&args[3]), &mut d);
        d.field("Expiry", dl);
        return Some(d);
    }
    None
}

fn decode_permit2(chain_id: u64, data: &[u8], ctx: &EthCtx) -> Option<DecodedCall> {
    if let Some(args) = try_call(SIG_P2_APPROVE, data) {
        let mut d = DecodedCall::new("Permit2 allowance");
        approval(chain_id, ctx, &a(&args[0]), &a(&args[1]), &u(&args[2]), 160, &mut d);
        let exp = permit2_expiration(ctx, &u(&args[3]), &mut d);
        d.field("Expires", exp);
        return Some(d);
    }
    if let Some(args) = try_call(SIG_P2_PERMIT_SINGLE, data) {
        let mut d = DecodedCall::new("Permit2 permit");
        owner_field(chain_id, ctx, &a(&args[0]), &mut d);
        let ps = args[1].as_tuple()?;
        permit_details(chain_id, ctx, &ps[0], &a(&ps[1]), &mut d)?;
        let sd = deadline(ctx, &u(&ps[2]), &mut d);
        d.field("Sig deadline", sd);
        return Some(d);
    }
    if let Some(args) = try_call(SIG_P2_PERMIT_BATCH, data) {
        let mut d = DecodedCall::new("Permit2 permit (batch)");
        owner_field(chain_id, ctx, &a(&args[0]), &mut d);
        let pb = args[1].as_tuple()?;
        let spender = a(&pb[1]);
        for det in pb[0].as_array()? {
            permit_details(chain_id, ctx, det, &spender, &mut d)?;
        }
        let sd = deadline(ctx, &u(&pb[2]), &mut d);
        d.field("Sig deadline", sd);
        return Some(d);
    }
    if let Some(args) = try_call(SIG_P2_TRANSFER_FROM, data) {
        let mut d = DecodedCall::new("Move token via Permit2");
        let token = a(&args[3]);
        token_field(chain_id, &token, &mut d);
        d.field("From", addr_value(chain_id, &a(&args[0]), ctx.is_own(&a(&args[0]))));
        recipient(chain_id, ctx, &a(&args[1]), Some(&token), &mut d);
        let amt = token_amount(chain_id, &token, &u(&args[2]), &mut d);
        d.field("Amount", amt);
        return Some(d);
    }
    if let Some(args) = try_call(SIG_P2_TRANSFER_FROM_BATCH, data) {
        let mut d = DecodedCall::new("Move tokens via Permit2");
        for t in args[0].as_array()? {
            let t = t.as_tuple()?;
            let token = a(&t[3]);
            token_field(chain_id, &token, &mut d);
            d.field("From", addr_value(chain_id, &a(&t[0]), ctx.is_own(&a(&t[0]))));
            recipient(chain_id, ctx, &a(&t[1]), Some(&token), &mut d);
            let amt = token_amount(chain_id, &token, &u(&t[2]), &mut d);
            d.field("Amount", amt);
        }
        return Some(d);
    }
    for (sig, batch, witness) in [
        (SIG_P2_PERMIT_TRANSFER, false, false),
        (SIG_P2_PERMIT_TRANSFER_BATCH, true, false),
        (SIG_P2_PERMIT_WITNESS, false, true),
        (SIG_P2_PERMIT_WITNESS_BATCH, true, true),
    ] {
        if let Some(args) = try_call(sig, data) {
            let mut d = DecodedCall::new("Signature transfer");
            owner_field(chain_id, ctx, &a(&args[2]), &mut d);
            let permit = args[0].as_tuple()?;
            let (perms, dets): (Vec<&AbiValue>, Vec<&AbiValue>) = if batch {
                let p = permit[0].as_array()?;
                let t = args[1].as_array()?;
                if p.len() != t.len() {
                    return None;
                }
                (p.iter().collect(), t.iter().collect())
            } else {
                (vec![&permit[0]], vec![&args[1]])
            };
            for (p, t) in perms.iter().zip(dets.iter()) {
                let p = p.as_tuple()?;
                let t = t.as_tuple()?;
                let token = a(&p[0]);
                token_field(chain_id, &token, &mut d);
                let amt = token_amount(chain_id, &token, &u(&t[1]), &mut d);
                d.field("Amount", amt);
                recipient(chain_id, ctx, &a(&t[0]), Some(&token), &mut d);
            }
            d.field("Nonce", u(&permit[1]).to_decimal());
            let dl = deadline(ctx, &u(&permit[2]), &mut d);
            d.field("Deadline", dl);
            if witness {
                d.badge(Badge::PartialDecode);
                d.field("Witness (protocol data)", super::digest::hex0x(args[3].as_bytes()?));
                if let AbiValue::String(s) = &args[4] {
                    d.field("Witness type", host_string(s));
                }
            }
            return Some(d);
        }
    }
    if let Some(args) = try_call(SIG_P2_LOCKDOWN, data) {
        let mut d = DecodedCall::new("Revoke Permit2 allowances");
        for pair in args[0].as_array()? {
            let p = pair.as_tuple()?;
            token_field(chain_id, &a(&p[0]), &mut d);
            d.field("Spender", addr_value(chain_id, &a(&p[1]), false));
        }
        return Some(d);
    }
    if let Some(args) = try_call(SIG_P2_INVALIDATE, data) {
        let mut d = DecodedCall::new("Invalidate Permit2 nonces");
        token_field(chain_id, &a(&args[0]), &mut d);
        d.field("Spender", addr_value(chain_id, &a(&args[1]), false));
        d.field("New nonce", u(&args[2]).to_decimal());
        return Some(d);
    }
    None
}

/// Permit2 `PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)`.
fn permit_details(
    chain_id: u64,
    ctx: &EthCtx,
    det: &AbiValue,
    spender: &[u8; 20],
    d: &mut DecodedCall,
) -> Option<()> {
    let t = det.as_tuple()?;
    approval(chain_id, ctx, &a(&t[0]), spender, &u(&t[1]), 160, d);
    let exp = permit2_expiration(ctx, &u(&t[2]), d);
    d.field("Expires", exp);
    d.field("Nonce", u(&t[3]).to_decimal());
    Some(())
}

/// Permit2 allowance expiration: 0 means "this block only" in `approve`,
/// otherwise a UNIX timestamp.
pub(super) fn permit2_expiration(ctx: &EthCtx, v: &U256, d: &mut DecodedCall) -> String {
    if v.is_zero() { "end of this block".into() } else { deadline(ctx, v, d) }
}
