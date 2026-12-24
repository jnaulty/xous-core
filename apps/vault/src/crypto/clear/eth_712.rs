//! EIP-712 recognisers (spec §1.4).
//!
//! A dapp chooses type *names* freely, so recognition is by the full
//! `encodeType` string of the primary type (which fixes every field name and
//! type, and every referenced struct) plus the domain's contract address and
//! chain. Values are read with the same parsers the hasher uses, so what is
//! shown is what is hashed.

use serde_json::Value;

use super::chains::evm_chain_label;
use super::digest::hex0x;
use super::eth_calls::{
    DecodedCall, EthCtx, addr_value, allowance_amount, approval, deadline, host_string, owner_field,
    recipient, spender_field, token_amount, token_field,
};
use super::eth_tx::EthClearError;
use super::tokens::{EVM_TOKENS, PERMIT2, evm_token, is_permit2, is_usdc};
use super::u256::U256;
use super::{Badge, Coverage, Field, Review};
use crate::crypto::display::quote_if_wrapped;
use crate::crypto::eth::eip712::{TypedData, encode_atomic, parse_uint};

pub const T_PERMIT_2612: &str =
    "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)";
pub const T_PERMIT_DAI: &str =
    "Permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed)";
const T_PERMIT_DETAILS: &str = "PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)";
const T_TOKEN_PERMISSIONS: &str = "TokenPermissions(address token,uint256 amount)";
pub const T_TWA: &str = "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)";
pub const T_RWA: &str = "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)";
const WITNESS_PREFIX: &str =
    "PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,";

pub fn t_permit_single() -> String {
    format!("PermitSingle(PermitDetails details,address spender,uint256 sigDeadline){}", T_PERMIT_DETAILS)
}
pub fn t_permit_batch() -> String {
    format!("PermitBatch(PermitDetails[] details,address spender,uint256 sigDeadline){}", T_PERMIT_DETAILS)
}
pub fn t_permit_transfer() -> String {
    format!(
        "PermitTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline){}",
        T_TOKEN_PERMISSIONS
    )
}
pub fn t_permit_batch_transfer() -> String {
    format!(
        "PermitBatchTransferFrom(TokenPermissions[] permitted,address spender,uint256 nonce,uint256 deadline){}",
        T_TOKEN_PERMISSIONS
    )
}

/// Fields shown in the generic listing before the review is called Blind.
pub const MAX_GENERIC_FIELDS: usize = 24;

fn jaddr(v: Option<&Value>) -> Option<[u8; 20]> {
    let w = encode_atomic("address", v?).ok()?;
    let mut a = [0u8; 20];
    a.copy_from_slice(&w[12..]);
    Some(a)
}

fn juint(v: Option<&Value>) -> Option<U256> { parse_uint(v?, 256).ok().map(U256) }

fn jbool(v: Option<&Value>) -> Option<bool> { v?.as_bool() }

fn g<'a>(v: &'a Value, k: &str) -> Option<&'a Value> { v.get(k) }

/// Review an `eth_signTypedData_v4` request.
pub fn review_typed_data(td: &TypedData, ctx: &EthCtx) -> Result<Review, EthClearError> {
    let digest = td.signing_hash().map_err(|_| EthClearError::Refused("bad_typed_data"))?;
    let enc = td.encode_type(&td.primary_type).map_err(|_| EthClearError::Refused("bad_typed_data"))?;
    let chain_id = td.chain_id().and_then(|c| if c <= u64::MAX as u128 { Some(c as u64) } else { None });
    let vc = jaddr(g(&td.domain, "verifyingContract"));

    // A known token address signed for a chain it doesn't live on is a
    // replay / confusion attempt.
    if let (Some(c), Some(vc)) = (chain_id, vc) {
        let known_elsewhere = EVM_TOKENS.iter().any(|t| t.address == vc);
        if known_elsewhere && evm_token(c, &vc).is_none() && vc != PERMIT2 {
            return Err(EthClearError::Refused("chain_mismatch"));
        }
    }

    let chain_label = match chain_id {
        Some(c) => evm_chain_label(c),
        None => "Chain: not bound in signature".to_string(),
    };

    let recognised = match (chain_id, vc) {
        (Some(c), Some(vc)) => recognise(td, &enc, c, &vc, ctx),
        _ => None,
    };

    let mut r = match recognised {
        Some((d, coverage)) => {
            let mut r = Review::new(d.title.clone(), chain_label);
            r.sections.push((String::new(), d.fields));
            if let (Some(c), Some(vc)) = (chain_id, vc) {
                r.sections
                    .push((String::new(), vec![Field::new("Verifying contract", addr_value(c, &vc, false))]));
            }
            for b in d.badges {
                r.badge(b);
            }
            r.coverage = coverage;
            r
        }
        None => generic(td, chain_label, chain_id, vc),
    };
    r.digests.push(Field::new("EIP-712 digest", hex0x(&digest)));
    Ok(r)
}

fn generic(td: &TypedData, chain_label: String, chain_id: Option<u64>, vc: Option<[u8; 20]>) -> Review {
    let mut r = Review::new("Sign typed data", chain_label);
    r.coverage = Coverage::Generic;
    if td.domain.get("name").and_then(|n| n.as_str()) == Some("Permit2") && vc != Some(PERMIT2) {
        r.badge(Badge::UnknownContract);
    }
    if let (Some(c), Some(vc)) = (chain_id, vc) {
        if !is_permit2(c, &vc) && evm_token(c, &vc).is_none() {
            r.badge(Badge::UnknownContract);
        }
    }
    // Strings (quoted, already escaped) that take several rows get every row
    // marked; numbers and addresses are left as they are.
    let field = |(k, v): (String, String)| {
        let v = if v.starts_with('"') { quote_if_wrapped(&v) } else { v };
        Field::new(k, v)
    };
    let dom: Vec<Field> = td.domain_lines().into_iter().map(field).collect();
    r.sections.push(("Domain:".into(), dom));
    let lines = td.display_lines();
    let n = lines.len();
    let mut msg: Vec<Field> = lines.into_iter().take(MAX_GENERIC_FIELDS).map(field).collect();
    if n > MAX_GENERIC_FIELDS {
        msg.push(Field::new("", format!("... {} more fields NOT shown", n - MAX_GENERIC_FIELDS)));
        r.coverage = Coverage::Blind;
    }
    r.sections.push((format!("Message ({}):", td.primary_type), msg));
    if td.primary_type == "EIP712Domain" {
        r.badge(Badge::PartialDecode);
    }
    r
}

fn recognise(
    td: &TypedData,
    enc: &str,
    chain_id: u64,
    vc: &[u8; 20],
    ctx: &EthCtx,
) -> Option<(DecodedCall, Coverage)> {
    let m = &td.message;
    let mut d = DecodedCall::new("");
    let permit2_domain =
        is_permit2(chain_id, vc) && td.domain.get("name").and_then(|n| n.as_str()) == Some("Permit2");

    if enc == T_PERMIT_2612 {
        d.title = "Permit signature".into();
        d.fields.push(Field::new("", "Lets spender move your token\nwithout another transaction."));
        owner_field(chain_id, ctx, &jaddr(g(m, "owner"))?, &mut d);
        approval(chain_id, ctx, vc, &jaddr(g(m, "spender"))?, &juint(g(m, "value"))?, 256, &mut d);
        let dl = deadline(ctx, &juint(g(m, "deadline"))?, &mut d);
        d.fields.push(Field::new("Deadline", dl));
        d.fields.push(Field::new("Nonce", juint(g(m, "nonce"))?.to_decimal()));
        return Some((d, Coverage::Full));
    }
    if enc == T_PERMIT_DAI {
        let allowed = jbool(g(m, "allowed"))?;
        d.title = if allowed { "Permit signature".into() } else { "Revoke permit".into() };
        owner_field(chain_id, ctx, &jaddr(g(m, "holder"))?, &mut d);
        token_field(chain_id, vc, &mut d);
        let spender = jaddr(g(m, "spender"))?;
        if allowed {
            spender_field(chain_id, ctx, &spender, &mut d);
            d.badge(Badge::UnlimitedApproval);
            d.field("Amount", "UNLIMITED".into());
        } else {
            d.field("Spender", addr_value(chain_id, &spender, ctx.own.contains(&spender)));
            d.field("Amount", "0 (revoke)".into());
        }
        let dl = deadline(ctx, &juint(g(m, "expiry"))?, &mut d);
        d.fields.push(Field::new("Expiry", dl));
        return Some((d, Coverage::Full));
    }
    if (enc == T_TWA || enc == T_RWA) && is_usdc(chain_id, vc) {
        d.title = if enc == T_TWA { "Authorise transfer".into() } else { "Authorise receive".into() };
        token_field(chain_id, vc, &mut d);
        let from = jaddr(g(m, "from"))?;
        owner_field(chain_id, ctx, &from, &mut d);
        let to = jaddr(g(m, "to"))?;
        recipient(chain_id, ctx, &to, Some(vc), &mut d);
        let amt = token_amount(chain_id, vc, &juint(g(m, "value"))?, &mut d);
        d.fields.push(Field::new("Amount", amt));
        let a = deadline(ctx, &juint(g(m, "validAfter"))?, &mut d);
        d.fields.push(Field::new("Valid after", a));
        let b = deadline(ctx, &juint(g(m, "validBefore"))?, &mut d);
        d.fields.push(Field::new("Valid before", b));
        return Some((d, Coverage::Full));
    }
    if !permit2_domain {
        return None;
    }
    if enc == t_permit_single() || enc == t_permit_batch() {
        d.title = "Permit2 signature".into();
        d.fields.push(Field::new("", "Lets spender move your token\nwithout another signature."));
        let spender = jaddr(g(m, "spender"))?;
        let details: Vec<&Value> = if enc == t_permit_single() {
            vec![g(m, "details")?]
        } else {
            g(m, "details")?.as_array()?.iter().collect()
        };
        for det in details {
            let tok = jaddr(g(det, "token"))?;
            approval(chain_id, ctx, &tok, &spender, &juint(g(det, "amount"))?, 160, &mut d);
            let exp = juint(g(det, "expiration"))?;
            let e = if exp.is_zero() {
                "end of the block it's used in".to_string()
            } else {
                deadline(ctx, &exp, &mut d)
            };
            d.fields.push(Field::new("Expires", e));
            d.fields.push(Field::new("Nonce", juint(g(det, "nonce"))?.to_decimal()));
        }
        let sd = deadline(ctx, &juint(g(m, "sigDeadline"))?, &mut d);
        d.fields.push(Field::new("Sig deadline", sd));
        return Some((d, Coverage::Full));
    }
    let witness = enc.starts_with(WITNESS_PREFIX) && enc.contains(T_TOKEN_PERMISSIONS);
    if enc == t_permit_transfer() || enc == t_permit_batch_transfer() || witness {
        d.title = "Permit2 transfer signature".into();
        let spender = jaddr(g(m, "spender"))?;
        spender_field(chain_id, ctx, &spender, &mut d);
        let perms: Vec<&Value> = match g(m, "permitted")? {
            Value::Array(a) => a.iter().collect(),
            v => vec![v],
        };
        for p in perms {
            let tok = jaddr(g(p, "token"))?;
            token_field(chain_id, &tok, &mut d);
            let amt = allowance_amount(chain_id, &tok, &juint(g(p, "amount"))?, 256, &mut d);
            d.fields.push(Field::new("Up to", amt));
        }
        d.fields.push(Field::new("Nonce", juint(g(m, "nonce"))?.to_decimal()));
        let dl = deadline(ctx, &juint(g(m, "deadline"))?, &mut d);
        d.fields.push(Field::new("Deadline", dl));
        if witness {
            // The witness is protocol-specific (e.g. a swap order). Show it
            // field by field, but we can't say what it means.
            d.badge(Badge::PartialDecode);
            let mut extra = Vec::new();
            if let Value::Object(map) = m {
                for (k, v) in map {
                    if !["permitted", "spender", "nonce", "deadline"].contains(&k.as_str()) {
                        let mut lines = Vec::new();
                        flatten_into(k, v, &mut lines);
                        extra.extend(lines);
                    }
                }
            }
            if extra.len() > MAX_GENERIC_FIELDS {
                return None;
            }
            d.fields.push(Field::new("", "Witness (protocol data):"));
            d.fields.extend(extra);
            return Some((d, Coverage::Generic));
        }
        return Some((d, Coverage::Full));
    }
    None
}

fn flatten_into(prefix: &str, v: &Value, out: &mut Vec<Field>) {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                flatten_into(&format!("{}.{}", prefix, k), val, out);
            }
        }
        Value::Array(a) => {
            for (i, val) in a.iter().enumerate() {
                flatten_into(&format!("{}[{}]", prefix, i), val, out);
            }
        }
        // The type is not looked up here, so this may be free text: escape it.
        Value::String(s) => out.push(Field::new(prefix, host_string(s))),
        other => out.push(Field::new(prefix, other.to_string())),
    }
}
