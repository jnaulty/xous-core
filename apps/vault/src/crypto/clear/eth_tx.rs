//! Review for an unsigned EIP-1559 transaction from a dapp (spec §1.3).

use super::chains::{evm_chain, evm_chain_label};
use super::digest::{ERC8213_LABEL, erc8213_calldata_digest, hex0x};
use super::eth_calls::{self, EthCtx, addr_value};
use super::{Badge, Coverage, Field, Review};
use crate::crypto::eth::tx::{Eip1559Tx, TxDecodeError};
use crate::crypto::eth::units::{WEI_PER_GWEI, format_wei_as_eth, format_wei_as_gwei};

/// Same cap as "Send ETH".
pub const MAX_FEE_PER_GAS: u128 = 500 * WEI_PER_GWEI;
pub const MAX_ACCESS_LIST: usize = 16;

/// Max network fee (gas limit x max fee per gas) above which the review
/// carries `Badge::HighFee` and needs the typed confirmation. The host and
/// its RPC choose these numbers, so the device must not take them on trust.
/// Ethereum L1: a heavy DeFi call (~1M gas) at a 50 gwei cap is 0.05 ETH;
/// ordinary transfers and swaps stay well below. Base: base fees are
/// ~1000x lower than L1 (sub-gwei), so 0.005 ETH is already far beyond any
/// normal transaction. Testnets use their parent chain's ceiling so tests
/// exercise the same rule.
pub fn high_fee_ceiling_wei(chain_id: u64) -> u128 {
    const ETH: u128 = 1_000_000_000_000_000_000;
    match chain_id {
        8453 | 84_532 => ETH / 200, // 0.005 ETH
        _ => ETH / 20,              // 0.05 ETH (1, 11155111)
    }
}

/// `Badge::FeeVsValue` when the max fee exceeds this share of the ETH value.
pub const FEE_VS_VALUE_PERCENT: u128 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EthClearError {
    /// Bridge error string (spec §1.7).
    Refused(&'static str),
}

impl EthClearError {
    pub fn code(&self) -> &'static str {
        match self {
            EthClearError::Refused(s) => s,
        }
    }
}

fn map_decode(e: TxDecodeError) -> EthClearError {
    EthClearError::Refused(match e {
        TxDecodeError::UnsupportedType(_) => "unsupported_tx_type",
        TxDecodeError::Refused7702 => "refused_7702",
        TxDecodeError::ContractCreation => "unsupported_contract_creation",
        TxDecodeError::Malformed => "bad_tx",
        TxDecodeError::NonCanonical => "non_canonical",
    })
}

/// Parse, check and describe a transaction. The returned tx is what gets
/// signed; its `signing_payload()` equals the input bytes.
pub fn review_eth_tx(payload: &[u8], ctx: &EthCtx) -> Result<(Review, Eip1559Tx), EthClearError> {
    let tx = Eip1559Tx::decode_unsigned(payload).map_err(map_decode)?;
    if evm_chain(tx.chain_id).is_none() {
        return Err(EthClearError::Refused("unsupported_chain"));
    }
    if tx.max_priority_fee_per_gas > tx.max_fee_per_gas {
        return Err(EthClearError::Refused("bad_fees"));
    }
    if tx.max_fee_per_gas > MAX_FEE_PER_GAS {
        return Err(EthClearError::Refused("fee_too_high"));
    }
    let max_cost = tx.max_total_cost().ok_or(EthClearError::Refused("fee_too_high"))?;
    if tx.access_list.len() > MAX_ACCESS_LIST {
        return Err(EthClearError::Refused("too_complex"));
    }

    let chain = evm_chain_label(tx.chain_id);
    let native = evm_chain(tx.chain_id).map(|c| c.native).unwrap_or("ETH");
    let decoded = eth_calls::decode(tx.chain_id, &tx.to, tx.value, &tx.data, ctx);

    let mut r = match decoded {
        Some(d) => {
            let mut r = Review::new(d.title.clone(), chain);
            // Name the contract being called unless a field already shows it
            // (for ERC-20 calls the contract is the token).
            let to_hex = crate::crypto::eth::address::to_checksum(&tx.to);
            if d.title != "Send ETH" && !d.fields.iter().any(|f| f.value.contains(&to_hex)) {
                r.sections.push((
                    String::new(),
                    vec![Field::new("Contract", addr_value(tx.chain_id, &tx.to, false))],
                ));
            }
            let mut fields = d.fields;
            fields.push(Field::new("Value", format!("{} {}", format_wei_as_eth(tx.value), native)));
            r.sections.push((String::new(), fields));
            for b in d.badges {
                r.badge(b);
            }
            r
        }
        None => {
            let mut r = Review::new("BLIND SIGNING", chain);
            r.coverage = Coverage::Blind;
            r.badge(Badge::UnknownContract);
            let sel = hex0x(&tx.data[..tx.data.len().min(4)]);
            r.sections.push((
                String::new(),
                vec![
                    Field::new("To (unknown contract)", addr_value(tx.chain_id, &tx.to, false)),
                    Field::new("Value", format!("{} {}", format_wei_as_eth(tx.value), native)),
                    Field::new("Function selector", sel),
                    Field::new("Calldata", format!("{} bytes", tx.data.len())),
                ],
            ));
            r
        }
    };

    if !tx.access_list.is_empty() {
        let mut fields = Vec::new();
        for (addr, keys) in &tx.access_list {
            fields.push(Field::new("", format!("{} ({} keys)", super::digest::hex0x(addr), keys.len())));
        }
        r.sections.push(("Access list:".into(), fields));
    }

    let max_fee = max_cost - tx.value;
    if max_fee > high_fee_ceiling_wei(tx.chain_id) {
        r.badge(Badge::HighFee(format!("{} {}", format_wei_as_eth(max_fee), native)));
    } else if tx.value > 0 && max_fee.saturating_mul(100) > tx.value.saturating_mul(FEE_VS_VALUE_PERCENT) {
        // Whole percent, rounded up, capped so a dust send reads ">999%".
        let pct = (max_fee.saturating_mul(100) + tx.value - 1) / tx.value;
        r.badge(Badge::FeeVsValue(if pct > 999 { ">999%".into() } else { format!("{}%", pct) }));
    }

    r.fee = vec![
        Field::new(
            "Max fee",
            format!(
                "{} {} ({} gwei)",
                format_wei_as_eth(max_fee),
                native,
                format_wei_as_gwei(tx.max_fee_per_gas)
            ),
        ),
        Field::new("Prio fee", format!("{} gwei", format_wei_as_gwei(tx.max_priority_fee_per_gas))),
        Field::new("Gas limit", tx.gas_limit.to_string()),
        Field::new("Nonce", tx.nonce.to_string()),
    ];
    if !tx.data.is_empty() {
        r.digests.push(Field::new(ERC8213_LABEL, hex0x(&erc8213_calldata_digest(&tx.data))));
    }
    r.digests.push(Field::new("Signing hash", hex0x(&tx.signing_hash())));
    Ok((r, tx))
}
