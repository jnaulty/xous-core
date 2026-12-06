//! Build and sign SegWit v0 transactions spending the wallet's P2WPKH UTXOs.
//!
//! - Inputs: P2WPKH only (the wallet's own BIP-84 address), signed with BIP-143 SIGHASH_ALL. BIP-143 commits
//!   to each input's amount, so a lying UTXO source cannot trick the device into a valid tx with a hidden
//!   fee.
//! - Outputs: any scriptPubKey (recipient) plus optional change back to the wallet's own address.
//! - Version 2, locktime 0, sequence 0xfffffffd (opts in to RBF so a stuck transaction can be fee-bumped).

use super::message::{BtcSigner, sha256d, write_compact_size, write_var_bytes};
use crate::crypto::error::{CryptoError, Result};

pub const SEQUENCE_RBF: u32 = 0xffff_fffd;
/// P2WPKH dust threshold at the default 3 sat/vB dust relay fee.
pub const DUST_LIMIT_P2WPKH: u64 = 294;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utxo {
    /// txid in the usual display (big-endian hex) byte order.
    pub txid: [u8; 32],
    pub vout: u32,
    pub value: u64,
}

impl Utxo {
    fn outpoint(&self) -> [u8; 36] {
        let mut o = [0u8; 36];
        let mut internal = self.txid;
        internal.reverse(); // serialized txids are little-endian
        o[..32].copy_from_slice(&internal);
        o[32..].copy_from_slice(&self.vout.to_le_bytes());
        o
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

impl TxOut {
    fn serialize(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.value.to_le_bytes());
        write_var_bytes(&self.script_pubkey, out);
    }
}

/// A fully specified spend, before signing.
#[derive(Debug, Clone)]
pub struct SpendPlan {
    pub inputs: Vec<Utxo>,
    pub recipient: TxOut,
    pub change: Option<TxOut>,
    pub fee: u64,
    pub vsize: u64,
}

impl SpendPlan {
    pub fn outputs(&self) -> Vec<TxOut> {
        let mut o = vec![self.recipient.clone()];
        if let Some(c) = &self.change {
            o.push(c.clone());
        }
        o
    }

    pub fn total_in(&self) -> u64 { self.inputs.iter().map(|u| u.value).sum() }
}

/// Upper-bound weight of a tx with `n_in` P2WPKH inputs and the given output
/// script lengths (assumes 72-byte DER signatures so the fee never undershoots).
pub fn estimate_vsize(n_in: usize, output_script_lens: &[usize]) -> u64 {
    let compact = |n: usize| if n < 0xfd { 1 } else { 3 };
    let mut base = 4 + 4 + compact(n_in) + compact(output_script_lens.len()); // version, locktime, counts
    base += n_in * (32 + 4 + 1 + 4); // outpoint, empty scriptSig, sequence
    for l in output_script_lens {
        base += 8 + compact(*l) + l;
    }
    let witness = 2 + n_in * (1 + 1 + 72 + 1 + 33); // marker+flag; [sig, pubkey] per input
    let weight = base * 4 + witness;
    ((weight + 3) / 4) as u64
}

/// Choose inputs (largest first) and compute fee/change for sending `amount`
/// to `recipient_spk` at `feerate` sat/vB, with change to `change_spk`.
pub fn plan_spend(
    utxos: &[Utxo],
    amount: u64,
    recipient_spk: Vec<u8>,
    change_spk: Vec<u8>,
    feerate: u64,
) -> Result<SpendPlan> {
    if amount < DUST_LIMIT_P2WPKH {
        return Err(CryptoError::Other(format!(
            "Amount is below the dust limit ({} sats)",
            DUST_LIMIT_P2WPKH
        )));
    }
    if amount > super::psbt::MAX_MONEY {
        return Err(CryptoError::Other("Amount is over 21 million BTC".into()));
    }
    let mut sorted: Vec<Utxo> = utxos.to_vec();
    sorted.sort_by(|a, b| b.value.cmp(&a.value));

    let mut chosen = Vec::new();
    let mut total: u64 = 0;
    for u in sorted {
        total = total.checked_add(u.value).ok_or(CryptoError::Other("UTXO total overflow".into()))?;
        chosen.push(u);

        // Try with a change output first.
        let vsize_change = estimate_vsize(chosen.len(), &[recipient_spk.len(), change_spk.len()]);
        let fee_change = vsize_change.saturating_mul(feerate);
        if let Some(change) = total.checked_sub(amount).and_then(|r| r.checked_sub(fee_change)) {
            if change >= DUST_LIMIT_P2WPKH {
                return Ok(SpendPlan {
                    inputs: chosen,
                    recipient: TxOut { value: amount, script_pubkey: recipient_spk },
                    change: Some(TxOut { value: change, script_pubkey: change_spk }),
                    fee: fee_change,
                    vsize: vsize_change,
                });
            }
        }
        // Otherwise without change: any small remainder goes to the fee.
        let vsize_nochange = estimate_vsize(chosen.len(), &[recipient_spk.len()]);
        let fee_min = vsize_nochange.saturating_mul(feerate);
        if total >= amount.saturating_add(fee_min) {
            return Ok(SpendPlan {
                inputs: chosen,
                recipient: TxOut { value: amount, script_pubkey: recipient_spk },
                change: None,
                fee: total - amount,
                vsize: vsize_nochange,
            });
        }
    }
    Err(CryptoError::Other("Insufficient funds for amount + fee".into()))
}

/// BIP-143 SIGHASH_ALL digest for P2WPKH input `index`.
pub fn p2wpkh_sighash(plan: &SpendPlan, index: usize, pubkey_hash: &[u8; 20]) -> [u8; 32] {
    let mut prevouts = Vec::new();
    let mut sequences = Vec::new();
    for u in &plan.inputs {
        prevouts.extend_from_slice(&u.outpoint());
        sequences.extend_from_slice(&SEQUENCE_RBF.to_le_bytes());
    }
    let mut outputs = Vec::new();
    for o in plan.outputs() {
        o.serialize(&mut outputs);
    }
    let mut script_code = vec![0x76, 0xa9, 0x14];
    script_code.extend_from_slice(pubkey_hash);
    script_code.extend_from_slice(&[0x88, 0xac]);

    let input = &plan.inputs[index];
    let mut pre = Vec::new();
    pre.extend_from_slice(&2u32.to_le_bytes());
    pre.extend_from_slice(&sha256d(&prevouts));
    pre.extend_from_slice(&sha256d(&sequences));
    pre.extend_from_slice(&input.outpoint());
    write_var_bytes(&script_code, &mut pre);
    pre.extend_from_slice(&input.value.to_le_bytes());
    pre.extend_from_slice(&SEQUENCE_RBF.to_le_bytes());
    pre.extend_from_slice(&sha256d(&outputs));
    pre.extend_from_slice(&0u32.to_le_bytes()); // locktime
    pre.extend_from_slice(&1u32.to_le_bytes()); // SIGHASH_ALL
    sha256d(&pre)
}

pub struct SignedBtcTx {
    pub raw: Vec<u8>,
    /// txid in display (big-endian hex) order.
    pub txid: String,
}

impl SignedBtcTx {
    pub fn raw_hex(&self) -> String { hex::encode(&self.raw) }
}

fn serialize(plan: &SpendPlan, witnesses: Option<&[Vec<u8>]>) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2u32.to_le_bytes());
    if witnesses.is_some() {
        tx.extend_from_slice(&[0x00, 0x01]); // segwit marker + flag
    }
    write_compact_size(plan.inputs.len() as u64, &mut tx);
    for u in &plan.inputs {
        tx.extend_from_slice(&u.outpoint());
        write_compact_size(0, &mut tx); // empty scriptSig
        tx.extend_from_slice(&SEQUENCE_RBF.to_le_bytes());
    }
    let outs = plan.outputs();
    write_compact_size(outs.len() as u64, &mut tx);
    for o in &outs {
        o.serialize(&mut tx);
    }
    if let Some(w) = witnesses {
        for item in w {
            tx.extend_from_slice(item);
        }
    }
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx
}

/// Sign every input of `plan` with `signer` (all inputs must be its P2WPKH outputs).
pub fn sign_spend(plan: &SpendPlan, signer: &BtcSigner) -> Result<SignedBtcTx> {
    let pkh = signer.pubkey_hash();
    let mut witnesses = Vec::with_capacity(plan.inputs.len());
    for i in 0..plan.inputs.len() {
        let (sig, _) = signer.sign_digest(&p2wpkh_sighash(plan, i, &pkh))?;
        let mut der = sig.to_der().as_bytes().to_vec();
        der.push(0x01);
        let mut w = Vec::new();
        write_compact_size(2, &mut w);
        write_var_bytes(&der, &mut w);
        write_var_bytes(&signer.public_key(), &mut w);
        witnesses.push(w);
    }
    let raw = serialize(plan, Some(&witnesses));
    let mut txid = sha256d(&serialize(plan, None));
    txid.reverse();
    Ok(SignedBtcTx { raw, txid: hex::encode(txid) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utxo(v: u64, n: u8) -> Utxo { Utxo { txid: [n; 32], vout: n as u32, value: v } }

    #[test]
    fn test_vsize_estimate() {
        // 1-in 2-out P2WPKH is ~141 vB with 72-byte sigs (commonly quoted 140.5-141).
        assert_eq!(estimate_vsize(1, &[22, 22]), 141);
        assert_eq!(estimate_vsize(2, &[22]), 178);
    }

    #[test]
    fn test_plan_with_change() {
        let spk = vec![0u8; 22];
        let p = plan_spend(&[utxo(100_000, 1)], 50_000, spk.clone(), spk.clone(), 2).unwrap();
        assert_eq!(p.fee, 141 * 2);
        assert_eq!(p.change.as_ref().unwrap().value, 100_000 - 50_000 - 282);
        assert_eq!(p.total_in(), p.recipient.value + p.change.unwrap().value + p.fee);
    }

    #[test]
    fn test_plan_drops_dust_change_into_fee() {
        let spk = vec![0u8; 22];
        // remainder after amount + fee would be < 294 sats -> no change output
        let p = plan_spend(&[utxo(50_400, 1)], 50_000, spk.clone(), spk.clone(), 1).unwrap();
        assert!(p.change.is_none());
        assert_eq!(p.fee, 400);
    }

    #[test]
    fn test_plan_uses_multiple_inputs_and_fails_when_short() {
        let spk = vec![0u8; 22];
        let p = plan_spend(&[utxo(30_000, 1), utxo(40_000, 2)], 60_000, spk.clone(), spk.clone(), 1).unwrap();
        assert_eq!(p.inputs.len(), 2);
        assert_eq!(p.inputs[0].value, 40_000, "largest first");
        assert!(plan_spend(&[utxo(10_000, 1)], 10_000, spk.clone(), spk.clone(), 1).is_err());
        assert!(plan_spend(&[utxo(10_000, 1)], 100, spk.clone(), spk, 1).is_err(), "dust amount");
    }
}
