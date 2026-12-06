//! EIP-1559 (type 0x02) transactions.
//!
//! Signing payload: keccak256(0x02 || rlp([chain_id, nonce, max_priority_fee_per_gas,
//!   max_fee_per_gas, gas_limit, to, value, data, access_list]))
//! Signed raw tx:   0x02 || rlp([...same 9 fields, y_parity, r, s])
//! Tx hash:         keccak256(signed raw tx)
//! Spec: https://eips.ethereum.org/EIPS/eip-1559 and EIP-2718.

use sha3::{Digest, Keccak256};

use super::rlp::{encode_bytes, encode_list, encode_u256_be, encode_uint};
use super::signer::{EthSigner, RecoverableSig};
use crate::crypto::error::Result;

pub const EIP1559_TX_TYPE: u8 = 0x02;

/// Plain gas limit for a value transfer to an externally owned account.
pub const TRANSFER_GAS: u64 = 21_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eip1559Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: [u8; 20],
    pub value: u128,
    pub data: Vec<u8>,
    /// EIP-2930 access list: (address, storage keys). Empty for the
    /// transfers this wallet builds; dapp transactions may carry one.
    pub access_list: Vec<([u8; 20], Vec<[u8; 32]>)>,
}

impl Eip1559Tx {
    /// RLP payload of the 9 unsigned fields (list contents, not yet wrapped).
    fn unsigned_fields(&self) -> Vec<u8> {
        let mut p = Vec::new();
        encode_uint(self.chain_id as u128, &mut p);
        encode_uint(self.nonce as u128, &mut p);
        encode_uint(self.max_priority_fee_per_gas, &mut p);
        encode_uint(self.max_fee_per_gas, &mut p);
        encode_uint(self.gas_limit as u128, &mut p);
        encode_bytes(&self.to, &mut p);
        encode_uint(self.value, &mut p);
        encode_bytes(&self.data, &mut p);
        let mut al = Vec::new();
        for (addr, keys) in &self.access_list {
            let mut item = Vec::new();
            encode_bytes(addr, &mut item);
            let mut ks = Vec::new();
            for k in keys {
                encode_bytes(k, &mut ks);
            }
            encode_list(&ks, &mut item);
            encode_list(&item, &mut al);
        }
        encode_list(&al, &mut p);
        p
    }

    /// 0x02 || rlp(unsigned fields): the bytes whose keccak256 is signed.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = vec![EIP1559_TX_TYPE];
        encode_list(&self.unsigned_fields(), &mut out);
        out
    }

    pub fn signing_hash(&self) -> [u8; 32] { Keccak256::digest(self.signing_payload()).into() }

    /// Encode the signed transaction (what `eth_sendRawTransaction` takes).
    pub fn encode_signed(&self, sig: &RecoverableSig) -> Vec<u8> {
        let mut p = self.unsigned_fields();
        encode_uint(sig.y_parity as u128, &mut p);
        encode_u256_be(&sig.r, &mut p);
        encode_u256_be(&sig.s, &mut p);
        let mut out = vec![EIP1559_TX_TYPE];
        encode_list(&p, &mut out);
        out
    }

    /// Maximum total cost the sender can be charged: value + gas_limit * max_fee_per_gas.
    pub fn max_total_cost(&self) -> Option<u128> {
        (self.gas_limit as u128).checked_mul(self.max_fee_per_gas)?.checked_add(self.value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxDecodeError {
    /// Not an EIP-1559 (type 2) transaction.
    UnsupportedType(u8),
    /// EIP-7702 (type 4): delegating the account to code. Always refused.
    Refused7702,
    /// Contract creation (empty `to`).
    ContractCreation,
    Malformed,
    NonCanonical,
}

impl Eip1559Tx {
    /// Parse an unsigned EIP-1559 signing payload (`0x02 || rlp([...9 fields])`)
    /// from an untrusted host. Strict: the bytes must re-encode identically.
    pub fn decode_unsigned(payload: &[u8]) -> std::result::Result<Self, TxDecodeError> {
        use super::rlp::{RlpError, decode};
        let ty = *payload.first().ok_or(TxDecodeError::Malformed)?;
        match ty {
            EIP1559_TX_TYPE => {}
            0x04 => return Err(TxDecodeError::Refused7702),
            t => return Err(TxDecodeError::UnsupportedType(t)),
        }
        let map = |e: RlpError| match e {
            RlpError::NonCanonical => TxDecodeError::NonCanonical,
            _ => TxDecodeError::Malformed,
        };
        let root = decode(&payload[1..]).map_err(map)?;
        let f = root.list().map_err(map)?;
        if f.len() != 9 {
            return Err(TxDecodeError::Malformed);
        }
        let to_bytes = f[5].bytes().map_err(map)?;
        if to_bytes.is_empty() {
            return Err(TxDecodeError::ContractCreation);
        }
        if to_bytes.len() != 20 {
            return Err(TxDecodeError::Malformed);
        }
        let mut to = [0u8; 20];
        to.copy_from_slice(to_bytes);
        let u64f = |i: usize| -> std::result::Result<u64, TxDecodeError> {
            let v = f[i].uint().map_err(map)?;
            if v > u64::MAX as u128 { Err(TxDecodeError::Malformed) } else { Ok(v as u64) }
        };
        let mut access_list = Vec::new();
        for item in f[8].list().map_err(map)? {
            let pair = item.list().map_err(map)?;
            if pair.len() != 2 {
                return Err(TxDecodeError::Malformed);
            }
            let a = pair[0].bytes().map_err(map)?;
            if a.len() != 20 {
                return Err(TxDecodeError::Malformed);
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(a);
            let mut keys = Vec::new();
            for k in pair[1].list().map_err(map)? {
                let kb = k.bytes().map_err(map)?;
                if kb.len() != 32 {
                    return Err(TxDecodeError::Malformed);
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(kb);
                keys.push(key);
            }
            access_list.push((addr, keys));
        }
        let tx = Eip1559Tx {
            chain_id: u64f(0)?,
            nonce: u64f(1)?,
            max_priority_fee_per_gas: f[2].uint().map_err(map)?,
            max_fee_per_gas: f[3].uint().map_err(map)?,
            gas_limit: u64f(4)?,
            to,
            value: f[6].uint().map_err(map)?,
            data: f[7].bytes().map_err(map)?.to_vec(),
            access_list,
        };
        if tx.signing_payload() != payload {
            return Err(TxDecodeError::NonCanonical);
        }
        Ok(tx)
    }
}

/// A signed transaction ready to broadcast.
pub struct SignedTx {
    pub raw: Vec<u8>,
    pub hash: [u8; 32],
}

impl SignedTx {
    pub fn raw_hex(&self) -> String { format!("0x{}", hex::encode(&self.raw)) }

    pub fn hash_hex(&self) -> String { format!("0x{}", hex::encode(self.hash)) }
}

pub fn sign_transaction(tx: &Eip1559Tx, signer: &EthSigner) -> Result<SignedTx> {
    let sig = signer.sign_digest(&tx.signing_hash())?;
    let raw = tx.encode_signed(&sig);
    let hash = Keccak256::digest(&raw).into();
    Ok(SignedTx { raw, hash })
}
