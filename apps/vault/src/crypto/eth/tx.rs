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
    // access_list is always empty for the transfers this wallet builds.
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
        encode_list(&[], &mut p); // empty access list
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
