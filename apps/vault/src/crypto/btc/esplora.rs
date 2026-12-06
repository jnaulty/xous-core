//! Blocking Esplora REST client (mempool.space) for UTXOs, fee rates, broadcast.
//!
//! Untrusted: each UTXO's amount and script are taken from its full previous
//! transaction, checked against the txid, not from the server's UTXO list.
//! (BIP-143 signs only the amount of the input being signed, so a server
//! lying about one input per attempt could otherwise collect signatures that
//! combine into a transaction with a hidden fee.) Fee rates are capped by the
//! caller; the transaction is built and signed locally.

use serde_json::Value;

use super::address::BtcNetwork;
use super::tx::Utxo;
use crate::crypto::error::{CryptoError, Result};

pub struct EsploraClient {
    base: &'static str,
    agent: ureq::Agent,
}

/// Recommended fee rates in sat/vB.
#[derive(Debug, Clone, Copy)]
pub struct FeeRates {
    pub fastest: u64,
    pub half_hour: u64,
    pub hour: u64,
    pub minimum: u64,
}

impl EsploraClient {
    pub fn new(network: BtcNetwork) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build();
        Self { base: network.esplora_base(), agent }
    }

    /// Confirmed UTXOs of `address` paying `script` (unconfirmed ones are
    /// skipped so a sender cannot double-spend funds out from under us). Each
    /// value comes from the verified previous transaction.
    pub fn confirmed_utxos(&self, address: &str, script: &[u8]) -> Result<Vec<Utxo>> {
        let v: Value =
            self.agent.get(&format!("{}/address/{}/utxo", self.base, address)).call()?.into_json()?;
        let arr = v.as_array().ok_or_else(|| CryptoError::RpcError("utxo list is not an array".into()))?;
        let mut out = Vec::new();
        for u in arr {
            if !u["status"]["confirmed"].as_bool().unwrap_or(false) {
                continue;
            }
            let txid_hex =
                u["txid"].as_str().ok_or_else(|| CryptoError::RpcError("utxo without txid".into()))?;
            let mut txid = [0u8; 32];
            hex::decode_to_slice(txid_hex, &mut txid)
                .map_err(|_| CryptoError::RpcError("bad txid".into()))?;
            let vout = u["vout"].as_u64().ok_or_else(|| CryptoError::RpcError("bad vout".into()))? as u32;
            let value = self.verified_output(&txid, vout, script)?;
            out.push(Utxo { txid, vout, value });
        }
        Ok(out)
    }

    /// The value of output `vout` of `txid` (display order), from the raw
    /// transaction, after checking it hashes to `txid` and pays `script`.
    fn verified_output(&self, txid: &[u8; 32], vout: u32, script: &[u8]) -> Result<u64> {
        // Larger than any transaction a phone-sized wallet should be funded by,
        // and small enough for the device's RAM.
        const MAX_TX_HEX: usize = 400_000;
        let url = format!("{}/tx/{}/hex", self.base, hex::encode(txid));
        let mut body = String::new();
        std::io::Read::read_to_string(
            &mut std::io::Read::take(self.agent.get(&url).call()?.into_reader(), MAX_TX_HEX as u64 + 1),
            &mut body,
        )
        .map_err(|e| CryptoError::RpcError(format!("tx {}: {}", hex::encode(txid), e)))?;
        let body = body.trim();
        if body.len() > MAX_TX_HEX {
            return Err(CryptoError::RpcError("previous transaction too large".into()));
        }
        let raw = hex::decode(body).map_err(|_| CryptoError::RpcError("bad tx hex".into()))?;
        let tx = super::psbt::Tx::parse(&raw, true)
            .map_err(|_| CryptoError::RpcError("bad previous transaction".into()))?;
        let mut h = super::message::sha256d(&tx.serialize_stripped());
        h.reverse();
        if &h != txid {
            return Err(CryptoError::RpcError(
                "server sent a transaction that does not match its txid".into(),
            ));
        }
        let o = tx
            .outputs
            .get(vout as usize)
            .ok_or_else(|| CryptoError::RpcError("UTXO output missing".into()))?;
        if o.script_pubkey != script || o.value > super::psbt::MAX_MONEY {
            return Err(CryptoError::RpcError("UTXO does not pay this wallet".into()));
        }
        Ok(o.value)
    }

    pub fn fee_rates(&self) -> Result<FeeRates> {
        // mempool.space-specific endpoint (not plain Esplora).
        let url = format!("{}/v1/fees/recommended", self.base);
        let v: Value = self.agent.get(&url).call()?.into_json()?;
        let f =
            |k: &str| v[k].as_u64().ok_or_else(|| CryptoError::RpcError(format!("missing fee field {}", k)));
        Ok(FeeRates {
            fastest: f("fastestFee")?,
            half_hour: f("halfHourFee")?,
            hour: f("hourFee")?,
            minimum: f("minimumFee")?,
        })
    }

    /// Broadcast raw tx hex; returns the txid the server reports.
    pub fn broadcast(&self, raw_hex: &str) -> Result<String> {
        let resp = self
            .agent
            .post(&format!("{}/tx", self.base))
            .set("Content-Type", "text/plain")
            .send_string(raw_hex);
        match resp {
            Ok(r) => Ok(r.into_string()?.trim().to_string()),
            Err(ureq::Error::Status(code, r)) => Err(CryptoError::RpcError(format!(
                "broadcast rejected ({}): {}",
                code,
                r.into_string().unwrap_or_default()
            ))),
            Err(e) => Err(e.into()),
        }
    }
}
