//! Blocking Esplora REST client (mempool.space) for UTXOs, fee rates, broadcast.
//!
//! Untrusted for safety: BIP-143 signatures commit to every input amount, so
//! wrong UTXO values only make the tx invalid; fee rates are capped by the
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

    /// Confirmed UTXOs of `address` (unconfirmed ones are skipped so a sender
    /// cannot double-spend funds out from under us).
    pub fn confirmed_utxos(&self, address: &str) -> Result<Vec<Utxo>> {
        let v: Value = self.agent.get(&format!("{}/address/{}/utxo", self.base, address)).call()?.into_json()?;
        let arr = v.as_array().ok_or_else(|| CryptoError::RpcError("utxo list is not an array".into()))?;
        let mut out = Vec::new();
        for u in arr {
            if !u["status"]["confirmed"].as_bool().unwrap_or(false) {
                continue;
            }
            let txid_hex = u["txid"].as_str().ok_or_else(|| CryptoError::RpcError("utxo without txid".into()))?;
            let mut txid = [0u8; 32];
            hex::decode_to_slice(txid_hex, &mut txid).map_err(|_| CryptoError::RpcError("bad txid".into()))?;
            let vout = u["vout"].as_u64().ok_or_else(|| CryptoError::RpcError("bad vout".into()))? as u32;
            let value = u["value"].as_u64().ok_or_else(|| CryptoError::RpcError("bad value".into()))?;
            out.push(Utxo { txid, vout, value });
        }
        Ok(out)
    }

    pub fn fee_rates(&self) -> Result<FeeRates> {
        // mempool.space-specific endpoint (not plain Esplora).
        let url = format!("{}/v1/fees/recommended", self.base);
        let v: Value = self.agent.get(&url).call()?.into_json()?;
        let f = |k: &str| v[k].as_u64().ok_or_else(|| CryptoError::RpcError(format!("missing fee field {}", k)));
        Ok(FeeRates { fastest: f("fastestFee")?, half_hour: f("halfHourFee")?, hour: f("hourFee")?, minimum: f("minimumFee")? })
    }

    /// Broadcast raw tx hex; returns the txid the server reports.
    pub fn broadcast(&self, raw_hex: &str) -> Result<String> {
        let resp = self.agent.post(&format!("{}/tx", self.base)).set("Content-Type", "text/plain").send_string(raw_hex);
        match resp {
            Ok(r) => Ok(r.into_string()?.trim().to_string()),
            Err(ureq::Error::Status(code, r)) => {
                Err(CryptoError::RpcError(format!("broadcast rejected ({}): {}", code, r.into_string().unwrap_or_default())))
            }
            Err(e) => Err(e.into()),
        }
    }
}
