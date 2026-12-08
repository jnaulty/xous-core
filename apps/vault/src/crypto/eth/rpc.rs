//! Synchronous Ethereum JSON-RPC client (blocking `ureq`, no async runtime).
//!
//! The RPC node is NOT trusted for safety: the chain id is fixed per network
//! and checked against the node, fees are capped by the caller, and the
//! transaction is built and signed locally, so a malicious node can at worst
//! make a transfer fail or report a wrong balance. It cannot redirect funds.

#[cfg_attr(not(feature = "crypto-wallet-net"), allow(unused_imports))]
use serde_json::{Value, json};

use crate::crypto::error::{CryptoError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EthNetwork {
    Mainnet,
    Sepolia,
}

impl Default for EthNetwork {
    fn default() -> Self { EthNetwork::Mainnet }
}

impl EthNetwork {
    /// EIP-155 chain id. Fixed here, never taken from the RPC node.
    pub fn chain_id(&self) -> u64 {
        match self {
            EthNetwork::Mainnet => 1,
            EthNetwork::Sepolia => 11_155_111,
        }
    }

    pub fn endpoint(&self) -> &'static str {
        match self {
            EthNetwork::Mainnet => "https://ethereum-rpc.publicnode.com",
            EthNetwork::Sepolia => "https://ethereum-sepolia-rpc.publicnode.com",
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            EthNetwork::Mainnet => "Mainnet",
            EthNetwork::Sepolia => "Sepolia",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Mainnet" => Some(EthNetwork::Mainnet),
            "Sepolia" => Some(EthNetwork::Sepolia),
            _ => None,
        }
    }

    pub fn all_names() -> Vec<&'static str> { vec!["Mainnet", "Sepolia"] }

    /// Block-explorer URL for a transaction hash.
    pub fn explorer_tx_url(&self, tx_hash: &str) -> String {
        match self {
            EthNetwork::Mainnet => format!("https://etherscan.io/tx/{}", tx_hash),
            EthNetwork::Sepolia => format!("https://sepolia.etherscan.io/tx/{}", tx_hash),
        }
    }
}

/// Parse a JSON-RPC hex quantity ("0x1a") into a u128.
pub fn parse_quantity(v: &Value) -> Result<u128> {
    let s = v.as_str().ok_or_else(|| CryptoError::RpcError(format!("expected hex quantity, got {}", v)))?;
    let hex = s.strip_prefix("0x").ok_or_else(|| CryptoError::RpcError(format!("bad quantity {}", s)))?;
    if hex.is_empty() || hex.len() > 32 {
        return Err(CryptoError::RpcError(format!("bad quantity {}", s)));
    }
    u128::from_str_radix(hex, 16).map_err(|_| CryptoError::RpcError(format!("bad quantity {}", s)))
}

/// On-device sends only.
#[cfg(feature = "crypto-wallet-net")]
pub struct EthRpcClient {
    endpoint: String,
    agent: ureq::Agent,
}

#[cfg(feature = "crypto-wallet-net")]
impl EthRpcClient {
    pub fn new(endpoint: &str) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build();
        Self { endpoint: endpoint.to_string(), agent }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value> {
        let response: Value = self
            .agent
            .post(&self.endpoint)
            .set("Content-Type", "application/json")
            .send_json(json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))?
            .into_json()?;
        if let Some(err) = response.get("error") {
            if !err.is_null() {
                let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("unknown error");
                return Err(CryptoError::RpcError(format!("{}: {}", method, msg)));
            }
        }
        response.get("result").cloned().ok_or_else(|| CryptoError::RpcError(format!("{}: no result", method)))
    }

    pub fn chain_id(&self) -> Result<u64> {
        Ok(parse_quantity(&self.call("eth_chainId", json!([]))?)? as u64)
    }

    /// Next nonce for `address`, counting pending transactions.
    pub fn nonce(&self, address: &str) -> Result<u64> {
        Ok(parse_quantity(&self.call("eth_getTransactionCount", json!([address, "pending"]))?)? as u64)
    }

    pub fn balance(&self, address: &str) -> Result<u128> {
        parse_quantity(&self.call("eth_getBalance", json!([address, "latest"]))?)
    }

    /// Base fee of the latest block.
    pub fn base_fee(&self) -> Result<u128> {
        let block = self.call("eth_getBlockByNumber", json!(["latest", false]))?;
        parse_quantity(&block["baseFeePerGas"])
    }

    pub fn max_priority_fee(&self) -> Result<u128> {
        parse_quantity(&self.call("eth_maxPriorityFeePerGas", json!([]))?)
    }

    pub fn estimate_gas(&self, from: &str, to: &str, value: u128) -> Result<u64> {
        let tx = json!({ "from": from, "to": to, "value": format!("0x{:x}", value) });
        Ok(parse_quantity(&self.call("eth_estimateGas", json!([tx]))?)? as u64)
    }

    /// Broadcast a signed raw transaction; returns the tx hash reported by the node.
    pub fn send_raw_transaction(&self, raw_hex: &str) -> Result<String> {
        let result = self.call("eth_sendRawTransaction", json!([raw_hex]))?;
        result.as_str().map(|s| s.to_string()).ok_or_else(|| CryptoError::RpcError("bad tx hash".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_quantity() {
        assert_eq!(parse_quantity(&json!("0x0")).unwrap(), 0);
        assert_eq!(parse_quantity(&json!("0x1a")).unwrap(), 26);
        assert_eq!(parse_quantity(&json!("0xaa36a7")).unwrap(), 11_155_111);
        assert!(parse_quantity(&json!("1a")).is_err());
        assert!(parse_quantity(&json!(26)).is_err());
        assert!(parse_quantity(&json!("0x")).is_err());
        assert!(parse_quantity(&json!(format!("0x{}", "f".repeat(33)))).is_err());
    }

    /// Live: the hard-coded chain ids must match what the public endpoints report.
    #[test]
    #[ignore]
    #[cfg(feature = "crypto-wallet-net")]
    fn test_live_chain_ids() {
        for net in [EthNetwork::Mainnet, EthNetwork::Sepolia] {
            let id = EthRpcClient::new(net.endpoint()).chain_id().expect("chain id");
            assert_eq!(id, net.chain_id(), "{}", net.name());
        }
    }
}
