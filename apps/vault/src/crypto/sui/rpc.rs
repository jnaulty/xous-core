//! Synchronous Sui RPC client
//!
//! This module provides synchronous HTTP calls to Sui fullnode JSON-RPC API
//! using ureq (NO tokio/async required).

use crate::crypto::error::{CryptoError, Result};
use serde_json::{json, Value};
use ureq;

/// Sui RPC client for synchronous network calls
pub struct SuiRpcClient {
    /// RPC endpoint URL
    endpoint: String,
    /// HTTP agent
    agent: ureq::Agent,
}

impl SuiRpcClient {
    /// Create a new RPC client
    ///
    /// # Arguments
    /// * `endpoint` - Sui fullnode RPC endpoint (e.g., "https://fullnode.mainnet.sui.io:443")
    pub fn new(endpoint: String) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(30))
            .build();

        Self { endpoint, agent }
    }

    /// Make a JSON-RPC call
    fn call_rpc(&self, method: &str, params: Value) -> Result<Value> {
        let request_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });

        let response = self.agent
            .post(&self.endpoint)
            .set("Content-Type", "application/json")
            .send_json(request_body)?;

        let response_json: Value = response.into_json()?;

        // Check for RPC error
        if let Some(error) = response_json.get("error") {
            return Err(CryptoError::RpcError(format!("RPC error: {}", error)));
        }

        // Extract result
        response_json.get("result")
            .cloned()
            .ok_or_else(|| CryptoError::RpcError("Missing result in response".into()))
    }

    /// Get all balances for an address
    ///
    /// # Arguments
    /// * `address` - Sui address (e.g., "0x...")
    pub fn get_all_balances(&self, address: &str) -> Result<Value> {
        self.call_rpc("suix_getAllBalances", json!([address]))
    }

    /// Get coins for an address
    ///
    /// # Arguments
    /// * `address` - Sui address
    /// * `coin_type` - Optional coin type (e.g., "0x2::sui::SUI")
    /// * `cursor` - Optional pagination cursor
    /// * `limit` - Optional limit (default 50)
    pub fn get_coins(
        &self,
        address: &str,
        coin_type: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Value> {
        let params = json!([
            address,
            coin_type,
            cursor,
            limit.unwrap_or(50),
        ]);

        self.call_rpc("suix_getCoins", params)
    }

    /// Get reference gas price
    pub fn get_reference_gas_price(&self) -> Result<u64> {
        let result = self.call_rpc("suix_getReferenceGasPrice", json!([]))?;

        result.as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| CryptoError::RpcError("Invalid gas price format".into()))
    }

    /// Dry run a transaction to get gas estimation
    ///
    /// # Arguments
    /// * `tx_bytes` - Transaction bytes (base64 encoded)
    pub fn dry_run_transaction(&self, tx_bytes: &str) -> Result<Value> {
        self.call_rpc("sui_dryRunTransactionBlock", json!([tx_bytes]))
    }

    /// Execute a transaction block
    ///
    /// # Arguments
    /// * `tx_bytes` - Transaction bytes (base64 encoded)
    /// * `signatures` - Array of signatures (base64 encoded)
    /// * `options` - Execution options
    /// * `request_type` - Request type (e.g., "WaitForLocalExecution")
    pub fn execute_transaction(
        &self,
        tx_bytes: &str,
        signatures: Vec<String>,
        request_type: &str,
    ) -> Result<Value> {
        let params = json!([
            tx_bytes,
            signatures,
            {
                "showInput": true,
                "showEffects": true,
                "showEvents": true,
                "showObjectChanges": true,
                "showBalanceChanges": true,
            },
            request_type,
        ]);

        self.call_rpc("sui_executeTransactionBlock", params)
    }

    /// Get transaction details
    ///
    /// # Arguments
    /// * `digest` - Transaction digest
    pub fn get_transaction(&self, digest: &str) -> Result<Value> {
        let params = json!([
            digest,
            {
                "showInput": true,
                "showEffects": true,
                "showEvents": true,
            },
        ]);

        self.call_rpc("sui_getTransactionBlock", params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore] // Requires network access
    fn test_get_reference_gas_price() {
        let client = SuiRpcClient::new("https://fullnode.mainnet.sui.io:443".to_string());
        let gas_price = client.get_reference_gas_price();
        assert!(gas_price.is_ok());
    }
}
