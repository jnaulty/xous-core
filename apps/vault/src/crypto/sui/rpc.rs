//! Synchronous Sui RPC client
//!
//! This module provides synchronous HTTP calls to Sui fullnode JSON-RPC API
//! using ureq (NO tokio/async required).

use crate::crypto::error::{CryptoError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ureq;

/// Sui network selection
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuiNetwork {
    Mainnet,
    Testnet,
    Devnet,
}

impl SuiNetwork {
    /// Get the RPC endpoint URL for this network
    pub fn endpoint(&self) -> &'static str {
        match self {
            SuiNetwork::Mainnet => "https://fullnode.mainnet.sui.io:443",
            SuiNetwork::Testnet => "https://fullnode.testnet.sui.io:443",
            SuiNetwork::Devnet => "https://fullnode.devnet.sui.io:443",
        }
    }

    /// Get the display name for this network
    pub fn name(&self) -> &'static str {
        match self {
            SuiNetwork::Mainnet => "Mainnet",
            SuiNetwork::Testnet => "Testnet",
            SuiNetwork::Devnet => "Devnet",
        }
    }

    /// Parse network from name
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Mainnet" => Some(SuiNetwork::Mainnet),
            "Testnet" => Some(SuiNetwork::Testnet),
            "Devnet" => Some(SuiNetwork::Devnet),
            _ => None,
        }
    }

    /// Get all available networks as a list of names
    pub fn all_names() -> Vec<&'static str> {
        vec!["Mainnet", "Testnet", "Devnet"]
    }
}

impl Default for SuiNetwork {
    fn default() -> Self {
        SuiNetwork::Mainnet
    }
}

/// Represents a Sui coin/gas object
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoinObject {
    /// Coin type (e.g., "0x2::sui::SUI")
    #[serde(rename = "coinType")]
    pub coin_type: String,
    /// Object ID
    #[serde(rename = "coinObjectId")]
    pub coin_object_id: String,
    /// Object version
    pub version: String,
    /// Object digest
    pub digest: String,
    /// Balance in MIST (1 SUI = 1,000,000,000 MIST)
    pub balance: String,
}

impl CoinObject {
    /// Get balance as u64
    pub fn balance_u64(&self) -> Result<u64> {
        self.balance.parse::<u64>()
            .map_err(|e| CryptoError::SuiError(format!("Invalid balance: {}", e)))
    }

    /// Format balance as SUI (converting from MIST)
    pub fn balance_as_sui(&self) -> Result<String> {
        let mist = self.balance_u64()?;
        let sui = mist as f64 / 1_000_000_000.0;
        Ok(format!("{:.9}", sui))
    }

    /// Get short object ID (first 8 and last 8 chars)
    pub fn short_object_id(&self) -> String {
        if self.coin_object_id.len() > 20 {
            format!("{}...{}",
                &self.coin_object_id[..10],
                &self.coin_object_id[self.coin_object_id.len()-8..])
        } else {
            self.coin_object_id.clone()
        }
    }
}

/// Response from suix_getCoins
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetCoinsResponse {
    pub data: Vec<CoinObject>,
    #[serde(rename = "nextCursor")]
    pub next_cursor: Option<String>,
    #[serde(rename = "hasNextPage")]
    pub has_next_page: bool,
}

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

    /// Get gas objects for an address (SUI coins only)
    ///
    /// # Arguments
    /// * `address` - Sui address
    /// * `limit` - Optional limit (default 50, max 100)
    ///
    /// # Returns
    /// * `GetCoinsResponse` with gas objects and pagination info
    pub fn get_gas_objects(&self, address: &str, limit: Option<u32>) -> Result<GetCoinsResponse> {
        // Get SUI coins specifically (gas objects)
        let result = self.get_coins(
            address,
            Some("0x2::sui::SUI"), // SUI coin type
            None,                   // No cursor (first page)
            limit,
        )?;

        // Parse response
        serde_json::from_value(result)
            .map_err(|e| CryptoError::SuiError(format!("Failed to parse gas objects: {}", e)))
    }

    /// Format gas objects for display
    ///
    /// # Arguments
    /// * `coins` - Vector of coin objects
    ///
    /// # Returns
    /// * Formatted string with gas object details and total balance
    pub fn format_gas_objects(coins: &[CoinObject]) -> Result<String> {
        if coins.is_empty() {
            return Ok("No gas objects found.\n\nThis address has no SUI tokens.".to_string());
        }

        let mut output = String::new();
        output.push_str(&format!("Found {} gas object(s):\n\n", coins.len()));

        let mut total_mist: u64 = 0;

        for (idx, coin) in coins.iter().enumerate() {
            let balance_sui = coin.balance_as_sui()?;
            let balance_u64 = coin.balance_u64()?;
            total_mist += balance_u64;

            output.push_str(&format!(
                "{}. Object: {}\n   Balance: {} SUI\n   ({} MIST)\n\n",
                idx + 1,
                coin.short_object_id(),
                balance_sui,
                coin.balance
            ));
        }

        // Add total balance
        let total_sui = total_mist as f64 / 1_000_000_000.0;
        output.push_str(&format!(
            "Total Balance: {:.9} SUI\n({} MIST)",
            total_sui,
            total_mist
        ));

        Ok(output)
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
