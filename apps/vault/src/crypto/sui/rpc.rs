//! Synchronous Sui RPC client (GraphQL).
//!
//! Sui's JSON-RPC interface is being sunset (~July 2026). Its replacements are
//! gRPC and GraphQL. gRPC requires an async runtime (tonic/tokio), which this
//! embedded, no-tokio target avoids, so we target the GraphQL RPC, which is plain
//! HTTP POST + JSON and works over synchronous `ureq` — same transport shape as
//! the old JSON-RPC client.
//!
//! The public surface (`SuiRpcClient`, `CoinObject`, `GetCoinsResponse`,
//! `get_gas_objects`, `get_reference_gas_price`, `execute_transaction`) is
//! preserved; only the wire protocol changed.

use serde::{Deserialize, Serialize};
#[cfg_attr(not(feature = "crypto-wallet-net"), allow(unused_imports))]
use serde_json::{Value, json};

use crate::crypto::error::{CryptoError, Result};

/// Sui network selection
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuiNetwork {
    Mainnet,
    Testnet,
    Devnet,
}

impl SuiNetwork {
    /// Get the GraphQL RPC endpoint URL for this network.
    pub fn endpoint(&self) -> &'static str {
        match self {
            SuiNetwork::Mainnet => "https://graphql.mainnet.sui.io/graphql",
            SuiNetwork::Testnet => "https://graphql.testnet.sui.io/graphql",
            SuiNetwork::Devnet => "https://graphql.devnet.sui.io/graphql",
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
    pub fn all_names() -> Vec<&'static str> { vec!["Mainnet", "Testnet", "Devnet"] }
}

impl Default for SuiNetwork {
    fn default() -> Self { SuiNetwork::Mainnet }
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
        self.balance.parse::<u64>().map_err(|e| CryptoError::SuiError(format!("Invalid balance: {}", e)))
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
            format!(
                "{}...{}",
                &self.coin_object_id[..10],
                &self.coin_object_id[self.coin_object_id.len() - 8..]
            )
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

/// Sui RPC client for synchronous network calls (on-device sends only).
#[cfg(feature = "crypto-wallet-net")]
pub struct SuiRpcClient {
    /// RPC endpoint URL
    endpoint: String,
    /// HTTP agent
    agent: ureq::Agent,
}

#[cfg(feature = "crypto-wallet-net")]
impl SuiRpcClient {
    /// Create a new RPC client
    ///
    /// # Arguments
    /// * `endpoint` - Sui fullnode RPC endpoint (e.g., "https://fullnode.mainnet.sui.io:443")
    pub fn new(endpoint: String) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build();

        Self { endpoint, agent }
    }

    /// Execute a GraphQL query/mutation and return the `data` object.
    ///
    /// Errors reported by the server (the `errors` array) are surfaced as
    /// `RpcError`. Values are inlined into `query` by the callers below; all
    /// inputs are controlled (hex addresses, fixed type strings, base64), so no
    /// untrusted interpolation occurs.
    fn graphql(&self, query: String) -> Result<Value> {
        let response = self
            .agent
            .post(&self.endpoint)
            .set("Content-Type", "application/json")
            .send_json(json!({ "query": query }))?;

        let response_json: Value = response.into_json()?;

        if let Some(errors) = response_json.get("errors") {
            if !errors.is_null() {
                return Err(CryptoError::RpcError(format!("GraphQL error: {}", errors)));
            }
        }

        response_json
            .get("data")
            .cloned()
            .ok_or_else(|| CryptoError::RpcError("Missing data in GraphQL response".into()))
    }

    /// Get all balances for an address, grouped by coin type.
    ///
    /// Returns `[{ "coinType", "totalBalance" }, ...]` (a subset of the old
    /// JSON-RPC shape — the fields callers actually consume).
    pub fn get_all_balances(&self, address: &str) -> Result<Value> {
        let query = format!(
            "{{ address(address: \"{}\") {{ balances {{ nodes {{ coinType {{ repr }} totalBalance }} }} }} }}",
            address
        );
        let data = self.graphql(query)?;
        let nodes = data["address"]["balances"]["nodes"].as_array().cloned().unwrap_or_default();
        let out: Vec<Value> = nodes
            .iter()
            .map(|n| {
                json!({
                    "coinType": n["coinType"]["repr"],
                    "totalBalance": n["totalBalance"],
                })
            })
            .collect();
        Ok(Value::Array(out))
    }

    /// Get coins of a given type for an address.
    ///
    /// Returns the same shape the old JSON-RPC `suix_getCoins` did
    /// (`{ data: [CoinObject...], nextCursor, hasNextPage }`) so `CoinObject`
    /// deserialization and `get_gas_objects` are unchanged.
    pub fn get_coins(
        &self,
        address: &str,
        coin_type: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Value> {
        let coin_type = coin_type.unwrap_or("0x2::sui::SUI");
        let after = match cursor {
            Some(c) => format!(", after: \"{}\"", c),
            None => String::new(),
        };
        // The object's Move type is Coin<coin_type>, not coin_type itself.
        let query = format!(
            "{{ address(address: \"{}\") {{ objects(first: {}{}, filter: {{ type: \"0x2::coin::Coin<{}>\" }}) \
             {{ nodes {{ address version digest contents {{ json }} }} pageInfo {{ hasNextPage endCursor }} }} }} }}",
            address,
            limit.unwrap_or(50),
            after,
            coin_type,
        );
        let data = self.graphql(query)?;
        let objects = &data["address"]["objects"];
        let nodes = objects["nodes"].as_array().cloned().unwrap_or_default();

        let coins: Vec<Value> = nodes
            .iter()
            .map(|n| {
                json!({
                    "coinType": coin_type,
                    "coinObjectId": n["address"],
                    // GraphQL returns version as an integer; CoinObject wants a string.
                    "version": n["version"].to_string().trim_matches('"').to_string(),
                    "digest": n["digest"],
                    "balance": n["contents"]["json"]["balance"],
                })
            })
            .collect();

        Ok(json!({
            "data": coins,
            "nextCursor": objects["pageInfo"]["endCursor"],
            "hasNextPage": objects["pageInfo"]["hasNextPage"].as_bool().unwrap_or(false),
        }))
    }

    /// Get the network reference gas price (MIST).
    pub fn get_reference_gas_price(&self) -> Result<u64> {
        let data = self.graphql("{ epoch { referenceGasPrice } }".to_string())?;
        data["epoch"]["referenceGasPrice"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| CryptoError::RpcError("Invalid gas price format".into()))
    }

    /// Execute (broadcast) a signed transaction.
    ///
    /// # Arguments
    /// * `tx_bytes` - BCS-serialized transaction data, base64-encoded.
    /// * `signatures` - Canonical Sui signatures (flag||sig||pubkey), base64-encoded.
    /// * `_request_type` - Ignored (the old JSON-RPC `WaitForLocalExecution` knob has no GraphQL equivalent);
    ///   kept for source compatibility.
    ///
    /// Returns `{ effects: { status, ... }, digest }` (status normalized to the
    /// lowercase "success"/"failure" the old callers expect).
    pub fn execute_transaction(
        &self,
        tx_bytes: &str,
        signatures: Vec<String>,
        _request_type: &str,
    ) -> Result<Value> {
        let sigs = signatures.iter().map(|s| format!("\"{}\"", s)).collect::<Vec<_>>().join(", ");
        let query = format!(
            "mutation {{ executeTransaction(transactionDataBcs: \"{}\", signatures: [{}]) \
             {{ effects {{ status transactionDigest: digest }} }} }}",
            tx_bytes, sigs,
        );
        let data = self.graphql(query)?;
        let effects = &data["executeTransaction"]["effects"];
        // Normalize the GraphQL ExecutionStatus enum (e.g. "SUCCESS") to the
        // lowercase string the existing callers/tests compare against.
        let status = match effects["status"].as_str() {
            Some(s) if s.eq_ignore_ascii_case("success") => "success",
            Some(_) => "failure",
            None => "unknown",
        };
        Ok(json!({
            "effects": { "status": { "status": status } },
            "digest": effects["transactionDigest"],
        }))
    }

    /// Get transaction effects by digest.
    pub fn get_transaction(&self, digest: &str) -> Result<Value> {
        let query =
            format!("{{ transactionEffects(digest: \"{}\") {{ status executionError digest }} }}", digest);
        self.graphql(query)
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
            None,                  // No cursor (first page)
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
        output.push_str(&format!("Total Balance: {:.9} SUI\n({} MIST)", total_sui, total_mist));

        Ok(output)
    }
}

#[cfg(all(test, feature = "crypto-wallet-net"))]
mod tests {
    use super::*;

    #[test]
    #[ignore] // Requires network access
    fn test_get_reference_gas_price() {
        let client = SuiRpcClient::new(SuiNetwork::Mainnet.endpoint().to_string());
        let gas_price = client.get_reference_gas_price();
        assert!(gas_price.is_ok());
    }
}
