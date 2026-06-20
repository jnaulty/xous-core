//! Sui RPC types and parsing tests
//!
//! This module tests JSON parsing for Sui RPC responses without network access.

use serde::{Deserialize, Serialize};

/// Sui network selection
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuiNetwork {
    Mainnet,
    Testnet,
    Devnet,
}

impl SuiNetwork {
    pub fn endpoint(&self) -> &'static str {
        match self {
            SuiNetwork::Mainnet => "https://fullnode.mainnet.sui.io:443",
            SuiNetwork::Testnet => "https://fullnode.testnet.sui.io:443",
            SuiNetwork::Devnet => "https://fullnode.devnet.sui.io:443",
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            SuiNetwork::Mainnet => "Mainnet",
            SuiNetwork::Testnet => "Testnet",
            SuiNetwork::Devnet => "Devnet",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Mainnet" => Some(SuiNetwork::Mainnet),
            "Testnet" => Some(SuiNetwork::Testnet),
            "Devnet" => Some(SuiNetwork::Devnet),
            _ => None,
        }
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
    pub fn balance_u64(&self) -> Result<u64, String> {
        self.balance.parse::<u64>()
            .map_err(|e| format!("Invalid balance: {}", e))
    }

    /// Format balance as SUI (converting from MIST)
    pub fn balance_as_sui(&self) -> Result<String, String> {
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

/// Transaction execution response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionResponse {
    pub digest: String,
    #[serde(rename = "timestampMs")]
    pub timestamp_ms: Option<String>,
    pub effects: Option<TransactionEffects>,
}

/// Transaction effects
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionEffects {
    pub status: TransactionStatus,
    #[serde(rename = "gasUsed")]
    pub gas_used: Option<GasUsed>,
}

/// Transaction status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionStatus {
    pub status: String,
}

/// Gas used in transaction
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasUsed {
    #[serde(rename = "computationCost")]
    pub computation_cost: String,
    #[serde(rename = "storageCost")]
    pub storage_cost: String,
    #[serde(rename = "storageRebate")]
    pub storage_rebate: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    // ========== Network Tests ==========

    #[test]
    fn test_network_endpoints() {
        assert_eq!(SuiNetwork::Mainnet.endpoint(), "https://fullnode.mainnet.sui.io:443");
        assert_eq!(SuiNetwork::Testnet.endpoint(), "https://fullnode.testnet.sui.io:443");
        assert_eq!(SuiNetwork::Devnet.endpoint(), "https://fullnode.devnet.sui.io:443");
    }

    #[test]
    fn test_network_from_name() {
        assert_eq!(SuiNetwork::from_name("Mainnet"), Some(SuiNetwork::Mainnet));
        assert_eq!(SuiNetwork::from_name("Testnet"), Some(SuiNetwork::Testnet));
        assert_eq!(SuiNetwork::from_name("Devnet"), Some(SuiNetwork::Devnet));
        assert_eq!(SuiNetwork::from_name("invalid"), None);
    }

    // ========== CoinObject Parsing Tests ==========

    #[test]
    fn test_parse_coin_object() {
        let json = r#"{
            "coinType": "0x2::sui::SUI",
            "coinObjectId": "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            "version": "12345",
            "digest": "ABC123xyz",
            "balance": "1000000000"
        }"#;

        let coin: CoinObject = serde_json::from_str(json).unwrap();

        assert_eq!(coin.coin_type, "0x2::sui::SUI");
        assert_eq!(coin.coin_object_id, "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
        assert_eq!(coin.version, "12345");
        assert_eq!(coin.digest, "ABC123xyz");
        assert_eq!(coin.balance, "1000000000");
    }

    #[test]
    fn test_coin_balance_conversion() {
        let coin = CoinObject {
            coin_type: "0x2::sui::SUI".to_string(),
            coin_object_id: "0x123".to_string(),
            version: "1".to_string(),
            digest: "abc".to_string(),
            balance: "1000000000".to_string(), // 1 SUI
        };

        assert_eq!(coin.balance_u64().unwrap(), 1_000_000_000);
        assert_eq!(coin.balance_as_sui().unwrap(), "1.000000000");
    }

    #[test]
    fn test_coin_balance_large_value() {
        let coin = CoinObject {
            coin_type: "0x2::sui::SUI".to_string(),
            coin_object_id: "0x123".to_string(),
            version: "1".to_string(),
            digest: "abc".to_string(),
            balance: "123456789012345678".to_string(), // Large balance
        };

        assert_eq!(coin.balance_u64().unwrap(), 123456789012345678);
    }

    #[test]
    fn test_coin_short_object_id() {
        let coin = CoinObject {
            coin_type: "0x2::sui::SUI".to_string(),
            coin_object_id: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_string(),
            version: "1".to_string(),
            digest: "abc".to_string(),
            balance: "1000000000".to_string(),
        };

        let short = coin.short_object_id();
        assert!(short.contains("..."));
        assert!(short.starts_with("0x12345678"));
    }

    // ========== GetCoinsResponse Parsing Tests ==========

    #[test]
    fn test_parse_get_coins_response() {
        let json = r#"{
            "data": [
                {
                    "coinType": "0x2::sui::SUI",
                    "coinObjectId": "0xabc",
                    "version": "100",
                    "digest": "digest1",
                    "balance": "5000000000"
                },
                {
                    "coinType": "0x2::sui::SUI",
                    "coinObjectId": "0xdef",
                    "version": "101",
                    "digest": "digest2",
                    "balance": "3000000000"
                }
            ],
            "nextCursor": "0xdef",
            "hasNextPage": true
        }"#;

        let response: GetCoinsResponse = serde_json::from_str(json).unwrap();

        assert_eq!(response.data.len(), 2);
        assert_eq!(response.next_cursor, Some("0xdef".to_string()));
        assert!(response.has_next_page);

        assert_eq!(response.data[0].balance, "5000000000");
        assert_eq!(response.data[1].balance, "3000000000");
    }

    #[test]
    fn test_parse_get_coins_response_empty() {
        let json = r#"{
            "data": [],
            "nextCursor": null,
            "hasNextPage": false
        }"#;

        let response: GetCoinsResponse = serde_json::from_str(json).unwrap();

        assert!(response.data.is_empty());
        assert_eq!(response.next_cursor, None);
        assert!(!response.has_next_page);
    }

    #[test]
    fn test_parse_get_coins_response_camel_case() {
        // Test that camelCase field names work correctly
        // This was a bug fix from Oct 15 - the API returns camelCase
        let json = r#"{
            "data": [{
                "coinType": "0x2::sui::SUI",
                "coinObjectId": "0x123",
                "version": "1",
                "digest": "abc",
                "balance": "1000000000"
            }],
            "nextCursor": null,
            "hasNextPage": false
        }"#;

        let response: GetCoinsResponse = serde_json::from_str(json).unwrap();
        assert!(!response.has_next_page);
    }

    // ========== Transaction Response Parsing Tests ==========

    #[test]
    fn test_parse_transaction_response() {
        let json = r#"{
            "digest": "TransactionDigest123",
            "timestampMs": "1699999999999",
            "effects": {
                "status": {
                    "status": "success"
                },
                "gasUsed": {
                    "computationCost": "1000",
                    "storageCost": "2000",
                    "storageRebate": "500"
                }
            }
        }"#;

        let response: TransactionResponse = serde_json::from_str(json).unwrap();

        assert_eq!(response.digest, "TransactionDigest123");
        assert_eq!(response.timestamp_ms, Some("1699999999999".to_string()));

        let effects = response.effects.unwrap();
        assert_eq!(effects.status.status, "success");

        let gas = effects.gas_used.unwrap();
        assert_eq!(gas.computation_cost, "1000");
        assert_eq!(gas.storage_cost, "2000");
        assert_eq!(gas.storage_rebate, "500");
    }

    #[test]
    fn test_parse_transaction_response_minimal() {
        let json = r#"{
            "digest": "Digest123"
        }"#;

        let response: TransactionResponse = serde_json::from_str(json).unwrap();

        assert_eq!(response.digest, "Digest123");
        assert_eq!(response.timestamp_ms, None);
        assert!(response.effects.is_none());
    }

    // ========== JSON-RPC Response Parsing Tests ==========

    #[test]
    fn test_parse_jsonrpc_success_response() {
        let json = r#"{
            "jsonrpc": "2.0",
            "id": 1,
            "result": "1000"
        }"#;

        let response: serde_json::Value = serde_json::from_str(json).unwrap();
        let result = response.get("result").unwrap();

        assert_eq!(result.as_str().unwrap(), "1000");
    }

    #[test]
    fn test_parse_jsonrpc_error_response() {
        let json = r#"{
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": -32000,
                "message": "Invalid address"
            }
        }"#;

        let response: serde_json::Value = serde_json::from_str(json).unwrap();
        let error = response.get("error").unwrap();

        assert_eq!(error.get("code").unwrap().as_i64().unwrap(), -32000);
        assert_eq!(error.get("message").unwrap().as_str().unwrap(), "Invalid address");
    }

    // ========== Gas Price Response Tests ==========

    #[test]
    fn test_parse_gas_price_response() {
        // Gas price is returned as a string number
        let json = r#"{
            "jsonrpc": "2.0",
            "id": 1,
            "result": "750"
        }"#;

        let response: serde_json::Value = serde_json::from_str(json).unwrap();
        let result = response.get("result").unwrap();
        let gas_price: u64 = result.as_str().unwrap().parse().unwrap();

        assert_eq!(gas_price, 750);
    }

    // ========== Digest Encoding Tests ==========
    // Bug fix from Oct 15: digest was being parsed as hex instead of base58

    #[test]
    fn test_digest_is_base58() {
        // Sui digests are base58 encoded, not hex
        let digest = "7nYHvR9HGt9ZpMqMvqMiLw3CGG88PKhQQ8bHGGxu8NRe";

        // Should successfully decode as base58
        let decoded = bs58::decode(digest).into_vec();
        assert!(decoded.is_ok());

        // Should be 32 bytes when decoded
        assert_eq!(decoded.unwrap().len(), 32);
    }

    #[test]
    fn test_digest_not_hex() {
        // Digests that look like they could be hex should still be base58
        let digest = "ABC123";

        // This would succeed as hex but should be treated as base58
        let as_base58 = bs58::decode(digest).into_vec();
        let as_hex = hex::decode(digest);

        // Both might succeed, but base58 is the correct interpretation for Sui
        assert!(as_base58.is_ok());
    }

    // ========== Object ID Format Tests ==========

    #[test]
    fn test_object_id_format() {
        // Sui object IDs are 32 bytes, displayed as 0x + 64 hex chars
        let object_id = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

        assert!(object_id.starts_with("0x"));
        assert_eq!(object_id.len(), 66); // "0x" + 64 hex chars

        // Should decode successfully
        let hex_part = &object_id[2..];
        let decoded = hex::decode(hex_part);
        assert!(decoded.is_ok());
        assert_eq!(decoded.unwrap().len(), 32);
    }

    // ========== Balance Calculation Tests ==========

    #[test]
    fn test_total_balance_calculation() {
        let coins = vec![
            CoinObject {
                coin_type: "0x2::sui::SUI".to_string(),
                coin_object_id: "0x1".to_string(),
                version: "1".to_string(),
                digest: "a".to_string(),
                balance: "1000000000".to_string(), // 1 SUI
            },
            CoinObject {
                coin_type: "0x2::sui::SUI".to_string(),
                coin_object_id: "0x2".to_string(),
                version: "1".to_string(),
                digest: "b".to_string(),
                balance: "2500000000".to_string(), // 2.5 SUI
            },
            CoinObject {
                coin_type: "0x2::sui::SUI".to_string(),
                coin_object_id: "0x3".to_string(),
                version: "1".to_string(),
                digest: "c".to_string(),
                balance: "500000000".to_string(), // 0.5 SUI
            },
        ];

        let total: u64 = coins.iter()
            .map(|c| c.balance_u64().unwrap())
            .sum();

        assert_eq!(total, 4_000_000_000); // 4 SUI total
    }
}
