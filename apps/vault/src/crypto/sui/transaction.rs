//! Sui transaction building
//!
//! This module provides transaction construction for Sui blockchain operations.

use crate::crypto::error::{CryptoError, Result};
use crate::crypto::sui::signer::SuiSigner;
use crate::crypto::sui::rpc::SuiRpcClient;

use sui_sdk_types::{Address, ObjectId, ObjectRef, Transaction, UserSignature};
use sui_transaction_builder::TransactionBuilder;
use bcs;
use base64ct::{Base64, Encoding};

/// Sui transaction helper
pub struct SuiTransaction {
    /// Transaction builder
    builder: TransactionBuilder,
}

impl SuiTransaction {
    /// Create a new transaction builder
    ///
    /// # Arguments
    /// * `sender` - Sender address
    pub fn new(sender: Address) -> Self {
        let builder = TransactionBuilder::new(sender);
        Self { builder }
    }

    /// Add coin input to transaction
    ///
    /// # Arguments
    /// * `object_ref` - Object reference (object_id, version, digest)
    pub fn input_coin(&mut self, object_ref: ObjectRef) -> &mut Self {
        self.builder.input(object_ref);
        self
    }

    /// Split coins
    ///
    /// # Arguments
    /// * `coin` - Coin argument (from input)
    /// * `amounts` - Array of amounts to split
    pub fn split_coins(&mut self, coin: u16, amounts: Vec<u64>) -> Result<&mut Self> {
        self.builder.split_coins(coin, amounts)
            .map_err(|e| CryptoError::SuiError(format!("Failed to split coins: {:?}", e)))?;
        Ok(self)
    }

    /// Transfer objects to recipient
    ///
    /// # Arguments
    /// * `objects` - Objects to transfer
    /// * `recipient` - Recipient address
    pub fn transfer_objects(&mut self, objects: Vec<u16>, recipient: Address) -> Result<&mut Self> {
        self.builder.transfer_objects(objects, recipient)
            .map_err(|e| CryptoError::SuiError(format!("Failed to transfer objects: {:?}", e)))?;
        Ok(self)
    }

    /// Finish building the transaction
    ///
    /// # Arguments
    /// * `gas_object` - Gas object reference
    /// * `gas_budget` - Gas budget
    /// * `gas_price` - Gas price
    pub fn finish(
        self,
        gas_object: ObjectRef,
        gas_budget: u64,
        gas_price: u64,
    ) -> Result<Transaction> {
        let tx = self.builder.finish(gas_object, gas_budget, gas_price)
            .map_err(|e| CryptoError::SuiError(format!("Failed to finish transaction: {:?}", e)))?;
        Ok(tx)
    }
}

/// Sign a transaction with a Sui signer
///
/// # Arguments
/// * `transaction` - Transaction to sign
/// * `signer` - Sui signer
///
/// # Returns
/// Tuple of (transaction_bytes_base64, signature_base64)
pub fn sign_transaction(
    transaction: &Transaction,
    signer: &SuiSigner,
) -> Result<(String, String)> {
    // Serialize transaction with BCS
    let tx_bytes = bcs::to_bytes(transaction)?;

    // Sign the transaction bytes
    let signature = signer.sign_message_to_user_signature(&tx_bytes)?;

    // Encode as base64
    let tx_base64 = Base64::encode_string(&tx_bytes);
    let sig_bytes = bcs::to_bytes(&signature)?;
    let sig_base64 = Base64::encode_string(&sig_bytes);

    Ok((tx_base64, sig_base64))
}

/// Helper to create a simple SUI transfer transaction
///
/// # Arguments
/// * `rpc` - RPC client
/// * `signer` - Transaction signer
/// * `recipient` - Recipient address
/// * `amount` - Amount to transfer (in MIST)
///
/// # Returns
/// Signed transaction ready for broadcast
pub fn create_transfer_transaction(
    rpc: &SuiRpcClient,
    signer: &SuiSigner,
    recipient: &str,
    amount: u64,
) -> Result<(String, String)> {
    let sender = signer.sui_address();

    // Get coins for sender
    let coins_response = rpc.get_coins(
        &sender.to_string(),
        Some("0x2::sui::SUI"),
        None,
        Some(10),
    )?;

    // Parse coin objects (this is simplified - production code would handle pagination)
    let coins = coins_response.get("data")
        .and_then(|d| d.as_array())
        .ok_or_else(|| CryptoError::RpcError("No coins found".into()))?;

    if coins.is_empty() {
        return Err(CryptoError::RpcError("No coins available".into()));
    }

    // Get first coin for gas payment and splitting
    let gas_coin = coins.get(0)
        .ok_or_else(|| CryptoError::RpcError("No gas coin".into()))?;

    let gas_object_id = gas_coin.get("coinObjectId")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CryptoError::RpcError("Missing coinObjectId".into()))?;

    let gas_version = gas_coin.get("version")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| CryptoError::RpcError("Missing version".into()))?;

    let gas_digest = gas_coin.get("digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CryptoError::RpcError("Missing digest".into()))?;

    // Parse object references (simplified)
    let gas_obj_id = ObjectId::from_hex_literal(gas_object_id)
        .map_err(|_| CryptoError::RpcError("Invalid object ID".into()))?;

    let gas_digest_bytes = hex::decode(gas_digest.trim_start_matches("0x"))
        .map_err(|_| CryptoError::RpcError("Invalid digest".into()))?;
    let mut digest_array = [0u8; 32];
    digest_array.copy_from_slice(&gas_digest_bytes);

    let gas_ref = ObjectRef {
        object_id: gas_obj_id,
        version: gas_version,
        digest: digest_array.into(),
    };

    // Get gas price
    let gas_price = rpc.get_reference_gas_price()?;

    // Parse recipient address
    let recipient_addr = Address::from_hex_literal(recipient)
        .map_err(|_| CryptoError::InvalidAddress)?;

    // Build transaction
    let mut tx_builder = SuiTransaction::new(*sender);
    tx_builder.input_coin(gas_ref);
    tx_builder.split_coins(0, vec![amount])?;
    tx_builder.transfer_objects(vec![1], recipient_addr)?;

    let transaction = tx_builder.finish(
        gas_ref,
        10_000_000, // 10M gas budget
        gas_price,
    )?;

    // Sign transaction
    sign_transaction(&transaction, signer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transaction_builder_creation() {
        let test_addr = Address::from_hex_literal("0x0000000000000000000000000000000000000000000000000000000000000001")
            .expect("Invalid address");

        let tx = SuiTransaction::new(test_addr);
        // Just verify we can create a builder
        assert!(true);
    }
}
