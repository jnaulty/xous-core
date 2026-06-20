//! Sui transaction building
//!
//! This module provides transaction construction for Sui blockchain operations.

use crate::crypto::error::{CryptoError, Result};
use crate::crypto::sui::rpc::CoinObject;
use crate::crypto::sui::signer::SuiEd25519Signer;

use base64ct::{Base64, Encoding};
use bcs;
use sui_sdk_types::{Address, Argument, Digest, ObjectReference, Transaction, UserSignature};
use sui_transaction_builder::{TransactionBuilder, Serialized, unresolved};

/// Build a simple SUI transfer transaction
///
/// # Arguments
/// * `sender` - Sender address
/// * `recipient` - Recipient address
/// * `amount_mist` - Amount to transfer in MIST (1 SUI = 1,000,000,000 MIST)
/// * `gas_object` - Gas object to use for transaction
/// * `gas_budget` - Gas budget in MIST
/// * `gas_price` - Gas price in MIST (from RPC)
///
/// # Returns
/// Transaction ready to be signed
pub fn build_transfer_transaction(
    sender: Address,
    recipient: Address,
    amount_mist: u64,
    gas_object: &CoinObject,
    gas_budget: u64,
    gas_price: u64,
) -> Result<Transaction> {
    // Parse gas object ID as Address
    let gas_obj_id = Address::from_hex(&gas_object.coin_object_id)
        .map_err(|_| CryptoError::SuiError("Invalid gas object ID".into()))?;

    let gas_version = gas_object
        .version
        .parse::<u64>()
        .map_err(|_| CryptoError::SuiError("Invalid gas version".into()))?;

    // Parse digest - Sui uses base58 encoding for digests
    let gas_digest_bytes = bs58::decode(&gas_object.digest)
        .into_vec()
        .map_err(|_| CryptoError::SuiError(format!("Invalid gas digest (not valid base58): {}", gas_object.digest)))?;

    if gas_digest_bytes.len() != 32 {
        return Err(CryptoError::SuiError(format!(
            "Gas digest must be 32 bytes, got {} bytes",
            gas_digest_bytes.len()
        )));
    }

    let mut digest_array = [0u8; 32];
    digest_array.copy_from_slice(&gas_digest_bytes);

    // Build transaction using TransactionBuilder
    let mut tx_builder = TransactionBuilder::new();
    tx_builder.set_sender(sender);

    // Create pure argument for amount (using Serialized wrapper)
    let amount_arg = tx_builder.input(Serialized(&amount_mist));

    // Split coin: split amount from gas object
    let split_coin = tx_builder.split_coins(tx_builder.gas(), vec![amount_arg]);

    // Create pure argument for recipient (using Serialized wrapper)
    let recipient_arg = tx_builder.input(Serialized(&recipient));

    // Transfer to recipient
    tx_builder.transfer_objects(vec![split_coin], recipient_arg);

    // Create gas input using unresolved::Input::owned
    let gas_input = unresolved::Input::owned(
        gas_obj_id,
        gas_version,
        Digest::new(digest_array)
    );

    // Set gas configuration
    tx_builder.add_gas_objects(vec![gas_input]);
    tx_builder.set_gas_price(gas_price);
    tx_builder.set_gas_budget(gas_budget);

    // Build transaction
    let transaction = tx_builder.finish()
        .map_err(|e| CryptoError::SuiError(format!("Transaction build failed: {:?}", e)))?;

    Ok(transaction)
}

/// Sign a transaction with a Sui signer
///
/// # Arguments
/// * `transaction` - Transaction to sign
/// * `signer` - Sui signer
///
/// # Returns
/// Tuple of (transaction_bytes_base64, signature_base64)
pub fn sign_transaction(transaction: &Transaction, signer: &SuiEd25519Signer) -> Result<(String, String)> {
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

/// Helper to parse a hex address
pub fn parse_address(hex: &str) -> Result<Address> {
    Address::from_hex(hex).map_err(|_| CryptoError::InvalidAddress)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Chain, ExtendedKey, KeyDerivationType};
    use bip39::Mnemonic;

    #[test]
    fn test_parse_address() {
        let addr = parse_address("0x0000000000000000000000000000000000000000000000000000000000000001");
        assert!(addr.is_ok());

        let bad_addr = parse_address("not_an_address");
        assert!(bad_addr.is_err());
    }

    #[test]
    fn test_build_transfer_transaction() {
        // Create test addresses
        let sender = Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000001")
            .expect("valid sender");
        let recipient =
            Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000002")
                .expect("valid recipient");

        // Create mock gas object with base58-encoded digest
        let digest_bytes = [0u8; 32];
        let digest_base58 = bs58::encode(&digest_bytes).into_string();

        let gas_object = CoinObject {
            coin_type: "0x2::sui::SUI".to_string(),
            coin_object_id: "0x0000000000000000000000000000000000000000000000000000000000000100".to_string(),
            version: "1".to_string(),
            digest: digest_base58,
            balance: "2000000000".to_string(), // 2 SUI
        };

        // Build transaction
        let result = build_transfer_transaction(
            sender,
            recipient,
            1_000_000_000, // 1 SUI in MIST
            &gas_object,
            10_000_000, // 0.01 SUI gas budget
            1000,       // gas price
        );

        assert!(result.is_ok(), "Transaction building should succeed");
        let tx = result.unwrap();

        // Verify transaction properties
        assert_eq!(tx.sender(), &sender);
        assert_eq!(tx.gas_payment().budget(), 10_000_000);
        assert_eq!(tx.gas_payment().price(), 1000);
    }

    #[test]
    fn test_build_transfer_transaction_invalid_gas_object_id() {
        let sender = Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000001")
            .expect("valid sender");
        let recipient =
            Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000002")
                .expect("valid recipient");

        // Invalid gas object ID (not hex)
        let digest_bytes = [0u8; 32];
        let digest_base58 = bs58::encode(&digest_bytes).into_string();

        let gas_object = CoinObject {
            coin_type: "0x2::sui::SUI".to_string(),
            coin_object_id: "not_a_valid_hex".to_string(),
            version: "1".to_string(),
            digest: digest_base58,
            balance: "2000000000".to_string(),
        };

        let result =
            build_transfer_transaction(sender, recipient, 1_000_000_000, &gas_object, 10_000_000, 1000);

        assert!(result.is_err(), "Should fail with invalid gas object ID");
    }

    #[test]
    fn test_build_transfer_transaction_invalid_digest() {
        let sender = Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000001")
            .expect("valid sender");
        let recipient =
            Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000002")
                .expect("valid recipient");

        // Invalid digest (not valid base58)
        let gas_object = CoinObject {
            coin_type: "0x2::sui::SUI".to_string(),
            coin_object_id: "0x0000000000000000000000000000000000000000000000000000000000000100".to_string(),
            version: "1".to_string(),
            digest: "not_valid_base58!!!".to_string(), // Invalid base58
            balance: "2000000000".to_string(),
        };

        let result =
            build_transfer_transaction(sender, recipient, 1_000_000_000, &gas_object, 10_000_000, 1000);

        assert!(result.is_err(), "Should fail with invalid digest");
    }

    #[test]
    fn test_sign_transaction() {
        // Create test mnemonic
        let mnemonic = Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .expect("valid mnemonic");

        let seed = mnemonic.to_seed("");
        let master_key = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519).expect("valid master key");

        let sui_path = Chain::Sui.standard_path(0, 0, 0);
        let sui_key = master_key.derive_path(&sui_path).expect("valid derived key");

        let signer = SuiEd25519Signer::new(&sui_key).expect("valid signer");

        // Create a test transaction
        let sender = *signer.sui_address();
        let recipient =
            Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000002")
                .expect("valid recipient");

        let digest_bytes = [0u8; 32];
        let digest_base58 = bs58::encode(&digest_bytes).into_string();

        let gas_object = CoinObject {
            coin_type: "0x2::sui::SUI".to_string(),
            coin_object_id: "0x0000000000000000000000000000000000000000000000000000000000000100".to_string(),
            version: "1".to_string(),
            digest: digest_base58,
            balance: "2000000000".to_string(),
        };

        let tx = build_transfer_transaction(sender, recipient, 1_000_000_000, &gas_object, 10_000_000, 1000)
            .expect("valid transaction");

        // Sign the transaction
        let result = sign_transaction(&tx, &signer);
        assert!(result.is_ok(), "Transaction signing should succeed");

        let (tx_base64, sig_base64) = result.unwrap();

        // Verify base64 outputs are not empty
        assert!(!tx_base64.is_empty(), "Transaction base64 should not be empty");
        assert!(!sig_base64.is_empty(), "Signature base64 should not be empty");

        // Verify we can decode the base64
        let decoded_tx = Base64::decode_vec(&tx_base64);
        assert!(decoded_tx.is_ok(), "Transaction base64 should be valid");

        let decoded_sig = Base64::decode_vec(&sig_base64);
        assert!(decoded_sig.is_ok(), "Signature base64 should be valid");
    }

    #[test]
    fn test_transaction_serialization_roundtrip() {
        // Verify that we can serialize and deserialize a transaction
        let sender = Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000001")
            .expect("valid sender");
        let recipient =
            Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000002")
                .expect("valid recipient");

        let digest_bytes = [0u8; 32];
        let digest_base58 = bs58::encode(&digest_bytes).into_string();

        let gas_object = CoinObject {
            coin_type: "0x2::sui::SUI".to_string(),
            coin_object_id: "0x0000000000000000000000000000000000000000000000000000000000000100".to_string(),
            version: "1".to_string(),
            digest: digest_base58,
            balance: "2000000000".to_string(),
        };

        let tx = build_transfer_transaction(sender, recipient, 1_000_000_000, &gas_object, 10_000_000, 1000)
            .expect("valid transaction");

        // Serialize
        let tx_bytes = bcs::to_bytes(&tx);
        assert!(tx_bytes.is_ok(), "Transaction serialization should succeed");

        // Deserialize
        let deserialized: Result<Transaction, _> = bcs::from_bytes(&tx_bytes.unwrap());
        assert!(deserialized.is_ok(), "Transaction deserialization should succeed");

        let tx2 = deserialized.unwrap();
        assert_eq!(tx.sender(), tx2.sender(), "Sender should match after roundtrip");
    }
}
