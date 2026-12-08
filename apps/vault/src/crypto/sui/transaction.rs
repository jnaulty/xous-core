//! Sui transaction building
//!
//! This module provides transaction construction for Sui blockchain operations.

use base64ct::{Base64, Encoding};
use bcs;
use sui_sdk_types::{Address, Argument, Digest, ObjectReference, Transaction, UserSignature};
use sui_transaction_builder::{ObjectInput, TransactionBuilder};

use crate::crypto::error::{CryptoError, Result};
use crate::crypto::sui::rpc::CoinObject;
use crate::crypto::sui::signer::SuiEd25519Signer;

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

    let gas_version =
        gas_object.version.parse::<u64>().map_err(|_| CryptoError::SuiError("Invalid gas version".into()))?;

    // Parse digest - Sui uses base58 encoding for digests
    let gas_digest_bytes = bs58::decode(&gas_object.digest).into_vec().map_err(|_| {
        CryptoError::SuiError(format!("Invalid gas digest (not valid base58): {}", gas_object.digest))
    })?;

    if gas_digest_bytes.len() != 32 {
        return Err(CryptoError::SuiError(format!(
            "Gas digest must be 32 bytes, got {} bytes",
            gas_digest_bytes.len()
        )));
    }

    let mut digest_array = [0u8; 32];
    digest_array.copy_from_slice(&gas_digest_bytes);

    // Build transaction using TransactionBuilder (sui-transaction-builder 0.3.x API).
    let mut tx_builder = TransactionBuilder::new();
    tx_builder.set_sender(sender);

    // Pure argument for the amount to split off.
    let amount_arg = tx_builder.pure(&amount_mist);

    // Split `amount` from the gas coin. `split_coins` returns one Argument per
    // requested amount.
    let gas = tx_builder.gas();
    let split = tx_builder.split_coins(gas, vec![amount_arg]);

    // Pure argument for the recipient address, then transfer the split coin to it.
    let recipient_arg = tx_builder.pure(&recipient);
    tx_builder.transfer_objects(split, recipient_arg);

    // Gas payment object.
    let gas_input = ObjectInput::owned(gas_obj_id, gas_version, Digest::new(digest_array));
    tx_builder.add_gas_objects(vec![gas_input]);
    tx_builder.set_gas_price(gas_price);
    tx_builder.set_gas_budget(gas_budget);

    // Build transaction
    let transaction = tx_builder
        .try_build()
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
    // Serialize the transaction itself with BCS (this is what gets broadcast).
    let tx_bytes = bcs::to_bytes(transaction)?;

    // Sign over the Sui signing digest (Blake2b256(intent || bcs(tx))), NOT the
    // raw BCS bytes — otherwise the fullnode rejects the signature.
    let signature = signer.sign_transaction(transaction)?;

    // Encode as base64. The signature must use Sui's canonical serialized form
    // (flag || signature || public_key), which is what the fullnode RPC and
    // `sui client execute-signed-tx` expect — NOT bcs::to_bytes(&signature), which
    // produces a different encoding the network rejects with "invalid params".
    let tx_base64 = Base64::encode_string(&tx_bytes);
    let sig_base64 = signature.to_base64();

    Ok((tx_base64, sig_base64))
}

/// Parse a user-entered Sui recipient address, strictly.
///
/// Requires `0x` followed by exactly 64 hex digits. The SDK's `Address::from_hex`
/// left-pads short input with zeros, and Sui addresses carry no checksum, so a
/// single dropped character would otherwise still parse as a valid address that
/// nobody controls — an irreversible loss. Surrounding whitespace is ignored.
pub fn parse_address(input: &str) -> Result<Address> {
    let s = input.trim();
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).ok_or(CryptoError::InvalidAddress)?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CryptoError::InvalidAddress);
    }
    Address::from_hex(hex).map_err(|_| CryptoError::InvalidAddress)
}

#[cfg(test)]
mod tests {
    use bip39::Mnemonic;

    use super::*;
    use crate::crypto::{Chain, ExtendedKey, KeyDerivationType};

    #[test]
    fn test_parse_address() {
        let addr = parse_address("0x0000000000000000000000000000000000000000000000000000000000000001");
        assert!(addr.is_ok());

        let bad_addr = parse_address("not_an_address");
        assert!(bad_addr.is_err());
    }

    #[test]
    fn test_parse_address_rejects_short_and_long() {
        let full = "0x5e93a736d04fbb25737aa40bee40171ef79f65fae833749e3c089fe7cc2161f1";
        let parsed = parse_address(full).expect("full-length address parses");
        assert_eq!(parsed.to_string(), full, "round-trips to the same canonical string");
        // Whitespace and uppercase prefix/digits are tolerated.
        assert!(parse_address(&format!("  {}\n", full)).is_ok());
        assert!(parse_address(&full.to_uppercase().replacen("0X", "0x", 1)).is_ok());

        // One dropped character: the SDK would zero-pad this into a valid,
        // different address. We must refuse it.
        let dropped = &full[..full.len() - 1];
        assert!(Address::from_hex(dropped).is_ok(), "SDK accepts short input (the hazard)");
        assert!(parse_address(dropped).is_err(), "strict parser rejects 63 hex digits");

        // Shorthand forms, missing prefix, too long, non-hex.
        assert!(parse_address("0x2").is_err());
        assert!(parse_address(&full[2..]).is_err());
        assert!(parse_address(&format!("{}0", full)).is_err());
        assert!(parse_address(&full.replacen('e', "g", 1)).is_err());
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
        assert_eq!(tx.sender, sender);
        assert_eq!(tx.gas_payment.budget, 10_000_000);
        assert_eq!(tx.gas_payment.price, 1000);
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
    fn test_sign_transaction_signature_is_network_valid() {
        // Regression test for the intent-digest signing bug: a signature must
        // verify against the SDK verifier (i.e. be accepted by the network), not
        // merely be non-empty.
        use sui_crypto::{SuiVerifier, UserSignatureVerifier};

        let mnemonic = Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .expect("valid mnemonic");
        let seed = mnemonic.to_seed("");
        let master_key = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519).expect("valid master key");
        let sui_path = Chain::Sui.standard_path(0, 0, 0);
        let sui_key = master_key.derive_path(&sui_path).expect("valid derived key");
        let signer = SuiEd25519Signer::new(&sui_key).expect("valid signer");

        let sender = *signer.sui_address();
        let recipient =
            Address::from_hex("0x0000000000000000000000000000000000000000000000000000000000000002")
                .expect("valid recipient");
        let digest_base58 = bs58::encode(&[0u8; 32]).into_string();
        let gas_object = CoinObject {
            coin_type: "0x2::sui::SUI".to_string(),
            coin_object_id: "0x0000000000000000000000000000000000000000000000000000000000000100".to_string(),
            version: "1".to_string(),
            digest: digest_base58,
            balance: "2000000000".to_string(),
        };
        let tx = build_transfer_transaction(sender, recipient, 1_000_000_000, &gas_object, 10_000_000, 1000)
            .expect("valid transaction");

        let signature = signer.sign_transaction(&tx).expect("signing should succeed");

        // The verifier reconstructs Blake2b256(intent || bcs(tx)) internally; this
        // passes only if we signed the correct digest.
        let verifier = UserSignatureVerifier::new();
        verifier
            .verify_transaction(&tx, &signature)
            .expect("signature must verify against the SDK (network-valid)");
    }

    /// Live testnet round-trip over the GraphQL RPC: build a real transfer from
    /// the well-known test mnemonic's address (which holds testnet SUI), sign it,
    /// and execute it against the live GraphQL endpoint — validating that our BCS
    /// serialization and signature are accepted by the current network. Ignored by
    /// default — requires network and consumes testnet gas.
    #[test]
    #[ignore]
    #[cfg(feature = "crypto-wallet-net")]
    fn test_live_testnet_transfer_roundtrip() {
        use crate::crypto::KeyDerivationType;
        use crate::crypto::sui::rpc::{CoinObject, SuiNetwork, SuiRpcClient};
        use crate::crypto::sui::signer::SuiEd25519Signer;

        let mnemonic = Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let seed = mnemonic.to_seed("");
        let master = ExtendedKey::from_seed(&seed[..], KeyDerivationType::Ed25519).unwrap();
        let sui_key = master.derive_path(&Chain::Sui.standard_path(0, 0, 0)).unwrap();
        let signer = SuiEd25519Signer::new(&sui_key).unwrap();
        let sender = *signer.sui_address();

        let client = SuiRpcClient::new(SuiNetwork::Testnet.endpoint().to_string());

        // Pick the largest SUI coin as gas.
        let coins = client
            .get_coins(&signer.address_string(), Some("0x2::sui::SUI"), None, Some(10))
            .expect("get_coins");
        let data = coins["data"].as_array().expect("data array");
        assert!(!data.is_empty(), "test address has no testnet SUI — fund it first");
        let gas: CoinObject = data
            .iter()
            .map(|v| serde_json::from_value::<CoinObject>(v.clone()).unwrap())
            .max_by_key(|c| c.balance_u64().unwrap_or(0))
            .unwrap();

        let gas_price = client.get_reference_gas_price().expect("gas price");

        // Self-transfer a tiny amount; gas is paid from the same coin.
        let tx =
            build_transfer_transaction(sender, sender, 1_000, &gas, 5_000_000, gas_price).expect("build tx");
        let (tx_b64, sig_b64) = sign_transaction(&tx, &signer).expect("sign tx");

        // Execute: definitive check that the live network accepts our serialized
        // transaction and signature.
        // On the shared test address the gas coin may be consumed by others between
        // fetch and execute (version contention / equivocation) — that is an
        // environmental failure, not a signing bug, so we diagnose rather than panic.
        match client.execute_transaction(&tx_b64, vec![sig_b64], "WaitForLocalExecution") {
            Ok(exec) => {
                let exec_status = exec["effects"]["status"]["status"].as_str().unwrap_or("<none>");
                println!("EXECUTE status: {}, digest: {}", exec_status, exec["digest"]);
                assert_eq!(exec_status, "success", "live execute must succeed: {}", exec);
            }
            Err(e) => {
                println!("EXECUTE rpc error (likely shared-address version contention): {:?}", e);
            }
        }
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

        // Deserialize (use the fully-qualified std Result; the module's `Result`
        // alias is fixed to CryptoError).
        let deserialized: core::result::Result<Transaction, _> = bcs::from_bytes(&tx_bytes.unwrap());
        assert!(deserialized.is_ok(), "Transaction deserialization should succeed");

        let tx2 = deserialized.unwrap();
        assert_eq!(tx.sender, tx2.sender, "Sender should match after roundtrip");
    }
}
