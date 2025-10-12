//! Sui transaction building
//!
//! This module provides transaction construction for Sui blockchain operations.

use crate::crypto::error::{CryptoError, Result};
use crate::crypto::sui::signer::SuiEd25519Signer;

use sui_sdk_types::{Address, Transaction, UserSignature};
use sui_transaction_builder::TransactionBuilder;
use bcs;
use base64ct::{Base64, Encoding};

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
    signer: &SuiEd25519Signer,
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

/// Helper to parse a hex address
pub fn parse_address(hex: &str) -> Result<Address> {
    Address::from_hex(hex)
        .map_err(|_| CryptoError::InvalidAddress)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_address() {
        let addr = parse_address("0x0000000000000000000000000000000000000000000000000000000000000001");
        assert!(addr.is_ok());

        let bad_addr = parse_address("not_an_address");
        assert!(bad_addr.is_err());
    }
}
