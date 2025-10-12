//! Sui Ed25519 signer implementation
//!
//! This module provides signing functionality for Sui transactions and messages
//! using Ed25519 keys derived from BIP32 hierarchical deterministic wallets.

use crate::crypto::error::{CryptoError, Result};
use crate::crypto::bip32::{ExtendedKey, KeyType};
use crate::crypto::signing::Signer;

use sui_crypto::PublicKey as SuiPublicKey;
use sui_crypto::Signature as SuiSignature;
use sui_crypto::SuiKeyPair;
use sui_sdk_types::{Address, Ed25519PublicKey, Ed25519Signature, UserSignature};

/// Sui Ed25519 signer that derives keys from BIP32 seed
pub struct SuiSigner {
    /// The derived Ed25519 private key (32 bytes)
    private_key: [u8; 32],
    /// Cached public key
    public_key: Ed25519PublicKey,
    /// Cached Sui address
    address: Address,
}

impl SuiSigner {
    /// Create a new Sui signer from an extended key
    ///
    /// # Arguments
    /// * `key` - BIP32 extended key (must be Ed25519 type)
    pub fn new(key: &ExtendedKey) -> Result<Self> {
        // Verify this is an Ed25519 key
        if key.key_type() != KeyType::Ed25519 {
            return Err(CryptoError::InvalidKey);
        }

        // Get the private key bytes (should be 32 bytes for Ed25519)
        let key_bytes = key.private_key_bytes();
        if key_bytes.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }

        let mut private_key = [0u8; 32];
        private_key.copy_from_slice(&key_bytes[..32]);

        // Create sui-crypto keypair from seed
        let keypair = SuiKeyPair::Ed25519(
            sui_crypto::Ed25519KeyPair::from_bytes(&private_key)
                .map_err(|e| CryptoError::SigningError(format!("Failed to create keypair: {:?}", e)))?
        );

        // Get public key
        let public_key_bytes = keypair.public().as_bytes();
        let public_key = Ed25519PublicKey::from_bytes(public_key_bytes)
            .map_err(|e| CryptoError::SigningError(format!("Invalid public key: {:?}", e)))?;

        // Derive Sui address from public key
        let address = Address::from(&SuiPublicKey::Ed25519(public_key.clone()));

        Ok(Self {
            private_key,
            public_key,
            address,
        })
    }

    /// Sign a message and return a UserSignature
    pub fn sign_message_to_user_signature(&self, message: &[u8]) -> Result<UserSignature> {
        let signature = self.sign_message(message)?;

        // The signature is already in the right format from sign_message
        let ed25519_sig = Ed25519Signature::from_bytes(&signature[..64])
            .map_err(|e| CryptoError::SigningError(format!("Invalid signature: {:?}", e)))?;

        Ok(UserSignature::Ed25519(ed25519_sig))
    }

    /// Get the Sui address as a string
    pub fn address_string(&self) -> String {
        self.address.to_string()
    }

    /// Get the Sui address
    pub fn sui_address(&self) -> &Address {
        &self.address
    }

    /// Get the public key
    pub fn ed25519_public_key(&self) -> &Ed25519PublicKey {
        &self.public_key
    }
}

impl Signer for SuiSigner {
    /// Sign a message and return the signature
    ///
    /// Returns a 64-byte Ed25519 signature
    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>> {
        // Create keypair from private key
        let keypair = SuiKeyPair::Ed25519(
            sui_crypto::Ed25519KeyPair::from_bytes(&self.private_key)
                .map_err(|e| CryptoError::SigningError(format!("Failed to create keypair: {:?}", e)))?
        );

        // Sign the message
        let signature: SuiSignature = keypair.sign(message);

        // Get the signature bytes (64 bytes for Ed25519)
        let sig_bytes = signature.as_bytes();
        Ok(sig_bytes.to_vec())
    }

    /// Get the public key (33 bytes: 1 byte flag + 32 bytes key)
    fn public_key(&self) -> Result<Vec<u8>> {
        Ok(self.public_key.as_bytes().to_vec())
    }

    /// Get the Sui address as a string
    fn address(&self) -> Result<String> {
        Ok(self.address_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::bip32::{ExtendedKey, KeyDerivationType};

    #[test]
    fn test_sui_signer_creation() {
        // This is a test seed - DO NOT use in production
        let test_seed = [0u8; 64];

        // Derive a key using Sui's standard path: m/44'/784'/0'/0'/0'
        let key = ExtendedKey::new(&test_seed, KeyDerivationType::Ed25519)
            .expect("Failed to create root key");

        let derived = key.derive_path("m/44'/784'/0'/0'/0'")
            .expect("Failed to derive key");

        let signer = SuiSigner::new(&derived)
            .expect("Failed to create signer");

        // Verify we can get an address
        let address = signer.address().expect("Failed to get address");
        assert!(!address.is_empty());
        assert!(address.starts_with("0x"));
    }

    #[test]
    fn test_sui_sign_message() {
        let test_seed = [0u8; 64];
        let key = ExtendedKey::new(&test_seed, KeyDerivationType::Ed25519).unwrap();
        let derived = key.derive_path("m/44'/784'/0'/0'/0'").unwrap();
        let signer = SuiSigner::new(&derived).unwrap();

        let message = b"Hello, Sui!";
        let signature = signer.sign_message(message).expect("Failed to sign");

        // Ed25519 signature should be 64 bytes
        assert_eq!(signature.len(), 64);
    }
}
