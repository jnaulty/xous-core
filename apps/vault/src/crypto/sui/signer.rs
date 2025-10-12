//! Sui Ed25519 signer implementation
//!
//! This module provides signing functionality for Sui transactions and messages
//! using Ed25519 keys derived from BIP32 hierarchical deterministic wallets.

use crate::crypto::error::{CryptoError, Result};
use crate::crypto::bip32::ExtendedKey;
use crate::crypto::signing::Signer;

use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::Signer as SuiSigner;
use sui_sdk_types::{Address, Ed25519PublicKey, UserSignature};

/// Sui Ed25519 signer that derives keys from BIP32 seed
pub struct SuiEd25519Signer {
    /// The sui-crypto private key
    private_key: Ed25519PrivateKey,
    /// Cached public key
    public_key: Ed25519PublicKey,
    /// Cached Sui address
    address: Address,
}

impl SuiEd25519Signer {
    /// Create a new Sui signer from an extended key
    ///
    /// # Arguments
    /// * `key` - BIP32 extended key (should be derived as Ed25519)
    pub fn new(key: &ExtendedKey) -> Result<Self> {
        // Get the private key bytes (should be 32 bytes for Ed25519)
        let private_key_bytes = key.key.private_key()
            .ok_or(CryptoError::InvalidKey)?;

        // Create sui-crypto Ed25519 private key
        let private_key = Ed25519PrivateKey::new(*private_key_bytes);

        // Get public key
        let public_key = private_key.public_key();

        // Derive Sui address from public key
        // Sui addresses are Blake2b hash of (0x00 || public_key_bytes)
        use blake2::{Blake2b, Digest};
        use blake2::digest::consts::U32;

        let mut hasher = Blake2b::<U32>::new();
        hasher.update(&[0x00]); // Ed25519 signature scheme flag
        hasher.update(public_key.as_bytes());
        let hash = hasher.finalize();

        let mut address_bytes = [0u8; 32];
        address_bytes.copy_from_slice(&hash[..32]);
        let address = Address::new(address_bytes);

        Ok(Self {
            private_key,
            public_key,
            address,
        })
    }

    /// Sign a message and return a UserSignature
    pub fn sign_message_to_user_signature(&self, message: &[u8]) -> Result<UserSignature> {
        self.private_key.try_sign(message)
            .map_err(|e| CryptoError::SigningError(format!("Signing failed: {:?}", e)))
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

impl Signer for SuiEd25519Signer {
    /// Sign a message and return the signature
    ///
    /// Returns signature bytes
    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>> {
        let user_sig = self.sign_message_to_user_signature(message)?;

        // Serialize signature with BCS
        bcs::to_bytes(&user_sig)
            .map_err(|_| CryptoError::SerializationError)
    }

    /// Get the public key (32 bytes for Ed25519)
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

        let signer = SuiEd25519Signer::new(&derived)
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
        let signer = SuiEd25519Signer::new(&derived).unwrap();

        let message = b"Hello, Sui!";
        let signature = signer.sign_message(message).expect("Failed to sign");

        // Signature should not be empty
        assert!(!signature.is_empty());
    }
}
