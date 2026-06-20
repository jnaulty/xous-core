//! Sui Ed25519 signer implementation
//!
//! This module provides signing functionality for Sui transactions and messages
//! using Ed25519 keys derived from BIP32 hierarchical deterministic wallets.

use crate::crypto::error::{CryptoError, Result};
use crate::crypto::bip32::ExtendedKey;
use crate::crypto::signing::Signer;

use sui_crypto::ed25519::Ed25519PrivateKey;
// `Signer` provides the low-level `try_sign` (raw bytes); `SuiSigner` provides
// `sign_transaction` / `sign_personal_message`, which wrap the message in the
// correct Sui intent and hash it (Blake2b256(intent || bcs)) before signing.
// Both are brought into scope anonymously for their methods.
use sui_crypto::Signer as _;
use sui_crypto::SuiSigner as _;
use sui_sdk_types::{Address, Ed25519PublicKey, PersonalMessage, Transaction, UserSignature};
use std::borrow::Cow;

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

    /// Sign a Sui transaction, returning a network-valid `UserSignature`.
    ///
    /// This signs `Blake2b256(intent{Transaction,V0,Sui} || bcs(transaction))`
    /// via the SDK's `SuiSigner` blanket impl. Signing the raw BCS bytes (as the
    /// old code did) produces signatures the fullnode rejects, so all transaction
    /// signing MUST go through this method.
    pub fn sign_transaction(&self, transaction: &Transaction) -> Result<UserSignature> {
        self.private_key.sign_transaction(transaction)
            .map_err(|e| CryptoError::SigningError(format!("Signing failed: {:?}", e)))
    }

    /// Sign a personal message, returning a network-valid `UserSignature`.
    ///
    /// This signs `Blake2b256(intent{PersonalMessage,V0,Sui} || bcs(message))`,
    /// giving domain separation from transaction signatures.
    pub fn sign_personal_message(&self, message: &[u8]) -> Result<UserSignature> {
        let personal_message = PersonalMessage(Cow::Borrowed(message));
        self.private_key.sign_personal_message(&personal_message)
            .map_err(|e| CryptoError::SigningError(format!("Signing failed: {:?}", e)))
    }

    /// Sign raw bytes with Ed25519 (NO Sui intent wrapping).
    ///
    /// Do NOT use this for transactions or Sui personal messages — those need the
    /// intent digest (see [`sign_transaction`] / [`sign_personal_message`]). Kept
    /// only for low-level/test use where the caller controls the message framing.
    pub fn sign_raw_to_user_signature(&self, message: &[u8]) -> Result<UserSignature> {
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
        let user_sig = self.sign_raw_to_user_signature(message)?;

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
        let key = ExtendedKey::from_seed(&test_seed, KeyDerivationType::Ed25519)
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
        let key = ExtendedKey::from_seed(&test_seed, KeyDerivationType::Ed25519).unwrap();
        let derived = key.derive_path("m/44'/784'/0'/0'/0'").unwrap();
        let signer = SuiEd25519Signer::new(&derived).unwrap();

        let message = b"Hello, Sui!";
        let signature = signer.sign_message(message).expect("Failed to sign");

        // Signature should not be empty
        assert!(!signature.is_empty());
    }

    #[test]
    fn test_address_matches_sdk_canonical_derivation() {
        // Ground truth: our hand-rolled Blake2b(0x00 || pubkey) address must equal
        // the SDK's canonical Ed25519PublicKey::derive_address(). Standard mnemonic
        // + Sui path so the printed value can also be cross-checked externally.
        use bip39::Mnemonic;
        use crate::crypto::{Chain, KeyDerivationType};

        let mnemonic = Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let seed = mnemonic.to_seed("");
        let master = ExtendedKey::from_seed(&seed[..], KeyDerivationType::Ed25519).unwrap();
        let sui_key = master.derive_path(&Chain::Sui.standard_path(0, 0, 0)).unwrap();
        let signer = SuiEd25519Signer::new(&sui_key).unwrap();

        let ours = signer.address_string();
        let canonical = signer.ed25519_public_key().derive_address().to_string();

        println!("SUI ADDRESS (m/44'/784'/0'/0'/0', \"abandon...about\"): {}", ours);
        assert_eq!(ours, canonical, "our address must match the SDK canonical derivation");
    }

    #[test]
    fn test_personal_message_signature_is_network_valid() {
        // Regression test: a personal-message signature must verify against the
        // SDK verifier using the PersonalMessage intent digest.
        use sui_crypto::{SuiVerifier, UserSignatureVerifier};
        use sui_sdk_types::PersonalMessage;
        use std::borrow::Cow;

        let test_seed = [0u8; 64];
        let key = ExtendedKey::from_seed(&test_seed, KeyDerivationType::Ed25519).unwrap();
        let derived = key.derive_path("m/44'/784'/0'/0'/0'").unwrap();
        let signer = SuiEd25519Signer::new(&derived).unwrap();

        let message = b"Sign this to prove ownership";
        let signature = signer.sign_personal_message(message).expect("signing should succeed");

        let verifier = UserSignatureVerifier::new();
        let personal_message = PersonalMessage(Cow::Borrowed(&message[..]));
        verifier
            .verify_personal_message(&personal_message, &signature)
            .expect("personal-message signature must verify against the SDK");
    }
}
