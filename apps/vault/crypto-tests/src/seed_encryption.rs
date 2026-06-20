//! Seed encryption using ChaCha20-Poly1305 and Argon2id
//!
//! Provides secure encryption of BIP39 seeds with password-based key derivation.

use crate::error::{CryptoError, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use argon2::{Argon2, Version, Params, Algorithm};
use zeroize::Zeroize;
use serde::{Serialize, Deserialize};

/// Encrypted seed data with all necessary parameters for decryption
#[derive(Clone, Serialize, Deserialize)]
pub struct EncryptedSeed {
    /// Encrypted data (seed + auth tag)
    pub ciphertext: Vec<u8>,
    /// Salt for Argon2 key derivation
    pub salt: [u8; 16],
    /// Nonce for ChaCha20-Poly1305
    pub nonce: [u8; 12],
    /// Argon2 memory cost (in KB)
    pub memory_cost: u32,
    /// Argon2 time cost (iterations)
    pub time_cost: u32,
    /// Argon2 parallelism
    pub parallelism: u32,
}

impl core::fmt::Debug for EncryptedSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncryptedSeed")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("salt", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("memory_cost", &self.memory_cost)
            .field("time_cost", &self.time_cost)
            .field("parallelism", &self.parallelism)
            .finish()
    }
}

/// Seed encryption utility
pub struct SeedEncryption;

impl SeedEncryption {
    /// Default Argon2 parameters (balanced for hardware wallet)
    pub const DEFAULT_MEMORY_COST: u32 = 19 * 1024; // 19 MB
    pub const DEFAULT_TIME_COST: u32 = 2;
    pub const DEFAULT_PARALLELISM: u32 = 1;

    /// Higher security Argon2 parameters
    pub const HIGH_SECURITY_MEMORY_COST: u32 = 64 * 1024; // 64 MB
    pub const HIGH_SECURITY_TIME_COST: u32 = 4;

    /// Encrypt a seed with password
    pub fn encrypt(seed: &[u8], password: &str) -> Result<EncryptedSeed> {
        Self::encrypt_with_params(
            seed,
            password,
            Self::DEFAULT_MEMORY_COST,
            Self::DEFAULT_TIME_COST,
            Self::DEFAULT_PARALLELISM,
        )
    }

    /// Encrypt with custom Argon2 parameters
    pub fn encrypt_with_params(
        seed: &[u8],
        password: &str,
        memory_cost: u32,
        time_cost: u32,
        parallelism: u32,
    ) -> Result<EncryptedSeed> {
        // Generate random salt and nonce
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];

        // Use random bytes
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce_bytes);

        // Derive key using Argon2id
        let key = Self::derive_key(password, &salt, memory_cost, time_cost, parallelism)?;

        // Encrypt using ChaCha20-Poly1305
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| CryptoError::EncryptionFailed("Invalid key length".into()))?;

        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, seed)
            .map_err(|_| CryptoError::EncryptionFailed("Encryption failed".into()))?;

        Ok(EncryptedSeed {
            ciphertext,
            salt,
            nonce: nonce_bytes,
            memory_cost,
            time_cost,
            parallelism,
        })
    }

    /// Decrypt an encrypted seed with password
    pub fn decrypt(encrypted: &EncryptedSeed, password: &str) -> Result<Vec<u8>> {
        // Derive key using same parameters
        let key = Self::derive_key(
            password,
            &encrypted.salt,
            encrypted.memory_cost,
            encrypted.time_cost,
            encrypted.parallelism,
        )?;

        // Decrypt using ChaCha20-Poly1305
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| CryptoError::DecryptionFailed("Invalid key length".into()))?;

        let nonce = Nonce::from_slice(&encrypted.nonce);
        let plaintext = cipher.decrypt(nonce, encrypted.ciphertext.as_ref())
            .map_err(|_| CryptoError::DecryptionFailed("Decryption failed - wrong password or corrupted data".into()))?;

        Ok(plaintext)
    }

    /// Verify password without full decryption (still needs to decrypt to verify auth tag)
    pub fn verify_password(encrypted: &EncryptedSeed, password: &str) -> bool {
        Self::decrypt(encrypted, password).is_ok()
    }

    /// Derive encryption key from password using Argon2id
    fn derive_key(
        password: &str,
        salt: &[u8],
        memory_cost: u32,
        time_cost: u32,
        parallelism: u32,
    ) -> Result<[u8; 32]> {
        let params = Params::new(memory_cost, time_cost, parallelism, Some(32))
            .map_err(|e| CryptoError::Other(format!("Invalid Argon2 params: {}", e)))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut key = [0u8; 32];
        argon2.hash_password_into(password.as_bytes(), salt, &mut key)
            .map_err(|e| CryptoError::Other(format!("Key derivation failed: {}", e)))?;

        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let seed = b"test seed data for encryption";
        let password = "strong_password_123";

        let encrypted = SeedEncryption::encrypt(seed, password).unwrap();
        let decrypted = SeedEncryption::decrypt(&encrypted, password).unwrap();

        assert_eq!(seed.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_wrong_password_fails() {
        let seed = b"secret seed data";
        let password = "correct_password";
        let wrong_password = "wrong_password";

        let encrypted = SeedEncryption::encrypt(seed, password).unwrap();
        let result = SeedEncryption::decrypt(&encrypted, wrong_password);

        assert!(result.is_err());
    }

    #[test]
    fn test_verify_password() {
        let seed = b"seed to verify";
        let password = "my_password";

        let encrypted = SeedEncryption::encrypt(seed, password).unwrap();

        assert!(SeedEncryption::verify_password(&encrypted, password));
        assert!(!SeedEncryption::verify_password(&encrypted, "wrong"));
    }

    #[test]
    fn test_different_seeds_different_ciphertexts() {
        let password = "same_password";
        let seed1 = b"first seed";
        let seed2 = b"second seed";

        let encrypted1 = SeedEncryption::encrypt(seed1, password).unwrap();
        let encrypted2 = SeedEncryption::encrypt(seed2, password).unwrap();

        // Different seeds should produce different ciphertexts
        assert_ne!(encrypted1.ciphertext, encrypted2.ciphertext);
    }

    #[test]
    fn test_same_seed_different_salts() {
        let password = "same_password";
        let seed = b"same seed";

        let encrypted1 = SeedEncryption::encrypt(seed, password).unwrap();
        let encrypted2 = SeedEncryption::encrypt(seed, password).unwrap();

        // Same seed encrypted twice should have different salts and ciphertexts
        assert_ne!(encrypted1.salt, encrypted2.salt);
        assert_ne!(encrypted1.ciphertext, encrypted2.ciphertext);

        // But both should decrypt to the same value
        let decrypted1 = SeedEncryption::decrypt(&encrypted1, password).unwrap();
        let decrypted2 = SeedEncryption::decrypt(&encrypted2, password).unwrap();
        assert_eq!(decrypted1, decrypted2);
    }

    #[test]
    fn test_serialization_roundtrip() {
        let seed = b"seed for serialization test";
        let password = "serialize_password";

        let encrypted = SeedEncryption::encrypt(seed, password).unwrap();

        // Serialize to JSON
        let json = serde_json::to_string(&encrypted).unwrap();

        // Deserialize back
        let deserialized: EncryptedSeed = serde_json::from_str(&json).unwrap();

        // Should still decrypt correctly
        let decrypted = SeedEncryption::decrypt(&deserialized, password).unwrap();
        assert_eq!(seed.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_custom_argon2_params() {
        let seed = b"seed with custom params";
        let password = "custom_password";

        // Use lower memory for faster test
        let encrypted = SeedEncryption::encrypt_with_params(
            seed,
            password,
            1024, // 1 MB memory
            1,    // 1 iteration
            1,    // 1 thread
        ).unwrap();

        assert_eq!(encrypted.memory_cost, 1024);
        assert_eq!(encrypted.time_cost, 1);
        assert_eq!(encrypted.parallelism, 1);

        let decrypted = SeedEncryption::decrypt(&encrypted, password).unwrap();
        assert_eq!(seed.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_empty_password() {
        let seed = b"seed with empty password";
        let password = "";

        let encrypted = SeedEncryption::encrypt(seed, password).unwrap();
        let decrypted = SeedEncryption::decrypt(&encrypted, password).unwrap();

        assert_eq!(seed.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_large_seed() {
        // Test with a 64-byte BIP39 seed
        let seed = vec![0xABu8; 64];
        let password = "large_seed_password";

        let encrypted = SeedEncryption::encrypt(&seed, password).unwrap();
        let decrypted = SeedEncryption::decrypt(&encrypted, password).unwrap();

        assert_eq!(seed, decrypted);
    }

    #[test]
    fn test_unicode_password() {
        let seed = b"seed with unicode password";
        let password = "密码🔐пароль";

        let encrypted = SeedEncryption::encrypt(seed, password).unwrap();
        let decrypted = SeedEncryption::decrypt(&encrypted, password).unwrap();

        assert_eq!(seed.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_corrupted_ciphertext_fails() {
        let seed = b"seed to corrupt";
        let password = "password";

        let mut encrypted = SeedEncryption::encrypt(seed, password).unwrap();

        // Corrupt the ciphertext
        if !encrypted.ciphertext.is_empty() {
            encrypted.ciphertext[0] ^= 0xFF;
        }

        let result = SeedEncryption::decrypt(&encrypted, password);
        assert!(result.is_err());
    }

    #[test]
    fn test_corrupted_nonce_fails() {
        let seed = b"seed with corrupted nonce";
        let password = "password";

        let mut encrypted = SeedEncryption::encrypt(seed, password).unwrap();

        // Corrupt the nonce
        encrypted.nonce[0] ^= 0xFF;

        let result = SeedEncryption::decrypt(&encrypted, password);
        assert!(result.is_err());
    }
}
