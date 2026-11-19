// Seed encryption using ChaCha20-Poly1305 with Argon2id key derivation
//
// Provides secure encryption of BIP39 seed phrases using the user's basis password

use crate::crypto::error::{CryptoError, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use argon2::{Argon2, ParamsBuilder, Version};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use std::convert::TryInto;
use rand_core::{OsRng, RngCore};

/// Storage/format version. Bound into the AEAD associated data so it can't be
/// silently downgraded.
const FORMAT_VERSION: u8 = 1;

/// Build the AEAD associated data binding the header to the ciphertext: the AEAD
/// tag then authenticates the version, Argon2 params, salt and nonce, so an
/// attacker cannot tamper with stored params (e.g. weaken them for offline brute
/// force) or the salt/nonce without the tag check failing on decrypt.
fn aead_associated_data(params: &Argon2Params, salt: &[u8; 16], nonce: &[u8; 12]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + 12 + 16 + 12);
    aad.push(FORMAT_VERSION);
    aad.extend_from_slice(&params.memory_cost.to_le_bytes());
    aad.extend_from_slice(&params.time_cost.to_le_bytes());
    aad.extend_from_slice(&params.parallelism.to_le_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(nonce);
    aad
}

/// Encrypted seed data
#[derive(Debug, Clone)]
pub struct EncryptedSeed {
    /// Argon2 salt (16 bytes)
    pub salt: [u8; 16],
    /// ChaCha20-Poly1305 nonce (12 bytes)
    pub nonce: [u8; 12],
    /// Encrypted seed data (seed + authentication tag)
    pub ciphertext: Vec<u8>,
    /// Argon2 parameters
    pub argon2_params: Argon2Params,
}

/// Argon2 parameters for key derivation
#[derive(Debug, Clone, Copy)]
pub struct Argon2Params {
    /// Memory cost in KiB (default: 19456 = 19 MiB)
    pub memory_cost: u32,
    /// Time cost / iterations (default: 2)
    pub time_cost: u32,
    /// Parallelism (default: 1)
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Argon2Params {
            memory_cost: 19456,  // 19 MiB
            time_cost: 2,
            parallelism: 1,
        }
    }
}

impl Argon2Params {
    /// Low-security parameters for testing
    pub fn test() -> Self {
        Argon2Params {
            memory_cost: 256,  // 256 KiB
            time_cost: 1,
            parallelism: 1,
        }
    }

    /// Production-strength parameters (balanced security/performance)
    /// Uses OWASP recommendations for password hashing
    pub fn production() -> Self {
        Argon2Params {
            memory_cost: 47104,  // 46 MiB (OWASP minimum recommendation)
            time_cost: 3,        // 3 iterations
            parallelism: 1,
        }
    }

    /// Parameters for encrypting a wallet seed at rest on this build target.
    ///
    /// Precursor hardware has 16 MiB of RAM shared by every process, so the
    /// 64 MiB `high_security()` setting cannot be allocated there. On-device we
    /// trade memory for passes (2 MiB x 8). This is a second layer: the record
    /// already lives inside the PDDB, which is encrypted with the basis key.
    /// Records store their own params, so seeds made with either setting still
    /// decrypt on any build.
    pub fn for_seed_at_rest() -> Self {
        #[cfg(target_os = "xous")]
        {
            Argon2Params { memory_cost: 2048, time_cost: 8, parallelism: 1 }
        }
        #[cfg(not(target_os = "xous"))]
        {
            Self::high_security()
        }
    }

    /// High-security parameters (slower but more secure). Needs 64 MiB of RAM:
    /// fine on a host, too large for Precursor hardware.
    pub fn high_security() -> Self {
        Argon2Params {
            memory_cost: 65536,  // 64 MiB
            time_cost: 4,
            parallelism: 1,
        }
    }
}

/// Seed encryption manager
pub struct SeedEncryption;

impl SeedEncryption {
    /// Encrypt seed with password using Argon2id + ChaCha20-Poly1305
    pub fn encrypt(seed: &[u8], password: &str) -> Result<EncryptedSeed> {
        Self::encrypt_with_params(seed, password, Argon2Params::default())
    }

    /// Encrypt with custom Argon2 parameters
    pub fn encrypt_with_params(
        seed: &[u8],
        password: &str,
        params: Argon2Params,
    ) -> Result<EncryptedSeed> {
        // Generate random salt
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);

        // Generate random nonce
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);

        // Derive encryption key from password using Argon2id
        let key = Self::derive_key(password.as_bytes(), &salt, &params)?;

        // Encrypt seed using ChaCha20-Poly1305, authenticating the header via AAD.
        let cipher = ChaCha20Poly1305::new((&*key).into());
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = aead_associated_data(&params, &salt, &nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, Payload { msg: seed, aad: &aad })
            .map_err(|_| CryptoError::EncryptionError)?;

        Ok(EncryptedSeed {
            salt,
            nonce: nonce_bytes,
            ciphertext,
            argon2_params: params,
        })
    }

    /// Decrypt seed with password
    pub fn decrypt(encrypted: &EncryptedSeed, password: &str) -> Result<SeedBytes> {
        // Derive decryption key using stored salt and parameters
        let key = Self::derive_key(
            password.as_bytes(),
            &encrypted.salt,
            &encrypted.argon2_params,
        )?;

        // Decrypt seed using ChaCha20-Poly1305. The AAD reconstructs the header,
        // so a tampered salt/nonce/params makes the tag check fail here.
        let cipher = ChaCha20Poly1305::new((&*key).into());
        let nonce = Nonce::from_slice(&encrypted.nonce);
        let aad = aead_associated_data(&encrypted.argon2_params, &encrypted.salt, &encrypted.nonce);

        let plaintext = cipher
            .decrypt(nonce, Payload { msg: encrypted.ciphertext.as_ref(), aad: &aad })
            .map_err(|_| CryptoError::DecryptionError)?;

        Ok(SeedBytes::from_vec(plaintext))
    }

    /// Derive 256-bit key from password using Argon2id.
    ///
    /// Returned in a `Zeroizing` wrapper so the derived key is wiped from memory
    /// once the caller's `ChaCha20Poly1305` instance has copied it.
    fn derive_key(password: &[u8], salt: &[u8], params: &Argon2Params) -> Result<Zeroizing<[u8; 32]>> {
        let argon2_params = ParamsBuilder::new()
            .m_cost(params.memory_cost)
            .t_cost(params.time_cost)
            .p_cost(params.parallelism)
            .build()
            .map_err(|e| CryptoError::Other(format!("Argon2 params error: {:?}", e)))?;

        let argon2 = Argon2::new(
            argon2::Algorithm::Argon2id,
            Version::V0x13,
            argon2_params,
        );

        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(password, salt, key.as_mut())
            .map_err(|e| CryptoError::Other(format!("Argon2 derivation error: {:?}", e)))?;

        Ok(key)
    }

    /// Verify password can decrypt the seed (without returning the seed)
    pub fn verify_password(encrypted: &EncryptedSeed, password: &str) -> bool {
        Self::decrypt(encrypted, password).is_ok()
    }
}

/// Zeroizing wrapper for seed bytes
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SeedBytes {
    data: Vec<u8>,
}

impl SeedBytes {
    pub fn from_vec(data: Vec<u8>) -> Self {
        SeedBytes { data }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

impl core::fmt::Debug for SeedBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SeedBytes([REDACTED {} bytes])", self.data.len())
    }
}

// Serialization support for EncryptedSeed
impl EncryptedSeed {
    /// Serialize to bytes for storage
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        // Version byte
        bytes.push(1u8);

        // Argon2 parameters (12 bytes)
        bytes.extend_from_slice(&self.argon2_params.memory_cost.to_le_bytes());
        bytes.extend_from_slice(&self.argon2_params.time_cost.to_le_bytes());
        bytes.extend_from_slice(&self.argon2_params.parallelism.to_le_bytes());

        // Salt (16 bytes)
        bytes.extend_from_slice(&self.salt);

        // Nonce (12 bytes)
        bytes.extend_from_slice(&self.nonce);

        // Ciphertext length (4 bytes) + ciphertext
        bytes.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.ciphertext);

        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 45 {
            return Err(CryptoError::SerializationError);
        }

        let mut offset = 0;

        // Version
        let version = bytes[offset];
        offset += 1;
        if version != 1 {
            return Err(CryptoError::SerializationError);
        }

        // Argon2 parameters
        let memory_cost = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        offset += 4;
        let time_cost = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        offset += 4;
        let parallelism = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        offset += 4;

        // Salt
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bytes[offset..offset + 16]);
        offset += 16;

        // Nonce
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&bytes[offset..offset + 12]);
        offset += 12;

        // Ciphertext
        let ciphertext_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if bytes.len() < offset + ciphertext_len {
            return Err(CryptoError::SerializationError);
        }
        let ciphertext = bytes[offset..offset + ciphertext_len].to_vec();

        Ok(EncryptedSeed {
            salt,
            nonce,
            ciphertext,
            argon2_params: Argon2Params {
                memory_cost,
                time_cost,
                parallelism,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let seed = b"test seed data that should be encrypted";
        let password = "secure_password_123";

        let encrypted = SeedEncryption::encrypt_with_params(
            seed,
            password,
            Argon2Params::test(),
        )
        .unwrap();

        let decrypted = SeedEncryption::decrypt(&encrypted, password).unwrap();
        assert_eq!(decrypted.as_slice(), seed);
    }

    #[test]
    fn test_wrong_password() {
        let seed = b"test seed";
        let password = "correct_password";

        let encrypted = SeedEncryption::encrypt_with_params(
            seed,
            password,
            Argon2Params::test(),
        )
        .unwrap();

        assert!(SeedEncryption::decrypt(&encrypted, "wrong_password").is_err());
    }

    #[test]
    fn test_serialization() {
        let seed = b"test seed for serialization";
        let password = "password123";

        let encrypted = SeedEncryption::encrypt_with_params(
            seed,
            password,
            Argon2Params::test(),
        )
        .unwrap();

        let bytes = encrypted.to_bytes();
        let deserialized = EncryptedSeed::from_bytes(&bytes).unwrap();

        let decrypted = SeedEncryption::decrypt(&deserialized, password).unwrap();
        assert_eq!(decrypted.as_slice(), seed);
    }

    #[test]
    fn test_tampered_params_fail_decrypt() {
        // M2 regression: the Argon2 params are bound as AEAD AAD, so tampering with
        // them (e.g. weakening for offline brute force) must break decryption.
        let seed = b"test seed for tamper check";
        let password = "password123";

        let mut encrypted =
            SeedEncryption::encrypt_with_params(seed, password, Argon2Params::test()).unwrap();

        // Attacker weakens the stored memory cost.
        encrypted.argon2_params.memory_cost = 8;
        assert!(
            SeedEncryption::decrypt(&encrypted, password).is_err(),
            "decrypt must fail when stored Argon2 params are tampered"
        );
    }

    #[test]
    fn test_tampered_salt_fails_decrypt() {
        let seed = b"test seed for salt tamper";
        let password = "password123";

        let mut encrypted =
            SeedEncryption::encrypt_with_params(seed, password, Argon2Params::test()).unwrap();
        encrypted.salt[0] ^= 0xff;
        assert!(SeedEncryption::decrypt(&encrypted, password).is_err());
    }

    #[test]
    fn test_verify_password() {
        let seed = b"test seed";
        let password = "correct_password";

        let encrypted = SeedEncryption::encrypt_with_params(
            seed,
            password,
            Argon2Params::test(),
        )
        .unwrap();

        assert!(SeedEncryption::verify_password(&encrypted, password));
        assert!(!SeedEncryption::verify_password(&encrypted, "wrong"));
    }
}
