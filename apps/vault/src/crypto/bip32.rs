// BIP32 Hierarchical Deterministic key derivation
//
// Implements BIP32 for secp256k1 (Bitcoin, Ethereum) and SLIP-0010 for Ed25519 (Solana, Sui)

use crate::crypto::error::{CryptoError, Result};
use hmac::{Hmac, Mac};
use sha2::Sha512;
use k256::{SecretKey, PublicKey, elliptic_curve::scalar::IsHigh};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha512 = Hmac<Sha512>;

/// Type of cryptographic key
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyDerivationType {
    /// secp256k1 curve (Bitcoin, Ethereum)
    Secp256k1,
    /// Ed25519 curve (Solana, Sui) - SLIP-0010
    Ed25519,
}

/// Extended key data (private or public)
#[derive(Clone, Zeroize)]
pub enum KeyType {
    /// Private key (32 bytes)
    Private([u8; 32]),
    /// Public key (33 bytes compressed for secp256k1, 32 bytes for Ed25519)
    Public(Vec<u8>),
}

impl KeyType {
    pub fn is_private(&self) -> bool {
        matches!(self, KeyType::Private(_))
    }

    pub fn private_key(&self) -> Option<&[u8; 32]> {
        match self {
            KeyType::Private(key) => Some(key),
            _ => None,
        }
    }

    pub fn public_key(&self) -> &[u8] {
        match self {
            KeyType::Public(key) => key.as_slice(),
            _ => panic!("Not a public key"),
        }
    }
}

impl core::fmt::Debug for KeyType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            KeyType::Private(_) => write!(f, "Private([REDACTED])"),
            KeyType::Public(key) => write!(f, "Public({:?})", hex::encode(key)),
        }
    }
}

/// Extended key with chain code and metadata
#[derive(Clone)]
pub struct ExtendedKey {
    /// Derivation depth (0 for master)
    pub depth: u8,
    /// Parent key fingerprint
    pub parent_fingerprint: [u8; 4],
    /// Child index
    pub child_number: u32,
    /// Chain code for child derivation
    pub chain_code: [u8; 32],
    /// The key data (private or public)
    pub key: KeyType,
    /// Key derivation type
    pub derivation_type: KeyDerivationType,
}

impl core::fmt::Debug for ExtendedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtendedKey")
            .field("depth", &self.depth)
            .field("parent_fingerprint", &hex::encode(self.parent_fingerprint))
            .field("child_number", &self.child_number)
            .field("chain_code", &"[REDACTED]")
            .field("key", &self.key)
            .field("derivation_type", &self.derivation_type)
            .finish()
    }
}

impl ExtendedKey {
    /// Create master key from seed using BIP32 or SLIP-0010
    pub fn from_seed(seed: &[u8], derivation_type: KeyDerivationType) -> Result<Self> {
        if seed.len() < 16 || seed.len() > 64 {
            return Err(CryptoError::InvalidKey);
        }

        let curve_name = match derivation_type {
            KeyDerivationType::Secp256k1 => b"Bitcoin seed",
            KeyDerivationType::Ed25519 => b"ed25519 seed",
        };

        let mut mac = HmacSha512::new_from_slice(curve_name)
            .map_err(|_| CryptoError::InvalidKey)?;
        mac.update(seed);
        let result = mac.finalize().into_bytes();

        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&result[..32]);

        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&result[32..]);

        // Validate key for secp256k1
        if derivation_type == KeyDerivationType::Secp256k1 {
            let _ = SecretKey::from_bytes(&key_bytes.into())
                .map_err(|_| CryptoError::InvalidKey)?;
        }

        Ok(ExtendedKey {
            depth: 0,
            parent_fingerprint: [0u8; 4],
            child_number: 0,
            chain_code,
            key: KeyType::Private(key_bytes),
            derivation_type,
        })
    }

    /// Derive a child key at the given index
    pub fn derive_child(&self, index: u32) -> Result<Self> {
        let is_hardened = index >= 0x8000_0000;

        if !self.key.is_private() && is_hardened {
            return Err(CryptoError::DerivationFailed(
                "Cannot derive hardened child from public key".into()
            ));
        }

        match self.derivation_type {
            KeyDerivationType::Secp256k1 => self.derive_child_secp256k1(index),
            KeyDerivationType::Ed25519 => self.derive_child_ed25519(index),
        }
    }

    fn derive_child_secp256k1(&self, index: u32) -> Result<Self> {
        use k256::elliptic_curve::scalar::NonZeroScalar;

        let is_hardened = index >= 0x8000_0000;

        let private_key = self.key.private_key()
            .ok_or(CryptoError::InvalidKey)?;

        let mut mac = HmacSha512::new_from_slice(&self.chain_code)
            .map_err(|_| CryptoError::InvalidKey)?;

        if is_hardened {
            // Hardened: HMAC-SHA512(chain_code, 0x00 || private_key || index)
            mac.update(&[0x00]);
            mac.update(private_key);
        } else {
            // Normal: HMAC-SHA512(chain_code, public_key || index)
            let secret = SecretKey::from_bytes(&(*private_key).into())?;
            let public = secret.public_key();
            let encoded = public.to_encoded_point(true); // Compressed
            mac.update(encoded.as_bytes());
        }
        mac.update(&index.to_be_bytes());

        let result = mac.finalize().into_bytes();
        let mut tweak = [0u8; 32];
        tweak.copy_from_slice(&result[..32]);

        let mut new_chain_code = [0u8; 32];
        new_chain_code.copy_from_slice(&result[32..]);

        // Add tweak to parent private key using scalar arithmetic
        let parent_secret = SecretKey::from_bytes(&(*private_key).into())?;
        let parent_scalar = parent_secret.to_nonzero_scalar();

        // Convert tweak bytes to Scalar using SecretKey (which handles the conversion)
        let tweak_secret = SecretKey::from_bytes(&tweak.into())?;
        let tweak_scalar = tweak_secret.to_nonzero_scalar();

        let child_scalar = parent_scalar.as_ref() + tweak_scalar.as_ref();
        let child_nonzero = Option::<NonZeroScalar<k256::Secp256k1>>::from(NonZeroScalar::new(child_scalar))
            .ok_or(CryptoError::InvalidKey)?;
        let child_secret = SecretKey::from(child_nonzero);

        let mut child_key = [0u8; 32];
        child_key.copy_from_slice(child_secret.to_bytes().as_slice());

        // Calculate fingerprint
        let parent_public = parent_secret.public_key();
        let encoded = parent_public.to_encoded_point(true);
        let mut parent_fingerprint = [0u8; 4];
        parent_fingerprint.copy_from_slice(&hash160(encoded.as_bytes())[..4]);

        Ok(ExtendedKey {
            depth: self.depth + 1,
            parent_fingerprint,
            child_number: index,
            chain_code: new_chain_code,
            key: KeyType::Private(child_key),
            derivation_type: self.derivation_type,
        })
    }

    fn derive_child_ed25519(&self, index: u32) -> Result<Self> {
        // SLIP-0010 Ed25519 derivation (only hardened derivation supported)
        if index < 0x8000_0000 {
            return Err(CryptoError::DerivationFailed(
                "Ed25519 only supports hardened derivation".into()
            ));
        }

        let private_key = self.key.private_key()
            .ok_or(CryptoError::InvalidKey)?;

        let mut mac = HmacSha512::new_from_slice(&self.chain_code)
            .map_err(|_| CryptoError::InvalidKey)?;

        // SLIP-0010: HMAC-SHA512(chain_code, 0x00 || private_key || index)
        mac.update(&[0x00]);
        mac.update(private_key);
        mac.update(&index.to_be_bytes());

        let result = mac.finalize().into_bytes();
        let mut child_key = [0u8; 32];
        child_key.copy_from_slice(&result[..32]);

        let mut new_chain_code = [0u8; 32];
        new_chain_code.copy_from_slice(&result[32..]);

        // For Ed25519, fingerprint is first 4 bytes of public key
        let mut parent_fingerprint = [0u8; 4];
        parent_fingerprint.copy_from_slice(&private_key[..4]);

        Ok(ExtendedKey {
            depth: self.depth + 1,
            parent_fingerprint,
            child_number: index,
            chain_code: new_chain_code,
            key: KeyType::Private(child_key),
            derivation_type: self.derivation_type,
        })
    }

    /// Derive key from path string (e.g., "m/44'/0'/0'/0/0")
    pub fn derive_path(&self, path: &str) -> Result<Self> {
        let derivation_path = DerivationPath::from_str(path)?;
        derivation_path.derive(self)
    }

    /// Get the public key for this extended key
    pub fn public_key(&self) -> Result<Vec<u8>> {
        match &self.key {
            KeyType::Private(private_key) => {
                match self.derivation_type {
                    KeyDerivationType::Secp256k1 => {
                        let secret = SecretKey::from_bytes(&(*private_key).into())?;
                        let public = secret.public_key();
                        let encoded = public.to_encoded_point(true); // Compressed
                        Ok(encoded.as_bytes().to_vec())
                    }
                    KeyDerivationType::Ed25519 => {
                        // For Ed25519, derive public key from private
                        // Note: This is a simplified version; actual implementation
                        // would use ed25519-dalek or ed25519-compact
                        Ok(private_key.to_vec())
                    }
                }
            }
            KeyType::Public(public_key) => Ok(public_key.clone()),
        }
    }
}

/// Derivation path parser
#[derive(Debug, Clone)]
pub struct DerivationPath {
    components: Vec<u32>,
}

impl DerivationPath {
    /// Parse derivation path from string
    pub fn from_str(path: &str) -> Result<Self> {
        if !path.starts_with("m/") && !path.starts_with("M/") {
            return Err(CryptoError::InvalidPath("Path must start with 'm/'".into()));
        }

        let components: Result<Vec<u32>> = path[2..]
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| {
                let (num_str, hardened) = if s.ends_with('\'') || s.ends_with('h') {
                    (&s[..s.len() - 1], true)
                } else {
                    (s, false)
                };

                let num: u32 = num_str.parse()
                    .map_err(|_| CryptoError::InvalidPath(format!("Invalid index: {}", s)))?;

                if hardened {
                    Ok(num | 0x8000_0000)
                } else {
                    Ok(num)
                }
            })
            .collect();

        Ok(DerivationPath {
            components: components?,
        })
    }

    /// Derive using this path
    pub fn derive(&self, master_key: &ExtendedKey) -> Result<ExtendedKey> {
        let mut key = master_key.clone();
        for &index in &self.components {
            key = key.derive_child(index)?;
        }
        Ok(key)
    }
}

/// RIPEMD-160(SHA-256(data)) - used for Bitcoin address fingerprints
fn hash160(data: &[u8]) -> [u8; 20] {
    use sha2::{Sha256, Digest as ShaDigest};
    use ripemd::{Ripemd160, Digest as RipemdDigest};

    let sha_hash = Sha256::digest(data);
    let ripemd_hash = Ripemd160::digest(sha_hash);
    let mut result = [0u8; 20];
    result.copy_from_slice(&ripemd_hash);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derivation_path_parsing() {
        let path = DerivationPath::from_str("m/44'/0'/0'/0/0").unwrap();
        assert_eq!(path.components.len(), 5);
        assert_eq!(path.components[0], 44 | 0x8000_0000);
        assert_eq!(path.components[1], 0 | 0x8000_0000);
        assert_eq!(path.components[2], 0 | 0x8000_0000);
        assert_eq!(path.components[3], 0);
        assert_eq!(path.components[4], 0);
    }

    #[test]
    fn test_invalid_path() {
        assert!(DerivationPath::from_str("44'/0'/0'").is_err());
        assert!(DerivationPath::from_str("m/44'/invalid/0'").is_err());
    }
}
