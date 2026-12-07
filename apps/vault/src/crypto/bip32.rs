// BIP32 Hierarchical Deterministic key derivation
//
// Implements BIP32 for secp256k1 (Bitcoin, Ethereum) and SLIP-0010 for Ed25519 (Solana, Sui)

use hmac::{Hmac, Mac};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey, elliptic_curve::scalar::IsHigh};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::error::{CryptoError, Result};

type HmacSha512 = Hmac<Sha512>;

/// Purpose `m/94'` is reserved for post-quantum keys: Sui derives ML-DSA-65
/// accounts at `m/94'/784'/a'/0'/i'` (SLIP-0010 with its own master key,
/// HMAC key "ML-DSA-65 seed"; the node secret is the FIPS 204 keygen seed).
/// Elliptic-curve keys derive from different master keys, so they could not
/// collide with those secrets; the reservation keeps the path meaning one
/// thing, so no classical address is ever shown or signed for under a path
/// other wallets read as ML-DSA. The ML-DSA derivation gets its own entry
/// point; `derive_child` refuses this branch.
pub const PQ_RESERVED_PURPOSE: u32 = 94;

/// Derive the 32-byte Ed25519 public key from a SLIP-0010 private key.
///
/// In SLIP-0010 the 32 bytes stored as the Ed25519 "private key" are the Ed25519
/// secret-key seed; the public key is the standard Ed25519 expansion of that seed
/// (SHA-512 + clamp + scalar·basepoint). Returning the private key as the public
/// key (the previous behaviour) leaked the secret and produced wrong addresses.
#[cfg(feature = "crypto-wallet")]
fn ed25519_public_key(private_key: &[u8; 32]) -> [u8; 32] {
    use ed25519_dalek::SigningKey;
    SigningKey::from_bytes(private_key).verifying_key().to_bytes()
}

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
    pub fn is_private(&self) -> bool { matches!(self, KeyType::Private(_)) }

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

        let mut mac = HmacSha512::new_from_slice(curve_name).map_err(|_| CryptoError::InvalidKey)?;
        mac.update(seed);
        let result = mac.finalize().into_bytes();

        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&result[..32]);

        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&result[32..]);

        // Validate key for secp256k1
        if derivation_type == KeyDerivationType::Secp256k1 {
            let _ = SecretKey::from_bytes(&key_bytes.into()).map_err(|_| CryptoError::InvalidKey)?;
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

        if self.depth == 0 && index & 0x7FFF_FFFF == PQ_RESERVED_PURPOSE {
            return Err(CryptoError::InvalidPath(format!(
                "m/{}' is reserved for post-quantum keys",
                PQ_RESERVED_PURPOSE
            )));
        }

        if !self.key.is_private() && is_hardened {
            return Err(CryptoError::DerivationFailed("Cannot derive hardened child from public key".into()));
        }

        match self.derivation_type {
            KeyDerivationType::Secp256k1 => self.derive_child_secp256k1(index),
            KeyDerivationType::Ed25519 => self.derive_child_ed25519(index),
        }
    }

    fn derive_child_secp256k1(&self, index: u32) -> Result<Self> {
        use k256::elliptic_curve::scalar::NonZeroScalar;

        let is_hardened = index >= 0x8000_0000;

        let private_key = self.key.private_key().ok_or(CryptoError::InvalidKey)?;

        // Index-independent parent material.
        let parent_secret = SecretKey::from_bytes(&(*private_key).into())?;
        let parent_scalar = parent_secret.to_nonzero_scalar();
        let parent_public = parent_secret.public_key();
        let mut parent_fingerprint = [0u8; 4];
        parent_fingerprint.copy_from_slice(&hash160(parent_public.to_encoded_point(true).as_bytes())[..4]);

        // BIP32: if parse256(IL) >= n or the child key is zero, the key is invalid
        // and we must proceed with the next index value. This is astronomically
        // rare (~2^-127), so the first iteration matches the normal happy path.
        let mut cur_index = index;
        for _ in 0..4 {
            let mut mac =
                HmacSha512::new_from_slice(&self.chain_code).map_err(|_| CryptoError::InvalidKey)?;

            if is_hardened {
                // Hardened: HMAC-SHA512(chain_code, 0x00 || private_key || index)
                mac.update(&[0x00]);
                mac.update(private_key);
            } else {
                // Normal: HMAC-SHA512(chain_code, public_key || index)
                let encoded = parent_public.to_encoded_point(true); // Compressed
                mac.update(encoded.as_bytes());
            }
            mac.update(&cur_index.to_be_bytes());

            let result = mac.finalize().into_bytes();
            let mut tweak = [0u8; 32];
            tweak.copy_from_slice(&result[..32]);

            let mut new_chain_code = [0u8; 32];
            new_chain_code.copy_from_slice(&result[32..]);

            // parse256(IL) >= n -> invalid, retry with next index.
            let tweak_secret = match SecretKey::from_bytes(&tweak.into()) {
                Ok(s) => s,
                Err(_) => {
                    cur_index = cur_index.checked_add(1).ok_or(CryptoError::InvalidKey)?;
                    continue;
                }
            };
            let tweak_scalar = tweak_secret.to_nonzero_scalar();

            let child_scalar = parent_scalar.as_ref() + tweak_scalar.as_ref();
            // child key == 0 -> invalid, retry with next index.
            let child_nonzero =
                match Option::<NonZeroScalar<k256::Secp256k1>>::from(NonZeroScalar::new(child_scalar)) {
                    Some(s) => s,
                    None => {
                        cur_index = cur_index.checked_add(1).ok_or(CryptoError::InvalidKey)?;
                        continue;
                    }
                };
            let child_secret = SecretKey::from(child_nonzero);

            let mut child_key = [0u8; 32];
            child_key.copy_from_slice(child_secret.to_bytes().as_slice());

            return Ok(ExtendedKey {
                depth: self.depth + 1,
                parent_fingerprint,
                child_number: cur_index,
                chain_code: new_chain_code,
                key: KeyType::Private(child_key),
                derivation_type: self.derivation_type,
            });
        }

        Err(CryptoError::DerivationFailed("could not derive a valid secp256k1 child key".into()))
    }

    fn derive_child_ed25519(&self, index: u32) -> Result<Self> {
        // SLIP-0010 Ed25519 derivation (only hardened derivation supported)
        if index < 0x8000_0000 {
            return Err(CryptoError::DerivationFailed("Ed25519 only supports hardened derivation".into()));
        }

        let private_key = self.key.private_key().ok_or(CryptoError::InvalidKey)?;

        let mut mac = HmacSha512::new_from_slice(&self.chain_code).map_err(|_| CryptoError::InvalidKey)?;

        // SLIP-0010: HMAC-SHA512(chain_code, 0x00 || private_key || index)
        mac.update(&[0x00]);
        mac.update(private_key);
        mac.update(&index.to_be_bytes());

        let result = mac.finalize().into_bytes();
        let mut child_key = [0u8; 32];
        child_key.copy_from_slice(&result[..32]);

        let mut new_chain_code = [0u8; 32];
        new_chain_code.copy_from_slice(&result[32..]);

        // Fingerprint = first 4 bytes of hash160(parent PUBLIC key), mirroring the
        // secp256k1 path. Never derive it from the private key (that leaked secret
        // bytes into stored/displayed metadata).
        let mut parent_fingerprint = [0u8; 4];
        #[cfg(feature = "crypto-wallet")]
        {
            let parent_public = ed25519_public_key(private_key);
            parent_fingerprint.copy_from_slice(&hash160(&parent_public)[..4]);
        }

        Ok(ExtendedKey {
            depth: self.depth + 1,
            parent_fingerprint,
            child_number: index,
            chain_code: new_chain_code,
            key: KeyType::Private(child_key),
            derivation_type: self.derivation_type,
        })
    }

    /// Compute this key's own fingerprint = first 4 bytes of hash160(public key).
    ///
    /// Unlike `parent_fingerprint` (which is [0;4] for a master key), this
    /// identifies the key itself, so it differs between distinct seeds.
    pub fn fingerprint(&self) -> Result<[u8; 4]> {
        let public_key = self.public_key()?;
        let mut fp = [0u8; 4];
        fp.copy_from_slice(&hash160(&public_key)[..4]);
        Ok(fp)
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
                        // Derive the real Ed25519 public key. Never return the
                        // private key here — that would expose the secret and (for
                        // Solana, where the address IS the public key) render the
                        // private key as the address.
                        #[cfg(feature = "crypto-wallet")]
                        {
                            Ok(ed25519_public_key(private_key).to_vec())
                        }
                        #[cfg(not(feature = "crypto-wallet"))]
                        {
                            Err(CryptoError::DerivationFailed(
                                "Ed25519 public-key derivation requires the crypto-wallet feature".into(),
                            ))
                        }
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

                let num: u32 =
                    num_str.parse().map_err(|_| CryptoError::InvalidPath(format!("Invalid index: {}", s)))?;
                // 2^31 and up would alias: "2147483648'" == "0'".
                if num >= 0x8000_0000 {
                    return Err(CryptoError::InvalidPath(format!("Index out of range: {}", s)));
                }

                if hardened { Ok(num | 0x8000_0000) } else { Ok(num) }
            })
            .collect();

        Ok(DerivationPath { components: components? })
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
    use ripemd::{Digest as RipemdDigest, Ripemd160};
    use sha2::{Digest as ShaDigest, Sha256};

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

    // ========== BIP32 Test Vectors (from official BIP-0032 spec) ==========

    /// BIP32 Test Vector 1 - Master key from seed
    #[test]
    fn test_bip32_vector1_master_key() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();

        let private_key = master.key.private_key().unwrap();
        assert_eq!(
            hex::encode(private_key),
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
        );
        assert_eq!(
            hex::encode(master.chain_code),
            "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
        );
        assert_eq!(master.depth, 0);
    }

    /// BIP32 Test Vector 1 - Derive m/0'
    #[test]
    fn test_bip32_vector1_derive_0h() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
        let child = master.derive_path("m/0'").unwrap();

        let private_key = child.key.private_key().unwrap();
        assert_eq!(
            hex::encode(private_key),
            "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"
        );
        assert_eq!(
            hex::encode(child.chain_code),
            "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141"
        );
        assert_eq!(child.depth, 1);
    }

    /// BIP32 Test Vector 1 - Derive m/0'/1
    #[test]
    fn test_bip32_vector1_derive_0h_1() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
        let child = master.derive_path("m/0'/1").unwrap();

        let private_key = child.key.private_key().unwrap();
        assert_eq!(
            hex::encode(private_key),
            "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"
        );
        assert_eq!(
            hex::encode(child.chain_code),
            "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19"
        );
        assert_eq!(child.depth, 2);
    }

    /// BIP32 Test Vector 2 - Longer seed
    #[test]
    fn test_bip32_vector2_master_key() {
        let seed = hex::decode(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542"
        ).unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();

        let private_key = master.key.private_key().unwrap();
        assert_eq!(
            hex::encode(private_key),
            "4b03d6fc340455b363f51020ad3ecca4f0850280cf436c70c727923f6db46c3e"
        );
        assert_eq!(
            hex::encode(master.chain_code),
            "60499f801b896d83179a4374aeb7822aaeaceaa0db1f85ee3e904c4defbd9689"
        );
    }

    /// BIP32 Test Vector 2 - Derive m/0
    #[test]
    fn test_bip32_vector2_derive_0() {
        let seed = hex::decode(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542"
        ).unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
        let child = master.derive_path("m/0").unwrap();

        let private_key = child.key.private_key().unwrap();
        assert_eq!(
            hex::encode(private_key),
            "abe74a98f6c7eabee0428f53798f0ab8aa1bd37873999041703c742f15ac7e1e"
        );
        assert_eq!(
            hex::encode(child.chain_code),
            "f0909affaa7ee7abe5dd4e100598d4dc53cd709d5a5c2cac40e7412f232f7c9c"
        );
    }

    // ========== SLIP-0010 Ed25519 Test Vectors ==========

    /// SLIP-0010 Test Vector 1 - Ed25519 master key
    #[test]
    fn test_slip0010_ed25519_master_key() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519).unwrap();

        let private_key = master.key.private_key().unwrap();
        // SLIP-0010 Ed25519 master key from seed
        assert_eq!(
            hex::encode(private_key),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        assert_eq!(
            hex::encode(master.chain_code),
            "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb"
        );
    }

    /// SLIP-0010 Test Vector 1 - Ed25519 master PUBLIC key.
    /// Regression test for the bug where public_key() returned the private key.
    #[cfg(feature = "crypto-wallet")]
    #[test]
    fn test_slip0010_ed25519_master_public_key() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519).unwrap();

        let public_key = master.public_key().unwrap();
        // SLIP-0010 lists this as 0x00 || pubkey; the raw Ed25519 public key is the
        // 32 bytes after the 0x00 prefix.
        assert_eq!(
            hex::encode(&public_key),
            "a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed"
        );

        // The public key must NOT equal the private key (the original bug).
        let private_key = master.key.private_key().unwrap();
        assert_ne!(public_key.as_slice(), &private_key[..], "public key must differ from private key");
    }

    /// SLIP-0010 Test Vector 1 - Ed25519 derive m/0'
    #[test]
    fn test_slip0010_ed25519_derive_0h() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519).unwrap();
        let child = master.derive_path("m/0'").unwrap();

        let private_key = child.key.private_key().unwrap();
        assert_eq!(
            hex::encode(private_key),
            "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"
        );
        assert_eq!(
            hex::encode(child.chain_code),
            "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69"
        );
    }

    /// Ed25519 requires hardened derivation only
    #[test]
    fn test_ed25519_non_hardened_fails() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519).unwrap();

        // Non-hardened derivation should fail for Ed25519
        let result = master.derive_path("m/0");
        assert!(result.is_err());
    }

    // ========== Seed Validation Tests ==========

    #[test]
    fn test_seed_too_short() {
        let seed = vec![0u8; 15]; // Less than 16 bytes
        let result = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1);
        assert!(result.is_err());
    }

    #[test]
    fn test_seed_too_long() {
        let seed = vec![0u8; 65]; // More than 64 bytes
        let result = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1);
        assert!(result.is_err());
    }

    #[test]
    fn test_seed_valid_lengths() {
        // 16 bytes (minimum)
        let seed16 = vec![0u8; 16];
        assert!(ExtendedKey::from_seed(&seed16, KeyDerivationType::Secp256k1).is_ok());

        // 32 bytes (common)
        let seed32 = vec![0u8; 32];
        assert!(ExtendedKey::from_seed(&seed32, KeyDerivationType::Secp256k1).is_ok());

        // 64 bytes (maximum, from BIP39 seed)
        let seed64 = vec![0u8; 64];
        assert!(ExtendedKey::from_seed(&seed64, KeyDerivationType::Secp256k1).is_ok());
    }

    // ========== Path Parsing Edge Cases ==========

    #[test]
    fn test_path_with_h_hardened_notation() {
        let path = DerivationPath::from_str("m/44h/0h/0h").unwrap();
        assert_eq!(path.components.len(), 3);
        assert_eq!(path.components[0], 44 | 0x8000_0000);
        assert_eq!(path.components[1], 0 | 0x8000_0000);
        assert_eq!(path.components[2], 0 | 0x8000_0000);
    }

    #[test]
    fn test_path_uppercase_m() {
        let path = DerivationPath::from_str("M/44'/0'/0'").unwrap();
        assert_eq!(path.components.len(), 3);
    }

    #[test]
    fn test_empty_path() {
        let path = DerivationPath::from_str("m/").unwrap();
        assert_eq!(path.components.len(), 0);
    }

    #[test]
    fn test_deep_derivation_path() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();

        // Bitcoin standard path: m/84'/0'/0'/0/0
        let child = master.derive_path("m/84'/0'/0'/0/0").unwrap();
        assert_eq!(child.depth, 5);
    }

    // ========== Public Key Generation Tests ==========

    #[test]
    fn test_secp256k1_public_key_compressed() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
        let pubkey = master.public_key().unwrap();

        // Compressed secp256k1 public key is 33 bytes
        assert_eq!(pubkey.len(), 33);
        // Should start with 02 or 03 (compressed point prefix)
        assert!(pubkey[0] == 0x02 || pubkey[0] == 0x03);

        // Verify against BIP32 test vector 1 public key
        assert_eq!(
            hex::encode(&pubkey),
            "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2"
        );
    }

    #[test]
    fn pq_purpose_is_reserved() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        for kind in [KeyDerivationType::Secp256k1, KeyDerivationType::Ed25519] {
            let master = ExtendedKey::from_seed(&seed, kind).unwrap();
            for path in ["m/94'/784'/0'/0'/0'", "m/94'", "m/94"] {
                assert!(matches!(master.derive_path(path), Err(CryptoError::InvalidPath(_))), "{path}");
            }
            // Only the purpose level is reserved: 94 deeper in a path is fine.
            let ok = if kind == KeyDerivationType::Ed25519 { "m/44'/94'" } else { "m/44'/94'/0/94" };
            assert!(master.derive_path(ok).is_ok(), "{ok}");
        }
    }
}
