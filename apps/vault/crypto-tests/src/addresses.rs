//! Multi-chain address generation
//!
//! Supports Bitcoin (SegWit), Ethereum (EIP-55), Solana (base58), and Sui (Blake2b)

use crate::error::{CryptoError, Result};
use crate::bip32::{ExtendedKey, KeyDerivationType};
use k256::PublicKey as K256PublicKey;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Sha256, Digest as ShaDigest};
use ripemd::{Ripemd160, Digest as RipemdDigest};

/// Supported blockchain networks
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Network {
    /// Bitcoin mainnet (bech32 SegWit addresses)
    Bitcoin,
    /// Ethereum mainnet (EIP-55 checksum addresses)
    Ethereum,
    /// Solana mainnet (base58 Ed25519 public keys)
    Solana,
    /// Sui mainnet (Blake2b-256 addresses with 0x00 flag)
    Sui,
}

impl Network {
    pub fn name(&self) -> &'static str {
        match self {
            Network::Bitcoin => "Bitcoin",
            Network::Ethereum => "Ethereum",
            Network::Solana => "Solana",
            Network::Sui => "Sui",
        }
    }

    pub fn coin_type(&self) -> u32 {
        match self {
            Network::Bitcoin => 0,
            Network::Ethereum => 60,
            Network::Solana => 501,
            Network::Sui => 784,
        }
    }

    pub fn derivation_type(&self) -> KeyDerivationType {
        match self {
            Network::Bitcoin | Network::Ethereum => KeyDerivationType::Secp256k1,
            Network::Solana | Network::Sui => KeyDerivationType::Ed25519,
        }
    }
}

/// Blockchain address
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub network: Network,
    pub address: String,
    pub derivation_path: String,
}

impl Address {
    pub fn new(network: Network, address: String, derivation_path: String) -> Self {
        Address {
            network,
            address,
            derivation_path,
        }
    }
}

/// Address generator
pub struct AddressGenerator;

impl AddressGenerator {
    /// Generate address from extended key
    pub fn generate(key: &ExtendedKey, network: Network) -> Result<String> {
        let public_key = key.public_key()?;

        match network {
            Network::Bitcoin => Self::bitcoin_address(&public_key),
            Network::Ethereum => Self::ethereum_address(&public_key),
            Network::Solana => Self::solana_address(&public_key),
            Network::Sui => Self::sui_address(&public_key),
        }
    }

    /// Generate Bitcoin bech32 SegWit (P2WPKH) address
    pub fn bitcoin_address(public_key: &[u8]) -> Result<String> {
        // Verify it's a valid compressed secp256k1 public key
        if public_key.len() != 33 {
            return Err(CryptoError::InvalidKey);
        }

        // Get witness program: RIPEMD160(SHA256(pubkey))
        let sha_hash = Sha256::digest(public_key);
        let ripemd_hash = Ripemd160::digest(sha_hash);

        // For P2WPKH (SegWit v0), we need to prepend witness version 0
        let mut program = vec![bech32::u5::try_from_u8(0).unwrap()]; // Witness version 0
        program.extend(ripemd_hash.to_vec().to_base32());

        // Encode as bech32 with witness version 0
        let address = bech32::encode(
            "bc",
            program,
            bech32::Variant::Bech32,
        ).map_err(|e| CryptoError::Other(format!("bech32 encoding failed: {:?}", e)))?;

        Ok(address)
    }

    /// Generate Ethereum EIP-55 checksum address
    pub fn ethereum_address(public_key: &[u8]) -> Result<String> {
        use sha3::{Keccak256, Digest};

        // Verify it's a valid compressed secp256k1 public key
        if public_key.len() != 33 {
            return Err(CryptoError::InvalidKey);
        }

        // Decompress public key using k256
        let pubkey = K256PublicKey::from_sec1_bytes(public_key)?;
        let uncompressed = pubkey.to_encoded_point(false); // Uncompressed
        let uncompressed_bytes = uncompressed.as_bytes();

        // Take last 20 bytes of Keccak256(uncompressed_pubkey[1:])
        let hash = Keccak256::digest(&uncompressed_bytes[1..]);
        let address_bytes = &hash[12..];

        // Apply EIP-55 checksum
        let address_hex = hex::encode(address_bytes);
        let checksum_hash = Keccak256::digest(address_hex.as_bytes());

        let mut checksummed = String::from("0x");
        for (i, ch) in address_hex.chars().enumerate() {
            if ch.is_ascii_digit() {
                checksummed.push(ch);
            } else {
                let hash_byte = checksum_hash[i / 2];
                let nibble = if i % 2 == 0 {
                    hash_byte >> 4
                } else {
                    hash_byte & 0x0f
                };
                if nibble >= 8 {
                    checksummed.push(ch.to_ascii_uppercase());
                } else {
                    checksummed.push(ch.to_ascii_lowercase());
                }
            }
        }

        Ok(checksummed)
    }

    /// Generate Solana base58 address (Ed25519 public key)
    pub fn solana_address(public_key: &[u8]) -> Result<String> {
        // For Ed25519, the public key IS the address
        if public_key.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }

        Ok(bs58::encode(public_key).into_string())
    }

    /// Generate Sui Blake2b-256 address
    pub fn sui_address(public_key: &[u8]) -> Result<String> {
        use blake2::{Blake2b, Digest};
        use digest::consts::U32;

        // For Ed25519 public key
        if public_key.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }

        // Sui address = Blake2b-256(0x00 || pubkey)[..32]
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(&[0x00]); // Signature scheme flag for Ed25519
        hasher.update(public_key);
        let hash = hasher.finalize();

        Ok(format!("0x{}", hex::encode(&hash[..])))
    }

    /// Validate an Ethereum address checksum (EIP-55)
    pub fn validate_ethereum_checksum(address: &str) -> bool {
        use sha3::{Keccak256, Digest};

        if !address.starts_with("0x") || address.len() != 42 {
            return false;
        }

        let address_lower = address[2..].to_lowercase();
        let checksum_hash = Keccak256::digest(address_lower.as_bytes());

        for (i, ch) in address[2..].chars().enumerate() {
            if ch.is_ascii_alphabetic() {
                let hash_byte = checksum_hash[i / 2];
                let nibble = if i % 2 == 0 {
                    hash_byte >> 4
                } else {
                    hash_byte & 0x0f
                };
                let should_be_upper = nibble >= 8;
                if should_be_upper != ch.is_uppercase() {
                    return false;
                }
            }
        }

        true
    }

    /// Validate a Bitcoin bech32 address
    pub fn validate_bitcoin_bech32(address: &str) -> bool {
        bech32::decode(address).is_ok()
    }

    /// Validate a Solana base58 address
    pub fn validate_solana_address(address: &str) -> bool {
        match bs58::decode(address).into_vec() {
            Ok(bytes) => bytes.len() == 32,
            Err(_) => false,
        }
    }

    /// Validate a Sui address
    pub fn validate_sui_address(address: &str) -> bool {
        if !address.starts_with("0x") {
            return false;
        }
        let hex_part = &address[2..];
        hex_part.len() == 64 && hex::decode(hex_part).is_ok()
    }
}

// Helper trait for bech32 encoding
trait ToBase32 {
    fn to_base32(&self) -> Vec<bech32::u5>;
}

impl ToBase32 for Vec<u8> {
    fn to_base32(&self) -> Vec<bech32::u5> {
        bech32::ToBase32::to_base32(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_properties() {
        assert_eq!(Network::Bitcoin.coin_type(), 0);
        assert_eq!(Network::Ethereum.coin_type(), 60);
        assert_eq!(Network::Solana.coin_type(), 501);
        assert_eq!(Network::Sui.coin_type(), 784);

        assert_eq!(Network::Bitcoin.derivation_type(), KeyDerivationType::Secp256k1);
        assert_eq!(Network::Ethereum.derivation_type(), KeyDerivationType::Secp256k1);
        assert_eq!(Network::Solana.derivation_type(), KeyDerivationType::Ed25519);
        assert_eq!(Network::Sui.derivation_type(), KeyDerivationType::Ed25519);
    }

    // ========== Bitcoin Address Tests ==========

    #[test]
    fn test_bitcoin_address_from_known_pubkey() {
        // Test vector: compressed public key -> bech32 address
        // This is a well-known test vector
        let pubkey = hex::decode("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798").unwrap();
        let address = AddressGenerator::bitcoin_address(&pubkey).unwrap();

        // The address should start with "bc1" for mainnet
        assert!(address.starts_with("bc1"));
        assert!(AddressGenerator::validate_bitcoin_bech32(&address));
    }

    #[test]
    fn test_bitcoin_address_format() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
        let child = master.derive_path("m/84'/0'/0'/0/0").unwrap();

        let address = AddressGenerator::generate(&child, Network::Bitcoin).unwrap();

        // Bitcoin bech32 address format validation
        assert!(address.starts_with("bc1q"), "Address should start with bc1q: {}", address);
        assert!(address.len() >= 42 && address.len() <= 62, "Address length should be 42-62 chars");
        assert!(AddressGenerator::validate_bitcoin_bech32(&address));
    }

    #[test]
    fn test_bitcoin_address_invalid_pubkey() {
        // Wrong length public key
        let invalid_pubkey = vec![0u8; 32];
        assert!(AddressGenerator::bitcoin_address(&invalid_pubkey).is_err());
    }

    // ========== Ethereum Address Tests ==========

    #[test]
    fn test_ethereum_address_from_known_pubkey() {
        // Test vector from widely used test cases
        // Private key: 0x0000000000000000000000000000000000000000000000000000000000000001
        // Compressed public key for private key = 1
        let pubkey = hex::decode("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798").unwrap();
        let address = AddressGenerator::ethereum_address(&pubkey).unwrap();

        // Should be a valid checksummed address
        assert!(address.starts_with("0x"));
        assert_eq!(address.len(), 42);
        assert!(AddressGenerator::validate_ethereum_checksum(&address));
    }

    #[test]
    fn test_ethereum_address_eip55_checksum() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
        let child = master.derive_path("m/44'/60'/0'/0/0").unwrap();

        let address = AddressGenerator::generate(&child, Network::Ethereum).unwrap();

        // Validate EIP-55 checksum
        assert!(address.starts_with("0x"));
        assert_eq!(address.len(), 42);
        assert!(AddressGenerator::validate_ethereum_checksum(&address),
            "Address {} should have valid EIP-55 checksum", address);
    }

    #[test]
    fn test_ethereum_checksum_validation() {
        // Valid checksummed addresses
        assert!(AddressGenerator::validate_ethereum_checksum("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"));
        assert!(AddressGenerator::validate_ethereum_checksum("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"));

        // Invalid checksums (wrong case)
        assert!(!AddressGenerator::validate_ethereum_checksum("0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED"));
        assert!(!AddressGenerator::validate_ethereum_checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"));
    }

    #[test]
    fn test_ethereum_address_invalid_pubkey() {
        let invalid_pubkey = vec![0u8; 32];
        assert!(AddressGenerator::ethereum_address(&invalid_pubkey).is_err());
    }

    // ========== Solana Address Tests ==========

    #[test]
    fn test_solana_address_format() {
        // Solana addresses are base58-encoded 32-byte Ed25519 public keys
        let pubkey = [0u8; 32];
        let address = AddressGenerator::solana_address(&pubkey).unwrap();

        // Should be base58 encoded
        assert!(AddressGenerator::validate_solana_address(&address));

        // Decode and verify length
        let decoded = bs58::decode(&address).into_vec().unwrap();
        assert_eq!(decoded.len(), 32);
    }

    #[test]
    fn test_solana_address_known_vector() {
        // Test with a known public key
        let pubkey = hex::decode("0000000000000000000000000000000000000000000000000000000000000001").unwrap();
        let address = AddressGenerator::solana_address(&pubkey).unwrap();

        // Verify it's a valid base58 address
        assert!(AddressGenerator::validate_solana_address(&address));
    }

    #[test]
    fn test_solana_address_invalid_pubkey() {
        let invalid_pubkey = vec![0u8; 33]; // Wrong length
        assert!(AddressGenerator::solana_address(&invalid_pubkey).is_err());
    }

    // ========== Sui Address Tests ==========

    #[test]
    fn test_sui_address_format() {
        let pubkey = [0u8; 32];
        let address = AddressGenerator::sui_address(&pubkey).unwrap();

        // Sui addresses start with 0x and are 64 hex chars (32 bytes)
        assert!(address.starts_with("0x"));
        assert_eq!(address.len(), 66); // "0x" + 64 hex chars
        assert!(AddressGenerator::validate_sui_address(&address));
    }

    #[test]
    fn test_sui_address_blake2b_hash() {
        // Test the Blake2b hash calculation
        // Sui address = Blake2b-256(0x00 || pubkey)
        use blake2::{Blake2b, Digest};
        use digest::consts::U32;

        let pubkey = hex::decode("0000000000000000000000000000000000000000000000000000000000000001").unwrap();
        let address = AddressGenerator::sui_address(&pubkey).unwrap();

        // Manually compute expected address
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(&[0x00]); // Ed25519 scheme flag
        hasher.update(&pubkey);
        let expected = format!("0x{}", hex::encode(hasher.finalize()));

        assert_eq!(address, expected);
    }

    #[test]
    fn test_sui_address_invalid_pubkey() {
        let invalid_pubkey = vec![0u8; 33]; // Wrong length
        assert!(AddressGenerator::sui_address(&invalid_pubkey).is_err());
    }

    // ========== Address Validation Tests ==========

    #[test]
    fn test_validate_bitcoin_bech32() {
        assert!(AddressGenerator::validate_bitcoin_bech32("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        assert!(!AddressGenerator::validate_bitcoin_bech32("invalid"));
        assert!(!AddressGenerator::validate_bitcoin_bech32("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")); // Legacy address
    }

    #[test]
    fn test_validate_solana_address() {
        assert!(AddressGenerator::validate_solana_address("11111111111111111111111111111111"));
        assert!(!AddressGenerator::validate_solana_address("invalid"));
        assert!(!AddressGenerator::validate_solana_address("0x1234")); // Too short
    }

    #[test]
    fn test_validate_sui_address() {
        let valid = "0x0000000000000000000000000000000000000000000000000000000000000001";
        assert!(AddressGenerator::validate_sui_address(valid));

        assert!(!AddressGenerator::validate_sui_address("invalid"));
        assert!(!AddressGenerator::validate_sui_address("0x1234")); // Too short
        assert!(!AddressGenerator::validate_sui_address("0000000000000000000000000000000000000000000000000000000000000001")); // Missing 0x
    }

    // ========== Integration Tests: Full Derivation to Address ==========

    #[test]
    fn test_bitcoin_full_derivation() {
        // BIP39 test mnemonic: "abandon abandon abandon..." generates known addresses
        // Using raw seed for testing
        let seed = hex::decode(
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
        ).unwrap();

        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
        let child = master.derive_path("m/84'/0'/0'/0/0").unwrap();
        let address = AddressGenerator::generate(&child, Network::Bitcoin).unwrap();

        // Known address for "abandon abandon abandon..." mnemonic at m/84'/0'/0'/0/0
        assert_eq!(address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    }

    #[test]
    fn test_ethereum_full_derivation() {
        // Using standard test seed
        let seed = hex::decode(
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
        ).unwrap();

        let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
        let child = master.derive_path("m/44'/60'/0'/0/0").unwrap();
        let address = AddressGenerator::generate(&child, Network::Ethereum).unwrap();

        // Verify it's a valid checksummed address
        assert!(AddressGenerator::validate_ethereum_checksum(&address));
    }
}
