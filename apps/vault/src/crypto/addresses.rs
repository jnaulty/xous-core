// Multi-chain address generation
//
// Supports Bitcoin (SegWit), Ethereum (EIP-55), Solana (base58), and Sui (Blake2b)

use crate::crypto::error::{CryptoError, Result};
use crate::crypto::bip32::{ExtendedKey, KeyDerivationType};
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
    fn bitcoin_address(public_key: &[u8]) -> Result<String> {
        // Verify it's a valid compressed secp256k1 public key
        if public_key.len() != 33 {
            return Err(CryptoError::InvalidKey);
        }

        // Get witness program: RIPEMD160(SHA256(pubkey))
        let sha_hash = Sha256::digest(public_key);
        let ripemd_hash = Ripemd160::digest(sha_hash);

        // Encode as bech32 with witness version 0
        let address = bech32::encode(
            "bc",
            ripemd_hash.to_vec().to_base32(),
            bech32::Variant::Bech32,
        ).map_err(|e| CryptoError::Other(format!("bech32 encoding failed: {:?}", e)))?;

        Ok(address)
    }

    /// Generate Ethereum EIP-55 checksum address
    fn ethereum_address(public_key: &[u8]) -> Result<String> {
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
    fn solana_address(public_key: &[u8]) -> Result<String> {
        // For Ed25519, the public key IS the address
        if public_key.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }

        Ok(bs58::encode(public_key).into_string())
    }

    /// Generate Sui Blake2b-256 address
    fn sui_address(public_key: &[u8]) -> Result<String> {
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
}
