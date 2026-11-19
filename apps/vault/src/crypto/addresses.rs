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

        // SegWit (BIP173) data part = [witness version] || base32(witness program).
        // The version is its own 5-bit group and must come first; omitting it
        // yields an invalid "bc1c..." string instead of "bc1q...".
        let mut data = Vec::with_capacity(33);
        data.push(bech32::u5::try_from_u8(0).expect("0 is a valid u5"));
        data.extend(ripemd_hash.to_vec().to_base32());

        // Witness v0 uses the original bech32 checksum (bech32m is for v1+).
        let address = bech32::encode("bc", data, bech32::Variant::Bech32)
            .map_err(|e| CryptoError::Other(format!("bech32 encoding failed: {:?}", e)))?;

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

    // ===== Reference vectors: mnemonic "abandon x11 about", empty passphrase =====

    fn abandon_seed() -> [u8; 64] {
        bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap()
        .to_seed("")
    }

    fn address_at(network: Network, path: &str) -> String {
        let master = ExtendedKey::from_seed(&abandon_seed(), network.derivation_type()).unwrap();
        AddressGenerator::generate(&master.derive_path(path).unwrap(), network).unwrap()
    }

    /// BIP84 test vector (m/84'/0'/0'/0/0 and /0/1). Regression for the missing
    /// witness-version byte, which produced invalid "bc1c..." addresses.
    #[test]
    fn test_bitcoin_bip84_vectors() {
        assert_eq!(
            address_at(Network::Bitcoin, "m/84'/0'/0'/0/0"),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        assert_eq!(
            address_at(Network::Bitcoin, "m/84'/0'/0'/0/1"),
            "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"
        );
        // Change address (m/84'/0'/0'/1/0)
        assert_eq!(
            address_at(Network::Bitcoin, "m/84'/0'/0'/1/0"),
            "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"
        );
    }

    /// The generated address must decode as a valid witness-v0 P2WPKH program.
    #[test]
    fn test_bitcoin_address_decodes_as_v0_p2wpkh() {
        let addr = address_at(Network::Bitcoin, "m/84'/0'/0'/0/0");
        let (hrp, data, variant) = bech32::decode(&addr).unwrap();
        assert_eq!(hrp, "bc");
        assert_eq!(variant, bech32::Variant::Bech32);
        assert_eq!(data[0].to_u8(), 0, "witness version must be 0");
        let program: Vec<u8> = bech32::FromBase32::from_base32(&data[1..]).unwrap();
        assert_eq!(program.len(), 20, "P2WPKH program is 20 bytes");
    }

    #[test]
    fn test_ethereum_vector() {
        assert_eq!(
            address_at(Network::Ethereum, "m/44'/60'/0'/0/0"),
            "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
        );
    }

    #[cfg(feature = "crypto-wallet")]
    #[test]
    fn test_solana_vector() {
        assert_eq!(
            address_at(Network::Solana, "m/44'/501'/0'/0'"),
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
    }
}
