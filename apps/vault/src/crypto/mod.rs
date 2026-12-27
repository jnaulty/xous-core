// Crypto wallet module for BIP39/BIP32 HD wallets
//
// This module provides hierarchical deterministic wallet functionality
// supporting Bitcoin, Ethereum, Solana, and Sui networks.
//
// Without `crypto-wallet-net` the device builds no transactions of its own
// (the browser extension builds them and the device reviews and signs), so the
// transfer builders here (BTC spend planning, the ETH transfer, the Sui
// transfer, amount parsers) are unused in that build. They stay compiled for
// the -net build and the host tests (crypto-tests enables both features), so
// check dead-code warnings with `--feature crypto-wallet-net`.
#![cfg_attr(not(feature = "crypto-wallet-net"), allow(dead_code, unused_imports))]

pub mod addresses;
pub mod bip32;
pub mod error;
mod kdf_memory;
pub mod secret;
pub mod seed_encryption;
#[cfg(test)]
pub mod test_vectors;

// New modules for signing and blockchain-specific functionality
pub mod qr;
pub mod signing;

#[cfg(feature = "crypto-wallet")]
pub mod sui;

#[cfg(feature = "crypto-wallet")]
pub mod eth;

#[cfg(feature = "crypto-wallet")]
pub mod btc;

#[cfg(feature = "crypto-wallet")]
pub mod bridge;

#[cfg(feature = "crypto-wallet")]
pub mod clear;

pub mod display;

// Re-export main types
pub use addresses::{Address, AddressGenerator, Network};
pub use bip32::{DerivationPath, ExtendedKey, KeyDerivationType, KeyType};
pub use error::{CryptoError, Result};
// Re-export QR functions
pub use qr::{generate_qr, generate_qr_ascii};
pub use seed_encryption::{EncryptedSeed, SeedEncryption};
// Re-export signing trait
pub use signing::Signer;
#[cfg(feature = "crypto-wallet")]
pub use sui::rpc::SuiNetwork;
#[cfg(feature = "crypto-wallet-net")]
pub use sui::rpc::SuiRpcClient;
// Re-export Sui types (when feature is enabled)
#[cfg(feature = "crypto-wallet")]
pub use sui::signer::SuiEd25519Signer;
#[cfg(feature = "crypto-wallet")]
pub use sui::transaction::{build_transfer_transaction, sign_transaction};

/// Supported blockchain networks
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Chain {
    Bitcoin = 0,
    Ethereum = 60,
    Solana = 501,
    Sui = 784,
}

impl Chain {
    /// Get the BIP44 coin type for this chain
    pub fn coin_type(&self) -> u32 { *self as u32 }

    /// Get the standard derivation path for this chain
    pub fn standard_path(&self, account: u32, change: u32, index: u32) -> String {
        match self {
            Chain::Bitcoin => format!("m/84'/0'/{}'/{}/{}", account, change, index),
            Chain::Ethereum => format!("m/44'/60'/{}'/{}/{}", account, change, index),
            Chain::Solana => format!("m/44'/501'/{}'/{}'", account, change),
            Chain::Sui => format!("m/44'/784'/{}'/{}'/{}'", account, change, index),
        }
    }

    /// Get the name of this chain
    pub fn name(&self) -> &'static str {
        match self {
            Chain::Bitcoin => "Bitcoin",
            Chain::Ethereum => "Ethereum",
            Chain::Solana => "Solana",
            Chain::Sui => "Sui",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_paths() {
        assert_eq!(Chain::Bitcoin.standard_path(0, 0, 0), "m/84'/0'/0'/0/0");
        assert_eq!(Chain::Ethereum.standard_path(0, 0, 0), "m/44'/60'/0'/0/0");
        assert_eq!(Chain::Solana.standard_path(0, 0, 0), "m/44'/501'/0'/0'");
        assert_eq!(Chain::Sui.standard_path(0, 0, 0), "m/44'/784'/0'/0'/0'");
    }

    #[test]
    fn test_coin_types() {
        assert_eq!(Chain::Bitcoin.coin_type(), 0);
        assert_eq!(Chain::Ethereum.coin_type(), 60);
        assert_eq!(Chain::Solana.coin_type(), 501);
        assert_eq!(Chain::Sui.coin_type(), 784);
    }
}
