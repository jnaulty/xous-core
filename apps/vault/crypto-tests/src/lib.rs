//! Standalone test crate for vault crypto modules
//!
//! This crate allows testing the BIP32/BIP39/address generation code
//! on the host without Xous dependencies.

pub mod error;
pub mod bip32;
pub mod addresses;
pub mod seed_encryption;
pub mod sui;
