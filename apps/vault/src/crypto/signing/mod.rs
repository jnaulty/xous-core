//! Generic signing interface for crypto wallets
//!
//! This module provides a unified interface for signing operations
//! across different blockchain signing schemes.

use crate::crypto::error::Result;

/// Generic signer trait for signing messages and transactions
pub trait Signer {
    /// Sign a message and return the signature
    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>>;

    /// Get the public key associated with this signer
    fn public_key(&self) -> Result<Vec<u8>>;

    /// Get the address derived from this signer's public key
    fn address(&self) -> Result<String>;
}
