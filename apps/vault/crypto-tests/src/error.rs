//! Crypto error types

use std::fmt;

#[derive(Debug)]
pub enum CryptoError {
    InvalidKey,
    InvalidPath(String),
    DerivationFailed(String),
    EncryptionFailed(String),
    DecryptionFailed(String),
    SuiError(String),
    RpcError(String),
    Other(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::InvalidKey => write!(f, "Invalid key"),
            CryptoError::InvalidPath(s) => write!(f, "Invalid path: {}", s),
            CryptoError::DerivationFailed(s) => write!(f, "Derivation failed: {}", s),
            CryptoError::EncryptionFailed(s) => write!(f, "Encryption failed: {}", s),
            CryptoError::DecryptionFailed(s) => write!(f, "Decryption failed: {}", s),
            CryptoError::SuiError(s) => write!(f, "Sui error: {}", s),
            CryptoError::RpcError(s) => write!(f, "RPC error: {}", s),
            CryptoError::Other(s) => write!(f, "{}", s),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<k256::elliptic_curve::Error> for CryptoError {
    fn from(_: k256::elliptic_curve::Error) -> Self {
        CryptoError::InvalidKey
    }
}

pub type Result<T> = std::result::Result<T, CryptoError>;
