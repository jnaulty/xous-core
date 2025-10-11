// Error types for crypto wallet operations

use core::fmt;

/// Result type for crypto operations
pub type Result<T> = core::result::Result<T, CryptoError>;

/// Errors that can occur in crypto wallet operations
#[derive(Debug, Clone)]
pub enum CryptoError {
    /// Invalid mnemonic phrase
    InvalidMnemonic,

    /// Invalid derivation path format
    InvalidPath(String),

    /// Invalid key or seed data
    InvalidKey,

    /// Encryption/decryption failed
    EncryptionError,

    /// Decryption failed (wrong password or corrupted data)
    DecryptionError,

    /// Invalid network specified
    InvalidNetwork,

    /// Invalid address format
    InvalidAddress,

    /// Key derivation failed
    DerivationFailed(String),

    /// BIP39 error
    Bip39Error(String),

    /// Serialization error
    SerializationError,

    /// Unsupported operation
    Unsupported(String),

    /// Generic error with message
    Other(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::InvalidMnemonic => write!(f, "Invalid mnemonic phrase"),
            CryptoError::InvalidPath(path) => write!(f, "Invalid derivation path: {}", path),
            CryptoError::InvalidKey => write!(f, "Invalid key data"),
            CryptoError::EncryptionError => write!(f, "Encryption failed"),
            CryptoError::DecryptionError => write!(f, "Decryption failed (wrong password or corrupted data)"),
            CryptoError::InvalidNetwork => write!(f, "Invalid network specified"),
            CryptoError::InvalidAddress => write!(f, "Invalid address format"),
            CryptoError::DerivationFailed(msg) => write!(f, "Key derivation failed: {}", msg),
            CryptoError::Bip39Error(msg) => write!(f, "BIP39 error: {}", msg),
            CryptoError::SerializationError => write!(f, "Serialization error"),
            CryptoError::Unsupported(msg) => write!(f, "Unsupported: {}", msg),
            CryptoError::Other(msg) => write!(f, "{}", msg),
        }
    }
}

impl From<bip39::Error> for CryptoError {
    fn from(e: bip39::Error) -> Self {
        CryptoError::Bip39Error(format!("{:?}", e))
    }
}

impl From<k256::elliptic_curve::Error> for CryptoError {
    fn from(e: k256::elliptic_curve::Error) -> Self {
        CryptoError::Other(format!("k256 error: {:?}", e))
    }
}

impl From<k256::ecdsa::Error> for CryptoError {
    fn from(e: k256::ecdsa::Error) -> Self {
        CryptoError::Other(format!("k256 ecdsa error: {:?}", e))
    }
}

#[cfg(feature = "ed25519")]
impl From<ed25519_compact::Error> for CryptoError {
    fn from(e: ed25519_compact::Error) -> Self {
        CryptoError::Other(format!("ed25519 error: {:?}", e))
    }
}
