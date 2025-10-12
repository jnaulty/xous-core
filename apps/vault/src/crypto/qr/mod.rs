//! QR code generation for wallet addresses and signed transactions
//!
//! This module provides QR code generation functionality for:
//! - Displaying wallet addresses
//! - Displaying signed transactions for external broadcast
//! - Displaying signed messages

use crate::crypto::error::{CryptoError, Result};

#[cfg(feature = "crypto-wallet")]
use qrcode::QrCode;

/// Generate a QR code as a 2D boolean array
/// Returns (data, width) where data is row-major boolean array
#[cfg(feature = "crypto-wallet")]
pub fn generate_qr(data: &str) -> Result<(Vec<bool>, usize)> {
    let code = QrCode::new(data.as_bytes())
        .map_err(|e| CryptoError::Qr(format!("Failed to generate QR code: {:?}", e)))?;

    let matrix = code.to_colors();
    let width = code.width();

    // Convert to boolean array (true = black/dark module)
    let bits: Vec<bool> = matrix.iter()
        .map(|color| matches!(color, qrcode::Color::Dark))
        .collect();

    Ok((bits, width))
}

/// Generate a QR code as ASCII art for display
#[cfg(feature = "crypto-wallet")]
pub fn generate_qr_ascii(data: &str) -> Result<String> {
    let code = QrCode::new(data.as_bytes())
        .map_err(|e| CryptoError::Qr(format!("Failed to generate QR code: {:?}", e)))?;

    Ok(code.render::<char>()
        .quiet_zone(false)
        .module_dimensions(2, 1)
        .build())
}

#[cfg(not(feature = "crypto-wallet"))]
pub fn generate_qr(_data: &str) -> Result<(Vec<bool>, usize)> {
    Err(CryptoError::NotSupported("QR code generation not enabled".into()))
}

#[cfg(not(feature = "crypto-wallet"))]
pub fn generate_qr_ascii(_data: &str) -> Result<String> {
    Err(CryptoError::NotSupported("QR code generation not enabled".into()))
}
