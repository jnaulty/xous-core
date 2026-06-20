//! Sui blockchain support module
//!
//! Provides Ed25519 signing, transaction building, and RPC client for Sui.

pub mod rpc;

// Re-export commonly used types
pub use rpc::{SuiNetwork, CoinObject, GetCoinsResponse};
