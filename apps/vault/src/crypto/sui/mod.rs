//! Sui blockchain signing and transaction building
//!
//! This module provides Sui-specific functionality including:
//! - Ed25519 signing for Sui transactions
//! - Transaction building
//! - RPC client for interacting with Sui fullnode

pub mod signer;
pub mod rpc;
pub mod transaction;

pub use signer::SuiSigner;
pub use rpc::SuiRpcClient;
pub use transaction::{SuiTransaction, sign_transaction, create_transfer_transaction};
