//! Sui blockchain signing and transaction building
//!
//! This module provides Sui-specific functionality including:
//! - Ed25519 signing for Sui transactions
//! - Transaction building
//! - RPC client for interacting with Sui fullnode

pub mod signer;
pub mod rpc;
pub mod transaction;

pub use signer::SuiEd25519Signer;
pub use rpc::{SuiRpcClient, CoinObject, GetCoinsResponse, SuiNetwork};
pub use transaction::{sign_transaction, parse_address, build_transfer_transaction};
