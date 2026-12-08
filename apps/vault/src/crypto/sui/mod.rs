//! Sui blockchain signing and transaction building
//!
//! This module provides Sui-specific functionality including:
//! - Ed25519 signing for Sui transactions
//! - Transaction building
//! - RPC client for interacting with Sui fullnode

pub mod mldsa;
pub mod rpc;
pub mod signer;
pub mod transaction;

pub use rpc::{CoinObject, GetCoinsResponse, SuiNetwork, SuiRpcClient};
pub use signer::SuiEd25519Signer;
pub use transaction::{build_transfer_transaction, parse_address, sign_transaction};
