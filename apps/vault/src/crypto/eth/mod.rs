//! Ethereum: EIP-1559 transfers and EIP-191 personal-message signing.
//!
//! Keys come from the wallet's BIP32 secp256k1 derivation (m/44'/60'/acct'/0/0).
//! Everything that touches the key (RLP encoding, hashing, signing) is local;
//! the RPC client only supplies nonce/fees/estimates and broadcasts.

pub mod address;
pub mod eip712;
pub mod rlp;
pub mod rpc;
pub mod signer;
pub mod tx;
pub mod units;

#[cfg(test)]
mod tests;

pub use address::{parse_address, to_checksum};
pub use rpc::EthNetwork;
#[cfg(feature = "crypto-wallet-net")]
pub use rpc::EthRpcClient;
pub use signer::{EthSigner, RecoverableSig};
pub use tx::{Eip1559Tx, SignedTx, TRANSFER_GAS, sign_transaction};
pub use units::{format_wei_as_eth, format_wei_as_gwei, parse_eth_to_wei};
