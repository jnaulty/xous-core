//! Bitcoin for the wallet's native SegWit (BIP-84, P2WPKH) keys:
//! - message signing: BIP-322 simple + legacy BIP-137 (`message`)
//! - transaction building/signing: P2WPKH inputs, any standard output (`tx`)
//! - recipient parsing for every standard address type (`address`)
//! - PSBT (BIP-174 v0) review and signing for our P2WPKH inputs (`psbt`)
//! - account xpubs, public derivation and output descriptors (`xpub`)
//! - mempool.space Esplora client for UTXOs, fee rates and broadcast (`esplora`)

pub mod address;
#[cfg(feature = "crypto-wallet-net")]
pub mod esplora;
pub mod hashi;
pub mod message;
pub mod psbt;
pub mod tx;
pub mod units;
pub mod xpub;

pub use address::{BtcNetwork, parse_address};
pub use message::BtcSigner;
