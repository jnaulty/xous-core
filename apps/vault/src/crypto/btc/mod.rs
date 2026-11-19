//! Bitcoin: message signing (BIP-322 simple + legacy BIP-137) for the wallet's
//! native SegWit (BIP-84, P2WPKH) addresses. Transaction (PSBT) signing is
//! planned; receive addresses are generated in `crypto::addresses`.

pub mod message;

pub use message::BtcSigner;
