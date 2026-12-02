//! Ethereum secp256k1 signer: recoverable ECDSA over keccak256 digests.

use crate::crypto::bip32::{ExtendedKey, KeyDerivationType};
use crate::crypto::error::{CryptoError, Result};
use k256::ecdsa::{RecoveryId, Signature, SigningKey};
use sha3::{Digest, Keccak256};

use super::address::{address_from_public_key, to_checksum};

/// A recoverable signature: (r, s, y_parity). `s` is always low-S (EIP-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoverableSig {
    pub r: [u8; 32],
    pub s: [u8; 32],
    /// 0 or 1 (the recovery id's y-parity bit).
    pub y_parity: u8,
}

impl RecoverableSig {
    /// 65-byte `r || s || v` with legacy `v = 27 + y_parity`, as returned by
    /// `personal_sign` / `eth_sign` and expected by `ecrecover`-style verifiers.
    pub fn to_rsv_bytes(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[..32].copy_from_slice(&self.r);
        out[32..64].copy_from_slice(&self.s);
        out[64] = 27 + self.y_parity;
        out
    }
}

pub struct EthSigner {
    key: SigningKey,
    address: [u8; 20],
}

impl EthSigner {
    /// Build from a BIP32 secp256k1 key (e.g. derived at m/44'/60'/0'/0/0).
    pub fn new(key: &ExtendedKey) -> Result<Self> {
        if key.derivation_type != KeyDerivationType::Secp256k1 {
            return Err(CryptoError::InvalidKey);
        }
        let private = key.key.private_key().ok_or(CryptoError::InvalidKey)?;
        let signing_key = SigningKey::from_bytes(&(*private).into()).map_err(|_| CryptoError::InvalidKey)?;
        let public: k256::PublicKey = signing_key.verifying_key().into();
        let address = address_from_public_key(&public);
        Ok(Self { key: signing_key, address })
    }

    pub fn address(&self) -> [u8; 20] { self.address }

    pub fn address_checksum(&self) -> String { to_checksum(&self.address) }

    /// 33-byte SEC1 compressed public key.
    pub fn public_key_compressed(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out.copy_from_slice(self.key.verifying_key().to_encoded_point(true).as_bytes());
        out
    }

    /// Sign a 32-byte digest, returning a low-S recoverable signature.
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<RecoverableSig> {
        let (sig, recid): (Signature, RecoveryId) = self
            .key
            .sign_prehash_recoverable(digest)
            .map_err(|e| CryptoError::SigningError(format!("ECDSA signing failed: {:?}", e)))?;
        // Enforce low-S (EIP-2). If normalization flips s, the recovery parity flips too.
        let (sig, recid) = match sig.normalize_s() {
            Some(normalized) => (normalized, RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced())),
            None => (sig, recid),
        };
        let (r, s) = sig.split_bytes();
        let mut out = RecoverableSig { r: [0u8; 32], s: [0u8; 32], y_parity: recid.is_y_odd() as u8 };
        out.r.copy_from_slice(&r);
        out.s.copy_from_slice(&s);
        Ok(out)
    }

    /// EIP-191 `personal_sign`: sign keccak256("\x19Ethereum Signed Message:\n" + len + message).
    /// Returns the 65-byte r||s||v signature (v = 27/28). This is what dapps and
    /// "prove you own this address" checks verify; the prefix makes it impossible
    /// for a signed message to double as a transaction.
    pub fn sign_personal_message(&self, message: &[u8]) -> Result<[u8; 65]> {
        Ok(self.sign_digest(&personal_message_digest(message))?.to_rsv_bytes())
    }
}

/// EIP-191 version 0x45 digest of a personal message.
pub fn personal_message_digest(message: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"\x19Ethereum Signed Message:\n");
    hasher.update(message.len().to_string().as_bytes());
    hasher.update(message);
    hasher.finalize().into()
}
