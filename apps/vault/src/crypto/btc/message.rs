//! Bitcoin message signing for native SegWit (P2WPKH, `bc1q...`) addresses.
//!
//! Two formats, because verifiers differ:
//! - **BIP-322 "simple"** (recommended; the current standard, required for
//!   anything newer than P2WPKH). Signs a virtual "to_sign" transaction that
//!   spends a virtual "to_spend" output committing to the message, and returns
//!   the base64 witness stack.
//!   https://github.com/bitcoin/bips/blob/master/bip-0322.mediawiki
//! - **Legacy / BIP-137** "Bitcoin Signed Message": a 65-byte compact
//!   recoverable signature whose header byte encodes the address type
//!   (39..=42 for P2WPKH). Verified by Electrum, Trezor-style tools.
//!   https://github.com/bitcoin/bips/blob/master/bip-0137.mediawiki

use base64ct::{Base64, Encoding};
use k256::ecdsa::{RecoveryId, Signature, SigningKey};
use sha2::{Digest, Sha256};

use crate::crypto::bip32::{ExtendedKey, KeyDerivationType};
use crate::crypto::error::{CryptoError, Result};

pub fn sha256d(data: &[u8]) -> [u8; 32] { Sha256::digest(Sha256::digest(data)).into() }

fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    let mut out = [0u8; 20];
    out.copy_from_slice(&Ripemd160::digest(Sha256::digest(data)));
    out
}

/// Bitcoin CompactSize ("varint").
pub fn write_compact_size(n: u64, out: &mut Vec<u8>) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

pub(crate) fn write_var_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    write_compact_size(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

/// A P2WPKH signer for one derived key (e.g. m/84'/0'/0'/0/0).
pub struct BtcSigner {
    key: SigningKey,
    pubkey: [u8; 33],
    pubkey_hash: [u8; 20],
}

impl BtcSigner {
    pub fn new(key: &ExtendedKey) -> Result<Self> {
        if key.derivation_type != KeyDerivationType::Secp256k1 {
            return Err(CryptoError::InvalidKey);
        }
        let private = key.key.private_key().ok_or(CryptoError::InvalidKey)?;
        let signing_key = SigningKey::from_bytes(&(*private).into()).map_err(|_| CryptoError::InvalidKey)?;
        let point = signing_key.verifying_key().to_encoded_point(true);
        let mut pubkey = [0u8; 33];
        pubkey.copy_from_slice(point.as_bytes());
        let pubkey_hash = hash160(&pubkey);
        Ok(Self { key: signing_key, pubkey, pubkey_hash })
    }

    pub fn public_key(&self) -> [u8; 33] { self.pubkey }

    /// scriptPubKey of the P2WPKH address: OP_0 PUSH20 <hash160(pubkey)>.
    pub fn script_pubkey(&self) -> Vec<u8> {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(&self.pubkey_hash);
        s
    }

    pub fn pubkey_hash(&self) -> [u8; 20] { self.pubkey_hash }

    /// Mainnet bech32 `bc1q...` address.
    pub fn address(&self) -> Result<String> { self.address_for(super::BtcNetwork::Mainnet) }

    /// P2WPKH address on `network` (`bc1q...` / `tb1q...`).
    pub fn address_for(&self, network: super::BtcNetwork) -> Result<String> {
        super::address::encode_segwit(network, 0, &self.pubkey_hash)
    }

    /// Low-S recoverable ECDSA over a 32-byte digest.
    pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> Result<(Signature, RecoveryId)> {
        let (sig, recid) = self
            .key
            .sign_prehash_recoverable(digest)
            .map_err(|e| CryptoError::SigningError(format!("ECDSA signing failed: {:?}", e)))?;
        Ok(match sig.normalize_s() {
            Some(n) => (n, RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced())),
            None => (sig, recid),
        })
    }

    /// Legacy BIP-137 signature (base64 of header || r || s), P2WPKH header 39..=42.
    pub fn sign_message_legacy(&self, message: &[u8]) -> Result<String> {
        let (sig, recid) = self.sign_digest(&legacy_message_digest(message))?;
        let mut out = [0u8; 65];
        out[0] = 39 + recid.to_byte();
        out[1..].copy_from_slice(&sig.to_bytes());
        Ok(Base64::encode_string(&out))
    }

    /// BIP-322 "simple" signature: base64 of the to_sign witness stack.
    pub fn sign_message_bip322(&self, message: &[u8]) -> Result<String> {
        let to_spend_txid = sha256d(&to_spend_tx(&bip322_message_hash(message), &self.script_pubkey()));
        let sighash = bip322_to_sign_sighash(&to_spend_txid, &self.pubkey_hash);
        let (sig, _) = self.sign_digest(&sighash)?;
        let mut der_sig = sig.to_der().as_bytes().to_vec();
        der_sig.push(0x01); // SIGHASH_ALL

        // Witness stack: [signature, pubkey]
        let mut witness = Vec::new();
        write_compact_size(2, &mut witness);
        write_var_bytes(&der_sig, &mut witness);
        write_var_bytes(&self.pubkey, &mut witness);
        Ok(Base64::encode_string(&witness))
    }
}

/// Legacy signed-message digest: sha256d(varstr("Bitcoin Signed Message:\n") || varstr(message)).
pub fn legacy_message_digest(message: &[u8]) -> [u8; 32] {
    let mut data = Vec::new();
    write_var_bytes(b"Bitcoin Signed Message:\n", &mut data);
    write_var_bytes(message, &mut data);
    sha256d(&data)
}

/// BIP-340-style tagged hash with tag "BIP0322-signed-message".
pub fn bip322_message_hash(message: &[u8]) -> [u8; 32] {
    let tag = Sha256::digest(b"BIP0322-signed-message");
    let mut h = Sha256::new();
    h.update(tag);
    h.update(tag);
    h.update(message);
    h.finalize().into()
}

/// Legacy (non-witness) serialization of the BIP-322 virtual `to_spend` tx.
fn to_spend_tx(message_hash: &[u8; 32], script_pubkey: &[u8]) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&0u32.to_le_bytes()); // version 0
    write_compact_size(1, &mut tx); // 1 input
    tx.extend_from_slice(&[0u8; 32]); // prevout txid = 0
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // prevout index
    let mut script_sig = vec![0x00, 0x20]; // OP_0 PUSH32
    script_sig.extend_from_slice(message_hash);
    write_var_bytes(&script_sig, &mut tx);
    tx.extend_from_slice(&0u32.to_le_bytes()); // sequence 0
    write_compact_size(1, &mut tx); // 1 output
    tx.extend_from_slice(&0u64.to_le_bytes()); // value 0
    write_var_bytes(script_pubkey, &mut tx);
    tx.extend_from_slice(&0u32.to_le_bytes()); // locktime 0
    tx
}

/// BIP-143 SIGHASH_ALL digest for input 0 of the virtual `to_sign` tx, which
/// spends to_spend:0 (value 0) and has one OP_RETURN output of value 0.
fn bip322_to_sign_sighash(to_spend_txid: &[u8; 32], pubkey_hash: &[u8; 20]) -> [u8; 32] {
    let mut outpoint = Vec::with_capacity(36);
    outpoint.extend_from_slice(to_spend_txid);
    outpoint.extend_from_slice(&0u32.to_le_bytes());
    let sequence = 0u32.to_le_bytes();
    let mut output = Vec::new();
    output.extend_from_slice(&0u64.to_le_bytes());
    write_var_bytes(&[0x6a], &mut output); // OP_RETURN

    // scriptCode for P2WPKH = P2PKH script of the key hash.
    let mut script_code = vec![0x76, 0xa9, 0x14];
    script_code.extend_from_slice(pubkey_hash);
    script_code.extend_from_slice(&[0x88, 0xac]);

    let mut preimage = Vec::new();
    preimage.extend_from_slice(&0u32.to_le_bytes()); // version 0
    preimage.extend_from_slice(&sha256d(&outpoint)); // hashPrevouts
    preimage.extend_from_slice(&sha256d(&sequence)); // hashSequence
    preimage.extend_from_slice(&outpoint);
    write_var_bytes(&script_code, &mut preimage);
    preimage.extend_from_slice(&0u64.to_le_bytes()); // amount 0
    preimage.extend_from_slice(&sequence);
    preimage.extend_from_slice(&sha256d(&output)); // hashOutputs
    preimage.extend_from_slice(&0u32.to_le_bytes()); // locktime 0
    preimage.extend_from_slice(&1u32.to_le_bytes()); // SIGHASH_ALL
    sha256d(&preimage)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Message-hash vectors from BIP-322.
    #[test]
    fn test_bip322_message_hash_vectors() {
        assert_eq!(
            hex::encode(bip322_message_hash(b"")),
            "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1"
        );
        // "Hello World" is covered via the to_spend txid vector below and the
        // bip322-crate cross-check in crypto-tests/tests/btc_bip322.rs.
    }

    // to_spend txid vectors from BIP-322 for address bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l.
    #[test]
    fn test_bip322_to_spend_txid_vectors() {
        let mut spk = vec![0x00, 0x14];
        spk.extend_from_slice(&hex::decode("2b05d564e6a7a33c087f16e0f730d1440123799d").unwrap());
        let mut txid = sha256d(&to_spend_tx(&bip322_message_hash(b""), &spk));
        txid.reverse(); // displayed big-endian
        assert_eq!(hex::encode(txid), "c5680aa69bb8d860bf82d4e9cd3504b55dde018de765a91bb566283c545a99a7");
        let mut txid = sha256d(&to_spend_tx(&bip322_message_hash(b"Hello World"), &spk));
        txid.reverse();
        assert_eq!(hex::encode(txid), "b79d196740ad5217771c1098fc4a4b51e0535c32236c71f1ea4d61a2d603352b");
    }

    #[test]
    fn test_compact_size() {
        let enc = |n| {
            let mut v = Vec::new();
            write_compact_size(n, &mut v);
            v
        };
        assert_eq!(enc(0), vec![0]);
        assert_eq!(enc(252), vec![252]);
        assert_eq!(enc(253), vec![0xfd, 253, 0]);
        assert_eq!(enc(0x1_0000), vec![0xfe, 0, 0, 1, 0]);
    }
}
