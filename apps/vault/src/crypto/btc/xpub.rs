//! BIP-32 extended public keys for the wallet's BIP-84 accounts: serialization
//! (xpub on mainnet, tpub on test networks), non-hardened public derivation
//! (receive `/0/i` and change `/1/i` addresses without the seed), and
//! BIP-380 output descriptors with their checksum, so a watch-only wallet
//! (Sparrow, Bitcoin Core, the extension) can follow every address.

use std::convert::TryInto;

use hmac::{Hmac, Mac};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, PublicKey, SecretKey};
use sha2::Sha512;

use super::address::BtcNetwork;
use super::message::sha256d;
use crate::crypto::ExtendedKey;
use crate::crypto::error::{CryptoError, Result};

/// Version bytes (BIP-32): mainnet "xpub", every test network "tpub".
pub const VERSION_XPUB: [u8; 4] = [0x04, 0x88, 0xB2, 0x1E];
pub const VERSION_TPUB: [u8; 4] = [0x04, 0x35, 0x87, 0xCF];

/// Highest address index we derive or accept from a PSBT.
pub const MAX_INDEX: u32 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xpub {
    pub depth: u8,
    pub parent_fingerprint: [u8; 4],
    pub child_number: u32,
    pub chain_code: [u8; 32],
    /// Compressed secp256k1 public key.
    pub public_key: [u8; 33],
}

pub fn version_for(network: BtcNetwork) -> [u8; 4] {
    if network == BtcNetwork::Mainnet { VERSION_XPUB } else { VERSION_TPUB }
}

fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    use sha2::{Digest, Sha256};
    Ripemd160::digest(Sha256::digest(data)).into()
}

impl Xpub {
    /// The public half of a (private) secp256k1 extended key.
    pub fn from_private(k: &ExtendedKey) -> Result<Self> {
        let pk: [u8; 33] = k.public_key()?.as_slice().try_into().map_err(|_| CryptoError::InvalidKey)?;
        Ok(Xpub {
            depth: k.depth,
            parent_fingerprint: k.parent_fingerprint,
            child_number: k.child_number,
            chain_code: k.chain_code,
            public_key: pk,
        })
    }

    /// Fingerprint of this key (first 4 bytes of hash160 of its public key).
    pub fn fingerprint(&self) -> [u8; 4] {
        let h = hash160(&self.public_key);
        [h[0], h[1], h[2], h[3]]
    }

    pub fn encode(&self, version: [u8; 4]) -> String {
        let mut v = Vec::with_capacity(82);
        v.extend_from_slice(&version);
        v.push(self.depth);
        v.extend_from_slice(&self.parent_fingerprint);
        v.extend_from_slice(&self.child_number.to_be_bytes());
        v.extend_from_slice(&self.chain_code);
        v.extend_from_slice(&self.public_key);
        let c = sha256d(&v);
        v.extend_from_slice(&c[..4]);
        bs58::encode(v).into_string()
    }

    pub fn encode_for(&self, network: BtcNetwork) -> String { self.encode(version_for(network)) }

    /// Parse a base58check xpub/tpub; returns the version bytes too.
    pub fn decode(s: &str) -> Result<([u8; 4], Self)> {
        let raw = bs58::decode(s.trim()).into_vec().map_err(|_| CryptoError::InvalidKey)?;
        if raw.len() != 82 || sha256d(&raw[..78])[..4] != raw[78..] {
            return Err(CryptoError::InvalidKey);
        }
        let version: [u8; 4] = raw[0..4].try_into().unwrap();
        if version != VERSION_XPUB && version != VERSION_TPUB {
            return Err(CryptoError::InvalidKey);
        }
        let public_key: [u8; 33] = raw[45..78].try_into().unwrap();
        PublicKey::from_sec1_bytes(&public_key).map_err(|_| CryptoError::InvalidKey)?;
        Ok((
            version,
            Xpub {
                depth: raw[4],
                parent_fingerprint: raw[5..9].try_into().unwrap(),
                child_number: u32::from_be_bytes(raw[9..13].try_into().unwrap()),
                chain_code: raw[13..45].try_into().unwrap(),
                public_key,
            },
        ))
    }

    /// Non-hardened child (CKDpub).
    pub fn derive_child(&self, index: u32) -> Result<Self> {
        if index >= 0x8000_0000 {
            return Err(CryptoError::DerivationFailed("hardened child of a public key".into()));
        }
        let parent = PublicKey::from_sec1_bytes(&self.public_key).map_err(|_| CryptoError::InvalidKey)?;
        let mut cur = index;
        for _ in 0..4 {
            let mut mac =
                Hmac::<Sha512>::new_from_slice(&self.chain_code).map_err(|_| CryptoError::InvalidKey)?;
            mac.update(&self.public_key);
            mac.update(&cur.to_be_bytes());
            let r = mac.finalize().into_bytes();
            let il: [u8; 32] = r[..32].try_into().unwrap();
            let tweak = match SecretKey::from_bytes(&il.into()) {
                Ok(t) => t,
                Err(_) => {
                    cur = cur.checked_add(1).ok_or(CryptoError::InvalidKey)?;
                    continue;
                }
            };
            let point = ProjectivePoint::GENERATOR * *tweak.to_nonzero_scalar() + parent.to_projective();
            let child = match PublicKey::from_affine(point.to_affine()) {
                Ok(p) => p,
                Err(_) => {
                    cur = cur.checked_add(1).ok_or(CryptoError::InvalidKey)?;
                    continue;
                }
            };
            let pk: [u8; 33] = child.to_encoded_point(true).as_bytes().try_into().unwrap();
            return Ok(Xpub {
                depth: self.depth.checked_add(1).ok_or(CryptoError::InvalidKey)?,
                parent_fingerprint: self.fingerprint(),
                child_number: cur,
                chain_code: r[32..].try_into().unwrap(),
                public_key: pk,
            });
        }
        Err(CryptoError::DerivationFailed("no valid child key".into()))
    }

    /// Public key of `/chain/index` below this (account) key.
    pub fn derive_address_key(&self, chain: u32, index: u32) -> Result<[u8; 33]> {
        if chain > 1 || index >= MAX_INDEX {
            return Err(CryptoError::InvalidPath(format!("{}/{}", chain, index)));
        }
        Ok(self.derive_child(chain)?.derive_child(index)?.public_key)
    }

    /// hash160 of `/chain/index`'s public key (the P2WPKH program).
    pub fn derive_pubkey_hash(&self, chain: u32, index: u32) -> Result<[u8; 20]> {
        Ok(hash160(&self.derive_address_key(chain, index)?))
    }
}

/// BIP-84 account path, "m/84'/c'/a'".
pub fn account_path(network: BtcNetwork, account: u32) -> String {
    format!("m/84'/{}'/{}'", network.coin_type(), account)
}

/// Full path of an address below the account.
pub fn address_path(network: BtcNetwork, account: u32, chain: u32, index: u32) -> String {
    format!("{}/{}/{}", account_path(network, account), chain, index)
}

/// BIP-44 gap limit: a recovering wallet stops scanning a chain after this
/// many unused addresses in a row.
pub const GAP_LIMIT: u32 = 20;

/// Where a verified `show_address` may move the device's own Receive index.
///
/// - `current`: the receive index the device's Receive screen shows now.
/// - `own`: the index the user reached with Receive's own "Next address" (each press means "the address
///   before was paid"), so every index below it is used or was skipped by the user; 0 on a fresh wallet.
/// - `requested`: the receive index the computer just had verified.
///
/// The computer shows its next unused address, which can be ahead of the
/// device's because it handed out addresses of its own; moving up to it keeps
/// Receive from reusing them. But the device cannot see which addresses were
/// paid, so a computer could ask to verify ever higher unused addresses and,
/// if each step were measured from `current`, walk the index forward one gap
/// per approval: a later payment to Receive would then sit past a run of 20+
/// unused addresses, and a gap-limit-20 recovery would miss it.
///
/// So the step is measured from `own`, which only the user moves: at most
/// `GAP_LIMIT - 1` addresses (`own..requested`) can be unused before the new
/// index, and a payment there is still found by a gap-limit scan. Syncs never
/// move `own`, so repeated approvals cannot walk past it. Forward only.
/// Returns the new index, or None to leave it as it is.
pub fn receive_index_sync(current: u32, own: u32, requested: u32) -> Option<u32> {
    (requested > current && requested < own.saturating_add(GAP_LIMIT) && requested < MAX_INDEX)
        .then_some(requested)
}

/// `wpkh([fp/84h/c'h/ah]xpub/chain/*)#checksum` (BIP-380/382/389-free form).
pub fn descriptor(master_fp: [u8; 4], network: BtcNetwork, account: u32, xpub: &Xpub, chain: u32) -> String {
    let body = format!(
        "wpkh([{}/84h/{}h/{}h]{}/{}/*)",
        hex::encode(master_fp),
        network.coin_type(),
        account,
        xpub.encode_for(network),
        chain
    );
    let c = descriptor_checksum(&body).expect("descriptor uses only checksum characters");
    format!("{}#{}", body, c)
}

/// BIP-380 descriptor checksum (8 characters), None if `desc` has a
/// character outside the descriptor character set.
pub fn descriptor_checksum(desc: &str) -> Option<String> {
    const INPUT: &str =
        "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
    const CHECK: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    fn polymod(c: u64, val: u64) -> u64 {
        let c0 = c >> 35;
        let mut c = ((c & 0x7_ffff_ffff) << 5) ^ val;
        if c0 & 1 != 0 {
            c ^= 0xf5dee51989;
        }
        if c0 & 2 != 0 {
            c ^= 0xa9fdca3312;
        }
        if c0 & 4 != 0 {
            c ^= 0x1bab10e32d;
        }
        if c0 & 8 != 0 {
            c ^= 0x3706b1677a;
        }
        if c0 & 16 != 0 {
            c ^= 0x644d626ffd;
        }
        c
    }
    let (mut c, mut cls, mut clscount) = (1u64, 0u64, 0);
    for ch in desc.chars() {
        let pos = INPUT.find(ch)? as u64;
        c = polymod(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        clscount += 1;
        if clscount == 3 {
            c = polymod(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = polymod(c, cls);
    }
    for _ in 0..8 {
        c = polymod(c, 0);
    }
    c ^= 1;
    Some((0..8).map(|j| CHECK[((c >> (5 * (7 - j))) & 31) as usize] as char).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_known_vector() {
        // BIP-380 example (also Bitcoin Core's descriptor_tests).
        assert_eq!(descriptor_checksum("raw(deadbeef)").as_deref(), Some("89f8spxm"));
        assert!(descriptor_checksum("wpkh(é)").is_none());
    }
}
