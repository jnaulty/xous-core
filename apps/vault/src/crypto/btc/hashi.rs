//! Hashi (hBTC) deposit addresses, derived on the device so the computer
//! cannot substitute its own address. See docs/hashi-deposit.md.
//!
//! Mirrors MystenLabs/hashi `hashi-types/src/bitcoin/taproot.rs`
//! (`compute_taproot_descriptor`) and fastcrypto-threshold
//! `threshold_schnorr/key_derivation.rs` (`derive_verifying_key`):
//!
//! - child key `h = vk + t·G`, `t = HKDF-SHA3-256(ikm = x(vk) ‖ sui_address, salt = "", info = "", L = 64)`
//!   read big-endian and reduced mod n; `h` is used x-only (BIP-340).
//! - address `tr(NUMS, {multi_a(2, guardian, h), and_v(v:older(60 days), pk(h))})`, both leaves at depth 1,
//!   NUMS = BIP-341's unspendable internal key.
//!
//! The MPC key `vk` arrives in arkworks' compressed form (33 bytes: x
//! little-endian, then a flag byte 0x00 / 0x80 meaning y ≤ / > (p-1)/2), as
//! stored on chain in Hashi's committee set. Checked against Hashi's own
//! `deposit-address-vectors.json` (crypto-tests).

use std::convert::TryInto;

use hmac::{Hmac, Mac};
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::bigint::U512;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};

use super::address::{BtcNetwork, encode_segwit};
use crate::crypto::error::{CryptoError, Result};

/// BIP-341 "nothing up my sleeve" internal key (x-only).
pub const NUMS: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e, 0x07,
    0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// Hashi's MPC-only recovery delay: 60 days, as a BIP-68 time-based relative
/// lock (512 s units, type flag bit 22): 5_184_000 / 512 = 10125.
pub const RECOVERY_SEQUENCE: u32 = (1 << 22) | (60 * 24 * 60 * 60 / 512);

/// (p - 1) / 2 for secp256k1's field, big-endian.
const HALF_P: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xfe, 0x17,
];

/// Bitcoin networks Hashi runs on, as stored in a pack entry. Hashi's testnet
/// pairs Sui testnet with Bitcoin Signet; Regtest is for local testing.
pub fn network_code(n: BtcNetwork) -> Option<u8> {
    match n {
        BtcNetwork::Mainnet => Some(0),
        BtcNetwork::Signet => Some(1),
        BtcNetwork::Regtest => Some(2),
        BtcNetwork::Testnet4 => None,
    }
}

fn bad(what: &str) -> CryptoError { CryptoError::Other(format!("hashi: {}", what)) }

fn lift_x(x: &[u8; 32]) -> Result<AffinePoint> {
    let mut sec1 = [0u8; 33];
    sec1[0] = 0x02;
    sec1[1..].copy_from_slice(x);
    let ep = EncodedPoint::from_bytes(sec1).map_err(|_| bad("bad point"))?;
    Option::from(AffinePoint::from_encoded_point(&ep)).ok_or_else(|| bad("x not on curve"))
}

/// Parse the on-chain MPC public key (arkworks compressed, 33 bytes).
pub fn decode_mpc_key(b: &[u8]) -> Result<ProjectivePoint> {
    if b.len() != 33 || !(b[32] == 0x00 || b[32] == 0x80) {
        return Err(bad("MPC key must be 33 bytes, flag 0x00 or 0x80"));
    }
    let mut x = [0u8; 32];
    for (i, v) in b[..32].iter().enumerate() {
        x[31 - i] = *v;
    }
    let p = lift_x(&x)?; // even y
    let enc = p.to_encoded_point(false);
    let y: [u8; 32] = enc.y().ok_or_else(|| bad("identity"))?.as_slice().try_into().map_err(|_| bad("y"))?;
    let big = y > HALF_P;
    let want_big = b[32] == 0x80;
    let p = ProjectivePoint::from(p);
    Ok(if big == want_big { p } else { -p })
}

fn x_only(p: &ProjectivePoint) -> [u8; 32] {
    let enc = p.to_affine().to_encoded_point(true);
    let mut x = [0u8; 32];
    x.copy_from_slice(&enc.as_bytes()[1..33]);
    x
}

/// HKDF-SHA3-256 with an empty salt and info (RFC 5869), 64 bytes.
fn hkdf_sha3_64(ikm: &[u8]) -> [u8; 64] {
    type H = Hmac<sha3::Sha3_256>;
    // An empty salt is HashLen zeros after HMAC key padding: identical.
    let mut m = <H as Mac>::new_from_slice(&[]).expect("any key length");
    m.update(ikm);
    let prk = m.finalize().into_bytes();
    let mut out = [0u8; 64];
    let mut t: Vec<u8> = Vec::new();
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let mut m = <H as Mac>::new_from_slice(&prk).expect("any key length");
        m.update(&t);
        m.update(&[i as u8 + 1]);
        t = m.finalize().into_bytes().to_vec();
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    out
}

/// The per-recipient Hashi key `h` (x-only) for `sui_address`.
pub fn child_pubkey(mpc_key: &[u8], sui_address: &[u8; 32]) -> Result<[u8; 32]> {
    let vk = decode_mpc_key(mpc_key)?;
    let mut ikm = x_only_full(&vk).to_vec();
    ikm.extend_from_slice(sui_address);
    let okm = hkdf_sha3_64(&ikm);
    let t = <Scalar as Reduce<U512>>::reduce(U512::from_be_slice(&okm));
    Ok(x_only(&(vk + ProjectivePoint::GENERATOR * t)))
}

/// x-coordinate of `vk` (big-endian), whatever its y.
fn x_only_full(p: &ProjectivePoint) -> [u8; 32] { x_only(p) }

fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let th = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(th);
    h.update(th);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn script_num(n: u32) -> Vec<u8> {
    let mut v = Vec::new();
    let mut x = n;
    while x > 0 {
        v.push((x & 0xff) as u8);
        x >>= 8;
    }
    if v.last().map_or(false, |b| b & 0x80 != 0) {
        v.push(0);
    }
    let mut out = vec![v.len() as u8];
    out.extend(v);
    out
}

fn tap_leaf(script: &[u8]) -> [u8; 32] {
    assert!(script.len() < 0xfd);
    tagged_hash("TapLeaf", &[&[0xc0], &[script.len() as u8], script])
}

/// Taproot output key (x-only) of the Hashi deposit address for `sui_address`.
pub fn deposit_output_key(mpc_key: &[u8], guardian: &[u8; 32], sui_address: &[u8; 32]) -> Result<[u8; 32]> {
    lift_x(guardian).map_err(|_| bad("guardian key not on curve"))?;
    let h = child_pubkey(mpc_key, sui_address)?;
    // Leaf 0: multi_a(2, guardian, h) = <g> CHECKSIG <h> CHECKSIGADD 2 NUMEQUAL
    let mut l0 = vec![0x20];
    l0.extend_from_slice(guardian);
    l0.push(0xac);
    l0.push(0x20);
    l0.extend_from_slice(&h);
    l0.extend_from_slice(&[0xba, 0x52, 0x9c]);
    // Leaf 1: and_v(v:older(seq), pk(h)) = <seq> CSV VERIFY <h> CHECKSIG
    let mut l1 = script_num(RECOVERY_SEQUENCE);
    l1.extend_from_slice(&[0xb2, 0x69, 0x20]);
    l1.extend_from_slice(&h);
    l1.push(0xac);
    let (a, b) = (tap_leaf(&l0), tap_leaf(&l1));
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let root = tagged_hash("TapBranch", &[&lo, &hi]);
    let tweak = tagged_hash("TapTweak", &[&NUMS, &root]);
    let t = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::clone_from_slice(&tweak)))
        .ok_or_else(|| bad("tweak out of range"))?;
    let q = ProjectivePoint::from(lift_x(&NUMS)?) + ProjectivePoint::GENERATOR * t;
    Ok(x_only(&q))
}

/// scriptPubKey (OP_1 <32>) of the Hashi deposit address for `sui_address`.
pub fn deposit_script(mpc_key: &[u8], guardian: &[u8; 32], sui_address: &[u8; 32]) -> Result<Vec<u8>> {
    let q = deposit_output_key(mpc_key, guardian, sui_address)?;
    let mut s = vec![0x51, 0x20];
    s.extend_from_slice(&q);
    Ok(s)
}

/// bech32m address (bc1p / tb1p / bcrt1p) of the Hashi deposit address.
pub fn deposit_address(
    mpc_key: &[u8],
    guardian: &[u8; 32],
    sui_address: &[u8; 32],
    network: BtcNetwork,
) -> Result<String> {
    let q = deposit_output_key(mpc_key, guardian, sui_address)?;
    encode_segwit(network, 1, &q)
}

/// Validate pack-supplied keys (install time).
pub fn check_keys(mpc_key: &[u8], guardian: &[u8; 32]) -> Result<()> {
    decode_mpc_key(mpc_key)?;
    lift_x(guardian).map(|_| ()).map_err(|_| bad("guardian key not on curve"))
}

/// Short name of a Hashi deployment (its Sui package): "0x5e0b…8485".
/// Shown wherever the device uses a deployment's keys, so a user (or a
/// reviewer comparing screens) can tell deployments apart.
pub fn deployment_id(package: &[u8; 32]) -> String {
    let h = hex::encode(package);
    format!("0x{}…{}", &h[..4], &h[60..])
}

/// Most deposit records kept (oldest dropped first).
pub const MAX_DEPOSIT_RECORDS: usize = 32;

/// A Hashi deposit this device signed on Bitcoin: one output paying the
/// wallet's own deposit address. Kept so the later Sui `deposit` request can
/// be checked against it (docs/hashi-deposit.md §3 Q3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositRecord {
    /// Display (big-endian) hex, 64 chars.
    pub txid: String,
    pub vout: u32,
    pub sats: u64,
    /// The Sui address the deposit address was derived for (32 bytes).
    pub sui: [u8; 32],
    /// The Hashi package whose keys derived the address.
    pub package: [u8; 32],
}

impl DepositRecord {
    fn to_line(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}",
            self.txid,
            self.vout,
            self.sats,
            hex::encode(self.sui),
            hex::encode(self.package)
        )
    }

    fn from_line(l: &str) -> Option<Self> {
        let p: Vec<&str> = l.trim().split(':').collect();
        if p.len() != 5 || p[0].len() != 64 || hex::decode(p[0]).is_err() {
            return None;
        }
        let b32 = |s: &str| -> Option<[u8; 32]> { hex::decode(s).ok()?.try_into().ok() };
        Some(DepositRecord {
            txid: p[0].to_ascii_lowercase(),
            vout: p[1].parse().ok()?,
            sats: p[2].parse().ok()?,
            sui: b32(p[3])?,
            package: b32(p[4])?,
        })
    }
}

/// Parse the stored list (one record per line; bad lines are skipped).
pub fn parse_deposit_records(s: &str) -> Vec<DepositRecord> {
    s.lines().filter_map(DepositRecord::from_line).collect()
}

/// Add records to a stored list, replacing any with the same outpoint and
/// keeping the newest `MAX_DEPOSIT_RECORDS`.
pub fn add_deposit_records(stored: &str, new: &[DepositRecord]) -> String {
    let mut all = parse_deposit_records(stored);
    all.retain(|r| !new.iter().any(|n| n.txid == r.txid && n.vout == r.vout));
    all.extend(new.iter().cloned());
    let skip = all.len().saturating_sub(MAX_DEPOSIT_RECORDS);
    all[skip..].iter().map(|r| r.to_line()).collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_and_script_number() {
        assert_eq!(RECOVERY_SEQUENCE, 4_204_429);
        assert_eq!(script_num(RECOVERY_SEQUENCE), vec![0x03, 0x8d, 0x27, 0x40]);
    }

    #[test]
    fn deposit_records_round_trip_and_cap() {
        let r = |i: u32| DepositRecord {
            txid: format!("{:064x}", i),
            vout: i,
            sats: 1000 + i as u64,
            sui: [i as u8; 32],
            package: [7; 32],
        };
        let s = add_deposit_records("", &[r(1), r(2)]);
        assert_eq!(parse_deposit_records(&s), vec![r(1), r(2)]);
        // Same outpoint replaces; garbage lines are ignored.
        let mut r1b = r(1);
        r1b.sats = 5;
        let s = add_deposit_records(&format!("{}\nnot a record", s), &[r1b.clone()]);
        assert_eq!(parse_deposit_records(&s), vec![r(2), r1b]);
        let many: Vec<_> = (0..40).map(r).collect();
        let s = add_deposit_records(&s, &many);
        let p = parse_deposit_records(&s);
        assert_eq!(p.len(), MAX_DEPOSIT_RECORDS);
        assert_eq!(p.last(), Some(&r(39)));
        assert_eq!(deployment_id(&[0xab; 32]), "0xabab…abab");
    }

    #[test]
    fn rejects_bad_keys() {
        let mut k = [0u8; 33];
        k[32] = 0x40; // arkworks "infinity" flag
        assert!(decode_mpc_key(&k).is_err());
        assert!(decode_mpc_key(&k[..32]).is_err());
    }
}
