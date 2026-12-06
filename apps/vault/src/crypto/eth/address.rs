//! Ethereum addresses: derivation from a secp256k1 key, EIP-55 checksums, and
//! strict parsing of user-entered recipients.

use k256::elliptic_curve::sec1::ToEncodedPoint;
use sha3::{Digest, Keccak256};

use crate::crypto::error::{CryptoError, Result};

/// 20-byte address = last 20 bytes of keccak256(uncompressed pubkey without the 0x04 prefix).
pub fn address_from_public_key(public_key: &k256::PublicKey) -> [u8; 20] {
    let uncompressed = public_key.to_encoded_point(false);
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    addr
}

/// EIP-55 mixed-case checksum encoding, with `0x` prefix.
pub fn to_checksum(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let hash = Keccak256::digest(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 { hash[i / 2] >> 4 } else { hash[i / 2] & 0x0f };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parse a user-entered recipient address, strictly.
///
/// Requires `0x` + exactly 40 hex digits. If the input mixes upper and lower
/// case it is treated as EIP-55 and the checksum must match, which catches
/// most single-character typos. All-lowercase or all-uppercase input carries no
/// checksum and is accepted; callers must show the checksummed form on the
/// review screen. The zero address is refused (sending there burns funds).
pub fn parse_address(input: &str) -> Result<[u8; 20]> {
    let s = input.trim();
    let hex_part =
        s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).ok_or(CryptoError::InvalidAddress)?;
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CryptoError::InvalidAddress);
    }
    let mut addr = [0u8; 20];
    hex::decode_to_slice(hex_part, &mut addr).map_err(|_| CryptoError::InvalidAddress)?;

    let has_lower = hex_part.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = hex_part.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper && to_checksum(&addr)[2..] != *hex_part {
        return Err(CryptoError::InvalidAddress);
    }
    if addr == [0u8; 20] {
        return Err(CryptoError::InvalidAddress);
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    // EIP-55 spec test vectors.
    const EIP55: [&str; 4] = [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ];

    #[test]
    fn test_eip55_vectors() {
        for v in EIP55 {
            let addr = parse_address(v).expect("valid checksum parses");
            assert_eq!(to_checksum(&addr), v);
            // lowercase (no checksum) is accepted and normalizes to the same checksum
            assert_eq!(to_checksum(&parse_address(&v.to_lowercase()).unwrap()), v);
        }
    }

    #[test]
    fn test_bad_checksum_rejected() {
        // flip the case of one letter in a valid mixed-case address
        let good = EIP55[0];
        let bad = good.replacen("aA", "Aa", 1);
        assert_ne!(good, bad);
        assert!(parse_address(&bad).is_err());
    }

    #[test]
    fn test_length_and_format() {
        let v = EIP55[0];
        assert!(parse_address(&v[..41]).is_err()); // 39 hex digits
        assert!(parse_address(&format!("{}0", v)).is_err()); // 41
        assert!(parse_address(&v[2..]).is_err()); // no 0x
        assert!(parse_address("0x").is_err());
        assert!(parse_address(&v.replacen('a', "g", 1)).is_err());
        assert!(parse_address("0x0000000000000000000000000000000000000000").is_err());
        assert!(parse_address(&format!("  {}\n", v)).is_ok());
    }
}
