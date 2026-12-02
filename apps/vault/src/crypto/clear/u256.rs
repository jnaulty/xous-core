//! Minimal unsigned 256-bit integer for display: ABI words, token amounts.
//! Only what review screens need (compare, decimal formatting), no arithmetic
//! beyond that.

use std::convert::{TryFrom, TryInto};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct U256(pub [u8; 32]); // big-endian

impl U256 {
    pub const ZERO: U256 = U256([0u8; 32]);
    pub const MAX: U256 = U256([0xff; 32]);

    pub fn from_be_slice(b: &[u8]) -> Option<U256> {
        if b.len() > 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out[32 - b.len()..].copy_from_slice(b);
        Some(U256(out))
    }

    pub fn from_u128(v: u128) -> U256 {
        let mut out = [0u8; 32];
        out[16..].copy_from_slice(&v.to_be_bytes());
        U256(out)
    }

    /// 2^n (n < 256).
    pub fn pow2(n: u32) -> U256 {
        let mut out = [0u8; 32];
        out[31 - (n / 8) as usize] = 1 << (n % 8);
        U256(out)
    }

    /// 2^n - 1 (n ≤ 256): the max value of a uintN.
    pub fn max_bits(n: u32) -> U256 {
        let mut out = [0u8; 32];
        for i in 0..n {
            out[31 - (i / 8) as usize] |= 1 << (i % 8);
        }
        U256(out)
    }

    pub fn is_zero(&self) -> bool { self.0.iter().all(|&b| b == 0) }

    /// Bit `i` (0 = least significant).
    pub fn bit(&self, i: u32) -> bool { i < 256 && self.0[31 - (i / 8) as usize] & (1 << (i % 8)) != 0 }

    pub fn checked_add(&self, other: &U256) -> Option<U256> {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in (0..32).rev() {
            let s = self.0[i] as u16 + other.0[i] as u16 + carry;
            out[i] = s as u8;
            carry = s >> 8;
        }
        if carry != 0 { None } else { Some(U256(out)) }
    }

    /// `self - other`, or zero if that would be negative.
    pub fn saturating_sub(&self, other: &U256) -> U256 {
        if other >= self {
            return U256::ZERO;
        }
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut d = self.0[i] as i16 - other.0[i] as i16 - borrow;
            borrow = if d < 0 {
                d += 256;
                1
            } else {
                0
            };
            out[i] = d as u8;
        }
        U256(out)
    }

    /// Number of significant bits.
    pub fn bits(&self) -> u32 {
        match self.0.iter().position(|&b| b != 0) {
            None => 0,
            Some(i) => (32 - i as u32) * 8 - self.0[i].leading_zeros(),
        }
    }

    pub fn to_u128(&self) -> Option<u128> {
        if self.0[..16].iter().any(|&b| b != 0) {
            return None;
        }
        Some(u128::from_be_bytes(self.0[16..].try_into().unwrap()))
    }

    pub fn to_u64(&self) -> Option<u64> { self.to_u128().and_then(|v| u64::try_from(v).ok()) }

    /// Divide in place by a small number, returning the remainder.
    fn divmod_small(&mut self, d: u32) -> u32 {
        let mut rem: u64 = 0;
        for b in self.0.iter_mut() {
            let cur = (rem << 8) | *b as u64;
            *b = (cur / d as u64) as u8;
            rem = cur % d as u64;
        }
        rem as u32
    }

    /// `floor(self * num / den)` for small factors, as Solidity computes a
    /// bips share; None if `self * num` overflows (Solidity would revert).
    pub fn mul_div_small(&self, num: u32, den: u32) -> Option<U256> {
        let mut out = [0u8; 32];
        let mut carry: u64 = 0;
        for i in (0..32).rev() {
            let p = self.0[i] as u64 * num as u64 + carry;
            out[i] = p as u8;
            carry = p >> 8;
        }
        if carry != 0 || den == 0 {
            return None;
        }
        let mut v = U256(out);
        v.divmod_small(den);
        Some(v)
    }

    /// Exact decimal string.
    pub fn to_decimal(&self) -> String {
        if self.is_zero() {
            return "0".into();
        }
        let mut v = *self;
        let mut digits = Vec::new();
        while !v.is_zero() {
            digits.push(b'0' + v.divmod_small(10) as u8);
        }
        digits.reverse();
        String::from_utf8(digits).unwrap()
    }

    /// Fixed-point decimal with `decimals` fractional digits, trailing zeros
    /// trimmed and thousands separators on the integer part ("1,250.5").
    pub fn format_units(&self, decimals: u8) -> String {
        let s = self.to_decimal();
        let d = decimals as usize;
        let (int, frac) = if s.len() > d {
            (s[..s.len() - d].to_string(), s[s.len() - d..].to_string())
        } else {
            ("0".to_string(), format!("{:0>width$}", s, width = d))
        };
        let frac = frac.trim_end_matches('0');
        let int = group_thousands(&int);
        if frac.is_empty() { int } else { format!("{}.{}", int, frac) }
    }

    pub fn to_hex(&self) -> String {
        let first = self.0.iter().position(|&b| b != 0).unwrap_or(31);
        format!("0x{}", hex::encode(&self.0[first..]))
    }
}

fn group_thousands(int: &str) -> String {
    let mut out = String::new();
    let n = int.len();
    for (i, c) in int.chars().enumerate() {
        if i > 0 && (n - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decimal_and_units() {
        assert_eq!(U256::ZERO.to_decimal(), "0");
        assert_eq!(U256::from_u128(1_250_000_000).format_units(6), "1,250");
        assert_eq!(U256::from_u128(1_250_500_000).format_units(6), "1,250.5");
        assert_eq!(U256::from_u128(1).format_units(18), "0.000000000000000001");
        assert_eq!(U256::from_u128(0).format_units(6), "0");
        assert_eq!(U256::from_u128(999).format_units(0), "999");
        assert_eq!(U256::from_u128(1000).format_units(0), "1,000");
        assert_eq!(
            U256::MAX.to_decimal(),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
    }

    #[test]
    fn test_bits_and_bounds() {
        assert_eq!(U256::pow2(255).bits(), 256);
        assert_eq!(U256::max_bits(160).bits(), 160);
        assert_eq!(U256::max_bits(256), U256::MAX);
        assert!(U256::max_bits(160) < U256::pow2(160));
        assert_eq!(U256::from_u128(u128::MAX).to_u128(), Some(u128::MAX));
        assert_eq!(U256::pow2(128).to_u128(), None);
        assert_eq!(U256::from_u128(0x1234).to_hex(), "0x1234");
    }

    #[test]
    fn test_add_sub_bit_portion() {
        let a = U256::from_u128(u128::MAX);
        let b = a.checked_add(&U256::from_u128(1)).unwrap();
        assert_eq!(b, U256::pow2(128));
        assert_eq!(b.saturating_sub(&U256::from_u128(1)), a);
        assert_eq!(U256::from_u128(5).saturating_sub(&U256::from_u128(7)), U256::ZERO);
        assert!(U256::MAX.checked_add(&U256::from_u128(1)).is_none());
        assert!(U256::pow2(255).bit(255) && !U256::pow2(255).bit(254));
        assert!(!U256::MAX.bit(256));
        assert_eq!(U256::from_u128(1_000_001).mul_div_small(25, 10_000), Some(U256::from_u128(2_500)));
        assert_eq!(U256::from_u128(7).mul_div_small(10_000, 10_000), Some(U256::from_u128(7)));
        assert_eq!(U256::MAX.mul_div_small(2, 10_000), None);
    }
}
