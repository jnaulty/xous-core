//! Minimal, strict Solidity ABI decoder for review screens.
//!
//! Strictness is the point: calldata is attacker-chosen, and a lenient
//! decoder could show one thing while the contract reads another. So after
//! decoding we re-encode and require the bytes to match exactly. That rejects
//! dirty high bits, non-canonical offsets, overlapping or out-of-order tails
//! and trailing garbage in one rule.
//!
//! Supported types: address, bool, uintN, intN (raw), bytesN, bytes, string,
//! T[] and tuples, nested up to depth 4.

use std::convert::TryFrom;

use sha3::{Digest, Keccak256};

use super::u256::U256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiType {
    Address,
    Bool,
    Uint(u16),
    Int(u16),
    FixedBytes(u8),
    Bytes,
    String,
    Array(Box<AbiType>),
    Tuple(Vec<AbiType>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiValue {
    Address([u8; 20]),
    Bool(bool),
    Uint(U256),
    /// Two's complement word, shown raw.
    Int(U256),
    FixedBytes(Vec<u8>),
    Bytes(Vec<u8>),
    String(String),
    Array(Vec<AbiValue>),
    Tuple(Vec<AbiValue>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiError {
    BadSignature,
    OutOfBounds,
    BadValue,
    TooDeep,
    TooLarge,
    NonCanonical,
}

const MAX_DEPTH: usize = 4;
/// Cap on element counts so a tiny length word can't make us allocate GBs.
const MAX_ELEMS: usize = 1024;

impl AbiType {
    fn is_dynamic(&self) -> bool {
        match self {
            AbiType::Bytes | AbiType::String | AbiType::Array(_) => true,
            AbiType::Tuple(ts) => ts.iter().any(|t| t.is_dynamic()),
            _ => false,
        }
    }

    /// Size of this type's head slot(s).
    fn head_size(&self) -> usize {
        match self {
            AbiType::Tuple(ts) if !self.is_dynamic() => ts.iter().map(|t| t.head_size()).sum(),
            _ => 32,
        }
    }

    pub fn canonical(&self) -> String {
        match self {
            AbiType::Address => "address".into(),
            AbiType::Bool => "bool".into(),
            AbiType::Uint(n) => format!("uint{}", n),
            AbiType::Int(n) => format!("int{}", n),
            AbiType::FixedBytes(n) => format!("bytes{}", n),
            AbiType::Bytes => "bytes".into(),
            AbiType::String => "string".into(),
            AbiType::Array(t) => format!("{}[]", t.canonical()),
            AbiType::Tuple(ts) => {
                format!("({})", ts.iter().map(|t| t.canonical()).collect::<Vec<_>>().join(","))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Signature parsing: "transfer(address,uint256)" -> name + types.

/// Parse a canonical function signature (no spaces, no parameter names).
pub fn parse_signature(sig: &str) -> Result<(String, Vec<AbiType>), AbiError> {
    let open = sig.find('(').ok_or(AbiError::BadSignature)?;
    let name = &sig[..open];
    if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        return Err(AbiError::BadSignature);
    }
    let (t, rest) = parse_type(&sig[open..], 0)?;
    if !rest.is_empty() {
        return Err(AbiError::BadSignature);
    }
    match t {
        AbiType::Tuple(ts) => Ok((name.to_string(), ts)),
        _ => Err(AbiError::BadSignature),
    }
}

fn parse_type(s: &str, depth: usize) -> Result<(AbiType, &str), AbiError> {
    if depth > MAX_DEPTH + 1 {
        return Err(AbiError::TooDeep);
    }
    let (mut t, mut rest) = if let Some(inner) = s.strip_prefix('(') {
        let mut items = Vec::new();
        let mut r = inner;
        if let Some(r2) = r.strip_prefix(')') {
            r = r2;
        } else {
            loop {
                let (it, r2) = parse_type(r, depth + 1)?;
                items.push(it);
                if let Some(r3) = r2.strip_prefix(',') {
                    r = r3;
                } else if let Some(r3) = r2.strip_prefix(')') {
                    r = r3;
                    break;
                } else {
                    return Err(AbiError::BadSignature);
                }
            }
        }
        (AbiType::Tuple(items), r)
    } else {
        let end = s.find(|c: char| c == ',' || c == ')' || c == '[').unwrap_or(s.len());
        (elementary(&s[..end])?, &s[end..])
    };
    while let Some(r) = rest.strip_prefix("[]") {
        t = AbiType::Array(Box::new(t));
        rest = r;
    }
    Ok((t, rest))
}

fn elementary(s: &str) -> Result<AbiType, AbiError> {
    let bits = |n: &str| -> Result<u16, AbiError> {
        let v: u16 = n.parse().map_err(|_| AbiError::BadSignature)?;
        if v == 0 || v > 256 || v % 8 != 0 { Err(AbiError::BadSignature) } else { Ok(v) }
    };
    Ok(match s {
        "address" => AbiType::Address,
        "bool" => AbiType::Bool,
        "bytes" => AbiType::Bytes,
        "string" => AbiType::String,
        _ if s.starts_with("uint") => AbiType::Uint(bits(&s[4..])?),
        _ if s.starts_with("int") => AbiType::Int(bits(&s[3..])?),
        _ if s.starts_with("bytes") => {
            let n: u8 = s[5..].parse().map_err(|_| AbiError::BadSignature)?;
            if n == 0 || n > 32 {
                return Err(AbiError::BadSignature);
            }
            AbiType::FixedBytes(n)
        }
        _ => return Err(AbiError::BadSignature),
    })
}

pub fn selector(signature: &str) -> [u8; 4] {
    let h = Keccak256::digest(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

// ---------------------------------------------------------------------------
// Decoding.

fn word(data: &[u8], at: usize) -> Result<&[u8], AbiError> {
    data.get(at..at.checked_add(32).ok_or(AbiError::OutOfBounds)?).ok_or(AbiError::OutOfBounds)
}

fn read_usize(data: &[u8], at: usize) -> Result<usize, AbiError> {
    let w = word(data, at)?;
    let v = U256::from_be_slice(w).unwrap().to_u64().ok_or(AbiError::OutOfBounds)?;
    usize::try_from(v).map_err(|_| AbiError::OutOfBounds)
}

/// Decode a sequence of types laid out as a tuple starting at `base`.
fn decode_seq(types: &[AbiType], data: &[u8], base: usize, depth: usize) -> Result<Vec<AbiValue>, AbiError> {
    if depth > MAX_DEPTH {
        return Err(AbiError::TooDeep);
    }
    let mut out = Vec::with_capacity(types.len());
    let mut head = base;
    for t in types {
        if t.is_dynamic() {
            let off = read_usize(data, head)?;
            let at = base.checked_add(off).ok_or(AbiError::OutOfBounds)?;
            out.push(decode_one(t, data, at, depth)?);
            head += 32;
        } else {
            out.push(decode_one(t, data, head, depth)?);
            head += t.head_size();
        }
    }
    Ok(out)
}

fn decode_one(t: &AbiType, data: &[u8], at: usize, depth: usize) -> Result<AbiValue, AbiError> {
    Ok(match t {
        AbiType::Address => {
            let w = word(data, at)?;
            if w[..12].iter().any(|&b| b != 0) {
                return Err(AbiError::BadValue);
            }
            let mut a = [0u8; 20];
            a.copy_from_slice(&w[12..]);
            AbiValue::Address(a)
        }
        AbiType::Bool => {
            let v = U256::from_be_slice(word(data, at)?).unwrap();
            match v.to_u64() {
                Some(0) => AbiValue::Bool(false),
                Some(1) => AbiValue::Bool(true),
                _ => return Err(AbiError::BadValue),
            }
        }
        AbiType::Uint(bits) => {
            let v = U256::from_be_slice(word(data, at)?).unwrap();
            if v.bits() > *bits as u32 {
                return Err(AbiError::BadValue);
            }
            AbiValue::Uint(v)
        }
        AbiType::Int(bits) => {
            // A canonical intN word is the sign extension of an N-bit value.
            let v = U256::from_be_slice(word(data, at)?).unwrap();
            let neg = v.bit(*bits as u32 - 1);
            if (*bits as u32..256).any(|i| v.bit(i) != neg) {
                return Err(AbiError::BadValue);
            }
            AbiValue::Int(v)
        }
        AbiType::FixedBytes(n) => {
            let w = word(data, at)?;
            if w[*n as usize..].iter().any(|&b| b != 0) {
                return Err(AbiError::BadValue);
            }
            AbiValue::FixedBytes(w[..*n as usize].to_vec())
        }
        AbiType::Bytes | AbiType::String => {
            let len = read_usize(data, at)?;
            let start = at + 32;
            let end = start.checked_add(len).ok_or(AbiError::OutOfBounds)?;
            let b = data.get(start..end).ok_or(AbiError::OutOfBounds)?.to_vec();
            if let AbiType::String = t {
                AbiValue::String(String::from_utf8(b).map_err(|_| AbiError::BadValue)?)
            } else {
                AbiValue::Bytes(b)
            }
        }
        AbiType::Array(inner) => {
            let n = read_usize(data, at)?;
            if n > MAX_ELEMS || n.saturating_mul(32) > data.len() {
                return Err(AbiError::TooLarge);
            }
            let types: Vec<AbiType> = std::iter::repeat((**inner).clone()).take(n).collect();
            AbiValue::Array(decode_seq(&types, data, at + 32, depth + 1)?)
        }
        AbiType::Tuple(ts) => AbiValue::Tuple(decode_seq(ts, data, at, depth + 1)?),
    })
}

// ---------------------------------------------------------------------------
// Encoding (standard, canonical) — used for the round-trip check and tests.

fn pad32(b: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(b);
    let rem = b.len() % 32;
    if rem != 0 {
        out.extend(std::iter::repeat(0u8).take(32 - rem));
    }
}

fn u256_word(v: usize) -> [u8; 32] { U256::from_u128(v as u128).0 }

fn encode_seq(types: &[AbiType], vals: &[AbiValue]) -> Vec<u8> {
    let head_len: usize = types.iter().map(|t| if t.is_dynamic() { 32 } else { t.head_size() }).sum();
    let mut head = Vec::new();
    let mut tail = Vec::new();
    for (t, v) in types.iter().zip(vals) {
        let enc = encode_one(t, v);
        if t.is_dynamic() {
            head.extend_from_slice(&u256_word(head_len + tail.len()));
            tail.extend_from_slice(&enc);
        } else {
            head.extend_from_slice(&enc);
        }
    }
    head.extend_from_slice(&tail);
    head
}

fn encode_one(t: &AbiType, v: &AbiValue) -> Vec<u8> {
    let mut out = Vec::new();
    match (t, v) {
        (_, AbiValue::Address(a)) => {
            out.extend_from_slice(&[0u8; 12]);
            out.extend_from_slice(a);
        }
        (_, AbiValue::Bool(b)) => out.extend_from_slice(&u256_word(*b as usize)),
        (_, AbiValue::Uint(x)) | (_, AbiValue::Int(x)) => out.extend_from_slice(&x.0),
        (_, AbiValue::FixedBytes(b)) => pad32(b, &mut out),
        (_, AbiValue::Bytes(b)) => {
            out.extend_from_slice(&u256_word(b.len()));
            pad32(b, &mut out);
        }
        (_, AbiValue::String(s)) => {
            out.extend_from_slice(&u256_word(s.len()));
            pad32(s.as_bytes(), &mut out);
        }
        (AbiType::Array(inner), AbiValue::Array(items)) => {
            out.extend_from_slice(&u256_word(items.len()));
            let types: Vec<AbiType> = std::iter::repeat((**inner).clone()).take(items.len()).collect();
            out.extend_from_slice(&encode_seq(&types, items));
        }
        (AbiType::Tuple(ts), AbiValue::Tuple(items)) => out.extend_from_slice(&encode_seq(ts, items)),
        _ => {}
    }
    out
}

pub fn encode(types: &[AbiType], vals: &[AbiValue]) -> Vec<u8> { encode_seq(types, vals) }

/// Decode `data` as `types` and insist it is the canonical encoding.
pub fn decode(types: &[AbiType], data: &[u8]) -> Result<Vec<AbiValue>, AbiError> {
    let vals = decode_seq(types, data, 0, 0)?;
    if encode_seq(types, &vals) != data {
        return Err(AbiError::NonCanonical);
    }
    Ok(vals)
}

/// A function call decoded against a known signature.
#[derive(Debug, Clone)]
pub struct Call {
    pub name: String,
    pub args: Vec<AbiValue>,
}

/// Decode calldata against a signature, requiring the selector to match.
pub fn decode_call(signature: &str, calldata: &[u8]) -> Result<Call, AbiError> {
    let (name, types) = parse_signature(signature)?;
    if calldata.len() < 4 || calldata[..4] != selector(signature) {
        return Err(AbiError::BadValue);
    }
    let args = decode(&types, &calldata[4..])?;
    Ok(Call { name, args })
}

impl AbiValue {
    pub fn as_address(&self) -> Option<[u8; 20]> {
        if let AbiValue::Address(a) = self { Some(*a) } else { None }
    }

    pub fn as_uint(&self) -> Option<U256> { if let AbiValue::Uint(v) = self { Some(*v) } else { None } }

    /// Signed value of an `intN` with N <= 64 (already range-checked).
    pub fn as_i64(&self) -> Option<i64> {
        if let AbiValue::Int(v) = self {
            let mut b = [0u8; 8];
            b.copy_from_slice(&v.0[24..]);
            Some(i64::from_be_bytes(b))
        } else {
            None
        }
    }

    pub fn as_bool(&self) -> Option<bool> { if let AbiValue::Bool(b) = self { Some(*b) } else { None } }

    pub fn as_tuple(&self) -> Option<&[AbiValue]> {
        if let AbiValue::Tuple(v) = self { Some(v) } else { None }
    }

    pub fn as_array(&self) -> Option<&[AbiValue]> {
        if let AbiValue::Array(v) = self { Some(v) } else { None }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            AbiValue::Bytes(b) | AbiValue::FixedBytes(b) => Some(b),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_selectors() {
        assert_eq!(hex::encode(selector("transfer(address,uint256)")), "a9059cbb");
        assert_eq!(hex::encode(selector("approve(address,uint256)")), "095ea7b3");
    }

    #[test]
    fn test_parse_signature_nested() {
        let (n, t) = parse_signature("lockdown((address,address)[])").unwrap();
        assert_eq!(n, "lockdown");
        assert_eq!(t[0].canonical(), "(address,address)[]");
        assert!(parse_signature("f(uint7)").is_err());
        assert!(parse_signature("f(address").is_err());
        assert!(parse_signature("(address)").is_err());
    }

    #[test]
    fn test_decode_rejects_dirty_and_trailing() {
        let (_, types) = parse_signature("f(address,uint8)").unwrap();
        let mut good = vec![0u8; 64];
        good[31] = 0xaa;
        good[63] = 0x05;
        assert!(decode(&types, &good).is_ok());
        let mut dirty = good.clone();
        dirty[0] = 1; // high bits of address
        assert_eq!(decode(&types, &dirty), Err(AbiError::BadValue));
        let mut big = good.clone();
        big[62] = 1; // uint8 overflow
        assert_eq!(decode(&types, &big), Err(AbiError::BadValue));
        let mut trailing = good.clone();
        trailing.extend_from_slice(&[0u8; 32]);
        assert_eq!(decode(&types, &trailing), Err(AbiError::NonCanonical));
        assert_eq!(decode(&types, &good[..40]), Err(AbiError::OutOfBounds));
    }

    #[test]
    fn test_int_must_be_sign_extended() {
        let (_, types) = parse_signature("f(int24)").unwrap();
        let mut neg = [0xffu8; 32];
        neg[31] = 0xf6; // -10
        let v = decode(&types, &neg).unwrap();
        assert_eq!(v[0].as_i64(), Some(-10));
        let mut pos = [0u8; 32];
        pos[31] = 60;
        assert_eq!(decode(&types, &pos).unwrap()[0].as_i64(), Some(60));
        // -10 as a bare 24-bit value without sign extension: dirty
        let mut dirty = [0u8; 32];
        dirty[29..].copy_from_slice(&[0xff, 0xff, 0xf6]);
        assert_eq!(decode(&types, &dirty), Err(AbiError::BadValue));
        // positive value with bit 23 set does not fit int24
        let mut big = [0u8; 32];
        big[29] = 0x80;
        assert_eq!(decode(&types, &big), Err(AbiError::BadValue));
    }

    #[test]
    fn test_dynamic_roundtrip_and_aliasing_rejected() {
        let (_, types) = parse_signature("f(bytes,uint256[])").unwrap();
        let vals = vec![
            AbiValue::Bytes(vec![1, 2, 3]),
            AbiValue::Array(vec![AbiValue::Uint(U256::from_u128(7)), AbiValue::Uint(U256::from_u128(9))]),
        ];
        let enc = encode(&types, &vals);
        assert_eq!(decode(&types, &enc).unwrap(), vals);
        // Point the second offset at the first tail (aliasing): decodes, but
        // re-encoding differs, so it must be rejected.
        let mut alias = enc.clone();
        alias.copy_within(0..32, 32);
        assert!(decode(&types, &alias).is_err());
    }

    #[test]
    fn test_huge_length_rejected_without_allocating() {
        let (_, types) = parse_signature("f(uint256[])").unwrap();
        let mut d = vec![0u8; 64];
        d[31] = 0x20;
        d[32..64].copy_from_slice(&[0xff; 32]);
        assert!(decode(&types, &d).is_err());
    }
}
