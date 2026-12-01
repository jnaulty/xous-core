//! Minimal RLP encoder and strict decoder (Ethereum Recursive Length Prefix).
//!
//! The encoder covers what EIP-1559 transactions need: byte strings, unsigned
//! integers (minimal big-endian, zero = empty string), and lists. The decoder
//! parses untrusted transactions from dapps for clear signing and rejects
//! every non-canonical form (a single byte < 0x80 wrapped in a prefix,
//! long-form lengths for short payloads, leading zeros in lengths, trailing
//! bytes), so one byte string has exactly one meaning.
//! Spec: https://ethereum.org/en/developers/docs/data-structures-and-encoding/rlp/

/// Encode a length prefix for a payload of `len` bytes, using `short_base`
/// (0x80 for strings, 0xc0 for lists) and `long_base` (0xb7 / 0xf7).
fn encode_length(len: usize, short_base: u8, long_base: u8, out: &mut Vec<u8>) {
    if len <= 55 {
        out.push(short_base + len as u8);
    } else {
        let len_be = (len as u64).to_be_bytes();
        let first = len_be.iter().position(|&b| b != 0).unwrap_or(7);
        let len_bytes = &len_be[first..];
        out.push(long_base + len_bytes.len() as u8);
        out.extend_from_slice(len_bytes);
    }
}

/// Encode a byte string.
pub fn encode_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        // A single byte below 0x80 is its own encoding.
        out.push(bytes[0]);
    } else {
        encode_length(bytes.len(), 0x80, 0xb7, out);
        out.extend_from_slice(bytes);
    }
}

/// Minimal big-endian bytes of an unsigned integer (no leading zeros; 0 -> empty).
pub fn minimal_be(value: u128) -> Vec<u8> {
    let be = value.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    be[first..].to_vec()
}

/// Encode an unsigned integer as RLP (scalar: minimal big-endian byte string).
pub fn encode_uint(value: u128, out: &mut Vec<u8>) { encode_bytes(&minimal_be(value), out); }

/// Encode a 256-bit big-endian scalar (e.g. a signature `r`/`s`), stripping
/// leading zeros as RLP integers require.
pub fn encode_u256_be(value: &[u8; 32], out: &mut Vec<u8>) {
    let first = value.iter().position(|&b| b != 0).unwrap_or(32);
    encode_bytes(&value[first..], out);
}

/// Wrap already-encoded list items (`payload`) as an RLP list.
pub fn encode_list(payload: &[u8], out: &mut Vec<u8>) {
    encode_length(payload.len(), 0xc0, 0xf7, out);
    out.extend_from_slice(payload);
}

/// A decoded RLP item borrowing from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rlp<'a> {
    Bytes(&'a [u8]),
    List(Vec<Rlp<'a>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RlpError {
    Truncated,
    NonCanonical,
    Trailing,
    TooDeep,
    Expected,
}

const MAX_RLP_DEPTH: usize = 8;

/// Decode exactly one item spanning all of `data`.
pub fn decode(data: &[u8]) -> Result<Rlp<'_>, RlpError> {
    let (item, used) = decode_item(data, 0)?;
    if used != data.len() {
        return Err(RlpError::Trailing);
    }
    Ok(item)
}

fn decode_len(data: &[u8], n: usize) -> Result<usize, RlpError> {
    let b = data.get(..n).ok_or(RlpError::Truncated)?;
    if n == 0 || n > 4 || b[0] == 0 {
        return Err(RlpError::NonCanonical);
    }
    Ok(b.iter().fold(0usize, |acc, &x| (acc << 8) | x as usize))
}

fn decode_item(data: &[u8], depth: usize) -> Result<(Rlp<'_>, usize), RlpError> {
    if depth > MAX_RLP_DEPTH {
        return Err(RlpError::TooDeep);
    }
    let p = *data.first().ok_or(RlpError::Truncated)?;
    let (is_list, hdr, len) = match p {
        0x00..=0x7f => return Ok((Rlp::Bytes(&data[..1]), 1)),
        0x80..=0xb7 => (false, 1, (p - 0x80) as usize),
        0xb8..=0xbf => {
            let n = (p - 0xb7) as usize;
            let l = decode_len(&data[1..], n)?;
            if l <= 55 {
                return Err(RlpError::NonCanonical);
            }
            (false, 1 + n, l)
        }
        0xc0..=0xf7 => (true, 1, (p - 0xc0) as usize),
        0xf8..=0xff => {
            let n = (p - 0xf7) as usize;
            let l = decode_len(&data[1..], n)?;
            if l <= 55 {
                return Err(RlpError::NonCanonical);
            }
            (true, 1 + n, l)
        }
    };
    let end = hdr.checked_add(len).ok_or(RlpError::Truncated)?;
    let payload = data.get(hdr..end).ok_or(RlpError::Truncated)?;
    if !is_list {
        if len == 1 && payload[0] < 0x80 {
            return Err(RlpError::NonCanonical);
        }
        return Ok((Rlp::Bytes(payload), end));
    }
    let mut items = Vec::new();
    let mut at = 0;
    while at < payload.len() {
        let (it, used) = decode_item(&payload[at..], depth + 1)?;
        items.push(it);
        at += used;
    }
    Ok((Rlp::List(items), end))
}

impl<'a> Rlp<'a> {
    pub fn bytes(&self) -> Result<&'a [u8], RlpError> {
        match self {
            Rlp::Bytes(b) => Ok(b),
            _ => Err(RlpError::Expected),
        }
    }

    pub fn list(&self) -> Result<&[Rlp<'a>], RlpError> {
        match self {
            Rlp::List(l) => Ok(l),
            _ => Err(RlpError::Expected),
        }
    }

    /// Unsigned integer: minimal big-endian (no leading zero), ≤ 16 bytes.
    pub fn uint(&self) -> Result<u128, RlpError> {
        let b = self.bytes()?;
        if b.len() > 16 {
            return Err(RlpError::Expected);
        }
        if b.first() == Some(&0) {
            return Err(RlpError::NonCanonical);
        }
        Ok(b.iter().fold(0u128, |acc, &x| (acc << 8) | x as u128))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_strictness() {
        assert_eq!(decode(&[0x83, b'd', b'o', b'g']).unwrap(), Rlp::Bytes(b"dog"));
        assert_eq!(decode(&[0x05]).unwrap(), Rlp::Bytes(&[0x05]));
        assert_eq!(decode(&[0x81, 0x05]), Err(RlpError::NonCanonical), "single byte must not be prefixed");
        assert_eq!(decode(&[0x81, 0x80]).unwrap(), Rlp::Bytes(&[0x80]));
        assert_eq!(decode(&[0xb8, 0x05, 1, 2, 3, 4, 5]), Err(RlpError::NonCanonical), "long form for short");
        assert_eq!(decode(&[0x83, b'd', b'o']), Err(RlpError::Truncated));
        assert_eq!(decode(&[0x80, 0x00]), Err(RlpError::Trailing));
        assert_eq!(decode(&[0xc0]).unwrap(), Rlp::List(vec![]));
        assert_eq!(Rlp::Bytes(&[0x00, 0x01]).uint(), Err(RlpError::NonCanonical));
        assert_eq!(Rlp::Bytes(&[]).uint(), Ok(0));
        let long = [0xb8u8, 0x38].iter().copied().chain(std::iter::repeat(b'a').take(56)).collect::<Vec<_>>();
        assert!(matches!(decode(&long), Ok(Rlp::Bytes(b)) if b.len() == 56));
    }

    fn bytes(b: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        encode_bytes(b, &mut o);
        o
    }
    fn uint(v: u128) -> Vec<u8> {
        let mut o = Vec::new();
        encode_uint(v, &mut o);
        o
    }

    // Vectors from the Ethereum RLP spec / wiki.
    #[test]
    fn test_rlp_spec_vectors() {
        assert_eq!(bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
        assert_eq!(bytes(b""), vec![0x80]);
        assert_eq!(uint(0), vec![0x80]);
        assert_eq!(bytes(&[0x00]), vec![0x00]);
        assert_eq!(uint(15), vec![0x0f]);
        assert_eq!(uint(1024), vec![0x82, 0x04, 0x00]);
        assert_eq!(bytes(&[0x80]), vec![0x81, 0x80]);

        // ["cat", "dog"]
        let mut payload = Vec::new();
        encode_bytes(b"cat", &mut payload);
        encode_bytes(b"dog", &mut payload);
        let mut list = Vec::new();
        encode_list(&payload, &mut list);
        assert_eq!(list, vec![0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g']);

        // empty list
        let mut empty = Vec::new();
        encode_list(&[], &mut empty);
        assert_eq!(empty, vec![0xc0]);

        // 56-byte string uses the long form: 0xb8 0x38 ...
        let s = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit";
        assert_eq!(s.len(), 56);
        let enc = bytes(s);
        assert_eq!(&enc[..2], &[0xb8, 0x38]);
        assert_eq!(&enc[2..], &s[..]);
    }

    #[test]
    fn test_u256_strips_leading_zeros() {
        let mut v = [0u8; 32];
        v[31] = 0x7f;
        let mut o = Vec::new();
        encode_u256_be(&v, &mut o);
        assert_eq!(o, vec![0x7f]);
        let mut o = Vec::new();
        encode_u256_be(&[0u8; 32], &mut o);
        assert_eq!(o, vec![0x80]);
    }
}
