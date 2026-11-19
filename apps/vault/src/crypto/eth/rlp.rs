//! Minimal RLP *encoder* (Ethereum Recursive Length Prefix).
//!
//! Only what EIP-1559 transaction encoding needs: byte strings, unsigned
//! integers (minimal big-endian, zero = empty string), and lists. There is no
//! decoder: the device only ever produces RLP, never parses untrusted RLP.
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

#[cfg(test)]
mod tests {
    use super::*;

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
