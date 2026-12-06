//! EIP-712 typed structured data: hashing (`eth_signTypedData_v4`) and a
//! flattened field list for on-device review.
//!
//! digest = keccak256(0x19 0x01 || domainSeparator || hashStruct(message))
//! Spec: https://eips.ethereum.org/EIPS/eip-712
//!
//! Parsing is strict: unknown types, out-of-range integers, malformed
//! addresses/bytes and missing fields are errors, so what is displayed is
//! exactly what is hashed.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::TryInto;

use serde_json::Value;
use sha3::{Digest, Keccak256};

use crate::crypto::error::{CryptoError, Result};

fn err(msg: impl Into<String>) -> CryptoError { CryptoError::Other(format!("EIP-712: {}", msg.into())) }

fn keccak(data: &[u8]) -> [u8; 32] { Keccak256::digest(data).into() }

#[derive(Debug, Clone)]
pub struct Field {
    pub name: String,
    pub ty: String,
}

#[derive(Debug, Clone)]
pub struct TypedData {
    pub types: BTreeMap<String, Vec<Field>>,
    pub primary_type: String,
    pub domain: Value,
    pub message: Value,
}

/// Canonical EIP712Domain fields, used when the request omits the type.
const DOMAIN_FIELDS: [(&str, &str); 5] = [
    ("name", "string"),
    ("version", "string"),
    ("chainId", "uint256"),
    ("verifyingContract", "address"),
    ("salt", "bytes32"),
];

impl TypedData {
    /// Parse the standard `eth_signTypedData_v4` JSON object.
    pub fn from_json(v: &Value) -> Result<Self> {
        let types_v = v.get("types").and_then(|t| t.as_object()).ok_or_else(|| err("missing types"))?;
        let mut types = BTreeMap::new();
        for (name, fields) in types_v {
            let arr = fields.as_array().ok_or_else(|| err(format!("type {} is not an array", name)))?;
            let mut out = Vec::new();
            for f in arr {
                let fname =
                    f.get("name").and_then(|n| n.as_str()).ok_or_else(|| err("field without name"))?;
                let fty = f.get("type").and_then(|n| n.as_str()).ok_or_else(|| err("field without type"))?;
                out.push(Field { name: fname.to_string(), ty: fty.to_string() });
            }
            types.insert(name.clone(), out);
        }
        let primary_type = v
            .get("primaryType")
            .and_then(|p| p.as_str())
            .ok_or_else(|| err("missing primaryType"))?
            .to_string();
        let domain = v.get("domain").cloned().ok_or_else(|| err("missing domain"))?;
        let message = v.get("message").cloned().unwrap_or(Value::Object(Default::default()));
        // primaryType EIP712Domain signs only the domain: a message would be
        // shown on the device but not signed.
        if primary_type == "EIP712Domain"
            && !(message.is_null() || message.as_object().map_or(false, |m| m.is_empty()))
        {
            return Err(err("primaryType EIP712Domain with a message (it would not be signed)"));
        }

        // Derive the domain type from present keys if the request omits it.
        if !types.contains_key("EIP712Domain") {
            let obj = domain.as_object().ok_or_else(|| err("domain is not an object"))?;
            let fields = DOMAIN_FIELDS
                .iter()
                .filter(|(k, _)| obj.contains_key(*k))
                .map(|(k, t)| Field { name: k.to_string(), ty: t.to_string() })
                .collect();
            types.insert("EIP712Domain".to_string(), fields);
        }
        let td = TypedData { types, primary_type, domain, message };
        if !td.types.contains_key(&td.primary_type) {
            return Err(err(format!("primaryType {} is not defined", td.primary_type)));
        }
        td.validate_types()?;
        Ok(td)
    }

    fn validate_types(&self) -> Result<()> {
        for (name, fields) in &self.types {
            if !is_identifier(name) {
                return Err(err(format!("bad type name {:?}", name)));
            }
            let mut seen = BTreeSet::new();
            for f in fields {
                // Field names are shown on the review: identifiers only (no
                // newlines or look-alike text that could fake review lines).
                if !is_identifier(&f.name) {
                    return Err(err(format!("bad field name in {}", name)));
                }
                if !seen.insert(&f.name) {
                    return Err(err(format!("duplicate field {}.{}", name, f.name)));
                }
                let base = strip_arrays(&f.ty)?;
                if !is_atomic_or_dynamic(base) && !self.types.contains_key(base) {
                    return Err(err(format!("unknown type {} in {}", f.ty, name)));
                }
            }
        }
        Ok(())
    }

    /// encodeType(T): "T(fields)" followed by referenced struct types, sorted.
    pub fn encode_type(&self, primary: &str) -> Result<String> {
        let mut deps = BTreeSet::new();
        self.collect_deps(primary, &mut deps)?;
        deps.remove(primary);
        let mut out = self.format_type(primary)?;
        for d in deps {
            out.push_str(&self.format_type(&d)?);
        }
        Ok(out)
    }

    fn format_type(&self, name: &str) -> Result<String> {
        let fields = self.types.get(name).ok_or_else(|| err(format!("unknown type {}", name)))?;
        let inner: Vec<String> = fields.iter().map(|f| format!("{} {}", f.ty, f.name)).collect();
        Ok(format!("{}({})", name, inner.join(",")))
    }

    fn collect_deps(&self, name: &str, deps: &mut BTreeSet<String>) -> Result<()> {
        if deps.contains(name) || !self.types.contains_key(name) {
            return Ok(());
        }
        deps.insert(name.to_string());
        for f in &self.types[name] {
            let base = strip_arrays(&f.ty)?;
            if self.types.contains_key(base) {
                self.collect_deps(base, deps)?;
            }
        }
        Ok(())
    }

    pub fn type_hash(&self, name: &str) -> Result<[u8; 32]> { Ok(keccak(self.encode_type(name)?.as_bytes())) }

    /// hashStruct(s) = keccak256(typeHash || encodeData(s))
    pub fn hash_struct(&self, name: &str, data: &Value) -> Result<[u8; 32]> {
        let obj = data.as_object().ok_or_else(|| err(format!("{} value is not an object", name)))?;
        let fields = self.types.get(name).ok_or_else(|| err(format!("unknown type {}", name)))?;
        let mut enc = Vec::with_capacity(32 * (fields.len() + 1));
        enc.extend_from_slice(&self.type_hash(name)?);
        for f in fields {
            let v = obj.get(&f.name).ok_or_else(|| err(format!("missing field {}.{}", name, f.name)))?;
            enc.extend_from_slice(&self.encode_value(&f.ty, v)?);
        }
        // Extra keys are rejected: they would be displayed but not signed.
        for k in obj.keys() {
            if !fields.iter().any(|f| &f.name == k) {
                return Err(err(format!("unexpected field {}.{}", name, k)));
            }
        }
        Ok(keccak(&enc))
    }

    fn encode_value(&self, ty: &str, v: &Value) -> Result<[u8; 32]> {
        if let Some((elem, len)) = split_array(ty)? {
            let arr = v.as_array().ok_or_else(|| err(format!("{} value is not an array", ty)))?;
            if let Some(n) = len {
                if arr.len() != n {
                    return Err(err(format!("{} expects {} elements, got {}", ty, n, arr.len())));
                }
            }
            let mut cat = Vec::with_capacity(32 * arr.len());
            for e in arr {
                cat.extend_from_slice(&self.encode_value(elem, e)?);
            }
            return Ok(keccak(&cat));
        }
        if self.types.contains_key(ty) {
            return self.hash_struct(ty, v);
        }
        encode_atomic(ty, v)
    }

    pub fn domain_separator(&self) -> Result<[u8; 32]> { self.hash_struct("EIP712Domain", &self.domain) }

    /// The 32-byte digest that gets signed.
    pub fn signing_hash(&self) -> Result<[u8; 32]> {
        let mut pre = vec![0x19, 0x01];
        pre.extend_from_slice(&self.domain_separator()?);
        if self.primary_type != "EIP712Domain" {
            pre.extend_from_slice(&self.hash_struct(&self.primary_type, &self.message)?);
        }
        Ok(keccak(&pre))
    }

    /// Domain chain id, if present.
    pub fn chain_id(&self) -> Option<u128> {
        self.domain.get("chainId").and_then(|c| parse_uint(c, 256).ok()).and_then(|b| {
            if b[..16].iter().all(|&x| x == 0) {
                Some(u128::from_be_bytes(b[16..].try_into().unwrap()))
            } else {
                None
            }
        })
    }

    /// Flattened `path = value` lines of the message, for review, in the
    /// type's field order. Values are made safe to show: string-typed values
    /// are quoted, and newlines / non-printing / non-ASCII characters are
    /// escaped (`\n`, `\u{200b}`), so host text cannot fake review lines.
    pub fn display_lines(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if self.primary_type != "EIP712Domain" {
            self.flatten_typed("", &self.primary_type, &self.message, &mut out);
        }
        out
    }

    pub fn domain_lines(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        self.flatten_typed("", "EIP712Domain", &self.domain, &mut out);
        out
    }

    fn flatten_typed(&self, prefix: &str, ty: &str, v: &Value, out: &mut Vec<(String, String)>) {
        let join = |k: &str| if prefix.is_empty() { k.to_string() } else { format!("{}.{}", prefix, k) };
        if let Ok(Some((elem, _))) = split_array(ty) {
            if let Some(a) = v.as_array() {
                for (i, val) in a.iter().enumerate() {
                    self.flatten_typed(&format!("{}[{}]", prefix, i), elem, val, out);
                }
                return;
            }
        } else if let (Some(fields), Some(obj)) = (self.types.get(ty), v.as_object()) {
            for f in fields {
                if let Some(val) = obj.get(&f.name) {
                    self.flatten_typed(&join(&f.name), &f.ty, val, out);
                }
            }
            return;
        } else if ty == "string" {
            if let Some(s) = v.as_str() {
                out.push((prefix.to_string(), format!("\"{}\"", show_value(s))));
                return;
            }
        }
        // Shape the hasher would have refused; show it raw (escaped).
        flatten(prefix, v, out);
    }

    /// Warnings for well-known dangerous message shapes (token approvals).
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        let p = self.primary_type.as_str();
        let msg = &self.message;
        if p == "Permit" || p == "PermitSingle" || p == "PermitBatch" || p == "PermitTransferFrom" {
            let spender = msg.get("spender").and_then(|s| s.as_str()).unwrap_or("(see fields)");
            w.push(format!(
                "TOKEN APPROVAL ({}): lets {} move your tokens without another signature.",
                p, spender
            ));
            let unlimited = |v: &Value| {
                v.as_str()
                    .map(|s| {
                        s == "115792089237316195423570985008687907853269984665640564039457584007913129639935"
                            || s.eq_ignore_ascii_case(
                                "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                            )
                    })
                    .unwrap_or(false)
            };
            let amount = msg.get("value").or_else(|| msg.get("details").and_then(|d| d.get("amount")));
            if amount.map(unlimited).unwrap_or(false) {
                w.push("UNLIMITED amount.".to_string());
            }
        }
        if self.primary_type == "EIP712Domain" {
            w.push("Signs only a domain (no message).".to_string());
        }
        w
    }
}

fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                let p = if prefix.is_empty() { k.clone() } else { format!("{}.{}", prefix, k) };
                flatten(&p, val, out);
            }
        }
        Value::Array(a) => {
            for (i, val) in a.iter().enumerate() {
                flatten(&format!("{}[{}]", prefix, i), val, out);
            }
        }
        Value::String(s) => out.push((show_value(prefix), show_value(s))),
        other => out.push((show_value(prefix), show_value(&other.to_string()))),
    }
}

/// Host text for the review: one line, printable ASCII, the rest escaped.
fn show_value(s: &str) -> String { crate::crypto::display::escape_text(s, false) }

fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_' || c == '$').unwrap_or(false)
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// "T[2][]" -> Some(("T[2]", None)); "T[3]" -> Some(("T", Some(3))); "T" -> None.
fn split_array(ty: &str) -> Result<Option<(&str, Option<usize>)>> {
    if !ty.ends_with(']') {
        return Ok(None);
    }
    let open = ty.rfind('[').ok_or_else(|| err(format!("bad type {}", ty)))?;
    let len_str = &ty[open + 1..ty.len() - 1];
    let len = if len_str.is_empty() {
        None
    } else {
        Some(len_str.parse::<usize>().map_err(|_| err(format!("bad array length in {}", ty)))?)
    };
    Ok(Some((&ty[..open], len)))
}

fn strip_arrays(ty: &str) -> Result<&str> {
    let mut t = ty;
    while let Some((inner, _)) = split_array(t)? {
        t = inner;
    }
    Ok(t)
}

fn int_bits(ty: &str, prefix: &str) -> Option<usize> {
    let rest = ty.strip_prefix(prefix)?;
    if rest.is_empty() {
        return Some(256);
    }
    let n: usize = rest.parse().ok()?;
    if n >= 8 && n <= 256 && n % 8 == 0 { Some(n) } else { None }
}

fn bytes_len(ty: &str) -> Option<usize> {
    let n: usize = ty.strip_prefix("bytes")?.parse().ok()?;
    if (1..=32).contains(&n) { Some(n) } else { None }
}

fn is_atomic_or_dynamic(ty: &str) -> bool {
    matches!(ty, "address" | "bool" | "string" | "bytes")
        || int_bits(ty, "uint").is_some()
        || int_bits(ty, "int").is_some()
        || bytes_len(ty).is_some()
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| err(format!("expected 0x-hex, got {}", s)))?;
    if h.len() % 2 != 0 {
        return Err(err(format!("odd-length hex {}", s)));
    }
    hex::decode(h).map_err(|_| err(format!("bad hex {}", s)))
}

pub(crate) fn encode_atomic(ty: &str, v: &Value) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    match ty {
        "string" => {
            let s = v.as_str().ok_or_else(|| err("string value expected"))?;
            return Ok(keccak(s.as_bytes()));
        }
        "bytes" => {
            let s = v.as_str().ok_or_else(|| err("bytes value expected as 0x-hex"))?;
            return Ok(keccak(&decode_hex(s)?));
        }
        "bool" => {
            let b = v.as_bool().ok_or_else(|| err("bool value expected"))?;
            out[31] = b as u8;
            return Ok(out);
        }
        "address" => {
            let s = v.as_str().ok_or_else(|| err("address value expected"))?;
            let b = decode_hex(s)?;
            if b.len() != 20 {
                return Err(err(format!("address must be 20 bytes: {}", s)));
            }
            out[12..].copy_from_slice(&b);
            return Ok(out);
        }
        _ => {}
    }
    if let Some(n) = bytes_len(ty) {
        let s = v.as_str().ok_or_else(|| err(format!("{} value expected as 0x-hex", ty)))?;
        let b = decode_hex(s)?;
        if b.len() > n {
            return Err(err(format!("{} value too long: {}", ty, s)));
        }
        out[..b.len()].copy_from_slice(&b); // right-padded
        return Ok(out);
    }
    if let Some(bits) = int_bits(ty, "uint") {
        return parse_uint(v, bits);
    }
    if let Some(bits) = int_bits(ty, "int") {
        return parse_int(v, bits);
    }
    Err(err(format!("unsupported type {}", ty)))
}

/// Multiply a 256-bit big-endian number by 10 and add `digit`; None on overflow.
fn mul10_add(n: &mut [u8; 32], digit: u8) -> Option<()> {
    let mut carry = digit as u16;
    for byte in n.iter_mut().rev() {
        let v = (*byte as u16) * 10 + carry;
        *byte = (v & 0xff) as u8;
        carry = v >> 8;
    }
    if carry == 0 { Some(()) } else { None }
}

/// Parse a non-negative integer (JSON number, decimal string or 0x-hex string).
fn parse_magnitude(v: &Value) -> Result<([u8; 32], bool)> {
    let mut out = [0u8; 32];
    match v {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out[24..].copy_from_slice(&u.to_be_bytes());
                Ok((out, false))
            } else if let Some(i) = n.as_i64() {
                out[24..].copy_from_slice(&(i.unsigned_abs()).to_be_bytes());
                Ok((out, i < 0))
            } else {
                Err(err("non-integer number"))
            }
        }
        Value::String(s) => {
            let (neg, body) = match s.strip_prefix('-') {
                Some(b) => (true, b),
                None => (false, s.as_str()),
            };
            if body.starts_with("0x") || body.starts_with("0X") {
                let h = &body[2..];
                if h.is_empty() || h.len() > 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(err(format!("bad hex integer {}", s)));
                }
                let padded = format!("{:0>64}", h);
                hex::decode_to_slice(&padded, &mut out).map_err(|_| err("bad hex"))?;
            } else {
                if body.is_empty() || !body.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(err(format!("bad integer {}", s)));
                }
                for c in body.bytes() {
                    mul10_add(&mut out, c - b'0').ok_or_else(|| err(format!("integer too large: {}", s)))?;
                }
            }
            Ok((out, neg))
        }
        _ => Err(err("integer value expected")),
    }
}

fn bit_length(n: &[u8; 32]) -> usize {
    for (i, b) in n.iter().enumerate() {
        if *b != 0 {
            return (32 - i) * 8 - b.leading_zeros() as usize;
        }
    }
    0
}

pub(crate) fn parse_uint(v: &Value, bits: usize) -> Result<[u8; 32]> {
    let (mag, neg) = parse_magnitude(v)?;
    if neg && bit_length(&mag) > 0 {
        return Err(err("negative value for unsigned type"));
    }
    if bit_length(&mag) > bits {
        return Err(err(format!("value exceeds uint{}", bits)));
    }
    Ok(mag)
}

fn parse_int(v: &Value, bits: usize) -> Result<[u8; 32]> {
    let (mag, neg) = parse_magnitude(v)?;
    let bl = bit_length(&mag);
    if !neg {
        if bl > bits - 1 {
            return Err(err(format!("value exceeds int{}", bits)));
        }
        return Ok(mag);
    }
    // Negative: allow magnitude up to 2^(bits-1) inclusive (the type's minimum).
    let is_power_of_two = mag.iter().map(|b| b.count_ones()).sum::<u32>() == 1;
    let is_min = bl == bits && is_power_of_two;
    if bl > bits - 1 && !is_min {
        return Err(err(format!("value below int{} minimum", bits)));
    }
    // two's complement over 256 bits
    let mut out = [0u8; 32];
    let mut carry = 1u16;
    for i in (0..32).rev() {
        let v = (!mag[i]) as u16 + carry;
        out[i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The "Mail" example from EIP-712, with its published hashes.
    pub fn mail() -> Value {
        json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "Person": [{"name": "name", "type": "string"}, {"name": "wallet", "type": "address"}],
                "Mail": [
                    {"name": "from", "type": "Person"},
                    {"name": "to", "type": "Person"},
                    {"name": "contents", "type": "string"}
                ]
            },
            "primaryType": "Mail",
            "domain": {
                "name": "Ether Mail",
                "version": "1",
                "chainId": 1,
                "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
            },
            "message": {
                "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
                "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
                "contents": "Hello, Bob!"
            }
        })
    }

    #[test]
    fn test_eip712_mail_vector() {
        let td = TypedData::from_json(&mail()).unwrap();
        assert_eq!(
            td.encode_type("Mail").unwrap(),
            "Mail(Person from,Person to,string contents)Person(string name,address wallet)"
        );
        assert_eq!(
            hex::encode(td.type_hash("Mail").unwrap()),
            "a0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2"
        );
        assert_eq!(
            hex::encode(td.domain_separator().unwrap()),
            "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
        );
        assert_eq!(
            hex::encode(td.hash_struct("Mail", &td.message).unwrap()),
            "c52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e"
        );
        assert_eq!(
            hex::encode(td.signing_hash().unwrap()),
            "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
        );
        assert_eq!(td.chain_id(), Some(1));
    }

    #[test]
    fn test_eip712_mail_signature_vector() {
        // EIP-712 example signer: private key = keccak256("cow").
        use crate::crypto::bip32::{ExtendedKey, KeyDerivationType, KeyType};
        let key = ExtendedKey {
            depth: 0,
            parent_fingerprint: [0; 4],
            child_number: 0,
            chain_code: [0; 32],
            key: KeyType::Private(keccak(b"cow")),
            derivation_type: KeyDerivationType::Secp256k1,
        };
        let signer = crate::crypto::eth::EthSigner::new(&key).unwrap();
        assert_eq!(signer.address_checksum(), "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826");
        let sig =
            signer.sign_digest(&TypedData::from_json(&mail()).unwrap().signing_hash().unwrap()).unwrap();
        assert_eq!(hex::encode(sig.r), "4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d");
        assert_eq!(hex::encode(sig.s), "07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562");
        assert_eq!(sig.y_parity + 27, 28);
    }

    #[test]
    fn test_strictness() {
        let mut m = mail();
        m["message"]["extra"] = json!("not in the type");
        assert!(TypedData::from_json(&m).unwrap().signing_hash().is_err(), "extra field rejected");
        let mut m = mail();
        m["message"]["from"]["wallet"] = json!("0x1234");
        assert!(TypedData::from_json(&m).unwrap().signing_hash().is_err(), "short address rejected");
        let mut m = mail();
        m["types"]["Mail"][2]["type"] = json!("strng");
        assert!(TypedData::from_json(&m).is_err(), "unknown type rejected");
        let mut m = mail();
        m["primaryType"] = json!("Nope");
        assert!(TypedData::from_json(&m).is_err());
    }

    #[test]
    fn test_integers() {
        assert!(parse_uint(&json!("256"), 8).is_err());
        assert_eq!(parse_uint(&json!("255"), 8).unwrap()[31], 255);
        assert!(parse_uint(&json!(-1), 256).is_err());
        assert_eq!(parse_int(&json!(-1), 256).unwrap(), [0xff; 32]);
        assert_eq!(parse_int(&json!("-128"), 8).unwrap()[31], 0x80);
        assert!(parse_int(&json!("-129"), 8).is_err());
        assert!(parse_int(&json!("128"), 8).is_err());
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(parse_uint(&json!(max), 256).unwrap(), [0xff; 32]);
        assert!(parse_uint(&json!(format!("{}0", max)), 256).is_err());
        assert_eq!(parse_uint(&json!("0xff"), 256).unwrap()[31], 0xff);
    }
}
