//! Cross-check the vault's EIP-712 hashing against alloy-dyn-abi.

use serde_json::{Value, json};
use vault_crypto_tests::crypto::eth::eip712::TypedData;

fn alloy_hash(v: &Value) -> [u8; 32] {
    let td: alloy_dyn_abi::TypedData = serde_json::from_value(v.clone()).expect("alloy parses");
    td.eip712_signing_hash().expect("alloy hashes").0
}

fn ours(v: &Value) -> [u8; 32] { TypedData::from_json(v).expect("we parse").signing_hash().expect("we hash") }

fn cases() -> Vec<Value> {
    vec![
        // Arrays of structs, fixed arrays, nested arrays, all int widths, bytes
        json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"},
                    {"name": "salt", "type": "bytes32"}
                ],
                "Person": [{"name": "name", "type": "string"}, {"name": "wallets", "type": "address[]"}],
                "Group": [
                    {"name": "members", "type": "Person[]"},
                    {"name": "grid", "type": "uint8[2][]"},
                    {"name": "small", "type": "int8"},
                    {"name": "neg", "type": "int256"},
                    {"name": "big", "type": "uint256"},
                    {"name": "flag", "type": "bool"},
                    {"name": "data", "type": "bytes"},
                    {"name": "tag", "type": "bytes4"},
                    {"name": "note", "type": "string"}
                ]
            },
            "primaryType": "Group",
            "domain": {
                "name": "Dendritic", "version": "2", "chainId": "0xaa36a7",
                "verifyingContract": "0x1111111111111111111111111111111111111111",
                "salt": "0x00000000000000000000000000000000000000000000000000000000deadbeef"
            },
            "message": {
                "members": [
                    {"name": "Alice", "wallets": ["0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826", "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"]},
                    {"name": "Bob", "wallets": []}
                ],
                "grid": [[1, 2], [3, 255]],
                "small": -128,
                "neg": "-123456789012345678901234567890",
                "big": "115792089237316195423570985008687907853269984665640564039457584007913129639935",
                "flag": true,
                "data": "0x0102030405",
                "tag": "0xabcdef01",
                "note": "ünïcødé ✓"
            }
        }),
        // Uniswap Permit2 PermitSingle
        json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"}, {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "PermitDetails": [
                    {"name": "token", "type": "address"}, {"name": "amount", "type": "uint160"},
                    {"name": "expiration", "type": "uint48"}, {"name": "nonce", "type": "uint48"}
                ],
                "PermitSingle": [
                    {"name": "details", "type": "PermitDetails"}, {"name": "spender", "type": "address"},
                    {"name": "sigDeadline", "type": "uint256"}
                ]
            },
            "primaryType": "PermitSingle",
            "domain": {"name": "Permit2", "chainId": 1, "verifyingContract": "0x000000000022D473030F116dDEE9F6B43aC78BA3"},
            "message": {
                "details": {
                    "token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "amount": "1461501637330902918203684832716283019655932542975",
                    "expiration": 1767225600, "nonce": 0
                },
                "spender": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
                "sigDeadline": "1764633600"
            }
        }),
        // Domain type omitted (derived from present keys)
        json!({
            "types": {"Login": [{"name": "nonce", "type": "uint64"}, {"name": "site", "type": "string"}]},
            "primaryType": "Login",
            "domain": {"name": "Example", "chainId": 11155111},
            "message": {"nonce": 42, "site": "app.example.org"}
        }),
    ]
}

#[test]
fn eip712_matches_alloy() {
    for (i, c) in cases().iter().enumerate() {
        // alloy needs the domain type spelled out; ours derives it. Compare on
        // the explicit form, and check our derivation separately below.
        let mut explicit = c.clone();
        if explicit["types"].get("EIP712Domain").is_none() {
            explicit["types"]["EIP712Domain"] = json!([{"name": "name", "type": "string"}, {"name": "chainId", "type": "uint256"}]);
        }
        assert_eq!(hex::encode(ours(&explicit)), hex::encode(alloy_hash(&explicit)), "case {}", i);
        assert_eq!(ours(c), ours(&explicit), "derived domain type differs in case {}", i);
    }
}

#[test]
fn permit_is_flagged() {
    let td = TypedData::from_json(&cases()[1]).unwrap();
    let w = td.warnings();
    assert!(w.iter().any(|s| s.contains("TOKEN APPROVAL")), "{:?}", w);
    assert!(td.display_lines().iter().any(|(k, v)| k == "details.amount" && v.starts_with("1461501")));
}
