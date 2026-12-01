//! Digests shown on review screens so the user can compare against a second
//! screen (dapp, Safe UI, explorer).
//!
//! ERC-8213 (draft, ethereum/ERCs PR #1639; adopted per owner decision D14,
//! always labelled "draft"): calldata digest =
//! keccak256(uint256_be32(len(calldata)) || calldata).

use sha3::{Digest, Keccak256};

pub const ERC8213_LABEL: &str = "Calldata digest (ERC-8213 draft)";

pub fn erc8213_calldata_digest(calldata: &[u8]) -> [u8; 32] {
    let mut len = [0u8; 32];
    len[24..].copy_from_slice(&(calldata.len() as u64).to_be_bytes());
    let mut h = Keccak256::new();
    h.update(len);
    h.update(calldata);
    h.finalize().into()
}

pub fn hex0x(b: &[u8]) -> String { format!("0x{}", hex::encode(b)) }

#[cfg(test)]
mod tests {
    use super::*;

    /// Test vector from the ERC-8213 text (ethereum/ERCs PR #1639,
    /// "Calldata Digest" example): ERC-20 transfer, 68 bytes.
    #[test]
    fn test_erc8213_vector() {
        let calldata = hex::decode(concat!(
            "a9059cbb",
            "0000000000000000000000004675c7e5baafbffbca748158becba61ef3b0a263",
            "0000000000000000000000000000000000000000000000000de0b6b3a7640000"
        ))
        .unwrap();
        assert_eq!(
            hex::encode(erc8213_calldata_digest(&calldata)),
            "812cee5d9cc7461c04bbcd7b70af9c28b243ac5d74d3453b008b93b7dac69985"
        );
    }

    #[test]
    fn test_erc8213_empty() {
        // keccak256(abi.encodePacked(uint256(len), data)) for empty data is
        // keccak256 of 32 zero bytes.
        let empty = erc8213_calldata_digest(&[]);
        assert_eq!(
            hex::encode(empty),
            "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"
        );
    }
}
