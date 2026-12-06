//! Bitcoin networks and recipient address parsing.
//!
//! Recipients may be any standard address type (P2PKH, P2SH, P2WPKH, P2WSH,
//! P2TR); every format's checksum is verified and the network must match, so a
//! typo or a testnet address on mainnet is refused rather than producing an
//! unspendable output.

use sha2::{Digest, Sha256};

use crate::crypto::error::{CryptoError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtcNetwork {
    Mainnet,
    Testnet4,
    Signet,
    /// Local regtest node (hosted emulator builds only: see
    /// tools/btc-regtest). Never offered or accepted on device firmware.
    Regtest,
}

impl Default for BtcNetwork {
    fn default() -> Self { BtcNetwork::Mainnet }
}

impl BtcNetwork {
    pub fn name(&self) -> &'static str {
        match self {
            BtcNetwork::Mainnet => "Mainnet",
            BtcNetwork::Testnet4 => "Testnet4",
            BtcNetwork::Signet => "Signet",
            BtcNetwork::Regtest => "Regtest",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Mainnet" => Some(BtcNetwork::Mainnet),
            "Testnet4" => Some(BtcNetwork::Testnet4),
            "Signet" => Some(BtcNetwork::Signet),
            #[cfg(feature = "hosted")]
            "Regtest" => Some(BtcNetwork::Regtest),
            _ => None,
        }
    }

    pub fn all_names() -> Vec<&'static str> {
        #[allow(unused_mut)]
        let mut v = vec!["Mainnet", "Testnet4", "Signet"];
        #[cfg(feature = "hosted")]
        v.push("Regtest");
        v
    }

    /// bech32 human-readable part.
    pub fn hrp(&self) -> &'static str {
        match self {
            BtcNetwork::Mainnet => "bc",
            BtcNetwork::Testnet4 | BtcNetwork::Signet => "tb",
            BtcNetwork::Regtest => "bcrt",
        }
    }

    /// BIP-44 coin type: 0 on mainnet, 1 on every test network.
    pub fn coin_type(&self) -> u32 {
        match self {
            BtcNetwork::Mainnet => 0,
            _ => 1,
        }
    }

    /// BIP-84 path for this network's receive address `index`.
    pub fn bip84_path(&self, account: u32, index: u32) -> String {
        format!("m/84'/{}'/{}'/0/{}", self.coin_type(), account, index)
    }

    /// Base58 version bytes (P2PKH, P2SH).
    fn base58_versions(&self) -> (u8, u8) {
        match self {
            BtcNetwork::Mainnet => (0x00, 0x05),
            _ => (0x6f, 0xc4),
        }
    }

    pub fn p2pkh_version(&self) -> u8 { self.base58_versions().0 }

    pub fn p2sh_version(&self) -> u8 { self.base58_versions().1 }

    /// Esplora REST base URL (mempool.space; regtest: the local stand-in).
    pub fn esplora_base(&self) -> &'static str {
        match self {
            BtcNetwork::Mainnet => "https://mempool.space/api",
            BtcNetwork::Testnet4 => "https://mempool.space/testnet4/api",
            BtcNetwork::Signet => "https://mempool.space/signet/api",
            BtcNetwork::Regtest => "http://127.0.0.1:3002/api",
        }
    }

    pub fn explorer_tx_url(&self, txid: &str) -> String {
        match self {
            BtcNetwork::Mainnet => format!("https://mempool.space/tx/{}", txid),
            BtcNetwork::Testnet4 => format!("https://mempool.space/testnet4/tx/{}", txid),
            BtcNetwork::Signet => format!("https://mempool.space/signet/tx/{}", txid),
            BtcNetwork::Regtest => format!("http://127.0.0.1:3002/tx/{}", txid),
        }
    }
}

/// Encode a SegWit address (v0 uses bech32, v1+ bech32m per BIP-350).
pub fn encode_segwit(network: BtcNetwork, version: u8, program: &[u8]) -> Result<String> {
    let mut data = vec![bech32::u5::try_from_u8(version).map_err(|_| CryptoError::InvalidAddress)?];
    data.extend(bech32::ToBase32::to_base32(&program.to_vec()));
    let variant = if version == 0 { bech32::Variant::Bech32 } else { bech32::Variant::Bech32m };
    bech32::encode(network.hrp(), data, variant).map_err(|e| CryptoError::Other(format!("bech32: {:?}", e)))
}

/// Parse a recipient address for `network` into its scriptPubKey.
pub fn parse_address(input: &str, network: BtcNetwork) -> Result<Vec<u8>> {
    let s = input.trim();
    if s.is_empty() {
        return Err(CryptoError::InvalidAddress);
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with(&format!("{}1", network.hrp())) {
        return parse_segwit(s, network);
    }
    parse_base58(s, network)
}

fn parse_segwit(s: &str, network: BtcNetwork) -> Result<Vec<u8>> {
    // bech32 forbids mixed case.
    if s.chars().any(|c| c.is_ascii_lowercase()) && s.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(CryptoError::InvalidAddress);
    }
    let (hrp, data, variant) = bech32::decode(s).map_err(|_| CryptoError::InvalidAddress)?;
    if hrp != network.hrp() || data.is_empty() {
        return Err(CryptoError::InvalidAddress);
    }
    let version = data[0].to_u8();
    let program: Vec<u8> =
        bech32::FromBase32::from_base32(&data[1..]).map_err(|_| CryptoError::InvalidAddress)?;
    // BIP-173/350 validity rules.
    let expected_variant = if version == 0 { bech32::Variant::Bech32 } else { bech32::Variant::Bech32m };
    if variant != expected_variant || version > 16 || program.len() < 2 || program.len() > 40 {
        return Err(CryptoError::InvalidAddress);
    }
    if version == 0 && program.len() != 20 && program.len() != 32 {
        return Err(CryptoError::InvalidAddress);
    }
    // Only send to versions with defined spending rules today (v0, v1 taproot).
    if version > 1 || (version == 1 && program.len() != 32) {
        return Err(CryptoError::InvalidAddress);
    }
    let op_version = if version == 0 { 0x00 } else { 0x50 + version };
    let mut spk = vec![op_version, program.len() as u8];
    spk.extend_from_slice(&program);
    Ok(spk)
}

fn parse_base58(s: &str, network: BtcNetwork) -> Result<Vec<u8>> {
    let raw = bs58::decode(s).into_vec().map_err(|_| CryptoError::InvalidAddress)?;
    if raw.len() != 25 {
        return Err(CryptoError::InvalidAddress);
    }
    let (payload, checksum) = raw.split_at(21);
    let check = Sha256::digest(Sha256::digest(payload));
    if &check[..4] != checksum {
        return Err(CryptoError::InvalidAddress);
    }
    let (p2pkh, p2sh) = network.base58_versions();
    let hash = &payload[1..];
    if payload[0] == p2pkh {
        let mut spk = vec![0x76, 0xa9, 0x14];
        spk.extend_from_slice(hash);
        spk.extend_from_slice(&[0x88, 0xac]);
        Ok(spk)
    } else if payload[0] == p2sh {
        let mut spk = vec![0xa9, 0x14];
        spk.extend_from_slice(hash);
        spk.push(0x87);
        Ok(spk)
    } else {
        Err(CryptoError::InvalidAddress)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP-173 / BIP-350 valid address vectors (mainnet subset) with scriptPubKeys.
    #[test]
    fn test_segwit_vectors() {
        let cases = [
            ("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            (
                "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
                "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
            ),
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            ),
        ];
        for (addr, spk) in cases {
            assert_eq!(hex::encode(parse_address(addr, BtcNetwork::Mainnet).unwrap()), spk, "{}", addr);
        }
    }

    #[test]
    fn test_invalid_segwit() {
        for bad in [
            // v0 with bech32m checksum / v1 with bech32 checksum (BIP-350 invalid vectors)
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
            // mixed case
            "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            // our earlier bug's output (missing witness version)
            "bc1cr8te4kr609gcawutmrza0j4xv80jy8z0km63t",
        ] {
            assert!(parse_address(bad, BtcNetwork::Mainnet).is_err(), "{}", bad);
        }
        // testnet address on mainnet and vice versa
        assert!(parse_address("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", BtcNetwork::Mainnet).is_err());
        assert!(parse_address("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", BtcNetwork::Testnet4).is_ok());
        assert!(parse_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", BtcNetwork::Signet).is_err());
    }

    #[test]
    fn test_base58() {
        // Genesis coinbase address (P2PKH) and a well-known P2SH.
        assert_eq!(
            hex::encode(parse_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", BtcNetwork::Mainnet).unwrap()),
            "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac"
        );
        assert_eq!(
            hex::encode(parse_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", BtcNetwork::Mainnet).unwrap()),
            "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87"
        );
        // one changed character breaks the checksum
        assert!(parse_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", BtcNetwork::Mainnet).is_err());
        // mainnet P2PKH refused on testnet
        assert!(parse_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", BtcNetwork::Testnet4).is_err());
    }

    #[test]
    fn regtest_addresses() {
        // Generated by Bitcoin Core regtest (getnewaddress "" bech32).
        let a = "bcrt1q0x6603xmffz7u88y06aztphdkmxvxgjmy4nnk7";
        let spk = parse_address(a, BtcNetwork::Regtest).unwrap();
        assert_eq!(spk.len(), 22);
        assert!(parse_address(a, BtcNetwork::Testnet4).is_err());
        assert!(parse_address(a, BtcNetwork::Mainnet).is_err());
        assert_eq!(encode_segwit(BtcNetwork::Regtest, 0, &spk[2..]).unwrap(), a);
    }
}
