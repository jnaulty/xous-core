// Test vectors for BIP32/BIP39/BIP44 implementations
//
// These vectors are used to verify correctness of key derivation and address generation
// Sources:
// - BIP32: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
// - BIP39: https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
// - BIP44: https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki
// - SLIP-0010: https://github.com/satoshilabs/slips/blob/master/slip-0010.md

#![cfg(test)]

/// BIP39 test vector
pub struct Bip39TestVector {
    pub entropy: &'static str,
    pub mnemonic: &'static str,
    pub seed: &'static str,
    pub passphrase: &'static str,
}

/// BIP32 secp256k1 test vector
pub struct Bip32TestVector {
    pub seed: &'static str,
    pub path: &'static str,
    pub private_key: &'static str,
    pub public_key: &'static str,
    pub chain_code: &'static str,
}

/// Address generation test vector
pub struct AddressTestVector {
    pub mnemonic: &'static str,
    pub passphrase: &'static str,
    pub path: &'static str,
    pub bitcoin_address: Option<&'static str>,
    pub ethereum_address: Option<&'static str>,
    pub solana_address: Option<&'static str>,
    pub sui_address: Option<&'static str>,
}

// BIP39 Test Vectors from the official spec
pub const BIP39_ENGLISH_VECTORS: &[Bip39TestVector] = &[
    Bip39TestVector {
        entropy: "00000000000000000000000000000000",
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        seed: "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        passphrase: "TREZOR",
    },
    Bip39TestVector {
        entropy: "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        mnemonic: "legal winner thank year wave sausage worth useful legal winner thank yellow",
        seed: "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
        passphrase: "TREZOR",
    },
    Bip39TestVector {
        entropy: "80808080808080808080808080808080",
        mnemonic: "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        seed: "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8",
        passphrase: "TREZOR",
    },
    Bip39TestVector {
        entropy: "ffffffffffffffffffffffffffffffff",
        mnemonic: "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        seed: "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069",
        passphrase: "TREZOR",
    },
];

// BIP32 Test Vector 1 (from BIP32 spec)
pub const BIP32_VECTOR_1_SEED: &str = "000102030405060708090a0b0c0d0e0f";

pub const BIP32_VECTOR_1: &[Bip32TestVector] = &[
    Bip32TestVector {
        seed: BIP32_VECTOR_1_SEED,
        path: "m",
        private_key: "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
        public_key: "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2",
        chain_code: "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508",
    },
    Bip32TestVector {
        seed: BIP32_VECTOR_1_SEED,
        path: "m/0'",
        private_key: "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea",
        public_key: "035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56",
        chain_code: "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141",
    },
    Bip32TestVector {
        seed: BIP32_VECTOR_1_SEED,
        path: "m/0'/1",
        private_key: "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368",
        public_key: "03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c",
        chain_code: "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19",
    },
];

// BIP32 Test Vector 2 (from BIP32 spec)
pub const BIP32_VECTOR_2_SEED: &str = "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542";

pub const BIP32_VECTOR_2: &[Bip32TestVector] = &[
    Bip32TestVector {
        seed: BIP32_VECTOR_2_SEED,
        path: "m",
        private_key: "4b03d6fc340455b363f51020ad3ecca4f0850280cf436c70c727923f6db46c3e",
        public_key: "03cbcaa9c98c877a26977d00825c956a238e8dddfbd322cce4f74b0b5bd6ace4a7",
        chain_code: "60499f801b896d83179a4374aeb7822aaeaceaa0db1f85ee3e904c4defbd9689",
    },
    Bip32TestVector {
        seed: BIP32_VECTOR_2_SEED,
        path: "m/0",
        private_key: "abe74a98f6c7eabee0428f53798f0ab8aa1bd37873999041703c742f15ac7e1e",
        public_key: "02fc9e5af0ac8d9b3cecfe2a888e2117ba3d089d8585886c9c826b6b22a98d12ea",
        chain_code: "f0909affaa7ee7abe5dd4e100598d4dc53cd709d5a5c2cac40e7412f232f7c9c",
    },
];

// Multi-chain address test vectors
pub const ADDRESS_VECTORS: &[AddressTestVector] = &[
    AddressTestVector {
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        passphrase: "",
        path: "m/44'/0'/0'/0/0",
        bitcoin_address: Some("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
        ethereum_address: None,
        solana_address: None,
        sui_address: None,
    },
    AddressTestVector {
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        passphrase: "",
        path: "m/44'/60'/0'/0/0",
        bitcoin_address: None,
        ethereum_address: Some("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"),
        solana_address: None,
        sui_address: None,
    },
];

// Helper function to convert hex string to bytes
pub fn hex_to_bytes(hex: &str) -> Vec<u8> {
    hex::decode(hex).expect("Invalid hex string")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bip39_vectors_exist() {
        assert!(BIP39_ENGLISH_VECTORS.len() > 0);
        assert_eq!(BIP39_ENGLISH_VECTORS[0].mnemonic.split_whitespace().count(), 12);
    }

    #[test]
    fn test_bip32_vectors_exist() {
        assert!(BIP32_VECTOR_1.len() > 0);
        assert!(BIP32_VECTOR_2.len() > 0);
    }

    #[test]
    fn test_hex_conversion() {
        let bytes = hex_to_bytes("00112233");
        assert_eq!(bytes, vec![0x00, 0x11, 0x22, 0x33]);
    }
}
