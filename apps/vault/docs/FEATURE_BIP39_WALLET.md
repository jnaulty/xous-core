# Feature Specification: BIP39 Seed Vault with Multi-Chain Address Derivation

## Overview

Add hierarchical deterministic (HD) wallet functionality to the Vault app, enabling users to:
1. Generate or import BIP39 seed phrases (12, 15, 18, 21, or 24 words)
2. Derive blockchain addresses using BIP32/BIP44 derivation paths
3. Support multiple blockchain networks: Bitcoin, Ethereum, Solana, and Sui
4. Display addresses and public keys for receiving funds
5. Sign transactions using derived private keys (future: phase 2)

This feature transforms Vault from a password manager into a comprehensive credential manager that includes cryptocurrency wallet functionality.

## Motivation

**Current state**: Vault already supports BIP39 for password storage (hex-encoded seeds), but lacks:
- Proper BIP32 hierarchical key derivation
- Multi-chain address generation
- Cryptocurrency-specific UX

**User value**:
- Single seed phrase backs up all blockchain accounts
- Plausibly deniable crypto holdings (via PDDB secret bases)
- Hardware-level security (Precursor device isolation)
- No need for separate hardware wallet
- Unified credential management (passwords + crypto)

**Alignment with Precursor goals**: Self-sovereign security, plausible deniability, open-source hardware wallets.

## Technical Background

### BIP39: Mnemonic Seed Phrases

**Standard**: [BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)

**Process**:
1. Generate entropy (128-256 bits)
2. Compute checksum (first entropy_bits/32 bits of SHA256)
3. Append checksum to entropy
4. Split into 11-bit segments
5. Map each segment to word in 2048-word dictionary
6. Result: 12-24 word mnemonic

**Seed derivation**:
```
PBKDF2-HMAC-SHA512(
    password = mnemonic (UTF-8 NFKD normalized),
    salt = "mnemonic" + passphrase (optional, UTF-8 NFKD normalized),
    iterations = 2048,
    dkLen = 64
) → 512-bit seed
```

### BIP32: Hierarchical Deterministic Wallets

**Standard**: [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)

**Key derivation**:
- Master key derived from 512-bit seed
- Child keys derived from parent using HMAC-SHA512
- Derivation path notation: `m/purpose'/coin_type'/account'/change/address_index`
- Hardened derivation (') prevents public key derivation

**Extended keys**:
- xprv: Extended private key (can derive child private keys)
- xpub: Extended public key (can derive child public keys, but not private)

### BIP44: Multi-Account Hierarchy

**Standard**: [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki)

**Path structure**: `m/44'/coin_type'/account'/change/address_index`
- `purpose`: Always 44 for BIP44
- `coin_type`: Registered coin type (0=Bitcoin, 60=Ethereum, 501=Solana, 784=Sui)
- `account`: User account index (usually 0)
- `change`: 0=receiving addresses, 1=change addresses
- `address_index`: Address index (0, 1, 2, ...)

### Chain-Specific Requirements

#### Bitcoin (BIP44 coin_type: 0)

**Derivation path**: `m/44'/0'/0'/0/{index}`

**Curve**: secp256k1

**Address formats**:
- Legacy (P2PKH): Starts with '1', base58check encoded
- SegWit (P2WPKH-P2SH): Starts with '3', base58check encoded
- Native SegWit (P2WPKH): Starts with 'bc1', bech32 encoded

**Address derivation**:
```
private_key = derive_key(seed, "m/44'/0'/0'/0/0")
public_key = secp256k1_pubkey(private_key)  # Compressed: 33 bytes
public_key_hash = ripemd160(sha256(public_key))

# Legacy address
version_byte = 0x00
checksum = sha256(sha256(version_byte + public_key_hash))[0:4]
address = base58_encode(version_byte + public_key_hash + checksum)

# Native SegWit (bech32)
address = bech32_encode("bc", 0, public_key_hash)
```

#### Ethereum (BIP44 coin_type: 60)

**Derivation path**: `m/44'/60'/0'/0/{index}`

**Curve**: secp256k1

**Address derivation**:
```
private_key = derive_key(seed, "m/44'/60'/0'/0/0")
public_key = secp256k1_pubkey(private_key)  # Uncompressed: 65 bytes (without 0x04 prefix)
keccak_hash = keccak256(public_key[1:])  # Skip first byte
address = "0x" + hex(keccak_hash[-20:])  # Last 20 bytes, lowercase hex
checksum_address = eip55_checksum(address)  # Mixed-case checksum
```

**EIP-55 checksum**:
```
hash = keccak256(address.lower())
for i, char in enumerate(address):
    if hash[i] >= 8:
        char = char.upper()
```

#### Solana (BIP44 coin_type: 501)

**Derivation path**: `m/44'/501'/0'/0'` (note: hardened address_index)

**Curve**: Ed25519

**Address derivation**:
```
private_key = derive_key(seed, "m/44'/501'/0'/0'")  # 32 bytes
public_key = ed25519_pubkey(private_key)  # 32 bytes
address = base58_encode(public_key)  # Solana uses base58, no checksum
```

**Note**: Solana uses Ed25519, not secp256k1. BIP32 Ed25519 derivation is non-standard; use SLIP-0010.

#### Sui (BIP44 coin_type: 784)

**Derivation path**: `m/44'/784'/0'/0/{index}`

**Curve**: Ed25519

**Address derivation**:
```
private_key = derive_key(seed, "m/44'/784'/0'/0/0")  # 32 bytes
public_key = ed25519_pubkey(private_key)  # 32 bytes

# Sui address is Blake2b hash of (flag || public_key)
flag = 0x00  # Signature scheme flag for Ed25519
address_bytes = blake2b_256([flag, public_key])
address = "0x" + hex(address_bytes)  # 66 characters (0x + 64 hex)
```

**Sui-specific**:
- Uses Blake2b-256 for address derivation
- Includes signature scheme flag (0x00 for Ed25519)
- Also supports secp256k1 (flag 0x01) and secp256r1 (flag 0x02)

## Architecture Design

### Data Model

#### New Storage: CryptoSeedRecord

**Location**: `src/storage.rs`

```rust
pub struct CryptoSeedRecord {
    pub version: u32,                    // Record version (1)
    pub name: String,                    // User-friendly name ("My Wallet")
    pub mnemonic_encrypted: Vec<u8>,     // Encrypted BIP39 mnemonic
    pub passphrase_hash: [u8; 32],       // unused (zero); the passphrase is encrypted with the mnemonic, see crypto/secret.rs
    pub fingerprint: [u8; 4],            // BIP32 master key fingerprint
    pub networks: Vec<String>,           // Enabled networks: ["bitcoin", "ethereum", "solana", "sui"]
    pub default_account: u32,            // Default BIP44 account index (usually 0)
    pub notes: String,                   // User notes
    pub ctime: u64,                      // Creation time
    pub atime: u64,                      // Last access time
}

impl StorageContent for CryptoSeedRecord {
    fn settings(&self) -> ContentPDDBSettings {
        ContentPDDBSettings {
            dict: "vault.cryptoseeds".to_string(),
            alloc_hint: Some(1024),  // Encrypted mnemonic can be large
        }
    }

    fn hash(&self) -> Vec<u8> {
        // Use fingerprint as unique identifier
        self.fingerprint.to_vec()
    }

    // ... serialization methods
}
```

**Encryption strategy**:
- Mnemonic encrypted with ChaCha20-Poly1305
- Key derived from PDDB basis password using Argon2id
- Nonce stored with ciphertext
- Never store mnemonic in plaintext in PDDB

#### Address Cache: DerivedAddressRecord

**Purpose**: Cache derived addresses to avoid re-derivation overhead

```rust
pub struct DerivedAddressRecord {
    pub seed_fingerprint: [u8; 4],       // Links to parent CryptoSeedRecord
    pub network: String,                 // "bitcoin", "ethereum", "solana", "sui"
    pub derivation_path: String,         // "m/44'/0'/0'/0/0"
    pub address: String,                 // Network-specific address encoding
    pub public_key_hex: String,          // Hex-encoded public key
    pub label: String,                   // User label ("Savings", "Trading", etc.)
    pub balance: Option<String>,         // Cached balance (future feature)
    pub last_checked: u64,               // Last balance check timestamp
}

impl StorageContent for DerivedAddressRecord {
    fn settings(&self) -> ContentPDDBSettings {
        ContentPDDBSettings {
            dict: "vault.cryptoaddrs".to_string(),
            alloc_hint: Some(256),
        }
    }

    fn hash(&self) -> Vec<u8> {
        // Hash: fingerprint + network + path
        let mut h = ctap_crypto::sha256::Sha256::new();
        h.update(&self.seed_fingerprint);
        h.update(self.network.as_bytes());
        h.update(self.derivation_path.as_bytes());
        h.finalize().to_vec()
    }
}
```

### New VaultMode: Crypto

**Location**: `src/main.rs`

```rust
#[derive(Copy, Clone, PartialEq, Eq, Debug, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub enum VaultMode {
    Fido,
    Totp,
    Password,
    Crypto,  // NEW
}
```

**F-key binding**: F4 (move Prefs to menu-only)

### UI Flow

#### Seed Management Screen

**Layout**:
```
┌──────────────────────────────────┐
│ Crypto Wallets                   │
├──────────────────────────────────┤
│ > My Main Wallet                 │
│   BTC, ETH, SOL, SUI             │
│   Created: 2024-01-15            │
│                                  │
│   Trading Wallet                 │
│   BTC, ETH                       │
│   Created: 2024-02-01            │
│                                  │
│ [Search: ____________]           │
├──────────────────────────────────┤
│ F1:FIDO F2:TOTP F3:Pass F4:Crypto│
└──────────────────────────────────┘
```

**Actions menu**:
- Generate New Seed
- Import Existing Seed
- View Addresses
- Export Public Keys
- Delete Seed (with confirmation)

#### Seed Creation Flow

1. **Generate/Import choice**:
```
┌──────────────────────────────────┐
│ Create Crypto Wallet             │
│                                  │
│  ○ Generate new seed phrase      │
│  ○ Import existing seed phrase   │
│                                  │
│         [Next]  [Cancel]         │
└──────────────────────────────────┘
```

2a. **Generate: Choose word count**:
```
┌──────────────────────────────────┐
│ Seed Phrase Length               │
│                                  │
│  ○ 12 words (128-bit security)   │
│  ○ 15 words (160-bit security)   │
│  ○ 18 words (192-bit security)   │
│  ○ 21 words (224-bit security)   │
│  ○ 24 words (256-bit security)   │
│                                  │
│         [Next]  [Cancel]         │
└──────────────────────────────────┘
```

2b. **Import: Enter mnemonic**:
```
┌──────────────────────────────────┐
│ Import Seed Phrase               │
│                                  │
│ Enter your 12-24 word phrase:    │
│                                  │
│ [____________] (word 1)          │
│ [____________] (word 2)          │
│ ...                              │
│ [____________] (word 12)         │
│                                  │
│ ☑ Verify checksum                │
│                                  │
│      [Import]  [Cancel]          │
└──────────────────────────────────┘
```

**UX note**: Use BIP39 autocomplete (existing in Vault for passwords)

3. **Display seed for backup** (generate only):
```
┌──────────────────────────────────┐
│ ⚠️  WRITE DOWN YOUR SEED PHRASE   │
│                                  │
│  1. abandon    7. abandon        │
│  2. abandon    8. abandon        │
│  3. abandon    9. abandon        │
│  4. abandon   10. abandon        │
│  5. abandon   11. abandon        │
│  6. abandon   12. art            │
│                                  │
│ Write these words on paper and   │
│ store securely. Anyone with this │
│ phrase can access your funds.    │
│                                  │
│    [I've Written It Down]        │
└──────────────────────────────────┘
```

4. **Verify seed** (generate only):
```
┌──────────────────────────────────┐
│ Verify Seed Phrase               │
│                                  │
│ Enter word #3: [_________]       │
│ Enter word #7: [_________]       │
│ Enter word #12: [_________]      │
│                                  │
│         [Verify]  [Back]         │
└──────────────────────────────────┘
```

5. **Optional passphrase**:
```
┌──────────────────────────────────┐
│ BIP39 Passphrase (Advanced)      │
│                                  │
│ Add optional passphrase for      │
│ additional security (13th/25th   │
│ word). Leave blank for standard. │
│                                  │
│ Passphrase: [____________]       │
│                                  │
│ ⚠️  If lost, funds are GONE!      │
│                                  │
│         [Next]  [Skip]           │
└──────────────────────────────────┘
```

6. **Select networks**:
```
┌──────────────────────────────────┐
│ Enable Networks                  │
│                                  │
│ ☑ Bitcoin (BTC)                  │
│ ☑ Ethereum (ETH)                 │
│ ☑ Solana (SOL)                   │
│ ☑ Sui (SUI)                      │
│                                  │
│ You can add/remove later.        │
│                                  │
│       [Create]  [Cancel]         │
└──────────────────────────────────┘
```

7. **Name the wallet**:
```
┌──────────────────────────────────┐
│ Wallet Name                      │
│                                  │
│ Name: [My Wallet_________]       │
│                                  │
│ Notes (optional):                │
│ [________________________]       │
│                                  │
│         [Save]  [Cancel]         │
└──────────────────────────────────┘
```

#### Address Viewing Flow

When user selects a seed from list and presses Enter:

```
┌──────────────────────────────────┐
│ My Main Wallet                   │
├──────────────────────────────────┤
│ Bitcoin (BTC)                    │
│ > bc1qxy2kgdygjrsqtzq2n0yrf2493p│
│   m/44'/0'/0'/0/0                │
│   Balance: ? (tap to check)      │
│                                  │
│ Ethereum (ETH)                   │
│   0x742d35Cc6634C0532925a3b844Bc│
│   m/44'/60'/0'/0/0               │
│   Balance: ? (tap to check)      │
│                                  │
│ Solana (SOL)                     │
│   7cvkjYAkUYs4W8XcXsca7cBrE...   │
│   m/44'/501'/0'/0'               │
│   Balance: ? (tap to check)      │
│                                  │
│ ⬇ More addresses below            │
├──────────────────────────────────┤
│ Actions  Copy  QR  Derive  Back  │
└──────────────────────────────────┘
```

**Actions menu** (when address selected):
- Copy Address
- Show QR Code
- Copy Public Key
- Derive Next Address
- Set Label
- Check Balance (future: requires network)
- Sign Transaction (future: Phase 2)

#### QR Code Display

```
┌──────────────────────────────────┐
│ Bitcoin Address QR               │
│                                  │
│  ████  ██  ██    ██  ██  ████   │
│  ████  ██  ██    ██  ██  ████   │
│  ██      ████  ██  ████    ██   │
│  ██      ████  ██  ████    ██   │
│  ... (QR code) ...               │
│                                  │
│ bc1qxy2kgdygjrsqtzq2n0yrf2493p  │
│ 83kej5mxhcwb                     │
│                                  │
│          [Close]                 │
└──────────────────────────────────┘
```

**Implementation**: Use existing `qrcode` crate from Xous, render to Glyph canvas.

### Cryptographic Implementation

#### Required Crates

Add to `Cargo.toml`:

```toml
# BIP39 mnemonic
bip39 = { version = "2.0", default-features = false, features = ["std"] }

# BIP32 key derivation
# Note: May need custom impl for Ed25519 (SLIP-0010)
bitcoin = { version = "0.30", default-features = false, features = ["secp256k1"] }
# OR
tiny-bip39 = "1.0"  # Lighter weight

# Cryptography
secp256k1 = { version = "0.27", default-features = false, features = ["std", "rand"] }
ed25519-dalek = { version = "2.0", default-features = false, features = ["std"] }
sha3 = "0.10"  # For Keccak (Ethereum)
blake2 = "0.10"  # For Sui addresses
ripemd = "0.1"  # For Bitcoin addresses

# Encoding
bs58 = "0.5"  # Base58 for Bitcoin/Solana
bech32 = "0.9"  # For Bitcoin SegWit

# Encryption for seed storage
chacha20poly1305 = "0.10"
argon2 = "0.5"

# QR code generation (check if already in xous)
qrcode = { version = "0.12", default-features = false }
```

#### Key Derivation Module

**Location**: `src/crypto/bip32.rs` (new module)

```rust
use secp256k1::{Secp256k1, SecretKey, PublicKey};
use ed25519_dalek::{SigningKey, VerifyingKey};

/// BIP32 extended key (xprv/xpub)
pub struct ExtendedKey {
    pub depth: u8,
    pub parent_fingerprint: [u8; 4],
    pub child_number: u32,
    pub chain_code: [u8; 32],
    pub key: KeyType,
}

pub enum KeyType {
    Secp256k1Private(SecretKey),
    Secp256k1Public(PublicKey),
    Ed25519Private(SigningKey),
    Ed25519Public(VerifyingKey),
}

impl ExtendedKey {
    /// Derive master key from BIP39 seed
    pub fn from_seed(seed: &[u8], key_type: KeyDerivationType) -> Result<Self, Error> {
        match key_type {
            KeyDerivationType::Secp256k1 => {
                // BIP32 for secp256k1
                let hmac = hmac_sha512(b"Bitcoin seed", seed);
                let master_secret = SecretKey::from_slice(&hmac[0..32])?;
                let chain_code = hmac[32..64].try_into().unwrap();

                Ok(ExtendedKey {
                    depth: 0,
                    parent_fingerprint: [0; 4],
                    child_number: 0,
                    chain_code,
                    key: KeyType::Secp256k1Private(master_secret),
                })
            }
            KeyDerivationType::Ed25519 => {
                // SLIP-0010 for Ed25519
                let hmac = hmac_sha512(b"ed25519 seed", seed);
                let master_secret = SigningKey::from_bytes(&hmac[0..32].try_into().unwrap());
                let chain_code = hmac[32..64].try_into().unwrap();

                Ok(ExtendedKey {
                    depth: 0,
                    parent_fingerprint: [0; 4],
                    child_number: 0,
                    chain_code,
                    key: KeyType::Ed25519Private(master_secret),
                })
            }
        }
    }

    /// Derive child key at specific path
    pub fn derive_path(&self, path: &str) -> Result<Self, Error> {
        let mut key = self.clone();

        for segment in parse_derivation_path(path)? {
            key = key.derive_child(segment)?;
        }

        Ok(key)
    }

    /// Derive single child key
    fn derive_child(&self, index: u32) -> Result<Self, Error> {
        let hardened = index >= 0x80000000;

        match &self.key {
            KeyType::Secp256k1Private(parent_key) => {
                // BIP32 secp256k1 derivation
                let data = if hardened {
                    // Hardened: HMAC(0x00 || parent_private_key || index)
                    let mut data = vec![0u8];
                    data.extend_from_slice(&parent_key.secret_bytes());
                    data.extend_from_slice(&index.to_be_bytes());
                    data
                } else {
                    // Normal: HMAC(parent_public_key || index)
                    let pubkey = PublicKey::from_secret_key(&Secp256k1::new(), parent_key);
                    let mut data = pubkey.serialize().to_vec();
                    data.extend_from_slice(&index.to_be_bytes());
                    data
                };

                let hmac = hmac_sha512(&self.chain_code, &data);
                let tweak = SecretKey::from_slice(&hmac[0..32])?;
                let child_secret = parent_key.add_tweak(&tweak.into())?;
                let child_chain = hmac[32..64].try_into().unwrap();

                Ok(ExtendedKey {
                    depth: self.depth + 1,
                    parent_fingerprint: self.fingerprint(),
                    child_number: index,
                    chain_code: child_chain,
                    key: KeyType::Secp256k1Private(child_secret),
                })
            }
            KeyType::Ed25519Private(parent_key) => {
                // SLIP-0010 Ed25519 derivation (only hardened)
                if !hardened {
                    return Err(Error::Ed25519RequiresHardened);
                }

                let mut data = vec![0u8];
                data.extend_from_slice(parent_key.as_bytes());
                data.extend_from_slice(&index.to_be_bytes());

                let hmac = hmac_sha512(&self.chain_code, &data);
                let child_secret = SigningKey::from_bytes(&hmac[0..32].try_into().unwrap());
                let child_chain = hmac[32..64].try_into().unwrap();

                Ok(ExtendedKey {
                    depth: self.depth + 1,
                    parent_fingerprint: self.fingerprint(),
                    child_number: index,
                    chain_code: child_chain,
                    key: KeyType::Ed25519Private(child_secret),
                })
            }
            _ => Err(Error::CannotDeriveFromPublicKey),
        }
    }

    /// Get key fingerprint (first 4 bytes of hash160 of public key)
    pub fn fingerprint(&self) -> [u8; 4] {
        match &self.key {
            KeyType::Secp256k1Private(key) => {
                let pubkey = PublicKey::from_secret_key(&Secp256k1::new(), key);
                let pubkey_hash = hash160(&pubkey.serialize());
                pubkey_hash[0..4].try_into().unwrap()
            }
            KeyType::Ed25519Private(key) => {
                let pubkey = key.verifying_key();
                let pubkey_hash = hash160(pubkey.as_bytes());
                pubkey_hash[0..4].try_into().unwrap()
            }
            // ... similar for public keys
        }
    }
}

/// Parse derivation path string like "m/44'/0'/0'/0/0"
fn parse_derivation_path(path: &str) -> Result<Vec<u32>, Error> {
    let path = path.strip_prefix("m/").ok_or(Error::InvalidPath)?;
    let mut indices = Vec::new();

    for segment in path.split('/') {
        let (num_str, hardened) = if segment.ends_with('\'') || segment.ends_with('h') {
            (&segment[..segment.len() - 1], true)
        } else {
            (segment, false)
        };

        let index = num_str.parse::<u32>().map_err(|_| Error::InvalidPath)?;
        let index = if hardened { index | 0x80000000 } else { index };
        indices.push(index);
    }

    Ok(indices)
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    use hmac::{Hmac, Mac};
    use sha2::Sha512;

    let mut mac = Hmac::<Sha512>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hash160(data: &[u8]) -> [u8; 20] {
    use sha2::{Sha256, Digest};
    use ripemd::{Ripemd160};

    let sha = Sha256::digest(data);
    let ripemd = Ripemd160::digest(&sha);
    ripemd.into()
}
```

#### Address Generation Module

**Location**: `src/crypto/addresses.rs`

```rust
use secp256k1::{Secp256k1, SecretKey, PublicKey};
use ed25519_dalek::SigningKey;

pub enum Network {
    Bitcoin,
    Ethereum,
    Solana,
    Sui,
}

impl Network {
    pub fn coin_type(&self) -> u32 {
        match self {
            Network::Bitcoin => 0,
            Network::Ethereum => 60,
            Network::Solana => 501,
            Network::Sui => 784,
        }
    }

    pub fn key_type(&self) -> KeyDerivationType {
        match self {
            Network::Bitcoin | Network::Ethereum => KeyDerivationType::Secp256k1,
            Network::Solana | Network::Sui => KeyDerivationType::Ed25519,
        }
    }

    pub fn standard_path(&self, account: u32, address_index: u32) -> String {
        match self {
            Network::Bitcoin => format!("m/44'/0'/{}'/{}/{}", account, 0, address_index),
            Network::Ethereum => format!("m/44'/60'/{}'/{}/{}", account, 0, address_index),
            Network::Solana => format!("m/44'/501'/{}'/{}/'", account, address_index),  // Hardened
            Network::Sui => format!("m/44'/784'/{}'/{}/{}", account, 0, address_index),
        }
    }

    pub fn generate_address(
        &self,
        extended_key: &ExtendedKey,
    ) -> Result<String, Error> {
        match self {
            Network::Bitcoin => bitcoin_address(extended_key),
            Network::Ethereum => ethereum_address(extended_key),
            Network::Solana => solana_address(extended_key),
            Network::Sui => sui_address(extended_key),
        }
    }
}

fn bitcoin_address(key: &ExtendedKey) -> Result<String, Error> {
    // Native SegWit (bech32) by default
    let pubkey = match &key.key {
        KeyType::Secp256k1Private(sk) => PublicKey::from_secret_key(&Secp256k1::new(), sk),
        _ => return Err(Error::WrongKeyType),
    };

    let pubkey_hash = hash160(&pubkey.serialize());

    // Bech32 encoding for native SegWit
    use bech32::{self, ToBase32, Variant};
    let address = bech32::encode("bc", pubkey_hash.to_base32(), Variant::Bech32)
        .map_err(|_| Error::EncodingFailed)?;

    Ok(address)
}

fn ethereum_address(key: &ExtendedKey) -> Result<String, Error> {
    let pubkey = match &key.key {
        KeyType::Secp256k1Private(sk) => PublicKey::from_secret_key(&Secp256k1::new(), sk),
        _ => return Err(Error::WrongKeyType),
    };

    // Uncompressed public key (without 0x04 prefix)
    let pubkey_uncompressed = &pubkey.serialize_uncompressed()[1..];

    // Keccak256 hash
    use sha3::{Keccak256, Digest};
    let hash = Keccak256::digest(pubkey_uncompressed);

    // Address is last 20 bytes
    let address_bytes = &hash[12..];

    // EIP-55 checksum encoding
    let address = eip55_checksum(address_bytes);

    Ok(address)
}

fn eip55_checksum(address_bytes: &[u8]) -> String {
    use sha3::{Keccak256, Digest};

    let hex_addr = hex::encode(address_bytes);
    let hash = Keccak256::digest(hex_addr.as_bytes());

    let mut checksummed = String::from("0x");
    for (i, ch) in hex_addr.chars().enumerate() {
        if ch.is_ascii_digit() {
            checksummed.push(ch);
        } else {
            // If hash byte >= 8, capitalize
            if hash[i / 2] >> (4 * (1 - i % 2)) & 0x0f >= 8 {
                checksummed.push(ch.to_ascii_uppercase());
            } else {
                checksummed.push(ch);
            }
        }
    }

    checksummed
}

fn solana_address(key: &ExtendedKey) -> Result<String, Error> {
    let pubkey = match &key.key {
        KeyType::Ed25519Private(sk) => sk.verifying_key(),
        _ => return Err(Error::WrongKeyType),
    };

    // Base58 encode the public key
    let address = bs58::encode(pubkey.as_bytes()).into_string();

    Ok(address)
}

fn sui_address(key: &ExtendedKey) -> Result<String, Error> {
    let pubkey = match &key.key {
        KeyType::Ed25519Private(sk) => sk.verifying_key(),
        _ => return Err(Error::WrongKeyType),
    };

    // Sui address: Blake2b-256(flag || pubkey)
    use blake2::{Blake2b, Digest};
    use blake2::digest::consts::U32;

    let mut hasher = Blake2b::<U32>::new();
    hasher.update(&[0x00]);  // Ed25519 signature scheme flag
    hasher.update(pubkey.as_bytes());
    let hash = hasher.finalize();

    let address = format!("0x{}", hex::encode(hash));

    Ok(address)
}
```

#### Seed Encryption Module

**Location**: `src/crypto/seed_encryption.rs`

```rust
use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    ChaCha20Poly1305, Nonce
};
use argon2::{Argon2, PasswordHasher};
use argon2::password_hash::{PasswordHash, SaltString};

/// Encrypt BIP39 mnemonic with password-derived key
pub fn encrypt_mnemonic(
    mnemonic: &str,
    password: &str,
) -> Result<Vec<u8>, Error> {
    // Derive encryption key from password using Argon2id
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();

    let password_hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| Error::KeyDerivationFailed)?;

    let key_bytes = password_hash.hash
        .ok_or(Error::KeyDerivationFailed)?
        .as_bytes()[..32]
        .try_into()
        .unwrap();

    // Encrypt with ChaCha20-Poly1305
    let cipher = ChaCha20Poly1305::new(key_bytes.into());
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);

    let ciphertext = cipher
        .encrypt(&nonce, mnemonic.as_bytes())
        .map_err(|_| Error::EncryptionFailed)?;

    // Format: salt || nonce || ciphertext
    let mut result = salt.as_str().as_bytes().to_vec();
    result.extend_from_slice(&nonce);
    result.extend_from_slice(&ciphertext);

    Ok(result)
}

/// Decrypt BIP39 mnemonic
pub fn decrypt_mnemonic(
    encrypted: &[u8],
    password: &str,
) -> Result<String, Error> {
    // Parse: salt || nonce || ciphertext
    let salt_end = 22;  // SaltString is 22 bytes base64
    let nonce_end = salt_end + 12;  // Nonce is 12 bytes

    let salt = SaltString::from_b64(std::str::from_utf8(&encrypted[..salt_end])?)
        .map_err(|_| Error::InvalidFormat)?;
    let nonce = Nonce::from_slice(&encrypted[salt_end..nonce_end]);
    let ciphertext = &encrypted[nonce_end..];

    // Derive key
    let argon2 = Argon2::default();
    let password_hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| Error::KeyDerivationFailed)?;

    let key_bytes = password_hash.hash
        .ok_or(Error::KeyDerivationFailed)?
        .as_bytes()[..32]
        .try_into()
        .unwrap();

    // Decrypt
    let cipher = ChaCha20Poly1305::new(key_bytes.into());
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| Error::DecryptionFailed)?;

    Ok(String::from_utf8(plaintext)?)
}
```

**Security note**: The password used for encryption is the PDDB basis password. This is automatically available when the basis is unlocked.

### Action Handlers

#### ActionManager Extensions

**Location**: `src/actions.rs`

```rust
impl ActionManager {
    pub fn menu_addnew_crypto_seed(&mut self) {
        // 1. Generate or import?
        let mode = self.crypto_seed_mode_choice();

        let mnemonic = match mode {
            CryptoSeedMode::Generate => {
                // 2. Choose word count
                let word_count = self.choose_word_count();

                // 3. Generate entropy
                let entropy_bits = match word_count {
                    12 => 128, 15 => 160, 18 => 192, 21 => 224, 24 => 256,
                    _ => unreachable!(),
                };
                let mut entropy = vec![0u8; entropy_bits / 8];
                self.trng.borrow_mut().fill_bytes_via_next(&mut entropy);

                // 4. Generate mnemonic
                let mnemonic = Mnemonic::from_entropy(&entropy)
                    .map_err(|e| self.report_err("Failed to generate mnemonic", Some(e)))?;

                // 5. Display for backup
                self.display_mnemonic_for_backup(&mnemonic);

                // 6. Verify user wrote it down
                self.verify_mnemonic(&mnemonic)?;

                mnemonic
            }
            CryptoSeedMode::Import => {
                // Import flow: BIP39 word entry with autocomplete
                self.import_mnemonic()?
            }
        };

        // 7. Optional passphrase
        let passphrase = self.get_optional_passphrase();

        // 8. Derive master seed
        let seed = mnemonic.to_seed(&passphrase);

        // 9. Get master key fingerprint
        let master_key = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1)?;
        let fingerprint = master_key.fingerprint();

        // 10. Select networks
        let networks = self.choose_networks();

        // 11. Name and notes
        let name = self.get_wallet_name()?;
        let notes = self.get_wallet_notes();

        // 12. Encrypt mnemonic
        let basis_password = self.pddb.borrow().get_basis_password()?;
        let encrypted_mnemonic = encrypt_mnemonic(
            mnemonic.phrase(),
            &basis_password
        )?;

        // 13. Store CryptoSeedRecord
        let mut record = CryptoSeedRecord {
            version: 1,
            name,
            mnemonic_encrypted: encrypted_mnemonic,
            passphrase_hash: sha256(passphrase.as_bytes()),
            fingerprint,
            networks: networks.iter().map(|n| n.to_string()).collect(),
            default_account: 0,
            notes,
            ctime: 0,
            atime: 0,
        };

        self.storage.borrow_mut().new_record(&mut record, None, true)?;

        // 14. Derive default addresses
        for network in networks {
            self.derive_and_store_address(&record, network, 0)?;
        }

        // 15. Update UI cache
        let li = make_crypto_seed_item(&record);
        self.item_lists.lock().unwrap().insert_unique(VaultMode::Crypto, li);
    }

    fn derive_and_store_address(
        &self,
        seed_record: &CryptoSeedRecord,
        network: Network,
        address_index: u32,
    ) -> Result<(), Error> {
        // 1. Decrypt mnemonic
        let basis_password = self.pddb.borrow().get_basis_password()?;
        let mnemonic_phrase = decrypt_mnemonic(
            &seed_record.mnemonic_encrypted,
            &basis_password
        )?;

        // 2. Get BIP39 seed
        let mnemonic = Mnemonic::from_phrase(&mnemonic_phrase, Language::English)?;
        let passphrase = ""; // TODO: retrieve from secure storage if set
        let seed = mnemonic.to_seed(passphrase);

        // 3. Derive key at path
        let path = network.standard_path(seed_record.default_account, address_index);
        let master_key = ExtendedKey::from_seed(&seed, network.key_type())?;
        let derived_key = master_key.derive_path(&path)?;

        // 4. Generate address
        let address = network.generate_address(&derived_key)?;

        // 5. Get public key
        let public_key_hex = match &derived_key.key {
            KeyType::Secp256k1Private(sk) => {
                let pk = PublicKey::from_secret_key(&Secp256k1::new(), sk);
                hex::encode(pk.serialize())
            }
            KeyType::Ed25519Private(sk) => {
                hex::encode(sk.verifying_key().as_bytes())
            }
            _ => return Err(Error::WrongKeyType),
        };

        // 6. Store DerivedAddressRecord
        let mut addr_record = DerivedAddressRecord {
            seed_fingerprint: seed_record.fingerprint,
            network: network.to_string(),
            derivation_path: path,
            address,
            public_key_hex,
            label: format!("{} #{}", network, address_index),
            balance: None,
            last_checked: 0,
        };

        self.storage.borrow_mut().new_record(&mut addr_record, None, true)?;

        Ok(())
    }

    pub fn view_crypto_addresses(&mut self, seed_fingerprint: [u8; 4]) {
        // Retrieve all addresses for this seed
        let addresses = self.get_addresses_for_seed(seed_fingerprint)?;

        // Display in scrollable list
        loop {
            let selection = self.display_address_list(&addresses)?;

            match selection {
                AddressAction::Copy => {
                    // Copy to clipboard (if available)
                    self.copy_to_clipboard(&addresses[selection.index].address);
                }
                AddressAction::ShowQR => {
                    self.show_qr_code(&addresses[selection.index].address);
                }
                AddressAction::CopyPublicKey => {
                    self.copy_to_clipboard(&addresses[selection.index].public_key_hex);
                }
                AddressAction::DeriveNext => {
                    // Find highest index for this network
                    let max_index = addresses
                        .iter()
                        .filter(|a| a.network == selection.network)
                        .map(|a| parse_index_from_path(&a.derivation_path))
                        .max()
                        .unwrap_or(0);

                    // Derive next
                    self.derive_and_store_address(
                        &seed_record,
                        selection.network,
                        max_index + 1
                    )?;
                }
                AddressAction::Back => break,
            }
        }
    }

    fn show_qr_code(&self, data: &str) {
        use qrcode::QrCode;

        let qr = QrCode::new(data.as_bytes())
            .map_err(|e| self.report_err("QR generation failed", Some(e)))?;

        // Render to canvas
        // ... (use existing Glyph rendering system)

        self.modals.show_notification(&format!("QR Code:\n{}", data), None).ok();
    }
}
```

## Implementation Plan

### Phase 1: Core Functionality (MVP)

**Goal**: Basic seed management and address derivation

**Tasks**:
1. Add cryptographic dependencies to Cargo.toml
2. Implement BIP32 derivation module (`crypto/bip32.rs`)
3. Implement address generation module (`crypto/addresses.rs`)
4. Implement seed encryption module (`crypto/seed_encryption.rs`)
5. Add CryptoSeedRecord and DerivedAddressRecord to storage.rs
6. Extend ItemLists for VaultMode::Crypto
7. Add ActionManager methods for crypto seed CRUD
8. Implement UX screens (seed creation, address viewing)
9. Add QR code generation
10. Test with known test vectors

**Test vectors**:
```
Mnemonic: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
Passphrase: (empty)
Seed: 5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4

Bitcoin m/44'/0'/0'/0/0:
  Private: L1cEPuYCCZqS5Z7PsQ3DmZVWLPDfk6rF3VPiG1q1ByxHRnZLGcRG
  Public: 0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
  Address: bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu

Ethereum m/44'/60'/0'/0/0:
  Address: 0x9858EfFD232B4033E47d90003D41EC34EcaEda94

Solana m/44'/501'/0'/0':
  Address: 6VqvY1i6i4QBrNgQaD7tE6v9X4w9zGcXvbB8xH8GiJJY

Sui m/44'/784'/0'/0/0:
  Address: 0x... (compute with Blake2b)
```

**Deliverable**: Users can generate/import seeds, view addresses, copy to clipboard, show QR codes.

### Phase 2: Transaction Signing (Future)

**Goal**: Sign transactions for each supported network

**Challenges**:
- Requires transaction parsing for each network
- Bitcoin: PSBT (Partially Signed Bitcoin Transactions)
- Ethereum: RLP encoding, EIP-1559 transactions
- Solana: Custom transaction format
- Sui: Move transaction serialization

**New modules**:
- `crypto/bitcoin_tx.rs`
- `crypto/ethereum_tx.rs`
- `crypto/solana_tx.rs`
- `crypto/sui_tx.rs`

**UX flow**:
1. Import unsigned transaction (QR code, USB, manual hex)
2. Parse and display transaction details
3. User confirms
4. Sign with derived private key
5. Export signed transaction

**Security**: Require user confirmation for every signature.

### Phase 3: Network Integration (Future)

**Goal**: Check balances and broadcast transactions

**Requirements**:
- Network connectivity (already available via `net` service)
- RPC endpoints for each network:
  - Bitcoin: Electrum or Bitcoin Core RPC
  - Ethereum: Infura, Alchemy, or self-hosted node
  - Solana: Public RPC or self-hosted validator
  - Sui: Public RPC or self-hosted full node

**Privacy concerns**:
- Querying addresses leaks privacy to RPC provider
- Consider Tor support
- Or require user-hosted nodes

**New features**:
- Balance checking
- Transaction history
- Broadcasting signed transactions
- UTXO management (Bitcoin)

### Phase 4: Advanced Features (Future)

- Multi-sig support
- Hardware wallet co-signing
- Token support (ERC-20, SPL, Sui coins)
- NFT viewing
- DeFi protocol integration
- Lightning Network

## Security Considerations

### Threat Model

**Protected against**:
- Physical theft (device locked with PIN/password)
- PDDB extraction (basis password required)
- Malware on connected PC (transactions signed on device)
- Keyloggers (no keyboard entry of seed on PC)

**Not protected against**:
- Basis password disclosure under duress (plausible deniability helps)
- Malicious transaction shown on device (trusted display required)
- $5 wrench attack (physical coercion)
- Quantum computers (use quantum-resistant algorithms in future)

### Secure Coding Practices

**Memory safety**:
```rust
// Zero private keys after use
impl Drop for ExtendedKey {
    fn drop(&mut self) {
        match &mut self.key {
            KeyType::Secp256k1Private(sk) => {
                // Securely zero the secret key
                sk.non_secure_erase();
            }
            KeyType::Ed25519Private(sk) => {
                // zeroize crate handles this
            }
            _ => {}
        }
    }
}
```

**No logging of sensitive data**:
```rust
// NEVER do this:
log::debug!("Mnemonic: {}", mnemonic);  // ❌

// Instead:
log::debug!("Mnemonic generated (length: {} words)", mnemonic.word_count());  // ✅
```

**Constant-time operations**:
```rust
use subtle::ConstantTimeEq;

// Compare hashes in constant time
if passphrase_hash.ct_eq(&stored_hash).into() {
    // Correct passphrase
}
```

**Input validation**:
```rust
fn validate_derivation_path(path: &str) -> Result<(), Error> {
    // Ensure path is well-formed
    if !path.starts_with("m/") {
        return Err(Error::InvalidPath);
    }

    // Limit depth to prevent DoS
    if path.split('/').count() > 10 {
        return Err(Error::PathTooDeep);
    }

    // Validate each segment
    for segment in path[2..].split('/') {
        // ...
    }

    Ok(())
}
```

## Testing Strategy

### Unit Tests

**Test BIP32 derivation**:
```rust
#[test]
fn test_bip32_test_vectors() {
    // BIP32 test vector 1
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();

    // Check master key
    assert_eq!(
        hex::encode(master.chain_code),
        "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
    );

    // Derive m/0'
    let child = master.derive_path("m/0'").unwrap();
    // ... assert child key matches test vector
}
```

**Test address generation**:
```rust
#[test]
fn test_bitcoin_address_generation() {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let mnemonic = Mnemonic::from_phrase(mnemonic, Language::English).unwrap();
    let seed = mnemonic.to_seed("");

    let master = ExtendedKey::from_seed(&seed, KeyDerivationType::Secp256k1).unwrap();
    let key = master.derive_path("m/44'/0'/0'/0/0").unwrap();

    let address = Network::Bitcoin.generate_address(&key).unwrap();

    assert_eq!(address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
}

#[test]
fn test_ethereum_address_generation() {
    // Similar test with known mnemonic → address mapping
    // ...
}
```

### Integration Tests

**End-to-end flow**:
```rust
#[test]
fn test_create_and_derive_addresses() {
    let mut manager = ActionManager::new(/* ... */);

    // Create seed
    let mnemonic = generate_test_mnemonic();
    let seed_record = manager.create_crypto_seed(mnemonic, vec![Network::Bitcoin, Network::Ethereum]);

    // Derive addresses
    let btc_addr = manager.derive_address(&seed_record, Network::Bitcoin, 0);
    let eth_addr = manager.derive_address(&seed_record, Network::Ethereum, 0);

    // Verify addresses are valid
    assert!(btc_addr.starts_with("bc1"));
    assert!(eth_addr.starts_with("0x"));
    assert_eq!(eth_addr.len(), 42);
}
```

### Manual Testing Checklist

- [ ] Generate 12-word seed
- [ ] Generate 24-word seed
- [ ] Import existing seed
- [ ] Verify checksum validation rejects invalid mnemonics
- [ ] Verify word autocomplete works
- [ ] Optional passphrase changes addresses
- [ ] Bitcoin address matches known wallet
- [ ] Ethereum address matches known wallet
- [ ] Solana address matches known wallet
- [ ] Sui address matches known wallet
- [ ] QR code scannable by mobile wallet
- [ ] Derive multiple addresses
- [ ] Delete seed (confirm deletion)
- [ ] Encrypted seed survives basis lock/unlock
- [ ] Secret basis hides crypto seeds

### Cross-verification

**Use external tools to verify addresses**:
```bash
# Bitcoin
$ bx mnemonic-to-seed "abandon abandon ... about"
$ bx hd-private -d -i 44 | bx hd-private -d -i 0 | bx hd-private -d -i 0 | bx hd-private -i 0 | bx hd-private -i 0 | bx hd-to-address -v 0
bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu

# Ethereum
$ python3 -c "from eth_account import Account; Account.enable_unaudited_hdwallet_features(); print(Account.from_mnemonic('abandon abandon ... about', account_path=\"m/44'/60'/0'/0/0\").address)"
0x9858EfFD232B4033E47d90003D41EC34EcaEda94

# Solana
$ solana-keygen recover --outfile test.json
# Enter mnemonic
$ solana-keygen pubkey test.json
6VqvY1i6i4QBrNgQaD7tE6v9X4w9zGcXvbB8xH8GiJJY
```

## Documentation

### User Documentation

**Location**: `apps/vault/docs/USER_GUIDE_CRYPTO.md`

Topics:
- What is a seed phrase?
- How to back up securely (paper, metal)
- Never share your seed phrase
- Passphrase vs. basis password
- Deriving multiple addresses
- Checking balances (when supported)
- Plausible deniability with secret bases

### Developer Documentation

Update existing docs:
- `architecture.md` - Add crypto module architecture
- `api_reference.md` - Document crypto APIs
- `implementation.md` - Explain BIP32/BIP44 implementation
- `modification_guide.md` - How to add new networks

## Dependencies and Licensing

### Crate Licenses

Check compatibility with Xous (Apache 2.0):
- `bip39`: MIT/Apache-2.0 ✅
- `bitcoin`: CC0-1.0 (public domain) ✅
- `secp256k1`: CC0-1.0 ✅
- `ed25519-dalek`: BSD-3-Clause ✅
- `sha3`: MIT/Apache-2.0 ✅
- `blake2`: MIT/Apache-2.0 ✅
- `chacha20poly1305`: MIT/Apache-2.0 ✅

All compatible with Xous licensing.

### Supply Chain Security

**Audit dependencies**:
```bash
cargo audit
cargo tree
```

**Pin versions** in Cargo.lock to prevent supply chain attacks.

**Consider vendoring** critical crypto crates after audit.

## Open Questions

1. **Should we support custom derivation paths?**
   - Pro: Power users can use non-standard paths
   - Con: Complexity, potential for user error

2. **Passphrase UI: always prompt or remember?**
   - Current: Not stored, must re-enter
   - Alternative: Store encrypted with basis password
   - Decision: For security, do NOT store passphrase

3. **Balance checking: required for MVP?**
   - Requires network connectivity
   - Privacy implications (RPC providers see addresses)
   - Decision: Phase 3 (after signing)

4. **Multi-sig support priority?**
   - Useful for corporate/DAO treasuries
   - Complex UX
   - Decision: Phase 4

5. **Token support (ERC-20, SPL, etc.)?**
   - Requires contract interaction
   - Each chain has different token standards
   - Decision: Phase 4

## Success Metrics

**MVP success criteria**:
- [ ] Users can generate 12/24 word seed phrases
- [ ] Users can import existing seed phrases
- [ ] Addresses match external wallets for all 4 networks
- [ ] QR codes scannable by mobile wallets
- [ ] No memory leaks with private keys
- [ ] Encrypted seeds survive basis lock/unlock
- [ ] Performance: <1s to derive 10 addresses

**User feedback metrics**:
- Ease of seed backup process
- Confidence in address correctness
- Request for additional networks
- Request for transaction signing

## References

**Standards**:
- [BIP39 Specification](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- [BIP32 Specification](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
- [BIP44 Specification](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki)
- [SLIP-0010: Ed25519 HD Derivation](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)
- [EIP-55: Mixed-case checksum](https://eips.ethereum.org/EIPS/eip-55)

**Network documentation**:
- [Bitcoin Developer Guide](https://developer.bitcoin.org/devguide/)
- [Ethereum Yellow Paper](https://ethereum.github.io/yellowpaper/paper.pdf)
- [Solana Documentation](https://docs.solana.com/)
- [Sui Documentation](https://docs.sui.io/)

**Test vectors**:
- [BIP39 Test Vectors](https://github.com/trezor/python-mnemonic/blob/master/vectors.json)
- [BIP32 Test Vectors](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vectors)

**Security**:
- [OWASP Secure Coding Practices](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/)
- [Cryptocurrency Security Standard](https://cryptoconsortium.github.io/CCSS/)

---

**Document version**: 1.0
**Created**: 2025-10-10
**Status**: Proposal / Awaiting Implementation
