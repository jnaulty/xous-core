# Sui First-Party Wallet Implementation Plan

## Executive Summary

This document outlines the implementation plan for first-party Sui support in the Xous Vault crypto wallet, prioritized as the primary blockchain integration. Bitcoin support will follow as secondary priority.

## Current Status

### ✅ Already Implemented
- Sui address derivation (Blake2b-256 with Ed25519)
- BIP32/BIP44 key derivation for Sui (m/44'/784'/0'/0'/0')
- Ed25519 private key generation and management
- Encrypted seed storage in PDDB
- Basic address viewing UX

### ❌ Missing for Full Sui Support
- Transaction signing (ProgrammableTransaction)
- Personal message signing
- QR code generation/scanning
- Transaction approval UX
- Signature export

## Architecture Overview

### Sui Transaction Flow

```
User Action → QR Scan/Import → Parse Transaction → Display for Approval →
Sign with Ed25519 → Export Signed Transaction → QR Code/Export
```

### Key Dependencies

```toml
[dependencies]
# Sui SDK (from mystenlabs/sui-rust-sdk)
sui-sdk-types = { version = "0.0.8", path = "../../../mystenlabs/sui-rust-sdk/crates/sui-sdk-types", features = ["serde", "hash"] }
sui-crypto = { version = "0.0.8", path = "../../../mystenlabs/sui-rust-sdk/crates/sui-crypto", features = ["ed25519"] }
sui-transaction-builder = { version = "0.0.8", path = "../../../mystenlabs/sui-rust-sdk/crates/sui-transaction-builder" }

# QR Code support
qrcode = { version = "0.14", default-features = false }
image = { version = "0.25", default-features = false, features = ["png"] }
```

## Implementation Tasks

### Phase 1: Transaction Signing Infrastructure

#### 1.1 Create Sui Signing Module

**File**: `apps/vault/src/crypto/signing/sui.rs`

```rust
use crate::crypto::bip32::ExtendedKey;
use crate::crypto::error::{CryptoError, Result};
use sui_sdk_types::{Transaction, PersonalMessage, UserSignature};
use sui_crypto::ed25519::Ed25519PrivateKey;
use sui_crypto::{SuiSigner, Signer};

pub struct SuiTransactionSigner {
    private_key: Ed25519PrivateKey,
}

impl SuiTransactionSigner {
    /// Create signer from derived Ed25519 key
    pub fn from_extended_key(key: &ExtendedKey) -> Result<Self> {
        // Extract 32-byte Ed25519 private key from extended key
        let private_bytes = key.private_key_bytes()?;
        let private_key = Ed25519PrivateKey::new(private_bytes);
        Ok(Self { private_key })
    }

    /// Sign a Sui transaction
    pub fn sign_transaction(&self, tx: &Transaction) -> Result<UserSignature> {
        self.private_key
            .sign_transaction(tx)
            .map_err(|e| CryptoError::SigningError(format!("{:?}", e)))
    }

    /// Sign a personal message for authentication
    pub fn sign_message(&self, msg: &PersonalMessage) -> Result<UserSignature> {
        self.private_key
            .sign_personal_message(msg)
            .map_err(|e| CryptoError::SigningError(format!("{:?}", e)))
    }
}
```

#### 1.2 Transaction Parsing & Validation

**File**: `apps/vault/src/crypto/signing/sui_tx.rs`

```rust
use sui_sdk_types::{Transaction, ProgrammableTransaction, SignedTransaction};
use crate::crypto::error::{CryptoError, Result};

pub struct SuiTransactionParser;

impl SuiTransactionParser {
    /// Parse transaction from BCS bytes
    pub fn from_bcs(bytes: &[u8]) -> Result<Transaction> {
        bcs::from_bytes(bytes)
            .map_err(|e| CryptoError::InvalidTransaction(format!("BCS decode failed: {:?}", e)))
    }

    /// Parse transaction from base64 string (common in QR codes)
    pub fn from_base64(base64_str: &str) -> Result<Transaction> {
        use base64ct::{Base64, Encoding};
        let bytes = Base64::decode_vec(base64_str)
            .map_err(|e| CryptoError::InvalidTransaction(format!("Base64 decode failed: {:?}", e)))?;
        Self::from_bcs(&bytes)
    }

    /// Extract human-readable summary for approval UI
    pub fn summarize(tx: &Transaction) -> TransactionSummary {
        TransactionSummary {
            sender: tx.sender,
            gas_budget: tx.gas_payment.budget,
            gas_price: tx.gas_payment.price,
            commands: Self::summarize_commands(&tx.kind),
        }
    }

    fn summarize_commands(kind: &TransactionKind) -> Vec<String> {
        match kind {
            TransactionKind::ProgrammableTransaction(ptb) => {
                ptb.commands.iter().map(|cmd| match cmd {
                    Command::MoveCall(call) => format!(
                        "Call: {}::{}::{}",
                        call.package, call.module, call.function
                    ),
                    Command::TransferObjects(transfer) => format!(
                        "Transfer: {} objects",
                        transfer.objects.len()
                    ),
                    Command::SplitCoins(_) => "Split Coins".to_string(),
                    Command::MergeCoins(_) => "Merge Coins".to_string(),
                    Command::Publish(_) => "Publish Package".to_string(),
                    Command::Upgrade(_) => "Upgrade Package".to_string(),
                    _ => "Unknown Command".to_string(),
                }).collect()
            }
            _ => vec!["System Transaction".to_string()],
        }
    }
}

pub struct TransactionSummary {
    pub sender: Address,
    pub gas_budget: u64,
    pub gas_price: u64,
    pub commands: Vec<String>,
}
```

### Phase 2: QR Code Support

#### 2.1 QR Code Generation

**File**: `apps/vault/src/crypto/qr/generator.rs`

```rust
use qrcode::QrCode;
use qrcode::render::unicode;

pub struct QrGenerator;

impl QrGenerator {
    /// Generate QR code for Sui address
    pub fn address_qr(address: &str) -> Result<String> {
        let code = QrCode::new(address)?;
        let string = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .build();
        Ok(string)
    }

    /// Generate QR code for signed transaction (Base64 encoded)
    pub fn signed_tx_qr(signed_tx: &SignedTransaction) -> Result<String> {
        use base64ct::{Base64, Encoding};
        let bcs_bytes = bcs::to_bytes(signed_tx)?;
        let base64_str = Base64::encode_string(&bcs_bytes);

        let code = QrCode::new(base64_str)?;
        let string = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .build();
        Ok(string)
    }
}
```

#### 2.2 QR Code Scanning

**File**: `apps/vault/src/crypto/qr/scanner.rs`

```rust
// Note: Requires camera integration or manual base64 input
pub struct QrScanner;

impl QrScanner {
    /// Parse transaction from QR code data (base64 string)
    pub fn parse_transaction_qr(qr_data: &str) -> Result<Transaction> {
        SuiTransactionParser::from_base64(qr_data)
    }
}
```

### Phase 3: User Interface Integration

#### 3.1 Transaction Signing Flow

**File**: `apps/vault/src/actions.rs` (extend existing)

```rust
// In VaultMode::Crypto handler
fn menu_sign_transaction(&mut self) {
    // 1. Prompt for transaction input (QR scan or base64 paste)
    let tx_data = match self.modals.input_text("Enter transaction (base64):") {
        Some(data) => data,
        None => return,
    };

    // 2. Parse transaction
    let transaction = match SuiTransactionParser::from_base64(&tx_data) {
        Ok(tx) => tx,
        Err(e) => {
            self.report_err("Invalid transaction", Some(e));
            return;
        }
    };

    // 3. Display transaction summary for approval
    let summary = SuiTransactionParser::summarize(&transaction);
    let approval_text = format!(
        "Sui Transaction\n\n\
         Sender: {}\n\
         Gas Budget: {} MIST\n\
         Gas Price: {} MIST\n\n\
         Commands:\n{}\n\n\
         Sign this transaction?",
        summary.sender,
        summary.gas_budget,
        summary.gas_price,
        summary.commands.join("\n")
    );

    let approved = self.modals.ask_question(&approval_text, None);
    if !approved {
        return;
    }

    // 4. Get selected wallet and password
    let record = /* get current CryptoSeedRecord */;
    let password = match self.prompt_seed_password("Enter password to sign:") {
        Some(pw) => pw,
        None => return,
    };

    // 5. Decrypt seed and derive Sui key
    let encrypted_seed = EncryptedSeed::from_bytes(&record.mnemonic_encrypted)?;
    let mnemonic_bytes = SeedEncryption::decrypt(&encrypted_seed, &password)?;
    let mnemonic = String::from_utf8(mnemonic_bytes.as_slice().to_vec())?;
    let mnemonic = mnemonic.parse::<Mnemonic>()?;

    let seed = mnemonic.to_seed("");
    let path = "m/44'/784'/0'/0'/0'";
    let master_key = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519)?;
    let derived_key = master_key.derive_path(path)?;

    // 6. Sign transaction
    let signer = SuiTransactionSigner::from_extended_key(&derived_key)?;
    let signature = signer.sign_transaction(&transaction)?;

    // 7. Create signed transaction
    let signed_tx = SignedTransaction {
        transaction,
        signatures: vec![signature],
    };

    // 8. Display signed transaction as QR code or base64
    let qr = QrGenerator::signed_tx_qr(&signed_tx)?;
    self.modals.show_notification(&format!("Signed Transaction:\n\n{}", qr), None);
}
```

#### 3.2 Message Signing Flow

**File**: `apps/vault/src/actions.rs` (extend existing)

```rust
fn menu_sign_message(&mut self) {
    // 1. Prompt for message
    let message_text = match self.modals.input_text("Enter message to sign:") {
        Some(msg) => msg,
        None => return,
    };

    // 2. Get wallet and password
    let record = /* get current CryptoSeedRecord */;
    let password = match self.prompt_seed_password("Enter password to sign:") {
        Some(pw) => pw,
        None => return,
    };

    // 3. Decrypt and derive key (same as transaction signing)
    let encrypted_seed = EncryptedSeed::from_bytes(&record.mnemonic_encrypted)?;
    let mnemonic_bytes = SeedEncryption::decrypt(&encrypted_seed, &password)?;
    let mnemonic = String::from_utf8(mnemonic_bytes.as_slice().to_vec())?;
    let mnemonic = mnemonic.parse::<Mnemonic>()?;

    let seed = mnemonic.to_seed("");
    let path = "m/44'/784'/0'/0'/0'";
    let master_key = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519)?;
    let derived_key = master_key.derive_path(path)?;

    // 4. Sign message
    let signer = SuiTransactionSigner::from_extended_key(&derived_key)?;
    let personal_msg = PersonalMessage(message_text.into_bytes().into());
    let signature = signer.sign_message(&personal_msg)?;

    // 5. Display signature (base64 encoded)
    use base64ct::{Base64, Encoding};
    let sig_bytes = bcs::to_bytes(&signature)?;
    let sig_base64 = Base64::encode_string(&sig_bytes);

    self.modals.show_notification(
        &format!("Message Signature:\n\n{}", sig_base64),
        None
    );
}
```

#### 3.3 Enhanced Address Viewing with QR

**File**: `apps/vault/src/actions.rs` (extend menu_edit)

```rust
// In the existing address viewing code, add QR generation:
let address_with_qr = format!(
    "Wallet: {}\n\n\
     Sui: {}\n\
     Path: {}\n\n\
     QR Code:\n{}",
    record.name,
    sui_address,
    path_str,
    QrGenerator::address_qr(&sui_address)?
);

self.modals.show_notification(&address_with_qr, None);
```

### Phase 4: Menu Integration

#### 4.1 Add New Action Keys

**File**: `apps/vault/src/ux/framework.rs`

```rust
// In VaultMode::Crypto submenu:
#[cfg(feature = "crypto-wallet")]
VaultMode::Crypto => {
    self.menu_mgr.insert_item(MenuItem {
        name: xous_ipc::String::from_str("Sign Transaction"),
        action_conn: Some(self.action_conn),
        close_on_select: false,
        is_checkbox: false,
    }, 0);

    self.menu_mgr.insert_item(MenuItem {
        name: xous_ipc::String::from_str("Sign Message"),
        action_conn: Some(self.action_conn),
        close_on_select: false,
        is_checkbox: false,
    }, 1);

    self.menu_mgr.insert_item(MenuItem {
        name: xous_ipc::String::from_str("View Address (QR)"),
        action_conn: Some(self.action_conn),
        close_on_select: false,
        is_checkbox: false,
    }, 2);
}
```

## Testing Plan

### Unit Tests

1. **Transaction Parsing**
   - Parse valid BCS-encoded transactions
   - Parse base64-encoded transactions
   - Reject malformed transactions

2. **Signature Verification**
   - Sign and verify transactions
   - Sign and verify personal messages
   - Test with known test vectors

3. **QR Code Generation**
   - Generate QR for addresses
   - Generate QR for signed transactions
   - Verify encoding/decoding round-trip

### Integration Tests

1. **Devnet Testing**
   - Create test wallet on devnet
   - Sign real devnet transactions
   - Submit signed transactions via RPC
   - Verify on-chain execution

2. **UX Flow Testing**
   - Test complete signing workflow
   - Test error cases (wrong password, invalid tx)
   - Test QR display on device

## Bitcoin Implementation (Secondary Priority)

After Sui is complete, implement Bitcoin support following similar patterns:

### Bitcoin-Specific Requirements

1. **PSBT (Partially Signed Bitcoin Transactions)**
   - Parse PSBT format (base64 or binary)
   - Extract inputs, outputs, fee information
   - Sign with derived BIP32 keys

2. **Dependencies**
   ```toml
   bitcoin = { version = "0.32", default-features = false, features = ["no-std"] }
   miniscript = { version = "12", default-features = false }
   ```

3. **Signing Flow**
   - Import PSBT via QR or base64
   - Display inputs/outputs/fee for approval
   - Sign with appropriate key derivations
   - Export signed PSBT

4. **QR Code Format**
   - Use UR (Uniform Resources) encoding for large PSBTs
   - Animated QR for multi-part messages

## Security Considerations

1. **Key Derivation**
   - Always derive keys fresh for each signing operation
   - Never cache unencrypted private keys
   - Zeroize key material after use

2. **Transaction Validation**
   - Verify sender matches wallet address
   - Check gas budget is reasonable
   - Warn on unusual transaction patterns

3. **User Consent**
   - Always show transaction details before signing
   - Require explicit approval
   - Log signing events with timestamps

4. **Error Handling**
   - Clear error messages for users
   - Don't leak sensitive info in errors
   - Graceful degradation

## Dependencies Summary

### New Cargo.toml Entries

```toml
[dependencies]
# Sui SDK support
sui-sdk-types = { version = "0.0.8", path = "../../../mystenlabs/sui-rust-sdk/crates/sui-sdk-types", features = ["serde", "hash"], optional = true }
sui-crypto = { version = "0.0.8", path = "../../../mystenlabs/sui-rust-sdk/crates/sui-crypto", features = ["ed25519"], optional = true }
sui-transaction-builder = { version = "0.0.8", path = "../../../mystenlabs/sui-rust-sdk/crates/sui-transaction-builder", optional = true }

# QR code support
qrcode = { version = "0.14", default-features = false, optional = true }
base64ct = { version = "1.6", features = ["std"], optional = true }

# Bitcoin PSBT support (future)
bitcoin = { version = "0.32", default-features = false, features = ["no-std"], optional = true }
miniscript = { version = "12", default-features = false, optional = true }

[features]
crypto-wallet = [
    "dep:bip39",
    "dep:ed25519-dalek",
    "dep:k256",
    "dep:sha2",
    "dep:ripemd",
    "dep:bs58",
    "dep:bech32",
    "dep:chacha20poly1305",
    "dep:argon2",
    "dep:zeroize",
    "dep:sui-sdk-types",
    "dep:sui-crypto",
    "dep:sui-transaction-builder",
    "dep:qrcode",
    "dep:base64ct",
]

crypto-wallet-bitcoin = [
    "crypto-wallet",
    "dep:bitcoin",
    "dep:miniscript",
]
```

## Success Criteria

### Sui (First-Party)
- ✅ Sign Sui ProgrammableTransactions
- ✅ Sign Sui PersonalMessages
- ✅ Display addresses as QR codes
- ✅ Import transactions via QR/base64
- ✅ Export signed transactions as QR/base64
- ✅ Complete UX flows for all operations
- ✅ Devnet testing successful

### Bitcoin (Secondary)
- ✅ Parse and sign PSBTs
- ✅ Display Bitcoin addresses as QR
- ✅ Import PSBTs via QR (UR format)
- ✅ Export signed PSBTs
- ✅ Testnet verification

## Timeline Estimate

- **Phase 1** (Sui Signing): 3-5 days
- **Phase 2** (QR Support): 2-3 days
- **Phase 3** (UI Integration): 2-4 days
- **Phase 4** (Testing & Polish): 2-3 days
- **Total Sui**: ~10-15 days

- **Bitcoin PSBT**: 5-7 days (after Sui complete)

## Next Steps

1. ✅ Review and approve this plan
2. Add sui-rust-sdk dependencies to Cargo.toml
3. Implement Sui signing module
4. Add QR code generation
5. Integrate into Vault UX
6. Test on devnet
7. Security review
8. Begin Bitcoin implementation
