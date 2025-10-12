# Sui Demo Implementation Plan - Updated

## Demo Requirements

**Device Capabilities:**
- ✅ Can DISPLAY QR codes (no camera for scanning)
- ✅ Can connect to Sui RPC (fullnode)
- ✅ Builds transactions locally using RPC data
- ✅ Signs transactions with local keys
- ✅ Displays signed transactions as QR codes

**Demo Flows:**
1. **Receive**: Show address QR → External wallet scans → Sends funds
2. **Send**: Build tx via RPC → Sign → Show signed tx QR → External app broadcasts
3. **Sign Message**: Sign locally → Show signature QR

## Implementation Steps (Test After Each)

### Step 1: Update Dependencies
**File**: `apps/vault/Cargo.toml`

Add to dependencies:
```toml
# Sui SDK support (for transaction signing)
sui-sdk-types = { path = "/home/pacific/github.com/mystenlabs/sui-rust-sdk/crates/sui-sdk-types", default-features = false, features = ["serde", "hash"], optional = true }
sui-crypto = { path = "/home/pacific/github.com/mystenlabs/sui-rust-sdk/crates/sui-crypto", default-features = false, features = ["ed25519"], optional = true }
sui-transaction-builder = { path = "/home/pacific/github.com/mystenlabs/sui-rust-sdk/crates/sui-transaction-builder", optional = true }

# RPC client (async)
reqwest = { version = "0.12", default-features = false, features = ["json", "rustls-tls"], optional = true }
tokio = { version = "1.0", features = ["sync", "rt"], optional = true }
serde = { version = "1.0", features = ["derive"], optional = true }
serde_json = { version = "1.0", optional = true }

# QR code support (output only)
qrcode = { version = "0.14", default-features = false, optional = true }
base64ct = { version = "1.6", features = ["std"], optional = true }

# BCS serialization
bcs = { version = "0.1.6", optional = true }

# Ed25519 signing
ed25519-dalek = { version = "2.1", default-features = false, features = ["zeroize"], optional = true }
```

Update feature:
```toml
crypto-wallet = [
    "bip39",
    "k256",
    "ripemd",
    "bech32",
    "sha3",
    "bs58",
    "blake2",
    "chacha20poly1305",
    "argon2",
    "zeroize",
    "ed25519-dalek",
    "sui-sdk-types",
    "sui-crypto",
    "sui-transaction-builder",
    "reqwest",
    "tokio",
    "serde",
    "serde_json",
    "qrcode",
    "base64ct",
    "bcs",
]
```

**Test**: `cargo check -p vault --features crypto-wallet`

### Step 2: Create Module Structure
Create directories:
```bash
mkdir -p apps/vault/src/crypto/signing
mkdir -p apps/vault/src/crypto/sui
mkdir -p apps/vault/src/crypto/qr
```

### Step 3: Add Error Types for Signing
**File**: `apps/vault/src/crypto/error.rs`

Add new error variants:
```rust
#[derive(Debug)]
pub enum CryptoError {
    // ... existing variants ...

    /// Signing operation failed
    SigningError(String),

    /// Invalid transaction
    InvalidTransaction(String),

    /// RPC error
    RpcError(String),

    /// QR code generation failed
    QrCodeError(String),
}
```

**Test**: `cargo check -p vault --features crypto-wallet`

### Step 4: Implement QR Generator (Output Only)
**File**: `apps/vault/src/crypto/qr/mod.rs`

```rust
#[cfg(feature = "crypto-wallet")]
pub mod generator;
```

**File**: `apps/vault/src/crypto/qr/generator.rs`

```rust
use crate::crypto::error::{CryptoError, Result};
use qrcode::QrCode;
use qrcode::render::unicode;

pub struct QrGenerator;

impl QrGenerator {
    /// Generate text-based QR code for display
    fn render_qr(data: &str) -> Result<String> {
        let code = QrCode::new(data)
            .map_err(|e| CryptoError::QrCodeError(format!("QR generation failed: {:?}", e)))?;

        let string = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .build();

        Ok(string)
    }

    /// Generate QR code for Sui address (receiving)
    pub fn address_qr(address: &str) -> Result<String> {
        Self::render_qr(address)
    }

    /// Generate QR code for signed transaction (Base64 encoded BCS)
    pub fn signed_tx_qr(signed_tx_bcs: &[u8]) -> Result<String> {
        use base64ct::{Base64, Encoding};
        let base64_str = Base64::encode_string(signed_tx_bcs);
        Self::render_qr(&base64_str)
    }

    /// Generate QR code for signature (Base64 encoded BCS)
    pub fn signature_qr(signature_bcs: &[u8]) -> Result<String> {
        use base64ct::{Base64, Encoding};
        let base64_str = Base64::encode_string(signature_bcs);
        Self::render_qr(&base64_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_address_qr() {
        let address = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let qr = QrGenerator::address_qr(address).unwrap();
        assert!(!qr.is_empty());
    }
}
```

**Test**: `cargo test -p vault --features crypto-wallet qr::generator`

### Step 5: Implement Sui Transaction Signer
**File**: `apps/vault/src/crypto/signing/mod.rs`

```rust
#[cfg(feature = "crypto-wallet")]
pub mod sui;
```

**File**: `apps/vault/src/crypto/signing/sui.rs`

```rust
use crate::crypto::bip32::ExtendedKey;
use crate::crypto::error::{CryptoError, Result};

#[cfg(feature = "crypto-wallet")]
use sui_sdk_types::{Transaction, PersonalMessage, UserSignature};
#[cfg(feature = "crypto-wallet")]
use sui_crypto::ed25519::Ed25519PrivateKey;
#[cfg(feature = "crypto-wallet")]
use sui_crypto::{SuiSigner, Signer};

pub struct SuiTransactionSigner {
    #[cfg(feature = "crypto-wallet")]
    private_key: Ed25519PrivateKey,
}

impl SuiTransactionSigner {
    /// Create signer from derived Ed25519 extended key
    #[cfg(feature = "crypto-wallet")]
    pub fn from_extended_key(key: &ExtendedKey) -> Result<Self> {
        // Extract 32-byte Ed25519 private key
        let private_bytes = key.private_key_bytes()?;

        if private_bytes.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }

        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&private_bytes[..32]);

        let private_key = Ed25519PrivateKey::new(bytes);
        Ok(Self { private_key })
    }

    /// Sign a Sui transaction
    #[cfg(feature = "crypto-wallet")]
    pub fn sign_transaction(&self, tx: &Transaction) -> Result<UserSignature> {
        self.private_key
            .sign_transaction(tx)
            .map_err(|e| CryptoError::SigningError(format!("Transaction signing failed: {:?}", e)))
    }

    /// Sign a personal message for authentication
    #[cfg(feature = "crypto-wallet")]
    pub fn sign_message(&self, msg: &PersonalMessage) -> Result<UserSignature> {
        self.private_key
            .sign_personal_message(msg)
            .map_err(|e| CryptoError::SigningError(format!("Message signing failed: {:?}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test will be added after we can derive test keys
}
```

**Test**: `cargo check -p vault --features crypto-wallet`

### Step 6: Implement Sui RPC Client
**File**: `apps/vault/src/crypto/sui/mod.rs`

```rust
#[cfg(feature = "crypto-wallet")]
pub mod rpc;
#[cfg(feature = "crypto-wallet")]
pub mod builder;
```

**File**: `apps/vault/src/crypto/sui/rpc.rs`

```rust
use crate::crypto::error::{CryptoError, Result};
use sui_sdk_types::Address;
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct SuiRpcClient {
    endpoint: String,
    client: reqwest::Client,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GasObject {
    pub object_id: String,
    pub version: u64,
    pub digest: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Coin {
    pub coin_object_id: String,
    pub version: u64,
    pub digest: String,
    pub balance: u64,
}

impl SuiRpcClient {
    pub fn new(endpoint: String) -> Self {
        Self {
            endpoint,
            client: reqwest::Client::new(),
        }
    }

    /// Get gas objects for an address
    pub async fn get_gas_objects(&self, address: &Address) -> Result<Vec<GasObject>> {
        // RPC call: suix_getCoins with SUI coin type
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "suix_getCoins",
            "params": [address.to_string(), "0x2::sui::SUI", null, null]
        });

        let response = self.client
            .post(&self.endpoint)
            .json(&request)
            .send()
            .await
            .map_err(|e| CryptoError::RpcError(format!("RPC request failed: {:?}", e)))?;

        let result: serde_json::Value = response
            .json()
            .await
            .map_err(|e| CryptoError::RpcError(format!("RPC parse failed: {:?}", e)))?;

        // Parse coins from response
        let coins = result["result"]["data"]
            .as_array()
            .ok_or_else(|| CryptoError::RpcError("Invalid response format".to_string()))?;

        let gas_objects = coins.iter()
            .map(|coin| {
                Ok(GasObject {
                    object_id: coin["coinObjectId"].as_str().unwrap_or("").to_string(),
                    version: coin["version"].as_u64().unwrap_or(0),
                    digest: coin["digest"].as_str().unwrap_or("").to_string(),
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(gas_objects)
    }

    /// Get reference gas price
    pub async fn get_reference_gas_price(&self) -> Result<u64> {
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "suix_getReferenceGasPrice",
            "params": []
        });

        let response = self.client
            .post(&self.endpoint)
            .json(&request)
            .send()
            .await
            .map_err(|e| CryptoError::RpcError(format!("RPC request failed: {:?}", e)))?;

        let result: serde_json::Value = response
            .json()
            .await
            .map_err(|e| CryptoError::RpcError(format!("RPC parse failed: {:?}", e)))?;

        result["result"]
            .as_u64()
            .ok_or_else(|| CryptoError::RpcError("Invalid gas price".to_string()))
    }

    /// Get all coins for address (for balance)
    pub async fn get_all_coins(&self, address: &Address) -> Result<Vec<Coin>> {
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "suix_getAllCoins",
            "params": [address.to_string(), null, null]
        });

        let response = self.client
            .post(&self.endpoint)
            .json(&request)
            .send()
            .await
            .map_err(|e| CryptoError::RpcError(format!("RPC request failed: {:?}", e)))?;

        let result: serde_json::Value = response
            .json()
            .await
            .map_err(|e| CryptoError::RpcError(format!("RPC parse failed: {:?}", e)))?;

        let coins = result["result"]["data"]
            .as_array()
            .ok_or_else(|| CryptoError::RpcError("Invalid response format".to_string()))?;

        let coin_objects = coins.iter()
            .map(|coin| {
                Ok(Coin {
                    coin_object_id: coin["coinObjectId"].as_str().unwrap_or("").to_string(),
                    version: coin["version"].as_u64().unwrap_or(0),
                    digest: coin["digest"].as_str().unwrap_or("").to_string(),
                    balance: coin["balance"].as_str()
                        .unwrap_or("0")
                        .parse()
                        .unwrap_or(0),
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(coin_objects)
    }
}
```

**Test**: `cargo check -p vault --features crypto-wallet`

### Step 7: Implement Transaction Builder
**File**: `apps/vault/src/crypto/sui/builder.rs`

```rust
use crate::crypto::error::{CryptoError, Result};
use crate::crypto::sui::rpc::SuiRpcClient;
use sui_sdk_types::{
    Transaction, TransactionKind, ProgrammableTransaction,
    GasPayment, TransactionExpiration, Address, ObjectReference,
    Command, Argument, TransferObjects,
};
use sui_transaction_builder::ProgrammableTransactionBuilder;

pub struct SuiTxBuilder {
    rpc: SuiRpcClient,
}

impl SuiTxBuilder {
    pub fn new(rpc: SuiRpcClient) -> Self {
        Self { rpc }
    }

    /// Build a simple transfer transaction
    pub async fn build_transfer(
        &self,
        sender: Address,
        recipient: Address,
        amount: u64,
    ) -> Result<Transaction> {
        // 1. Get gas objects from RPC
        let gas_objects = self.rpc.get_gas_objects(&sender).await?;

        if gas_objects.is_empty() {
            return Err(CryptoError::RpcError("No gas objects available".to_string()));
        }

        // 2. Get reference gas price
        let gas_price = self.rpc.get_reference_gas_price().await?;

        // 3. Build ProgrammableTransaction
        let mut builder = ProgrammableTransactionBuilder::new();

        // Split coins: split 'amount' from gas coin
        let coin_arg = builder.pure(amount).map_err(|e| {
            CryptoError::InvalidTransaction(format!("Failed to add amount: {:?}", e))
        })?;

        let split_coin = builder.command(Command::SplitCoins(
            sui_sdk_types::SplitCoins {
                coin: Argument::Gas,
                amounts: vec![coin_arg],
            }
        ));

        // Transfer the split coin to recipient
        let recipient_arg = builder.pure(recipient).map_err(|e| {
            CryptoError::InvalidTransaction(format!("Failed to add recipient: {:?}", e))
        })?;

        builder.command(Command::TransferObjects(
            TransferObjects {
                objects: vec![split_coin],
                address: recipient_arg,
            }
        ));

        let ptb = builder.finish();

        // 4. Convert gas objects to ObjectReference
        let gas_refs: Vec<ObjectReference> = gas_objects
            .iter()
            .take(1) // Use first gas object
            .map(|obj| {
                ObjectReference {
                    object_id: Address::from_hex(&obj.object_id)
                        .map_err(|_| CryptoError::InvalidTransaction("Invalid object ID".to_string()))?,
                    version: obj.version,
                    digest: sui_sdk_types::Digest::from_hex(&obj.digest)
                        .map_err(|_| CryptoError::InvalidTransaction("Invalid digest".to_string()))?,
                }
            })
            .collect::<Result<Vec<_>>>()?;

        // 5. Create transaction
        let tx = Transaction {
            kind: TransactionKind::ProgrammableTransaction(ptb),
            sender,
            gas_payment: GasPayment {
                objects: gas_refs,
                owner: sender,
                price: gas_price,
                budget: 10_000_000, // 0.01 SUI budget
            },
            expiration: TransactionExpiration::None,
        };

        Ok(tx)
    }

    /// Get total balance for address
    pub async fn get_balance(&self, address: &Address) -> Result<u64> {
        let coins = self.rpc.get_all_coins(address).await?;
        let total: u64 = coins.iter().map(|c| c.balance).sum();
        Ok(total)
    }
}
```

**Test**: `cargo check -p vault --features crypto-wallet`

### Step 8: Update Crypto Module Exports
**File**: `apps/vault/src/crypto/mod.rs`

Add after existing modules:
```rust
#[cfg(feature = "crypto-wallet")]
pub mod signing;

#[cfg(feature = "crypto-wallet")]
pub mod sui;

#[cfg(feature = "crypto-wallet")]
pub mod qr;
```

**Test**: `cargo check -p vault --features crypto-wallet`

### Step 9: Add UX Actions - View Address with QR
**File**: `apps/vault/src/actions.rs`

Update the existing address viewing code in `menu_edit()`:

```rust
#[cfg(feature = "crypto-wallet")]
VaultMode::Crypto => {
    // ... existing decryption code ...

    // Generate addresses for each network
    let seed = mnemonic.to_seed("");
    let mut address_info = format!("Wallet: {}\n\n", record.name);

    for network_name in &record.networks {
        if network_name == "Sui" {
            let (chain, network) = (Chain::Sui, Network::Sui);
            let path_str = chain.standard_path(record.default_account, 0, 0);

            // Derive the key at this path
            let master_key = match ExtendedKey::from_seed(&seed, network.derivation_type()) {
                Ok(k) => k,
                Err(_) => continue,
            };

            let derived_key = match master_key.derive_path(&path_str) {
                Ok(k) => k,
                Err(_) => continue,
            };

            // Generate address from derived key
            if let Ok(address) = AddressGenerator::generate(&derived_key, network) {
                // Generate QR code for address
                use crate::crypto::qr::generator::QrGenerator;
                let qr_code = QrGenerator::address_qr(&address)
                    .unwrap_or_else(|_| "[QR generation failed]".to_string());

                address_info.push_str(&format!(
                    "Sui: {}\nPath: {}\n\nQR Code:\n{}\n\n",
                    address,
                    path_str,
                    qr_code
                ));
            }
        } else {
            // Existing code for other networks
            // ...
        }
    }

    // Show addresses to user
    self.modals.show_notification(&address_info, None).ok();
}
```

**Test**: `cargo check -p vault --features crypto-wallet`

### Step 10: Add UX Actions - Sign Message
**File**: `apps/vault/src/actions.rs`

Add new function:
```rust
#[cfg(feature = "crypto-wallet")]
fn menu_sign_message(&mut self) -> Result<(), xous::Error> {
    use crate::crypto::signing::sui::SuiTransactionSigner;
    use crate::crypto::qr::generator::QrGenerator;
    use sui_sdk_types::PersonalMessage;

    // 1. Get current crypto seed record
    let record = /* get current selected record */;

    // 2. Prompt for message
    let message_text = match self.modals.input_text("Enter message to sign:") {
        Some(msg) => msg,
        None => return Ok(()),
    };

    // 3. Get password
    let password = match self.prompt_seed_password("Enter password to sign:") {
        Some(pw) => pw,
        None => return Ok(()),
    };

    // 4. Decrypt seed
    let encrypted_seed = EncryptedSeed::from_bytes(&record.mnemonic_encrypted)?;
    let mnemonic_bytes = SeedEncryption::decrypt(&encrypted_seed, &password)?;
    let mnemonic_str = String::from_utf8(mnemonic_bytes.as_slice().to_vec())?;
    let mnemonic = mnemonic_str.parse::<Mnemonic>()?;

    // 5. Derive Sui key
    let seed = mnemonic.to_seed("");
    let path = "m/44'/784'/0'/0'/0'";
    let master_key = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519)?;
    let derived_key = master_key.derive_path(path)?;

    // 6. Sign message
    let signer = SuiTransactionSigner::from_extended_key(&derived_key)?;
    let personal_msg = PersonalMessage(message_text.into_bytes().into());
    let signature = signer.sign_message(&personal_msg)?;

    // 7. Serialize signature to BCS
    let sig_bytes = bcs::to_bytes(&signature)?;

    // 8. Generate QR code
    let qr = QrGenerator::signature_qr(&sig_bytes)?;

    // 9. Display
    self.modals.show_notification(
        &format!("Message Signature\n\nScan QR to verify:\n\n{}", qr),
        None
    )?;

    Ok(())
}
```

**Test**: `cargo check -p vault --features crypto-wallet`

### Step 11: Add Menu Items
**File**: `apps/vault/src/ux/framework.rs`

Update submenu for Crypto mode:
```rust
#[cfg(feature = "crypto-wallet")]
VaultMode::Crypto => {
    // Existing items...

    self.menu_mgr.insert_item(MenuItem {
        name: xous_ipc::String::from_str("Sign Message"),
        action_conn: Some(self.action_conn),
        close_on_select: false,
        is_checkbox: false,
    }, 2);

    // Send Sui will be added in next step
}
```

**Test**: `cargo check -p vault --features crypto-wallet`

### Step 12: Add Configuration for RPC Endpoint
**File**: `apps/vault/src/crypto/sui/config.rs`

```rust
pub struct SuiConfig {
    pub rpc_endpoint: String,
}

impl Default for SuiConfig {
    fn default() -> Self {
        Self {
            // Default to Sui devnet
            rpc_endpoint: "https://fullnode.devnet.sui.io:443".to_string(),
        }
    }
}

impl SuiConfig {
    pub fn devnet() -> Self {
        Self::default()
    }

    pub fn testnet() -> Self {
        Self {
            rpc_endpoint: "https://fullnode.testnet.sui.io:443".to_string(),
        }
    }

    pub fn mainnet() -> Self {
        Self {
            rpc_endpoint: "https://fullnode.mainnet.sui.io:443".to_string(),
        }
    }
}
```

**Test**: `cargo check -p vault --features crypto-wallet`

## Testing Strategy

### After Each Step:
1. Run `cargo check -p vault --features crypto-wallet`
2. Fix any compilation errors
3. Commit the working code
4. Move to next step

### Final Integration Tests:
1. **View Address**: Generate Sui address and QR
2. **Sign Message**: Sign test message, generate QR
3. **Send Transaction** (when RPC is added): Build and sign tx

### Demo Preparation:
1. Connect to Sui devnet
2. Fund test address
3. Test complete send flow
4. Verify QR codes work with external apps

## Next Steps After Core Implementation

1. Add "Send Sui" transaction building (Step 13)
2. Add balance viewing via RPC
3. Add transaction history viewing
4. Error handling improvements
5. Offline mode detection
6. Security review

## Files to Create/Modify

### New Files:
- `apps/vault/src/crypto/signing/mod.rs`
- `apps/vault/src/crypto/signing/sui.rs`
- `apps/vault/src/crypto/sui/mod.rs`
- `apps/vault/src/crypto/sui/rpc.rs`
- `apps/vault/src/crypto/sui/builder.rs`
- `apps/vault/src/crypto/sui/config.rs`
- `apps/vault/src/crypto/qr/mod.rs`
- `apps/vault/src/crypto/qr/generator.rs`

### Modified Files:
- `apps/vault/Cargo.toml` (dependencies)
- `apps/vault/src/crypto/mod.rs` (module exports)
- `apps/vault/src/crypto/error.rs` (new error types)
- `apps/vault/src/actions.rs` (UX flows)
- `apps/vault/src/ux/framework.rs` (menu items)

## Success Criteria

- ✅ Compiles without errors with `--features crypto-wallet`
- ✅ Can display Sui address as QR code
- ✅ Can sign messages and show signature QR
- ✅ Can build transactions via RPC
- ✅ Can sign transactions and show signed tx QR
- ✅ QR codes scannable by external apps
- ✅ Works on Sui devnet
