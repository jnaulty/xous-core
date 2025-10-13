# Sui Wallet Implementation Guide - Next Steps

## Overview

This document outlines the remaining implementation steps for the Sui wallet feature in Xous Vault. The core cryptographic infrastructure (BIP39/BIP32 key derivation, Ed25519 signing, RPC client, and QR code generation) has been completed and is now compiling successfully.

## Completed Components ✅

1. **Dependencies**: All required crates added to Cargo.toml
   - bip39, k256, blake2 (crypto primitives)
   - sui-sdk-types, sui-crypto, sui-transaction-builder (Sui integration)
   - ureq, serde_json (synchronous HTTP/RPC - no tokio)
   - qrcode, base64ct, bcs (encoding/serialization)

2. **Module Structure**: Created organized module hierarchy
   - `src/crypto/bip39.rs` - BIP39 mnemonic handling
   - `src/crypto/bip32.rs` - HD key derivation (secp256k1 + Ed25519)
   - `src/crypto/seed_encryption.rs` - ChaCha20-Poly1305 + Argon2 encryption
   - `src/crypto/addresses.rs` - Multi-chain address generation
   - `src/crypto/signing.rs` - Generic signing trait
   - `src/crypto/sui/signer.rs` - Sui Ed25519 signer implementation
   - `src/crypto/sui/transaction.rs` - Transaction signing functions
   - `src/crypto/sui/rpc.rs` - Synchronous RPC client
   - `src/crypto/qr.rs` - QR code generation for addresses/data

3. **Error Handling**: Comprehensive error types with conversions
   - All Sui, crypto, and RPC errors properly mapped
   - io::Error, ureq::Error, bcs::Error conversions added

4. **Build Status**: Compiles cleanly with `hosted,crypto-wallet` features

## Remaining Implementation Steps

### Step 9: Enhance Address Viewing with QR Codes

**Goal**: Display Sui addresses with QR codes for easy sharing/receiving

**Implementation Details**:

#### 9.1 Update RecordInner Display
File: `src/actions.rs` (around line 1500+)

```rust
// In the display logic for RecordInner::Crypto
match &self.name {
    Some(CryptoRecord::SuiAddress { name, address }) => {
        // Display address with QR code
        #[cfg(feature = "crypto-wallet")]
        {
            use crate::crypto::qr::QrGenerator;

            // Generate QR code for the address
            if let Ok(qr_data) = QrGenerator::generate_address_qr(address) {
                // Show notification with QR code
                // Use modals::ManagedNotification with qrtext field
                let notification = modals::ManagedNotification {
                    token: [0u32; 4], // generate proper token
                    message: format!("{}\n\nAddress: {}", name, address),
                    qrtext: Some(address.clone()),
                };

                modals.show_notification(&notification)?;
            } else {
                // Fallback: show address without QR
                modals.show_notification(&format!("{}\n{}", name, address))?;
            }
        }
    }
    // ... other cases
}
```

#### 9.2 Add "Show QR" Menu Action
File: `src/actions.rs` (VaultMode implementation)

Add new menu item for crypto addresses:
```rust
match self {
    VaultMode::Crypto => {
        menu.push(MenuItem {
            name: xous_ipc::String::from_str("Show QR Code"),
            action_conn: Some(action_conn),
            action_opcode: VaultOp::ShowQr as u32,
            action_payload: MenuPayload::Scalar([record_index, 0, 0, 0]),
            close_on_select: true,
        });
    }
}
```

**Files to Modify**:
- `src/actions.rs` - Add QR display logic
- `src/main.rs` - Add VaultOp::ShowQr handler

**Testing**:
- Create a test Sui wallet
- Derive an address
- View address and verify QR code displays
- Scan QR with phone to verify it encodes correct address

---

### Step 10: Add Sign Message UX Flow

**Goal**: Allow users to sign arbitrary messages with Sui keys (for dApp authentication)

**Implementation Details**:

#### 10.1 Add Sign Message Record Type
File: `src/actions.rs` (CryptoRecord enum)

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoRecord {
    // ... existing variants

    #[cfg(feature = "crypto-wallet")]
    SignMessage {
        wallet_name: String,
        derivation_path: String,
        message: String,
    },
}
```

#### 10.2 Implement Sign Message Handler
File: `src/actions.rs`

```rust
#[cfg(feature = "crypto-wallet")]
fn sign_sui_message(
    &mut self,
    wallet_name: &str,
    derivation_path: &str,
    message: &str,
    modals: &modals::Modals,
) -> Result<(), VaultError> {
    use crate::crypto::{ExtendedKey, KeyDerivationType, SeedEncryption};
    use crate::crypto::sui::signer::SuiEd25519Signer;

    // 1. Load encrypted seed from PDDB
    let seed_encryption = SeedEncryption::load_from_pddb(&self.pddb, wallet_name)?;

    // 2. Prompt for password
    let password = modals.alert_builder("Enter Wallet Password")
        .field(Some("Password".into()), Some((String::new(), true)))
        .build()?;

    // 3. Decrypt seed
    let seed = seed_encryption.decrypt(&password)?;

    // 4. Derive key
    let root_key = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519)?;
    let derived_key = root_key.derive_path(derivation_path)?;

    // 5. Create signer and sign
    let signer = SuiEd25519Signer::new(&derived_key)?;
    let signature = signer.sign_message(message.as_bytes())?;

    // 6. Display signature (base64 encoded)
    use base64ct::{Base64, Encoding};
    let sig_base64 = Base64::encode_string(&signature);

    modals.show_notification(&format!(
        "Message Signed\n\nSignature:\n{}",
        sig_base64
    ))?;

    Ok(())
}
```

#### 10.3 Add Menu Item
File: `src/actions.rs`

```rust
VaultMode::Crypto => {
    menu.push(MenuItem {
        name: xous_ipc::String::from_str("Sign Message"),
        action_conn: Some(action_conn),
        action_opcode: VaultOp::SignMessage as u32,
        action_payload: MenuPayload::Scalar([record_index, 0, 0, 0]),
        close_on_select: false,
    });
}
```

**Files to Modify**:
- `src/actions.rs` - Add sign message implementation
- `src/main.rs` - Add VaultOp::SignMessage opcode and handler

**Testing**:
- Create a test wallet
- Sign a test message: "Hello, Sui!"
- Verify signature format (base64 encoded)
- Verify signature length (Ed25519 = 64 bytes raw, ~88 chars base64)

---

### Step 11: Add Menu Items for Wallet Actions

**Goal**: Provide comprehensive menu actions for Sui wallet management

**Implementation Details**:

#### 11.1 Define Wallet Action Menu
File: `src/actions.rs`

```rust
#[cfg(feature = "crypto-wallet")]
pub fn build_sui_wallet_menu(&self, wallet_name: &str) -> Vec<MenuItem> {
    vec![
        MenuItem {
            name: xous_ipc::String::from_str("View Address"),
            action_opcode: VaultOp::ViewSuiAddress as u32,
            // ...
        },
        MenuItem {
            name: xous_ipc::String::from_str("Show Address QR"),
            action_opcode: VaultOp::ShowAddressQr as u32,
            // ...
        },
        MenuItem {
            name: xous_ipc::String::from_str("Sign Message"),
            action_opcode: VaultOp::SignMessage as u32,
            // ...
        },
        MenuItem {
            name: xous_ipc::String::from_str("Check Balance"),
            action_opcode: VaultOp::CheckBalance as u32,
            // ...
        },
        MenuItem {
            name: xous_ipc::String::from_str("Derive New Address"),
            action_opcode: VaultOp::DeriveAddress as u32,
            // ...
        },
        MenuItem {
            name: xous_ipc::String::from_str("Export Public Key"),
            action_opcode: VaultOp::ExportPubkey as u32,
            // ...
        },
    ]
}
```

#### 11.2 Implement Balance Checking
File: `src/actions.rs`

```rust
#[cfg(feature = "crypto-wallet")]
fn check_sui_balance(
    &mut self,
    address: &str,
    modals: &modals::Modals,
) -> Result<(), VaultError> {
    use crate::crypto::sui::rpc::SuiRpcClient;

    // Show progress notification
    modals.show_notification("Checking balance...")?;

    // Get RPC endpoint from config (see Step 12)
    let endpoint = self.get_sui_rpc_endpoint()?;

    // Query balance
    let client = SuiRpcClient::new(endpoint);
    let balances = client.get_all_balances(address)
        .map_err(|e| VaultError::RpcError(format!("{}", e)))?;

    // Parse and display
    let balance_text = format_balance_response(&balances)?;
    modals.show_notification(&format!(
        "Balance for {}\n\n{}",
        address,
        balance_text
    ))?;

    Ok(())
}

fn format_balance_response(balances: &serde_json::Value) -> Result<String, VaultError> {
    // Parse JSON response and format for display
    if let Some(balance_array) = balances.as_array() {
        let mut output = String::new();
        for balance in balance_array {
            let coin_type = balance["coinType"].as_str().unwrap_or("Unknown");
            let total_balance = balance["totalBalance"].as_str().unwrap_or("0");

            // Show shortened coin type (e.g., "SUI" instead of full path)
            let short_type = coin_type.split("::").last().unwrap_or(coin_type);
            output.push_str(&format!("{}: {}\n", short_type, total_balance));
        }
        Ok(output)
    } else {
        Err(VaultError::RpcError("Invalid balance response".into()))
    }
}
```

**Files to Modify**:
- `src/actions.rs` - Add all menu actions
- `src/main.rs` - Add corresponding VaultOp enum variants

**Required VaultOp Opcodes**:
```rust
pub enum VaultOp {
    // ... existing opcodes

    #[cfg(feature = "crypto-wallet")]
    ViewSuiAddress,
    #[cfg(feature = "crypto-wallet")]
    ShowAddressQr,
    #[cfg(feature = "crypto-wallet")]
    SignMessage,
    #[cfg(feature = "crypto-wallet")]
    CheckBalance,
    #[cfg(feature = "crypto-wallet")]
    DeriveAddress,
    #[cfg(feature = "crypto-wallet")]
    ExportPubkey,
}
```

**Testing**:
- Verify all menu items appear when viewing a Sui wallet
- Test each action individually
- Verify proper error handling (network errors, wrong password, etc.)

---

### Step 12: Add RPC Endpoint Configuration

**Goal**: Allow users to configure Sui RPC endpoints (mainnet/testnet/devnet/custom)

**Implementation Details**:

#### 12.1 Define RPC Configuration Structure
File: `src/actions.rs` or new `src/config.rs`

```rust
#[cfg(feature = "crypto-wallet")]
#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct SuiRpcConfig {
    /// Currently selected network
    pub network: SuiNetwork,
    /// Custom RPC endpoint (if network is Custom)
    pub custom_endpoint: Option<String>,
}

#[cfg(feature = "crypto-wallet")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub enum SuiNetwork {
    Mainnet,
    Testnet,
    Devnet,
    Custom,
}

#[cfg(feature = "crypto-wallet")]
impl SuiNetwork {
    pub fn default_endpoint(&self) -> &'static str {
        match self {
            SuiNetwork::Mainnet => "https://fullnode.mainnet.sui.io:443",
            SuiNetwork::Testnet => "https://fullnode.testnet.sui.io:443",
            SuiNetwork::Devnet => "https://fullnode.devnet.sui.io:443",
            SuiNetwork::Custom => "",
        }
    }
}

#[cfg(feature = "crypto-wallet")]
impl Default for SuiRpcConfig {
    fn default() -> Self {
        Self {
            network: SuiNetwork::Mainnet,
            custom_endpoint: None,
        }
    }
}
```

#### 12.2 Store Configuration in PDDB
File: `src/actions.rs`

```rust
#[cfg(feature = "crypto-wallet")]
impl SuiRpcConfig {
    const PDDB_DICT: &'static str = "vault.config";
    const PDDB_KEY: &'static str = "sui_rpc_config";

    pub fn load_from_pddb(pddb: &pddb::Pddb) -> Result<Self, VaultError> {
        match pddb.get(Self::PDDB_DICT, Self::PDDB_KEY, None, false, false, None, None::<fn()>) {
            Ok(data) => {
                let archived = rkyv::check_archived_root::<Self>(&data)
                    .map_err(|_| VaultError::DeserializationError)?;
                Ok(archived.deserialize(&mut rkyv::Infallible).unwrap())
            }
            Err(_) => {
                // Return default if not found
                Ok(Self::default())
            }
        }
    }

    pub fn save_to_pddb(&self, pddb: &pddb::Pddb) -> Result<(), VaultError> {
        let serialized = rkyv::to_bytes::<_, 256>(self)
            .map_err(|_| VaultError::SerializationError)?;

        pddb.get(Self::PDDB_DICT, Self::PDDB_KEY, None, true, true, None, None::<fn()>)
            .and_then(|mut key| {
                key.write(&serialized)?;
                key.sync()?;
                Ok(())
            })
            .map_err(|_| VaultError::PddbError)?;

        Ok(())
    }

    pub fn get_endpoint(&self) -> String {
        match self.network {
            SuiNetwork::Custom => {
                self.custom_endpoint.clone().unwrap_or_else(||
                    SuiNetwork::Mainnet.default_endpoint().to_string()
                )
            }
            _ => self.network.default_endpoint().to_string(),
        }
    }
}
```

#### 12.3 Add Configuration UI
File: `src/actions.rs`

```rust
#[cfg(feature = "crypto-wallet")]
fn configure_sui_rpc(&mut self, modals: &modals::Modals) -> Result<(), VaultError> {
    // Load current config
    let mut config = SuiRpcConfig::load_from_pddb(&self.pddb)?;

    // Show network selection menu
    let networks = vec![
        ("Mainnet", SuiNetwork::Mainnet),
        ("Testnet", SuiNetwork::Testnet),
        ("Devnet", SuiNetwork::Devnet),
        ("Custom", SuiNetwork::Custom),
    ];

    let mut menu_items = Vec::new();
    for (name, network) in &networks {
        let is_current = config.network == *network;
        let display_name = if is_current {
            format!("* {}", name)
        } else {
            name.to_string()
        };

        menu_items.push(modals::ItemName {
            name: xous_ipc::String::from_str(&display_name),
            checked: is_current,
        });
    }

    // Show selection dialog
    for item in menu_items {
        modals.add_list_item(item)?;
    }

    let selection = modals.get_radiobutton("Select Sui Network")?;

    // Update config
    config.network = networks[selection].1;

    // If custom, prompt for endpoint
    if config.network == SuiNetwork::Custom {
        let endpoint = modals.alert_builder("Enter Custom RPC Endpoint")
            .field(Some("URL".into()), Some((String::from("https://"), false)))
            .build()?;

        config.custom_endpoint = Some(endpoint);
    }

    // Save config
    config.save_to_pddb(&self.pddb)?;

    modals.show_notification(&format!(
        "RPC endpoint set to:\n{}",
        config.get_endpoint()
    ))?;

    Ok(())
}
```

#### 12.4 Add Settings Menu Item
File: `src/main.rs`

Add to the main settings menu:
```rust
MenuItem {
    name: xous_ipc::String::from_str("Sui RPC Settings"),
    action_conn: Some(action_conn),
    action_opcode: VaultOp::ConfigureSuiRpc as u32,
    // ...
}
```

**Files to Modify**:
- `src/actions.rs` - Add configuration structure and logic
- `src/main.rs` - Add VaultOp::ConfigureSuiRpc handler

**Testing**:
- Set network to Mainnet, verify endpoint
- Set network to Testnet, verify endpoint
- Set custom endpoint, verify it's used
- Test RPC calls use the configured endpoint
- Verify config persists across reboots (PDDB storage)

---

## Integration Notes

### PDDB Storage Structure

```
vault.crypto/
  ├── wallet_{name}_seed        # Encrypted seed (ChaCha20-Poly1305 + Argon2)
  ├── wallet_{name}_metadata    # Wallet metadata (creation date, etc.)
  └── addresses_{wallet_name}/
      ├── sui_m44_784_0_0_0     # Derived Sui addresses
      └── sui_m44_784_0_0_1

vault.config/
  └── sui_rpc_config            # RPC endpoint configuration
```

### Sui Derivation Paths

Standard Sui derivation paths follow BIP44:
```
m / purpose' / coin_type' / account' / change' / address_index'

Examples:
- m/44'/784'/0'/0'/0'  (First address, account 0)
- m/44'/784'/0'/0'/1'  (Second address, account 0)
- m/44'/784'/1'/0'/0'  (First address, account 1)
```

Where:
- purpose = 44 (BIP44)
- coin_type = 784 (Sui)
- All components are hardened (') for Ed25519

### Error Handling Best Practices

1. **Network Errors**: Always show user-friendly messages
   ```rust
   match client.get_all_balances(address) {
       Ok(balances) => // process
       Err(e) => modals.show_notification("Network error. Check connection.")?,
   }
   ```

2. **Password Errors**: Distinguish between wrong password and other errors
   ```rust
   match seed_encryption.decrypt(&password) {
       Err(CryptoError::DecryptionError) => "Incorrect password",
       Err(_) => "Decryption failed",
   }
   ```

3. **PDDB Errors**: Handle missing keys gracefully
   ```rust
   match pddb.get(...) {
       Ok(data) => // process
       Err(_) => // return default or prompt user
   }
   ```

### Security Considerations

1. **Password Handling**:
   - Always zeroize passwords after use
   - Never log or display passwords
   - Use secure text entry (hidden characters)

2. **Seed Storage**:
   - Seeds are encrypted with ChaCha20-Poly1305
   - Key derivation uses Argon2 (memory-hard)
   - Never store unencrypted seeds in PDDB

3. **Private Key Exposure**:
   - Private keys stay in memory only during signing
   - Zeroize private keys immediately after use
   - Never export or display private keys

4. **Network Operations**:
   - Use HTTPS for all RPC calls
   - Validate RPC responses before use
   - Handle network timeouts gracefully

## Testing Checklist

### Unit Tests
- [ ] BIP39 mnemonic generation and validation
- [ ] BIP32 key derivation (secp256k1 and Ed25519)
- [ ] Sui address derivation from public key
- [ ] Seed encryption/decryption
- [ ] QR code generation

### Integration Tests
- [ ] Create new Sui wallet
- [ ] Derive multiple addresses
- [ ] Sign messages
- [ ] Display addresses with QR codes
- [ ] Check balances (requires network)
- [ ] Configure RPC endpoints

### User Experience Tests
- [ ] Menu navigation is intuitive
- [ ] Error messages are clear
- [ ] Password prompts work correctly
- [ ] QR codes scan correctly on mobile
- [ ] Balance display is readable
- [ ] Configuration persists across reboots

## Future Enhancements

### Phase 2 (Post-MVP)
1. **Transaction Building**: Full transaction construction and signing
2. **Multi-Sig Support**: M-of-N multisig wallet support
3. **Hardware Wallet**: Integration with hardware security modules
4. **Token Management**: Custom token (non-SUI) support
5. **NFT Support**: View and manage Sui NFTs

### Phase 3 (Advanced)
1. **Staking**: Sui staking operations
2. **DeFi Integration**: DEX interactions, liquidity provision
3. **dApp Connector**: Connect to dApps via QR code
4. **Transaction History**: Query and display transaction history
5. **Address Book**: Store and manage contacts

## Build and Test Commands

```bash
# Build with crypto-wallet feature (hosted platform)
cargo check --package vault --features "hosted,crypto-wallet"

# Build for precursor hardware
cargo xtask run vault --feature crypto-wallet

# Run unit tests
cargo test --package vault --features "hosted,crypto-wallet"

# Run specific test
cargo test --package vault --features "hosted,crypto-wallet" test_sui_signer_creation
```

## References

- [Sui Documentation](https://docs.sui.io/)
- [BIP39 Specification](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- [BIP32 Specification](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
- [SLIP-0010 (Ed25519 Derivation)](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)
- [Sui Cryptography](https://docs.sui.io/concepts/cryptography)
- [Sui JSON-RPC API](https://docs.sui.io/references/sui-api)

## Support and Questions

For implementation questions or issues:
1. Check existing vault code for patterns (TOTP, FIDO2, etc.)
2. Refer to modals API documentation in `services/modals/src/api.rs`
3. Review PDDB usage in other vault features
4. Consult Xous documentation at https://betrusted.io/xous-book/

---

**Last Updated**: 2025-10-12
**Status**: Core implementation complete, UX integration pending
**Version**: 0.1.0 (MVP)
