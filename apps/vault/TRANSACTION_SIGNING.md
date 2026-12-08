# Sui Wallet User Guide & Implementation

## Overview

This document describes the Sui wallet functionality in the Xous Vault application for **Precursor** users. The vault provides secure Sui wallet management with BIP39/BIP32 hierarchical deterministic key derivation.

> **Build feature:** on-device sends and "View Gas Objects" (the device fetching from the network over Wi-Fi and broadcasting itself) are only in builds with `crypto-wallet-net` (`cargo xtask app-image vault --feature crypto-wallet-net`). The default `crypto-wallet` build leaves out the HTTPS stack; the browser extension does the network work and the device reviews and signs over USB.

## Current Implementation Status

**Implemented:**
- ✅ BIP39 mnemonic generation and encryption
- ✅ BIP32 Ed25519 key derivation (SLIP-0010)
- ✅ Sui address generation (Blake2b-256)
- ✅ View wallet addresses
- ✅ View gas objects (SUI coin balance)
- ✅ Message signing (arbitrary messages)
- ✅ Network selection (Mainnet/Testnet/Devnet)
- ✅ Password-based seed encryption (Argon2id + ChaCha20-Poly1305)
- ✅ **Transfer SUI tokens** (NEW!)
- ✅ Transaction building with programmable transactions
- ✅ Automatic gas object selection
- ✅ Transaction review and confirmation
- ✅ Base64-encoded output for external submission

**To Be Implemented:**
- ⏳ Direct RPC transaction submission
- ⏳ Transaction status tracking
- ⏳ Smart contract interaction (Move calls)
- ⏳ Multi-signature support

---

## User Flows for Precursor Device

### Device Layout
```
┌────────────────────────────────────────┐
│  Precursor Device (Portrait Mode)     │
│  ┌──────────────────────────────────┐ │
│  │                                  │ │
│  │         Display Area             │ │
│  │        (336x536 px)              │ │
│  │                                  │ │
│  │                                  │ │
│  │                                  │ │
│  │                                  │ │
│  └──────────────────────────────────┘ │
│  ┌─────┬─────┬─────┬─────┬─────┐    │
│  │ F1  │ F2  │ F3  │ F4  │ SEL │    │
│  └─────┴─────┴─────┴─────┴─────┘    │
│                                       │
│  Navigation: ↑↓ arrows, Enter, SEL   │
└────────────────────────────────────────┘
```

### Main Vault Menu Structure
```
Vault App Modes:
├─ F1: FIDO2   (U2F/WebAuthn)
├─ F2: TOTP    (Time-based codes)
├─ F3: Vault   (Passwords)
└─ F4: Crypto  (Crypto Wallets) ← Sui wallet here
```

---

## Flow 1: Creating a New Sui Wallet

```
┌──────────────────────────────────────┐
│ [F4: Crypto Mode]                    │
│                                      │
│  Crypto Wallets                      │
│  ─────────────────                   │
│  (empty list)                        │
│                                      │
│  Press 'Select' for menu             │
└──────────────────────────────────────┘
         │
         │ User presses SELECT button
         ▼
┌──────────────────────────────────────┐
│ Vault Menu                           │
│ ─────────────                        │
│  • Add New                           │ ◄── Select this
│    Edit                              │
│    Delete                            │
│    Unlock Basis                      │
│    Manage Basis                      │
│    Change Font                       │
│    Configure RPC                     │
│    Close                             │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Create New Entry                     │
│ ─────────────                        │
│  Type:                               │
│  • Crypto Wallet                     │ ◄── Select this
│    Password                          │
│    TOTP/HOTP                         │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Create Crypto Wallet                 │
│                                      │
│  Name: [                           ] │
│  > My Sui Wallet                     │ ◄── Enter name
│                                      │
│  [Next]                              │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Mnemonic Generation                  │
│ ═════════════════════════════        │
│                                      │
│  Select mnemonic length:             │
│  • 12 words (128-bit)                │ ◄── Default
│    24 words (256-bit)                │
│                                      │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Your Recovery Phrase                 │
│ WARNING: Write these down!           │
│ ═════════════════════════════        │
│  1. abandon   7. enable              │
│  2. amount    8. fantasy             │
│  3. betray    9. grape               │
│  4. crane    10. height              │
│  5. deputy   11. interest            │
│  6. device   12. jealous             │
│                                      │
│  ⚠ Store securely offline!           │
│  [I have written this down]          │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Set Wallet Password                  │
│                                      │
│  Enter password to encrypt wallet:   │
│  > **************                    │ ◄── Enter password
│                                      │
│  (Must be strong password)           │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Confirm Password                     │
│                                      │
│  Confirm password:                   │
│  > **************                    │
│                                      │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ ✓ Wallet Created!                    │
│                                      │
│  My Sui Wallet                       │
│  Networks: Sui                       │
│  Account: 0                          │
│                                      │
│  [OK]                                │
└──────────────────────────────────────┘
```

---

## Flow 2: Viewing Wallet Address

```
┌──────────────────────────────────────┐
│ [F4: Crypto Mode]                    │
│                                      │
│  Crypto Wallets                      │
│  ─────────────────                   │
│  • My Sui Wallet                     │ ◄── Select wallet
│    Hardware Wallet                   │
│    Test Wallet                       │
│                                      │
│  Press 'Select' for menu             │
└──────────────────────────────────────┘
         │
         │ User presses SELECT button
         ▼
┌──────────────────────────────────────┐
│ Wallet Menu                          │
│ ─────────────                        │
│    Edit                              │
│    Delete                            │
│  • View Addresses                    │ ◄── Select this
│    Sign Message                      │
│    View Gas Objects                  │
│    Configure RPC                     │
│    Close                             │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Enter Password                       │
│                                      │
│  Enter password to unlock wallet:    │
│  My Sui Wallet                       │
│                                      │
│  Password: **************            │ ◄── Enter password
│                                      │
└──────────────────────────────────────┘
         │
         │ Deriving keys...
         ▼
┌──────────────────────────────────────┐
│ Sui Address (Account 0)              │
│ ══════════════════════════           │
│                                      │
│  0x8e3b8c4d9f1a2b5c6e7d8f9a0b1c2d3  │
│  e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9   │
│                                      │
│  Derivation Path:                    │
│  m/44'/784'/0'/0'/0'                 │
│                                      │
│  Network: Sui Mainnet                │
│                                      │
│  [Close]                             │
└──────────────────────────────────────┘
```

---

## Flow 3: Viewing Gas Objects (Balance)

```
┌──────────────────────────────────────┐
│ Wallet Menu                          │
│ ─────────────                        │
│    Edit                              │
│    Delete                            │
│    View Addresses                    │
│    Sign Message                      │
│  • View Gas Objects                  │ ◄── Select this
│    Configure RPC                     │
│    Close                             │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Enter Password                       │
│                                      │
│  Enter password to unlock wallet:    │
│  My Sui Wallet                       │
│                                      │
│  Password: **************            │
│                                      │
└──────────────────────────────────────┘
         │
         │ Connecting to Sui network...
         ▼
┌──────────────────────────────────────┐
│ ⟳ Fetching gas objects from Sui      │
│   Mainnet...                         │
│                                      │
│   Please wait...                     │
└──────────────────────────────────────┘
         │
         │ RPC call to fullnode.mainnet.sui.io
         ▼
┌──────────────────────────────────────┐
│ Sui Address:                         │
│ 0x8e3b8c4d9f1a2b5c6e7d8f9a0b1c2d3... │
│                                      │
│ Network: Mainnet                     │
│                                      │
│ Found 3 gas object(s):               │
│                                      │
│ 1. Object: 0x1234...abcd             │
│    Balance: 1.500000000 SUI          │
│    (1500000000 MIST)                 │
│                                      │
│ 2. Object: 0x5678...efgh             │
│    Balance: 0.250000000 SUI          │
│    (250000000 MIST)                  │
│                                      │
│ 3. Object: 0x9abc...ijkl             │
│    Balance: 0.100000000 SUI          │
│    (100000000 MIST)                  │
│                                      │
│ Total Balance: 1.850000000 SUI       │
│ (1850000000 MIST)                    │
│                                      │
│ [Close]                              │
└──────────────────────────────────────┘
```

---

## Flow 4: Signing a Message

```
┌──────────────────────────────────────┐
│ Wallet Menu                          │
│ ─────────────                        │
│    Edit                              │
│    Delete                            │
│    View Addresses                    │
│  • Sign Message                      │ ◄── Select this
│    View Gas Objects                  │
│    Configure RPC                     │
│    Close                             │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Enter Message to Sign                │
│                                      │
│  Message:                            │
│  [                                 ] │
│  > Hello Sui Network!                │ ◄── Type message
│                                      │
│  [Next]                              │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Enter Password                       │
│                                      │
│  Enter password to unlock wallet:    │
│  My Sui Wallet                       │
│                                      │
│  Password: **************            │
│                                      │
└──────────────────────────────────────┘
         │
         │ Signing with Ed25519...
         ▼
┌──────────────────────────────────────┐
│ Message Signed!                      │
│ ═══════════════                      │
│                                      │
│ Message:                             │
│ Hello Sui Network!                   │
│                                      │
│ Signature (hex):                     │
│ 00a1b2c3d4e5f6789abcdef0123456789ab │
│ cdef0123456789abcdef0123456789abcde │
│ f0123456789abcdef0123456789abcdef01 │
│                                      │
│ Signer Address:                      │
│ 0x8e3b8c4d9f1a2b5c6e7d8f9a0b1c2d3... │
│                                      │
│ [Close]                              │
└──────────────────────────────────────┘
```

---

## Flow 5: Configuring Network

```
┌──────────────────────────────────────┐
│ Wallet Menu                          │
│ ─────────────                        │
│    Edit                              │
│    Delete                            │
│    View Addresses                    │
│    Sign Message                      │
│    View Gas Objects                  │
│  • Configure RPC                     │ ◄── Select this
│    Close                             │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Select Sui Network                   │
│                                      │
│ Current: Mainnet                     │
│ Endpoint:                            │
│ https://fullnode.mainnet.sui.io:443  │
│                                      │
│ Select network:                      │
│  • Mainnet                           │ ◄── Current
│    Testnet                           │
│    Devnet                            │
│                                      │
└──────────────────────────────────────┘
         │
         │ User selects "Testnet"
         ▼
┌──────────────────────────────────────┐
│ Network Updated!                     │
│ ══════════════                       │
│                                      │
│ New network: Testnet                 │
│ Endpoint:                            │
│ https://fullnode.testnet.sui.io:443  │
│                                      │
│ All gas object queries will now      │
│ use Testnet.                         │
│                                      │
│ [OK]                                 │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ [F4: Crypto Mode]                    │
│                                      │
│  Crypto Wallets                      │
│  ─────────────────                   │
│  • My Sui Wallet                     │
│                                      │
│  Network preference saved:           │
│  Testnet                             │
└──────────────────────────────────────┘
```

**Network Details:**

| Network  | Endpoint                               | Purpose              |
|----------|----------------------------------------|----------------------|
| Mainnet  | https://fullnode.mainnet.sui.io:443    | Production (real $)  |
| Testnet  | https://fullnode.testnet.sui.io:443    | Testing (free $)     |
| Devnet   | https://fullnode.devnet.sui.io:443     | Development          |

**Note:** Network preference persists across sessions and is stored in PDDB.

---

## Flow 6: Transfer SUI (NEW!)

```
┌──────────────────────────────────────┐
│ Wallet Menu                          │
│ ─────────────                        │
│    Edit                              │
│    Delete                            │
│    View Addresses                    │
│    Sign Message                      │
│    View Gas Objects                  │
│  • Transfer SUI                      │ ◄── Select this
│    Configure RPC                     │
│    Close                             │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Enter Recipient Address              │
│                                      │
│  Recipient address:                  │
│  (0x...)                             │
│  [                                 ] │
│  > 0xabcd1234ef567890...             │ ◄── Paste address
│                                      │
│  [Next]                              │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Enter Amount in SUI                  │
│                                      │
│  Amount (e.g., 1.5):                 │
│  [                                 ] │
│  > 1.5                               │ ◄── Type amount
│                                      │
│  [Next]                              │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Enter Password                       │
│                                      │
│  Enter password to unlock wallet:    │
│  My Sui Wallet                       │
│                                      │
│  Password: **************            │
│                                      │
└──────────────────────────────────────┘
         │
         │ Deriving keys & fetching gas...
         ▼
┌──────────────────────────────────────┐
│ ⟳ Fetching gas objects from Testnet  │
│                                      │
│   Please wait...                     │
└──────────────────────────────────────┘
         │
         │ Building transaction...
         ▼
┌──────────────────────────────────────┐
│ REVIEW TRANSACTION                   │
│ ═══════════════════                  │
│                                      │
│ From: 0x8e3b8c4d9f...                │
│ To:   0xabcd1234ef...                │
│ Amount: 1.5 SUI                      │
│ (1500000000 MIST)                    │
│                                      │
│ Gas Budget: 10000000 MIST            │
│ Gas Price: 1000 MIST                 │
│ Network: Testnet                     │
│                                      │
│ ⚠ WARNING: Review carefully!         │
│ Transactions are irreversible.       │
│                                      │
│ Type 'yes' to sign:                  │
│ > yes                                │ ◄── Confirm
│                                      │
└──────────────────────────────────────┘
         │
         │ Signing transaction...
         ▼
┌──────────────────────────────────────┐
│ ⟳ Signing transaction...             │
│                                      │
│   Please wait...                     │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Transaction Signed!                  │
│ ══════════════════                   │
│                                      │
│ Transfer: 1.5 SUI                    │
│ To: 0xabcd1234ef...                  │
│                                      │
│ Transaction (base64):                │
│ AAACAAgQJfPGC...                     │
│                                      │
│ Signature (base64):                  │
│ AEoOdWE8Y4Nj...                      │
│                                      │
│ Submit to Testnet network via:       │
│ sui client execute-signed-tx         │
│                                      │
│ [Close]                              │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Copy transaction & signature from    │
│ device logs to submit externally:    │
│                                      │
│ $ sui client execute-signed-tx \     │
│   --tx-bytes <TX_BASE64> \            │
│   --signatures <SIG_BASE64>          │
└──────────────────────────────────────┘
```

**Key Features:**
- Automatically fetches gas objects from configured network
- Auto-selects gas object with sufficient balance
- Fetches current gas price from RPC
- Transaction review screen with all details
- Outputs base64-encoded transaction & signature for external submission

**Gas Object Selection:**
The system automatically:
1. Fetches all gas objects for the wallet
2. Filters for objects with balance > (transfer amount + ~0.01 SUI for gas)
3. Uses first suitable object
4. Fails with clear error if insufficient balance

---

## Flow 7: Transaction Signing (Manual - Future Feature)

```
┌──────────────────────────────────────┐
│ Wallet Menu                          │
│ ─────────────                        │
│    Edit                              │
│    Delete                            │
│    View Addresses                    │
│    Sign Message                      │
│  • Sign Transaction                  │ ◄── Future feature
│    View Gas Objects                  │
│    Configure RPC                     │
│    Close                             │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Enter Transaction Data               │
│                                      │
│  Transaction (hex):                  │
│  [                                 ] │
│  > 00a1b2c3d4...                     │ ◄── Paste hex
│                                      │
│  Or scan QR code (future)            │
│  [Next]                              │
└──────────────────────────────────────┘
         │
         │ Parsing transaction...
         ▼
┌──────────────────────────────────────┐
│ REVIEW TRANSACTION                   │
│ ══════════════════                   │
│                                      │
│ Type: Transfer                       │
│ To:   0xabcd1234...                  │
│ Amount: 1.500000000 SUI              │
│                                      │
│ Gas Budget: 0.001000000 SUI          │
│ Gas Price:  1000 MIST                │
│                                      │
│ Network: Testnet                     │
│                                      │
│ ⚠ WARNING: Review carefully!         │
│                                      │
│ Type 'yes' to sign:                  │
│ > yes                                │ ◄── Confirm
│                                      │
└──────────────────────────────────────┘
         │
         ▼
┌──────────────────────────────────────┐
│ Enter Password                       │
│                                      │
│  Enter password to unlock wallet:    │
│  My Sui Wallet                       │
│                                      │
│  Password: **************            │
│                                      │
└──────────────────────────────────────┘
         │
         │ Signing transaction...
         ▼
┌──────────────────────────────────────┐
│ Transaction Signed!                  │
│ ═════════════════                    │
│                                      │
│ Signature (hex):                     │
│ 00a1b2c3d4e5f6789abcdef0123456789ab │
│ cdef0123456789abcdef0123456789abcde │
│ f0123456789abcdef0...                │
│                                      │
│ You can now submit this to the       │
│ Sui network.                         │
│                                      │
│ [Close]  [Submit via RPC]            │ ◄── Future
└──────────────────────────────────────┘
```

---

## Complete Menu Structure

```
Vault App
├─ [F1] FIDO2
├─ [F2] TOTP
├─ [F3] Passwords
└─ [F4] Crypto ◄── Sui Wallet Mode
    │
    ├─ My Sui Wallet (example)
    │   │
    │   └─ [SELECT] Menu
    │       ├─ Edit
    │       ├─ Delete
    │       ├─ View Addresses ✓
    │       ├─ Sign Message ✓
    │       ├─ View Gas Objects ✓
    │       ├─ Sign Transaction (future)
    │       └─ Close
    │
    └─ [SELECT] Global Menu
        ├─ Add New ✓
        ├─ Edit
        ├─ Delete
        ├─ Unlock Basis
        ├─ Manage Basis
        ├─ Change Font
        ├─ Configure RPC ✓
        └─ Close
```

---

## Key Bindings for Precursor

| Key     | Function                          |
|---------|-----------------------------------|
| F1      | Switch to FIDO2 mode              |
| F2      | Switch to TOTP mode               |
| F3      | Switch to Password mode           |
| F4      | Switch to Crypto mode             |
| SELECT  | Open menu / Confirm action        |
| ↑       | Navigate up in lists              |
| ↓       | Navigate down in lists            |
| ←       | Page up                           |
| →       | Page down                         |
| ENTER   | Select item / Open wallet menu    |
| Type    | Filter wallet list                |

---

## Security Notes for Users

### 🔐 Password Security
- Use a **strong, unique password** for each wallet
- Password encrypts your seed phrase using Argon2id
- **Never share** your password
- Lost password = **lost wallet access**

### 📝 Backup Your Seed Phrase
- **Write down** your 12 or 24 word seed phrase
- Store in a **secure, offline location**
- **Never photograph** or digitally store seed phrases
- Seed phrase can **recover wallet** if device is lost

### 🌐 Network Selection
- **Mainnet**: Real SUI tokens with real value
- **Testnet**: Free test tokens for experimentation
- **Devnet**: Development network (unstable)
- Double-check network before signing!

### ⚠️ Transaction Warnings
- **Always review** transaction details carefully
- Verify recipient address
- Check amounts and gas fees
- Transactions are **irreversible**
- When in doubt, **don't sign**

---

## Troubleshooting

### "Wrong password" error
- Ensure you're entering the correct wallet password
- Passwords are case-sensitive
- Check for typos

### "Failed to fetch gas objects"
- Check network connectivity
- Verify selected network (Mainnet/Testnet/Devnet)
- Try again after a few moments
- RPC endpoint may be temporarily unavailable

### "No gas objects found"
- Wallet has no SUI tokens on selected network
- Get testnet tokens from: https://faucet.testnet.sui.io
- For mainnet, transfer SUI from an exchange

### Address doesn't match expected
- Verify derivation path: `m/44'/784'/0'/0'/0'`
- Check account number (default: 0)
- Ensure using Sui network (coin type 784)

---

## Sui Transaction Structure

### Transaction Types

Sui supports several transaction types:
1. **Transfer** - Move SUI or objects between addresses
2. **Move Call** - Call a Move function on a smart contract
3. **Publish** - Publish a new Move package
4. **Split Coins** - Split a coin into multiple coins
5. **Merge Coins** - Merge multiple coins into one

### Transaction Data Format

```rust
// From sui-sdk-types
pub struct Transaction {
    pub kind: TransactionKind,
    pub sender: Address,
    pub gas_payment: GasPayment,
    pub expiration: TransactionExpiration,
}

pub struct GasPayment {
    pub objects: Vec<ObjectRef>,
    pub owner: Address,
    pub price: u64,
    pub budget: u64,
}
```

### Signing Process

1. **Receive Transaction Data** - Transaction bytes (BCS-encoded)
2. **Parse Transaction** - Decode and validate structure
3. **Display to User** - Show transaction details for approval
4. **Sign Transaction** - Generate Ed25519 signature
5. **Return Signature** - Package as `UserSignature` (BCS-encoded)

---

## Implementation Architecture

### File Structure

```
apps/vault/src/crypto/
├── sui/
│   ├── mod.rs              # Module exports
│   ├── signer.rs           # Ed25519 signing (✅ implemented)
│   ├── transaction.rs      # Transaction signing (⏳ to implement)
│   └── rpc.rs              # RPC client (⏳ to implement)
```

### Two-Stage Menu Pattern

Following the existing pattern for "View Addresses" and "Sign Message":

```
User Flow:
┌─────────────────────────────────────────────┐
│ 1. Select Wallet Entry                      │
│    (Stage 1 in main.rs)                     │
└─────────────────┬───────────────────────────┘
                  │
                  ▼
┌─────────────────────────────────────────────┐
│ 2. Sign Transaction Handler                 │
│    (Stage 2 in actions.rs)                  │
│    - Prompt for transaction data            │
│    - Parse and display transaction          │
│    - Request password                       │
│    - Decrypt seed                           │
│    - Derive signing key                     │
│    - Sign transaction                       │
│    - Return signature                       │
└─────────────────────────────────────────────┘
```

---

## Code Implementation

### 1. Add Transaction Signing to `transaction.rs`

```rust
// apps/vault/src/crypto/sui/transaction.rs

use sui_sdk_types::{Transaction, UserSignature, Address};
use crate::crypto::{CryptoError, Result};
use super::signer::SuiEd25519Signer;

/// Parse transaction from BCS-encoded bytes
pub fn parse_transaction(bytes: &[u8]) -> Result<Transaction> {
    bcs::from_bytes(bytes)
        .map_err(|_| CryptoError::SerializationError)
}

/// Sign a Sui transaction
///
/// # Arguments
/// * `signer` - The Ed25519 signer with the private key
/// * `transaction` - The transaction to sign
///
/// # Returns
/// * `UserSignature` - BCS-encoded signature ready for submission
pub fn sign_transaction(
    signer: &SuiEd25519Signer,
    transaction: &Transaction,
) -> Result<UserSignature> {
    // Serialize transaction to bytes for signing
    let tx_bytes = bcs::to_bytes(transaction)
        .map_err(|_| CryptoError::SerializationError)?;

    // Create intent message (Sui requires intent prefix)
    let intent_message = create_intent_message(&tx_bytes);

    // Sign the intent message
    signer.sign_message_to_user_signature(&intent_message)
}

/// Create an intent message for transaction signing
///
/// Sui transactions are signed with an intent scope to prevent
/// signature reuse across different contexts
fn create_intent_message(tx_bytes: &[u8]) -> Vec<u8> {
    use blake2::{Blake2b, Digest};
    use blake2::digest::consts::U32;

    // Intent scope for transactions (0x00, 0x00, 0x00)
    let intent = [0x00, 0x00, 0x00];

    // Concatenate intent + transaction bytes
    let mut message = Vec::with_capacity(intent.len() + tx_bytes.len());
    message.extend_from_slice(&intent);
    message.extend_from_slice(tx_bytes);

    // Hash the message
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(&message);
    hasher.finalize().to_vec()
}

/// Format transaction for user display
pub fn format_transaction_for_display(tx: &Transaction) -> String {
    format!(
        "Transaction Details:\n\
         \n\
         Sender: {}\n\
         Type: {}\n\
         Gas Budget: {} MIST\n\
         Gas Price: {} MIST\n\
         \n\
         [Additional details based on transaction type]",
        tx.sender,
        format_transaction_kind(&tx.kind),
        tx.gas_payment.budget,
        tx.gas_payment.price,
    )
}

fn format_transaction_kind(kind: &TransactionKind) -> &'static str {
    match kind {
        TransactionKind::ProgrammableTransaction(_) => "Programmable Transaction",
        // Add other kinds as needed
        _ => "Unknown Transaction",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_intent_message_format() {
        let tx_bytes = b"test transaction";
        let intent_msg = create_intent_message(tx_bytes);

        // Should start with intent scope
        assert_eq!(&intent_msg[0..3], &[0x00, 0x00, 0x00]);
    }
}
```

### 2. Add Menu Handler in `actions.rs`

```rust
// apps/vault/src/actions.rs

#[cfg(feature = "crypto-wallet")]
pub(crate) fn menu_sign_transaction_stage2(&mut self, entry: SelectedEntry) {
    use crate::crypto::{
        SeedEncryption, EncryptedSeed, ExtendedKey, KeyDerivationType,
        Chain, SuiEd25519Signer,
    };
    use crate::crypto::sui::transaction::{
        parse_transaction, sign_transaction, format_transaction_for_display
    };
    use bip39::Mnemonic;

    log::info!("***CRYPTO*** Sign Transaction Stage 2 - processing entry: {}", entry.description);

    // Verify this is a crypto entry
    if entry.mode != VaultMode::Crypto {
        self.report_err("Invalid entry type", None::<std::io::Error>);
        return;
    }

    // Load the crypto seed record
    let guid = entry.key_guid.as_str();
    let storage = self.storage.borrow_mut();
    let record: storage::CryptoSeedRecord = match storage.get_record(&storage::ContentKind::CryptoSeed, guid) {
        Ok(record) => record,
        Err(error) => {
            self.report_err("Failed to load wallet", Some(error));
            return;
        }
    };
    drop(storage);

    // Prompt for transaction data (hex-encoded BCS bytes)
    log::info!("***CRYPTO*** Prompting for transaction data...");
    let tx_prompt = self.modals
        .alert_builder("Enter transaction data (hex):")
        .field(None, Some(password_validator))
        .build()
        .expect("modals error");

    let tx_content = tx_prompt.content();
    if tx_content.len() == 0 || tx_content[0].content.is_empty() {
        log::info!("***CRYPTO*** User cancelled (empty transaction)");
        return;
    }

    let tx_hex = tx_content[0].content.as_str();
    log::info!("***CRYPTO*** Transaction hex length: {} chars", tx_hex.len());

    // Decode hex to bytes
    let tx_bytes = match hex::decode(tx_hex) {
        Ok(bytes) => bytes,
        Err(e) => {
            self.report_err("Invalid hex encoding", Some(e));
            return;
        }
    };

    // Parse transaction
    log::info!("***CRYPTO*** Parsing transaction...");
    let transaction = match parse_transaction(&tx_bytes) {
        Ok(tx) => {
            log::info!("***CRYPTO*** Transaction parsed successfully");
            tx
        },
        Err(e) => {
            self.report_err("Invalid transaction format", Some(e));
            return;
        }
    };

    // Display transaction details for approval
    let tx_display = format_transaction_for_display(&transaction);
    let approval = self.modals
        .alert_builder(&format!("{}\n\nSign this transaction?", tx_display))
        .field(Some("Type 'yes' to confirm"), Some(password_validator))
        .build()
        .expect("modals error");

    let approval_content = approval.content();
    if approval_content.len() == 0
        || approval_content[0].content.is_empty()
        || approval_content[0].content.as_str().to_lowercase() != "yes" {
        log::info!("***CRYPTO*** User rejected transaction");
        self.modals.show_notification("Transaction cancelled", None).ok();
        return;
    }

    // Prompt for password to decrypt the seed
    log::info!("***CRYPTO*** Prompting for password...");
    let password_prompt = self.modals
        .alert_builder(&format!("Enter password to unlock wallet:\n{}", entry.description))
        .field(None, Some(password_validator))
        .build()
        .expect("modals error");

    let content = password_prompt.content();
    if content.len() == 0 || content[0].content.is_empty() {
        return;
    }
    let password = content[0].content.as_str();

    // Decrypt and derive key (same as sign_message)
    let encrypted_seed = match EncryptedSeed::from_bytes(&record.mnemonic_encrypted) {
        Ok(seed) => seed,
        Err(e) => {
            self.report_err("Invalid encrypted seed format", Some(e));
            return;
        }
    };

    let decrypted_bytes = match SeedEncryption::decrypt(&encrypted_seed, password) {
        Ok(bytes) => bytes,
        Err(e) => {
            self.report_err("Failed to decrypt seed (wrong password?)", Some(e));
            return;
        }
    };

    let mnemonic_str = match String::from_utf8(decrypted_bytes.as_slice().to_vec()) {
        Ok(s) => s,
        Err(e) => {
            self.report_err("Invalid mnemonic format", Some(e));
            return;
        }
    };

    let mnemonic = match Mnemonic::parse(&mnemonic_str) {
        Ok(m) => m,
        Err(e) => {
            self.report_err("Invalid mnemonic", Some(e));
            return;
        }
    };

    // Derive Sui key
    let seed = mnemonic.to_seed("");
    let master_key = match ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519) {
        Ok(key) => key,
        Err(e) => {
            self.report_err("Key derivation failed", Some(e));
            return;
        }
    };

    let sui_path = Chain::Sui.standard_path(record.default_account, 0, 0);
    let sui_key = match master_key.derive_path(&sui_path) {
        Ok(key) => key,
        Err(e) => {
            self.report_err("Failed to derive Sui key", Some(e));
            return;
        }
    };

    // Create Sui signer
    let signer = match SuiEd25519Signer::new(&sui_key) {
        Ok(s) => s,
        Err(e) => {
            self.report_err("Failed to create Sui signer", Some(e));
            return;
        }
    };

    // Verify sender address matches
    if transaction.sender != *signer.sui_address() {
        self.report_err(
            "Transaction sender does not match wallet address",
            None::<std::io::Error>
        );
        return;
    }

    // Sign the transaction
    log::info!("***CRYPTO*** Signing transaction...");
    let signature = match sign_transaction(&signer, &transaction) {
        Ok(sig) => {
            log::info!("***CRYPTO*** Transaction signed successfully");
            sig
        },
        Err(e) => {
            self.report_err("Failed to sign transaction", Some(e));
            return;
        }
    };

    // Serialize signature to hex
    let signature_hex = match bcs::to_bytes(&signature) {
        Ok(bytes) => hex::encode(bytes),
        Err(_) => {
            self.report_err("Failed to serialize signature", None::<std::io::Error>);
            return;
        }
    };

    log::info!("***CRYPTO*** Transaction Signature: {}", signature_hex);

    // Display signature
    let result_message = format!(
        "Transaction Signed!\n\nSignature (hex):\n{}\n\nYou can now submit this to the Sui network.",
        signature_hex
    );

    match self.modals.show_notification(&result_message, None) {
        Ok(_) => log::info!("***CRYPTO*** Signature displayed successfully"),
        Err(e) => {
            log::info!("***CRYPTO*** Display failed: {:?}", e);
            let short_message = format!(
                "Signed!\n\nSig: {}...",
                &signature_hex[..signature_hex.len().min(60)]
            );
            self.modals.show_notification(&short_message, None).ok();
        },
    }
    log::info!("***CRYPTO*** Sign Transaction completed!");
}
```

### 3. Add Menu Opcodes

```rust
// apps/vault/src/vault_api.rs

pub enum VaultOp {
    // ... existing opcodes ...

    #[cfg(feature = "crypto-wallet")]
    MenuSignTransactionStage1,
}
```

```rust
// apps/vault/src/actions.rs

pub enum ActionOp {
    // ... existing opcodes ...

    #[cfg(feature = "crypto-wallet")]
    MenuSignTransactionStage2,
}
```

### 4. Add Menu Item

```rust
// apps/vault/src/submenu.rs

#[cfg(feature = "crypto-wallet")]
menu_items.push(MenuItem {
    name: String::from("Sign Transaction"),
    action_conn: Some(vault_conn),
    action_opcode: VaultOp::MenuSignTransactionStage1.to_u32().unwrap(),
    action_payload: MenuPayload::Scalar([0, 0, 0, 0]),
    close_on_select: true,
});
```

### 5. Add Stage Handlers

```rust
// apps/vault/src/main.rs

// Stage 1 - in main message loop
#[cfg(feature = "crypto-wallet")]
Some(VaultOp::MenuSignTransactionStage1) => {
    log::info!("***CRYPTO*** Sign Transaction Stage 1 - selecting entry");
    if let Some(entry) = vaultux.selected_entry() {
        log::info!("***CRYPTO*** Entry selected: {}", entry.description);
        let buf = Buffer::into_buf(entry).expect("IPC error");
        buf.send(actions_conn, ActionOp::MenuSignTransactionStage2.to_u32().unwrap())
            .expect("messaging error");
    } else {
        modals.show_notification("No wallet selected", None).ok();
    }
}

// Stage 2 - in actions thread
#[cfg(feature = "crypto-wallet")]
Some(ActionOp::MenuSignTransactionStage2) => {
    let buffer = unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
    let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
    manager.activate();
    manager.menu_sign_transaction_stage2(entry);
    manager.deactivate();
}
```

---

## Transaction Input Methods

### Option 1: Manual Hex Input (Current Approach)

User manually enters hex-encoded transaction bytes via the text input prompt.

**Pros:**
- Simple to implement
- No external dependencies
- Works with any transaction source

**Cons:**
- Error-prone (long hex strings)
- Poor UX for users

### Option 2: QR Code Scanning

Scan a QR code containing the transaction data.

**Implementation:**
```rust
// Would require camera/QR scanner support
pub fn scan_transaction_qr() -> Result<Vec<u8>> {
    // Use device camera to scan QR code
    // Parse QR data as hex or base64
    // Return transaction bytes
}
```

**Pros:**
- Better UX
- Less error-prone
- Standard in mobile wallets

**Cons:**
- Requires camera hardware
- More complex implementation

### Option 3: RPC Integration

Build transactions interactively through forms, then submit via RPC.

**Implementation:**
```rust
// apps/vault/src/crypto/sui/rpc.rs

pub struct TransactionBuilder {
    client: SuiRpcClient,
    sender: Address,
}

impl TransactionBuilder {
    pub fn transfer(&self, recipient: Address, amount: u64) -> Result<Transaction> {
        // Build a transfer transaction
        // Query gas objects via RPC
        // Set gas budget
        // Return ready-to-sign transaction
    }

    pub fn move_call(
        &self,
        package: ObjectID,
        module: &str,
        function: &str,
        args: Vec<CallArg>,
    ) -> Result<Transaction> {
        // Build a Move call transaction
    }
}
```

**Pros:**
- Best UX - no manual data entry
- Can validate before signing
- Can simulate transactions

**Cons:**
- Requires network connectivity
- More complex
- Depends on RPC availability

---

## Security Considerations

### 1. Transaction Validation

Always validate before signing:

```rust
fn validate_transaction(tx: &Transaction, signer: &Address) -> Result<()> {
    // Check sender matches wallet
    if tx.sender != *signer {
        return Err(CryptoError::InvalidTransaction(
            "Sender address mismatch".into()
        ));
    }

    // Check gas budget is reasonable (prevent accidental large gas)
    const MAX_GAS_BUDGET: u64 = 1_000_000_000; // 1 SUI
    if tx.gas_payment.budget > MAX_GAS_BUDGET {
        return Err(CryptoError::InvalidTransaction(
            format!("Gas budget too high: {}", tx.gas_payment.budget)
        ));
    }

    // Check expiration is valid
    if let TransactionExpiration::Epoch(epoch) = tx.expiration {
        // Could check against current epoch via RPC
        log::info!("Transaction expires at epoch: {}", epoch);
    }

    Ok(())
}
```

### 2. User Confirmation

Always show transaction details and require explicit confirmation:

```
┌─────────────────────────────────────┐
│  REVIEW TRANSACTION                 │
├─────────────────────────────────────┤
│  Type: Transfer                     │
│  To: 0xabc123...                    │
│  Amount: 1.5 SUI                    │
│  Gas Budget: 0.001 SUI              │
│                                     │
│  Type 'yes' to sign                 │
│  or press Cancel to abort           │
└─────────────────────────────────────┘
```

### 3. Key Isolation

Never expose private keys - only sign with them:

```rust
// ✅ GOOD - Key never leaves the function
pub fn sign_transaction(signer: &SuiEd25519Signer, tx: &Transaction) -> Result<Signature> {
    // Sign internally
}

// ❌ BAD - Key is exposed
pub fn get_private_key() -> Ed25519PrivateKey {
    // Never implement this!
}
```

### 4. Replay Protection

Sui includes built-in replay protection via:
- **Transaction digests** - Each transaction has unique hash
- **Intent scope** - Prevents signature reuse across contexts
- **Expiration** - Transactions expire after specified epoch/time

---

## Testing

### Unit Tests

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::test_vectors::*;

    #[test]
    fn test_sign_transfer_transaction() {
        // Create test wallet from known mnemonic
        let mnemonic = get_test_mnemonic();
        let seed = mnemonic.to_seed("");
        let master_key = ExtendedKey::from_seed(&seed, KeyDerivationType::Ed25519).unwrap();
        let sui_key = master_key.derive_path("m/44'/784'/0'/0'/0'").unwrap();
        let signer = SuiEd25519Signer::new(&sui_key).unwrap();

        // Create test transaction
        let tx = create_test_transfer_transaction(signer.sui_address());

        // Sign it
        let signature = sign_transaction(&signer, &tx).unwrap();

        // Verify signature format
        assert!(signature.as_bytes().len() > 0);

        // Could verify signature with public key
        // assert!(signer.verify(&tx_bytes, &signature));
    }

    #[test]
    fn test_transaction_validation() {
        let signer_address = Address::new([0u8; 32]);

        // Test sender mismatch
        let mut tx = create_test_transaction();
        tx.sender = Address::new([1u8; 32]); // Different address
        assert!(validate_transaction(&tx, &signer_address).is_err());

        // Test gas budget too high
        tx.sender = signer_address;
        tx.gas_payment.budget = 10_000_000_000; // 10 SUI
        assert!(validate_transaction(&tx, &signer_address).is_err());
    }
}
```

### Integration Testing

Test with real Sui testnet:

```bash
# 1. Generate test wallet
cargo run --features hosted,crypto-wallet --bin vault

# 2. Get test SUI from faucet
curl --location --request POST 'https://faucet.testnet.sui.io/gas' \
--header 'Content-Type: application/json' \
--data-raw '{
    "FixedAmountRequest": {
        "recipient": "0xYOUR_ADDRESS_HERE"
    }
}'

# 3. Build a test transaction (using sui CLI)
sui client transfer-sui \
  --to 0xRECIPIENT \
  --sui-coin-object-id 0xCOIN_ID \
  --gas-budget 1000000 \
  --serialize-unsigned-transaction

# 4. Copy transaction bytes and sign in vault

# 5. Submit signed transaction
sui client execute-signed-tx --tx-bytes <SIGNED_TX_BYTES>
```

---

## Example Usage Scenarios

### Scenario 1: Simple SUI Transfer

```
1. User selects wallet in Vault
2. Clicks "Sign Transaction"
3. Enters transaction hex (obtained from Sui wallet/dApp)
4. Reviews: "Transfer 1.5 SUI to 0xabc..."
5. Types "yes" to confirm
6. Enters password
7. Gets signature
8. Submits signature to Sui network (outside Vault)
```

### Scenario 2: Smart Contract Interaction

```
1. dApp builds transaction for Move call
2. dApp shows QR code with transaction data
3. User scans QR in Vault (future feature)
4. Vault displays:
   - Contract: 0x2::coin::transfer
   - Arguments: [recipient, amount]
   - Gas: 0.001 SUI
5. User confirms and signs
6. Vault shows signature QR
7. dApp scans signature and submits
```

---

## RPC Integration (Optional Enhancement)

For a fully integrated experience, implement RPC support:

```rust
// apps/vault/src/crypto/sui/rpc.rs

pub struct SuiRpcClient {
    endpoint: String,
    client: ureq::Agent,
}

impl SuiRpcClient {
    pub fn new(endpoint: String) -> Self {
        Self {
            endpoint,
            client: ureq::Agent::new(),
        }
    }

    /// Get gas objects for an address
    pub fn get_gas_objects(&self, address: &Address) -> Result<Vec<ObjectRef>> {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "suix_getCoins",
            "params": [
                address.to_string(),
                "0x2::sui::SUI",
                null,
                null
            ]
        });

        let response = self.client
            .post(&self.endpoint)
            .set("Content-Type", "application/json")
            .send_json(request)?;

        // Parse response and extract gas objects
        let result: serde_json::Value = response.into_json()?;
        // ... parse and return gas objects
        Ok(vec![])
    }

    /// Get current gas price
    pub fn get_reference_gas_price(&self) -> Result<u64> {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "suix_getReferenceGasPrice",
            "params": []
        });

        let response = self.client
            .post(&self.endpoint)
            .set("Content-Type", "application/json")
            .send_json(request)?;

        let result: serde_json::Value = response.into_json()?;
        // Parse and return gas price
        Ok(1000)
    }

    /// Submit a signed transaction
    pub fn execute_transaction(&self, tx_bytes: &[u8], signature: &[u8]) -> Result<String> {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "sui_executeTransactionBlock",
            "params": [
                hex::encode(tx_bytes),
                vec![hex::encode(signature)],
                {
                    "showEffects": true,
                    "showEvents": true,
                },
                "WaitForLocalExecution"
            ]
        });

        let response = self.client
            .post(&self.endpoint)
            .set("Content-Type", "application/json")
            .send_json(request)?;

        let result: serde_json::Value = response.into_json()?;
        // Parse and return transaction digest
        Ok(result["result"]["digest"].as_str().unwrap_or("").to_string())
    }
}
```

---

## Future Enhancements

### 1. Hardware Security Module (HSM) Support

For production deployments, consider HSM integration:
- Store private keys in secure hardware
- Sign transactions without exposing keys
- PKCS#11 interface

### 2. Multi-Signature Support

Sui supports multi-sig transactions:
- Collect multiple signatures
- Combine into multi-sig
- Submit to network

### 3. Transaction Templates

Pre-defined transaction templates:
- "Send SUI"
- "Stake SUI"
- "Claim Rewards"
- etc.

### 4. Transaction History

Track signed transactions:
- Store transaction digests
- Link to explorer
- Show status (pending/confirmed/failed)

---

## References

### Sui Documentation
- [Sui Transactions](https://docs.sui.io/concepts/transactions)
- [Sui Cryptography](https://docs.sui.io/concepts/cryptography)
- [Sui JSON-RPC API](https://docs.sui.io/sui-api-ref)

### Code References
- `sui-sdk-types` crate: Transaction structures
- `sui-crypto` crate: Signing primitives
- BCS serialization: Binary Canonical Serialization

### Standards
- BIP32: Hierarchical Deterministic Wallets
- BIP39: Mnemonic Code for Generating Deterministic Keys
- SLIP-0010: Ed25519 Key Derivation
- BIP44: Multi-Account Hierarchy (Sui coin type: 784)

---

## Conclusion

Transaction signing is the natural next step after message signing. The infrastructure is already in place:
- ✅ Key derivation
- ✅ Ed25519 signing
- ✅ Sui address generation
- ✅ Two-stage menu pattern

The main additions needed are:
1. Transaction parsing (BCS decoding)
2. Intent message formatting
3. Transaction display formatting
4. User confirmation flow

Once implemented, users will have a complete Sui wallet capable of:
- Generating addresses
- Signing messages
- Signing transactions
- All with secure, password-protected BIP39 seeds
