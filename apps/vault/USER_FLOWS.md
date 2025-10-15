# Vault Sui Crypto Wallet - User Flow Diagrams

This document provides ASCII diagrams showcasing the user flow for each operation in the Vault Sui crypto wallet feature.

## Table of Contents

1. [Wallet Creation Flow](#1-wallet-creation-flow)
2. [View Address Flow](#2-view-address-flow)
3. [Sign Message Flow](#3-sign-message-flow)
4. [View Gas Objects Flow](#4-view-gas-objects-flow)
5. [Configure RPC Network Flow](#5-configure-rpc-network-flow)
6. [Transaction Signing Flow (TODO)](#6-transaction-signing-flow-todo)

---

## 1. Wallet Creation Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                     WALLET CREATION FLOW                        │
└─────────────────────────────────────────────────────────────────┘

User                    Vault UI              Actions Thread        Storage/PDDB
  │                        │                         │                    │
  │  1. Press F4           │                         │                    │
  │  (Switch to Crypto)    │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │                        │  UpdateMode             │                    │
  │                        ├────────────────────────>│                    │
  │                        │                         │                    │
  │                        │  Retrieve DB            │                    │
  │                        │  (Load crypto wallets)  │                    │
  │                        │<────────────────────────┤                    │
  │                        │                         │                    │
  │  2. Press "Add New"    │                         │                    │
  │  (F1 key)              │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │                        │  MenuAddnew             │                    │
  │                        ├────────────────────────>│                    │
  │                        │                         │                    │
  │                        │<────────────────────────┤                    │
  │                        │  Show menu: "Add Crypto Wallet"             │
  │<───────────────────────┤                         │                    │
  │                        │                         │                    │
  │  3. Select "Add        │                         │                    │
  │     Crypto Wallet"     │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                   WALLET NAME INPUT                                  │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  4. Prompt: "Enter     │                         │                    │
  │     wallet name"       │                         │                    │
  │<───────────────────────┤                         │                    │
  │                        │                         │                    │
  │  Types: "My Sui        │                         │                    │
  │  Wallet"               │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  MNEMONIC GENERATION                                 │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  5. Generate BIP39 │
  │                        │                         │     12-word mnemonic│
  │                        │                         │     using RNG      │
  │                        │                         │                    │
  │  6. Display mnemonic:  │                         │                    │
  │     "IMPORTANT!        │                         │                    │
  │      Write these words │                         │                    │
  │      down:             │                         │                    │
  │                        │                         │                    │
  │      1. abandon        │                         │                    │
  │      2. ability        │                         │                    │
  │      ...                │                         │                    │
  │      12. zone"         │                         │                    │
  │<───────────────────────┤                         │                    │
  │                        │                         │                    │
  │  7. Type "confirmed"   │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  PASSWORD SETUP                                      │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  8. Prompt: "Set       │                         │                    │
  │     password to        │                         │                    │
  │     protect wallet:"   │                         │                    │
  │<───────────────────────┤                         │                    │
  │                        │                         │                    │
  │  Types: "MySecure123!" │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  9. Confirm password   │                         │                    │
  │<───────────────────────┤                         │                    │
  │  Types: "MySecure123!" │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  ENCRYPTION & STORAGE                                │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  10. Encrypt       │
  │                        │                         │      mnemonic with │
  │                        │                         │      password using│
  │                        │                         │      Argon2id +    │
  │                        │                         │      ChaCha20-Poly │
  │                        │                         │                    │
  │                        │                         │  11. Derive master │
  │                        │                         │      key (BIP32)   │
  │                        │                         │      Calculate     │
  │                        │                         │      fingerprint   │
  │                        │                         │                    │
  │                        │                         │  12. Create        │
  │                        │                         │      CryptoSeedRecord│
  │                        │                         │      - name        │
  │                        │                         │      - encrypted   │
  │                        │                         │        mnemonic    │
  │                        │                         │      - fingerprint │
  │                        │                         │      - default_acct│
  │                        │                         │                    │
  │                        │                         │  Store to PDDB     │
  │                        │                         ├───────────────────>│
  │                        │                         │                    │
  │                        │                         │<───────────────────┤
  │                        │                         │  Success           │
  │                        │                         │                    │
  │  13. "Wallet created   │                         │                    │
  │      successfully!"    │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │                        │  Reload DB              │                    │
  │                        ├────────────────────────>│                    │
  │                        │                         │                    │
  │                        │  Redraw UI              │                    │
  │                        │  (show new wallet)      │                    │
  │<───────────────────────┤                         │                    │
  │                        │                         │                    │
  │  Sees: "My Sui Wallet" │                         │                    │
  │  in the list           │                         │                    │
  │                        │                         │                    │
  └────────────────────────┴─────────────────────────┴────────────────────┘

Legend:
  ├───> : User action / Input
  │───> : System action / IPC message
  │<──  : System response / Display
```

---

## 2. View Address Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                     VIEW ADDRESS FLOW                           │
└─────────────────────────────────────────────────────────────────┘

User                    Vault UI              Actions Thread        Crypto Module
  │                        │                         │                    │
  │  1. Navigate to        │                         │                    │
  │     wallet using       │                         │                    │
  │     arrow keys         │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  Selected: "My Sui     │                         │                    │
  │  Wallet"               │                         │                    │
  │                        │                         │                    │
  │  2. Press Enter        │                         │                    │
  │  (raise menu)          │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  3. Menu appears:      │                         │                    │
  │     - Edit             │                         │                    │
  │     - Delete           │                         │                    │
  │     → View Addresses   │  <-- Selected          │                    │
  │     - Sign Message     │                         │                    │
  │     - View Gas Objects │                         │                    │
  │     - Configure RPC    │                         │                    │
  │<───────────────────────┤                         │                    │
  │                        │                         │                    │
  │  4. Select "View       │                         │                    │
  │     Addresses"         │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  STAGE 1: SELECT ENTRY                               │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │  MenuViewAddressStage1  │                    │
  │                        │  (get selected entry)   │                    │
  │                        │                         │                    │
  │                        │  Send to Stage 2        │                    │
  │                        ├────────────────────────>│                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  STAGE 2: PASSWORD INPUT                             │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  5. Prompt: "Enter     │                         │                    │
  │     password to unlock │                         │                    │
  │     wallet: My Sui     │                         │                    │
  │     Wallet"            │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  Types: "MySecure123!" │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  DECRYPT & DERIVE                                    │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  6. Load           │
  │                        │                         │     CryptoSeedRecord│
  │                        │                         │     from PDDB      │
  │                        │                         │                    │
  │                        │                         │  7. Decrypt        │
  │                        │                         │     encrypted      │
  │                        │                         │     mnemonic using │
  │                        │                         │     password       │
  │                        │                         ├───────────────────>│
  │                        │                         │  SeedEncryption::  │
  │                        │                         │  decrypt()         │
  │                        │                         │                    │
  │  ╔══════════════════════════════════════════════════════════════════╗
  │  ║ If password wrong:                                               ║
  │  ║   "Failed to decrypt seed (wrong password?)"                     ║
  │  ║   Return to menu                                                 ║
  │  ╚══════════════════════════════════════════════════════════════════╝
  │                        │                         │                    │
  │                        │                         │  8. Parse mnemonic │
  │                        │                         │     Convert to seed│
  │                        │                         │                    │
  │                        │                         │  9. Derive master  │
  │                        │                         │     key (BIP32     │
  │                        │                         │     Ed25519)       │
  │                        │                         ├───────────────────>│
  │                        │                         │  ExtendedKey::     │
  │                        │                         │  from_seed()       │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  GENERATE ADDRESSES                                  │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  10. Derive Sui    │
  │                        │                         │      addresses:    │
  │                        │                         │                    │
  │                        │                         │  For acct 0-4:     │
  │                        │                         │    path = m/44'/   │
  │                        │                         │           784'/    │
  │                        │                         │           {acct}'/ │
  │                        │                         │           0'/0'    │
  │                        │                         │                    │
  │                        │                         │    derive key      │
  │                        │                         ├───────────────────>│
  │                        │                         │    SuiEd25519      │
  │                        │                         │    Signer::new()   │
  │                        │                         │                    │
  │                        │                         │    Get Sui address │
  │                        │                         │    (Blake2b hash   │
  │                        │                         │     of pubkey)     │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  DISPLAY ADDRESSES                                   │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  11. Show addresses:   │                         │                    │
  │                        │                         │                    │
  │  "Sui Addresses:       │                         │                    │
  │                        │                         │                    │
  │   Account 0 (default): │                         │                    │
  │   0xa1b2c3d4e5f6...   │                         │                    │
  │                        │                         │                    │
  │   Account 1:           │                         │                    │
  │   0xf6e5d4c3b2a1...   │                         │                    │
  │                        │                         │                    │
  │   Account 2:           │                         │                    │
  │   0x123456789abc...   │                         │                    │
  │                        │                         │                    │
  │   ... (shows 5 accts)  │                         │                    │
  │                        │                         │                    │
  │   Press OK to close"   │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  12. Press OK          │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  Returns to vault list │                         │                    │
  │                        │                         │                    │
  └────────────────────────┴─────────────────────────┴────────────────────┘

Notes:
- Password is used to decrypt the seed, never stored
- Private keys are derived on-demand, never stored
- All cryptographic operations happen in-memory
- Keys are cleared from memory after use
```

---

## 3. Sign Message Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                     SIGN MESSAGE FLOW                           │
└─────────────────────────────────────────────────────────────────┘

User                    Vault UI              Actions Thread        Crypto Module
  │                        │                         │                    │
  │  1. Navigate to wallet │                         │                    │
  │     & raise menu       │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  2. Select "Sign       │                         │                    │
  │     Message"           │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  STAGE 1: SELECT ENTRY                               │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │  MenuSignMessageStage1  │                    │
  │                        ├────────────────────────>│                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  STAGE 2: MESSAGE INPUT                              │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  3. Prompt: "Enter     │                         │                    │
  │     message to sign    │                         │                    │
  │     (plaintext):"      │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  Types: "Hello,        │                         │                    │
  │  blockchain!"          │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  ╔══════════════════════════════════════════════════════════════════╗
  │  ║ If empty message:                                                ║
  │  ║   "User cancelled (empty message)"                               ║
  │  ║   Return to menu                                                 ║
  │  ╚══════════════════════════════════════════════════════════════════╝
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  PASSWORD INPUT                                      │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  4. Prompt: "Enter     │                         │                    │
  │     password to unlock │                         │                    │
  │     wallet"            │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  Types: "MySecure123!" │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  DECRYPT & DERIVE KEY                                │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  5. Load seed      │
  │                        │                         │     Decrypt with   │
  │                        │                         │     password       │
  │                        │                         │                    │
  │                        │                         │  6. Derive master  │
  │                        │                         │     key            │
  │                        │                         │                    │
  │                        │                         │  7. Derive Sui key │
  │                        │                         │     (account 0)    │
  │                        │                         │     m/44'/784'/0'/ │
  │                        │                         │     0'/0'          │
  │                        │                         ├───────────────────>│
  │                        │                         │  SuiEd25519Signer  │
  │                        │                         │  ::new()           │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  SIGN MESSAGE                                        │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  8. Convert message│
  │                        │                         │     to bytes       │
  │                        │                         │                    │
  │                        │                         │  9. Sign with      │
  │                        │                         │     Ed25519        │
  │                        │                         ├───────────────────>│
  │                        │                         │  SuiEd25519Signer  │
  │                        │                         │  ::sign_message()  │
  │                        │                         │                    │
  │                        │                         │  10. Create        │
  │                        │                         │      UserSignature │
  │                        │                         │      (scheme byte +│
  │                        │                         │       signature +  │
  │                        │                         │       pubkey)      │
  │                        │                         │                    │
  │                        │                         │  11. Encode to hex │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  DISPLAY SIGNATURE                                   │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  12. Show result:      │                         │                    │
  │                        │                         │                    │
  │  "Message Signed!      │                         │                    │
  │                        │                         │                    │
  │   Message:             │                         │                    │
  │   Hello, blockchain!   │                         │                    │
  │                        │                         │                    │
  │   Signer Address:      │                         │                    │
  │   0xa1b2c3d4e5f6...   │                         │                    │
  │                        │                         │                    │
  │   Signature (hex):     │                         │                    │
  │   00a7b3c4d5e6f7...   │                         │                    │
  │   [truncated]          │                         │                    │
  │                        │                         │                    │
  │   You can verify this  │                         │                    │
  │   signature on-chain   │                         │                    │
  │   or with Sui SDK."    │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  13. Press OK          │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  ╔══════════════════════════════════════════════════════════════════╗
  │  ║ Security Note:                                                   ║
  │  ║ - Signature is BCS-encoded UserSignature                        ║
  │  ║ - Contains: [scheme_byte | 64-byte signature | 32-byte pubkey] ║
  │  ║ - Can be verified with: sui keytool verify                      ║
  │  ╚══════════════════════════════════════════════════════════════════╝
  │                        │                         │                    │
  └────────────────────────┴─────────────────────────┴────────────────────┘

Signature Format (UserSignature):
  Byte 0:    0x00 (Ed25519 scheme)
  Bytes 1-64: Ed25519 signature (64 bytes)
  Bytes 65-96: Public key (32 bytes)
  Total: 97 bytes, encoded as 194 hex characters
```

---

## 4. View Gas Objects Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                   VIEW GAS OBJECTS FLOW                         │
└─────────────────────────────────────────────────────────────────┘

User                    Vault UI              Actions Thread        RPC Client
  │                        │                         │                    │
  │  1. Navigate to wallet │                         │                    │
  │     & raise menu       │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  2. Select "View Gas   │                         │                    │
  │     Objects"           │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  STAGE 1: SELECT ENTRY                               │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │  MenuViewGasObjectsStage1│                   │
  │                        ├────────────────────────>│                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  STAGE 2: PASSWORD & DERIVE                          │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  3. Prompt: "Enter     │                         │                    │
  │     password"          │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  Types: "MySecure123!" │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │                        │                         │  4. Decrypt seed   │
  │                        │                         │     Derive key     │
  │                        │                         │     Get address    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  RPC CONFIGURATION                                   │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  5. Load RPC config│
  │                        │                         │     from PDDB      │
  │                        │                         │     (network pref) │
  │                        │                         │                    │
  │                        │                         │  Default: Mainnet  │
  │                        │                         │    https://        │
  │                        │                         │    fullnode.       │
  │                        │                         │    mainnet.sui.io  │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  NETWORK REQUEST                                     │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  6. Show progress:     │                         │                    │
  │     "Fetching gas      │                         │                    │
  │      objects from Sui  │                         │                    │
  │      network..."       │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │                        │                         │  7. Create RPC     │
  │                        │                         │     client         │
  │                        │                         ├───────────────────>│
  │                        │                         │  SuiRpcClient::    │
  │                        │                         │  new(endpoint)     │
  │                        │                         │                    │
  │                        │                         │  8. Call RPC       │
  │                        │                         │     suix_getCoins  │
  │                        │                         ├───────────────────>│
  │                        │                         │  {                 │
  │                        │                         │    address,        │
  │                        │                         │    coin_type:      │
  │                        │                         │      "0x2::sui::SUI"│
  │                        │                         │    limit: 50       │
  │                        │                         │  }                 │
  │                        │                         │                    │
  │  ╔══════════════════════════════════════════════════════════════════╗
  │  ║ Network Errors:                                                  ║
  │  ║ - Timeout: "Network request timed out"                           ║
  │  ║ - Connection: "Failed to connect to RPC"                         ║
  │  ║ - Invalid response: "Failed to parse response"                   ║
  │  ╚══════════════════════════════════════════════════════════════════╝
  │                        │                         │                    │
  │                        │                         │<───────────────────┤
  │                        │                         │  Response:         │
  │                        │                         │  {                 │
  │                        │                         │    data: [         │
  │                        │                         │      {coin_object_id│
  │                        │                         │       balance,     │
  │                        │                         │       ...},        │
  │                        │                         │      ...           │
  │                        │                         │    ],              │
  │                        │                         │    has_next_page   │
  │                        │                         │  }                 │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  FORMAT & DISPLAY                                    │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  9. Parse response │
  │                        │                         │     Format for     │
  │                        │                         │     display        │
  │                        │                         │                    │
  │  10. Show gas objects: │                         │                    │
  │                        │                         │                    │
  │  "Network: Mainnet     │                         │                    │
  │   Address: 0xa1b2c3... │                         │                    │
  │                        │                         │                    │
  │   Found 3 gas objects: │                         │                    │
  │                        │                         │                    │
  │   1. Object: 0x12345...│                         │                    │
  │      Balance: 1.500    │                         │                    │
  │      SUI               │                         │                    │
  │      (1500000000 MIST) │                         │                    │
  │                        │                         │                    │
  │   2. Object: 0x67890...│                         │                    │
  │      Balance: 0.025    │                         │                    │
  │      SUI               │                         │                    │
  │      (25000000 MIST)   │                         │                    │
  │                        │                         │                    │
  │   3. Object: 0xabcde...│                         │                    │
  │      Balance: 10.000   │                         │                    │
  │      SUI               │                         │                    │
  │      (10000000000 MIST)│                         │                    │
  │                        │                         │                    │
  │   Total: 11.525 SUI    │                         │                    │
  │   (11525000000 MIST)   │                         │                    │
  │                        │                         │                    │
  │   Press OK to close"   │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  11. Press OK          │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  SPECIAL CASE: NO GAS                                │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  If no gas objects:    │                         │                    │
  │                        │                         │                    │
  │  "No gas objects found.│                         │                    │
  │                        │                         │                    │
  │   This address has no  │                         │                    │
  │   SUI tokens.          │                         │                    │
  │                        │                         │                    │
  │   To get test SUI on   │                         │                    │
  │   testnet, visit:      │                         │                    │
  │   https://faucet.      │                         │                    │
  │   testnet.sui.io"      │                         │                    │
  │                        │                         │                    │
  └────────────────────────┴─────────────────────────┴────────────────────┘

Notes:
- Gas objects are SUI coins that can be used to pay transaction fees
- 1 SUI = 1,000,000,000 MIST (9 decimal places)
- Only shows first 50 objects (pagination not implemented yet)
- Network connectivity required
```

---

## 5. Configure RPC Network Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                  CONFIGURE RPC NETWORK FLOW                     │
└─────────────────────────────────────────────────────────────────┘

User                    Vault UI              Actions Thread        Storage/PDDB
  │                        │                         │                    │
  │  1. Navigate to Crypto │                         │                    │
  │     mode & raise menu  │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  2. Select "Configure  │                         │                    │
  │     RPC"               │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │                        │  MenuConfigureRpc       │                    │
  │                        ├────────────────────────>│                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  LOAD CURRENT NETWORK                                │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  3. Load current   │
  │                        │                         │     network from   │
  │                        │                         │     PDDB           │
  │                        │                         ├───────────────────>│
  │                        │                         │  dict: "vault.prefs"│
  │                        │                         │  key: "sui_network"│
  │                        │                         │                    │
  │                        │                         │<───────────────────┤
  │                        │                         │  value: "Mainnet"  │
  │                        │                         │  (or default)      │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  SHOW NETWORK OPTIONS                                │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  4. Show radio menu:   │                         │                    │
  │                        │                         │                    │
  │  "Select Sui Network:  │                         │                    │
  │                        │                         │                    │
  │   Current: Mainnet     │                         │                    │
  │                        │                         │                    │
  │   ◉ Mainnet            │  <-- Currently selected │                    │
  │     https://fullnode.  │                         │                    │
  │     mainnet.sui.io     │                         │                    │
  │                        │                         │                    │
  │   ○ Testnet            │                         │                    │
  │     https://fullnode.  │                         │                    │
  │     testnet.sui.io     │                         │                    │
  │                        │                         │                    │
  │   ○ Devnet             │                         │                    │
  │     https://fullnode.  │                         │                    │
  │     devnet.sui.io"     │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  5. User navigates     │                         │                    │
  │     & selects "Testnet"│                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  SAVE NEW NETWORK                                    │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  6. Save new       │
  │                        │                         │     network to PDDB│
  │                        │                         ├───────────────────>│
  │                        │                         │  dict: "vault.prefs"│
  │                        │                         │  key: "sui_network"│
  │                        │                         │  value: "Testnet"  │
  │                        │                         │                    │
  │                        │                         │<───────────────────┤
  │                        │                         │  Success           │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  CONFIRM CHANGE                                      │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  7. Show confirmation: │                         │                    │
  │                        │                         │                    │
  │  "RPC network changed  │                         │                    │
  │   to Testnet           │                         │                    │
  │                        │                         │                    │
  │   Endpoint:            │                         │                    │
  │   https://fullnode.    │                         │                    │
  │   testnet.sui.io:443   │                         │                    │
  │                        │                         │                    │
  │   This will be used    │                         │                    │
  │   for all blockchain   │                         │                    │
  │   queries."            │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  8. Press OK           │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  └────────────────────────┴─────────────────────────┴────────────────────┘

Network Endpoints:
┌────────────┬─────────────────────────────────────────────────┐
│ Network    │ Endpoint                                        │
├────────────┼─────────────────────────────────────────────────┤
│ Mainnet    │ https://fullnode.mainnet.sui.io:443             │
│ Testnet    │ https://fullnode.testnet.sui.io:443             │
│ Devnet     │ https://fullnode.devnet.sui.io:443              │
└────────────┴─────────────────────────────────────────────────┘

Use Cases:
- Mainnet: Production use with real SUI tokens
- Testnet: Testing with free test SUI from faucet
- Devnet: Latest features, unstable, frequent resets

Notes:
- Network setting is global for all wallets
- Changing networks affects:
  * "View Gas Objects" queries
  * Future transaction signing/broadcasting
  * Address balances shown
```

---

## 6. Transaction Signing Flow (TODO)

```
┌─────────────────────────────────────────────────────────────────┐
│               TRANSACTION SIGNING FLOW (TODO)                   │
└─────────────────────────────────────────────────────────────────┘

User                    Vault UI              Actions Thread        Crypto Module
  │                        │                         │                    │
  │  TODO: NOT YET IMPLEMENTED                       │                    │
  │                        │                         │                    │
  │  Planned Flow:         │                         │                    │
  │                        │                         │                    │
  │  1. Navigate to wallet │                         │                    │
  │     & raise menu       │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  2. Select "Sign       │                         │                    │
  │     Transaction"       │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  TRANSACTION INPUT (TODO)                            │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  3. Prompt for TX data │                         │                    │
  │     Options:           │                         │                    │
  │     a) Manual hex      │                         │                    │
  │     b) QR code scan    │   <-- TODO              │                    │
  │     c) Interactive     │   <-- TODO              │                    │
  │        builder         │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  Types hex string or   │                         │                    │
  │  scans QR code         │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  PARSE & VALIDATE (TODO)                             │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │                        │                         │  4. Parse BCS      │
  │                        │                         │     transaction    │
  │                        │                         ├───────────────────>│
  │                        │                         │  parse_transaction()│
  │                        │                         │                    │
  │                        │                         │  5. Validate:      │
  │                        │                         │     - Valid format │
  │                        │                         │     - Reasonable   │
  │                        │                         │       gas budget   │
  │                        │                         │     - Not expired  │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  DISPLAY TX DETAILS (TODO)                           │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  6. Show TX details:   │                         │                    │
  │                        │                         │                    │
  │  "REVIEW TRANSACTION   │                         │                    │
  │                        │                         │                    │
  │   Type: Transfer       │                         │                    │
  │   To: 0xabc123...     │                         │                    │
  │   Amount: 1.5 SUI      │                         │                    │
  │   Gas Budget: 0.001 SUI│                         │                    │
  │                        │                         │                    │
  │   Sender: 0xa1b2c3...  │                         │                    │
  │   (must match wallet)  │                         │                    │
  │                        │                         │                    │
  │   Type 'yes' to sign"  │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  7. Reviews & types    │                         │                    │
  │     "yes"              │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │  ╔══════════════════════════════════════════════════════════════════╗
  │  ║ Safety Checks:                                                   ║
  │  ║ - Sender must match wallet address                               ║
  │  ║ - Gas budget must be reasonable (< 1 SUI)                        ║
  │  ║ - User must explicitly type "yes"                                ║
  │  ╚══════════════════════════════════════════════════════════════════╝
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  PASSWORD & SIGN (TODO)                              │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  8. Prompt password    │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  │  Types password        │                         │                    │
  ├───────────────────────>│                         │                    │
  │                        │                         │                    │
  │                        │                         │  9. Decrypt seed   │
  │                        │                         │     Derive key     │
  │                        │                         │                    │
  │                        │                         │  10. Sign TX       │
  │                        │                         ├───────────────────>│
  │                        │                         │  sign_transaction()│
  │                        │                         │                    │
  │                        │                         │  - Create intent   │
  │                        │                         │    message         │
  │                        │                         │  - Sign with       │
  │                        │                         │    Ed25519         │
  │                        │                         │  - Create          │
  │                        │                         │    UserSignature   │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  DISPLAY SIGNATURE (TODO)                            │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  11. Show signature:   │                         │                    │
  │                        │                         │                    │
  │  "Transaction Signed!  │                         │                    │
  │                        │                         │                    │
  │   Signature (hex):     │                         │                    │
  │   00a7b3c4d5e6f7...   │                         │                    │
  │   [truncated]          │                         │                    │
  │                        │                         │                    │
  │   Options:             │                         │                    │
  │   a) Show QR code      │   <-- TODO              │                    │
  │   b) Copy to clipboard │   <-- TODO              │                    │
  │   c) Submit to network │   <-- TODO              │                    │
  │                        │                         │                    │
  │   Press OK to close"   │                         │                    │
  │<───────────────────────┴─────────────────────────┤                    │
  │                        │                         │                    │
  ┌──────────────────────────────────────────────────────────────────────┐
  │                  OPTIONAL: SUBMIT TX (TODO)                          │
  └──────────────────────────────────────────────────────────────────────┘
  │                        │                         │                    │
  │  If "Submit to network"│                         │                    │
  │  selected:             │                         │                    │
  │                        │                         │                    │
  │                        │                         │  12. Call RPC      │
  │                        │                         │      sui_execute   │
  │                        │                         │      TransactionBlock│
  │                        │                         │                    │
  │  Show result:          │                         │                    │
  │  "Transaction          │                         │                    │
  │   submitted!           │                         │                    │
  │                        │                         │                    │
  │   Digest:              │                         │                    │
  │   0x123abc...          │                         │                    │
  │                        │                         │                    │
  │   View on explorer:    │                         │                    │
  │   [QR code]"           │                         │                    │
  │                        │                         │                    │
  └────────────────────────┴─────────────────────────┴────────────────────┘

Transaction Types (TODO):
┌──────────────────┬─────────────────────────────────────────────┐
│ Type             │ Description                                 │
├──────────────────┼─────────────────────────────────────────────┤
│ Transfer         │ Send SUI or objects to another address      │
│ MoveCall         │ Call a function on a smart contract        │
│ Publish          │ Publish a new Move package                  │
│ SplitCoins       │ Split a coin into multiple coins            │
│ MergeCoins       │ Merge multiple coins into one               │
│ Programmable     │ Complex multi-step transaction              │
└──────────────────┴─────────────────────────────────────────────┘

Implementation Status:
✅ = Implemented
⏳ = Planned/In Progress
❌ = Not Started

┌────────────────────────────────┬────────┐
│ Feature                        │ Status │
├────────────────────────────────┼────────┤
│ Parse transaction (BCS)        │   ❌   │
│ Validate transaction           │   ❌   │
│ Display transaction details    │   ❌   │
│ Sign transaction               │   ❌   │
│ QR code input                  │   ❌   │
│ QR code output                 │   ❌   │
│ Submit to network              │   ❌   │
│ Interactive TX builder         │   ❌   │
└────────────────────────────────┴────────┘

See TRANSACTION_SIGNING.md for detailed implementation guide.
```

---

## Architecture Summary

```
┌─────────────────────────────────────────────────────────────────────┐
│                    VAULT ARCHITECTURE OVERVIEW                      │
└─────────────────────────────────────────────────────────────────────┘

┌────────────────────────────────────────────────────────────────────┐
│                          USER INTERFACE                            │
│  - F-key navigation (F1-F4: FIDO/TOTP/Password/Crypto)            │
│  - List view with filtering                                        │
│  - Modal dialogs for input/output                                  │
└─────────────────┬──────────────────────────────────────────────────┘
                  │
                  │ VaultOp messages (IPC)
                  ▼
┌────────────────────────────────────────────────────────────────────┐
│                       MAIN THREAD (main.rs)                        │
│  - Responsive UI operations                                        │
│  - Handle input/redraw                                             │
│  - Stage 1 menu handlers (select entry)                           │
│  - Shared state (item_lists, mode, action_active)                 │
└─────────────────┬──────────────────────────────────────────────────┘
                  │
                  │ ActionOp messages (IPC)
                  ▼
┌────────────────────────────────────────────────────────────────────┐
│                     ACTIONS THREAD (actions.rs)                    │
│  - Blocking UI operations                                          │
│  - Database access                                                 │
│  - Stage 2 menu handlers:                                          │
│    * menu_addnew() - Create wallet                                 │
│    * menu_view_address_stage2() - Show addresses                   │
│    * menu_sign_message_stage2() - Sign messages                    │
│    * menu_view_gas_objects_stage2() - Query gas                    │
│    * menu_configure_rpc() - Set network                            │
└─────────────────┬──────────────────────────────────────────────────┘
                  │
                  │ Uses crypto modules
                  ▼
┌────────────────────────────────────────────────────────────────────┐
│                    CRYPTO MODULE (crypto/sui/)                     │
│  ┌─────────────────────────────────────────────────────────────┐  │
│  │ signer.rs                                                    │  │
│  │  - SuiEd25519Signer                                          │  │
│  │  - Ed25519 signing                                           │  │
│  │  - Address generation (Blake2b)                              │  │
│  └─────────────────────────────────────────────────────────────┘  │
│  ┌─────────────────────────────────────────────────────────────┐  │
│  │ rpc.rs                                                       │  │
│  │  - SuiRpcClient (ureq-based)                                 │  │
│  │  - get_gas_objects()                                         │  │
│  │  - get_all_balances()                                        │  │
│  │  - SuiNetwork (Mainnet/Testnet/Devnet)                      │  │
│  └─────────────────────────────────────────────────────────────┘  │
│  ┌─────────────────────────────────────────────────────────────┐  │
│  │ transaction.rs (TODO)                                        │  │
│  │  - sign_transaction()                                        │  │
│  │  - parse_transaction()                                       │  │
│  └─────────────────────────────────────────────────────────────┘  │
│  ┌─────────────────────────────────────────────────────────────┐  │
│  │ ../bip32.rs, ../bip39.rs                                     │  │
│  │  - BIP39 mnemonic generation                                 │  │
│  │  - BIP32 key derivation (SLIP-0010 Ed25519)                  │  │
│  │  - ExtendedKey                                               │  │
│  └─────────────────────────────────────────────────────────────┘  │
│  ┌─────────────────────────────────────────────────────────────┐  │
│  │ ../seed_encryption.rs                                        │  │
│  │  - Argon2id password hashing                                 │  │
│  │  - ChaCha20-Poly1305 encryption                              │  │
│  │  - EncryptedSeed format                                      │  │
│  └─────────────────────────────────────────────────────────────┘  │
└─────────────────┬──────────────────────────────────────────────────┘
                  │
                  │ Storage operations
                  ▼
┌────────────────────────────────────────────────────────────────────┐
│                      STORAGE (storage.rs)                          │
│  - Manager (PDDB wrapper)                                          │
│  - CryptoSeedRecord:                                               │
│    * name                                                          │
│    * mnemonic_encrypted (ChaCha20-Poly1305 ciphertext)            │
│    * passphrase_hash (Argon2id hash)                              │
│    * fingerprint (BIP32 master key fingerprint)                   │
│    * networks (["Sui"])                                            │
│    * default_account (0)                                           │
│  - Stored in dict: "vault.cryptoseeds"                            │
│  - Network prefs in dict: "vault.prefs", key: "sui_network"       │
└─────────────────┬──────────────────────────────────────────────────┘
                  │
                  │ PDDB API
                  ▼
┌────────────────────────────────────────────────────────────────────┐
│                          PDDB (Database)                           │
│  - Encrypted key-value store                                       │
│  - Basis-based isolation                                           │
│  - Sync/async writes                                               │
└────────────────────────────────────────────────────────────────────┘

Data Flow Example (View Address):
1. User presses Enter → main.rs (Stage 1)
2. MenuViewAddressStage1 → actions.rs (Stage 2)
3. Prompt password → decrypt seed
4. Load CryptoSeedRecord from PDDB (storage.rs)
5. Decrypt mnemonic (seed_encryption.rs)
6. Parse mnemonic (bip39.rs)
7. Derive master key (bip32.rs)
8. For each account 0-4:
   - Derive path m/44'/784'/N'/0'/0' (bip32.rs)
   - Create SuiEd25519Signer (signer.rs)
   - Get Sui address (Blake2b hash)
9. Display addresses to user

Security Model:
- Mnemonic stored encrypted in PDDB
- Password never stored, only used to derive encryption key
- Private keys derived on-demand, never persisted
- All crypto operations in-memory
- Keys zeroized after use
```

---

## Component Interactions

```
┌─────────────────────────────────────────────────────────────────────┐
│                    COMPONENT INTERACTION DIAGRAM                    │
└─────────────────────────────────────────────────────────────────────┘

       User Input                      Network
           │                               │
           │                               │
           ▼                               ▼
    ┌──────────┐                    ┌──────────┐
    │ Vault UI │◄──────────────────►│ RPC      │
    │ (main.rs)│     Display        │ Client   │
    └────┬─────┘                    └────▲─────┘
         │                               │
         │ VaultOp::                     │ HTTPS
         │ MenuViewAddressStage1         │ JSON-RPC
         │                               │
         ▼                               │
    ┌──────────┐                         │
    │ Actions  │                         │
    │ Thread   │─────────────────────────┘
    │(actions  │     Query gas objects
    │  .rs)    │
    └────┬─────┘
         │
         │ Load/Store
         │
         ▼
    ┌──────────┐
    │ Storage  │
    │ Manager  │
    │(storage  │
    │  .rs)    │
    └────┬─────┘
         │
         │ PDDB API
         │
         ▼
    ┌──────────┐
    │   PDDB   │
    │ (Encrypted│
    │  Storage) │
    └────┬─────┘
         │
         │ File I/O
         │
         ▼
    ┌──────────┐
    │ Disk     │
    └──────────┘

Actions Thread uses:
┌─────────────────────────────────────────┐
│          Crypto Modules                 │
├─────────────────────────────────────────┤
│ • seed_encryption (Argon2id/ChaCha20)   │
│ • bip39 (mnemonic)                      │
│ • bip32 (key derivation)                │
│ • sui/signer (Ed25519 signing)          │
│ • sui/rpc (network queries)             │
│ • sui/transaction (TODO)                │
└─────────────────────────────────────────┘

Thread Safety:
- Main thread & Actions thread share:
  * mode (Arc<Mutex<VaultMode>>)
  * item_lists (Arc<Mutex<ItemLists>>)
  * action_active (Arc<AtomicBool>)
- Actions thread has exclusive access to:
  * storage::Manager (not thread-safe)
  * Crypto operations (stateless)
```

---

## Legend

```
┌─────────────────────────────────────────────────────────────────┐
│                           LEGEND                                │
└─────────────────────────────────────────────────────────────────┘

Symbols:
  ├───>  User input / action
  ├────> IPC message between threads
  │<──   Display to user
  │<───  Response from system
  ▼      Flow direction
  ◉      Selected radio button
  ○      Unselected radio button
  →      Menu selection indicator

Status Icons:
  ✅     Implemented and working
  ⏳     Planned / In progress
  ❌     Not started / TODO

Box Types:
  ┌──────────────────────────────────────┐
  │ Standard box                         │
  └──────────────────────────────────────┘

  ┌══════════════════════════════════════┐
  ║ Special note / warning box           ║
  ╚══════════════════════════════════════╝

  ╔══════════════════════════════════════╗
  ║ Important / security note            ║
  ╚══════════════════════════════════════╝

Thread Communication:
  Main Thread ─────VaultOp message──────> UI
  UI ─────ActionOp message─────> Actions Thread

Security Principles:
1. Passwords never stored
2. Private keys never persisted
3. All crypto operations in-memory
4. Keys zeroized after use
5. Encrypted storage (PDDB)
```

---

## Future Enhancements

The following features are planned for future implementation:

1. **Transaction Signing** (High Priority)
   - Parse BCS-encoded transactions
   - Display transaction details
   - Sign with Ed25519
   - Submit to network

2. **QR Code Support**
   - Scan transaction QR codes
   - Display signature QR codes
   - Display address QR codes

3. **Multi-Account Management**
   - Switch between accounts
   - Label accounts
   - Account balance tracking

4. **Advanced Features**
   - Multi-signature support
   - Hardware security module (HSM)
   - Transaction history
   - NFT display
   - Staking interface

5. **UX Improvements**
   - Better error messages
   - Progress indicators for network operations
   - Address book
   - Transaction templates

For detailed implementation plans, see:
- `TRANSACTION_SIGNING.md` - Transaction signing guide
- Architecture docs in codebase
