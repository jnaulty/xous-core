# Crypto Wallet - Next Steps

## Current Status

The MVP implementation is complete with the following features:
- ✓ VaultMode::Crypto integration
- ✓ 12-word BIP39 mnemonic generation
- ✓ Encrypted seed storage in PDDB
- ✓ Multi-network address derivation (Bitcoin, Ethereum, Solana, Sui)
- ✓ F4 key switching to crypto mode
- ✓ Basic UX flows (create, view addresses, delete)

## Immediate Priorities (P0)

### 1. Fix Entropy Source
**Location**: `apps/vault/src/actions.rs:521-523`
**Issue**: Currently using `rand_core::OsRng` which may not be available in Xous
**Solution**: Replace with Xous TRNG service
```rust
// Current (broken):
rand_core::OsRng.fill_bytes(&mut entropy);

// Should be:
let trng = self.trng.lock().unwrap();
trng.fill_bytes(&mut entropy)?;
```

### 2. Replace Test Password with Real PDDB Password
**Location**: `apps/vault/src/actions.rs:542, 1127`
**Issue**: Hardcoded `"test_password"` for encryption
**Solution**: Retrieve actual PDDB basis password
```rust
// Need to:
// 1. Get current basis from PDDB
// 2. Prompt user for basis password if not cached
// 3. Use real password for encryption/decryption
```

### 3. Add Argon2 Production Parameters
**Location**: `apps/vault/src/actions.rs:548`
**Issue**: Using `Argon2Params::test()` for speed
**Solution**: Add production-strength parameters
```rust
// Consider adding Argon2Params::production() or similar
// Current test params are too weak for production
```

## Short Term (P1)

### 4. Add Seed Phrase Confirmation
**Location**: `apps/vault/src/actions.rs:534-539`
**Current**: Shows seed once in notification
**Enhancement**: Require user to confirm they wrote it down
- Show seed phrase
- Prompt user to confirm they wrote it down
- Optional: Quiz user on random words

### 5. Implement Seed Import Flow
**Feature**: Allow importing existing seed phrases
**Location**: Add to `menu_addnew()` as alternative to generation
- Prompt: "Generate new" vs "Import existing"
- Use modals.input_bip39() for import
- Validate mnemonic before storage

### 6. Add Network Selection During Creation
**Location**: `apps/vault/src/actions.rs:574`
**Current**: Hardcoded Bitcoin + Ethereum
**Enhancement**: Let user choose networks
- Checkbox modal with all 4 networks
- Store selected networks only
- Default to Bitcoin + Ethereum if none selected

### 7. Improve Address Viewing UX
**Location**: `apps/vault/src/actions.rs:1162-1186`
**Current**: Shows only first address (m/44'/...'/0'/0/0)
**Enhancements**:
- Show multiple addresses (first 5-10 per network)
- Add pagination or scrolling
- Allow custom derivation path entry
- Add QR code display for addresses

## Medium Term (P2)

### 8. Add Account Management
**Feature**: Support multiple accounts per seed
**Location**: New menu option in crypto mode
- List accounts (default account 0)
- Add new account (increments account index)
- Set default account
- Show balance if possible (future)

### 9. Implement Seed Phrase Backup Verification
**Feature**: Verify backup after creation
**Location**: After seed display in `menu_addnew()`
- Randomly prompt for 3 words from the mnemonic
- Verify user entered them correctly
- Don't save seed until verified

### 10. Add Change/Address Index Selection
**Feature**: Allow viewing addresses beyond index 0
**Location**: Extend address viewing in `menu_edit()`
- Add controls for change (0 = receive, 1 = change)
- Add controls for address index (0, 1, 2, ...)
- Show full derivation path for each

### 11. Add Seed Metadata Editing
**Feature**: Edit wallet name and notes
**Location**: New menu option or extend `menu_edit()`
- Rename wallet
- Add/edit notes
- Change default networks
- View creation time, last access

### 12. Add Export/Backup Options
**Feature**: Export seed phrase (with warnings)
**Location**: New menu option in crypto mode
- Require password confirmation
- Show seed phrase again
- Warn about security implications
- Log export event with timestamp

## Long Term (P3)

### 13. Transaction Signing
**Feature**: Sign transactions for supported networks
**Requirements**:
- Parse unsigned transaction data
- Display transaction details for approval
- Sign with derived private key
- Return signature

### 14. Message Signing
**Feature**: Sign messages for authentication
**Use cases**:
- Sign messages for dApp authentication
- Prove ownership of address
- Sign typed data (EIP-712 for Ethereum)

### 15. Hardware Security Module Integration
**Feature**: Store seeds in secure element if available
**Location**: Extend `seed_encryption.rs`
- Detect if HSM available
- Use HSM for key derivation
- Keep seed encrypted at rest

### 16. BIP39 Passphrase Support
**Feature**: Support optional BIP39 passphrase (25th word)
**Location**: Extend seed creation and derivation
- Prompt for optional passphrase during creation
- Store passphrase hash separately
- Use passphrase in seed derivation

### 17. Multi-Signature Wallet Support
**Feature**: Support multi-sig wallets
**Complexity**: High
- Extended public key export
- Co-signer coordination
- Partial signature creation

### 18. Watch-Only Wallet Support
**Feature**: Import extended public keys
**Use case**: Monitor addresses without signing capability
- Import xpub/ypub/zpub
- Derive addresses
- No private key operations

## Testing & Quality

### 19. Comprehensive Test Coverage
**Files to test**:
- `src/crypto/bip32.rs` - Key derivation
- `src/crypto/addresses.rs` - Address generation
- `src/crypto/seed_encryption.rs` - Encryption/decryption
- `src/actions.rs` - Integration tests

**Test vectors needed**:
- BIP39 test vectors (already in `test_vectors.rs`)
- BIP32 test vectors
- Network-specific address derivation vectors

### 20. Security Audit Items
**Areas requiring review**:
- Entropy generation quality
- Encryption parameter choices
- Key derivation correctness
- Memory wiping after sensitive ops
- Side-channel resistance

## Documentation

### 21. User Guide
**Content needed**:
- How to create a wallet
- How to back up seed phrase
- How to view addresses
- Security best practices
- Recovery procedures

### 22. Developer Documentation
**Content needed**:
- Architecture overview
- Encryption scheme details
- Storage format specification
- API documentation
- Integration guide

## Workspace Issues (Blocking)

### 23. Fix Dependency Issues
**Blocking build**:
- `blitstr2` missing in ux-api
- `gam`/`trng` missing in modals
- `TOTAL_CHECKSUMS` missing in keystore-api

**Solution**: These are workspace-level issues that need to be resolved before the crypto wallet can be built and tested on device.

## Feature Flags & Configuration

### 24. Add Granular Feature Flags
**Current**: Single `crypto-wallet` feature
**Proposed**:
- `crypto-wallet-bitcoin`
- `crypto-wallet-ethereum`
- `crypto-wallet-solana`
- `crypto-wallet-sui`
- `crypto-wallet-signing` (for transaction signing)

This allows users to enable only the networks they need, reducing binary size and attack surface.

## Priority Matrix

| Priority | Item | Complexity | Impact | Blocking |
|----------|------|------------|--------|----------|
| P0 | Fix entropy source | Low | High | Yes |
| P0 | Real PDDB password | Medium | High | Yes |
| P0 | Production Argon2 | Low | High | No |
| P1 | Seed confirmation | Low | Medium | No |
| P1 | Seed import | Medium | High | No |
| P1 | Network selection | Low | Medium | No |
| P1 | Better address UX | Medium | High | No |
| P2 | Account management | Medium | Medium | No |
| P2 | Backup verification | Medium | High | No |
| P3 | Transaction signing | High | High | No |
| P3 | Hardware security | High | Medium | Hardware |

## Implementation Order

1. **Fix blocking issues** (P0 items)
2. **Complete basic UX** (P1 items)
3. **Add advanced features** (P2 items)
4. **Future enhancements** (P3 items)
5. **Comprehensive testing** throughout
6. **Security audit** before production release
