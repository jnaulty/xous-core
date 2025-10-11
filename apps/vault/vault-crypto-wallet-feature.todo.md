# Vault Crypto Wallet Feature - Implementation Tracker

**Feature**: BIP39/BIP32 HD Wallet with Bitcoin, Ethereum, Solana, Sui support
**Started**: 2025-10-10
**Status**: IN PROGRESS

## Phase 1: Foundation & Dependencies (Est: 2h) ✅ COMPLETE
- [x] 1.1 Add dependencies to Cargo.toml
  - [x] BIP39/BIP32 crates
  - [x] Cryptography crates (secp256k1, ed25519-dalek, sha3, blake2, ripemd)
  - [x] Encoding crates (bs58, bech32)
  - [x] Encryption crates (chacha20poly1305, argon2)
  - [x] QR code support
  - [x] Feature flag
- [x] 1.2 Create crypto module structure
  - [x] src/crypto/mod.rs
  - [x] src/crypto/error.rs
  - [x] src/crypto/bip32.rs
  - [x] src/crypto/addresses.rs
  - [x] src/crypto/seed_encryption.rs
  - [x] src/crypto/test_vectors.rs

## Phase 2: Core Cryptography (Est: 4h) ✅ COMPLETE
- [x] 2.1 Implement BIP32 derivation (crypto/bip32.rs)
  - [x] ExtendedKey struct
  - [x] Master key derivation
  - [x] Child key derivation (secp256k1 and Ed25519)
  - [x] Path parsing (DerivationPath)
  - [x] Key fingerprinting
  - [x] SLIP-0010 Ed25519 (hardened only)
  - [x] Basic structure for unit tests
- [x] 2.2 Implement address generation (crypto/addresses.rs)
  - [x] Network enum
  - [x] Bitcoin bech32 SegWit addresses
  - [x] Ethereum EIP-55 checksum addresses
  - [x] Solana base58 addresses
  - [x] Sui Blake2b addresses
  - [x] AddressGenerator with generate() method
- [x] 2.3 Implement seed encryption (crypto/seed_encryption.rs)
  - [x] Argon2id key derivation with configurable params
  - [x] ChaCha20-Poly1305 AEAD encryption
  - [x] Secure memory handling (Zeroize)
  - [x] Serialization support (to_bytes/from_bytes)
  - [x] Password verification helper

## Phase 3: Storage Layer (Est: 3h) ✅ COMPLETE
- [x] 3.1 Add storage records (src/storage.rs)
  - [x] CryptoSeedRecord struct with all fields
  - [x] ContentKind::CryptoSeed variant
  - [x] StorageContent trait implementation
  - [x] Serialization/deserialization (key:value\n format)
  - [x] Constants (VAULT_CRYPTOSEED_DICT, etc.)
  - [x] CryptoSeedSerializationError enum
  - [x] TryFrom/From implementations
- [ ] 3.2 Storage unit tests (deferred to Phase 8)
  - [ ] CryptoSeedRecord serialization tests
  - [ ] Encryption integration tests

## Phase 4: Data Model Extensions (Est: 2h) ✅ COMPLETE
- [x] 4.1 Extend VaultMode (src/main.rs)
  - [x] Add Crypto variant (feature-gated)
- [x] 4.2 Extend ItemLists (src/itemcache.rs)
  - [x] Add crypto FilteredListView field
  - [x] Update li() and li_mut() methods
  - [x] Update set_items_per_screen, mark_all_dirty, clear_all
- [ ] 4.3 Add helper functions (src/actions.rs)
  - [ ] make_crypto_seed_item_from_record (deferred to Phase 5)

## Phase 5: Action Handlers (Est: 6h)
- [ ] 5.1 Seed generation flow (src/actions.rs)
  - [ ] ActionOp variants
  - [ ] menu_addnew_crypto_seed
  - [ ] crypto_seed_mode_choice
  - [ ] choose_word_count
  - [ ] display_mnemonic_for_backup
  - [ ] verify_mnemonic
  - [ ] import_mnemonic
  - [ ] get_optional_passphrase
  - [ ] choose_networks
  - [ ] get_wallet_name
- [ ] 5.2 Address derivation (src/actions.rs)
  - [ ] derive_and_store_address
  - [ ] view_crypto_addresses
  - [ ] display_address_list
- [ ] 5.3 QR code generation (src/actions.rs)
  - [ ] show_qr_code
- [ ] 5.4 Database retrieval (src/actions.rs)
  - [ ] Extend retrieve_db for Crypto mode

## Phase 6: UI/UX (Est: 5h)
- [ ] 6.1 Update main loop (src/main.rs)
  - [ ] F4 key handler
  - [ ] Message handlers
- [ ] 6.2 Update submenu (src/submenu.rs)
  - [ ] Crypto mode menu items
- [ ] 6.3 Extend VaultUx (src/ux/framework.rs)
  - [ ] Render crypto seed list
  - [ ] Render address list
  - [ ] Handle navigation

## Phase 7: Translations (Est: 1h)
- [ ] 7.1 Add i18n strings (locales/i18n.json)
  - [ ] All crypto UI strings (20+ entries)

## Phase 8: Testing (Est: 4h)
- [ ] 8.1 Unit tests
  - [ ] BIP32 test vectors
  - [ ] Address generation tests (all 4 networks)
  - [ ] Encryption tests
- [ ] 8.2 Integration tests
  - [ ] End-to-end seed creation
  - [ ] Multi-network address derivation
  - [ ] Cross-wallet compatibility
- [ ] 8.3 Manual testing
  - [ ] Generate 12/24 word seeds
  - [ ] Import existing seed
  - [ ] Verify all 4 networks
  - [ ] QR codes
  - [ ] Basis lock/unlock persistence

## Phase 9: Documentation (Est: 2h)
- [ ] 9.1 Update existing docs
  - [ ] architecture.md
  - [ ] api_reference.md
  - [ ] implementation.md
  - [ ] modification_guide.md
- [ ] 9.2 Create user guide
  - [ ] USER_GUIDE_CRYPTO.md

## Phase 10: Polish & Security Review (Est: 2h)
- [ ] 10.1 Security audit
  - [ ] No seed logging
  - [ ] Memory zeroing
  - [ ] Constant-time comparisons
  - [ ] Error message safety
- [ ] 10.2 Performance testing
  - [ ] Key derivation benchmarks
  - [ ] 100+ addresses test
  - [ ] UI responsiveness
- [ ] 10.3 Code cleanup
  - [ ] Remove debug code
  - [ ] Add comments
  - [ ] Format code
  - [ ] Update CHANGELOG

## Risks & Blockers
- [ ] Verify crates compile for Xous target
- [ ] Test PDDB basis password API compatibility
- [ ] Verify SLIP-0010 Ed25519 derivation
- [ ] Monitor binary size impact

## Success Criteria
- [ ] All 4 networks generate correct addresses
- [ ] Encrypted seeds survive basis lock/unlock
- [ ] QR codes scan on mobile wallets
- [ ] No private keys in logs
- [ ] 100% test coverage on crypto functions
- [ ] Binary size increase <500KB
- [ ] Address derivation <100ms

---
**Total Estimated Time**: 31 hours
**Actual Time**: TBD
