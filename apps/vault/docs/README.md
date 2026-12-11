# Vault App Documentation

This directory contains comprehensive documentation for the Vault application in Xous Core.

## Documentation Index

1. **[Architecture Overview](architecture.md)** - High-level system design, threading model, and component interactions
2. **[API Reference](api_reference.md)** - Detailed API documentation for public interfaces
3. **[Implementation Details](implementation.md)** - Data flow, storage formats, and internal mechanics
4. **[Modification Guide](modification_guide.md)** - Guide for developers making changes or additions to the app
5. **[Security Model](security-model.md)** - Crypto wallet threat model, best practices for users, provisioners and developers, and the STPA safety evaluation

## Quick Start

The Vault app is a multi-threaded credential management system supporting:
- **FIDO2/U2F** authentication tokens
- **TOTP/HOTP** time-based one-time passwords
- **Password** management with password generation

### Key Files

- `src/main.rs` - Main thread and event loop
- `src/actions.rs` - ActionManager for blocking database operations
- `src/ux/framework.rs` - VaultUx for responsive UI rendering
- `src/storage.rs` - PDDB storage interface
- `src/ctap/` - FIDO2/U2F (CTAP) implementation based on Google's OpenSK
- `src/totp.rs` - TOTP/HOTP generation
- `src/vault_api.rs` - Shared types between lib and main

### Thread Architecture

```
┌─────────────────┐
│   Main Thread   │ ← Responsive UI, receives keyboard/redraw events
│    (VaultUx)    │
└────────┬────────┘
         │
    ┌────┴────┬──────────┬────────────┐
    │         │          │            │
┌───▼────┐ ┌─▼──────┐ ┌─▼─────┐  ┌───▼────────┐
│Actions │ │  FIDO  │ │ TOTP  │  │  Icontray  │
│Manager │ │  USB   │ │Pumper │  │   Server   │
└────────┘ └────────┘ └───────┘  └────────────┘
    │          │
    └──────────┴───► PDDB (Plausibly Deniable Database)
```

## Building

See the main repository [CLAUDE.md](../../../CLAUDE.md) for build instructions.

```bash
cargo xtask app-image vault
```

## Testing

The vault app includes a testing mode that can populate test data:

```bash
cargo xtask app-image vault --feature vault-testing
```

## OpenSK Integration

The CTAP implementation is based on Google's OpenSK project (commit `0db393bd1e9c3901f772b3c2107dbbeb71ff2dc5`, dated Jan 4 2023). The initial merge was completed on Jan 27 2023. Any upstream patches must be manually applied.

## External Dependencies

### Custom Libraries (in `libraries/`)

- **backup** - Backup/restore functionality
- **cbor** - CBOR serialization for CTAP
- **crypto** (ctap-crypto) - Cryptographic primitives for CTAP
- **persistent_store** - Key-value storage abstraction for CTAP

### Key External Crates

- `pddb` - Plausibly Deniable Database
- `modals` - Dialog UI system
- `gam` - Graphics Application Manager
- `passwords` - Password generation (uses ChaCha12 CSPRNG)
- `base32` - TOTP secret encoding
- `sha1`, `hmac`, `sha2` - TOTP/HOTP algorithms
