//! Standalone host harness for the vault crypto modules.
//!
//! This crate runs the vault crypto code on the host (not Xous) for fast local /
//! CI testing. It does NOT duplicate the source: the `crypto` module below is the
//! REAL `../src/crypto/mod.rs`, pulled in with `#[path]`. Its child modules
//! (`error`, `bip32`, `sui::signer`, ...) resolve relative to that file, so every
//! test here exercises exactly the code that ships in the vault app — no drift.
//!
//! The real source uses `use crate::crypto::...`, which is why the include is
//! named `crypto` and lives at the crate root.

#[path = "../../src/crypto/mod.rs"]
pub mod crypto;
