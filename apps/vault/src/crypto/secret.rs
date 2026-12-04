//! What a wallet record's encrypted blob holds: the BIP39 recovery phrase and,
//! optionally, a BIP39 passphrase (the "25th word").
//!
//! Plaintext layout (inside `SeedEncryption`, never stored in the clear):
//! the phrase, then, only if a passphrase is set, `\n` and the passphrase.
//! Phrase words never contain a newline and passphrases are refused if they
//! do, so records written before passphrase support (phrase only) read back
//! unchanged with an empty passphrase.
//!
//! The passphrase is limited to printable ASCII. BIP39 hashes the NFKD form of
//! the passphrase; for ASCII that is the text itself, so
//! `to_seed_normalized` is exact without a Unicode normaliser on the device.

use bip39::Mnemonic;
use zeroize::Zeroizing;

/// Longest passphrase accepted (bytes).
pub const PASSPHRASE_MAX: usize = 100;

pub struct WalletSecret {
    pub mnemonic: Mnemonic,
    pub passphrase: Zeroizing<String>,
}

/// Why a passphrase is refused, as a message for the screen; None = valid.
pub fn passphrase_problem(p: &str) -> Option<&'static str> {
    if p.len() > PASSPHRASE_MAX {
        Some("Passphrase is too long (100 characters at most).")
    } else if !p.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        Some("Passphrase must use plain keyboard characters (A-Z, a-z, 0-9, punctuation, space).")
    } else {
        None
    }
}

impl WalletSecret {
    pub fn new(mnemonic: Mnemonic, passphrase: &str) -> Result<Self, &'static str> {
        if let Some(e) = passphrase_problem(passphrase) {
            return Err(e);
        }
        Ok(WalletSecret { mnemonic, passphrase: Zeroizing::new(passphrase.to_string()) })
    }

    /// The plaintext to encrypt.
    pub fn encode(&self) -> Zeroizing<String> {
        if self.passphrase.is_empty() {
            Zeroizing::new(self.mnemonic.to_string())
        } else {
            Zeroizing::new(format!("{}\n{}", self.mnemonic, self.passphrase.as_str()))
        }
    }

    /// Parse decrypted plaintext (either layout).
    pub fn decode(plain: &str) -> Result<Self, &'static str> {
        let (phrase, pass) = match plain.split_once('\n') {
            Some((m, p)) => (m, p),
            None => (plain, ""),
        };
        let mnemonic = Mnemonic::parse_normalized(phrase.trim()).map_err(|_| "Invalid mnemonic")?;
        WalletSecret::new(mnemonic, pass)
    }

    pub fn has_passphrase(&self) -> bool {
        !self.passphrase.is_empty()
    }

    /// The 64-byte BIP39 seed (phrase + passphrase), wiped on drop.
    pub fn seed(&self) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(self.mnemonic.to_seed_normalized(self.passphrase.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP39 reference vectors (trezor/python-mnemonic vectors.json, passphrase "TREZOR").
    const V1: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const V1_SEED: &str = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";

    #[test]
    fn trezor_vector_with_passphrase() {
        let s = WalletSecret::new(Mnemonic::parse_normalized(V1).unwrap(), "TREZOR").unwrap();
        assert_eq!(hex::encode(&s.seed()[..]), V1_SEED);
    }

    #[test]
    fn round_trip_and_legacy_layout() {
        let m = Mnemonic::parse_normalized(V1).unwrap();
        // Legacy records: phrase only -> empty passphrase, same seed as before.
        let legacy = WalletSecret::decode(V1).unwrap();
        assert!(!legacy.has_passphrase());
        assert_eq!(legacy.seed()[..], m.to_seed_normalized("")[..]);
        assert_eq!(legacy.encode().as_str(), V1);
        // With a passphrase (spaces and punctuation allowed).
        let s = WalletSecret::new(m.clone(), "correct horse, battery!").unwrap();
        let back = WalletSecret::decode(&s.encode()).unwrap();
        assert_eq!(back.passphrase.as_str(), "correct horse, battery!");
        assert_eq!(back.seed()[..], s.seed()[..]);
        assert_ne!(back.seed()[..], legacy.seed()[..]);
    }

    #[test]
    fn passphrase_rules() {
        let m = Mnemonic::parse_normalized(V1).unwrap();
        assert!(WalletSecret::new(m.clone(), "line\nbreak").is_err());
        assert!(WalletSecret::new(m.clone(), "caf\u{e9}").is_err(), "non-ASCII refused");
        assert!(WalletSecret::new(m.clone(), &"x".repeat(PASSPHRASE_MAX + 1)).is_err());
        assert!(WalletSecret::new(m, &"x".repeat(PASSPHRASE_MAX)).is_ok());
        assert!(WalletSecret::decode("not a phrase\npass").is_err());
    }
}
