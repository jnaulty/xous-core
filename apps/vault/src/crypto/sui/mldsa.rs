//! Sui ML-DSA-65 (FIPS 204) accounts: derivation, address and signing.
//!
//! The format follows Sui (MystenLabs/sui `sui-keys` key_derive.rs,
//! fastcrypto-pq slip10.rs, sui-sdk-types 0.5 / ts-sdks mldsa65):
//!
//! - path `m/94'/784'/{account}'/0'/{index}'`, every level hardened;
//! - SLIP-0010 from the BIP39 seed with the master HMAC key "ML-DSA-65 seed" (satoshilabs/slips#1968); the
//!   32-byte node secret is the FIPS 204 keygen seed xi;
//! - address = Blake2b-256(0x07 || public key);
//! - pure ML-DSA-65, empty context, over the same 32-byte intent digest Ed25519 signs; hedged with 32 random
//!   bytes from the caller;
//! - serialized signature = 0x07 || signature (3309) || public key (1952).
//!
//! `fips204` keeps its working data on the stack (about 260 KiB to sign), more
//! than a Xous thread has by default, so keygen and signing run on a thread
//! with `STACK_BYTES` of stack.

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::crypto::error::{CryptoError, Result};

/// Sui signature scheme flag for ML-DSA-65.
pub const FLAG: u8 = 0x07;
pub const PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
pub const SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
/// flag || signature || public key.
pub const SERIALIZED_LEN: usize = 1 + SIGNATURE_LEN + PUBLIC_KEY_LEN;
/// SLIP-0010 purpose for ML-DSA-65 (reserved in `bip32::PQ_RESERVED_PURPOSE`).
pub const PURPOSE: u32 = 94;
pub const COIN_TYPE: u32 = 784;
/// Stack for the thread that runs keygen and signing. On the device (RV32,
/// vault at opt-level "z") signing needs 258 KiB: frames of 127 (signing
/// closure), 89 (keygen) and 42 KiB (`expand_a`); deriving an address needs
/// 197. These depend on inlining, so check them again after changing the
/// optimization level. Pages take RAM only once touched. Host builds (the hosted
/// emulator, tests) use more: x86-64 release frames overflow 256 KiB when
/// signing, and unoptimized builds need several times that.
pub const STACK_BYTES: usize = if cfg!(target_os = "xous") { 512 * 1024 } else { 4 * 1024 * 1024 };

const MASTER_KEY: &[u8] = b"ML-DSA-65 seed";
const HARDENED: u32 = 0x8000_0000;

/// Intent prefixes (scope, version, app id): TransactionData, PersonalMessage.
const INTENT_TX: [u8; 3] = [0, 0, 0];
const INTENT_PERSONAL: [u8; 3] = [3, 0, 0];

/// `m/94'/784'/{account}'/0'/{index}'`
pub fn path(account: u32, index: u32) -> String {
    format!("m/{}'/{}'/{}'/0'/{}'", PURPOSE, COIN_TYPE, account, index)
}

/// A 32-byte secret kept on the heap, so moving it (into the signing
/// thread's closure, out of a function) copies only the pointer, never the
/// bytes. It is wiped when dropped.
pub type BoxedSeed = Box<Zeroizing<[u8; 32]>>;

/// A zeroed `BoxedSeed` to copy a secret into.
fn boxed_seed() -> BoxedSeed { Box::new(Zeroizing::new([0u8; 32])) }

/// HMAC-SHA512 of `parts` under `key`, written straight into `out` (no
/// unwiped copy of the result). The HMAC and SHA-512 states themselves are
/// not wiped: `hmac`/`sha2` 0.10 have no zeroize support.
fn hmac_sha512_into(key: &[u8], parts: &[&[u8]], out: &mut [u8; 64]) -> Result<()> {
    use hmac::digest::FixedOutput;
    use hmac::digest::generic_array::GenericArray;
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key)
        .map_err(|_| CryptoError::DerivationFailed("hmac key".into()))?;
    for p in parts {
        m.update(p);
    }
    m.finalize_into(GenericArray::from_mut_slice(&mut out[..]));
    Ok(())
}

/// SLIP-0010 hardened derivation with the "ML-DSA-65 seed" master key.
/// Returns the FIPS 204 keygen seed for `m/94'/784'/{account}'/0'/{index}'`.
/// Each chain node is written in place into a wiped-on-drop buffer (never
/// returned or assigned by value, which would leave unwiped copies).
pub fn derive_seed(bip39_seed: &[u8], account: u32, index: u32) -> Result<BoxedSeed> {
    if account >= HARDENED || index >= HARDENED {
        return Err(CryptoError::InvalidPath("index out of range".into()));
    }
    let mut node = Zeroizing::new([0u8; 64]);
    let mut next = Zeroizing::new([0u8; 64]);
    hmac_sha512_into(MASTER_KEY, &[bip39_seed], &mut node)?;
    for i in [PURPOSE, COIN_TYPE, account, 0, index] {
        let (k, c) = node.split_at(32);
        hmac_sha512_into(c, &[&[0u8], k, &(i | HARDENED).to_be_bytes()], &mut next)?;
        node.copy_from_slice(&next[..]);
    }
    let mut seed = boxed_seed();
    seed.copy_from_slice(&node[..32]);
    Ok(seed)
}

/// Run `f` on a thread with a stack big enough for `fips204`.
fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    std::thread::Builder::new()
        .name("mldsa".into())
        .stack_size(STACK_BYTES)
        .spawn(f)
        .map_err(|_| CryptoError::Other("could not start the ML-DSA thread".into()))?
        .join()
        .map_err(|_| CryptoError::Other("ML-DSA thread failed".into()))
}

/// Sui address of an ML-DSA-65 public key: Blake2b-256(0x07 || pk).
pub fn address_of(public_key: &[u8]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    h.update([FLAG]);
    h.update(public_key);
    h.finalize().into()
}

/// Blake2b-256(intent || bcs(TransactionData)): what a Sui transaction signs.
pub fn tx_digest(tx_bcs: &[u8]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    h.update(INTENT_TX);
    h.update(tx_bcs);
    h.finalize().into()
}

/// Blake2b-256(intent || bcs(vector<u8> message)): what a personal message signs.
pub fn personal_message_digest(message: &[u8]) -> [u8; 32] {
    let mut len = Vec::new();
    let mut n = message.len();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            len.push(b);
            break;
        }
        len.push(b | 0x80);
    }
    let mut h = Blake2b::<U32>::new();
    h.update(INTENT_PERSONAL);
    h.update(&len);
    h.update(message);
    h.finalize().into()
}

/// One ML-DSA-65 account key. Holds only the 32-byte seed (the expanded
/// private key is rebuilt on the signing thread and dropped there, which
/// wipes it: fips204's `PrivateKey` is `ZeroizeOnDrop`).
///
/// Every copy of the seed is a `BoxedSeed` (heap, wiped on drop); only
/// pointers move. Not wiped: copies the compiler may leave when fips204
/// returns the key pair by value, the HMAC/SHA-512 states in `derive_seed`,
/// and the signing thread's stack (fips204 wipes its own working data, FIPS
/// 204 §3.6.3, but not every spilled register or `sha3` frame).
pub struct SuiMlDsa65Signer {
    seed: BoxedSeed,
    public_key: Box<[u8; PUBLIC_KEY_LEN]>,
    address: [u8; 32],
}

impl SuiMlDsa65Signer {
    /// From the FIPS 204 keygen seed (see `derive_seed`). The argument is
    /// copied to the heap and wiped when it drops here.
    /// (Used by the vector tests; the vault derives from the BIP39 seed.)
    #[allow(dead_code)]
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Result<Self> {
        let mut boxed = boxed_seed();
        boxed.copy_from_slice(&seed[..]);
        Self::from_boxed_seed(boxed)
    }

    /// The account at `m/94'/784'/{account}'/0'/{index}'` of a BIP39 seed.
    pub fn derive(bip39_seed: &[u8], account: u32, index: u32) -> Result<Self> {
        Self::from_boxed_seed(derive_seed(bip39_seed, account, index)?)
    }

    fn from_boxed_seed(seed: BoxedSeed) -> Result<Self> {
        // The thread needs 'static data: give it its own heap copy.
        let mut s = boxed_seed();
        s.copy_from_slice(&seed[..]);
        let pk = on_big_stack(move || {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&s);
            drop(sk); // ZeroizeOnDrop: the expanded private key is wiped here
            drop(s);
            Box::new(pk.into_bytes())
        })?;
        let address = address_of(&pk[..]);
        Ok(Self { seed, public_key: pk, address })
    }

    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] { &self.public_key }

    pub fn address(&self) -> [u8; 32] { self.address }

    /// "0x" + 64 hex digits, as Sui prints addresses.
    pub fn address_string(&self) -> String { format!("0x{}", hex::encode(self.address)) }

    /// Sign a 32-byte intent digest; `rnd` is the FIPS 204 hedging randomness
    /// (fresh TRNG bytes; all zeros gives the deterministic variant).
    /// Returns the serialized signature flag || sig || pk.
    pub fn sign_digest(&self, digest: &[u8; 32], rnd: Zeroizing<[u8; 32]>) -> Result<Vec<u8>> {
        // Heap copies: only the pointers move into the closure.
        let mut seed = boxed_seed();
        seed.copy_from_slice(&self.seed[..]);
        let mut r = boxed_seed();
        r.copy_from_slice(&rnd[..]);
        drop(rnd);
        let d = *digest;
        let sig = on_big_stack(move || -> core::result::Result<Box<[u8; SIGNATURE_LEN]>, &'static str> {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            drop(seed);
            let sig = sk.try_sign_with_seed(&r, &d, &[]);
            drop(sk); // ZeroizeOnDrop: the expanded private key is wiped here
            drop(r);
            let sig = sig?;
            // Check before it leaves the device (a fault would otherwise go
            // unnoticed until the network rejects it).
            if !pk.verify(&d, &sig, &[]) {
                return Err("self-check failed");
            }
            Ok(Box::new(sig))
        })?
        .map_err(|e| CryptoError::SigningError(e.into()))?;
        let mut out = Vec::with_capacity(SERIALIZED_LEN);
        out.push(FLAG);
        out.extend_from_slice(&sig[..]);
        out.extend_from_slice(&self.public_key[..]);
        Ok(out)
    }

    /// Sign TransactionData BCS. Returns (serialized signature, digest).
    pub fn sign_transaction(&self, tx_bcs: &[u8], rnd: Zeroizing<[u8; 32]>) -> Result<(Vec<u8>, [u8; 32])> {
        let digest = tx_digest(tx_bcs);
        Ok((self.sign_digest(&digest, rnd)?, digest))
    }

    /// Sign a Sui personal message. Returns the serialized signature.
    pub fn sign_personal_message(&self, message: &[u8], rnd: Zeroizing<[u8; 32]>) -> Result<Vec<u8>> {
        self.sign_digest(&personal_message_digest(message), rnd)
    }
}

/// Verify a serialized ML-DSA-65 Sui signature over a 32-byte digest.
pub fn verify_serialized(serialized: &[u8], digest: &[u8; 32]) -> Result<bool> {
    if serialized.len() != SERIALIZED_LEN || serialized[0] != FLAG {
        return Ok(false);
    }
    let mut sig = Box::new([0u8; SIGNATURE_LEN]);
    sig.copy_from_slice(&serialized[1..1 + SIGNATURE_LEN]);
    let mut pk = Box::new([0u8; PUBLIC_KEY_LEN]);
    pk.copy_from_slice(&serialized[1 + SIGNATURE_LEN..]);
    let d = *digest;
    on_big_stack(move || match ml_dsa_65::PublicKey::try_from_bytes(*pk) {
        Ok(pk) => pk.verify(&d, &sig, &[]),
        Err(_) => false,
    })
}
