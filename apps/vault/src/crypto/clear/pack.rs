//! Signed display packs (spec §2, owner decisions D2, D3, D10).
//!
//! A pack is a signed header plus entries, each proven against the header's
//! Merkle root. Entries only change how requests are DISPLAYED: they name
//! contracts and describe their arguments. They never sign anything and can
//! never override a built-in decoder.
//!
//! Wire format (BCS, Blake2b-256, Ed25519):
//! - signed message = Blake2b-256(b"vault-pack-header-v1" || bcs(header))
//! - leaf = Blake2b-256(0x00 || bcs(entry)), node = Blake2b-256(0x01 || l || r), positional, an odd last node
//!   is promoted unchanged
//! - binding id = first 16 bytes of Blake2b-256(b"vault-binding-v1" || bcs(binding))
//!
//! Enum variant order is part of the format (BCS encodes the index): only
//! ever append variants.
//!
//! Trust (D2): a header must carry a valid signature from a signer the device
//! trusts: a firmware-pinned signer (the attested pack service; none pinned
//! yet) or one the user added on the device.
//!
//! Age (D3): entries are valid for 60 days. Up to 180 days after issue they
//! are still used but every review is headed "OLD PACK" and needs a typed
//! confirmation; after that they are ignored. Unknown clock = old.

use std::collections::BTreeMap;
use std::convert::TryInto;

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use serde::{Deserialize, Serialize};

type Blake2b256 = Blake2b<U32>;

pub const MAGIC: [u8; 4] = *b"VCSP";
pub const FORMAT: u8 = 1;
const HEADER_DOMAIN: &[u8] = b"vault-pack-header-v1";
const BINDING_DOMAIN: &[u8] = b"vault-binding-v1";

/// D3: an entry is "old" this long after it stops being fresh, then ignored.
pub const OLD_GRACE_SECS: u64 = 120 * 86_400;
/// Default freshness the pipeline uses (D3), for reference.
pub const VALID_SECS: u64 = 60 * 86_400;
/// A header issued further in the future than this is refused.
pub const CLOCK_SKEW_SECS: u64 = 2 * 86_400;

/// Size limits (spec §2.5).
pub const MAX_ENTRY_BYTES: usize = 4096;
pub const MAX_ENTRIES: usize = 4000;
/// All stored entries together (BCS bytes of `StoredEntry`), spec §2.5.
pub const MAX_TOTAL_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_STRING: usize = 64;
pub const MAX_PARAMS: usize = 32;
pub const MAX_TYPE_DEPTH: usize = 4;

// Entry flags.
pub const FLAG_UPGRADEABLE: u32 = 1;
pub const FLAG_PROXY: u32 = 2;
/// Package version with a newer one available (D10).
pub const FLAG_DEPRECATED: u32 = 4;
pub const FLAG_HIGH_RISK: u32 = 8;
const KNOWN_FLAGS: u32 = 15;

pub type BindingId = [u8; 16];

// ---------------------------------------------------------------------------
// Format

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackHeader {
    pub magic: [u8; 4],
    pub format: u8,
    /// Pack series, chosen by the signer (e.g. 1 = "Dendritic official").
    pub series: u32,
    /// Strictly increasing per (signer, series); equal = same pack again.
    pub seq: u64,
    /// Entries this signer installed for this series with seq below this are dropped.
    pub min_valid_seq: u64,
    pub issued_at: u64,
    /// Entries are fresh until min(this, entry.expires_at).
    pub expires_at: u64,
    pub entry_count: u32,
    pub merkle_root: [u8; 32],
    /// Binding ids to delete on install.
    pub revoked: Vec<BindingId>,
    /// Shown on the install screen.
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub key: [u8; 32],
    /// 64 bytes (serde has no [u8; 64]).
    pub sig: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHeader {
    pub header: PackHeader,
    pub sigs: Vec<Signature>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Binding {
    EvmCall {
        chain_id: u64,
        address: [u8; 20],
        selector: [u8; 4],
    },
    Evm712 {
        chain_id: u64,
        verifying_contract: [u8; 20],
        type_hash: [u8; 32],
    },
    SuiCall {
        package: [u8; 32],
        module: String,
        function: String,
    },
    EvmToken {
        chain_id: u64,
        address: [u8; 20],
    },
    /// Canonical "0x<64 hex>::module::Name".
    SuiCoin {
        coin_type: String,
    },
    /// A named Sui package (any version) or object.
    SuiName {
        address: [u8; 32],
    },
    EvmName {
        chain_id: u64,
        address: [u8; 20],
    },
    /// Hashi's deposit keys for one Bitcoin network (`btc::hashi::network_code`:
    /// 0 mainnet, 1 Signet = Hashi testnet, 2 regtest). Appended variant.
    HashiDeposit {
        btc_network: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefKind {
    Imm,
    Mut,
    Value,
    /// By value, and handed back unchanged as the call's return value of the
    /// same type (Fluid `operate` takes the position key and returns it).
    /// Not counted as leaving; a PTB that does not get it back aborts
    /// (`destroy_some`) or must consume the return, which is analysed.
    Returned,
}

/// One enum for both chains; the device rejects variants a binding cannot use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParamType {
    // EVM ABI (decoded by `abi`; reserved, not accepted yet)
    Uint(u16),
    Int(u16),
    Address,
    Bool,
    Bytes(u8),
    DynBytes,
    String,
    Array(Box<ParamType>),
    FixedArray(Box<ParamType>, u16),
    Tuple(Vec<ParamType>),
    // Move
    MoveBool,
    MoveU8,
    MoveU16,
    MoveU32,
    MoveU64,
    MoveU128,
    MoveU256,
    MoveAddress,
    MoveVector(Box<ParamType>),
    MoveOption(Box<ParamType>),
    /// 0x1::string::String (UTF-8) or 0x1::ascii::String.
    MoveString,
    /// A struct passed as an object or a value built earlier in the PTB.
    /// `type_tag` may use `$0`, `$1`… for the call's type arguments.
    MoveStruct {
        type_tag: String,
        by: RefKind,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Info,
    /// Value-moving amount: must be shown.
    Amount,
    /// Where value ends up: must be shown, badge if not the user.
    Recipient,
    Spender,
    Deadline,
    MinOut,
    Slippage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Format {
    /// Numbers in decimal, addresses in full, bytes in hex, strings quoted.
    Raw,
    Bool,
    Enum(Vec<(u64, String)>),
    /// Integer in base units: "0.00034 BTC".
    Units {
        decimals: u8,
        symbol: String,
    },
    /// Sui address: "you (account #n)" or the full address.
    Address,
    ObjectId,
    /// Amount of the coin / balance passed in this argument (from coin flow).
    CoinAmount,
    /// Raw segwit witness program as Hashi takes it: 20 bytes = v0 P2WPKH
    /// (bc1q…), 32 bytes = v1 P2TR (bc1p…). network: 0 main, 1 testnet4, 2 signet.
    BtcWitnessProgram {
        network: u8,
    },
    /// 32-byte txid in internal byte order, shown reversed like Bitcoin does.
    BtcTxid,
    /// A value built by a pack `Constructor` earlier in the PTB.
    Tagged,
    /// Unix milliseconds (Sui Clock time).
    DateMs,
    /// Integer amount in base units of a coin type (`$n` = the call's type
    /// arguments): "12.5 USDC". Decimals and symbol come from the built-in
    /// token list or a pack Token entry; otherwise shown as raw units.
    CoinUnits {
        type_tag: String,
    },
    /// A value from a pack `Constructor` that carries a signed amount
    /// (Fluid `structs::positive(u64)` / `negative` / `max` / `none`).
    /// `words` maps the constructor's tag to what it means here
    /// ("positive" -> "deposit"); the amount is shown in units of `type_tag`.
    TaggedAmount {
        type_tag: String,
        words: Vec<(String, String)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldFmt {
    /// Index into the call's params.
    pub param: u16,
    /// ≤ 20 chars.
    pub label: String,
    pub format: Format,
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryBody {
    /// A function the user calls. Every param not covered by `fields` is
    /// still listed under "Other arguments".
    Call {
        /// ≤ 32 chars: "Withdraw to Bitcoin".
        intent: String,
        type_args: u8,
        /// Complete signature without the trailing `&mut TxContext`.
        params: Vec<ParamType>,
        returns: Vec<ParamType>,
        fields: Vec<FieldFmt>,
        /// Fixed line shown under the fields ("" = none), e.g. fee notes.
        note: String,
    },
    /// A pure helper building a struct (Hashi `utxo::utxo_id`). Its result
    /// is shown where it is used, as these formatted fields.
    Constructor {
        tag: String,
        params: Vec<ParamType>,
        fields: Vec<FieldFmt>,
    },
    Token {
        symbol: String,
        decimals: u8,
        name: String,
    },
    Name {
        name: String,
    },
    /// Keys the device derives Hashi deposit addresses from (docs/hashi-deposit.md):
    /// the Hashi package, the committee's MPC public key exactly as stored on
    /// chain (arkworks compressed, 33 bytes) and the guardian's x-only BTC key.
    /// Both keys are fixed for a deployment. Appended variant.
    HashiDepositKeys {
        package: [u8; 32],
        mpc_key: Vec<u8>,
        guardian_key: [u8; 32],
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Hash of the human-reviewed source record the entry was compiled from.
    pub source_hash: [u8; 32],
    pub reviewers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub binding: Binding,
    /// ≤ 24 chars: "Hashi".
    pub protocol: String,
    pub body: EntryBody,
    pub expires_at: Option<u64>,
    pub flags: u32,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryWithProof {
    pub entry: Entry,
    pub index: u32,
    pub siblings: Vec<[u8; 32]>,
}

/// What `pack_install` carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackBundle {
    pub header: SignedHeader,
    pub entries: Vec<EntryWithProof>,
}

// ---------------------------------------------------------------------------
// Hashing

fn blake(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn header_message(h: &PackHeader) -> [u8; 32] { blake(&[HEADER_DOMAIN, &bcs::to_bytes(h).expect("bcs")]) }

pub fn binding_id(b: &Binding) -> BindingId {
    let full = blake(&[BINDING_DOMAIN, &bcs::to_bytes(b).expect("bcs")]);
    full[..16].try_into().unwrap()
}

pub fn leaf_hash(e: &Entry) -> [u8; 32] { blake(&[&[0u8], &bcs::to_bytes(e).expect("bcs")]) }

fn node_hash(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] { blake(&[&[1u8], l, r]) }

/// Root of `leaves` (empty → all zeros).
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0; 32];
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level.chunks(2).map(|c| if c.len() == 2 { node_hash(&c[0], &c[1]) } else { c[0] }).collect();
    }
    level[0]
}

/// Sibling path for leaf `index` (what the pipeline emits).
pub fn merkle_proof(leaves: &[[u8; 32]], mut index: usize) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let sib = index ^ 1;
        if sib < level.len() {
            out.push(level[sib]);
        }
        level = level.chunks(2).map(|c| if c.len() == 2 { node_hash(&c[0], &c[1]) } else { c[0] }).collect();
        index /= 2;
    }
    out
}

pub fn verify_proof(leaf: [u8; 32], index: u32, count: u32, siblings: &[[u8; 32]], root: &[u8; 32]) -> bool {
    if count == 0 || index >= count {
        return false;
    }
    let (mut idx, mut n, mut h) = (index as u64, count as u64, leaf);
    let mut sibs = siblings.iter();
    while n > 1 {
        if idx % 2 == 1 {
            match sibs.next() {
                Some(s) => h = node_hash(s, &h),
                None => return false,
            }
        } else if idx + 1 < n {
            match sibs.next() {
                Some(s) => h = node_hash(&h, s),
                None => return false,
            }
        } // else: last odd node, promoted
        idx /= 2;
        n = (n + 1) / 2;
    }
    sibs.next().is_none() && &h == root
}

// ---------------------------------------------------------------------------
// Trust, age

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedSigner {
    /// ≤ 24 chars, shown as "Pack: <name> #seq".
    pub name: String,
    pub key: [u8; 32],
    /// Added by the user on the device (vs pinned in firmware).
    pub user: bool,
}

/// Firmware-pinned signers (D2: the attested Dendritic pack service). None
/// pinned yet: until the enclave key and its attestation check are specified,
/// only user-added signers are trusted on hardware.
pub const PINNED_SIGNERS: &[(&str, [u8; 32])] = &[];

/// Hosted-emulator / host-test signer. Its secret is public (Ed25519 seed =
/// 32 bytes of 0x42), so it must never be trusted on a device.
pub const TEST_SIGNER_SEED: [u8; 32] = [0x42; 32];
pub const TEST_SIGNER_NAME: &str = "TEST KEY";

pub fn test_signer_key() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&TEST_SIGNER_SEED).verifying_key().to_bytes()
}

/// Short fingerprint for PDDB keys and screens: first 8 bytes of Blake2b.
pub fn key_fingerprint(key: &[u8; 32]) -> String { hex::encode(&blake(&[b"vault-signer-v1", key])[..8]) }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    /// Past its validity; still used with an "OLD PACK" warning (D3).
    Old {
        days: u64,
    },
    /// Device clock not set: treated as old (D3).
    ClockUnknown,
    /// More than 180 days old: ignored.
    Stale,
}

pub fn freshness(valid_until: u64, now: Option<u64>) -> Freshness {
    match now {
        None => Freshness::ClockUnknown,
        Some(t) if t <= valid_until => Freshness::Fresh,
        Some(t) if t <= valid_until.saturating_add(OLD_GRACE_SECS) => {
            Freshness::Old { days: (t - valid_until + 86_399) / 86_400 }
        }
        Some(_) => Freshness::Stale,
    }
}

/// Device time for pack ages (spec §2.4): `max(RTC, clock_floor)`, where
/// `clock_floor` is the newest `issued_at` this device ever accepted. A
/// clock set back after an install cannot make expired entries fresh again.
/// An unset RTC stays unknown (entries then show as OLD PACK): the floor
/// is only a lower bound, so it must not stand in for the real time.
pub fn effective_now(rtc: Option<u64>, clock_floor: u64) -> Option<u64> { rtc.map(|t| t.max(clock_floor)) }

// ---------------------------------------------------------------------------
// Errors

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    Malformed(String),
    BadSig,
    UnknownSigner,
    Rollback,
    Expired,
    Clock,
    BadProof,
    BuiltinCollision,
    Unsupported(String),
    Full,
}

impl PackError {
    /// Bridge error code (spec §2.9).
    pub fn code(&self) -> &'static str {
        match self {
            PackError::Malformed(_) => "pack_malformed",
            PackError::BadSig => "pack_bad_sig",
            PackError::UnknownSigner => "pack_unknown_signer",
            PackError::Rollback => "pack_rollback",
            PackError::Expired => "pack_expired",
            PackError::Clock => "pack_clock",
            PackError::BadProof => "pack_bad_proof",
            PackError::BuiltinCollision => "pack_builtin_collision",
            PackError::Unsupported(_) => "pack_unsupported",
            PackError::Full => "pack_full",
        }
    }
}

impl std::fmt::Display for PackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PackError::Malformed(m) => write!(f, "malformed pack: {}", m),
            PackError::Unsupported(m) => write!(f, "unsupported pack entry: {}", m),
            other => write!(f, "{}", other.code()),
        }
    }
}

fn bad(m: impl Into<String>) -> PackError { PackError::Malformed(m.into()) }

// ---------------------------------------------------------------------------
// Entry validation

fn printable(s: &str, max: usize) -> bool { s.len() <= max && s.bytes().all(|c| (0x20..0x7f).contains(&c)) }

/// A coin symbol a pack may show: 1-11 of `[A-Za-z0-9.]` (no spaces, so
/// "USDC " cannot pass for "USDC").
fn symbol_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 11 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.')
}

/// Fold case and the look-alikes l/I/1 and O/0, so "SUl" or "usdc" compare
/// equal to the built-in symbol they imitate.
fn symbol_key(s: &str) -> String {
    s.chars()
        .map(|c| match c.to_ascii_lowercase() {
            'i' | 'l' | '1' => '1',
            'o' | '0' => '0',
            x => x,
        })
        .collect()
}

/// Does `s` read like a built-in token symbol (Sui or EVM list)? A pack may
/// not borrow one, in any case or through look-alike characters.
pub fn borrows_builtin_symbol(s: &str) -> bool {
    let k = symbol_key(s);
    super::tokens::SUI_TOKENS.iter().any(|t| symbol_key(t.symbol) == k)
        || super::tokens::EVM_TOKENS.iter().any(|t| symbol_key(t.symbol) == k)
}

fn move_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || (b[0] == b'_' && b.len() > 1))
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn check_move_type(t: &ParamType, depth: usize) -> Result<(), PackError> {
    if depth > MAX_TYPE_DEPTH {
        return Err(bad("type too deep"));
    }
    match t {
        ParamType::MoveBool
        | ParamType::MoveU8
        | ParamType::MoveU16
        | ParamType::MoveU32
        | ParamType::MoveU64
        | ParamType::MoveU128
        | ParamType::MoveU256
        | ParamType::MoveAddress
        | ParamType::MoveString => Ok(()),
        ParamType::MoveVector(i) | ParamType::MoveOption(i) => check_move_type(i, depth + 1),
        ParamType::MoveStruct { type_tag, .. } => {
            if printable(type_tag, 512) && type_tag.contains("::") {
                Ok(())
            } else {
                Err(bad("bad struct type"))
            }
        }
        _ => Err(PackError::Unsupported("EVM type in a Sui entry".into())),
    }
}

/// Which formats make sense for which Move param type.
fn check_format(f: &Format, t: &ParamType) -> Result<(), PackError> {
    use ParamType::*;
    let int = matches!(t, MoveU8 | MoveU16 | MoveU32 | MoveU64 | MoveU128 | MoveU256);
    let ok = match f {
        Format::Raw => true,
        Format::Bool => *t == MoveBool,
        Format::Enum(v) => int && v.len() <= 32 && v.iter().all(|(_, s)| printable(s, 32)),
        Format::Units { symbol, decimals } => {
            int && symbol_ok(symbol) && !borrows_builtin_symbol(symbol) && *decimals <= 38
        }
        Format::Address | Format::ObjectId => match t {
            MoveAddress => true,
            MoveOption(i) => **i == MoveAddress,
            _ => false,
        },
        Format::CoinAmount => matches!(t, MoveStruct { .. }),
        Format::BtcWitnessProgram { network } => *network <= 2 && *t == MoveVector(Box::new(MoveU8)),
        Format::BtcTxid => *t == MoveAddress,
        Format::Tagged => matches!(t, MoveStruct { by: RefKind::Value, .. }),
        Format::DateMs => *t == MoveU64,
        Format::CoinUnits { type_tag } => int && pack_type_ok(type_tag),
        Format::TaggedAmount { type_tag, words } => {
            matches!(t, MoveStruct { by: RefKind::Value, .. })
                && pack_type_ok(type_tag)
                && words.len() <= 8
                && words.iter().all(|(k, v)| printable(k, 32) && printable(v, 24) && !v.is_empty())
        }
    };
    if ok { Ok(()) } else { Err(PackError::Unsupported(format!("format {:?} on {:?}", f, t))) }
}

fn check_fields(params: &[ParamType], fields: &[FieldFmt]) -> Result<(), PackError> {
    if params.len() > MAX_PARAMS || fields.len() > MAX_PARAMS {
        return Err(bad("too many params"));
    }
    for p in params {
        check_move_type(p, 0)?;
    }
    for f in fields {
        let p = params.get(f.param as usize).ok_or_else(|| bad("field index"))?;
        if !printable(&f.label, 20) {
            return Err(bad("label"));
        }
        check_format(&f.format, p)?;
        // Only these formats compare the value with the user's addresses, so
        // a Recipient shown any other way would never get its badge.
        if f.role == Role::Recipient
            && !matches!(f.format, Format::Address | Format::BtcWitnessProgram { .. })
        {
            return Err(bad("Recipient field needs Address or BtcWitnessProgram format"));
        }
    }
    // Value-moving params must be shown with an Amount field (spec §2.2).
    for (i, p) in params.iter().enumerate() {
        if let ParamType::MoveStruct { type_tag, by: RefKind::Value } = p {
            if is_coin_like(type_tag)
                && !fields.iter().any(|f| f.param as usize == i && f.role == Role::Amount)
            {
                return Err(bad("coin argument without an Amount field"));
            }
        }
    }
    Ok(())
}

/// A type string for `CoinUnits` / `TaggedAmount`: `$n` or `addr::mod::Name<…>`.
fn pack_type_ok(t: &str) -> bool {
    printable(t, 256)
        && !t.is_empty()
        && (t.contains("::") || (t.starts_with('$') && t[1..].parse::<u8>().is_ok()))
}

/// `0x2::coin::Coin<…>` or `0x2::balance::Balance<…>` in any address spelling.
pub fn is_coin_like(type_tag: &str) -> bool {
    let (addr, rest) = match type_tag.split_once("::") {
        Some(x) => x,
        None => return false,
    };
    let two = addr.strip_prefix("0x").map(|h| h.trim_start_matches('0') == "2").unwrap_or(false);
    two && (rest.starts_with("coin::Coin<") || rest.starts_with("balance::Balance<"))
}

/// Static checks on one entry (install refuses the whole pack on failure).
pub fn validate_entry(e: &Entry) -> Result<(), PackError> {
    if bcs::to_bytes(e).map(|b| b.len()).unwrap_or(usize::MAX) > MAX_ENTRY_BYTES {
        return Err(bad("entry too large"));
    }
    if !printable(&e.protocol, 24) || e.protocol.is_empty() {
        return Err(bad("protocol name"));
    }
    if e.flags & !KNOWN_FLAGS != 0 {
        return Err(bad("unknown flags"));
    }
    if e.provenance.reviewers.len() > 8 || !e.provenance.reviewers.iter().all(|r| printable(r, 48)) {
        return Err(bad("reviewers"));
    }
    match (&e.binding, &e.body) {
        (Binding::SuiCall { package, module, function }, body) => {
            if super::sui_framework::framework_pkg(&sui_sdk_types::Address::new(*package)).is_some() {
                return Err(PackError::BuiltinCollision);
            }
            if !move_ident(module) || !move_ident(function) {
                return Err(bad("move identifier"));
            }
            match body {
                EntryBody::Call { intent, type_args, params, returns, fields, note } => {
                    if !printable(intent, 32) || intent.is_empty() || !printable(note, 68) || *type_args > 8 {
                        return Err(bad("call text"));
                    }
                    check_fields(params, fields)?;
                    for r in returns {
                        check_move_type(r, 0)?;
                        if matches!(r, ParamType::MoveStruct { by: RefKind::Returned, .. }) {
                            return Err(bad("Returned is for params"));
                        }
                    }
                    // A Returned param must come back as exactly one return of the
                    // same type, and must not hold coins (their amounts change).
                    for p in params {
                        if let ParamType::MoveStruct { type_tag, by: RefKind::Returned } = p {
                            let same = returns
                                .iter()
                                .filter(|r| matches!(r, ParamType::MoveStruct { type_tag: t, .. } if t == type_tag))
                                .count();
                            if same != 1 || type_tag.contains("::coin::") || type_tag.contains("::balance::")
                            {
                                return Err(bad("Returned param"));
                            }
                        }
                    }
                    if returns.len() > 8 {
                        return Err(bad("too many returns"));
                    }
                    Ok(())
                }
                EntryBody::Constructor { tag, params, fields } => {
                    if !printable(tag, 32) || tag.is_empty() {
                        return Err(bad("tag"));
                    }
                    if params.iter().any(|p| matches!(p, ParamType::MoveStruct { by: RefKind::Returned, .. }))
                    {
                        return Err(bad("Returned in a constructor"));
                    }
                    check_fields(params, fields)
                }
                _ => Err(bad("SuiCall needs a Call or Constructor body")),
            }
        }
        (Binding::SuiName { address }, EntryBody::Name { name }) => {
            if super::sui_framework::framework_pkg(&sui_sdk_types::Address::new(*address)).is_some() {
                return Err(PackError::BuiltinCollision);
            }
            if printable(name, 32) && !name.is_empty() { Ok(()) } else { Err(bad("name")) }
        }
        (Binding::SuiCoin { coin_type }, EntryBody::Token { symbol, decimals, name }) => {
            if super::tokens::sui_token(coin_type).is_some() {
                return Err(PackError::BuiltinCollision);
            }
            // A pack token may not borrow a built-in symbol ("SUI", "USDC"…),
            // in any case or through look-alikes ("SUl", "usdc").
            if borrows_builtin_symbol(symbol) {
                return Err(PackError::BuiltinCollision);
            }
            if super::tokens::expand_sui_type(coin_type).as_deref() != Some(coin_type.as_str()) {
                return Err(bad("coin type not canonical"));
            }
            if symbol_ok(symbol) && printable(name, 32) && *decimals <= 38 {
                Ok(())
            } else {
                Err(bad("token text"))
            }
        }
        (
            Binding::HashiDeposit { btc_network },
            EntryBody::HashiDepositKeys { mpc_key, guardian_key, .. },
        ) => {
            if *btc_network > 2 {
                return Err(bad("hashi network"));
            }
            // Keys that derive where BTC goes carry their own expiry, a backstop
            // for a redeploy whose revocation never reaches this device
            // (docs/hashi-deposit.md §3 Q2).
            if e.expires_at.is_none() {
                return Err(bad("hashi keys need expires_at"));
            }
            crate::crypto::btc::hashi::check_keys(mpc_key, guardian_key).map_err(|_| bad("hashi keys"))
        }
        (Binding::SuiName { .. }, _) | (Binding::SuiCoin { .. }, _) | (Binding::HashiDeposit { .. }, _) => {
            Err(bad("binding/body mismatch"))
        }
        _ => Err(PackError::Unsupported("EVM entries arrive in a later release".into())),
    }
}

// ---------------------------------------------------------------------------
// Verification

/// A pack that passed every check, ready to show on the install screen.
#[derive(Debug, Clone)]
pub struct VerifiedPack {
    pub header: PackHeader,
    pub signer: TrustedSigner,
    pub entries: Vec<Entry>,
}

/// BCS container depth (structs + enums) a valid bundle needs: PackBundle >
/// EntryWithProof > Entry > EntryBody > ParamType, nested MAX_TYPE_DEPTH
/// more times, plus slack. Decoding happens before the signature check, so a
/// deeper (hostile) nesting is refused here instead of recursing hundreds of
/// levels on the device stack.
pub const DECODE_DEPTH: usize = 6 + MAX_TYPE_DEPTH;

pub fn decode_bundle(bytes: &[u8]) -> Result<PackBundle, PackError> {
    let b: PackBundle = bcs::from_bytes_with_limit(bytes, DECODE_DEPTH).map_err(|e| bad(format!("{}", e)))?;
    if bcs::to_bytes(&b).map_err(|e| bad(format!("{}", e)))? != bytes {
        return Err(bad("non-canonical"));
    }
    Ok(b)
}

/// Check signature, age and proofs. `now` = device clock (None if unset);
/// clock-related refusals need a clock, so an unset clock never refuses.
pub fn verify_bundle(
    bundle: &PackBundle,
    signers: &[TrustedSigner],
    now: Option<u64>,
) -> Result<VerifiedPack, PackError> {
    let h = &bundle.header.header;
    if h.magic != MAGIC || h.format != FORMAT {
        return Err(bad("magic/format"));
    }
    if !printable(&h.title, 48) {
        return Err(bad("title"));
    }
    if h.entry_count as usize > MAX_ENTRIES || bundle.entries.len() > MAX_ENTRIES {
        return Err(PackError::Full);
    }
    let msg = header_message(h);
    let mut signer = None;
    for s in &bundle.header.sigs {
        if let Some(t) = signers.iter().find(|t| t.key == s.key) {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&s.key).map_err(|_| PackError::BadSig)?;
            let sig: [u8; 64] = s.sig.as_slice().try_into().map_err(|_| PackError::BadSig)?;
            vk.verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(&sig))
                .map_err(|_| PackError::BadSig)?;
            signer = Some(t.clone());
            break;
        }
    }
    let signer = signer.ok_or(PackError::UnknownSigner)?;
    if let Some(t) = now {
        if h.issued_at > t.saturating_add(CLOCK_SKEW_SECS) {
            return Err(PackError::Clock);
        }
        if freshness(h.expires_at, now) == Freshness::Stale {
            return Err(PackError::Expired);
        }
    }
    // An install replaces the whole series (pack-program §4), so the bundle
    // must carry every entry the header commits to: the host must not be
    // able to leave out the entry a new seq corrects.
    if bundle.entries.len() != h.entry_count as usize {
        return Err(bad("entry count does not match header"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut seen_index = std::collections::BTreeSet::new();
    let mut entries = Vec::with_capacity(bundle.entries.len());
    for ep in &bundle.entries {
        if !seen_index.insert(ep.index) {
            return Err(bad("duplicate index"));
        }
        if !verify_proof(leaf_hash(&ep.entry), ep.index, h.entry_count, &ep.siblings, &h.merkle_root) {
            return Err(PackError::BadProof);
        }
        if !seen.insert(binding_id(&ep.entry.binding)) {
            return Err(bad("duplicate binding"));
        }
        validate_entry(&ep.entry)?;
        entries.push(ep.entry.clone());
    }
    Ok(VerifiedPack { header: h.clone(), signer, entries })
}

// ---------------------------------------------------------------------------
// Installed state

/// One installed entry, as stored under `e.<binding id hex>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEntry {
    pub entry: Entry,
    pub signer_name: String,
    pub signer_key: [u8; 32],
    pub user_signer: bool,
    pub series: u32,
    pub seq: u64,
    pub issued_at: u64,
    /// min(header.expires_at, entry.expires_at).
    pub valid_until: u64,
}

impl StoredEntry {
    pub fn freshness(&self, now: Option<u64>) -> Freshness { freshness(self.valid_until, now) }

    /// "Pack: TEST KEY #3 (exp 2027-01-30)".
    pub fn source_line(&self) -> String {
        let date = super::format_utc(self.valid_until);
        format!("Pack: {} #{} (exp {})", self.signer_name, self.seq, &date[..10])
    }
}

/// Per (signer, series) anti-rollback state, stored under `meta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeriesState {
    pub signer_key: [u8; 32],
    pub signer_name: String,
    pub series: u32,
    pub max_seq: u64,
    pub min_valid_seq: u64,
    pub title: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackMeta {
    pub series: Vec<SeriesState>,
}

/// Entry lookup used by the analyzers (PDDB on the device, memory in tests).
pub trait PackLookup {
    fn get(&self, id: &BindingId) -> Option<StoredEntry>;
}

pub struct NoPacks;

impl PackLookup for NoPacks {
    fn get(&self, _: &BindingId) -> Option<StoredEntry> { None }
}

/// All installed entries. The device loads this from PDDB for installs and
/// removals and writes back the returned changes.
#[derive(Debug, Clone, Default)]
pub struct PackSet {
    pub meta: PackMeta,
    pub entries: BTreeMap<BindingId, StoredEntry>,
}

impl PackLookup for PackSet {
    fn get(&self, id: &BindingId) -> Option<StoredEntry> { self.entries.get(id).cloned() }
}

/// Counts shown on the install screen before the user approves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallPlan {
    pub added: usize,
    pub replaced: usize,
    pub removed: usize,
    /// (protocol, chain label, entries)
    pub protocols: Vec<(String, &'static str, usize)>,
}

/// Storage changes to apply after the user approves.
#[derive(Debug, Clone, Default)]
pub struct Changes {
    pub put: Vec<(BindingId, StoredEntry)>,
    pub delete: Vec<BindingId>,
    pub meta: PackMeta,
}

fn chain_of(b: &Binding) -> &'static str {
    match b {
        Binding::SuiCall { .. } | Binding::SuiCoin { .. } | Binding::SuiName { .. } => "Sui",
        Binding::HashiDeposit { .. } => "Bitcoin",
        _ => "Ethereum",
    }
}

impl PackSet {
    /// Plan an install: anti-rollback, revocations, replacements. Nothing is
    /// changed until `apply`.
    pub fn plan(&self, p: &VerifiedPack) -> Result<(InstallPlan, Changes), PackError> {
        let h = &p.header;
        let mut meta = self.meta.clone();
        let st = meta.series.iter_mut().find(|s| s.signer_key == p.signer.key && s.series == h.series);
        match st {
            Some(s) => {
                // issued_at may not go backwards within a series either: the
                // newest-issue rule below relies on it.
                if h.seq < s.max_seq || h.issued_at < s.issued_at {
                    return Err(PackError::Rollback);
                }
                s.max_seq = h.seq;
                s.min_valid_seq = s.min_valid_seq.max(h.min_valid_seq);
                s.title = h.title.clone();
                s.issued_at = h.issued_at;
                s.expires_at = h.expires_at;
            }
            None => meta.series.push(SeriesState {
                signer_key: p.signer.key,
                signer_name: p.signer.name.clone(),
                series: h.series,
                max_seq: h.seq,
                min_valid_seq: h.min_valid_seq,
                title: h.title.clone(),
                issued_at: h.issued_at,
                expires_at: h.expires_at,
            }),
        }
        let min_valid = meta
            .series
            .iter()
            .find(|s| s.signer_key == p.signer.key && s.series == h.series)
            .unwrap()
            .min_valid_seq;

        let mut ch = Changes { meta, ..Default::default() };
        let mut plan = InstallPlan::default();
        let mut gone = std::collections::BTreeSet::new();
        let incoming: std::collections::BTreeSet<BindingId> =
            p.entries.iter().map(|e| binding_id(&e.binding)).collect();
        for (id, se) in &self.entries {
            let same_series = se.signer_key == p.signer.key && se.series == h.series;
            // An install replaces the whole series (pack-program §4): what
            // this signer's series held before and the new seq leaves out goes.
            if h.revoked.contains(id) || (same_series && (se.seq < min_valid || !incoming.contains(id))) {
                gone.insert(*id);
            }
        }
        if self.entries.len() + p.entries.len() > MAX_ENTRIES {
            return Err(PackError::Full);
        }
        for e in &p.entries {
            let id = binding_id(&e.binding);
            match self.entries.get(&id) {
                Some(old) if !gone.contains(&id) => {
                    // Newest issue wins (spec §2.9), whoever signed it and in
                    // whichever series: an older pack never replaces a newer
                    // entry (no cross-series rollback).
                    if old.issued_at > h.issued_at {
                        continue;
                    }
                    if old.entry != *e || old.signer_key != p.signer.key {
                        plan.replaced += 1;
                    }
                }
                _ => plan.added += 1,
            }
            gone.remove(&id);
            let valid_until = e.expires_at.map(|x| x.min(h.expires_at)).unwrap_or(h.expires_at);
            ch.put.push((
                id,
                StoredEntry {
                    entry: e.clone(),
                    signer_name: p.signer.name.clone(),
                    signer_key: p.signer.key,
                    user_signer: p.signer.user,
                    series: h.series,
                    seq: h.seq,
                    issued_at: h.issued_at,
                    valid_until,
                },
            ));
            match plan.protocols.iter_mut().find(|(n, c, _)| n == &e.protocol && *c == chain_of(&e.binding)) {
                Some(x) => x.2 += 1,
                None => plan.protocols.push((e.protocol.clone(), chain_of(&e.binding), 1)),
            }
        }
        plan.removed = gone.len();
        ch.delete = gone.into_iter().collect();
        // Total size after the install (spec §2.5 budget).
        let mut after: BTreeMap<&BindingId, usize> =
            self.entries.iter().map(|(id, e)| (id, bcs::to_bytes(e).map(|b| b.len()).unwrap_or(0))).collect();
        for id in &ch.delete {
            after.remove(id);
        }
        for (id, e) in &ch.put {
            after.insert(id, bcs::to_bytes(e).map(|b| b.len()).unwrap_or(0));
        }
        if after.values().sum::<usize>() > MAX_TOTAL_BYTES {
            return Err(PackError::Full);
        }
        Ok((plan, ch))
    }

    /// Owner decision P5: `p` is a refresh when it re-signs exactly what is
    /// already installed for this signer and series — newer seq, the same
    /// set of bindings, every entry byte-identical (leaf hashes), nothing
    /// revoked, min_valid_seq not raised — and the new header is fresh. A refresh only
    /// moves the dates forward, so the device asks for a single key press;
    /// anything else gets the full review.
    pub fn is_refresh(&self, p: &VerifiedPack, plan: &InstallPlan, now: Option<u64>) -> bool {
        let h = &p.header;
        let st = match self.meta.series.iter().find(|s| s.signer_key == p.signer.key && s.series == h.series)
        {
            Some(s) => s,
            None => return false,
        };
        // Raising min_valid_seq is the revocation lever: always a full review.
        if h.seq <= st.max_seq || !h.revoked.is_empty() || h.min_valid_seq > st.min_valid_seq {
            return false;
        }
        if plan.added != 0 || plan.replaced != 0 || plan.removed != 0 {
            return false;
        }
        if freshness(h.expires_at, now) != Freshness::Fresh {
            return false;
        }
        let stored: std::collections::BTreeSet<BindingId> = self
            .entries
            .iter()
            .filter(|(_, e)| e.signer_key == p.signer.key && e.series == h.series)
            .map(|(id, _)| *id)
            .collect();
        let new: std::collections::BTreeSet<BindingId> =
            p.entries.iter().map(|e| binding_id(&e.binding)).collect();
        if stored.is_empty() || stored != new || new.len() != p.entries.len() {
            return false;
        }
        p.entries.iter().all(|e| {
            self.entries
                .get(&binding_id(&e.binding))
                .map(|o| o.signer_key == p.signer.key && leaf_hash(&o.entry) == leaf_hash(e))
                .unwrap_or(false)
        })
    }

    /// Bytes the stored entries take (BCS of `StoredEntry`).
    pub fn bytes_used(&self) -> usize {
        self.entries.values().map(|e| bcs::to_bytes(e).map(|b| b.len()).unwrap_or(0)).sum()
    }

    pub fn apply(&mut self, ch: Changes) {
        for id in &ch.delete {
            self.entries.remove(id);
        }
        for (id, e) in ch.put {
            self.entries.insert(id, e);
        }
        self.meta = ch.meta;
    }

    /// Entries to delete for `pack_remove` (protocol name, or all if None).
    pub fn removal(&self, protocol: Option<&str>) -> Vec<BindingId> {
        self.entries
            .iter()
            .filter(|(_, e)| protocol.map(|p| e.entry.protocol == p).unwrap_or(true))
            .map(|(id, _)| *id)
            .collect()
    }

    /// `pack_list` result body.
    pub fn list_json(&self) -> serde_json::Value {
        let series: Vec<serde_json::Value> = self
            .meta
            .series
            .iter()
            .map(|s| {
                let mut protos: Vec<(String, usize)> = Vec::new();
                for e in self.entries.values().filter(|e| e.signer_key == s.signer_key && e.series == s.series) {
                    match protos.iter_mut().find(|(n, _)| *n == e.entry.protocol) {
                        Some(x) => x.1 += 1,
                        None => protos.push((e.entry.protocol.clone(), 1)),
                    }
                }
                serde_json::json!({
                    "signer": s.signer_name,
                    "signer_fingerprint": key_fingerprint(&s.signer_key),
                    "series": s.series,
                    "seq": s.max_seq,
                    "title": s.title,
                    "issued_at": s.issued_at,
                    "expires_at": s.expires_at,
                    // D3 ages: fresh until expires_at, "OLD PACK" until old_until, then ignored.
                    "fresh_until": s.expires_at,
                    "old_until": s.expires_at.saturating_add(OLD_GRACE_SECS),
                    "protocols": protos.iter().map(|(n, c)| serde_json::json!({"name": n, "entries": c})).collect::<Vec<_>>(),
                })
            })
            .collect();
        serde_json::json!({
            "series": series,
            "entries_used": self.entries.len(),
            "bytes_used": self.bytes_used(),
            "max_entries": MAX_ENTRIES,
            "max_bytes": MAX_TOTAL_BYTES,
        })
    }
}

/// Single-press refresh screen (P5): (title, body).
pub fn refresh_screen(p: &VerifiedPack) -> (String, String) {
    let h = &p.header;
    let n = p.entries.len();
    let body = format!(
        "{} ({})\n#{}: {} entr{}, no changes\nFresh until {}\n\nPress the center key to refresh.\nAny other key cancels.",
        h.title,
        p.signer.name,
        h.seq,
        n,
        if n == 1 { "y" } else { "ies" },
        &super::format_utc(h.expires_at)[..10]
    );
    ("Refresh display packs".to_string(), body)
}

/// Install confirmation screen text (spec §2.6).
pub fn install_screen(p: &VerifiedPack, plan: &InstallPlan, now: Option<u64>) -> String {
    let h = &p.header;
    let mut s = String::new();
    s.push_str(&format!("Pack: {} #{}\n", h.title, h.seq));
    if p.signer.user {
        s.push_str(&format!("Signed by: {} (your key)\n", p.signer.name));
    } else {
        s.push_str(&format!("Signed by: {}\n", p.signer.name));
    }
    s.push_str(&format!("Key: {}\n", key_fingerprint(&p.signer.key)));
    s.push_str(&format!("Issued: {}\n", &super::format_utc(h.issued_at)[..10]));
    s.push_str(&format!("Expires: {}\n", &super::format_utc(h.expires_at)[..10]));
    match freshness(h.expires_at, now) {
        Freshness::Old { days } => s.push_str(&format!("!! OLD PACK: expired {} days ago\n", days)),
        Freshness::ClockUnknown => s.push_str("!! Device clock not set\n"),
        _ => {}
    }
    let n = p.entries.len();
    s.push_str(&format!("Adds {} entr{}:\n", n, if n == 1 { "y" } else { "ies" }));
    for (name, chain, c) in &plan.protocols {
        s.push_str(&format!(" {} ({}) {}\n", name, chain, c));
    }
    s.push_str(&format!("Replaces: {}  Removes: {}\n", plan.replaced, plan.removed));
    s.push_str("These only change how requests\nare DISPLAYED. They cannot sign.\n");
    s
}

// ---------------------------------------------------------------------------
// Move pure values (strict BCS)

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveValue {
    Bool(bool),
    Int(super::U256),
    Address([u8; 32]),
    /// vector<u8>
    Bytes(Vec<u8>),
    Vector(Vec<MoveValue>),
    Option(Option<Box<MoveValue>>),
    Str(String),
}

const MAX_MOVE_VEC: usize = 1024;

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.i.checked_add(n)?;
        let s = self.b.get(self.i..end)?;
        self.i = end;
        Some(s)
    }

    /// Canonical ULEB128 length, ≤ u32.
    fn len(&mut self) -> Option<usize> {
        let mut v: u64 = 0;
        for shift in (0..35).step_by(7) {
            let byte = *self.take(1)?.first()?;
            v |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                if shift > 0 && byte == 0 {
                    return None; // non-canonical
                }
                return if v <= u32::MAX as u64 { Some(v as usize) } else { None };
            }
        }
        None
    }

    fn value(&mut self, t: &ParamType, depth: usize) -> Option<MoveValue> {
        if depth > MAX_TYPE_DEPTH {
            return None;
        }
        let int = |r: &mut Self, n: usize| {
            let mut le = r.take(n)?.to_vec();
            le.reverse();
            super::U256::from_be_slice(&le).map(MoveValue::Int)
        };
        match t {
            ParamType::MoveBool => match self.take(1)?[0] {
                0 => Some(MoveValue::Bool(false)),
                1 => Some(MoveValue::Bool(true)),
                _ => None,
            },
            ParamType::MoveU8 => int(self, 1),
            ParamType::MoveU16 => int(self, 2),
            ParamType::MoveU32 => int(self, 4),
            ParamType::MoveU64 => int(self, 8),
            ParamType::MoveU128 => int(self, 16),
            ParamType::MoveU256 => int(self, 32),
            ParamType::MoveAddress => Some(MoveValue::Address(self.take(32)?.try_into().ok()?)),
            ParamType::MoveVector(inner) if **inner == ParamType::MoveU8 => {
                let n = self.len()?;
                Some(MoveValue::Bytes(self.take(n)?.to_vec()))
            }
            ParamType::MoveVector(inner) => {
                let n = self.len()?;
                if n > MAX_MOVE_VEC {
                    return None;
                }
                (0..n)
                    .map(|_| self.value(inner, depth + 1))
                    .collect::<Option<Vec<_>>>()
                    .map(MoveValue::Vector)
            }
            ParamType::MoveOption(inner) => match self.len()? {
                0 => Some(MoveValue::Option(None)),
                1 => Some(MoveValue::Option(Some(Box::new(self.value(inner, depth + 1)?)))),
                _ => None,
            },
            ParamType::MoveString => {
                let n = self.len()?;
                String::from_utf8(self.take(n)?.to_vec()).ok().map(MoveValue::Str)
            }
            _ => None,
        }
    }
}

/// Decode a pure argument as `t`; every byte must be used.
pub fn decode_move(bytes: &[u8], t: &ParamType) -> Option<MoveValue> {
    let mut r = Reader { b: bytes, i: 0 };
    let v = r.value(t, 0)?;
    if r.i == bytes.len() { Some(v) } else { None }
}

/// Is `t` a pure (non-object) Move type?
pub fn is_pure_type(t: &ParamType) -> bool { !matches!(t, ParamType::MoveStruct { .. }) }

// ---------------------------------------------------------------------------
// Pack building (host tools and tests; the device never signs packs)

/// Build a signed bundle. Entries keep their order (= leaf index).
pub fn build_bundle(mut header: PackHeader, entries: Vec<Entry>, seed: &[u8; 32]) -> PackBundle {
    let leaves: Vec<[u8; 32]> = entries.iter().map(leaf_hash).collect();
    header.entry_count = entries.len() as u32;
    header.merkle_root = merkle_root(&leaves);
    let sk = ed25519_dalek::SigningKey::from_bytes(seed);
    use ed25519_dalek::Signer;
    let sig = sk.sign(&header_message(&header)).to_bytes().to_vec();
    let sigs = vec![Signature { key: sk.verifying_key().to_bytes(), sig }];
    let entries = entries
        .into_iter()
        .enumerate()
        .map(|(i, entry)| EntryWithProof { entry, index: i as u32, siblings: merkle_proof(&leaves, i) })
        .collect();
    PackBundle { header: SignedHeader { header, sigs }, entries }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_roundtrip_all_sizes() {
        for n in 1..=17usize {
            let leaves: Vec<[u8; 32]> = (0..n).map(|i| [i as u8; 32]).collect();
            let root = merkle_root(&leaves);
            for i in 0..n {
                let p = merkle_proof(&leaves, i);
                assert!(verify_proof(leaves[i], i as u32, n as u32, &p, &root), "n={} i={}", n, i);
                assert!(!verify_proof(leaves[i], (i as u32 + 1) % n as u32, n as u32, &p, &root) || n == 1);
                let mut extra = p.clone();
                extra.push([0; 32]);
                assert!(!verify_proof(leaves[i], i as u32, n as u32, &extra, &root));
            }
        }
    }

    #[test]
    fn test_freshness() {
        assert_eq!(freshness(1000, Some(999)), Freshness::Fresh);
        assert_eq!(freshness(1000, Some(1000 + 86_400)), Freshness::Old { days: 1 });
        assert_eq!(freshness(1000, Some(1000 + OLD_GRACE_SECS + 1)), Freshness::Stale);
        assert_eq!(freshness(1000, None), Freshness::ClockUnknown);
    }

    #[test]
    fn test_decode_move_strict() {
        use ParamType::*;
        let v = decode_move(
            &[20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
            &MoveVector(Box::new(MoveU8)),
        );
        assert_eq!(v, Some(MoveValue::Bytes((1..=20).collect())));
        assert!(decode_move(&[1, 0], &MoveU8).is_none(), "trailing byte");
        assert!(decode_move(&[2], &MoveBool).is_none());
        assert!(decode_move(&[0x81, 0x00], &MoveVector(Box::new(MoveU8))).is_none(), "non-canonical uleb");
        assert_eq!(decode_move(&[0], &MoveOption(Box::new(MoveAddress))), Some(MoveValue::Option(None)));
        assert!(decode_move(&[2], &MoveOption(Box::new(MoveU8))).is_none());
        assert_eq!(
            decode_move(&208u64.to_le_bytes().iter().chain(&[0u8; 0]).cloned().collect::<Vec<_>>(), &MoveU64),
            Some(MoveValue::Int(crate::crypto::clear::U256::from_u128(208)))
        );
    }

    #[test]
    fn test_coin_like() {
        assert!(is_coin_like("0x2::balance::Balance<0xabc::btc::BTC>"));
        assert!(is_coin_like(
            "0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<$0>"
        ));
        assert!(!is_coin_like("0x12::coin::Coin<0x2::sui::SUI>"));
        assert!(!is_coin_like("0x2::coin::TreasuryCap<0x2::sui::SUI>"));
    }
}
