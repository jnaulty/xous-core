//! BIP-174 (v0) PSBTs: strict parse, review, sign our P2WPKH inputs, finalize.
//!
//! Minimal and canonical on purpose (no `bitcoin` crate): every compact size
//! must be minimal, keys are unique per map, nothing may follow the last
//! output map, and the PSBT re-serializes byte for byte. Unknown and
//! proprietary entries are kept as they are.
//!
//! Ours = an input that is not already final and whose `witness_utxo` pays to
//! OP_0 <hash160(key)> where key is either the account's first receive key
//! (`/0/0`, matched directly) or a key whose `bip32_derivation` entry carries
//! our master fingerprint and the path m/84'/coin'/account'/{0|1}/i, and which
//! public derivation from the account xpub reproduces. Outputs to such keys
//! are "back to you". Only SIGHASH_ALL is signed. Every input must carry
//! `non_witness_utxo`, the full previous transaction, which must hash to the
//! prevout txid; the amount and script come from it (and `witness_utxo`, when
//! present, must agree). BIP-143 signs only the amount of the input being
//! signed, so `witness_utxo` alone lets a host lie about another input's
//! amount and collect signatures over two sessions that each show a small fee
//! (the "segwit fee attack"). No amount may exceed the 21M BTC supply.

use std::convert::TryInto;

use super::address::{BtcNetwork, encode_segwit};
use super::message::{BtcSigner, sha256d, write_compact_size, write_var_bytes};
use super::xpub::{MAX_INDEX, Xpub};
use crate::crypto::error::{CryptoError, Result};

const MAGIC: &[u8; 5] = b"psbt\xff";

/// 21 million BTC in sats: no real amount is larger.
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// Change (or receive) indexes above this need a typed confirmation: funds
/// sent there are beyond any wallet's address gap and look lost.
pub const CHANGE_INDEX_WARN: u32 = 1000;

// Key types.
const GLOBAL_UNSIGNED_TX: u8 = 0x00;
const GLOBAL_VERSION: u8 = 0xfb;
const IN_NON_WITNESS_UTXO: u8 = 0x00;
const IN_WITNESS_UTXO: u8 = 0x01;
const IN_PARTIAL_SIG: u8 = 0x02;
const IN_SIGHASH: u8 = 0x03;
const IN_BIP32_DERIVATION: u8 = 0x06;
const OUT_BIP32_DERIVATION: u8 = 0x02;
const IN_FINAL_SCRIPTSIG: u8 = 0x07;
const IN_FINAL_SCRIPTWITNESS: u8 = 0x08;
/// Input entries a finalizer clears (BIP-174: all but UTXOs, finals, unknowns).
const IN_CLEARED_ON_FINALIZE: &[u8] =
    &[0x02, 0x03, 0x04, 0x05, 0x06, 0x0a, 0x0b, 0x0c, 0x0d, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];

/// Same words as the Ethereum / Sui warning (`Badge::RecipientNotSelf`).
pub const RECIPIENT_NOT_SELF: &str = "Recipient is not your account";
/// Fee above which the review needs a typed "yes" (0.002 BTC).
pub const FEE_TYPED_ABOVE: u64 = 200_000;

/// Errors, as bridge error codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsbtError {
    /// Not a well-formed BIP-174 v0 PSBT (bad magic, encoding, counts, duplicates, trailing bytes).
    Malformed(&'static str),
    /// PSBT version 2 (or any version but 0).
    Version2,
    MissingUtxo(usize),
    /// Input has no `non_witness_utxo` (full previous transaction).
    MissingPrevTx(usize),
    BadUtxo(usize),
    UnsupportedSighash(usize),
    NoInputsOurs,
    NegativeFee,
}

impl PsbtError {
    pub fn code(&self) -> &'static str {
        match self {
            PsbtError::Malformed(_) => "bad_psbt",
            PsbtError::Version2 => "psbt_v2_unsupported",
            PsbtError::MissingUtxo(_) => "psbt_missing_utxo",
            PsbtError::MissingPrevTx(_) => "psbt_missing_prev_tx",
            PsbtError::BadUtxo(_) => "psbt_bad_utxo",
            PsbtError::UnsupportedSighash(_) => "psbt_unsupported_sighash",
            PsbtError::NoInputsOurs => "psbt_no_inputs_ours",
            PsbtError::NegativeFee => "psbt_bad_fee",
        }
    }
}

type Map = Vec<(Vec<u8>, Vec<u8>)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    /// Prevout txid in internal (serialized) byte order.
    pub prev_txid: [u8; 32],
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tx {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub witnesses: Vec<Vec<Vec<u8>>>,
    pub locktime: u32,
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], PsbtError> {
        let end = self.p.checked_add(n).ok_or(PsbtError::Malformed("length overflow"))?;
        if end > self.b.len() {
            return Err(PsbtError::Malformed("truncated"));
        }
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }

    fn u8(&mut self) -> std::result::Result<u8, PsbtError> { Ok(self.take(1)?[0]) }

    fn u32(&mut self) -> std::result::Result<u32, PsbtError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> std::result::Result<u64, PsbtError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    /// Minimal CompactSize only.
    fn compact(&mut self) -> std::result::Result<u64, PsbtError> {
        let n = match self.u8()? {
            0xfd => {
                let v = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64;
                if v < 0xfd {
                    return Err(PsbtError::Malformed("non-minimal compact size"));
                }
                v
            }
            0xfe => {
                let v = self.u32()? as u64;
                if v <= 0xffff {
                    return Err(PsbtError::Malformed("non-minimal compact size"));
                }
                v
            }
            0xff => {
                let v = self.u64()?;
                if v <= 0xffff_ffff {
                    return Err(PsbtError::Malformed("non-minimal compact size"));
                }
                v
            }
            b => b as u64,
        };
        Ok(n)
    }

    fn var_bytes(&mut self) -> std::result::Result<&'a [u8], PsbtError> {
        let n = self.compact()?;
        if n > self.b.len() as u64 {
            return Err(PsbtError::Malformed("truncated"));
        }
        self.take(n as usize)
    }

    fn done(&self) -> bool { self.p == self.b.len() }
}

impl Tx {
    /// Parse a transaction (legacy or segwit serialization). With
    /// `allow_witness == false` the segwit marker is refused.
    pub fn parse(bytes: &[u8], allow_witness: bool) -> std::result::Result<Tx, PsbtError> {
        let mut r = Reader { b: bytes, p: 0 };
        let version = r.u32()?;
        let mut segwit = false;
        if r.b.get(r.p) == Some(&0x00) {
            if !allow_witness {
                return Err(PsbtError::Malformed("unsigned tx has witness"));
            }
            r.take(1)?;
            if r.u8()? != 0x01 {
                return Err(PsbtError::Malformed("bad segwit flag"));
            }
            segwit = true;
        }
        let n_in = r.compact()?;
        if n_in == 0 || n_in > 10_000 {
            return Err(PsbtError::Malformed("bad input count"));
        }
        let mut inputs = Vec::new();
        for _ in 0..n_in {
            let mut prev_txid = [0u8; 32];
            prev_txid.copy_from_slice(r.take(32)?);
            let vout = r.u32()?;
            let script_sig = r.var_bytes()?.to_vec();
            let sequence = r.u32()?;
            inputs.push(TxIn { prev_txid, vout, script_sig, sequence });
        }
        let n_out = r.compact()?;
        if n_out > 10_000 {
            return Err(PsbtError::Malformed("bad output count"));
        }
        let mut outputs = Vec::new();
        for _ in 0..n_out {
            let value = r.u64()?;
            let script_pubkey = r.var_bytes()?.to_vec();
            outputs.push(TxOut { value, script_pubkey });
        }
        let mut witnesses = Vec::new();
        if segwit {
            for _ in 0..n_in {
                let n = r.compact()?;
                let mut items = Vec::new();
                for _ in 0..n {
                    items.push(r.var_bytes()?.to_vec());
                }
                witnesses.push(items);
            }
        }
        let locktime = r.u32()?;
        if !r.done() {
            return Err(PsbtError::Malformed("trailing bytes in tx"));
        }
        Ok(Tx { version, inputs, outputs, witnesses, locktime })
    }

    /// Serialization without witnesses (what the txid hashes).
    pub fn serialize_stripped(&self) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&self.version.to_le_bytes());
        write_compact_size(self.inputs.len() as u64, &mut t);
        for i in &self.inputs {
            t.extend_from_slice(&i.prev_txid);
            t.extend_from_slice(&i.vout.to_le_bytes());
            write_var_bytes(&i.script_sig, &mut t);
            t.extend_from_slice(&i.sequence.to_le_bytes());
        }
        write_compact_size(self.outputs.len() as u64, &mut t);
        for o in &self.outputs {
            t.extend_from_slice(&o.value.to_le_bytes());
            write_var_bytes(&o.script_pubkey, &mut t);
        }
        t.extend_from_slice(&self.locktime.to_le_bytes());
        t
    }

    /// Network serialization with the given per-input witness stacks.
    fn serialize_with_witness(&self, witness: &[Vec<u8>]) -> Vec<u8> {
        let stripped = self.serialize_stripped();
        let mut t = Vec::new();
        t.extend_from_slice(&stripped[..4]);
        t.extend_from_slice(&[0x00, 0x01]);
        t.extend_from_slice(&stripped[4..stripped.len() - 4]);
        for w in witness {
            t.extend_from_slice(w);
        }
        t.extend_from_slice(&self.locktime.to_le_bytes());
        t
    }

    /// Txid in display (big-endian) hex.
    pub fn txid(&self) -> String {
        let mut h = sha256d(&self.serialize_stripped());
        h.reverse();
        hex::encode(h)
    }
}

#[derive(Debug, Clone)]
pub struct Psbt {
    global: Map,
    pub tx: Tx,
    inputs: Vec<Map>,
    outputs: Vec<Map>,
}

/// Most key-value entries in one PSBT map.
pub const MAX_MAP_ENTRIES: usize = 1000;
/// Most key-value entries in a whole PSBT (all maps together).
pub const MAX_TOTAL_ENTRIES: usize = 4000;

/// Read one map. `budget` is what is left of MAX_TOTAL_ENTRIES. Duplicate
/// keys are found with a set (O(n log n)), so a hostile PSBT cannot make
/// parsing quadratic.
fn read_map(r: &mut Reader, budget: &mut usize) -> std::result::Result<Map, PsbtError> {
    let mut m: Map = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let key = r.var_bytes()?;
        if key.is_empty() {
            return Ok(m);
        }
        let val = r.var_bytes()?;
        if m.len() >= MAX_MAP_ENTRIES || *budget == 0 {
            return Err(PsbtError::Malformed("too many entries"));
        }
        *budget -= 1;
        if !seen.insert(key) {
            return Err(PsbtError::Malformed("duplicate key"));
        }
        m.push((key.to_vec(), val.to_vec()));
    }
}

fn write_map(m: &Map, out: &mut Vec<u8>) {
    for (k, v) in m {
        write_var_bytes(k, out);
        write_var_bytes(v, out);
    }
    out.push(0x00);
}

fn get<'a>(m: &'a Map, key: &[u8]) -> Option<&'a [u8]> {
    m.iter().find(|(k, _)| k.as_slice() == key).map(|(_, v)| v.as_slice())
}

fn has_type(m: &Map, t: u8) -> bool { m.iter().any(|(k, _)| k.first() == Some(&t)) }

fn parse_txout(v: &[u8]) -> std::result::Result<TxOut, PsbtError> {
    let mut r = Reader { b: v, p: 0 };
    let value = r.u64()?;
    let script_pubkey = r.var_bytes()?.to_vec();
    if !r.done() {
        return Err(PsbtError::Malformed("witness_utxo trailing bytes"));
    }
    Ok(TxOut { value, script_pubkey })
}

impl Psbt {
    pub fn parse(bytes: &[u8]) -> std::result::Result<Psbt, PsbtError> {
        if bytes.len() < 5 || &bytes[..5] != MAGIC {
            return Err(PsbtError::Malformed("bad magic"));
        }
        let mut r = Reader { b: bytes, p: 5 };
        let mut budget = MAX_TOTAL_ENTRIES;
        let global = read_map(&mut r, &mut budget)?;
        if let Some(v) = get(&global, &[GLOBAL_VERSION]) {
            if v != [0, 0, 0, 0] {
                return Err(PsbtError::Version2);
            }
        }
        if global.iter().any(|(k, _)| k.first() == Some(&GLOBAL_VERSION) && k.len() != 1) {
            return Err(PsbtError::Malformed("bad version key"));
        }
        let txb = match get(&global, &[GLOBAL_UNSIGNED_TX]) {
            Some(t) => t,
            None if has_type(&global, 0x02) || has_type(&global, 0x04) => return Err(PsbtError::Version2),
            None => return Err(PsbtError::Malformed("no unsigned tx")),
        };
        if global.iter().any(|(k, _)| k.first() == Some(&GLOBAL_UNSIGNED_TX) && k.len() != 1) {
            return Err(PsbtError::Malformed("bad unsigned tx key"));
        }
        let tx = Tx::parse(txb, false)?;
        if tx.inputs.iter().any(|i| !i.script_sig.is_empty()) {
            return Err(PsbtError::Malformed("unsigned tx has scriptSig"));
        }
        let mut inputs = Vec::new();
        for _ in 0..tx.inputs.len() {
            inputs.push(read_map(&mut r, &mut budget)?);
        }
        let mut outputs = Vec::new();
        for _ in 0..tx.outputs.len() {
            outputs.push(read_map(&mut r, &mut budget)?);
        }
        if !r.done() {
            return Err(PsbtError::Malformed("trailing bytes"));
        }
        // Single-byte keys for the input fields we read.
        for m in &inputs {
            for t in
                [IN_NON_WITNESS_UTXO, IN_WITNESS_UTXO, IN_SIGHASH, IN_FINAL_SCRIPTSIG, IN_FINAL_SCRIPTWITNESS]
            {
                if m.iter().any(|(k, _)| k.first() == Some(&t) && k.len() != 1) {
                    return Err(PsbtError::Malformed("bad input key"));
                }
            }
        }
        Ok(Psbt { global, tx, inputs, outputs })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        write_map(&self.global, &mut out);
        for m in &self.inputs {
            write_map(m, &mut out);
        }
        for m in &self.outputs {
            write_map(m, &mut out);
        }
        out
    }

    /// Raw global entries (tests and tooling).
    #[allow(dead_code)]
    pub fn global_entries_mut(&mut self) -> &mut Vec<(Vec<u8>, Vec<u8>)> { &mut self.global }

    /// Raw entries of input `i` (tests and tooling).
    #[allow(dead_code)]
    pub fn input_entries_mut(&mut self, i: usize) -> &mut Vec<(Vec<u8>, Vec<u8>)> { &mut self.inputs[i] }

    /// Raw entries of output `i` (tests and tooling).
    #[allow(dead_code)]
    pub fn output_entries_mut(&mut self, i: usize) -> &mut Vec<(Vec<u8>, Vec<u8>)> { &mut self.outputs[i] }

    /// The output input `i` spends, proven by the full previous transaction.
    fn input_utxo(&self, i: usize) -> std::result::Result<TxOut, PsbtError> {
        let m = &self.inputs[i];
        let nw = get(m, &[IN_NON_WITNESS_UTXO]).ok_or(PsbtError::MissingPrevTx(i))?;
        let prev = Tx::parse(nw, true).map_err(|_| PsbtError::BadUtxo(i))?;
        let txin = &self.tx.inputs[i];
        if sha256d(&prev.serialize_stripped()) != txin.prev_txid {
            return Err(PsbtError::BadUtxo(i));
        }
        let out = prev.outputs.get(txin.vout as usize).ok_or(PsbtError::BadUtxo(i))?.clone();
        if let Some(wu) = get(m, &[IN_WITNESS_UTXO]) {
            if parse_txout(wu).map_err(|_| PsbtError::BadUtxo(i))? != out {
                return Err(PsbtError::BadUtxo(i));
            }
        }
        if out.value > MAX_MONEY {
            return Err(PsbtError::BadUtxo(i));
        }
        Ok(out)
    }

    fn is_final(&self, i: usize) -> bool {
        has_type(&self.inputs[i], IN_FINAL_SCRIPTSIG) || has_type(&self.inputs[i], IN_FINAL_SCRIPTWITNESS)
    }
}

/// P2WPKH scriptPubKey for a compressed public key.
pub fn p2wpkh_script(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(pubkey_hash);
    s
}

/// A standard scriptPubKey as an address for `network`, else None.
pub fn script_address(spk: &[u8], network: BtcNetwork) -> Option<String> {
    match spk {
        [0x00, 0x14, rest @ ..] if rest.len() == 20 => encode_segwit(network, 0, rest).ok(),
        [0x00, 0x20, rest @ ..] if rest.len() == 32 => encode_segwit(network, 0, rest).ok(),
        [0x51, 0x20, rest @ ..] if rest.len() == 32 => encode_segwit(network, 1, rest).ok(),
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => {
            Some(base58check(network.p2pkh_version(), h))
        }
        [0xa9, 0x14, h @ .., 0x87] if h.len() == 20 => Some(base58check(network.p2sh_version(), h)),
        _ => None,
    }
}

fn base58check(version: u8, payload: &[u8]) -> String {
    let mut v = vec![version];
    v.extend_from_slice(payload);
    let c = sha256d(&v);
    v.extend_from_slice(&c[..4]);
    bs58::encode(v).into_string()
}

/// The wallet's keys for one BIP-84 account, as far as the review needs them
/// (public data only).
#[derive(Debug, Clone)]
pub struct OurKeys {
    /// hash160 of the first receive key (`/0/0`): matched even without
    /// derivation info in the PSBT.
    pub first_pkh: [u8; 20],
    pub master_fingerprint: [u8; 4],
    pub coin_type: u32,
    pub account: u32,
    /// Account key (m/84'/c'/a'); None: only `/0/0` is recognised.
    pub account_xpub: Option<Xpub>,
}

const H: u32 = 0x8000_0000;

impl OurKeys {
    /// Only the first receive key (no xpub known).
    pub fn first_only(first_pkh: [u8; 20]) -> Self {
        OurKeys { first_pkh, master_fingerprint: [0; 4], coin_type: 0, account: 0, account_xpub: None }
    }

    /// (chain, index) when `spk` is P2WPKH to one of our keys: the /0/0 key,
    /// or a key proven by a bip32_derivation entry (type `deriv_type` in `m`)
    /// with our fingerprint and account path that the account xpub reproduces.
    fn match_script(&self, spk: &[u8], m: &Map, deriv_type: u8) -> Option<(u32, u32)> {
        if spk.len() != 22 || spk[0] != 0x00 || spk[1] != 0x14 {
            return None;
        }
        if spk[2..] == self.first_pkh {
            return Some((0, 0));
        }
        let xpub = self.account_xpub.as_ref()?;
        for (k, v) in m.iter() {
            if k.len() != 34 || k[0] != deriv_type || v.len() != 4 + 5 * 4 {
                continue;
            }
            if v[..4] != self.master_fingerprint {
                continue;
            }
            let path: Vec<u32> =
                v[4..].chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
            if path[0] != 84 | H || path[1] != self.coin_type | H || path[2] != self.account | H {
                continue;
            }
            let (chain, index) = (path[3], path[4]);
            if chain > 1 || index >= MAX_INDEX {
                continue;
            }
            match xpub.derive_address_key(chain, index) {
                Ok(pk) if pk[..] == k[1..] && hash160(&pk)[..] == spk[2..] => return Some((chain, index)),
                _ => {}
            }
        }
        None
    }
}

fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    use sha2::{Digest, Sha256};
    Ripemd160::digest(Sha256::digest(data)).into()
}

/// "address #3" / "change address #1" for a path below the account.
pub fn path_label(path: (u32, u32)) -> String {
    match path {
        (0, i) => format!("address #{}", i),
        (_, i) => format!("change address #{}", i),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputView {
    /// "txid:vout" (txid in display order).
    pub prevout: String,
    pub value: u64,
    /// Pays to our key (signed by us unless already final).
    pub ours: bool,
    pub already_final: bool,
    /// (chain, index) of our key below the account.
    pub path: Option<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputView {
    pub address: Option<String>,
    pub script_hex: String,
    pub value: u64,
    pub change: bool,
    /// (chain, index) when it pays to one of our keys.
    pub path: Option<(u32, u32)>,
    /// What the device recognised this output as (e.g. a Hashi deposit for
    /// the wallet's own Sui address), set by the caller after `review`.
    pub label: Option<String>,
}

/// Label every output paying to `script` (e.g. the wallet's Hashi deposit
/// address). Returns how many outputs matched.
pub fn label_outputs(r: &mut PsbtReview, script: &[u8], label: &str) -> usize {
    let want = hex::encode(script);
    let mut n = 0;
    for o in r.outputs.iter_mut().filter(|o| o.script_hex == want) {
        o.label = Some(label.to_string());
        n += 1;
    }
    n
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtReview {
    pub inputs: Vec<InputView>,
    pub outputs: Vec<OutputView>,
    pub total_in: u64,
    pub total_out: u64,
    pub fee: u64,
    /// Outputs not paying back to us.
    pub send: u64,
    pub change: u64,
    pub vsize: u64,
    pub locktime: u32,
    /// Input indexes we will sign.
    pub to_sign: Vec<usize>,
    /// Why a typed "yes" is needed (empty: Yes/No is enough).
    pub warnings: Vec<String>,
}

/// Estimated vsize after signing: P2WPKH witnesses for unsigned inputs,
/// actual ones for inputs already final.
fn estimate_vsize(p: &Psbt) -> u64 {
    let base = p.tx.serialize_stripped().len() as u64;
    let mut witness: u64 = 2; // marker + flag
    for (i, m) in p.inputs.iter().enumerate() {
        match get(m, &[IN_FINAL_SCRIPTWITNESS]) {
            Some(w) if p.is_final(i) => witness += w.len() as u64,
            _ => witness += 1 + 1 + 72 + 1 + 33,
        }
    }
    (base * 4 + witness + 3) / 4
}

/// Check and summarise a PSBT for the account `keys`. `own` holds the
/// addresses of the other wallets on this device. An output that pays
/// neither needs the typed "yes", as on Ethereum and Sui.
pub fn review(
    p: &Psbt,
    keys: &OurKeys,
    own: &[String],
    network: BtcNetwork,
) -> std::result::Result<PsbtReview, PsbtError> {
    let mut inputs = Vec::new();
    let mut to_sign = Vec::new();
    let mut total_in: u64 = 0;
    for (i, txin) in p.tx.inputs.iter().enumerate() {
        let utxo = p.input_utxo(i)?;
        let final_ = p.is_final(i);
        let path = keys.match_script(&utxo.script_pubkey, &p.inputs[i], IN_BIP32_DERIVATION);
        let ours = path.is_some();
        if ours && !final_ {
            if let Some(sh) = get(&p.inputs[i], &[IN_SIGHASH]) {
                if sh != [1, 0, 0, 0] {
                    return Err(PsbtError::UnsupportedSighash(i));
                }
            }
            to_sign.push(i);
        }
        total_in = total_in.checked_add(utxo.value).ok_or(PsbtError::Malformed("amount overflow"))?;
        let mut txid = txin.prev_txid;
        txid.reverse();
        inputs.push(InputView {
            prevout: format!("{}:{}", hex::encode(txid), txin.vout),
            value: utxo.value,
            ours,
            already_final: final_,
            path,
        });
    }
    if to_sign.is_empty() {
        return Err(PsbtError::NoInputsOurs);
    }
    let mut outputs = Vec::new();
    let (mut total_out, mut send, mut change) = (0u64, 0u64, 0u64);
    let mut to_others = false;
    for (j, o) in p.tx.outputs.iter().enumerate() {
        if o.value > MAX_MONEY {
            return Err(PsbtError::Malformed("output amount over 21M BTC"));
        }
        total_out = total_out.checked_add(o.value).ok_or(PsbtError::Malformed("amount overflow"))?;
        let path = keys.match_script(&o.script_pubkey, &p.outputs[j], OUT_BIP32_DERIVATION);
        let is_change = path.is_some();
        if is_change {
            change += o.value;
        } else {
            send += o.value;
        }
        let address = script_address(&o.script_pubkey, network);
        let other_wallet = !is_change && address.as_ref().map_or(false, |a| own.contains(a));
        to_others |= !is_change && !other_wallet;
        outputs.push(OutputView {
            address,
            script_hex: hex::encode(&o.script_pubkey),
            value: o.value,
            change: is_change,
            path,
            label: other_wallet.then(|| "you (another account)".to_string()),
        });
    }
    let fee = total_in.checked_sub(total_out).ok_or(PsbtError::NegativeFee)?;
    let mut warnings = Vec::new();
    if to_others {
        warnings.push(RECIPIENT_NOT_SELF.into());
    }
    let foreign = inputs.iter().filter(|i| !i.ours).count();
    if foreign > 0 {
        warnings.push(format!("{} input(s) are NOT yours: someone else adds their coins", foreign));
    }
    if send > 0 && fee.saturating_mul(10) > send {
        warnings.push("Network fee is more than 10% of the amount sent".into());
    }
    let far: Vec<u32> = outputs
        .iter()
        .filter_map(|o| o.path)
        .filter(|&(_, i)| i > CHANGE_INDEX_WARN)
        .map(|(_, i)| i)
        .collect();
    if let Some(i) = far.iter().max() {
        warnings
            .push(format!("Change goes to address #{}, far past any used one: wallets may not find it", i));
    }
    if fee > FEE_TYPED_ABOVE {
        warnings
            .push(format!("HIGH NETWORK FEE: {}", format!("{} BTC", super::units::format_sats_as_btc(fee))));
    }
    Ok(PsbtReview {
        inputs,
        outputs,
        total_in,
        total_out,
        fee,
        send,
        change,
        vsize: estimate_vsize(p),
        locktime: p.tx.locktime,
        to_sign,
        warnings,
    })
}

/// Review text for the device screen.
pub fn render(r: &PsbtReview, network: BtcNetwork) -> String {
    let format_btc = |v: u64| format!("{} BTC", super::units::format_sats_as_btc(v));
    let mut s = String::new();
    for w in &r.warnings {
        s.push_str(&format!("WARNING: {}\n", w));
    }
    if !r.warnings.is_empty() {
        s.push('\n');
    }
    s.push_str(&format!("Network: {}\n\n", network.name()));
    s.push_str(&format!("You send: {}\n", format_btc(r.send)));
    let rate10 = if r.vsize > 0 { r.fee.saturating_mul(10) / r.vsize } else { 0 };
    s.push_str(&format!(
        "Network fee: {}\n({} sats, ~{}.{} sat/vB, ~{} vB)\n",
        format_btc(r.fee),
        r.fee,
        rate10 / 10,
        rate10 % 10,
        r.vsize
    ));
    if r.change > 0 {
        s.push_str(&format!("Change back to you: {}\n", format_btc(r.change)));
    }
    if r.locktime != 0 {
        s.push_str(&format!("Locktime: {}\n", r.locktime));
    }
    s.push_str(&format!("\nOutputs ({}):\n", r.outputs.len()));
    for (i, o) in r.outputs.iter().enumerate() {
        let to = o.address.clone().unwrap_or_else(|| format!("script {}", o.script_hex));
        s.push_str(&format!("#{} {}\n{}\n", i, format_btc(o.value), to));
        match o.path {
            Some((0, 0)) => s.push_str("change: back to you\n"),
            Some(p) => s.push_str(&format!("back to you ({})\n", path_label(p))),
            None => {}
        }
        if let Some(l) = &o.label {
            s.push_str(&format!("{}\n", l));
        }
    }
    s.push_str(&format!("\nInputs ({}):\n", r.inputs.len()));
    for (i, inp) in r.inputs.iter().enumerate() {
        let mine = |w: &str| match inp.path {
            Some(p) if p != (0, 0) => format!("{}, {}", w, path_label(p)),
            _ => w.to_string(),
        };
        let who = match (inp.ours, inp.already_final) {
            (true, false) => mine("yours"),
            (true, true) => mine("yours (already signed)"),
            (false, true) => "NOT yours (signed by someone else)".to_string(),
            (false, false) => "NOT yours (not signed)".to_string(),
        };
        s.push_str(&format!("#{} {}\n{}\n{}\n", i, format_btc(inp.value), inp.prevout, who));
    }
    s
}

#[derive(Debug, Clone)]
pub struct Signed {
    pub psbt: Vec<u8>,
    pub signed_inputs: Vec<usize>,
    /// Network tx and txid when the PSBT was finalized.
    pub tx_hex: Option<String>,
    pub txid: Option<String>,
}

/// BIP-143 SIGHASH_ALL digest of P2WPKH input `index` worth `value`.
pub fn bip143_sighash(tx: &Tx, index: usize, pubkey_hash: &[u8; 20], value: u64) -> [u8; 32] {
    let mut prevouts = Vec::new();
    let mut sequences = Vec::new();
    for i in &tx.inputs {
        prevouts.extend_from_slice(&i.prev_txid);
        prevouts.extend_from_slice(&i.vout.to_le_bytes());
        sequences.extend_from_slice(&i.sequence.to_le_bytes());
    }
    let mut outputs = Vec::new();
    for o in &tx.outputs {
        outputs.extend_from_slice(&o.value.to_le_bytes());
        write_var_bytes(&o.script_pubkey, &mut outputs);
    }
    let mut script_code = vec![0x76, 0xa9, 0x14];
    script_code.extend_from_slice(pubkey_hash);
    script_code.extend_from_slice(&[0x88, 0xac]);
    let input = &tx.inputs[index];
    let mut pre = Vec::new();
    pre.extend_from_slice(&tx.version.to_le_bytes());
    pre.extend_from_slice(&sha256d(&prevouts));
    pre.extend_from_slice(&sha256d(&sequences));
    pre.extend_from_slice(&input.prev_txid);
    pre.extend_from_slice(&input.vout.to_le_bytes());
    write_var_bytes(&script_code, &mut pre);
    pre.extend_from_slice(&value.to_le_bytes());
    pre.extend_from_slice(&input.sequence.to_le_bytes());
    pre.extend_from_slice(&sha256d(&outputs));
    pre.extend_from_slice(&tx.locktime.to_le_bytes());
    pre.extend_from_slice(&1u32.to_le_bytes());
    sha256d(&pre)
}

/// Sign the inputs `review` selected, each with the key `key_for(chain,
/// index)` returns for its path. With `finalize`, and when every input is
/// ours and now signed, finalize them and extract the network tx.
pub fn sign(
    p: &mut Psbt,
    rv: &PsbtReview,
    key_for: &dyn Fn(u32, u32) -> Result<BtcSigner>,
    finalize: bool,
) -> Result<Signed> {
    let mut sigs = Vec::new();
    for &i in &rv.to_sign {
        let (chain, index) =
            rv.inputs[i].path.ok_or_else(|| CryptoError::Other("input without a path".into()))?;
        let signer = key_for(chain, index)?;
        // The derived key must own the input the review matched.
        let spk = p.input_utxo(i).map_err(|e| CryptoError::Other(e.code().into()))?.script_pubkey;
        if spk != p2wpkh_script(&signer.pubkey_hash()) {
            return Err(CryptoError::Other("derived key does not own this input".into()));
        }
        let pubkey = signer.public_key();
        let value = rv.inputs[i].value;
        let (sig, _) = signer.sign_digest(&bip143_sighash(&p.tx, i, &signer.pubkey_hash(), value))?;
        let mut der = sig.to_der().as_bytes().to_vec();
        der.push(0x01);
        let mut sig_key = vec![IN_PARTIAL_SIG];
        sig_key.extend_from_slice(&pubkey);
        let m = &mut p.inputs[i];
        match m.iter_mut().find(|(k, _)| *k == sig_key) {
            Some(e) => e.1 = der.clone(),
            None => m.push((sig_key, der.clone())),
        }
        sigs.push((i, der, pubkey));
    }
    let all_ours = rv.to_sign.len() == p.tx.inputs.len();
    let (mut tx_hex, mut txid) = (None, None);
    if finalize && all_ours {
        let mut witnesses = Vec::new();
        for (i, der, pubkey) in &sigs {
            let mut w = Vec::new();
            write_compact_size(2, &mut w);
            write_var_bytes(der, &mut w);
            write_var_bytes(pubkey, &mut w);
            let m = &mut p.inputs[*i];
            m.retain(|(k, _)| !k.first().map(|t| IN_CLEARED_ON_FINALIZE.contains(t)).unwrap_or(false));
            m.push((vec![IN_FINAL_SCRIPTWITNESS], w.clone()));
            witnesses.push(w);
        }
        tx_hex = Some(hex::encode(p.tx.serialize_with_witness(&witnesses)));
        txid = Some(p.tx.txid());
    }
    if sigs.is_empty() {
        return Err(CryptoError::Other("nothing to sign".into()));
    }
    Ok(Signed { psbt: p.serialize(), signed_inputs: rv.to_sign.clone(), tx_hex, txid })
}

/// Upper bound of the bridge result size (JSON) for `p`: the PSBT grows by
/// at most a partial signature (or final witness) per input, and the
/// extracted tx is at most the unsigned tx plus a witness per input.
pub fn result_size_upper_bound(p: &Psbt, psbt_len: usize) -> usize {
    let n = p.tx.inputs.len();
    let psbt = psbt_len + n * (1 + 34 + 1 + 73 + 1 + 1 + 73 + 1 + 33);
    let tx = p.tx.serialize_stripped().len() + 2 + n * 110;
    (psbt + 2) / 3 * 4 + tx * 2 + 64 * 2 + 200
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_framing() {
        assert_eq!(Psbt::parse(b"psbu\xff\x00").unwrap_err(), PsbtError::Malformed("bad magic"));
        assert!(matches!(Psbt::parse(b"psbt\xff\x00").unwrap_err(), PsbtError::Malformed(_)));
    }
}
