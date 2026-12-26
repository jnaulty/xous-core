//! Wallet bridge protocol (v1 and v2): host <-> device signing requests over USB.
//!
//! Transport: CTAPHID vendor commands on the vault's FIDO interface (no USB
//! mode switch; coexists with FIDO2/U2F). One CTAPHID message carries one JSON
//! document (max 7609 bytes, the CTAPHID message limit). Hosted builds also
//! listen on a Unix socket ($XDG_RUNTIME_DIR/vault-bridge.sock, mode 0600).
//!
//!   0x75 WALLET_REQUEST  host -> {"v":1,"method":..,"params":{..},"origin":".."}
//!                        device -> immediate result (get_info) or
//!                                  {"v":1,"status":"pending","request":<id>}
//!   0x76 WALLET_POLL     host -> {"v":1,"request":<id>[,"cancel":true]}
//!                        device -> {"v":1,"status":"pending"} |
//!                                  {"v":1,"status":"ok","result":{..}} |
//!                                  {"v":1,"status":"rejected"} |
//!                                  {"v":1,"status":"error","error":".."}
//!
//! The USB thread never blocks on the user: it validates and queues the
//! request, the UI thread asks for approval (and the wallet password), and the
//! host polls. One request is in flight at a time; a new one while busy gets
//! `{"status":"error","error":"busy"}`.
//!
//! A finished result stays readable (repeat polls return it again) until the
//! next request replaces it. `"cancel":true` drops a request: at once if it is
//! not on screen yet, otherwise the device stops before asking for the
//! password and nothing is signed; polls then answer error "cancelled".
//! A request expires the same way after REQUEST_TTL (error "expired").
//!
//! Optional `params.address` on signing requests names the account the host
//! expects. With several wallets it picks the one whose remembered address
//! matches; if none matches (or the signing key's address differs) the device
//! answers error "wrong_account" without signing. The review always names the
//! wallet that will sign.
//!
//! `get_xpub {chain:"btc", account?}` (v2): the BIP-84 account xpub, master
//! fingerprint and receive/change descriptors, after a Yes/No on the device.
//!
//! `show_address {chain, address}` (no password) shows one of the device's
//! own addresses with its QR code, path and public key and asks whether it
//! matches the computer's; yes -> `{.., "matches": true}`, no -> "rejected",
//! an address no wallet here has -> "wrong_account" with an on-screen warning.
//!
//! Errors from the approval UI: "rejected" status (the user said no or
//! cancelled), "wrong_password" (three wrong passwords), "cancelled",
//! "expired", "wrong_account", "no_wallet", "no_wallet_for_chain" (wallets
//! exist but none lists the request's chain among its networks),
//! "sender_mismatch".
//!
//! Replies that would not fit one CTAPHID message become error
//! "reply_too_large"; error details are printable ASCII, ≤ 160 characters.
//! `origin` must be printable ASCII, ≤ 64 characters ("bad_origin").
//!
//! Trust model: the host is untrusted. The device re-parses and displays
//! everything it signs; `origin` is shown but labelled "reported by host"
//! because the device cannot verify it.
//!
//! Sui ML-DSA-65 (post-quantum) account: chain "sui-mldsa65" for get_accounts
//! (public_keys: 1,952-byte key, hex), show_address and sign_message (base64
//! 0x07 || sig || pubkey, plus "scheme":"mldsa65"). sign_transaction always uses
//! chain "sui": the device signs with the wallet key whose address is the
//! transaction's sender (Ed25519 or ML-DSA-65).
//!
//! Methods (params):
//!   get_info        {}                                        -> immediate
//!   get_accounts    {chain}                                   -> {accounts:[addr]}
//!   sign_message    {chain, message_hex, format?}             -> {signature, address}
//!                   eth: EIP-191 personal_sign (0x r||s||v hex)
//!                   btc: format "bip322" (default) | "legacy" (base64)
//!                   sui: Sui PersonalMessage (base64 flag||sig||pubkey)
//!   sign_typed_data {chain:"eth", typed_data:{EIP-712 v4 JSON}} -> {signature, address}
//!
//! Protocol v2 (requests with "v":2; v1 requests keep working):
//!   blob_put         {blob:<sha256 hex>, offset, total, data_b64} -> immediate {received}
//!                    Stages payloads bigger than one CTAPHID message. RAM only,
//!                    at most 2 blobs staged, ≤ 256 KiB declared in total (a new
//!                    blob evicts the oldest), chunks in order; the finished
//!                    blob must hash to its name.
//!   sign_transaction eth: {chain:"eth", tx_hex | blob}
//!                         unsigned EIP-1559 payload (0x02 || rlp(...)) -> {address, raw_tx, tx_hash}
//!                    sui: {chain:"sui", tx_b64 | blob, objects_b64?:[..] | objects_blob?, signer?}
//!                         TransactionData BCS (+ the owned objects it uses,
//!                         for amounts) -> {address, signature, digest}
//!                         signer:"mldsa65": the sender is this wallet's Ed25519
//!                         address and has the wallet's ML-DSA-65 address as an
//!                         address alias; sign with the ML-DSA key ->
//!                         {address (the sender), signer, signature, digest, scheme}
//!                    objects_blob = concatenation of (u32 LE length || object BCS).
//!   sign_psbt        {chain:"btc", psbt_b64 | blob, finalize?:bool (default true), address?}
//!                    BIP-174 v0 PSBT. Signs (SIGHASH_ALL, BIP-143) every input whose
//!                    witness_utxo pays to the wallet's P2WPKH key at the current
//!                    network's BIP-84 path; every input needs witness_utxo, and a
//!                    non_witness_utxo must match it. Review lists inputs (yours or
//!                    not), outputs (change marked), fee and fee rate; typed "yes" if
//!                    any input isn't ours, fee > 10% of the amount sent or > 0.002 BTC.
//!                    -> {psbt_b64, signed_inputs:[i], txid?, tx_hex?} (txid/tx_hex
//!                    when finalize and every input was ours). Errors: bad_psbt,
//!                    psbt_v2_unsupported, psbt_missing_utxo, psbt_bad_utxo,
//!                    psbt_unsupported_sighash, psbt_no_inputs_ours, psbt_bad_fee,
//!                    psbt_too_large (the result must fit one bridge message).
//!
//! Display packs (protocol v2, clear-signing spec §2.6):
//!   pack_install     {pack_b64 | blob}   BCS PackBundle -> {installed, replaced, removed, seq}
//!                    install screen + yes/no (typed "yes" if anything is replaced)
//!   pack_list        {}                  no approval (D5) -> {series:[..], signers:[..]}
//!   pack_remove      {protocol} | {all:true}             -> {removed}
//!   signer_add       refused over USB ("signer_add_on_device"): trust anchors
//!                    are added on the device (Crypto menu > Pack signers).
//!   signer_remove    {fingerprint}                       -> {removed}

use std::convert::TryFrom;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::eth::eip712::TypedData;

pub const PROTOCOL_VERSION: u64 = 2;
/// Largest staged blob.
pub const MAX_BLOB_BYTES: usize = 256 * 1024;
/// Most objects accepted with a Sui transaction.
pub const MAX_SUI_OBJECTS: usize = 64;
pub const MAX_MESSAGE_BYTES: usize = 7609;
/// Longest message accepted for sign_message (must fit on review screens).
pub const MAX_SIGN_MESSAGE_BYTES: usize = 2048;
/// Longest `origin` accepted (printable ASCII only): it is host text shown on
/// the review screen, so it must not crowd the review off the page.
pub const MAX_ORIGIN_CHARS: usize = 64;
/// Most blobs staged at once (a Sui transaction may use two: the transaction
/// and its objects).
pub const MAX_STAGED_BLOBS: usize = 2;
/// Longest error detail echoed to the host (keeps every error reply small).
pub const MAX_ERROR_CHARS: usize = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Eth,
    Btc,
    Sui,
    /// Sui ML-DSA-65 account (post-quantum; address = Blake2b(0x07 || pk)).
    /// Transactions are always sent as chain "sui": the device signs with the
    /// key whose address is the transaction's sender.
    SuiMlDsa,
}

impl Chain {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "eth" | "ethereum" => Some(Chain::Eth),
            "btc" | "bitcoin" => Some(Chain::Btc),
            "sui" => Some(Chain::Sui),
            "sui-mldsa65" => Some(Chain::SuiMlDsa),
            _ => None,
        }
    }

    /// Inverse of `key`, also accepting a BTC key with its network
    /// ("btc-testnet").
    pub fn parse_key(s: &str) -> Option<Self> {
        match s {
            "eth" => Some(Chain::Eth),
            "sui" => Some(Chain::Sui),
            "sui-mldsa65" => Some(Chain::SuiMlDsa),
            k if k == "btc" || k.starts_with("btc-") => Some(Chain::Btc),
            _ => None,
        }
    }

    /// Address-cache key ("eth", "sui"; BTC keys also carry the network).
    pub fn key(&self) -> &'static str {
        match self {
            Chain::Eth => "eth",
            Chain::Btc => "btc",
            Chain::Sui => "sui",
            Chain::SuiMlDsa => "sui-mldsa65",
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Chain::Eth => "Ethereum",
            Chain::Btc => "Bitcoin",
            Chain::Sui => "Sui",
            Chain::SuiMlDsa => "Sui (ML-DSA)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtcFormat {
    Bip322,
    Legacy,
}

/// Bytes given inline or staged with `blob_put` (resolved at submit time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    Inline(Vec<u8>),
    Blob([u8; 32]),
}

#[derive(Debug, Clone)]
pub enum Method {
    GetInfo,
    GetAccounts {
        chain: Chain,
    },
    /// Show one of the device's own addresses (params.address, required) with
    /// its public key and path, so the user can compare it with the computer.
    /// Bitcoin only: `index` (and `change`) name an address below the account
    /// (m/84'/c'/a'/{0|1}/index); without it, the first receive address.
    ShowAddress {
        chain: Chain,
        index: Option<u32>,
        change: bool,
    },
    /// The BIP-84 account xpub and output descriptors (watch-only export).
    GetXpub {
        account: Option<u32>,
    },
    /// The wallet's Hashi (hBTC) deposit address, derived on the device from
    /// a signed pack's Hashi keys and the wallet's own Sui address.
    /// `network`: the Bitcoin network the host expects (must be the device's).
    HashiDepositAddress {
        network: Option<String>,
    },
    SignMessage {
        chain: Chain,
        message: Vec<u8>,
        btc_format: BtcFormat,
    },
    SignTypedData {
        typed: TypedData,
    },
    /// Immediate: handled on the USB thread by `BridgeState::blob_put`.
    BlobPut {
        name: [u8; 32],
        offset: usize,
        total: usize,
        data: Vec<u8>,
    },
    SignTransaction {
        chain: Chain,
        tx: Payload,
        objects: Vec<Vec<u8>>,
        objects_blob: Option<[u8; 32]>,
        /// Sui only, `"signer":"mldsa65"`: sign for the sender (this wallet's
        /// Ed25519 address) with the wallet's ML-DSA-65 key, which the sender
        /// has made an address alias.
        pq_alias: bool,
    },
    /// BIP-174 v0 PSBT for the wallet's P2WPKH key (owner D8).
    SignPsbt {
        psbt: Payload,
        finalize: bool,
    },
    PackInstall {
        pack: Payload,
    },
    PackList,
    /// None = remove everything.
    PackRemove {
        protocol: Option<String>,
    },
    SignerAdd {
        name: String,
        key: [u8; 32],
    },
    SignerRemove {
        fingerprint: String,
    },
}

impl Method {
    pub fn name(&self) -> &'static str {
        match self {
            Method::GetInfo => "get_info",
            Method::GetAccounts { .. } => "get_accounts",
            Method::ShowAddress { .. } => "show_address",
            Method::GetXpub { .. } => "get_xpub",
            Method::HashiDepositAddress { .. } => "hashi_deposit_address",
            Method::SignMessage { .. } => "sign_message",
            Method::SignTypedData { .. } => "sign_typed_data",
            Method::BlobPut { .. } => "blob_put",
            Method::SignTransaction { .. } => "sign_transaction",
            Method::SignPsbt { .. } => "sign_psbt",
            Method::PackInstall { .. } => "pack_install",
            Method::PackList => "pack_list",
            Method::PackRemove { .. } => "pack_remove",
            Method::SignerAdd { .. } => "signer_add",
            Method::SignerRemove { .. } => "signer_remove",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub method: Method,
    /// Host-reported requester (e.g. "https://app.example.org"); unverified.
    pub origin: Option<String>,
    /// Optional `params.address`: the account the host expects to sign.
    /// Only picks which wallet answers (among those whose remembered address
    /// matches); it never changes what is signed or shown.
    pub account: Option<String>,
}

/// Error text as sent to the host: printable ASCII ('?' for anything else),
/// at most MAX_ERROR_CHARS characters (details may echo host input).
fn error_text(msg: &str) -> String {
    msg.chars().take(MAX_ERROR_CHARS).map(|c| if (' '..='~').contains(&c) { c } else { '?' }).collect()
}

pub fn error_response(msg: &str) -> Vec<u8> {
    json!({"v": PROTOCOL_VERSION, "status": "error", "error": error_text(msg)}).to_string().into_bytes()
}

/// A reply that would not fit one CTAPHID message (MAX_MESSAGE_BYTES) is
/// replaced by a short `reply_too_large` error, so the transport never drops
/// it (or hands the request to another vendor-command handler).
pub fn cap_reply(reply: Vec<u8>) -> Vec<u8> {
    if reply.len() > MAX_MESSAGE_BYTES { error_response("reply_too_large") } else { reply }
}

/// A display-pack signer the device trusts, as `get_info` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackSignerInfo {
    pub name: String,
    pub fingerprint: String,
    /// Built into the firmware (or the emulator's test key), not added by the user.
    pub builtin: bool,
}

pub fn info_response() -> Vec<u8> { info_response_with(&[]) }

/// `get_info`, including the trusted pack signers (public; no approval).
pub fn info_response_with(signers: &[PackSignerInfo]) -> Vec<u8> {
    json!({
        "v": PROTOCOL_VERSION,
        "status": "ok",
        "result": {
            "device": "precursor",
            "app": "vault",
            "protocol": PROTOCOL_VERSION,
            "protocols": [1, 2],
            "methods": [
                "get_info", "get_accounts", "show_address", "get_xpub", "hashi_deposit_address", "sign_message", "sign_typed_data", "blob_put", "sign_transaction", "sign_psbt",
                "pack_install", "pack_list", "pack_remove", "signer_add", "signer_remove"
            ],
            "chains": ["eth", "btc", "sui"],
            "eth_chain_ids": super::clear::chains::CHAINS.iter().map(|c| c.id).collect::<Vec<_>>(),
            "clear_signing": {"builtin": 1, "pack_format": super::clear::pack::FORMAT},
            "pack_signers": signers
                .iter()
                .map(|x| json!({"name": x.name, "fingerprint": x.fingerprint, "builtin": x.builtin}))
                .collect::<Vec<_>>(),
            // pack_install accepts single-press refreshes (owner decision P5).
            "pack_refresh": true
        }
    })
    .to_string()
    .into_bytes()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.len() % 2 != 0 {
        return None;
    }
    hex::decode(h).ok()
}

/// Parse a WALLET_REQUEST payload. Errors are protocol error strings for the host.
pub fn parse_request(payload: &[u8]) -> Result<Request, String> {
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err("too_large".into());
    }
    let v: Value = serde_json::from_slice(payload).map_err(|_| "bad_json".to_string())?;
    let version = match v.get("v").and_then(|x| x.as_u64()) {
        Some(n @ 1..=PROTOCOL_VERSION) => n,
        _ => return Err("unsupported_version".into()),
    };
    let origin = match v.get("origin") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            // Shown on screen: short, printable ASCII (no look-alike or
            // invisible Unicode, nothing wide enough to crowd the review).
            if s.len() > MAX_ORIGIN_CHARS || !s.bytes().all(|c| (0x20..0x7f).contains(&c)) {
                return Err("bad_origin".into());
            }
            Some(s.clone())
        }
        _ => return Err("bad_origin".into()),
    };
    let method = v.get("method").and_then(|m| m.as_str()).ok_or("missing_method")?;
    let params = v.get("params").cloned().unwrap_or(json!({}));
    let account = match params.get("address") {
        None | Some(Value::Null) => None,
        Some(Value::String(a))
            if !a.is_empty() && a.len() <= 100 && a.bytes().all(|c| c.is_ascii_alphanumeric()) =>
        {
            Some(a.clone())
        }
        _ => return Err("bad_address".into()),
    };
    let chain = || -> Result<Chain, String> {
        params
            .get("chain")
            .and_then(|c| c.as_str())
            .and_then(Chain::parse)
            .ok_or_else(|| "bad_chain".to_string())
    };
    let method = match method {
        "get_info" => Method::GetInfo,
        "get_accounts" => Method::GetAccounts { chain: chain()? },
        "show_address" => {
            if account.is_none() {
                return Err("bad_address".into());
            }
            let chain = chain()?;
            let index = match params.get("index") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(i) if chain == Chain::Btc && i < super::btc::xpub::MAX_INDEX as u64 => {
                        Some(i as u32)
                    }
                    _ => return Err("bad_params".into()),
                },
            };
            let change = match params.get("change") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) if index.is_some() || !*b => *b,
                _ => return Err("bad_params".into()),
            };
            Method::ShowAddress { chain, index, change }
        }
        "sign_message" => {
            let chain = chain()?;
            let message = params
                .get("message_hex")
                .and_then(|m| m.as_str())
                .and_then(decode_hex)
                .ok_or("bad_message_hex")?;
            if message.len() > MAX_SIGN_MESSAGE_BYTES {
                return Err("message_too_long".into());
            }
            let btc_format = match params.get("format").and_then(|f| f.as_str()) {
                None | Some("bip322") => BtcFormat::Bip322,
                Some("legacy") => BtcFormat::Legacy,
                Some(_) => return Err("bad_format".into()),
            };
            Method::SignMessage { chain, message, btc_format }
        }
        "sign_typed_data" => {
            if chain()? != Chain::Eth {
                return Err("bad_chain".into());
            }
            let td = params.get("typed_data").ok_or("missing_typed_data")?;
            let typed = TypedData::from_json(td).map_err(|e| format!("bad_typed_data: {}", e))?;
            // Fail now rather than after the user approves.
            typed.signing_hash().map_err(|e| format!("bad_typed_data: {}", e))?;
            Method::SignTypedData { typed }
        }
        "blob_put"
        | "sign_transaction"
        | "sign_psbt"
        | "get_xpub"
        | "hashi_deposit_address"
        | "pack_install"
        | "pack_list"
        | "pack_remove"
        | "signer_add"
        | "signer_remove"
            if version < 2 =>
        {
            return Err("unsupported_version".into());
        }
        "get_xpub" => {
            if chain()? != Chain::Btc {
                return Err("bad_chain".into());
            }
            let account = match params.get("account") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(a) if a < 0x8000_0000 => Some(a as u32),
                    _ => return Err("bad_params".into()),
                },
            };
            Method::GetXpub { account }
        }
        "hashi_deposit_address" => {
            let network = match params.get("network") {
                None | Some(Value::Null) => None,
                Some(Value::String(n)) if !n.is_empty() && n.len() <= 16 => Some(n.clone()),
                Some(_) => return Err("bad_params".into()),
            };
            Method::HashiDepositAddress { network }
        }
        "sign_psbt" => {
            if chain()? != Chain::Btc {
                return Err("bad_chain".into());
            }
            let psbt = match (params.get("psbt_b64").and_then(|t| t.as_str()), params.get("blob")) {
                (Some(t), None) => Payload::Inline(base64_decode(t).ok_or("bad_psbt")?),
                (None, Some(b)) => Payload::Blob(blob_name(Some(b)).ok_or("bad_blob")?),
                _ => return Err("bad_psbt".into()),
            };
            if let Payload::Inline(bytes) = &psbt {
                precheck_psbt(bytes)?;
            }
            let finalize = match params.get("finalize") {
                None | Some(Value::Null) => true,
                Some(Value::Bool(b)) => *b,
                _ => return Err("bad_params".into()),
            };
            Method::SignPsbt { psbt, finalize }
        }
        "pack_install" => {
            let pack = match (params.get("pack_b64").and_then(|t| t.as_str()), params.get("blob")) {
                (Some(t), None) => Payload::Inline(base64_decode(t).ok_or("bad_pack")?),
                (None, Some(b)) => Payload::Blob(blob_name(Some(b)).ok_or("bad_blob")?),
                _ => return Err("bad_pack".into()),
            };
            Method::PackInstall { pack }
        }
        "pack_list" => Method::PackList,
        "pack_remove" => match (params.get("protocol"), params.get("all")) {
            (Some(Value::String(p)), None) if !p.is_empty() && p.len() <= 24 => {
                Method::PackRemove { protocol: Some(p.clone()) }
            }
            (None, Some(Value::Bool(true))) => Method::PackRemove { protocol: None },
            _ => return Err("bad_params".into()),
        },
        "signer_add" => {
            let name = params.get("name").and_then(|n| n.as_str()).ok_or("bad_params")?;
            if name.is_empty() || name.len() > 24 || !name.bytes().all(|c| (0x20..0x7f).contains(&c)) {
                return Err("bad_name".into());
            }
            let key =
                params.get("pubkey_hex").and_then(|k| k.as_str()).and_then(decode_hex).ok_or("bad_key")?;
            let key: [u8; 32] =
                std::convert::TryInto::try_into(key.as_slice()).map_err(|_| "bad_key".to_string())?;
            ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| "bad_key".to_string())?;
            Method::SignerAdd { name: name.to_string(), key }
        }
        "signer_remove" => {
            let fp = params.get("fingerprint").and_then(|k| k.as_str()).ok_or("bad_params")?;
            if fp.len() != 16 || !fp.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("bad_params".into());
            }
            Method::SignerRemove { fingerprint: fp.to_ascii_lowercase() }
        }
        "blob_put" => {
            let name = blob_name(params.get("blob")).ok_or("bad_blob")?;
            let num = |k: &str| {
                params
                    .get(k)
                    .and_then(|x| x.as_u64())
                    .and_then(|x| usize::try_from(x).ok())
                    .ok_or_else(|| "bad_blob".to_string())
            };
            let (offset, total) = (num("offset")?, num("total")?);
            let data =
                params.get("data_b64").and_then(|d| d.as_str()).and_then(base64_decode).ok_or("bad_blob")?;
            if total > MAX_BLOB_BYTES {
                return Err("blob_too_large".into());
            }
            Method::BlobPut { name, offset, total, data }
        }
        "sign_transaction" => {
            let chain = chain()?;
            let tx = match chain {
                Chain::Eth => match (params.get("tx_hex").and_then(|t| t.as_str()), params.get("blob")) {
                    (Some(h), None) => Payload::Inline(decode_hex(h).ok_or("bad_tx")?),
                    (None, Some(b)) => Payload::Blob(blob_name(Some(b)).ok_or("bad_blob")?),
                    _ => return Err("bad_tx".into()),
                },
                Chain::Sui | Chain::SuiMlDsa => {
                    match (params.get("tx_b64").and_then(|t| t.as_str()), params.get("blob")) {
                        (Some(t), None) => Payload::Inline(base64_decode(t).ok_or("bad_tx")?),
                        (None, Some(b)) => Payload::Blob(blob_name(Some(b)).ok_or("bad_blob")?),
                        _ => return Err("bad_tx".into()),
                    }
                }
                Chain::Btc => return Err("bad_chain".into()),
            };
            // One Sui transaction path: the sender picks the key.
            let chain = if chain == Chain::SuiMlDsa { Chain::Sui } else { chain };
            // Catch malformed / refused ETH txs before bothering the user.
            if let (Chain::Eth, Payload::Inline(bytes)) = (chain, &tx) {
                precheck_eth_tx(bytes)?;
            }
            let mut objects = Vec::new();
            if let Some(list) = params.get("objects_b64") {
                if chain != Chain::Sui {
                    return Err("bad_objects".into());
                }
                for o in list.as_array().ok_or("bad_objects")? {
                    objects.push(o.as_str().and_then(base64_decode).ok_or("bad_objects")?);
                }
                if objects.len() > MAX_SUI_OBJECTS {
                    return Err("too_complex".into());
                }
            }
            let objects_blob = match params.get("objects_blob") {
                None => None,
                Some(b) if chain == Chain::Sui && objects.is_empty() => {
                    Some(blob_name(Some(b)).ok_or("bad_blob")?)
                }
                Some(_) => return Err("bad_objects".into()),
            };
            let pq_alias = match params.get("signer").map(|v| v.as_str()) {
                None => false,
                Some(Some("mldsa65")) if chain == Chain::Sui => true,
                _ => return Err("bad_signer".into()),
            };
            Method::SignTransaction { chain, tx, objects, objects_blob, pq_alias }
        }
        _ => return Err("unknown_method".into()),
    };
    Ok(Request { method, origin, account })
}

/// First lines of every request screen. The origin is host text (printable
/// ASCII, `MAX_ORIGIN_CHARS`), so its rows are quoted: padded with spaces it
/// could otherwise wrap into a row that reads like a device line.
pub fn request_header(origin: Option<&str>) -> String {
    format!(
        "WALLET REQUEST (USB)\nFrom (reported by host, unverified):\n{}\n\n",
        origin.map(super::display::quote_rows).unwrap_or_else(|| "(not given)".into())
    )
}

/// The review text for `sign_message` and whether it needs a typed "yes".
///
/// Host text is shown so it cannot pass for device text: the EIP-191
/// digest (Ethereum) comes BEFORE the message, so a message that contains a
/// fake "digest" line cannot take its place; anything but printable ASCII and
/// newlines (invisible, bidi, look-alike Unicode) is shown escaped
/// (`\u{200b}`) under a warning badge, and then a typed "yes" is required.
/// Every row of the message is headed by "| " (`display::quote_rows`), so no
/// line of it can pass for a warning or for the end-of-message line.
/// Binary messages (not UTF-8, or with control characters) are shown in hex.
pub fn sign_message_review(chain: Chain, btc_format: BtcFormat, message: &[u8]) -> (String, bool) {
    use super::display::{escape_text, needs_escape, quote_rows};
    let mut out = String::new();
    let mut typed = false;
    let shown = match core::str::from_utf8(message) {
        Ok(t) if !t.chars().any(|c| c.is_control() && c != '\n') => {
            if needs_escape(t) {
                out.push_str(
                    "WARNING: Message has non-ASCII or invisible characters, shown as \\u{..} codes.\n",
                );
                typed = true;
            }
            quote_rows(&escape_text(t, true))
        }
        _ => format!("(binary, {} bytes)\n0x{}", message.len(), hex::encode(message)),
    };
    let fmt = match (chain, btc_format) {
        (Chain::Btc, BtcFormat::Legacy) => " (legacy format)",
        (Chain::Btc, BtcFormat::Bip322) => " (BIP-322)",
        _ => "",
    };
    let a = if chain.name().starts_with('E') { "an" } else { "a" };
    out.push_str(&format!("Sign {} {} message{}:\n\n", a, chain.name(), fmt));
    if chain == Chain::Eth {
        // The value the computer shows for comparison.
        out.push_str(&format!(
            "EIP-191 digest:\n0x{}\n\n",
            hex::encode(super::eth::signer::personal_message_digest(message))
        ));
    }
    out.push_str(&format!("Message ({} bytes):\n{}\n-- end of message --", message.len(), shown));
    (out, typed)
}

/// Reject PSBTs that are malformed, or whose signed result could not be
/// returned in one bridge message (USB: MAX_MESSAGE_BYTES).
pub fn precheck_psbt(bytes: &[u8]) -> Result<(), String> {
    use super::btc::psbt::{Psbt, result_size_upper_bound};
    let p = Psbt::parse(bytes).map_err(|e| e.code().to_string())?;
    if result_size_upper_bound(&p, bytes.len()) > MAX_MESSAGE_BYTES {
        return Err("psbt_too_large".into());
    }
    Ok(())
}

/// Reject ETH payloads the review would refuse anyway (type, encoding, chain).
pub fn precheck_eth_tx(bytes: &[u8]) -> Result<(), String> {
    use super::eth::tx::{Eip1559Tx, TxDecodeError};
    let tx = Eip1559Tx::decode_unsigned(bytes).map_err(|e| {
        match e {
            TxDecodeError::UnsupportedType(_) => "unsupported_tx_type",
            TxDecodeError::Refused7702 => "refused_7702",
            TxDecodeError::ContractCreation => "unsupported_contract_creation",
            TxDecodeError::Malformed => "bad_tx",
            TxDecodeError::NonCanonical => "non_canonical",
        }
        .to_string()
    })?;
    if super::clear::chains::evm_chain(tx.chain_id).is_none() {
        return Err("unsupported_chain".into());
    }
    Ok(())
}

fn blob_name(v: Option<&Value>) -> Option<[u8; 32]> {
    let b = decode_hex(v?.as_str()?)?;
    if b.len() != 32 {
        return None;
    }
    let mut n = [0u8; 32];
    n.copy_from_slice(&b);
    Some(n)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    use base64ct::{Base64, Encoding};
    Base64::decode_vec(s).ok()
}

/// Split an `objects_blob` (u32 LE length || bytes, repeated).
pub fn split_objects_blob(mut b: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < 4 {
            return Err("bad_objects".into());
        }
        let n = usize::try_from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).map_err(|_| "bad_objects")?;
        let end = n.checked_add(4).ok_or("bad_objects")?;
        let item = b.get(4..end).ok_or("bad_objects")?;
        out.push(item.to_vec());
        b = &b[end..];
        if out.len() > MAX_SUI_OBJECTS {
            return Err("too_complex".into());
        }
    }
    Ok(out)
}

/// `get_accounts` result. `public_key_hex` (Sui: 32-byte Ed25519; Eth/Btc:
/// 33-byte compressed secp256k1) is added as `public_keys`, parallel to
/// `accounts`, only when known; older clients ignore the extra field.
pub fn accounts_result(
    chain: Chain,
    btc_network: Option<&str>,
    address: &str,
    public_key_hex: Option<&str>,
    account: u32,
) -> Value {
    let name = chain.key();
    let mut v = json!({"chain": name, "accounts": [address], "account": account});
    if let (Chain::Btc, Some(net)) = (chain, btc_network) {
        v["network"] = json!(net);
    }
    if let Some(pk) = public_key_hex {
        v["public_keys"] = json!([pk]);
    }
    v
}

/// Framing for the hosted emulator's Unix-socket transport (a stand-in for
/// USB; see `VAULT_BRIDGE_SOCK` in main.rs). Pure std so it is host-testable;
/// the listener itself only exists in `hosted` builds.
///
///   request:  cmd u8 (0x75 | 0x76) || len u32 LE || payload (UTF-8 JSON)
///   response: len u32 LE || payload (the bytes the CTAPHID path returns)
pub mod socket_frame {
    use std::io::{self, Read, Write};

    pub const CMD_WALLET_REQUEST: u8 = 0x75;
    pub const CMD_WALLET_POLL: u8 = 0x76;
    /// Larger frames are refused (connection closed) instead of buffered.
    pub const MAX_FRAME: usize = 1 << 20;

    /// Read one request frame. `Ok(None)` = clean EOF before a frame started.
    pub fn read_request<R: Read>(r: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
        let mut cmd = [0u8; 1];
        loop {
            match r.read(&mut cmd) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let mut len = [0u8; 4];
        r.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_FRAME {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
        }
        let mut payload = vec![0u8; len];
        r.read_exact(&mut payload)?;
        Ok(Some((cmd[0], payload)))
    }

    pub fn write_response<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
        let mut out = Vec::with_capacity(4 + payload.len());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        w.write_all(&out)?;
        w.flush()
    }
}

/// Outcome of a request after the user acted on it.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Ok(Value),
    Rejected,
    Error(String),
}

/// A payload being uploaded with `blob_put`.
#[derive(Debug, Default)]
struct Blob {
    name: [u8; 32],
    total: usize,
    data: Vec<u8>,
}

#[derive(Debug, Clone)]
enum Slot {
    Idle,
    Pending {
        id: u32,
        request: Request,
        taken: bool,
        /// The host cancelled it, or it expired: never deliver a result.
        dead: Option<&'static str>,
        since: Instant,
    },
    Done {
        id: u32,
        outcome: Outcome,
    },
}

/// How long a request stays answerable (matches the host's default approval
/// timeout). After that the device drops it, even if the user approves.
pub const REQUEST_TTL: Duration = Duration::from_secs(10 * 60);

/// Single-request state shared between the USB thread and the UI thread.
#[derive(Debug)]
pub struct BridgeState {
    slot: Slot,
    next_id: u32,
    /// Staged blobs (finished or in progress), oldest first; at most
    /// MAX_STAGED_BLOBS, declared sizes together at most MAX_BLOB_BYTES.
    blobs: Vec<Blob>,
    ttl: Duration,
    /// Trusted pack signers for `get_info`, kept current by the UI thread
    /// (the transport thread answers get_info without touching PDDB).
    pack_signers: Vec<PackSignerInfo>,
}

impl BridgeState {
    /// `seed` should be random so request ids aren't predictable across boots.
    pub fn new(seed: u32) -> Self { Self::with_ttl(seed, REQUEST_TTL) }

    pub fn with_ttl(seed: u32, ttl: Duration) -> Self {
        BridgeState { slot: Slot::Idle, next_id: seed | 1, blobs: Vec::new(), ttl, pack_signers: Vec::new() }
    }

    pub fn set_pack_signers(&mut self, s: Vec<PackSignerInfo>) { self.pack_signers = s; }

    /// The `get_info` response for this device.
    pub fn info(&self) -> Vec<u8> { info_response_with(&self.pack_signers) }

    /// Mark an expired pending request dead.
    fn expire(&mut self) {
        let ttl = self.ttl;
        if let Slot::Pending { dead, since, .. } = &mut self.slot {
            if dead.is_none() && since.elapsed() >= ttl {
                *dead = Some("expired");
            }
        }
    }

    /// UI thread: may the user still act on request `id`? (`Err` = why not:
    /// "cancelled" by the host, or "expired".) Check before asking for the
    /// password and before signing.
    pub fn live(&mut self, id: u32) -> Result<(), &'static str> {
        self.expire();
        match &self.slot {
            Slot::Pending { id: pid, dead: None, .. } if *pid == id => Ok(()),
            Slot::Pending { id: pid, dead: Some(why), .. } if *pid == id => Err(why),
            _ => Err("cancelled"),
        }
    }

    /// Bytes the staged blobs may grow to: their declared totals, not what
    /// has arrived so far (a blob is budgeted in full when it starts).
    fn staged_bytes(&self) -> usize { self.blobs.iter().map(|b| b.total).sum() }

    /// Memory held or promised by staged blobs: (count, declared bytes,
    /// allocated bytes). For tests.
    #[allow(dead_code)]
    pub fn staging_usage(&self) -> (usize, usize, usize) {
        (self.blobs.len(), self.staged_bytes(), self.blobs.iter().map(|b| b.data.capacity()).sum())
    }

    /// USB thread: store one `blob_put` chunk. Immediate response.
    ///
    /// Memory is bounded without user interaction: at most MAX_STAGED_BLOBS
    /// blobs whose declared totals sum to at most MAX_BLOB_BYTES; starting a
    /// new blob evicts the oldest ones to make room (only the host's own
    /// uploads suffer). Nothing is reserved up front: a blob holds only the
    /// bytes received.
    pub fn blob_put(&mut self, name: [u8; 32], offset: usize, total: usize, data: &[u8]) -> Vec<u8> {
        let ok = |received: usize| {
            json!({"v": PROTOCOL_VERSION, "status": "ok", "result": {"received": received}})
                .to_string()
                .into_bytes()
        };
        if offset == 0 {
            // (Re)start this blob.
            self.blobs.retain(|b| b.name != name);
            if total > MAX_BLOB_BYTES {
                return error_response("blob_too_large");
            }
            while !self.blobs.is_empty()
                && (self.blobs.len() >= MAX_STAGED_BLOBS || self.staged_bytes() + total > MAX_BLOB_BYTES)
            {
                self.blobs.remove(0);
            }
            self.blobs.push(Blob { name, total, data: Vec::new() });
        }
        let blob = match self.blobs.iter_mut().find(|b| b.name == name) {
            Some(b) => b,
            None => return error_response("blob_out_of_order"),
        };
        if offset != blob.data.len() || total != blob.total {
            return error_response("blob_out_of_order");
        }
        if data.len() > blob.total - blob.data.len() {
            return error_response("blob_too_large");
        }
        blob.data.extend_from_slice(data);
        if blob.data.len() == blob.total {
            let digest: [u8; 32] = Sha256::digest(&blob.data).into();
            if digest != blob.name {
                self.blobs.retain(|b| b.name != name);
                return error_response("blob_hash_mismatch");
            }
        }
        ok(blob.data.len())
    }

    /// Take a complete blob (it is consumed).
    fn take_blob(&mut self, name: &[u8; 32]) -> Result<Vec<u8>, Vec<u8>> {
        let i = self
            .blobs
            .iter()
            .position(|b| &b.name == name && b.data.len() == b.total)
            .ok_or_else(|| error_response("unknown_blob"))?;
        Ok(self.blobs.swap_remove(i).data)
    }

    /// Queue a request; returns the pending response bytes and its id.
    pub fn submit(&mut self, mut request: Request) -> Result<(u32, Vec<u8>), Vec<u8>> {
        self.expire();
        match self.slot {
            // A dead request the UI never picked up can be replaced; one on
            // screen keeps the slot until the user dismisses it.
            Slot::Pending { taken: false, dead: Some(_), .. } => {}
            Slot::Pending { .. } => return Err(error_response("busy")),
            // A result is kept (polls repeat it) until the next request.
            Slot::Done { .. } | Slot::Idle => {}
        }
        // Resolve staged payloads now, so the UI thread only sees bytes.
        if let Method::SignTransaction { chain, tx, objects, objects_blob, .. } = &mut request.method {
            if let Payload::Blob(name) = tx {
                let bytes = self.take_blob(&name.clone())?;
                if *chain == Chain::Eth {
                    precheck_eth_tx(&bytes).map_err(|e| error_response(&e))?;
                }
                *tx = Payload::Inline(bytes);
            }
            if let Some(name) = objects_blob.take() {
                let bytes = self.take_blob(&name)?;
                *objects = split_objects_blob(&bytes).map_err(|e| error_response(&e))?;
            }
        }
        if let Method::SignPsbt { psbt, .. } = &mut request.method {
            if let Payload::Blob(name) = psbt {
                let bytes = self.take_blob(&name.clone())?;
                precheck_psbt(&bytes).map_err(|e| error_response(&e))?;
                *psbt = Payload::Inline(bytes);
            }
        }
        if let Method::PackInstall { pack } = &mut request.method {
            if let Payload::Blob(name) = pack {
                let bytes = self.take_blob(&name.clone())?;
                *pack = Payload::Inline(bytes);
            }
        }
        // Anything still staged belongs to an abandoned upload.
        self.blobs.clear();
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(2);
        self.slot = Slot::Pending { id, request, taken: false, dead: None, since: Instant::now() };
        Ok((id, json!({"v": PROTOCOL_VERSION, "status": "pending", "request": id}).to_string().into_bytes()))
    }

    /// UI thread: take the pending request to work on (once).
    pub fn take(&mut self) -> Option<(u32, Request)> {
        self.expire();
        if let Slot::Pending { id, request, taken, dead: None, .. } = &mut self.slot {
            if !*taken {
                *taken = true;
                return Some((*id, request.clone()));
            }
        }
        None
    }

    /// UI thread: record the outcome for request `id`. Returns false when
    /// the request was cancelled or expired: the outcome is dropped.
    pub fn complete(&mut self, id: u32, outcome: Outcome) -> bool {
        self.expire();
        match &self.slot {
            Slot::Pending { id: pid, dead: None, .. } if *pid == id => {
                self.slot = Slot::Done { id, outcome };
                true
            }
            Slot::Pending { id: pid, dead: Some(why), .. } if *pid == id => {
                self.slot = Slot::Done { id, outcome: Outcome::Error((*why).into()) };
                false
            }
            _ => false,
        }
    }

    /// USB thread: answer a WALLET_POLL payload `{"request":R}`, or cancel
    /// with `{"request":R,"cancel":true}`. A result stays readable (repeat
    /// polls return it again) until the next request replaces it, so a reply
    /// lost on the wire can be fetched again.
    pub fn poll(&mut self, payload: &[u8]) -> Vec<u8> {
        let v = serde_json::from_slice::<Value>(payload).ok();
        let id = match v.as_ref().and_then(|v| v.get("request")?.as_u64()) {
            Some(id) if id <= u32::MAX as u64 => id as u32,
            _ => return error_response("bad_poll"),
        };
        let cancel = v.as_ref().and_then(|v| v.get("cancel")?.as_bool()).unwrap_or(false);
        self.expire();
        if cancel {
            if let Slot::Pending { id: pid, dead, taken, .. } = &mut self.slot {
                if *pid == id {
                    if dead.is_none() {
                        *dead = Some("cancelled");
                    }
                    let reason = dead.unwrap();
                    if !*taken {
                        // Nobody has seen it: drop it now.
                        self.slot = Slot::Done { id, outcome: Outcome::Error(reason.into()) };
                    }
                }
            }
        }
        match &self.slot {
            Slot::Pending { id: pid, dead: None, .. } if *pid == id => {
                json!({"v": PROTOCOL_VERSION, "status": "pending"}).to_string().into_bytes()
            }
            Slot::Pending { id: pid, dead: Some(why), .. } if *pid == id => error_response(why),
            Slot::Done { id: did, outcome } if *did == id => {
                let resp = match outcome {
                    Outcome::Ok(result) => json!({"v": PROTOCOL_VERSION, "status": "ok", "result": result}),
                    Outcome::Rejected => json!({"v": PROTOCOL_VERSION, "status": "rejected"}),
                    Outcome::Error(e) => return error_response(e),
                };
                resp.to_string().into_bytes()
            }
            _ => error_response("unknown_request"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(s: &str) -> Result<Request, String> { parse_request(s.as_bytes()) }

    #[test]
    fn test_parse_account_hint() {
        let r = req(r#"{"v":1,"method":"sign_message","params":{"chain":"eth","message_hex":"0x00","address":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"}}"#).unwrap();
        assert_eq!(r.account.as_deref(), Some("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"));
        assert_eq!(req(r#"{"v":1,"method":"get_info"}"#).unwrap().account, None);
        for bad in [r#""""#, r#""0x12 34""#, "42", r#""a\nb""#] {
            let body = format!(
                r#"{{"v":1,"method":"sign_message","params":{{"chain":"eth","message_hex":"0x00","address":{}}}}}"#,
                bad
            );
            assert_eq!(req(&body).unwrap_err(), "bad_address", "{}", bad);
        }
    }

    #[test]
    fn test_parse() {
        assert!(matches!(req(r#"{"v":1,"method":"get_info"}"#).unwrap().method, Method::GetInfo));
        let r = req(r#"{"v":1,"method":"sign_message","params":{"chain":"eth","message_hex":"0x68656c6c6f"},"origin":"https://x.org"}"#).unwrap();
        assert_eq!(r.origin.as_deref(), Some("https://x.org"));
        match r.method {
            Method::SignMessage { chain, message, .. } => {
                assert_eq!(chain, Chain::Eth);
                assert_eq!(message, b"hello");
            }
            _ => panic!(),
        }
        let r = req(r#"{"v":1,"method":"sign_message","params":{"chain":"btc","message_hex":"00","format":"legacy"}}"#).unwrap();
        assert!(matches!(r.method, Method::SignMessage { btc_format: BtcFormat::Legacy, .. }));
    }

    #[test]
    fn test_parse_errors() {
        assert_eq!(req("not json").unwrap_err(), "bad_json");
        assert_eq!(req(r#"{"v":3,"method":"get_info"}"#).unwrap_err(), "unsupported_version");
        assert_eq!(req(r#"{"v":0,"method":"get_info"}"#).unwrap_err(), "unsupported_version");
        assert_eq!(req(r#"{"v":1,"method":"nope"}"#).unwrap_err(), "unknown_method");
        assert_eq!(
            req(r#"{"v":1,"method":"get_accounts","params":{"chain":"doge"}}"#).unwrap_err(),
            "bad_chain"
        );
        assert_eq!(
            req(r#"{"v":1,"method":"sign_message","params":{"chain":"eth","message_hex":"xyz"}}"#)
                .unwrap_err(),
            "bad_message_hex"
        );
        assert_eq!(req(r#"{"v":1,"method":"get_info","origin":"a\nb"}"#).unwrap_err(), "bad_origin");
        assert!(
            req(r#"{"v":1,"method":"sign_typed_data","params":{"chain":"eth","typed_data":{"types":{}}}}"#)
                .unwrap_err()
                .starts_with("bad_typed_data")
        );
        let big = format!(
            r#"{{"v":1,"method":"sign_message","params":{{"chain":"eth","message_hex":"{}"}}}}"#,
            "ab".repeat(3000)
        );
        assert_eq!(req(&big).unwrap_err(), "message_too_long");
    }

    #[test]
    fn test_state_machine() {
        let mut st = BridgeState::new(1000);
        let r = || req(r#"{"v":1,"method":"get_accounts","params":{"chain":"eth"}}"#).unwrap();
        let (id, pending) = st.submit(r()).unwrap();
        assert!(String::from_utf8(pending).unwrap().contains("\"pending\""));
        // busy while pending
        assert!(String::from_utf8(st.submit(r()).unwrap_err()).unwrap().contains("busy"));
        // poll pending
        assert!(
            String::from_utf8(st.poll(format!(r#"{{"request":{}}}"#, id).as_bytes()))
                .unwrap()
                .contains("pending")
        );
        // wrong id
        assert!(String::from_utf8(st.poll(br#"{"request":7}"#)).unwrap().contains("unknown_request"));
        // UI takes it exactly once
        let (tid, _) = st.take().unwrap();
        assert_eq!(tid, id);
        assert!(st.take().is_none());
        st.complete(id, Outcome::Ok(json!({"accounts": ["0xabc"]})));
        let out = String::from_utf8(st.poll(format!(r#"{{"request":{}}}"#, id).as_bytes())).unwrap();
        assert!(out.contains("\"ok\"") && out.contains("0xabc"), "{}", out);
        // the result stays readable until the next request
        let again = String::from_utf8(st.poll(format!(r#"{{"request":{}}}"#, id).as_bytes())).unwrap();
        assert_eq!(again, out);
        // next request gets a new id
        let (id2, _) = st.submit(r()).unwrap();
        assert_ne!(id, id2);
        st.take();
        st.complete(id2, Outcome::Rejected);
        assert!(
            String::from_utf8(st.poll(format!(r#"{{"request":{}}}"#, id2).as_bytes()))
                .unwrap()
                .contains("rejected")
        );
        // the old result is gone once a new request replaced it
        assert!(
            String::from_utf8(st.poll(format!(r#"{{"request":{}}}"#, id).as_bytes()))
                .unwrap()
                .contains("unknown_request")
        );
    }

    fn poll_str(st: &mut BridgeState, id: u32, cancel: bool) -> String {
        String::from_utf8(st.poll(format!(r#"{{"request":{},"cancel":{}}}"#, id, cancel).as_bytes())).unwrap()
    }

    #[test]
    fn test_cancel() {
        let r = || req(r#"{"v":1,"method":"get_accounts","params":{"chain":"eth"}}"#).unwrap();
        // Not yet on screen: dropped at once, the slot is free.
        let mut st = BridgeState::new(1);
        let (id, _) = st.submit(r()).unwrap();
        assert!(poll_str(&mut st, id, true).contains("cancelled"));
        assert!(st.take().is_none());
        assert!(st.submit(r()).is_ok());
        // On screen: the UI learns it before unlocking; the result is dropped.
        let mut st = BridgeState::new(1);
        let (id, _) = st.submit(r()).unwrap();
        st.take().unwrap();
        assert_eq!(st.live(id), Ok(()));
        assert!(poll_str(&mut st, id, true).contains("cancelled"));
        assert_eq!(st.live(id), Err("cancelled"));
        assert!(String::from_utf8(st.submit(r()).unwrap_err()).unwrap().contains("busy"));
        assert!(!st.complete(id, Outcome::Ok(json!({"signature": "0x1"}))));
        let out = poll_str(&mut st, id, false);
        assert!(out.contains("cancelled") && !out.contains("signature"), "{}", out);
        assert!(st.submit(r()).is_ok());
    }

    #[test]
    fn test_expiry() {
        let r = || req(r#"{"v":1,"method":"get_accounts","params":{"chain":"eth"}}"#).unwrap();
        let mut st = BridgeState::with_ttl(1, Duration::ZERO);
        let (id, _) = st.submit(r()).unwrap();
        assert!(poll_str(&mut st, id, false).contains("expired"));
        // Never shown: a new request may replace it.
        assert!(st.take().is_none());
        let (id, _) = st.submit(r()).unwrap();
        assert_ne!(st.live(id), Ok(()));
        assert!(!st.complete(id, Outcome::Rejected));
    }

    #[test]
    fn test_accounts_result() {
        let v = accounts_result(Chain::Sui, None, "0xabc", Some("11"), 0);
        assert_eq!(v, json!({"chain": "sui", "accounts": ["0xabc"], "public_keys": ["11"], "account": 0}));
        let v = accounts_result(Chain::Btc, Some("testnet"), "tb1q", None, 2);
        assert_eq!(v, json!({"chain": "btc", "network": "testnet", "accounts": ["tb1q"], "account": 2}));
        assert!(accounts_result(Chain::Eth, None, "0x1", None, 0).get("public_keys").is_none());
    }

    #[test]
    fn test_socket_frames() {
        use socket_frame::*;
        let body: &[u8] = br#"{"v":1}"#;
        let mut wire = Vec::new();
        for (cmd, p) in [(CMD_WALLET_REQUEST, body), (CMD_WALLET_POLL, &b""[..])] {
            wire.push(cmd);
            wire.extend_from_slice(&(p.len() as u32).to_le_bytes());
            wire.extend_from_slice(p);
        }
        let mut r = &wire[..];
        assert_eq!(read_request(&mut r).unwrap(), Some((0x75, body.to_vec())));
        assert_eq!(read_request(&mut r).unwrap(), Some((0x76, vec![])));
        assert_eq!(read_request(&mut r).unwrap(), None);
        // A truncated payload is an error, not a silent EOF.
        assert!(read_request(&mut &[0x75u8, 5, 0, 0, 0, b'{'][..]).is_err());
        // An oversized length is refused before allocating.
        let mut big = vec![0x75u8];
        big.extend_from_slice(&((MAX_FRAME as u32) + 1).to_le_bytes());
        assert!(read_request(&mut &big[..]).is_err());
        let mut out = Vec::new();
        write_response(&mut out, b"ok").unwrap();
        assert_eq!(out, vec![2, 0, 0, 0, b'o', b'k']);
    }

    fn sha(b: &[u8]) -> String { hex::encode(Sha256::digest(b)) }

    // Unsigned EIP-1559 transfer on chain 1 (built with our encoder).
    fn eth_tx_hex() -> String {
        let tx = crate::crypto::eth::Eip1559Tx {
            chain_id: 1,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2,
            gas_limit: 21_000,
            to: [0x11; 20],
            value: 1,
            data: vec![],
            access_list: vec![],
        };
        hex::encode(tx.signing_payload())
    }

    #[test]
    fn test_v2_methods_need_v2() {
        let body = format!(
            r#"{{"v":1,"method":"sign_transaction","params":{{"chain":"eth","tx_hex":"{}"}}}}"#,
            eth_tx_hex()
        );
        assert_eq!(req(&body).unwrap_err(), "unsupported_version");
        let body = body.replacen(r#""v":1"#, r#""v":2"#, 1);
        assert!(matches!(req(&body).unwrap().method, Method::SignTransaction { chain: Chain::Eth, .. }));
        // v1 methods still work under v2
        assert!(matches!(req(r#"{"v":2,"method":"get_info"}"#).unwrap().method, Method::GetInfo));
    }

    #[test]
    fn test_sign_transaction_prechecks() {
        let mut bad = eth_tx_hex();
        bad.replace_range(0..2, "04");
        let body =
            format!(r#"{{"v":2,"method":"sign_transaction","params":{{"chain":"eth","tx_hex":"{}"}}}}"#, bad);
        assert_eq!(req(&body).unwrap_err(), "refused_7702");
        let body = r#"{"v":2,"method":"sign_transaction","params":{"chain":"btc","tx_hex":"00"}}"#;
        assert_eq!(req(body).unwrap_err(), "bad_chain");
        let body =
            r#"{"v":2,"method":"sign_transaction","params":{"chain":"eth","tx_hex":"02","objects_b64":[]}}"#;
        assert!(req(body).is_err());
        let body = r#"{"v":2,"method":"sign_transaction","params":{"chain":"sui","tx_b64":"AAEC","objects_b64":["AQ=="]}}"#;
        match req(body).unwrap().method {
            Method::SignTransaction { tx: Payload::Inline(t), objects, .. } => {
                assert_eq!(t, vec![0, 1, 2]);
                assert_eq!(objects, vec![vec![1]]);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn test_blob_upload_and_resolution() {
        let payload = hex::decode(eth_tx_hex()).unwrap();
        let name = sha(&payload);
        let mut name_b = [0u8; 32];
        name_b.copy_from_slice(&hex::decode(&name).unwrap());
        let mut st = BridgeState::new(5);
        let (a, b) = payload.split_at(10);
        // out of order
        assert!(
            String::from_utf8(st.blob_put(name_b, 10, payload.len(), b))
                .unwrap()
                .contains("blob_out_of_order")
        );
        assert!(
            String::from_utf8(st.blob_put(name_b, 0, payload.len(), a)).unwrap().contains("\"received\":10")
        );
        assert!(String::from_utf8(st.blob_put(name_b, 10, payload.len(), b)).unwrap().contains("\"ok\""));
        let body =
            format!(r#"{{"v":2,"method":"sign_transaction","params":{{"chain":"eth","blob":"{}"}}}}"#, name);
        let r = req(&body).unwrap();
        st.submit(r).unwrap();
        match st.take().unwrap().1.method {
            Method::SignTransaction { tx: Payload::Inline(t), .. } => assert_eq!(t, payload),
            _ => panic!(),
        }
        // blob consumed
        let mut st2 = BridgeState::new(5);
        assert!(
            String::from_utf8(st2.submit(req(&body).unwrap()).unwrap_err()).unwrap().contains("unknown_blob")
        );
        // wrong hash
        let mut st3 = BridgeState::new(5);
        let mut wrong = name_b;
        wrong[0] ^= 1;
        assert!(
            String::from_utf8(st3.blob_put(wrong, 0, payload.len(), &payload))
                .unwrap()
                .contains("blob_hash_mismatch")
        );
        // too large
        assert!(
            String::from_utf8(st3.blob_put(wrong, 0, MAX_BLOB_BYTES + 1, &[]))
                .unwrap()
                .contains("blob_too_large")
        );
    }

    #[test]
    fn test_objects_blob_split() {
        let mut b = Vec::new();
        for item in [&b"ab"[..], &b""[..], &b"xyz"[..]] {
            b.extend_from_slice(&(item.len() as u32).to_le_bytes());
            b.extend_from_slice(item);
        }
        assert_eq!(split_objects_blob(&b).unwrap(), vec![b"ab".to_vec(), vec![], b"xyz".to_vec()]);
        assert!(split_objects_blob(&b[..b.len() - 1]).is_err());
    }

    #[test]
    fn test_sign_psbt_parse() {
        let b64 = include_str!("../../crypto-tests/tests/data/psbt/all_ours.b64").trim();
        let req = |v: u64, p: Value| {
            parse_request(json!({"v": v, "method": "sign_psbt", "params": p}).to_string().as_bytes())
        };
        match req(2, json!({"chain": "btc", "psbt_b64": b64})).unwrap().method {
            Method::SignPsbt { psbt: Payload::Inline(b), finalize } => {
                assert!(finalize, "finalize defaults to true");
                assert!(b.starts_with(b"psbt\xff"));
            }
            m => panic!("{:?}", m),
        }
        assert!(matches!(
            req(2, json!({"chain": "btc", "psbt_b64": b64, "finalize": false})).unwrap().method,
            Method::SignPsbt { finalize: false, .. }
        ));
        assert_eq!(req(1, json!({"chain": "btc", "psbt_b64": b64})).unwrap_err(), "unsupported_version");
        assert_eq!(req(2, json!({"chain": "eth", "psbt_b64": b64})).unwrap_err(), "bad_chain");
        assert_eq!(req(2, json!({"chain": "btc", "psbt_b64": "not base64!"})).unwrap_err(), "bad_psbt");
        assert_eq!(req(2, json!({"chain": "btc", "psbt_b64": "cHNidP8A"})).unwrap_err(), "bad_psbt");
        assert!(matches!(
            req(2, json!({"chain": "btc", "blob": "00".repeat(32)})).unwrap().method,
            Method::SignPsbt { psbt: Payload::Blob(_), .. }
        ));
        assert!(String::from_utf8(info_response()).unwrap().contains("sign_psbt"));
    }

    #[test]
    fn test_psbt_too_large_for_one_message() {
        use base64ct::{Base64, Encoding};

        use crate::crypto::btc::psbt::Psbt;
        // The fixture plus a big unknown field: still valid, but its signed
        // result could not come back in one bridge message.
        let bytes =
            Base64::decode_vec(include_str!("../../crypto-tests/tests/data/psbt/all_ours.b64").trim())
                .unwrap();
        assert!(precheck_psbt(&bytes).is_ok());
        let mut p = Psbt::parse(&bytes).unwrap();
        p.global_entries_mut().push((vec![0xfc, 0x00], vec![0u8; 6000]));
        assert_eq!(precheck_psbt(&p.serialize()).unwrap_err(), "psbt_too_large");
    }

    #[test]
    fn test_show_address_sui_mldsa65() {
        // "Verify on Precursor" for the post-quantum account: its own chain
        // (address-cache key "sui-mldsa65"), not folded into "sui".
        const PQ: &str = "0xa3d6d3a8b7bb4b2eaf32c3f0b3f9e8f8b2f9e0d1c2b3a495867768594031b108";
        let r = req(&format!(
            r#"{{"v":2,"method":"show_address","params":{{"chain":"sui-mldsa65","address":"{}"}}}}"#,
            PQ
        ))
        .unwrap();
        assert!(matches!(
            r.method,
            Method::ShowAddress { chain: Chain::SuiMlDsa, index: None, change: false }
        ));
        assert_eq!(r.account.as_deref(), Some(PQ));
        assert_eq!(Chain::SuiMlDsa.key(), "sui-mldsa65");
        // No index / change (Bitcoin only), and an address is required.
        assert_eq!(
            req(&format!(
                r#"{{"v":2,"method":"show_address","params":{{"chain":"sui-mldsa65","address":"{}","index":0}}}}"#,
                PQ
            ))
            .unwrap_err(),
            "bad_params"
        );
        assert_eq!(
            req(r#"{"v":2,"method":"show_address","params":{"chain":"sui-mldsa65"}}"#).unwrap_err(),
            "bad_address"
        );
    }

    #[test]
    fn test_show_address() {
        let r = req(r#"{"v":1,"method":"show_address","params":{"chain":"eth","address":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"}}"#)
            .unwrap();
        assert!(matches!(r.method, Method::ShowAddress { chain: Chain::Eth, index: None, change: false }));
        // Indexes: Bitcoin only, below MAX_INDEX; change needs an index.
        let b = req(r#"{"v":2,"method":"show_address","params":{"chain":"btc","address":"bcrt1qquv9lg5g2r4jkr0ahun0ddfg5xntxjelwjpnuw","index":7,"change":true}}"#).unwrap();
        assert!(matches!(b.method, Method::ShowAddress { chain: Chain::Btc, index: Some(7), change: true }));
        assert_eq!(req(r#"{"v":2,"method":"show_address","params":{"chain":"eth","address":"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266","index":1}}"#).unwrap_err(), "bad_params");
        assert_eq!(req(r#"{"v":2,"method":"show_address","params":{"chain":"btc","address":"bcrt1qquv9lg5g2r4jkr0ahun0ddfg5xntxjelwjpnuw","change":true}}"#).unwrap_err(), "bad_params");
        assert_eq!(req(r#"{"v":2,"method":"show_address","params":{"chain":"btc","address":"bcrt1qquv9lg5g2r4jkr0ahun0ddfg5xntxjelwjpnuw","index":1000000}}"#).unwrap_err(), "bad_params");
        // get_xpub: v2, btc only.
        assert!(matches!(
            req(r#"{"v":2,"method":"get_xpub","params":{"chain":"btc"}}"#).unwrap().method,
            Method::GetXpub { account: None }
        ));
        assert!(matches!(
            req(r#"{"v":2,"method":"get_xpub","params":{"chain":"btc","account":3}}"#).unwrap().method,
            Method::GetXpub { account: Some(3) }
        ));
        assert_eq!(req(r#"{"v":2,"method":"get_xpub","params":{"chain":"eth"}}"#).unwrap_err(), "bad_chain");
        assert_eq!(
            req(r#"{"v":1,"method":"get_xpub","params":{"chain":"btc"}}"#).unwrap_err(),
            "unsupported_version"
        );
        assert!(String::from_utf8(info_response()).unwrap().contains("get_xpub"));
        // hashi_deposit_address: v2, optional network name.
        assert!(matches!(
            req(r#"{"v":2,"method":"hashi_deposit_address","params":{}}"#).unwrap().method,
            Method::HashiDepositAddress { network: None }
        ));
        match req(r#"{"v":2,"method":"hashi_deposit_address","params":{"network":"Signet"}}"#).unwrap().method
        {
            Method::HashiDepositAddress { network } => assert_eq!(network.as_deref(), Some("Signet")),
            m => panic!("{:?}", m.name()),
        }
        assert_eq!(
            req(r#"{"v":2,"method":"hashi_deposit_address","params":{"network":3}}"#).unwrap_err(),
            "bad_params"
        );
        assert_eq!(
            req(r#"{"v":1,"method":"hashi_deposit_address","params":{}}"#).unwrap_err(),
            "unsupported_version"
        );
        assert!(String::from_utf8(info_response()).unwrap().contains("hashi_deposit_address"));
        assert_eq!(r.account.as_deref(), Some("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"));
        // The address is required, and must look like one.
        assert_eq!(
            req(r#"{"v":1,"method":"show_address","params":{"chain":"sui"}}"#).unwrap_err(),
            "bad_address"
        );
        assert_eq!(
            req(r#"{"v":1,"method":"show_address","params":{"chain":"btc","address":"bc1q x"}}"#)
                .unwrap_err(),
            "bad_address"
        );
        assert!(String::from_utf8(info_response()).unwrap().contains("show_address"));
        let mut st = BridgeState::new(1);
        st.set_pack_signers(vec![PackSignerInfo {
            name: "TEST KEY".into(),
            fingerprint: "95ba990a110376de".into(),
            builtin: true,
        }]);
        let v: Value = serde_json::from_slice(&st.info()).unwrap();
        assert_eq!(v["result"]["pack_refresh"], json!(true));
        assert_eq!(v["result"]["pack_signers"][0]["fingerprint"], json!("95ba990a110376de"));
        assert_eq!(v["result"]["pack_signers"][0]["builtin"], json!(true));
    }

    #[test]
    fn test_pack_methods() {
        let req = |m: &str, p: Value| {
            parse_request(json!({"v": 2, "method": m, "params": p}).to_string().as_bytes())
        };
        assert!(matches!(req("pack_list", json!({})).unwrap().method, Method::PackList));
        assert!(parse_request(br#"{"v":1,"method":"pack_list"}"#).is_err(), "v2 only");
        match req("pack_install", json!({"pack_b64": "AAEC"})).unwrap().method {
            Method::PackInstall { pack: Payload::Inline(b) } => assert_eq!(b, vec![0, 1, 2]),
            m => panic!("{:?}", m),
        }
        assert!(req("pack_install", json!({})).is_err());
        assert!(matches!(
            req("pack_remove", json!({"protocol": "Hashi"})).unwrap().method,
            Method::PackRemove { protocol: Some(_) }
        ));
        assert!(matches!(
            req("pack_remove", json!({"all": true})).unwrap().method,
            Method::PackRemove { protocol: None }
        ));
        assert!(req("pack_remove", json!({})).is_err(), "must say what to remove");
        let key = hex::encode(crate::crypto::clear::pack::test_signer_key());
        assert!(matches!(
            req("signer_add", json!({"name": "me", "pubkey_hex": key})).unwrap().method,
            Method::SignerAdd { .. }
        ));
        assert!(req("signer_add", json!({"name": "me\n", "pubkey_hex": key})).is_err());
        assert!(req("signer_add", json!({"name": "me", "pubkey_hex": "00"})).is_err());
        assert!(req("signer_remove", json!({"fingerprint": "0123456789abcdef"})).is_ok());
        assert!(req("signer_remove", json!({"fingerprint": "xyz"})).is_err());

        // A pack staged as a blob is resolved at submit.
        let data = vec![7u8; 9000];
        let name: [u8; 32] = Sha256::digest(&data).into();
        let mut st = BridgeState::new(1);
        for (i, c) in data.chunks(4000).enumerate() {
            st.blob_put(name, i * 4000, data.len(), c);
        }
        let r = req("pack_install", json!({"blob": hex::encode(name)})).unwrap();
        st.submit(r).unwrap();
        match st.take().unwrap().1.method {
            Method::PackInstall { pack: Payload::Inline(b) } => assert_eq!(b, data),
            m => panic!("{:?}", m),
        }
    }
}
