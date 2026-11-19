//! Wallet bridge protocol v1: host <-> device signing requests over USB.
//!
//! Transport: CTAPHID vendor commands on the vault's FIDO interface (no USB
//! mode switch; coexists with FIDO2/U2F). One CTAPHID message carries one JSON
//! document (max 7609 bytes, the CTAPHID message limit).
//!
//!   0x75 WALLET_REQUEST  host -> {"v":1,"method":..,"params":{..},"origin":".."}
//!                        device -> immediate result (get_info) or
//!                                  {"v":1,"status":"pending","request":<id>}
//!   0x76 WALLET_POLL     host -> {"v":1,"request":<id>}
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
//! Trust model: the host is untrusted. The device re-parses and displays
//! everything it signs; `origin` is shown but labelled "reported by host"
//! because the device cannot verify it.
//!
//! Methods (params):
//!   get_info        {}                                        -> immediate
//!   get_accounts    {chain}                                   -> {accounts:[addr]}
//!   sign_message    {chain, message_hex, format?}             -> {signature, address}
//!                   eth: EIP-191 personal_sign (0x r||s||v hex)
//!                   btc: format "bip322" (default) | "legacy" (base64)
//!                   sui: Sui PersonalMessage (base64 flag||sig||pubkey)
//!   sign_typed_data {chain:"eth", typed_data:{EIP-712 v4 JSON}} -> {signature, address}

use serde_json::{Value, json};

use super::eth::eip712::TypedData;

pub const PROTOCOL_VERSION: u64 = 1;
pub const MAX_MESSAGE_BYTES: usize = 7609;
/// Longest message accepted for sign_message (must fit on review screens).
pub const MAX_SIGN_MESSAGE_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Eth,
    Btc,
    Sui,
}

impl Chain {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "eth" | "ethereum" => Some(Chain::Eth),
            "btc" | "bitcoin" => Some(Chain::Btc),
            "sui" => Some(Chain::Sui),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Chain::Eth => "Ethereum",
            Chain::Btc => "Bitcoin",
            Chain::Sui => "Sui",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtcFormat {
    Bip322,
    Legacy,
}

#[derive(Debug, Clone)]
pub enum Method {
    GetInfo,
    GetAccounts { chain: Chain },
    SignMessage { chain: Chain, message: Vec<u8>, btc_format: BtcFormat },
    SignTypedData { typed: TypedData },
}

impl Method {
    pub fn name(&self) -> &'static str {
        match self {
            Method::GetInfo => "get_info",
            Method::GetAccounts { .. } => "get_accounts",
            Method::SignMessage { .. } => "sign_message",
            Method::SignTypedData { .. } => "sign_typed_data",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub method: Method,
    /// Host-reported requester (e.g. "https://app.example.org"); unverified.
    pub origin: Option<String>,
}

pub fn error_response(msg: &str) -> Vec<u8> {
    json!({"v": PROTOCOL_VERSION, "status": "error", "error": msg}).to_string().into_bytes()
}

pub fn info_response() -> Vec<u8> {
    json!({
        "v": PROTOCOL_VERSION,
        "status": "ok",
        "result": {
            "device": "precursor",
            "app": "vault",
            "protocol": PROTOCOL_VERSION,
            "methods": ["get_info", "get_accounts", "sign_message", "sign_typed_data"],
            "chains": ["eth", "btc", "sui"]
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
    if v.get("v").and_then(|x| x.as_u64()) != Some(PROTOCOL_VERSION) {
        return Err("unsupported_version".into());
    }
    let origin = match v.get("origin") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            // Shown on screen: keep it short and printable.
            if s.len() > 128 || s.chars().any(|c| c.is_control()) {
                return Err("bad_origin".into());
            }
            Some(s.clone())
        }
        _ => return Err("bad_origin".into()),
    };
    let method = v.get("method").and_then(|m| m.as_str()).ok_or("missing_method")?;
    let params = v.get("params").cloned().unwrap_or(json!({}));
    let chain = || -> Result<Chain, String> {
        params.get("chain").and_then(|c| c.as_str()).and_then(Chain::parse).ok_or_else(|| "bad_chain".to_string())
    };
    let method = match method {
        "get_info" => Method::GetInfo,
        "get_accounts" => Method::GetAccounts { chain: chain()? },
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
            let typed = TypedData::from_json(td).map_err(|e| format!("bad_typed_data: {:?}", e))?;
            // Fail now rather than after the user approves.
            typed.signing_hash().map_err(|e| format!("bad_typed_data: {:?}", e))?;
            Method::SignTypedData { typed }
        }
        _ => return Err("unknown_method".into()),
    };
    Ok(Request { method, origin })
}

/// Outcome of a request after the user acted on it.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Ok(Value),
    Rejected,
    Error(String),
}

#[derive(Debug, Clone)]
enum Slot {
    Idle,
    Pending { id: u32, request: Request, taken: bool },
    Done { id: u32, outcome: Outcome },
}

/// Single-request state shared between the USB thread and the UI thread.
#[derive(Debug)]
pub struct BridgeState {
    slot: Slot,
    next_id: u32,
}

impl BridgeState {
    /// `seed` should be random so request ids aren't predictable across boots.
    pub fn new(seed: u32) -> Self { BridgeState { slot: Slot::Idle, next_id: seed | 1 } }

    /// Queue a request; returns the pending response bytes and its id.
    pub fn submit(&mut self, request: Request) -> Result<(u32, Vec<u8>), Vec<u8>> {
        match self.slot {
            Slot::Pending { .. } => return Err(error_response("busy")),
            // An unread result is dropped by a new request (the host gave up on it).
            Slot::Done { .. } | Slot::Idle => {}
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(2);
        self.slot = Slot::Pending { id, request, taken: false };
        Ok((id, json!({"v": PROTOCOL_VERSION, "status": "pending", "request": id}).to_string().into_bytes()))
    }

    /// UI thread: take the pending request to work on (once).
    pub fn take(&mut self) -> Option<(u32, Request)> {
        if let Slot::Pending { id, request, taken } = &mut self.slot {
            if !*taken {
                *taken = true;
                return Some((*id, request.clone()));
            }
        }
        None
    }

    /// UI thread: record the outcome for request `id`.
    pub fn complete(&mut self, id: u32, outcome: Outcome) {
        if let Slot::Pending { id: pid, .. } = self.slot {
            if pid == id {
                self.slot = Slot::Done { id, outcome };
            }
        }
    }

    /// USB thread: answer a WALLET_POLL payload. A delivered result is cleared.
    pub fn poll(&mut self, payload: &[u8]) -> Vec<u8> {
        let id = match serde_json::from_slice::<Value>(payload).ok().and_then(|v| v.get("request")?.as_u64()) {
            Some(id) => id as u32,
            None => return error_response("bad_poll"),
        };
        match &self.slot {
            Slot::Pending { id: pid, .. } if *pid == id => {
                json!({"v": PROTOCOL_VERSION, "status": "pending"}).to_string().into_bytes()
            }
            Slot::Done { id: did, outcome } if *did == id => {
                let resp = match outcome {
                    Outcome::Ok(result) => json!({"v": PROTOCOL_VERSION, "status": "ok", "result": result}),
                    Outcome::Rejected => json!({"v": PROTOCOL_VERSION, "status": "rejected"}),
                    Outcome::Error(e) => json!({"v": PROTOCOL_VERSION, "status": "error", "error": e}),
                };
                self.slot = Slot::Idle;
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
        assert_eq!(req(r#"{"v":2,"method":"get_info"}"#).unwrap_err(), "unsupported_version");
        assert_eq!(req(r#"{"v":1,"method":"nope"}"#).unwrap_err(), "unknown_method");
        assert_eq!(req(r#"{"v":1,"method":"get_accounts","params":{"chain":"doge"}}"#).unwrap_err(), "bad_chain");
        assert_eq!(
            req(r#"{"v":1,"method":"sign_message","params":{"chain":"eth","message_hex":"xyz"}}"#).unwrap_err(),
            "bad_message_hex"
        );
        assert_eq!(req(r#"{"v":1,"method":"get_info","origin":"a\nb"}"#).unwrap_err(), "bad_origin");
        assert!(req(r#"{"v":1,"method":"sign_typed_data","params":{"chain":"eth","typed_data":{"types":{}}}}"#)
            .unwrap_err()
            .starts_with("bad_typed_data"));
        let big = format!(r#"{{"v":1,"method":"sign_message","params":{{"chain":"eth","message_hex":"{}"}}}}"#, "ab".repeat(3000));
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
        assert!(String::from_utf8(st.poll(format!(r#"{{"request":{}}}"#, id).as_bytes())).unwrap().contains("pending"));
        // wrong id
        assert!(String::from_utf8(st.poll(br#"{"request":7}"#)).unwrap().contains("unknown_request"));
        // UI takes it exactly once
        let (tid, _) = st.take().unwrap();
        assert_eq!(tid, id);
        assert!(st.take().is_none());
        st.complete(id, Outcome::Ok(json!({"accounts": ["0xabc"]})));
        let out = String::from_utf8(st.poll(format!(r#"{{"request":{}}}"#, id).as_bytes())).unwrap();
        assert!(out.contains("\"ok\"") && out.contains("0xabc"), "{}", out);
        // result is delivered once
        assert!(String::from_utf8(st.poll(format!(r#"{{"request":{}}}"#, id).as_bytes())).unwrap().contains("unknown_request"));
        // next request gets a new id
        let (id2, _) = st.submit(r()).unwrap();
        assert_ne!(id, id2);
        st.take();
        st.complete(id2, Outcome::Rejected);
        assert!(String::from_utf8(st.poll(format!(r#"{{"request":{}}}"#, id2).as_bytes())).unwrap().contains("rejected"));
    }
}
