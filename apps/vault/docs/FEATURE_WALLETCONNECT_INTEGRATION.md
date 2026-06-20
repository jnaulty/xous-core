# Feature: WalletConnect Integration

## Overview

This feature enables web and mobile applications to connect to the Xous Vault hardware device using the WalletConnect v2 Sign API protocol. This provides a secure, QR-code based connection method that works across all browsers and mobile platforms, without requiring USB access or browser extensions.

**Status:** Proposed
**Priority:** Medium
**Estimated Effort:** 6-8 weeks
**Dependencies:** Network service, QR code support

---

## Motivation

### Why WalletConnect?

1. **Universal Compatibility** - Works in all browsers (including Firefox, Safari)
2. **Mobile Support** - Connect via QR code scanning
3. **Massive Ecosystem** - 400+ DApps already support WalletConnect
4. **Cross-Platform** - Works on desktop, mobile, and hardware wallets
5. **Proven Protocol** - Battle-tested with millions of users

### Use Cases

- Mobile wallet users scanning QR codes from desktop DApps
- Browsers without WebUSB support (Firefox, Safari)
- Remote signing (device doesn't need to be on same machine)
- Multi-device workflows
- DApps that already support WalletConnect (no integration needed)

---

## Technical Architecture

### Components

```
┌──────────────┐         ┌────────────────┐         ┌──────────────┐
│   Web DApp   │         │  WalletConnect │         │  Xous Vault  │
│  (Browser)   │  WSS ◄─►│  Relay Server  │◄─► WSS  │  (Hardware)  │
└──────────────┘         └────────────────┘         └──────────────┘
      │                          │                         │
      │ 1. Generate pairing URI  │                         │
      ├──────────────────────────►                         │
      │                           │                         │
      │ 2. Display QR code        │                         │
      │                           │  3. Scan QR & pair      │
      │                           ◄─────────────────────────┤
      │                           │                         │
      │  4. Session established   │                         │
      │                           │                         │
      │ 5. Send signing request   │  6. Forward request     │
      ├──────────────────────────►─────────────────────────►
      │                           │                         │
      │                           │  7. User approves       │
      │                           │                         │
      │ 8. Return signature       │  9. Forward signature   │
      ◄───────────────────────────◄─────────────────────────┤
```

### Protocol Stack

1. **Transport Layer**: WebSocket (to WalletConnect relay)
2. **Encryption Layer**: ChaCha20-Poly1305 (end-to-end encryption)
3. **Message Layer**: JSON-RPC 2.0
4. **Session Layer**: WalletConnect Sign API v2
5. **Application Layer**: Chain-specific signing requests

---

## WalletConnect Protocol Overview

### Session Lifecycle

```
┌─────────────┐
│   Pairing   │  Initial connection via QR code or deep link
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Permission  │  DApp requests chains/methods/events
└──────┬──────┘
       │
       ▼
┌─────────────┐
│   Active    │  Session ready for signing requests
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Disconnect  │  Either party terminates session
└─────────────┘
```

### Message Flow

1. **Pairing:**
   - DApp generates pairing URI: `wc:topic@2?relay-protocol=irn&symKey=...`
   - Displays as QR code
   - Wallet scans QR and establishes encrypted channel

2. **Session Proposal:**
   - DApp sends session request with:
     - Required chains (e.g., `eip155:1` for Ethereum mainnet)
     - Required methods (e.g., `eth_sendTransaction`, `personal_sign`)
     - DApp metadata (name, description, icons, URL)
   - Wallet displays proposal to user
   - User approves or rejects

3. **Session Response:**
   - Wallet sends approved accounts and chains
   - Session is now active

4. **Signing Requests:**
   - DApp sends JSON-RPC request (e.g., `eth_signTransaction`)
   - Wallet parses, displays, and prompts for approval
   - User approves or rejects
   - Wallet returns signature or error

5. **Disconnect:**
   - Either party can disconnect
   - Session is terminated

---

## Implementation Design

### Rust Components

#### 1. WalletConnect Client

**File:** `apps/vault/src/crypto/walletconnect/client.rs`

```rust
pub struct WalletConnectClient {
    relay_url: String,
    websocket: WebSocketClient,
    sessions: HashMap<String, Session>,
    pairing_topic: Option<String>,
    symkey: [u8; 32],
}

impl WalletConnectClient {
    pub fn new(relay_url: String) -> Self;

    // Connection
    pub async fn connect(&mut self) -> Result<()>;
    pub async fn disconnect(&mut self) -> Result<()>;

    // Pairing
    pub fn generate_pairing_uri(&mut self) -> String;
    pub async fn pair(&mut self, uri: &str) -> Result<()>;

    // Session management
    pub async fn approve_session(&mut self, session_id: &str, accounts: Vec<String>) -> Result<()>;
    pub async fn reject_session(&mut self, session_id: &str, reason: &str) -> Result<()>;
    pub async fn disconnect_session(&mut self, session_id: &str) -> Result<()>;

    // Message handling
    pub async fn handle_message(&mut self, message: WcMessage) -> Result<WcResponse>;

    // Signing
    pub async fn approve_request(&mut self, id: u64, result: serde_json::Value) -> Result<()>;
    pub async fn reject_request(&mut self, id: u64, error: WcError) -> Result<()>;
}
```

#### 2. WebSocket Client

**File:** `apps/vault/src/crypto/walletconnect/websocket.rs`

```rust
pub struct WebSocketClient {
    url: String,
    connection: Option<WebSocketStream>,
}

impl WebSocketClient {
    pub async fn connect(url: &str) -> Result<Self>;
    pub async fn send(&mut self, data: Vec<u8>) -> Result<()>;
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>>;
    pub async fn close(&mut self) -> Result<()>;
}
```

**Dependencies:**
- Add `tungstenite` or `tokio-tungstenite` for WebSocket support
- Or implement minimal WebSocket client using `ureq` (if it supports WebSocket)

#### 3. Encryption Layer

**File:** `apps/vault/src/crypto/walletconnect/crypto.rs`

```rust
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

pub struct WcCrypto {
    cipher: ChaCha20Poly1305,
}

impl WcCrypto {
    pub fn new(key: &[u8; 32]) -> Self;

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>>;
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;

    // Key derivation
    pub fn derive_symkey() -> [u8; 32];
    pub fn hkdf_expand(key: &[u8], info: &[u8]) -> [u8; 32];
}
```

**Note:** Already have `chacha20poly1305` crate in dependencies!

#### 4. Session Manager

**File:** `apps/vault/src/crypto/walletconnect/session.rs`

```rust
pub struct Session {
    pub topic: String,
    pub symkey: [u8; 32],
    pub peer_metadata: PeerMetadata,
    pub expiry: u64,
    pub accounts: Vec<String>,
    pub chains: Vec<String>,
    pub methods: Vec<String>,
}

pub struct PeerMetadata {
    pub name: String,
    pub description: String,
    pub url: String,
    pub icons: Vec<String>,
}

impl Session {
    pub fn is_expired(&self) -> bool;
    pub fn supports_chain(&self, chain: &str) -> bool;
    pub fn supports_method(&self, method: &str) -> bool;
}
```

#### 5. JSON-RPC Handler

**File:** `apps/vault/src/crypto/walletconnect/jsonrpc.rs`

```rust
use serde_json::{json, Value};

pub enum JsonRpcRequest {
    EthSendTransaction(EthTransaction),
    EthSignTransaction(EthTransaction),
    EthSign(EthSignParams),
    PersonalSign(PersonalSignParams),
    EthSignTypedData(TypedDataParams),
    SuiSignTransaction(SuiSignParams),
    SuiSignMessage(SuiSignParams),
}

pub struct JsonRpcResponse {
    pub id: u64,
    pub result: Option<Value>,
    pub error: Option<JsonRpcError>,
}

pub fn parse_request(method: &str, params: Value) -> Result<JsonRpcRequest>;
pub fn build_response(id: u64, result: Value) -> JsonRpcResponse;
pub fn build_error(id: u64, code: i32, message: &str) -> JsonRpcResponse;
```

#### 6. Chain-Specific Parsers

**File:** `apps/vault/src/crypto/walletconnect/chains/ethereum.rs`

```rust
pub struct EthTransaction {
    pub from: String,
    pub to: String,
    pub value: String,
    pub gas: String,
    pub gas_price: String,
    pub data: Option<String>,
    pub nonce: String,
    pub chain_id: u64,
}

impl EthTransaction {
    pub fn from_json(json: &Value) -> Result<Self>;
    pub fn display_summary(&self) -> String;
    pub fn sign(&self, private_key: &[u8]) -> Result<String>;
}
```

**File:** `apps/vault/src/crypto/walletconnect/chains/sui.rs`

```rust
pub struct SuiSignParams {
    pub transaction: Vec<u8>,
    pub account: String,
}

impl SuiSignParams {
    pub fn from_json(json: &Value) -> Result<Self>;
    pub fn display_summary(&self) -> String;
    pub fn sign(&self, private_key: &[u8]) -> Result<String>;
}
```

### UI Integration

#### 1. QR Code Display

**File:** `apps/vault/src/actions.rs`

```rust
impl ActionManager {
    pub fn menu_walletconnect_pair(&mut self) {
        // Generate pairing URI
        let uri = self.wc_client.generate_pairing_uri();

        // Generate QR code
        let qr_code = qrcode::QrCode::new(&uri).unwrap();
        let qr_image = qr_code.render::<char>()
            .quiet_zone(false)
            .module_dimensions(2, 1)
            .build();

        // Display QR code on screen
        self.modals.show_notification(&format!(
            "Scan QR Code with DApp:\n\n{}\n\nWaiting for connection...",
            qr_image
        ), None).ok();

        // Wait for pairing (async)
        // This would need to be handled in a background thread
    }

    pub fn menu_walletconnect_sessions(&mut self) {
        // List active sessions
        let sessions = self.wc_client.list_sessions();

        for session in sessions {
            self.modals.add_list_item(&format!(
                "{} ({})",
                session.peer_metadata.name,
                session.peer_metadata.url
            )).ok();
        }

        // Allow user to select session to disconnect
    }

    pub fn handle_walletconnect_request(&mut self, request: JsonRpcRequest) {
        match request {
            JsonRpcRequest::EthSignTransaction(tx) => {
                self.handle_eth_sign_request(tx);
            }
            JsonRpcRequest::SuiSignTransaction(params) => {
                self.handle_sui_sign_request(params);
            }
            // ... other methods
        }
    }

    fn handle_eth_sign_request(&mut self, tx: EthTransaction) {
        // Display transaction details
        let details = format!(
            "Ethereum Transaction\n\
            \n\
            From: {}\n\
            To: {}\n\
            Amount: {} ETH\n\
            Gas: {} @ {} gwei\n\
            \n\
            Approve?",
            tx.from,
            tx.to,
            // Parse and format value
            // ...
        );

        // Prompt user
        if self.modals.show_confirmation(&details).unwrap() {
            // Unlock wallet
            let password = self.prompt_password();
            let wallet = self.decrypt_wallet(&password);

            // Sign transaction
            let signature = tx.sign(&wallet.private_key).unwrap();

            // Send response
            self.wc_client.approve_request(request_id, signature).await;
        } else {
            // User rejected
            self.wc_client.reject_request(request_id, "User rejected").await;
        }
    }
}
```

#### 2. Background Thread for WebSocket

**File:** `apps/vault/src/main.rs`

```rust
// Spawn WalletConnect background thread
let wc_sid = xous::create_server().unwrap();
let wc_conn = xous::connect(wc_sid).unwrap();

let _ = thread::spawn({
    let actions_conn = actions_conn.clone();
    move || {
        let mut wc_client = WalletConnectClient::new(
            "wss://relay.walletconnect.com".to_string()
        );

        loop {
            // Poll WebSocket for messages
            if let Ok(Some(message)) = wc_client.recv_message() {
                match message {
                    WcMessage::SessionProposal(proposal) => {
                        // Forward to actions thread to show approval UI
                        send_message(
                            actions_conn,
                            Message::new_scalar(
                                ActionOp::WalletConnectSessionProposal.to_usize().unwrap(),
                                0, 0, 0, 0
                            )
                        ).ok();
                    }
                    WcMessage::SessionRequest(request) => {
                        // Forward to actions thread for signing
                        // ...
                    }
                    WcMessage::SessionDelete(topic) => {
                        // Handle disconnect
                    }
                }
            }

            // Sleep briefly to avoid busy loop
            thread::sleep(Duration::from_millis(100));
        }
    }
});
```

### Storage

#### Persist Sessions

**File:** `apps/vault/src/storage.rs`

```rust
pub struct WalletConnectSession {
    pub version: u32,
    pub topic: String,
    pub symkey: Vec<u8>,
    pub peer_name: String,
    pub peer_url: String,
    pub expiry: u64,
    pub accounts: Vec<String>,
}

impl StorageContent for WalletConnectSession {
    fn key_name() -> &'static str {
        "walletconnect.sessions"
    }

    fn serialize(&self) -> Result<Vec<u8>, Error> {
        Ok(rkyv::to_bytes::<_, 256>(self).unwrap().to_vec())
    }

    fn deserialize(data: &[u8]) -> Result<Self, Error> {
        rkyv::from_bytes(data).map_err(|_| Error::ParseError)
    }
}
```

Store in PDDB under `walletconnect.sessions` basis.

---

## WalletConnect Sign API Methods

### Ethereum/EVM Chains (CAIP-2: eip155)

| Method | Description | Params |
|--------|-------------|--------|
| `eth_sendTransaction` | Sign and broadcast tx | `[TransactionObject]` |
| `eth_signTransaction` | Sign tx (no broadcast) | `[TransactionObject]` |
| `eth_sign` | Sign arbitrary data | `[address, message]` |
| `personal_sign` | Sign human-readable msg | `[message, address]` |
| `eth_signTypedData` | Sign EIP-712 typed data | `[address, typedData]` |
| `eth_signTypedData_v4` | Sign EIP-712 v4 | `[address, typedData]` |
| `wallet_switchEthereumChain` | Switch network | `[{chainId}]` |
| `wallet_addEthereumChain` | Add custom network | `[ChainConfig]` |

### Sui Chain (CAIP-2: sui)

| Method | Description | Params |
|--------|-------------|--------|
| `sui_signTransaction` | Sign transaction | `[{transaction, account}]` |
| `sui_signMessage` | Sign message | `[{message, account}]` |
| `sui_getAccounts` | List accounts | `[]` |
| `sui_executeTransaction` | Sign & execute | `[{transaction, account}]` |

### Solana Chain (CAIP-2: solana)

| Method | Description | Params |
|--------|-------------|--------|
| `solana_signTransaction` | Sign transaction | `[{transaction}]` |
| `solana_signMessage` | Sign message | `[{message}]` |
| `solana_signAllTransactions` | Sign multiple | `[{transactions}]` |

### Bitcoin Chain (CAIP-2: bip122)

| Method | Description | Params |
|--------|-------------|--------|
| `bitcoin_signPsbt` | Sign PSBT | `[{psbt}]` |
| `bitcoin_getAccounts` | List accounts | `[]` |

---

## Dependencies

### New Crates Needed

```toml
# WebSocket support
tungstenite = { version = "0.20", default-features = false }
# OR
tokio-tungstenite = { version = "0.20", features = ["native-tls"], optional = true }

# JSON parsing (already have serde_json for ureq)
# serde_json = { version = "1.0", optional = true } # Already present

# URL parsing
url = { version = "2.4", default-features = false, optional = true }

# Base64 encoding (already have base64ct)
# base64ct = { version = "1.6", features = ["std"], optional = true } # Already present

# UUID generation for topics
uuid = { version = "1.6", default-features = false, features = ["v4", "fast-rng"], optional = true }
```

### Feature Flag

```toml
[features]
walletconnect = [
    "crypto-wallet",      # Depends on crypto wallet feature
    "tungstenite",
    "serde_json",
    "url",
    "uuid",
]
```

---

## Implementation Plan

### Phase 1: Protocol Foundation (Week 1-2)

**Tasks:**
1. Research WalletConnect v2 specification
2. Set up WebSocket client infrastructure
3. Implement encryption layer (ChaCha20-Poly1305)
4. Create basic message framing
5. Implement pairing URI generation
6. Test WebSocket connection to relay

**Deliverable:** Can connect to WalletConnect relay and establish encrypted channel

### Phase 2: Session Management (Week 2-3)

**Tasks:**
1. Implement session proposal handling
2. Add session approval/rejection UI
3. Create session storage (PDDB)
4. Implement session lifecycle (connect, active, disconnect)
5. Add session listing in UI
6. Handle session expiry

**Deliverable:** Can establish and manage WalletConnect sessions

### Phase 3: Ethereum Support (Week 3-4)

**Tasks:**
1. Implement Ethereum JSON-RPC method parsing
2. Add transaction parsing and display
3. Implement ECDSA signing (secp256k1)
4. Support `eth_signTransaction`
5. Support `personal_sign`
6. Support `eth_signTypedData_v4`
7. Add EIP-1559 transaction support

**Deliverable:** Can sign Ethereum transactions via WalletConnect

### Phase 4: Multi-Chain Support (Week 4-5)

**Tasks:**
1. Add Sui signing methods
2. Add Solana signing methods
3. Add Bitcoin PSBT signing
4. Implement chain-specific address derivation
5. Support multi-chain sessions
6. Handle chain switching requests

**Deliverable:** Support for 4 major blockchains

### Phase 5: QR Code & UX (Week 5-6)

**Tasks:**
1. Implement QR code scanning (or generate QR to display)
2. Create pairing flow UI
3. Add transaction approval UI with details
4. Implement session management UI
5. Add notifications for incoming requests
6. Handle background WebSocket thread

**Deliverable:** Complete user experience for WalletConnect

### Phase 6: Testing & Polish (Week 6-8)

**Tasks:**
1. Test with popular DApps (Uniswap, OpenSea, etc.)
2. Handle edge cases (disconnect, timeout, etc.)
3. Add comprehensive error handling
4. Write integration tests
5. Security audit
6. Performance optimization
7. Documentation

**Deliverable:** Production-ready WalletConnect integration

---

## Security Considerations

### Protocol Security

1. **End-to-End Encryption**
   - All messages encrypted with ChaCha20-Poly1305
   - Unique symmetric key per session
   - Perfect forward secrecy

2. **Topic Privacy**
   - Topics are random UUIDs
   - Not guessable or enumerable
   - Relay can't read message contents

3. **Session Expiry**
   - Sessions expire after 7 days by default
   - Expired sessions auto-disconnect
   - User can manually disconnect anytime

4. **Relay Trust**
   - Relay can't decrypt messages
   - Relay can only route messages
   - Relay can DOS but can't steal funds
   - Consider running own relay for production

### Device Security

1. **User Approval Required**
   - Every signature request shows modal
   - Display full transaction details
   - User must explicitly approve

2. **Private Keys Protected**
   - Keys never transmitted
   - Signing happens on-device
   - Encrypted storage in PDDB

3. **Session Validation**
   - Verify session before signing
   - Check expiry before processing
   - Validate chain/method support

4. **Rate Limiting**
   - Limit requests per session
   - Prevent DOS attacks
   - Throttle malicious sessions

### Network Security

1. **TLS/WSS**
   - Use secure WebSocket (wss://)
   - Verify relay TLS certificate
   - No plaintext transmission

2. **Replay Protection**
   - Each message has unique ID
   - Check ID monotonicity
   - Reject duplicate IDs

3. **Origin Validation**
   - Check DApp metadata
   - Warn if suspicious domain
   - Allow user to verify URL

---

## Testing Strategy

### Unit Tests

```rust
#[test]
fn test_encryption_decryption() {
    let crypto = WcCrypto::new(&[0u8; 32]);
    let plaintext = b"Hello WalletConnect";
    let ciphertext = crypto.encrypt(plaintext).unwrap();
    let decrypted = crypto.decrypt(&ciphertext).unwrap();
    assert_eq!(plaintext, &decrypted[..]);
}

#[test]
fn test_session_expiry() {
    let mut session = Session::new(/* ... */);
    session.expiry = current_timestamp() - 1;
    assert!(session.is_expired());
}

#[test]
fn test_jsonrpc_parsing() {
    let request = json!({
        "id": 1,
        "jsonrpc": "2.0",
        "method": "eth_signTransaction",
        "params": [{ "from": "0x...", "to": "0x...", "value": "0x..." }]
    });

    let parsed = parse_request(&request).unwrap();
    assert!(matches!(parsed, JsonRpcRequest::EthSignTransaction(_)));
}
```

### Integration Tests

1. **Relay Connection**
   - Test connection to public relay
   - Test connection to custom relay
   - Test reconnection after disconnect

2. **Session Flow**
   - Test pairing flow
   - Test session approval
   - Test session rejection
   - Test session disconnect

3. **Signing Flows**
   - Test Ethereum transaction signing
   - Test Sui transaction signing
   - Test message signing
   - Test user rejection

### Real-World Testing

1. **DApp Compatibility**
   - Test with Uniswap (Ethereum)
   - Test with OpenSea (Ethereum NFTs)
   - Test with Sui dApps
   - Test with Raydium (Solana)

2. **Browser Testing**
   - Chrome, Firefox, Safari, Edge
   - Mobile browsers (iOS Safari, Android Chrome)
   - Different network conditions

3. **Device Testing**
   - Test on actual Xous hardware
   - Test with hosted mode
   - Test reconnection scenarios
   - Test concurrent sessions

---

## UX Flow

### Connection Flow

```
1. User visits DApp
   ↓
2. DApp displays "Connect Wallet" button
   ↓
3. User clicks WalletConnect option
   ↓
4. DApp shows QR code with pairing URI
   ↓
5. User opens Vault, selects "WalletConnect" → "Scan QR"
   ↓
6. Vault scans QR code (or manually enters URI)
   ↓
7. Vault shows session proposal:
   ┌────────────────────────────────┐
   │ Connect to DApp?               │
   │                                │
   │ Name: Uniswap                  │
   │ URL: app.uniswap.org          │
   │                                │
   │ Requesting access to:          │
   │ • Ethereum Mainnet             │
   │ • Your address                 │
   │                                │
   │ Methods:                       │
   │ • eth_signTransaction          │
   │ • personal_sign                │
   │                                │
   │ [Approve] [Reject]             │
   └────────────────────────────────┘
   ↓
8. User approves
   ↓
9. Session established
   ↓
10. DApp now shows wallet connected
```

### Signing Flow

```
1. User initiates action on DApp (e.g., swap tokens)
   ↓
2. DApp sends signing request via WalletConnect
   ↓
3. Vault receives request and vibrates/beeps
   ↓
4. Vault shows notification: "Uniswap is requesting a signature"
   ↓
5. User opens Vault
   ↓
6. Vault displays transaction details:
   ┌────────────────────────────────┐
   │ Sign Transaction?              │
   │                                │
   │ DApp: Uniswap                  │
   │ Network: Ethereum Mainnet      │
   │                                │
   │ Swapping:                      │
   │ 1.0 ETH → ~2,345 USDC         │
   │                                │
   │ Transaction Fee:               │
   │ 0.0023 ETH (~$4.56)           │
   │                                │
   │ ⚠ WARNING: Double-check all   │
   │ details before approving!      │
   │                                │
   │ [Approve] [Reject]             │
   └────────────────────────────────┘
   ↓
7. User enters password (if required)
   ↓
8. User approves
   ↓
9. Vault signs transaction on-device
   ↓
10. Vault sends signature to DApp
   ↓
11. DApp broadcasts transaction to network
   ↓
12. Vault shows: "Transaction signed! Check DApp for status."
```

---

## Configuration

### User Settings

**File:** `apps/vault/src/actions.rs`

```rust
// WalletConnect settings stored in PDDB
pub struct WalletConnectConfig {
    pub relay_url: String,           // Default: wss://relay.walletconnect.com
    pub auto_approve: bool,           // Default: false (always ask)
    pub max_sessions: usize,          // Default: 10
    pub session_expiry_days: u32,     // Default: 7
    pub require_password: bool,       // Default: true
}

impl ActionManager {
    pub fn menu_walletconnect_settings(&mut self) {
        // Show settings menu
        // - Change relay URL
        // - Toggle auto-approve (dangerous!)
        // - Set max concurrent sessions
        // - Set session expiry
        // - Toggle password requirement
    }
}
```

### Relay Server

**Default:** Use public WalletConnect relay
- `wss://relay.walletconnect.com`

**Custom:** Allow users to run own relay
- More privacy
- Better control
- Can audit traffic
- Instructions in docs

---

## Comparison with USB Integration

| Aspect | USB/WebHID | WalletConnect |
|--------|------------|---------------|
| **Browser Support** | Chrome, Edge, Opera | All browsers |
| **Mobile Support** | No | Yes |
| **Latency** | Very low (<100ms) | Medium (~500ms) |
| **Setup** | Plug in USB | Scan QR code |
| **Security** | Direct connection | E2E encrypted relay |
| **Dependency** | None | Relay server |
| **DApp Support** | Need SDK integration | 400+ DApps ready |
| **Offline** | Yes | No (needs network) |
| **Distance** | Same machine | Any device/location |

**Recommendation:** Offer both! USB for desktop power users, WalletConnect for mobile and compatibility.

---

## Known Limitations

### Protocol Limitations

1. **Relay Dependency**
   - Requires relay server to be online
   - Central point of failure (mitigated with own relay)
   - Potential metadata leakage to relay (IP addresses)

2. **Network Requirement**
   - Device must have internet access
   - Doesn't work offline
   - Latency depends on network

3. **QR Code Scanning**
   - Current Xous hardware may not have camera
   - Alternative: Manual URI entry or companion app
   - Or display QR on device for mobile app to scan (reverse flow)

### Implementation Challenges

1. **Async/Threading**
   - WebSocket requires background thread
   - Coordination with main UI thread
   - Message passing overhead

2. **WebSocket Libraries**
   - May need custom implementation for no_std
   - Existing libraries are std-only
   - Consider minimal WebSocket for Xous

3. **JSON Parsing**
   - Large JSON payloads
   - Need efficient parsing
   - Memory constraints

---

## Future Enhancements

### Phase 2 Features

1. **Push Notifications**
   - Use WalletConnect Notify API
   - Receive notifications from DApps
   - Event subscriptions

2. **Chat Support**
   - Use WalletConnect Chat API
   - Direct messaging with DApps
   - Support requests

3. **Wallet Discovery**
   - Register in WalletConnect registry
   - Make Xous Vault discoverable
   - Increase adoption

4. **Custom Relay**
   - Package relay server for Xous users
   - Instructions for self-hosting
   - Privacy-focused option

5. **Bridge Protocol**
   - Support WalletConnect v1 for legacy DApps
   - Bridge v1 ↔ v2 automatically

---

## Success Metrics

### Technical Metrics

- Session establishment success rate > 95%
- Message round-trip latency < 1 second
- WebSocket uptime > 99%
- Zero key exposures

### Adoption Metrics

- Number of sessions created
- Number of transactions signed
- Number of supported DApps
- User satisfaction scores

### Security Metrics

- Zero critical vulnerabilities
- Security audit passed
- Responsible disclosure program
- Bug bounty (if budget allows)

---

## References

### Specifications

- [WalletConnect v2 Specs](https://specs.walletconnect.com/2.0/)
- [CAIP-2: Blockchain ID Specification](https://github.com/ChainAgnostic/CAIPs/blob/master/CAIPs/caip-2.md)
- [CAIP-10: Account ID Specification](https://github.com/ChainAgnostic/CAIPs/blob/master/CAIPs/caip-10.md)
- [CAIP-25: Provider Request](https://github.com/ChainAgnostic/CAIPs/blob/master/CAIPs/caip-25.md)
- [JSON-RPC 2.0 Specification](https://www.jsonrpc.org/specification)

### Implementations

- [WalletConnect Rust SDK](https://github.com/WalletConnect/WalletConnectRust) (if exists)
- [WalletConnect Kotlin SDK](https://github.com/WalletConnect/WalletConnectKotlinV2)
- [WalletConnect Swift SDK](https://github.com/WalletConnect/WalletConnectSwiftV2)
- [MetaMask WalletConnect Integration](https://github.com/MetaMask/metamask-mobile/tree/main/app/core/WalletConnect)

### Tools

- [WalletConnect Explorer](https://explorer.walletconnect.com/)
- [WalletConnect DApp Registry](https://registry.walletconnect.com/)
- [WalletConnect Test DApp](https://react-app.walletconnect.com/)

---

## Appendix

### Example Session Proposal Message

```json
{
  "id": 1234567890,
  "topic": "c9e04e9d65f3d7e8d3c5f2b1a9e8d7c6",
  "params": {
    "id": 1234567890,
    "expiry": 1704067200,
    "relays": [
      {
        "protocol": "irn",
        "data": ""
      }
    ],
    "proposer": {
      "publicKey": "a5b8c3d4e5f6...",
      "metadata": {
        "name": "Uniswap",
        "description": "Swap, earn, and build on the leading decentralized crypto trading protocol",
        "url": "https://app.uniswap.org",
        "icons": ["https://app.uniswap.org/favicon.ico"]
      }
    },
    "requiredNamespaces": {
      "eip155": {
        "chains": ["eip155:1"],
        "methods": [
          "eth_sendTransaction",
          "eth_signTransaction",
          "eth_sign",
          "personal_sign",
          "eth_signTypedData"
        ],
        "events": ["accountsChanged", "chainChanged"]
      }
    }
  }
}
```

### Example Signing Request

```json
{
  "id": 1234567891,
  "topic": "c9e04e9d65f3d7e8d3c5f2b1a9e8d7c6",
  "params": {
    "request": {
      "method": "eth_signTransaction",
      "params": [
        {
          "from": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
          "to": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
          "value": "0xde0b6b3a7640000",
          "gas": "0x5208",
          "gasPrice": "0x4a817c800",
          "nonce": "0x0"
        }
      ]
    },
    "chainId": "eip155:1"
  }
}
```

### Example Signing Response

```json
{
  "id": 1234567891,
  "topic": "c9e04e9d65f3d7e8d3c5f2b1a9e8d7c6",
  "result": {
    "signature": "0xf3a5b8c9d2e4f1a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c"
  }
}
```

---

**Document Version:** 1.0
**Last Updated:** 2025-10-16
**Author:** Vault Development Team
**Status:** Proposed
