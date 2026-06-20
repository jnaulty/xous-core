# Feature: USB Web Integration (Ledger-Style)

## Overview

This feature enables web applications to communicate directly with the Xous Vault hardware device via USB, similar to how Ledger hardware wallets work. This provides a secure, low-latency connection for signing blockchain transactions and messages without requiring browser extensions or relay servers.

**Status:** Proposed
**Priority:** High
**Estimated Effort:** 4-6 weeks
**Dependencies:** Existing USB HID infrastructure (FIDO2)

---

## Motivation

### Why This Approach?

1. **Direct Connection** - No intermediary servers or relay networks
2. **Low Latency** - Direct USB communication is fast
3. **Browser Support** - Uses standard WebUSB/WebHID APIs
4. **Security** - Private keys never leave the device
5. **Existing Infrastructure** - Leverages current FIDO2 USB HID implementation

### Use Cases

- DeFi applications (Uniswap, Curve, Aave, etc.)
- NFT marketplaces (OpenSea, Rarible)
- Blockchain explorers (Etherscan, Suiscan)
- Custom dApps needing secure transaction signing
- Development tools and testing frameworks

---

## Technical Architecture

### Components

```
┌─────────────────┐          ┌──────────────────┐         ┌─────────────────┐
│  Web DApp       │          │  JavaScript SDK  │         │  Xous Vault     │
│  (Browser)      │  ◄─────► │  (npm package)   │  USB ◄─►│  (Hardware)     │
└─────────────────┘          └──────────────────┘         └─────────────────┘
       │                              │                            │
       │ 1. Request address           │ 2. WebUSB/HID call        │
       │    or signature              │                            │
       ├──────────────────────────────►                           │
       │                               │ 3. Encode request         │
       │                               ├────────────────────────────►
       │                               │                            │
       │                               │ 4. User approval on device │
       │                               │                            │
       │                               │ 5. Response (address/sig) │
       │                               ◄────────────────────────────┤
       │ 6. Return to DApp             │                            │
       ◄───────────────────────────────┤                            │
```

### Protocol Stack

1. **Transport Layer**: WebUSB or WebHID (browser APIs)
2. **Framing Layer**: HID packet framing (similar to FIDO2)
3. **Command Layer**: Vendor-specific commands for crypto operations
4. **Application Layer**: Chain-specific transaction/message handling

---

## USB HID Protocol Extension

### Command Codes

Extend the existing vendor command space in `apps/vault/src/vault_api.rs`:

```rust
// Crypto wallet vendor commands (0x50-0x5F range)
pub const COMMAND_GET_PUBLIC_KEY: u8 = 0x50;
pub const COMMAND_SIGN_TRANSACTION: u8 = 0x51;
pub const COMMAND_SIGN_MESSAGE: u8 = 0x52;
pub const COMMAND_LIST_CHAINS: u8 = 0x53;
pub const COMMAND_GET_ADDRESS: u8 = 0x54;
pub const COMMAND_GET_EXTENDED_PUBLIC_KEY: u8 = 0x55;
```

### Command Specifications

#### 1. GET_PUBLIC_KEY (0x50)

**Request:**
```rust
struct GetPublicKeyRequest {
    chain_id: u32,           // BIP44 coin type (0=BTC, 60=ETH, 501=SOL, 784=SUI)
    derivation_path: [u32; 5], // BIP32 path indices
    display: bool,           // Show address on device screen
}
```

**Response:**
```rust
struct GetPublicKeyResponse {
    public_key: [u8; 33],    // Compressed public key (or 32 for Ed25519)
    chain_code: [u8; 32],    // BIP32 chain code
    address: String,         // Human-readable address
}
```

**CBOR Encoding:**
- Request: `{1: chain_id, 2: [path indices], 3: display_bool}`
- Response: `{1: pubkey_bytes, 2: chaincode_bytes, 3: address_string}`

#### 2. SIGN_TRANSACTION (0x51)

**Request:**
```rust
struct SignTransactionRequest {
    chain_id: u32,           // BIP44 coin type
    derivation_path: [u32; 5], // BIP32 path indices
    transaction_data: Vec<u8>, // Chain-specific transaction bytes
    metadata: TransactionMetadata, // Parsed tx for display
}

struct TransactionMetadata {
    to: String,              // Recipient address
    value: String,           // Amount (as string to avoid precision loss)
    fee: String,             // Transaction fee
    network: String,         // "mainnet", "testnet", etc.
    // Chain-specific fields as needed
}
```

**Response:**
```rust
struct SignTransactionResponse {
    signature: Vec<u8>,      // Raw signature bytes
    signature_type: u8,      // 0=ECDSA, 1=Ed25519, etc.
}
```

**User Flow:**
1. Device receives signing request
2. Vault parses transaction and displays details
3. User reviews: To address, amount, fee, network
4. User approves or rejects on device
5. If approved, sign with derived key
6. Return signature to web application

#### 3. SIGN_MESSAGE (0x52)

**Request:**
```rust
struct SignMessageRequest {
    chain_id: u32,
    derivation_path: [u32; 5],
    message: Vec<u8>,        // UTF-8 or raw bytes
    message_type: u8,        // 0=raw, 1=UTF-8, 2=EIP-712 typed data
}
```

**Response:**
```rust
struct SignMessageResponse {
    signature: Vec<u8>,
    signature_type: u8,
}
```

#### 4. LIST_CHAINS (0x53)

**Request:** Empty

**Response:**
```rust
struct ListChainsResponse {
    chains: Vec<ChainInfo>,
}

struct ChainInfo {
    chain_id: u32,           // BIP44 coin type
    name: String,            // "Bitcoin", "Ethereum", "Sui"
    features: u32,           // Bitflags: 0x01=addresses, 0x02=signing, etc.
}
```

#### 5. GET_ADDRESS (0x54)

Simplified version of GET_PUBLIC_KEY that only returns address (no public key/chaincode).

**Request:**
```rust
struct GetAddressRequest {
    chain_id: u32,
    derivation_path: [u32; 5],
    display: bool,
}
```

**Response:**
```rust
struct GetAddressResponse {
    address: String,
}
```

### Error Codes

Extend `backup::ERROR_*` constants:

```rust
pub const ERROR_INVALID_CHAIN: u8 = 0x60;
pub const ERROR_INVALID_PATH: u8 = 0x61;
pub const ERROR_USER_REJECTED: u8 = 0x62;
pub const ERROR_SIGNING_FAILED: u8 = 0x63;
pub const ERROR_PARSE_FAILED: u8 = 0x64;
pub const ERROR_DEVICE_LOCKED: u8 = 0x65;
```

---

## JavaScript SDK Design

### Package Structure

```
@xous/vault-sdk/
├── src/
│   ├── transport/
│   │   ├── webusb.ts          # WebUSB transport implementation
│   │   ├── webhid.ts          # WebHID transport implementation
│   │   └── transport.ts       # Abstract transport interface
│   ├── chains/
│   │   ├── sui.ts             # Sui-specific methods
│   │   ├── ethereum.ts        # Ethereum-specific methods
│   │   ├── bitcoin.ts         # Bitcoin-specific methods
│   │   └── solana.ts          # Solana-specific methods
│   ├── encoding/
│   │   ├── cbor.ts            # CBOR encoding/decoding
│   │   └── hid.ts             # HID packet framing
│   ├── vault.ts               # Main Vault class
│   ├── types.ts               # TypeScript type definitions
│   └── errors.ts              # Error classes
├── examples/
│   ├── basic.html             # Simple demo
│   ├── sui-transfer.html      # Sui transaction example
│   └── ethereum-sign.html     # Ethereum signing example
├── package.json
├── tsconfig.json
└── README.md
```

### Core API

```typescript
// Main class
class XousVault {
  // Connection
  static async connect(options?: ConnectOptions): Promise<XousVault>
  async disconnect(): Promise<void>

  // Device info
  async listChains(): Promise<ChainInfo[]>
  async getDeviceInfo(): Promise<DeviceInfo>

  // Generic operations
  async getAddress(chain: Chain, path: string, display?: boolean): Promise<string>
  async getPublicKey(chain: Chain, path: string): Promise<PublicKeyInfo>
  async signTransaction(chain: Chain, path: string, txData: Uint8Array): Promise<Signature>
  async signMessage(chain: Chain, path: string, message: string | Uint8Array): Promise<Signature>

  // Chain-specific helpers
  sui: SuiVaultAPI
  ethereum: EthereumVaultAPI
  bitcoin: BitcoinVaultAPI
  solana: SolanaVaultAPI
}

// Sui-specific API
class SuiVaultAPI {
  async getAddress(accountIndex: number, addressIndex: number): Promise<string>
  async signTransaction(tx: SuiTransaction, accountIndex: number): Promise<SuiSignature>
  async signPersonalMessage(message: string, accountIndex: number): Promise<SuiSignature>
}

// Ethereum-specific API
class EthereumVaultAPI {
  async getAddress(accountIndex: number): Promise<string>
  async signTransaction(tx: EthereumTx, accountIndex: number): Promise<EthereumSignature>
  async signMessage(message: string, accountIndex: number): Promise<string>
  async signTypedData(typedData: EIP712TypedData, accountIndex: number): Promise<string>
}
```

### Example Usage

```typescript
// Connect to device
const vault = await XousVault.connect();

// Get Sui address
const suiAddress = await vault.sui.getAddress(0, 0);
console.log("Sui address:", suiAddress);

// Sign Sui transaction
const txBytes = buildSuiTransaction(/* ... */);
const signature = await vault.sui.signTransaction(txBytes, 0);

// Submit to blockchain
await submitTransaction(txBytes, signature);

// Disconnect
await vault.disconnect();
```

### Transport Layer

```typescript
interface Transport {
  connect(): Promise<void>
  disconnect(): Promise<void>
  send(command: number, payload: Uint8Array): Promise<Uint8Array>
  isConnected(): boolean
}

class WebUSBTransport implements Transport {
  private device: USBDevice | null = null;

  async connect(): Promise<void> {
    // Request USB device with vendor filters
    this.device = await navigator.usb.requestDevice({
      filters: [{ vendorId: XOUS_VENDOR_ID }]
    });
    await this.device.open();
    // ... configure device
  }

  async send(command: number, payload: Uint8Array): Promise<Uint8Array> {
    // Frame HID packet
    const packet = this.frameHIDPacket(command, payload);

    // Send via USB
    await this.device.transferOut(ENDPOINT_OUT, packet);

    // Receive response
    const response = await this.device.transferIn(ENDPOINT_IN, 64);

    // Parse and return
    return this.parseHIDPacket(response.data);
  }
}

class WebHIDTransport implements Transport {
  // Similar implementation using navigator.hid API
}
```

### Error Handling

```typescript
class VaultError extends Error {
  code: number;
  constructor(message: string, code: number) {
    super(message);
    this.code = code;
    this.name = 'VaultError';
  }
}

class UserRejectedError extends VaultError {
  constructor() {
    super('User rejected the request on device', 0x62);
    this.name = 'UserRejectedError';
  }
}

class DeviceLockedError extends VaultError {
  constructor() {
    super('Device is locked, please unlock', 0x65);
    this.name = 'DeviceLockedError';
  }
}
```

---

## DApp Integration

### Installation

```bash
npm install @xous/vault-sdk
```

### Basic Integration

```javascript
import { XousVault } from '@xous/vault-sdk';

// Connect button handler
async function connectWallet() {
  try {
    const vault = await XousVault.connect();
    const address = await vault.sui.getAddress(0, 0);

    // Store for later use
    window.vault = vault;
    window.userAddress = address;

    updateUI(address);
  } catch (error) {
    if (error.name === 'NotFoundError') {
      alert('No Xous Vault device found. Please connect your device.');
    } else {
      console.error('Connection failed:', error);
    }
  }
}

// Sign transaction
async function sendTransaction(to, amount) {
  if (!window.vault) {
    throw new Error('Wallet not connected');
  }

  // Build transaction
  const txData = buildTransaction(to, amount);

  // Sign on device
  const signature = await window.vault.sui.signTransaction(txData, 0);

  // Submit to network
  const result = await submitToSui(txData, signature);
  return result;
}
```

### React Hook

```typescript
import { useState, useCallback } from 'react';
import { XousVault } from '@xous/vault-sdk';

export function useXousVault() {
  const [vault, setVault] = useState<XousVault | null>(null);
  const [address, setAddress] = useState<string | null>(null);
  const [isConnected, setIsConnected] = useState(false);

  const connect = useCallback(async () => {
    const v = await XousVault.connect();
    const addr = await v.sui.getAddress(0, 0);

    setVault(v);
    setAddress(addr);
    setIsConnected(true);
  }, []);

  const disconnect = useCallback(async () => {
    if (vault) {
      await vault.disconnect();
      setVault(null);
      setAddress(null);
      setIsConnected(false);
    }
  }, [vault]);

  const signTransaction = useCallback(async (txData: Uint8Array) => {
    if (!vault) throw new Error('Not connected');
    return await vault.sui.signTransaction(txData, 0);
  }, [vault]);

  return { vault, address, isConnected, connect, disconnect, signTransaction };
}
```

---

## Implementation Plan

### Phase 1: Protocol Foundation (Week 1-2)

**Files to modify:**
- `apps/vault/src/vault_api.rs` - Add command constants
- `apps/vault/src/vendor_commands.rs` - Implement command handlers
- `apps/vault/src/ctap/main_hid.rs` - Route new commands
- `apps/vault/src/actions.rs` - Add crypto signing actions

**Tasks:**
1. Define vendor command codes
2. Implement GET_ADDRESS command
3. Add CBOR serialization/deserialization
4. Create basic request/response flow
5. Test with manual USB tools (like `hidapitester`)

**Deliverable:** Device responds to GET_ADDRESS command

### Phase 2: JavaScript SDK Core (Week 2-3)

**Files to create:**
- `sdk/js/src/transport/webusb.ts`
- `sdk/js/src/transport/webhid.ts`
- `sdk/js/src/vault.ts`
- `sdk/js/src/encoding/hid.ts`
- `sdk/js/src/encoding/cbor.ts`

**Tasks:**
1. Set up TypeScript project
2. Implement WebUSB transport
3. Implement HID packet framing
4. Add CBOR encoding (use existing library)
5. Create basic Vault class with getAddress()
6. Write unit tests

**Deliverable:** Can call getAddress() from JavaScript

### Phase 3: Transaction Signing (Week 3-4)

**Vault side:**
- Implement SIGN_TRANSACTION command
- Add transaction parsing for Sui
- Create approval UI modal
- Add signature generation

**SDK side:**
- Implement signTransaction() method
- Add Sui-specific helpers
- Create transaction builders

**Tasks:**
1. Implement signing command handler
2. Parse Sui transaction for display
3. Show approval modal with tx details
4. Generate Ed25519 signature
5. Add signTransaction() to SDK
6. Test end-to-end signing flow

**Deliverable:** Can sign Sui transaction from web app

### Phase 4: Multi-Chain Support (Week 4-5)

**Tasks:**
1. Add Ethereum signing (ECDSA secp256k1)
2. Add Bitcoin signing (ECDSA, P2WPKH/P2PKH)
3. Add Solana signing (Ed25519)
4. Implement chain-specific address derivation
5. Add message signing for all chains
6. Update SDK with chain-specific APIs

**Deliverable:** Support for 4 major blockchains

### Phase 5: Polish & Documentation (Week 5-6)

**Tasks:**
1. Comprehensive error handling
2. Add LIST_CHAINS command
3. Device info command
4. Write SDK documentation
5. Create example applications
6. Add TypeScript definitions
7. Set up CI/CD for npm publishing
8. Security audit of protocol

**Deliverable:** Production-ready SDK and documentation

---

## Security Considerations

### Device Side

1. **User Approval Required**
   - All signing operations must show approval modal
   - Display full transaction details in human-readable format
   - Show recipient address, amount, fee, network
   - User must explicitly approve or reject

2. **Private Key Protection**
   - Keys never leave the device
   - Signing happens entirely on-device
   - No key export functionality

3. **Display Verification**
   - When `display: true`, show address on device screen
   - Protects against MITM attacks

4. **Rate Limiting**
   - Limit signing requests per minute
   - Prevent DOS attacks

5. **Session Management**
   - No persistent sessions
   - Each request is independent
   - Device lock state respected

### SDK/Browser Side

1. **Origin Verification**
   - SDK should verify it's running on expected origin
   - No cross-origin requests without CORS

2. **Input Validation**
   - Validate all inputs before sending to device
   - Check address formats, amounts, paths

3. **Error Messages**
   - Don't leak sensitive information in errors
   - Generic error for failed signature

4. **Transport Security**
   - USB is inherently isolated to the machine
   - No network transmission of sensitive data

### Protocol Security

1. **Message Authentication**
   - Consider adding HMAC to messages
   - Prevent replay attacks

2. **Nonce/Counter**
   - Optional: Add counter to prevent replay
   - Increment on each request

3. **Firmware Verification**
   - SDK could verify device firmware version
   - Warn if outdated

---

## Testing Strategy

### Unit Tests

**Vault (Rust):**
```rust
#[test]
fn test_get_address_sui() {
    let request = GetAddressRequest {
        chain_id: 784,
        derivation_path: [44, 784, 0, 0, 0],
        display: false,
    };

    let response = handle_get_address(request);
    assert!(response.is_ok());
    assert!(response.address.starts_with("0x"));
}

#[test]
fn test_sign_transaction_user_reject() {
    // Mock user rejection
    let result = handle_sign_transaction(/* ... */);
    assert_eq!(result.error_code, ERROR_USER_REJECTED);
}
```

**SDK (TypeScript):**
```typescript
describe('XousVault', () => {
  it('should connect to device', async () => {
    const vault = await XousVault.connect();
    expect(vault.isConnected()).toBe(true);
  });

  it('should get Sui address', async () => {
    const vault = await XousVault.connect();
    const address = await vault.sui.getAddress(0, 0);
    expect(address).toMatch(/^0x[0-9a-f]{64}$/);
  });
});
```

### Integration Tests

1. **Device-SDK Communication**
   - Test all commands with real device
   - Verify CBOR encoding/decoding
   - Check error handling

2. **DApp Integration**
   - Test with sample DApp
   - Verify transaction flow
   - Check edge cases (disconnect, user rejection, etc.)

3. **Browser Compatibility**
   - Test on Chrome, Edge, Opera
   - Verify WebUSB and WebHID modes
   - Test on Windows, macOS, Linux

### Manual Testing

1. **User Flows**
   - Connect wallet
   - View addresses
   - Sign transaction
   - Reject transaction
   - Disconnect

2. **Error Scenarios**
   - Device unplugged during operation
   - Invalid transaction data
   - Insufficient balance
   - Network errors

3. **Security Testing**
   - Attempt to bypass approval screen
   - Malformed requests
   - Replay attacks
   - Rate limiting

---

## Browser Compatibility

### Supported Browsers

| Browser | WebUSB | WebHID | Notes |
|---------|--------|--------|-------|
| Chrome 61+ | ✅ | ✅ | Full support |
| Edge 79+ | ✅ | ✅ | Chromium-based |
| Opera 48+ | ✅ | ✅ | Chromium-based |
| Brave | ✅ | ✅ | May require flag |
| Firefox | ❌ | ❌ | No WebUSB support |
| Safari | ❌ | ❌ | No WebUSB support |

### Platform Requirements

**Linux:**
- Requires udev rules for USB access
- Create `/etc/udev/rules.d/50-xous-vault.rules`:
  ```
  SUBSYSTEM=="usb", ATTR{idVendor}=="XXXX", MODE="0660", GROUP="plugdev"
  ```

**Windows:**
- Works out of the box on Windows 10+
- May need Zadig for driver installation

**macOS:**
- Works on macOS 10.13+
- No additional setup required

---

## Migration Path

### For Existing Users

No migration needed - this is a new feature that doesn't affect existing functionality.

### For DApp Developers

1. Install SDK: `npm install @xous/vault-sdk`
2. Replace existing wallet connection with Xous SDK
3. Update signing flow to use Xous API
4. Test thoroughly

### Backwards Compatibility

- Existing FIDO2 functionality unaffected
- Vendor commands use separate command space
- No breaking changes to current features

---

## Future Enhancements

### Phase 2 Features

1. **Batch Signing**
   - Sign multiple transactions in one flow
   - Useful for DEX aggregators

2. **Smart Contract Interaction**
   - Parse and display contract calls
   - Show method names and parameters

3. **NFT Display**
   - Show NFT metadata in approval screen
   - Render NFT image from URI

4. **Hardware Acceleration**
   - Use device crypto accelerators if available
   - Faster signing for complex transactions

5. **Multi-Signature Support**
   - Coordinate multi-sig wallet operations
   - Export extended public keys

### Web3 Ecosystem Integration

1. **Web3Modal Integration**
   - Add Xous Vault as wallet provider
   - Easy drop-in for existing dApps

2. **WalletConnect Fallback**
   - Use USB when available
   - Fall back to WalletConnect for mobile

3. **Browser Extension**
   - Optional extension for easier integration
   - Injects web3 provider automatically

---

## Success Metrics

### Technical Metrics

- Connection success rate > 95%
- Signing latency < 2 seconds
- SDK bundle size < 100KB (gzipped)
- Zero private key exposures

### Adoption Metrics

- Number of DApps integrated
- Daily active users
- Transactions signed per day
- Developer satisfaction (surveys)

### Security Metrics

- Zero critical vulnerabilities
- Security audit completion
- Penetration testing results
- Responsible disclosure program

---

## References

### Standards

- [WebUSB API](https://wicg.github.io/webusb/)
- [WebHID API](https://wicg.github.io/webhid/)
- [FIDO HID Protocol](https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html#usb)
- [BIP32 HD Wallets](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
- [BIP44 Multi-Account Hierarchy](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki)

### Existing Implementations

- [Ledger WebUSB Transport](https://github.com/LedgerHQ/ledgerjs/tree/master/packages/hw-transport-webusb)
- [Trezor Connect](https://github.com/trezor/trezor-suite/tree/develop/packages/connect)
- [MetaMask Hardware Wallet Support](https://github.com/MetaMask/metamask-extension/tree/develop/ui/pages/settings/security-tab)

### Documentation

- [Ledger Developer Portal](https://developers.ledger.com/)
- [Ethereum JSON-RPC](https://ethereum.org/en/developers/docs/apis/json-rpc/)
- [Sui JSON-RPC API](https://docs.sui.io/sui-api-ref)

---

## Appendix

### Example HID Packet Format

```
Packet Structure (64 bytes):
┌────────────────────────────────────────────────────────────────┐
│ Channel ID (4)  │ Command (1) │ Length (2) │ Payload (57)      │
├────────────────────────────────────────────────────────────────┤
│ 0x12 0x34 0x56  │    0x50     │  0x00 0x20 │ CBOR data...      │
└────────────────────────────────────────────────────────────────┘

For payloads > 57 bytes, use continuation packets:
┌────────────────────────────────────────────────────────────────┐
│ Channel ID (4)  │ Sequence (1) │ Payload (59)                  │
├────────────────────────────────────────────────────────────────┤
│ 0x12 0x34 0x56  │    0x01      │ More CBOR data...             │
└────────────────────────────────────────────────────────────────┘
```

### Sample CBOR Encodings

**GET_ADDRESS Request:**
```
{
  1: 784,                    // chain_id (Sui)
  2: [44, 784, 0, 0, 0],    // derivation_path
  3: false                   // display
}

Hex: A3 01 19 0310 02 85 18 2C 19 0310 00 00 00 03 F4
```

**GET_ADDRESS Response:**
```
{
  1: "0x1a4623343cd42be47d67314fce0ad042f3c82685544bc91d8c11d24e74ba7357"
}

Hex: A1 01 78 42 30 78 31 61 ... (66 chars)
```

---

**Document Version:** 1.0
**Last Updated:** 2025-10-16
**Author:** Vault Development Team
**Status:** Proposed
