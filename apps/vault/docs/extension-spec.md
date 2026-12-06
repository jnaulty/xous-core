# Browser extension + native host for the Precursor wallet: implementation specification

Date: 2026-11-30 · Branch: `jnaulty/vault-with-crypto` · Status: draft for implementation.
Device-side contract: [`clear-signing-spec.md`](clear-signing-spec.md) (bridge v2, display packs). Background: [`clear-signing-research.md`](clear-signing-research.md). Existing host client: [`../tools/wallet-bridge/`](../tools/wallet-bridge/README.md).

Legend: **[V]** verified today (source read, doc fetched, registry queried) · **[K]** prior knowledge, not re-verified · **[U]** uncertain, must be checked before shipping · **DECISION** = open choice, collected in §10 · **FB-n** = feedback on the device spec, collected in §9.

**Branding placeholder.** Owner: Dendritic Technologies LLC. Names are not chosen (candidates: Engram wallet + Synapse extension, Myelin + Axon, Soma + Dendrite). This document uses:

| Placeholder | Meaning | Example if "Engram/Synapse" is chosen |
|---|---|---|
| `{{Wallet}}` | Product name of the device wallet (vault app) | Engram |
| `{{Ext}}` | Browser extension name | Synapse |
| `{{ext}}` | lowercase id fragment | `synapse` |
| `{{rdns}}` | EIP-6963 reverse-DNS id (needs a domain Dendritic controls) | `com.dendritic.synapse` [U: domain] |
| `{{host}}` | native-messaging host name | `com.dendritic.synapse_host` |

---

## 0. Summary

| Item | Decision / recommendation |
|---|---|
| Components | MV3 extension (TypeScript) ↔ native-messaging host `{{host}}` (Rust, single static binary) ↔ Precursor over CTAPHID vendor cmds `0x75`/`0x76`. |
| What the host does | USB transport only: device discovery, request queue, `blob_put` chunking, polling. **No network, no keys, no chain logic.** |
| What the extension does | Dapp providers (EIP-1193/6963, Sui Wallet Standard), per-origin permissions, tx building (nonce, gas, fees, Sui build + dry-run, object BCS fetch), broadcast, pack catalog, WalletConnect. |
| WalletConnect | **In the extension** (Reown WalletKit `@reown/walletkit`, JS). Not in the native host. Reasons in §1.4. |
| EVM chains (owner D15) | Ethereum 1, Base 8453, Sepolia 11155111, Base Sepolia 84532. **No other L2s.** EIP-1559 (type 2) only (D7). Solana later: the chain-adapter layout leaves room, not specified here. |
| Bitcoin (owner D8) | E0–E2: addresses + BIP-322 message signing from the popup. **E3 "Bitcoin" phase: PSBT (BIP-174) signing** for dapps (Sats Connect `signPsbt` via WBIP004 registration) and file/HWI-style interop; needs a new device method `sign_psbt` (FB-17). §3.5. |
| Display packs (owner D2, D3, D10) | Two signer paths: Dendritic's **attested-enclave pack-signing service** and **user-run signers**. Extension shows who signed, links the attestation, lets users add their own pack sources, auto-refreshes packs (entries valid 60 days; 60–180 days "OLD PACK"; > 180 days ignored), and nudges updates when a Sui tx calls an older protocol version. §4.6, §4.7, §5.4. |
| Digests (owner D14) | Approval UI shows the same signing hash **and ERC-8213 (draft) calldata digest** the device shows, for comparison. |
| Browsers | Chrome/Chromium/Brave/Edge first; Firefox in phase E3. |
| OS | Linux + macOS in v1. **Windows blocked** by its FIDO-HID admin restriction (FB-1, DECISION X1). |
| Phases | E0 (works with today's protocol v1: login/permit signing) → E1 (device phase 1: tx signing) → E2 (device phase 2: packs + WalletConnect) → E3 (Firefox, Base, Bitcoin PSBT, phase-3 attestations). §7. |
| Repo | New repo `dendritic/{{ext}}` (monorepo: extension + native host); protocol fixtures and the Python reference client stay in `apps/vault/tools/wallet-bridge/`. §8.3. |

Non-negotiable invariants (every section below must preserve them):

1. **Nothing the extension or host does can produce a signature without on-device approval.** The host only forwards the four vendor-command payloads; the device decides.
2. **The device screen is authoritative.** The extension's preview is a convenience and is labelled "computer preview" everywhere it appears.
3. **No private keys, seeds, or passwords ever exist on the computer.** The extension holds public data and WalletConnect transport keys only.
4. **Origin comes from the browser, not from the page.** The service worker reads `sender.origin`; content the page sends is never trusted for identity.

---

## 1. Architecture

### 1.1 Component diagram

```text
 ┌──────────────── Browser ───────────────────────────────────────────┐
 │  dapp tab                                                          │
 │  ┌──────────────┐ window.postMessage ┌───────────────────┐         │
 │  │ inpage.js    │◄──────────────────►│ content.js        │         │
 │  │ (MAIN world) │                    │ (isolated world)  │         │
 │  │ EIP-1193 +   │                    └─────────┬─────────┘         │
 │  │ EIP-6963 +   │                    runtime.Port (sender.origin)  │
 │  │ Sui Wallet   │                              │                   │
 │  │ Standard     │                    ┌─────────▼──────────────┐    │
 │  └──────────────┘                    │ service worker (SW)    │    │
 │  popup / approval window ◄──────────►│ permissions, queue,    │◄──►│── HTTPS: ETH RPC, Sui gRPC/GraphQL,
 │  (React)                             │ tx builder, broadcast, │    │   pack catalog, WalletConnect relay
 │                                      │ catalog, WalletKit     │    │
 │                                      └─────────┬──────────────┘    │
 └────────────────────────────────────────────────┼───────────────────┘
                     runtime.connectNative("{{host}}")  (stdio, 32-bit length-prefixed JSON)
                                       ┌──────────▼───────────┐
                                       │ {{host}} (Rust)      │  no network, no disk writes
                                       │ queue · blob chunker │
                                       │ poller · hotplug     │
                                       └──────────┬───────────┘
                          CTAPHID on FIDO HID (usage page 0xF1D0), VID:PID 1209:3613
                                       ┌──────────▼───────────┐
                                       │ Precursor · vault    │  decodes, reviews, asks password,
                                       │ bridge v1/v2         │  signs, returns result once
                                       └──────────────────────┘
```

### 1.2 Responsibilities

| Concern | Extension | Native host | Device |
|---|---|---|---|
| Dapp API surface (EIP-1193, Wallet Standard, WalletConnect) | ✔ | – | – |
| Per-origin permissions, request queue UI | ✔ | – | – |
| Origin capture | ✔ (`sender.origin`) | forwards verbatim | shows as "reported by host, unverified" |
| Chain data (nonce, fees, gas, balances, Sui objects) | ✔ | – | – |
| Tx serialization (unsigned EIP-1559 RLP, Sui `TransactionData` BCS) | ✔ | – | re-parses, canonical round-trip check |
| Decoding for review | preview only | – | **authoritative** |
| Serialising device access (one request at a time) | per-origin limits | ✔ global FIFO | single slot, `busy` |
| Payload > 7609 B (`blob_put`) | marks binary fields | ✔ chunks + SHA-256 | verifies hash |
| Broadcast / execute | ✔ | – | – |
| Pack catalog fetch + verify (UX) | ✔ | – | **authoritative verify** |
| Signatures | – | – | ✔ |

### 1.3 Native host language: Rust

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| **Rust** (`hidapi` 2.6.7 + `ctaphid` 0.3.1, `serde_json`) [V crates.io] | single static binary, no runtime; memory-safe; same language as firmware (can share `bridge.rs` types/vectors); easy cross-compile; reproducible with `cargo --locked` | `ctaphid` crate last released 2025-01 (small, can vendor) | **Recommended** |
| Python (`python-fido2`, existing client) | already works; tiny | needs interpreter + pip install; awkward to sign/notarize; slower start per `sendNativeMessage` | keep as reference client + test oracle |
| Node / Go | – | Node adds a large runtime; Go fine but no reuse | no |

`ctaphid::Device::vendor_command(VendorCommand, &[u8]) -> Result<Vec<u8>>` exists [V docs.rs]. If its HID backend or channel handling is unsuitable, the CTAPHID framing (INIT/MSG/CONT, 64-byte reports, channel id) is ~300 lines on top of `hidapi`; DECISION X2 (use crate vs own framing). Recommend: own framing, vendored, fuzzed, because the host must also handle `ERR_CHANNEL_BUSY` retries while a browser uses WebAuthn on the same device.

### 1.4 Where WalletConnect lives

| Option | Pros | Cons |
|---|---|---|
| **A. In the extension SW with `@reown/walletkit` (recommended)** | Official SDK: `@reown/walletkit` 1.7.0 published 2026-11-27, depends on `@walletconnect/core`/`sign-client` 2.26.1 [V npm]; one JS code path shares the tx builder, permissions and approval UI with injected dapps; no new app to install; host keeps **zero network access** | Works only while the browser runs; MV3 SW lifetime (active WebSocket extends it since Chrome 116; open native port keeps it alive since Chrome 105 [V Chrome docs]); large dependency tree inside the extension |
| B. In the native host | Works browser-independent | No official Rust WalletKit (only community `walletconnect-sdk` 0.2.3 [V crates.io]; Reown's SDK targets are Web, React Native, Flutter, Android, iOS, Unity, .NET [V Reown upgrade docs]); gives the USB process network access, which removes its main hardening property |
| C. Separate desktop companion (Tauri + WalletKit JS) | Works for users without Chrome; system tray | A second app to sign, ship and update; duplicates UI |

**Recommendation: A for E2; C later only if users ask for browser-free use, reusing `packages/core` (TS) unchanged.** WalletKit is loaded in its own module and only after the user enables WalletConnect in settings (keeps its dependency tree out of the default attack surface). Needs a Reown project ID (dashboard) [K]; treat it as public config.

### 1.5 MV3 specifics (Chrome first)

| Topic | Spec |
|---|---|
| Manifest | `manifest_version: 3`; permissions `nativeMessaging`, `storage`, `alarms`; optional `tabs` (only for QR capture of `wc:` URIs, requested on use). Host permissions: none by default; RPC endpoints fetched from the SW via `host_permissions` for the configured RPC hosts only. |
| Injection | `content_scripts`: `content.js` (isolated, `document_start`, `all_frames: false`) + `inpage.js` with `"world": "MAIN"` (Chrome 111+ [K]). Top frame only by default; iframes get nothing (DECISION X6). |
| SW lifetime | One `connectNative` port opened on first need, kept open while any request is queued/pending (keeps SW alive [V]); closed after 60 s idle so the host process exits. Pending-request state is persisted in `chrome.storage.session` so a SW restart can re-attach (host keeps polling; §2.11). |
| Approval UI | `chrome.windows.create({type:"popup"})` approval window (the action popup closes on blur, unusable for minute-long device approvals). |
| Firefox | MV3 with background **event page** (not SW) [K]; `browser_specific_settings.gecko.id = "{{ext}}@dendritic…"`; native manifest uses `allowed_extensions` (not `allowed_origins`) and Firefox passes `(manifest path, extension id)` as argv instead of the origin [V MDN]. MAIN-world content scripts need Firefox 128+ [K]. |

### 1.6 Native-messaging facts this design relies on

| Fact | Value | Source |
|---|---|---|
| Framing | UTF-8 JSON, 32-bit length prefix, native byte order, stdin/stdout | [V Chrome, MDN] |
| Host → extension max message | **1 MB** (Chrome and Firefox) | [V] |
| Extension → host max message | 64 MiB Chrome / 4 GB Firefox | [V] |
| Lifetime | `connectNative`: one process until port closes; `sendNativeMessage`: new process per message | [V] |
| Chrome argv | `chrome-extension://<id>/` (+ `--parent-window=` on Windows) | [V] |
| Firefox argv | manifest path, add-on id | [V] |
| `allowed_origins` | exact `chrome-extension://<id>/`, no wildcards | [V] |
| Windows stdio | must set binary mode | [V] |
| stdout | protocol only; logs to stderr | [V] |

Design consequence: device results (signatures, `pack_list`) are far below 1 MB; nothing large flows host → extension. Pack blobs (≤ 256 KiB) flow extension → host only.

### 1.7 Packaging and install of the native host

Manifest (Chrome):

```json
{
  "name": "{{host}}",
  "description": "{{Ext}} USB bridge to the Precursor",
  "path": "/usr/lib/{{ext}}/{{ext}}-host",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://<store id>/"]
}
```

Firefox variant replaces `allowed_origins` with `"allowed_extensions": ["{{ext}}@<domain>"]`.

| OS | Package | Manifest locations written (per-user unless noted) [V Chrome/MDN; Brave/Edge K] | USB access |
|---|---|---|---|
| Linux | `.deb`, `.rpm`, tarball + `install.sh` (per-user, no root) | Chrome `~/.config/google-chrome/NativeMessagingHosts/`; Chromium `~/.config/chromium/NativeMessagingHosts/`; Brave `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/` [K]; Edge `~/.config/microsoft-edge/NativeMessagingHosts/` [K]; Firefox `~/.mozilla/native-messaging-hosts/`. System-wide (packages): `/etc/opt/chrome/native-messaging-hosts/`, `/etc/chromium/native-messaging-hosts/`, `/usr/lib/mozilla/native-messaging-hosts/` | hidraw needs `uaccess`; systemd ≥ 244 tags FIDO-usage-page devices automatically [K]; package also ships `70-{{ext}}.rules` for `1209:3613` as fallback |
| macOS | signed + notarized `.pkg` (binary in `/Library/Application Support/{{Ext}}/`) | Chrome `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/`; Chromium `~/Library/Application Support/Chromium/NativeMessagingHosts/`; Firefox `~/Library/Application Support/Mozilla/NativeMessagingHosts/` (system: `/Library/Google/Chrome/NativeMessagingHosts/`, `/Library/Application Support/Mozilla/NativeMessagingHosts/`) | IOKit HID, no entitlement needed for user-space HID [K] |
| Windows (E3, see X1) | signed MSI | `HKCU\Software\Google\Chrome\NativeMessagingHosts\{{host}}` and `HKCU\Software\Mozilla\NativeMessagingHosts\{{host}}` (default value = manifest path) | **raw FIDO HID requires admin since Windows 10 1903** [V python-fido2 README via search; Yubico docs]; WebAuthn API cannot carry vendor commands → FB-1 |

Installer also runs `{{ext}}-host --self-test` (enumerate devices, `get_info`) and prints the result. Sandboxed browsers (Flatpak Chrome, Snap Firefox) need portals for native messaging [K, U]: document as unsupported in v1, detect (`connectNative` disconnect with "not found") and show a help page.

The extension detects a missing host (`runtime.lastError` "Specified native messaging host not found.") and shows the onboarding install step (§5.1).

---

## 2. Message flows

Notation: `D`=dapp (inpage), `SW`=service worker, `UI`=approval window, `H`=native host, `P`=Precursor. `→` request, `⇢` event/async. Device wire messages are bridge JSON (protocol v1/v2).

### 2.1 First run: host + device discovery

```text
SW → H   {op:"hello", proto:1, ext_version}
H  → SW  {ok, host_version, proto:1}
H  → P   CTAPHID INIT, then 0x75 {"v":2,"method":"get_info"}      (v1 device: retry with "v":1)
P  → H   {status:"ok", result:{device:"precursor", protocols:[1,2], methods, chains, clear_signing}}
H  ⇢ SW  {evt:"device", state:"ready", info:{…}}
```
Host re-runs `get_info` on hotplug (hidapi enumeration every 1 s while a port is open; no traffic to the device when nothing changed).

### 2.2 Onboarding: fetch accounts (once, not per site)

```text
UI "Set up"  → SW → H → P  0x75 get_accounts {chain:"eth"}  origin:"{{Ext}} setup"
P   shows "Share your Ethereum address?" → yes → choose wallet
    (firmware with owner D6: addresses come from the public-address cache, NO password;
     today's v1 firmware still asks for the password until D6 lands)
H   polls 0x76 every 500 ms … {status:"ok", result:{chain:"eth", accounts:[addr]}}
    repeat for "sui", "btc"   (3 yes/no approvals → FB-2 asks for one multi-chain request)
SW  (v1 workaround for missing public keys, FB-3)
    sign_message {chain:"sui", message:"{{Ext}} key discovery <random>"} → pubkey = sig[65..97]
SW  stores {chain, address, public_key?, wallet_label} in storage.local
```

### 2.3 Connect (EIP-1193 `eth_requestAccounts`, Sui `standard:connect`)

```text
D  → SW  eth_requestAccounts
SW       origin not yet permitted → UI "Connect <origin> to {{Ext}}?" (accounts, chains, risk notes)
UI → SW  approve → store permission {origin, chains, accounts, granted_at}
SW → D   [address]           (device NOT contacted: addresses are cached, DECISION X3)
SW ⇢ D   accountsChanged / standard:events "change"
```

### 2.4 Sign message (`personal_sign`, `sui:signPersonalMessage`)

```text
D  → SW  personal_sign [msg_hex, addr]
SW       check permission(origin), addr ∈ permitted accounts, len(msg) ≤ 2048 B
SW → UI  pending card "Check your Precursor" + preview of message
SW → H   {op:"bridge.call", id, method:"sign_message", params:{chain:"eth", message_hex}, origin}
H  ⇢ SW  {evt:"progress", id, stage:"queued", position:n}
H  → P   0x75 …  → {status:"pending", request:R}
H  ⇢ SW  {evt:"progress", id, stage:"awaiting_device", request:R}
P        review → yes → wallet → password
H  → P   0x76 {request:R} (every 500 ms) … {status:"ok", result:{address, signature}}
H  → SW  {id, ok:true, result:{address, signature}}
SW       result.address == addr ? return signature : error 4100 "device signed with a different account" (FB-4)
```
Sui: same with `chain:"sui"`, result signature is base64 `flag‖sig‖pubkey` → return `{bytes: b64(message), signature}`.

### 2.5 Sign typed data (`eth_signTypedData_v4`)

```text
D  → SW  eth_signTypedData_v4 [addr, json]
SW       parse JSON; domain.chainId (if present) must equal current chainId else 4901
         JSON request size ≤ 7609 B  else error "typed data too large for device (FB-5)"
SW → H → P  sign_typed_data {chain:"eth", typed_data}
            (device: recogniser review, typed "yes" on Permit/Permit2/unlimited)
P  → … → SW {address, signature}
```

### 2.6 Sign + send ETH transaction (`eth_sendTransaction`)  — needs protocol v2 (E1)

```text
D  → SW  eth_sendTransaction {from,to,value,data,gas?,maxFeePerGas?,…}
SW       chainId ∈ device-accepted chains (D15: 1, 8453, 11155111, 84532) else 4901
SW → RPC eth_getTransactionCount(from,"pending"), eth_feeHistory, eth_estimateGas (+20 %), eth_getBalance
SW       fill EIP-1559 fields; enforce maxFee ≤ 500 gwei (device cap) else ask user / 4001
SW       unsigned = 0x02 ‖ rlp([chainId,nonce,prio,maxFee,gas,to,value,data,accessList])
SW       optional local preview (decode with the same tables, "computer preview")
         UI shows, for comparison with the device's last pages (owner D14):
           Signing hash     = keccak256(unsigned)
           ERC-8213 (draft) = keccak256(uint256_be32(len(data)) ‖ data)   (only when data non-empty)
         same pair for typed data: EIP-712 digest; for personal_sign: EIP-191 digest
SW → H   bridge.call sign_transaction {chain:"eth", tx_hex}    (host blobs it if JSON > 7609 B)
P        review (Full / Blind policy) → typed yes/blind → password
P  → … → SW {address, raw_tx, tx_hash}
SW       verify: keccak(raw_tx) == tx_hash; decode raw_tx → fields equal what we sent; recover signer == from
SW → RPC eth_sendRawTransaction(raw_tx)  → D  tx_hash
         (`eth_signTransaction`: return raw_tx, no broadcast)
```
`blind_sign_disabled` → UI explains how to enable on device, dapp gets `-32603` with `data.reason`. Blind signing is a persistent device setting (owner D1: no auto-off); when `get_info` reports it (FB-9) the extension pre-warns "This call can't be decoded; your Precursor will ask you to type `blind`" before submitting, and never offers a computer-side shortcut.

### 2.7 Sign + execute Sui transaction — needs protocol v2 (E1)

```text
D  → SW  sui:signAndExecuteTransaction {transaction(json), account, chain:"sui:mainnet"}
SW       tx = Transaction.from(json); tx.setSenderIfNotSet(account.address)
SW → gRPC build: resolve inputs, select gas coins, simulate → gas budget  (SuiGrpcClient)
SW       bytes = tx.build()            (TransactionData BCS)
SW       objects = BCS of every ImmOrOwned/Receiving input + gas_payment objects (gRPC GetObject, bcs)
SW       digest = Blake2b(TransactionData intent) shown in UI for comparison
SW       for each MoveCall package: look up the installed-pack index (§4.7);
         package ∈ protocol's *older* IDs → UI banner "Newer version of <protocol> exists"
         (device will show the same warning and ask to confirm, owner D10);
         package unknown but protocol has a pack in the catalog → "Install <protocol> pack for a full decode"
         installed entry age > 60 d → "OLD PACK" banner + background refresh kicked (owner D3)
SW → H   bridge.call sign_transaction {chain:"sui", tx_b64, objects_b64:[…]}  (blobbed if large)
P        verifies object digests, coin-flow review, Generic → typed yes
P  → … → SW {address, signature, digest}
SW       digest == local digest; Ed25519 verify(signature, intent msg, cached pubkey)
SW → gRPC executeTransaction(bytes, [signature]) → effects
SW → D   {bytes, signature, digest, effects (base64 BCS)}
```
`sui:signTransaction` stops before execute and returns `{bytes, signature}` [V `@mysten/wallet-standard` types].

### 2.8 Pack browse / install / remove — needs device phase 2 (E2)

```text
browse:  SW → HTTPS  GET catalog.json, catalog.json.sig  for every configured pack source (§4.6)
         SW → HTTPS  GET signer attestation bundle (enclave service, §4.7) and verify it
         SW → H → P  pack_list {}                         (immediate, no approval: owner D5)
         UI shows installed vs available, signer(s), attestation link, age, update badges
install: user ticks protocols
         SW → HTTPS  GET packs/<series>/<seq>/header.bcs, entries.bcs
         SW verifies header sigs (attested service key and/or user signer keys), Merkle root,
         selection's entries
         SW builds BCS {SignedHeader, Vec<EntryWithProof>} for the FULL selection of that series (FB-8)
         SW → H      bridge.call pack_install {blob}   (host: blob_put chunks, then pack_install)
         P           install screen (counts per protocol, signer, expiry) → yes / typed yes
         P → … → SW  {installed, replaced, removed, seq} → refresh pack_list
remove:  SW → H → P  pack_remove {protocol:"Cetus CLMM"} → yes/no → {removed}
refresh: chrome.alarms daily (and on browser start, and when a review hits an OLD/unknown entry)
         SW fetches catalogs; newer seq for an installed selection → notification
         "Pack updates ready: plug in your Precursor to install (1 approval)"; installs when the
         device is next connected and idle (still one on-device approval per install; never silent)
add source: Settings › Pack sources › Add: catalog URL + signer public key (+ optional attestation URL)
         SW → H → P  signer_add {name, pubkey_hex}  → device: full key, password, typed `trust`
```

### 2.9 Error paths

| Condition | Detected by | Extension behaviour | Dapp sees (ETH / Sui) |
|---|---|---|---|
| Host not installed | `connectNative` disconnect + `lastError` | onboarding step "Install {{Ext}} helper" | `4900` Disconnected / Error("wallet helper not installed") |
| Device not connected / vault app closed | host `evt:device state:"absent"`; `get_info` fails | UI "Plug in your Precursor and open {{Wallet}}"; request waits up to 2 min for device, then fails | `4900` |
| Device protocol too old (method needs v2) | `get_info.protocols` | UI "Update Precursor firmware"; method hidden from capabilities | `4200` |
| Device `busy` (someone else submitted: CLI, other browser) | host gets `error:"busy"` | host retries every 2 s up to 60 s, UI "Precursor is busy with another request" | after 60 s: `-32002` "Precursor busy" |
| User rejects on device | poll `status:"rejected"` | UI "Rejected on device" | `4001` User Rejected / Error("Rejected on device") |
| Approval timeout (default 10 min, X4) | host deadline | host stops polling; device still shows the request (no cancel in v2 → FB-6); UI tells user to reject it on device | `4001` with `data.reason:"device_timeout"` |
| Device error string (e.g. `non_canonical`, `fee_too_high`, `object_mismatch`, `blind_sign_disabled`) | poll `status:"error"` | UI shows mapped explanation (table §3.6) | `-32603` + `data.device_error` |
| USB unplug mid-request | hidapi error | host keeps request id R, waits ≤ 2 min for reconnect, then polls R: `ok/rejected` → deliver; `unknown_request` (device rebooted) → fail | as above |
| Dapp aborts (tab closed, `AbortSignal`) | port disconnect | if still queued: drop; if on device: mark abandoned, keep polling to drain the slot, discard result | n/a |
| Result address ≠ requested account | SW check | discard signature, UI warning | `4100` |

### 2.10 Concurrency: multiple tabs / dapps / WalletConnect

| Rule | Value |
|---|---|
| Device | one request in flight (device single slot) |
| Host queue | global FIFO, max 8 queued; extra → `queue_full` |
| Per origin | max 1 queued-or-pending signing request; a second → `-32002` "request already pending" (MetaMask convention [K]) |
| Priority | none (FIFO); popup lets the user drop any queued item |
| Visibility | approval window lists the queue: origin, method, state (queued #n / on device / uploading x%) |
| Stale results | host never submits a new request while a previous one is unpolled (a new submit would drop the unread result on the device [V `bridge.rs` `submit`]) |

```text
tab A → SW  personal_sign        → H queue [A]      → P (pending R1)
tab B → SW  sui:signTransaction  → H queue [A,B]    UI: "#2 waiting for your Precursor"
P  approves R1 → H delivers A → H submits B → P (pending R2)
tab A → SW  personal_sign again while A pending? → -32002 immediately (per-origin rule)
```

### 2.11 Service-worker restart during a pending request

The native port keeps the SW alive while open [V], but Chrome can still restart it (update, crash). Host behaviour: if the port closes while a request is on the device, the host process is killed by the browser [V MDN: SIGTERM]. So: on SW start, if `storage.session` lists a request in state `awaiting_device` with id `R`, SW opens the host and sends `{op:"bridge.resume", request:R, method}`; host polls `R` (pure poll, no resubmit). Result → delivered to the original tab if alive, else shown in UI "Signed while you were away: …" and discarded (never broadcast without the dapp asking, except `signAndExecute` where the user already approved execution: broadcast, show tx link).

### 2.12 WalletConnect session (E2)

```text
User pastes wc: URI in popup (or "Scan QR on this page": captureVisibleTab + jsQR, needs optional `tabs`)
SW  WalletKit.pair(uri) ⇢ session_proposal {proposer metadata, requiredNamespaces, verifyContext}
UI  "Connect <metadata.url> via WalletConnect?"  shows Verify status (VALID / UNKNOWN / INVALID / isScam) [K]
    namespaces offered: eip155:{1,11155111}, sui:{mainnet,testnet}; methods per §3; events accountsChanged/chainChanged
SW  approveSession → permission stored with origin = verified URL if VALID, else "wc:<metadata.url> (unverified)"
…
SW  ⇢ session_request {topic, request:{method, params}, chainId}
SW  same pipeline as injected requests (§2.4–2.7), origin string "WC: <url>"
SW  respondSessionRequest(result | error)
```
Requests can arrive while the browser is closed: the relay holds them until TTL [K]; they're processed on next SW start and shown as "queued from WalletConnect".

---

## 3. Interfaces

### 3.1 Extension ↔ native host protocol (`{{host}}` proto 1)

All messages are one JSON object. Every request carries `id` (u32, unique per port). Host never sends a message > 64 KiB (well under the 1 MB cap).

**Requests (extension → host)**

| `op` | Fields | Reply `result` |
|---|---|---|
| `hello` | `proto: 1`, `ext_version` | `{proto:1, host_version, os, transports:["hid"]}`. Host refuses (`proto_mismatch`) if unsupported. |
| `device.status` | – | `{state:"absent"\|"ready"\|"no_bridge"\|"multiple", info?:<get_info.result>}` |
| `bridge.call` | `method`, `params`, `origin?` (≤ 64 printable ASCII; the device refuses anything else with `bad_origin`), `timeout_ms` (default 600000, max 1800000), `binary?` (map, below) | device `result` object, unchanged |
| `bridge.resume` | `request` (device id R), `method`, `timeout_ms` | as `bridge.call` |
| `cancel` | `target` (id) | `{state:"dropped"\|"abandoned"\|"unknown"}` (v2: host also sends device cancel if FB-6 lands) |

`binary` lets the extension hand bytes to the host without knowing the 7609 B limit:

```json
{"id":42,"op":"bridge.call","method":"sign_transaction","origin":"https://app.cetus.zone",
 "params":{"chain":"sui"},
 "binary":{"tx":"<base64 TransactionData>","objects":["<base64 Object>", "..."]}}
```

Host placement rules (deterministic, unit-tested):

| method | `binary.tx` | `binary.objects` | `binary.pack` |
|---|---|---|---|
| `sign_transaction` eth | inline `tx_hex` if the final JSON ≤ 7609 B, else `blob` | – | – |
| `sign_transaction` sui | inline `tx_b64` if fits, else `blob` | inline `objects_b64` if fits, else `objects_blob` (encoding FB-7) | – |
| `pack_install` | – | – | always `blob` |
| `sign_psbt` (FB-17) | inline `psbt_b64` if fits, else `blob` | – | – |
| `sign_typed_data` | (FB-5: `typed_data_blob` when the device supports it) | – | – |

Blob upload: SHA-256 name over the whole payload; chunk raw size **5,120 B** (base64 6,828 + JSON envelope < 7,609); `offset` contiguous; `total` fixed. 256 KiB ≈ 52 chunks; at USB-FS HID 64 B/ms ≈ 130 ms/chunk → ≈ 7 s [I estimate; measure on hardware].

**Events (host → extension)**

| `evt` | Fields |
|---|---|
| `device` | `state`, `info?` |
| `progress` | `id`, `stage: "queued"\|"uploading"\|"awaiting_device"\|"device_busy_retry"\|"reconnecting"`, `position?`, `sent?`, `total?`, `request?` (device id R) |

**Final reply**

```json
{"id":42,"ok":true,"result":{"address":"0x…","signature":"…","digest":"…"}}
{"id":42,"ok":false,"error":{"source":"device","code":"rejected"}}
{"id":42,"ok":false,"error":{"source":"device","code":"object_mismatch","detail":"…"}}
{"id":42,"ok":false,"error":{"source":"host","code":"timeout"}}
```

Host error codes: `proto_mismatch`, `bad_request`, `too_large` (> 256 KiB binary), `queue_full`, `no_device`, `multiple_devices`, `no_bridge` (device answers CTAPHID but not 0x75), `device_busy` (after retries), `timeout`, `transport` (HID I/O), `unknown_request_after_reconnect`, `cancelled`. Device error strings pass through as `code` (split on the first `:` into `code`/`detail`, since v1 errors like `bad_typed_data: ...` embed text; FB-11).

Host input validation: reject unknown `op`, unknown top-level fields, `method` not in the allowlist {`get_info`,`get_accounts`,`sign_message`,`sign_typed_data`,`sign_transaction`,`pack_install`,`pack_list`,`pack_remove`,`signer_add`,`signer_remove`} (+ `sign_psbt` once the device has it; + phase 3 `attest_install`, `attester_add`, `sui_package_prove` when enabled), origin with control chars, `blob_put` from the extension (only the host generates it).

### 3.2 Ethereum: EIP-1193 + EIP-6963 mapping

EIP-6963 is **Final** [V]; `eip6963:announceProvider` with frozen `detail {info, provider}`, re-announced on `eip6963:requestProvider`; `info = {uuid (v4 per page), name:"{{Ext}}", icon:<data URI, ≥96×96 SVG/PNG>, rdns:"{{rdns}}"}` [V]. `window.ethereum` is **not** set by default (setting "Make {{Ext}} the default `window.ethereum`", X5).

| Dapp method | Extension work | Device method | Notes |
|---|---|---|---|
| `eth_requestAccounts` | permission prompt (UI) | – (cached, §2.2) | 4001 on deny |
| `eth_accounts` | permitted accounts or `[]` | – | |
| `eth_chainId`, `net_version` | per-origin current chain | – | default chain 1 |
| `wallet_switchEthereumChain` | only to 1, 8453, 11155111, 84532 (owner D15) when also in the device's `eth_chains` (FB-9) and enabled in settings | – | else 4902 |
| `wallet_addEthereumChain` | accept only if chain id already supported (then switch); never adds RPCs from dapps | – | else 4200 |
| `wallet_requestPermissions` / `wallet_getPermissions` / `wallet_revokePermissions` | EIP-2255 shape for `eth_accounts` | – | |
| `personal_sign` | check account; ≤ 2048 B | `sign_message {chain:"eth", message_hex}` | v1 |
| `eth_signTypedData_v4` | chainId check; size ≤ 7609 B (FB-5) | `sign_typed_data` | v1 |
| `eth_signTypedData`, `_v1`, `_v3`, `eth_sign` | – | – | **refuse 4200** (v3 lacks arrays; eth_sign = raw hash) |
| `eth_sendTransaction` | §2.6 build + broadcast | `sign_transaction {chain:"eth"}` | v2 |
| `eth_signTransaction` | §2.6 without broadcast | same | v2 |
| `wallet_sendCalls` / `wallet_getCallsStatus` / `wallet_getCapabilities` (EIP-5792) | `getCapabilities` returns `{}` per chain; `sendCalls` refused 4200 in E1, sequential execution (one device approval per call) in E3 (X7) | – | |
| `wallet_watchAsset` | add to extension token list (display only, marked "added by site") | – | |
| read-only (`eth_call`, `eth_getBalance`, `eth_blockNumber`, `eth_estimateGas`, `eth_getTransactionReceipt`, `eth_getTransactionByHash`, `eth_getLogs` ≤ 10k blocks, `eth_gasPrice`, `eth_feeHistory`, `eth_getCode`, `eth_getTransactionCount`) | proxied to configured RPC, per-origin rate limit 20/s | – | everything else → 4200 |

Events: `connect`, `disconnect`, `accountsChanged`, `chainChanged`.

**Computed by extension vs verified by device (ETH)**

| Field | Extension | Device |
|---|---|---|
| chainId | from per-origin chain; must be device-accepted | binds review + pack lookups; unknown → `UnknownChain` badge |
| nonce | `eth_getTransactionCount(pending)` (+ local pending counter) | shown, not checked |
| gas limit | `eth_estimateGas` × 1.2, or dapp value if higher | shown |
| maxFee / prio | `eth_feeHistory` (p50 reward, 2× base fee), dapp override honoured if ≤ 500 gwei | refuses > 500 gwei (`fee_too_high`), `prio ≤ maxFee` |
| to / value / data | from dapp, untouched | decoded; built-ins/packs/blind policy |
| access list | from dapp or `[]` | ≤ 16 entries, shown |
| tx type | always 2 (EIP-1559); a dapp asking for `type: 0x0/0x1/0x4` or `gasPrice` without 1559 fields gets it converted to type 2 (gasPrice → maxFee = maxPrio = gasPrice) or refused for type 4 | refuses 0/1 (owner D7) and 4 |
| calldata digest | ERC-8213 (draft) computed and shown in UI (owner D14) | shows the same digest |
| Universal Router `V4_SWAP`, 1inch packed args | preview decodes them too (same command tables) | decoded on device (owner D11), not blind |
| balance sufficiency | checked, warn | not checked |

### 3.3 Sui: Wallet Standard mapping

Register with `registerWallet()` from `@mysten/wallet-standard` (latest 0.22.1, 2026-11-19 [V npm]). Chains: `sui:mainnet`, `sui:testnet` (also `sui:devnet`, `sui:localnet` behind a developer setting) [V `chains.ts`]. Accounts: `ReadonlyWalletAccount {address, publicKey, chains, features}`; `publicKey` is required (FB-3).

| Feature (version) [V] | Extension work | Device method |
|---|---|---|
| `standard:connect` 1.0.0 | permission prompt; returns cached account | – |
| `standard:disconnect` 1.0.0 | revoke origin permission | – |
| `standard:events` 1.0.0 | `change` on account/chain change | – |
| `sui:signPersonalMessage` 1.1.0 → `{bytes, signature}` | ≤ 2048 B | `sign_message {chain:"sui"}` (v1) |
| `sui:signTransaction` 2.0.0 (`transaction.toJSON()`, `account`, `chain`, `signal?`) → `{bytes, signature}` | §2.7 build, objects | `sign_transaction {chain:"sui"}` (v2) |
| `sui:signAndExecuteTransaction` 2.0.0 → `{bytes, signature, digest, effects}` | build + execute via gRPC | same |
| `sui:signTransactionBlock`, `sui:signAndExecuteTransactionBlock` (legacy) | thin adapters to the 2.0.0 path (old dapps) | same |
| `sui:reportTransactionEffects` [K, not in Sui docs page] | accept, update local object cache | – |

`signal` (AbortSignal) → `cancel` op (§3.1).

**Computed by extension vs verified by device (Sui)**

| Item | Extension | Device |
|---|---|---|
| Sender | set to the account | must be a cached account else `sender_mismatch` |
| Gas coins, budget, price | SDK build + simulate | gas objects verified by digest; budget shown |
| Owned input objects | fetched BCS, sent in `objects` | digest/id/version check → `object_mismatch` |
| Shared objects | nothing to send | shown as unverifiable |
| Package version | flags older-version calls from the catalog's per-protocol package list; offers pack install/update | warns "Newer version of <protocol> exists", requires confirmation (owner D10) |
| Unknown package | shows "generic view" expectation | generic MoveCall view, allowed with blind signing off (owner D13) |
| Network binding | from Wallet Standard `chain`; set `expiration: ValidDuring{chain,…}` when the dapp didn't set an expiration **and** the SDK/network support it [U] (FB-10) | shows Network: mainnet/testnet or "not bound in tx" |
| Simulation / balance changes | dry-run result shown as "computer preview" | not trusted (non-goal) |
| Digest | computed locally, shown for comparison | shown on last page |

RPC: JSON-RPC is being retired on Foundation full nodes (disabled the week of 2026-07-27 per Sui docs); use `SuiGrpcClient` (`@mysten/sui/grpc`) for reads/execute and GraphQL for indexed queries [V Sui migration docs, search results]. gRPC-web from a browser extension context: [U] verify CORS/transport on Foundation endpoints; fall back to GraphQL `executeTransaction`.

### 3.4 Device method coverage matrix

| Device method | Used by | Phase |
|---|---|---|
| `get_info` | host discovery, capability gating | E0 |
| `get_accounts` | onboarding / "Refresh accounts" | E0 |
| `sign_message` eth/sui/btc | personal_sign, signPersonalMessage, popup BTC sign | E0 |
| `sign_typed_data` | eth_signTypedData_v4 | E0 |
| `blob_put` | host internal | E1 |
| `sign_transaction` eth/sui | send/sign tx | E1 |
| `pack_list`, `pack_install`, `pack_remove` | catalog UI | E2 |
| `signer_add`, `signer_remove` | Settings › Pack signers (advanced) | E2 |
| `sign_psbt` (FB-17, new) | Sats Connect `signPsbt`/`sendTransfer`, popup PSBT import | E3-BTC |
| `attest_install`, `attester_add`, `sui_package_prove` | phase 3 UI | E3+ |

### 3.5 Bitcoin

| Option | Status [V] | Fit |
|---|---|---|
| Bitcoin Wallet Standard (`ExodusMovement/bitcoin-wallet-standard`) | **repo archived 2026-06-02** | poor: unmaintained |
| WBIP004 provider registry (`window.wbip_providers`, entries `{id,name,icon,webUrl,methods}`) + Sats Connect request API | WBIP004 is a **draft**; Sats Connect lists WBIP004 support as "coming soon"; `sats-connect` 4.2.1 last published 2025-10 | plausible later |
| Unisat-style `window.unisat` | proprietary | no |

Device today: addresses (P2WPKH, single address) + BIP-322 / BIP-137 message signing. Owner D8: **PSBT (BIP-174) signing will be supported**, delivered with the extension's Bitcoin phase. Dapps that matter for BTC (swaps, Hashi deposit UIs, ordinals) all need PSBT signing.

> **Built 2026-12-04:** popup Bitcoin account (share, grouped address, Verify on Precursor), "Sign a PSBT" card (paste/file, result PSBT + txid), dapp provider in `window.btc_providers` and `window.wbip_providers` with Sats Connect `getAddresses`/`getAccounts`, `signMessage` (BIP322/ECDSA), `signPsbt` (`broadcast:false` only, returns the unfinalized signed PSBT). Device `sign_psbt` (P2WPKH key, review of inputs/outputs/change/fee, typed yes for foreign inputs or high fees; result must fit one bridge message, about 4.4 KB PSBT with two inputs). Verified on the emulator against Bitcoin Core regtest (finalize, testmempoolaccept, broadcast). Not yet: `sendTransfer`, broadcast from the extension, multisig.

**Plan.**

| Phase | BTC scope |
|---|---|
| E0–E2 | Popup "Bitcoin" tab: show address ("verify on device" = `get_accounts`), sign message (BIP-322 default, legacy toggle), copy signature. No dapp provider. |
| **E3-BTC** | Dapp provider: register in `window.wbip_providers` (WBIP004 draft [V]) with `methods: ["getAddresses","signMessage","signPsbt","sendTransfer"]`, implementing the Sats Connect `request` method shapes [V Xverse docs]: `getAddresses {purposes, message?}` → `[{address, publicKey, purpose:"payment", addressType:"p2wpkh", network}]` (no `ordinals` purpose: single-address wallet, refuse it); `signMessage` → `sign_message {chain:"btc"}`; `signPsbt {psbt (base64), signInputs: {address: [idx]}, broadcast}` → `sign_psbt` (below) → `{psbt, txid?}`; `sendTransfer {recipients:[{address, amount}]}` → extension builds PSBT (UTXOs + fee rate from mempool.space Esplora, same as device "Send BTC") → `sign_psbt` → broadcast. Bitcoin Wallet Standard features are **not** implemented (spec repo archived 2026-06-02 [V]); revisit if it is revived. |
| E3-BTC | PSBT file interop in the popup: import `.psbt` / paste base64 → sign on device → export signed PSBT (works with Sparrow, Electrum, Bitcoin Core "watch-only + PSBT" flows without any plugin). |
| E4 (nice-to-have) | Native-host CLI subcommand `{{ext}}-host psbt sign <file>` for scripting, and an Electrum hardware-wallet plugin built on `precursor_wallet.py` [K: Electrum plugin API]; Sparrow integration requires HWI support upstream [K], out of scope. Multisig later (owner D8). |

**Device method needed (FB-17; device work to add):**

| Method | Params | Approval | Result |
|---|---|---|---|
| `sign_psbt` | `{chain:"btc", psbt_b64 \| blob, sign_inputs?: [idx], finalize?: bool}` | review: every input (prevout, amount from `witness_utxo`/`non_witness_utxo`, "yours" if it matches the device's address), every output (address, amount, "change: yours" if it matches), fee = Σin − Σout, fee rate, network; typed `yes` above a fee threshold or if any input isn't the device's | `{psbt_b64, txid?, signed_inputs:[idx]}` (txid when `finalize` and all inputs signed) |

Device rules to specify on that side: refuse inputs without UTXO data (fee can't be proven), require `non_witness_utxo` for non-segwit inputs, only SIGHASH_ALL (others refused or typed `blind`), network from the device setting must match output address HRPs, BIP-32 derivation entries for change detection, size ≤ 256 KiB via `blob_put`. Hashi BTC deposits remain ordinary sends (device spec §5.1).

### 3.6 Device error → user message (subset; full table in code)

| Device error | UI text | Dapp code |
|---|---|---|
| `rejected` (status) | Rejected on your Precursor. | 4001 |
| `busy` | Your Precursor is handling another request. | -32002 after retries |
| `no_wallet` | Create or import a wallet on your Precursor first. | -32603 |
| `blind_sign_disabled` | Your Precursor can't decode this contract call. Blind signing is off (Settings › Wallet › Blind signing). Once on, it stays on; you still type `blind` per request. | -32603 |
| `fee_too_high` | Fee above the device cap (500 gwei). | -32603 |
| `unsupported_tx_type` / `refused_7702` | Transaction type not supported / delegation refused for safety. | -32603 |
| `object_mismatch` | Chain data didn't match the transaction. Your RPC may be faulty or malicious. | -32603 |
| `sender_mismatch` | Transaction sender isn't the account on your Precursor. | 4100 |
| `non_canonical`, `too_complex` | Device refused the encoding / review too long. | -32603 |
| `pack_*` | (catalog UI only) e.g. `pack_rollback`: "This pack is older than one already installed." | – |
| `unsupported_version` | Update your Precursor firmware. | 4200 |

---

## 4. Security

### 4.1 Threat model (extension/host-specific; device threats are device spec §4)

Trusted: device. Untrusted: everything here. Goal: the extension adds no path to an unapproved signature and does not degrade what the device shows.

| # | Threat | Mitigation | Residual |
|---|---|---|---|
| X-T1 | Page spoofs origin in a message | SW uses `port.sender.origin` / `sender.tab.url`; messages carry no identity fields | none |
| X-T2 | Malicious dapp spams requests (fatigue, DoS) | per-origin 1 pending, queue cap 8, rate limit 6 signing requests/min/origin → auto-reject with notice (was 3: approve + Permit2 + swap already used it up); connect prompts: 1 per site, 8 total, withdrawn when the requesting tab closes (built 2026-12-03) | user can still approve junk |
| X-T3 | Phishing site that looks like a real dapp | origin shown in punycode (`xn--…`) on UI and device; first-visit badge; optional blocklist (X8); device shows decoded truth | user approves a real-but-malicious tx |
| X-T4 | Compromised extension / host shows benign preview but sends a different tx | device decodes the bytes it signs; UI tells users the device screen is authoritative; digest comparison line | user reading only the computer screen |
| X-T5 | Other local process or extension talks to the native host | `allowed_origins`/`allowed_extensions` pinned to store id(s); host also checks argv[1] | any local malware can open the HID device itself → device approval is the only gate (by design) |
| X-T6 | Host used as FIDO oracle (e.g. forward CTAP2 `makeCredential`) | host sends only CTAPHID `INIT`, `PING`, vendor `0x75`/`0x76`; no generic passthrough | – |
| X-T7 | Lying RPC (nonce, gas, balances, Sui objects) | device checks Sui object digests; fees capped on device; tx fails on wrong nonce; RPC user-configurable; two-RPC cross-check for nonce/chainId (setting) | wrong balance previews |
| X-T8 | Signed tx substituted before broadcast | SW checks `keccak(raw_tx) == tx_hash`, decodes raw_tx, recovers signer; Sui digest + Ed25519 verify | RPC can censor |
| X-T9 | Catalog tampering (fake protocol names, hidden entries) | packs verified on device; extension verifies header sigs + Merkle + catalog signature; protocol names taken from signed entries | denial of catalog |
| X-T10 | WalletConnect phishing | Reown Verify status shown; `INVALID`/`isScam` blocks by default [K] | `UNKNOWN` common |
| X-T11 | Privacy: sites correlate addresses | per-origin permissions, `eth_accounts` empty until connected; no telemetry | chain-level linkability |
| X-T12 | Supply-chain compromise of a dependency | §4.5 | |
| X-T13 | Malicious "add signer" / "install pack" flows | only from the extension's Settings UI, never from a dapp API; device requires password + typed `trust` | social engineering |

### 4.2 Permissions per origin

Stored in `storage.local` as `{origin, accounts:{eth:[…], sui:[…]}, chains:{eth:<chainId>, sui:"sui:mainnet"}, granted_at, last_used, via:"injected"|"walletconnect"}`. Revocable in Settings › Connected sites. Signing methods require a permission; read-only RPC proxy does not (but is rate-limited). Permissions expire after 90 days unused (X9).

### 4.3 What the extension stores

| Store | Content | Sensitive? |
|---|---|---|
| `storage.local` | cached public addresses + public keys + wallet label; permissions; settings (RPC URLs, enabled chains, blind-sign hint); pack selection; catalog cache; activity log (method, origin, digest, tx hash, result; no message bodies by default) | public/privacy |
| `storage.session` | in-flight request state (for SW restarts) | transient |
| WalletKit storage | WC session symmetric keys (transport only, cannot sign transactions) | moderate: lets an attacker impersonate the wallet *to a dapp* until session expiry |
| **Never** | seeds, private keys, device password, signatures for un-broadcast txs beyond delivery | – |

### 4.4 Native-host hardening

| Control | Spec |
|---|---|
| Capabilities | no sockets (Linux: seccomp filter denying `socket`/`connect` except AF_UNIX for udev; macOS: none available, documented), no file writes; read-only access to `/dev/hidraw*`/IOKit |
| Device filter | VID:PID `1209:3613` **and** usage page `0xF1D0`; must answer `get_info` with `device:"precursor"` |
| Commands | only CTAPHID INIT/PING/vendor 0x75/0x76; retries on `ERR_CHANNEL_BUSY` with backoff (browser WebAuthn may share the device) |
| Input limits | frame ≤ 512 KiB (≥ 256 KiB blob in base64 + envelope), JSON depth ≤ 16, strict schema |
| Code | `#![forbid(unsafe_code)]` outside the HID shim; no `unwrap` on input paths; fuzz targets for frame parser and CTAPHID reassembly |
| Logs | stderr only; method names and error codes, never params (messages may be private) |
| Updates | via OS packages; extension shows "helper out of date" when `host_version` < required |

### 4.5 Supply chain

| Artifact | Controls |
|---|---|
| Extension | pnpm lockfile + `--frozen-lockfile`; dependency allowlist reviewed per release; no remote code (MV3); strict CSP (`script-src 'self'`); deterministic build (pinned Node, `SOURCE_DATE_EPOCH`, sorted zip) so anyone can rebuild and diff against the store package; WalletKit isolated in a lazily-loaded chunk |
| Store releases | Chrome Web Store + AMO publishing requires two maintainers (2FA hardware keys); release notes include build hash |
| Native host | `cargo --locked`, `cargo-vet` + `cargo-deny`, `cargo-auditable`; reproducible container build; SHA-256 sums signed with minisign/Sigstore; macOS Developer ID + notarization; Windows Authenticode (E3) |
| Pinned trust data in extension | catalog signing key; for the Dendritic pack service: AWS Nitro root certificate + the published enclave measurements (PCR0/1/2) per release (§4.7); user-added signer keys live in `storage.local` and on the device; compared with the device's signer list via `get_info` once FB-9 lands |

### 4.6 Pack catalog authenticity

Packs are authenticated **on the device** (signature threshold, Merkle, rollback, expiry). Catalog integrity in the extension is UX: don't show protocols that would fail to install, and don't let a CDN rename things.

| Layer | Check in extension |
|---|---|
| `catalog.json` (unsigned metadata: categories, descriptions, icons, sizes) | detached Ed25519 signature `catalog.json.sig` by the source's catalog key (Dendritic: pinned in the extension; user sources: the key entered with the source) |
| `header.bcs` | `@noble/ed25519` verify over `Blake2b-256("vault-pack-header-v1" ‖ bcs(header))` by a key the user trusts for this source: the **attested service key** (verified per §4.7) or a **user signer key**; header validity; `seq ≥` installed seq from `pack_list` |
| `entries.bcs` | recompute Merkle root (leaf `0x00`, node `0x01`, odd promoted) == header root |
| protocol list | derived from `Entry.protocol` strings inside signed entries; catalog descriptions are only joined by name |
| hashes | `header_sha256`, `entries_sha256` in the signed catalog |

Catalog format (proposal; device spec §2.10 doesn't define the index, FB-12):

```json
{
  "format": 1,
  "generated_at": 1796000000,
  "series": [{
    "series": 1, "name": "vault-official", "signer_set": "vault-2of3",
    "seq": 42, "issued_at": 1795800000, "expires_at": 1803600000,
    "header": {"url": "packs/1/42/header.bcs", "sha256": "…"},
    "entries": {"url": "packs/1/42/entries.bcs", "sha256": "…"},
    "protocols": [{
      "name": "Cetus CLMM", "chain": "sui", "category": "dex",
      "entry_indices": [0, 1, 2, 3, 4, 5, 6, 7, 8], "bytes": 4120,
      "flags": ["HIGH_RISK?"], "upgradeable": false,
      "reviewers": ["vault"], "homepage": "https://…", "summary": "≤ 140 chars",
      "sui_packages": {"latest": "0x276c…dacd", "older": ["0x2606…f084", "…"]}
    }]
  }],
  "signer": {
    "kind": "nautilus-enclave",
    "pubkey": "<ed25519 hex>",
    "attestation_url": "attestations/<pubkey>.cbor",
    "measurement_release": "https://…/releases/pack-signer-v1.2.0 (PCRs, source commit)",
    "onchain": {"network": "sui:mainnet", "enclave_object": "0x…", "enclave_config": "0x…"}
  }
}
```

`sui_packages.older` mirrors what the signed pack entries already contain (owner D10: packs list every older package ID as `Name` entries); the extension trusts only the signed copy and uses the catalog copy for display.

Hosting: static site (e.g. `packs.<domain>`), HTTPS, immutable paths per seq, `catalog.json` short cache. Mirror on GitHub Releases as fallback URL. User sources: any HTTPS URL (or `file://` import of a directory/zip for air-gapped signers).

### 4.7 Pack signing: Dendritic enclave service and user signers (owner D2)

**Two signer paths, same pack format.** Both produce `SignedHeader` + `entries.bcs` exactly as in device spec §2.2; they differ only in who holds the Ed25519 key and how a user decides to trust it.

| Path | Who runs it | Trust story | Device enrolment |
|---|---|---|---|
| **A. Dendritic pack-signing service** | Dendritic, in a TEE: Sui **Nautilus** on AWS Nitro Enclaves (or similar) | The enclave generates its key at boot (Nautilus enclaves create a fresh key pair on startup and expose `/get_attestation`, a signed attestation document over that public key; measurements are PCRs produced by a reproducible build; registration on Sui via `register_enclave`, PCRs held in a shared `EnclaveConfig` object updated with `update_pcrs` [V MystenLabs/nautilus `UsingNautilus.md`]). Anyone can rebuild the signer from source, get the same PCRs, and check that the key which signed a pack belongs to an enclave running exactly that code. | to be specified on the device side (owner D2 open; FB-18) |
| **B. User-run signer** | the user / their org / a third-party curator, using the open-source pipeline (`tools/clear-signing-packs/`) with their own key | user trusts whoever holds the key | `signer_add {name, pubkey_hex}`: device shows full key, password + typed `trust` |

**Service, high level.**

| Aspect | Spec |
|---|---|
| Inputs | (1) ERC-7730 registry descriptors at a pinned commit of `ethereum/clear-signing-erc7730-registry` + ERC-8176 attestations (filter: ≥ 1 trusted attestation or Dendritic review); (2) Sourcify ABIs + proxy resolution; (3) hand-written Sui entry sources (intent/fields per function) in a public git repo; (4) Sui package signatures + version lists fetched from GraphQL; (5) token/name lists. Every input is content-addressed: the request to the enclave is `{inputs: [(name, sha256)], pipeline_commit, seq, issued_at}`, and the enclave fetches or receives the bytes and checks the hashes. |
| Process (inside enclave) | the same deterministic pipeline as device spec §2.10 (compile → Merkle → header), compiled into the enclave image; refuses `seq` ≤ its last signed seq per series (state kept on chain or in a signed log, see below) |
| Outputs | `header.bcs`, `entries.bcs`, `index.json`/`catalog.json` + `.sig`, and a **build receipt** `{header_hash, inputs manifest, pipeline_commit, enclave_pubkey}` signed by the enclave key |
| Attestation | Nitro attestation document (CBOR/COSE) over the enclave public key, published at `attestations/<pubkey>.cbor`; enclave registered on Sui (Nautilus `Enclave` object) so the key ↔ PCR binding is publicly recorded; release page lists PCR0/1/2 + source commit + reproducible-build instructions |
| Transparency | each signed header hash and receipt is also posted on chain (Sui object/event from the enclave) so a silently signed "extra" pack is detectable [I] |
| Key rotation | enclave restart = new key. New key must be re-registered on chain and (per FB-18) re-enrolled or certified for devices |
| Failure / compromise | AWS/Nitro compromise or a pipeline bug signs bad entries → same residual as device threat T2 (value fields still never hidden); users can disable the service signer on device and rely on their own |

**What the extension verifies vs what it leaves to the device.**

| Check | Extension | Device |
|---|---|---|
| Header signature by an enrolled key | yes (UX: don't offer packs that will fail) | **yes, authoritative** |
| Merkle proofs, entry invariants, rollback, collision with built-ins | Merkle + seq only | **all** (device spec §2.2–2.9) |
| Nitro attestation document: COSE signature, cert chain to the pinned AWS Nitro root, PCRs equal a published measurement set, attested public key == header signer | **yes** (WebCrypto P-384 [K]; result shown as "Attested ✓ build v1.2.0") | depends on FB-18 option |
| On-chain registration (Sui `Enclave` object holds the key, `EnclaveConfig` PCRs) | yes, via Sui GraphQL (optional second opinion) | no (no chain access; phase-3 checkpoint proofs could later carry it) |
| Build receipt inputs (registry commit, descriptor hashes) | displayed + links; "rebuild yourself" instructions | no |
| Entry age (60 / 180 days, owner D3) | shows age, schedules refresh | **enforces** headers and fallback |

UI wording: the extension may say "signed by Dendritic pack service, attested build v1.2.0 (PCRs match release)", never "safe"; attestation proves *which code* signed, not that the code's labels are right.

---

## 5. UX

### 5.1 Onboarding (first install)

| Step | Screen | Exit condition |
|---|---|---|
| 1 | Welcome: "{{Ext}} connects websites to your Precursor. Your keys never leave the device." | Next |
| 2 | Install helper: OS-detected download (pkg/deb/rpm/tar) + SHA-256 + "verify" instructions; live check (retries `connectNative` every 3 s) | `hello` ok |
| 3 | Connect device: "Plug in, unlock, open {{Wallet}}" | `device.status = ready` |
| 4 | Share addresses: one button per chain (ETH, Sui, BTC); each shows "Check your Precursor" card | ≥ 1 chain cached |
| 5 | Choose display packs (optional, E2+): preset bundles "Sui DeFi", "Ethereum DeFi", "None" | skip allowed |
| 6 | Done: tips ("Always read the Precursor screen"; digest comparison) | – |

### 5.2 Popup (toolbar)

| Area | Content |
|---|---|
| Header | device state dot (green ready / amber busy / grey absent / red helper missing), firmware protocol `v2`, pack count |
| Accounts | ETH / Sui / BTC addresses (copy, QR, "Verify on device"); current site's connection state + chain |
| Activity | last 50 requests: origin, method, result, explorer link |
| Tabs | Packs (§5.4), Sites, Settings |

### 5.3 Approval window ("Check your Precursor")

```text
┌───────────────────────────────────────────┐
│ app.cetus.zone  (first visit)             │
│ wants you to sign a Sui transaction       │
│───────────────────────────────────────────│
│ Computer preview (device is authoritative)│
│  Swap 10 SUI → ≥ 31.2 USDC  (dry-run)     │
│  Gas budget 0.05 SUI                      │
│───────────────────────────────────────────│
│ ▶ CHECK YOUR PRECURSOR                    │
│   Uploading 100% · Waiting for approval   │
│   02:14 elapsed  (times out in 7:46)      │
│   On the device: review pages, password,  │
│   then type yes.                          │
│   Last page should show digest:           │
│   9xQeWvG8…  (full value, expandable)     │
│   (ETH: Signing hash + ERC-8213 draft     │
│    calldata digest, both in full)         │
│ ! Newer version of Cetus exists (device   │
│   will ask you to confirm) [Update pack]  │
│───────────────────────────────────────────│
│ Queue: 1 more (opensea.io · personal_sign)│
│ [ Stop waiting ]                          │
└───────────────────────────────────────────┘
```

Rules: no "Approve" button exists on the computer for signing (approval only on device). "Stop waiting" = cancel (§3.1) and tells the user to reject on device if the prompt is still there. Connect/permission prompts (no device involved) do have Approve/Deny.

### 5.4 Pack catalog ("Customize your experience", E2)

| Element | Content |
|---|---|
| Filters | chain (Ethereum / Sui), category (DEX, Lending, Liquid staking, Bridges, Perps/Orderbook, NFT, Tokens & names), installed only |
| Protocol card | name, chain, category, entries count, size (bytes), **signer(s)** ("Dendritic pack service · attested ✓" with link to attestation + build release, or user signer name "· your key"), **age** ("issued 12 days ago"), badges: `UPGRADEABLE` (any entry flag), `HIGH RISK`, `DEPRECATED`, `Update available #45`, `Installed #42`, age badges below |
| Age badges (owner D3) | `Fresh` (< 45 d) · `Refresh soon` (45–60 d, amber) · `OLD PACK: expired N days ago` (60–180 d, red; device shows the same header and needs typed confirmation) · `Ignored by device` (> 180 d; reviews fall back to generic/blind) |
| Version nudge (owner D10) | if the activity log shows calls to an older package ID of an installed Sui protocol, or the catalog has a newer latest ID than the installed entries: "Cetus CLMM v16 is out; your pack covers v15. Update?" |
| Detail drawer | functions covered (`module::function` / selector + intent), reviewers, source hash, package/contract ids (latest + older) with explorer links, build receipt (registry commit, inputs), attestation detail (PCRs, on-chain enclave object) |
| Storage bar | device usage vs 2 MiB / 4,000 entries (needs `bytes_used` in `pack_list`, FB-9) |
| Actions | Install selected (one device approval per ≤ 256 KiB install), Update all, Remove; auto-refresh toggle (default on: daily check, prompt to install when device connected) |
| Pack sources (advanced) | list sources (Dendritic default + user-added): catalog URL, signer key fingerprint, attestation status, last fetch; "Add source" (catalog URL + signer pubkey [+ attestation URL]) → device `signer_add` (full key, password, typed `trust`); "Disable source" → `signer_remove` + `pack_remove {series}`; social-engineering warning on add |

Preset bundles, e.g. **Sui DeFi** = DeepBook v3, Cetus (CLMM, integrate, aggregator), Scallop, Suilend, NAVI, Aftermath (AMM, afSUI), Hashi, Fluid (Fluid hidden until device D12 confirmation); **Ethereum DeFi** = Uniswap (routers), Aave v3, Lido, 1inch v6, Seaport 1.6.

### 5.5 Settings

| Setting | Default |
|---|---|
| Networks: ETH chains (Ethereum 1, Base 8453, Sepolia 11155111, Base Sepolia 84532; no others, owner D15; Base greyed until the device reports it in `eth_chains`) / Sui (mainnet, testnet) | Ethereum + Base + both testnets / mainnet + testnet |
| Pack auto-refresh | on (daily) |
| RPC endpoints per chain (custom URL; second RPC for cross-check) | public endpoints (X10) |
| Default `window.ethereum` (X5) | off |
| Device approval timeout | 10 min |
| WalletConnect (enable, project ID override, sessions list) | off |
| Phishing blocklist (X8) | on if adopted |
| Activity log: store message bodies | off |
| Developer: Sui devnet/localnet, custom chains, verbose host logs | off |

---

## 6. Behavioural limits (single place for constants)

| Constant | Value | Why |
|---|---|---|
| Device JSON max | 7,609 B | CTAPHID message limit [V `bridge.rs`] |
| `sign_message` max | 2,048 B | device [V] |
| Origin string | ≤ 64 chars, printable ASCII | device `bad_origin` [V] |
| Blob chunk | 5,120 B raw | fits base64 + envelope |
| Blob total | ≤ 256 KiB | device spec §1.7 |
| Poll interval | 500 ms | existing client [V] |
| Approval timeout | 10 min default, 30 max | password + paged review + typed yes |
| Busy retry | every 2 s, 60 s max | |
| Queue | 8 global, 1/origin | |
| Signing rate | 6 / min / origin | X-T2 |
| Connect prompts | 1 per site, 8 total; withdrawn when the tab closes | X-T2 |
| Device fee warning | max fee > 0.05 ETH (Ethereum, Sepolia) / > 0.005 ETH (Base, Base Sepolia) → `HIGH NETWORK FEE` + typed yes; > 10 % of value → info note | device (2026-12-03) |
| Native port idle close | 60 s | |
| Max ETH fee | 500 gwei | device cap |
| Pack entry validity | 60 d valid · 60–180 d "OLD PACK" · > 180 d ignored | owner D3 (device enforces) |
| Pack refresh | daily check; amber at 45 d | keeps entries < 60 d |
| ETH chains | 1, 8453, 11155111, 84532 | owner D15 |

---

## 7. Phased delivery plan

| Ext phase | Device prerequisite | Ships | Exit criteria |
|---|---|---|---|
| **E0 — Sign-in & permits** | protocol v1 (today) | Rust host (Linux, macOS); extension (Chrome): onboarding, EIP-6963 provider with `eth_requestAccounts`, `personal_sign`, `eth_signTypedData_v4`, read-only RPC proxy; Sui Wallet Standard with `standard:connect` + `sui:signPersonalMessage` (pubkey via FB-3 workaround); BTC popup message signing; fake-device harness; Playwright suite | SIWE login on a test dapp and on a real dapp (e.g. app.uniswap.org sign-in or Permit2 signature on Sepolia) with a real Precursor; Sui dapp-kit connect + sign message |
| **E1 — Transactions** | device phase 1 (protocol v2: `blob_put`, `sign_transaction`); D6 address cache | `eth_sendTransaction`/`eth_signTransaction` (Ethereum + Sepolia; Base + Base Sepolia as soon as the device's built-in tables cite Base addresses), `sui:signTransaction`/`signAndExecuteTransaction` (+ legacy adapters), object BCS fetch, signing-hash + ERC-8213 digest comparison UI, blind-sign pre-warning, error mapping, SW-restart resume | Sepolia ERC-20 transfer + approve via dapp; Base Sepolia swap; Sui testnet swap (generic view) and stake (full decode); `object_mismatch` path proven with a lying RPC fixture |
| **E2 — Packs + WalletConnect** | device phase 2 (`pack_*`, `signer_*`) and the pack-signer enrolment model (FB-18) | catalog UI with signer/attestation display, age badges + daily auto-refresh, older-Sui-version nudges, install/update/remove, presets, user pack sources + `signer_add`; attestation verification (§4.7); WalletKit sessions (eip155:{1,8453,11155111,84532} + sui namespaces [U: Sui WC method names]); per-request packs if device D9 adopted | install Sui DeFi bundle from the attested service; Cetus swap shows "Fully decoded"; older Cetus version shows the nudge + device warning; 61-day-old pack shows OLD PACK in both UIs; user-run signer source installs; WC session from a mobile-QR dapp signs a tx |
| **E3 — Breadth** | phase 3 methods | Firefox build; EIP-5792 sequential `sendCalls`; Windows (per X1); attester management + Sui checkpoint-proof relay for `sui_package_prove` | per feature |
| **E3-BTC — Bitcoin PSBT** | device `sign_psbt` (FB-17, owner D8) | Sats Connect-compatible provider via WBIP004 (`getAddresses`, `signMessage`, `signPsbt`, `sendTransfer`), PSBT import/export in popup, BTC fee estimation + UTXO fetch (Esplora) | sign + broadcast a testnet4/signet PSBT from a Sats Connect test dapp; Sparrow-created PSBT signed via file round-trip |
| later | – | Solana (owner: later; the `packages/<chain>` adapter layout and the host's method allowlist leave room; not specified here); E4 CLI/Electrum plugin | – |

Smallest useful v1 = **E0**: it works with firmware already on the branch and covers logins (SIWE, Sui sign-in) and EIP-712 permits, which are the most phished signatures.

---

## 8. Test plan and repo layout

### 8.1 Test layers

| Layer | What | How | Runs |
|---|---|---|---|
| Protocol fixtures | request/response JSON pairs for every device method, error, and v1/v2 variant | `apps/vault/tools/wallet-bridge/vectors/*.json` (new), consumed by `bridge.rs` tests, Python client tests, host tests | every PR (both repos) |
| Fake device (Python) | extend `test_precursor_wallet.py`'s `FakeDevice` into `fake_device.py`: v2 methods, `blob_put` (hash/order/size errors, 120 s expiry), single slot + `busy`, result-once semantics, reboot (`unknown_request`), scripted outcomes; signs for real with a fixed test mnemonic (eth-account / pynacl) so signatures verify | `python3 -m unittest` | every PR |
| Host unit | framing, placement rules (§3.1), chunking boundary cases (7,609 ± 1), queue/cancel/resume state machine, CTAPHID reassembly | Rust tests + `cargo fuzz` | every PR |
| Host ↔ fake device over real HID | Linux `uhid` virtual HID device (usage page 0xF1D0, VID:PID 1209:3613) driven by the Python fake device, so the real `hidapi` path is exercised | CI container with `/dev/uhid` (privileged job) | every PR |
| Extension unit | provider method mapping, permission store, tx builders (ETH RLP vs `viem` serialize; Sui build vs SDK), catalog verification (tamper vectors from device spec §8 "Pack format" goldens), error mapping | Vitest | every PR |
| E2E browser | Playwright persistent Chromium context with `--load-extension`; native-host manifest installed into the test profile dir pointing at the host in `--fake` mode (fake device in-process) | test dapps below | every PR |
| Chain E2E | ETH: `anvil` (mainnet fork for Permit2/USDC/Uniswap addresses); Sui: `sui start` localnet + testnet nightly | Playwright | PR (local chains), nightly (testnets) |
| Hosted emulator | Xous hosted build with bridge reachable over a local socket (FB-13) → host `--transport=socket:/tmp/vault-bridge.sock`; real device code paths incl. review rendering; GUI approval via the emulator (XTEST automation currently broken on the dev box, per notes) | manual + nightly if automation restored | nightly |
| Hardware | release checklist: each E-phase exit scenario on a real Precursor, Linux + macOS, Chrome + (E3) Firefox; measure blob upload time | manual | per release |
| WalletConnect | `@reown/appkit` sample dapp against the real relay | nightly (network) | nightly |

Test dapps (in repo, `e2e/dapps/`): (1) `eth-basic`: viem + EIP-6963 discovery, SIWE, Permit2 PermitSingle, ERC-20 approve/transfer, unknown-contract call (blind path); (2) `sui-basic`: `@mysten/dapp-kit` connect, signPersonalMessage, split+transfer, stake, Cetus-like generic call against a localnet-published package; (3) `hostile`: origin spoof attempts, request spam, oversized payloads, iframe injection probes, `eth_sign`.

Pack-specific tests: attestation verification against a recorded Nitro attestation document (valid, wrong PCRs, wrong root, key mismatch); clock-mocked age transitions at 45 / 60 / 180 days in UI; background refresh via `chrome.alarms` with a fake catalog server; older-package-ID nudge; user source add/remove round-trip with the fake device.

Required negative tests: device `rejected`, `busy` with retries, timeout, unplug mid-upload, reboot mid-approval, SW killed mid-approval (Playwright `serviceWorker.evaluate(() => self.close())` equivalent / `chrome://serviceworker-internals`), address mismatch, lying RPC (wrong object BCS → device `object_mismatch`; wrong nonce → broadcast error surfaced), raw_tx tampered by a fake host (SW must catch).

### 8.2 CI gates

Host: `cargo test`, `cargo clippy -D warnings`, `cargo deny`, `cargo vet`, reproducible build diff. Extension: typecheck, Vitest, Playwright (Chromium; Firefox from E3), bundle-size budget, `web-ext lint` (E3), reproducible zip diff.

### 8.3 Repo layout

**Recommendation: separate repo** `github.com/dendritic/{{ext}}` (name TBD). Reasons: different toolchains (pnpm/TS + Rust host) and release cadence (store reviews, OS packages) from firmware; xous-core CI shouldn't need Node/Playwright; licensing/branding of a Dendritic product separate from the Precursor OS; external contributors to the extension don't need the Xous tree. Keep in xous-core what defines the device contract.

```text
xous-core/apps/vault/
  docs/{clear-signing-spec.md, extension-spec.md}
  tools/wallet-bridge/
    precursor_wallet.py          # reference client (v1 → v2)
    fake_device.py               # NEW: protocol simulator (shared with extension repo via git submodule or release artifact)
    vectors/                     # NEW: protocol fixtures (JSON), source of truth
  tools/clear-signing-packs/     # pack pipeline (device spec §2.10)

dendritic/{{ext}}/
  native-host/                   # Rust crate: {{ext}}-host
    src/{main.rs, framing.rs, ctaphid.rs, queue.rs, blob.rs, transport/{hid.rs, socket.rs, fake.rs}}
    packaging/{linux, macos, windows}/  manifests, udev rule, installers
  packages/
    core/                        # TS: host protocol client, device method types, error map, pack verify (BCS, Merkle, ed25519)
    eth/                         # EIP-1193 provider, tx builder, RPC proxy
    sui/                         # Wallet Standard wallet, tx build/objects
    btc/                         # popup message signing; PSBT + Sats Connect provider (E3-BTC)
    packs/                       # catalog fetch, BCS/Merkle/ed25519 verify, Nitro attestation verify, refresh scheduler
    (solana/ later)              # chain adapters are independent packages
    walletconnect/               # WalletKit adapter (lazy-loaded)
    extension/                   # MV3: sw, content, inpage, popup, approval window
  e2e/{dapps, playwright, fixtures -> xous-core vectors}
  third_party/xous-vectors/      # pinned copy of apps/vault/tools/wallet-bridge/vectors
```

---

## 9. Spec feedback (device side)

Gaps or conflicts found while integrating with `clear-signing-spec.md` and bridge v1. Not silently worked around except where a workaround is noted.

| # | Issue | Impact on extension | Proposal |
|---|---|---|---|
| FB-1 | **Windows**: since 10 1903, raw FIDO-HID access requires an elevated process; WebAuthn API can't carry vendor commands [V python-fido2 README; Yubico docs] | no Windows support without an admin service | Device exposes the bridge also on a **second HID interface with a vendor usage page** (e.g. `0xFF00`), same JSON framing. Side effect: that interface is WebHID-reachable, so the extension could talk to the device without a native host (user-granted device chooser). Re-evaluate the "native host required" constraint if adopted. |
| FB-2 | `get_accounts` takes one chain; onboarding needs 3 approvals + 3 passwords | poor onboarding | `get_accounts {chains:["eth","sui","btc"]}` → one review, one password, result per chain |
| FB-3 | `get_accounts` returns addresses only; Sui Wallet Standard requires `publicKey`; BTC providers return pubkeys | E0 workaround: one Sui `sign_message` to recover the pubkey from `flag‖sig‖pubkey`; BTC pubkey from BIP-322 witness | add `public_key` (hex) per account. **Done 2026-12-02:** `get_accounts` returns `public_keys:[hex]` parallel to `accounts` (Sui 32-byte Ed25519, ETH/BTC 33-byte compressed); omitted while the address cache predates it (until the next unlock), so keep the workaround as a fallback |
| FB-4 | **Done 2026-12-02:** optional `params.address`; the wallet is chosen before the review and named on its first page; no match (or a different unlocked key) → `wrong_account`, nothing signed. Sui uses the tx sender. (`wallet` fingerprint in `get_accounts`: not done.) |
| FB-5 | `sign_typed_data` and `sign_message` have no blob path; Seaport/Permit2-batch typed data can exceed 7,609 B | large typed data refused | accept `typed_data_blob` (UTF-8 JSON) under v2 |
| FB-6 | **Done 2026-12-02:** `{"request":R,"cancel":true}` on 0x76. Not shown yet → dropped; on screen → device stops before the password prompt / withholds the result; polls answer `cancelled`. Requests also expire after 10 min (`expired`). Results stay readable until the next request. The native host sends cancel on timeout and on job cancel. |
| FB-7 | `objects_blob` encoding unspecified; "one blob set per in-flight request" doesn't say whether two blobs (tx + objects) are allowed | can't implement large Sui txs deterministically | define `objects_blob` = BCS `Vec<Vec<u8>>`; allow ≤ 2 blobs per request with combined ≤ 256 KiB |
| FB-8 | `min_valid_seq` drops all stored entries of the series older than it, including protocols the user didn't re-select in the new install | an update of one protocol silently removes others | extension always installs the full selection per series (implemented); spec should state it, and allow several `blob`s in one `pack_install` (one approval) when the selection exceeds 256 KiB |
| FB-9 | `get_info` / `pack_list` lack fields the UI needs | can't gate features or show storage | `get_info`: accepted `eth_chains` (1, 8453, 11155111, 84532 per D15), `sui_networks`, `blind_sign: on/off` (persistent per D1, so the extension can pre-warn), enrolled pack signer fingerprints, `max_blob`, `rtc_set: bool` (D3 treats unset clocks as old). `pack_list`: `bytes_used`, `entries_used`, per-protocol `seq`/`issued_at`/`signer` |
| FB-10 | Sui network binding only via `ValidDuring`; extension knows the Wallet Standard `chain` | device often shows "not bound in tx" | either the extension sets `ValidDuring` (needs [U] SDK/network support), or the device accepts `network` hint shown as "(reported by host)" |
| FB-11 | Error strings mix code and free text (`bad_typed_data: …`) | brittle mapping | v2 errors as `{"error":"<code>","detail":"…"}` |
| FB-12 | Pack site layout (§2.10) gives `index.json` but no schema; no catalog signature | must invent | adopt §4.6 `catalog.json` + detached signature in the pipeline |
| FB-13 | Hosted emulator has no USB; "Bridge self-test" only injects canned requests | no automated E2E against real device code | hosted feature: expose the 0x75/0x76 handlers on a Unix socket (length-prefixed payloads), same `BridgeState`. **Done 2026-12-02:** `$VAULT_BRIDGE_SOCK` (default `/tmp/vault-bridge.sock`), framing `cmd u8 ‖ len u32 LE ‖ payload` → `len u32 LE ‖ payload`; see `tools/wallet-bridge/README.md` |
| FB-14 | Blob "cleared … after 120 s" is ambiguous while the referencing request awaits a minutes-long approval | possible `unknown_blob` after long reviews | 120 s applies only to blobs not yet referenced by a submitted request |
| FB-15 | Origin is the only requester info | users can't tell injected vs WalletConnect vs CLI | optional `client` field (≤ 32 chars, e.g. "{{Ext}} 0.3 · WalletConnect"), also labelled unverified |
| FB-16 | `get_accounts` always prompts for the password (v1 code) | refreshing addresses is heavy | **resolved by owner D6** (address cache outside the password); remaining ask: return the cached addresses for all chains and accounts in one yes/no |
| FB-17 | No PSBT method; owner D8 adopts PSBT signing | BTC dapp phase blocked | add `sign_psbt` (shape in §3.5), with `blob` support, input/output/fee review, change detection from BIP-32 derivations, SIGHASH_ALL only; `get_accounts {chain:"btc"}` returns `public_key` and derivation path |
| FB-18 | (See [`pack-program.md`](pack-program.md) §5: staged plan, recommends an offline-root certificate first.) D2 replaces firmware pack keys with "enclave-attested service key + user keys", but Nautilus enclave keys are ephemeral (new key per boot [V]) and enrolment on the device is unspecified | extension can't know which keys the device accepts | options: (a) device pins AWS Nitro root + allowed PCR sets and verifies the attestation document carried in the `pack_install` blob (P-384 ECDSA + CBOR/COSE on device; new parser surface); (b) an offline Dendritic root key certifies each enclave key after checking its attestation (simple device check, but the root key is a trust root again); (c) treat the service key like a user signer (`signer_add` on each rotation). Extension supports all three (attestation is verified and displayed either way). Recommend (a) with PCR sets updatable only via `signer_add`-style typed `trust` |
| FB-19 | D10 older-version warnings need the pack to carry older package IDs per protocol | extension must recognise them too | ensure `Name`/older-ID entries carry the protocol name and "superseded by <latest id>" so both device and extension derive the nudge from signed data |
| FB-20 | D3 age rules use `issued_at`-derived validity; the device spec §2.4 still describes `expires_at` + `clock_floor` | which timestamp drives the 60/180-day thresholds is ambiguous | define: age = `now − header.issued_at` (entry may shorten), thresholds 60 / 180 days; `clock_floor` still prevents RTC rollback |

---

## 10. Open decisions

| # | Decision | Recommendation |
|---|---|---|
| X0 | Product names (`{{Wallet}}`, `{{Ext}}`, rdns domain) | pick before store listing; reserve domain for `{{rdns}}` and pack site |
| X1 | Windows support path: elevated helper service vs device vendor-usage-page interface (FB-1) vs no Windows | no Windows in E0–E2; push FB-1 for E3 |
| X2 | `ctaphid` crate vs own CTAPHID framing | own framing on `hidapi` (small, fuzzed, handles channel busy) |
| X3 | Site connect: extension-only approval using cached addresses vs device approval per site | extension-only (device approval per sign); per-site device approval is password fatigue |
| X4 | Default device-approval timeout | 10 min |
| X5 | Set `window.ethereum` by default | off; EIP-6963 only (opt-in toggle) |
| X6 | Provider in iframes | top frame only; allowlist per origin later |
| X7 | EIP-5792 `wallet_sendCalls` | refuse in E1; sequential per-call approvals in E3 |
| X8 | Phishing blocklist source (e.g. MetaMask `eth-phishing-detect`, Sui community lists) | adopt in E1, with local override; fetched lists are hints, never blocking device use |
| X9 | Permission expiry | 90 days unused |
| X10 | Default RPC providers (privacy: they see addresses + IP) | publicnode for ETH (matches device), Mysten Foundation endpoints for Sui; prompt on first run to set custom |
| X11 | WalletConnect placement | in extension (§1.4); desktop companion only on demand |
| X12 | Bitcoin dapp API (PSBT adopted by owner D8) | Sats Connect methods via WBIP004 registration; Bitcoin Wallet Standard only if revived |
| X13 | Repo | separate `dendritic/{{ext}}`; vectors + fake device stay in xous-core |
| X14 | Pack catalog hosting + catalog signing key custody | static site + GitHub Releases mirror; catalog key held by release CI (low value); pack signing key lives only in the enclave |
| X15 | Pack-signer enrolment on device (FB-18) | device verifies Nitro attestation (option a) |
| X16 | Auto-refresh install behaviour | prompt-then-install on next device connection (one approval); never silent |
| X17 | Transparency log for service-signed headers (on-chain post per header) | yes; cheap on Sui and makes covert signing detectable |

Settled by the owner (device spec §10) and reflected above: D1 blind signing persists; D3 60/180-day pack age; D5 `pack_list` without approval; D6 address cache without password; D7 EIP-1559 only; D8 PSBT supported; D10 latest-version packs + older-version warning; D11 decode `V4_SWAP` and 1inch; D13 generic Sui view without blind; D14 ERC-8213 draft digest shown; D15 Ethereum + Base (+ testnets), Solana later.

---

## Sources

Verified 2026-11-30 unless marked.

- Repo: `apps/vault/src/crypto/bridge.rs` (v1 protocol, 7,609 B, single slot, `busy`, result-once, origin ≤ 64 printable ASCII), `apps/vault/src/actions.rs` `bridge_outcome` (per-request approval, wallet chooser, password, default account, result shapes), `apps/vault/tools/wallet-bridge/{README.md, precursor_wallet.py, test_precursor_wallet.py}`, `services/usb-device-xous/src/main_hw.rs` (VID:PID `1209:3613`), `apps/vault/docs/clear-signing-spec.md`, `clear-signing-research.md`.
- Chrome native messaging (limits, framing, manifest paths, argv, `allowed_origins`): https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging
- Chrome SW lifecycle (native port keeps SW alive since 105; WebSockets extend lifetime since 116; 30 s idle; 5 min per request): https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle
- Firefox native manifests and messaging (`allowed_extensions`, paths, registry keys, 1 MB / 4 GB, argv): https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests , https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging
- EIP-6963 (Final; events, `info` fields, freezing): https://eips.ethereum.org/EIPS/eip-6963
- Sui Wallet Standard: https://docs.sui.io/standards/wallet-standard ; feature types from `MystenLabs/ts-sdks` `packages/wallet-standard/src/features/{suiSignTransaction,suiSignAndExecuteTransaction,suiSignPersonalMessage}.ts` and `src/chains.ts`; npm `@mysten/wallet-standard` 0.22.1 (2026-11-19).
- Sui JSON-RPC retirement / gRPC: https://docs.sui.io/develop/accessing-data/json-rpc-migration , https://docs.sui.io/develop/accessing-data/graphql/graphql-migration-cookbook , https://sdk.mystenlabs.com/sui/migrations/sui-2.0/json-rpc-migration.md
- Reown WalletKit: npm `@reown/walletkit` 1.7.0 (2026-11-27); `@walletconnect/web3wallet` deprecated in favour of WalletKit; platforms per https://docs.reown.com/walletkit/upgrade/from-web3wallet-to-reown ; Flutter `reown_walletkit` https://pub.dev/packages/reown_walletkit
- Rust crates (crates.io API): `ctaphid` 0.3.1, `hidapi` 2.6.7, `walletconnect-sdk` 0.2.3; `ctaphid::Device::vendor_command` https://docs.rs/ctaphid/latest/ctaphid/struct.Device.html
- Windows FIDO admin restriction: https://github.com/Yubico/python-fido2 (README), https://developers.yubico.com/python-fido2/API_Documentation/autoapi/fido2/client/windows/index.html
- Bitcoin: https://github.com/ExodusMovement/bitcoin-wallet-standard (archived 2026-06-02); WBIP004 https://wbips.netlify.app/wbips/WBIP004 (`window.wbip_providers`, draft); Sats Connect providers https://docs.xverse.app/sats-connect/wallet-providers ; `signPsbt` https://docs.xverse.app/sats-connect/bitcoin-methods/signpsbt ; `getAddresses` https://docs.xverse.app/sats-connect/bitcoin-methods/getaddresses ; npm `sats-connect` 4.2.1.
- Nautilus: https://docs.sui.io/concepts/cryptography/nautilus (AWS Nitro Enclaves, PCR attestation); https://github.com/MystenLabs/nautilus `UsingNautilus.md` (fresh key per boot, `/get_attestation`, `register_enclave`, `update_pcrs`, `EnclaveConfig`, reproducible PCRs).
- Owner decisions: `clear-signing-spec.md` §10 (2026-11-30).
- [K] items not re-verified: MAIN-world content scripts (Chrome 111, Firefox 128), Firefox MV3 event pages, Brave/Edge Linux manifest paths, systemd FIDO `uaccess` tagging, EIP-1193 error codes and `-32002` convention, Reown Verify API fields, WalletConnect relay message TTL, Sui WalletConnect method names, Flatpak/Snap native-messaging portals.
