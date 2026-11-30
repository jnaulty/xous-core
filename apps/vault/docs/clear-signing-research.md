# Clear signing for the `vault` wallet: research and recommendation

Date: 2026-11-30. Scope: ETH (EIP-1559 calldata, EIP-712) and Sui (PTB MoveCall) on Precursor.

> **Implementation spec:** see [`clear-signing-spec.md`](clear-signing-spec.md) for the build-ready design (formats, screens, bridge methods, protocol package IDs, test plan).

Legend: **[V]** = verified by me (source read, code inspected, or measured today). **[K]** = from prior knowledge, not re-verified today. **[I]** = my inference / design opinion.

---

## TL;DR

1. **Don't ship raw bytecode to the device for EVM.** It is useless for display; the ABI gives only types and ERC-7730 gives the semantics. For Sui, bytecode is *more* useful (it has typed function signatures and is the only thing an on-chain package ID ultimately commits to), but even there a compact, signed "display bundle" beats loading whole modules.
2. **Copy Trezor's design**, which shipped exactly this in 2026: ERC-7730 descriptors compiled host-side into a compact per-function binary record `(chain_id, address, selector, intent, params, fields)`, delivered as a **signed external definition** (Merkle root signed by vendor keys), with an expiry and on-device decoding against the real calldata. **[V]** (trezor-firmware `common/protob/messages-definitions.proto` `EthereumDisplayFormatInfo`, `DefinitionType.ETHEREUM_DISPLAY_FORMAT = 3`; `core/src/apps/ethereum/README.md`).
3. **Trust root = keys the device already knows, never the host or network.** The host/extension is a courier. The device verifies (a) a signature by a key pinned in firmware (ours) and/or (b) ERC-8176 attestations (EAS offchain EIP-712 signatures, which our existing EIP-712 + secp256k1 code can verify) by attesters the user has pinned.
4. **Sui has a structurally better story than ETH**: packages are immutable per ID (upgrades mint a new ID), so a signed binding `package_id -> display data` cannot be invalidated by an upgrade (except system packages 0x1/0x2/0x3). And input coin objects can be verified trustlessly by digest. Proxy-upgrade risk is an ETH-only problem.
5. **v1 = no downloads at all**: built-in decoders for ERC-20/Permit/Permit2/WETH + Sui framework (0x1/0x2/0x3) + coin-object verification + a loud blind-sign screen. v2 = signed downloadable bundles chosen in the extension. v3 = Sui light-client verification of package bytecode, ERC-8176 multi-attester policy.

---

## 1. Prior art

### Ethereum

| Project | What it does | Trust model | Notes |
|---|---|---|---|
| **ERC-7730** ([EIP](https://eips.ethereum.org/EIPS/eip-7730), [registry](https://github.com/ethereum/clear-signing-erc7730-registry), [clearsigning.org](https://clearsigning.org)) | JSON descriptor: `context` (binds to `chainId`+`address` deployments, factory, EIP-712 domain), `metadata` (owner, constants, enums, token info), `display.formats` keyed by full function signature -> intent + field formats (`tokenAmount`, `addressName`, `date`, `enum`, `calldata` for nested calls…) **[V]** | Registry is a git repo; descriptor itself unsigned. Spec: "wallets MUST verify all constraints and ensure formatting is cryptographically bound to the reviewed data", and "any external registry … MUST assume it will be targeted." **[V]** | Ledger transferred stewardship to the Ethereum Foundation on 2026-05-12; v2 schema current, v3 `-next` draft in repo **[V]** ([Ledger blog](https://www.ledger.com/blog-ledger-clear-signing-ethereum-foundation), [The Block](https://www.theblock.co/post/401001/ethereum-foundation-rolls-out-support-for-clear-signing-crypto-security-solution)) |
| **ERC-8176** ([EIP](https://eips.ethereum.org/EIPS/eip-8176)) | EAS attestation over `descriptorHash = keccak256(JCS(resolved descriptor))`. Schema UID `0xe023eef1…fafb5c2`, offchain EIP-712 domain "EAS Attestation" v0.26 chainId 1. **[V]** | Wallet chooses its own trusted attester set and threshold; revocation needs EAS contract lookup (or a trusted mirror). **[V]** | Registry currently has **169 attestation files** for **823 descriptors**, all from one auditor (Cyfrin, `0x3846c3A3…31f6`) **[V, measured in repo today]**. Attestation binds only the hash; chain/address come from the descriptor content. |
| **ERC-8213** ([Magicians](https://ethereum-magicians.org/t/erc-8213-wallet-signature-and-calldata-digest-display/24295)) | Show a short digest of calldata / EIP-712 hashes so the user can cross-check on a second device. | n/a | Cheap fallback for our blind-sign screen. Formula per a secondary source: `keccak256(uint256(len) ‖ calldata)` **[K, unverified against ERC text]**. |
| **Trezor** ([guide](https://trezor.io/guides/sending-receiving-staking-funds/interacting-with-smart-contracts/clear-signing-on-trezor), [external definitions](https://docs.trezor.io/trezor-firmware/common/external-definitions.html)) | ERC-7730 clear signing on Model T / Safe 3/5/7 fw ≥ 2.12.4; decoding on-device against actual payload. ERC-20 approve/transfer built in; others "provided by the host as a signed blob". **[V]** | Definitions: protobuf with header `trzd`+version+type+data_version, Merkle proof, CoSi-signed root; device rejects definitions older than ~1 month before firmware release. **[V]** | **Closest model to what we want.** Host fetches per-(chain,address) blob, device verifies vendor sig. |
| **Ledger** ([dev docs](https://developers.ledger.com/docs/clear-signing/for-wallets), [proxy support](https://www.ledger.com/blog-sc-proxy-support-at-ledger)) | Ledger Wallet's "context module" fetches descriptors and security context; device's generic parser renders. Proxy detection via simulation traces. Transaction Check (touchscreen) adds threat detection; needs Ledger-issued `originToken`. **[V]** | Ledger's backend (CAL) signs the per-field metadata APDUs and "trusted names" (ENS etc.) with a key pinned in the Ethereum app **[K]**. | Vendor-centralized; no user choice. |
| **GridPlus Lattice1** ([SDK calldata decoding](https://gridplus.github.io/gridplus-sdk/tutorials/calldataDecoding), [docs](https://docs.gridplus.io/lattice1/how-the-lattice1-makes-transactions-readable-with-abi-decoding)) | "Just-in-time" decoding: SDK fetches ABI (Etherscan / 4byte) and passes a decoder buffer with the request; device shows hex if selector doesn't match. **[V]** | **None** beyond the selector match. A malicious host can supply a mislabelled ABI. **[I]** | Shows the floor: types-only, unauthenticated. |
| **Keystone** ([guide](https://guide.keyst.one/docs/abi), [support](https://support.keyst.one/advanced-features/decode-defi-transactions)) | ABI pack (now a SQLite DB) copied to microSD; device looks up by address; custom ABIs as JSON under `contracts/self_define/`. **[V]** | Unsigned user-supplied files **[V/I]**. | Example of "user tailors device" — but with no authenticity. |
| **MetaMask / Rabby** | Host-side simulation (balance deltas) + Blockaid-style security alerts **[K]**. | Trusts an RPC/simulator. | Complementary: good UX on host, cannot be relied on by an air-gap-minded device. |
| **Sourcify** ([launch post](https://docs.sourcify.dev/blog/clear-signing-launch/)) | 28M+ verified contracts on 180+ EVM chains; ABIs/metadata; TS clear-signing SDK ([repo](https://github.com/sourcifyeth/clear-signing)). Registry auditors must confirm contract is Sourcify-verified. **[V]** | Public data, no signatures. Good *input* to our build pipeline. | v2 API `https://sourcify.dev/server/v2/contract/{chain}/{addr}?fields=abi,proxyResolution` works without key **[V]**. |
| **Etherscan verified ABIs / 4byte / openchain** | Verified source ABIs (API key needed); selector→signature DBs. | None; 4-byte selectors collide by design. | Only for host-side "best guess" hints, never device trust. **[I]** |
| Tooling | `clearsig` (Cyfrin, Python: translate, generate-from-Sourcify, descriptor-hash) **[V]**; Rust `clear-signing` 0.1 crate (serde_json + tokio, std) **[V]**; Ledger `python-erc7730` **[K]**. | | No `no_std` ERC-7730 interpreter found; full JSON interpretation on-device is the wrong layer anyway **[I]**. |

### Sui

- **Ledger Sui app** (Obsidian Systems, [repo](https://github.com/obsidiansystems/ledger-app-sui)): **[V, source read]** recognizes only `TransferTx` (SUI and token transfers), `StakeTx`, `UnstakeTx`; everything else requires the "Blind Signing" setting and shows a hash. For token transfers the host passes BCS of input coin objects and the app looks them up **by the object digest in the transaction** (`object_data_source.get_object_data(digest)` in `parser/tx.rs`). The JS API is `signTransaction(path, txn, options?: { bcsObjects: Uint8Array[] }, resolution?)` ([d.ts](https://cdn.jsdelivr.net/npm/@mysten/ledgerjs-hw-app-sui@0.8.3/dist/Sui.d.mts)) **[V]**. So no Sui hardware wallet I found decodes arbitrary MoveCalls via downloaded metadata.
- **Suiball (Citadel)** claims "transaction-aware clear signing" with Slush integration, no technical detail public ([Sui blog](https://blog.sui.io/citadel-suiball-native-hardware-wallet/)) **[V claim / no details]**.
- No ERC-7730 equivalent for Move exists that I could find **[V, negative search]**. The Move Registry (MVR) maps names like `@org/pkg` to package IDs **[K]** — useful as a naming source, not a trust root.

---

## 2. Bytecode vs ABI/descriptor

**EVM [I, well-grounded]:** Raw EVM bytecode has no function names, no types, no semantics; recovering an ABI from it is heuristic. ABI gives names+types (decode `approve(address,uint256)`), but not "this address is a spender with unlimited allowance of token X". ERC-7730 adds exactly that layer (token-amount formatting, unlimited thresholds, enum labels, nested calldata). **Device needs: selector -> param types + field formatting.** Bytecode: no.

**Sui/Move [V + I]:**
- Move bytecode *does* carry function names, visibility, generic constraints and fully-typed parameters (e.g. Cetus `pool::collect_fee(&GlobalConfig, &mut Pool<$0,$1>, &Position, bool) -> (Balance<$0>, Balance<$1>)`) **[V, from GraphQL]**. It does **not** carry parameter names (`bool` above is unnamed) **[V: GraphQL `parameters{repr}` returns types only; K: Move file format has no param-name table]**.
- So a generic Move renderer can show: `Cetus CLMM · pool::collect_fee<USDC, SUI>`, `Pool object 0xab…`, `Position 0xcd…`, `bool = true`. Type arguments (coin types) are in the PTB itself, so "which coins" is trustless. That is already far better than ETH-with-ABI, but still not "Collect fees from your USDC/SUI position" and not amounts.
- Bytecode is the only thing the on-chain package ultimately commits to (see §3), so it is the only thing verifiable *without* a third-party signature. But you don't need the bytecode on the device to show the signature; you need ~1–5% of it (the function tables), and verifying that subset against chain state requires the full package object bytes anyway (digest is over the whole `Object` BCS).
- **Recommendation [I]:** store a compact "Move display record" per function (module, fn, param types, optional param labels + intent + formats in an ERC-7730-like schema we define), signed. Bytecode-download-and-verify is a v3 option for packages nobody has described.

---

## 3. Trust model

### What binds metadata to the call

**ETH:** binding key is `(chain_id, to_address, 4-byte selector)` — all present in the signed tx, so the device checks them itself **[V spec]**. Problems:
- **Proxies.** `to` is the proxy; behavior is the implementation, which an admin can change at any time. ERC-7730 v2 adds `context.contract.proxy` (declares audited implementation addresses) and `stateRefs` (storage-slot preconditions) **[V, registry auditors/README.md]**. **The device cannot check either without trusted chain state.** Measured: USDC, Aave v3 Pool, stETH are all proxies **[V, Sourcify proxyResolution]**. Mitigations [I]: (a) accept that the descriptor describes the *interface* (calldata semantics are determined by the ABI the proxy forwards, and ERC-20 `transfer` semantics rarely change); (b) host passes the implementation address + an `eth_getProof` storage proof for the EIP-1967 slot and the device verifies it against a state root… which it also can't trust without a light client (v4+, probably never on ETH); (c) descriptor expiry so a stale binding ages out; (d) show "Upgradeable contract" badge.
- **Factories/clones** (e.g. Uniswap pools, ERC-4626 vaults): binding by `factory.deployEvent` requires log proofs → out of scope; instead only bind explicit addresses **[I]**.
- **Generic ERC formats** (`ercs/calldata-erc20-tokens.json`) bind to *any* address implementing the interface **[V]** — the displayed token name/decimals then must come from a separately signed token list, else a malicious token can be called "USDC" **[I]**.
- **Coverage gaps:** registry has no descriptor for Uniswap **Universal Router** (the main swap entry point; `execute(bytes commands, bytes[] inputs)`) **[V, registry listing]**; ERC-7730's `calldata`/composition limitations mean multicall/router "command" encodings often must be omitted, falling back to blind sign **[V, auditor rules]**.

**Sui:**
- `ProgrammableMoveCall { package: Address, module, function, type_arguments, arguments }` — package referenced by ID only, no digest **[V, sui-sdk-types `transaction/mod.rs`]**.
- Package IDs are **not** content hashes: new object IDs are `Blake2b256(0xf1 ‖ tx_digest ‖ creation_count_le)` **[V, `hash.rs::derive_id`]**. You cannot recompute a package ID from bytecode.
- **But packages are immutable per ID**: an upgrade creates a new package object at a new ID with version+1; "Framework packages are an exception … all versions … exist at the same ID" **[V, `object.rs` MovePackage docs]**. Measured: DeepBook v3 original `0x2c8d…4809` has 9 versions at 9 different IDs; GraphQL `package(address: original)` silently resolves to latest (`0xbca0…1fe8` v9) **[V]**. Consequence: a signed `package_id -> display data` binding is **permanently correct** for that ID (for non-system packages). An upgrade can't change what an installed descriptor describes — it can only make it *not apply* to calls to the new ID (fallback to generic/blind). This is a major advantage over EVM proxies.
- Caveat: old versions remain callable unless the package gates on a version object (common pattern) **[K]**; types keep the *original* defining ID (`0x1eab…::pool::Pool` even in Cetus v16) **[V]**, so display data for types can be keyed by original ID, while function data must be keyed per version ID **[I]**.
- **Trustless verification path exists (v3) [V types, I design]:** checkpoint summary (BLS aggregate signed by committee; `sui-crypto::ValidatorCommitteeSignatureVerifier::verify_checkpoint_summary`) → `content_digest` → `CheckpointContents` (tx digest, effects digest) → `TransactionEffects` of the publish/upgrade tx containing `ObjectOut::PackageWrite { version, digest }` for the package ID → `Object::digest()` = Blake2b("Object::" ‖ BCS(object)) over the full package bytes → modules. Device needs a trusted committee: pin a genesis or recent committee in firmware and walk `end_of_epoch_data.next_epoch_committee` forward (one BLS check per epoch, ~daily). All primitives exist in the Sui Rust SDK we already vendor. This proves "these modules are package X", which lets the device derive function signatures itself with no third-party signer. It does **not** prove semantics (labels/intent), which still need a signer.
- **Input objects:** owned/immutable inputs are `ImmOrOwnedObject(ObjectReference{id, version, digest})`; host can supply object BCS and the device verifies the hash — exactly what Ledger does for coins **[V]**. That gives trustless coin type + balance for `Coin<T>` inputs. Shared objects (pools) have only `initial_shared_version`, no digest → not verifiable from the tx **[K/V struct]**.

### Who signs

Options [I]:
1. **Us (vault project key)**, pinned in firmware — like Trezor/Ledger. Simple, one verify, works offline. Risk: we become the registry curator and a key-compromise target. Use a threshold/multisig (Trezor uses CoSi) and short expiry.
2. **ERC-8176 attesters** pinned by the user (default set: e.g. Cyfrin + ours). Device verifies EAS offchain EIP-712 sig over `keccak256(JCS(descriptor))`. We already have EIP-712 hashing (`src/crypto/eth/eip712.rs`) and secp256k1. Cost: device must hash the *exact JCS bytes*; easiest is the host sends JCS-canonical JSON, device keccaks those bytes, then parses the same bytes (no canonicalization on device needed — if the host lies the hash won't match). Revocation can't be checked offline → rely on our signed revocation list / expiry.
3. **Hybrid (recommended):** our build pipeline only compiles descriptors that carry ≥1 trusted ERC-8176 attestation (or our own review), compiles to compact binary, signs the bundle. Device optionally also verifies the original attestation for a "Reviewed by: Cyfrin" line (v3).

### What can go wrong

- **Malicious/mislabelled descriptor** (e.g. `transferFrom` labelled "Claim reward", hides `to` field via `visible: never`). Mitigations: signer review; device policy that addresses receiving value and approval spenders/amounts are **always** shown regardless of descriptor visibility; built-in formats for ERC-20/Permit/Permit2 that a downloaded descriptor cannot override **[I]**.
- **Binding confusion:** descriptor valid for chain A used on chain B; same address on many chains (Permit2 is at `0x0000…22d4…8ba3` on 10 chains **[V]**). Device must match `(chain_id, address)` exactly from the tx **[V spec]**.
- **Proxy upgrade after install** (ETH): display stays the same but behavior changes. Expiry + "upgradeable" badge; no full fix offline.
- **Selector collisions:** 4-byte collisions are cheap to mine; harmless only if binding includes the address **[K/I]**.
- **Address poisoning / lookalike names:** `addressName` from a host-supplied ENS/address book is unauthenticated; only names from signed bundles or the user's on-device address book may be shown as names, others as full hex with checksum, never truncated to first/last 4 **[I]**.
- **Token metadata spoofing:** decimals/ticker must come from signed token lists (Trezor signs tokens separately) or verified Sui `CoinMetadata` objects **[V Trezor / I Sui]**.
- **Stale/rollback:** attacker replays an older signed bundle that contains a since-revoked entry → monotonic bundle version stored in pddb + expiry **[I]**.
- **Composition:** multicall, Universal Router, Safe `execTransaction`, Sui PTBs with many commands: display must cover *every* command; if any one is unknown, the whole tx is "partially blind" **[I]**.
- **Parser bugs** on device are now attack surface (ABI decoding of attacker-controlled calldata; Trezor's README documents the static/dynamic head rules carefully) **[V/I]**.

---

## 4. Sizes (measured 2026-11-30)

### ERC-7730 registry [V]
- 823 descriptors (excluding tests/sigs): median **498 B**, p90 **6.6 KB**, max 230 KB (LI.FI Diamond), total **2.4 MB** pretty-printed JSON.
- Specific (pretty / minified bytes): Permit2 calldata 1,994; Permit2 EIP-712 3,006; Uniswap V3 SwapRouter 10,838; V2 Router02 18,678; Aave v3 Pool 11,752 / 7,986; Lido stETH 2,220 / 1,500; wstETH 6,561 / 4,256; 1inch v6 3,604 + common 24,166 / 13,991; Seaport 1.6 19,594 / 14,096; Circle TokenMessengerV2 4,373; USDC TransferWithAuthorization (712) 1,997; generic ERC-20 1,211 / 776.
- Compiled binary (Trezor-style protobuf) would be ~3–5x smaller than minified JSON **[I]**.

### Ethereum ABIs (Sourcify, minified JSON) [V]
| Contract | ABI bytes | fns (mutating) | proxy |
|---|---|---|---|
| Permit2 | 11,265 | 15 (12) | no |
| USDC impl | 16,094 | 55 (31) | yes (proxy ABI 1,336) |
| Uniswap Universal Router | 5,116 | 8 (4) | no |
| Uniswap V3 Router02 | 12,833 | 39 (33) | no |
| Aave v3 Pool impl | 26,258 | 69 (34) | yes |
| Lido stETH impl | 22,692 | 86 (32) | yes |
| wstETH | 5,298 | 21 (8) | no |
| 1inch v6 | 24,204 | 50 (33) | no |
| Seaport 1.6 | 37,338 | 18 (12) | no |

Keeping only mutating functions, types only, binary: ~1–4 KB per contract **[I]**.

### Sui packages (mainnet GraphQL) [V]
| Package (latest) | ver | package object BCS | PTB-callable fns (≥) | signature text (≥) |
|---|---|---|---|---|
| 0x1 stdlib | 26 | 25.7 KB | – | – |
| 0x2 framework | 62 | 113 KB | 482 | 75 KB |
| 0x3 system | 34 | 54 KB | – | – |
| DeepBook v3 | 9 | 77 KB | 208 | 31 KB |
| Cetus CLMM | 16 | 70 KB | 222 | 42 KB |
| Scallop | 21 | 81 KB | 256 | 56 KB |
| Suilend | 26 | 66 KB | 172 | 32 KB |
| NAVI | 27 | 102 KB | 326 | 79 KB |

(≥ = paging truncated at 50 modules / 50 fns per module, so lower bounds. Signature text uses full 64-hex addresses; with an address table it shrinks ~5x **[I]**.) Aftermath not measured (package ID not confirmed).

**Feasibility [I]:** even 50 full ETH descriptors + 20 full Sui packages' bytecode is < 3 MB — fits pddb comfortably; per-request working set (one function record) is a few hundred bytes. RAM is not the constraint; display design and trust are.

Side finding **[V]:** public Sui fullnodes now reject JSON-RPC ("JSON-RPC on public fullnodes has been deprecated. Please migrate to gRPC or GraphQL"); vault's `src/crypto/sui/rpc.rs` already uses GraphQL, good.

---

## 5. Recommended design

### Principles [I]
- Device decodes from the **actual signed bytes**; host-supplied metadata only tells the device *how to format*, and is accepted only if signed by a pinned key and bound to `(chain, address/package_id, selector/function)` that the device extracts itself.
- Value-moving fields are non-hideable: recipient, spender, amount/unlimited, value, gas/fee, coin types.
- Anything not fully covered → explicit blind-sign screen with a digest (ERC-8213 style) and a setting that defaults blind-signing **off** (Ledger requires an explicit setting too **[V]**).

### On-device data format ("clear-signing pack")
```
Pack {
  magic "VCSP", format_ver u8, kind {EVM, SUI}, seq u64 (monotonic), expires_unix u64,
  entries: [Entry], 
  sig: ed25519 (or 2-of-3) by pinned vault keys over Blake2b/SHA-256(header || Merkle root of entries)
}
Entry::Evm  { chain_id, address[20], selector[4], intent, params: [AbiType tree],
              fields: [{path, label, format, params}], flags: {upgradeable, proxy_impl?[20]},
              provenance: {descriptor_hash[32], attesters: [addr]} }
Entry::Sui  { package_id[32], module, function, type_params, params: [MoveType],
              labels: [Option<str>], intent?, formats?, original_id[32], version u64 }
Entry::Token { chain/coin_type, ticker, decimals }   // separate, like Trezor
Entry::Name  { chain, address, name }               // trusted names
```
- Postcard/BCS rather than protobuf (we already have BCS via Sui SDK; serde + postcard is `no_std`-friendly) **[I]**.
- Per-entry Merkle proofs (Trezor approach) let the host send only the entries a user installs while the device verifies against one signed root **[V Trezor / I us]**. Store installed entries in pddb keyed by binding tuple; store `max_seq` to block rollback.

### Pipeline (off-device, reproducible) [I]
1. Pull ERC-7730 registry @ commit + ERC-8176 sigs; accept descriptors with ≥1 trusted attestation (or our review).
2. Cross-check against Sourcify ABI (`clearsig generate`), record proxy status.
3. For Sui: pull package via GraphQL/gRPC per version ID, extract function tables from bytecode (use `move-binary-format` deserializer), add hand-written labels/intents for top functions (swap, deposit, borrow, repay, withdraw, stake).
4. Compile to Pack, sign with offline/threshold key, publish (static files + Merkle index). Reproducible so anyone can rebuild and compare root.

### Extension / companion UX [I]
- "Contract packs" page: search by protocol, shows chains, addresses, Sui package versions, attesters, size; user ticks entries; companion sends `InstallPack{root header+sig, entries+proofs}` over the USB bridge; device shows a confirmation ("Install 7 contract descriptions from Vault pack #42, expires 2027-03-01? Signed by: vault-2026") and stores them.
- On a sign request the companion can *also* opportunistically attach the matching entry (auto-install-on-demand, still verified), Trezor-style. The device never needs the network.
- Companion shows simulation (balance deltas) as an *additional* host-side signal, labelled as unverified.

### Device display [I]
- Header: `Ethereum · Arbitrum` / `Sui mainnet`, contract name from signed entry, badges `[upgradeable]`, `[verified pack 42]`.
- Body: intent line + label: value pairs, paginated (we already have paginated signing reviews, commit c735bf8).
- Sui PTB: one page per command; generic renderer for any MoveCall even without a pack: `package (named if known) · module::function<T…>`, args as resolved inputs (pure values decoded by declared param type if a pack/sig record is present, else raw), coin inputs verified via `bcsObjects` digest. Final page: total SUI/coins leaving (from verified coin objects + `SplitCoins`/`TransferObjects` analysis), gas budget.
- Unknown → full-screen warning "BLIND SIGN: device cannot decode this call", show `to`, value, selector, calldata digest; require a distinct confirmation gesture; refuse if blind-sign setting off.

### What can be checked without network [V/I]
| Check | Offline? |
|---|---|
| chain id, `to`, selector, value, fees, all decoded args | yes (from tx) |
| pack signature, expiry (vs device RTC), rollback | yes |
| ERC-8176 attestation signature + hash | yes (revocation: no) |
| Sui type arguments, MoveCall target | yes |
| Sui owned/immutable input objects (coin type, balance) | yes, given BCS from host (digest-bound) |
| Sui package bytecode = package ID | yes, with light-client proof + pinned committee (v3) |
| ETH proxy implementation currently live | **no** (needs trusted state) |
| ETH token ticker/decimals for arbitrary tokens | only from signed token list |
| ENS / address names | only from signed list or user address book |

### Phased plan
- **v1 (no downloads, ~weeks):** built-in formats: ERC-20 transfer/approve (unlimited flag), `permit`/EIP-2612, Permit2 (calldata + EIP-712), WETH deposit/withdraw, USDC TransferWithAuthorization; Sui: 0x2 `coin`/`pay`/`transfer`, 0x3 staking, generic MoveCall renderer (package/module/fn/type args), coin-object verification via `bcsObjects`; signed built-in token list for top N tokens; blind-sign setting default off + ERC-8213-style digest screen.
- **v2 (downloadable packs):** pack format + verification + pddb storage + install UI over USB bridge; pipeline from ERC-7730 registry (start with attested descriptors: Uniswap V2/V3 routers, Aave v3, Lido, 1inch, Seaport, Circle CCTP) and hand-written Sui records (DeepBook v3, Cetus CLMM, Scallop, Suilend, NAVI — every version ID); extension pack picker.
- **v3:** device-side ERC-8176 attestation verification with user-pinned attesters ("Reviewed by Cyfrin"); Sui checkpoint light client to verify packages directly → "verified signatures" for *any* package the user installs, labels optional; revocation list in packs.
- **Later / maybe never:** ETH proxy state proofs; Universal Router command decoding (custom decoder, not ERC-7730).

---

## Sources
- ERC-7730: https://eips.ethereum.org/EIPS/eip-7730 ; registry https://github.com/ethereum/clear-signing-erc7730-registry (cloned, measured) ; https://clearsigning.org
- ERC-8176: https://eips.ethereum.org/EIPS/eip-8176 ; ERC-8213: https://ethereum-magicians.org/t/erc-8213-wallet-signature-and-calldata-digest-display/24295
- Stewardship transfer: https://www.ledger.com/blog-ledger-clear-signing-ethereum-foundation ; https://www.theblock.co/post/401001/ethereum-foundation-rolls-out-support-for-clear-signing-crypto-security-solution
- Sourcify: https://docs.sourcify.dev/blog/clear-signing-launch/ ; https://github.com/sourcifyeth/clear-signing ; clearsig https://pypi.org/project/clearsig/ ; Rust crate https://github.com/llbartekll/clear-signing
- Ledger: https://developers.ledger.com/docs/clear-signing/for-wallets ; https://www.ledger.com/blog-sc-proxy-support-at-ledger ; Sui app https://github.com/obsidiansystems/ledger-app-sui (source read) ; https://cdn.jsdelivr.net/npm/@mysten/ledgerjs-hw-app-sui@0.8.3/dist/Sui.d.mts
- Trezor: https://trezor.io/guides/sending-receiving-staking-funds/interacting-with-smart-contracts/clear-signing-on-trezor ; https://docs.trezor.io/trezor-firmware/common/external-definitions.html ; trezor-firmware `common/protob/messages-definitions.proto`, `core/src/apps/ethereum/{README.md,clear_signing_definitions.py}` (source read)
- GridPlus: https://gridplus.github.io/gridplus-sdk/tutorials/calldataDecoding ; Keystone: https://guide.keyst.one/docs/abi
- Suiball: https://blog.sui.io/citadel-suiball-native-hardware-wallet/
- Sui SDK (local): sui-rust-sdk `crates/sui-sdk-types/src/{hash.rs,object.rs,transaction/mod.rs,effects/v2.rs,checkpoint.rs}`, `crates/sui-crypto/src/bls12381.rs`
- Measurements: Sourcify v2 API; Sui mainnet GraphQL `https://graphql.mainnet.sui.io/graphql` (2026-11-30).
