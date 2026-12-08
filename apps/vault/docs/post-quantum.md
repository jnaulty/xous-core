# Post-quantum readiness

Every signature the wallet makes today is elliptic-curve: Ed25519 (Sui),
secp256k1 ECDSA (Ethereum, Bitcoin) and Schnorr (Taproot). A large enough
quantum computer could recover a private key from its public key. The wallet
can only use a post-quantum scheme once a chain accepts it, so this page tracks
what the chains are adopting and what the wallet does meanwhile.

Status as researched on 2026-12-07.

## 1. What the chains are doing

| Chain | Plan | Status |
|---|---|---|
| Sui | Native **ML-DSA-65** accounts, same mnemonic, path `m/94'/784'/0'/0'/0'`; existing addresses move to the new key with address aliases. Also SLH-DSA vaults in Move, and zkPQ-EdDSA (prove knowledge of the seed, ePrint 2025/1368) as a last-resort recovery. | Under audit; testnet end of 2026, mainnet Q1 2027 "worst case". [Sui blog](https://www.sui.io/blog/suis-post-quantum-signature-schemes) |
| Ethereum | Per-account verifiers via Frame Transactions (EIP-8141, scheduled for Hegotá); ML-DSA and Falcon verification precompiles (EIP-8051, EIP-8052, drafts); hash-based validator signatures (lean roadmap). Emergency plan: recover with a STARK proof of the seed. | Goal "before end of 2027", no fork date. [pq.ethereum.org](https://pq.ethereum.org/) |
| Solana | Register a post-quantum recovery key (Falcon-512, ML-DSA-44 or SLH-DSA-128s) against each Ed25519 key. Winternitz vaults exist but are opt-in, single-use, and had a forgery flaw. | Mainnet target Q1 2027. [Solana](https://solana.com/news/solana-is-going-post-quantum) |
| Bitcoin | BIP-360 P2MR (Taproot without the key path); BIP-361 would freeze coins that don't migrate. The signature scheme itself is undecided. | Drafts, no date. |

Common thread: every recovery path assumes the owner can prove knowledge of
the **BIP39 seed**. Keeping everything derived from the mnemonic is the most
important property the wallet already has.

## 2. What the wallet does now

- **`m/94'` is reserved.** `ExtendedKey::derive_child` refuses purpose 94 at
  the master level for every curve, so no classical address is ever shown or
  signed for under the path Sui wallets read as ML-DSA-65 (§5). Sui derives
  ML-DSA keys from their own SLIP-0010 master key, so an elliptic-curve key
  there could not leak them; the reservation is about the path meaning one
  thing.
- **xpub export warns about quantum exposure.** An account xpub reveals every
  public key of the account; both export screens (device menu and bridge
  `get_xpub`) say so.
- **Single-use Bitcoin receive addresses.** P2WPKH hides the public key until
  the first spend; reuse exposes it for every later payment. The extension
  shows only unused addresses (gap-limit scan). The device cannot see the
  chain, so: its Receive screen says to use each address once, and when you
  confirm an address the extension asked you to verify, the device moves its
  own Receive index forward to it (forward only, at most 20 ahead).

Public-key exposure today:

| Address type | Public key visible |
|---|---|
| Sui (Ed25519) | after the first transaction from the address |
| Ethereum | after the first transaction from the account |
| Bitcoin P2WPKH | after the first spend from that address |
| Hashi deposit (Taproot, NUMS internal key) | only when a script path is spent |
| Exported xpub | every key of the account, to whoever holds it |

## 3. Next

1. ~~Measure ML-DSA-65 on RV32IMAC.~~ Done 2026-12-07 (see §4).
2. ~~Sui ML-DSA-65 accounts.~~ Done 2026-12-08 (§6). Still open: Sui address
   aliases (pointing the existing Ed25519 address at the ML-DSA key), device
   Send screens for the ML-DSA account, and a timing check on hardware.
3. Q1 2027, if Solana support is still planned: register Solana recovery keys.
4. Ethereum and Bitcoin once their formats are decided.

Candidate crate: `fips204` (pure Rust, no_std, no heap, constant-time
checked; no third-party audit found).

## 4. Measured: ML-DSA-65 on RV32IMAC

`fips204` 0.5.0 (ML-DSA-65 only), built for `riscv32imac-unknown-none-elf`
with opt-level "s" and fat LTO, instructions counted under Unicorn. Time
assumes 100 MHz at 2–4 cycles per instruction.

| Operation | Instructions | Time (CPI 2–4) | Peak stack |
|---|---|---|---|
| Keygen from seed | 6.5 M | 0.13–0.26 s | 140 KiB |
| Sign, median of 40 | 14.6 M | 0.29–0.58 s | 145 KiB |
| Sign, mean of 40 | 17.2 M | 0.34–0.69 s | 145 KiB |
| Sign, worst seen (18 attempts) | 45.5 M | 0.91–1.8 s | 145 KiB |
| Verify | 4.75 M | 0.10–0.19 s | 110 KiB |
| For comparison: secp256k1 key + ECDSA sign | 6.5 M | 0.13–0.26 s | 11 KiB |

- Signing is 4.3 M of setup plus 2.3 M per rejection-loop attempt; the number
  of attempts is random (about 5 on average, no fixed maximum). Expect an
  occasional signature over 1 s. All of it is small next to the 9–18 s unlock.
- `fips204` keeps everything on the stack: the signing thread needs at least
  160 KiB of stack (256 KiB to be safe). No heap.
- Code size: about 26 KiB including SHA-3.

## 5. Sui ML-DSA-65: the format (checked 2026-12-07)

Sources: `MystenLabs/sui` `crates/sui-keys/src/key_derive.rs` and
`crates/sui-protocol-config`; `MystenLabs/fastcrypto` `fastcrypto-pq/src/slip10.rs`;
`MystenLabs/sui-rust-sdk` `sui-crypto` 0.5.0 (2026-12-01, feature `mldsa65`);
`MystenLabs/ts-sdks` `packages/sui/src/keypairs/mldsa65`.

| Item | Value |
|---|---|
| Scheme flag | `0x07` (`SignatureScheme::MlDsa65`) |
| Path | `m/94'/784'/{account}'/0'/{index}'`, all hardened; default `m/94'/784'/0'/0'/0'` |
| Derivation | SLIP-0010 hardened, master HMAC-SHA512 key `"ML-DSA-65 seed"` (proposed in satoshilabs/slips#1968), from the BIP39 seed; the 32-byte node secret is the FIPS 204 keygen seed ξ |
| Private key | the 32-byte seed; `suiprivkey` Bech32 of `0x07 ‖ seed` |
| Public key | 1,952 bytes |
| Address | as for the other schemes: Blake2b-256(`0x07 ‖ public key`) |
| What is signed | pure ML-DSA-65, **empty context**, over the 32-byte Blake2b-256 digest of the intent message (the same digest Ed25519 signs) |
| Randomness | hedged: 32 fresh random bytes per signature (needs the TRNG); signatures differ every time |
| Serialized signature | `0x07 ‖ signature (3,309) ‖ public key (1,952)` = 5,262 bytes |
| Multisig | allowed as a member in the new multisig format; rejected in legacy multisig from protocol 145 |

Network status (protocol config, GraphQL `protocolConfigs`):

| Network | Protocol version | `mldsa65_auth` |
|---|---|---|
| devnet | 146 | on |
| testnet | 144 | **on** |
| mainnet | 144 | off; protocol 145 turns it on for every network |

Test vectors (TS SDK, cross-checked there against the Sui keytool and the
Rust signer): `mldsa65-keypair.test.ts` has three mnemonic → seed →
`suiprivkey` → address cases at the default path, and one signature pinned
with zero signing randomness (`sha256(signature) = f9f8849d…5efb`).

Device notes:
- The Blake2b intent digest the device already computes for Ed25519 is the
  message; nothing about transaction review changes.
- The 5,262-byte signature is larger than the bridge's Ed25519 reply; check
  the bridge reply limit.
- Stack: about 145 KiB for signing with `fips204` (§4).
- The existing Ed25519 address stays the account's identity; Sui's address
  aliases point it at the ML-DSA key (to be checked when implementing).

## 6. Implemented: Sui ML-DSA-65 accounts (2026-12-08)

- `src/crypto/sui/mldsa.rs`: SLIP-0010 derivation, keygen, address, intent
  digests, hedged signing (TRNG via OsRng) with a self-verify before the
  signature leaves the device. `fips204` 0.5 (pure Rust); vendored in
  `imports/fips204` with one type annotation so it builds for Xous.
- Signing runs on its own thread: 256 KiB stack on the device, 4 MiB on host
  builds (the hosted emulator overflowed 256 KiB while signing on x86-64).
- Receive shows "Sui (post-quantum)"; the address is cached at unlock like the
  others (address-cache key `sui-mldsa65`).
- Bridge: chain `sui-mldsa65` for get_accounts / show_address / sign_message;
  `sign_transaction` stays chain `sui` and the sender picks the key. The
  signed result is about 7.2 KB of JSON, inside the 7,609-byte message limit.
- Tests (`crypto-tests/tests/sui_mldsa.rs`): Mysten's mnemonic → seed →
  address vectors, verification of a signature made by Sui's signer, and a
  byte-for-byte match with Sui's zero-randomness signature.
- Live: hosted emulator + bridge + devnet. Transaction
  `HUjq2gwu3XzE48BaC9CnS7zWQEaUXdoidC5kXHWWEwMd` (devnet) from
  `0xa3d6…b108` executed successfully with a 5,262-byte flag-0x07 signature;
  the address matches `MLDSA65Keypair.deriveKeypair` in Mysten's TS SDK.
  Testnet's faucet no longer serves scripts; devnet's does.
- The vault grew by about 73 KiB (3,234 → 3,307 KiB code + data).
