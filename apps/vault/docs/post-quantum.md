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
  the master level for every curve. Sui's ML-DSA keys live under
  `m/94'/784'`; if an elliptic-curve key were ever derived and published
  there, a quantum attacker who recovered it would also hold the seed material
  of the post-quantum key at the same path. The post-quantum derivation will
  get its own entry point.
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
2. When Sui's testnet ships the ML-DSA account format: Sui ML-DSA accounts
   (derivation, signing, review screen, bridge, alias rotation).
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
