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
2. ~~Sui ML-DSA-65 accounts.~~ Done 2026-12-08 (§6). ~~Address aliases.~~
   Done 2026-12-08 (§7). Still open: device Send screens for the ML-DSA
   account, and a timing check on hardware.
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
- `fips204` keeps everything on the stack. No heap.
- **Corrected 2026-12-27:** the stack column is for `fips204` alone. In the
  vault, built at opt-level "z", signing needs 258 KiB and overflowed the 256 KiB
  stack it had (reproduced in Renode). The device stack is now 512 KiB.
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
- Signing runs on its own thread: 512 KiB stack on the device, 4 MiB on host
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

## 7. Upgrading an existing Sui account: address aliases (2026-12-08)

Sui's `0x2::address_alias` (enabled on mainnet, testnet and devnet) lets
another address sign for an account. Validators look up the sender's
`AddressAliases` object (derived from `0xa` and `AliasKey(sender)`); the
transaction is an ordinary one from the old address, signed by any alias.
So the account keeps its address, coins and objects, and the ML-DSA key
signs for it.

Three steps, each one device approval (extension: "Upgrade your Sui account"
on the post-quantum card):

| Step | Call | Signed with | Device review |
|---|---|---|---|
| 1 | `address_alias::enable(0xa)` | Ed25519 | "Enable address aliases": nothing changes yet |
| 2 | `address_alias::add(aliases, PQ)` | Ed25519 | "ADD ACCOUNT SIGNER … = your POST-QUANTUM key" |
| 3 (optional) | `address_alias::remove(aliases, X)` | ML-DSA as X | badge "Retires this account's own key", typed "yes" |

Step 3 is what protects against a quantum attacker (the Ed25519 public key
is already public once the account has sent anything). It is signed by the
new key, so it can only succeed once the alias works.

Device:
- The four `address_alias` entry functions are decoded only when their
  object is the sender's own `AddressAliases` (ID recomputed on the device);
  an alias to an address that is not this device's ML-DSA or Sui address
  gets the top-severity badge "GIVES CONTROL OF THIS ACCOUNT TO AN ADDRESS
  NOT ON THIS DEVICE", and removing the account's own key a typed "yes".
- Bridge `sign_transaction {chain:"sui", signer:"mldsa65"}`: the sender must
  be the wallet's Ed25519 address; the ML-DSA key signs; the reply carries
  `address` (the account) and `signer` (the ML-DSA address).

Extension:
- After step 2 (read from chain), the account's transactions and personal
  messages go to the ML-DSA key; results are verified against it.
- Sites cannot send `0x2::address_alias` calls (refused before the device;
  the Sui SDK also restricts them by default). Only the upgrade flow builds
  them.
- GraphQL lags the chain by a few seconds: after each step the extension
  polls until the step shows.

Live on devnet (hosted emulator, test wallet `0xc88e…026e`, ML-DSA
`0xa3d6…b108`): enable `5qE22Cc2hxmFz8PZG4YoxhqUMgoRt3mQKwfkwhkfLEb4`, add
`CV16r4QjPPso6WHDEurhdvFN6k6aCDGpuB7yW1Pbhshi`, send as X with ML-DSA
`9HJseFM3RwkrmgQsuu1yQYYH9L6G6peAVLSkZ8G2VV9D`, retire
`EjWRdvfHM1B48S8okxyCEmW8HHzawEyYemmdfueEgAB7`, send after retiring
`A2XTdUyfs8xBJGvG4TjkpwUKBGPhMVACXTbKU2adzTMS`; an Ed25519-signed transfer
from X is then refused ("Required Signature from 0xa3d6… is absent").

Not covered: other wallets reading an aliased account. A wallet that does
not know about aliases will sign with the old key, which fails after step 3.

### Adversarial review (2026-12-08), fixed

- **Critical, device:** a host could change an alias list or address after
  the device decoded it: `0x1::vector::push_back(&mut list, ATTACKER)` then
  `replace_all(aliases, list)` showed only the user's keys, with no badge.
  Now any plain value an undecoded call receives and a later command uses is
  marked unknown (affects every review, e.g. recipients and amounts too); an
  alias call next to any other command gets "ACCOUNT SIGNER CHANGE MIXED WITH
  OTHER COMMANDS"; account handovers need the typed word "control".
- Only the signing account's own post-quantum key (or the sender) counts as
  "yours" in an alias; other wallets on the device are flagged. Deleting a
  wallet purges its cached addresses, keys, xpubs and receive indexes.
- Extension: alias state is per network and names the ML-DSA address; it is
  read from the fullnode (type-checked BCS), not GraphQL; it survives
  refreshes and service-worker restarts; unknown extra signers stop the
  upgrade; personal messages use the ML-DSA key only after the old key is
  retired; the ML-DSA account is no longer handed to sites; alias calls are
  checked again on the built bytes.
- Done (2026-12-08): "Verify on Precursor" for the ML-DSA address. The
  extension's post-quantum card has the button, and step 2 of the upgrade
  ("add") asks for it until the address has been verified. It sends
  `show_address {chain:"sui-mldsa65", address}`; the device finds the
  address among its cached ones and shows it with its path
  (`m/94'/784'/a'/0'/0'`) and the key's size and first 8 bytes (the full
  1,952-byte key does not fit on the screen). The reply must carry the
  public key the extension cached for that address, or the result is a
  mismatch. Popup only: sites still never see the ML-DSA account.
- BTC receive-index sync: a verified `show_address` used to move the
  device's Receive index up to 20 past its current value, so repeated
  approvals could walk it forward 20 at a time, leaving a run of unused
  addresses a gap-limit-20 recovery would stop at. The step is now measured
  from the index the user reached with Receive's own "Next address" (stored
  next to the receive index; syncs never move it), and must stay below
  20 past it (`xpub::receive_index_sync`, tested in `btc_xpub.rs`). Wallets
  from before this start that base at their current index. Since 2026-12-24
  "Next address" raises that base by one per press instead of setting it to
  the index on screen, which the computer may have moved
  (`xpub::receive_index_next`), and Receive warns from index 20 on.
- ML-DSA seed copies: every copy of the seed (and the signing randomness) is
  now a heap `Box<Zeroizing<..>>`, so moving it into the signing thread moves
  only a pointer; `derive_seed` writes each SLIP-0010 node in place instead
  of returning or assigning it by value; the expanded private key is dropped
  (fips204 0.5's `PrivateKey` is `ZeroizeOnDrop`) right after signing. Not
  wiped: the HMAC/SHA-512 states inside `derive_seed` (`hmac`/`sha2` have no
  zeroize), any copy the compiler leaves when fips204 returns the key pair by
  value, and the signing thread's stack beyond what fips204 itself scrubs.
- Still open: re-measure the ML-DSA stack peak on hardware (hardware-test-plan step 13).
