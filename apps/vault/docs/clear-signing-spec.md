# Clear signing for `vault`: implementation specification

Date: 2026-11-30 · Branch: `jnaulty/vault-with-crypto` · Status: draft for implementation.
Builds on [`clear-signing-research.md`](clear-signing-research.md) (prior art, trust analysis, size measurements). That document explains *why*; this one says *what to build*.

Legend: **[V]** verified today (source read, GraphQL/API queried, or computed) · **[K]** prior knowledge, not re-verified · **[U]** unverified / uncertain, must be checked before shipping · **DECISION** = open choice for the maintainer (collected in §9).

---

## 0. Summary

| Phase | Ships | Trust root | New bridge methods |
|---|---|---|---|
| **1. Built-in decoders** | ETH tx + EIP-712 decoders for ERC-20, EIP-2612, Permit2, WETH, USDC; Sui PTB analyzer with framework decoders, generic MoveCall view, coin-object verification; blind-sign policy | Firmware image only | `sign_transaction` (eth, sui), `blob_put` (protocol **v2**) |
| **2. Signed display packs** | Per-function records for ETH contracts (Uniswap, Aave v3, Lido, 1inch, Seaport) and Sui packages (DeepBook v3, Cetus, Scallop, Suilend, NAVI, Aftermath, Hashi, Fluid), downloaded by the companion, installed over USB; Universal Router decoder | Firmware-pinned pack keys (+ optional user-added signers) | `pack_install`, `pack_list`, `pack_remove`, `signer_add` |
| **3. Independent verification** | ERC-8176 attestations with user-chosen reviewers; Sui checkpoint-verified package bytecode | User-pinned attesters; pinned Sui committee | `attest_install`, `sui_package_prove` |

Design rules that apply to every phase:

1. **Decode the bytes that get signed.** The device parses the exact signing payload (RLP / BCS / EIP-712 JSON whose hash it computes). Host-supplied metadata only says *how to format* and is accepted only if bound to identifiers the device extracted itself.
2. **Round-trip canonical check.** After decoding a tx, re-encode it; if the bytes differ, reject (`non_canonical`). Kills parser-differential attacks.
3. **Value-moving fields are never hideable**: recipient, spender, operator, amount (or UNLIMITED), native value, fee cap, coin types, objects passed by value. Any decoded argument a record does not label is still shown under "Other arguments".
4. **No truncation** of addresses, coin types or digests on review screens. Names are shown *in addition to* hex, never instead.
5. **Coverage is explicit.** Every review ends with one of: `Fully decoded`, `Generic view` (Sui only), `BLIND`. Blind requires the setting (§1.6).

---

## 1. Phase 1: built-in decoders (no downloads)

### 1.1 Module layout

| Path | Contents |
|---|---|
| `src/crypto/clear/mod.rs` | `Review`, `Field`, `Badge`, `Coverage`; `render(&Review) -> String` (feeds `display::paginate`) |
| `src/crypto/clear/abi.rs` | Minimal Solidity ABI decoder (static/dynamic heads, bounds checked, depth ≤ 4, no allocation beyond input size) |
| `src/crypto/clear/eth_calls.rs` | Built-in selector table + decoders (§1.3) |
| `src/crypto/clear/eth_712.rs` | Built-in EIP-712 recognisers keyed by type hash (§1.4); replaces name-based `TypedData::warnings()` |
| `src/crypto/clear/tokens.rs` | Built-in token table (ETH `(chain_id, address)` and Sui coin types → symbol, decimals) |
| `src/crypto/clear/chains.rs` | Known EVM chain ids → name, native symbol |
| `src/crypto/clear/sui_ptb.rs` | PTB analyzer: inputs, coin flow, per-command rendering (§1.5) |
| `src/crypto/clear/sui_framework.rs` | Decoders for 0x1/0x2/0x3 calls |
| `src/crypto/clear/sui_objects.rs` | Verify host-supplied object BCS against tx `ObjectReference` digests |
| `src/crypto/clear/policy.rs` | Blind-sign setting, coverage → confirmation level |
| `src/crypto/clear/digest.rs` | Blind-sign digests (§1.6) |
| `src/crypto/eth/rlp.rs` | **Add** strict RLP decoder (canonical lengths, no leading zeros) |
| `src/crypto/eth/tx.rs` | **Add** `access_list` field + `Eip1559Tx::decode_unsigned(&[u8])` |
| `src/crypto/bridge.rs` | Protocol v2: `blob_put`, `sign_transaction` (§1.7) |
| `src/actions.rs` | `bridge_outcome`: build `Review`, `show_paged`, confirmation per §1.6; Sui/ETH signing branches |

Everything under `clear/` is pure (no Xous deps) so `crypto-tests` can `#[path]`-include it like the existing modules.

### 1.2 Core types (sketch)

```rust
pub enum Coverage { Full, Generic, Blind }

pub enum Badge {                      // rendered as "WARNING: TEXT" lines at the top of page 1
    UnlimitedApproval, RecipientNotSelf, UnknownContract, UnknownToken,
    Upgradeable, LongLived { days: u32 }, SponsoredGas, UnknownChain(u64),
    ValueToContract, ZeroAddress, SelfIsContract /* `to` == token itself */,
    ExpiredDeadline, NonCanonical, PartialDecode,
    // Added since; `clear/mod.rs` has the full list. From the 2026-12-24 review:
    UnknownSpender, NoMinimumOut, UnidentifiedObject,
}

pub struct Field { pub label: String, pub value: String, pub must_show: bool }

pub struct Review {
    pub title: String,                // e.g. "Approve token"
    pub chain: String,                // "Ethereum · chain 1" / "Sui"
    pub badges: Vec<Badge>,
    pub sections: Vec<(String, Vec<Field>)>,   // one per call / PTB command
    pub fee: Vec<Field>,
    pub coverage: Coverage,
    pub digests: Vec<Field>,          // signing hash, blind digests
}
```

`render()` emits: badges → title/chain → sections → fee → coverage line → digests. `display::paginate` already guarantees fit (34 cols × 13 rows, title row carries `(i/n)`). **Every screen in this spec is laid out under that constraint; the first line of each block is the title row.**

Text from the host (signed messages, EIP-712 strings, the site name) is escaped, and every row of it starts with `| ` when it can fill a row of its own, so it cannot pass for a line of the device such as `WARNING:` or `-- end of message --` (`display::quote_rows`).

### 1.3 Ethereum transactions

**Input:** unsigned EIP-1559 tx `0x02 ‖ rlp([chain_id, nonce, max_prio, max_fee, gas, to, value, data, access_list])`. Type 0/1 → `unsupported_tx_type` (DECISION D7: add legacy EIP-155?). **Type 4 (EIP-7702) → always refuse** (`refused_7702`: delegating the EOA to code is account takeover). `to` empty (contract creation) → Blind.

Pre-decode checks (all → reject with error string, no signature): canonical round-trip; `max_prio ≤ max_fee`; `max_fee ≤ 500 gwei` (same cap as Send ETH); `gas × max_fee + value` fits u128; access list ≤ 16 entries (shown on its own page if non-empty).

**Built-in call decoders** (selectors computed from the deployed contracts' ABIs; see §6 for provenance):

| Call | Selector | Display | Badges |
|---|---|---|---|
| (empty data) | – | Send ETH: to, value | `ValueToContract` if `to` is a known contract |
| `transfer(address,uint256)` | `0xa9059cbb` | Send token: token, amount, to | `UnknownToken`, `RecipientNotSelf`†, `SelfIsContract`, `ZeroAddress` |
| `approve(address,uint256)` | `0x095ea7b3` | Approve: token, spender (+name if known), amount | `UnlimitedApproval` if amount ≥ 2^128 raw units (the amount is shown too unless it is 2^256-1); `UnknownSpender`‡; "Revoke" title if 0 |
| `transferFrom(address,address,uint256)` | `0x23b872dd` | Move token: from, to, amount | `RecipientNotSelf` |
| `increaseAllowance(address,uint256)` | `0x39509351` | as approve (additive) | as approve |
| `permit(address,address,uint256,uint256,uint8,bytes32,bytes32)` EIP-2612 | `0xd505accf` | Submit permit: owner, spender, value, deadline | as approve; `LongLived` if deadline > now+30 d |
| `permit(address,address,uint256,uint256,bytes)` (USDC, EIP-1271 sig) | `0x9fd5a6cf` | as above | as above |
| DAI-style `permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)` | `0x8fcbaf0c` | Submit permit: holder, spender, allowed=UNLIMITED/revoke, expiry | `UnlimitedApproval` if allowed; `UnknownSpender`‡ |
| WETH `deposit()` | `0xd0e30db0` | Wrap ETH: value | only on known WETH addresses, else generic |
| WETH `withdraw(uint256)` | `0x2e1a7d4d` | Unwrap WETH: amount | only on known WETH addresses |
| USDC `transferWithAuthorization` (v,r,s / bytes) | `0xe3ee160e` / `0xcf092995` | Authorised transfer: from, to, value, validAfter, validBefore | `LongLived` |
| USDC `receiveWithAuthorization` (v,r,s / bytes) | `0xef55bec6` / `0x88b7ab63` | as above | |
| Permit2 `approve(address,address,uint160,uint48)` | `0x87517c45` | Permit2 allowance: token, spender, amount, expiration | `UnlimitedApproval` if amount ≥ 2^128 raw units; `UnknownSpender`‡; `LongLived` |
| Permit2 `permit` single / batch | `0x2b67b570` / `0x2a2d80d1` | as EIP-712 PermitSingle/Batch (§1.4), owner shown | |
| Permit2 `transferFrom` single / batch | `0x36c78516` / `0x0d58b1db` | Move token via Permit2: from, to, amount, token | `RecipientNotSelf` |
| Permit2 `permitTransferFrom` single / batch, `permitWitnessTransferFrom` single / batch | `0x30f28b7a` / `0xedd9444b` / `0x137c29fe` / `0xfe8ec1a7` | token(s), amount(s), to, owner, nonce, deadline; witness shown raw | witness forms → Generic fields, still Full only if witness empty |
| Permit2 `lockdown((address,address)[])` / `invalidateNonces` | `0xcc53287f` / `0x65d9723c` | "Revoke Permit2 allowances": (token, spender) list / nonce bump | |
| anything else | – | **Blind** (§1.6) | `UnknownContract` |

† "Self" = any address of the wallet's accounts cached in `vault.prefs` (see §1.7 "account cache").

Built-in addresses (§6.1) that apply: Permit2 decoders only when `to` = Permit2; WETH only when `to` = WETH9 (chain 1) or a WETH in the built-in table; USDC-specific selectors only when `to` = a built-in USDC. Rules: selector match **and** calldata length/structure must decode exactly (no trailing bytes except ABI-allowed zero padding) else Blind. ERC-20 decoders apply to any `to`; token symbol/decimals only from the built-in table, otherwise `UnknownToken` and raw integer amount ("1500000 raw units, decimals unknown"). `value ≠ 0` on an ERC-20 call → `ValueToContract`.

‡ `UnknownSpender`: the spender is neither the user, nor Permit2, nor in the built-in contract table for that chain (`tokens::is_known_spender`). Raised for any amount except a revoke, and for the signatures of §1.4 as well. The table covers Ethereum and Base; on testnets only Permit2 is known, so other approvals there warn.

A plain ETH send to `0x0` raises `ZeroAddress`.

Example: unlimited ERC-20 approval to Permit2 (illustrative values).

```text
Approve token (1/2)
WARNING: UNLIMITED APPROVAL
Ethereum · chain 1
Token: USDC [built-in]
0xA0b86991c6218b36c1d19D4a2e9Eb0cE
3606eB48
Spender: Uniswap Permit2
0x000000000022D473030F116dDEE9F6B4
3aC78BA3
Amount: UNLIMITED
Value: 0 ETH
Max fee: 0.0012 ETH (20 gwei)
Fully decoded
```
```text
Approve token (2/2)
Nonce: 17  Gas limit: 60000
Prio fee: 1 gwei
Signing hash:
0x9b1c3e0f6a7d22c5e1f0b4a3d9e8c7b6
a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0
```

Example: ERC-20 transfer.

```text
Send token
Ethereum · chain 1
Token: USDC [built-in]
0xA0b86991c6218b36c1d19D4a2e9Eb0cE
3606eB48
Amount: 1,250.00 USDC
To:
0x8ba1f109551bD432803012645Ac136dd
d64DBA72
WARNING: Recipient is not your account
Max fee: 0.0009 ETH (15 gwei)
Fully decoded
```

### 1.4 Ethereum EIP-712 (`sign_typed_data`)

Today `TypedData::warnings()` matches on `primaryType` **name**, which a dapp chooses freely. Replace with recognition by **(domain shape, `encodeType(primaryType)` string)**:

| Recogniser | Match condition (all must hold) | Display |
|---|---|---|
| EIP-2612 Permit | `encodeType` == `Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)`; domain has `verifyingContract`, `chainId` | Token = verifyingContract (symbol via table); spender, value/UNLIMITED, deadline (UTC date) |
| Permit2 PermitSingle | domain `{name:"Permit2", chainId, verifyingContract:<Permit2>}` and type string per §6.3 | token, amount (UNLIMITED if ≥ 2^128 raw units), expiration, spender, sigDeadline. PermitTransferFrom shows "Up to" with the same limit. `UnknownSpender` as in §1.3 |
| Permit2 PermitBatch | same domain, batch type string | one block per token |
| Permit2 PermitTransferFrom / Batch | same domain | token, amount, spender, deadline, nonce |
| Permit2 PermitWitnessTransferFrom | primary type starts `PermitWitnessTransferFrom(` and contains `TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,` | as above + "Witness (protocol data):" generic dump; Coverage = Full only for witness types a pack knows (phase 2), else Generic |
| USDC TransferWithAuthorization / ReceiveWithAuthorization | type string per §6.3; domain verifyingContract = USDC on that chain | from, to, value, validAfter/validBefore |
| *anything else* | – | existing generic field listing (all fields, typed `yes`), Coverage = Generic |

Domain checks: `chainId` must be present for recognised types; mismatch between domain `chainId` and verifyingContract's built-in chain → refuse. Permit2 recognition requires `verifyingContract == 0x000000000022D473030F116dDEE9F6B43aC78BA3`; a "Permit2" name with another address → `UnknownContract` badge + Generic.

The generic listing's 24-field cap stays, but over-cap now means Coverage = Blind (not just a typed yes).

```text
Permit2 signature (1/2)
WARNING: UNLIMITED APPROVAL
WARNING: Valid for 30 days
Ethereum · chain 1
Lets spender move your token
without another signature.
Token: USDC [built-in]
0xA0b86991c6218b36c1d19D4a2e9Eb0cE
3606eB48
Amount: UNLIMITED
Expires: 2026-12-30 14:02 UTC
Spender:
0x3fC91A3afd70395Cd496C647d5a6CC9D
```
```text
Permit2 signature (2/2)
4B2b7FAD
Sig deadline: 2026-11-30 14:32
Nonce: 0
Verifying contract: Permit2
0x000000000022D473030F116dDEE9F6B4
3aC78BA3
Fully decoded
EIP-712 digest:
0x5c1e0d9a7b3f2e4c6d8a0b1c3e5f7a9b
2d4c6e8f0a1b3c5d7e9f1a2b4c6d8e0f
```

### 1.5 Sui transactions

**Input:** `TransactionData` BCS (what `Transaction` serialises to in sui-sdk-types 0.4) + optional `objects: [Object BCS]`. Only `TransactionKind::ProgrammableTransaction` is accepted; every other kind → refuse.

**Sui txs carry no chain id** unless `expiration = ValidDuring { chain, .. }` [V `sui-sdk-types-0.4.0/src/transaction/mod.rs:90`]. Show `Network: <mainnet|testnet|unknown>` by comparing `chain` against the pinned mainnet/testnet chain identifiers (genesis checkpoint digests) when present; otherwise "not bound in tx".

#### 1.5.1 Input classification

| `Input` | Device knows | Shown as |
|---|---|---|
| `Pure(bytes)` | bytes only; typed when consumed by a known function | decoded value, else `hex (n bytes)` |
| `ImmutableOrOwned(ref)` | id, version, digest; **type + contents if host sent matching object BCS** | `Coin<T> 12.5 SUI [verified]` or `Object 0x… [unverified]` |
| `Shared(id, ver, mutability)` | id, mutability only (no digest) | `Shared 0x… (mutable)`; named if in built-in table (e.g. `0x5` SuiSystemState, `0x6` Clock) |
| `Receiving(ref)` | as owned | `Receiving 0x…` |
| `FundsWithdrawal` | amount, `Balance<T>` type, source (`Sender`/`Sponsor`/`SenderAllowance{funder}`) [V `mod.rs:1090-1155`] | `Withdraw 5 USDC from address balance` — **always shown, counted as leaving** |

**Object verification** (`sui_objects.rs`): for each host object, `Object::digest()` (Blake2b-256 over `"Object::" ‖ BCS(object)`) must equal the `ObjectReference.digest` in the tx, and `object_id()`/`version()` must match; else reject the request (`object_mismatch`) — a wrong object from the host is an attack, not a degraded mode. Verified `Coin<T>` objects yield `(T, balance)`. Gas objects (`gas_payment.objects`) are verified the same way.

#### 1.5.2 Coin-flow analysis

Track each `Argument` (`GasCoin`, `Input(i)`, `Result(i)`, `NestedResult(i,j)`) symbolically:

| Command | Effect on model |
|---|---|
| `SplitCoins(c, [amts])` | results = coins of `type(c)` with amounts = decoded `u64` pure inputs |
| `MergeCoins(dst, srcs)` | srcs consumed into dst (no value leaves) |
| `TransferObjects(objs, addr)` | each obj → `addr`; if `addr ≠ sender`, counted as **leaving** with its known amount/type |
| `MakeMoveVector(T, elems)` | vector of elems |
| `MoveCall` framework (§1.5.3) | per decoder |
| `MoveCall` other | every by-value object/coin argument counted as **leaving to `<pkg>::module::function`**; `&mut` objects listed as "may be modified" |
| `Publish` / `Upgrade` | Blind (`UpgradeCap` use shown) |

Final summary page: per coin type, `Leaving: ≥ X` (exact when all inputs verified and every by-value coin has a known amount; otherwise "≥ X, up to entire coin 0x…"), plus `Gas budget`, `Gas owner` (`SponsoredGas` badge if ≠ sender).

Badges added by the 2026-12-24 review:

- `UnidentifiedObject`: an owned object, or a coin made from one, leaves the account and the host did not supply its contents. The review is then `Generic view`, never `Fully decoded`. The gas coin is not included (its amounts come from the split; all of it leaving raises `WholeGasCoin`).
- `ZeroAddress`: a transfer to `0x0`.
- `HighFee`: gas budget above 1 SUI, unless someone else pays the gas. Recorded mainnet budgets are at most 0.02 SUI.
- `PaysThirdParty`, next to `RecipientNotSelf`: a call decoded by a pack names a recipient that is not the user's.

An address of this device that is not the sender is shown as "you (another account)" followed by the full address.

**Why a generic MoveCall is not "blind" on Sui** [V Move object model / I policy]: a Move call can only touch the sender's assets that the PTB passes to it (owned objects by value or `&mut`, `FundsWithdrawal` inputs, the gas coin if passed). The analyzer enumerates all of them, so the user sees the full worst case even without semantics. That's why Sui has a `Generic` coverage level and ETH doesn't. Exception: `TransferObjects` / `MoveCall` taking `GasCoin` by value → the entire gas balance is at stake; flagged.

#### 1.5.3 Built-in framework decoders

Signatures verified against mainnet 0x2 v62 / 0x3 v34 via GraphQL today [V].

| Target | Display | Notes |
|---|---|---|
| `0x2::pay::split<T>(&mut Coin<T>, u64)` / `split_vec` | Split coin | |
| `0x2::pay::split_and_transfer<T>(&mut Coin<T>, u64, address)` | Send `amount T` to `address` | leaving if ≠ self |
| `0x2::pay::join<T>` / `join_vec<T>` | Merge coins | |
| `0x2::pay::join_vec_and_transfer<T>(vector<Coin<T>>, address)` | Send all of these coins | leaving |
| `0x2::pay::divide_and_keep<T>` | Split coin into n | |
| `0x2::coin::split<T>` / `join<T>` / `zero<T>` / `into_balance` / `from_balance` / `destroy_zero` | coin plumbing | |
| `0x2::coin::send_funds<T>(Coin<T>, address)` / `0x2::balance::send_funds<T>` | Send to address balance | leaving |
| `0x2::coin::redeem_funds<T>` / `balance::redeem_funds` | Redeem withdrawal | pairs with `FundsWithdrawal` input |
| `0x2::transfer::public_transfer<T>(T, address)` | Transfer object | leaving if ≠ self |
| `0x2::transfer::public_share_object` / `public_freeze_object` | Share / freeze object | badge: irreversible |
| `0x3::sui_system::request_add_stake(&mut SuiSystemState, Coin<SUI>, address)` | Stake SUI: amount, validator address | validator name only from built-in/pack table, never host |
| `0x3::sui_system::request_add_stake_mul_coin(.., vector<Coin<SUI>>, Option<u64>, address)` | Stake SUI (amount = option or sum) | |
| `0x3::sui_system::request_withdraw_stake(&mut SuiSystemState, StakedSui)` | Unstake: StakedSui object (principal if object verified) | |
| `0x3::sui_system::convert_to_fungible_staked_sui` / `redeem_fungible_staked_sui` | Convert / redeem staked SUI | |
| other 0x1/0x2/0x3 functions | Generic view with `[framework]` tag | e.g. validator-operator calls |

Framework package IDs `0x1`/`0x2`/`0x3` are system-upgradeable at a fixed ID; the device trusts its built-in signatures for them and they are re-verified in CI against mainnet on every release (`crypto-tests` live test, §8).

#### 1.5.4 Generic MoveCall view

`Contract call: <pkg name or full id>` · `module::function` · type args (full coin types; symbol added if in token table) · each argument as classified in §1.5.1 · pure args as hex (no guessed types in phase 1).

Example (Cetus swap called without a pack; object IDs illustrative):

```text
Sui transaction (1/5)
WARNING: UNKNOWN CONTRACT (generic view)
Network: mainnet (ValidDuring)
Sender: your account
4 commands
#1 SplitCoins(GasCoin)
   -> 10.000000000 SUI
#2 0x2::coin::zero<USDC>
   [framework]
#3 MoveCall, package:
0x664e941873ab88f2564ee7a4b1367d4b
ea554d0a6a6a7328142c02b5fc82fc78
pool_script_v2::swap_a2b
```
```text
Sui transaction (2/5)
Type args:
0x2::sui::SUI [built-in]
USDC [built-in] =
0xdba34672e30cb065b1f93e3ab5531876
8fd6fef66c15942c9f7cb846e2f900e7::
usdc::USDC
Args:
0 Shared, read-only
0xdaa46292632c3c4d8f31f23ea0f9b36a
28ff3677e9684980e4438403a67a3d8f
1 Shared, MUTABLE
0xb8d7d9e66a60c239e7a60110efcf8de6
```
```text
Sui transaction (3/5)
c705580ed924d0dde141f4a0e2c90105
2 Result #1: coin 10.000000000 SUI
3 Result #2: coin 0 USDC
4 pure (1 byte): 01
5 pure (8 bytes): 00ca9a3b00000000
6 pure (8 bytes): 1a3a7d0100000000
7 pure (16 bytes):
50a5b7fe1a0a27b1c4e2010000000000
8 Shared 0x6 Clock [framework]
#4 TransferObjects
[#3.0, #3.1] -> you
```
```text
Sui transaction (4/5)
Leaving your account:
10.000000000 SUI into
pool_script_v2::swap_a2b
(unknown package, see 1/5)
Returned to you: #3.0, #3.1
(amounts unknown until executed)
Gas budget: 0.050000000 SUI
Gas owner: you
Generic view: contract semantics
unknown. All coins and objects it
can touch are listed above.
```
```text
Sui transaction (5/5)
Tx digest:
9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrp
Zb9PusVFin
Type 'yes' to approve.
```

Stake example:

```text
Stake SUI
Network: not bound in tx
Sender: your account
#1 SplitCoins(GasCoin)
   -> 25.000000000 SUI
#2 0x3::sui_system::
   request_add_stake [framework]
Stake: 25.000000000 SUI
Validator:
0x8f1c2b3a4d5e6f708192a3b4c5d6e7f8
091a2b3c4d5e6f708192a3b4c5d6e7f8
Gas budget: 0.010000000 SUI
Fully decoded
```

### 1.6 Blind-sign policy

| Coverage | Setting **off** (default) | Setting **on** |
|---|---|---|
| Full | yes/no; typed `yes` if any warning badge (every badge except the informational `Fee` and `FeeVsValue`) | same |
| Generic (Sui) | typed `yes` | typed `yes` |
| Blind | **refuse** → host error `blind_sign_disabled`; device shows "Blind signing is off. Enable in Settings > Wallet > Blind signing." | blind screen below, then typed `blind` |

Policy history: from 2026-12-09 to 2026-12-24 `RecipientNotSelf` was informational, so that ordinary sends would not train users to type `yes` by habit. The 2026-12-24 adversarial review showed that draining sends (all but a little of the gas coin; objects the host left unverified) then carried no other badge and needed only yes/no, so it is a warning again. A size limit is not a fix, because a thief can take several smaller amounts. The candidate for easier routine sends is yes/no only for recipients the user has saved on the device (not built).

Bitcoin PSBTs are reviewed by `btc/psbt.rs`, outside this table: any warning there needs typed `yes`, and since 2026-12-26 that includes "Recipient is not your account" for every output that pays neither this wallet nor another wallet on the device. That includes a Hashi deposit address: it is derived from keys that arrive in a display pack, so it is labelled but not exempt.

Setting: pref key `crypto.blind_sign` in `vault.prefs` (values `off` / `on`). Enabling requires the vault password and a warning screen. DECISION D1: persistent (Ledger-style) vs auto-off after one use / 1 hour.

Blind screen (ETH):

```text
BLIND SIGNING (1/2)
WARNING: Device cannot decode this call.
WARNING: Approve only if you can verify
WARNING: the digest on a second screen.
Ethereum · chain 1
To (unknown contract):
0x111111125421cA6dc452d289314280a0
f8842A65
Value: 0 ETH
Function selector: 0x07ed2379
Calldata: 1,284 bytes
```
```text
BLIND SIGNING (2/2)
Calldata digest (ERC-8213):
0x812cee5d9cc7461c04bbcd7b70af9c28
b243ac5d74d3453b008b93b7dac69985
Signing hash:
0x4e0d7c1f9b2a3e5d6c8f0a1b2c3d4e5f
60718293a4b5c6d7e8f9011223344556
Max fee: 0.0021 ETH
Type 'blind' to approve.
```

Digest definitions: see §6.5 (ERC-8213). Sui blind (Publish/Upgrade/unsupported kinds) shows the Sui tx digest (Base58 Blake2b of `TransactionData`, what explorers show) plus the intent signing digest.

### 1.7 Bridge protocol v2 (phase 1 part)

`PROTOCOL_VERSION = 2`. Device accepts `"v":1` and `"v":2`; v1 methods unchanged; new methods require `"v":2` (else `unsupported_version`). `get_info.result` gains `"protocols":[1,2]`, `"clear_signing":{"builtin":<firmware build id>,"packs":<count>}`.

| Method | Params | Approval | Result |
|---|---|---|---|
| `blob_put` | `{blob:<sha256 hex>, offset, total, data_b64}` | none (immediate) | `{received}` |
| `sign_transaction` | eth: `{chain:"eth", tx_hex}` *or* `{chain:"eth", blob}` | review + password | `{address, raw_tx, tx_hash}` (signed raw, not broadcast) |
| | sui: `{chain:"sui", tx_b64 \| blob, objects_b64?:[..] \| objects_blob?}` | review + password | `{address, signature, digest}` |

`blob_put`: staging for payloads > 7609 B. RAM only, one blob set per in-flight request, total ≤ 256 KiB, chunks must be contiguous, completed blob checked against its SHA-256 name; cleared after the request that references it completes or after 120 s. Errors: `blob_too_large`, `blob_hash_mismatch`, `blob_out_of_order`, `unknown_blob`.

New errors: `unsupported_tx_type`, `refused_7702`, `non_canonical`, `fee_too_high`, `object_mismatch`, `sender_mismatch`, `blind_sign_disabled`, `unsupported_tx_kind`.

**Account cache.** "Recipient is self" and "Sender is your account" must be decided before the password prompt (review happens first). After any successful unlock, store public addresses per wallet fingerprint/account in `vault.prefs` (`crypto.addr.<fp8>.<chain>.<acct>`; public data, PDDB-encrypted at rest). Sui `sender` not in cache → review shows "Sender: NOT a cached account" and signing re-checks after unlock (`sender_mismatch` → no signature). DECISION D6: alternatively unlock before review.

BTC PSBT signing is **not** needed for any phase-1/2 clear-signing flow (Hashi deposits are ordinary BTC sends, §5.6) and is deferred (DECISION D8).

### 1.8 Phase 1 failure behaviour

| Condition | Behaviour |
|---|---|
| Malformed / non-canonical payload | refuse, error string, nothing shown beyond an error toast |
| Decoder matches selector but structure invalid | Blind (never "best effort" partial decode for ETH) |
| Sui command count > 64 or review > 30 pages | refuse (`too_complex`) |
| Host object digest mismatch | refuse (`object_mismatch`) |
| Unknown token | show raw integer + `UnknownToken`, still Full coverage for ERC-20 semantics |
| Expected built-in table entry missing (bug) | Generic/Blind, never a silent default name |

---

## 2. Phase 2: signed display packs

### 2.1 Overview

Companion (desktop helper / extension) downloads packs from a static site, lets the user tick protocols, and sends `pack_install` over USB. The device verifies signature, expiry, anti-rollback and Merkle proofs, asks the user, stores entries in PDDB, and from then on uses matching entries when rendering. Packs never override built-in decoders (ERC-20, Permit2, Sui framework): a pack entry whose binding collides with a built-in is rejected at install.

### 2.2 Wire / storage format

> **As implemented (phase 2a, 2026-12-01; `src/crypto/clear/pack.rs`).** Differences from the sketch below:
> - `SignedHeader.sigs` is `Vec<Signature { key: [u8;32], sig: Vec<u8> /* 64 */ }>`; one signature from any trusted signer suffices (D2 replaced the 2-of-3 vendor keys). Trusted = `PINNED_SIGNERS` (empty until the attested service key is specified) + user-added signers + the public test key in `hosted` builds only.
> - `Binding::Name` is split into `SuiName { address }` and `EvmName { chain_id, address }`.
> - `EntryBody::Call` is `{ intent, type_args: u8, params, returns, fields, note }` (Sui needs the type-argument count and return types for coin flow; `note` is a fixed line such as "Miner fee is taken from the amount"). `EntryBody::Constructor { tag, params, fields }` is a real variant.
> - `FieldFmt` is `{ param: u16, label, format, role }` (no nested path or alt label yet).
> - `Format` = `Raw, Bool, Enum, Units{decimals,symbol}, Address, ObjectId, CoinAmount, BtcWitnessProgram{network}, BtcTxid, Tagged, DateMs`.
> - `ParamType::MoveObject` is `MoveStruct { type_tag, by }` (`$0`, `$1`… substitute type arguments); `TypeParam` and `TxContext` are dropped (TxContext is never a PTB argument).
> - Expiry follows D3: fresh 60 days, "OLD PACK" + typed confirm up to 180 days, then ignored; clock unset = old. Install is refused only past 180 days or if `issued_at` is more than 2 days in the future.
> - `signer_add` asks for a typed `trust` (no password; same reason as the blind-signing setting).
> - Only Sui entries are accepted so far; EVM bindings are refused with `pack_unsupported`.
> - Pipeline: `tools/clear-signing-packs/build_pack.py` (independent Python BCS encoder; Rust tests verify its output byte for byte).
> - Added for Fluid (2026-12-02, appended variants only): `RefKind::Returned` (by value and handed back as the one return of the same type, e.g. the `Option<PositionOwnerCap>` that `operate` takes and returns; not counted as leaving, never allowed on coin/balance types or in constructors); `Format::CoinUnits { type_tag }` (integer in units of a coin type, `$n` allowed: "Min shares out: 0 fUSDC"); `Format::TaggedAmount { type_tag, words }` (a constructor value with a signed amount, `words` maps the constructor tag to its meaning per field: collateral positive = "deposit", debt positive = "borrow"). Constructors keep their first integer argument for this.
> - Pack `SuiCoin` Token entries are now used for amounts (built-in tokens first; a pack token may not reuse a built-in coin type or symbol, case-insensitive); the review lists them under "Coin types [pack]".
> - Built-in `0x1::option::{some, none, destroy_some, destroy_none}` (signatures checked by the live framework test). A non-coin object a protocol returned earlier in the PTB and gives back to the same protocol is not counted as leaving; empty (`zero`) coins/balances are not either.

Encoding: **BCS** (deterministic; already in firmware via `bcs`; TS via `@mysten/bcs`, Python via a 100-line encoder). Hashes: **Blake2b-256** (already in firmware). Signatures: **Ed25519** (`ed25519-dalek`, already a dependency).

```rust
pub struct PackHeader {
    pub magic: [u8; 4],            // b"VCSP"
    pub format: u8,                // 1
    pub series: u32,               // pack series, e.g. 1 = "vault-official"
    pub seq: u64,                  // strictly increasing per (signer_set, series)
    pub min_valid_seq: u64,        // entries installed from seq < this are dropped
    pub issued_at: u64,            // unix seconds
    pub expires_at: u64,           // unix seconds; entries inherit unless shorter
    pub entry_count: u32,
    pub merkle_root: [u8; 32],
    pub revoked: Vec<[u8; 16]>,    // binding ids (see below) to delete on install
    pub title: String,             // ≤ 48 chars, shown on install screen
}

pub struct SignedHeader {
    pub header: PackHeader,
    pub sigs: Vec<(u8 /* key index */, [u8; 64])>,  // threshold, see §2.3
}
// Signed message = Blake2b-256(b"vault-pack-header-v1" || bcs(header))

pub enum Binding {
    EvmCall   { chain_id: u64, address: [u8; 20], selector: [u8; 4] },
    Evm712    { chain_id: u64, verifying_contract: [u8; 20], type_hash: [u8; 32] },
    SuiCall   { package: [u8; 32], module: String, function: String },
    EvmToken  { chain_id: u64, address: [u8; 20] },
    SuiCoin   { coin_type: String },          // canonical "0x<64hex>::m::T"
    Name      { chain: ChainRef, address: Vec<u8> }, // trusted contract / validator names
}
// binding_id = first 16 bytes of Blake2b-256(b"vault-binding-v1" || bcs(binding))

pub struct Entry {
    pub binding: Binding,
    pub protocol: String,          // ≤ 24 chars: "Cetus CLMM", "Aave v3"
    pub body: EntryBody,
    pub expires_at: Option<u64>,
    pub flags: u32,                // UPGRADEABLE=1, PROXY=2, DEPRECATED=4, HIGH_RISK=8
    pub provenance: Provenance,
}

pub enum EntryBody {
    Call {
        intent: String,            // ≤ 32 chars: "Swap", "Supply", "Borrow"
        params: Vec<ParamType>,    // ABI types (EVM) or Move types (Sui), complete signature
        fields: Vec<FieldFmt>,
    },
    Token { symbol: String /* ≤ 11 */, decimals: u8, name: String },
    Name  { name: String /* ≤ 32 */ },
}

pub enum ParamType {               // one enum for both chains; device rejects invalid combos
    Uint(u16), Int(u16), Address, Bool, Bytes(u8), DynBytes, String,
    Array(Box<ParamType>), FixedArray(Box<ParamType>, u16), Tuple(Vec<ParamType>),
    // Move-only:
    MoveU8, MoveU16, MoveU32, MoveU64, MoveU128, MoveU256, MoveBool, MoveAddress,
    MoveVector(Box<ParamType>), MoveOption(Box<ParamType>), MoveString,
    MoveObject { type_tag: String, by: RefKind },   // &, &mut, by value
    TypeParam(u16),
    TxContext,
}

pub struct FieldFmt {
    pub path: Vec<u16>,            // index path into decoded params (tuple/array index)
    pub label: String,             // ≤ 20 chars
    pub alt_label: Option<(Vec<u16>, String)>, // label used when the bool at path is true
                                               // (Cetus `amount_limit`: "Min out" vs "Max in")
    pub format: Format,
    pub role: Role,                // drives non-hideable rules
}

pub enum Format {
    Raw, Bool, Date, Duration, Percent { bps: bool }, Enum(Vec<(u64, String)>),
    TokenAmount { token: TokenRef }, NativeAmount,
    Address, CoinAmountOfTypeArg(u16), ObjectId,
    UnlimitedIfAtLeast([u8; 32]),  // threshold for "UNLIMITED"
    BtcWitnessProgram { network: u8 },          // Hashi: 20 B -> bc1q…, 32 B -> bc1p…, else HIGH RISK
    IndexMatchesTypeArg { table: Vec<(u64, String)>, type_arg: u16 }, // NAVI asset_id / Suilend reserve_idx;
                                               // mismatch -> refuse (`pack_index_mismatch`)
    Tagged,                        // value produced by a pack `Constructor` call earlier in the PTB
}
// Sui only: EntryBody::Constructor { tag: String, arg_fmt: Format } marks pure-ish helper calls
// (e.g. Fluid `structs::positive(u64)`) whose Result is rendered as "<tag> <arg>" where consumed.
pub enum TokenRef { Const([u8; 20]), Path(Vec<u16>), TypeArg(u16), CoinOfObjectArg(u16) }
pub enum Role { Info, Amount, Recipient, Spender, Deadline, MinOut, Slippage }

pub struct Provenance {
    pub source_hash: [u8; 32],     // keccak256(JCS(ERC-7730 descriptor)) or Blake2b of Sui record source
    pub reviewers: Vec<String>,    // e.g. ["Cyfrin (ERC-8176)", "vault"]; display only in phase 2
}

// Leaf  = Blake2b-256(0x00 || bcs(entry))
// Node  = Blake2b-256(0x01 || left || right)   (positional; odd node promoted)
pub struct EntryWithProof { pub entry: Entry, pub index: u32, pub siblings: Vec<[u8; 32]> }
```

**Device invariants checked at install** (reject the whole install on any failure): every `Role::{Amount,Recipient,Spender}` param in the function signature has a field; `params` decode-compatible with selector (EVM: `keccak(signature)[0..4] == selector`, computed on device from the canonical signature string derived from `params` + a `fn_name` stored in `intent`-adjacent field) — DECISION D4: store function name to allow this; strings printable ASCII; sizes per §2.5; Sui `module`/`function` valid Move identifiers.

### 2.3 Signing key model

| Option | Pros | Cons |
|---|---|---|
| A. Firmware-pinned vault keys, threshold 2-of-3 Ed25519 (recommended default) | Simple, offline, one code path; rotation via firmware update | We curate; key compromise = mislabelling for all users until update |
| B. User-added signers (on top of A) | User can trust their own org / a third-party curator | Social-engineering vector ("add this key") |
| C. User-only keys (no vendor key) | Max sovereignty | Every user must curate |

Spec: implement **A + B**. Firmware ships `PACK_KEYS: [[u8;32]; 3]`, threshold 2. User-added signers: `signer_add {name, pubkey_hex, threshold:1}` over the bridge or entered on the device keyboard; device shows full key + name, requires password + typed `trust`. Entries installed from a user signer display `Pack: <name> (user key)`; vault-key entries display `Pack: vault #<seq>`. A built-in revocation list in firmware can blacklist a series/seq.

### 2.4 Anti-rollback, expiry, clock

| Mechanism | Rule |
|---|---|
| `seq` | per `(signer_set_id, series)`; install refused if `seq < stored_max_seq`; equal seq allowed (adds entries from same pack) |
| `min_valid_seq` | on install, drop stored entries from that series with `entry.seq < min_valid_seq` |
| `revoked` | delete matching `binding_id`s before inserting |
| Expiry | entry unusable after `min(header.expires_at, entry.expires_at)`; expired entries fall back to built-in/generic/blind and the review says "Pack entry expired <date>" |
| Clock | `now = max(RTC, clock_floor)`; `clock_floor` = max `issued_at` ever accepted (stored). Header with `issued_at > now + 2 days` refused (catches a wildly wrong RTC) |

Defaults (DECISION D3): ETH entries 90 days (proxy risk), Sui entries 365 days (immutable package IDs), tokens/names 365 days.

### 2.5 PDDB layout and size budgets

Dictionary `vault.clearsign` (default basis). PDDB key names ≤ 95 chars [V `services/pddb/src/api.rs:31`], so variable-length bindings are hashed:

| Key | Value |
|---|---|
| `meta` | BCS `{format:1, clock_floor, series:[(signer_set, series, max_seq, min_valid_seq)], bytes_used}` |
| `hdr.<signer_set>.<series>.<seq>` | `SignedHeader` (kept for `pack_list` and audit) |
| `e.<binding_id hex32>` | BCS `{entry, series, seq, installed_at}` (binding re-checked on load) |
| `signer.<fp hex16>` | user-added signer `{name, pubkey, added_at}` |

| Budget | Limit |
|---|---|
| Single entry (BCS) | ≤ 4 KiB (typical 150–600 B) |
| One install transfer | ≤ 256 KiB (via `blob_put`) |
| Entries total | ≤ 4,000 and ≤ 2 MiB |
| Per review | load ≤ 1 entry per call / command (+ tokens/names) |

### 2.6 Bridge methods (phase 2)

| Method | Params | Approval | Result |
|---|---|---|---|
| `pack_install` | `{blob}` → BCS `{SignedHeader, Vec<EntryWithProof>}` | confirm screen (below), yes/no; typed `yes` if replacing > 0 entries or user signer | `{installed, replaced, removed, seq}` |
| `pack_list` | `{}` | none (DECISION D5) | `{series:[{signer, series, seq, expires_at, protocols:[{name, entries}]}]}` |
| `pack_remove` | `{protocol?}` \| `{series?}` \| `{all:true}` | yes/no | `{removed}` |
| `signer_add` | `{name, pubkey_hex}` | password + typed `trust` | `{fingerprint}` |
| `signer_remove` | `{fingerprint}` | yes/no | `{removed}` |

Opportunistic install: `sign_transaction` may carry `packs_blob` with entries for this request; same verification, and they are used for this review only unless the user also approves storing them (DECISION D9).

Install screen:

```text
Install display pack (1/2)
Pack: vault-official #42
Signed by: vault keys (2 of 3)
Issued: 2026-11-28
Expires: 2027-02-26
Adds 31 entries:
 Cetus CLMM (Sui) 9
 DeepBook v3 (Sui) 12
 Aave v3 (Ethereum) 10
Replaces: 0  Removes: 3
These only change how requests
are DISPLAYED. They cannot sign.
```

### 2.7 Rendering with a pack entry

Header gets `Pack: vault #42` and protocol name; flags render badges (`UPGRADEABLE` → `WARNING: Upgradeable contract (proxy)`). Fields are rendered in record order, then "Other arguments" for any param not covered. EVM nested calldata (`multicall(bytes[])`) is decoded only for an inner call that itself matches a built-in or pack entry with the **same** `to`; any undecodable inner call makes the whole tx Blind.

Example: Aave v3 supply via pack entry (illustrative).

```text
Aave v3: Supply (1/2)
WARNING: Upgradeable contract (proxy)
Pack: vault #42 (exp 2027-02-26)
Ethereum · chain 1
Pool:
0x87870Bca3F3fD6335C3F4ce8392D6935
0B4fA4E2
Asset: USDC [built-in]
Amount: 5,000.00 USDC
On behalf of: you
Referral code: 0
Fully decoded
```

Example: Sui DeepBook swap via pack entry (illustrative).

```text
DeepBook v3: Swap (1/2)
Pack: vault #42 (exp 2027-11-28)
#1 SplitCoins(GasCoin) -> 100 SUI
#2 pool::swap_exact_base_for_quote
   <SUI, USDC>
Sell: 100.000000000 SUI
Min receive: 312.40 USDC
DEEP fee coin: 0 DEEP
#3 TransferObjects(#2.0,#2.1,#2.2)
   -> you
Fully decoded
```

### 2.8 Universal Router decoder

ERC-7730 cannot express `execute(bytes commands, bytes[] inputs)` [V research §3]. Phase 2b ships a **firmware** decoder (not a pack) enabled only for Universal Router addresses listed in §6.1, for the command subset in §6.4. Any other command byte, or the "allow revert" flag (`0x80`) on a value-moving command → Blind. Recipient constants `MSG_SENDER`/`ADDRESS_THIS` rendered as "you" / "router (intermediate)".

> **As implemented (phase 2b, 2026-12-02; `src/crypto/clear/uniswap.rs`, tests `crypto-tests/tests/clear_uniswap.rs`).**
> - **Ground truth:** Sourcify-verified sources of the deployed routers (identical on chains 1 and 8453). UR v2 = Uniswap/universal-router tag `2.0.0`, commit `3663f6db6e2fe121753cd2d899699c2dc75dca86` (v4-periphery submodule `444c526b77d804590f0d7bc5a481af5a3277c952`); UR v1.2 = commit `08ec7348b1299410025d3885899314e40ceb66a1` (no tag matches; `v1.2.2` differs).
> - **Routers:** chain 1 `0x66a9…A8Af` (v2), `0x3fC9…7FAD` (v1.2); chain 8453 `0x6fF5693b99212Da76ad316178A184AB56D299b43` (v2), `0x3fC9…7FAD` (v1.2). Each router's WETH9 and Permit2 immutables were checked in its runtime code. Testnet routers are not listed (Blind there).
> - **Decoded:** both `execute` overloads (deadline shown, or "none"); `commands.len() == inputs.len()`; ≤ 16 commands in total; every input and v4 action parameter must be the exact canonical ABI encoding (the router's assembly decoding is laxer: dirty bits, masked offsets, ignored trailing bytes). Command byte bit `0x40` (ignored by the router's `0x3f` mask) → Blind. `0x80` accepted only on `PERMIT2_PERMIT(_BATCH)` and `BALANCE_CHECK_ERC20` (shown "(may fail)"). `EXECUTE_SUB_PLAN` nests once. `V4_SWAP` only on v2 routers (it is `SEAPORT_V1_5` on v1.2). v4 actions: `SWAP_EXACT_IN(_SINGLE)`, `SWAP_EXACT_OUT(_SINGLE)`, `SETTLE`, `SETTLE_ALL`, `TAKE`, `TAKE_ALL`, `TAKE_PORTION` (all that `V4Router` accepts); ≤ 16 actions, ≤ 6 hops; pool keys must be sorted, fee ≤ 100% or the dynamic-fee flag, `int24` tick spacing sign-extended (the ABI decoder now enforces this for every `intN`).
> - **Screen:** "Uniswap swap" (or "Uniswap router" without a swap): router name + address, **You send** (tx value + amounts pulled from the signer; "up to" when only a checked maximum is known), **You receive (at least)** (checked minimums reaching the signer, or "nothing guaranteed"), deadline, then one numbered block per command (`#2`, `#2.1` for v4 actions / sub-plans) with token, amounts, payer, route (v3 fee, v4 fee + tick spacing + hooks + hook-data size) and recipient. Badges: `RecipientNotSelf` / `ZeroAddress` for any third-party recipient (fee takers included), new `HookContract` for a v4 pool with hooks, new `ThirdPartySpender` for a Permit2 approval whose spender is not the router, `ValueToContract` if ETH is sent but no command spends router ETH, plus the phase-1 approval / deadline / token badges. Since 2026-12-24 `NoMinimumOut` for a call with a swap whose guaranteed output to the signer, less what the signer put in of the same asset, is zero or dust: at most 10^-6 of a whole unit (the smallest unit for tokens of 6 decimals or fewer), or 1000 raw units if the decimals are unknown (`uniswap::is_dust`). The device has no prices: a bad but non-dust minimum is **not** detected.
> - **Summary bounds:** the decoder tracks lower bounds of the router's balances and of v4 credits, and upper bounds of v4 debts, so CONTRACT_BALANCE / OPEN_DELTA / portion steps contribute what the contracts guarantee. Amounts it cannot bound are left out of "receive" (it can only under-state) and make the call Blind on the "send" side: v3 exact-in of `CONTRACT_BALANCE` paid by the user, v4 `SETTLE` of `CONTRACT_BALANCE` by the user, v4 `SETTLE` of the open delta by the user when a hooked pool may have raised the debt.
> - **Deviations:** `PERMIT2_TRANSFER_FROM_BATCH` recipients are *not* mapped by the deployed routers, so `address(1)` there is shown as that literal address (with a badge), not "you". Unknown tokens are listed by full address with raw amounts (phase-1 rule); fee-on-transfer tokens can deliver less than a v3 minimum (inherent, not detectable offline).
> - **Real-world finding:** of 12 recorded mainnet/Base txs, 2 are Blind for extra bytes the router ignores: the Uniswap web app appends a 22-byte tag after the ABI data (`…756e6978…`), and a Base integrator passes a 6th argument (UR 2.1-style `uint256[]` per-hop slippage) to the 2.0 router. Accepting either needs an owner decision (e.g. whitelist the exact trailer format); the tests show both decode once the extra bytes are removed.

### 2.9 Phase 2 failure behaviour

| Condition | Behaviour |
|---|---|
| Bad signature / threshold not met / unknown signer | refuse install (`pack_bad_sig`) |
| `seq` rollback | refuse (`pack_rollback`) |
| Expired header / issued in future | refuse (`pack_expired` / `pack_clock`) |
| Merkle proof fails for any entry | refuse whole install (`pack_bad_proof`) |
| Entry collides with built-in | refuse whole install (`pack_builtin_collision`) |
| Budget exceeded | refuse (`pack_full`); user must remove |
| Entry present but calldata fails to decode against its params | Blind (never fall back to a different record) |
| Two entries same binding (different series) | newest `issued_at` wins; review shows signer |

### 2.10 Pipeline (off-device, reproducible)

1. ETH: pull `ethereum/clear-signing-erc7730-registry` @ pinned commit; accept descriptors with ≥ 1 trusted ERC-8176 attestation or vault review; resolve against Sourcify ABI; compile to `Entry` (ERC-7730 `tokenAmount`→`TokenAmount`, `addressName`→`Address`, `date`→`Date`, `enum`→`Enum`, `unit`/`raw`→`Raw`); mark `PROXY/UPGRADEABLE` from Sourcify `proxyResolution`.
2. Sui: for each package version ID in §5, fetch module signatures via GraphQL, emit `params` from bytecode signatures, add hand-written `intent`/`fields` for the functions in §5.
3. Build Merkle tree, sign header offline (2-of-3), publish `packs/<series>/<seq>/{header.bcs, entries.bcs, index.json}`. Pipeline is a script in `apps/vault/tools/clear-signing-packs/` producing byte-identical output from the pinned inputs.

---

## 3. Phase 3: independent verification (design sketch)

### 3.1 ERC-8176 attestations with user-chosen reviewers

Goal: a user who doesn't trust the vault pack keys can trust "descriptor X reviewed by attesters they pinned".

| Step | Device work |
|---|---|
| Host sends JCS-canonical ERC-7730 descriptor bytes + EAS offchain attestation(s) | – |
| `descriptorHash = keccak256(bytes)` | existing `sha3` |
| Verify EAS offchain EIP-712 sig (domain per §6.5), recover signer, check `data` contains `descriptorHash` | existing `eip712.rs` + `k256` recover |
| Signer ∈ user's pinned attesters, count ≥ threshold | `attesters` in `vault.clearsign` |
| **Compile descriptor on device** (subset: `calldata` formats with `tokenAmount`, `amount`, `addressName`, `date`, `enum`, `raw`, `unit`; no `calldata` nesting, no `stateRefs`) to an `Entry` | new `clear/erc7730.rs` (serde_json, already in firmware) |
| Store as `Entry` with `provenance.reviewers = ["<attester name> (ERC-8176)"]`, series = `attest` | |

Compiling on device is what makes the reviewer the trust root; verifying attestations over a vault-compiled entry would only add a label. Risks: on-device JSON interpreter = attack surface (fuzz it); revocation is not checkable offline (EAS revocations need chain state) → expiry ≤ 90 days + a revocation list attesters can sign; descriptors > 256 KiB unsupported (LI.FI Diamond 230 KB is the max seen [V research §4]). Bridge: `attest_install {blob}`, `attester_add {name, address}` (password + typed `trust`).

### 3.2 Sui checkpoint-verified package bytecode

Goal: for any Sui package, prove on-device that its modules are what package ID `P` contains, so the generic view can show **typed** arguments (decode pure inputs, name objects' types) without any third-party signer.

| Step | Data from host | Device check |
|---|---|---|
| Trusted committee | firmware-pinned epoch-`E0` committee (BLS keys + stake) | – |
| Advance committee | end-of-epoch `CheckpointSummary` + `ValidatorAggregatedSignature` for each epoch `E0..En` | `ValidatorCommitteeSignatureVerifier::verify_checkpoint_summary` [V `sui-crypto-0.4.0/src/bls12381.rs:263`], quorum by stake; take `end_of_epoch_data.next_epoch_committee` |
| Checkpoint containing package publish/upgrade tx | summary + sig + `CheckpointContents` | `content_digest` match; tx + effects digest listed |
| Effects | `TransactionEffects` | digest matches; contains `PackageWrite{P, version, digest}` |
| Package | `Object` BCS (MovePackage) | `Object::digest()` == effects digest |
| Signatures | – | parse function handles + signatures from module bytes (new minimal Move bytecode reader, `clear/move_bin.rs`) |

Cache: verified `(package_id → function signature table)` in `vault.clearsign` under `sp.<pkg hex16>`; permanent for non-system packages (IDs immutable per version [V research §3]). Committee checkpoint cached and advanced incrementally.

Risks / costs:

| Risk | Note |
|---|---|
| `bls12381` feature pulls `blst` (C + asm) [V `sui-crypto-0.4.0/Cargo.toml:39-40,126`] | must build for riscv32imac-xous with portable C; unproven — spike first |
| BLS aggregate verify on ~100 MHz VexRiscv | estimate seconds per epoch [I]; a device offline for a year needs ~365 verifications → firmware should pin a recent committee each release |
| Host withholds proofs | only effect is fallback to phase-1 generic view |
| System packages 0x1/0x2/0x3 change at same ID | excluded; built-ins cover them |
| Gives types, not semantics | labels/intents still need a pack or attestation |
| Bytecode reader is new attack surface | fuzz; bounded sizes (package ≤ 512 KiB) |

### 3.3 Deferred / later

ETH proxy implementation proofs (needs trusted state root; no ETH light client planned); ERC-7730 `stateRefs`, factory bindings, nested `calldata` formats; host-side simulation results on device (never trusted); trusted ENS names.

---

## 4. Threat model

Assets: keys (never leave), user's funds/approvals, the user's understanding of what they sign. Trusted: device firmware, PDDB, device keyboard/screen. Untrusted: host, companion, extension, RPC, network, pack download site.

| # | Threat | Mitigation | Residual |
|---|---|---|---|
| T1 | Host lies about what a tx does (fake origin, fake summary) | Device decodes the signed bytes; origin labelled unverified | none for decoded fields |
| T2 | Malicious/buggy pack mislabels a function ("Claim" on `transferFrom`) | threshold-signed packs; non-hideable value fields; built-ins can't be overridden; Other-args listing | signer compromise → misleading intent text; amounts/recipients still shown |
| T3 | Pack rollback to re-enable revoked entry | `seq`, `min_valid_seq`, `revoked` | first install after a long gap trusts whatever seq ≥ stored |
| T4 | Stale clock defeats expiry | `clock_floor`; future-issued refusal | RTC set back after last install → expired entries still used until next install |
| T5 | Binding confusion (wrong chain/address/package) | binding uses device-extracted `chain_id`/`to`/`package` exactly | Sui tx without `ValidDuring` has no chain binding; testnet package IDs differ from mainnet so harmless |
| T6 | ETH proxy upgraded after review | `UPGRADEABLE` badge, 90-day expiry | behaviour can change without display change (accepted) |
| T7 | Token spoofing ("USDC" fake contract) | symbols only from built-in/pack token tables; else raw + `UnknownToken` | |
| T8 | Address poisoning / lookalikes | full addresses always; names only from signed tables or account cache | user must still compare |
| T9 | Host sends forged Sui object | digest check vs tx `ObjectReference` | shared objects unverifiable (shown as such) |
| T10 | Parser exploit (ABI/RLP/BCS/pack/JSON) | round-trip canonical check, bounds, depth limits, fuzzing, cross-checks vs alloy/sui-sdk | memory-safe Rust; logic bugs remain |
| T11 | Screen truncation hides data | `paginate` invariant test; page cap → refuse | |
| T12 | User habituation (clicking through badges) | typed confirmations scale with risk; blind off by default | |
| T13 | Untrusted process draws a fake review | Xous: untrusted processes cannot draw inverted text; review modals come from the vault process (existing platform property) | |
| T14 | Social engineering to add a malicious signer/attester | password + typed `trust` + full key shown; user-key entries labelled | |
| T15 | EIP-7702 delegation / Permit2 drains | 7702 refused; Permit2 always decoded with UNLIMITED / unknown-spender / long-lived badges | |

## 5. Sui protocol packs

Package IDs queried on Sui mainnet GraphQL (`https://graphql.mainnet.sui.io/graphql`) on 2026-11-30 unless marked. "Orig" = version-1 ID (defines types); "latest" = newest version ID (what current frontends call).

**Binding rule (reconciles research §3 with live data).** A `SuiCall` entry binds to the **exact package ID in the MoveCall** (a version ID) because that is what is immutable and what the signature describes. Older versions stay callable (Cetus v15 `0x260693ec…f084` is still being called after v16 shipped 2026-11-27 [V]), so the pipeline emits entries for every version that is still callable (DECISION D10). Each entry also carries `original_id` (for naming and type matching: types always use the original ID [V]). Version IDs not in the pack get a `Name` entry so the generic view can at least say "Cetus CLMM (version not described)".

All of these protocols route user actions through PTBs touching **shared** objects (pools, markets, vaults) whose contents the device cannot verify; amounts usually come from earlier `SplitCoins` / `coin::into_balance` commands, so the pack decoder relies on §1.5.2 coin-flow for "how much".

### 5.1 Hashi (hBTC, Mysten BTC bridge): **live on mainnet since 2026-11-19**

| Item | Value |
|---|---|
| Package (orig = latest, v1) | `0xd30fb3f8914efdbeb7b8e85fae1d65dc584b44a1281f66737b92bb9f03a59d06` [V] |
| Shared `Hashi` object | `0x8d110642d9b5133bd661cda4873edf135ab6b91ff6918601015880874b950e5d` [V via agent] |
| hBTC coin type | `0xd30f…9d06::btc::BTC` (full ID above), symbol hBTC, 8 decimals [V `coinMetadata`] |
| Source | github.com/MystenLabs/hashi `design/docs/reference/networks.mdx`, `crates/hashi/src/constants.rs` (commit d9f351a, 2026-11-27); launch: The Block 2026-11-19 |

| Function (all `entry`, private) | Display | Notes |
|---|---|---|
| `withdraw::request_withdrawal(&mut Hashi, &Clock, Balance<BTC>, vector<u8>)` [V signature] | "Withdraw to Bitcoin": amount (from the `Balance` flow), **BTC destination** | `bitcoin_address` is a raw witness program: 20 B → render `bc1q…` (P2WPKH), 32 B → `bc1p…` (P2TR) using `btc::address::encode_segwit` (already in firmware); any other length → `HIGH RISK` + refuse Full. Miner fee is deducted from the amount; show "BTC fee deducted by Hashi". Badge if destination ≠ this wallet's own BTC address (`RecipientNotSelf`). |
| `withdraw::cancel_withdrawal(&mut Hashi, address request_id, &Clock) -> Balance<BTC>` | "Cancel BTC withdrawal": request id, where the refund goes (coin flow) | |
| `deposit::deposit(&mut Hashi, utxo::Utxo, &Clock)` with `utxo::utxo(utxo_id(txid: address, vout: u32), amount: u64, derivation_path: Option<address>)` | "Register BTC deposit": txid:vout, amount | Constructor entries for `utxo::utxo` / `utxo_id` (`Tagged`). Only registers a BTC deposit already sent; minting happens later. |

The BTC side of a deposit is an ordinary BTC send to a Hashi Taproot deposit address. Whether the device can verify that address belongs to the user (derive it from a pinned Hashi committee key + derivation path) is **[U]**, left for after phase 2 (DECISION D12).

### 5.2 Fluid (Instadapp Fluid on Sui): **package IDs verified from fluid.io (2026-12-02)**

Identity: launch coverage (crypto.news, The Block, 2026-11-19) quotes Instadapp co-founder Samyak Jain and describes USDC lending against hBTC, launched together with Hashi. No other Sui protocol named "Fluid" was found (FlowX / "Fluid" liquid staking: no evidence).

**Source (2026-12-02):** the fluid.io web app ships Fluid's Sui SDK with the mainnet config inline (`https://fluid.io/assets/fluid-sdk-BTUCdH3H.js`, object `Fn` = `mainnet` `production`; a separate mainnet `staging` set with vaults `0x2e39b917…` is in the same file and is not used). It lists `packages.{library, liquidity, lending, lendingRewards, oracle, vaults}` and `objects.{liquidityRegistry, lendingRegistry, oracleRegistry, vaultRegistry, …}`; all IDs below match it. Cross-checks on chain: every package is version 1 with no upgrades; `VaultMarket<hBTC,USDC>`, `LendingState<USDC>` and the two `TokenReserve`s are the only objects of their types; the ~50 user transactions from Nov 25 – Dec 2 call exactly these. No other public doc lists the IDs. The pack source is `tools/clear-signing-packs/sources/fluid.json`.

| Package | ID (v1) |
|---|---|
| Vault (user entry points) | `0x937156ee38d5c0a9e061dedd549867aeee88c478fad7f3213b66ca4f95906743` [V fluid.io + chain] |
| Liquidity layer (internal; `user::operate` needs `UserCap`) | `0x03dbce0f4cbd6325ca81414cc63a82f35e32bb941610b9120fab0997bc70daa3` [V fluid.io + chain] |
| Oracle | `0x2caaa38d2c1c424d8ec79750c110d2211f2e06d66a9a261204f721175da15bcc` [V fluid.io + chain] |
| Lending (fTokens) | `0xc63078660d7e3ed001e565b8bd7e2e6eb7313ef809051165cda901621e1db842` [V fluid.io + chain] |
| `VaultMarket<hBTC, USDC>` object | `0x1aa798a27078d82ec208910c3aebd2c68f41e4412ebba30c941107b4d372a624` [V chain: only one] |
| `VaultRegistry` / liquidity `Registry` / `OracleRegistry` / `LendingRegistry` | `0xe598cc74…c608` / `0xddeb96ae…9a0a` / `0x359f8188…b368` / `0x98307ab7…5647` [V fluid.io] |
| `LendingState<USDC>` (fUSDC: 6 decimals, on-chain CoinMetadata) | `0x11bacb8b84491e096083f871496099d5522dfc115a0314199121e7d9f3ecb5de` [V chain: only one] |

Real fluid.io PTBs (test vectors in `crypto-tests/tests/data/fluid/`): `oracle::view::get_exchange_rate_operate` → `option::some(PriceQuote)`; `option::some(cap)` or `option::none`; `balance::zero` / `coin::into_balance` / `balance::redeem_funds` for the two balances; `structs::{positive,negative,max,none}` twice; `user::operate`; `option::destroy_some` + `public_transfer` of the cap back to the sender (or `destroy_none`); `balance::send_funds` of both returned balances to the sender. Opening adds `init_position` + `position::share`; closing adds `close_position`. Lending: `deposit_with_min_amount_out`, `redeem_with_min_amount_out`, `withdraw` with fUSDC from/to the address balance.

| Function (vault pkg, `user` module) | Display |
|---|---|
| `operate<C,D>(…, &mut Position, Option<PositionOwnerCap>, Option<PriceQuote>, Balance<C>, Balance<D>, col: OperateAmount, debt: OperateAmount, &Clock) -> (Balance<C>, Balance<D>, Option<Cap>)` | "Fluid vault": **Collateral +x / −x C**, **Debt +y (borrow) / −y (repay) D**, "max" = close/repay all; position id. `OperateAmount` built by `structs::positive/negative/max/none` → `Constructor` entries. |
| `init_position<C,D>(&mut VaultMarket, &VaultRegistry) -> (Position, PositionOwnerCap)` | "Open Fluid position" |
| `close_position<C,D>(…, Position, PositionOwnerCap)` | "Close Fluid position" |
| `liquidate<C,D>(…)` | Generic + `HIGH_RISK` flag (not a normal user action) |
| Lending `user::{deposit, deposit_with_min_amount_out, mint, mint_with_min_amount_out, redeem, redeem_with_min_amount_out, withdraw, withdraw_with_max_shares_burn}<T>` | "Lend" / "Stop lending": amount in, fUSDC shares, min out (SDK argument names) |

### 5.3 Other Sui protocols

Signatures from GraphQL today; argument *names* are from SDK/source [K] (Move bytecode has no parameter names).

| Protocol | Orig ID | Latest ID (version) | Key functions → display fields | Source |
|---|---|---|---|---|
| **DeepBook v3** | `0x2c8d603bc51326b8c13cef9dd07031a408a48dddb541963357661df5d3204809` | `0xbca0cefe720330e7bb4f2283438b68de6a0e656688db4ac90d61e71fe6151fe8` (v9) [V] | `pool::swap_exact_base_for_quote<B,Q>(&mut Pool, Coin<B>, Coin<DEEP>, min_quote_out: u64, &Clock)`, `swap_exact_quote_for_base`, `swap_exact_quantity` → in amount, **min out**, DEEP fee coin, B/Q; `place_limit_order(…, client_id, order_type: u8, self_matching: u8, price, qty, is_bid, pay_with_deep, expire_ts, &Clock)` → side, price, qty (scaled by pool tick/lot [needs pool params in pack]), expiry; `place_market_order`; `cancel_order(order_id: u128)`; `balance_manager::deposit<T>(&mut BM, Coin<T>)` / `withdraw<T>(&mut BM, u64)` | @mysten/deepbook-v3 SDK, Sui docs [K] |
| **Cetus CLMM** | `0x1eabed72c53feb3805120a081dc15963c204dc8d091542592abaf7a35689b2fb` | `0x276cc3060ce52f746c711627dcc72fb859d75f0f31f6a0ed4cfe0ff32c7fdacd` (v16, 2026-11-27); v15 `0x260693ec785a6e6c9d81d58c7d2ff72f1288ae0fa6a9725abe05a6478b11f084` still used [V] | `pool::flash_swap<A,B>(cfg, pool, a2b, by_amount_in, amount, sqrt_price_limit, &Clock)` + `repay_flash_swap`; `open_position(cfg, pool, tick_lower, tick_upper)`; `add_liquidity_fix_coin(…, amount, fix_amount_a)`; `remove_liquidity(…, liquidity: u128)`; `collect_fee`; `close_position` | Cetus docs/SDK [K] |
| **Cetus integrate** (frontend wrapper) | `0x996c4d9480708fb8b92aa7acf819fb0497b5ec8e65ba06601cae2fb6db3312c3` | `0x664e941873ab88f2564ee7a4b1367d4bea554d0a6a6a7328142c02b5fc82fc78` (v18) [V] | `pool_script_v2::swap_a2b` / `swap_b2a` (entry): `(&GlobalConfig, &mut Pool<A,B>, Coin<A>, Coin<B>, by_amount_in: bool, amount: u64, amount_limit: u64, sqrt_price_limit: u128, &Clock)` [V] → direction, amount, **amount_limit = min out (by_amount_in) / max in** (`alt_label`) | Cetus SDK [K] |
| **Cetus aggregator** | `0x33ec64e9bb369bf045ddc198c81adbf2acab424da37465d95296ee02045d2b17` | `0xffd4058af7d6f6d66c335930cced8c91e38ec943e2392232aee27e8127e684e9` (v3) [V] | `router::new_swap_context_v3<From,To>(quote_id: String, max_amount_in, quote_amount_in, quote_amount_out, slippage: u64, Coin<From>, fee_rate: u32, fee_recipient: address)` → amounts, slippage, **fee_rate + fee_recipient** (must-show), From/To; `confirm_swap_v3<To>` → output coin destination; intermediate per-DEX hops → each must also match an entry or that command falls back to Generic | npm `@cetusprotocol/aggregator-sdk@1.7.6` `DEFAULT_PUBLISHED_AT.Mainnet` [V] |
| **Scallop** | `0xefe8b36d5b2e43728cc323298626b83177803521d195cfb11e15b910e892fddf` | `0x41b449cbd50bab1065d63642b156755395ecd9d010de2a8276af3eb78f6905e6` (v21) [V] | `mint::mint<T>(&Version, &mut Market, Coin<T>, &Clock)` (lend); `redeem::redeem<T>`; `deposit_collateral<T>(…, &mut Obligation, …, Coin<T>)`; `withdraw_collateral<T>(…, &ObligationKey, …, amount, …)`; `borrow::borrow<T>(…, amount, …)`; `repay<T>(…, Coin<T>, &Clock)` → amount, T, obligation id | Scallop SDK [K] |
| **Suilend** | `0xf95b06141ed4a174f239417323bde3f209b972f5930d8521ea38a52aff3a6ddf` | `0xcb4f73954ee5b1429af01cd19e4175e3a93c4df3a663a65d79912b92599eb729` (v26) [V] | `lending_market::deposit_liquidity_and_mint_ctokens<P,T>(&mut LendingMarket<P>, reserve_idx: u64, &Clock, Coin<T>)`; `redeem_ctokens_and_withdraw_liquidity`; `deposit_ctokens_into_obligation`; `withdraw_ctokens(…, amount)`; `borrow(…, amount)`; `repay(…, obligation_id, &Clock, &mut Coin<T>)` → amount, T; **`reserve_idx` must match T** (`IndexMatchesTypeArg`) | github.com/suilend [K] |
| **NAVI** (lending_core) | `0xd899cf7d2b5db716bd2cf55599fb0d5ee38a3061e7b6bb6eebf73fa5bc4c81ca` | `0xb3e30ea20b048e468ec403bce5ae63769d7b3b3ff81dbed8e4a813167bbc0089` (v27) [V] | `incentive_v3::entry_deposit<T>(&Clock, &mut Storage, &mut Pool<T>, asset_id: u8, Coin<T>, amount, …)`; `entry_withdraw_v2<T>`; `entry_borrow_v2<T>`; `entry_repay<T>`; `borrow_v2` / `withdraw_v2` (return `Balance<T>`) → amount, T; **`asset_id` must match T** | NAVI docs/SDK [K] |
| **Aftermath AMM** | `0xefe170ec0be4d762196bedecd7a065816576198a6527c99282a2551aaa7da38c` | `0x93056cd889839d7186498c5e86d3087cb79dacb08ae0e18b9b2c42ebe06d7be7` (v5) [V] | `swap::swap_exact_in<LP,In,Out>(…, Coin<In>, expected_out: u64, allowable_slippage: u64) -> Coin<Out>`; `swap_exact_out` → in, expected out, slippage (1e18 fixed-point **[U]**) | `https://aftermath.finance/api/addresses` [V] |
| **Aftermath amm_interface** | `0x0625dc2cd40aee3998a1d6620de8892964c15066e0a285d8b573910ed4c75d50` | `0x06add790729fd5637112736f6ec2ee2ffd44eff2737801823361d486a8a3476d` (v4) [V] | entry versions of the above | same |
| **Aftermath afSUI** (lsd) | `0x7f6ce7ade63857c4fd16ef7783fed2dfc4d7fb7e40615abdb653030b76aef0c6` | `0x1575034d2729907aefca1ac757d6ccfcd3fc7e9e77927523c06007d8353ad836` (v2) [V] | `staked_sui_vault::request_stake(…, Coin<SUI>, validator: address) -> Coin<AFSUI>` → amount, **validator**; `request_unstake_atomic(…, Coin<AFSUI>) -> Coin<SUI>`; `request_unstake` (delayed). Vault object `0x2f8f6d5da7f13ea37daa397724280483ed062769813b6f31e9788e59cc88994d` [V API] | same |

Not covered: Aftermath's multi-DEX router (no on-chain package in their API; a router `0x7de5de8d…` seen on chain is unattributed) → generic view.

**Sui built-in token table (phase 1):**

| Coin type | Symbol | Decimals | Status |
|---|---|---|---|
| `0x2::sui::SUI` | SUI | 9 | [V] |
| `0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC` | USDC | 6 | [V `coinMetadata`] |
| `0xd30fb3f8914efdbeb7b8e85fae1d65dc584b44a1281f66737b92bb9f03a59d06::btc::BTC` | hBTC | 8 | [V `coinMetadata`] |
| `0xdeeb7a4662eec9f2f3def03fb937a663dddaa2e215b8078a284d026b7946c270::deep::DEEP` | DEEP | 6 | [K], verify |
| `0xf325ce1300e8dac124071d3152c5c5ee6174914f8bc2161e88329cf579246efc::afsui::AFSUI` | afSUI | 9 | [K], verify |

## 6. Ethereum reference data

Ethereum mainnet. Addresses checked via Sourcify v2 (`/server/v2/contract/1/{addr}?fields=abi,proxyResolution`) and mainnet `eth_call`/`eth_getStorageAt` on 2026-11-30 [V]. Citation for each address: `https://etherscan.io/address/<addr>`.

### 6.1 Addresses

| Contract | Address | Proxy | Phase |
|---|---|---|---|
| Permit2 | `0x000000000022D473030F116dDEE9F6B43aC78BA3` | no (same code size on Base/Arbitrum/Optimism/Polygon) | 1 built-in |
| USDC (FiatTokenProxy) | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | **yes** (impl FiatTokenV2_2 `0x43506849D7C04F9138D1A2050bbF3A0c054402dd` today) | 1 built-in token, `[proxy]` tag |
| WETH9 | `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2` | no | 1 built-in |
| Universal Router v2 (v4-era) | `0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af` | no | 2b decoder |
| Universal Router v1.2 | `0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD` | no | 2b decoder (different command table!) |
| Universal Router v2 / v1.2 on **Base** (8453) | `0x6fF5693b99212Da76ad316178A184AB56D299b43` / `0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD` | no | 2b decoder [V Sourcify 8453 2026-12-02: same sources as chain 1; WETH9 `0x4200…0006` in runtime code] |
| Universal Router v1 | `0xEf1c6E67703c7BD7107eed8303Fbe6EC2554BF6B` | no | name only |
| Uniswap V3 SwapRouter | `0xE592427A0AEce92De3Edee1F18E0157C05861564` | no | 2 pack |
| Uniswap SwapRouter02 | `0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45` | no | 2 pack |
| Aave v3 Pool | `0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2` | **yes** (EIP-1967; impl `0x4295Fe69…12fCb`) | 2 pack, UPGRADEABLE |
| Aave v3 PoolAddressesProvider | `0x2f39d218133AFaB8F2B819B1066c7E434Ad94E9e` | no | name only |
| Lido stETH | `0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84` | **yes** (Aragon; impl `0x028271E3…4cDb0`) | 2 pack, UPGRADEABLE |
| Lido wstETH | `0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0` | no | 2 pack |
| Lido WithdrawalQueueERC721 | `0x889edC2eDab5f40e902b864aD4d7AdE8E412F9B1` | **yes** (OssifiableProxy) | 2 pack, UPGRADEABLE |
| 1inch AggregationRouterV6 | `0x111111125421cA6dc452d289314280a0f8842A65` | no | 2 pack (args are bit-packed `uint256`; needs custom unpack format → DECISION D11) |
| Seaport 1.6 | `0x0000000000000068F116a894984e2DB1123eB395` | no (same code size on 4 L2s) | 2 pack (EIP-712 orders first) |

Same-address-on-L2 is only established for Permit2 and Seaport 1.6 (code size match, bytecode not compared); router addresses on L2s must come from per-chain sources. Built-in phase-1 table covers chain 1 and Sepolia only; L2 USDC/WETH addresses are added to the built-in table only with a per-chain citation (DECISION D15).

### 6.2 Selectors (pack phase; phase-1 ones are in §1.3)

All computed from the deployed contract's Sourcify ABI [V]; DAI permit computed from text.

| Contract | Selector | Function | Display fields |
|---|---|---|---|
| Universal Router | `0x3593564c` / `0x24856bc3` | `execute(bytes,bytes[],uint256)` / `execute(bytes,bytes[])` | §6.4 |
| SwapRouter | `0x414bf389` | `exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))` | tokenIn, tokenOut, recipient, deadline, amountIn, **amountOutMinimum** |
| | `0xc04b8d59` | `exactInput((bytes,address,uint256,uint256,uint256))` | path (decoded token list), recipient, amounts |
| | `0xdb3e2198` / `0xf28c0498` | `exactOutputSingle(…)` / `exactOutput(…)` | **amountInMaximum** |
| SwapRouter02 (no deadline in struct) | `0x04e45aaf` / `0xb858183f` / `0x5023b4df` / `0x09b81346` | exactInputSingle / exactInput / exactOutputSingle / exactOutput | as above |
| both routers, Aave | `0xac9650d8` / `0x5ae401dc` / `0x1f0464d1` | `multicall(bytes[])` / `(uint256,bytes[])` / `(bytes32,bytes[])` | each inner call must decode against the **same** `to` (§2.7) |
| Aave v3 Pool | `0x617ba037` | `supply(address,uint256,address,uint16)` | asset, amount, onBehalfOf |
| | `0x69328dec` | `withdraw(address,uint256,address)` | asset, amount (max = "all"), **to** |
| | `0xa415bcad` | `borrow(address,uint256,uint256,uint16,address)` | asset, amount, rate mode, onBehalfOf |
| | `0x573ade81` / `0xee3e210b` | `repay(address,uint256,uint256,address)` / `repayWithPermit(…)` | asset, amount, onBehalfOf (+ permit deadline) |
| | `0x5a3b74b9` | `setUserUseReserveAsCollateral(address,bool)` | asset, on/off |
| | `0xe8eda9df` | `deposit(address,uint256,address,uint16)` (legacy alias) | as supply |
| stETH | `0xa1903eab` | `submit(address)` | value (ETH staked), referral |
| wstETH | `0xea598cb0` / `0xde0e9a3e` | `wrap(uint256)` / `unwrap(uint256)` | amount |
| Withdrawal queue | `0xd6681042` / `0x19aa6257` / `0xacf41e4d` | `requestWithdrawals(uint256[],address)` / `…WstETH` / `…WithPermit(…)` | amounts, **owner** |
| 1inch v6 | `0x07ed2379` | `swap(address,(address,address,address,address,uint256,uint256,uint256),bytes)` | srcToken, dstToken, **dstReceiver**, amount, **minReturnAmount** |
| | `0x83800a8e` / `0x8770ba91` / `0x19367472` / `0xa76dfc3b` / `0x89af926a` | `unoswap`/`unoswap2`/`unoswap3`/`ethUnoswap`/`ethUnoswap2` (bit-packed `uint256` args) | needs packed-address format (D11) |
| Seaport 1.6 | `0xfb0f3ee1`, `0x00000000` | `fulfillBasicOrder(…)` / `fulfillBasicOrder_efficient_6GL6yc(…)` | consideration paid, NFT received |
| | `0xb3a34c4c` / `0xe7acab24` / `0xa8174404` / `0xf2d12b12` | `fulfillOrder` / `fulfillAdvancedOrder` / `matchOrders` / `matchAdvancedOrders` | Blind in phase 2 unless the pack format grows nested-struct support |

Note Seaport's `0x00000000` selector: a decoder must never treat "selector all-zero" as "no calldata".

### 6.3 EIP-712 types (type hash = keccak256 of the full `encodeType` string; [V] = equal to an on-chain constant, otherwise computed)

| Type | encodeType (primary + referenced, alphabetical) | Type hash |
|---|---|---|
| EIP-2612 Permit | `Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)` | `0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9` [V USDC `PERMIT_TYPEHASH`] |
| DAI Permit | `Permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed)` | `0xea2aa0a1be11a07ed86d755c93467f4f82362b452371d1ba94d1715123511acb` |
| Permit2 PermitSingle | `PermitSingle(PermitDetails details,address spender,uint256 sigDeadline)PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)` | `0xf3841cd1ff0085026a6327b620b67997ce40f282c88a8e905a7a5626e310f3d0` |
| Permit2 PermitBatch | `PermitBatch(PermitDetails[] details,address spender,uint256 sigDeadline)PermitDetails(…)` | `0xaf1b0d30d2cab0380e68f0689007e3254993c596f2fdd0aaa7f4d04f79440863` |
| Permit2 PermitTransferFrom | `PermitTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline)TokenPermissions(address token,uint256 amount)` | `0x939c21a48a8dbe3a9a2404a1d46691e4d39f6583d6ec6b35714604c986d80106` |
| Permit2 PermitBatchTransferFrom | `PermitBatchTransferFrom(TokenPermissions[] permitted,address spender,uint256 nonce,uint256 deadline)TokenPermissions(…)` | `0xfcf35f5ac6a2c28868dc44c302166470266239195f02b0ee408334829333b766` |
| Permit2 witness | `PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,` + witness fields + `)` + referenced types incl. `TokenPermissions(…)` | per witness [U pattern from `PermitHash.sol`, not re-read] |
| USDC TransferWithAuthorization | `TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)` | `0x7c7c6cdb67a18743f49ec6fa9b35f50d52ed05cbed4cc592e13b44501c1a2267` [V] |
| USDC ReceiveWithAuthorization | same fields | `0xd099cc98ef71107a616c4f0f941f04c322d8e254fe26b3c6668db87aae413de8` [V] |

Domains [V: separator recomputed and equal to the contract's]: **Permit2** `EIP712Domain(string name,uint256 chainId,address verifyingContract)`, name `"Permit2"`, **no version**. **USDC** name `"USD Coin"`, version `"2"`, verifyingContract = proxy. **Seaport 1.6** name `"Seaport"`, version `"1.6"`.

The recogniser compares the device-computed `encodeType` string (existing `TypedData::encode_type`) with these strings; names alone are never trusted.

### 6.4 Universal Router command subset (phase 2b)

From the deployed v2 source (`0x66a9…`, Sourcify-verified): `FLAG_ALLOW_REVERT = 0x80`, `COMMAND_TYPE_MASK = 0x3f`. The repo's `main` has moved on (mask `0x7f`, new commands); pin to the deployed version.

| Byte | v2 `0x66a9…` | v1.2 `0x3fC9…` | Inputs (`abi.decode`) | Phase 2b |
|---|---|---|---|---|
| 0x00 / 0x01 | V3_SWAP_EXACT_IN / OUT | same | `(address recipient, uint256 amountIn\|Out, uint256 amountOutMin\|InMax, bytes path, bool payerIsUser)` | yes (path = token‖fee(3)‖token…) |
| 0x02 | PERMIT2_TRANSFER_FROM | same | `(address token, address recipient, uint160 amount)` | yes |
| 0x03 | PERMIT2_PERMIT_BATCH | same | `(PermitBatch, bytes sig)` | yes (Permit2 decoder) |
| 0x04 | SWEEP | same | `(address token, address recipient, uint256 amountMin)` | yes |
| 0x05 | TRANSFER | same | `(address token, address recipient, uint256 value)` | yes |
| 0x06 | PAY_PORTION | same | `(address token, address recipient, uint256 bips)` | yes (fee recipient must-show) |
| 0x08 / 0x09 | V2_SWAP_EXACT_IN / OUT | same | `(address recipient, uint256, uint256, address[] path, bool payerIsUser)` [K shape] | yes |
| 0x0a | PERMIT2_PERMIT | same | `(PermitSingle, bytes sig)` | yes |
| 0x0b / 0x0c | WRAP_ETH / UNWRAP_WETH | same | `(address recipient, uint256 amount\|amountMin)` | yes |
| 0x0d | PERMIT2_TRANSFER_FROM_BATCH | same | `AllowanceTransferDetails[]` | yes |
| 0x0e | BALANCE_CHECK_ERC20 | same | `(address owner, address token, uint256 minBalance)` [K shape] | yes (info) |
| 0x10 | **V4_SWAP** | **SEAPORT_V1_5** | v4 action plan | **Blind** (D11) |
| 0x11–0x14 | V3/V4 position manager, V4_INITIALIZE_POOL | NFT market commands | – | Blind |
| 0x21 | EXECUTE_SUB_PLAN | same | `(bytes commands, bytes[] inputs)` | yes, depth ≤ 1 |
| other | – | NFT / APPROVE_ERC20 (0x22) | – | Blind |

Constants: recipient `address(1)` = MSG_SENDER → "you"; `address(2)` = ADDRESS_THIS → "router (intermediate)"; amount `2^255` = CONTRACT_BALANCE → "router's entire balance"; token `address(0)` = ETH.

> **As implemented (phase 2b, 2026-12-02).** Table re-checked against the verified sources (§2.8 note). Changes from the table above:
> - `0x10` V4_SWAP on v2 is **decoded** (owner decision D11), v4 actions `0x06`–`0x09`, `0x0b`, `0x0c`, `0x0e`–`0x10`; every other action (liquidity, DONATE, SETTLE_PAIR, TAKE_PAIR, CLOSE_CURRENCY, CLEAR_OR_TAKE, SWEEP, WRAP, UNWRAP, 6909) reverts in `V4Router` and is Blind.
> - Exact input shapes: `SWEEP` is `(address, address, uint160)` and `PERMIT2_TRANSFER_FROM` `(address, address, uint160)` (wider values → Blind); `PERMIT2_PERMIT` is `abi.encode(PermitSingle, bytes)` (static struct inline), `PERMIT2_PERMIT_BATCH` `abi.encode(PermitBatch, bytes)`, `PERMIT2_TRANSFER_FROM_BATCH` `abi.encode(AllowanceTransferDetails[])`, `BALANCE_CHECK_ERC20` `(address owner, address token, uint256 min)`; v4 swap params are `abi.encode(struct)` (leading offset), settle/take params are flat tuples.
> - `PAY_PORTION`: `bips > 10000` → Blind (reverts on both); `bips == 0` → Blind on v1.2 only (v2 accepts it). Owner decision 2026-12-02: a `PAY_PORTION` or v4 `TAKE_PORTION` of ≤ 1% (100 bips) to a non-zero third party is headed "Fee: x% of …" with an informational `Fee` badge (rendered "Note: …", no typed confirmation); above 1% the recipient gets `PaysThirdParty`, a warning that forces the typed `yes` (since 2026-12-09; before that it was `RecipientNotSelf`). Swap output delivered to a third party gets the same badge. The share is already excluded from "You receive (at least)".
> - Outer calldata (owner decision 2026-12-02): exactly one appended 22-byte frontend tag starting `"unix"` (seen on mainnet; ms timestamp + 10 bytes) is stripped and shown as "Extra data: 22-byte frontend tag, ignored by the router". Any other trailing bytes stay Blind. Note: 0.3% of sampled UR v2 txs carry it; its origin is unidentified (not in the app.uniswap.org bundle).
> - V2 `amountIn == 0` is ALREADY_PAID ("amount already sent to the pool"); V3 exact-output paths are reversed (output token first) and shown input-first; v3 paths must be exactly `20 + 23k` bytes (the router ignores a partial trailing hop).
> - `0x11`–`0x14` (v2) and all NFT commands / `APPROVE_ERC20` (v1.2) stay Blind.

### 6.5 Digests and attestations

| Item | Definition | Status |
|---|---|---|
| ERC-8213 calldata digest | `keccak256(uint256_be32(len(calldata)) ‖ calldata)` (= Solidity `keccak256(abi.encodePacked(uint256(data.length), data))`); no chain id / domain tag | [V] formula and 3 test vectors reproduced from PR text (ethereum/ERCs PR #1639, Draft 2026-03-30, **not merged**). Test vector: ERC-20 transfer calldata (68 B) → `0x812cee5d9cc7461c04bbcd7b70af9c28b243ac5d74d3453b008b93b7dac69985` |
| ERC-8213 message / EIP-712 digests | EIP-191 digest; standard EIP-712 digest | same |
| ERC-8176 schema UID | `0xe023eef113c1670774801c34b377fdf612dd8a4d2fa92fe382e15bd91fafb5c2` = `keccak256(abi.encodePacked("bytes32 descriptorHash", address(0), true))` | [V on-chain SchemaRegistry `0xA7b39296258348C78294F95B872b282326A97BDF`] |
| EAS contract | `0xA1207F3BBa224E2c9c3c6D5aF63D0eb1582Ce587`, `VERSION()` = `"0.26"` | [V] |
| Offchain attestation domain | name **`"EAS Attestation"`**, version `"0.26"`, chainId 1, verifyingContract = EAS. (The contract's own `getDomainSeparator()` uses name `"EAS"` and is for on-chain delegated attestations; **do not use it**.) | [V ERC text; separator computed] |
| Offchain type | `Attest(uint16 version,bytes32 schema,address recipient,uint64 time,uint64 expirationTime,bool revocable,bytes32 refUID,bytes data,bytes32 salt)` → `0x258b757fc37a6699a984f4be01258122f834200374b34b4457b6db0dd0f71132`; `version` must be 2; `data = abi.encode(descriptorHash)` | [computed; rules from ERC] |

## 7. Non-goals

- On-device network access, RPC, simulation, or balance checks.
- Decoding every contract: unknown ETH calls stay Blind.
- Proving ETH proxy implementations or contract state.
- Trusting host-supplied names, ENS, ABIs, 4byte signatures or simulation results.
- Full ERC-7730 interpreter in phases 1–2 (only a compiled subset; on-device subset compiler in phase 3).
- Sui packages verified *semantically* (bytecode proves types, not intent).
- Bitcoin script/PSBT clear signing beyond today's Send BTC (deferred, D8).
- Multisig/Safe `execTransaction` nested decoding (Blind unless a later pack covers it).
- Legacy/EIP-2930 tx types in phase 1 (D7).
- Hiding complexity: the device will refuse rather than summarise when a review exceeds 30 pages.

## 8. Test plan

| Area | Vectors / method | Where |
|---|---|---|
| ABI decoder | proptest: random values for 40 type shapes encoded with `alloy-dyn-abi` (already a dev-dep), decoded with ours; malformed offsets/lengths must error | `crypto-tests/tests/abi_alloy.rs` |
| Selectors & type hashes | compute every §6 selector / §6.3 type hash with `alloy-primitives::keccak256`; assert equal to built-in constants | `crypto-tests/tests/clear_eth_tables.rs` |
| RLP tx decode | round-trip vs `alloy-consensus::TxEip1559` (random txs incl. access lists); reject non-canonical encodings (leading zeros, long-form short lengths) | `crypto-tests/tests/eth_alloy.rs` (extend) |
| EIP-712 recognisers | Permit/Permit2/USDC typed data built with `alloy-sol-types` `sol!` structs (add dev-dep); digest equality + recogniser output; spoofed name with wrong typestring → Generic | `crypto-tests/tests/eip712_alloy.rs` (extend) |
| Built-in decoders | golden review text for each §1.3 row, including unlimited, zero (revoke), unknown token, value-to-contract | `src/crypto/clear/tests.rs` (runs in crypto-tests) |
| Sui PTB analyzer | PTBs built with `sui-transaction-builder` 0.4 (already a dep) for: transfer, split+transfer, pay::*, stake, unstake, generic call with coin by value, FundsWithdrawal, sponsored gas; golden review text + leaving totals | `crypto-tests/tests/sui_ptb.rs` |
| Sui object digests | frozen mainnet vectors: object BCS + digest fetched via GraphQL (live test `#[ignore]`, like `eth_live.rs`), checked offline every run | `crypto-tests/tests/sui_objects.rs` |
| Framework signatures | live test: query 0x2/0x3 function params and compare to the built-in decoder table | `crypto-tests/tests/sui_live.rs` (`#[ignore]`) |
| Pack format | golden packs produced by the pipeline (Python/TS) and verified by Rust; tamper tests (bit flips in each field, wrong proof index, rollback, expiry, collision) | `crypto-tests/tests/packs.rs` |
| Pagination invariant | every golden review → `paginate` → ≤ 13 rows × 34 cols, no char lost (existing test generalised) | `display.rs` tests |
| Fuzzing | `cargo fuzz` targets: ABI, RLP, PTB analyzer, pack decode, (phase 3) ERC-7730 JSON, Move bytecode | `crypto-tests/fuzz/` (host only) |
| Bridge | parse/state-machine unit tests for v2 methods and `blob_put`; fake-device tests in `tools/wallet-bridge` (`python3 -m unittest`) | `bridge.rs`, `tools/wallet-bridge/` |
| Hosted emulator | extend "Bridge self-test" menu with: unlimited approve, Permit2 PermitSingle, ERC-20 transfer, blind ETH (setting off → refused; on → blind screen), Sui stake, Sui generic call, pack install signed by a **hosted-only test key** (`cfg(feature="hosted")`), expired pack | `actions.rs::bridge_self_test` |
| Hardware | one manual run per release: sign each self-test sample on a Precursor, check timing (< 2 s decode) and page count | release checklist |

## 9. Open decisions

| # | Decision | Recommendation |
|---|---|---|
| D1 | Blind-sign setting: persistent, or auto-off after one use / 1 hour? | auto-off after 1 hour |
| D2 | Who holds the 2-of-3 pack keys, and ship user-added signers in phase 2 or later? | 3 maintainers on separate offline devices; user signers in phase 2 |
| D3 | Entry expiry: ETH 90 d / Sui 365 d / tokens 365 d? | as stated |
| D4 | Store function name in EVM entries so the device re-derives the selector? | yes (+~20 B/entry) |
| D5 | `pack_list` without on-device approval (reveals installed protocols to host)? | yes; it's no more than the host already sees |
| D6 | Cache public addresses (needed for "recipient is you" before unlock) vs unlock before review | cache |
| D7 | Accept legacy (type 0, EIP-155) / EIP-2930 txs? | no in phase 1; revisit on demand |
| D8 | BTC PSBT `sign_transaction`? | defer; not needed for clear signing or Hashi |
| D9 | Per-request pack entries (companion attaches them to `sign_transaction`): use once, or offer to store? | use once + offer to store |
| D10 | Sui packs: entries for every still-callable version, or latest N (e.g. 3)? | latest 3 + `Name` entries for all others |
| D11 | Universal Router `V4_SWAP` and 1inch bit-packed args: build custom decoders or leave Blind? | Blind at first; V4_SWAP next |
| D12 | Fluid package IDs: now taken from the fluid.io app's own SDK config and cross-checked on chain (2026-12-02); Hashi deposit-address verification | Fluid pack built (`sources/fluid.json`); written confirmation from Fluid still welcome; Hashi deposit check after phase 2 |
| D13 | Allow Sui Generic view with blind signing off? | yes (typed `yes`); §1.5.2 explains why |
| D14 | Adopt ERC-8213 digest while still a Draft PR? | yes, label it "ERC-8213 draft"; also always show the signing hash |
| D15 | EVM chains accepted by `sign_transaction` | 1 + Sepolia in phase 1; L2s (10, 8453, 42161, 137) once built-in tables have cited per-chain addresses |

## Sources

Beyond those listed in the research doc:

- Wallet code read: `apps/vault/src/crypto/{bridge.rs,display.rs,eth/{tx.rs,signer.rs,eip712.rs,rpc.rs},sui/{transaction.rs,rpc.rs}}`, `apps/vault/src/actions.rs` (`show_paged`, `bridge_outcome`), `apps/vault/tools/wallet-bridge/README.md`, `apps/vault/crypto-tests/Cargo.toml`, `services/pddb/src/api.rs` (key/dict name limits).
- Sui SDK: `sui-sdk-types-0.4.0/src/transaction/mod.rs` (`Input`, `FundsWithdrawal`, `WithdrawFrom`, `ValidDuring{chain}`, `GasPayment`), `src/object.rs`, `src/hash.rs`; `sui-crypto-0.4.0/src/bls12381.rs` (`verify_checkpoint_summary`), `Cargo.toml` (`bls12381` → `blst`). Local checkout of sui-rust-sdk is at tag 0.3.1; the vault builds against crates.io 0.4.0.
- Sui mainnet GraphQL `https://graphql.mainnet.sui.io/graphql` (2026-11-30): 0x2 v62 `pay`/`coin`/`transfer`/`balance`, 0x3 v34 `sui_system` signatures; all package IDs in §5; `coinMetadata` for USDC and hBTC.
- Hashi: https://github.com/MystenLabs/hashi (`design/docs/reference/networks.mdx`, `crates/hashi/src/constants.rs`, commit d9f351a); https://theblock.co/news/defi/2026-11-19-bitcoin-finance-protocol-hashi-goes-live-on-sui-mainnet-443608
- Fluid on Sui: https://crypto.news/sui-brings-bitcoin-lending-to-mainnet-through-hashi-and-fluid/ (identity); package IDs from on-chain data only.
- Cetus aggregator: npm `@cetusprotocol/aggregator-sdk@1.7.6` `dist/index.js`. Aftermath: https://aftermath.finance/api/addresses
- Ethereum: Sourcify v2 `https://sourcify.dev/server/v2/contract/1/{addr}?fields=abi,proxyResolution`; Etherscan `https://etherscan.io/address/{addr}`; mainnet RPC reads (block 26,529,449) for proxy slots, `PERMIT_TYPEHASH`, `DOMAIN_SEPARATOR`, EAS `VERSION()` and SchemaRegistry `getSchema`.
- Universal Router: Sourcify-verified source of `0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af` (`Commands.sol`, `Dispatcher.sol`) and `0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD`.
- ERC-8213: https://patch-diff.githubusercontent.com/raw/ethereum/ERCs/pull/1639.diff ; ERC-8176: https://raw.githubusercontent.com/ethereum/ERCs/master/ERCS/erc-8176.md

## 10. Decisions (owner, 2026-11-30)

These override the recommendations in §9.

| # | Decision |
|---|---|
| D1 | Blind signing stays enabled once turned on; no auto-off. Every blind request still shows the blind-sign warning and can be rejected. |
| D2 | Two signing paths: (a) users can run their own pack-signing stack and add its key on the device (user signers ship in phase 2); (b) a public Dendritic pack-signing service that runs in an attested enclave (e.g. Sui Nautilus / AWS Nitro), publishing the code measurement so anyone can verify what built and signed each pack. The firmware-embedded key set is replaced by "enclave-attested service key + user-added keys"; key rotation and how the device pins the enclave key are to be specified. |
| D3 | Entries are valid for 60 days. The extension refreshes packs in the background. After 60 days the device still decodes with the entry, but every review it appears in is headed "OLD PACK: expired N days ago, labels may be out of date" and needs the typed confirmation. After 180 days the entry is no longer used: the review falls back to the generic or blind view. Device time comes from its RTC; if the clock is unset, entries are treated as old. |
| D5 | Yes: `pack_list` needs no on-device approval. |
| D6 | Cache public addresses in the PDDB outside the wallet password, so reviews can show "recipient is you" and `get_accounts` works without the password. Accepted risk: someone holding the unlocked device can see the addresses (not spend). |
| D7 | No. Phase 1 accepts EIP-1559 (type 2) only. Revisit only if a real need appears. |
| D8 | Support BTC PSBT (BIP-174) signing, delivered with the extension phase (Bitcoin dapps' signPsbt, Sparrow/Electrum interop, multisig later). |
| D10 | Packs cover the latest version of each Sui protocol. Packs also list every older package ID of a protocol, so when a transaction calls an older version the device warns "Newer version of <protocol> exists" and requires confirmation. |
| D11 | Decode both: Uniswap Universal Router `V4_SWAP` and 1inch packed arguments. |
| D12 | Owner will obtain Fluid package IDs from Fluid if they can't be confirmed from public sources. |
| D13 | Yes: the generic Sui view (decomposed MoveCalls) is allowed with blind signing off. |
| D14 | Adopt the ERC-8213 calldata digest, labelled "ERC-8213 draft", always shown alongside the real signing hash. |
| D15 | Ethereum mainnet (1) and Base (8453), plus their testnets (Sepolia 11155111, Base Sepolia 84532). Solana later. |
