# Hashi deposit addresses on the device

**Goal.** The Precursor derives a Hashi (hBTC) deposit address itself, so
malware on the computer cannot show you its own address instead.

To deposit BTC into Hashi, you send it to a Taproot address that is specific to
your Sui address. If a compromised computer substitutes its own address, the
BTC is gone. The device now:

- computes that address from Hashi's keys and the wallet's own Sui address;
- shows it on the device screen with a QR code;
- labels a matching output in any Bitcoin transaction it signs.

Sources were read as data, at these revisions:
- MystenLabs/hashi (main, Dec 2026);
- MystenLabs/fastcrypto rev `f80bdba4…` (the rev Hashi pins).

Paths below are relative to those repositories.

## 1. Derivation (research)

### 1.1 Descriptor

The deposit address is built in `crates/hashi-types/src/bitcoin/taproot.rs`
(`compute_taproot_descriptor`), and called from `crates/hashi/src/deposits.rs:440-470`:

```
tr(NUMS, { multi_a(2, G, h), and_v(v:older(seq), pk(h)) })
```

| Element | Value |
|---|---|
| `NUMS` | BIP-341 unspendable internal key `50929b74…803ac0` (`taproot.rs`). Key-path spend is impossible. |
| `G` | The guardian's x-only BTC key, listed first in `multi_a`. |
| `h` | The per-recipient child of the committee's MPC key (§1.2). |
| `seq` | `HASHI_MPC_RECOVERY_DELAY_SECONDS` = 60 days, as a BIP-68 time lock: `(1<<22) \| 5 184 000/512` = `4 204 429`, which encodes as the script push `03 8d2740`. |

Leaf scripts:

- leaf 0: `20 <G> ac 20 <h> ba 52 9c` (2-of-2: guardian + MPC).
- leaf 1: `03 8d2740 b2 69 20 <h> ac` (MPC alone after 60 days).

Both leaves sit at depth 1. From there:

- `TapLeaf` = tagged hash over `c0 ‖ len ‖ script`.
- The Merkle root is `TapBranch` over the two leaf hashes, sorted.
- The tweak is `TapTweak(NUMS ‖ root)`.
- The output key is `Q = lift_x(NUMS) + tweak·G`.
- The address is bech32m, witness v1. The HRP is `bc` (mainnet), `tb` (Signet) or `bcrt` (regtest).

### 1.2 Recipient → child key

The recipient's Sui address (32 bytes) is the derivation path
(`crates/hashi-types/src/bitcoin/mod.rs`: `DerivationPath = sui_sdk_types::Address`).
It enters only through the key tweak; there is no recipient leaf. A change
address uses the all-zero path (`normalized_derivation_path`).

The child key comes from fastcrypto
`fastcrypto-threshold/src/threshold_schnorr/key_derivation.rs` (`derive_verifying_key`):

```
t = HKDF-SHA3-256(ikm = x(vk) ‖ sui_address, salt = "", info = "", L = 64)
    read big-endian, reduced mod n
h = vk + t·G           (used x-only, BIP-340)
```

The HKDF is `fastcrypto/src/hmac.rs:120-136`. An empty salt is the same as
HashLen zero bytes.

### 1.3 Key encodings (the trap)

- **The MPC key `vk`** is stored on chain as `vector<u8>`
  (`packages/hashi/sources/committee/committee_set.move:93`). It is in
  **arkworks compressed** form, not SEC1:
  - bytes 0-31 are x, little-endian;
  - byte 32 is a flag: `0x00` if y ≤ (p−1)/2, `0x80` if y > (p−1)/2, `0x40` for infinity.

  See the doc comment in fastcrypto `groups/secp256k1.rs`. The CLI parses it the
  same way (`crates/hashi/src/cli/commands/deposit.rs:63-88`; fetched in
  `cli/client.rs:523-536`).
- **The guardian key** is 32-byte x-only, read from the Hashi config field
  `guardian_btc_public_key` (`cli/client.rs:523-536`).

### 1.4 Where the keys live; rotation

- **MPC key.** It is set at genesis DKG. Every reconfiguration asserts
  `self.mpc_public_key == mpc_public_key` (`committee_set.move:485-503`).
  Resharing keeps the same group key (`design/docs/reconfiguration.mdx:123-140`).
  It is fixed for a deployment.
- **Guardian key.** It is set in `finish_publish` (`packages/hashi/sources/hashi.move:80-102`).
  `update_epoch_config` refuses to change it
  (`tests/update_epoch_config_tests.move:384-389`, `test_pinned_key_is_refused`).
  Rotating the guardian's key-pair holders re-deals shares of the *same* key
  (`design/docs/guardian.mdx:70-72`).
- **Networks.** Hashi testnet pairs Sui Testnet with **Bitcoin Signet**
  (package `0x5e0b99c3…dc68485`). Mainnet is package `0xd30fb3f8…a59d06`.
  Hashi does not run on Testnet4.

Both keys are therefore stable for the life of a deployment. Only a redeploy,
meaning a new package with new keys, changes them, and a new set of signed keys
handles that.

### 1.5 Test vectors

`crates/hashi-types/src/bitcoin/fixtures/deposit-address-vectors.json`, which
Hashi's own `taproot.rs:485` test checks. It has 16 cases:

- MPC key flag `0x00` and `0x80`;
- the zero path and random paths;
- addresses for mainnet, Signet and regtest.

It is copied unchanged (Apache-2.0) to
`crypto-tests/tests/data/hashi/deposit-address-vectors.json`. Every child key
and every address is reproduced by `crypto/btc/hashi.rs`, and independently by a
Python prototype during research.

## 2. Design: signed pack entry

The device cannot read Sui state. It takes Hashi's two keys from a **display
pack**, signed by a pack signer the user trusts (the same trust path as clear
signing; see `crypto/clear/pack.rs`). The pack format gains two **appended**
variants, so existing packs and binding ids are unchanged:

```rust
Binding::HashiDeposit { btc_network: u8 }          // 0 mainnet, 1 Signet, 2 regtest
EntryBody::HashiDepositKeys {
    package: [u8; 32],      // the Hashi package these keys belong to
    mpc_key: Vec<u8>,       // 33 bytes, arkworks, exactly as on chain
    guardian_key: [u8; 32], // x-only
}
```

- **Validation at install.** The MPC key must decode (33 bytes, flag
  `0x00`/`0x80`, x on the curve), and the guardian key must be on the curve.
  A mismatched binding and body is refused.
- **Freshness.** Pack freshness applies as for any other entry:
  - Fresh;
  - Old (warned on screen);
  - Stale (more than 180 days): refused.
- **Builder.** `tools/clear-signing-packs/build_pack.py` has the kind
  `"hashi_deposit"`. Its fields are `btc_network` (`mainnet`/`signet`/`regtest`),
  `package`, `mpc_public_key` (hex, arkworks) and `guardian_btc_public_key`.
  `sources/hashi-deposit-test.json` uses the **vector** keys, for the emulator
  and tests only.

### Device behaviour

The device derives the address from the pack keys and the wallet's cached Sui
address for its current account (`Receive › Sui` caches it).

- **Receive › Bitcoin › "Deposit to Hashi (hBTC)"** shows:
  - the wallet and network;
  - "For your Sui address 0x…";
  - the deposit address, then its QR code;
  - the pack source line, plus an age warning if the pack is old.
- **Send BTC.** If the recipient script equals the wallet's Hashi deposit
  script, the review adds "Hashi deposit -> hBTC for your Sui address 0x…".
- **sign_psbt.** The same label appears under any matching output
  (`psbt::label_outputs`).
- **Bridge `hashi_deposit_address {network?}`.** The device shows the address,
  asks Yes/No, and returns
  `{address, sui_address, network, deployment, pack: {signer, seq, fresh_until}}`.
- **Deployment.** Every screen above, and the output label, names the Hashi
  deployment as a short package ID (`hashi::deployment_id`, e.g. `0x5e0b…8485`).

A deposit to *another* Sui address's Hashi address gets no label. It shows as an
ordinary foreign output, which is the safe default.

## 3. Owner decisions

Decided 2026-12-05.

1. **Who signs the real `HashiDepositKeys` entries.** The stage-1 offline pack
   key. Before signing, the reviewer checks the keys against two sources, the
   on-chain committee set and config objects and the Hashi CLI's `deposit`
   address output, and refuses to sign unless both agree. *Status: process
   only; applies before real funds.*
2. **Redeploys.** Done.
   - Revocation stays the main tool: a new pack revokes the old entry.
   - Each `HashiDepositKeys` entry must also carry its own `expires_at`, the
     date by which a reviewer re-checks the keys against the chain. This is a
     backstop for a device that never receives the revocation.
     - `validate_entry` refuses an entry without one.
     - `build_pack.py` refuses a `hashi_deposit` source entry without one.
     - The entry is used until min(entry expiry, pack expiry), with the usual
       "OLD PACK" grace period.
   - The screens name the deployment (see §2).
3. **The Sui side of a deposit.** Done.
   - **The device remembers deposits it signs.** When it signs a Bitcoin
     transaction with an output to the wallet's own deposit address (from the
     device's Send screen or `sign_psbt`), it stores the txid, output number,
     amount, Sui address and deployment. Up to 32 records are kept, in the
     `crypto.hashi.deposits` preference.
   - **The Sui review checks the deposit request.** It recognises Hashi's
     `utxo::utxo(UtxoId, u64, Option<address>)` (`sui_ptb::is_hashi_utxo`) and
     checks it:
     - **No recipient.** Hashi then mints no hBTC (the BTC goes into its pool).
       Badge "NO hBTC MINTED", typed confirmation.
     - **Recipient not this wallet.** The existing "Recipient is not your
       account" badge and "PAYS OUT TO AN ADDRESS THAT IS NOT YOURS", plus a line "hBTC is minted to someone else".
     - **This device signed the outpoint.** The amount and recipient must match
       the record: "OK: matches the BTC deposit this device signed (not proof it
       was broadcast)". Records are saved at signing, not at broadcast.
       Otherwise there is a badge "DEPOSIT DIFFERS FROM THE BTC YOU SENT", with
       what differs, and a typed confirmation.
     - **Outpoint unknown** (BTC sent from another wallet). The review says
       "BTC side not signed on this device: not checked". No warning.
   - The deployment is not compared with the call's package: a Hashi upgrade
     changes the package ID the call targets without changing the keys.
   - **Which entries get the check** (review fix, 2026-12-06). The device
     recognises the deposit request by a pack `Constructor` entry with
     protocol `"Hashi"` and the `utxo::utxo` shape, which any trusted signer
     can claim. So the check is split:
     - The warnings (no recipient, minted to someone else) apply to any such
       entry: they only add caution.
     - The comparison with the deposits this device signed, the only part
       that can print "OK: matches", runs only when the entry's signer also
       signed an installed, not-stale `HashiDepositKeys` entry (any
       network): the signer the device already trusts for where BTC goes.
       Otherwise the review says "BTC side not checked: this entry is not
       from the signer of your Hashi deposit keys".
     - Keying on the package was rejected: as above, an upgrade changes the
       call's package, and the test keys name a different package than the
       mainnet Hashi calls in the test fixtures, so a package match would
       either break on upgrade or make the tests meaningless.
4. **Other recipients.** Not offered, deliberately. Another account on this
   device would be a safe later addition.
5. **Testnet4.** Unchanged. The device says "Hashi does not run on Bitcoin
   Testnet4".
