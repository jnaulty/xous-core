# Clear-signing display packs

Builds the signed packs that `vault` uses to describe contract calls on its
review screens (spec: `../../docs/clear-signing-spec.md` §2). A pack only
changes how a request is **displayed**; it cannot sign or move funds.

## Sources

`sources/<protocol>.json` holds hand-reviewed records, one per function, with
notes on where every fact came from. Present:

| Protocol | Covers |
|---|---|
| Hashi (Sui) | `withdraw::request_withdrawal`, `withdraw::cancel_withdrawal`, `deposit::deposit` and the `utxo::utxo_id` / `utxo::utxo` constructors; names for the package and the shared `Hashi` object |
| Fluid (Sui) | Vaults: `user::operate` (collateral deposit/withdraw, debt borrow/repay, "all"), `init_position`, `close_position`, `position::share`, `liquidate` (flagged high risk), the `structs::{positive,negative,max,none}` constructors and the oracle's `view::get_exchange_rate_operate`. Lending: `user::deposit`/`mint`/`redeem`/`withdraw` and their limit variants. Names for the four packages, the hBTC/USDC vault, reserves, registries and oracle objects; the fUSDC token. IDs from the fluid.io app's SDK config (see the notes in the file) |

## Build

```sh
pip install pynacl
# emulator / tests: the public test key (seed = 32 x 0x42)
python3 build_pack.py --test-key --series 1 --seq 1 --issued-at 1796083200 \
    --title "Hashi (test)" -o out/hashi.bcs sources/hashi.json
python3 build_pack.py --test-key --series 2 --seq 1 --issued-at 1796169600 \
    --title "Fluid (test key)" -o out/fluid.bcs sources/fluid.json

# your own signer (owner decision D2)
python3 build_pack.py --keygen my-pack.key          # prints the public key
python3 build_pack.py --key my-pack.key --series 1 --seq 1 --issued-at $(date +%s) \
    --title "My packs" -o out/my.bcs sources/hashi.json
```

The output is the exact `pack_install` blob; a `.json` index (binding ids,
SHA-256) is written beside it. The same inputs give the same bytes.

## Install

```sh
cd ../wallet-bridge
python3 precursor_wallet.py signer-add --name "My packs" <public key hex>   # once; type "trust" on the device
python3 precursor_wallet.py pack-install ../clear-signing-packs/out/my.bcs
python3 precursor_wallet.py pack-list
```

The device trusts: keys the user added on the device, the firmware-pinned
pack service key (none pinned yet), and in hosted (emulator) builds only, the
test key.

## Rules the device enforces

- Signature from a trusted signer; Merkle proof for every entry; canonical BCS.
- `seq` never goes down per (signer, series); `revoked` and `min_valid_seq` delete old entries.
- Entries are fresh for 60 days. Up to 180 days they still decode but the review
  says "OLD PACK" and needs a typed confirmation; after that they are ignored (D3).
- No entry may describe the Sui framework (`0x1`/`0x2`/`0x3`) or a built-in token.
- Every coin passed by value must have an Amount field; every argument without a
  field is still listed under "Other arguments".
- If a call does not match its entry (argument count, pure encodings), the review
  falls back to the generic view with "Pack entry does not match call".
