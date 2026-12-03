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

A source that still has `TODO` placeholders (a `draft.py` output) is refused;
`--allow-draft` builds it anyway for local experiments, never for release.

## Drafting and maintaining Sui sources (stdlib only, needs network)

`draft.py` writes a new source from chain data. Every function a transaction
can call (public or entry) becomes a `call` entry with `params`, `returns` and
`type_args` from Sui mainnet GraphQL. TxContext is dropped (never a PTB
argument), `String`/`ascii::String` become `string`, `object::ID` becomes
`address`, and `Option` of a pure value becomes `option`. The protocol, names,
every `intent` and every `fields` list are left as `TODO` for a reviewer
(see `docs/pack-program.md` §3.4).

```sh
python3 draft.py 0xd30fb3f8…9d06 -o drafts/hashi.json          # by package id
python3 draft.py @mvr/core --module app_record -o drafts/mvr.json # by Move Registry name
python3 draft.py --check sources/hashi.json --check sources/fluid.json
```

- An MVR name is resolved through `mainnet.mvr.mystenlabs.com`
  (`/v1/resolution/<name>`, latest version), and its git source is recorded in
  `notes` for the reviewer. The name itself never becomes a device label.
- `notes` lists what the device format can't express, such as an argument
  whose type is a bare type parameter `T`. A reviewer also sets `by:
  "returned"` by hand where an object goes in and comes back (chain data says
  `value`).
- `--check` compares an existing source's signatures with the chain and exits 1
  on any difference. Run it before signing.

`watch_versions.py` reports protocol upgrades. For every package a source binds
to, it fetches the package's version history. A source is **behind** when the
newest version isn't one it covers; frontends move to the new version and the
device would fall back to the generic view. It also lists older version IDs
the source doesn't name (owner D10). Exit status: 0 up to date, 1 behind,
2 lookup failed. Meant for a daily CI job that opens a pull request.

```sh
python3 watch_versions.py sources/*.json
```

Tests (offline, recorded GraphQL fixtures): `python3 -m unittest discover -s tests`.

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
