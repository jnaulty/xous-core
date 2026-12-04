# Precursor wallet bridge (protocol v2)

Lets a computer ask the Precursor's `vault` app (built with `--feature crypto-wallet`)
to share addresses and sign messages, EIP-712 typed data and transactions. Every
signing request is decoded and shown on the device ("clear signing", see
`../../docs/clear-signing-spec.md`) and must be approved there, with the wallet
password.

This is the device-side foundation for dapp integration (a desktop
WalletConnect companion or a browser extension would speak this protocol).

## Transport

CTAPHID vendor commands on the vault's existing FIDO2/U2F USB HID interface, so
no USB mode switch is needed and FIDO keeps working. One CTAPHID message carries
one UTF-8 JSON document (max 7609 bytes).

| Command | Byte | Payload (host → device) | Reply |
|---|---|---|---|
| WALLET_REQUEST | `0x75` | request JSON | result JSON (`get_info`) or `{"v":1,"status":"pending","request":<id>}` |
| WALLET_POLL | `0x76` | `{"v":1,"request":<id>}`, or `{"v":1,"request":<id>,"cancel":true}` | `pending` / `ok` + `result` / `rejected` / `error` |

The device never blocks the USB thread on the user: it queues the request, the
UI asks for approval, and the host polls (every ~0.5 s). One request at a time;
a second one while busy gets `{"status":"error","error":"busy"}`.

A finished result stays readable: repeated polls return it again until the next
request replaces it, so a reply lost on the wire can be fetched again.

Cancel: a poll with `"cancel":true` drops the request. If the device has not
shown it yet, it is dropped at once. If it is on screen, the device stops before
asking for the password (or, if the user already signed, does not send the
result) and later polls answer `error: cancelled`. A request also expires after
10 minutes (`error: expired`) with the same effect. The device cannot close a
screen it is showing, so it stays `busy` until the user dismisses it.

Browsers cannot use this directly: WebHID blocks the FIDO usage page. Use a
native helper (python-fido2, Rust `ctaphid`, etc.).

### Hosted emulator: Unix socket

The hosted emulator has no USB. Hosted builds of the vault (`--feature
crypto-wallet`, `hosted` only; device images do not contain this code) also
listen on a Unix stream socket at `$VAULT_BRIDGE_SOCK`, default
`/tmp/vault-bridge.sock` (a stale file there is removed at startup). The
commands and JSON are exactly the CTAPHID ones, framed as:

```
request:  cmd u8 (0x75 | 0x76) ‖ len u32 LE ‖ payload (UTF-8 JSON)
response: len u32 LE ‖ payload   (the bytes the CTAPHID path returns)
```

Any number of round trips per connection; each connection is served on its own
thread, and all of them share the device's single request slot (`busy` applies
across connections and USB). Requests go through the same queue and on-screen
approval as USB. An unknown command byte gets `{"status":"error","error":"bad_command"}`;
a frame longer than 1 MiB or a truncated frame closes the connection. Payloads
over 7609 bytes are answered with `too_large` as on USB, so use `blob_put` for
large transactions here too.

## Requests

```json
{"v": 1, "method": "<method>", "params": {...}, "origin": "https://app.example.org"}
```

`origin` is optional and shown on the device labelled *reported by host,
unverified* — the device cannot check it.

| Method | Params | Result |
|---|---|---|
| `get_info` | – | `{device, app, protocol, methods, chains, pack_signers:[{name, fingerprint, builtin}], pack_refresh:true}` (immediate, no approval; `pack_signers` are the display-pack signers this device trusts, `builtin` false for ones the user added) |
| `get_accounts` | `chain`: `eth` \| `btc` \| `sui` | `{chain, accounts:[address], public_keys?:[hex], account}` (btc also `network`). `account` is the wallet's current account number (BIP-44/84 `a'`), changed on the device under Receive > Account |
| `show_address` | `chain`, `address` (required) | no password. The device shows that address (grouped in fours, and as a QR code), its wallet, path and public key, then asks "Does it match the address on your computer screen?". Yes: `{chain, address, public_key, path, wallet, matches: true}`; No: `rejected`. An address that no wallet on the device has: `wrong_account`, and the device warns that it is NOT its own. Bitcoin only: `index` (u32 < 1,000,000) and `change`? (bool, needs `index`) name `m/84'/c'/a'/{0\|1}/index`; the device derives it from the cached account xpub (no password) and the result adds `index`, `change`, `account` |
| `get_xpub` (v2) | `chain: "btc"`, `account`? (default: the wallet's current one), `address`? (picks the wallet) | Yes/No on the device after a warning that the xpub reveals every address and balance of the account. `{xpub, fingerprint, path, account, network, descriptors: {receive, change}}`: `xpub` is base58check with `xpub` (mainnet) or `tpub` (Testnet4, Signet, Regtest) version bytes; `fingerprint` the 8-hex master key fingerprint; descriptors `wpkh([fp/84h/ch/ah]xpub/0/*)#checksum` and `.../1/*#checksum` (BIP-380 checksums, as Bitcoin Core prints them) |
| `hashi_deposit_address` (v2) | `network`? (the Bitcoin network the host expects; `network_mismatch` if the device is on another), `address`? (picks the wallet) | The device derives the wallet's Hashi (hBTC) deposit address itself, from Hashi's MPC and guardian keys in an installed signed display pack (`HashiDepositKeys`, see `apps/vault/docs/hashi-deposit.md`) and the wallet's own Sui address, shows it, and returns it after Yes. `{address, sui_address, network, pack: {signer, seq, fresh_until}}`. Errors: `hashi_unsupported_network` (Testnet4), `hashi_unavailable` (no pack entry for this network, stale pack, or the wallet's Sui address not yet known) |
| `sign_message` | `chain`, `message_hex` (0x-hex, ≤ 2048 bytes), `format` (btc only: `bip322` default, or `legacy`), `address`? | `{address, signature}` |
| `sign_typed_data` | `chain: "eth"`, `typed_data`: EIP-712 v4 JSON, `address`? | `{address, signature}` |
| `blob_put` (v2) | `blob` (SHA-256 hex of the whole payload), `offset`, `total`, `data_b64` | `{received}` (immediate, no approval) |
| `sign_transaction` (v2) | eth: `chain`, `tx_hex` (unsigned EIP-1559 payload `0x02 ‖ rlp(...)`) or `blob` | `{address, raw_tx, tx_hash}` (signed, **not** broadcast) |
| | sui: `chain`, `tx_b64` (TransactionData BCS) or `blob`; optional `objects_b64: [...]` or `objects_blob` (owned objects the tx uses, so amounts can be shown and checked against the tx's digests) | `{address, signature, digest}` |
| `sign_psbt` (v2) | `chain: "btc"`, `psbt_b64` (BIP-174 **v0**) or `blob`; `finalize`? (default true); `address`? | `{psbt_b64, signed_inputs: [i], txid?, tx_hex?}`. Signs (SIGHASH_ALL, BIP-143) every input that is the wallet's: its `witness_utxo` pays to the P2WPKH key `m/84'/c'/a'/0/0`, or to any key whose `bip32_derivation` entry has the wallet's master fingerprint and a path `m/84'/c'/a'/{0\|1}/i` (i < 1,000,000, current account and network) that the device re-derives and checks. Each input is signed with its own key. Outputs to such keys show as "back to you (address #i / change address #i)"; PSBTs from watch-only descriptor wallets (Bitcoin Core, Sparrow) carry these entries. `txid`/`tx_hex` (network tx, **not** broadcast) only when `finalize` and every input was the wallet's. Review: each input (amount, prevout, "yours" or "NOT yours"), each output (address, amount, "change: back to you"), you send / fee / ~fee rate / change; typed `yes` when any input isn't the wallet's, the fee is over 10% of the amount sent, or over 0.002 BTC |

Version: requests carry `"v":1` or `"v":2`; `blob_put`, `sign_transaction` and
`sign_psbt` need `"v":2`. `get_info` lists `"protocols":[1,2]` and the accepted EVM chain ids
(Ethereum 1, Base 8453, Sepolia 11155111, Base Sepolia 84532).

Large payloads: one CTAPHID message holds 7609 bytes. Upload anything bigger
with `blob_put` (chunks in order, ≤ 256 KiB in total, RAM only), then pass its
name as `blob`. `objects_blob` is the objects concatenated as
`u32 little-endian length ‖ object BCS`. Staged blobs are dropped when the next
request is submitted.

Optional `address` (sign_message, sign_typed_data, eth sign_transaction): the
account the host expects to sign. With several wallets it selects the one whose
remembered address matches; if none matches, or the unlocked key's address
differs, the device answers `wrong_account` and signs nothing. Sui transactions
use the transaction's sender the same way. Whichever wallet is used, the first
review page names it ("Signing with wallet: ...").

Only wallets that list the request's chain among their networks (Ethereum,
Sui, Bitcoin; set when the wallet was created) are offered or matched. If
wallets exist but none lists that chain, the device answers
`no_wallet_for_chain` (distinct from `no_wallet`: no wallets at all, and
`wrong_account`: the requested address isn't on the device). This applies to
`get_accounts` and every signing method.

Password: the device allows 3 attempts per request, then answers
`wrong_password`. Backing out of the password prompt is `rejected`.

`get_accounts` answers from the device's address cache (filled the first time
the wallet is unlocked), so it only needs an on-device "share?" approval, not the
password.

`public_keys` is parallel to `accounts` (same index, same account): Sui is the
32-byte Ed25519 key, Ethereum and Bitcoin the 33-byte compressed secp256k1 key,
all lowercase hex without `0x`. It is present whenever the device knows the key;
an address cache written by firmware older than this field holds no keys, so the
field is omitted until the wallet is next unlocked (any signature or password
prompt refreshes the cache). Clients that need it should treat it as optional.

Signature formats: Ethereum `0x` r‖s‖v hex (v = 27/28, EIP-191 for messages,
EIP-712 digest for typed data); Bitcoin base64 (BIP-322 simple witness or legacy
BIP-137 with P2WPKH header); Sui base64 `flag‖sig‖pubkey` over the
PersonalMessage intent.

Keys: Ethereum m/44'/60'/a'/0/0, Bitcoin m/84'/c'/a'/0/0 (c = 0 mainnet, 1 on
test networks; the device's configured Bitcoin network decides), Sui
m/44'/784'/a'/0'/0', where `a` is the wallet's default account.

Errors: `bad_json`, `unsupported_version`, `unknown_method`, `bad_chain`,
`bad_message_hex`, `message_too_long`, `bad_format`, `bad_origin`,
`bad_typed_data: ...`, `busy`, `bad_poll`, `unknown_request`, `no_wallet`,
`no_wallet_for_chain`, `bad_address`, `wrong_account`, `wrong_password`, `unlock_failed`,
`cancelled`, `expired`, `signing_failed`,
`too_large`; v2: `bad_tx`, `bad_blob`, `blob_too_large`, `blob_out_of_order`,
`blob_hash_mismatch`, `unknown_blob`, `bad_objects`, `unsupported_tx_type`
(only EIP-1559 is accepted), `refused_7702` (EIP-7702 delegation is never
signed), `unsupported_contract_creation`, `unsupported_chain`, `non_canonical`,
`fee_too_high` (max fee above 500 gwei), `bad_fees`, `too_complex`,
`chain_mismatch`, `object_mismatch`, `sender_mismatch`, `unsupported_tx_kind`,
`malformed`, `blind_sign_disabled`; PSBT: `bad_psbt` (not a well-formed v0 PSBT:
encoding, counts, duplicate keys, trailing bytes), `psbt_v2_unsupported`,
`psbt_missing_utxo` (an input has no `witness_utxo`), `psbt_bad_utxo`
(`non_witness_utxo` doesn't hash to the prevout or disagrees with
`witness_utxo`), `psbt_unsupported_sighash` (only ALL), `psbt_no_inputs_ours`,
`psbt_bad_fee` (outputs exceed inputs), `psbt_too_large` (the signed result
must fit one bridge message, 7,609 bytes of JSON: a PSBT up to about 4.4 KB
with two inputs, 3.1 KB with five, under 1 KB with ten; a typical 2-in/2-out
PSBT from Bitcoin Core is ~670 bytes); packs: `bad_pack`, `pack_malformed`,
`pack_bad_sig`, `pack_unknown_signer`, `pack_rollback`, `pack_expired`,
`pack_clock`, `pack_bad_proof`, `pack_builtin_collision`, `pack_unsupported`,
`pack_full`, `bad_name`, `bad_key`, `bad_params`.

Display packs (v2; see `../clear-signing-packs/README.md`):

| Method | Params | On the device | Result |
|---|---|---|---|
| `pack_install` | `pack_b64` or `blob` (BCS bundle) | install screen; yes/no, typed `yes` if it replaces entries or comes from a user key. A **refresh** (same signer and series, higher seq, the same bindings with byte-identical entries, nothing revoked, `min_valid_seq` not raised, header fresh) shows one screen instead: the center key accepts, any other key cancels (owner decision P5) | `{installed, replaced, removed, seq, refresh}` |
| `pack_list` | `{}` | nothing (D5) | `{series:[{signer, signer_fingerprint, series, seq, title, issued_at, expires_at, fresh_until, old_until, protocols:[{name, entries}]}], signers:[{name, fingerprint, user}], entries_used, bytes_used, max_entries, max_bytes}` (`fresh_until`/`old_until`: D3 ages; installs over `max_bytes` are refused with `pack_full`) |
| `pack_remove` | `{protocol}` or `{all:true}` | yes/no | `{removed}` |
| `signer_add` | `{name, pubkey_hex}` (Ed25519) | refused: error `signer_add_on_device`. Add signers on the device (Crypto menu › Wallet settings › Pack signers), typing a key you got from a source you trust. | – |
| `signer_remove` | `{fingerprint}` (16 hex) | yes/no; its entries are removed too | `{removed, entries_removed}` |

## On-device review

Every review ends with how much the device understood:

| Coverage | Meaning | Confirmation |
|---|---|---|
| Fully decoded | built-in decoder (ERC-20, permits, Permit2, WETH, USDC; Sui framework calls) | approve/reject; typed `yes` if any warning badge |
| Generic view | Sui call to an unknown package (every coin/object it can touch is listed), or EIP-712 of an unknown type (every field listed) | typed `yes` |
| BLIND | not decoded | refused unless Crypto menu > Wallet settings > Blind signing is on; then typed `blind` |


- Typed data shows the domain, every message field (up to 24; more are flagged
  as not shown and then require typing `yes`), and the digest. Permit / Permit2
  token approvals and unlimited amounts get a warning and require typing `yes`.
- Review text is paginated: device dialogs don't scroll and would otherwise
  silently cut off the rest.

## Host client

```
pip install fido2
./precursor_wallet.py info
./precursor_wallet.py accounts --chain eth
./precursor_wallet.py sign-message --chain btc --format bip322 "Proof of keys: ..."
./precursor_wallet.py --origin https://app.example.org sign-typed-data permit.json
./precursor_wallet.py sign-transaction --chain eth 0x02f8...      # unsigned EIP-1559 payload
./precursor_wallet.py sign-transaction --chain sui <tx_b64> --object <obj_b64>
./precursor_wallet.py pack-install ../clear-signing-packs/out/hashi.bcs
./precursor_wallet.py pack-list
./precursor_wallet.py pack-remove --protocol Hashi
./precursor_wallet.py --socket info                    # hosted emulator (no fido2 needed)
./precursor_wallet.py --socket /tmp/other.sock accounts --chain sui
python3 -m unittest            # offline tests against a fake device
```

Development without hardware: hosted builds of the vault have a
"Bridge self-test" menu item that pushes a sample request (EIP-712 mail,
unlimited USDC approval, USDC transfer on Base, Permit2 PermitSingle, an
undecodable call, installing the Hashi test pack, a real mainnet Hashi
withdrawal, or listing packs) through the same queue / approval / signing / poll path the
USB thread uses. For arbitrary requests from a host program, use the hosted
Unix socket (see Transport) with `--socket`.
