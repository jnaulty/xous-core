# Precursor wallet bridge (protocol v1)

Lets a computer ask the Precursor's `vault` app (built with `--feature crypto-wallet`)
to share addresses and sign messages / EIP-712 typed data. Every request is shown
on the device and must be approved there, with the wallet password.

This is the device-side foundation for dapp integration (a desktop
WalletConnect companion or a browser extension would speak this protocol).

## Transport

CTAPHID vendor commands on the vault's existing FIDO2/U2F USB HID interface, so
no USB mode switch is needed and FIDO keeps working. One CTAPHID message carries
one UTF-8 JSON document (max 7609 bytes).

| Command | Byte | Payload (host → device) | Reply |
|---|---|---|---|
| WALLET_REQUEST | `0x75` | request JSON | result JSON (`get_info`) or `{"v":1,"status":"pending","request":<id>}` |
| WALLET_POLL | `0x76` | `{"v":1,"request":<id>}` | `pending` / `ok` + `result` / `rejected` / `error` |

The device never blocks the USB thread on the user: it queues the request, the
UI asks for approval, and the host polls (every ~0.5 s). One request at a time;
a second one while busy gets `{"status":"error","error":"busy"}`. A result is
returned once and then forgotten.

Browsers cannot use this directly: WebHID blocks the FIDO usage page. Use a
native helper (python-fido2, Rust `ctaphid`, etc.).

## Requests

```json
{"v": 1, "method": "<method>", "params": {...}, "origin": "https://app.example.org"}
```

`origin` is optional and shown on the device labelled *reported by host,
unverified* — the device cannot check it.

| Method | Params | Result |
|---|---|---|
| `get_info` | – | `{device, app, protocol, methods, chains}` (immediate, no approval) |
| `get_accounts` | `chain`: `eth` \| `btc` \| `sui` | `{chain, accounts:[address]}` (btc also `network`) |
| `sign_message` | `chain`, `message_hex` (0x-hex, ≤ 2048 bytes), `format` (btc only: `bip322` default, or `legacy`) | `{address, signature}` |
| `sign_typed_data` | `chain: "eth"`, `typed_data`: EIP-712 v4 JSON | `{address, signature}` |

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
`too_large`.

## On-device review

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
python3 -m unittest            # offline tests against a fake device
```

Development without hardware: hosted builds of the vault have a
"Bridge self-test" menu item that pushes a sample EIP-712 request through the
same queue / approval / signing / poll path the USB thread uses.
