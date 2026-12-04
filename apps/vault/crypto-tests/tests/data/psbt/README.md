# sign_psbt fixtures (Bitcoin Core 29.0, regtest)

Key: the Hardhat test mnemonic ("test test ... junk"), regtest BIP-84
`m/84'/1'/0'/0/0`, pubkey `03f3d474…caf9e5f6`, address
`bcrt1qquv9lg5g2r4jkr0ahun0ddfg5xntxjelwjpnuw`. Bitcoin Core held it as a
watch-only descriptor `wpkh(03f3d474…)`; a second wallet ("psbtfix") supplied
the foreign input and the destination.

| File | What |
|---|---|
| `all_ours.b64` | `createpsbt` (two of our inputs, 0.3 + 0.2 BTC; pay 0.4 to `dest.txt`, 0.09997 change to us; fee 3000 sat) + `walletprocesspsbt sign=false` (adds `witness_utxo`, `non_witness_utxo`, `bip32_derivs`) |
| `all_ours.final_tx.hex` | the tx our `sign(finalize)` extracts. Bitcoin Core's `finalizepsbt` of our final PSBT gives the same hex; `testmempoolaccept`: allowed (txid 24fdcf02…, 209 vB) |
| `foreign.b64` | our 0.5 input + a 0.4 input from "psbtfix" (`combinepsbt` of both wallets' `walletprocesspsbt`); pay 0.85, change 0.04996, fee 4000 sat |
| `foreign.signed.b64` | our partial signature on input 0. "psbtfix" then signed input 1, `finalizepsbt` completed, `testmempoolaccept`: allowed (txid 6ad32f03…) |
| `dest.txt` | the destination address |

Signatures are RFC 6979 (deterministic), so the expected outputs are byte-exact.
The SIGHASH_SINGLE, v2, duplicate-key, bad-`non_witness_utxo` and unknown-field
cases are made in `tests/btc_psbt.rs` by editing these PSBTs.
