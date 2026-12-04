# Bitcoin on a private regtest chain (hosted emulator)

Receive and send bitcoin with the hosted vault and no internet: Bitcoin Core in
regtest mode, plus `regtest_esplora.py`, a small stand-in for mempool.space that
serves the three calls the vault's Bitcoin client makes (UTXOs, fee rates,
broadcast), an explorer (`/tx/<txid>`, `/address/<addr>`) and a faucet.

The vault offers **Regtest** under Wallet settings > Configure RPC > Bitcoin only in
`hosted` builds; device firmware never shows or accepts it. Regtest uses `bcrt1`
addresses and the test-network path `m/84'/1'/0'/0/0`.

```sh
# Bitcoin Core (https://bitcoincore.org/bin/), checksum-verified; datadir with:
#   regtest=1 server=1 txindex=1 fallbackfee=0.0001
#   [regtest] rpcuser=demo rpcpassword=demo rpcport=18443 rpcbind=127.0.0.1
bitcoind -datadir=$DATA &
bitcoin-cli -datadir=$DATA createwallet faucet
bitcoin-cli -datadir=$DATA -rpcwallet=faucet -generate 101

python3 regtest_esplora.py --auto-mine 20     # http://127.0.0.1:3002

# pay an address the device shows (Receive > Bitcoin (Regtest)):
curl -X POST 'http://127.0.0.1:3002/faucet?address=bcrt1q...&amount=0.5'
```

Then on the device: Send... > Send BTC broadcasts through the local server; a block
is mined `--auto-mine` seconds later. Coins on this chain have no value.

For recordings, start the emulator with `XOUS_FIXED_WINDOW=1` (a 1:1 window: on
Xephyr the default stretch mode draws the screen larger than the window, so the
right side and bottom are cut off, QR codes included).

## PSBTs for the device (`sign_psbt`)

`make_psbt.py <pubkey_hex> <bcrt1 address>` makes the node watch the device's
address (public-key descriptor only), funds it from the faucet if needed and
prints an unsigned PSBT paying 0.1 BTC to a fresh address, with change back to
the device. Sign it with the extension's "Sign a PSBT" card or
`precursor_wallet.py sign-psbt`, then `bitcoin-cli finalizepsbt` and
`sendrawtransaction` (the e2e test `chelon/e2e/playwright/tests/bitcoin.spec.ts`
does all of this with `BTC_BCLI` set).
