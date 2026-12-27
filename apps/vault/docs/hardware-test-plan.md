# Crypto wallet: first hardware test

Everything so far has run on the hosted emulator, which has none of the
Precursor's limits. This page lists what is known about those limits, what to
flash, and what to check, in order. Each step says what result to expect.

## 1. What the emulator cannot tell us

Measured 2026-12-06 from the release build (`cargo xtask app-image vault --feature crypto-wallet`).

### Memory

Precursor has 16 MiB of RAM and no swap. Every process's code and data are
copied into RAM at boot.

| Image | Code + data of all processes | Vault alone |
|---|---|---|
| vault without `crypto-wallet` | 7.34 MiB | 950 KiB |
| vault with `crypto-wallet` | **9.60 MiB** | **3,234 KiB** |

The wallet adds 2.26 MiB before anything runs. On top of that, each unlock
allocates a 2 MiB Argon2 buffer (`Argon2Params::for_seed_at_rest`, 2 MiB × 8
passes on `target_os = "xous"`).

**Update 2026-12-27, first hardware run:** importing a wallet crashed with
"memory allocation of 2097152 bytes failed". The cause was not RAM but the
kernel's default heap limit of 512 KiB per process. The buffer is now mapped
outside the heap (`crypto/kdf_memory.rs`): claimed up front, refused with an
error if 256 KiB would not stay free, wiped and returned after each unlock.
Measured in Renode with vault + snake, a full-size PDDB and no Wi-Fi: 13.1 MiB in
use when idle, 3.0 MiB free in one block, of which an unlock needs 2.25 MiB.

Largest contributors to the vault's growth (code, from the ELF symbol table):

| Source | Code added |
|---|---|
| vault's own code (reviews, bridge, packs, chains) | +501 KiB |
| on-device HTTPS: rustls, ring, ureq, webpki, url, idna | +310 KiB, plus large read-only tables |
| core, alloc (generic code instantiated for the above) | +232 KiB |
| bcs, sui-sdk-types, serde_json | +150 KiB |
| bitcoin_hashes, k256, curve25519, blake2, argon2 | +131 KiB |

Read-only data grows from 92 to 588 KiB, and the unwind tables from 146 to
435 KiB.

**Update 2026-12-08: the on-device HTTPS stack is now optional.** The
device used it only for its own Send screens (Sui GraphQL, Esplora, Ethereum
RPC); the extension does all network work for bridge signing. It is now behind
`crypto-wallet-net`, which the default `crypto-wallet` build leaves out, and the
vault is built at `opt-level = "z"`. Results (`xous.img` must fit a 10 MiB FLASH
region, which `cargo xtask` now checks):

| Build | xous.img | Free in the 10 MiB region | Vault code + data |
|---|---|---|---|
| `crypto-wallet` before (opt "s", HTTPS in) | 10.29 MB | 195 KiB | ≈3.2 MiB |
| `crypto-wallet` now | **9.08 MB** | **1,375 KiB** | **≈2.1 MiB** |
| `crypto-wallet-net` (on-device sends) | 10.19 MB | 283 KiB | |

The default build also drops the device's own transaction builders (BTC
spend planning, the ETH and Sui transfers), which only those Send screens used,
so it saves about 1.1 MiB of RAM as well as FLASH. Flash the default build for
the first hardware test.

### Speed

Instruction counts measured by running the same crates (same versions,
`opt-level = "s"`, fat LTO) compiled for RV32IMAC under the Unicorn CPU
emulator. Time assumes a 100 MHz VexRiscv at 2–4 cycles per instruction; the
2 MiB Argon2 working set is far larger than the caches, so expect the high
end for it.

| Operation | Instructions | Estimated time |
|---|---|---|
| Unlock: Argon2id, 2 MiB × 8 passes | 381 M | **7.6–15 s** |
| BIP39 seed: PBKDF2-HMAC-SHA512 × 2048 (software) | 57 M | 1.1–2.3 s |
| BIP32 path m/84'/c'/a'/0/i | 12 M | 0.2–0.5 s |
| ECDSA sign (per BTC input, per ETH tx) | 6.5 M | 0.13–0.26 s |
| Ed25519 sign (software; the device also has Engine25519) | 5.7 M | 0.1–0.2 s |
| secp256k1 public key | 2.9 M | 0.06–0.12 s |

So **each signature costs about 9–18 s after the password is typed**, almost
all of it the unlock. Every bridge signing request unlocks again: the seed is
not cached between requests. The screen shows "Unlocking wallet..." while it
works. SHA-512 on the device may run on the hardware hash engine (the
workspace patches `sha2`), which could make the PBKDF2 step faster or, if
per-call overhead dominates, slower.

Reviews that need no secret (receive address, verify, xpub, Hashi address,
PSBT review) use cached public keys and need no unlock.

## 2. Build and flash

```
cargo xtask app-image vault --feature crypto-wallet
cd tools
python3 usb_update.py -l -k     # loader + kernel from target/riscv32imac-unknown-xous-elf/release
```

The image is signed with the developer key (`devkey/`). A device with its own
root keys will report a developer-key image at boot; that is expected.

Seeds created in the emulator cannot be moved to the device: hosted builds
encrypt with 64 MiB Argon2 parameters the device cannot allocate. Create or
import seeds on the device itself.

## 3. Checks, in order

Note the time of each step marked ⏱ with a stopwatch, and stop at the first
crash or reboot.

1. **Boot.** The device boots to the home screen; Vault opens; F4 shows the
   Crypto tab.
2. **Import "abandon … about" with passphrase TREZOR** (word-by-word import,
   then the BIP39 passphrase). ⏱ from the last confirmation to the wallet
   list.
   - Expect the master fingerprint `b4e3f5ed`.
   - This is the first 2 MiB Argon2 allocation. "Not enough free memory" here
     means RAM is short: report it. See §1, "If memory runs out".
3. **Unlock** once from the vault (any action that asks for the password).
   ⏱ Expect 9–18 s. Over 30 s is worth reporting.
4. **Create a 24-word wallet** and pass the backup check. Write down nothing
   real: this is a test device.
5. **Receive, Bitcoin (Signet or Testnet4).** The address and QR code show;
   the QR scans on a phone; the address matches the BIP84 test vector for
   that network.
6. **USB bridge.** On the computer, run
   `python3 apps/vault/tools/wallet-bridge/precursor_wallet.py info`
   (USB, not `--socket`). Expect the bridge's `get_info` JSON. If no device
   answers, that is a transport bug: capture the output.
7. **show-address / Verify on Precursor** from the extension popup. The
   addresses match.
8. **Sign a Signet PSBT** (`precursor_wallet.py sign-psbt <file>`). ⏱ from
   the password to the result. Broadcast it with any Signet explorer.
9. **Sui testnet transfer** from the extension. ⏱ Same as above. The
   transaction executes.
10. **Install the Hashi + Fluid display packs** from the extension's catalog.
    ⏱ Then a Hashi review shows decoded fields.
11. **Stress the memory:** sign a PSBT with 5 or more inputs, then a large Sui
    transaction (a Fluid swap). Watch for crashes.
12. **Pack refresh** (single press) after installing a newer catalog version.
13. **Post-quantum Sui account.** Receive > "Sui (post-quantum)" shows an
    address; from the extension, "Add from Precursor" under "Sui,
    post-quantum", then send from it on devnet or testnet. ⏱ The signing
    step adds 0.3–0.7 s to the unlock. **A crash here means the 512 KiB
    signing stack is too small** (see post-quantum.md §4).
14. **Power-cycle**, unlock again: wallets, packs and cached addresses
    survive.

## 4. What to send back

- The stopwatch times for the ⏱ steps.
- The first failing step and what the screen showed.
- If it crashed: whether the device rebooted or only Vault closed, and the
  serial console log if one is attached.
