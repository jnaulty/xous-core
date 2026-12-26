# Crypto wallet security model

Status: 2026-12-10. Covers the vault crypto wallet on Precursor (Sui, Ethereum,
Bitcoin; Ed25519, secp256k1, ML-DSA-65) and the Chelon extension and native
host that bridge it to the computer.

This document has three parts:

1. [Threat model](#1-threat-model): who the wallet defends against, and who it
   does not.
2. [Best practices](#2-best-practices): what users, provisioners and
   developers must do for the threat model to hold.
3. [Safety evaluation (STPA)](#3-safety-evaluation-stpa): a hazard analysis
   in the style of Nancy Leveson's STAMP/STPA, which treats losses as failures
   of control rather than only as component failures.

Detailed per-threat tables live next to the code they describe and are not
repeated here:

- Transaction decoding and display: [clear-signing-spec.md §4](clear-signing-spec.md#4-threat-model) (T1–T15).
- Extension and native host: [extension-spec.md §4.1](extension-spec.md) (X-T1…).
- Post-quantum accounts: [post-quantum.md](post-quantum.md).

---

## 1. Threat model

### 1.1 Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Wallet seeds (BIP39 mnemonic, optional passphrase) | PDDB, inside a per-wallet Argon2id-encrypted record | Whoever has a seed has every account derived from it, on every chain, forever. |
| Derived private keys | RAM only, during a signature | Same as the seed, for one account. |
| Device unlock secrets (root keys, PDDB basis keys) | FPGA-key-protected storage; bcrypt-wrapped by the device password | Gate to the PDDB and to firmware updates. |
| The user's intent | The user's head; the device screen | A signature the user did not mean is a loss even if no key leaks. |
| Privacy | xpubs, address lists, the extension's account cache | An xpub reveals every address and balance of an account. |
| Recovery ability | The user's written backup | Losing it is a loss of funds without any attacker. |

### 1.2 Trust boundaries

- **Trusted:** the Precursor device firmware (vault, Xous kernel and
  services), its PDDB, its keyboard and screen. Untrusted processes on the
  device cannot draw inverted (system) text, so a review screen cannot be
  faked by another app.
- **Untrusted:** the computer, the browser, every web page, the Chelon
  extension, the native host, WalletConnect peers, RPC servers and indexers,
  the network, the pack download site.
- **Partly trusted:** pack signers (one trusted signature is enough; a compromised signer can
  mislabel intent, but cannot hide amounts or recipients); the firmware
  update signer.

The design rule that follows: **nothing on the computer can cause a signature
the user did not see and approve on the device.** The extension's preview is
a convenience; the device screen is authoritative.

### 1.3 Adversaries

| # | Adversary | Capability | In scope? |
|---|---|---|---|
| A1 | Malicious web page / dapp | Sends arbitrary signing requests; lies about what they do | **Yes.** Primary adversary. |
| A2 | Malware on the computer | Everything A1 can, plus talk to the USB HID device directly, replace the extension, time device replies | **Yes.** The device's own review and confirmation is the only gate, by design. |
| A3 | Lying RPC / network | Wrong balances, objects, nonces, fees | **Yes.** Device checks what it can (Sui object digests, fee caps); balance previews can be wrong. |
| A4 | Malicious or compromised pack signer | Misleading labels for contract calls | **Yes, partly.** Values, recipients and warnings cannot be hidden by a pack. |
| A5 | Remote timing observer (A2 timing USB replies) | Measures how long signing and unlock take | **Yes.** No physical access, leaves no trace. See §1.5. |
| A6 | Thief / confiscation, lab-equipped | Device in hand for hours; microscopy, milling, power/EM analysis, fault injection | **No for the device keys.** Precursor's designer states a stolen device's secrets "could be extracted in as little as a few hours by a well-prepared adversary" ([bunnie, 2020](https://bunniestudios.com/blog/?p=5979)). **Yes for the wallet seed**, which stays protected by the wallet password: see §1.4. |
| A7 | Evil maid (brief access, device returned) | Opens case, uses JTAG (Starbleed) to read or replace the bitstream, plants firmware | **Detect, not prevent.** Epoxy over JTAG and SPI flash, hand-marked seals; the user must inspect. |
| A8 | Shoulder surfer / camera | Sees the screen and keystrokes | Partly: passwords are masked; recovery words are shown in full at setup. |
| A9 | Supply chain | Modified board or firmware before delivery | Partly: open hardware and firmware allow inspection; user re-keying and reproducible builds are the mitigation. |
| A10 | The user's own mistakes | Habituation, lost backups, wrong network, typing a seed into a website | **Yes.** Treated as a control problem in §3, not as user error. |

### 1.4 A stolen device: what actually protects the funds

Physical side channels (power, EM) and Starbleed-style attacks on the
Spartan-7 bitstream key are not defended against: they are conceded by the
platform's threat model, and leave no evidence on the device. A lab
measurement would only confirm a known answer, so none is planned.

What stands between a thief and the funds is therefore offline password
guessing, done on the attacker's hardware, not the 100 MHz device:

| Layer | Setting | Source |
|---|---|---|
| PDDB / root keys | bcrypt cost 7 (OWASP minimum is 10; 10 takes 5.7 s to unlock on device) | `services/pddb/src/api.rs`, `services/root-keys/src/implementation.rs` |
| Wallet seed record | Argon2id, 2 MiB × 8 passes on device (64 MiB does not fit in 16 MiB of RAM) | `crypto/seed_encryption.rs`, `for_seed_at_rest` |
| BIP39 passphrase (optional) | **No extra layer here:** stored in the same record as the recovery words, under the same wallet password | `crypto/secret.rs` |

Both stored layers are cheap per guess on a GPU. A short wallet password falls
quickly; a long random one does not. The BIP39 passphrase does **not**
help against this thief: it is encrypted together with the recovery words, so
one password guess reveals both. It does protect a stolen *paper* backup of
the words, as long as the passphrase is kept somewhere else. Hence the password rules in §2.1.

### 1.5 Remote side channels (in scope)

A2 can time USB replies without touching the device. The signing code must not
have secret-dependent timing visible at that resolution:

- Ed25519: `ed25519-dalek` on betrusted's `curve25519-dalek` fork (optionally
  the FPGA Curve25519 engine).
- secp256k1: `k256` 0.13 (designed constant-time; not yet verified on RV32).
- ML-DSA-65: `fips204` 0.5 (claims constant-time; the signing retry count is
  inherent and depends on public data).
- Secret comparisons: constant-time helper in `actions.rs`.

RV32-specific risk: VexRiscv's divider is iterative (variable-time), and the
SoC has caches. Verification status: **not yet done**. Planned checks are taint
analysis and dudect on the host build, a scan of the RV32 disassembly for
`div`/`rem` on secrets, and `mcycle` timing on hardware
(hardware-test-plan step 13).

### 1.6 Out of scope

- Attackers with the device in hand and lab time, against the device keys (A6).
- Coercion of the user.
- Bugs in the chains themselves (consensus, Move/EVM semantics).
- The hosted emulator: it is a development tool. Its random number source is
  not a hardware TRNG and was observed to be predictable. **Never create a
  real wallet in the emulator.**

---

## 2. Best practices

### 2.1 Users

**Passwords and backups**

- Use a long wallet password: five or more random words, not a phrase you
  have used anywhere else. This is the main defence if the device is stolen
  (§1.4).
- A BIP39 passphrase protects the funds if someone finds your written recovery
  words. It does not protect a stolen device, which stores it (encrypted) with
  the words. Back it up separately: losing it loses the funds.
- Write the recovery words on paper, at setup, and check the backup. Never
  photograph them, type them into a computer, or film them. No website,
  extension or support person ever needs them.
- The device password and wallet password are typed on the Precursor
  keyboard only.

**Every signature**

- Read the review on the device, every page. The extension's preview can be
  wrong or faked; the device decoded the bytes it signs.
- Lines that start with **WARNING:** describe something unusual and are the
  reason the device asks you to type a word. Do not type it until you know
  why the warning is there. Lines starting with **Note:** are for
  information. A send to someone else always warns "Recipient is not your
  account": check the full address and the amount before typing.
- Compare the full recipient address, not just its first and last
  characters (address poisoning puts lookalikes in your history).
- If something feels off, type anything other than the requested word, or
  press reject. Nothing is signed. (After a refused typed word the
  device also says "Not signed.")
- Check the network line. "not mainnet or testnet" means devnet or a local
  network: fine for testing, wrong for real funds.

**Addresses**

- Before receiving a large amount, use **Verify on Precursor** and compare
  the address on the device with the one on the computer.
- Share an xpub only with software you trust: it reveals every address and
  balance of that account.

**Settings**

- Leave blind signing off. If a dapp only works with it on, prefer a
  different dapp or a pack that decodes it. If you turn it on, turn it off
  afterwards.
- Post-quantum upgrade: verify the ML-DSA address on the device before
  retiring the Ed25519 key. Retiring it is permanent for that account.

**The device itself**

- Keep it with you or locked away. If it was out of your control, check the
  seals and epoxy before entering any password (§2.2).
- If it is lost or stolen, move the funds to a new wallet with a new seed
  from your backup, on another device, without waiting. The thief needs time
  to guess the password; use that time.

### 2.2 Provisioning (owner of the device, before real funds)

1. Use a device whose firmware you built or whose build you can reproduce;
   install it with the device's own update path.
2. Provision the device's own FPGA key (root keys) on the device. Prefer an
   eFuse key with the FPGA set to accept only encrypted bitstreams: BBRAM-keyed
   devices must also accept unencrypted ones. Follow the current betrusted
   wiki procedure ("FPGA AES Encryption Key (eFuse/BBRAM)"); it changes over
   time.
3. Decide about the password-protected copy of the FPGA key that the default
   setup keeps for updates: keeping it allows updates; deleting it removes a
   path for someone who later learns the device password, at the cost of
   remote updates.
4. Confirm the JTAG pins and SPI flash are potted, and mark the seals in a
   way only you would recognise. Photograph them for later comparison.
5. Create wallets on the device (hardware TRNG), never in the emulator.
6. Run the hardware test plan, including the image-size check and the
   ML-DSA stack measurement (step 13), before trusting a new build.

### 2.3 Developers

**Code that touches secrets**

- Never log seeds, passphrases, passwords or private keys, including at
  debug level and in tests. Scrub keystroke logs from emulator recordings.
- Keep secret copies on the heap in zeroizing containers
  (`Box<Zeroizing<…>>`), and drop them as soon as the signature is made.
- Compare secrets with the constant-time helper. Avoid `/` and `%` on secret
  values in RV32 code (variable-time divider).

**Review screens**

- Every value that reaches the review screen from the host must be escaped
  (`display::escape_text`). Text that can fill a row of its own must also be
  marked row by row (`display::quote_rows`), so that it cannot pass for a line
  written by the device.
- A `WARNING:` line in the body of a review needs a warning badge as well: only
  badges make the device ask for a typed word.
- Bitcoin PSBTs do not go through `policy.rs`; `btc/psbt.rs` lists its own
  warnings. A change to the confirmation policy must be made, and tested, in
  both.
- A page never ends inside an address or digest, or between a label and its
  value (`display::paginate`).
- Every new badge must decide whether it is a warning (forces a typed word)
  or informational. A badge that appears on routine actions must be
  informational, or it trains users to type the word by habit (§3.4, UCA-U1).
- The device decodes what it signs; never display a host-supplied summary as
  if the device produced it.

**Build and release**

- The Precursor build fails if `xous.img` exceeds its 10 MiB flash slot
  (`xtask` image-size check) and renames the image to `xous.img.too-large`, so
  that it is not flashed by mistake. Keep on-device networking behind
  `crypto-wallet-net`; the default build has none.
- Changes to the confirmation policy (`crypto/clear/policy.rs`), the
  bridge, or key handling get an adversarial review before merge.
- Record owner decisions about the policy in `clear-signing-spec.md` §1.6.

---

## 3. Safety evaluation (STPA)

This section follows STPA (System-Theoretic Process Analysis) from Nancy
Leveson's STAMP model (*Engineering a Safer World*, MIT Press, 2011; *STPA
Handbook*, Leveson and Thomas, 2018). STPA treats an accident as the result
of inadequate control, not only of a failed part. The steps are:

1. Define the losses and hazards.
2. Model the control structure.
3. Identify unsafe control actions (UCAs).
4. Find the loss scenarios that would cause each UCA, and the constraints
   that prevent them.

For a wallet, "safety" and "security" meet: a user who habitually types `yes`
loses funds just as surely as one whose key leaks. STPA covers both.

### 3.1 Losses

| ID | Loss |
|---|---|
| L1 | Loss of funds or assets. |
| L2 | An action on the user's account that the user did not intend (approval, alias change, key retirement), even before funds move. |
| L3 | Loss of access to the user's own funds (no working recovery, locked-out account). |
| L4 | Loss of privacy (address linkage, balances revealed). |

### 3.2 Hazards and system-level constraints

| ID | Hazard (system state) | Losses | Constraint |
|---|---|---|---|
| H1 | The device signs data whose effect differs from what the user believes they approved. | L1, L2 | SC1: The device must show the effect of the exact bytes it signs, and sign only after the user approves on the device. |
| H2 | Secret material (seed, passphrase, key, password) exists outside the device's protected storage, or can be derived from observation. | L1, L4 | SC2: Secrets must not leave the device, be inferable from its outputs or timing, or be entered anywhere but the device keyboard. |
| H3 | Funds are sent to, or expected at, an address the user does not control. | L1 | SC3: Addresses the user receives on must be verifiable on the device; recipients must be shown in full. |
| H4 | The user has no working path to recover or control their accounts. | L3 | SC4: Every account must stay recoverable from the user's backup, and irreversible changes to account control must be explicit and confirmed. |
| H5 | The confirmation step no longer reflects the user's judgement (habituation, fatigue, pressure). | L1, L2 | SC5: The confirmation effort must scale with risk, so that routine actions are quick and unusual ones stand out. |

### 3.3 Control structure

```
                 ┌──────────────────────────────┐
                 │ Developers / release signer   │  firmware updates
                 │ Pack signers                  │  display packs
                 └──────────────┬───────────────┘
                                │ (signed artefacts)
                                ▼
┌──────────┐  keys, typed words, password   ┌─────────────────────────┐
│          │ ─────────────────────────────▶ │  Precursor: vault app   │
│   User   │                                │  - decoder + reviewer   │
│          │ ◀───────────────────────────── │  - confirmation policy  │
└────┬─────┘   review pages, warnings,      │  - signer (keys in RAM) │
     │         "Not signed.", address       │  - PDDB (seeds, prefs)  │
     │                                      └───────────┬─────────────┘
     │ clicks, page navigation                          │ USB HID (CTAPHID
     ▼                                                  │ vendor 0x75/0x76)
┌───────────────────────────────┐   native messaging   ┌┴──────────────┐
│ Chelon extension (popup,      │ ◀──────────────────▶ │ Native host   │
│ approval window, preview)     │                      └───────────────┘
└────┬───────────────▲──────────┘
     │ requests       │ previews, balances
     ▼                │
┌──────────────┐  ┌───┴────────────┐
│ Web page /   │  │ RPC / indexers │
│ dapp / WC    │  └────────────────┘
└──────────────┘
```

Controllers and their process models (what each believes about the state):

| Controller | Controls | Process model it relies on | Feedback it gets |
|---|---|---|---|
| User | Approve / reject; enable settings; verify addresses | "What the device shows is what will happen"; which address is theirs; which network they are on | Device review pages, warnings, the result note; extension preview (untrusted) |
| Vault (device) | Sign or refuse; show addresses; install packs; change settings | Its own decode of the bytes; its cache of the user's addresses; installed packs; device clock | The user's keystrokes; host-supplied objects (digest-checked) |
| Extension | Forward requests; show previews; queue and rate-limit | Its RPC's view of the chain; its account cache | Device results; RPC responses |
| Developers / signers | What the device can decode and how it asks | Their model of user behaviour and of dapp transactions | Bug reports, recordings, reviews |

### 3.4 Unsafe control actions

STPA asks of every control action whether it is unsafe when **not provided**,
**provided**, provided **too early/late or out of order**, or **stopped too
soon / applied too long**.

**Vault: sign**

| ID | Type | Unsafe control action | Hazard | Constraint / mitigation |
|---|---|---|---|---|
| UCA-V1 | Provided | Signs when the review did not show the effect (undecoded call, misleading pack label). | H1 | Blind signing off by default and refused; generic view needs typed `yes`; pack labels cannot hide values or recipients (T2). |
| UCA-V2 | Provided | Signs bytes other than those reviewed (host swaps them mid-flow). | H1 | Device signs exactly the bytes it decoded; digest shown for the user to compare. |
| UCA-V3 | Provided | Signs for a network other than the one the user believes. | H1 | Network line on every Sui review; chain id bound in ETH transactions; "not mainnet or testnet" wording for devnet/local. |
| UCA-V4 | Not provided | Refuses a legitimate transaction the user needs. | H5 (indirect) | Over-refusal pushes users to enable blind signing, which then stays on (D1). Mitigation: decoders and packs for common dapps; the blind screen still shows on every request. **Residual risk, monitored.** |
| UCA-V5 | Too late | Signs after the user has given up and the host withdrew the request; a later broadcast surprises the user. | H1 | Host "Stop waiting" withdraws the request and the device shows "Not signed: the computer cancelled this request"; host timeout (default 10 min). |
| UCA-V6 | Provided | Signs while secret-dependent timing is observable over USB. | H2 | Constant-time crypto libraries; verification pending (§1.5). |

**Vault: confirmation policy**

| ID | Type | Unsafe control action | Hazard | Constraint / mitigation |
|---|---|---|---|---|
| UCA-P1 | Provided too often | Asks for a typed word on routine actions, so typing it becomes habit. | H5 | **Open.** Every send to someone else needs typed `yes`, on Ethereum, Sui and Bitcoin. Making it yes/no (2026-12-09) caused UCA-P2 and was reverted on 2026-12-24. Candidate: yes/no only for recipients saved on the device. |
| UCA-P2 | Not provided | A dangerous transaction gets only Yes/No. | H1, H5 | Every warning badge forces the typed word, including `RecipientNotSelf` on any transfer to someone else. Bitcoin PSBTs have their own warning list (`btc/psbt.rs`), which lacked this one until 2026-12-26: a PSBT sending everything away got Yes/No. The rule is only as good as the badges: a dangerous transaction that raises none gets Yes/No. Badges added on 2026-12-24: unidentified object leaving, unknown spender, no real minimum in a swap, high Sui gas budget, zero address on plain sends. **Residual:** the device has no prices, so a swap at a bad price with a non-dust minimum raises none. |
| UCA-P3 | Provided | A dangerous change uses the same word as a routine warning. | H5 | Account-control changes use their own word (`control`); blind signing uses `blind`. |

**Vault: show / verify address**

| ID | Type | Unsafe control action | Hazard | Constraint / mitigation |
|---|---|---|---|---|
| UCA-A1 | Provided | Shows or exports a receive address the wallet does not control or will not scan (e.g. a BTC index far past the gap limit). | H3, H4 | Addresses derived on device; Verify on Precursor; the host can move the BTC receive index at most 19 past a base that only the user's "Next address" raises, one per press, however often it syncs; from index 20 on the Receive screen warns that a restored wallet may miss the address, because the device cannot see payments. |
| UCA-A2 | Not provided | The user receives without verifying, to a host-substituted address. | H3 | Verify on Precursor offered in the popup and setup checklist; recommended before large deposits (§2.1). |

**Vault: account-control changes (Sui address aliases, key retirement)**

| ID | Type | Unsafe control action | Hazard | Constraint / mitigation |
|---|---|---|---|---|
| UCA-K1 | Provided | Adds an alias key that is not on this device. | H1, H4 | `AliasNotYours` warning, typed `control`. |
| UCA-K2 | Out of order | Retires the Ed25519 key before the ML-DSA key is added and verified. | H4 | Upgrade flow runs the steps in order and prompts to verify the ML-DSA address on the device; `AliasDropsOwnKey` warning, typed `yes`. The ML-DSA key derives from the same seed, so the backup still recovers it. |

**User: approve / enter secrets / change settings**

| ID | Type | Unsafe control action | Hazard | Constraint / mitigation |
|---|---|---|---|---|
| UCA-U1 | Provided | Approves after reading only the computer screen. | H1 | Extension preview says the device is authoritative and has no approve button; digest hint points to the device's "Tx digest" line. |
| UCA-U2 | Provided | Approves despite a warning, from habit. | H5 | Warnings are words ("WARNING:"), sorted first; typed word required. Habit remains a risk (UCA-P1). |
| UCA-U3 | Provided | Types recovery words or the password into a computer. | H2 | The device never asks the computer for them; setup and docs say so (§2.1). The extension never handles them. |
| UCA-U4 | Provided, applied too long | Enables blind signing and leaves it on. | H1 | Persistent by owner decision D1; every blind request still shows a blind screen and needs typed `blind`. **Residual.** |
| UCA-U5 | Not provided | Never checks the backup or the device seals. | H4, (A7) | Two-word backup check at setup; provisioning checklist (§2.2). |

**Extension: forward / preview**

| ID | Type | Unsafe control action | Hazard | Constraint / mitigation |
|---|---|---|---|---|
| UCA-E1 | Provided | Shows a benign preview of a draining transaction. | H1 (via U1) | Since 2026-12-09 the preview warns when the whole gas coin is sent away or ≥ 90% of the SUI balance leaves. The device remains the control. |
| UCA-E2 | Provided too often | Floods the user with requests (fatigue). | H5 | One pending request per site, queue cap 8, 6 signing requests per minute per site (X-T2). |
| UCA-E3 | Provided | Shows an address split mid-group, inviting a wrong comparison. | H3 | Since 2026-12-09 addresses are grouped by four like the device and wrap only between groups. |

### 3.5 Loss scenarios: why a controller might issue a UCA

STPA looks for the causal factors behind each UCA, especially flaws in a
controller's process model. The main ones found:

| Scenario | Leads to | Causal factor | Control in place | Status |
|---|---|---|---|---|
| S1 The user believes the extension preview is the truth. | UCA-U1 | Process-model flaw: two screens, and the computer's is bigger and nicer. | "Device is authoritative" text; no approve button in the extension; training clips show the device review every time. | Accepted; keep in training. |
| S2 Typed `yes` on every send teaches the user to type it without reading. | UCA-U2, UCA-P1 | Feedback that does not distinguish routine from dangerous. | The 2026-12-09 policy change was reverted on 2026-12-24 because it let drains through. | **Open.** Candidate: yes/no only for recipients saved on the device. |
| S3 A dapp the user needs cannot be decoded; the user turns on blind signing permanently. | UCA-V4 → UCA-U4 | Controller (device) too strict, so the user removes the control. | Packs; generic Sui view allowed with blind off (D13). | Residual; track which dapps cause it. |
| S4 The device says "your account #5", the extension says "Account 0". | UCA-U1, UCA-A2 | Conflicting feedback between two controllers about the same entity. | Device says "your account" / "your post-quantum account" (2026-12-09). | Fixed. |
| S5 Devnet shows as "UNKNOWN chain" in capitals; users learn to ignore the network line. | UCA-V3 | Alarming feedback in a routine case dulls it for the real case. | Neutral wording for devnet/local (2026-12-09). | Fixed. |
| S6 Warning markers "!!" draw as hairlines in the device font. | UCA-U2 | Feedback not perceivable. | "WARNING:" / "Note:" (2026-12-09). | Fixed. |
| S7 Thief extracts device keys and guesses a short wallet password. | H2 | Low KDF cost forced by 16 MiB RAM and a 100 MHz CPU. | Password guidance. The BIP39 passphrase does not help: it is in the same record. | Residual; depends on the user. |
| S8 Evil maid replaces firmware via JTAG; the user enters the password into it. | H2 | No tamper resistance, only tamper evidence. | Potting, seals, user inspection; encrypted-only bitstreams with an eFuse key. | Residual; depends on the user and provisioning. |
| S9 Malware times signing over USB. | UCA-V6 | Secret-dependent timing on RV32 (divider, caches). | Constant-time libraries. | Open: verification not yet run. |
| S10 Wallet created in the emulator is used for real funds. | H2 | Predictable emulator RNG. | Docs (§1.6, §2.2); devnet-only demo wallets. | Documented. |

### 3.6 Open items

1. Remote timing verification (S9): taint checks and dudect on the host build,
   RV32 disassembly scan for `div`/`rem` on secrets, `mcycle` timing on
   hardware.
2. Measure offline guessing speed for bcrypt cost 7 and Argon2id 2 MiB × 8 on
   a current GPU, and turn the numbers into the password guidance in §2.1.
3. Track which dapps push users to blind signing (S3) and prioritise packs or
   decoders for them.
4. Re-run this analysis when the confirmation policy, the bridge, or the
   account-control flows change; record new UCAs here.

### 3.7 References

- Nancy G. Leveson, *Engineering a Safer World: Systems Thinking Applied to
  Safety*, MIT Press, 2011.
- Nancy G. Leveson and John P. Thomas, *STPA Handbook*, 2018.
- bunnie, ["Evaluating Precursor's Hardware Security"](https://bunniestudios.com/blog/?p=5979), 2020.
- betrusted wiki, "FAQ: FPGA AES Encryption Key (eFuse/BBRAM)".
- Ender, Moradi, Paar, ["The Unpatchable Silicon: A Full Break of the Bitstream Encryption of Xilinx 7-Series FPGAs"](https://www.usenix.org/system/files/sec20fall_ender_prepub.pdf), USENIX Security 2020.
