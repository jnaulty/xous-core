# Display packs: end-to-end design (sources → signing → device)

Status: owner decisions P1–P10 recorded 2026-12-04 (§12). Builds on the device format in
[`clear-signing-spec.md`](clear-signing-spec.md) §2–§4 and the extension side in
[`extension-spec.md`](extension-spec.md) §4.6, §4.7 and §5.4. Owner decisions D2, D3 and D10
(clear-signing-spec §10) are taken as given. Open choices are numbered **P1–P10** in §12.

## 0. Summary

A display pack tells the Precursor how to describe a contract call: "Withdraw 0.0004 hBTC to
bc1q…" instead of a raw Move call. Packs cannot sign. **However, they control what the user
sees, so whoever can get a pack onto a device can make a harmful transaction look harmless.**
The device limits the damage: amounts and recipients are always shown, built-in decoders
can't be overridden, and every uncovered argument is listed. But in the end, a pack's signer
is trusted for the meaning of the intent text.

The device side is built and tested on the emulator. What doesn't exist yet is everything
around it:

- a public place where sources are written and reviewed;
- a reproducible build with a readable diff;
- a signer that devices trust;
- a catalog the extension can fetch;
- a refresh path that doesn't nag every 60 days;
- an incident runbook.

Recommendations:

1. **A public `packs` repo is the single source of truth.** Every change is a reviewed pull
   request, and every entry has a recorded real transaction and a golden review-text test.
2. **Ship signing in two stages.** First an **offline Dendritic key**, enrolled on devices
   through the existing "Pack signers" menu. Then the attested enclave service (D2), once
   pack volume justifies running it. The pack format doesn't change between stages.
3. **Add a "refresh-only" install** that the device confirms with a single press: same
   signer, same series, entries byte-identical apart from their dates. Any change to content
   still gets the full review. This makes the 60-day freshness rule (D3) livable.
4. **Use existing registries as inputs, never as trust:**
   - Ethereum: ERC-7730 descriptors, compiled to entries.
   - Sui: Move Registry (MVR) for names, version lists and source links.
5. **A transparency log** (each signed header hash posted on Sui) and a written revocation
   runbook, both in place before the first public pack.

## 1. What exists (2026-12-03)

| Piece | State |
|---|---|
| Pack format, Merkle proofs, signature, rollback, 60/180-day age, PDDB storage (`src/crypto/clear/pack.rs`) | done, Sui entries only. EVM bindings are refused with `pack_unsupported` |
| Bridge `pack_install` / `pack_list` / `pack_remove`; `signer_add` refused over USB; device menu "Pack signers" (add with typed `trust`, remove) | done, verified on the emulator |
| Trusted signers | `PINNED_SIGNERS` is **empty**; user-added keys; test key in hosted builds only |
| Pipeline `tools/clear-signing-packs/build_pack.py` (deterministic; Rust tests check it byte for byte) | done |
| Sources | `hashi.json` (5 entries, 3 KB packed), `fluid.json` (34 entries, 24 KB packed, about 1,000 hand-written lines) |
| Extension catalog UI, auto-refresh, pack sources | specified (extension-spec §5.4), **not built**. Packs are installed with the Python CLI today |
| Signing service, catalog hosting, transparency log | not built |

**What authoring costs.** Fluid took about a day to write, with evidence gathered from the
app's SDK config and on-chain signatures. The device budget is 2 MiB and 4,000 entries,
which is roughly 80 protocols the size of Fluid. Hand-writing will set the pace, so §3
focuses on tools that produce drafts.

## 2. Lifecycle

```text
 author ──PR──▶ review ──merge──▶ build (CI, deterministic) ──▶ diff report
   ▲                                     │
   │ version watcher opens PRs           ▼
   │ (new Sui package versions,     sign (stage 1: offline key; stage 2: enclave)
   │  ERC-7730 registry updates)         │
   │                                     ▼
   └──── incident: revoke ◀──── publish: catalog + header/entries + receipt,
                                         post header hash on Sui (transparency)
                                         │
                                         ▼
           extension: fetch catalog, verify, offer install / refresh
                                         │
                                         ▼
           device: verify sig, Merkle, rollback, age; review; store; use in reviews
```

## 3. Sources and authoring

### 3.1 Sui

Records stay hand-written: intent, labels and roles, plus a note on where each fact came
from, exactly as in `sources/fluid.json`. The machine parts are generated:

| Step | Tool | Trust |
|---|---|---|
| Package versions (original, latest, older) | Sui GraphQL `package.versions`; MVR `@org/app` names as the human key | facts from chain. An MVR name is only a label that leads to the package |
| Function signatures (params, type params, returns) | GraphQL normalized module, emitted as `params`/`returns` | from chain; the build re-checks them against chain at the pinned checkpoint |
| Draft entry: every public entry function with params filled in, `intent`/`fields` left as TODO | `packs draft <package or @mvr/name>` | none. A human fills in and justifies every label |
| Source link for the reviewer | MVR `PackageInfo` git repo/tag/path, else the protocol's repo | reviewers read the Move source before labelling |

Entries bind to package *version IDs* (spec §5, binding rule). Under D10 the pack also lists
every older ID of a protocol, so the device can warn "Newer version exists". **A version
watcher job** (daily, in CI) polls GraphQL for new versions of covered packages. When it finds
one, it opens a pull request with regenerated signatures and a diff of what changed, so a
protocol upgrade becomes a reviewable PR instead of a pack that silently goes stale.

### 3.2 Ethereum

Device work comes first: EVM bindings (`EvmCall`, `Evm712`, `EvmToken`, `EvmName`) are in the
format but refused at install. The build side compiles **ERC-7730** descriptors, as spec
§2.10 already outlines:

| ERC-7730 | Compiles to |
|---|---|
| `context.contract.deployments` (chainId, address) + function signature key | one `EvmCall` per deployment and selector; the function name is stored so the device re-derives the selector (D4) |
| `context.eip712` domain + `encodeType` | `Evm712` (type hash) |
| `intent` | `intent` (≤ 32 chars; descriptors with longer text are cut down by a human, never auto-truncated) |
| `tokenAmount`, `amount`, `addressName`, `date`, `duration`, `enum`, `unit`, `raw` | `TokenAmount`, `NativeAmount`, `Address`, `Date`, `Duration`, `Enum`, `Raw` |
| `calldata` (nested), `nftName`, `interpolatedIntent`, `includes` across repos | not supported in stage 1: the descriptor is skipped and listed in the build report |

Import rule: take descriptors from the `ethereum/clear-signing-erc7730-registry` repo at a
**pinned commit**. Compile only those that either have at least one ERC-8176 attestation from
an attester we trust, or a Dendritic review recorded in `packs/reviews/`. The registry says its
own review "is not the trust layer", so inclusion in the registry alone isn't enough. Proxy
contracts get the `UPGRADEABLE` flag, using Sourcify's proxy resolution.

### 3.3 Tokens and names

Token entries (symbol, decimals) and name entries come from the same repo, each with
evidence:

- Sui: `CoinMetadata` on chain.
- Ethereum: `decimals()`/`symbol()` read at a pinned block.

A pack token can't reuse a built-in symbol; the device already refuses that.

### 3.4 Review rules (enforced in CI where possible)

1. **Evidence for every fact:** source commit, chain query or official doc, in the entry's
   `notes`.
2. **A recorded real transaction per entry** (`vectors/<protocol>/*.b64`), as was done for
   Hashi and Fluid, with a **golden review-text test**. CI renders the device review with the
   Rust code (the crypto-tests harness) and compares it with the checked-in text. Reviewers
   approve the *text the user will see*, not JSON.
3. **Two reviewers** for any entry that labels a value-moving parameter (`Role::Amount`,
   `Recipient`, `Spender`) or carries `HIGH_RISK`. One reviewer is enough for names, tokens
   and constructors.
4. **No "safe" language.** Intents are verbs ("Borrow", "Withdraw to Bitcoin"), never
   reassurance.
5. **Coverage requests** come in through an issue template asking for package IDs, the source
   link and a sample transaction. Protocol teams can send a PR themselves, but it gets the
   same review.

## 4. Repository and build

```text
packs/                       (public; CC0 for data, Apache-2.0 for tools, matching MVR / ERC-7730)
  sources/sui/<protocol>.json
  sources/evm/imports.toml   pinned ERC-7730 registry commit + allowlist of descriptor paths
  reviews/                   Dendritic reviews of imported descriptors (hash + reviewer + date)
  vectors/<protocol>/        real transactions + golden review text
  series.toml                series ids, titles, which protocols go in which series
  tools/                     build_pack.py, draft, watcher, diff (moved from xous-core)
  .github/workflows/         lint, golden tests, build, diff, version watcher
```

The build is the existing deterministic `build_pack.py` plus:

- an **input manifest** listing every source file and imported descriptor by SHA-256,
  together with the pipeline commit;
- a **diff report** against the last published seq, giving per protocol the entries added,
  changed and removed, and the review text before and after for changed entries.

The signer, at either stage, signs only a build whose manifest matches a merged commit.

Series: one series per **chain family and risk class**, not one per protocol. For example:
1 = Sui DeFi, 2 = Ethereum DeFi, 3 = tokens and names. This keeps installs to a few approvals
and fits FB-8: an install replaces a whole series.

## 5. Signing (D2), staged

### 5.1 Stage 1: offline Dendritic key (ships first)

- An Ed25519 key is generated and kept offline. Options include an air-gapped laptop, or a
  Precursor running a small signing app, which would also be a good demo.
- The key is **not** added to firmware. Users enrol it in **Crypto › Wallet settings › Pack signers › Add a
  signer**, typing the name and the 64-hex key, then `trust`. Docs and the extension show the
  fingerprint to compare. This is the existing user-signer path, so no new device code is
  needed.
- Signing happens monthly, plus on demand for incidents. Each monthly run re-signs every
  series with a new `issued_at`, which keeps entries fresh under D3 (see §7).

Residual risk: the key is a single point of trust. Theft lets an attacker mislabel calls until
users remove the signer. The transparency log (§5.3) makes covert signing detectable, though
it can't prevent it.

### 5.2 Stage 2: attested enclave service

As in extension-spec §4.7: the pipeline runs inside a Nautilus / AWS Nitro enclave with a
reproducible image and published PCRs, and the key is generated inside the enclave.

What the enclave adds over stage 1:

- the key can't be copied out;
- every signature provably came from the published pipeline run over a published input
  manifest.

What it does **not** add: correct labels. The sources are still written by people.

The open question is how devices come to trust a key that changes at every enclave restart
(**FB-18**):

| Option | Device work | Trust root | Rotation |
|---|---|---|---|
| (a) Device verifies the Nitro attestation document in each install | CBOR/COSE parser, P-384 ECDSA, X.509 chain to a pinned AWS Nitro root, allowed-PCR set | AWS root + our PCR set | automatic; PCR set updated by typed `trust` |
| (b) Offline Dendritic root certifies each enclave key after checking its attestation | one extra Ed25519 check | the offline root (stage 1's key, promoted) | sign a certificate per restart |
| (c) Enclave key enrolled like a user signer | none | the user, per key | re-enrol at every restart (unworkable) |

Recommendation (**P3**): **(b) at first, then (a)** if users ask for "no Dendritic key at all".
(b) reuses stage 1's key and device code, and the certificate can carry the PCRs so the
extension can display them. (a) is the stronger story but adds the biggest new parser surface
on the device (CBOR, COSE, X.509, P-384). If adopted, it should be fuzzed and built in Rust
with no C.

### 5.3 Transparency

For every signed header, post `{series, seq, header_hash, manifest_hash}` to a Sui object or
event under a Dendritic address (X17). Anyone can list what was signed:

- the extension can show "published in the transparency log ✓" by checking it through Sui
  GraphQL;
- a monitor job alerts if a header appears that CI didn't produce.

The cost is one small Sui transaction per release.

## 6. Distribution

Use the `catalog.json` format, detached signature and static layout from extension-spec §4.6,
hosted at `packs.<domain>` with a GitHub Releases mirror. Hosting needs **no trust** (the
device verifies everything), only availability. Paths are immutable per seq. `catalog.json`
gets a short cache time.

The extension:

- fetches daily;
- verifies the header signature and Merkle root (for UX; the device's check is the one that
  counts);
- compares against `pack_list`;
- shows install, update and age badges (§5.4 of the extension spec).

## 7. Install and refresh

D3 makes entries stale after 60 days. At one series per chain family, a Sui DeFi user faces
a pack install every month. Each install today shows the full install review plus yes/no, so
users will learn to tap through it. That defeats the point of the review.

**Refresh-only install (new device rule, P5; built 2026-12-04: `PackSet::is_refresh`, one dynamic-notification screen where the center key accepts and any other key cancels; raising `min_valid_seq` always gets the full review).** The device accepts a pack install as a
*refresh* when all of these hold:

- same signer and series, `seq` greater than the stored one;
- the set of binding ids is identical to what is stored for that series;
- every entry body is byte-identical (the device compares stored entry hashes);
- `revoked` is empty and `min_valid_seq` has not moved past any stored entry's seq.

A refresh shows one screen and takes a single press:

```text
Refresh display packs
Sui DeFi #47 (Dendritic packs)
31 entries, no changes
Fresh until 2027-02-01
[ Press any key ]
```

It updates `issued_at` and seq. Anything else (added, changed or removed entries) gets the
full review, which shows per-protocol counts of added, changed and removed entries.

The extension does a refresh on the next device connection after a new seq appears, never
while a signing request is pending. Under X16 it is not silent: the user sees the device
screen. But it is a single press.

Install budget: one approval per series per change. Typical cadence is one refresh a month
per series, plus content changes when protocols upgrade.

**Device install rules (review fixes, 2026-12-06).**

- A bundle must carry exactly `entry_count` entries, each leaf index once. The host cannot
  leave out the entry a new seq corrects.
- An install replaces the whole series. Entries the same signer's series held before and
  the new seq leaves out are removed. A header-only seq empties the series (revocation).
- Within a series, `issued_at` may not go backwards (refused as a rollback).
- Across series and signers, the newest `issued_at` wins. An older pack never replaces a
  newer entry for the same binding.
- The device keeps a clock floor: the newest `issued_at` it ever accepted (pref
  `crypto.pack.clock_floor`). Pack ages use `max(RTC, floor)`; an unset RTC stays
  "clock unknown".
- Storage writes the anti-rollback state first and restores the previous entries if an
  entry write fails.
- Pack Token and `Units` symbols are 1-11 characters of `[A-Za-z0-9.]`. They may not match
  a built-in symbol, ignoring case and the look-alikes l/I/1 and O/0.
- `Recipient` fields must use the `Address` or `BtcWitnessProgram` format.
- A coin or balance passed to a pack call must sit in a param the pack declares coin-like,
  taken by value or `&mut`. A verified object must have the declared type. Otherwise the
  entry does not match and the generic view is shown.

## 8. Revocation and incidents

| Event | Action | Users protected when |
|---|---|---|
| Wrong label found | PR fixes the entry; release a new seq with `revoked: [binding_id]` (or a corrected entry); extension shows an urgent banner "Update display packs: <protocol> label corrected" | they install the new seq. Otherwise the entry goes stale at 60 days and is ignored at 180 days (OLD PACK confirmation from day 60) |
| Malicious entry signed (key stolen) | Publish a **revocation-only seq** with `min_valid_seq = new seq` (drops everything older from the series), then re-sign the good content with a new key; tell users to remove the old signer (Crypto › Wallet settings › Pack signers › Remove) | they install the revocation or remove the signer. The transparency monitor should catch the bad header within hours |
| Protocol compromised or deprecated | `DEPRECATED` / `HIGH_RISK` flag in a new seq | they install the new seq |
| Key compromise at stage 2 | PCR set or certificate revoked; enclave restarted with a new key | as above |

The 180-day window means a device that never updates can show a revoked label for up to 180
days, behind the OLD PACK confirmation from day 60. Shortening the grace period is the only
device-side lever (**P6**).

Write the runbook (`packs/INCIDENTS.md`) before the first public pack: who can sign an
emergency seq, how to reach users, and the template banner text.

## 9. Governance

- **Who decides what is covered:** Dendritic maintainers, in public. Protocol teams and the
  community propose through PRs and issues.
- **Multiple curators** without more code: anyone can run the same pipeline with their own key
  (path B in D2). Users enrol them under Pack signers. The device labels each entry with its
  signer, and the extension's "Pack sources" lists them.
- **Third-party attestation** (ERC-8176 on ERC-7730 descriptors) feeds the import filter now.
  Device-side verification of attestations is phase 3 (spec §3.1).
- **Liability wording:** "signed by Dendritic packs, reviewed by <names>". Never "verified
  safe".

## 10. Milestones

| # | Deliverable | Depends on |
|---|---|---|
| M1 | `packs` repo with Hashi + Fluid moved in; CI with golden review tests and diff report; offline key; series 1 (Sui DeFi) signed and published as static files; docs on enrolling the signer | P1, P2, P4 |
| M2 | Extension: catalog fetch, verify, install/update UI, age badges, auto-refresh prompt; device: refresh-only install (§7) | M1, P5 |
| M3 | More Sui coverage (DeepBook v3, Cetus, Suilend, NAVI, Scallop, Aftermath) via `packs draft` + version watcher | M1 |
| M4 | Device EVM bindings + ERC-7730 import (Aave v3, Lido, Uniswap tokens/names; the Universal Router stays a firmware decoder) | device work, P7 |
| M5 | Transparency posting + monitor | M1 |
| M6 | Enclave signer (stage 2), FB-18 option per P3 | M1–M5 running smoothly |

## 11. Size and cost estimates

| Item | Estimate |
|---|---|
| Authoring a Sui protocol (with draft tool) | 0.5–1 day for a Fluid-sized protocol; 1–2 hours for a Hashi-sized one |
| Device storage | 2 MiB / 4,000 entries; at Fluid density (0.7 KB per entry) about 80 protocols |
| Hosting | static, under 10 MB a month at launch scale; free tier of any static host |
| Transparency | one Sui transaction per release (a fraction of a cent) |
| Enclave (stage 2) | one always-on Nitro-capable EC2 instance plus on-chain registration; significant operational effort |

## 12. Owner decisions (2026-12-04)

| # | Question | Decision |
|---|---|---|
| P1 | Where the `packs` repo lives and its licence | **Private until launch, public afterwards.** Until then, outside review comes only from people we invite; the transparency log (§5.3) and published pack files still let anyone see *what* was signed. Licence at publication: data CC0, tools Apache-2.0 (as recommended) unless decided otherwise then. |
| P2 | Stage 1 key custody | **Air-gapped laptop now**, paper backup of the seed in two places. Owner direction for what follows: a **Precursor pack-signing app** or a **Nautilus setup**, with sources (and build inputs) published to **Walrus** or similar content-addressed storage, so the inputs behind every signature stay retrievable by hash. |
| P3 | Enclave key trust (FB-18) | Offline root certifies each enclave key first; device-side Nitro attestation later if asked (option b, then a). |
| P4 | Series layout | 1 = Sui DeFi, 2 = Ethereum DeFi, 3 = tokens and names. |
| P5 | Refresh-only install | Yes: byte-identical refreshes need a single press; any content change gets the full review. |
| P6 | 180-day grace | Keep 180 days; OLD PACK reviews show the revocation notice when the extension knows it. |
| P7 | ERC-7730 import filter | At least one trusted ERC-8176 attestation or a Dendritic review; nested `calldata` formats skipped at first. |
| P8 | Reviewers | Two for value-moving fields or HIGH_RISK; one for names and tokens. |
| P9 | Protocol-team PRs | Accepted through the same review; their sign-off recorded in `notes`. |
| P10 | Signing cadence | Monthly (day 1) and on demand. |

Consequences for the plan:

- **M1** creates the `packs` repo private. "Public" in §4 and the governance text in §9
  apply from launch. Before launch, protocol-team PRs (P9) need an invitation.
- **Walrus (P2 direction).** Store each release's input manifest and sources as Walrus blobs
  and record the blob IDs next to the header hash in the transparency post (§5.3). That gives
  a Nautilus signer (stage 2) the same content-addressed inputs, and lets anyone fetch exactly
  what was signed even while the repo is private. To specify in M5/M6.
- **P5** is a device change (refresh detection and the single-press screen), scheduled with M2.

## Appendix A. ERC-7730 and the Move Registry

They solve different problems.

| | ERC-7730 | Move Registry (MVR) |
|---|---|---|
| What it is | A JSON format for **how to display** an EVM contract call or EIP-712 message: intent text, which arguments matter, how to format each (token amount, date, address name, enum) | A **name registry** for Sui Move packages: `@org/app` (namespace = a SuiNS name) resolves to a package address per network, with version history and source location |
| Status | ERC, Draft (created 2024-02-07); public registry `ethereum/clear-signing-erc7730-registry`, CC0, about 100+ entities | Beta; run by Mysten Labs / Sui Foundation; Apache-2.0 tooling; resolver at `mainnet.mvr.mystenlabs.com`; TS SDK plugin, CLI |
| Binds to | chainId + contract address + function selector (or EIP-712 domain + type) | name → package ID (+ version); `PackageInfo` object proves ownership and points at source |
| Says what a call *means* | yes (that's its purpose) | **no**: no argument meanings, labels or formats |
| Trust | the ERC leaves attestation out of scope; the registry's review "is not the trust layer"; trust comes from ERC-8176 / EAS attestations by auditors | owner proves control of the package (UpgradeCap / `PackageInfo`) and the SuiNS name; no review of what the code does |
| Use in packs | **source** of Ethereum entries, compiled to the device format after the import filter (§3.2) | **input** to the Sui pipeline: human-readable keys, version lists for the watcher and D10 older-ID warnings, links to source for reviewers. Never shown on the device as a trusted name unless a reviewed pack entry says so |

Sui has no equivalent of ERC-7730 today. The `sources/sui/*.json` format is effectively one.
Publishing it as an open format (a Sui counterpart of ERC-7730 keyed by package ID, module and
function) is an opportunity to lead rather than follow.

Sources: https://eips.ethereum.org/EIPS/eip-7730 ;
https://github.com/ethereum/clear-signing-erc7730-registry (README, docs/REVIEWING.md,
auditors/README.md) ; https://www.moveregistry.com/ ;
https://docs.sui.io/sui-stack/mvr/move-registry ; https://github.com/MystenLabs/mvr (read
2026-12-03).
