---
name: test-precursor-app
description: Build, run, and visually test a Xous app (e.g. vault) on the Precursor hosted emulator. Use when asked to test/run/screenshot/verify a Xous or Precursor app's UI/UX, drive its menus, or confirm an app change works on-device. Covers compile-check, offline unit tests, and driving the live hosted GUI with keystrokes + screenshots.
argument-hint: [app name (e.g. vault) and what to test]
---

You are testing a **Xous app on the Precursor hosted emulator** in this repo (`xous-core`). Xous apps are GAM (graphics) apps; "hosted" mode runs the whole OS as native Linux processes and renders the device screen to an X11 window. Pick the cheapest layer that answers the question, then escalate.

## Three layers of testing (cheapest first)

1. **Compile-check** (seconds–minutes): `cargo check -p <app> --features <app-features>,hosted`
   - The `hosted` feature is **required** — it propagates `gam`/`trng`/`tts-frontend` to `modals`/`ux-api`. Without it you get spurious "undeclared type `Trng`/`ItemName`" errors.
   - Also check the no-feature build if your change is behind a `#[cfg(feature=...)]`: `cargo check -p <app> --features hosted`.

2. **Offline unit/integration tests** (seconds): run the app's pure logic on the host.
   - ⚠️ `cargo test -p <app>` on a **binary** app often does NOT build — unrelated modules (e.g. vault's CTAP code: `Instant::new`) break the test target under hosted. Don't fight it.
   - Preferred pattern: a **standalone host test crate** that pulls the real source via `#[path]` (see `apps/vault/crypto-tests`: its `src/lib.rs` does `#[path = "../../src/crypto/mod.rs"] pub mod crypto;` so tests exercise shipping code with no drift). Run with `cd apps/vault/crypto-tests && cargo test`. Use `-- --ignored` for network/live tests.

3. **Live hosted GUI** (minutes + interactive): build, launch the emulator, drive it with keystrokes, and screenshot to verify. This is the only way to validate actual UI/UX. See below.

## Building & launching the hosted GUI

- **Run (launches emulator):** `cargo xtask run <app> [--feature <app-feature>]`
  - This builds the full hosted system (kernel + services + app) and opens the device window. It does NOT exit — **launch it with `run_in_background: true`** and poll/screenshot.
  - App-specific features go via `--feature` (e.g. `cargo xtask run vault --feature crypto-wallet`).
- **Build-only (CI/smoke):** `cargo xtask hosted-ci <app>` — builds the hosted image without running.
- The menu/app-name constants (`gam::APP_NAME_<APP>`, `APP_MENU_0_<APP>`) are **auto-generated** into the untracked `services/gam/src/apps.rs` from `apps/manifest.json` by xtask at build time. Plain `cargo check` won't generate them — run an xtask build (e.g. `cargo xtask hosted-ci <app>`) if you hit "not found in `gam`".

## Driving & screenshotting the emulator (the non-obvious part)

The device window is **titled `Precursor`**, is **336×536 px**, and lives on the X display (often `DISPLAY=:1` here — detect it; X11 sockets are under `/tmp/.X11-unix/`).

```bash
export DISPLAY=:1                                   # or whatever is set
WID=$(xdotool search --name Precursor | head -1)    # find the window
xdotool getwindowgeometry "$WID"                    # sanity (expect 336x536)
import -window "$WID" /tmp/shot.png                 # screenshot (ImageMagick `import`)
```

Then **Read `/tmp/shot.png`** to see the screen. Tools present here: `import` (ImageMagick), `xwd`, `convert`, `xdotool`. (`scrot`/`maim` may be absent.)

**Navigation (verified 2026-11-19 against `services/graphics-server/src/backend/minifb.rs`):**
- **Send real keystrokes, not per-window events.** minifb ignores `xdotool key --window …` (synthetic XSendEvent). Do `xdotool windowactivate --sync "$WID"` and then plain `xdotool key --clearmodifiers <key>` / `xdotool type --delay 150 "<text>"` (XTEST), which go to the focused window.
- `Home` = the center **∴ select key**. It opens the **main menu** from the home screen, and it is also how you **select** an item in menus and radio lists. `Return` does NOT select in menus (it only submits text fields).
- `Up`/`Down` move the selection. From the main menu: Down → "Switch to App…" → `Home` → pick the app → `Home`.
- `F1`–`F4` send 0x11–0x14: on the home screen F1 just toggles the backlight; **inside vault they switch tabs** (F1 FIDO, F2 TOTP, F3 Passwords, F4 Crypto with `crypto-wallet`). Inside vault, `Return` opens the vault item menu (View Addresses, Sign Message, Transfer SUI, …).
- **Never send `Escape`** — it closes the emulator window.
- Pause ~0.8 s between keys (foreground `sleep` may be blocked; `timeout 0.8 tail -f /dev/null` works as a delay).
- A modal that draws **inverted text from an untrusted process** is refused by GAM ("Attempt to draw inverted text without sufficient trust level"), and the modal can crash. Inverted/"password box" style is reserved for trusted services (PDDB, root-keys).

**Critical loop — keystroke injection is flaky:** after EVERY navigation step, screenshot and Read it to confirm the selection actually moved before sending the next key. Don't fire a blind sequence (`Down; Home`) and assume it worked — selection (`Home`) in particular often doesn't register first try; re-send and re-screenshot.

## Blockers to expect

- **No rootkeys / PDDB on a fresh instance** — the home screen shows "Backup key not set". Apps that need storage (vault uses PDDB) can't create/load data until rootkeys are initialized. If you must test storage flows, initialize rootkeys first (main menu → key/backup setup), or accept that you can only reach the app's empty-state UI.
- **Stale binary** — `cargo xtask run` builds a snapshot; edits made *after* launch are NOT live. Rebuild+relaunch to test new code.
- **Headless** — if no X display is available, the GUI can't render; fall back to layers 1–2 and say so.

## Cleanup

The hosted run leaves a `xous-kernel` process tree (plus the app) running. When done, stop it:
```bash
pkill -f 'target/release/xous-kernel' 2>/dev/null   # or kill the xtask/background task you started
```
Tell the user it was running and that you stopped it (or left it for them to poke at).

## Reporting

State which layer(s) you ran and the result plainly. For GUI work, include what each screenshot showed and which screens you could/couldn't reach (and why — e.g. PDDB uninitialized). Never claim the UI "works" from a compile-check alone — distinguish "compiles", "logic tested", and "rendered/driven on-device".

When given `$ARGUMENTS`, treat it as the app name and what to test. If the app isn't specified and it's ambiguous, ask; otherwise default to the app under the current working directory.
