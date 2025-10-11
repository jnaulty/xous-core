# Vault Architecture Overview

## System Design Philosophy

The Vault app separates concerns into **responsive** and **blocking** operations:

- **Responsive operations** (main thread): UI rendering, keyboard input, list filtering
- **Blocking operations** (actions thread): Database access, modal dialogs, password generation

This separation ensures the UI remains responsive while heavy operations execute in the background.

## Threading Model

### Main Thread (src/main.rs)

**Purpose**: Responsive UI management

**Key Responsibilities**:
- Handle redraw events from GAM (Graphics Application Manager)
- Process keyboard input (navigation, search filtering)
- Manage mode switching (F1=FIDO, F2=TOTP, F3=Password, F4=Prefs)
- Display filtered credential lists

**Message Loop** (`main.rs:482`):
```rust
loop {
    let msg = xous::receive_message(sid).unwrap();
    match VaultOp::from_usize(msg.body.id()) {
        Some(VaultOp::Line) => { /* handle keyboard input */ }
        Some(VaultOp::IncrementalLine) => { /* handle search input */ }
        Some(VaultOp::Redraw) => { vaultux.redraw() }
        Some(VaultOp::ChangeFocus) => { /* foreground/background */ }
        // ...
    }
}
```

**Shared State** (Arc/Mutex):
- `mode: Arc<Mutex<VaultMode>>` - Current operating mode (Fido/Totp/Password)
- `item_lists: Arc<Mutex<ItemLists>>` - Cached credential lists for each mode
- `action_active: Arc<AtomicBool>` - Indicates if actions thread is blocking

**UX Object** (`ux::framework::VaultUx`):
- Manages list view rendering
- Handles search filtering
- Tracks selection state
- Provides autotype functionality (types credentials via USB HID)

### Actions Thread (src/actions.rs)

**Purpose**: Blocking database and modal operations

**Server ID**: Created in `main.rs:135`

**Key Responsibilities**:
- Create/edit/delete credentials (may show multiple modals)
- Retrieve full credential lists from PDDB
- Unlock/manage plausibly deniable "bases" (encrypted database overlays)
- Generate random passwords using TRNG

**ActionManager Structure**:
```rust
pub struct ActionManager<'a> {
    modals: modals::Modals,
    storage: RefCell<storage::Manager>,
    mode: Arc<Mutex<VaultMode>>,
    item_lists: Arc<Mutex<ItemLists>>,
    pddb: RefCell<pddb::Pddb>,
    tt: ticktimer_server::Ticktimer,
    action_active: Arc<AtomicBool>,
    opensk_mutex: Arc<Mutex<i32>>,
    // ...
}
```

**Two-Phase Locking**:
1. `activate()` - Sets `action_active = true`, locks current mode
2. `deactivate()` - Sets `action_active = false`, triggers UI redraw

This ensures the main thread doesn't change modes while actions execute.

**Message Opcodes** (`ActionOp`):
- `MenuAddnew` - Create new credential
- `MenuEditStage2` - Edit existing credential
- `MenuDeleteStage2` - Delete credential
- `UpdateMode` - Load credentials for current mode
- `ReloadDb` - Force reload from PDDB
- `MenuUnlockBasis` - Unlock encrypted basis
- `MenuManageBasis` - Lock/create bases

### FIDO USB Thread (main.rs:290)

**Purpose**: Handle FIDO2/U2F authentication via USB

**Key Responsibilities**:
- Receive HID packets from USB stack
- Process CTAP commands (MakeCredential, GetAssertion, etc.)
- Send HID responses
- Handle vendor-specific commands (backup/restore)

**Flow**:
```
USB Packet → ctap.process_hid_packet() → {
    HidIterType::Ctap(reply) → Send U2F packets
    HidIterType::Vendor(msg) → Handle backup/restore
}
```

**OpenSK Integration**:
- Uses `Ctap<XousEnv>` from `vault::Ctap`
- Environment wraps Xous-specific storage/UI (`env::xous::XousEnv`)
- CTAP state machine handles protocol details

**Kicker Thread** (main.rs:235):
Waits for FIDO USB activity to cease, then triggers a UI refresh to reflect credential changes made via USB.

### TOTP Pumper Thread (totp.rs)

**Purpose**: Periodically update TOTP codes

**Behavior**:
- Sleeps until next 30-second boundary
- Wakes up and triggers UI redraw
- Only active when in TOTP mode

**Message**: `totp::PumpOp::Pump`

### Icontray Thread (ux/icontray.rs)

**Purpose**: Display vault icon in IME icon tray

Provides a lightweight server that integrates with the Input Method Editor (IME) framework to show the vault app icon.

## Component Interactions

### Startup Sequence

1. **Prerequisites** (`prereqs.rs`):
   - Wait for PDDB to mount
   - Wait for time server to initialize
   - Register with GAM (Graphics Application Manager)
   - Create UX token

2. **Thread Spawning**:
   - Actions thread (blocking operations)
   - FIDO USB thread (if SoC compatible)
   - Kicker thread (USB update notifier)
   - TOTP pumper thread
   - Icontray thread

3. **Initial Load**:
   - Migration check (upgrade old data formats)
   - First focus event triggers DB load (`ActionOp::UpdateMode`)

### Mode Switching (F1/F2/F3)

**User presses F1 (FIDO)**:
```
main.rs:Line handler
  → mode = VaultMode::Fido
  → send ActionOp::UpdateMode (blocking)
  → vaultux.update_mode()
  → send VaultOp::Redraw
```

**Actions thread receives UpdateMode**:
```
ActionOp::UpdateMode
  → retrieve_db() if empty
  → return (unblocks main thread)
```

**Main thread redraws**:
```
VaultOp::Redraw
  → vaultux.redraw()
  → render filtered list for Fido mode
```

### Creating a New Password

**User selects "Add New" menu**:
```
main.rs → submenu raises MenuAddnew
         ↓
actions.rs:menu_addnew()
  1. Modal: Get description
  2. Modal: Get username
  3. Modal: Get/generate password
     - If empty → configure generator
     - If "bip39" → BIP39 word entry
     - Else → use as-is
  4. Create PasswordRecord
  5. storage.new_record() → PDDB
  6. Update item_lists cache
  7. deactivate() → triggers redraw
```

### Autotype Flow

**User selects "Autotype" menu**:
```
main.rs:MenuAutotype
  ↓
vaultux.autotype()
  1. Get selected entry from filtered list
  2. Read password from PDDB
  3. Update atime/count metadata
  4. Send keystrokes via USB HID
  5. Update item cache via ActionOp::UpdateOneItem
```

## Data Flow

### ItemLists Cache

**Purpose**: Fast filtering/rendering without hitting PDDB

**Structure** (`itemcache.rs`):
```rust
pub struct ItemLists {
    fido: BTreeMap<ListKey, ListItem>,
    totp: BTreeMap<ListKey, ListItem>,
    pw: BTreeMap<ListKey, ListItem>,
    // Filtered views:
    fido_f: Vec<ListKey>,
    totp_f: Vec<ListKey>,
    pw_f: Vec<ListKey>,
}
```

**ListKey** (sortable):
- Combines display name + PDDB key (GUID)
- Enables alphabetical sorting
- Used for O(log n) lookups

**ListItem**:
```rust
pub struct ListItem {
    name: String,        // Display name
    extra: String,       // Extra info (last used, count)
    dirty: bool,         // Needs redraw
    guid: String,        // PDDB key
    atime: u64,          // Last access time
    count: u64,          // Access count
}
```

**Filter Reset** (`filter_reset()`):
- Called after DB reload
- Rebuilds `xxx_f` filtered views
- Applies current search query

### PDDB Storage

**Dictionaries**:
- `vault.passwords` - PasswordRecord entries
- `vault.totp` - TotpRecord entries
- `u2f.app` - U2F credentials (AppInfo format)
- `opensk2` - FIDO2 credentials (PublicKeyCredentialSource)

**Key Format**:
- Passwords/TOTP: SHA256 hash of identifying fields (hex)
- U2F: SHA256 of application ID (hex)
- FIDO2: Numeric key from credential ID range

**Value Format**: Text-based key:value pairs separated by newlines

Example PasswordRecord:
```
version:1
description:GitHub
username:alice
password:correct-horse-battery-staple
notes:Personal account
ctime:1704153600
atime:1704240000
count:42
```

## Security Considerations

### Plausibly Deniable Bases

The PDDB supports multiple encrypted "bases" that appear indistinguishable from random data:

- **Default basis**: Always visible
- **Secret bases**: Unlocked with password, can be locked independently
- **Retention policy**: Persist or auto-lock on sleep

**Usage**:
- Store sensitive credentials in secret bases
- Only unlock when needed
- Lock before handing device to others

### Password Generation

Uses `passwords` crate with Xous TRNG:

**Security audit path** (from `actions.rs:193`):
```
PasswordGenerator
  → random_pick::pick_multiple_from_multiple_slices()
    → random_number::rand::thread_rng()
      → ThreadRng (per-thread ChaCha12Core CSPRNG)
        → OsRng::try_fill_bytes()
          → getrandom() → Xous TRNG service
```

Initial seed: 8 bytes from hardware TRNG
Stream cipher: ChaCha12 (12 rounds)

### Credential Isolation

**Thread safety**:
- `opensk_mutex` protects FIDO2 dict access
- Actions thread has exclusive DB write access
- Main thread only reads cached data

**USB access control**:
- `allow_host` flag gates vendor backup commands
- Only enabled during explicit "Readout Mode"
- Prevents unauthorized credential extraction

## Performance Optimizations

### Password List Rendering (`actions.rs:1063`)

**Problem**: Rendering 350+ passwords is slow

**Optimizations**:
1. **Reusable buffers**: Pre-allocate PasswordRecord, String buffers
2. **Avoid format!()**: Use `push_str()` for string building
3. **Dirty tracking**: Only update changed items
4. **Direct deserialization**: `from_vec()` into pre-allocated struct
5. **Cache expansion**: Pre-reserve list space (`expand()`)

**Performance markers**:
```rust
#[cfg(feature = "vaultperf")]
self.perfentry(&self.pm, PERFMETA_STARTBLOCK, index, line);
```

Enable with: `cargo xtask perf-image vault --feature vaultperf`

### TOTP Rendering

**Lazy evaluation**: TOTP codes computed only when visible
**Pump throttling**: Updates only when in TOTP mode
**Render gating**: `allow_totp_rendering` pauses pumper during modals

## Error Handling

**Modal notifications** (`report_err`):
```rust
fn report_err<T: Debug>(&self, note: &str, e: Option<T>) {
    log::error!("{}: {:?}", note, e);
    modals.show_notification(&format!("{}\n{:?}", note, e), None);
}
```

**Error propagation**:
- Storage layer: `Result<T, storage::Error>`
- PDDB layer: `Result<T, std::io::Error>`
- Display layer: Xous error codes as enum discriminants

**Recovery strategies**:
- Database not found → Empty list (first use)
- Deserialization error → Log warning, skip entry
- Out of memory → Show OOM count notification

## Extension Points

### Adding a New Credential Type

1. Add variant to `VaultMode` enum
2. Extend `ItemLists` with new BTreeMap + filter
3. Create storage record type in `storage.rs`
4. Add PDDB dictionary constant
5. Implement `retrieve_db()` branch in actions
6. Add F-key handler in main loop
7. Update UX rendering in `framework.rs`

### Adding a New Menu Action

1. Add opcode to `VaultOp` or `ActionOp`
2. Implement handler in main or actions
3. Add menu item in `submenu.rs`
4. Add translations in `locales/i18n.json`

### Customizing UI

**Font changes**: `ux/framework.rs:FONT_LIST`
**Menu structure**: `submenu.rs:create_submenu()`
**List rendering**: `ux/framework.rs:VaultUx::redraw()`
