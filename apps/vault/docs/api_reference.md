# API Reference

## Public Message Interfaces

### VaultOp (vault_api.rs)

Primary opcodes for communicating with the vault server.

```rust
pub enum VaultOp {
    Line = 0,               // Keyboard input line
    IncrementalLine,        // Search input (incremental)
    Redraw,                 // Request UI redraw
    FullRedraw,             // Full redraw (ignore dirty rects)
    ReloadDbAndFullRedraw,  // Reload DB and full redraw
    ChangeFocus,            // Focus state change

    // Menu operations
    MenuChangeFont,         // Change display font
    MenuDeleteStage1,       // Delete credential (stage 1)
    MenuEditStage1,         // Edit credential (stage 1)
    MenuAutotype,           // Type credential via USB HID
    MenuReadoutMode,        // Enable backup readout
    MenuAutotypeRate,       // Configure autotype speed
    MenuLeftyMode,          // Configure left-handed mode

    BasisChange,            // PDDB basis changed
    Nop,                    // No operation
    Quit,                   // Shutdown vault
}
```

### ActionOp (actions.rs)

Internal opcodes for the actions thread.

```rust
pub enum ActionOp {
    // Menu operations
    MenuAddnew,             // Create new credential
    MenuEditStage2,         // Edit credential (stage 2)
    MenuDeleteStage2,       // Delete credential (stage 2)
    MenuClose,              // Close menu (trigger redraw)
    MenuUnlockBasis,        // Unlock encrypted basis
    MenuManageBasis,        // Manage basis (lock/create)

    // Internal operations
    UpdateMode,             // Update operating mode
    UpdateOneItem,          // Update single item cache
    ReloadDb,               // Reload database
    Quit,                   // Shutdown

    #[cfg(feature = "vault-testing")]
    GenerateTests,          // Populate test data
}
```

## Storage API

### StorageContent Trait (storage.rs)

Interface for credential types stored in PDDB.

```rust
pub trait StorageContent {
    fn settings(&self) -> ContentPDDBSettings;
    fn set_ctime(&mut self, value: u64);
    fn from_vec(&mut self, data: Vec<u8>) -> Result<(), Error>;
    fn to_vec(&self) -> Vec<u8>;
    fn hash(&self) -> Vec<u8>;
}
```

**Implementors**:
- `PasswordRecord` - Username/password pairs
- `TotpRecord` - TOTP/HOTP secrets

### Storage Manager (storage.rs)

High-level interface for credential CRUD operations.

```rust
pub struct Manager {
    pddb: pddb::Pddb,
}

impl Manager {
    pub fn new(xns: &XousNames) -> Manager;

    // Create new record
    pub fn new_record(
        &mut self,
        record: &mut dyn StorageContent,
        basis: Option<String>,
        overwrite: bool,
    ) -> Result<(), Error>;

    // Create multiple records (batch)
    pub fn new_records(
        &mut self,
        records: Vec<Box<dyn StorageContent>>,
        basis: Option<String>,
        overwrite: bool,
    ) -> Result<(), Error>;

    // Retrieve all records of a type
    pub fn all<T: StorageContent + Default>(
        &self,
        kind: ContentKind
    ) -> Result<Vec<T>, Error>;

    // Get single record
    pub fn get_record<T: StorageContent + Default>(
        &self,
        kind: &ContentKind,
        key_name: &str,
    ) -> Result<T, Error>;

    // Update existing record
    pub fn update(
        &mut self,
        kind: &ContentKind,
        key_name: &str,
        record: &mut dyn StorageContent,
    ) -> Result<(), Error>;

    // Delete record
    pub fn delete(
        &mut self,
        kind: ContentKind,
        key_name: &str
    ) -> Result<(), Error>;
}
```

### PasswordRecord (storage.rs:538)

```rust
pub struct PasswordRecord {
    pub version: u32,          // Record format version (currently 1)
    pub description: String,   // Display name
    pub username: String,      // Username/email
    pub password: String,      // Password (or hex-encoded BIP39 seed)
    pub notes: String,         // Notes field
    pub ctime: u64,            // Creation time (Unix epoch)
    pub atime: u64,            // Last access time
    pub count: u64,            // Access count
}

impl PasswordRecord {
    pub fn alloc() -> Self;    // Pre-allocate with capacity
    pub fn clear(&mut self);   // Reset for reuse
}
```

**Serialization Format**:
```
version:1
description:My Account
username:user@example.com
password:hunter2
notes:Important account
ctime:1704067200
atime:1704153600
count:5
```

**PDDB Key**: SHA256(description + username) in hex

### TotpRecord (storage.rs:275)

```rust
pub struct TotpRecord {
    pub version: u32,          // Record format version (currently 2)
    pub secret: String,        // Base32-encoded shared secret
    pub name: String,          // Display name
    pub algorithm: TotpAlgorithm,  // HMAC algorithm (SHA1/SHA256/SHA512)
    pub notes: String,         // Notes field
    pub digits: u32,           // Code length (typically 6 or 8)
    pub timestep: u64,         // Time step in seconds (30 for TOTP, counter for HOTP)
    pub ctime: u64,            // Creation time
    pub is_hotp: bool,         // true=HOTP (counter-based), false=TOTP (time-based)
}
```

**Serialization Format**:
```
version:2
secret:JBSWY3DPEHPK3PXP
name:Example Service
algorithm:HmacSha1
notes:2FA for example.com
digits:6
timestep:30
hotp:0
ctime:1704067200
```

**PDDB Key**: SHA256(name) in hex

### AppInfo (vault_api.rs:106)

U2F credential metadata format.

```rust
pub struct AppInfo {
    pub name: String,      // Display name
    pub id: [u8; 32],      // Application ID (SHA256)
    pub notes: String,     // Notes
    pub ctime: u64,        // Creation time
    pub atime: u64,        // Last use time
    pub count: u64,        // Use count
}

// Serialization
pub fn serialize_app_info(appinfo: &AppInfo) -> Vec<u8>;
pub fn deserialize_app_info(descriptor: Vec<u8>) -> Option<AppInfo>;
```

**Serialization Format**:
```
name:example.com
id:a1b2c3d4e5f6...
ctime:1704067200
atime:1704153600
count:3
```

**PDDB Key**: Hex-encoded application ID

## TOTP/HOTP API (totp.rs)

### TotpAlgorithm

```rust
pub enum TotpAlgorithm {
    HmacSha1,
    HmacSha256,
    HmacSha512,
}

impl TotpAlgorithm {
    fn from_str(s: &str) -> Result<Self, &'static str>;
    fn to_string(&self) -> &'static str;
}
```

### Code Generation

```rust
pub fn totp_code(
    secret: &[u8],
    time: u64,
    timestep: u64,
    digits: u32,
    algorithm: &TotpAlgorithm
) -> String;

pub fn hotp_code(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: &TotpAlgorithm
) -> String;
```

**Usage**:
```rust
let secret = base32::decode(
    base32::Alphabet::RFC4648 { padding: false },
    "JBSWY3DPEHPK3PXP"
).unwrap();

let now = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .unwrap()
    .as_secs();

let code = totp_code(&secret, now, 30, 6, &TotpAlgorithm::HmacSha1);
// Returns "123456"
```

## Item Cache API (itemcache.rs)

### ItemLists

Manages in-memory credential lists for fast filtering.

```rust
pub struct ItemLists {
    fido: BTreeMap<ListKey, ListItem>,
    totp: BTreeMap<ListKey, ListItem>,
    pw: BTreeMap<ListKey, ListItem>,
    // ... filtered views
}

impl ItemLists {
    pub fn new() -> Self;

    // Insert or update item
    pub fn insert_unique(
        &mut self,
        mode: VaultMode,
        item: ListItem
    ) -> Option<&mut ListItem>;

    // Remove item
    pub fn remove(
        &mut self,
        mode: VaultMode,
        key: ListKey
    ) -> Option<ListItem>;

    // Get item reference
    pub fn get(
        &self,
        mode: VaultMode,
        key: &ListKey
    ) -> Option<&ListItem>;

    // Clear all items for mode
    pub fn clear(&mut self, mode: VaultMode);

    // Clear all modes
    pub fn clear_all(&mut self);

    // Rebuild filtered views
    pub fn filter_reset(&mut self, mode: VaultMode);

    // Apply search filter
    pub fn filter(&mut self, mode: VaultMode, query: &str);

    // Get filtered item count
    pub fn filtered_len(&self, mode: VaultMode) -> usize;

    // Iterate filtered items
    pub fn iter_filtered(&self, mode: VaultMode) -> impl Iterator<Item = &ListItem>;
}
```

### ListKey

Sortable key combining display name and GUID.

```rust
pub struct ListKey {
    combined: String,  // "{name}\0{guid}"
}

impl ListKey {
    pub fn key_from_parts(name: &str, guid: &str) -> Self;
    pub fn name(&self) -> &str;      // Extract name portion
    pub fn guid(&self) -> &str;      // Extract GUID portion
}

// Implements Ord for alphabetical sorting
```

### ListItem

```rust
pub struct ListItem {
    name: String,       // Display name (before \0)
    extra: String,      // Extra info line
    dirty: bool,        // Needs redraw
    guid: String,       // PDDB key
    atime: u64,         // Last access time
    count: u64,         // Access count
}

impl ListItem {
    pub fn new(
        name: String,
        extra: String,
        dirty: bool,
        guid: String,
        atime: u64,
        count: u64
    ) -> Self;

    pub fn key(&self) -> ListKey;
    pub fn name(&self) -> &str;
    pub fn name_push_str(&mut self, s: &str);
    pub fn name_clear(&mut self);
}
```

## UX Framework API (ux/framework.rs)

### VaultUx

Main UI manager for the vault app.

```rust
pub struct VaultUx {
    // ... private fields
}

impl VaultUx {
    pub fn new(
        token: u32,                          // GAM token
        xns: &XousNames,
        sid: xous::SID,
        menu_mgr: MenuMatic,
        actions_conn: xous::CID,
        mode: Arc<Mutex<VaultMode>>,
        item_lists: Arc<Mutex<ItemLists>>,
        action_active: Arc<AtomicBool>,
    ) -> Self;

    // Mode management
    pub fn update_mode(&mut self);
    pub fn basis_change(&mut self);

    // Navigation
    pub fn nav(&mut self, dir: NavDir);
    pub fn raise_menu(&mut self);

    // Input handling
    pub fn input(&mut self, s: &str) -> Result<(), xous::Error>;

    // Rendering
    pub fn redraw(&mut self) -> Result<(), xous::Error>;

    // Selection
    pub fn selected_entry(&self) -> Option<SelectedEntry>;

    // Autotype (USB HID keyboard emulation)
    pub fn autotype(&mut self, include_username: bool) -> Result<(), xous::Error>;

    // Display settings
    pub fn set_glyph_style(&mut self, style: GlyphStyle);
    pub fn get_glyph_style(&mut self);
    pub fn set_autotype_delay_ms(&mut self, delay: usize);

    // Focus management
    pub fn change_focus_to(&mut self, state: &gam::FocusState);
    pub fn ensure_hid(&mut self);

    // Backup mode
    pub fn readout_mode(&mut self, entering: bool);
}
```

### NavDir

```rust
pub enum NavDir {
    Up,       // Move selection up
    Down,     // Move selection down
    PageUp,   // Page up
    PageDown, // Page down
}
```

### SelectedEntry

```rust
pub struct SelectedEntry {
    pub key_guid: String,       // PDDB key
    pub description: String,    // Display name
    pub mode: VaultMode,        // Which mode this came from
}
```

## CTAP/FIDO API (ctap/)

The CTAP implementation is based on Google's OpenSK. Key entry points:

### Ctap

```rust
pub struct Ctap<E: Env> {
    env: E,
    state: CtapState,
    hid: MainHid,
    // ...
}

impl<E: Env> Ctap<E> {
    pub fn new(env: E, now: Instant) -> Self;

    pub fn process_hid_packet(
        &mut self,
        packet: &HidPacket,
        transport: Transport,
        now: Instant,
    ) -> HidIterType;

    pub fn update_timeouts(&mut self, now: Instant);
}
```

### XousEnv (env/xous/mod.rs)

Xous-specific CTAP environment implementation.

```rust
pub struct XousEnv {
    // Connection handles
    main_hid_connection: MainHidConnection,
    pddb: RefCell<pddb::Pddb>,
    modals: modals::Modals,
    // ...
}

impl Env for XousEnv {
    // Storage operations
    fn store() -> &mut dyn Store;
    fn key_store() -> &mut dyn KeyStore;
    fn attestation_store() -> &mut dyn AttestationStore;

    // User interaction
    fn user_presence() -> &mut dyn UserPresence;
    fn customization() -> &mut dyn Customization;

    // Utilities
    fn rng() -> &mut dyn Rng256;
    fn clock() -> &mut dyn Clock;
    fn upgrade_storage() -> Option<&mut dyn UpgradeStorage>;
}
```

## Vendor Commands (vendor_commands.rs)

### VendorSession

State machine for backup/restore operations over USB.

```rust
pub struct VendorSession {
    payload: Vec<u8>,
    is_backup: bool,
    // ...
}

impl VendorSession {
    pub fn default() -> Self;
    pub fn is_backup(&self) -> bool;
    pub fn has_backup_data(&self) -> bool;
}
```

### Vendor Command Codes

```rust
pub const COMMAND_RESTORE_TOTP_CODES: u8 = 0x71;
pub const COMMAND_BACKUP_TOTP_CODES: u8 = 0x72;
pub const COMMAND_RESET_SESSION: u8 = 0x74;
```

**Usage**: Host PC sends vendor HID commands to backup/restore credentials. Only works when `allow_host` flag is set via "Readout Mode" menu.

## Utilities

### Time Utilities (vault_api.rs)

```rust
// Get current UTC time
pub fn utc_now() -> DateTime<Utc>;

// Format access time as human-readable string
pub fn atime_to_str(req_atime: u64) -> String;
// Returns: "Last used 3 days ago" or "Never used"
```

### Validation Functions (actions.rs)

Input validators for modal dialogs.

```rust
pub fn name_validator(input: &TextEntryPayload) -> Option<String>;
// Reject names with '\n' or ':'

pub fn password_validator(input: &TextEntryPayload) -> Option<String>;
// Reject passwords with '\n'

pub fn totp_ss_validator(input: &TextEntryPayload) -> Option<String>;
// Validate base32-encoded shared secret

pub fn length_validator(input: &TextEntryPayload) -> Option<String>;
// Validate password length (1-128)

pub fn count_validator(input: &TextEntryPayload) -> Option<String>;
// Validate HOTP counter (u64)
```

## Constants

```rust
// PDDB dictionaries
pub const VAULT_PASSWORD_DICT: &str = "vault.passwords";
pub const VAULT_TOTP_DICT: &str = "vault.totp";
pub const U2F_APP_DICT: &str = "u2f.app";        // From env/xous
pub const OPENSK2_DICT: &str = "opensk2";        // From persistent_store

// Allocation hints
pub const VAULT_ALLOC_HINT: usize = 256;

// Error timeout
const ERR_TIMEOUT_MS: usize = 5000;

// Kicker delay
const KICKER_DELAY_MS: u64 = 1500;
```
