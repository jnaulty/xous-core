# Implementation Details

## Data Storage Implementation

### PDDB Integration

The Vault uses the Plausibly Deniable Database (PDDB) for all persistent storage. The PDDB provides:

- **Plausible deniability**: Encrypted bases appear as random data
- **Multiple bases**: Separate encrypted overlays for compartmentalization
- **Atomic operations**: Write/sync for data integrity
- **Basis callbacks**: Notification on basis mount/unmount

**Key Operations**:

```rust
// Get/create key
pddb.get(
    dict,           // Dictionary name
    key,            // Key name
    basis,          // Basis name (None = default)
    create_dict,    // Create dict if missing
    create_key,     // Create key if missing
    alloc_hint,     // Pre-allocate size
    basis_callback  // Called on basis change
)

// List keys in dictionary
pddb.list_keys(dict, basis)

// Read entire dictionary efficiently
pddb.read_dict(dict, basis, max_size)

// Delete key
pddb.delete_key(dict, key, basis)

// Sync to flash
pddb.sync()

// Basis management
pddb.unlock_basis(name, retention_policy)
pddb.lock_basis(name)
pddb.create_basis(name)
pddb.list_basis()
```

### Dictionary Organization

**vault.passwords**:
- Key: SHA256(description + username) in uppercase hex
- Value: Text-based key:value format
- Basis: User-selected (default or secret)
- Avg size: ~200 bytes

**vault.totp**:
- Key: SHA256(name) in uppercase hex
- Value: Text-based key:value format
- Basis: User-selected
- Avg size: ~150 bytes

**u2f.app**:
- Key: SHA256(application_id) in lowercase hex
- Value: Text-based AppInfo format
- Basis: Automatic (where credential was created)
- Avg size: ~200 bytes

**opensk2**:
- Key: Numeric string (credential ID from 1700-2000 range)
- Value: CBOR-serialized PublicKeyCredentialSource
- Basis: Automatic
- Avg size: ~300 bytes

### Serialization Format

**Text-based (Passwords, TOTP, U2F)**:

Pros:
- Human-readable for debugging
- Easy to manually edit via PDDB tools
- Version-extensible (ignore unknown tags)

Cons:
- Larger than binary
- Slower parsing

Format:
```
tag1:value1\n
tag2:value2\n
...
```

Parser: Split on '\n', then split each line on first ':'.

**CBOR (FIDO2)**:

Required by CTAP/OpenSK implementation. Uses the `cbor` crate from the vault libraries.

### Migration System (migration_v1.rs)

**Purpose**: Upgrade old data formats to current version

**Trigger**: Runs once on vault startup before FIDO thread starts

**Process**:
1. Check for migration marker in PDDB
2. If needed, enumerate old keys
3. Read old format
4. Write new format
5. Delete old keys
6. Set migration complete marker

**Example migration**: Adding `count` field to PasswordRecord (v0 → v1)

```rust
pub fn migrate(pddb: &pddb::Pddb) -> Result<(), MigrationError> {
    // Check if already migrated
    if migration_complete(pddb)? {
        return Ok(());
    }

    // Perform migration
    for key in pddb.list_keys(OLD_DICT, None)? {
        let old_data = pddb.get(OLD_DICT, &key, None, false, false, None, None)?;
        let new_record = upgrade_format(old_data)?;
        pddb.get(NEW_DICT, &key, None, true, true, Some(256), None)?
            .write(&new_record.to_vec())?;
        pddb.delete_key(OLD_DICT, &key, None)?;
    }

    // Mark complete
    set_migration_complete(pddb)?;
    Ok(())
}
```

## List Rendering Implementation

### ItemLists Cache Structure

**Purpose**: Maintain sorted, filterable credential lists in memory

**Why needed**:
- PDDB reads are slow (~1-2ms per key)
- Rendering 350+ passwords from scratch takes ~700ms
- User expects instant search filtering

**Trade-off**: RAM usage vs. speed
- 350 passwords ≈ 140KB cached
- Acceptable on Xous (8MB available RAM on Precursor)

**Structure**:
```rust
pub struct ItemLists {
    // Full lists (all credentials)
    fido: BTreeMap<ListKey, ListItem>,
    totp: BTreeMap<ListKey, ListItem>,
    pw: BTreeMap<ListKey, ListItem>,

    // Filtered views (post-search)
    fido_f: Vec<ListKey>,
    totp_f: Vec<ListKey>,
    pw_f: Vec<ListKey>,
}
```

**BTreeMap benefits**:
- Automatic alphabetical sorting (via ListKey Ord impl)
- O(log n) lookups
- Stable iteration order

**Filtered views**:
- Just references (ListKey) to BTreeMap entries
- Rebuilt on every filter change
- Fast to iterate for rendering

### ListKey Design

**Challenge**: How to store sortable name + unsortable GUID together?

**Solution**: Embed both in a single string with NUL separator:
```rust
pub struct ListKey {
    combined: String,  // "{name}\0{guid}"
}
```

**Ord implementation**:
```rust
impl Ord for ListKey {
    fn cmp(&self, other: &Self) -> Ordering {
        // Case-insensitive comparison of name portion only
        let self_name = self.name().to_lowercase();
        let other_name = other.name().to_lowercase();
        self_name.cmp(&other_name)
    }
}
```

**Extraction**:
```rust
pub fn name(&self) -> &str {
    self.combined.split('\0').next().unwrap_or("")
}

pub fn guid(&self) -> &str {
    self.combined.split('\0').nth(1).unwrap_or("")
}
```

### Dirty Tracking

**Problem**: Password list reload is slow, but most items don't change

**Solution**: Track which items changed and update only those

**Fields**:
- `ListItem.dirty: bool` - Set when item needs redraw
- `ListItem.atime: u64` - Compare with DB value
- `ListItem.count: u64` - Compare with DB value

**Process** (actions.rs:1117):
```rust
if let Some(prev_entry) = item_lists.get(mode, &lookup_key) {
    prev_entry.dirty = true;  // Always mark for redraw check

    if prev_entry.atime != pw_rec.atime || prev_entry.count != pw_rec.count {
        // Expensive formatting only when changed
        let human_time = atime_to_str(pw_rec.atime);
        prev_entry.extra = format!("{}; Count: {}", human_time, pw_rec.count);
    }

    // Update name if changed (rare)
    if prev_entry.name() != &desc {
        prev_entry.name_clear();
        prev_entry.name_push_str(&desc);
    }
} else {
    // New item, create fresh
    let li = ListItem::new(desc, extra, true, guid, atime, count);
    item_lists.push(mode, li);
}
```

### Search Filtering (itemcache.rs)

**Algorithm**: Case-insensitive substring match

```rust
pub fn filter(&mut self, mode: VaultMode, query: &str) {
    let query_lower = query.to_lowercase();

    let (full_list, filtered_view) = match mode {
        VaultMode::Password => (&self.pw, &mut self.pw_f),
        // ...
    };

    filtered_view.clear();
    for (key, item) in full_list.iter() {
        if item.name().to_lowercase().contains(&query_lower) {
            filtered_view.push(key.clone());
        }
    }
}
```

**Optimization opportunity**: Could use fuzzy matching or prefix trees for very large lists.

### Rendering Loop (ux/framework.rs)

**Simplified flow**:
```rust
pub fn redraw(&mut self) -> Result<(), xous::Error> {
    let item_lists = self.item_lists.lock().unwrap();
    let filtered = item_lists.iter_filtered(self.mode);

    // Render visible window
    let start_index = self.scroll_offset;
    let end_index = start_index + VISIBLE_LINES;

    for (i, item) in filtered.enumerate().skip(start_index).take(VISIBLE_LINES) {
        if i == self.selected_index {
            // Highlight selected item
            draw_highlighted(item.name(), item.extra);
        } else {
            draw_normal(item.name(), item.extra);
        }
    }

    // Render search bar
    draw_search_input(&self.search_query);

    // Render F-key labels
    draw_fkey_labels();

    Ok(())
}
```

## TOTP/HOTP Implementation

### Code Generation Algorithm

**TOTP (Time-based)**:
```rust
pub fn totp_code(
    secret: &[u8],
    time: u64,
    timestep: u64,
    digits: u32,
    algorithm: &TotpAlgorithm
) -> String {
    // Calculate counter from current time
    let counter = time / timestep;

    // Generate HOTP code
    hotp_code(secret, counter, digits, algorithm)
}
```

**HOTP (Counter-based)**:
```rust
pub fn hotp_code(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: &TotpAlgorithm
) -> String {
    // 1. Encode counter as big-endian u64
    let counter_bytes = counter.to_be_bytes();

    // 2. HMAC(secret, counter_bytes)
    let hmac = match algorithm {
        TotpAlgorithm::HmacSha1 => {
            let mut mac = HmacSha1::new_from_slice(secret).unwrap();
            mac.update(&counter_bytes);
            mac.finalize().into_bytes()
        }
        // ... SHA256, SHA512 variants
    };

    // 3. Dynamic truncation (RFC 4226)
    let offset = (hmac[hmac.len() - 1] & 0x0f) as usize;
    let code = u32::from_be_bytes([
        hmac[offset] & 0x7f,     // Clear top bit
        hmac[offset + 1],
        hmac[offset + 2],
        hmac[offset + 3],
    ]);

    // 4. Modulo 10^digits
    let code = code % 10u32.pow(digits);

    // 5. Zero-pad to digits length
    format!("{:0width$}", code, width = digits as usize)
}
```

**Example**:
- Secret (base32): `JBSWY3DPEHPK3PXP` → `[72, 101, 108, 108, 111, 33, 222, 173, 190, 239]`
- Time: `1704153600` (2024-01-02 00:00:00 UTC)
- Timestep: `30`
- Counter: `1704153600 / 30 = 56805120`
- HMAC-SHA1(secret, counter) → dynamic truncation → `287082`
- Format as 6 digits: `"287082"`

### TOTP Pumper Thread

**Problem**: TOTP codes change every 30 seconds, UI needs updating

**Solution**: Background thread that wakes up at timestep boundaries

```rust
pub fn pumper(
    mode: Arc<Mutex<VaultMode>>,
    sid: xous::SID,
    main_conn: xous::CID,
    allow_rendering: Arc<AtomicBool>,
) {
    thread::spawn(move || {
        let tt = ticktimer_server::Ticktimer::new().unwrap();
        loop {
            // Wait for pump message
            let msg = xous::receive_message(sid).unwrap();

            // Only pump if in TOTP mode
            if *mode.lock().unwrap() == VaultMode::Totp {
                loop {
                    // Sleep until next 30-second boundary
                    let now = tt.elapsed_ms();
                    let next_boundary = ((now / 30000) + 1) * 30000;
                    let sleep_ms = next_boundary - now;
                    tt.sleep_ms(sleep_ms as usize).ok();

                    // Check still in TOTP mode
                    if *mode.lock().unwrap() != VaultMode::Totp {
                        break;
                    }

                    // Check rendering allowed (not blocked by modal)
                    if !allow_rendering.load(Ordering::SeqCst) {
                        continue;
                    }

                    // Trigger redraw
                    xous::send_message(
                        main_conn,
                        Message::new_scalar(VaultOp::Redraw.to_usize().unwrap(), 0, 0, 0, 0)
                    ).ok();
                }
            }
        }
    });
}
```

**Gating**: The `allow_rendering` flag prevents pumper from interfering with modal dialogs.

## Autotype Implementation

### USB HID Keyboard Emulation

**Purpose**: Type credentials without displaying them on screen

**Mechanism**: Send USB HID keyboard reports

```rust
pub fn autotype(
    &mut self,
    include_username: bool
) -> Result<(), xous::Error> {
    // 1. Get selected entry
    let entry = self.selected_entry()
        .ok_or(xous::Error::InvalidPID)?;

    // 2. Read from PDDB
    let pw_record: PasswordRecord = self.storage
        .get_record(&ContentKind::Password, &entry.key_guid)
        .map_err(|_| xous::Error::ProcessNotFound)?;

    // 3. Update access metadata
    pw_record.atime = utc_now().timestamp() as u64;
    pw_record.count += 1;
    self.storage.update(&ContentKind::Password, &entry.key_guid, &mut pw_record)
        .map_err(|_| xous::Error::OutOfMemory)?;

    // 4. Type via USB HID
    let usb_hid = precursor_hal::UsbHid::new()?;

    if include_username {
        usb_hid.send_str(&pw_record.username, self.autotype_delay_ms)?;
        usb_hid.send_key(HidKey::Tab, self.autotype_delay_ms)?;
    }

    usb_hid.send_str(&pw_record.password, self.autotype_delay_ms)?;
    usb_hid.send_key(HidKey::Enter, self.autotype_delay_ms)?;

    Ok(())
}
```

**Delay parameter**: Milliseconds between keypresses (default 30ms). Configurable for slow systems.

**BIP39 password handling**:
```rust
if pw_record.notes.to_lowercase().starts_with("bip39") {
    // Password is hex-encoded seed
    let seed = hex::decode(&pw_record.password)?;
    // Display as BIP39 words, don't autotype
    modals.show_bip39(Some("Recovery Phrase"), &seed)?;
} else {
    // Normal autotype
    usb_hid.send_str(&pw_record.password, delay)?;
}
```

## FIDO USB Processing

### HID Packet Flow

**Incoming**:
```
USB Device Driver
  ↓
u2f_wait_incoming() → RawFidoReport (64 bytes)
  ↓
ctap.process_hid_packet(&packet, Transport::MainHid, now)
  ↓
hid.process_hid_packet() → assemble packets into CTAP messages
  ↓
ctap.process_command() → execute CTAP operation
  ↓
generate_response() → create CBOR response
  ↓
split into HID packets → HidIterType::Ctap(packets)
```

**Outgoing**:
```
HidIterType::Ctap(reply_packets)
  ↓
for pkt in reply_packets {
  u2f_send(RawFidoReport { packet: pkt })
}
  ↓
USB Device Driver
```

### User Presence Prompts

**CTAP requirement**: Confirm user presence for MakeCredential and GetAssertion

**Implementation** (env/xous/mod.rs):
```rust
impl UserPresence for XousEnv {
    fn check_user_presence(&mut self) -> bool {
        // Show modal: "Touch to confirm authentication"
        let result = self.modals.get_radiobutton("Confirm authentication?");
        match result {
            Ok(response) if response == "Yes" => true,
            _ => false,
        }
    }
}
```

**Timeout**: CTAP spec allows 30 seconds for user response. Modal blocks FIDO thread during this time.

### Credential Storage

**U2F credentials**:
- Encrypted credential ID contains all credential data
- PDDB only stores metadata (name, last use time)
- Key: SHA256 of application ID

**FIDO2 credentials**:
- Full credential stored in PDDB (can't fit in credential ID)
- Uses OpenSK persistent_store interface
- Key: Numeric ID from credential counter

**Kicker mechanism** (main.rs:235):

After USB activity, wait 1.5 seconds of silence, then refresh UI:
```rust
const KICKER_DELAY_MS: u64 = 1500;

// After each USB packet:
let target_time = now + KICKER_DELAY_MS;
kick_target_msb.store((target_time >> 32) as u32, Ordering::SeqCst);
kick_target_lsb.store(target_time as u32, Ordering::SeqCst);

// Kicker thread:
loop {
    sleep_until_timeout();
    if timeout_expired && mode == VaultMode::Fido {
        send_message(main_conn, VaultOp::ReloadDbAndFullRedraw);
    }
}
```

**Purpose**: If host PC creates/deletes credentials via CTAP, the UI updates automatically.

## Backup/Restore System

### Vendor HID Commands

**Protocol**: Custom HID commands over FIDO channel

**Session state machine**:
```rust
pub struct VendorSession {
    payload: Vec<u8>,      // Accumulated data
    is_backup: bool,       // Backup (read) or restore (write)
    // ...
}
```

**Backup flow**:
```
Host sends: COMMAND_BACKUP_TOTP_CODES
  ↓
Vault checks: allow_host flag (set by Readout Mode menu)
  ↓
Vault reads: All TOTP records from PDDB
  ↓
Vault serializes: To backup format (see libraries/backup)
  ↓
Vault sends: Data in chunks over HID
  ↓
Host receives: Complete backup
```

**Restore flow**:
```
Host sends: COMMAND_RESTORE_TOTP_CODES + data chunks
  ↓
Vault accumulates: payload buffer
  ↓
Vault deserializes: Backup format → TotpRecord[]
  ↓
Vault writes: Each record to PDDB
  ↓
Vault sends: Success/error response
```

**Security**:
- Only works when `allow_host = true` (menu action required)
- Readout mode shows notification on screen
- Auto-resets to `false` after menu exits

**Backup format** (libraries/backup):
Uses custom serialization format defined in `backup` crate. Supports versioning for future compatibility.

## Performance Optimizations

### Password List Rendering

**Challenge**: 350 passwords × 2ms read = 700ms total (too slow)

**Solution 1: Batch read** (actions.rs:1086):
```rust
let keys = pddb.read_dict(VAULT_PASSWORD_DICT, None, Some(256 * 1024))?;
// Returns Vec<KeyInfo> with optional data payload
// Reads entire dictionary in ~200ms vs 700ms for individual reads
```

**Solution 2: Reusable buffers** (actions.rs:1092):
```rust
let mut pw_rec = PasswordRecord::alloc();  // Pre-allocated capacity
let mut extra = String::with_capacity(256);
let mut desc = String::with_capacity(256);

for key in keys {
    pw_rec.from_vec(key.data)?;  // Deserialize into existing struct
    extra.clear();                // Reuse buffer
    desc.clear();
    // ... build strings with push_str() instead of format!()
}
```

**Solution 3: Dirty tracking** (described above)

**Result**: 350 passwords reload in ~230ms (3x faster)

### Format! Macro Avoidance

**Problem**: `format!()` is slow on embedded systems (heap allocations, formatting overhead)

**Solution**: Use `push_str()` and `to_string()` directly

**Before** (slow):
```rust
let desc = format!("{}/{}", pw_rec.description, pw_rec.username);
let extra = format!("Last used {} days ago; Count: {}", days, pw_rec.count);
```

**After** (fast):
```rust
desc.clear();
desc.push_str(&pw_rec.description);
desc.push_str("/");
desc.push_str(&pw_rec.username);

extra.clear();
extra.push_str("Last used ");
extra.push_str(&days.to_string());
extra.push_str(" days ago; Count: ");
extra.push_str(&pw_rec.count.to_string());
```

**Savings**: ~10-20% faster in hot loops

### Performance Profiling

**Feature flag**: `vaultperf`

**Usage**:
```bash
cargo xtask perf-image vault --feature vaultperf
```

**Mechanism**:
```rust
#[cfg(feature = "vaultperf")]
{
    self.pm.start();
    self.perfentry(&self.pm, PERFMETA_STARTBLOCK, index, line);
    // ... code to measure
    self.perfentry(&self.pm, PERFMETA_ENDBLOCK, index, line);
    self.pm.stop_and_flush()?;
}
```

**Output**: Performance log entries with timestamps, file IDs, metadata. Can be analyzed to find hotspots.

## Error Handling Patterns

### Storage Layer

```rust
pub enum Error {
    IoError(std::io::Error),
    TotpSerError(TOTPSerializationError),
    PasswordSerError(PasswordSerializationError),
    KeyExists,
    DupesExist(Vec<usize>),
}
```

**Handling**:
- `KeyExists`: Expected when overwrite=false, handle gracefully
- `DupesExist`: Batch import scenario, report which failed
- Other errors: Propagate up or show modal

### PDDB Layer

**Error kinds** (std::io::ErrorKind):
- `NotFound`: Expected for empty dictionaries, treat as empty list
- `PermissionDenied`: Wrong basis password
- `AlreadyExists`: Basis already created
- Other: Internal error, show user

**Example** (actions.rs:1270):
```rust
match pddb.list_keys(U2F_APP_DICT, None) {
    Ok(keys) => { /* process */ },
    Err(e) => match e.kind() {
        ErrorKind::NotFound => {
            // Fine, just means no U2F credentials yet
        }
        _ => {
            log::error!("Error opening U2F dictionary");
            self.report_err("Error opening U2F dictionary", Some(e));
        }
    }
}
```

### User Feedback

**report_err pattern** (actions.rs:1783):
```rust
fn report_err<T: Debug>(&self, note: &str, e: Option<T>) {
    log::error!("{}: {:?}", note, e);
    if let Some(e) = e {
        modals.show_notification(&format!("{}\n{:?}", note, e), None).ok();
    } else {
        modals.show_notification(note, None).ok();
    }
}
```

**Usage**:
```rust
match storage.new_record(&mut record, None, true) {
    Ok(_) => { /* success */ },
    Err(e) => {
        self.report_err(t!("vault.error.internal_error", LANG), Some(e));
        return;
    }
}
```

**Translation**: All user-visible strings use `t!()` macro from `locales` crate.
