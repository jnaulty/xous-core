# Modification Guide

This guide provides practical instructions for modifying and extending the Vault app.

## Before You Start

### Prerequisites

1. Read [architecture.md](architecture.md) to understand the threading model
2. Review [api_reference.md](api_reference.md) for key APIs
3. Check [implementation.md](implementation.md) for implementation patterns
4. Review main repository [CLAUDE.md](../../../CLAUDE.md) for build instructions

### Key Principles

**Thread Safety**:
- Main thread: Read-only access to `item_lists` cache
- Actions thread: Read-write access to PDDB and cache
- Use `action_active` flag to coordinate

**Responsiveness**:
- Never block the main thread with modal dialogs or DB access
- Keep redraw operations fast (<50ms target)
- Use dirty tracking to avoid unnecessary work

**Error Handling**:
- Always handle PDDB `NotFound` gracefully (indicates empty/new)
- Show user-friendly error messages via modals
- Log detailed errors for debugging

## Common Modifications

### 1. Adding a New Field to PasswordRecord

**Files to modify**:
- `src/storage.rs` - Record structure and serialization
- `src/actions.rs` - Add/edit dialogs
- `src/ux/framework.rs` - Display rendering (if shown in list)
- `locales/i18n.json` - Translation strings

**Steps**:

1. **Update PasswordRecord** (storage.rs:538):
```rust
pub struct PasswordRecord {
    pub version: u32,
    pub description: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub ctime: u64,
    pub atime: u64,
    pub count: u64,
    pub url: String,  // NEW FIELD
}
```

2. **Update serialization** (storage.rs:641):
```rust
fn to_vec(&self) -> Vec<u8> {
    format!(
        "{}:{}\n{}:{}\n{}:{}\n{}:{}\n{}:{}\n{}:{}\n{}:{}\n{}:{}\n{}:{}\n",
        "version", self.version,
        "description", self.description,
        "username", self.username,
        "password", self.password,
        "notes", self.notes,
        "ctime", self.ctime,
        "atime", self.atime,
        "count", self.count,
        "url", self.url,  // NEW
    ).into_bytes()
}
```

3. **Update deserialization** (storage.rs:585):
```rust
fn from_vec(&mut self, data: Vec<u8>) -> Result<(), Error> {
    // ... existing parsing ...
    match tag {
        // ... existing tags ...
        "url" => self.url.push_str(data),  // NEW
        _ => { /* ... */ }
    }
}
```

4. **Update creation dialog** (actions.rs:158):
```rust
pub fn menu_addnew(&mut self) {
    // ... existing fields ...
    let url = match self.modals
        .alert_builder(t!("vault.newitem.url", locales::LANG))
        .field(None, Some(password_validator))
        .build()
    {
        Ok(text) => &text.content()[0].content,
        _ => { /* error handling */ }
    };

    let mut record = storage::PasswordRecord {
        // ... existing fields ...
        url: url.to_string(),  // NEW
    };
}
```

5. **Update edit dialog** (actions.rs:822):
```rust
let edit_data = self.modals
    .alert_builder(t!("vault.edit_dialog", locales::LANG))
    .field_placeholder_persist(Some(pw.description), Some(password_validator))
    .field_placeholder_persist(Some(pw.username), Some(password_validator))
    .field_placeholder_persist(Some(pw.password), Some(password_validator))
    .field_placeholder_persist(Some(pw.notes), Some(password_validator))
    .field_placeholder_persist(Some(pw.url), Some(password_validator))  // NEW
    .build()
    .expect("modals error in edit");

pw.url = edit_data.content()[4].content.as_str().to_string();  // NEW (index 4)
```

6. **Add translations** (locales/i18n.json):
```json
{
    "vault.newitem.url": {
        "en": "Enter URL (optional)"
    }
}
```

7. **Update alloc() and clear()** (storage.rs:550):
```rust
pub fn alloc() -> Self {
    PasswordRecord {
        // ... existing ...
        url: String::with_capacity(256),  // NEW
    }
}

pub fn clear(&mut self) {
    // ... existing ...
    self.url.clear();  // NEW
}
```

8. **Create migration** (if upgrading existing data):

Create `migration_v2.rs`:
```rust
pub fn migrate_v1_to_v2(pddb: &pddb::Pddb) -> Result<(), Error> {
    for key in pddb.list_keys(VAULT_PASSWORD_DICT, None)? {
        let mut record = PasswordRecord::default();
        // Read old format (v1)
        let data = pddb.get(VAULT_PASSWORD_DICT, &key, None, false, false, None, None)?;
        record.from_vec(data)?;

        // Add new field
        record.url = String::new();  // Default value
        record.version = 2;          // Increment version

        // Write new format (v2)
        let serialized = record.to_vec();
        pddb.get(VAULT_PASSWORD_DICT, &key, None, false, true, Some(256), None)?
            .write(&serialized)?;
    }
    Ok(())
}
```

Call from `main.rs` after existing migration.

### 2. Adding a New Menu Item

**Files to modify**:
- `src/vault_api.rs` - Add VaultOp enum variant
- `src/submenu.rs` - Add menu entry
- `src/main.rs` - Add handler
- `src/actions.rs` - If blocking operation needed
- `locales/i18n.json` - Translation strings

**Steps**:

1. **Add opcode** (vault_api.rs:19):
```rust
pub enum VaultOp {
    // ... existing ...
    MenuExportCsv,  // NEW
}
```

2. **Add menu item** (submenu.rs):
```rust
pub fn create_submenu(
    main_conn: xous::CID,
    actions_conn: xous::CID,
    sid: xous::SID,
) -> MenuMatic {
    // Find appropriate match arm for the mode
    match mode {
        VaultMode::Password => {
            menu_items.push(MenuItem {
                name: xous::String::from_str(t!("vault.menu.export_csv", locales::LANG)),
                action_conn: Some(main_conn),
                action_opcode: VaultOp::MenuExportCsv.to_u32().unwrap(),
                action_payload: MenuPayload::Scalar([0, 0, 0, 0]),
                close_on_select: true,
            });
        }
        // ...
    }
}
```

3. **Add handler** (main.rs:482 loop):
```rust
match opcode {
    // ... existing ...
    Some(VaultOp::MenuExportCsv) => {
        log::info!("Export CSV requested");
        // If simple, handle here
        export_csv_simple();
        // OR if blocking, forward to actions thread
        send_message(
            actions_conn,
            Message::new_scalar(ActionOp::MenuExportCsv.to_usize().unwrap(), 0, 0, 0, 0)
        ).ok();
    }
}
```

4. **Add translations** (locales/i18n.json):
```json
{
    "vault.menu.export_csv": {
        "en": "Export to CSV"
    }
}
```

### 3. Adding a New Credential Type

This is a larger change. Follow this pattern:

**Example**: Adding SSH key management

1. **Add mode variant** (main.rs:93):
```rust
pub enum VaultMode {
    Fido,
    Totp,
    Password,
    SshKey,  // NEW
}
```

2. **Create record type** (storage.rs):
```rust
pub struct SshKeyRecord {
    pub version: u32,
    pub name: String,
    pub public_key: String,
    pub private_key: String,  // Encrypted
    pub comment: String,
    pub ctime: u64,
}

impl StorageContent for SshKeyRecord {
    fn settings(&self) -> ContentPDDBSettings {
        ContentPDDBSettings {
            dict: "vault.sshkeys".to_string(),
            alloc_hint: Some(2048),  // SSH keys are larger
        }
    }

    fn set_ctime(&mut self, value: u64) {
        self.ctime = value;
    }

    fn from_vec(&mut self, data: Vec<u8>) -> Result<(), Error> {
        // Parse "key:value\n" format
        // ...
    }

    fn to_vec(&self) -> Vec<u8> {
        // Serialize to "key:value\n" format
        // ...
    }

    fn hash(&self) -> Vec<u8> {
        // SHA256 of name for PDDB key
        let mut h = ctap_crypto::sha256::Sha256::new();
        h.update(self.name.as_bytes());
        h.finalize().to_vec()
    }
}

pub enum SshKeySerializationError {
    MalformedInput,
    BadVersion,
    // ...
}
```

3. **Add to ContentKind** (storage.rs:69):
```rust
pub enum ContentKind {
    TOTP,
    Password,
    SshKey,  // NEW
}

impl ContentKind {
    fn settings(&self) -> ContentPDDBSettings {
        match self {
            // ... existing ...
            ContentKind::SshKey => SshKeyRecord::default().settings(),
        }
    }
}
```

4. **Extend ItemLists** (itemcache.rs):
```rust
pub struct ItemLists {
    fido: BTreeMap<ListKey, ListItem>,
    totp: BTreeMap<ListKey, ListItem>,
    pw: BTreeMap<ListKey, ListItem>,
    ssh: BTreeMap<ListKey, ListItem>,  // NEW

    fido_f: Vec<ListKey>,
    totp_f: Vec<ListKey>,
    pw_f: Vec<ListKey>,
    ssh_f: Vec<ListKey>,  // NEW
}

impl ItemLists {
    pub fn new() -> Self {
        ItemLists {
            // ... existing ...
            ssh: BTreeMap::new(),
            ssh_f: Vec::new(),
        }
    }

    // Update all methods to handle VaultMode::SshKey
    pub fn insert_unique(&mut self, mode: VaultMode, item: ListItem) -> Option<&mut ListItem> {
        match mode {
            // ... existing ...
            VaultMode::SshKey => self.ssh.insert(item.key(), item),
        }
    }

    // ... similar for remove, get, clear, filter_reset, filter, etc.
}
```

5. **Add F-key binding** (main.rs:511):
```rust
match s.as_str() {
    "\u{0011}" => { /* F1 - FIDO */ }
    "\u{0012}" => { /* F2 - TOTP */ }
    "\u{0013}" => { /* F3 - Password */ }
    "\u{0014}" => {  // F4 - SSH (was Prefs)
        *mode.lock().unwrap() = VaultMode::SshKey;
        send_message(
            actions_conn,
            Message::new_blocking_scalar(ActionOp::UpdateMode.to_usize().unwrap(), 0, 0, 0, 0)
        ).ok();
        vaultux.update_mode();
    }
    // ... move prefs to different key or menu
}
```

6. **Add retrieve_db branch** (actions.rs:1063):
```rust
pub fn retrieve_db(&mut self) {
    match self.mode_cache {
        // ... existing branches ...
        VaultMode::SshKey => {
            self.item_lists.lock().unwrap().clear(self.mode_cache);
            match self.pddb.borrow().read_dict("vault.sshkeys", None, Some(256 * 1024)) {
                Ok(keys) => {
                    for key in keys {
                        if let Some(data) = key.data {
                            if let Ok(ssh_rec) = SshKeyRecord::try_from(data) {
                                let li = make_ssh_item_from_record(&key.name, ssh_rec);
                                self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => { /* empty */ }
                Err(e) => self.report_err("Error opening SSH key dictionary", Some(e)),
            }
        }
    }
}

fn make_ssh_item_from_record(guid: &str, ssh: SshKeyRecord) -> ListItem {
    let desc = format!("{} (SSH)", ssh.name);
    let extra = format!("{}", ssh.comment);
    ListItem::new(desc, extra, true, guid.to_owned(), 0, 0)
}
```

7. **Add menu actions** (actions.rs:158):
```rust
pub fn menu_addnew(&mut self) {
    match self.mode_cache {
        // ... existing branches ...
        VaultMode::SshKey => {
            let name = /* get from modal */;
            let comment = /* get from modal */;

            // Generate SSH key pair
            let (public_key, private_key) = generate_ssh_keypair()?;

            let mut record = SshKeyRecord {
                version: 1,
                name: name.to_string(),
                public_key,
                private_key,  // TODO: Encrypt with basis password
                comment: comment.to_string(),
                ctime: 0,
            };

            self.storage.borrow_mut().new_record(&mut record, None, true)?;
            let li = make_ssh_item_from_record(&storage::hex(record.hash()), record);
            self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
        }
    }
}
```

8. **Add UX rendering** (ux/framework.rs):

Update `update_mode()` and `redraw()` to handle `VaultMode::SshKey`.

9. **Add translations** (locales/i18n.json):
```json
{
    "vault.sshkey.name": {
        "en": "SSH Key Name"
    },
    "vault.sshkey.comment": {
        "en": "Comment (optional)"
    }
}
```

### 4. Adding Validation Logic

**Location**: `src/actions.rs` (validator functions)

**Pattern**: Return `Option<String>` where `None` = valid, `Some(error)` = invalid

**Example**: URL validator:

```rust
pub fn url_validator(input: &TextEntryPayload) -> Option<String> {
    let text = input.as_str();

    // Allow empty (optional field)
    if text.is_empty() {
        return None;
    }

    // Check for scheme
    if !text.starts_with("http://") && !text.starts_with("https://") {
        return Some(String::from(t!("vault.error.url_needs_scheme", locales::LANG)));
    }

    // Check for invalid characters
    if text.contains(['\n', ' ']) {
        return Some(String::from(t!("vault.illegal_char", locales::LANG)));
    }

    None  // Valid
}
```

**Use in modal**:
```rust
let url = self.modals
    .alert_builder("Enter URL")
    .field(None, Some(url_validator))  // Apply validator
    .build()?;
```

### 5. Customizing List Display

**Files**: `src/ux/framework.rs`

**Current structure** (simplified):
```rust
pub fn redraw(&mut self) -> Result<(), xous::Error> {
    // Get filtered list
    let item_lists = self.item_lists.lock().unwrap();
    let filtered = item_lists.iter_filtered(self.mode);

    // Render each visible item
    for (index, item) in filtered.enumerate() {
        let y_offset = HEADER_HEIGHT + (index * LINE_HEIGHT);

        // Draw item name
        self.canvas.draw_text(
            item.name(),
            (LEFT_MARGIN, y_offset),
            self.glyph_style,
            if index == self.selected_index { HIGHLIGHT_COLOR } else { TEXT_COLOR }
        );

        // Draw extra info (smaller, dimmer)
        self.canvas.draw_text(
            item.extra,
            (LEFT_MARGIN, y_offset + NAME_HEIGHT),
            SMALL_FONT,
            DIM_COLOR
        );
    }

    Ok(())
}
```

**Customization examples**:

**Add icon per mode**:
```rust
let icon = match self.mode {
    VaultMode::Fido => "🔐",
    VaultMode::Totp => "⏱",
    VaultMode::Password => "🔑",
};
self.canvas.draw_text(icon, (LEFT_MARGIN - ICON_OFFSET, y_offset), ...);
```

**Color-code by age**:
```rust
let color = if item.atime == 0 {
    GRAY  // Never used
} else {
    let days_ago = (utc_now().timestamp() as u64 - item.atime) / 86400;
    if days_ago < 7 { GREEN }
    else if days_ago < 30 { YELLOW }
    else { RED }
};
```

**Group headers**:
```rust
let mut last_first_char = '\0';
for item in filtered {
    let first_char = item.name().chars().next().unwrap_or(' ').to_ascii_uppercase();
    if first_char != last_first_char {
        // Draw group header
        self.canvas.draw_text(&format!("--- {} ---", first_char), ...);
        last_first_char = first_char;
    }
    // Draw item
}
```

### 6. Adding Keyboard Shortcuts

**File**: `src/main.rs` (Line handler)

**Example**: Ctrl+F for search focus

```rust
Some(VaultOp::Line) => {
    // ... existing handlers ...
    match s.as_str() {
        // ... existing shortcuts ...
        "\u{0006}" => {  // Ctrl+F
            // Focus search bar
            vaultux.focus_search();
        }
        "\u{0007}" => {  // Ctrl+G
            // Generate random password for selected entry
            if let Some(entry) = vaultux.selected_entry() {
                send_message(
                    actions_conn,
                    Message::new_scalar(
                        ActionOp::MenuGeneratePassword.to_usize().unwrap(),
                        entry.key_guid.parse().unwrap_or(0),
                        0, 0, 0
                    )
                ).ok();
            }
        }
        _ => { /* ... */ }
    }
}
```

**Key codes**:
- `\u{0001}` - Ctrl+A
- `\u{0003}` - Ctrl+C
- `\u{0006}` - Ctrl+F
- etc.

**F-keys**:
- `\u{0011}` - F1
- `\u{0012}` - F2
- `\u{0013}` - F3
- `\u{0014}` - F4

**Arrow keys**:
- `"↑"` - Up
- `"↓"` - Down
- `"←"` - Left
- `"→"` - Right

## Testing Your Changes

### 1. Unit Testing

Add tests to relevant modules:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_validator() {
        // Valid cases
        assert_eq!(url_validator(&TextEntryPayload::from("https://example.com")), None);
        assert_eq!(url_validator(&TextEntryPayload::from("")), None);  // Empty ok

        // Invalid cases
        assert!(url_validator(&TextEntryPayload::from("example.com")).is_some());  // No scheme
        assert!(url_validator(&TextEntryPayload::from("https://exam ple.com")).is_some());  // Space
    }

    #[test]
    fn test_password_record_serialization() {
        let record = PasswordRecord {
            version: 1,
            description: "Test".to_string(),
            username: "user".to_string(),
            password: "pass".to_string(),
            notes: "note".to_string(),
            ctime: 12345,
            atime: 67890,
            count: 42,
        };

        let serialized = record.to_vec();
        let mut deserialized = PasswordRecord::default();
        assert!(deserialized.from_vec(serialized).is_ok());

        assert_eq!(deserialized.description, "Test");
        assert_eq!(deserialized.count, 42);
    }
}
```

Run tests:
```bash
cargo test --package vault
```

### 2. Integration Testing

Use the `vault-testing` feature to populate test data:

```bash
cargo xtask app-image vault --feature vault-testing
```

This adds `ActionOp::GenerateTests` which creates hundreds of test entries. Test with:
- Large lists (350+ passwords)
- Unicode characters
- Special symbols
- Long strings

### 3. Manual Testing Checklist

- [ ] Build succeeds: `cargo xtask app-image vault`
- [ ] App launches and connects to PDDB
- [ ] All three modes display correctly (F1/F2/F3)
- [ ] Search filtering works
- [ ] Navigation works (arrows, page up/down)
- [ ] Create new entry works
- [ ] Edit entry works
- [ ] Delete entry works (with confirmation)
- [ ] Autotype works (if changed)
- [ ] Basis unlock/lock works
- [ ] FIDO USB still works (if changed CTAP)
- [ ] TOTP codes update every 30s
- [ ] Backup/restore works (if changed)

### 4. Performance Testing

Enable performance profiling:

```bash
cargo xtask perf-image vault --feature vaultperf
```

Check logs for timing information. Target timings:
- Password list load: <300ms for 350 entries
- Redraw: <50ms
- Search filter: <20ms
- Single item CRUD: <100ms

## Common Pitfalls

### 1. Format! is Slow

**Don't**:
```rust
let text = format!("{} / {} ({})", name, username, count);
```

**Do**:
```rust
let mut text = String::with_capacity(256);
text.push_str(&name);
text.push_str(" / ");
text.push_str(&username);
text.push_str(" (");
text.push_str(&count.to_string());
text.push_str(")");
```

### 2. Forgetting to Clear Cached Data

When changing modes or unlocking bases:

```rust
// WRONG: Old cache persists
*mode.lock().unwrap() = VaultMode::Totp;

// CORRECT: Clear cache
*mode.lock().unwrap() = VaultMode::Totp;
item_lists.lock().unwrap().clear(VaultMode::Totp);
send_message(actions_conn, ActionOp::UpdateMode);
```

### 3. Blocking Main Thread

**Wrong**:
```rust
// In main.rs message loop
Some(VaultOp::MenuAddNew) => {
    let name = modals.alert_builder("Name").field(None, None).build()?;  // BLOCKS!
    // ...
}
```

**Right**:
```rust
// In main.rs message loop
Some(VaultOp::MenuAddNew) => {
    send_message(actions_conn, ActionOp::MenuAddnew);  // Forward to actions thread
}

// In actions.rs
Some(ActionOp::MenuAddnew) => {
    manager.activate();
    let name = modals.alert_builder("Name").field(None, None).build()?;  // OK in actions thread
    // ...
    manager.deactivate();
}
```

### 4. Not Handling NotFound Errors

**Wrong**:
```rust
let keys = pddb.list_keys(DICT, None)?;  // Panics if dict doesn't exist!
```

**Right**:
```rust
let keys = match pddb.list_keys(DICT, None) {
    Ok(keys) => keys,
    Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),  // Empty list
    Err(e) => return Err(e),
};
```

### 5. Forgetting Dirty Tracking

After updating an item:

```rust
// Update in PDDB
storage.update(&ContentKind::Password, guid, &mut record)?;

// MUST update cache too!
let li = make_pw_item_from_record(guid, record);
item_lists.lock().unwrap().insert_unique(VaultMode::Password, li);
```

### 6. Race Conditions with FIDO

When accessing OPENSK2_DICT:

```rust
// WRONG: Can race with FIDO USB thread
let keys = pddb.list_keys(OPENSK2_DICT, None)?;

// RIGHT: Lock mutex first
let mutex = opensk_mutex.lock().unwrap();
let keys = pddb.list_keys(OPENSK2_DICT, None)?;
// ... use keys ...
drop(mutex);
```

### 7. Serialization Version Mismatches

Always increment version when changing format:

```rust
const VAULT_PASSWORD_REC_VERSION: u32 = 2;  // Was 1, now 2

pub struct PasswordRecord {
    pub version: u32,  // Set to VAULT_PASSWORD_REC_VERSION when creating
    // ...
}
```

And provide migration path for old versions.

## Debugging Tips

### 1. Enable Logging

Set log level in `main.rs:111`:
```rust
log::set_max_level(log::LevelFilter::Debug);  // Was Info
```

View logs via serial console or `logs-server`.

### 2. Add Debug Prints

```rust
log::debug!("Processing entry: guid={}, name={}", guid, name);
log::info!("List reload took {}ms for {} entries", elapsed, count);
log::warn!("Suspicious condition: {}", condition);
log::error!("Fatal error: {:?}", error);
```

### 3. Inspect PDDB Contents

Use PDDB shell commands (if available):
```
pddb dict list
pddb dict keys vault.passwords
pddb dict get vault.passwords <key_hash>
```

### 4. Check Heap Usage

```rust
log::info!("Heap usage: {} bytes", heap_usage());
```

Where `heap_usage()` is defined in actions.rs:1882.

### 5. Performance Profiling

Build with `--feature vaultperf` and analyze logs:
```bash
cargo xtask perf-image vault --feature vaultperf
# Run app, trigger operation
# Check logs for PERFMETA entries
```

### 6. Use Assertions

```rust
assert!(item_lists.filtered_len(mode) > 0, "Filter should not be empty!");
assert_eq!(record.version, CURRENT_VERSION, "Version mismatch");
```

## Resources

### Code References

**Key files**:
- `src/main.rs:482` - Main message loop
- `src/actions.rs:158` - menu_addnew
- `src/actions.rs:626` - menu_edit
- `src/actions.rs:501` - menu_delete
- `src/actions.rs:1063` - retrieve_db
- `src/storage.rs:48` - Manager implementation
- `src/itemcache.rs:20` - ItemLists implementation
- `src/ux/framework.rs` - VaultUx implementation

**OpenSK/CTAP**:
- `src/ctap/mod.rs` - Main CTAP entry point
- `src/ctap/command.rs` - Command processing
- `src/env/xous/mod.rs` - Xous environment implementation

### External Documentation

- [CTAP2 Specification](https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html)
- [RFC 4226 (HOTP)](https://www.rfc-editor.org/rfc/rfc4226)
- [RFC 6238 (TOTP)](https://www.rfc-editor.org/rfc/rfc6238)
- [PDDB Design](https://www.bunniestudios.com/blog/?p=6307)
- [Xous Book](https://betrusted.io/xous-book/)

### Related Apps

Study similar apps for patterns:
- `shellchat` - Text UI patterns
- `mtxchat` - Complex state management
- `status` - Icon tray integration

## Getting Help

If you encounter issues:

1. Check [architecture.md](architecture.md) for design clarification
2. Review [implementation.md](implementation.md) for specific patterns
3. Search code for similar implementations (`grep -r "pattern" src/`)
4. Check git history: `git log --oneline --all -- path/to/file.rs`
5. Ask in Xous community channels

## Final Checklist

Before submitting changes:

- [ ] Code builds without warnings
- [ ] All tests pass
- [ ] Manual testing completed
- [ ] Performance acceptable (if in hot path)
- [ ] Error handling added
- [ ] Translations added for user-facing strings
- [ ] Comments added for complex logic
- [ ] Documentation updated (if API changed)
- [ ] Git commit message describes change clearly
