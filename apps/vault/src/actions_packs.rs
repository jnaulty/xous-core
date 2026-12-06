//! Display packs on the device (clear-signing spec §2.5, §2.6): PDDB storage
//! and the `pack_*` / `signer_*` bridge methods.
//!
//! Dictionary `vault.clearsign` (keys ≤ 95 chars):
//! - `meta`             BCS `PackMeta` (anti-rollback state; kept when entries are removed)
//! - `e.<binding hex>`  BCS `StoredEntry`
//! - `signer.<fp hex>`  BCS `TrustedSigner` added by the user (D2)
//!
//! Entries are public display metadata; they live in the default basis
//! like the address cache (D6).

use std::io::{Read, Write};

use serde_json::json;

use super::ActionManager;
use crate::crypto::bridge::{Method, Outcome, Payload};
use crate::crypto::clear::pack::{self, BindingId, PackLookup, PackSet, StoredEntry, TrustedSigner};

const DICT: &str = "vault.clearsign";
const META: &str = "meta";
const ENTRY_PREFIX: &str = "e.";
const SIGNER_PREFIX: &str = "signer.";
/// Pref (vault.prefs) holding the newest pack `issued_at` ever accepted, as
/// decimal seconds: the clock floor of `wallet_now`.
const CLOCK_FLOOR_PREF: &str = "crypto.pack.clock_floor";

fn entry_key(id: &BindingId) -> String { format!("{}{}", ENTRY_PREFIX, hex::encode(id)) }

/// Installed packs as the Sui / ETH analyzers see them (reads PDDB per lookup).
pub(crate) struct PddbPacks<'b, 'a>(pub(crate) &'b ActionManager<'a>);

impl PackLookup for PddbPacks<'_, '_> {
    fn get(&self, id: &BindingId) -> Option<StoredEntry> {
        self.0.cs_read(&entry_key(id)).and_then(|b| bcs::from_bytes(&b).ok())
    }
}

impl<'a> ActionManager<'a> {
    fn cs_read(&self, key: &str) -> Option<Vec<u8>> {
        let pddb = self.pddb.borrow();
        let mut data = pddb.get(DICT, key, None, false, false, None, Some(vault::basis_change)).ok()?;
        let mut v = Vec::new();
        data.read_to_end(&mut v).ok()?;
        Some(v)
    }

    fn cs_write(&self, key: &str, value: &[u8]) -> std::io::Result<()> {
        let pddb = self.pddb.borrow();
        pddb.delete_key(DICT, key, None).ok();
        let mut data =
            pddb.get(DICT, key, None, true, true, Some(value.len() + 16), Some(vault::basis_change))?;
        data.write_all(value)?;
        Ok(())
    }

    fn cs_keys(&self) -> Vec<String> { self.pddb.borrow().list_keys(DICT, None).unwrap_or_default() }

    fn cs_sync(&self) { self.pddb.borrow().sync().ok(); }

    /// Signers whose packs this device accepts: firmware-pinned, the public
    /// test key in hosted (emulator) builds only, and user-added ones.
    pub(crate) fn trusted_signers(&self) -> Vec<TrustedSigner> {
        let mut out: Vec<TrustedSigner> = pack::PINNED_SIGNERS
            .iter()
            .map(|(n, k)| TrustedSigner { name: n.to_string(), key: *k, user: false })
            .collect();
        #[cfg(feature = "hosted")]
        out.push(TrustedSigner {
            name: pack::TEST_SIGNER_NAME.into(),
            key: pack::test_signer_key(),
            user: false,
        });
        for k in self.cs_keys().iter().filter(|k| k.starts_with(SIGNER_PREFIX)) {
            if let Some(s) = self.cs_read(k).and_then(|b| bcs::from_bytes::<TrustedSigner>(&b).ok()) {
                out.push(s);
            }
        }
        out
    }

    /// Hand the trusted signer list to the bridge for `get_info` (the
    /// transport thread can't read PDDB). Called at start-up, before each
    /// bridge request, and after the user adds or removes a signer.
    pub(crate) fn publish_pack_signers(&self) {
        let list = self
            .trusted_signers()
            .iter()
            .map(|s| crate::crypto::bridge::PackSignerInfo {
                name: s.name.clone(),
                fingerprint: pack::key_fingerprint(&s.key),
                builtin: !s.user,
            })
            .collect();
        crate::wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).set_pack_signers(list);
    }

    /// Owner decision P5: one key press for a refresh. A dynamic
    /// notification reports the key that was pressed, so only the center
    /// key (the one that selects everywhere else) accepts; any other key
    /// cancels. That keeps a single deliberate press while still letting the
    /// user refuse, which a plain "press any key" notification cannot.
    fn refresh_confirmation(&self, title: &str, body: &str) -> bool {
        if self.modals.dynamic_notification(Some(title), Some(body)).is_err() {
            return false;
        }
        let key = modals::dynamic_notification_blocking_listener(self.modals.token(), self.modals.conn());
        self.modals.dynamic_notification_close().ok();
        matches!(key, Ok(Some('\u{2234}')))
    }

    /// Newest pack `issued_at` ever accepted (spec §2.4 `clock_floor`), 0 if none.
    pub(crate) fn pack_clock_floor(&self) -> u64 {
        self.get_pref(CLOCK_FLOOR_PREF).and_then(|s| s.parse().ok()).unwrap_or(0)
    }

    fn raise_clock_floor(&self, issued_at: u64) {
        if issued_at > self.pack_clock_floor() {
            if let Err(e) = self.set_pref(CLOCK_FLOOR_PREF, &issued_at.to_string()) {
                log::warn!("clock floor not saved: {:?}", e);
            }
        }
    }

    fn load_packs(&self) -> PackSet {
        let mut set = PackSet::default();
        if let Some(m) = self.cs_read(META).and_then(|b| bcs::from_bytes(&b).ok()) {
            set.meta = m;
        }
        for k in self.cs_keys().iter().filter(|k| k.starts_with(ENTRY_PREFIX)) {
            if let Some(e) = self.cs_read(k).and_then(|b| bcs::from_bytes::<StoredEntry>(&b).ok()) {
                let id = pack::binding_id(&e.entry.binding);
                // The key must match the entry it holds.
                if entry_key(&id) == *k {
                    set.entries.insert(id, e);
                }
            }
        }
        set
    }

    /// Handle a pack / signer method; None if `m` is not one.
    pub(crate) fn bridge_pack_method(&self, m: &Method, header: &str) -> Option<Outcome> {
        Some(match m {
            Method::PackInstall { pack } => match pack {
                Payload::Inline(b) => self.pack_install(b, header),
                Payload::Blob(_) => Outcome::Error("unknown_blob".into()),
            },
            Method::PackList => {
                let set = self.load_packs();
                let mut r = set.list_json();
                r["signers"] = self
                    .trusted_signers()
                    .iter()
                    .map(|s| json!({"name": s.name, "fingerprint": pack::key_fingerprint(&s.key), "user": s.user}))
                    .collect();
                Outcome::Ok(r)
            }
            Method::PackRemove { protocol } => self.pack_remove(protocol.as_deref(), header),
            // A trust anchor proposed by the (untrusted) host is refused: the
            // user adds signers on the device, typing a key they got from a
            // source they trust (Crypto menu > Pack signers).
            Method::SignerAdd { .. } => Outcome::Error("signer_add_on_device".into()),
            Method::SignerRemove { fingerprint } => self.signer_remove(fingerprint, header),
            _ => return None,
        })
    }

    fn pack_install(&self, bytes: &[u8], header: &str) -> Outcome {
        let refuse = |e: pack::PackError| {
            log::warn!("pack_install refused: {}", e);
            Outcome::Error(e.code().into())
        };
        let bundle = match pack::decode_bundle(bytes) {
            Ok(b) => b,
            Err(e) => return refuse(e),
        };
        let now = self.wallet_now();
        let verified = match pack::verify_bundle(&bundle, &self.trusted_signers(), now) {
            Ok(v) => v,
            Err(e) => return refuse(e),
        };
        let mut set = self.load_packs();
        let (plan, changes) = match set.plan(&verified) {
            Ok(x) => x,
            Err(e) => return refuse(e),
        };
        let refresh = set.is_refresh(&verified, &plan, now);
        let approved = if refresh {
            let (title, body) = pack::refresh_screen(&verified);
            self.refresh_confirmation(&title, &format!("{}{}", header, body))
        } else {
            self.show_paged(
                "Install display pack",
                &format!("{}{}", header, pack::install_screen(&verified, &plan, now)),
            );
            false
        };
        let approved = if refresh {
            approved
        } else if plan.replaced > 0 || verified.signer.user {
            self.typed_confirmation("yes")
        } else {
            self.yes_no_approval("Install this display pack?")
        };
        if !approved {
            return Outcome::Rejected;
        }
        let installed = changes.put.len();
        let removed = changes.delete.len();
        // Anti-rollback state first: if anything after it fails (or power is
        // lost), the device never sits with new entries under the old max_seq.
        if self.cs_write(META, &bcs::to_bytes(&changes.meta).unwrap_or_default()).is_err() {
            self.cs_sync();
            return Outcome::Error("pack_full".into());
        }
        for id in &changes.delete {
            self.pddb.borrow().delete_key(DICT, &entry_key(id), None).ok();
        }
        let failed = changes.put.iter().any(|(id, e)| {
            bcs::to_bytes(e)
                .map_err(|_| ())
                .and_then(|b| self.cs_write(&entry_key(id), &b).map_err(|_| ()))
                .is_err()
        });
        if failed {
            // Put back what was there before, so no half-installed series is left.
            log::error!("pack entry write failed; rolling back the install");
            for id in changes.delete.iter().chain(changes.put.iter().map(|(id, _)| id)) {
                match set.entries.get(id).and_then(|old| bcs::to_bytes(old).ok()) {
                    Some(b) => {
                        self.cs_write(&entry_key(id), &b).ok();
                    }
                    None => {
                        self.pddb.borrow().delete_key(DICT, &entry_key(id), None).ok();
                    }
                }
            }
            self.cs_write(META, &bcs::to_bytes(&set.meta).unwrap_or_default()).ok();
            self.cs_sync();
            return Outcome::Error("pack_full".into());
        }
        self.cs_sync();
        self.raise_clock_floor(verified.header.issued_at);
        set.apply(changes);
        self.bridge_note(if refresh { "Display packs refreshed." } else { "Display pack installed." });
        Outcome::Ok(json!({
            "installed": installed,
            "replaced": plan.replaced,
            "removed": removed,
            "seq": verified.header.seq,
            "refresh": refresh,
        }))
    }

    fn pack_remove(&self, protocol: Option<&str>, header: &str) -> Outcome {
        let set = self.load_packs();
        let ids = set.removal(protocol);
        if ids.is_empty() {
            return Outcome::Ok(json!({"removed": 0}));
        }
        let what = match protocol {
            Some(p) => format!("{} entries for {}", ids.len(), p),
            None => format!("ALL {} display pack entries", ids.len()),
        };
        if !self.yes_no_approval(&format!(
            "{}Remove {}?\nReviews fall back to built-in\nor generic views.",
            header, what
        )) {
            return Outcome::Rejected;
        }
        for id in &ids {
            self.pddb.borrow().delete_key(DICT, &entry_key(id), None).ok();
        }
        self.cs_sync();
        Outcome::Ok(json!({"removed": ids.len()}))
    }

    /// Crypto menu > Pack signers: list, add (key typed on the device) or
    /// remove trusted display-pack signers.
    pub(crate) fn menu_pack_signers(&self) {
        const ADD: &str = "Add a signer";
        const REMOVE: &str = "Remove a signer";
        const DONE: &str = "Done";
        let signers = self.trusted_signers();
        let mut text = String::from("Display packs are accepted\nfrom these signers:\n");
        for s in &signers {
            text.push_str(&format!(
                "\n{}{}\n  {}",
                s.name,
                if s.user { " (added by you)" } else { " (built in)" },
                pack::key_fingerprint(&s.key)
            ));
        }
        self.show_paged("Pack signers", &text);
        self.modals.add_list(vec![ADD, REMOVE, DONE]).expect("couldn't build list");
        match self.modals.get_radiobutton("Pack signers").as_deref() {
            Ok(ADD) => {
                let fields = match self
                    .modals
                    .alert_builder(
                        "Signer name, then its public key\n(64 hex characters, from a\nsource you trust):",
                    )
                    .field(Some("name".to_string()), Some(super::password_validator))
                    .field(Some("public key hex".to_string()), Some(super::password_validator))
                    .build()
                {
                    Ok(f) => f,
                    Err(_) => return,
                };
                let name = fields.content()[0].content.trim().to_string();
                let hexkey: String =
                    fields.content()[1].content.chars().filter(|c| !c.is_whitespace()).collect();
                let key: Option<[u8; 32]> = hex::decode(hexkey.trim_start_matches("0x"))
                    .ok()
                    .and_then(|b| std::convert::TryInto::try_into(b).ok());
                let ok_name = !name.is_empty() && name.len() <= 32 && !name.chars().any(|c| c.is_control());
                match key {
                    Some(k) if ok_name => {
                        let msg = match self.signer_add(&name, &k, "") {
                            Outcome::Ok(_) => "Signer added.",
                            Outcome::Rejected => "Not added.",
                            Outcome::Error(_) => "Could not save the signer.",
                        };
                        self.modals.show_notification(msg, None).ok();
                    }
                    _ => {
                        self.modals
                            .show_notification("Not added: need a name (1-32\ncharacters) and a 32-byte key\nas 64 hex characters.", None)
                            .ok();
                    }
                }
            }
            Ok(REMOVE) => {
                let user: Vec<String> = signers
                    .iter()
                    .filter(|s| s.user)
                    .map(|s| format!("{} {}", s.name, pack::key_fingerprint(&s.key)))
                    .collect();
                if user.is_empty() {
                    self.modals.show_notification("No signers added by you.", None).ok();
                    return;
                }
                self.modals.add_list(user.iter().map(|s| s.as_str()).collect()).expect("couldn't build list");
                if let Ok(choice) = self.modals.get_radiobutton("Remove which signer?") {
                    if let Some(fp) = choice.rsplit(' ').next() {
                        let _ = self.signer_remove(fp, "");
                    }
                }
            }
            _ => {}
        }
    }

    fn signer_add(&self, name: &str, key: &[u8; 32], header: &str) -> Outcome {
        let fp = pack::key_fingerprint(key);
        if self.trusted_signers().iter().any(|s| &s.key == key) {
            return Outcome::Ok(json!({"fingerprint": fp}));
        }
        let hexkey = hex::encode(key);
        self.show_paged(
            "Trust a pack signer",
            &format!(
                "{}Name: {}\nFingerprint: {}\nPublic key:\n{}\n{}\n\nPacks signed by this key will\nchange how requests are SHOWN\nto you (names, labels). A bad\nsigner can mislabel requests.\nOnly add keys you control or\nfully trust.",
                header,
                name,
                fp,
                &hexkey[..32],
                &hexkey[32..]
            ),
        );
        if !self.typed_confirmation("trust") {
            return Outcome::Rejected;
        }
        let s = TrustedSigner { name: name.to_string(), key: *key, user: true };
        if self.cs_write(&format!("{}{}", SIGNER_PREFIX, fp), &bcs::to_bytes(&s).unwrap_or_default()).is_err()
        {
            return Outcome::Error("storage".into());
        }
        self.cs_sync();
        self.publish_pack_signers();
        Outcome::Ok(json!({"fingerprint": fp}))
    }

    fn signer_remove(&self, fingerprint: &str, header: &str) -> Outcome {
        let key = format!("{}{}", SIGNER_PREFIX, fingerprint);
        let signer = match self.cs_read(&key).and_then(|b| bcs::from_bytes::<TrustedSigner>(&b).ok()) {
            Some(s) => s,
            None => return Outcome::Ok(json!({"removed": 0})),
        };
        let set = self.load_packs();
        let ids: Vec<BindingId> =
            set.entries.iter().filter(|(_, e)| e.signer_key == signer.key).map(|(id, _)| *id).collect();
        if !self.yes_no_approval(&format!(
            "{}Stop trusting signer '{}'\n({})?\nIts {} pack entries are removed.",
            header,
            signer.name,
            fingerprint,
            ids.len()
        )) {
            return Outcome::Rejected;
        }
        for id in &ids {
            self.pddb.borrow().delete_key(DICT, &entry_key(id), None).ok();
        }
        self.pddb.borrow().delete_key(DICT, &key, None).ok();
        self.cs_sync();
        self.publish_pack_signers();
        Outcome::Ok(json!({"removed": 1, "entries_removed": ids.len()}))
    }
}
