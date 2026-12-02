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
        let mut data = pddb.get(DICT, key, None, true, true, Some(value.len() + 16), Some(vault::basis_change))?;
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
        out.push(TrustedSigner { name: pack::TEST_SIGNER_NAME.into(), key: pack::test_signer_key(), user: false });
        for k in self.cs_keys().iter().filter(|k| k.starts_with(SIGNER_PREFIX)) {
            if let Some(s) = self.cs_read(k).and_then(|b| bcs::from_bytes::<TrustedSigner>(&b).ok()) {
                out.push(s);
            }
        }
        out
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
            Method::SignerAdd { name, key } => self.signer_add(name, key, header),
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
        self.show_paged("Install display pack", &format!("{}{}", header, pack::install_screen(&verified, &plan, now)));
        let approved = if plan.replaced > 0 || verified.signer.user {
            self.typed_confirmation("yes")
        } else {
            self.yes_no_approval("Install this display pack?")
        };
        if !approved {
            return Outcome::Rejected;
        }
        let installed = changes.put.len();
        let removed = changes.delete.len();
        for id in &changes.delete {
            self.pddb.borrow().delete_key(DICT, &entry_key(id), None).ok();
        }
        for (id, e) in &changes.put {
            if let Err(err) = bcs::to_bytes(e).map_err(|_| ()).and_then(|b| self.cs_write(&entry_key(id), &b).map_err(|_| ())) {
                log::error!("pack entry write failed: {:?}", err);
                self.cs_sync();
                return Outcome::Error("pack_full".into());
            }
        }
        if self.cs_write(META, &bcs::to_bytes(&changes.meta).unwrap_or_default()).is_err() {
            self.cs_sync();
            return Outcome::Error("pack_full".into());
        }
        self.cs_sync();
        set.apply(changes);
        self.modals.show_notification("Display pack installed.", None).ok();
        Outcome::Ok(json!({
            "installed": installed,
            "replaced": plan.replaced,
            "removed": removed,
            "seq": verified.header.seq,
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
        if !self.yes_no_approval(&format!("{}Remove {}?\nReviews fall back to built-in\nor generic views.", header, what)) {
            return Outcome::Rejected;
        }
        for id in &ids {
            self.pddb.borrow().delete_key(DICT, &entry_key(id), None).ok();
        }
        self.cs_sync();
        Outcome::Ok(json!({"removed": ids.len()}))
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
        if self.cs_write(&format!("{}{}", SIGNER_PREFIX, fp), &bcs::to_bytes(&s).unwrap_or_default()).is_err() {
            return Outcome::Error("storage".into());
        }
        self.cs_sync();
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
        Outcome::Ok(json!({"removed": 1, "entries_removed": ids.len()}))
    }
}
