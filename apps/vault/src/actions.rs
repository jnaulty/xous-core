use core::convert::TryFrom;
use std::cell::RefCell;
use std::io::ErrorKind;
use std::io::{Read, Write};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use gam::TextEntryPayload;
use locales::t;
use num_traits::*;
use passwords::PasswordGenerator;
use pddb::BasisRetentionPolicy;
#[cfg(feature = "vaultperf")]
use perflib::*;
use persistent_store::store::OPENSK2_DICT;
use vault::env::xous::U2F_APP_DICT;
use vault::{
    AppInfo, VAULT_ALLOC_HINT, VAULT_PASSWORD_DICT, VAULT_TOTP_DICT, atime_to_str, basis_change,
    ctap::data_formats::PublicKeyCredentialSource, deserialize_app_info, serialize_app_info, utc_now,
};
use xous::{Message, send_message};

#[cfg(feature = "crypto-wallet")]
use crate::storage::VAULT_CRYPTOSEED_DICT;
use crate::storage::{self, PasswordRecord, StorageContent};
use crate::totp::TotpAlgorithm;
use crate::{ItemLists, SelectedEntry, VaultMode};
use crate::{ListItem, ListKey, storage::TotpRecord};

#[cfg(feature = "crypto-wallet")]
#[path = "actions_packs.rs"]
mod packs;

/// Pref-key prefix for cached public wallet addresses.
#[cfg(feature = "crypto-wallet")]
const ADDR_PREF_PREFIX: &str = "crypto.addr.";
/// Hashi deposits this device signed on Bitcoin (crypto::btc::hashi::DepositRecord lines).
#[cfg(feature = "crypto-wallet")]
const HASHI_DEPOSITS_PREF: &str = "crypto.hashi.deposits";
/// Pref-key prefix for the public keys behind those addresses.
#[cfg(feature = "crypto-wallet")]
const PUB_PREF_PREFIX: &str = "crypto.pub.";
/// Pref-key prefix for cached BIP-84 account xpubs (public data, like the
/// addresses: lets Receive, show_address and PSBT reviews work before the
/// password).
#[cfg(feature = "crypto-wallet")]
const XPUB_PREF_PREFIX: &str = "crypto.xpub.";
/// Pref-key prefix for the Bitcoin receive index Receive shows.
#[cfg(feature = "crypto-wallet")]
const BTC_INDEX_PREF_PREFIX: &str = "crypto.btcidx.";
#[cfg(feature = "vaultperf")]
const FILE_ID_APPS_VAULT_SRC_ACTIONS: u32 = 1;

const VAULT_PASSWORD_REC_VERSION: u32 = 1;
const VAULT_TOTP_REC_VERSION: u32 = 1;
/// time allowed between dialog box swaps for background operations to redraw
#[cfg(feature = "ux-swap-delay")]
const SWAP_DELAY_MS: usize = 300;

#[derive(Debug, num_derive::FromPrimitive, num_derive::ToPrimitive)]
pub enum ActionOp {
    /// Menu items
    MenuAddnew,
    MenuEditStage2,
    MenuDeleteStage2,
    MenuClose,
    MenuUnlockBasis,
    MenuManageBasis,
    #[cfg(feature = "crypto-wallet")]
    MenuViewAddressStage2,
    #[cfg(feature = "crypto-wallet")]
    MenuSignMessageStage2,
    #[cfg(feature = "crypto-wallet-net")]
    MenuViewGasObjectsStage2,
    #[cfg(feature = "crypto-wallet-net")]
    MenuTransferSuiStage2,
    #[cfg(feature = "crypto-wallet-net")]
    MenuTransferEthStage2,
    #[cfg(feature = "crypto-wallet-net")]
    MenuTransferBtcStage2,
    #[cfg(feature = "crypto-wallet-net")]
    MenuSendStage2,
    #[cfg(feature = "crypto-wallet")]
    MenuConfigureRpc,
    #[cfg(feature = "crypto-wallet")]
    MenuBlindSigning,
    #[cfg(feature = "crypto-wallet")]
    MenuPackSigners,
    #[cfg(feature = "crypto-wallet")]
    MenuWalletSettings,
    /// A wallet-bridge request arrived over USB (crypto::bridge).
    #[cfg(feature = "crypto-wallet")]
    WalletBridgeRequest,
    /// Hosted builds only: run a sample bridge request through the full UI path.
    #[cfg(all(feature = "crypto-wallet", feature = "hosted"))]
    WalletBridgeSelfTest,
    /// Internal ops
    UpdateMode,
    UpdateOneItem,
    ReloadDb,
    Quit,
    #[cfg(feature = "vault-testing")]
    /// Testing
    GenerateTests,
}

pub struct ActionManager<'a> {
    modals: modals::Modals,
    storage: RefCell<storage::Manager>,

    #[cfg(feature = "vault-testing")]
    trng: RefCell<trng::Trng>,

    mode: Arc<Mutex<VaultMode>>,
    pub item_lists: Arc<Mutex<ItemLists>>,
    /// Closing message for the bridge request being handled. Shown only
    /// after its result is handed to the host, so the host doesn't wait for
    /// the user to dismiss it.
    #[cfg(feature = "crypto-wallet")]
    bridge_note: RefCell<Option<String>>,
    /// Id of the bridge request being handled (for cancel / expiry checks).
    #[cfg(feature = "crypto-wallet")]
    bridge_id: core::cell::Cell<u32>,
    /// A bridge request is on screen: paging stops if the host cancels it.
    #[cfg(feature = "crypto-wallet")]
    bridge_active: core::cell::Cell<bool>,
    pddb: RefCell<pddb::Pddb>,
    tt: ticktimer_server::Ticktimer,
    action_active: Arc<AtomicBool>,
    opensk_mutex: Arc<Mutex<i32>>,
    mode_cache: VaultMode,
    main_conn: xous::CID,
    #[cfg(feature = "vaultperf")]
    perfbuf: xous::MemoryRange,
    #[cfg(feature = "vaultperf")]
    pm: PerfMgr<'a>,
    #[cfg(feature = "vaultperf")]
    pid: u32,
    // this is necessary to keep rustc quiet when not using `vaultperf` build option...
    phantom: core::marker::PhantomData<&'a u32>,
}
impl<'a> ActionManager<'a> {
    pub fn new(
        main_conn: xous::CID,
        mode: Arc<Mutex<VaultMode>>,
        item_lists: Arc<Mutex<ItemLists>>,
        action_active: Arc<AtomicBool>,
        opensk_mutex: Arc<Mutex<i32>>,
    ) -> ActionManager<'a> {
        let xns = xous_names::XousNames::new().unwrap();
        let storage_manager = storage::Manager::new(&xns);

        // notes: to use vault as the performance manager, build with `cargo xtask perf-image vault --feature
        // vaultperf`. this will override shellchat as the performance manager, while enabling all the
        // other performance reporting agents
        #[cfg(feature = "vaultperf")]
        let perfbuf = xous::syscall::map_memory(
            None,
            None,
            BUFLEN,
            xous::MemoryFlags::R | xous::MemoryFlags::W | xous::MemoryFlags::RESERVE,
        )
        .expect("couldn't map in the performance buffer");
        #[cfg(feature = "vaultperf")]
        let pm = build_perf_mgr(perfbuf.as_mut_ptr());

        let mc = (*mode.lock().unwrap()).clone();
        ActionManager {
            modals: modals::Modals::new(&xns).unwrap(),
            storage: RefCell::new(storage_manager),

            #[cfg(feature = "vault-testing")]
            trng: RefCell::new(trng::Trng::new(&xns).unwrap()),

            mode_cache: mc,
            mode,
            item_lists,
            #[cfg(feature = "crypto-wallet")]
            bridge_note: RefCell::new(None),
            #[cfg(feature = "crypto-wallet")]
            bridge_id: core::cell::Cell::new(0),
            #[cfg(feature = "crypto-wallet")]
            bridge_active: core::cell::Cell::new(false),
            pddb: RefCell::new(pddb::Pddb::new()),
            tt: ticktimer_server::Ticktimer::new().unwrap(),
            action_active,
            opensk_mutex,
            main_conn,
            #[cfg(feature = "vaultperf")]
            perfbuf,
            #[cfg(feature = "vaultperf")]
            pm,
            #[cfg(feature = "vaultperf")]
            pid: xous::process::id() as u32,
            phantom: core::marker::PhantomData,
        }
    }

    pub(crate) fn activate(&mut self) {
        // there's a "two phase" lock -- we indicate we're "active" with this here AtomicBool
        // the drawing thread promises not to change the mode of the UI when this is true
        // in return, we get to grab a copy of the operating mode variable, which allows the
        // drawing thread to proceed as it relies also on reading this shared state to draw its UI.
        self.mode_cache = {
            // Wrap this in a block so the lock Drops. This comment keeps rustfmt from shortening the block
            // and then clippy from complaining about unused braces.
            (*self.mode.lock().unwrap()).clone()
        };
        self.action_active.store(true, Ordering::SeqCst);
        #[cfg(feature = "ux-swap-delay")]
        self.tt.sleep_ms(SWAP_DELAY_MS).unwrap(); // allow calling menu to close
    }

    pub(crate) fn deactivate(&self) {
        self.action_active.store(false, Ordering::SeqCst);
        send_message(
            self.main_conn,
            Message::new_scalar(crate::VaultOp::FullRedraw.to_usize().unwrap(), 0, 0, 0, 0),
        )
        .ok();
    }

    /// This routine is now required to update the itemlist data as well as the PDDB to save on
    /// a full retrieve of the db.
    pub(crate) fn menu_addnew(&mut self) {
        match self.mode_cache {
            VaultMode::Password => {
                let description = match self
                    .modals
                    .alert_builder(t!("vault.newitem.name", locales::LANG))
                    .field(None, Some(password_validator))
                    .build()
                {
                    Ok(text) => &text.content()[0].content,
                    _ => {
                        log::error!("Name entry failed");
                        self.action_active.store(false, Ordering::SeqCst);
                        return;
                    }
                };
                #[cfg(feature = "ux-swap-delay")]
                self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                let username = match self
                    .modals
                    .alert_builder(t!("vault.newitem.username", locales::LANG))
                    .field(None, Some(password_validator))
                    .build()
                {
                    Ok(text) => &text.content()[0].content,
                    _ => {
                        log::error!("Name entry failed");
                        self.action_active.store(false, Ordering::SeqCst);
                        return;
                    }
                };
                #[cfg(feature = "ux-swap-delay")]
                self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                let mut approved = false;
                let mut bip39 = false;
                // Security note about PasswordGenerator. This is a 3rd party crate. It relies on `rand`'s
                // implementation of ThreadRng to generate passwords. As of the version
                // committed to the lockfile, I have evidenced the ThreadRng to request 8
                // bytes of entropy from our TRNG to seed its state. If the docs are to be trusted,
                // its thread-local RNG is a ChaCha CSPRNG, although the number of rounds used in it is not
                // clear; code says 12 rounds, code comments say 20 and reference an issue
                // about how this should be reduced. Audit path
                // Cargo.lock is at:
                //  rand-0.8.5
                //  rand_core 0.6.3
                //  getrandom 0.2.6 -> xous fork via Patch in top level Cargo.toml to map crates-io.getrandom
                // to imports/getrandom  rand_chacha 0.3.1
                //  passwords 3.1.9
                //  random-pick 1.2.15
                //  random-number 0.1.7
                //  random-number-macro-mipl 0.1.6
                //  proc-macro-hack : 0.5.19...and more (syn/quote also pulled in)
                // - PasswordGenerator
                //   - PasswordGeneratorIter::generate()
                //   - random_pick::pick_multiple_from_multiple_slices()
                //     - random_pick::gen_multiple_usize_with_weights()
                //       - rng = random_number::rand::thread_rng()
                //         - ThreadRng::thread_rng()
                //         - Some crazy unsafe refcell construction that returns a clone of a
                //           ReseedingRng<Core, OsRng>
                //           - rand-0.8.5::std line 13: pub(crate) use rand_chacha::ChaCha12Core as Core;
                //           - confirm no feature flags gating this, it is always used
                //           - OsRng::try_fill_bytes()
                //             - getrandom() -> to Xous code
                //               - getrandom Xous fork - imp::getrandom_inner()
                //                 - getrandom Xous fork - ensure_trng_conn() then fill_bytes() native Xous
                //                   call
                //       - random_number::random!(0..high, rng)
                //         - random_number::random_with_rng
                //           - random_number::random_inclusively_with_rng()
                //             - Uniform::new_inclusive().sample()
                //               - dead end at Distribution Trait and UniformSampler Trait, let's hope this is
                //                 correct?
                let pg = PasswordGenerator {
                    length: 20,
                    numbers: true,
                    lowercase_letters: true,
                    uppercase_letters: true,
                    symbols: true,
                    spaces: false,
                    exclude_similar_characters: true,
                    strict: true,
                };
                let mut password = pg.generate_one().unwrap();
                while !approved {
                    let maybe_password = match self
                        .modals
                        .alert_builder(t!("vault.newitem.password", locales::LANG))
                        .field(Some(password), Some(password_validator))
                        .build()
                    {
                        Ok(text) => &text.content()[0].content,
                        _ => {
                            log::error!("Name entry failed");
                            self.action_active.store(false, Ordering::SeqCst);
                            return;
                        }
                    };
                    #[cfg(feature = "ux-swap-delay")]
                    self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                    password = if maybe_password.len() == 0 {
                        let length = match self
                            .modals
                            .alert_builder(t!("vault.newitem.configure_length", locales::LANG))
                            .field(Some("20".to_string()), Some(length_validator))
                            .build()
                        {
                            Ok(entry) => &(entry.content()[0].content).parse::<u32>().unwrap(),
                            _ => {
                                log::error!("Length entry failed");
                                self.action_active.store(false, Ordering::SeqCst);
                                return;
                            }
                        };
                        #[cfg(feature = "ux-swap-delay")]
                        self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                        let mut upper = false;
                        let mut number = false;
                        let mut symbol = false;
                        let mut lower = false;
                        while !upper && !number && !symbol && !lower {
                            self.modals
                                .add_list(vec![
                                    t!("vault.newitem.lowercase", locales::LANG),
                                    t!("vault.newitem.uppercase", locales::LANG),
                                    t!("vault.newitem.numbers", locales::LANG),
                                    t!("vault.newitem.symbols", locales::LANG),
                                ])
                                .expect("couldn't create configuration modal");
                            match self
                                .modals
                                .get_checkbox(t!("vault.newitem.configure_generator", locales::LANG))
                            {
                                Ok(options) => {
                                    for opt in options {
                                        if opt == t!("vault.newitem.lowercase", locales::LANG) {
                                            lower = true;
                                        }
                                        if opt == t!("vault.newitem.uppercase", locales::LANG) {
                                            upper = true;
                                        }
                                        if opt == t!("vault.newitem.numbers", locales::LANG) {
                                            number = true;
                                        }
                                        if opt == t!("vault.newitem.symbols", locales::LANG) {
                                            symbol = true;
                                        }
                                    }
                                }
                                _ => {
                                    log::error!("Modal selection error");
                                    self.action_active.store(false, Ordering::SeqCst);
                                    return;
                                }
                            }
                            if upper == false && lower == false && symbol == false && number == false {
                                self.modals
                                    .show_notification(
                                        t!("vault.error.nothing_selected", locales::LANG),
                                        None,
                                    )
                                    .ok();
                            }
                        }
                        #[cfg(feature = "ux-swap-delay")]
                        self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                        let pg2 = PasswordGenerator {
                            length: *length as usize,
                            numbers: number,
                            lowercase_letters: lower,
                            uppercase_letters: upper,
                            symbols: symbol,
                            spaces: false,
                            exclude_similar_characters: upper || lower,
                            strict: true,
                        };
                        approved = false;
                        pg2.generate_one().unwrap()
                    } else if maybe_password == "bip39" {
                        bip39 = true;
                        approved = true;
                        match self.modals.input_bip39(Some(t!("vault.bip39.input", locales::LANG))) {
                            Ok(data) => hex::encode(data),
                            _ => "".to_string(),
                        }
                    } else {
                        approved = true;
                        maybe_password.to_string()
                    };
                }
                let mut record = storage::PasswordRecord {
                    version: VAULT_PASSWORD_REC_VERSION,
                    description: description.to_string(),
                    username: username.to_string(),
                    password,
                    notes: if bip39 {
                        "bip39".to_string()
                    } else {
                        t!("vault.notes", locales::LANG).to_string()
                    },
                    ctime: 0,
                    atime: 0,
                    count: 0,
                };

                match self.storage.borrow_mut().new_record(&mut record, None, true) {
                    Ok(_) => (),
                    Err(error) => {
                        log::error!("internal error");
                        self.report_err(t!("vault.error.internal_error", locales::LANG), Some(error));
                    }
                };
                // update the ux cache
                let li = make_pw_item_from_record(&storage::hex(record.hash()), record);
                self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
            }
            VaultMode::Fido => {
                self.report_err(t!("vault.error.add_fido2", locales::LANG), None::<std::io::Error>);
                // no DB entry update because it's an error to even get here
            }
            VaultMode::Totp => {
                let description = match self
                    .modals
                    .alert_builder(t!("vault.newitem.name", locales::LANG))
                    .field(None, Some(password_validator))
                    .build()
                {
                    Ok(text) => &text.content()[0].content,
                    _ => {
                        log::error!("Name entry failed");
                        self.action_active.store(false, Ordering::SeqCst);
                        return;
                    }
                };

                #[cfg(feature = "ux-swap-delay")]
                self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                self.modals
                    .add_list(vec![
                        t!("vault.newitem.totp", locales::LANG),
                        t!("vault.newitem.hotp", locales::LANG),
                    ])
                    .expect("couldn't create configuration modal");
                let is_totp: bool;
                match self.modals.get_radiobutton(t!("vault.newitem.is_t_or_h_otp", locales::LANG)) {
                    Ok(response) => {
                        if &response == t!("vault.newitem.totp", locales::LANG) {
                            is_totp = true;
                        } else {
                            is_totp = false;
                        }
                    }
                    _ => {
                        log::error!("Modal selection error");
                        self.action_active.store(false, Ordering::SeqCst);
                        return;
                    }
                }

                #[cfg(feature = "ux-swap-delay")]
                self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                let secret = match self
                    .modals
                    .alert_builder(t!("vault.newitem.totp_ss", locales::LANG))
                    .field(None, Some(totp_ss_validator))
                    .build()
                {
                    Ok(text) => &text.content()[0].content,
                    _ => {
                        log::error!("TOTP ss entry failed");
                        self.action_active.store(false, Ordering::SeqCst);
                        return;
                    }
                };
                #[cfg(feature = "ux-swap-delay")]
                self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                let ss = secret.to_uppercase();
                let ss_vec = if let Some(ss) =
                    base32::decode(base32::Alphabet::RFC4648 { padding: false }, &ss)
                {
                    ss
                } else {
                    if let Some(ss) = base32::decode(base32::Alphabet::RFC4648 { padding: true }, &ss) {
                        ss
                    } else {
                        if let Some(ss) = base32::decode(base32::Alphabet::Crockford, &ss) {
                            ss
                        } else {
                            log::error!("Shouldn't have happened: validated shared secret didn't decode!");
                            Vec::new()
                        }
                    }
                };
                let validated_secret = base32::encode(base32::Alphabet::RFC4648 { padding: false }, &ss_vec);

                let timestep = if !is_totp {
                    // get the initial count if it's an HOTP record
                    #[cfg(feature = "ux-swap-delay")]
                    self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                    match self
                        .modals
                        .alert_builder(t!("vault.hotp.count", locales::LANG))
                        .field(Some("0".to_string()), Some(count_validator))
                        .build()
                    {
                        Ok(entry) => (entry.content()[0].content).parse::<u64>().unwrap(),
                        _ => {
                            log::error!("Count entry failed");
                            self.action_active.store(false, Ordering::SeqCst);
                            return;
                        }
                    }
                } else {
                    30 // default TOTP timestep otherwise
                };

                // time, hash, etc. are all the "expected defaults" -- if you want to change them, edit the
                // record after entering it.
                let mut totp = storage::TotpRecord {
                    version: VAULT_TOTP_REC_VERSION,
                    name: description.to_string(),
                    secret: validated_secret,
                    algorithm: TotpAlgorithm::HmacSha1,
                    digits: 6,
                    timestep,
                    ctime: 0,
                    is_hotp: !is_totp,
                    notes: t!("vault.notes", locales::LANG).to_string(),
                };

                match self.storage.borrow_mut().new_record(&mut totp, None, true) {
                    Ok(_) => (),
                    Err(error) => {
                        log::error!("internal error");
                        self.report_err(t!("vault.error.internal_error", locales::LANG), Some(error));
                    }
                };
                let li = make_totp_item_from_record(&storage::hex(totp.hash()), totp);
                self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
            }
            #[cfg(feature = "crypto-wallet")]
            VaultMode::Crypto => {
                use crate::crypto::seed_encryption::Argon2Params;
                use crate::crypto::{Chain, ExtendedKey, KeyDerivationType, SeedEncryption};

                // Ask user: Generate new or import existing
                self.modals
                    .add_list(vec!["Generate new seed", "Import existing seed"])
                    .expect("couldn't create seed source modal");

                let choice = match self.modals.get_radiobutton("Create or Import Wallet?") {
                    Ok(response) => response,
                    Err(_) => {
                        log::error!("Modal selection error");
                        return;
                    }
                };

                let generate_new = choice == "Generate new seed";

                // Get wallet name
                let name = match self
                    .modals
                    .alert_builder("Wallet Name")
                    .field(Some("My Wallet".to_string()), Some(password_validator))
                    .build()
                {
                    Ok(text) => text.content()[0].content.clone(),
                    _ => {
                        log::error!("Name entry failed");
                        return;
                    }
                };

                // Generate or import the recovery phrase, then the optional
                // BIP39 passphrase. Both end up encrypted together (crypto::secret).
                let mnemonic = if generate_new {
                    match self.create_recovery_phrase() {
                        Some(m) => m,
                        None => return,
                    }
                } else {
                    match self.import_recovery_phrase() {
                        Some(m) => m,
                        None => return,
                    }
                };
                let passphrase = match self.ask_bip39_passphrase(generate_new) {
                    Some(p) => p,
                    None => return,
                };
                let secret = match crate::crypto::secret::WalletSecret::new(mnemonic, passphrase.as_str()) {
                    Ok(s) => s,
                    Err(e) => {
                        self.report_err(e, None::<std::io::Error>);
                        return;
                    }
                };

                // Get password for encryption
                let password = match self.prompt_seed_password("Enter password to encrypt seed:") {
                    Some(pw) => pw,
                    None => {
                        self.report_err("Password required to encrypt seed", None::<std::io::Error>);
                        return;
                    }
                };

                // Confirm password
                let password_confirm = match self.prompt_seed_password("Confirm password:") {
                    Some(pw) => pw,
                    None => return,
                };

                if !ct_eq(password.as_bytes(), password_confirm.as_bytes()) {
                    self.report_err("Passwords do not match", None::<std::io::Error>);
                    return;
                }

                // Encrypt the mnemonic with production-strength parameters. Hold the
                // plaintext phrase in Zeroizing so it is wiped after encryption.
                let mnemonic_plaintext = secret.encode();
                let encrypted = match SeedEncryption::encrypt_with_params(
                    mnemonic_plaintext.as_bytes(),
                    &password,
                    Argon2Params::for_seed_at_rest(), // fits device RAM; see doc comment
                ) {
                    Ok(enc) => enc,
                    Err(crate::crypto::CryptoError::OutOfMemory) => {
                        self.report_err(
                            &format!("Wallet not saved.\n{}.", crate::crypto::CryptoError::OutOfMemory),
                            None::<std::io::Error>,
                        );
                        return;
                    }
                    Err(e) => {
                        self.report_err("Encryption failed", Some(e));
                        return;
                    }
                };

                // Get master key fingerprint
                let seed = secret.seed();
                let master_key = match ExtendedKey::from_seed(&seed[..], KeyDerivationType::Secp256k1) {
                    Ok(key) => key,
                    Err(e) => {
                        self.report_err("Key derivation failed", Some(e));
                        return;
                    }
                };

                // Compute the master key's own fingerprint (hash160 of its public
                // key), not parent_fingerprint which is always [0;4] for a master.
                let fingerprint = master_key.fingerprint().unwrap_or([0u8; 4]);

                // Create record
                let mut record = storage::CryptoSeedRecord {
                    version: 1,
                    name,
                    mnemonic_encrypted: encrypted.to_bytes(),
                    passphrase_hash: [0u8; 32], // Empty passphrase
                    fingerprint,
                    // Sui first — it's the chain with full transaction support.
                    // The others derive correct addresses for receiving.
                    networks: vec![
                        "Sui".to_string(),
                        "Bitcoin".to_string(),
                        "Ethereum".to_string(),
                        "Solana".to_string(),
                    ],
                    default_account: 0,
                    notes: "".to_string(),
                    ctime: 0,
                    atime: 0,
                };

                match self.storage.borrow_mut().new_record(&mut record, None, true) {
                    Ok(_) => {
                        let li = make_crypto_item_from_record(&storage::hex(record.hash()), &record);
                        self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
                        self.modals.show_notification("Wallet created successfully!", None).ok();
                        // Addresses are public: cache them now (D6) and show
                        // them, so an import can be checked against the old wallet.
                        self.cache_wallet_addresses(&record, &seed[..]);
                        self.show_wallet_summary(&record, secret.has_passphrase(), !generate_new);
                    }
                    Err(error) => {
                        self.report_err("Failed to save wallet", Some(error));
                    }
                }
            }
        }
    }

    pub(crate) fn menu_delete(&mut self, entry: SelectedEntry) {
        if self.yes_no_approval(&format!(
            "{}\n{}",
            t!("vault.delete.confirm", locales::LANG),
            entry.description
        )) {
            let choice = match entry.mode {
                VaultMode::Password => Some(storage::ContentKind::Password),
                VaultMode::Totp => Some(storage::ContentKind::TOTP),
                VaultMode::Fido => None,
                #[cfg(feature = "crypto-wallet")]
                VaultMode::Crypto => Some(storage::ContentKind::CryptoSeed),
            };

            if choice.is_none() {
                // we're dealing with FIDO stuff, use the custom code path
                let dictionary = match usize::from_str_radix(entry.key_guid.as_str(), 10) {
                    Ok(fido_key) => {
                        if vault::ctap::storage::key::CREDENTIALS.contains(&fido_key) {
                            persistent_store::store::OPENSK2_DICT // heuristic: all fido2 keys are simple integers
                        } else {
                            U2F_APP_DICT
                        }
                    }
                    Err(_) => U2F_APP_DICT, // u2f keys are long hex strings
                };
                match self.pddb.borrow().get(
                    dictionary,
                    entry.key_guid.as_str(),
                    None,
                    false,
                    false,
                    None,
                    None::<fn()>,
                ) {
                    Ok(candidate) => {
                        let attr = candidate.attributes().expect("couldn't get key attributes");
                        match self.pddb.borrow().delete_key(
                            dictionary,
                            entry.key_guid.as_str(),
                            Some(&attr.basis),
                        ) {
                            Ok(_) => {
                                self.modals
                                    .show_notification(t!("vault.completed", locales::LANG), None)
                                    .ok();
                            }
                            Err(e) => {
                                self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e))
                            }
                        }
                    }
                    Err(e) => {
                        self.report_err(t!("vault.error.not_found", locales::LANG), Some(e));
                    }
                }
            } else {
                // we're deleting either a password, or a totp
                let choice = choice.unwrap();
                let guid = entry.key_guid.as_str();
                if entry.mode == VaultMode::Password {
                    // self.modals.show_notification(&format!("deleting key {}", guid), None).ok();
                    // if it's a password, we have to pull the full record, and then reconstitute the
                    // item_lists index key so we can remove it from the UX cache
                    let storage = self.storage.borrow_mut();
                    let pw: storage::PasswordRecord = match storage.get_record(&choice, guid) {
                        Ok(record) => record,
                        Err(error) => {
                            self.report_err(t!("vault.error.internal_error", locales::LANG), Some(error));
                            return;
                        }
                    };
                    let mut desc = String::with_capacity(256);
                    make_pw_name(&pw.description, &pw.username, &mut desc);
                    let key = ListKey::key_from_parts(&desc, guid);
                    assert!(
                        self.item_lists.lock().unwrap().remove(entry.mode, key).is_some(),
                        "requested to delete item, but it wasn't found!"
                    );
                    /*
                    if self.item_lists.lock().unwrap().pw.remove(&key).is_some() {
                        self.modals.show_notification(&format!("deleted UX {}", &key), None).ok();
                    } else {
                        self.modals.show_notification(&format!("could not delete UX {}", &key), None).ok();
                    }; */
                }
                // A deleted wallet must stop counting as "yours" in reviews:
                // remember its fingerprint to drop its cached public data.
                #[cfg(feature = "crypto-wallet")]
                let crypto_fp = if entry.mode == VaultMode::Crypto {
                    self.storage
                        .borrow()
                        .get_record::<storage::CryptoSeedRecord>(&choice, guid)
                        .ok()
                        .map(|r| r.fingerprint)
                } else {
                    None
                };
                match self.storage.borrow_mut().delete(choice, guid) {
                    Ok(_) => {
                        #[cfg(feature = "crypto-wallet")]
                        if let Some(fp) = crypto_fp {
                            self.purge_wallet_cache(fp);
                        }
                        self.modals
                            .show_notification(t!("vault.completed", locales::LANG), None)
                            .ok()
                            .unwrap()
                    }
                    Err(e) => self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e)),
                }
            }
            self.pddb.borrow().sync().ok();
        }
    }

    /// Update UX cached data for just one entry by reading it back from the disk.
    /// This is mainly used by the autotype routine to ensure that the single entry that
    /// was autotyped has an updated atime in the UX; otherwise routines should update
    /// the cache directly.
    pub(crate) fn update_db_entry(&mut self, entry: SelectedEntry) {
        match entry.mode {
            VaultMode::Password => {
                let choice = storage::ContentKind::Password;
                let guid = entry.key_guid.as_str();
                let storage = self.storage.borrow_mut();
                let pw: storage::PasswordRecord = match storage.get_record(&choice, guid) {
                    Ok(record) => record,
                    Err(error) => {
                        self.report_err(t!("vault.error.internal_error", locales::LANG), Some(error));
                        return;
                    }
                };
                let li = make_pw_item_from_record(guid, pw);
                log::debug!("updating {} to list item {}", li.extra, li.key());
                let exists = self.item_lists.lock().unwrap().insert_unique(entry.mode, li).is_some();
                assert!(exists, "Somehow, the autotyped record isn't in the UX list for updating!");
            }
            _ => {
                // no cached data, no action
            }
        };
    }

    pub(crate) fn menu_edit(&mut self, entry: SelectedEntry) {
        let choice = match entry.mode {
            VaultMode::Password => Some(storage::ContentKind::Password),
            VaultMode::Totp => Some(storage::ContentKind::TOTP),
            VaultMode::Fido => None,
            #[cfg(feature = "crypto-wallet")]
            VaultMode::Crypto => Some(storage::ContentKind::CryptoSeed),
        };

        if choice.is_none() {
            let dict = U2F_APP_DICT;
            // at the moment only U2F records are supported for editing. The FIDO2 stuff is done with a
            // different record storage format that's a bit funkier to edit.
            let maybe_update = match self.pddb.borrow().get(
                dict,
                &entry.key_guid,
                None,
                false,
                false,
                None,
                Some(basis_change),
            ) {
                Ok(mut record) => {
                    // resolve the basis of the key, so that we are editing it "in place"
                    let attr = record.attributes().expect("couldn't get key attributes");
                    let mut data = Vec::<u8>::new();
                    let maybe_update = match record.read_to_end(&mut data) {
                        Ok(_len) => {
                            if let Some(mut ai) = deserialize_app_info(data) {
                                let edit_data = if ai.notes != t!("vault.notes", locales::LANG) {
                                    self.modals
                                        .alert_builder(t!("vault.edit_dialog", locales::LANG))
                                        .field_placeholder_persist(Some(ai.name), Some(password_validator))
                                        .field_placeholder_persist(Some(ai.notes), Some(password_validator))
                                        .field_placeholder_persist(Some(hex::encode(ai.id)), None)
                                        .build()
                                        .expect("modals error in edit")
                                } else {
                                    self.modals
                                        .alert_builder(t!("vault.edit_dialog", locales::LANG))
                                        .field_placeholder_persist(Some(ai.name), Some(password_validator))
                                        .field(Some(ai.notes), Some(password_validator))
                                        .field_placeholder_persist(Some(hex::encode(ai.id)), None)
                                        .build()
                                        .expect("modals error in edit")
                                };
                                ai.name = edit_data.content()[0].content.as_str().to_string();
                                ai.notes = edit_data.content()[1].content.as_str().to_string();
                                ai.atime = 0;
                                ai
                            } else {
                                self.report_err(
                                    t!("vault.error.record_error", locales::LANG),
                                    None::<std::io::Error>,
                                );
                                return;
                            }
                        }
                        Err(e) => {
                            self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e));
                            return;
                        }
                    };
                    Some((maybe_update, attr.basis))
                }
                Err(e) => {
                    match e.kind() {
                        std::io::ErrorKind::NotFound => {
                            self.report_err(t!("vault.error.fido2", locales::LANG), None::<std::io::Error>)
                        }
                        _ => self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e)),
                    }
                    return;
                }
            };
            if let Some((update, basis)) = maybe_update {
                self.pddb.borrow().delete_key(dict, entry.key_guid.as_str(), Some(&basis)).unwrap_or_else(
                    |e| self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e)),
                );
                match self.pddb.borrow().get(
                    dict,
                    entry.key_guid.as_str(),
                    Some(&basis),
                    false,
                    true,
                    Some(VAULT_ALLOC_HINT),
                    Some(basis_change),
                ) {
                    Ok(mut record) => {
                        let ser = serialize_app_info(&update);
                        record.write(&ser).unwrap_or_else(|e| {
                            self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e));
                            0
                        });
                        // update the item cache so it appears on the screen
                        let li = make_u2f_item_from_record(entry.key_guid.as_str(), update);
                        self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
                    }
                    Err(e) => self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e)),
                }
            }
            self.pddb.borrow().sync().ok();
            return;
        }

        let choice = choice.unwrap();
        let key_guid = entry.key_guid.as_str();
        let mut storage = self.storage.borrow_mut();

        let maybe_edited = match choice {
            storage::ContentKind::TOTP => {
                let mut pw: storage::TotpRecord = match storage.get_record(&choice, key_guid) {
                    Ok(record) => record,
                    Err(error) => {
                        self.report_err(t!("vault.error.internal_error", locales::LANG), Some(error));
                        return;
                    }
                };

                let edit_data = if pw.notes != t!("vault.notes", locales::LANG) {
                    self.modals
                        .alert_builder(t!("vault.edit_dialog", locales::LANG))
                        .field_placeholder_persist(Some(pw.name), Some(password_validator))
                        .field_placeholder_persist(Some(pw.secret), Some(password_validator))
                        .field_placeholder_persist(Some(pw.notes), Some(password_validator))
                        .field(Some(pw.timestep.to_string()), Some(password_validator))
                        .field(Some(pw.algorithm.to_string()), Some(password_validator))
                        .field(Some(pw.digits.to_string()), Some(password_validator))
                        .field(
                            Some(if pw.is_hotp { "HOTP".to_string() } else { "TOTP".to_string() }),
                            Some(password_validator),
                        )
                        .build()
                        .expect("modals error in edit")
                } else {
                    self.modals
                        .alert_builder(t!("vault.edit_dialog", locales::LANG))
                        .field_placeholder_persist(Some(pw.name), Some(password_validator))
                        .field_placeholder_persist(Some(pw.secret), Some(password_validator))
                        .field(Some(pw.notes), Some(password_validator))
                        .field(Some(pw.timestep.to_string()), Some(password_validator))
                        .field(Some(pw.algorithm.to_string()), Some(password_validator))
                        .field(Some(pw.digits.to_string()), Some(password_validator))
                        .field(
                            Some(if pw.is_hotp { "HOTP".to_string() } else { "TOTP".to_string() }),
                            Some(password_validator),
                        )
                        .build()
                        .expect("modals error in edit")
                };
                pw.name = edit_data.content()[0].content.as_str().to_string();
                pw.secret = edit_data.content()[1].content.as_str().to_string();
                pw.notes = edit_data.content()[2].content.as_str().to_string();
                pw.is_hotp = if edit_data.content()[6].content.as_str().to_string().to_uppercase() == "HOTP" {
                    true
                } else {
                    false
                };
                if let Ok(t) = u64::from_str_radix(edit_data.content()[3].content.as_str(), 10) {
                    pw.timestep = t;
                }
                if let Ok(alg) = TotpAlgorithm::try_from(edit_data.content()[4].content.as_str()) {
                    pw.algorithm = alg;
                }
                if let Ok(d) = u32::from_str_radix(edit_data.content()[5].content.as_str(), 10) {
                    pw.digits = d;
                }
                // update the disk
                let ret = storage.update(&choice, key_guid, &mut pw);
                if ret.is_ok() {
                    // update the item cache
                    let li = make_totp_item_from_record(key_guid, pw);
                    self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
                }
                ret
            }
            storage::ContentKind::Password => {
                let mut pw: storage::PasswordRecord = match storage.get_record(&choice, key_guid) {
                    Ok(record) => record,
                    Err(error) => {
                        self.report_err(t!("vault.error.internal_error", locales::LANG), Some(error));
                        return;
                    }
                };
                // remove the entry from the old UX list
                let mut desc = String::new();
                make_pw_name(&pw.description, &pw.username, &mut desc);
                log::info!("editing {}:{}", desc, key_guid);
                assert!(
                    self.item_lists
                        .lock()
                        .unwrap()
                        .remove(VaultMode::Password, ListKey::key_from_parts(&desc, &key_guid))
                        .is_some(),
                    "requested to edit a selection, but the selected item wasn't found!"
                );

                // display previous data for edit
                let edit_data = if pw.notes != t!("vault.notes", locales::LANG) {
                    self.modals
                        .alert_builder(t!("vault.edit_dialog", locales::LANG))
                        .field_placeholder_persist(Some(pw.description), Some(password_validator))
                        .field_placeholder_persist(Some(pw.username), Some(password_validator))
                        .field_placeholder_persist(Some(pw.password), Some(password_validator))
                        .field_placeholder_persist(Some(pw.notes), Some(password_validator))
                        .set_growable()
                        .build()
                        .expect("modals error in edit")
                } else {
                    // note is placeholder text, treat it as such
                    self.modals
                        .alert_builder(t!("vault.edit_dialog", locales::LANG))
                        .field_placeholder_persist(Some(pw.description), Some(password_validator))
                        .field_placeholder_persist(Some(pw.username), Some(password_validator))
                        .field_placeholder_persist(Some(pw.password), Some(password_validator))
                        .field(Some(pw.notes), Some(password_validator))
                        .set_growable()
                        .build()
                        .expect("modals error in edit")
                };

                pw.description = edit_data.content()[0].content.as_str().to_string();
                pw.username = edit_data.content()[1].content.as_str().to_string();
                pw.password = edit_data.content()[2].content.as_str().to_string();
                pw.notes = edit_data.content()[3].content.as_str().to_string();

                // if the notes field starts with the word "bip39" (case insensitive), use BIP39 to
                // display/edit the password field
                if pw.notes.to_ascii_lowercase().starts_with("bip39") {
                    if pw.password.len() == 0 {
                        match self.modals.input_bip39(Some(t!("vault.bip39.input", locales::LANG))) {
                            Ok(data) => {
                                pw.password = hex::encode(data);
                            }
                            _ => pw.password = "".to_string(), // leave it blank if invalid or aborted
                        }
                    } else {
                        match hex::decode(&pw.password) {
                            Ok(data) => {
                                match self
                                    .modals
                                    .show_bip39(Some(t!("vault.bip39.output", locales::LANG)), &data)
                                {
                                    Ok(_) => {}
                                    Err(_) => {
                                        self.modals
                                            .show_notification(
                                                t!("vault.bip39.output_error", locales::LANG),
                                                None,
                                            )
                                            .unwrap();
                                    }
                                }
                            }
                            Err(_) => {
                                self.modals
                                    .show_notification(t!("vault.bip39.output_error", locales::LANG), None)
                                    .unwrap();
                            }
                        }
                    }
                } else if pw.password.len() == 0 && !pw.notes.to_ascii_lowercase().starts_with("bip39") {
                    // if the password is empty, prompt to generate a new password
                    let pg = PasswordGenerator {
                        length: 20,
                        numbers: true,
                        lowercase_letters: true,
                        uppercase_letters: true,
                        symbols: true,
                        spaces: false,
                        exclude_similar_characters: true,
                        strict: true,
                    };
                    let mut password = pg.generate_one().unwrap();
                    let mut approved = false;
                    while !approved {
                        let maybe_password = match self
                            .modals
                            .alert_builder(t!("vault.newitem.password", locales::LANG))
                            .field(Some(password), Some(password_validator))
                            .build()
                        {
                            Ok(text) => text.content()[0].content.as_str().to_string(),
                            _ => {
                                log::error!("Name entry failed");
                                self.action_active.store(false, Ordering::SeqCst);
                                return;
                            }
                        };
                        #[cfg(feature = "ux-swap-delay")]
                        self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                        password = if maybe_password.len() == 0 {
                            let length = match self
                                .modals
                                .alert_builder(t!("vault.newitem.configure_length", locales::LANG))
                                .field(Some("20".to_string()), Some(length_validator))
                                .build()
                            {
                                Ok(entry) => entry.content()[0].content.as_str().parse::<u32>().unwrap(),
                                _ => {
                                    log::error!("Length entry failed");
                                    self.action_active.store(false, Ordering::SeqCst);
                                    return;
                                }
                            };
                            #[cfg(feature = "ux-swap-delay")]
                            self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                            let mut upper = false;
                            let mut number = false;
                            let mut symbol = false;
                            let mut lower = false;
                            while !upper && !number && !symbol && !lower {
                                self.modals
                                    .add_list(vec![
                                        t!("vault.newitem.lowercase", locales::LANG),
                                        t!("vault.newitem.uppercase", locales::LANG),
                                        t!("vault.newitem.numbers", locales::LANG),
                                        t!("vault.newitem.symbols", locales::LANG),
                                    ])
                                    .expect("couldn't create configuration modal");
                                match self
                                    .modals
                                    .get_checkbox(t!("vault.newitem.configure_generator", locales::LANG))
                                {
                                    Ok(options) => {
                                        for opt in options {
                                            if opt == t!("vault.newitem.lowercase", locales::LANG) {
                                                lower = true;
                                            }
                                            if opt == t!("vault.newitem.uppercase", locales::LANG) {
                                                upper = true;
                                            }
                                            if opt == t!("vault.newitem.numbers", locales::LANG) {
                                                number = true;
                                            }
                                            if opt == t!("vault.newitem.symbols", locales::LANG) {
                                                symbol = true;
                                            }
                                        }
                                    }
                                    _ => {
                                        log::error!("Modal selection error");
                                        self.action_active.store(false, Ordering::SeqCst);
                                        return;
                                    }
                                }
                                if upper == false && lower == false && symbol == false && number == false {
                                    self.modals
                                        .show_notification(
                                            t!("vault.error.nothing_selected", locales::LANG),
                                            None,
                                        )
                                        .ok();
                                }
                            }
                            #[cfg(feature = "ux-swap-delay")]
                            self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                            let pg2 = PasswordGenerator {
                                length: length as usize,
                                numbers: number,
                                lowercase_letters: lower,
                                uppercase_letters: upper,
                                symbols: symbol,
                                spaces: false,
                                exclude_similar_characters: upper || lower,
                                strict: true,
                            };
                            approved = false;
                            pg2.generate_one().unwrap()
                        } else {
                            approved = true;
                            maybe_password
                        };
                    }
                    pw.password = password;
                }

                // note the edit access, this counts as an access since the password was revealed
                pw.count += 1;
                pw.atime = utc_now().timestamp() as u64;
                // update disk
                let ret = storage.update(&choice, key_guid, &mut pw);
                if ret.is_ok() {
                    // update item cache
                    let li = make_pw_item_from_record(&storage::hex(pw.hash()), pw);
                    self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
                }
                ret
            }
            #[cfg(feature = "crypto-wallet")]
            storage::ContentKind::CryptoSeed => {
                // For crypto seeds, "edit" means viewing addresses, not editing the seed
                let mut record: storage::CryptoSeedRecord = match storage.get_record(&choice, key_guid) {
                    Ok(record) => record,
                    Err(error) => {
                        self.report_err("Failed to load crypto seed", Some(error));
                        return;
                    }
                };

                // For MVP, just show basic info and first address for each network
                use crate::crypto::addresses::{AddressGenerator, Network};
                use crate::crypto::bip32::DerivationPath;
                use crate::crypto::{Chain, EncryptedSeed, ExtendedKey, SeedEncryption};

                // Get password to decrypt seed
                let password = match self.prompt_seed_password("Enter password to decrypt seed:") {
                    Some(pw) => pw,
                    None => return,
                };

                // Decrypt the mnemonic
                let encrypted_seed = match EncryptedSeed::from_bytes(&record.mnemonic_encrypted) {
                    Ok(enc) => enc,
                    Err(e) => {
                        self.report_err("Failed to parse encrypted seed", Some(e));
                        return;
                    }
                };

                let mnemonic_bytes = match SeedEncryption::decrypt(&encrypted_seed, &password) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        self.report_unlock_err(e);
                        return;
                    }
                };

                let mnemonic_str = match utf8_to_zeroizing(mnemonic_bytes.as_slice()) {
                    Ok(s) => s,
                    Err(e) => {
                        self.report_err("Invalid mnemonic encoding", Some(e));
                        return;
                    }
                };

                let secret = match crate::crypto::secret::WalletSecret::decode(mnemonic_str.as_str()) {
                    Ok(s) => s,
                    Err(e) => {
                        self.report_err(e, None::<std::io::Error>);
                        return;
                    }
                };

                // Generate addresses for each network
                let seed = secret.seed();
                let mut address_info = format!("Wallet: {}\n\n", record.name);

                for network_name in &record.networks {
                    let (chain, network) = match network_name.as_str() {
                        "Bitcoin" => (Chain::Bitcoin, Network::Bitcoin),
                        "Ethereum" => (Chain::Ethereum, Network::Ethereum),
                        "Solana" => (Chain::Solana, Network::Solana),
                        "Sui" => (Chain::Sui, Network::Sui),
                        _ => continue,
                    };

                    let path_str = chain.standard_path(record.default_account, 0, 0);

                    // Derive the key at this path
                    let master_key = match ExtendedKey::from_seed(&seed[..], network.derivation_type()) {
                        Ok(k) => k,
                        Err(_) => continue,
                    };

                    let derived_key = match master_key.derive_path(&path_str) {
                        Ok(k) => k,
                        Err(_) => continue,
                    };

                    // Generate address from derived key
                    if let Ok(address) = AddressGenerator::generate(&derived_key, network) {
                        address_info
                            .push_str(&format!("{}: {}\nPath: {}\n\n", network_name, address, path_str));
                    }
                }

                // On a Bitcoin test network, also show the address Send BTC uses
                // there (coin type 1 => different keys, tb1 prefix).
                let btc_net = self.get_btc_network();
                if btc_net != crate::crypto::btc::BtcNetwork::Mainnet
                    && record.networks.iter().any(|n| n == "Bitcoin")
                {
                    let path = btc_net.bip84_path(record.default_account, 0);
                    if let Ok(addr) =
                        ExtendedKey::from_seed(&seed[..], crate::crypto::KeyDerivationType::Secp256k1)
                            .and_then(|m| m.derive_path(&path))
                            .and_then(|k| crate::crypto::btc::BtcSigner::new(&k))
                            .and_then(|s| s.address_for(btc_net))
                    {
                        address_info.push_str(&format!(
                            "Bitcoin {}: {}\nPath: {}\n\n",
                            btc_net.name(),
                            addr,
                            path
                        ));
                    }
                }

                // Show addresses to user
                self.modals.show_notification(&address_info, None).ok();

                // Update access time
                record.atime = utc_now().timestamp() as u64;
                let ret = storage.update(&choice, key_guid, &mut record);
                if ret.is_ok() {
                    let li = make_crypto_item_from_record(&storage::hex(record.hash()), &record);
                    self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
                }
                ret
            }
        };

        match maybe_edited {
            Ok(_) => {}
            Err(e) => self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e)),
        }
    }

    fn yes_no_approval(&self, query: &str) -> bool {
        self.modals
            .add_list(vec![t!("vault.yes", locales::LANG), t!("vault.no", locales::LANG)])
            .expect("couldn't build confirmation dialog");
        match self.modals.get_radiobutton(query) {
            Ok(response) => {
                if &response == t!("vault.yes", locales::LANG) {
                    true
                } else {
                    false
                }
            }
            _ => {
                log::error!("get approval failed");
                false
            }
        }
    }

    /// New wallet: 24 or 12 words from the TRNG, shown on the BIP39 word
    /// screen, then a two-word check that they were written down.
    #[cfg(feature = "crypto-wallet")]
    fn create_recovery_phrase(&self) -> Option<bip39::Mnemonic> {
        use zeroize::Zeroize;
        const W24: &str = "24 words (recommended)";
        const W12: &str = "12 words";
        self.modals.add_list(vec![W24, W12]).expect("couldn't build list");
        let len = match self.modals.get_radiobutton("Recovery phrase length?").as_deref() {
            Ok(W12) => 16,
            Ok(_) => 32,
            Err(_) => return None,
        };
        let xns = xous_names::XousNames::new().unwrap();
        let mut trng = trng::Trng::new(&xns).unwrap();
        let mut entropy = zeroize::Zeroizing::new(vec![0u8; len]);
        trng.fill_bytes_via_next(entropy.as_mut_slice());
        let m = match bip39::Mnemonic::from_entropy(entropy.as_slice()) {
            Ok(m) => m,
            Err(e) => {
                self.report_err("Failed to generate the recovery phrase", Some(e));
                return None;
            }
        };
        let words: Vec<&'static str> = m.words().collect();
        for round in 0..3 {
            self.modals
                .show_bip39(
                    Some(if round == 0 {
                        "WRITE THESE WORDS DOWN, in order.\nThey are the only backup of\nthis wallet."
                    } else {
                        "Here are the words again.\nCheck your written copy."
                    }),
                    &entropy.to_vec(),
                )
                .ok();
            // Two different random positions.
            let mut r = [0u8; 8];
            trng.fill_bytes_via_next(&mut r);
            let a = (u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as usize) % words.len();
            let mut b = (u32::from_le_bytes([r[4], r[5], r[6], r[7]]) as usize) % (words.len() - 1);
            if b >= a {
                b += 1;
            }
            r.zeroize();
            let mut ok = true;
            for i in [a.min(b), a.max(b)] {
                let typed = match self
                    .modals
                    .alert_builder(&format!("Backup check:\ntype word #{} from your paper", i + 1))
                    .field(None, None)
                    .build()
                {
                    Ok(t) => zeroize::Zeroizing::new(t.content()[0].content.trim().to_ascii_lowercase()),
                    Err(_) => return None,
                };
                if typed.is_empty() {
                    return None;
                }
                if typed.as_str() != words[i] {
                    ok = false;
                    self.modals.show_notification(&format!("That isn't word #{}.", i + 1), None).ok();
                    break;
                }
            }
            if ok {
                return Some(m);
            }
        }
        self.report_err("Wallet not created: the backup\ncheck failed three times.", None::<std::io::Error>);
        None
    }

    /// Import: the words one at a time (BIP39 word list with autocomplete and
    /// checksum check), then read back for comparison with the paper copy.
    #[cfg(feature = "crypto-wallet")]
    fn import_recovery_phrase(&self) -> Option<bip39::Mnemonic> {
        let entropy = match self.modals.input_bip39(Some("Enter your recovery phrase,\none word at a time")) {
            Ok(e) => zeroize::Zeroizing::new(e),
            Err(_) => return None,
        };
        let m = match bip39::Mnemonic::from_entropy(entropy.as_slice()) {
            Ok(m) => m,
            Err(e) => {
                self.report_err("Invalid recovery phrase", Some(e));
                return None;
            }
        };
        self.modals.show_bip39(Some("Check every word against\nyour written copy:"), &entropy.to_vec()).ok();
        if !self.yes_no_approval("Are all the words correct,\nin the right order?") {
            self.modals.show_notification("Import cancelled. Nothing was\nsaved.", None).ok();
            return None;
        }
        Some(m)
    }

    /// Optional BIP39 passphrase ("25th word"). Some("") = none; None = cancel.
    #[cfg(feature = "crypto-wallet")]
    fn ask_bip39_passphrase(&self, new_wallet: bool) -> Option<zeroize::Zeroizing<String>> {
        use crate::crypto::secret::passphrase_problem;
        let wants = if new_wallet {
            const NO: &str = "No (recommended)";
            const YES: &str = "Yes";
            self.modals.add_list(vec![NO, YES]).expect("couldn't build list");
            match self.modals.get_radiobutton("Add a BIP39 passphrase?\n(advanced)").as_deref() {
                Ok(YES) => true,
                Ok(_) => false,
                Err(_) => return None,
            }
        } else {
            const NO: &str = "No";
            const YES: &str = "Yes, it used one";
            self.modals.add_list(vec![NO, YES]).expect("couldn't build list");
            match self
                .modals
                .get_radiobutton("Did the old wallet use a\nBIP39 passphrase\n(\"25th word\")?")
                .as_deref()
            {
                Ok(YES) => true,
                Ok(_) => false,
                Err(_) => return None,
            }
        };
        if !wants {
            return Some(zeroize::Zeroizing::new(String::new()));
        }
        self.modals
            .show_notification(
                "A passphrase makes a different\nwallet from the same words.\nA wrong passphrase opens an\nempty wallet, with no error.\n\nIt is case-sensitive, and stored\nencrypted with this wallet's\npassword. Keep a copy with\n(or apart from) your words.",
                None,
            )
            .ok();
        for _ in 0..3 {
            let first = self.prompt_seed_password("BIP39 passphrase\n(case-sensitive):")?;
            if let Some(problem) = passphrase_problem(first.as_str()) {
                self.modals.show_notification(problem, None).ok();
                continue;
            }
            let again = self.prompt_seed_password("Type the passphrase again:")?;
            if ct_eq(first.as_bytes(), again.as_bytes()) {
                return Some(first);
            }
            self.modals.show_notification("The two entries differ.\nTry again.", None).ok();
        }
        self.report_err("Wallet not created: passphrase\nnot confirmed.", None::<std::io::Error>);
        None
    }

    /// After create/import: fingerprint and first addresses, so an import can
    /// be compared with the wallet it came from.
    #[cfg(feature = "crypto-wallet")]
    fn show_wallet_summary(&self, record: &storage::CryptoSeedRecord, has_passphrase: bool, imported: bool) {
        use crate::crypto::display::group4;
        let mut text = format!(
            "Wallet: {}\nFingerprint: {}\nBIP39 passphrase: {}\n",
            record.name,
            hex::encode(record.fingerprint),
            if has_passphrase { "yes" } else { "no" }
        );
        for (label, key) in self.receive_chains() {
            if !Self::wallet_has_chain(record, &key) {
                continue;
            }
            if let Some(a) = self.get_pref(&Self::addr_pref_key(record, &key)) {
                text.push_str(&format!(
                    "\n{} ({}):\n{}\n",
                    label,
                    self.first_address_path(record, &key),
                    group4(&a)
                ));
            }
        }
        if imported {
            text.push_str(
                "\nCompare the fingerprint or an\naddress with your old wallet.\nIf they differ, a word or the\npassphrase is not the same.",
            );
        }
        self.show_paged("Wallet ready", &text);
    }

    #[cfg(feature = "crypto-wallet")]
    fn prompt_seed_password(&self, prompt: &str) -> Option<zeroize::Zeroizing<String>> {
        // Masked on screen: shown as * except the last two characters.
        match self.modals.alert_builder(prompt).field(None, Some(password_validator)).set_password().build() {
            Ok(text) => {
                // Wrap in Zeroizing so the password is wiped from memory on drop.
                let password = zeroize::Zeroizing::new(text.content()[0].content.clone());
                // Empty input means the user backed out; callers decide whether
                // that needs a message.
                if password.is_empty() { None } else { Some(password) }
            }
            Err(_) => {
                log::error!("Password entry failed");
                None
            }
        }
    }

    #[cfg(feature = "vaultperf")]
    #[inline]
    /// create performance logger entries
    pub fn perfentry(&self, pm: &PerfMgr, meta: u32, index: u32, line: u32) {
        let event = perf_entry!(self.pid, FILE_ID_APPS_VAULT_SRC_ACTIONS, meta, index, line);
        pm.log_event_unchecked(event);
    }

    pub(crate) fn is_db_empty(&mut self) -> bool {
        self.mode_cache = {
            // Wrap this in a block so the lock Drops. This comment keeps rustfmt from shortening the block
            // and then clippy from complaining about unused braces.
            (*self.mode.lock().unwrap()).clone()
        };
        self.item_lists.lock().unwrap().is_db_empty(self.mode_cache)
    }

    /// Populate the display list with data from the PDDB. Limited by total available RAM; probably
    /// would stop working if you have over 500-1k records with the current heap limits.
    ///
    /// This has been performance-optimized for our platform:
    ///   - `format!()` is very slow, so we use `push_str()` where possible
    ///   - allocations are slow, so we try to avoid them at all costs
    pub(crate) fn retrieve_db(&mut self) {
        #[cfg(feature = "vaultperf")]
        self.pm.stop_and_reset();
        #[cfg(feature = "vaultperf")]
        self.pm.start();
        #[cfg(feature = "vaultperf")]
        self.perfentry(&self.pm, PERFMETA_STARTBLOCK, 0, std::line!());

        self.mode_cache = {
            // Wrap this in a block so the lock Drops. This comment keeps rustfmt from shortening the block
            // and then clippy from complaining about unused braces.
            (*self.mode.lock().unwrap()).clone()
        };
        log::debug!("heap usage A: {}", heap_usage());
        match self.mode_cache {
            VaultMode::Password => {
                self.modals
                    .dynamic_notification(Some(t!("vault.reloading_database", locales::LANG)), None)
                    .ok();
                let start = self.tt.elapsed_ms();
                #[cfg(feature = "vaultperf")]
                self.perfentry(&self.pm, PERFMETA_STARTBLOCK, 1, std::line!());
                let mut klen = 0;
                match self.pddb.borrow().read_dict(VAULT_PASSWORD_DICT, None, Some(256 * 1024)) {
                    Ok(keys) => {
                        #[cfg(feature = "vaultperf")]
                        self.perfentry(&self.pm, PERFMETA_NONE, 1, std::line!());
                        let mut oom_keys = 0;
                        // allocate a re-usable temporary buffers, to avoid triggering allocs
                        let mut pw_rec = PasswordRecord::alloc();
                        let mut extra = String::with_capacity(256);
                        let mut desc = String::with_capacity(256);
                        let mut lookup_key = ListKey::reserved();
                        let mut il = self.item_lists.lock().unwrap();
                        // pre-reserve the space at the top, to avoid lots of allocs
                        il.expand(self.mode_cache, keys.len());
                        for key in keys {
                            #[cfg(feature = "vaultperf")]
                            self.perfentry(&self.pm, PERFMETA_STARTBLOCK, 2, std::line!());
                            if let Some(data) = key.data {
                                if pw_rec.from_vec(data).is_ok() {
                                    // reset the re-usable structures
                                    extra.clear();
                                    #[cfg(feature = "vaultperf")]
                                    self.perfentry(&self.pm, PERFMETA_NONE, 2, std::line!());

                                    // build the description string
                                    make_pw_name(&pw_rec.description, &pw_rec.username, &mut desc);

                                    // build the storage key in the list array
                                    lookup_key.reset_from_parts(&desc, &key.name);

                                    #[cfg(feature = "vaultperf")]
                                    self.perfentry(&self.pm, PERFMETA_NONE, 2, std::line!());
                                    if let Some(prev_entry) = il.get(self.mode_cache, &lookup_key) {
                                        #[cfg(feature = "vaultperf")]
                                        self.perfentry(&self.pm, PERFMETA_STARTBLOCK, 3, std::line!());
                                        prev_entry.dirty = true;
                                        #[cfg(feature = "vaultperf")]
                                        self.perfentry(&self.pm, PERFMETA_NONE, 3, std::line!());
                                        if prev_entry.atime != pw_rec.atime
                                            || prev_entry.count != pw_rec.count
                                        {
                                            // this is expensive, so don't run it unless we have to
                                            let human_time = atime_to_str(pw_rec.atime);
                                            // note this code is duplicated in make_pw_item_from_record()
                                            extra.push_str(&human_time);
                                            extra.push_str("; ");
                                            extra.push_str(t!("vault.u2f.appinfo.authcount", locales::LANG));
                                            extra.push_str(&pw_rec.count.to_string());
                                            prev_entry.extra.clear();
                                            prev_entry.extra.push_str(&extra);
                                        }
                                        #[cfg(feature = "vaultperf")]
                                        self.perfentry(&self.pm, PERFMETA_NONE, 3, std::line!());
                                        if prev_entry.name() != &desc {
                                            // this check should be redundant, but, leave it in to be safe
                                            prev_entry.name_clear();
                                            prev_entry.name_push_str(&desc);
                                        }
                                        #[cfg(feature = "vaultperf")]
                                        self.perfentry(&self.pm, PERFMETA_NONE, 3, std::line!());
                                        if prev_entry.guid != key.name {
                                            prev_entry.guid.clear();
                                            prev_entry.guid.push_str(&key.name);
                                        }
                                        #[cfg(feature = "vaultperf")]
                                        self.perfentry(&self.pm, PERFMETA_ENDBLOCK, 3, std::line!());
                                    } else {
                                        #[cfg(feature = "vaultperf")]
                                        self.perfentry(&self.pm, PERFMETA_STARTBLOCK, 4, std::line!());

                                        let human_time = atime_to_str(pw_rec.atime);

                                        extra.push_str(&human_time);
                                        extra.push_str("; ");
                                        extra.push_str(t!("vault.u2f.appinfo.authcount", locales::LANG));
                                        extra.push_str(&pw_rec.count.to_string());

                                        let li = ListItem::new(
                                            desc.to_string(), /* these allocs will be slow, but we do it
                                                               * only once on boot */
                                            extra.to_string(),
                                            true,
                                            key.name,
                                            pw_rec.atime,
                                            pw_rec.count,
                                        );
                                        il.push(self.mode_cache, li);
                                        #[cfg(feature = "vaultperf")]
                                        self.perfentry(&self.pm, PERFMETA_ENDBLOCK, 4, std::line!());
                                    }

                                    klen += 1;
                                } else {
                                    log::warn!("Couldn't interpret password record: {}", key.name);
                                }
                            } else {
                                /* // this code helps to trace down which key had OOM'd, if it turns out to be an issue
                                let mut oom_key = String::new();
                                make_pw_name(&pw_rec.description, &pw_rec.username, &mut oom_key);
                                let li = ListItem {
                                    name: oom_key.to_string(),
                                    extra: "Maybe OOM record".to_string(),
                                    dirty: true,
                                    guid: key.name,
                                    atime: 0,
                                    count: 0,
                                };
                                il.insert(li.key(), li); // this push is very slow, but we only have to do it once on boot
                                */
                                oom_keys += 1;
                            }
                            #[cfg(feature = "vaultperf")]
                            self.perfentry(&self.pm, PERFMETA_ENDBLOCK, 2, std::line!());
                        }
                        log::debug!("before fixup_filter: {}", self.tt.elapsed_ms() - start);
                        il.filter_reset(self.mode_cache);
                        if oom_keys != 0 {
                            log::warn!(
                                "Ran out of cache space handling password keys. {} keys are not loaded.",
                                oom_keys
                            );
                            self.report_err(
                                &format!(
                                    "Ran out of cache space handling passwords. {} passwords not loaded",
                                    oom_keys
                                ),
                                None::<crate::storage::Error>,
                            );
                        }
                    }
                    Err(e) => {
                        match e.kind() {
                            ErrorKind::NotFound => {
                                // this is fine, it just means no passwords have been entered yet
                            }
                            _ => {
                                log::error!("Error opening password dictionary");
                                self.report_err("Error opening password dictionary", Some(e))
                            }
                        }
                    }
                }
                #[cfg(feature = "vaultperf")]
                self.perfentry(&self.pm, PERFMETA_ENDBLOCK, 1, std::line!());
                log::info!("readout took {} ms for {} elements", self.tt.elapsed_ms() - start, klen);
                self.modals.dynamic_notification_close().ok();
            }
            VaultMode::Fido => {
                // first assemble U2F records
                log::debug!("listing in {}", U2F_APP_DICT);
                // regen from scratch every time, It's slow, but we're counting on <20 FIDO entries on average
                self.item_lists.lock().unwrap().clear(self.mode_cache);
                match self.pddb.borrow().read_dict(U2F_APP_DICT, None, Some(256 * 1024)) {
                    Ok(keys) => {
                        let mut oom_keys = 0;
                        for key in keys {
                            if let Some(data) = key.data {
                                if let Some(ai) = deserialize_app_info(data) {
                                    let li = make_u2f_item_from_record(&key.name, ai);
                                    self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
                                } else {
                                    let err = format!(
                                        "{}:{}:{}: ({})[moved data]...",
                                        key.basis, U2F_APP_DICT, key.name, key.len
                                    );
                                    self.report_err("Couldn't deserialize U2F key:", Some(err));
                                }
                            } else {
                                oom_keys += 1;
                            }
                        }
                        if oom_keys != 0 {
                            log::warn!(
                                "Ran out of cache space handling U2F tokens. {} tokens are not loaded.",
                                oom_keys
                            );
                            self.report_err(
                                &format!(
                                    "Ran out of cache space handling U2F entries. {} tokens not loaded",
                                    oom_keys
                                ),
                                None::<crate::storage::Error>,
                            );
                        }
                    }
                    Err(e) => {
                        match e.kind() {
                            ErrorKind::NotFound => {
                                // this is fine, it just means no entries have been entered yet
                            }
                            _ => {
                                log::error!("Error opening U2F dictionary");
                                self.report_err("Error opening U2F dictionary", Some(e))
                            }
                        }
                    }
                }

                {
                    // this brace creates a block that defines the lifetime of `mutex`; it is released on drop
                    // as it goes out of scope access to OPENSK2_DICT has to be
                    // mutex-guarded, otherwise we get errors as the OpenSK thread mutates
                    // the dictionary while we query it
                    let mutex = self.opensk_mutex.lock().unwrap();
                    log::debug!("listing in {}", OPENSK2_DICT);
                    match self.pddb.borrow().read_dict(OPENSK2_DICT, None, Some(256 * 1024)) {
                        Ok(keys) => {
                            let mut oom_keys = 0;
                            for key in keys {
                                let key_number = key.name.parse::<usize>().unwrap_or(0);
                                if vault::ctap::storage::key::CREDENTIALS.contains(&key_number) {
                                    if let Some(data) = key.data {
                                        match vault::ctap::storage::deserialize_credential(&data) {
                                            Some(result) => {
                                                let li = make_fido_item_from_record(&key.name, result);
                                                self.item_lists
                                                    .lock()
                                                    .unwrap()
                                                    .insert_unique(self.mode_cache, li);
                                            }
                                            None => {
                                                // Probably more indicative of a mismatch in OpenSK key range
                                                // mapping, rather than a hard error.
                                                let err = format!(
                                                    "{}:{}:{}: ({}){:x?}...",
                                                    key.basis,
                                                    OPENSK2_DICT,
                                                    key.name,
                                                    key.len,
                                                    &data[..16]
                                                );
                                                log::info!("Couldn't deserialize FIDO2 key {}", err);
                                            }
                                        }
                                    } else {
                                        oom_keys += 1;
                                    }
                                }
                            }
                            if oom_keys != 0 {
                                log::warn!(
                                    "Ran out of cache space handling FIDO2 tokens. {} tokens are not loaded.",
                                    oom_keys
                                );
                                self.report_err(
                                    &format!(
                                        "Ran out of cache space handling FIDO2 entries. {} tokens not loaded",
                                        oom_keys
                                    ),
                                    None::<crate::storage::Error>,
                                );
                            }
                        }
                        Err(e) => {
                            match e.kind() {
                                ErrorKind::NotFound => {
                                    // this is fine, it just means no entries have been entered yet
                                }
                                _ => {
                                    log::error!("Error opening FIDO2 dictionary");
                                    self.report_err("Error opening FIDO2 dictionary", Some(e))
                                }
                            }
                        }
                    }
                    drop(mutex);
                }
            }
            VaultMode::Totp => {
                self.item_lists.lock().unwrap().clear(self.mode_cache);
                match self.pddb.borrow().read_dict(VAULT_TOTP_DICT, None, Some(256 * 1024)) {
                    Ok(keys) => {
                        let mut oom_keys = 0;
                        for key in keys {
                            if let Some(data) = key.data {
                                if let Some(totp) = storage::TotpRecord::try_from(data).ok() {
                                    let li = make_totp_item_from_record(&key.name, totp);
                                    self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
                                } else {
                                    let err = format!(
                                        "{}:{}:{}: ({})[moved data]...",
                                        key.basis, VAULT_TOTP_DICT, key.name, key.len
                                    );
                                    self.report_err("Couldn't deserialize TOTP:", Some(err));
                                }
                            } else {
                                oom_keys += 1;
                            }
                        }
                        if oom_keys != 0 {
                            log::warn!(
                                "Ran out of cache space handling FIDO2 tokens. {} tokens are not loaded.",
                                oom_keys
                            );
                            self.report_err(
                                &format!(
                                    "Ran out of cache space handling FIDO2 entries. {} tokens not loaded",
                                    oom_keys
                                ),
                                None::<crate::storage::Error>,
                            );
                        }
                    }
                    Err(e) => {
                        match e.kind() {
                            ErrorKind::NotFound => {
                                // this is fine, it just means no entries have been entered yet
                            }
                            _ => {
                                log::error!("Error opening FIDO2 dictionary");
                                self.report_err("Error opening FIDO2 dictionary", Some(e))
                            }
                        }
                    }
                }
            }
            #[cfg(feature = "crypto-wallet")]
            VaultMode::Crypto => {
                self.item_lists.lock().unwrap().clear(self.mode_cache);
                match self.pddb.borrow().read_dict(VAULT_CRYPTOSEED_DICT, None, Some(256 * 1024)) {
                    Ok(keys) => {
                        let mut oom_keys = 0;
                        for key in keys {
                            if let Some(data) = key.data {
                                if let Some(record) = storage::CryptoSeedRecord::try_from(data).ok() {
                                    let li = make_crypto_item_from_record(&key.name, &record);
                                    self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
                                } else {
                                    let err = format!(
                                        "{}:{}:{}: ({})[moved data]...",
                                        key.basis, VAULT_CRYPTOSEED_DICT, key.name, key.len
                                    );
                                    self.report_err("Couldn't deserialize crypto seed:", Some(err));
                                }
                            } else {
                                oom_keys += 1;
                            }
                        }
                        if oom_keys != 0 {
                            log::warn!(
                                "Ran out of cache space handling crypto seeds. {} seeds are not loaded.",
                                oom_keys
                            );
                            self.report_err(
                                &format!(
                                    "Ran out of cache space handling crypto seeds. {} seeds not loaded",
                                    oom_keys
                                ),
                                None::<crate::storage::Error>,
                            );
                        }
                    }
                    Err(e) => {
                        match e.kind() {
                            ErrorKind::NotFound => {
                                // this is fine, it just means no entries have been entered yet
                            }
                            _ => {
                                log::error!("Error opening crypto seeds dictionary");
                                self.report_err("Error opening crypto seeds dictionary", Some(e))
                            }
                        }
                    }
                }
            }
        }
        self.item_lists.lock().unwrap().filter_reset(self.mode_cache);
        log::debug!("heap usage B: {}", heap_usage());
        #[cfg(feature = "vaultperf")]
        {
            self.perfentry(&self.pm, PERFMETA_ENDBLOCK, 0, std::line!());
            self.pm.flush().ok();
            match self.pm.stop_and_flush() {
                Ok(entries) => {
                    log::info!("entries: {}", entries);
                }
                _ => {
                    log::info!("Perfcounter OOM'd during run");
                }
            }
            log::info!("Buf vmem loc: {:x}", self.perfbuf.as_ptr() as u32);
            log::info!(
                "Buf pmem loc: {:x}",
                xous::syscall::virt_to_phys(self.perfbuf.as_ptr() as usize).unwrap_or(0)
            );
            log::info!("PerfLogEntry size: {}", core::mem::size_of::<PerfLogEntry>());
            log::info!("Now printing the page table mapping for the performance buffer:");
            for page in (0..BUFLEN).step_by(4096) {
                log::info!(
                    "V|P {:x} {:x}",
                    self.perfbuf.as_ptr() as usize + page,
                    xous::syscall::virt_to_phys(self.perfbuf.as_ptr() as usize + page).unwrap_or(0),
                );
            }
        }
    }

    pub(crate) fn unlock_basis(&mut self) {
        let name = match self
            .modals
            .alert_builder(t!("vault.basis.name", locales::LANG))
            .field(None, Some(name_validator))
            .build()
        {
            Ok(text) => &text.content()[0].content,
            _ => {
                log::error!("Name entry failed");
                self.action_active.store(false, Ordering::SeqCst);
                return;
            }
        };
        #[cfg(feature = "ux-swap-delay")]
        self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
        match self.pddb.borrow().unlock_basis(&name, Some(BasisRetentionPolicy::Persist)) {
            Ok(_) => {
                log::debug!("Basis {} unlocked", name);
                // clear local caches
                self.item_lists.lock().unwrap().clear_all();
            }
            Err(e) => match e.kind() {
                ErrorKind::PermissionDenied => self
                    .report_err(t!("vault.error.basis_unlock_error", locales::LANG), None::<std::io::Error>),
                _ => self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e)),
            },
        }
    }

    pub(crate) fn manage_basis(&mut self) {
        let mut bases = self.pddb.borrow().list_basis();
        bases.retain(|name| name != pddb::PDDB_DEFAULT_SYSTEM_BASIS);
        let b: Vec<&str> = bases.iter().map(AsRef::as_ref).collect();
        if bases.len() > 0 {
            self.modals.add_list(b).expect("couldn't create unmount modal");
            match self.modals.get_checkbox(t!("vault.basis.unmount", locales::LANG)) {
                Ok(unmount) => {
                    for b in unmount {
                        match self.pddb.borrow().lock_basis(&b) {
                            Ok(_) => {
                                log::debug!("basis {} locked", b);
                                // clear local caches
                                self.item_lists.lock().unwrap().clear_all();
                            }
                            Err(e) => {
                                self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e))
                            }
                        }
                    }
                }
                Err(e) => self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e)),
            }
        } else {
            if self.yes_no_approval(t!("vault.basis.none", locales::LANG)) {
                let name = match self
                    .modals
                    .alert_builder(t!("vault.basis.create", locales::LANG))
                    .field(None, Some(name_validator))
                    .build()
                {
                    Ok(text) => &text.content()[0].content,
                    Err(e) => {
                        self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e));
                        return;
                    }
                };
                #[cfg(feature = "ux-swap-delay")]
                self.tt.sleep_ms(SWAP_DELAY_MS).unwrap();
                match self.pddb.borrow().create_basis(&name) {
                    Ok(_) => {
                        if self.yes_no_approval(t!("vault.basis.created_mount", locales::LANG)) {
                            match self.pddb.borrow().unlock_basis(&name, Some(BasisRetentionPolicy::Persist))
                            {
                                Ok(_) => {
                                    log::debug!("Basis {} unlocked", name);
                                    // clear local caches
                                    self.item_lists.lock().unwrap().clear_all();
                                }
                                Err(e) => match e.kind() {
                                    ErrorKind::PermissionDenied => self.report_err(
                                        t!("vault.error.basis_unlock_error", locales::LANG),
                                        None::<std::io::Error>,
                                    ),
                                    _ => self
                                        .report_err(t!("vault.error.internal_error", locales::LANG), Some(e)),
                                },
                            }
                        } else {
                            // do nothing
                        }
                    }
                    Err(e) => match e.kind() {
                        ErrorKind::AlreadyExists => {
                            self.modals
                                .show_notification(t!("vault.basis.already_exists", locales::LANG), None)
                                .ok();
                        }
                        _ => self.report_err(t!("vault.error.internal_error", locales::LANG), Some(e)),
                    },
                }
            } else {
                // do nothing
            }
        }
    }

    #[cfg(feature = "vault-testing")]
    pub(crate) fn populate_tests(&mut self) {
        self.modals.dynamic_notification(Some("Creating test entries..."), None).ok();
        let words = [
            "bunnie",
            "foo",
            "turtle.net",
            "Fox.ng",
            "Bear",
            "dog food",
            "Cat.com",
            "FUzzy",
            "1off",
            "www_test_site_com/long_name/stupid/foo.htm",
            "._weird~yy%\":'test",
            "//WHYwhyWHY",
            "Xyz|zy",
            "foo:bar",
            "f🍕🍔🍟🌭d",
            "💎🙌",
            "some ノート",
            "笔录4u",
            "@u",
            "sane text",
            "Käsesoßenrührlöffel",
            "entropy",
            "👀",
            "mysite.com",
            "hax",
            "1336",
            "yo",
            "b",
            "mando",
            "Grogu",
            "zebra",
            "aws",
        ];
        let weights = [1; 21];
        const TARGET_ENTRIES: usize = 12;
        const TARGET_ENTRIES_PW: usize = 350;
        // for each database, populate up to TARGET_ENTRIES
        // as this is testing code, it's written a bit more fragile in terms of error handling (fail-panic,
        // rather than fail-dialog) --- passwords ---
        // TODO(gsora): we gotta figure out how to remove the pddb dep when testing feature is not
        // enabled
        let pws = self.pddb.borrow().list_keys(VAULT_PASSWORD_DICT, None).unwrap_or(Vec::new());
        if pws.len() < TARGET_ENTRIES_PW {
            let extra_count = TARGET_ENTRIES_PW - pws.len();
            for _index in 0..extra_count {
                let desc = random_pick::pick_multiple_from_slice(&words, &weights, 3);
                // this exposes raw unicode and symbols to the sorting list
                // let description = format!("{} {} {}", desc[0], desc[1], desc[2]);
                // this will make a list that's a bit more challenging for the sorter to deal with because it
                // has more bins
                let r = self.trng.borrow_mut().get_u32().unwrap();
                let description = format!(
                    "{}{}{} {} {}",
                    char::from_u32((r % 26) + 0x61).unwrap_or('.'),
                    char::from_u32(((r >> 8) % 26) + 0x61).unwrap_or('.'),
                    desc[0],
                    desc[1],
                    desc[2]
                );
                let username = random_pick::pick_from_slice(&words, &weights).unwrap().to_string();
                let notes = random_pick::pick_from_slice(&words, &weights).unwrap().to_string();
                let pg = PasswordGenerator {
                    length: 20,
                    numbers: true,
                    lowercase_letters: true,
                    uppercase_letters: true,
                    symbols: true,
                    spaces: false,
                    exclude_similar_characters: true,
                    strict: true,
                };
                let password = pg.generate_one().unwrap();
                let mut record = storage::PasswordRecord {
                    version: VAULT_PASSWORD_REC_VERSION,
                    description,
                    username,
                    password,
                    notes,
                    ctime: 0,
                    atime: 0,
                    count: 0,
                };

                match self.storage.borrow_mut().new_record(&mut record, None, true) {
                    Ok(_) => {}
                    Err(e) => log::error!("PW Error: {:?}", e),
                };
            }
        }
        // --- U2F + FIDO ---
        let fido = self.pddb.borrow().list_keys(OPENSK2_DICT, None).unwrap_or(Vec::new());
        let u2f = self.pddb.borrow().list_keys(U2F_APP_DICT, None).unwrap_or(Vec::new());
        let total = fido.len() + u2f.len();
        if total < TARGET_ENTRIES {
            let extra_u2f = (TARGET_ENTRIES - total) / 2;
            let extra_fido = TARGET_ENTRIES - extra_u2f;
            for index in 0..extra_u2f {
                let n = random_pick::pick_multiple_from_slice(&words, &weights, 2);
                let name = format!("{} {}", n[0], n[1]);
                let notes = random_pick::pick_from_slice(&words, &weights).unwrap().to_string();
                let mut id = [0u8; 32];
                self.trng.borrow_mut().fill_bytes_via_next(&mut id);
                let record = vault::AppInfo {
                    name,
                    id,
                    notes,
                    ctime: 1, // zero ctime is disallowed
                    atime: 1,
                    count: 0,
                };
                let ser = serialize_app_info(&record);
                let app_id_str = hex::encode(id);
                match self.pddb.borrow().get(
                    U2F_APP_DICT,
                    &app_id_str,
                    None,
                    true,
                    true,
                    Some(256),
                    Some(basis_change),
                ) {
                    Ok(mut app_data) => match app_data.write(&ser) {
                        Ok(len) => {
                            log::debug!("u2f wrote {} bytes", len);
                            self.modals
                                .dynamic_notification_update(
                                    Some(&format!("u2f entry {}, {} bytes", index, len)),
                                    None,
                                )
                                .ok();
                        }
                        Err(e) => log::error!("U2F Error: {:?}", e),
                    },
                    _ => log::error!("U2F Error creating record"),
                }
            }
            let xns = xous_names::XousNames::new().unwrap();
            let mut rng = ctap_crypto::rng256::XousRng256::new(&xns);
            for index in 0..extra_fido {
                use ctap_crypto::rng256::Rng256;
                use vault::ctap::data_formats::*;
                let _c_id = random_pick::pick_multiple_from_slice(&words, &weights, 2);
                let cred_id = format!("{}", index + 1800); // 1800 is extracted from ctap/storage/keys.rs; 1700 is the start of the credential region, this sticks it...somewhere "above" that
                let r_id = random_pick::pick_multiple_from_slice(&words, &weights, 2);
                let rp_id = format!("{} {}", r_id[0], r_id[1]);
                let handle = random_pick::pick_from_slice(&words, &weights).unwrap().to_string();
                let new_credential = PublicKeyCredentialSource {
                    key_type: PublicKeyCredentialType::PublicKey,
                    credential_id: rng.gen_uniform_u8x32().to_vec(),
                    private_key: vault::ctap::crypto_wrapper::PrivateKey::Ecdsa(rng.gen_uniform_u8x32()),
                    rp_id,
                    user_handle: handle.as_bytes().to_vec(),
                    user_display_name: None,
                    cred_protect_policy: None,
                    creation_order: 0,
                    user_name: None,
                    user_icon: None,
                    cred_blob: None,
                    large_blob_key: None,
                };
                let shortid = &cred_id;
                match self.pddb.borrow().get(
                    OPENSK2_DICT,
                    shortid,
                    None,
                    true,
                    true,
                    Some(128),
                    Some(basis_change),
                ) {
                    Ok(mut cred) => {
                        let value = vault::ctap::storage::serialize_credential(new_credential).unwrap();
                        match cred.write(&value) {
                            Ok(len) => {
                                log::debug!("fido2 wrote {} bytes", len);
                                self.modals
                                    .dynamic_notification_update(
                                        Some(&format!("fido2 entry {}, {} bytes", index, len)),
                                        None,
                                    )
                                    .ok();
                            }
                            Err(e) => log::error!("FIDO2 Error: {:?}", e),
                        }
                    }
                    _ => log::error!("couldn't create FIDO2 credential"),
                }
            }
        }
        // TOTP
        let totp = self.pddb.borrow().list_keys(VAULT_TOTP_DICT, None).unwrap_or(Vec::new());
        if totp.len() < TARGET_ENTRIES {
            let extra = TARGET_ENTRIES - totp.len();
            for _index in 0..extra {
                let names = random_pick::pick_multiple_from_slice(&words, &weights, 3);
                let name = format!("{} {} {}", names[0], names[1], names[2]);
                let notes = random_pick::pick_from_slice(&words, &weights).unwrap().to_string();
                let mut secret_bytes = [0u8; 10];
                self.trng.borrow_mut().fill_bytes_via_next(&mut secret_bytes);
                let mut record = storage::TotpRecord {
                    version: VAULT_TOTP_REC_VERSION,
                    secret: base32::encode(base32::Alphabet::RFC4648 { padding: false }, &secret_bytes),
                    name,
                    algorithm: TotpAlgorithm::HmacSha1,
                    notes,
                    digits: 6,
                    timestep: 30,
                    ctime: 0,
                    is_hotp: false,
                };

                match self.storage.borrow_mut().new_record(&mut record, None, true) {
                    Ok(_) => {}
                    Err(e) => log::error!("PW Error: {:?}", e),
                };
            }
            // specific TOTP entry with a known shared secret for testing
            let mut record = storage::TotpRecord {
                version: VAULT_TOTP_REC_VERSION,
                secret: "I65VU7K5ZQL7WB4E".to_string(),
                name: "totp@authenticationtest.com".to_string(),
                algorithm: TotpAlgorithm::HmacSha1,
                notes: "Predefined test".to_string(),
                digits: 6,
                timestep: 30,
                ctime: 0,
                is_hotp: false,
            };

            match self.storage.borrow_mut().new_record(&mut record, None, true) {
                Ok(_) => {}
                Err(e) => log::error!("PW Error: {:?}", e),
            };
        }
        self.modals.dynamic_notification_update(Some("Syncing PDDB..."), None).ok();
        self.pddb.borrow().sync().ok();
        self.modals.dynamic_notification_close().ok();
    }

    fn report_err<T: std::fmt::Debug>(&self, note: &str, e: Option<T>) {
        log::error!("{}: {:?}", note, e);
        if let Some(e) = e {
            self.modals.show_notification(&format!("{}\n{:?}", note, e), None).ok();
        } else {
            self.modals.show_notification(&format!("{}", note), None).ok();
        }
    }

    /// Explain a failed `SeedEncryption::decrypt`.
    #[cfg(feature = "crypto-wallet")]
    fn report_unlock_err(&self, e: crate::crypto::CryptoError) {
        match e {
            crate::crypto::CryptoError::OutOfMemory => {
                self.report_err(&format!("{}.", e), None::<std::io::Error>)
            }
            e => self.report_err("Failed to decrypt seed (wrong password?)", Some(e)),
        }
    }

    #[cfg(feature = "crypto-wallet")]
    /// Item menu > Receive: the wallet's first address for one coin, grouped
    /// for reading and as a QR code, then its path and public key. Uses the
    /// cached addresses (D6); asks for the password only when the cache is
    /// empty. Only the first address (index 0) is offered: it is the one the
    /// device signs with, so funds sent elsewhere couldn't be spent yet.
    pub(crate) fn menu_view_address_stage2(&mut self, entry: SelectedEntry) {
        if entry.mode != VaultMode::Crypto {
            self.report_err("Invalid entry type", None::<std::io::Error>);
            return;
        }
        let record: storage::CryptoSeedRecord = match self
            .storage
            .borrow_mut()
            .get_record(&storage::ContentKind::CryptoSeed, entry.key_guid.as_str())
        {
            Ok(r) => r,
            Err(e) => {
                self.report_err("Failed to load wallet", Some(e));
                return;
            }
        };
        let options: Vec<(String, String)> = self
            .receive_chains()
            .into_iter()
            .filter(|(_, key)| Self::wallet_has_chain(&record, key))
            .collect();
        let (label, key) = match options.len() {
            0 => {
                self.modals
                    .show_notification("This wallet has no Sui, Ethereum\nor Bitcoin network.", None)
                    .ok();
                return;
            }
            1 => options[0].clone(),
            _ => {
                const BACK: &str = "Back";
                let mut items: Vec<&str> = options.iter().map(|(l, _)| l.as_str()).collect();
                items.push(BACK);
                self.modals.add_list(items).expect("couldn't build list");
                let choice = match self.modals.get_radiobutton("Receive which coin?") {
                    Ok(c) if c != BACK => c,
                    _ => return,
                };
                match options.iter().find(|(l, _)| *l == choice) {
                    Some(o) => o.clone(),
                    None => return,
                }
            }
        };
        let mut record = record;
        let is_btc = key == self.btc_addr_chain();
        loop {
            let need_unlock = self.get_pref(&Self::addr_pref_key(&record, &key)).is_none()
                || (is_btc && self.btc_account_xpub(&record, record.default_account).is_none());
            if need_unlock {
                // Not cached yet: unlocking derives and caches every address.
                if self.unlock_bip39_seed(&record, &entry.description).is_none() {
                    return;
                }
            }
            let index = if is_btc {
                self.get_pref(&Self::btc_index_pref_key(&record, &key))
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(0)
            } else {
                0
            };
            let address = if is_btc {
                self.btc_derived_address(&record, 0, index).map(|(a, _)| a)
            } else {
                self.get_pref(&Self::addr_pref_key(&record, &key))
            };
            let address = match address {
                Some(a) => a,
                None => {
                    self.report_err("Could not derive the address", None::<std::io::Error>);
                    return;
                }
            };
            let title = if is_btc {
                format!("Receive {}, address #{}\n(account {})", label, index, record.default_account)
            } else {
                format!("Receive {} (account {})", label, record.default_account)
            };
            if is_btc && crate::crypto::btc::xpub::may_be_past_gap(index) {
                self.modals.show_notification(&crate::crypto::btc::xpub::gap_warning(index), None).ok();
            }
            // Text and QR on separate screens: together they don't fit.
            self.modals
                .show_notification(
                    &format!(
                        "{}\n\n{}\n\nCompare it group by group.{}\nNext: the same address as a\nQR code.",
                        title,
                        crate::crypto::display::group4(&address),
                        if is_btc {
                            "\nUse each address once: after\na payment, choose Next address."
                        } else {
                            ""
                        }
                    ),
                    None,
                )
                .ok();
            self.modals.show_notification(&format!("{} address", label), Some(&address)).ok();
            const NEXT: &str = "Next address";
            const XPUB: &str = "Show xpub (watch-only)";
            const HASHI: &str = "Deposit to Hashi (hBTC)";
            const DETAILS: &str = "Show path and public key";
            const DONE: &str = "Done";
            let account_item = format!("Account: {} (change)", record.default_account);
            loop {
                let mut items: Vec<&str> = Vec::new();
                if is_btc {
                    items.push(NEXT);
                    items.push(XPUB);
                    items.push(HASHI);
                }
                items.push(DETAILS);
                items.push(account_item.as_str());
                items.push(DONE);
                self.modals.add_list(items).expect("couldn't build list");
                let choice = match self.modals.get_radiobutton(&format!("Receive {}", label)) {
                    Ok(c) => c,
                    Err(_) => return,
                };
                match choice.as_str() {
                    NEXT => {
                        // `own` is the base a computer's sync is measured
                        // from (see `xpub::receive_index_next`).
                        let own_pref = Self::btc_own_index_pref_key(&record, &key);
                        let own = self.get_pref(&own_pref).and_then(|v| v.parse::<u32>().ok());
                        let (next, own) = crate::crypto::btc::xpub::receive_index_next(index, own);
                        self.set_pref(&Self::btc_index_pref_key(&record, &key), &next.to_string()).ok();
                        self.set_pref(&own_pref, &own.to_string()).ok();
                        break;
                    }
                    XPUB => self.show_btc_xpub(&record),
                    HASHI => self.show_hashi_deposit(&record),
                    DETAILS => {
                        let text = if is_btc {
                            self.btc_address_details(&record, &label, 0, index).unwrap_or_default()
                        } else {
                            self.address_details(&record, &key, &label, &address)
                        };
                        self.show_paged("Address details", &text);
                    }
                    c if c == account_item => {
                        self.change_wallet_account(&entry, &mut record);
                        break;
                    }
                    _ => return,
                }
            }
        }
    }

    /// Coins the Receive screen and `show_address` handle: (label, chain key).
    #[cfg(feature = "crypto-wallet")]
    fn receive_chains(&self) -> Vec<(String, String)> {
        let net = self.get_btc_network();
        let btc = if net == crate::crypto::btc::BtcNetwork::Mainnet {
            "Bitcoin".to_string()
        } else {
            format!("Bitcoin ({})", net.name())
        };
        vec![
            ("Sui".into(), "sui".into()),
            ("Sui (post-quantum)".into(), "sui-mldsa65".into()),
            ("Ethereum".into(), "eth".into()),
            (btc, self.btc_addr_chain()),
        ]
    }

    /// Derivation path of a wallet's first address for a chain key.
    #[cfg(feature = "crypto-wallet")]
    fn first_address_path(&self, record: &storage::CryptoSeedRecord, key: &str) -> String {
        use crate::crypto::Chain;
        let a = record.default_account;
        match key {
            "eth" => Chain::Ethereum.standard_path(a, 0, 0),
            "sui" => Chain::Sui.standard_path(a, 0, 0),
            "sui-mldsa65" => crate::crypto::sui::mldsa::path(a, 0),
            _ => self.get_btc_network().bip84_path(a, 0),
        }
    }

    /// Wallet, path, address and public key, grouped for comparing by eye.
    #[cfg(feature = "crypto-wallet")]
    fn address_details(
        &self,
        record: &storage::CryptoSeedRecord,
        key: &str,
        label: &str,
        address: &str,
    ) -> String {
        use crate::crypto::display::group4;
        let pubkey = match self.get_pref(&Self::pub_pref_key(record, key)) {
            // 1,952 bytes would fill pages; the address is its hash.
            Some(p) if key == "sui-mldsa65" => format!(
                "ML-DSA-65, {} bytes (the\naddress is its Blake2b hash).\nStarts: {}",
                p.len() / 2,
                group4(&p[..p.len().min(16)])
            ),
            Some(p) => group4(&p),
            None => "(shown after the wallet is\nnext unlocked)".to_string(),
        };
        format!(
            "Wallet: {}\n{}, account {}, first address\nPath: {}\n\nAddress:\n{}\n\nPublic key:\n{}",
            record.name,
            label,
            record.default_account,
            self.first_address_path(record, key),
            group4(address),
            pubkey
        )
    }

    /// Bridge `show_address`: show one of this device's addresses (QR, path,
    /// public key) so the user can compare it with what the computer shows.
    /// No password: only cached public data is used. An address that no
    /// wallet here has is "wrong_account", with a warning on the screen.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_show_address(
        &self,
        chain: crate::crypto::bridge::Chain,
        header: &str,
        address: &str,
        index: Option<u32>,
        change: bool,
    ) -> crate::crypto::bridge::Outcome {
        use crate::crypto::bridge::{Chain as BChain, Outcome};
        use crate::crypto::display::group4;
        if let (BChain::Btc, Some(index)) = (chain, index) {
            return self.bridge_show_btc_index(header, address, if change { 1 } else { 0 }, index);
        }
        let key = if chain == BChain::Btc { self.btc_addr_chain() } else { chain.key().to_string() };
        let label =
            self.receive_chains().into_iter().find(|(_, k)| *k == key).map(|(l, _)| l).unwrap_or_default();
        let records = match self.bridge_wallets_for(&key) {
            Ok(r) if r.is_empty() => return Outcome::Error("no_wallet".into()),
            Ok(r) => r,
            Err(o) => return o,
        };
        let record = match self.wallet_for_address(&records, &key, address) {
            Some(i) => &records[i],
            None => {
                let unchecked: Vec<&str> = records
                    .iter()
                    .filter(|r| self.get_pref(&Self::addr_pref_key(r, &key)).is_none())
                    .map(|r| r.name.as_str())
                    .collect();
                self.bridge_note(&format!(
                    "WARNING\n\nThe computer shows this\n{} address:\n{}\n\nIt is NOT an address of this\nPrecursor. Don't use it.{}",
                    label,
                    group4(address.trim()),
                    if unchecked.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "\n\nNot checked (not unlocked since\nthe last update): {}.\nIf it could be from there, open\nReceive on it once and retry.",
                            unchecked.join(", ")
                        )
                    }
                ));
                return Outcome::Error("wrong_account".into());
            }
        };
        let shown = self.get_pref(&Self::addr_pref_key(record, &key)).unwrap_or_else(|| address.to_string());
        self.modals.show_notification(&format!("Verify: {} address", label), Some(&shown)).ok();
        if let Err(o) = self.bridge_paged(
            "Verify address",
            &format!("{}{}", header, self.address_details(record, &key, &label, &shown)),
        ) {
            return o;
        }
        if let Err(o) = self.bridge_live() {
            return o;
        }
        const YES: &str = "Yes, it matches";
        const NO: &str = "No, it's different";
        self.modals.add_list(vec![YES, NO]).expect("couldn't build list");
        match self.modals.get_radiobutton("Does it match the address\non your computer screen?").as_deref() {
            Ok(YES) => Outcome::Ok(serde_json::json!({
                "chain": chain.key(),
                "address": shown,
                "public_key": self.get_pref(&Self::pub_pref_key(record, &key)),
                "path": self.first_address_path(record, &key),
                "wallet": record.name,
                "matches": true,
            })),
            _ => {
                self.bridge_note("You said the addresses differ.\nDon't use the address the\ncomputer shows: it may be\ncompromised.");
                Outcome::Rejected
            }
        }
    }

    /// `show_address` for a Bitcoin address below the account
    /// (m/84'/c'/a'/chain/index): derived from the cached account xpub (no
    /// password) and compared with the computer's.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_show_btc_index(
        &self,
        header: &str,
        address: &str,
        chain: u32,
        index: u32,
    ) -> crate::crypto::bridge::Outcome {
        use crate::crypto::bridge::Outcome;
        use crate::crypto::btc::xpub::address_path;
        use crate::crypto::display::group4;
        let key = self.btc_addr_chain();
        let label =
            self.receive_chains().into_iter().find(|(_, k)| *k == key).map(|(l, _)| l).unwrap_or_default();
        let records = match self.bridge_wallets_for(&key) {
            Ok(r) if r.is_empty() => return Outcome::Error("no_wallet".into()),
            Ok(r) => r,
            Err(o) => return o,
        };
        let want = address.trim().to_ascii_lowercase();
        let found = records.iter().find_map(|r| match self.btc_derived_address(r, chain, index) {
            Some((a, pk)) if a.to_ascii_lowercase() == want => Some((r, a, pk)),
            _ => None,
        });
        let (record, shown, pk) = match found {
            Some(x) => x,
            None => {
                let unchecked: Vec<&str> = records
                    .iter()
                    .filter(|r| self.btc_account_xpub(r, r.default_account).is_none())
                    .map(|r| r.name.as_str())
                    .collect();
                self.bridge_note(&format!(
                    "WARNING\n\nThe computer shows this\n{} address as {} #{}:\n{}\n\nIt is NOT that address of this\nPrecursor. Don't use it.{}",
                    label,
                    if chain == 0 { "address" } else { "change address" },
                    index,
                    group4(address.trim()),
                    if unchecked.is_empty() {
                        String::new()
                    } else {
                        format!("\n\nNot checked (not unlocked since\nthe last update): {}.", unchecked.join(", "))
                    }
                ));
                return Outcome::Error("wrong_account".into());
            }
        };
        let path = address_path(self.get_btc_network(), record.default_account, chain, index);
        self.modals.show_notification(&format!("Verify: {} address #{}", label, index), Some(&shown)).ok();
        let details = self.btc_address_details(record, &label, chain, index).unwrap_or_default();
        if let Err(o) = self.bridge_paged("Verify address", &format!("{}{}", header, details)) {
            return o;
        }
        if let Err(o) = self.bridge_live() {
            return o;
        }
        const YES: &str = "Yes, it matches";
        const NO: &str = "No, it's different";
        self.modals.add_list(vec![YES, NO]).expect("couldn't build list");
        match self.modals.get_radiobutton("Does it match the address\non your computer screen?").as_deref() {
            Ok(YES) => {
                // The extension asks to verify its next unused receive address.
                // Move the device's own Receive index up to it, so the device
                // doesn't hand out an address that was already paid (reuse
                // links payments and, once spent, exposes the public key).
                // Forward only, and less than a gap limit past the index the
                // user reached on the device, so repeated approvals can't walk
                // it forward (`xpub::receive_index_sync`).
                if chain == 0 {
                    let pref = Self::btc_index_pref_key(record, &key);
                    let own_pref = Self::btc_own_index_pref_key(record, &key);
                    let cur = self.get_pref(&pref).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
                    // Wallets from before the base existed: start it at the
                    // current index and store it, so syncs can't move it.
                    let own = match self.get_pref(&own_pref).and_then(|v| v.parse::<u32>().ok()) {
                        Some(o) => o,
                        None => {
                            self.set_pref(&own_pref, &cur.to_string()).ok();
                            cur
                        }
                    };
                    if let Some(next) = crate::crypto::btc::xpub::receive_index_sync(cur, own, index) {
                        self.set_pref(&pref, &next.to_string()).ok();
                    }
                }
                Outcome::Ok(serde_json::json!({
                    "chain": "btc",
                    "address": shown,
                    "public_key": hex::encode(pk),
                    "path": path,
                    "index": index,
                    "change": chain == 1,
                    "account": record.default_account,
                    "wallet": record.name,
                    "matches": true,
                }))
            }
            _ => {
                self.bridge_note("You said the addresses differ.\nDon't use the address the\ncomputer shows: it may be\ncompromised.");
                Outcome::Rejected
            }
        }
    }

    /// Bridge `hashi_deposit_address`: the wallet's Hashi deposit address,
    /// derived here, shown on the screen (so the user can compare it with
    /// what the computer displays) and returned after a Yes.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_hashi_deposit(
        &self,
        want_net: Option<&str>,
        header: &str,
        hint: Option<&str>,
    ) -> crate::crypto::bridge::Outcome {
        use crate::crypto::bridge::Outcome;
        use crate::crypto::display::group4;
        let network = self.get_btc_network();
        if let Some(n) = want_net {
            if !n.eq_ignore_ascii_case(network.name()) {
                return Outcome::Error("network_mismatch".into());
            }
        }
        if crate::crypto::btc::hashi::network_code(network).is_none() {
            return Outcome::Error("hashi_unsupported_network".into());
        }
        let key = self.btc_addr_chain();
        let (record, header) = match self.bridge_wallet(header, &key, hint) {
            Ok(x) => x,
            Err(o) => return o,
        };
        let header = header.replace("Signing with wallet:", "Wallet:");
        // No unlock here: check the host's account against cached data.
        if let Err(o) = self.bridge_check_btc_cached(&record, hint) {
            return o;
        }
        let d = match self.hashi_deposit(&record) {
            Ok(d) => d,
            Err(why) => {
                self.bridge_note(&format!("No Hashi deposit address:\n{}", why));
                return Outcome::Error("hashi_unavailable".into());
            }
        };
        let old = match d.old_days {
            Some(0) => "\nWARNING: Device clock unset: pack age\nunknown.".to_string(),
            Some(n) => format!("\nWARNING: OLD PACK: expired {} days ago.", n),
            None => String::new(),
        };
        if let Err(o) = self.bridge_paged(
            "Hashi deposit",
            &format!(
                "{}Share your Hashi deposit address?\n\nNetwork: {}\nHashi deployment: {}\nFor your Sui address:\n{}\n\nDeposit address (derived on\nthis device):\n{}\n\nCheck the computer shows the\nsame address.\n{}{}",
                header,
                network.name(),
                crate::crypto::btc::hashi::deployment_id(&d.package),
                group4(&d.sui_address),
                group4(&d.address),
                d.source,
                old
            ),
        ) {
            return o;
        }
        if let Err(o) = self.bridge_live() {
            return o;
        }
        if !self.yes_no_approval("Share this Hashi\ndeposit address?") {
            return Outcome::Rejected;
        }
        Outcome::Ok(serde_json::json!({
            "address": d.address,
            "sui_address": d.sui_address,
            "network": network.name(),
            "deployment": format!("0x{}", hex::encode(d.package)),
            "pack": {"signer": d.signer, "seq": d.seq, "fresh_until": d.valid_until},
        }))
    }

    /// Bridge `get_xpub`: the BIP-84 account xpub and output descriptors for
    /// a watch-only wallet. Public data, but it reveals every address of the
    /// account, so the user approves it.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_get_xpub(
        &self,
        account: Option<u32>,
        header: &str,
        hint: Option<&str>,
    ) -> crate::crypto::bridge::Outcome {
        use crate::crypto::bridge::Outcome;
        use crate::crypto::btc::xpub::{account_path, descriptor};
        let network = self.get_btc_network();
        let key = self.btc_addr_chain();
        let (record, header) = match self.bridge_wallet(header, &key, hint) {
            Ok(x) => x,
            Err(o) => return o,
        };
        let header = header.replace("Signing with wallet:", "Wallet:");
        let acct = account.unwrap_or(record.default_account);
        let xpub = match self.btc_account_xpub(&record, acct) {
            Some(x) => {
                // No unlock: check the host's account against cached data.
                if let Err(o) = self.bridge_check_btc_cached(&record, hint) {
                    return o;
                }
                x
            }
            None => {
                let seed = match self.bridge_unlock(&record) {
                    Ok(s) => s,
                    Err(o) => return o,
                };
                if let Err(o) = self.bridge_check_btc_seed(&record, &seed[..], hint) {
                    return o;
                }
                match self.cache_btc_xpub(&record, &seed[..], acct) {
                    Some(x) => x,
                    None => return Outcome::Error("key_derivation".into()),
                }
            }
        };
        let enc = xpub.encode_for(network);
        let fp = hex::encode(record.fingerprint);
        let path = account_path(network, acct);
        if let Err(o) = self.bridge_paged(
            "Share xpub",
            &format!(
                "{}Share extended public key?\n\nNetwork: {}\nAccount {}, path {}\nFingerprint: {}\n\n{}\n\nWARNING: Anyone with it can see every\naddress and balance of this\naccount, past and future.\nIt cannot spend today, but it\nreveals every public key: a\nfuture quantum computer could\nturn those into spending keys.\nShare it only with software\nyou trust.",
                header,
                network.name(),
                acct,
                path,
                fp,
                enc
            ),
        ) {
            return o;
        }
        if let Err(o) = self.bridge_live() {
            return o;
        }
        if !self.yes_no_approval("Share this extended\npublic key?") {
            return Outcome::Rejected;
        }
        Outcome::Ok(serde_json::json!({
            "xpub": enc,
            "fingerprint": fp,
            "path": path,
            "account": acct,
            "network": network.name(),
            "descriptors": {
                "receive": descriptor(record.fingerprint, network, acct, &xpub, 0),
                "change": descriptor(record.fingerprint, network, acct, &xpub, 1),
            },
        }))
    }

    /// This wallet's Hashi deposit address on the current Bitcoin network,
    /// derived on the device (docs/hashi-deposit.md) from Hashi's keys in an
    /// installed, signed display pack and the wallet's own (cached) Sui
    /// address. Err: why it can't be shown, as a screen message.
    #[cfg(feature = "crypto-wallet")]
    fn hashi_deposit(&self, record: &storage::CryptoSeedRecord) -> Result<HashiDeposit, String> {
        use crate::crypto::btc::hashi;
        use crate::crypto::clear::pack::{self, Binding, EntryBody, Freshness, PackLookup};
        let net = self.get_btc_network();
        let code = hashi::network_code(net).ok_or_else(|| {
            format!("Hashi does not run on Bitcoin\n{}. Use Mainnet or Signet\n(Hashi testnet).", net.name())
        })?;
        let binding = Binding::HashiDeposit { btc_network: code };
        let se = packs::PddbPacks(self)
            .get(&pack::binding_id(&binding))
            .filter(|se| se.entry.binding == binding)
            .ok_or_else(|| {
                format!(
                    "No Hashi deposit keys for\nBitcoin {}.\n\nInstall the Hashi display pack:\nit carries Hashi's keys, signed\nby a pack signer you trust.",
                    net.name()
                )
            })?;
        let old_days = match se.freshness(self.wallet_now()) {
            Freshness::Stale => {
                return Err("The Hashi pack is too old\n(over 180 days). Install a\ncurrent one.".into());
            }
            Freshness::Old { days } => Some(days),
            Freshness::ClockUnknown => Some(0),
            Freshness::Fresh => None,
        };
        let EntryBody::HashiDepositKeys { mpc_key, guardian_key, package } = &se.entry.body else {
            return Err("The Hashi pack entry is malformed.".into());
        };
        let sui = self.get_pref(&Self::addr_pref_key(record, "sui")).ok_or_else(|| {
            "Open Receive > Sui on this wallet\nonce, so its Sui address is\nknown, then try again."
                .to_string()
        })?;
        let sui_bytes: [u8; 32] = hex::decode(sui.trim_start_matches("0x"))
            .ok()
            .and_then(|v| std::convert::TryInto::<[u8; 32]>::try_into(v).ok())
            .ok_or_else(|| "Cached Sui address is malformed.".to_string())?;
        let address =
            hashi::deposit_address(mpc_key, guardian_key, &sui_bytes, net).map_err(|e| format!("{}", e))?;
        let script =
            hashi::deposit_script(mpc_key, guardian_key, &sui_bytes).map_err(|e| format!("{}", e))?;
        Ok(HashiDeposit {
            address,
            script,
            sui_address: sui,
            source: se.source_line(),
            old_days,
            seq: se.seq,
            signer: se.signer_name.clone(),
            valid_until: se.valid_until,
            package: *package,
        })
    }

    /// A deposit record for one output paying `d`'s address.
    #[cfg(feature = "crypto-wallet")]
    fn hashi_record(
        &self,
        d: &HashiDeposit,
        txid: &str,
        vout: u32,
        sats: u64,
    ) -> Option<crate::crypto::btc::hashi::DepositRecord> {
        let sui: [u8; 32] =
            std::convert::TryInto::try_into(hex::decode(d.sui_address.trim_start_matches("0x")).ok()?)
                .ok()?;
        Some(crate::crypto::btc::hashi::DepositRecord {
            txid: txid.to_ascii_lowercase(),
            vout,
            sats,
            sui,
            package: d.package,
        })
    }

    /// Hashi deposits this device signed (docs/hashi-deposit.md §3 Q3).
    #[cfg(feature = "crypto-wallet")]
    fn hashi_deposit_records(&self) -> Vec<crate::crypto::btc::hashi::DepositRecord> {
        crate::crypto::btc::hashi::parse_deposit_records(
            &self.get_pref(HASHI_DEPOSITS_PREF).unwrap_or_default(),
        )
    }

    #[cfg(feature = "crypto-wallet")]
    fn remember_hashi_deposits(&self, recs: &[crate::crypto::btc::hashi::DepositRecord]) {
        if recs.is_empty() {
            return;
        }
        let stored = self.get_pref(HASHI_DEPOSITS_PREF).unwrap_or_default();
        let next = crate::crypto::btc::hashi::add_deposit_records(&stored, recs);
        if let Err(e) = self.set_pref(HASHI_DEPOSITS_PREF, &next) {
            log::warn!("could not record Hashi deposit: {:?}", e);
        }
    }

    /// Receive > Bitcoin > "Deposit to Hashi (hBTC)".
    #[cfg(feature = "crypto-wallet")]
    fn show_hashi_deposit(&self, record: &storage::CryptoSeedRecord) {
        use crate::crypto::display::group4;
        let d = match self.hashi_deposit(record) {
            Ok(d) => d,
            Err(why) => {
                self.modals.show_notification(&why, None).ok();
                return;
            }
        };
        let old = match d.old_days {
            Some(0) => "\nWARNING: Device clock unset: pack age\nunknown.".to_string(),
            Some(n) => format!("\nWARNING: OLD PACK: expired {} days ago.\nKeys may be out of date.", n),
            None => String::new(),
        };
        self.show_paged(
            "Hashi deposit (hBTC)",
            &format!(
                "Wallet: {}\nNetwork: {}\nHashi deployment: {}\n\nFor your Sui address:\n{}\n\nSend BTC to:\n{}\n\nDerived on this device from\nHashi's keys.\n{}{}\n\nAfter sending, record the deposit\non Sui (Hashi app) to mint hBTC.",
                record.name,
                self.get_btc_network().name(),
                crate::crypto::btc::hashi::deployment_id(&d.package),
                group4(&d.sui_address),
                group4(&d.address),
                d.source,
                old
            ),
        );
        self.modals.show_notification("Hashi deposit address", Some(&d.address)).ok();
    }

    /// Receive > Bitcoin > "Show xpub (watch-only)": the account xpub as text,
    /// then the receive descriptor (or the bare xpub if the descriptor is too
    /// long for a readable QR) as a QR code.
    #[cfg(feature = "crypto-wallet")]
    fn show_btc_xpub(&self, record: &storage::CryptoSeedRecord) {
        use crate::crypto::btc::xpub::{account_path, descriptor};
        let network = self.get_btc_network();
        let acct = record.default_account;
        let xpub = match self.btc_account_xpub(record, acct) {
            Some(x) => x,
            None => {
                self.report_err(
                    "The xpub is not cached yet:\nunlock the wallet once.",
                    None::<std::io::Error>,
                );
                return;
            }
        };
        let enc = xpub.encode_for(network);
        let desc = descriptor(record.fingerprint, network, acct, &xpub, 0);
        self.show_paged(
            "Watch-only export",
            &format!(
                "Wallet: {}\nNetwork: {}\nAccount {}, path {}\nFingerprint: {}\n\nExtended public key:\n{}\n\nReceive descriptor:\n{}\n\nWARNING: Anyone with it can see every\naddress and balance of this\naccount, past and future.\nIt cannot spend today, but it\nreveals every public key: a\nfuture quantum computer could\nturn those into spending keys.\nShare it only with software\nyou trust.\n\nNext: as a QR code.",
                record.name,
                network.name(),
                acct,
                account_path(network, acct),
                hex::encode(record.fingerprint),
                enc,
                desc
            ),
        );
        // A long descriptor makes a QR too dense for this screen.
        if desc.len() <= 160 {
            self.modals.show_notification("Receive descriptor (watch-only)", Some(&desc)).ok();
        } else {
            self.modals.show_notification("Extended public key (watch-only)", Some(&enc)).ok();
        }
    }

    /// Receive > "Account: N (change)": pick the account (BIP-44/84 `a'`)
    /// every address of this wallet uses, save it, and unlock once so the new
    /// account's addresses and xpub are cached. True if it changed.
    #[cfg(feature = "crypto-wallet")]
    fn change_wallet_account(
        &mut self,
        entry: &SelectedEntry,
        record: &mut storage::CryptoSeedRecord,
    ) -> bool {
        const OTHER: &str = "Other (type a number)";
        const BACK: &str = "Back";
        let labels: Vec<String> = (0..10)
            .map(|a| if a == record.default_account { format!("{} (current)", a) } else { a.to_string() })
            .collect();
        let mut items: Vec<&str> = labels.iter().map(|s| s.as_str()).collect();
        items.push(OTHER);
        items.push(BACK);
        self.modals.add_list(items).expect("couldn't build list");
        let choice = match self.modals.get_radiobutton("Account for this wallet?\n(all its coins use it)") {
            Ok(c) => c,
            Err(_) => return false,
        };
        let n: u32 = match choice.as_str() {
            BACK => return false,
            OTHER => {
                let typed =
                    match self.modals.alert_builder("Account number (0-99):").field(None, None).build() {
                        Ok(t) => t.content()[0].content.trim().to_string(),
                        Err(_) => return false,
                    };
                match typed.parse::<u32>() {
                    Ok(n) if n <= 99 => n,
                    _ => {
                        self.modals.show_notification("Not a number from 0 to 99.", None).ok();
                        return false;
                    }
                }
            }
            c => match c.split(' ').next().and_then(|d| d.parse().ok()) {
                Some(n) => n,
                None => return false,
            },
        };
        if n == record.default_account {
            return false;
        }
        let old = record.default_account;
        record.default_account = n;
        let ret = self.storage.borrow_mut().update(
            &storage::ContentKind::CryptoSeed,
            entry.key_guid.as_str(),
            record,
        );
        if let Err(e) = ret {
            record.default_account = old;
            self.report_err("Failed to save the account", Some(e));
            return false;
        }
        let li = make_crypto_item_from_record(&storage::hex(record.hash()), record);
        self.item_lists.lock().unwrap().insert_unique(self.mode_cache, li);
        // Cache the new account's addresses and xpub now.
        self.unlock_bip39_seed(record, &entry.description);
        true
    }

    #[cfg(feature = "crypto-wallet")]
    pub(crate) fn menu_sign_message_stage2(&mut self, entry: SelectedEntry) {
        use crate::crypto::{
            Chain, EncryptedSeed, ExtendedKey, KeyDerivationType, SeedEncryption, SuiEd25519Signer,
        };

        log::debug!("***CRYPTO*** Sign Message Stage 2 - processing entry: {}", entry.description);

        // Verify this is a crypto entry
        if entry.mode != VaultMode::Crypto {
            log::debug!("***CRYPTO*** Invalid entry mode: {:?}", entry.mode);
            self.report_err("Invalid entry type", None::<std::io::Error>);
            return;
        }

        // Get the crypto seed record
        log::debug!("***CRYPTO*** Loading seed record...");
        let guid = entry.key_guid.as_str();
        let storage = self.storage.borrow_mut();
        let record: storage::CryptoSeedRecord =
            match storage.get_record(&storage::ContentKind::CryptoSeed, guid) {
                Ok(record) => {
                    log::debug!("***CRYPTO*** Record loaded successfully");
                    record
                }
                Err(error) => {
                    log::debug!("***CRYPTO*** Failed to load record: {:?}", error);
                    self.report_err("Failed to load wallet", Some(error));
                    return;
                }
            };
        drop(storage);

        // Prompt for message to sign
        log::debug!("***CRYPTO*** Prompting for message to sign...");
        let message_prompt = self
            .modals
            .alert_builder("Enter message to sign:")
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");

        let message_content = message_prompt.content();
        if message_content.len() == 0 || message_content[0].content.is_empty() {
            log::debug!("***CRYPTO*** User cancelled (empty message)");
            return;
        }
        let message_to_sign = message_content[0].content.as_str();
        log::debug!("***CRYPTO*** Message to sign: {} chars", message_to_sign.len());

        // Which chain's key signs it. Each chain has its own message format
        // (Sui PersonalMessage intent, Ethereum EIP-191 personal_sign), and the
        // signature only verifies against that chain's address.
        let chain = match self.choose_signing_chain() {
            Some(c) => c,
            None => return,
        };
        if chain == "Ethereum" {
            self.sign_message_eth(&record, &entry, message_to_sign);
            return;
        }
        if chain == "Bitcoin" {
            self.sign_message_btc(&record, &entry, message_to_sign);
            return;
        }

        // Prompt for password to decrypt the seed
        log::debug!("***CRYPTO*** Prompting for password...");
        // Masked entry; held in Zeroizing so it is wiped on drop. Empty = cancel.
        let password = match self
            .prompt_seed_password(&format!("Enter password to unlock wallet:\n{}", entry.description))
        {
            Some(pw) => pw,
            None => return,
        };
        log::debug!("***CRYPTO*** Password received");

        // Decrypt the mnemonic
        log::debug!("***CRYPTO*** Parsing encrypted seed...");
        let encrypted_seed = match EncryptedSeed::from_bytes(&record.mnemonic_encrypted) {
            Ok(seed) => {
                log::debug!("***CRYPTO*** Encrypted seed parsed successfully");
                seed
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Failed to parse encrypted seed: {:?}", e);
                self.report_err("Invalid encrypted seed format", Some(e));
                return;
            }
        };

        log::debug!("***CRYPTO*** Decrypting seed...");
        let decrypted_bytes = match SeedEncryption::decrypt(&encrypted_seed, &password) {
            Ok(bytes) => {
                log::debug!("***CRYPTO*** Seed decrypted successfully");
                bytes
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Failed to decrypt seed: {:?}", e);
                self.report_unlock_err(e);
                return;
            }
        };

        log::debug!("***CRYPTO*** Converting to UTF-8 string...");
        let mnemonic_str = match utf8_to_zeroizing(decrypted_bytes.as_slice()) {
            Ok(s) => {
                log::debug!("***CRYPTO*** UTF-8 conversion successful");
                s
            }
            Err(e) => {
                log::debug!("***CRYPTO*** UTF-8 conversion failed: {:?}", e);
                self.report_err("Invalid mnemonic format", Some(e));
                return;
            }
        };

        log::debug!("***CRYPTO*** Parsing mnemonic...");
        let secret = match crate::crypto::secret::WalletSecret::decode(mnemonic_str.as_str()) {
            Ok(s) => s,
            Err(e) => {
                self.report_err(e, None::<std::io::Error>);
                return;
            }
        };

        // Derive Sui key
        log::debug!("***CRYPTO*** Deriving master key from seed...");
        let seed = secret.seed();
        let master_key = match ExtendedKey::from_seed(&seed[..], KeyDerivationType::Ed25519) {
            Ok(key) => {
                log::debug!("***CRYPTO*** Master key derived successfully");
                key
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Master key derivation failed: {:?}", e);
                self.report_err("Key derivation failed", Some(e));
                return;
            }
        };

        let sui_path = Chain::Sui.standard_path(record.default_account, 0, 0);
        log::debug!("***CRYPTO*** Deriving Sui key at path: {}", sui_path);

        let sui_key = match master_key.derive_path(&sui_path) {
            Ok(key) => {
                log::debug!("***CRYPTO*** Sui key derived successfully");
                key
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Sui key derivation failed: {:?}", e);
                self.report_err("Failed to derive Sui key", Some(e));
                return;
            }
        };

        // Create Sui signer
        log::debug!("***CRYPTO*** Creating Sui signer...");
        let signer = match SuiEd25519Signer::new(&sui_key) {
            Ok(s) => {
                log::debug!("***CRYPTO*** Sui signer created successfully");
                s
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Sui signer creation failed: {:?}", e);
                self.report_err("Failed to create Sui signer", Some(e));
                return;
            }
        };

        // Sign the message as a Sui personal message (intent-wrapped digest), so
        // the signature verifies as a Sui personal-message signature rather than a
        // raw Ed25519 signature over the UTF-8 bytes.
        log::debug!("***CRYPTO*** Signing personal message...");
        let signature_bytes = match signer.sign_personal_message(message_to_sign.as_bytes()) {
            Ok(sig) => sig,
            Err(e) => {
                self.report_err("Failed to sign message", Some(e));
                return;
            }
        };

        // Serialize the signature in Sui's canonical form (flag || sig || pubkey),
        // so it can be verified by standard Sui tooling. (bcs::to_bytes of the
        // signature produces a different, non-interoperable encoding.)
        let signature_hex = hex::encode(signature_bytes.to_bytes());

        // Display signature
        let result_message = format!(
            "Message Signed!\n\nMessage:\n{}\n\nSignature (hex):\n{}\n\nSigner Address:\n{}",
            message_to_sign,
            signature_hex,
            signer.address_string()
        );

        log::debug!("***CRYPTO*** Showing signature result");
        // Render the signature as a scannable QR alongside the text.
        self.text_then_qr(&result_message, "Signature as a QR code", &signature_hex);
        log::debug!("***CRYPTO*** Sign Message completed!");
    }

    #[cfg(feature = "crypto-wallet-net")]
    pub(crate) fn menu_view_gas_objects_stage2(&mut self, entry: SelectedEntry) {
        use crate::crypto::{
            Chain, EncryptedSeed, ExtendedKey, KeyDerivationType, SeedEncryption, SuiEd25519Signer,
            SuiRpcClient,
        };

        log::debug!("***CRYPTO*** View Gas Objects Stage 2 - processing entry: {}", entry.description);

        // Verify this is a crypto entry
        if entry.mode != VaultMode::Crypto {
            log::debug!("***CRYPTO*** Invalid entry mode: {:?}", entry.mode);
            self.report_err("Invalid entry type", None::<std::io::Error>);
            return;
        }

        // Get the crypto seed record
        log::debug!("***CRYPTO*** Loading seed record...");
        let guid = entry.key_guid.as_str();
        let storage = self.storage.borrow_mut();
        let record: storage::CryptoSeedRecord =
            match storage.get_record(&storage::ContentKind::CryptoSeed, guid) {
                Ok(record) => {
                    log::debug!("***CRYPTO*** Record loaded successfully");
                    record
                }
                Err(error) => {
                    log::debug!("***CRYPTO*** Failed to load record: {:?}", error);
                    self.report_err("Failed to load wallet", Some(error));
                    return;
                }
            };
        drop(storage);

        // Prompt for password to decrypt the seed
        log::debug!("***CRYPTO*** Prompting for password...");
        // Masked entry; held in Zeroizing so it is wiped on drop. Empty = cancel.
        let password = match self
            .prompt_seed_password(&format!("Enter password to unlock wallet:\n{}", entry.description))
        {
            Some(pw) => pw,
            None => return,
        };
        log::debug!("***CRYPTO*** Password received");

        // Decrypt the mnemonic
        log::debug!("***CRYPTO*** Parsing encrypted seed...");
        let encrypted_seed = match EncryptedSeed::from_bytes(&record.mnemonic_encrypted) {
            Ok(seed) => {
                log::debug!("***CRYPTO*** Encrypted seed parsed successfully");
                seed
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Failed to parse encrypted seed: {:?}", e);
                self.report_err("Invalid encrypted seed format", Some(e));
                return;
            }
        };

        log::debug!("***CRYPTO*** Decrypting seed...");
        let decrypted_bytes = match SeedEncryption::decrypt(&encrypted_seed, &password) {
            Ok(bytes) => {
                log::debug!("***CRYPTO*** Seed decrypted successfully");
                bytes
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Failed to decrypt seed: {:?}", e);
                self.report_unlock_err(e);
                return;
            }
        };

        log::debug!("***CRYPTO*** Converting to UTF-8 string...");
        let mnemonic_str = match utf8_to_zeroizing(decrypted_bytes.as_slice()) {
            Ok(s) => {
                log::debug!("***CRYPTO*** UTF-8 conversion successful");
                s
            }
            Err(e) => {
                log::debug!("***CRYPTO*** UTF-8 conversion failed: {:?}", e);
                self.report_err("Invalid mnemonic format", Some(e));
                return;
            }
        };

        log::debug!("***CRYPTO*** Parsing mnemonic...");
        let secret = match crate::crypto::secret::WalletSecret::decode(mnemonic_str.as_str()) {
            Ok(s) => s,
            Err(e) => {
                self.report_err(e, None::<std::io::Error>);
                return;
            }
        };

        // Derive Sui key
        log::debug!("***CRYPTO*** Deriving master key from seed...");
        let seed = secret.seed();
        let master_key = match ExtendedKey::from_seed(&seed[..], KeyDerivationType::Ed25519) {
            Ok(key) => {
                log::debug!("***CRYPTO*** Master key derived successfully");
                key
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Master key derivation failed: {:?}", e);
                self.report_err("Key derivation failed", Some(e));
                return;
            }
        };

        let sui_path = Chain::Sui.standard_path(record.default_account, 0, 0);
        log::debug!("***CRYPTO*** Deriving Sui key at path: {}", sui_path);

        let sui_key = match master_key.derive_path(&sui_path) {
            Ok(key) => {
                log::debug!("***CRYPTO*** Sui key derived successfully");
                key
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Sui key derivation failed: {:?}", e);
                self.report_err("Failed to derive Sui key", Some(e));
                return;
            }
        };

        // Create Sui signer to get address
        log::debug!("***CRYPTO*** Creating Sui signer...");
        let signer = match SuiEd25519Signer::new(&sui_key) {
            Ok(s) => {
                log::debug!("***CRYPTO*** Sui signer created successfully");
                s
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Sui signer creation failed: {:?}", e);
                self.report_err("Failed to create Sui signer", Some(e));
                return;
            }
        };

        let address_str = signer.address_string();
        log::debug!("***CRYPTO*** Address: {}", address_str);

        // Get configured network
        let network = self.get_sui_network();
        log::debug!("***CRYPTO*** Using network: {} ({})", network.name(), network.endpoint());

        // Show fetching notification
        let fetch_msg = format!("Fetching gas objects from Sui {}...", network.name());
        self.modals.dynamic_notification(Some(&fetch_msg), None).ok();

        // Create RPC client with configured network
        let rpc_endpoint = network.endpoint().to_string();
        log::debug!("***CRYPTO*** Creating RPC client for endpoint: {}", rpc_endpoint);
        let rpc_client = SuiRpcClient::new(rpc_endpoint);

        // Fetch gas objects
        log::debug!("***CRYPTO*** Fetching gas objects for address: {}", address_str);
        let gas_response = match rpc_client.get_gas_objects(&address_str, Some(50)) {
            Ok(response) => {
                log::debug!("***CRYPTO*** Gas objects fetched successfully, count: {}", response.data.len());
                response
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Gas fetch failed: {:?}", e);
                self.modals.dynamic_notification_close().ok();
                self.report_err("Failed to fetch gas objects from network", Some(e));
                return;
            }
        };

        // Close the fetching notification
        self.modals.dynamic_notification_close().ok();

        // Format gas objects for display
        let formatted_output = match SuiRpcClient::format_gas_objects(&gas_response.data) {
            Ok(output) => output,
            Err(e) => {
                log::debug!("***CRYPTO*** Failed to format gas objects: {:?}", e);
                self.report_err("Failed to format gas objects", Some(e));
                return;
            }
        };

        // Prepend address and network info
        let full_message =
            format!("Sui Address:\n{}\n\nNetwork: {}\n\n{}", address_str, network.name(), formatted_output);

        log::debug!("***CRYPTO*** Displaying gas objects");
        match self.modals.show_notification(&full_message, None) {
            Ok(_) => log::debug!("***CRYPTO*** Gas objects displayed successfully"),
            Err(e) => {
                log::debug!("***CRYPTO*** Display failed: {:?}", e);
                // If it fails, show a shorter version
                self.modals.show_notification("Failed to display gas objects (too much data)", None).ok();
            }
        }
        log::debug!("***CRYPTO*** View Gas Objects completed!");
    }

    #[cfg(feature = "crypto-wallet-net")]
    pub(crate) fn menu_transfer_sui_stage2(&mut self, entry: SelectedEntry) {
        use crate::crypto::{
            Chain, EncryptedSeed, ExtendedKey, KeyDerivationType, SeedEncryption, SuiEd25519Signer,
            SuiRpcClient, build_transfer_transaction, sign_transaction,
        };

        log::debug!("***CRYPTO*** Transfer SUI Stage 2 - processing entry: {}", entry.description);

        // Verify this is a crypto entry
        if entry.mode != VaultMode::Crypto {
            self.report_err("Invalid entry type", None::<std::io::Error>);
            return;
        }

        // Get the crypto seed record
        log::debug!("***CRYPTO*** Loading seed record...");
        let guid = entry.key_guid.as_str();
        let storage = self.storage.borrow_mut();
        let record: storage::CryptoSeedRecord =
            match storage.get_record(&storage::ContentKind::CryptoSeed, guid) {
                Ok(record) => {
                    log::debug!("***CRYPTO*** Record loaded successfully");
                    record
                }
                Err(error) => {
                    log::debug!("***CRYPTO*** Failed to load record: {:?}", error);
                    self.report_err("Failed to load wallet", Some(error));
                    return;
                }
            };
        drop(storage);

        // Prompt for recipient address
        log::debug!("***CRYPTO*** Prompting for recipient address...");
        let addr_prompt = self
            .modals
            .alert_builder("Enter recipient address:\n(0x + all 64 hex digits)")
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");

        let addr_content = addr_prompt.content();
        if addr_content.len() == 0 || addr_content[0].content.is_empty() {
            log::debug!("***CRYPTO*** User cancelled (empty address)");
            return;
        }
        let recipient_str = addr_content[0].content.as_str();
        log::debug!("***CRYPTO*** Recipient: {}", recipient_str);

        // Parse recipient address
        let recipient = match crate::crypto::sui::parse_address(recipient_str) {
            Ok(addr) => addr,
            Err(_) => {
                let hex_len = recipient_str.trim().trim_start_matches("0x").len();
                self.report_err(
                    &format!(
                        "Invalid recipient address.\n\nA Sui address is 0x followed by exactly 64 hex digits; you entered {}.\n\nShort forms are refused because a missing digit would still be a valid address that nobody owns.",
                        hex_len
                    ),
                    None::<std::io::Error>,
                );
                return;
            }
        };
        // From here on, show only the canonical parsed address (what is actually
        // signed), never the raw text the user typed.
        let recipient_display = recipient.to_string();

        // Prompt for amount in SUI
        log::debug!("***CRYPTO*** Prompting for amount...");
        let amount_prompt = self
            .modals
            .alert_builder("Enter amount in SUI:\n(e.g., 1.5)")
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");

        let amount_content = amount_prompt.content();
        if amount_content.len() == 0 || amount_content[0].content.is_empty() {
            log::debug!("***CRYPTO*** User cancelled (empty amount)");
            return;
        }
        let amount_str = amount_content[0].content.as_str();

        // Parse amount to MIST using exact integer fixed-point (no float rounding).
        let amount_mist = match parse_sui_to_mist(amount_str) {
            Ok(m) => m,
            Err(e) => {
                self.report_err(e, None::<std::io::Error>);
                return;
            }
        };

        if amount_mist == 0 {
            self.report_err("Amount must be greater than 0", None::<std::io::Error>);
            return;
        }

        // Display string preserves the user's exact input; MIST is the source of truth.
        let amount_sui = amount_str;
        log::debug!("***CRYPTO*** Amount: {} MIST", amount_mist);

        // Prompt for password to decrypt the seed
        log::debug!("***CRYPTO*** Prompting for password...");
        // Masked entry; held in Zeroizing so it is wiped on drop. Empty = cancel.
        let password = match self
            .prompt_seed_password(&format!("Enter password to unlock wallet:\n{}", entry.description))
        {
            Some(pw) => pw,
            None => return,
        };
        log::debug!("***CRYPTO*** Password received");

        // Decrypt and derive key (same as other functions)
        let encrypted_seed = match EncryptedSeed::from_bytes(&record.mnemonic_encrypted) {
            Ok(seed) => seed,
            Err(e) => {
                self.report_err("Invalid encrypted seed format", Some(e));
                return;
            }
        };

        let decrypted_bytes = match SeedEncryption::decrypt(&encrypted_seed, &password) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.report_unlock_err(e);
                return;
            }
        };

        let mnemonic_str = match utf8_to_zeroizing(decrypted_bytes.as_slice()) {
            Ok(s) => s,
            Err(e) => {
                self.report_err("Invalid mnemonic format", Some(e));
                return;
            }
        };

        let secret = match crate::crypto::secret::WalletSecret::decode(mnemonic_str.as_str()) {
            Ok(s) => s,
            Err(e) => {
                self.report_err(e, None::<std::io::Error>);
                return;
            }
        };

        // Derive Sui key
        let seed = secret.seed();
        let master_key = match ExtendedKey::from_seed(&seed[..], KeyDerivationType::Ed25519) {
            Ok(key) => key,
            Err(e) => {
                self.report_err("Key derivation failed", Some(e));
                return;
            }
        };

        let sui_path = Chain::Sui.standard_path(record.default_account, 0, 0);
        let sui_key = match master_key.derive_path(&sui_path) {
            Ok(key) => key,
            Err(e) => {
                self.report_err("Failed to derive Sui key", Some(e));
                return;
            }
        };

        // Create Sui signer
        let signer = match SuiEd25519Signer::new(&sui_key) {
            Ok(s) => s,
            Err(e) => {
                self.report_err("Failed to create Sui signer", Some(e));
                return;
            }
        };

        let sender_addr = signer.sui_address();
        log::debug!("***CRYPTO*** Sender address: {}", signer.address_string());

        // Get configured network and fetch gas objects
        let network = self.get_sui_network();
        let fetch_msg = format!("Fetching gas objects from {}...", network.name());
        self.modals.dynamic_notification(Some(&fetch_msg), None).ok();

        let rpc_endpoint = network.endpoint().to_string();
        let rpc_client = SuiRpcClient::new(rpc_endpoint);

        let gas_response = match rpc_client.get_gas_objects(&signer.address_string(), Some(50)) {
            Ok(response) => response,
            Err(e) => {
                self.modals.dynamic_notification_close().ok();
                self.report_err("Failed to fetch gas objects", Some(e));
                return;
            }
        };

        self.modals.dynamic_notification_close().ok();

        if gas_response.data.is_empty() {
            self.report_err("No gas objects found. Wallet has no SUI tokens.", None::<std::io::Error>);
            return;
        }

        // Find a gas object with sufficient balance
        // Need amount + the fixed 0.01 SUI gas budget in a single coin. A huge
        // amount must not wrap around (u64 overflow) into a tiny requirement.
        let required = match amount_mist.checked_add(10_000_000) {
            Some(r) => r,
            None => {
                self.report_err("Amount too large", None::<std::io::Error>);
                return;
            }
        };
        let gas_object = match gas_response.data.iter().find(|obj| obj.balance_u64().unwrap_or(0) > required)
        {
            Some(obj) => obj,
            None => {
                self.report_err("Insufficient balance in any gas object", None::<std::io::Error>);
                return;
            }
        };

        log::info!(
            "***CRYPTO*** Using gas object: {} (balance: {} MIST)",
            gas_object.short_object_id(),
            gas_object.balance
        );

        // Get gas price from network
        let gas_price = match rpc_client.get_reference_gas_price() {
            Ok(price) => price,
            Err(_) => 1000u64, // Default to 1000 if RPC call fails
        };

        let gas_budget = 10_000_000u64; // 0.01 SUI for gas budget

        // Build transaction
        log::debug!("***CRYPTO*** Building transfer transaction...");
        let transaction = match build_transfer_transaction(
            *sender_addr,
            recipient,
            amount_mist,
            gas_object,
            gas_budget,
            gas_price,
        ) {
            Ok(tx) => tx,
            Err(e) => {
                self.report_err("Failed to build transaction", Some(e));
                return;
            }
        };

        // Display transaction details for review
        let review_msg = format!(
            "REVIEW TRANSACTION\n\
            ═══════════════════\n\
            \n\
            From: {}\n\
            To:   {}\n\
            Amount: {} SUI\n\
            ({} MIST)\n\
            \n\
            Gas Budget: {} MIST\n\
            Gas Price: {} MIST\n\
            Network: {}\n\
            \n\
            ⚠ WARNING: Review carefully!\n\
            Transactions are irreversible.\n\
            \n\
            ",
            signer.address_string(),
            group_hex_address(&recipient_display),
            amount_sui,
            amount_mist,
            gas_budget,
            gas_price,
            network.name(),
        );

        self.show_paged("Review", &review_msg);
        let confirm_prompt = self
            .modals
            .alert_builder("Reviewed every page?\nType 'yes' to sign:")
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");

        let confirm_content = confirm_prompt.content();
        if confirm_content.len() == 0
            || confirm_content[0].content.is_empty()
            || confirm_content[0].content.as_str().to_lowercase() != "yes"
        {
            log::debug!("***CRYPTO*** User cancelled transaction");
            self.modals.show_notification("Transaction cancelled", None).ok();
            return;
        }

        // Sign transaction
        log::debug!("***CRYPTO*** Signing transaction...");
        self.modals.dynamic_notification(Some("Signing transaction..."), None).ok();

        let (tx_base64, sig_base64) = match sign_transaction(&transaction, &signer) {
            Ok(result) => result,
            Err(e) => {
                self.modals.dynamic_notification_close().ok();
                self.report_err("Failed to sign transaction", Some(e));
                return;
            }
        };

        log::debug!("***CRYPTO*** Transaction signed; broadcasting...");

        // Broadcast the signed transaction on-device. The wallet already uses the
        // network for gas/coin queries, so we submit directly rather than asking
        // the user to copy out (untruncatable) base64 — the previous flow truncated
        // the signed tx to 60 chars, which made manual submission impossible.
        self.modals.dynamic_notification(Some("Broadcasting transaction..."), None).ok();
        let exec = rpc_client.execute_transaction(&tx_base64, vec![sig_base64.clone()], "");
        self.modals.dynamic_notification_close().ok();

        match exec {
            Ok(result) => {
                let status = result["effects"]["status"]["status"].as_str().unwrap_or("unknown");
                let digest = result["digest"].as_str().unwrap_or("");
                if status == "success" {
                    let explorer =
                        format!("https://suiscan.xyz/{}/tx/{}", network.name().to_lowercase(), digest);
                    let msg = format!(
                        "✓ Transaction Submitted\n\
                        ══════════════════\n\n\
                        Sent {} SUI\nTo:\n{}\n\n\
                        Digest:\n{}\n\n\
                        Scan the QR to view on explorer.",
                        amount_sui, recipient_display, digest,
                    );
                    // QR of the explorer URL: scan with a phone to view the tx.
                    self.text_then_qr(&msg, "Explorer link as a QR code", &explorer);
                } else {
                    self.modals
                        .show_notification(
                            &format!(
                                "Transaction was submitted but failed on-chain (status: {}).\n\nDigest:\n{}",
                                status, digest
                            ),
                            None,
                        )
                        .ok();
                }
            }
            Err(e) => {
                // Network/broadcast failure: the tx was signed but not submitted.
                self.report_err(
                    "Broadcast failed (network error). The transaction was signed but NOT submitted; no funds moved. Please retry.",
                    Some(e),
                );
            }
        }

        log::debug!("***CRYPTO*** Transfer SUI completed!");
    }

    /// Ask which chain to sign a message with. Returns None on cancel.
    #[cfg(feature = "crypto-wallet")]
    fn choose_signing_chain(&self) -> Option<String> {
        self.modals.add_list(vec!["Sui", "Ethereum", "Bitcoin"]).expect("couldn't build chain list");
        self.modals.get_radiobutton("Sign with which chain's key?").ok()
    }

    /// Prompt for the wallet password and return the decrypted BIP39 seed (64
    /// bytes, empty passphrase), wiped on drop. Reports errors itself; None
    /// means the user cancelled or unlocking failed.
    #[cfg(feature = "crypto-wallet")]
    fn unlock_bip39_seed(
        &self,
        record: &storage::CryptoSeedRecord,
        description: &str,
    ) -> Option<zeroize::Zeroizing<[u8; 64]>> {
        let password =
            self.prompt_seed_password(&format!("Enter password to unlock wallet:\n{}", description))?;
        match self.decrypt_seed(record, &password) {
            Ok(seed) => Some(seed),
            Err(SeedUnlockError::WrongPassword) => {
                self.report_err("Failed to decrypt seed (wrong password?)", None::<std::io::Error>);
                None
            }
            Err(SeedUnlockError::Other(e)) => {
                self.report_err(&e, None::<std::io::Error>);
                None
            }
        }
    }

    /// Decrypt a wallet's seed with `password` (no prompts or error screens).
    #[cfg(feature = "crypto-wallet")]
    fn decrypt_seed(
        &self,
        record: &storage::CryptoSeedRecord,
        password: &str,
    ) -> Result<zeroize::Zeroizing<[u8; 64]>, SeedUnlockError> {
        use crate::crypto::{EncryptedSeed, SeedEncryption};

        let encrypted_seed = EncryptedSeed::from_bytes(&record.mnemonic_encrypted)
            .map_err(|_| SeedUnlockError::Other("Invalid encrypted seed format".into()))?;
        self.modals.dynamic_notification(Some("Unlocking wallet..."), None).ok();
        let decrypted = SeedEncryption::decrypt(&encrypted_seed, password);
        self.modals.dynamic_notification_close().ok();
        let decrypted = decrypted.map_err(|e| match e {
            // Not a wrong password: must not use up a try.
            crate::crypto::CryptoError::OutOfMemory => SeedUnlockError::Other(e.to_string()),
            _ => SeedUnlockError::WrongPassword,
        })?;
        let mnemonic_str = utf8_to_zeroizing(decrypted.as_slice())
            .map_err(|_| SeedUnlockError::Other("Invalid mnemonic encoding".into()))?;
        let secret = crate::crypto::secret::WalletSecret::decode(mnemonic_str.as_str())
            .map_err(|e| SeedUnlockError::Other(e.into()))?;
        let seed = secret.seed();
        self.cache_wallet_addresses(record, &seed[..]);
        Ok(seed)
    }

    /// Pref key for a wallet's cached public address. `chain` is "eth",
    /// "sui" or "btc-<network>".
    #[cfg(feature = "crypto-wallet")]
    fn addr_pref_key(record: &storage::CryptoSeedRecord, chain: &str) -> String {
        format!(
            "{}{}.{}.{}",
            ADDR_PREF_PREFIX,
            hex::encode(record.fingerprint),
            record.default_account,
            chain
        )
    }

    #[cfg(feature = "crypto-wallet")]
    fn btc_addr_chain(&self) -> String { format!("btc-{}", self.get_btc_network().name()) }

    /// Remember the wallet's public addresses (owner decision D6) so reviews
    /// can say "you" and `get_accounts` can answer before the password.
    /// Public data, stored in the PDDB (encrypted at rest), outside the
    /// wallet password.
    #[cfg(feature = "crypto-wallet")]
    fn cache_wallet_addresses(&self, record: &storage::CryptoSeedRecord, seed: &[u8]) {
        use crate::crypto::btc::{BtcNetwork, BtcSigner};
        use crate::crypto::eth::EthSigner;
        use crate::crypto::{Chain, ExtendedKey, KeyDerivationType, SuiEd25519Signer};
        let acct = record.default_account;
        let derive = |kind: KeyDerivationType, path: &str| {
            ExtendedKey::from_seed(seed, kind).and_then(|m| m.derive_path(path))
        };
        let btc_net = self.get_btc_network();
        // (chain, address, public key hex)
        let mut entries = Vec::new();
        if let Ok(s) = derive(KeyDerivationType::Secp256k1, &Chain::Ethereum.standard_path(acct, 0, 0))
            .and_then(|k| EthSigner::new(&k))
        {
            entries.push(("eth".to_string(), s.address_checksum(), hex::encode(s.public_key_compressed())));
        }
        if let Ok(s) = derive(KeyDerivationType::Ed25519, &Chain::Sui.standard_path(acct, 0, 0))
            .and_then(|k| SuiEd25519Signer::new(&k))
        {
            entries.push((
                "sui".to_string(),
                s.address_string(),
                hex::encode(s.ed25519_public_key().inner()),
            ));
        }
        // Sui ML-DSA-65 (post-quantum) account, m/94'/784'/a'/0'/0'.
        if let Ok(s) = crate::crypto::sui::mldsa::SuiMlDsa65Signer::derive(seed, acct, 0) {
            entries.push(("sui-mldsa65".to_string(), s.address_string(), hex::encode(&s.public_key()[..])));
        }
        // The selected network, and once each of the others: Sui reviews
        // recognise a Bitcoin address of ours on any network.
        for net in BtcNetwork::all_names().into_iter().filter_map(BtcNetwork::from_name) {
            let chain = format!("btc-{}", net.name());
            if net != btc_net && self.get_pref(&Self::addr_pref_key(record, &chain)).is_some() {
                continue;
            }
            if let Ok(s) =
                derive(KeyDerivationType::Secp256k1, &net.bip84_path(acct, 0)).and_then(|k| BtcSigner::new(&k))
            {
                if let Ok(a) = s.address_for(net) {
                    entries.push((chain, a, hex::encode(s.public_key())));
                }
            }
        }
        for (chain, addr, pubkey) in entries {
            for (key, value) in
                [(Self::addr_pref_key(record, &chain), addr), (Self::pub_pref_key(record, &chain), pubkey)]
            {
                if self.get_pref(&key).as_deref() != Some(value.as_str()) {
                    self.set_pref(&key, &value).ok();
                }
            }
        }
        self.cache_btc_xpub(record, seed, acct);
    }

    /// Pref key for a wallet's cached account xpub on Bitcoin chain key `chain`.
    #[cfg(feature = "crypto-wallet")]
    fn xpub_pref_key(record: &storage::CryptoSeedRecord, account: u32, chain: &str) -> String {
        format!("{}{}.{}.{}", XPUB_PREF_PREFIX, hex::encode(record.fingerprint), account, chain)
    }

    /// Pref key for the receive index Receive shows (per wallet, account, network).
    #[cfg(feature = "crypto-wallet")]
    fn btc_index_pref_key(record: &storage::CryptoSeedRecord, chain: &str) -> String {
        format!(
            "{}{}.{}.{}",
            BTC_INDEX_PREF_PREFIX,
            hex::encode(record.fingerprint),
            record.default_account,
            chain
        )
    }

    /// Pref key for the receive index the user reached with Receive's own
    /// "Next address" (the base a computer's sync is measured from). Shares
    /// the receive-index prefix, so deleting the wallet purges it too.
    #[cfg(feature = "crypto-wallet")]
    fn btc_own_index_pref_key(record: &storage::CryptoSeedRecord, chain: &str) -> String {
        format!("{}.own", Self::btc_index_pref_key(record, chain))
    }

    /// The cached account xpub for the current Bitcoin network.
    #[cfg(feature = "crypto-wallet")]
    fn btc_account_xpub(
        &self,
        record: &storage::CryptoSeedRecord,
        account: u32,
    ) -> Option<crate::crypto::btc::xpub::Xpub> {
        let v = self.get_pref(&Self::xpub_pref_key(record, account, &self.btc_addr_chain()))?;
        crate::crypto::btc::xpub::Xpub::decode(&v).ok().map(|(_, x)| x)
    }

    /// Derive the account xpub (m/84'/c'/a') from the seed and cache it.
    #[cfg(feature = "crypto-wallet")]
    fn cache_btc_xpub(
        &self,
        record: &storage::CryptoSeedRecord,
        seed: &[u8],
        account: u32,
    ) -> Option<crate::crypto::btc::xpub::Xpub> {
        use crate::crypto::btc::xpub::{Xpub, account_path};
        use crate::crypto::{ExtendedKey, KeyDerivationType};
        let net = self.get_btc_network();
        let k = ExtendedKey::from_seed(seed, KeyDerivationType::Secp256k1)
            .and_then(|m| m.derive_path(&account_path(net, account)))
            .ok()?;
        let x = Xpub::from_private(&k).ok()?;
        let key = Self::xpub_pref_key(record, account, &self.btc_addr_chain());
        let enc = x.encode_for(net);
        if self.get_pref(&key).as_deref() != Some(enc.as_str()) {
            self.set_pref(&key, &enc).ok();
        }
        Some(x)
    }

    /// Receive (`chain` 0) or change (1) address `index` of the wallet's
    /// current account, from the cached xpub.
    #[cfg(feature = "crypto-wallet")]
    fn btc_derived_address(
        &self,
        record: &storage::CryptoSeedRecord,
        chain: u32,
        index: u32,
    ) -> Option<(String, [u8; 33])> {
        let x = self.btc_account_xpub(record, record.default_account)?;
        let pk = x.derive_address_key(chain, index).ok()?;
        let pkh = x.derive_pubkey_hash(chain, index).ok()?;
        let a = crate::crypto::btc::address::encode_segwit(self.get_btc_network(), 0, &pkh).ok()?;
        Some((a, pk))
    }

    /// Details page for a derived Bitcoin address.
    #[cfg(feature = "crypto-wallet")]
    fn btc_address_details(
        &self,
        record: &storage::CryptoSeedRecord,
        label: &str,
        chain: u32,
        index: u32,
    ) -> Option<String> {
        use crate::crypto::btc::xpub::address_path;
        use crate::crypto::display::group4;
        let (address, pk) = self.btc_derived_address(record, chain, index)?;
        Some(format!(
            "Wallet: {}\n{}, account {}, {} #{}\nPath: {}\n\nAddress:\n{}\n\nPublic key:\n{}",
            record.name,
            label,
            record.default_account,
            if chain == 0 { "address" } else { "change address" },
            index,
            address_path(self.get_btc_network(), record.default_account, chain, index),
            group4(&address),
            group4(&hex::encode(pk))
        ))
    }

    /// Pref key for the public key behind a cached address (FB-3). A separate
    /// prefix so `cached_addresses` never mistakes it for an address.
    #[cfg(feature = "crypto-wallet")]
    fn pub_pref_key(record: &storage::CryptoSeedRecord, chain: &str) -> String {
        format!("{}{}.{}.{}", PUB_PREF_PREFIX, hex::encode(record.fingerprint), record.default_account, chain)
    }

    /// Drop the cached addresses, public keys, xpubs and receive indexes of a
    /// deleted wallet, unless another wallet with the same seed remains.
    #[cfg(feature = "crypto-wallet")]
    fn purge_wallet_cache(&self, fingerprint: [u8; 4]) {
        use crate::storage::VAULT_CRYPTO_PREFS_DICT;
        let still_used = self
            .storage
            .borrow()
            .all::<storage::CryptoSeedRecord>(storage::ContentKind::CryptoSeed)
            .map(|rs| rs.iter().any(|r| r.fingerprint == fingerprint))
            .unwrap_or(true);
        if still_used {
            return;
        }
        let fp = format!("{}.", hex::encode(fingerprint));
        let pddb = self.pddb.borrow();
        let keys = pddb.list_keys(VAULT_CRYPTO_PREFS_DICT, None).unwrap_or_default();
        for k in keys {
            let prefixed = [ADDR_PREF_PREFIX, PUB_PREF_PREFIX, XPUB_PREF_PREFIX, BTC_INDEX_PREF_PREFIX]
                .iter()
                .any(|p| k.strip_prefix(p).map(|rest| rest.starts_with(&fp)).unwrap_or(false));
            if prefixed {
                pddb.delete_key(VAULT_CRYPTO_PREFS_DICT, &k, None).ok();
            }
        }
    }

    /// Every cached address for `chain` across all wallets.
    #[cfg(feature = "crypto-wallet")]
    fn cached_addresses(&self, chain: &str) -> Vec<String> {
        use crate::storage::VAULT_CRYPTO_PREFS_DICT;
        let keys = self.pddb.borrow().list_keys(VAULT_CRYPTO_PREFS_DICT, None).unwrap_or_default();
        let suffix = format!(".{}", chain);
        keys.iter()
            .filter(|k| k.starts_with(ADDR_PREF_PREFIX) && k.ends_with(&suffix))
            .filter_map(|k| self.get_pref(k))
            .collect()
    }

    /// Device clock as UNIX seconds, or None if it was never set. Never
    /// earlier than the newest pack this device accepted (clock floor).
    #[cfg(feature = "crypto-wallet")]
    fn wallet_now(&self) -> Option<u64> {
        let rtc = crate::totp::get_current_unix_time().ok().filter(|t| *t > 1_700_000_000);
        crate::crypto::clear::pack::effective_now(rtc, self.pack_clock_floor())
    }

    /// Unlock the wallet and build the Ethereum signer for the record's account.
    #[cfg(feature = "crypto-wallet")]
    fn unlock_eth_signer(
        &self,
        record: &storage::CryptoSeedRecord,
        description: &str,
    ) -> Option<crate::crypto::eth::EthSigner> {
        use crate::crypto::{Chain, ExtendedKey, KeyDerivationType};
        let seed = self.unlock_bip39_seed(record, description)?;
        let path = Chain::Ethereum.standard_path(record.default_account, 0, 0);
        let key = ExtendedKey::from_seed(&seed[..], KeyDerivationType::Secp256k1)
            .and_then(|master| master.derive_path(&path));
        match key.and_then(|k| crate::crypto::eth::EthSigner::new(&k)) {
            Ok(s) => Some(s),
            Err(e) => {
                self.report_err("Failed to derive Ethereum key", Some(e));
                None
            }
        }
    }

    /// EIP-191 personal_sign of a typed message (proof-of-keys, dapp logins).
    #[cfg(feature = "crypto-wallet")]
    fn sign_message_eth(&self, record: &storage::CryptoSeedRecord, entry: &SelectedEntry, message: &str) {
        let signer = match self.unlock_eth_signer(record, &entry.description) {
            Some(s) => s,
            None => return,
        };
        let sig = match signer.sign_personal_message(message.as_bytes()) {
            Ok(sig) => sig,
            Err(e) => {
                self.report_err("Failed to sign message", Some(e));
                return;
            }
        };
        let sig_hex = format!("0x{}", hex::encode(sig));
        let result = format!(
            "Message Signed (Ethereum personal_sign)\n\nMessage:\n{}\n\nSignature:\n{}\n\nSigner Address:\n{}",
            message,
            sig_hex,
            signer.address_checksum()
        );
        self.text_then_qr(&result, "Signature as a QR code", &sig_hex);
    }

    /// Show `text` as one or more notifications that each fit the screen.
    /// Modals don't scroll and silently cut off overflow, so every pre-signing
    /// review must go through this.
    #[cfg(feature = "crypto-wallet")]
    fn show_paged(&self, title: &str, text: &str) {
        for (i, page) in crate::crypto::display::paginate(title, text).iter().enumerate() {
            // During a bridge request, a host cancel (or expiry) stops the
            // paging; the caller's own live check then reports it.
            if i > 0 && self.bridge_active.get() && self.bridge_still_live().is_err() {
                return;
            }
            self.modals.show_notification(page, None).ok();
        }
    }

    /// `show_paged` for a wallet-bridge review: refuses a review longer
    /// than MAX_BRIDGE_PAGES pages (a host could otherwise bury the approval
    /// under hundreds of screens) and stops as soon as the host cancels.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_paged(&self, title: &str, text: &str) -> Result<(), crate::crypto::bridge::Outcome> {
        use crate::crypto::display::{MAX_BRIDGE_PAGES, paginate};
        let pages = paginate(title, text);
        if pages.len() > MAX_BRIDGE_PAGES {
            self.bridge_note(&format!(
                "Not signed: this request's review\nis {} pages long (the limit is\n{}). It was not shown.",
                pages.len(),
                MAX_BRIDGE_PAGES
            ));
            return Err(crate::crypto::bridge::Outcome::Error("review_too_long".into()));
        }
        for page in &pages {
            self.bridge_live()?;
            self.modals.show_notification(page, None).ok();
        }
        self.bridge_live()
    }

    /// Is the current bridge request still live (no note on failure)?
    #[cfg(feature = "crypto-wallet")]
    fn bridge_still_live(&self) -> Result<(), &'static str> {
        crate::wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).live(self.bridge_id.get())
    }

    /// Process the queued wallet-bridge request (if any) and record its outcome.
    #[cfg(feature = "crypto-wallet")]
    pub(crate) fn handle_bridge_request(&mut self) {
        self.publish_pack_signers();
        let (id, req) = match crate::wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).take() {
            Some(x) => x,
            None => return,
        };
        self.bridge_note.replace(None);
        self.bridge_id.set(id);
        self.bridge_active.set(true);
        let outcome = self.bridge_outcome(&req);
        self.bridge_active.set(false);
        let signed = matches!(outcome, crate::crypto::bridge::Outcome::Ok(_));
        let delivered =
            crate::wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).complete(id, outcome);
        let note = if delivered {
            self.bridge_note.take()
        } else if signed {
            Some(
                "The computer cancelled this request\n(or it expired). The result was\nNOT sent.".to_string(),
            )
        } else {
            self.bridge_note.take()
        };
        if let Some(note) = note {
            self.modals.show_notification(&note, None).ok();
        }
    }

    /// `Err(outcome)` if the host cancelled the current request or it expired.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_live(&self) -> Result<(), crate::crypto::bridge::Outcome> {
        match crate::wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).live(self.bridge_id.get()) {
            Ok(()) => Ok(()),
            Err(why) => {
                self.bridge_note(if why == "expired" {
                    "Not signed: the request expired."
                } else {
                    "Not signed: the computer cancelled\nthis request."
                });
                Err(crate::crypto::bridge::Outcome::Error(why.into()))
            }
        }
    }

    /// Unlock `record` for the current bridge request: up to
    /// BRIDGE_PASSWORD_TRIES attempts, no blocking error screens (the reason
    /// is shown after the host has the result). Checks for cancel/expiry
    /// before asking and after unlocking.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_unlock(
        &self,
        record: &storage::CryptoSeedRecord,
    ) -> Result<zeroize::Zeroizing<[u8; 64]>, crate::crypto::bridge::Outcome> {
        use crate::crypto::bridge::Outcome;
        self.bridge_live()?;
        let mut prompt = format!("Enter password to unlock wallet:\n{}", record.name);
        for attempt in 1..=BRIDGE_PASSWORD_TRIES {
            let password = match self.prompt_seed_password(&prompt) {
                Some(p) => p,
                None => return Err(Outcome::Rejected),
            };
            match self.decrypt_seed(record, &password) {
                Ok(seed) => {
                    self.bridge_live()?;
                    return Ok(seed);
                }
                Err(SeedUnlockError::WrongPassword) => {
                    let left = BRIDGE_PASSWORD_TRIES - attempt;
                    prompt = format!(
                        "Wrong password ({} {} left).\nEnter password to unlock wallet:\n{}",
                        left,
                        if left == 1 { "try" } else { "tries" },
                        record.name
                    );
                }
                Err(SeedUnlockError::Other(e)) => {
                    self.bridge_note(&format!("Not signed: {}.", e));
                    return Err(Outcome::Error("unlock_failed".into()));
                }
            }
        }
        self.bridge_note("Not signed: wrong password.");
        Err(Outcome::Error("wrong_password".into()))
    }

    /// Pick the wallet for a bridge request BEFORE its review, and return
    /// the review header naming it. With a `hint` (chain key, address) only
    /// a wallet whose remembered address matches may answer; none matching
    /// is "wrong_account" (spec FB-4). Without one the user picks.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_wallet(
        &self,
        header: &str,
        chain: &str,
        hint: Option<&str>,
    ) -> Result<(storage::CryptoSeedRecord, String), crate::crypto::bridge::Outcome> {
        use crate::crypto::bridge::Outcome;
        let records = self.bridge_wallets_for(chain)?;
        let record = match (records.len(), hint) {
            (0, _) => return Err(Outcome::Error("no_wallet".into())),
            (_, Some(a)) => match self.wallet_for_address(&records, chain, a) {
                Some(i) => records.into_iter().nth(i).unwrap(),
                // One wallet whose address isn't remembered yet: checked
                // against the key after unlocking.
                None if records.len() == 1
                    && self.get_pref(&Self::addr_pref_key(&records[0], chain)).is_none() =>
                {
                    records.into_iter().next().unwrap()
                }
                None => {
                    self.bridge_note(&format!(
                        "Not signed: no wallet on this\ndevice has the address\n{}",
                        a
                    ));
                    return Err(Outcome::Error("wrong_account".into()));
                }
            },
            (1, None) => records.into_iter().next().unwrap(),
            (_, None) => self.choose_bridge_wallet(header, chain)?,
        };
        let addr = self
            .get_pref(&Self::addr_pref_key(&record, chain))
            .unwrap_or_else(|| "(address shown after unlock)".into());
        let header = format!("{}Signing with wallet: {}\n{}\n\n", header, record.name, addr);
        Ok((record, header))
    }

    /// Unlock `record` and derive its Ethereum signer, checking the address
    /// against the host's `account` hint.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_eth_signer(
        &self,
        record: &storage::CryptoSeedRecord,
        account: Option<&str>,
    ) -> Result<crate::crypto::eth::EthSigner, crate::crypto::bridge::Outcome> {
        use crate::crypto::{Chain, ExtendedKey, KeyDerivationType};
        let seed = self.bridge_unlock(record)?;
        let path = Chain::Ethereum.standard_path(record.default_account, 0, 0);
        let signer = ExtendedKey::from_seed(&seed[..], KeyDerivationType::Secp256k1)
            .and_then(|m| m.derive_path(&path))
            .and_then(|k| crate::crypto::eth::EthSigner::new(&k))
            .map_err(|_| crate::crypto::bridge::Outcome::Error("key_derivation".into()))?;
        self.bridge_check_account(account, &signer.address_checksum())?;
        Ok(signer)
    }

    /// After unlocking: the key's address must be the one the host asked for.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_check_account(
        &self,
        hint: Option<&str>,
        address: &str,
    ) -> Result<(), crate::crypto::bridge::Outcome> {
        match hint {
            Some(a) if !a.trim().eq_ignore_ascii_case(address) => {
                self.bridge_note(&format!(
                    "Not signed: this wallet's address\n{}\nis not the one the computer\nasked for.",
                    address
                ));
                Err(crate::crypto::bridge::Outcome::Error("wrong_account".into()))
            }
            _ => Ok(()),
        }
    }

    /// After unlocking a Bitcoin wallet for a bridge request: its first
    /// receive address (BIP-84, the wallet's account) must be the one the
    /// host asked for (`bridge_wallet` lets a single wallet whose address
    /// isn't remembered yet through, to be checked here).
    #[cfg(feature = "crypto-wallet")]
    fn bridge_check_btc_seed(
        &self,
        record: &storage::CryptoSeedRecord,
        seed: &[u8],
        hint: Option<&str>,
    ) -> Result<(), crate::crypto::bridge::Outcome> {
        use crate::crypto::{ExtendedKey, KeyDerivationType};
        if hint.is_none() {
            return Ok(());
        }
        let net = self.get_btc_network();
        let addr = ExtendedKey::from_seed(seed, KeyDerivationType::Secp256k1)
            .and_then(|m| m.derive_path(&net.bip84_path(record.default_account, 0)))
            .and_then(|k| crate::crypto::btc::BtcSigner::new(&k))
            .and_then(|s| s.address_for(net))
            .map_err(|_| crate::crypto::bridge::Outcome::Error("key_derivation".into()))?;
        self.bridge_check_account(hint, &addr)
    }

    /// The same check without unlocking (requests that never ask for the
    /// password): the remembered address, else the first address of the
    /// cached account xpub; with neither the request is refused.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_check_btc_cached(
        &self,
        record: &storage::CryptoSeedRecord,
        hint: Option<&str>,
    ) -> Result<(), crate::crypto::bridge::Outcome> {
        if hint.is_none() {
            return Ok(());
        }
        let addr = self
            .get_pref(&Self::addr_pref_key(record, &self.btc_addr_chain()))
            .or_else(|| self.btc_derived_address(record, 0, 0).map(|(a, _)| a));
        match addr {
            Some(a) => self.bridge_check_account(hint, &a),
            None => {
                self.bridge_note("Not shared: this wallet's Bitcoin\naddress is not known yet, so it\ncan't be checked against the\none the computer asked for.\nOpen Receive > Bitcoin once.");
                Err(crate::crypto::bridge::Outcome::Error("wrong_account".into()))
            }
        }
    }

    /// Show `note` once the current bridge request's result is with the host.
    #[cfg(feature = "crypto-wallet")]
    pub(crate) fn bridge_note(&self, note: &str) { self.bridge_note.replace(Some(note.to_string())); }

    /// The wallet whose remembered `chain` address is `address`, if exactly one.
    #[cfg(feature = "crypto-wallet")]
    fn wallet_for_address(
        &self,
        records: &[storage::CryptoSeedRecord],
        chain: &str,
        address: &str,
    ) -> Option<usize> {
        let want = address.trim().to_ascii_lowercase();
        let hits: Vec<usize> = records
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                self.get_pref(&Self::addr_pref_key(r, chain))
                    .map(|a| a.to_ascii_lowercase() == want)
                    .unwrap_or(false)
            })
            .map(|(i, _)| i)
            .collect();
        if hits.len() == 1 { Some(hits[0]) } else { None }
    }

    /// Does this wallet list the chain among its networks? `chain` is an
    /// address-cache key ("eth", "sui", "btc-<network>"). A record without
    /// any networks (older format) is treated as supporting all of them.
    #[cfg(feature = "crypto-wallet")]
    fn wallet_has_chain(record: &storage::CryptoSeedRecord, chain: &str) -> bool {
        let want = match chain {
            "eth" => "Ethereum",
            "sui" | "sui-mldsa65" => "Sui",
            c if c == "btc" || c.starts_with("btc-") => "Bitcoin",
            _ => return true,
        };
        record.networks.iter().all(|n| n.trim().is_empty())
            || record.networks.iter().any(|n| n.trim() == want)
    }

    /// The wallets that may answer a bridge request for `chain`. Wallets
    /// exist but none has the chain -> "no_wallet_for_chain" (with a note);
    /// no wallets at all -> an empty list (callers report "no_wallet").
    #[cfg(feature = "crypto-wallet")]
    fn bridge_wallets_for(
        &self,
        chain: &str,
    ) -> Result<Vec<storage::CryptoSeedRecord>, crate::crypto::bridge::Outcome> {
        use crate::crypto::bridge::Outcome;
        let records: Vec<storage::CryptoSeedRecord> =
            match self.storage.borrow().all(storage::ContentKind::CryptoSeed) {
                Ok(r) => r,
                Err(e) => return Err(Outcome::Error(format!("storage: {:?}", e))),
            };
        if records.is_empty() {
            return Ok(records);
        }
        let matching: Vec<_> = records.into_iter().filter(|r| Self::wallet_has_chain(r, chain)).collect();
        if matching.is_empty() {
            let name = crate::crypto::bridge::Chain::parse_key(chain).map(|c| c.name()).unwrap_or(chain);
            self.bridge_note(&format!(
                "Not signed: no wallet on this
device has {} among its
networks.",
                name
            ));
            return Err(Outcome::Error("no_wallet_for_chain".into()));
        }
        Ok(matching)
    }

    /// Ask the user which wallet answers a bridge request for `chain` (one
    /// wallet with that chain: no question).
    #[cfg(feature = "crypto-wallet")]
    fn choose_bridge_wallet(
        &self,
        header: &str,
        chain: &str,
    ) -> Result<storage::CryptoSeedRecord, crate::crypto::bridge::Outcome> {
        use crate::crypto::bridge::Outcome;
        let records = self.bridge_wallets_for(chain)?;
        match records.len() {
            0 => Err(Outcome::Error("no_wallet".into())),
            1 => Ok(records.into_iter().next().unwrap()),
            _ => {
                let labels: Vec<String> =
                    records.iter().enumerate().map(|(i, r)| format!("{}. {}", i + 1, r.name)).collect();
                self.modals
                    .add_list(labels.iter().map(|s| s.as_str()).collect())
                    .expect("couldn't build wallet list");
                match self.modals.get_radiobutton(&format!("{}Which wallet?", header)) {
                    Ok(choice) => match labels.iter().position(|l| *l == choice) {
                        Some(i) => Ok(records.into_iter().nth(i).unwrap()),
                        None => Err(Outcome::Rejected),
                    },
                    Err(_) => Err(Outcome::Rejected),
                }
            }
        }
    }

    /// Run the approval UI for a bridge request and produce its outcome.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_outcome(&self, req: &crate::crypto::bridge::Request) -> crate::crypto::bridge::Outcome {
        use serde_json::json;

        use crate::crypto::bridge::{BtcFormat, Chain as BChain, Method, Outcome};
        use crate::crypto::btc::BtcSigner;
        use crate::crypto::eth::EthSigner;
        use crate::crypto::{Chain, ExtendedKey, KeyDerivationType, SuiEd25519Signer};

        let header = crate::crypto::bridge::request_header(req.origin.as_deref());

        let mut preselected: Option<storage::CryptoSeedRecord> = None;
        let mut header = header;
        match &req.method {
            Method::SignPsbt { psbt, finalize } => {
                return self.bridge_sign_psbt(psbt, *finalize, &header, req.account.as_deref());
            }
            Method::SignTransaction { chain, tx, objects, pq_alias, .. } => {
                return self.bridge_sign_transaction(
                    *chain,
                    tx,
                    objects,
                    *pq_alias,
                    &header,
                    req.account.as_deref(),
                );
            }
            Method::SignTypedData { typed } => {
                return self.bridge_sign_typed_data(typed, &header, req.account.as_deref());
            }
            Method::ShowAddress { chain, index, change } => {
                return self.bridge_show_address(
                    *chain,
                    &header,
                    req.account.as_deref().unwrap_or(""),
                    *index,
                    *change,
                );
            }
            Method::GetXpub { account } => {
                return self.bridge_get_xpub(*account, &header, req.account.as_deref());
            }
            Method::HashiDepositAddress { network } => {
                return self.bridge_hashi_deposit(network.as_deref(), &header, req.account.as_deref());
            }
            Method::GetAccounts { chain } => match self.bridge_cached_accounts(*chain, &header) {
                Ok(o) => return o,
                Err(record) => {
                    header = format!("{}Wallet: {}\n\n", header, record.name);
                    preselected = Some(record);
                }
            },
            Method::BlobPut { .. } | Method::GetInfo => return Outcome::Error("unexpected".into()),
            Method::SignMessage { chain, .. } => {
                let key = if *chain == BChain::Btc { self.btc_addr_chain() } else { chain.key().to_string() };
                match self.bridge_wallet(&header, &key, req.account.as_deref()) {
                    Ok((r, h)) => {
                        preselected = Some(r);
                        header = h;
                    }
                    Err(o) => return o,
                }
            }
            m => {
                if let Some(o) = self.bridge_pack_method(m, &header) {
                    return o;
                }
            }
        }

        // Review + approval (before unlocking anything).
        let (summary, needs_typed_yes) = match &req.method {
            Method::GetAccounts { chain } => {
                (format!("Share your {} address with the host?", chain.name()), false)
            }
            Method::SignMessage { chain, message, btc_format } => {
                crate::crypto::bridge::sign_message_review(*chain, *btc_format, message)
            }
            _ => return Outcome::Error("unexpected".into()),
        };
        if let Err(o) =
            self.bridge_paged("Wallet request", &crate::crypto::display::badges_first(&header, &summary))
        {
            return o;
        }
        let approved = if needs_typed_yes {
            match self
                .modals
                .alert_builder("This request needs extra care.\nType 'yes' to approve:")
                .field(None, Some(password_validator))
                .build()
            {
                Ok(t) => t.content()[0].content.trim().eq_ignore_ascii_case("yes"),
                Err(_) => false,
            }
        } else {
            self.yes_no_approval("Approve this request?")
        };
        if !approved {
            if needs_typed_yes {
                self.bridge_typed_rejected("yes");
            }
            return Outcome::Rejected;
        }

        let record = match preselected {
            Some(r) => r,
            None => return Outcome::Error("unexpected".into()),
        };
        let seed = match self.bridge_unlock(&record) {
            Ok(s) => s,
            Err(o) => return o,
        };
        let acct = record.default_account;
        let derive = |kind: KeyDerivationType, path: &str| {
            ExtendedKey::from_seed(&seed[..], kind).and_then(|m| m.derive_path(path))
        };
        let btc_net = self.get_btc_network();
        let result: crate::crypto::Result<serde_json::Value> = (|| match &req.method {
            Method::GetAccounts { chain: BChain::Eth } | Method::SignMessage { chain: BChain::Eth, .. } => {
                let s = EthSigner::new(&derive(
                    KeyDerivationType::Secp256k1,
                    &Chain::Ethereum.standard_path(acct, 0, 0),
                )?)?;
                let address = s.address_checksum();
                Ok(match &req.method {
                    Method::GetAccounts { .. } => crate::crypto::bridge::accounts_result(
                        BChain::Eth,
                        None,
                        &address,
                        Some(&hex::encode(s.public_key_compressed())),
                        acct,
                    ),
                    Method::SignMessage { message, .. } => {
                        json!({"address": address, "signature": format!("0x{}", hex::encode(s.sign_personal_message(message)?))})
                    }
                    _ => unreachable!(),
                })
            }
            Method::GetAccounts { chain: BChain::Btc } | Method::SignMessage { chain: BChain::Btc, .. } => {
                let s = BtcSigner::new(&derive(KeyDerivationType::Secp256k1, &btc_net.bip84_path(acct, 0))?)?;
                let address = s.address_for(btc_net)?;
                Ok(match &req.method {
                    Method::SignMessage { message, btc_format, .. } => {
                        let sig = match btc_format {
                            BtcFormat::Bip322 => s.sign_message_bip322(message)?,
                            BtcFormat::Legacy => s.sign_message_legacy(message)?,
                        };
                        json!({"address": address, "signature": sig, "network": btc_net.name()})
                    }
                    _ => crate::crypto::bridge::accounts_result(
                        BChain::Btc,
                        Some(btc_net.name()),
                        &address,
                        Some(&hex::encode(s.public_key())),
                        acct,
                    ),
                })
            }
            Method::GetAccounts { chain: BChain::Sui } | Method::SignMessage { chain: BChain::Sui, .. } => {
                let s = SuiEd25519Signer::new(&derive(
                    KeyDerivationType::Ed25519,
                    &Chain::Sui.standard_path(acct, 0, 0),
                )?)?;
                let address = s.address_string();
                Ok(match &req.method {
                    Method::SignMessage { message, .. } => {
                        json!({"address": address, "signature": s.sign_personal_message(message)?.to_base64()})
                    }
                    _ => crate::crypto::bridge::accounts_result(
                        BChain::Sui,
                        None,
                        &address,
                        Some(&hex::encode(s.ed25519_public_key().inner())),
                        acct,
                    ),
                })
            }
            Method::GetAccounts { chain: BChain::SuiMlDsa }
            | Method::SignMessage { chain: BChain::SuiMlDsa, .. } => {
                let s = crate::crypto::sui::mldsa::SuiMlDsa65Signer::derive(&seed[..], acct, 0)?;
                let address = s.address_string();
                Ok(match &req.method {
                    Method::SignMessage { message, .. } => {
                        let sig = s.sign_personal_message(message, self.mldsa_randomness())?;
                        json!({"address": address, "signature": <base64ct::Base64 as base64ct::Encoding>::encode_string(&sig), "scheme": "mldsa65"})
                    }
                    _ => crate::crypto::bridge::accounts_result(
                        BChain::SuiMlDsa,
                        None,
                        &address,
                        Some(&hex::encode(&s.public_key()[..])),
                        acct,
                    ),
                })
            }
            _ => Err(crate::crypto::CryptoError::Other("unexpected".into())),
        })();
        match result {
            Ok(v) => {
                if matches!(req.method, Method::SignMessage { .. }) {
                    let signed_by = v.get("address").and_then(|a| a.as_str()).unwrap_or("");
                    if let Err(o) = self.bridge_check_account(req.account.as_deref(), signed_by) {
                        return o;
                    }
                    self.bridge_note("Signed. The signature was sent to the host.");
                }
                Outcome::Ok(v)
            }
            Err(e) => {
                self.bridge_note(&format!("Request failed:\n{}", e));
                Outcome::Error("signing_failed".into())
            }
        }
    }

    /// Show a clear-signing review and get the confirmation the policy asks
    /// for. `Err` is the outcome to report (rejected / blind signing off).
    #[cfg(feature = "crypto-wallet")]
    fn bridge_confirm(
        &self,
        header: &str,
        review: &crate::crypto::clear::Review,
    ) -> Result<(), crate::crypto::bridge::Outcome> {
        use crate::crypto::bridge::Outcome;
        use crate::crypto::clear::policy::{
            BLIND_OFF_MESSAGE, BLIND_SIGN_PREF, BlindSign, Confirm, confirmation,
        };
        let setting = BlindSign::from_pref(self.get_pref(BLIND_SIGN_PREF).as_deref());
        let confirm = confirmation(review, setting);
        if confirm == Confirm::RefuseBlindOff {
            self.modals.show_notification(&format!("{}{}", header, BLIND_OFF_MESSAGE), None).ok();
            return Err(Outcome::Error("blind_sign_disabled".into()));
        }
        // Badges before the header: host text (origin) can't push them down.
        self.bridge_paged(
            &review.title,
            &crate::crypto::display::badges_first(header, &crate::crypto::clear::render(review)),
        )?;
        let approved = match confirm {
            Confirm::YesNo => self.yes_no_approval("Approve this request?"),
            Confirm::Typed(word) => {
                let ok = self.typed_confirmation(word);
                if !ok {
                    self.bridge_typed_rejected(word);
                }
                ok
            }
            Confirm::RefuseBlindOff => false,
        };
        if approved { Ok(()) } else { Err(Outcome::Rejected) }
    }

    /// After a wallet-bridge typed confirmation was not given (wrong word,
    /// "no", or cancelled): say plainly that nothing was signed, so the user
    /// isn't left wondering whether the mistyped answer counted.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_typed_rejected(&self, word: &str) {
        self.bridge_note(&format!("Not signed.\n(You did not type '{}'.)", word));
    }

    /// Ask the user to type `word` (after reviewing every page).
    #[cfg(feature = "crypto-wallet")]
    fn typed_confirmation(&self, word: &str) -> bool {
        match self
            .modals
            .alert_builder(&format!("Reviewed every page?\nType '{}' to approve:", word))
            .field(None, Some(password_validator))
            .build()
        {
            Ok(t) => t.content()[0].content.trim().eq_ignore_ascii_case(word),
            Err(_) => false,
        }
    }

    /// `get_accounts` from the address cache: approval, no password.
    /// `Err(wallet)` = not cached yet: unlock that wallet (already chosen,
    /// so the user isn't asked twice).
    #[cfg(feature = "crypto-wallet")]
    fn bridge_cached_accounts(
        &self,
        chain: crate::crypto::bridge::Chain,
        header: &str,
    ) -> Result<crate::crypto::bridge::Outcome, storage::CryptoSeedRecord> {
        use crate::crypto::bridge::{Chain as BChain, Outcome, accounts_result};
        let key_chain = match chain {
            BChain::Eth => "eth".to_string(),
            BChain::Sui => "sui".to_string(),
            BChain::SuiMlDsa => "sui-mldsa65".to_string(),
            BChain::Btc => self.btc_addr_chain(),
        };
        let record = match self.choose_bridge_wallet(header, &key_chain) {
            Ok(r) => r,
            Err(o) => return Ok(o),
        };
        let addr = match self.get_pref(&Self::addr_pref_key(&record, &key_chain)) {
            Some(a) => a,
            None => return Err(record),
        };
        // Caches written before FB-3 hold no public key; then the field is omitted
        // (it appears after the wallet is next unlocked).
        let expected_len = match chain {
            BChain::Sui => 32,
            BChain::SuiMlDsa => crate::crypto::sui::mldsa::PUBLIC_KEY_LEN,
            _ => 33,
        };
        let pubkey = self
            .get_pref(&Self::pub_pref_key(&record, &key_chain))
            .filter(|h| hex::decode(h).map(|b| b.len() == expected_len).unwrap_or(false));
        if let Err(o) = self.bridge_paged(
            "Share address",
            &format!(
                "{}Wallet: {}\n\nShare your {} address with the host?\n\n{}",
                header,
                record.name,
                chain.name(),
                addr
            ),
        ) {
            return Ok(o);
        }
        if !self.yes_no_approval("Share this address?") {
            return Ok(Outcome::Rejected);
        }
        let net = self.get_btc_network();
        Ok(Outcome::Ok(accounts_result(
            chain,
            Some(net.name()),
            &addr,
            pubkey.as_deref(),
            record.default_account,
        )))
    }

    /// EIP-712 through the clear-signing recognisers.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_sign_typed_data(
        &self,
        typed: &crate::crypto::eth::eip712::TypedData,
        header: &str,
        account: Option<&str>,
    ) -> crate::crypto::bridge::Outcome {
        use serde_json::json;

        use crate::crypto::bridge::Outcome;
        use crate::crypto::clear::eth_712::review_typed_data;
        use crate::crypto::clear::eth_calls::EthCtx;
        let own: Vec<[u8; 20]> = self
            .cached_addresses("eth")
            .iter()
            .filter_map(|a| crate::crypto::eth::parse_address(a).ok())
            .collect();
        let review = match review_typed_data(typed, &EthCtx { own: &own, now: self.wallet_now() }) {
            Ok(r) => r,
            Err(e) => return Outcome::Error(e.code().into()),
        };
        let (record, header) = match self.bridge_wallet(header, "eth", account) {
            Ok(x) => x,
            Err(o) => return o,
        };
        if let Err(o) = self.bridge_confirm(&header, &review) {
            return o;
        }
        let signer = match self.bridge_eth_signer(&record, account) {
            Ok(s) => s,
            Err(o) => return o,
        };
        let sig = typed.signing_hash().and_then(|d| signer.sign_digest(&d));
        match sig {
            Ok(sig) => {
                self.bridge_note("Signed. The signature was sent to the host.");
                Outcome::Ok(
                    json!({"address": signer.address_checksum(), "signature": format!("0x{}", hex::encode(sig.to_rsv_bytes()))}),
                )
            }
            Err(e) => Outcome::Error(format!("{:?}", e)),
        }
    }

    /// `sign_transaction`: decode, review, confirm, unlock, sign (not broadcast).
    #[cfg(feature = "crypto-wallet")]
    fn bridge_sign_transaction(
        &self,
        chain: crate::crypto::bridge::Chain,
        tx: &crate::crypto::bridge::Payload,
        objects: &[Vec<u8>],
        pq_alias: bool,
        header: &str,
        account: Option<&str>,
    ) -> crate::crypto::bridge::Outcome {
        use crate::crypto::bridge::{Chain as BChain, Outcome, Payload};
        let bytes = match tx {
            Payload::Inline(b) => b,
            Payload::Blob(_) => return Outcome::Error("unknown_blob".into()),
        };
        match chain {
            BChain::Eth => self.bridge_sign_eth_tx(bytes, header, account),
            BChain::Sui => self.bridge_sign_sui_tx(bytes, objects, pq_alias, header),
            // Parsing turns sui-mldsa65 into Sui: the sender picks the key.
            BChain::Btc | BChain::SuiMlDsa => Outcome::Error("bad_chain".into()),
        }
    }

    /// Bridge `sign_psbt` (owner D8): review a BIP-174 PSBT, sign the inputs
    /// that pay to this wallet's P2WPKH key, finalize when all inputs are ours.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_sign_psbt(
        &self,
        psbt: &crate::crypto::bridge::Payload,
        finalize: bool,
        header: &str,
        account: Option<&str>,
    ) -> crate::crypto::bridge::Outcome {
        use serde_json::json;

        use crate::crypto::bridge::{Outcome, Payload};
        use crate::crypto::btc::BtcSigner;
        use crate::crypto::btc::psbt::{self as psbt_mod, Psbt};
        use crate::crypto::{ExtendedKey, KeyDerivationType};
        let bytes = match psbt {
            Payload::Inline(b) => b,
            Payload::Blob(_) => return Outcome::Error("unknown_blob".into()),
        };
        let mut p = match Psbt::parse(bytes) {
            Ok(p) => p,
            Err(e) => return Outcome::Error(e.code().into()),
        };
        let network = self.get_btc_network();
        let key = self.btc_addr_chain();
        let (record, header) = match self.bridge_wallet(header, &key, account) {
            Ok(x) => x,
            Err(o) => return o,
        };
        let acct = record.default_account;
        let derive_signer = |seed: &[u8], chain: u32, index: u32| {
            ExtendedKey::from_seed(seed, KeyDerivationType::Secp256k1)
                .and_then(|m| {
                    m.derive_path(&crate::crypto::btc::xpub::address_path(network, acct, chain, index))
                })
                .and_then(|k| BtcSigner::new(&k))
        };
        // Our keys from the cached account xpub (public data), so the review
        // comes before the password; without it, unlock first.
        let mut early_seed = None;
        let xpub = match self.btc_account_xpub(&record, acct) {
            Some(x) => x,
            None => {
                let seed = match self.bridge_unlock(&record) {
                    Ok(s) => s,
                    Err(o) => return o,
                };
                if let Err(o) = self.bridge_check_btc_seed(&record, &seed[..], account) {
                    return o;
                }
                let x = match self.cache_btc_xpub(&record, &seed[..], acct) {
                    Some(x) => x,
                    None => return Outcome::Error("key_derivation".into()),
                };
                early_seed = Some(seed);
                x
            }
        };
        let keys = match xpub.derive_pubkey_hash(0, 0) {
            Ok(first_pkh) => psbt_mod::OurKeys {
                first_pkh,
                master_fingerprint: record.fingerprint,
                coin_type: network.coin_type(),
                account: acct,
                account_xpub: Some(xpub.clone()),
            },
            Err(_) => return Outcome::Error("key_derivation".into()),
        };
        let mut rv = match psbt_mod::review(&p, &keys, &self.cached_addresses(&self.btc_addr_chain()), network) {
            Ok(r) => r,
            Err(e) => {
                let why = match &e {
                    psbt_mod::PsbtError::NoInputsOurs => {
                        "none of its inputs belong to\nthis wallet".to_string()
                    }
                    psbt_mod::PsbtError::MissingUtxo(i) => {
                        format!("input #{} has no amount\n(witness_utxo missing)", i)
                    }
                    psbt_mod::PsbtError::MissingPrevTx(i) => {
                        format!(
                            "input #{} lacks its previous\ntransaction (non_witness_utxo),\nneeded to prove its amount",
                            i
                        )
                    }
                    psbt_mod::PsbtError::BadUtxo(i) => {
                        format!("input #{}'s previous transaction\ndoesn't match its amount", i)
                    }
                    psbt_mod::PsbtError::UnsupportedSighash(i) => {
                        format!("input #{} asks for a sighash\ntype other than ALL", i)
                    }
                    psbt_mod::PsbtError::NegativeFee => "outputs exceed inputs".to_string(),
                    _ => "it is malformed".to_string(),
                };
                self.bridge_note(&format!("Not signed: the PSBT was refused:\n{}.", why));
                return Outcome::Error(e.code().into());
            }
        };
        let hashi = self.hashi_deposit(&record).ok();
        if let Some(d) = &hashi {
            psbt_mod::label_outputs(&mut rv, &d.script, &hashi_label(d));
        }
        // Outputs to the wallet's Hashi deposit address, remembered once signed
        // so the Sui deposit request can be checked against them.
        let deposits: Vec<crate::crypto::btc::hashi::DepositRecord> = match &hashi {
            Some(d) => {
                let want = hex::encode(&d.script);
                let txid = p.tx.txid();
                rv.outputs
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| o.script_hex == want)
                    .filter_map(|(i, o)| Some((u32::try_from(i).ok()?, o.value)))
                    .filter_map(|(vout, sats)| self.hashi_record(d, &txid, vout, sats))
                    .collect()
            }
            None => Vec::new(),
        };
        if let Err(o) = self.bridge_paged(
            "Sign PSBT",
            &crate::crypto::display::badges_first(
                &format!("{}Sign a Bitcoin transaction (PSBT)\n\n", header),
                &psbt_mod::render(&rv, network),
            ),
        ) {
            return o;
        }
        let approved = if rv.warnings.is_empty() {
            self.yes_no_approval("Sign this transaction?")
        } else {
            self.typed_confirmation("yes")
        };
        if !approved {
            if !rv.warnings.is_empty() {
                self.bridge_typed_rejected("yes");
            }
            return Outcome::Rejected;
        }
        let seed = match early_seed {
            Some(s) => s,
            None => match self.bridge_unlock(&record) {
                Ok(s) => s,
                Err(o) => return o,
            },
        };
        if let Err(o) = self.bridge_check_btc_seed(&record, &seed[..], account) {
            return o;
        }
        // The review was computed from the cached xpub: it must be this key's.
        if self.cache_btc_xpub(&record, &seed[..], acct).as_ref() != Some(&xpub) {
            self.bridge_note("Not signed: this wallet's key is not\nthe one the review was shown for.");
            return Outcome::Error("wrong_account".into());
        }
        if let Err(o) = self.bridge_live() {
            return o;
        }
        let key_for = |chain: u32, index: u32| derive_signer(&seed[..], chain, index);
        match psbt_mod::sign(&mut p, &rv, &key_for, finalize) {
            Ok(signed) => {
                use base64ct::{Base64, Encoding};
                self.remember_hashi_deposits(&deposits);
                let mut out = json!({
                    "psbt_b64": Base64::encode_string(&signed.psbt),
                    "signed_inputs": signed.signed_inputs,
                });
                if let (Some(txid), Some(tx_hex)) = (&signed.txid, &signed.tx_hex) {
                    out["txid"] = json!(txid);
                    out["tx_hex"] = json!(tx_hex);
                    self.bridge_note("Signed and finalized. The transaction\nwas sent to the host (the device\ndoes not broadcast it).");
                } else {
                    self.bridge_note("Signed. The PSBT was sent to the host.");
                }
                Outcome::Ok(out)
            }
            Err(e) => {
                self.bridge_note(&format!("Request failed:\n{:?}", e));
                Outcome::Error("signing_failed".into())
            }
        }
    }

    #[cfg(feature = "crypto-wallet")]
    fn bridge_sign_eth_tx(
        &self,
        payload: &[u8],
        header: &str,
        account: Option<&str>,
    ) -> crate::crypto::bridge::Outcome {
        use serde_json::json;

        use crate::crypto::bridge::Outcome;
        use crate::crypto::clear::eth_calls::EthCtx;
        use crate::crypto::clear::eth_tx::review_eth_tx;
        let own: Vec<[u8; 20]> = self
            .cached_addresses("eth")
            .iter()
            .filter_map(|a| crate::crypto::eth::parse_address(a).ok())
            .collect();
        let (review, tx) = match review_eth_tx(payload, &EthCtx { own: &own, now: self.wallet_now() }) {
            Ok(x) => x,
            Err(e) => return Outcome::Error(e.code().into()),
        };
        let (record, header) = match self.bridge_wallet(header, "eth", account) {
            Ok(x) => x,
            Err(o) => return o,
        };
        if let Err(o) = self.bridge_confirm(&header, &review) {
            return o;
        }
        let signer = match self.bridge_eth_signer(&record, account) {
            Ok(s) => s,
            Err(o) => return o,
        };
        match crate::crypto::eth::sign_transaction(&tx, &signer) {
            Ok(signed) => {
                self.bridge_note("Signed. The transaction was sent to the host to broadcast.");
                Outcome::Ok(
                    json!({"address": signer.address_checksum(), "raw_tx": signed.raw_hex(), "tx_hash": signed.hash_hex()}),
                )
            }
            Err(e) => Outcome::Error(format!("{:?}", e)),
        }
    }

    #[cfg(feature = "crypto-wallet")]
    fn bridge_sign_sui_tx(
        &self,
        tx_bcs: &[u8],
        objects: &[Vec<u8>],
        pq_alias: bool,
        header: &str,
    ) -> crate::crypto::bridge::Outcome {
        use serde_json::json;

        use crate::crypto::bridge::Outcome;
        use crate::crypto::clear::sui_ptb::{SuiContext, decode_tx, review_sui_tx};
        use crate::crypto::{Chain, ExtendedKey, KeyDerivationType, SuiEd25519Signer};
        let own: Vec<sui_sdk_types::Address> = self
            .cached_addresses("sui")
            .iter()
            .chain(self.cached_addresses("sui-mldsa65").iter())
            .filter_map(|a| crate::crypto::sui::transaction::parse_address(a).ok())
            .collect();
        // Every network: the transaction names its own (a Hashi withdrawal on
        // mainnet pays a mainnet address whatever network the menu is set to).
        let own_btc: Vec<String> = crate::crypto::btc::BtcNetwork::all_names()
            .iter()
            .flat_map(|n| self.cached_addresses(&format!("btc-{}", n)))
            .collect();
        let packs = packs::PddbPacks(self);
        let hashi_deposits = self.hashi_deposit_records();
        // Decode first: the sender picks the wallet, and only that wallet's
        // own post-quantum key counts as "yours" in an address alias.
        let tx = match decode_tx(tx_bcs) {
            Ok(t) => t,
            Err(e) => return Outcome::Error(e.code().into()),
        };
        let sender = tx.sender.to_string();
        // A sender that is a remembered ML-DSA address signs with ML-DSA.
        let mldsa = self.cached_addresses("sui-mldsa65").iter().any(|a| a.eq_ignore_ascii_case(&sender));
        if pq_alias && mldsa {
            return Outcome::Error("bad_signer".into());
        }
        // pq_alias: the sender is the wallet's Ed25519 address; its ML-DSA key signs.
        let key = if mldsa { "sui-mldsa65" } else { "sui" };
        let (record, header) = match self.bridge_wallet(header, key, Some(sender.as_str())) {
            Ok(x) => x,
            Err(_) => {
                self.bridge_note("Not signed: the transaction's sender\nis not a wallet on this device.");
                return Outcome::Error("sender_mismatch".into());
            }
        };
        let own_pq: Vec<sui_sdk_types::Address> = self
            .get_pref(&Self::addr_pref_key(&record, "sui-mldsa65"))
            .and_then(|a| crate::crypto::sui::transaction::parse_address(&a).ok())
            .into_iter()
            .collect();
        let ctx = SuiContext {
            own_pq: &own_pq,
            own_addresses: &own,
            own_btc: &own_btc,
            packs: &packs,
            now: self.wallet_now(),
            hashi_deposits: &hashi_deposits,
        };
        let review = match review_sui_tx(tx_bcs, objects, &ctx) {
            Ok(r) => r,
            Err(e) => return Outcome::Error(e.code().into()),
        };
        let header = if pq_alias {
            format!(
                "{}Signed with your POST-QUANTUM key\n(ML-DSA-65), an address alias\nof this account.\n\n",
                header
            )
        } else {
            header
        };
        if let Err(o) = self.bridge_confirm(&header, &review) {
            return o;
        }
        let seed = match self.bridge_unlock(&record) {
            Ok(s) => s,
            Err(o) => return o,
        };
        if pq_alias {
            // The sender must be this wallet's own Ed25519 address.
            let own_ed = ExtendedKey::from_seed(&seed[..], KeyDerivationType::Ed25519)
                .and_then(|m| m.derive_path(&Chain::Sui.standard_path(record.default_account, 0, 0)))
                .and_then(|k| SuiEd25519Signer::new(&k));
            match own_ed {
                Ok(s) if *s.sui_address() == tx.sender => {}
                _ => {
                    self.bridge_note("Not signed: the transaction's sender\nis not this wallet's address.");
                    return Outcome::Error("sender_mismatch".into());
                }
            }
        }
        if mldsa || pq_alias {
            return self.bridge_sign_sui_tx_mldsa(&seed[..], record.default_account, &tx, tx_bcs, pq_alias);
        }
        let signer = match ExtendedKey::from_seed(&seed[..], KeyDerivationType::Ed25519)
            .and_then(|m| m.derive_path(&Chain::Sui.standard_path(record.default_account, 0, 0)))
            .and_then(|k| SuiEd25519Signer::new(&k))
        {
            Ok(s) => s,
            Err(e) => return Outcome::Error(format!("{:?}", e)),
        };
        // The review said who the sender is; only sign if it's this wallet.
        if tx.sender != *signer.sui_address() {
            self.bridge_note("Not signed: the transaction's sender\nis not this wallet's address.");
            return Outcome::Error("sender_mismatch".into());
        }
        match signer.sign_transaction(&tx) {
            Ok(sig) => {
                self.bridge_note("Signed. The signature was sent to the host.");
                Outcome::Ok(json!({
                    "address": signer.address_string(),
                    "signature": sig.to_base64(),
                    "digest": tx.digest().to_string(),
                }))
            }
            Err(e) => Outcome::Error(format!("{:?}", e)),
        }
    }

    /// Sign a reviewed Sui transaction with the wallet's ML-DSA-65 key.
    #[cfg(feature = "crypto-wallet")]
    fn bridge_sign_sui_tx_mldsa(
        &self,
        seed: &[u8],
        account: u32,
        tx: &sui_sdk_types::Transaction,
        tx_bcs: &[u8],
        alias: bool,
    ) -> crate::crypto::bridge::Outcome {
        use base64ct::{Base64, Encoding};
        use serde_json::json;

        use crate::crypto::bridge::Outcome;
        use crate::crypto::sui::mldsa::SuiMlDsa65Signer;
        let signer = match SuiMlDsa65Signer::derive(seed, account, 0) {
            Ok(s) => s,
            Err(e) => return Outcome::Error(format!("{:?}", e)),
        };
        if !alias && tx.sender != sui_sdk_types::Address::new(signer.address()) {
            self.bridge_note("Not signed: the transaction's sender\nis not this wallet's address.");
            return Outcome::Error("sender_mismatch".into());
        }
        self.modals.dynamic_notification(Some("Signing (ML-DSA)..."), None).ok();
        let signed = signer.sign_transaction(tx_bcs, self.mldsa_randomness());
        self.modals.dynamic_notification_close().ok();
        match signed {
            Ok((sig, _digest)) => {
                self.bridge_note("Signed (ML-DSA). The signature\nwas sent to the host.");
                Outcome::Ok(json!({
                    "address": tx.sender.to_string(),
                    "signer": signer.address_string(),
                    "signature": Base64::encode_string(&sig),
                    "digest": tx.digest().to_string(),
                    "scheme": "mldsa65",
                }))
            }
            Err(e) => Outcome::Error(format!("{:?}", e)),
        }
    }

    /// 32 fresh random bytes for FIPS 204 hedged signing (OsRng: the Xous
    /// getrandom fork reads the TRNG, as seed encryption does).
    #[cfg(feature = "crypto-wallet")]
    fn mldsa_randomness(&self) -> zeroize::Zeroizing<[u8; 32]> {
        use rand_core::RngCore;
        let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
        rand_core::OsRng.fill_bytes(&mut rnd[..]);
        rnd
    }

    /// "Send..." in the item menu: one entry for the three transfer flows, so
    /// the menu fits on the screen.
    #[cfg(feature = "crypto-wallet-net")]
    pub(crate) fn menu_send_stage2(&mut self, entry: SelectedEntry) {
        const SUI: &str = "Send SUI";
        const ETH: &str = "Send ETH";
        const BTC: &str = "Send BTC";
        const BACK: &str = "Back";
        self.modals.add_list(vec![SUI, ETH, BTC, BACK]).expect("couldn't build list");
        match self.modals.get_radiobutton("Send which coin?").as_deref() {
            Ok(SUI) => self.menu_transfer_sui_stage2(entry),
            Ok(ETH) => self.menu_transfer_eth_stage2(entry),
            Ok(BTC) => self.menu_transfer_btc_stage2(entry),
            _ => {}
        }
    }

    /// Long text and a QR code don't fit on one screen (the QR runs off the
    /// bottom), so show the text, then the QR on its own screen.
    fn text_then_qr(&self, text: &str, qr_caption: &str, qr: &str) {
        self.modals.show_notification(text, None).ok();
        self.modals.show_notification(qr_caption, Some(qr)).ok();
    }

    /// "Wallet settings..." in the item menu: the settings that don't fit on
    /// the top-level menu.
    #[cfg(feature = "crypto-wallet")]
    pub(crate) fn menu_wallet_settings(&mut self) {
        const PACKS: &str = "Pack signers";
        const BLIND: &str = "Blind signing";
        const RPC: &str = "Configure RPC";
        const BACK: &str = "Back";
        #[allow(unused_mut)]
        let mut items = vec![PACKS, BLIND, RPC];
        #[cfg(feature = "hosted")]
        const SELF_TEST: &str = "Bridge self-test";
        #[cfg(feature = "hosted")]
        items.push(SELF_TEST);
        items.push(BACK);
        self.modals.add_list(items).expect("couldn't build list");
        match self.modals.get_radiobutton("Wallet settings").as_deref() {
            Ok(PACKS) => self.menu_pack_signers(),
            Ok(BLIND) => self.menu_blind_signing(),
            Ok(RPC) => self.menu_configure_rpc(),
            #[cfg(feature = "hosted")]
            Ok(SELF_TEST) => self.bridge_self_test(),
            _ => {}
        }
    }

    /// Crypto menu > Blind signing: show / change the persistent setting
    /// (owner decision D1: once on it stays on; each blind request still
    /// shows the blind screen and must be confirmed by typing "blind").
    #[cfg(feature = "crypto-wallet")]
    pub(crate) fn menu_blind_signing(&mut self) {
        use crate::crypto::clear::policy::{BLIND_SIGN_PREF, BlindSign};
        let current = BlindSign::from_pref(self.get_pref(BLIND_SIGN_PREF).as_deref());
        match current {
            BlindSign::On => {
                if self.yes_no_approval("Blind signing is ON.\n\nTurn it off?") {
                    self.set_pref(BLIND_SIGN_PREF, BlindSign::Off.as_pref()).ok();
                    self.modals.show_notification("Blind signing is now off.", None).ok();
                }
            }
            BlindSign::Off => {
                self.modals
                    .show_notification(
                        "Blind signing is OFF.\n\nWhen on, the device can sign\ntransactions it cannot decode.\nYou will only see the contract\naddress and a digest, and must\ntype 'blind' for each one.\n\nOnly enable this if you can\ncheck the digest elsewhere.",
                        None,
                    )
                    .ok();
                if self.typed_confirmation("enable") {
                    self.set_pref(BLIND_SIGN_PREF, BlindSign::On.as_pref()).ok();
                    self.modals.show_notification("Blind signing is now ON.", None).ok();
                }
            }
        }
    }

    /// Hosted builds: push a sample request through the bridge exactly as the
    /// USB thread would, run the approval UI, then show the poll result.
    #[cfg(all(feature = "crypto-wallet", feature = "hosted"))]
    pub(crate) fn bridge_self_test(&mut self) {
        use crate::crypto::bridge;
        use crate::crypto::clear::U256;
        use crate::crypto::clear::abi::{AbiValue, encode, parse_signature, selector};
        use crate::crypto::eth::{Eip1559Tx, parse_address};

        const MAIL: &str = "EIP-712 mail (generic)";
        const APPROVE: &str = "Unlimited USDC approve";
        const TRANSFER: &str = "USDC transfer on Base";
        const PERMIT2: &str = "Permit2 PermitSingle";
        const BLIND: &str = "Unknown contract (blind)";
        const PACK: &str = "Install Hashi test pack";
        const HASHI: &str = "Hashi withdrawal (Sui)";
        const MINE: &str = "Hashi withdrawal to my BTC";
        const PACKS: &str = "List display packs";
        const UNISWAP: &str = "Uniswap v4 swap (Universal Router)";
        const UNI_FEE: &str = "Uniswap trade with a 0.01% fee";
        const FLUID_PACK: &str = "Install Fluid test pack";
        const FLUID: &str = "Fluid borrow (Sui)";
        self.modals
            .add_list(vec![
                MAIL, APPROVE, TRANSFER, PERMIT2, BLIND, PACK, HASHI, MINE, PACKS, UNISWAP, UNI_FEE,
                FLUID_PACK, FLUID,
            ])
            .ok();
        let choice = match self.modals.get_radiobutton("Bridge self-test sample:") {
            Ok(c) => c,
            Err(_) => return,
        };
        let call = |sig: &str, args: Vec<AbiValue>| {
            let (_, types) = parse_signature(sig).unwrap();
            let mut d = selector(sig).to_vec();
            d.extend(encode(&types, &args));
            d
        };
        let addr = |s: &str| AbiValue::Address(parse_address(s).unwrap());
        let tx = |chain_id: u64, to: &str, data: Vec<u8>| {
            let t = Eip1559Tx {
                chain_id,
                nonce: 7,
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 20_000_000_000,
                gas_limit: 90_000,
                to: parse_address(to).unwrap(),
                value: 0,
                data,
                access_list: vec![],
            };
            format!(
                r#"{{"v":2,"method":"sign_transaction","origin":"https://selftest.local","params":{{"chain":"eth","tx_hex":"0x{}"}}}}"#,
                hex::encode(t.signing_payload())
            )
        };
        // A real mainnet Universal Router call from a test vector, signed
        // here by this wallet (deadlines have passed, so the review warns).
        let ur_tx = |json: &str| {
            let j: serde_json::Value = serde_json::from_str(json).unwrap();
            let num = |k: &str| j[k].as_u64().unwrap();
            let t = Eip1559Tx {
                chain_id: num("chain_id"),
                nonce: num("nonce"),
                max_priority_fee_per_gas: num("max_priority_fee_per_gas") as u128,
                max_fee_per_gas: num("max_fee_per_gas") as u128,
                gas_limit: num("gas"),
                to: parse_address(j["to"].as_str().unwrap()).unwrap(),
                value: j["value"].as_str().unwrap().parse().unwrap(),
                data: hex::decode(&j["input"].as_str().unwrap()[2..]).unwrap(),
                access_list: vec![],
            };
            format!(
                r#"{{"v":2,"method":"sign_transaction","origin":"https://selftest.local","params":{{"chain":"eth","tx_hex":"0x{}"}}}}"#,
                hex::encode(t.signing_payload())
            )
        };
        let sample = match choice.as_str() {
            APPROVE => tx(
                1,
                "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                call("approve(address,uint256)", vec![addr("0x000000000022D473030F116dDEE9F6B43aC78BA3"), AbiValue::Uint(U256::MAX)]),
            ),
            TRANSFER => tx(
                8453,
                "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                call(
                    "transfer(address,uint256)",
                    vec![addr("0x8ba1f109551bD432803012645Ac136ddd64DBA72"), AbiValue::Uint(U256::from_u128(1_250_000_000))],
                ),
            ),
            BLIND => tx(1, "0x111111125421cA6dc452d289314280a0f8842A65", vec![0x07, 0xed, 0x23, 0x79, 0, 0, 0, 1]),
            // A real mainnet Universal Router v2 call (V4_SWAP: exact-out
            // USDC -> USDT -> token, SETTLE_ALL, TAKE_ALL), signed here by
            // this wallet. Its deadline has passed, so the review warns.
            UNISWAP => ur_tx(include_str!("../crypto-tests/tests/data/uniswap/v4_exact_out.json")),
            // A real mainnet trade (reverted on chain) that pays a 0.01% fee
            // to a third party and carries the 22-byte "unix" frontend tag.
            UNI_FEE => ur_tx(include_str!("../crypto-tests/tests/data/uniswap/unix_tag_fee.json")),
            // Too big for one message (23.9 KB), so it is staged with
            // blob_put chunks first, as a host would over USB.
            FLUID_PACK => {
                use sha2::{Digest, Sha256};
                let bytes = include_bytes!("../crypto-tests/tests/data/packs/fluid-test.bcs");
                let name: [u8; 32] = Sha256::digest(bytes).into();
                let mut bridge = crate::wallet_bridge().lock().unwrap_or_else(|e| e.into_inner());
                for (i, chunk) in bytes.chunks(4096).enumerate() {
                    let r = bridge.blob_put(name, i * 4096, bytes.len(), chunk);
                    log::info!("self-test blob_put: {}", String::from_utf8_lossy(&r));
                }
                format!(
                    r#"{{"v":2,"method":"pack_install","origin":"https://selftest.local","params":{{"blob":"{}"}}}}"#,
                    hex::encode(name)
                )
            }
            // A real mainnet Fluid borrow (someone else's: stops at
            // sender_mismatch after the review).
            FLUID => format!(
                r#"{{"v":2,"method":"sign_transaction","origin":"https://selftest.local","params":{{"chain":"sui","tx_b64":"{}"}}}}"#,
                include_str!("../crypto-tests/tests/data/fluid/borrow.b64").trim()
            ),
            // Signed with the public test key, trusted only in hosted builds.
            PACK => {
                use base64ct::{Base64, Encoding};
                let bytes = include_bytes!("../crypto-tests/tests/data/packs/hashi-test.bcs");
                format!(
                    r#"{{"v":2,"method":"pack_install","origin":"https://selftest.local","params":{{"pack_b64":"{}"}}}}"#,
                    Base64::encode_string(bytes)
                )
            }
            // A real mainnet Hashi withdrawal (its sender is not this wallet,
            // so signing stops at sender_mismatch after the review).
            HASHI => format!(
                r#"{{"v":2,"method":"sign_transaction","origin":"https://selftest.local","params":{{"chain":"sui","tx_b64":"{}"}}}}"#,
                include_str!("../crypto-tests/tests/data/hashi/withdraw_2.b64").trim()
            ),
            MINE => match self.demo_hashi_withdrawal() {
                Some(b64) => format!(
                    r#"{{"v":2,"method":"sign_transaction","origin":"https://selftest.local","params":{{"chain":"sui","tx_b64":"{}"}}}}"#,
                    b64
                ),
                None => {
                    self.report_err("Open a wallet first (its addresses are cached then).", None::<std::io::Error>);
                    return;
                }
            },
            PACKS => r#"{"v":2,"method":"pack_list","origin":"https://selftest.local"}"#.to_string(),
            PERMIT2 => r#"{"v":2,"method":"sign_typed_data","origin":"https://selftest.local","params":{"chain":"eth","typed_data":{
              "types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
                "PermitSingle":[{"name":"details","type":"PermitDetails"},{"name":"spender","type":"address"},{"name":"sigDeadline","type":"uint256"}],
                "PermitDetails":[{"name":"token","type":"address"},{"name":"amount","type":"uint160"},{"name":"expiration","type":"uint48"},{"name":"nonce","type":"uint48"}]},
              "primaryType":"PermitSingle",
              "domain":{"name":"Permit2","chainId":1,"verifyingContract":"0x000000000022D473030F116dDEE9F6B43aC78BA3"},
              "message":{"details":{"token":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48","amount":"1461501637330902918203684832716283019655932542975","expiration":"1830000000","nonce":"0"},
                         "spender":"0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af","sigDeadline":"1830000000"}}}}"#
                .to_string(),
            _ => r#"{"v":1,"method":"sign_typed_data","origin":"https://selftest.local",
            "params":{"chain":"eth","typed_data":{
              "types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},
                {"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
                "Person":[{"name":"name","type":"string"},{"name":"wallet","type":"address"}],
                "Mail":[{"name":"from","type":"Person"},{"name":"to","type":"Person"},{"name":"contents","type":"string"}]},
              "primaryType":"Mail",
              "domain":{"name":"Ether Mail","version":"1","chainId":1,"verifyingContract":"0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
              "message":{"from":{"name":"Cow","wallet":"0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
                         "to":{"name":"Bob","wallet":"0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},"contents":"Hello, Bob!"}}}}"#
                .to_string(),
        };
        let req = match bridge::parse_request(sample.as_bytes()) {
            Ok(r) => r,
            Err(e) => {
                self.report_err(&format!("self-test parse failed: {}", e), None::<std::io::Error>);
                return;
            }
        };
        let id = match crate::wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).submit(req) {
            Ok((id, _)) => id,
            Err(resp) => {
                self.report_err(&String::from_utf8_lossy(&resp), None::<std::io::Error>);
                return;
            }
        };
        self.handle_bridge_request();
        let polled = crate::wallet_bridge()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .poll(format!(r#"{{"request":{}}}"#, id).as_bytes());
        let text = String::from_utf8_lossy(&polled).to_string();
        log::info!("bridge self-test poll result: {}", text);
        self.modals.show_notification(&format!("Bridge self-test result:\n\n{}", text), None).ok();
    }

    /// Hosted demo: the real mainnet Hashi withdrawal `withdraw_2`, rewritten
    /// so this wallet is sender and gas owner and the BTC destination is this
    /// wallet's own cached BIP-84 address. Base64 BCS, or None if no wallet's
    /// addresses are cached yet.
    #[cfg(all(feature = "crypto-wallet", feature = "hosted"))]
    fn demo_hashi_withdrawal(&self) -> Option<String> {
        use base64ct::{Base64, Encoding};
        use sui_sdk_types::{Input, TransactionKind};
        let b64 = include_str!("../crypto-tests/tests/data/hashi/withdraw_2.b64").trim();
        let mut tx = crate::crypto::clear::sui_ptb::decode_tx(&Base64::decode_vec(b64).ok()?).ok()?;
        let me =
            crate::crypto::sui::transaction::parse_address(self.cached_addresses("sui").first()?).ok()?;
        let spk = crate::crypto::btc::address::parse_address(
            self.cached_addresses(&self.btc_addr_chain()).first()?,
            self.get_btc_network(),
        )
        .ok()?;
        // P2WPKH scriptPubKey = OP_0 PUSH20 <program>; Hashi takes the program.
        if spk.len() != 22 || spk[0] != 0 || spk[1] != 20 {
            return None;
        }
        let mut program = vec![20u8];
        program.extend_from_slice(&spk[2..]);
        tx.sender = me;
        tx.gas_payment.owner = me;
        if let TransactionKind::ProgrammableTransaction(ptb) = &mut tx.kind {
            for input in ptb.inputs.iter_mut() {
                // The only 21-byte pure input is the BCS vector<u8> address.
                if let Input::Pure(v) = input {
                    if v.len() == 21 && v[0] == 20 {
                        *v = program.clone();
                    }
                }
            }
        }
        Some(Base64::encode_string(&bcs::to_bytes(&tx).ok()?))
    }

    /// Bitcoin message signature for the account's first BIP-84 receive address.
    #[cfg(feature = "crypto-wallet")]
    fn sign_message_btc(&self, record: &storage::CryptoSeedRecord, entry: &SelectedEntry, message: &str) {
        use crate::crypto::btc::BtcSigner;
        use crate::crypto::{Chain, ExtendedKey, KeyDerivationType};

        const BIP322: &str = "BIP-322 (recommended)";
        const LEGACY: &str = "Legacy (Electrum/BIP-137)";
        self.modals.add_list(vec![BIP322, LEGACY]).expect("couldn't build format list");
        let format =
            match self.modals.get_radiobutton("Signature format?\n\nUse whichever the verifier asks for.") {
                Ok(f) => f,
                Err(_) => return,
            };

        let seed = match self.unlock_bip39_seed(record, &entry.description) {
            Some(s) => s,
            None => return,
        };
        let path = Chain::Bitcoin.standard_path(record.default_account, 0, 0);
        let signer = match ExtendedKey::from_seed(&seed[..], KeyDerivationType::Secp256k1)
            .and_then(|m| m.derive_path(&path))
            .and_then(|k| BtcSigner::new(&k))
        {
            Ok(s) => s,
            Err(e) => {
                self.report_err("Failed to derive Bitcoin key", Some(e));
                return;
            }
        };
        let address = match signer.address() {
            Ok(a) => a,
            Err(e) => {
                self.report_err("Failed to compute address", Some(e));
                return;
            }
        };
        let signature = if format == LEGACY {
            signer.sign_message_legacy(message.as_bytes())
        } else {
            signer.sign_message_bip322(message.as_bytes())
        };
        let signature = match signature {
            Ok(s) => s,
            Err(e) => {
                self.report_err("Failed to sign message", Some(e));
                return;
            }
        };
        let result = format!(
            "Message Signed (Bitcoin, {})\n\nAddress:\n{}\nPath: {}\n\nMessage:\n{}\n\nSignature (base64):\n{}",
            if format == LEGACY { "legacy" } else { "BIP-322" },
            address,
            path,
            message,
            signature
        );
        self.text_then_qr(&result, "Signature as a QR code", &signature);
    }

    /// Send ETH: EIP-1559 value transfer, signed on-device and broadcast.
    #[cfg(feature = "crypto-wallet-net")]
    pub(crate) fn menu_transfer_eth_stage2(&mut self, entry: SelectedEntry) {
        use crate::crypto::eth::{
            self, Eip1559Tx, EthRpcClient, TRANSFER_GAS, format_wei_as_eth, format_wei_as_gwei,
            parse_eth_to_wei, to_checksum,
        };

        /// Refuse fee settings above this, whatever the RPC node says (500 gwei).
        const MAX_FEE_PER_GAS_CAP: u128 = 500_000_000_000;
        /// A plain transfer to a contract may need more than 21k gas; refuse
        /// anything beyond this rather than sign an unexpectedly costly call.
        const MAX_TRANSFER_GAS: u64 = 100_000;

        if entry.mode != VaultMode::Crypto {
            self.report_err("Invalid entry type", None::<std::io::Error>);
            return;
        }
        let record: storage::CryptoSeedRecord = match self
            .storage
            .borrow_mut()
            .get_record(&storage::ContentKind::CryptoSeed, entry.key_guid.as_str())
        {
            Ok(r) => r,
            Err(e) => {
                self.report_err("Failed to load wallet", Some(e));
                return;
            }
        };

        // Recipient
        let addr_prompt = self
            .modals
            .alert_builder("Enter recipient address:\n(0x + 40 hex digits)")
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");
        let recipient_str = addr_prompt.content()[0].content.clone();
        if recipient_str.is_empty() {
            return;
        }
        let recipient = match eth::parse_address(&recipient_str) {
            Ok(a) => a,
            Err(_) => {
                self.report_err(
                    "Invalid recipient address.\n\nAn Ethereum address is 0x followed by exactly 40 hex digits. If it has mixed upper/lower case, the EIP-55 checksum must match, which catches most typos.",
                    None::<std::io::Error>,
                );
                return;
            }
        };
        let recipient_display = to_checksum(&recipient);

        // Amount
        let amount_prompt = self
            .modals
            .alert_builder("Enter amount in ETH:\n(e.g., 0.05)")
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");
        let amount_str = amount_prompt.content()[0].content.clone();
        if amount_str.is_empty() {
            return;
        }
        let value = match parse_eth_to_wei(&amount_str) {
            Ok(v) if v > 0 => v,
            Ok(_) => {
                self.report_err("Amount must be greater than 0", None::<std::io::Error>);
                return;
            }
            Err(e) => {
                self.report_err(e, None::<std::io::Error>);
                return;
            }
        };

        let signer = match self.unlock_eth_signer(&record, &entry.description) {
            Some(s) => s,
            None => return,
        };
        let from = signer.address_checksum();
        let to_hex = format!("0x{}", hex::encode(recipient));

        // Chain state from the RPC node (untrusted: checked/capped below).
        let network = self.get_eth_network();
        self.modals
            .dynamic_notification(Some(&format!("Contacting Ethereum {}...", network.name())), None)
            .ok();
        let rpc = EthRpcClient::new(network.endpoint());
        let chain_state = (|| -> crate::crypto::Result<(u64, u64, u128, u128, u128)> {
            let chain_id = rpc.chain_id()?;
            let nonce = rpc.nonce(&from)?;
            let base_fee = rpc.base_fee()?;
            let priority = rpc.max_priority_fee()?;
            let balance = rpc.balance(&from)?;
            Ok((chain_id, nonce, base_fee, priority, balance))
        })();
        let (chain_id, nonce, base_fee, priority, balance) = match chain_state {
            Ok(v) => v,
            Err(e) => {
                self.modals.dynamic_notification_close().ok();
                self.report_err("Failed to query the Ethereum network", Some(e));
                return;
            }
        };
        // Check funds before gas estimation: nodes reject estimateGas from an
        // underfunded sender with an opaque "OutOfFunds" error.
        let min_needed =
            value.saturating_add((TRANSFER_GAS as u128).saturating_mul(base_fee.saturating_add(priority)));
        if balance < min_needed {
            self.modals.dynamic_notification_close().ok();
            self.report_err(
                &format!(
                    "Insufficient balance on {}.\n\nBalance: {} ETH\nNeeded (amount + fee): about {} ETH\n\nFund this wallet's address:\n{}",
                    network.name(),
                    format_wei_as_eth(balance),
                    format_wei_as_eth(min_needed),
                    from
                ),
                None::<std::io::Error>,
            );
            return;
        }
        let estimated_gas = rpc.estimate_gas(&from, &to_hex, value);
        self.modals.dynamic_notification_close().ok();
        let estimated_gas = match estimated_gas {
            Ok(g) => g,
            Err(e) => {
                self.report_err("The network could not estimate gas for this transfer", Some(e));
                return;
            }
        };
        if chain_id != network.chain_id() {
            self.report_err(
                &format!(
                    "RPC node reports chain id {} but {} is {}. Refusing to sign.",
                    chain_id,
                    network.name(),
                    network.chain_id()
                ),
                None::<std::io::Error>,
            );
            return;
        }
        let gas_limit = estimated_gas.max(TRANSFER_GAS);
        if gas_limit > MAX_TRANSFER_GAS {
            self.report_err(
                &format!(
                    "This transfer needs {} gas (a plain transfer is 21000). The recipient is probably a contract; refusing.",
                    gas_limit
                ),
                None::<std::io::Error>,
            );
            return;
        }
        // Standard policy: room for the base fee to double before inclusion.
        let max_fee = base_fee.saturating_mul(2).saturating_add(priority);
        if max_fee > MAX_FEE_PER_GAS_CAP {
            self.report_err(
                &format!(
                    "Network fee is unusually high ({} gwei max). Refusing to sign; try again later.",
                    format_wei_as_gwei(max_fee)
                ),
                None::<std::io::Error>,
            );
            return;
        }

        let tx = Eip1559Tx {
            chain_id,
            nonce,
            max_priority_fee_per_gas: priority.min(max_fee),
            max_fee_per_gas: max_fee,
            gas_limit,
            to: recipient,
            value,
            data: Vec::new(),
            access_list: Vec::new(),
        };
        let max_cost = match tx.max_total_cost() {
            Some(c) => c,
            None => {
                self.report_err("Amount too large", None::<std::io::Error>);
                return;
            }
        };
        if max_cost > balance {
            self.report_err(
                &format!(
                    "Insufficient balance.\n\nBalance: {} ETH\nNeeded (amount + max fee): {} ETH",
                    format_wei_as_eth(balance),
                    format_wei_as_eth(max_cost)
                ),
                None::<std::io::Error>,
            );
            return;
        }
        let max_fee_total = (gas_limit as u128) * max_fee;

        let review_msg = format!(
            "REVIEW ETH TRANSFER\n\
            ═══════════════════\n\
            Network: {} (chain {})\n\n\
            To:\n{}\n\n\
            Amount: {} ETH\n\
            Max network fee: {} ETH\n\
            ({} gas x {} gwei max)\n\n\
            From: {}\nNonce: {}\n\n\
            ⚠ Transactions are irreversible.\n\
            ",
            network.name(),
            chain_id,
            group_hex_address(&recipient_display),
            format_wei_as_eth(value),
            format_wei_as_eth(max_fee_total),
            gas_limit,
            format_wei_as_gwei(max_fee),
            from,
            nonce,
        );
        self.show_paged("Review", &review_msg);
        let confirm = self
            .modals
            .alert_builder("Reviewed every page?\nType 'yes' to sign:")
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");
        if confirm.content()[0].content.as_str().to_lowercase() != "yes" {
            self.modals.show_notification("Transaction cancelled", None).ok();
            return;
        }

        let signed = match eth::sign_transaction(&tx, &signer) {
            Ok(s) => s,
            Err(e) => {
                self.report_err("Failed to sign transaction", Some(e));
                return;
            }
        };
        let local_hash = signed.hash_hex();

        self.modals.dynamic_notification(Some("Broadcasting transaction..."), None).ok();
        let sent = rpc.send_raw_transaction(&signed.raw_hex());
        self.modals.dynamic_notification_close().ok();
        match sent {
            Ok(node_hash) => {
                if !node_hash.eq_ignore_ascii_case(&local_hash) {
                    log::warn!("node reported tx hash {} but local hash is {}", node_hash, local_hash);
                }
                let explorer = network.explorer_tx_url(&local_hash);
                let msg = format!(
                    "✓ Transaction Submitted\n\nSent {} ETH\nTo:\n{}\n\nTx hash:\n{}\n\nScan the QR to view on the explorer.",
                    format_wei_as_eth(value),
                    recipient_display,
                    local_hash
                );
                self.text_then_qr(&msg, "Explorer link as a QR code", &explorer);
            }
            Err(e) => self.report_err(
                "Broadcast failed. The transaction was signed but NOT accepted by the node; no funds moved. Please retry.",
                Some(e),
            ),
        }
    }

    /// Read a crypto-wallet preference string from vault.prefs.
    #[cfg(feature = "crypto-wallet")]
    fn get_pref(&self, key: &str) -> Option<String> {
        use crate::storage::VAULT_CRYPTO_PREFS_DICT;
        let pddb = self.pddb.borrow();
        let result =
            pddb.get(VAULT_CRYPTO_PREFS_DICT, key, None, false, false, None, Some(vault::basis_change));
        let value = match result {
            Ok(mut data) => {
                let mut s = String::new();
                data.read_to_string(&mut s).ok().map(|_| s.trim().to_string())
            }
            Err(_) => None,
        };
        value
    }

    /// Write a crypto-wallet preference string to vault.prefs (replacing it).
    #[cfg(feature = "crypto-wallet")]
    fn set_pref(&self, key: &str, value: &str) -> Result<(), std::io::Error> {
        use crate::storage::VAULT_CRYPTO_PREFS_DICT;
        let pddb = self.pddb.borrow();
        pddb.delete_key(VAULT_CRYPTO_PREFS_DICT, key, None).ok();
        let mut data = pddb.get(
            VAULT_CRYPTO_PREFS_DICT,
            key,
            None,
            true,
            true,
            Some(value.len() + 16),
            Some(vault::basis_change),
        )?;
        data.write_all(value.as_bytes())?;
        pddb.sync().ok();
        Ok(())
    }

    #[cfg(feature = "crypto-wallet")]
    fn get_btc_network(&self) -> crate::crypto::btc::BtcNetwork {
        use crate::crypto::btc::BtcNetwork;
        self.get_pref(crate::storage::VAULT_CRYPTO_BTC_NETWORK_KEY)
            .and_then(|n| BtcNetwork::from_name(&n))
            .unwrap_or_default()
    }

    /// Send BTC from the account's first BIP-84 address; change returns to it.
    #[cfg(feature = "crypto-wallet-net")]
    pub(crate) fn menu_transfer_btc_stage2(&mut self, entry: SelectedEntry) {
        use crate::crypto::btc::esplora::EsploraClient;
        use crate::crypto::btc::tx::{plan_spend, sign_spend};
        use crate::crypto::btc::units::{format_sats_as_btc, parse_btc_to_sats};
        use crate::crypto::btc::{BtcSigner, parse_address};
        use crate::crypto::{ExtendedKey, KeyDerivationType};

        /// Refuse fee rates above this whatever the API says.
        const MAX_FEERATE: u64 = 1_000;

        if entry.mode != VaultMode::Crypto {
            self.report_err("Invalid entry type", None::<std::io::Error>);
            return;
        }
        let record: storage::CryptoSeedRecord = match self
            .storage
            .borrow_mut()
            .get_record(&storage::ContentKind::CryptoSeed, entry.key_guid.as_str())
        {
            Ok(r) => r,
            Err(e) => {
                self.report_err("Failed to load wallet", Some(e));
                return;
            }
        };
        let network = self.get_btc_network();

        let addr_prompt = self
            .modals
            .alert_builder(&format!("Enter recipient Bitcoin address ({}):", network.name()))
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");
        let recipient_str = addr_prompt.content()[0].content.trim().to_string();
        if recipient_str.is_empty() {
            return;
        }
        let recipient_spk = match parse_address(&recipient_str, network) {
            Ok(spk) => spk,
            Err(_) => {
                self.report_err(
                    &format!(
                        "Invalid {} Bitcoin address.\n\nThe checksum didn't match, the format isn't a standard address, or it belongs to a different network.",
                        network.name()
                    ),
                    None::<std::io::Error>,
                );
                return;
            }
        };

        let amount_prompt = self
            .modals
            .alert_builder("Enter amount in BTC:\n(e.g., 0.0015)")
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");
        let amount_str = amount_prompt.content()[0].content.clone();
        if amount_str.is_empty() {
            return;
        }
        let amount = match parse_btc_to_sats(&amount_str) {
            Ok(v) if v > 0 => v,
            Ok(_) => {
                self.report_err("Amount must be greater than 0", None::<std::io::Error>);
                return;
            }
            Err(e) => {
                self.report_err(e, None::<std::io::Error>);
                return;
            }
        };

        let seed = match self.unlock_bip39_seed(&record, &entry.description) {
            Some(s) => s,
            None => return,
        };
        let path = network.bip84_path(record.default_account, 0);
        let signer = match ExtendedKey::from_seed(&seed[..], KeyDerivationType::Secp256k1)
            .and_then(|m| m.derive_path(&path))
            .and_then(|k| BtcSigner::new(&k))
        {
            Ok(s) => s,
            Err(e) => {
                self.report_err("Failed to derive Bitcoin key", Some(e));
                return;
            }
        };
        drop(seed);
        let from = match signer.address_for(network) {
            Ok(a) => a,
            Err(e) => {
                self.report_err("Failed to compute address", Some(e));
                return;
            }
        };

        self.modals
            .dynamic_notification(Some(&format!("Contacting Bitcoin {}...", network.name())), None)
            .ok();
        let api = EsploraClient::new(network);
        let state =
            api.confirmed_utxos(&from, &signer.script_pubkey()).and_then(|u| api.fee_rates().map(|f| (u, f)));
        self.modals.dynamic_notification_close().ok();
        let (utxos, fees) = match state {
            Ok(v) => v,
            Err(e) => {
                self.report_err("Failed to query the Bitcoin network", Some(e));
                return;
            }
        };
        if utxos.is_empty() {
            self.report_err(
                &format!("No confirmed funds at this wallet's address:\n\n{}\n\n({})", from, network.name()),
                None::<std::io::Error>,
            );
            return;
        }

        let fast = format!("Fast (~10 min): {} sat/vB", fees.fastest);
        let normal = format!("Normal (~30 min): {} sat/vB", fees.half_hour);
        let slow = format!("Slow (~1 h): {} sat/vB", fees.hour);
        self.modals
            .add_list(vec![fast.as_str(), normal.as_str(), slow.as_str()])
            .expect("couldn't build fee list");
        let feerate = match self.modals.get_radiobutton("Network fee?") {
            Ok(c) if c == fast => fees.fastest,
            Ok(c) if c == slow => fees.hour,
            Ok(_) => fees.half_hour,
            Err(_) => return,
        };
        if feerate == 0 || feerate > MAX_FEERATE {
            self.report_err(
                &format!("Fee rate {} sat/vB is out of range; refusing to sign.", feerate),
                None::<std::io::Error>,
            );
            return;
        }

        let plan = match plan_spend(&utxos, amount, recipient_spk.clone(), signer.script_pubkey(), feerate) {
            Ok(p) => p,
            Err(e) => {
                let balance: u64 = utxos.iter().map(|u| u.value).sum();
                self.report_err(
                    &format!(
                        "Cannot build transaction.\n\nConfirmed balance: {} BTC",
                        format_sats_as_btc(balance)
                    ),
                    Some(e),
                );
                return;
            }
        };

        let hashi_line = match self.hashi_deposit(&record) {
            Ok(d) if d.script == recipient_spk => format!("{}\n", hashi_label(&d)),
            _ => String::new(),
        };
        let review_msg = format!(
            "REVIEW BTC TRANSFER\n\
            ═══════════════════\n\
            Network: {}\n\n\
            To:\n{}\n{}\n\
            Amount: {} BTC\n\
            Network fee: {} BTC\n\
            ({} sats, {} sat/vB, ~{} vB)\n\
            Change back to you: {} BTC\n\
            Inputs: {}\n\n\
            ⚠ Transactions are irreversible.\n\
            ",
            network.name(),
            recipient_str,
            hashi_line,
            format_sats_as_btc(amount),
            format_sats_as_btc(plan.fee),
            plan.fee,
            feerate,
            plan.vsize,
            format_sats_as_btc(plan.change.as_ref().map(|c| c.value).unwrap_or(0)),
            plan.inputs.len(),
        );
        self.show_paged("Review", &review_msg);
        let confirm = self
            .modals
            .alert_builder("Reviewed every page?\nType 'yes' to sign:")
            .field(None, Some(password_validator))
            .build()
            .expect("modals error");
        if confirm.content()[0].content.as_str().to_lowercase() != "yes" {
            self.modals.show_notification("Transaction cancelled", None).ok();
            return;
        }

        let signed = match sign_spend(&plan, &signer) {
            Ok(s) => s,
            Err(e) => {
                self.report_err("Failed to sign transaction", Some(e));
                return;
            }
        };
        // The recipient is output 0 (SpendPlan::outputs).
        if let Ok(d) = self.hashi_deposit(&record) {
            if d.script == recipient_spk {
                let recs: Vec<_> = self.hashi_record(&d, &signed.txid, 0, amount).into_iter().collect();
                self.remember_hashi_deposits(&recs);
            }
        }
        self.modals.dynamic_notification(Some("Broadcasting transaction..."), None).ok();
        let sent = api.broadcast(&signed.raw_hex());
        self.modals.dynamic_notification_close().ok();
        match sent {
            Ok(txid) => {
                if txid != signed.txid {
                    log::warn!("server reported txid {} but local txid is {}", txid, signed.txid);
                }
                let msg = format!(
                    "✓ Transaction Submitted\n\nSent {} BTC\nTo:\n{}\n\nTxid:\n{}\n\nScan the QR to view on the explorer.",
                    format_sats_as_btc(amount),
                    recipient_str,
                    signed.txid
                );
                self.text_then_qr(&msg, "Explorer link as a QR code", &network.explorer_tx_url(&signed.txid));
            }
            Err(e) => self.report_err(
                "Broadcast failed. The transaction was signed but NOT accepted; no funds moved. Please retry.",
                Some(e),
            ),
        }
    }

    #[cfg(feature = "crypto-wallet")]
    fn get_eth_network(&self) -> crate::crypto::eth::EthNetwork {
        use crate::crypto::eth::EthNetwork;
        use crate::storage::{VAULT_CRYPTO_ETH_NETWORK_KEY, VAULT_CRYPTO_PREFS_DICT};
        let pddb = self.pddb.borrow();
        let result = pddb.get(
            VAULT_CRYPTO_PREFS_DICT,
            VAULT_CRYPTO_ETH_NETWORK_KEY,
            None,
            false,
            false,
            None,
            Some(vault::basis_change),
        );
        let network = match result {
            Ok(mut data) => {
                let mut s = String::new();
                match data.read_to_string(&mut s) {
                    Ok(_) => EthNetwork::from_name(s.trim()).unwrap_or_default(),
                    Err(_) => EthNetwork::default(),
                }
            }
            Err(_) => EthNetwork::default(),
        };
        network
    }

    #[cfg(feature = "crypto-wallet")]
    fn set_eth_network(&self, network: crate::crypto::eth::EthNetwork) -> Result<(), std::io::Error> {
        use crate::storage::{VAULT_CRYPTO_ETH_NETWORK_KEY, VAULT_CRYPTO_PREFS_DICT};
        let name = network.name();
        let pddb = self.pddb.borrow();
        // Truncate by deleting first so a shorter name doesn't leave stale bytes.
        pddb.delete_key(VAULT_CRYPTO_PREFS_DICT, VAULT_CRYPTO_ETH_NETWORK_KEY, None).ok();
        let mut data = pddb.get(
            VAULT_CRYPTO_PREFS_DICT,
            VAULT_CRYPTO_ETH_NETWORK_KEY,
            None,
            true,
            true,
            Some(name.len() + 16),
            Some(vault::basis_change),
        )?;
        data.write_all(name.as_bytes())?;
        pddb.sync().ok();
        Ok(())
    }

    #[cfg(feature = "crypto-wallet")]
    fn get_sui_network(&self) -> crate::crypto::SuiNetwork {
        use crate::crypto::SuiNetwork;
        use crate::storage::{VAULT_CRYPTO_NETWORK_KEY, VAULT_CRYPTO_PREFS_DICT};

        // Try to read the network preference from PDDB
        let pddb = self.pddb.borrow();
        let result = pddb.get(
            VAULT_CRYPTO_PREFS_DICT,
            VAULT_CRYPTO_NETWORK_KEY,
            None,
            false,
            false,
            None,
            Some(vault::basis_change),
        );

        match result {
            Ok(mut data) => {
                let mut network_str = String::new();
                match data.read_to_string(&mut network_str) {
                    Ok(_) => SuiNetwork::from_name(network_str.trim()).unwrap_or(SuiNetwork::default()),
                    Err(_) => SuiNetwork::default(),
                }
            }
            Err(_) => SuiNetwork::default(), // Default to mainnet if not set
        }
    }

    #[cfg(feature = "crypto-wallet")]
    fn set_sui_network(&self, network: crate::crypto::SuiNetwork) -> Result<(), std::io::Error> {
        use crate::storage::{VAULT_CRYPTO_NETWORK_KEY, VAULT_CRYPTO_PREFS_DICT};

        let network_str = network.name();

        match self.pddb.borrow().get(
            VAULT_CRYPTO_PREFS_DICT,
            VAULT_CRYPTO_NETWORK_KEY,
            None,
            true, // create dict if doesn't exist
            true, // create key if doesn't exist
            Some(network_str.len() + 16),
            Some(vault::basis_change),
        ) {
            Ok(mut data) => {
                data.write_all(network_str.as_bytes())?;
                self.pddb.borrow().sync().ok();
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(feature = "crypto-wallet")]
    pub(crate) fn menu_configure_rpc(&mut self) {
        use crate::crypto::SuiNetwork;
        use crate::crypto::eth::EthNetwork;

        // Pick the chain first; each chain keeps its own network preference.
        self.modals.add_list(vec!["Sui", "Ethereum", "Bitcoin"]).expect("couldn't build chain list");
        match self.modals.get_radiobutton("Configure network for which chain?") {
            Ok(c) if c == "Bitcoin" => {
                use crate::crypto::btc::BtcNetwork;
                let current = self.get_btc_network();
                self.modals.add_list(BtcNetwork::all_names()).expect("couldn't build network list");
                let prompt = format!(
                    "Select Bitcoin Network\n\nCurrent: {}\nAPI: {}\n\nTest networks use different keys (m/84'/1'/...) and tb1 addresses (bcrt1 on Regtest).",
                    current.name(),
                    current.esplora_base()
                );
                if let Ok(name) = self.modals.get_radiobutton(&prompt) {
                    if let Some(net) = BtcNetwork::from_name(&name) {
                        match self.set_pref(crate::storage::VAULT_CRYPTO_BTC_NETWORK_KEY, net.name()) {
                            Ok(_) => {
                                self.modals
                                    .show_notification(
                                        &format!(
                                            "Bitcoin network: {}\nAPI: {}",
                                            net.name(),
                                            net.esplora_base()
                                        ),
                                        None,
                                    )
                                    .ok();
                            }
                            Err(e) => self.report_err("Failed to save network preference", Some(e)),
                        }
                    }
                }
                return;
            }
            Ok(c) if c == "Ethereum" => {
                let current = self.get_eth_network();
                self.modals.add_list(EthNetwork::all_names()).expect("couldn't build network list");
                let prompt = format!(
                    "Select Ethereum Network\n\nCurrent: {} (chain {})\nEndpoint: {}",
                    current.name(),
                    current.chain_id(),
                    current.endpoint()
                );
                if let Ok(name) = self.modals.get_radiobutton(&prompt) {
                    if let Some(net) = EthNetwork::from_name(&name) {
                        match self.set_eth_network(net) {
                            Ok(_) => {
                                self.modals
                                    .show_notification(
                                        &format!(
                                            "Ethereum network: {} (chain {})\nEndpoint: {}",
                                            net.name(),
                                            net.chain_id(),
                                            net.endpoint()
                                        ),
                                        None,
                                    )
                                    .ok();
                            }
                            Err(e) => self.report_err("Failed to save network preference", Some(e)),
                        }
                    }
                }
                return;
            }
            Ok(_) => {}
            Err(_) => return,
        }

        log::debug!("***CRYPTO*** Configure RPC menu");

        // Get current network
        let current_network = self.get_sui_network();
        log::debug!("***CRYPTO*** Current network: {}", current_network.name());

        // Add network options to the radiobutton list
        for network_name in SuiNetwork::all_names() {
            self.modals.add_list_item(network_name).expect("couldn't add network to list");
        }

        // Show network selection dialog
        let prompt = format!(
            "Select Sui Network\n\nCurrent: {}\nEndpoint: {}",
            current_network.name(),
            current_network.endpoint()
        );

        match self.modals.get_radiobutton(&prompt) {
            Ok(selected_name) => {
                log::debug!("***CRYPTO*** Selected network: {}", selected_name);
                if let Some(network) = SuiNetwork::from_name(&selected_name) {
                    // Save the network preference
                    match self.set_sui_network(network) {
                        Ok(_) => {
                            log::debug!("***CRYPTO*** Network preference saved: {}", network.name());
                            let confirmation = format!(
                                "Network Updated!\n\nNew network: {}\nEndpoint: {}",
                                network.name(),
                                network.endpoint()
                            );
                            self.modals.show_notification(&confirmation, None).ok();
                        }
                        Err(e) => {
                            log::error!("***CRYPTO*** Failed to save network preference: {:?}", e);
                            self.report_err("Failed to save network preference", Some(e));
                        }
                    }
                } else {
                    log::error!("***CRYPTO*** Invalid network selected: {}", selected_name);
                }
            }
            Err(e) => {
                log::debug!("***CRYPTO*** Network selection cancelled or failed: {:?}", e);
            }
        }
    }
}

pub(crate) fn totp_ss_validator(input: &TextEntryPayload) -> Option<String> {
    let proposed_ss = input.as_str().to_uppercase();
    if let Some(ss) = base32::decode(base32::Alphabet::RFC4648 { padding: false }, &proposed_ss) {
        if ss.len() > 0 {
            return None;
        } else {
            return Some(String::from(t!("vault.illegal_totp", locales::LANG)));
        }
    }
    if let Some(ss) = base32::decode(base32::Alphabet::RFC4648 { padding: true }, &proposed_ss) {
        if ss.len() > 0 {
            return None;
        } else {
            return Some(String::from(t!("vault.illegal_totp", locales::LANG)));
        }
    }
    if let Some(ss) = base32::decode(base32::Alphabet::Crockford, &proposed_ss) {
        if ss.len() > 0 {
            return None;
        } else {
            return Some(String::from(t!("vault.illegal_totp", locales::LANG)));
        }
    }
    Some(String::from(t!("vault.illegal_totp", locales::LANG)))
}
pub(crate) fn name_validator(input: &TextEntryPayload) -> Option<String> {
    let proposed_name = input.as_str();
    if proposed_name.contains(['\n', ':']) {
        // the '\n' is reserved as the delimiter to end the name field, and ':' is the path separator
        Some(String::from(t!("vault.illegal_char", locales::LANG)))
    } else {
        None
    }
}

/// Parse a decimal SUI amount string into MIST (1 SUI = 1e9 MIST) using exact
/// integer fixed-point arithmetic. Avoids the float rounding of `(x * 1e9) as u64`,
/// which can mis-send funds for amounts not exactly representable in f64.
#[cfg(feature = "crypto-wallet-net")]
fn parse_sui_to_mist(s: &str) -> core::result::Result<u64, &'static str> {
    const DECIMALS: usize = 9;
    let s = s.trim();
    if s.is_empty() {
        return Err("Empty amount");
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i, f),
        None => (s, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return Err("Invalid amount format");
    }
    if !int_part.chars().all(|c| c.is_ascii_digit()) || !frac_part.chars().all(|c| c.is_ascii_digit()) {
        return Err("Invalid amount format");
    }
    if frac_part.len() > DECIMALS {
        return Err("Too many decimal places (max 9)");
    }
    let int_val: u64 =
        if int_part.is_empty() { 0 } else { int_part.parse().map_err(|_| "Amount too large")? };
    // Right-pad the fractional digits to exactly 9 places.
    let mut frac_digits = [b'0'; DECIMALS];
    frac_digits[..frac_part.len()].copy_from_slice(frac_part.as_bytes());
    let frac_val: u64 =
        core::str::from_utf8(&frac_digits).unwrap().parse().map_err(|_| "Invalid amount format")?;
    int_val.checked_mul(1_000_000_000).and_then(|whole| whole.checked_add(frac_val)).ok_or("Amount too large")
}

/// Break a `0x`-prefixed hex address into 4-char groups (e.g. `0x5e93 a736 ...`)
/// so a human can compare it against the intended recipient chunk by chunk.
#[cfg(feature = "crypto-wallet-net")]
fn group_hex_address(addr: &str) -> String {
    let hex = addr.strip_prefix("0x").unwrap_or(addr);
    let groups: Vec<&str> = hex.as_bytes().chunks(4).map(|c| core::str::from_utf8(c).unwrap_or("")).collect();
    format!("0x{}", groups.join(" "))
}

/// Constant-time byte-slice equality, to avoid leaking match-length via early-exit
/// when comparing secret-derived values (e.g. password confirmation).
#[cfg(feature = "crypto-wallet")]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Convert decrypted (secret) bytes into a UTF-8 string wrapped in `Zeroizing`,
/// so the plaintext mnemonic is wiped from memory on drop instead of lingering in
/// a plain `String`.
#[cfg(feature = "crypto-wallet")]
fn utf8_to_zeroizing(
    bytes: &[u8],
) -> core::result::Result<zeroize::Zeroizing<String>, std::string::FromUtf8Error> {
    String::from_utf8(bytes.to_vec()).map(zeroize::Zeroizing::new)
}

#[cfg(feature = "crypto-wallet")]
enum SeedUnlockError {
    WrongPassword,
    Other(String),
}

/// Password attempts per bridge request before it fails with "wrong_password".
#[cfg(feature = "crypto-wallet")]
const BRIDGE_PASSWORD_TRIES: u32 = 3;

pub(crate) fn password_validator(input: &TextEntryPayload) -> Option<String> {
    let proposed_name = input.as_str();
    if proposed_name.contains(['\n']) {
        // the '\n' is reserved as the delimiter to end the name field
        Some(String::from(t!("vault.illegal_char", locales::LANG)))
    } else {
        None
    }
}
fn length_validator(input: &TextEntryPayload) -> Option<String> {
    let text_str = input.as_str();
    match text_str.parse::<u32>() {
        Ok(input_int) => {
            if input_int < 1 || input_int > 128 {
                Some(String::from(t!("vault.illegal_number", locales::LANG)))
            } else {
                None
            }
        }
        _ => Some(String::from(t!("vault.illegal_number", locales::LANG))),
    }
}
fn count_validator(input: &TextEntryPayload) -> Option<String> {
    let text_str = input.as_str();
    match text_str.parse::<u64>() {
        Ok(_input_int) => None,
        _ => Some(String::from(t!("vault.illegal_count", locales::LANG))),
    }
}

#[cfg(feature = "vaultperf")]
fn build_perf_mgr<'a>(bufptr: *mut u8) -> PerfMgr<'a> {
    use utralib::generated::*;
    let perf_csr = xous::syscall::map_memory(
        xous::MemoryAddress::new(utra::perfcounter::HW_PERFCOUNTER_BASE),
        None,
        4096,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .expect("couldn't map perfcounter CSR range: check that no other performance managers are active");
    // this is the range used by the shellchat performance manager
    let event1_csr = xous::syscall::map_memory(
        xous::MemoryAddress::new(utra::event_source1::HW_EVENT_SOURCE1_BASE),
        None,
        4096,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .expect("couldn't map event1 CSR range");
    PerfMgr::new(
        bufptr,
        AtomicCsr::new(perf_csr.as_mut_ptr() as *mut u32),
        AtomicCsr::new(event1_csr.as_mut_ptr() as *mut u32), // event_source1
    )
}

pub(crate) fn heap_usage() -> usize {
    match xous::rsyscall(xous::SysCall::IncreaseHeap(0, xous::MemoryFlags::R))
        .expect("couldn't get heap size")
    {
        xous::Result::MemoryRange(m) => {
            let usage = m.len();
            usage
        }
        _ => {
            log::error!("Couldn't measure heap usage");
            0
        }
    }
}

fn make_pw_name(description: &str, username: &str, dest: &mut String) {
    dest.clear();
    dest.push_str(description);
    dest.push_str("/");
    dest.push_str(username);
}

fn make_u2f_item_from_record(guid: &str, ai: AppInfo) -> ListItem {
    let extra = format!(
        "{}; {}{}",
        atime_to_str(ai.atime),
        t!("vault.u2f.appinfo.authcount", locales::LANG),
        ai.count,
    );
    let desc: String = format!("{} (U2F)", ai.name);
    ListItem::new(desc, extra, true, guid.to_owned(), ai.count, ai.atime)
}
fn make_fido_item_from_record(guid: &str, result: PublicKeyCredentialSource) -> ListItem {
    let name = if let Some(display_name) = result.user_display_name {
        display_name
    } else {
        String::from_utf8(result.user_handle).unwrap_or("".to_string())
    };
    let desc = format!(
        "{} / {} (FIDO2)",
        result.rp_id,
        String::from_utf8(result.credential_id).unwrap_or("---".to_string())
    );
    let extra = format!("{}", name);
    ListItem::new(desc, extra, true, guid.to_owned(), 0, 0)
}
fn make_totp_item_from_record(guid: &str, totp: TotpRecord) -> ListItem {
    let extra = format!(
        "{}:{}:{}:{}:{}",
        totp.secret,
        totp.digits,
        totp.timestep,
        totp.algorithm,
        if totp.is_hotp { "HOTP" } else { "TOTP" }
    );
    let desc = format!("{}", totp.name);
    ListItem::new(desc, extra, true, guid.to_owned(), 0, 0)
}
fn make_pw_item_from_record(guid: &str, pw: PasswordRecord) -> ListItem {
    // create the list item from the updated entry
    let mut desc = String::with_capacity(256);
    make_pw_name(&pw.description, &pw.username, &mut desc);
    let mut extra = String::with_capacity(256);
    let human_time = atime_to_str(pw.atime);
    extra.push_str(&human_time);
    extra.push_str("; ");
    extra.push_str(t!("vault.u2f.appinfo.authcount", locales::LANG));
    extra.push_str(&pw.count.to_string());
    ListItem::new(
        desc.to_string(), // these allocs will be slow, but we do it only once on boot
        extra.to_string(),
        true,
        guid.to_string(),
        pw.atime,
        pw.count,
    )
}

#[cfg(feature = "crypto-wallet")]
fn make_crypto_item_from_record(guid: &str, record: &storage::CryptoSeedRecord) -> ListItem {
    let desc = format!("{} (Crypto)", record.name);
    let extra = format!("Networks: {}; Created: {}", record.networks.join(", "), atime_to_str(record.ctime));
    ListItem::new(desc, extra, true, guid.to_string(), record.atime, 0)
}

/// A wallet's Hashi deposit address, derived on the device.
#[cfg(feature = "crypto-wallet")]
pub(crate) struct HashiDeposit {
    pub address: String,
    pub script: Vec<u8>,
    pub sui_address: String,
    /// "Pack: <signer> #<seq> (exp <date>)".
    pub source: String,
    /// Some(days) when the pack entry is past its 60 days (0: clock unset).
    pub old_days: Option<u64>,
    pub seq: u64,
    pub signer: String,
    pub valid_until: u64,
    /// The Hashi deployment (Sui package) the keys belong to.
    pub package: [u8; 32],
}

/// How a review names an output to the wallet's own Hashi deposit address.
#[cfg(feature = "crypto-wallet")]
fn hashi_label(d: &HashiDeposit) -> String {
    format!(
        "Hashi deposit -> hBTC for your\nSui address {}\n(address derived on this device;\ndeployment {};\n{})",
        crate::crypto::display::group4(&d.sui_address),
        crate::crypto::btc::hashi::deployment_id(&d.package),
        d.source
    )
}
