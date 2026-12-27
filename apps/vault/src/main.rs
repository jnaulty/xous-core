#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

mod actions;
#[cfg(feature = "crypto-wallet")]
mod crypto;
mod itemcache;
mod migration_v1;
mod prereqs;
mod storage;
mod submenu;
mod totp;
mod ux;
mod vendor_commands;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use actions::ActionOp;
use itemcache::*;
use locales::t;
use num_traits::*;
use ux::framework::{DEFAULT_FONT, FONT_LIST, VaultUx, name_to_style};
use vault::ctap::main_hid::HidIterType;
use vault::env::Env;
use vault::env::xous::XousEnv;
use vault::{SELF_CONN, Transport, VaultOp};
use xous::{Message, msg_blocking_scalar_unpack, msg_scalar_unpack, send_message};
use xous_ipc::Buffer;
use xous_usb_hid::device::fido::*;

use crate::prereqs::ntp_updater;
use crate::ux::framework::NavDir;
use crate::vendor_commands::VendorSession;

/// Wallet bridge (USB signing requests) state, shared by the USB thread and the
/// actions/UI thread. See crypto::bridge.
#[cfg(feature = "crypto-wallet")]
static WALLET_BRIDGE: std::sync::OnceLock<Mutex<crypto::bridge::BridgeState>> = std::sync::OnceLock::new();

#[cfg(feature = "crypto-wallet")]
pub(crate) fn wallet_bridge() -> &'static Mutex<crypto::bridge::BridgeState> {
    WALLET_BRIDGE.get_or_init(|| {
        let xns = xous_names::XousNames::new().unwrap();
        let seed = trng::Trng::new(&xns).ok().and_then(|t| t.get_u32().ok()).unwrap_or(0x5eed_0001);
        Mutex::new(crypto::bridge::BridgeState::new(seed))
    })
}

/// Handle a wallet-bridge vendor command (0x75/0x76) from the USB thread.
/// Returns None for other vendor commands. Never blocks on the user: requests
/// that need approval are queued and the actions thread is woken.
#[cfg(feature = "crypto-wallet")]
fn handle_wallet_vendor(
    msg: &vault::ctap::hid::Message,
    actions_conn: xous::CID,
) -> Option<vault::ctap::hid::send::HidPacketIterator> {
    use vault::ctap::hid::{CtapHidCommand, Message, send::HidPacketIterator};
    let payload = match msg.cmd {
        CtapHidCommand::WalletRequest => wallet_bridge_request(&msg.payload, actions_conn),
        CtapHidCommand::WalletPoll => {
            wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).poll(&msg.payload)
        }
        _ => return None,
    };
    // A reply too big for one CTAPHID message would make the splitter return
    // None, and the command would fall through to the TOTP vendor handler.
    let payload = crypto::bridge::cap_reply(payload);
    HidPacketIterator::new(Message { cid: msg.cid, cmd: msg.cmd, payload })
}

/// WALLET_REQUEST (0x75), transport-independent: shared by the USB vendor
/// handler and the hosted socket transport.
#[cfg(feature = "crypto-wallet")]
fn wallet_bridge_request(payload: &[u8], actions_conn: xous::CID) -> Vec<u8> {
    use crypto::bridge::{self, Method};
    match bridge::parse_request(payload) {
        Err(e) => bridge::error_response(&e),
        Ok(req) => match req.method {
            Method::GetInfo => wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).info(),
            Method::BlobPut { name, offset, total, data } => {
                wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).blob_put(name, offset, total, &data)
            }
            _ => match wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).submit(req) {
                Ok((_id, resp)) => {
                    xous::send_message(
                        actions_conn,
                        xous::Message::new_scalar(
                            ActionOp::WalletBridgeRequest.to_usize().unwrap(),
                            0,
                            0,
                            0,
                            0,
                        ),
                    )
                    .ok();
                    resp
                }
                Err(resp) => resp,
            },
        },
    }
}

/// Hosted emulator only: the wallet bridge over a Unix stream socket, so a
/// host program (native-messaging host, `precursor_wallet.py --socket`) can
/// drive the real bridge code without USB. Same BridgeState and actions-thread
/// approval UI as the USB path. Framing: `crypto::bridge::socket_frame`.
/// Path: $VAULT_BRIDGE_SOCK, default /tmp/vault-bridge.sock (a stale file is
/// removed). Each connection gets its own thread; any number of round trips.
#[cfg(all(feature = "crypto-wallet", feature = "hosted"))]
fn spawn_bridge_socket(actions_conn: xous::CID) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};

    use crypto::bridge::{error_response, socket_frame as sf};
    // Default under the per-user runtime dir (0700): in a shared /tmp another
    // local user could connect, or squat the name before we bind it.
    let path =
        std::env::var("VAULT_BRIDGE_SOCK").unwrap_or_else(|_| match std::env::var("XDG_RUNTIME_DIR") {
            Ok(d) if !d.is_empty() => format!("{}/vault-bridge.sock", d),
            _ => "/tmp/vault-bridge.sock".to_string(),
        });
    let me = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
    // Replace only our own stale socket, never someone else's file.
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        if m.file_type().is_socket() && Some(m.uid()) == me {
            let _ = std::fs::remove_file(&path);
        } else {
            log::error!("wallet bridge socket: {} exists and is not our socket; not starting", path);
            return;
        }
    }
    // Bind inside a fresh private (0700) directory, restrict the socket to
    // 0600, then move it into place: no window in which another user can
    // connect to a socket that is still world-accessible.
    let private_dir = format!("{}.d{}", path, std::process::id());
    let _ = std::fs::remove_dir_all(&private_dir);
    {
        use std::os::unix::fs::DirBuilderExt;
        if let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&private_dir) {
            log::error!("wallet bridge socket: can't create {}: {:?}", private_dir, e);
            return;
        }
    }
    let staged = format!("{}/s", private_dir);
    let listener = match UnixListener::bind(&staged) {
        Ok(l) => l,
        Err(e) => {
            log::error!("wallet bridge socket: can't bind {}: {:?}", staged, e);
            let _ = std::fs::remove_dir(&private_dir);
            return;
        }
    };
    let placed = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))
        .and_then(|_| std::fs::rename(&staged, &path));
    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_dir(&private_dir);
    if let Err(e) = placed {
        log::error!("wallet bridge socket: can't place {}: {:?}", path, e);
        return;
    }
    log::info!("wallet bridge socket listening on {}", path);
    fn serve(mut s: UnixStream, actions_conn: xous::CID) {
        loop {
            let (cmd, payload) = match sf::read_request(&mut s) {
                Ok(Some(f)) => f,
                Ok(None) => return,
                Err(e)
                    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
                {
                    return; // idle: let the next client in
                }
                Err(e) => {
                    log::warn!("wallet bridge socket: dropping connection: {:?}", e);
                    return;
                }
            };
            let resp = match cmd {
                sf::CMD_WALLET_REQUEST => wallet_bridge_request(&payload, actions_conn),
                sf::CMD_WALLET_POLL => {
                    wallet_bridge().lock().unwrap_or_else(|e| e.into_inner()).poll(&payload)
                }
                _ => error_response("bad_command"),
            };
            // Same size limit as USB, so the emulator behaves like the device.
            let resp = crypto::bridge::cap_reply(resp);
            if sf::write_response(&mut s, &resp).is_err() {
                return;
            }
        }
    }
    // One connection at a time, on one thread: the hosted runtime does not
    // reclaim thread IDs, so a thread per connection ran out after a few
    // hundred connections. A connection idle for 2 s is closed; clients
    // reconnect (the native host does), and the bridge serves one request at
    // a time anyway.
    thread::spawn(move || {
        for conn in listener.incoming() {
            match conn {
                Ok(s) => {
                    s.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok();
                    serve(s, actions_conn);
                }
                Err(e) => log::warn!("wallet bridge socket: accept failed: {:?}", e),
            }
        }
    });
}

// CTAP2 testing notes:
//
// Set a PIN for a token from the command line: `fido2-token -S /dev/hidraw0`
//
// run our branch and use this to forward the prompts on to the device:
// netcat -k -u -l 6502 > /dev/ttyS0
// use the "autotest" feature to remove some excess prompts that interfere with the test

// the OpenSK code is based off of commit 0db393bd1e9c3901f772b3c2107dbbeb71ff2dc5 from the
// Google OpenSK repository. This commit is dated Jan 4 2023. The initial merge into Xous
// was finished on Jan 27 2023. Any patches to this code base will have to be manually
// applied. Please update the information here to reflect the latest patch status.

/*
UI concept:

  |-----------------|
  |                 |
  | List view       |
  | area            |
  |                 |
  |                 |
  |                 |
  |                 |
  |                 |
  |-----------------|
  | List filter     |
  |-----------------|
  |F1 | F2 | F3 | F4|
  |-----------------|

  F1-F4: switch between functions using F-keys. Functions are:
    - FIDO2   (U2F authenticators)
    - TOTP    (time based authenticators)
    - Vault   (passwords)
    - Prefs   (preferences)
  Tap once to switch to the sub-function.
  Once on the sub-function, tap the corresponding F-key again to raise
  the menu for that sub-function.

  List filter:
    - Any regular keys hit here appear in the search input. It automatically
      filters the content in the list view area to the set of strings that match
      the search input

  Up/down arrow: picks a list view item
  Left/right arrow: moves up or down the list view in pages
  Enter: picks the selected list view
  Select: *alaways* raises system 'main menu'

  Organization:
    - Main thread (vaultux object): "responsive" UI operations - must always be able to respond to redraw commands.
      operates on lists of data shared between main & actions thread
    - Actions thread (actions object): "blocking" UI operations - manages multi-sequence dialog queries, database access
    - Fido thread: handles USB interactions. Can always pop up a dialog box, but it cannot override a dialog-in-progress.
    - Icontray thread: a simple server that serves as a shim between the IME structure and this to create an icontray function
*/

#[derive(Copy, Clone, PartialEq, Eq, Debug, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub enum VaultMode {
    Fido,
    Totp,
    Password,
    #[cfg(feature = "crypto-wallet")]
    Crypto,
}

#[derive(Debug, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone)]
pub struct SelectedEntry {
    pub key_guid: String,
    pub description: String,
    pub mode: VaultMode,
}

const ERR_TIMEOUT_MS: usize = 5000;

/// The kernel lets a process grow its heap to 512 KiB by default. Wallet
/// requests (256 KiB of staged data plus its decoded form) and display packs
/// need more. This only moves the ceiling: RAM is used as the heap grows.
/// Argon2's buffer is not on the heap, see `crypto::kdf_memory`.
#[cfg(feature = "crypto-wallet")]
fn raise_heap_limit() {
    const HEAP_LIMIT: usize = 4 * 1024 * 1024;
    let set = |current| {
        xous::rsyscall(xous::SysCall::AdjustProcessLimit(
            xous::Limits::HeapMaximum as usize,
            current,
            HEAP_LIMIT,
        ))
    };
    // The kernel applies the new limit only if `current` matches; the first
    // call reads it.
    let result = match set(0) {
        Ok(xous::Result::Scalar2(_, current)) if current < HEAP_LIMIT => set(current),
        other => other,
    };
    match result {
        Ok(xous::Result::Scalar2(_, limit)) => log::info!("heap limit: {}", limit),
        other => log::error!("couldn't raise the heap limit: {:?}", other),
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("my PID is {}", xous::process::id());
    #[cfg(feature = "crypto-wallet")]
    raise_heap_limit();

    let xns = xous_names::XousNames::new().unwrap();
    let sid = xous::create_server().unwrap();
    // TODO: fix this so there is a uniform public API for the time server
    let time_conn = xous::connect(xous::SID::from_bytes(b"timeserverpublic").unwrap()).unwrap();
    let conn = xous::connect(sid).unwrap();

    // global shared state between threads.
    let mode = Arc::new(Mutex::new(VaultMode::Fido));
    let item_lists = Arc::new(Mutex::new(ItemLists::new()));
    let action_active = Arc::new(AtomicBool::new(false));
    let allow_host = Arc::new(AtomicBool::new(false));
    let allow_totp_rendering = Arc::new(AtomicBool::new(true));
    // Protects access to the openSK PDDB entries from simultaneous readout on the UX while OpenSK is updating
    // it
    let opensk_mutex = Arc::new(Mutex::new(0));
    // storage for lefty mode
    let lefty_mode = Arc::new(AtomicBool::new(false));

    // spawn the actions server. This is responsible for grooming the UX elements. It
    // has to be in its own thread because it uses blocking modal calls that would cause
    // redraws of the background list to block/fail.
    let actions_sid = xous::create_server().unwrap();
    SELF_CONN.store(conn, Ordering::SeqCst);
    let _ = thread::spawn({
        let main_conn = conn.clone();
        let sid = actions_sid.clone();
        let mode = mode.clone();
        let item_lists = item_lists.clone();
        let action_active = action_active.clone();
        let opensk_mutex = opensk_mutex.clone();
        move || {
            let mut manager =
                crate::actions::ActionManager::new(main_conn, mode, item_lists, action_active, opensk_mutex);
            #[cfg(feature = "crypto-wallet")]
            manager.publish_pack_signers();
            loop {
                let msg = xous::receive_message(sid).unwrap();
                let opcode: Option<ActionOp> = FromPrimitive::from_usize(msg.body.id());
                log::debug!("{:?}", opcode);
                match opcode {
                    Some(ActionOp::MenuAddnew) => {
                        manager.activate();
                        manager.menu_addnew(); // this is responsible for updating the item cache
                        manager.deactivate();
                    }
                    Some(ActionOp::MenuDeleteStage2) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.menu_delete(entry);
                        manager.retrieve_db();
                        manager.deactivate();
                    }
                    Some(ActionOp::MenuEditStage2) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.menu_edit(entry); // this is responsible for updating the item cache
                        manager.deactivate();
                    }
                    Some(ActionOp::MenuUnlockBasis) => {
                        manager.activate();
                        manager.unlock_basis();
                        manager.item_lists.lock().unwrap().clear(VaultMode::Password); // clear the cached item list for passwords (totp/fido are not cached and don't need clearing)
                        manager.retrieve_db();
                        manager.deactivate();
                    }
                    Some(ActionOp::MenuManageBasis) => {
                        manager.activate();
                        manager.manage_basis();
                        manager.item_lists.lock().unwrap().clear(VaultMode::Password); // clear the cached item list for passwords
                        manager.retrieve_db();
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet")]
                    Some(ActionOp::MenuViewAddressStage2) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.menu_view_address_stage2(entry);
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet")]
                    Some(ActionOp::MenuSignMessageStage2) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.menu_sign_message_stage2(entry);
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet-net")]
                    Some(ActionOp::MenuViewGasObjectsStage2) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.menu_view_gas_objects_stage2(entry);
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet-net")]
                    Some(ActionOp::MenuTransferSuiStage2) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.menu_transfer_sui_stage2(entry);
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet-net")]
                    Some(ActionOp::MenuTransferBtcStage2) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.menu_transfer_btc_stage2(entry);
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet-net")]
                    Some(ActionOp::MenuTransferEthStage2) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.menu_transfer_eth_stage2(entry);
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet-net")]
                    Some(ActionOp::MenuSendStage2) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.menu_send_stage2(entry);
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet")]
                    Some(ActionOp::WalletBridgeRequest) => {
                        manager.activate();
                        manager.handle_bridge_request();
                        manager.deactivate();
                    }
                    #[cfg(all(feature = "crypto-wallet", feature = "hosted"))]
                    Some(ActionOp::WalletBridgeSelfTest) => {
                        manager.activate();
                        manager.bridge_self_test();
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet")]
                    Some(ActionOp::MenuConfigureRpc) => {
                        manager.activate();
                        manager.menu_configure_rpc();
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet")]
                    Some(ActionOp::MenuPackSigners) => {
                        manager.activate();
                        manager.menu_pack_signers();
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet")]
                    Some(ActionOp::MenuWalletSettings) => {
                        manager.activate();
                        manager.menu_wallet_settings();
                        manager.deactivate();
                    }
                    #[cfg(feature = "crypto-wallet")]
                    Some(ActionOp::MenuBlindSigning) => {
                        manager.activate();
                        manager.menu_blind_signing();
                        manager.deactivate();
                    }
                    Some(ActionOp::MenuClose) => {
                        // dummy activate/de-activate cycle because we have to trigger a redraw of the
                        // underlying UX
                        manager.activate();
                        manager.deactivate();
                    }
                    Some(ActionOp::UpdateOneItem) => {
                        let buffer =
                            unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                        let entry = buffer.to_original::<SelectedEntry, _>().unwrap();
                        manager.activate();
                        manager.update_db_entry(entry);
                        manager.deactivate();
                    }
                    Some(ActionOp::UpdateMode) => msg_blocking_scalar_unpack!(msg, _, _, _, _, {
                        // the password DBs are now not shared between modes, so no need to re-retrieve it.
                        if manager.is_db_empty() {
                            manager.retrieve_db();
                        }
                        xous::return_scalar(msg.sender, 1).unwrap();
                    }),
                    Some(ActionOp::ReloadDb) => msg_blocking_scalar_unpack!(msg, _, _, _, _, {
                        manager.retrieve_db();
                        xous::return_scalar(msg.sender, 1).unwrap();
                    }),
                    Some(ActionOp::Quit) => {
                        break;
                    }
                    None => {
                        log::error!("msg could not be decoded {:?}", msg);
                    }
                    #[cfg(feature = "vault-testing")]
                    Some(ActionOp::GenerateTests) => {
                        manager.populate_tests();
                        manager.retrieve_db();
                    }
                }
            }
            // safety: server must have no pending blocking messages or lent pages
            unsafe {
                xous::destroy_server(sid).ok();
            }
        }
    });

    let actions_conn = xous::connect(actions_sid).unwrap();

    // Hosted emulator has no USB: expose the wallet bridge on a Unix socket.
    #[cfg(all(feature = "crypto-wallet", feature = "hosted"))]
    spawn_bridge_socket(actions_conn);

    // spawn the FIDO USB->UX update kicker thread. It is responsible for issuing a UX refresh command
    // a few moments after FIDO traffic ceases. The purpose is to get the UX to reflect credential
    // manipulaitons that happen via USB.
    let kicker_sid = xous::create_server().unwrap();
    let kicker_cid = xous::connect(kicker_sid).unwrap();
    // 64-bit elapsed time has to be split into two atomic U32s, because there is no atomic U64 on a 32-bit
    // system :-/
    let kick_target_msb = Arc::new(AtomicU32::new(0));
    let kick_target_lsb = Arc::new(AtomicU32::new(0));
    let kicker_running = Arc::new(AtomicBool::new(false));
    const KICKER_DELAY_MS: u64 = 1500;
    let _ = thread::spawn({
        let main_conn = conn.clone();
        let self_conn = kicker_cid.clone();
        let kicker_running = kicker_running.clone();
        let kick_target_msb = kick_target_msb.clone();
        let kick_target_lsb = kick_target_lsb.clone();
        let mode = mode.clone();
        move || {
            let mut _msg_opt = None;
            let mut _return_type = 0;
            let tt = ticktimer_server::Ticktimer::new().unwrap();
            loop {
                xous::reply_and_receive_next_legacy(kicker_sid, &mut _msg_opt, &mut _return_type).unwrap();
                let now = tt.elapsed_ms();
                let target = ((kick_target_msb.load(Ordering::SeqCst) as u64) << 32)
                    | (kick_target_lsb.load(Ordering::SeqCst)) as u64;
                if now > target {
                    kicker_running.store(false, Ordering::SeqCst);
                    if *mode.lock().unwrap() == VaultMode::Fido {
                        log::debug!("kick!");
                        xous::send_message(
                            main_conn,
                            xous::Message::new_scalar(
                                VaultOp::ReloadDbAndFullRedraw.to_usize().unwrap(),
                                0,
                                0,
                                0,
                                0,
                            ),
                        )
                        .ok();
                    }
                } else {
                    // keep the poll alive until we exhaust our target time
                    tt.sleep_ms(KICKER_DELAY_MS as usize / 2).ok();
                    xous::send_message(
                        self_conn,
                        xous::Message::new_scalar(0, 0, 0, 0, 0), /* only one message type, any message
                                                                   * will wake us up */
                    )
                    .ok();
                }
            }
        }
    });

    // spawn the FIDO2 USB handler
    let _ = thread::spawn({
        let allow_host = allow_host.clone();
        let opensk_mutex = opensk_mutex.clone();
        let conn = conn.clone();
        let lefty_mode = lefty_mode.clone();
        move || {
            let xns = xous_names::XousNames::new().unwrap();
            let mut vendor_session = VendorSession::default();
            let tt = ticktimer_server::Ticktimer::new().unwrap();
            // block until the PDDB is mounted
            let pddb = pddb::Pddb::new();
            pddb.is_mounted_blocking();
            // Attempt a migration, if necessary. If none is necessary this call is fairly lightweight.
            match crate::migration_v1::migrate(&pddb) {
                Ok(_) => {}
                Err(e) => {
                    log::warn!("Migration encountered errors! {:?}", e);
                    let modals = modals::Modals::new(&xns).unwrap();
                    modals
                        .show_notification(
                            &format!("{}\n{:?}", t!("vault.migration_error", locales::LANG), e),
                            None,
                        )
                        .ok();
                }
            };

            let env = XousEnv::new(conn, lefty_mode); // lefty_mode is now owned by env
            // only run the main loop if the SoC is compatible
            if env.is_soc_compatible() {
                let mut ctap = vault::Ctap::new(env, Instant::now());
                loop {
                    match ctap.env().main_hid_connection().u2f_wait_incoming() {
                        Ok(msg) => {
                            ctap.update_timeouts(Instant::now());
                            let mut mutex = Some(opensk_mutex.lock().unwrap());
                            log::trace!("Received U2F packet");
                            let typed_reply =
                                ctap.process_hid_packet(&msg.packet, Transport::MainHid, Instant::now());
                            match typed_reply {
                                HidIterType::Ctap(reply) => {
                                    for pkt_reply in reply {
                                        let mut reply = RawFidoReport::default();
                                        reply.packet.copy_from_slice(&pkt_reply);
                                        let status = ctap.env().main_hid_connection().u2f_send(reply);
                                        match status {
                                            Ok(()) => {
                                                log::trace!("Sent U2F packet");
                                            }
                                            Err(e) => {
                                                log::error!("Error sending U2F packet: {:?}", e);
                                            }
                                        }
                                    }
                                }
                                HidIterType::Vendor(msg) => {
                                    #[cfg(feature = "crypto-wallet")]
                                    let bridge_reply = {
                                        use vault::ctap::hid::CtapHidCommand;
                                        if matches!(
                                            msg.cmd,
                                            CtapHidCommand::WalletRequest | CtapHidCommand::WalletPoll
                                        ) {
                                            // The wallet bridge never touches OpenSK state: don't
                                            // hold the FIDO lock while parsing host payloads.
                                            drop(mutex.take());
                                        }
                                        handle_wallet_vendor(&msg, actions_conn)
                                    };
                                    #[cfg(not(feature = "crypto-wallet"))]
                                    let bridge_reply: Option<
                                        vault::ctap::hid::send::HidPacketIterator,
                                    > = None;
                                    let reply = if let Some(r) = bridge_reply {
                                        r
                                    } else {
                                        match vendor_commands::handle_vendor_data(
                                            msg.cmd as u8,
                                            msg.cid,
                                            msg.payload,
                                            &mut vendor_session,
                                        ) {
                                            Ok(return_payload) => {
                                                // if None, this means we've finished parsing all that
                                                // was needed, and we handle/respond with real data

                                                match return_payload {
                                                    Some(data) => data,
                                                    None => {
                                                        log::debug!("starting processing of vendor data...");
                                                        let resp = vendor_commands::handle_vendor_command(
                                                            &mut vendor_session,
                                                            allow_host.load(Ordering::SeqCst),
                                                        );
                                                        log::debug!("finished processing of vendor data!");

                                                        match vendor_session.is_backup() {
                                                            true => {
                                                                if vendor_session.has_backup_data() {
                                                                    resp
                                                                } else {
                                                                    vendor_session = VendorSession::default();
                                                                    resp
                                                                }
                                                            }
                                                            false => {
                                                                vendor_session = VendorSession::default();
                                                                resp
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            Err(session_error) => {
                                                // reset the session
                                                vendor_session = VendorSession::default();

                                                session_error.ctaphid_error(msg.cid)
                                            }
                                        }
                                    };
                                    for pkt_reply in reply {
                                        let mut reply = RawFidoReport::default();
                                        reply.packet.copy_from_slice(&pkt_reply);
                                        let status = ctap.env().main_hid_connection().u2f_send(reply);
                                        match status {
                                            Ok(()) => {
                                                log::trace!("Sent U2F packet");
                                            }
                                            Err(e) => {
                                                log::error!("Error sending U2F packet: {:?}", e);
                                            }
                                        }
                                    }
                                }
                            }
                            drop(mutex);
                        }
                        Err(e) => match e {
                            _ => {
                                log::warn!("FIDO listener got an error: {:?}", e);
                            }
                        },
                    }
                    // note the traffic to a UX kicker. After KICKER_DELAY_MS of no USB activity, a redraw
                    // will be issued.
                    let target = tt.elapsed_ms() + KICKER_DELAY_MS;
                    if !kicker_running.swap(true, Ordering::SeqCst) {
                        // update the MSB first, so in case of rollover the only negative effect is we wait an
                        // extra KICKER_DELAY_MS
                        kick_target_msb.store((target >> 32) as u32, Ordering::SeqCst);
                        kick_target_lsb.store(target as u32, Ordering::SeqCst);
                        // kick the kicker!
                        xous::send_message(
                            kicker_cid,
                            xous::Message::new_scalar(0, 0, 0, 0, 0), /* only one message type, any
                                                                       * message will do */
                        )
                        .ok();
                    } else {
                        kick_target_msb.store((target >> 32) as u32, Ordering::SeqCst);
                        kick_target_lsb.store(target as u32, Ordering::SeqCst);
                    }
                }
            } else {
                log::warn!(
                    "SoC rev is incompatible with USB HID operations, the U2F/FIDO2 server is not started"
                );
            }
        }
    });

    // spawn the icontray handler
    let _ = thread::spawn({
        move || {
            crate::ux::icontray::icontray_server(conn);
        }
    });
    // spawn the TOTP pumper
    let pump_sid = xous::create_server().unwrap();
    crate::totp::pumper(mode.clone(), pump_sid, conn, allow_totp_rendering.clone());
    let pump_conn = xous::connect(pump_sid).unwrap();

    let menu_sid = xous::create_server().unwrap();
    let menu_mgr = submenu::create_submenu(conn, actions_conn, menu_sid);

    // this will block all initialization until the prereqs are met
    let (token, mut allow_redraw) = prereqs::prereqs(sid, time_conn);
    let mut vaultux = VaultUx::new(
        token,
        &xns,
        sid,
        menu_mgr,
        actions_conn,
        mode.clone(),
        item_lists.clone(),
        action_active.clone(),
    );
    vaultux.update_mode();
    vaultux.get_glyph_style();

    // starts a thread to keep NTP up-to-date
    ntp_updater(time_conn);

    // gets the user preferences that configure vault
    let prefs = userprefs::Manager::new();
    let mut autotype_delay_ms = prefs.autotype_rate_or_value(30).unwrap();
    vaultux.set_autotype_delay_ms(autotype_delay_ms);
    lefty_mode.store(prefs.lefty_mode_or_value(false).unwrap(), Ordering::SeqCst);

    let modals = modals::Modals::new(&xns).unwrap();
    let tt = ticktimer_server::Ticktimer::new().unwrap();
    let mut first_time = true;
    loop {
        let msg = xous::receive_message(sid).unwrap();
        let opcode: Option<VaultOp> = FromPrimitive::from_usize(msg.body.id());
        log::debug!("{:?}", opcode);
        match opcode {
            Some(VaultOp::IncrementalLine) => {
                if action_active.load(Ordering::SeqCst) {
                    log::trace!("action active, skipping incremental input");
                    send_message(conn, Message::new_scalar(VaultOp::Redraw.to_usize().unwrap(), 0, 0, 0, 0))
                        .ok();
                    continue;
                }
                let buffer = unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                let s = buffer.as_flat::<String, _>().unwrap();
                log::debug!("Incremental input: {}", s.as_str());
                vaultux.input(s.as_str()).expect("Vault couldn't accept input string");
                send_message(conn, Message::new_scalar(VaultOp::Redraw.to_usize().unwrap(), 0, 0, 0, 0)).ok();
            }
            Some(VaultOp::Line) => {
                if action_active.load(Ordering::SeqCst) {
                    log::trace!("action active, skipping line input");
                    send_message(conn, Message::new_scalar(VaultOp::Redraw.to_usize().unwrap(), 0, 0, 0, 0))
                        .ok();
                    continue;
                }
                let buffer = unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                let s = buffer.as_flat::<String, _>().unwrap();
                log::debug!("vaultux got input line: {}", s.as_str());
                match s.as_str() {
                    "\u{0011}" => {
                        *mode.lock().unwrap() = VaultMode::Fido;
                        send_message(
                            actions_conn,
                            Message::new_blocking_scalar(
                                ActionOp::UpdateMode.to_usize().unwrap(),
                                0,
                                0,
                                0,
                                0,
                            ),
                        )
                        .ok();
                        vaultux.update_mode();
                    }
                    "\u{0012}" => {
                        *mode.lock().unwrap() = VaultMode::Totp;
                        send_message(
                            actions_conn,
                            Message::new_blocking_scalar(
                                ActionOp::UpdateMode.to_usize().unwrap(),
                                0,
                                0,
                                0,
                                0,
                            ),
                        )
                        .ok();
                        vaultux.update_mode();
                        // this will start a periodic pump to keep the UX updating
                        send_message(
                            pump_conn,
                            Message::new_scalar(totp::PumpOp::Pump.to_usize().unwrap(), 0, 0, 0, 0),
                        )
                        .ok();
                    }
                    "\u{0013}" => {
                        *mode.lock().unwrap() = VaultMode::Password;
                        send_message(
                            actions_conn,
                            Message::new_blocking_scalar(
                                ActionOp::UpdateMode.to_usize().unwrap(),
                                0,
                                0,
                                0,
                                0,
                            ),
                        )
                        .ok();
                        vaultux.update_mode();
                    }
                    #[cfg(feature = "crypto-wallet")]
                    "\u{0014}" => {
                        *mode.lock().unwrap() = VaultMode::Crypto;
                        send_message(
                            actions_conn,
                            Message::new_blocking_scalar(
                                ActionOp::UpdateMode.to_usize().unwrap(),
                                0,
                                0,
                                0,
                                0,
                            ),
                        )
                        .ok();
                        vaultux.update_mode();
                    }
                    #[cfg(not(feature = "crypto-wallet"))]
                    "\u{0014}" => {
                        vaultux.raise_menu();
                    }
                    "↓" => {
                        vaultux.nav(NavDir::Down);
                    }
                    "↑" => {
                        vaultux.nav(NavDir::Up);
                    }
                    "←" => {
                        vaultux.nav(NavDir::PageUp);
                    }
                    "→" => {
                        vaultux.nav(NavDir::PageDown);
                    }
                    _ => {
                        // someone hit enter. The string is the whole search query, but what we care is that
                        // someone hit enter.
                        vaultux.raise_menu();
                    }
                }
                send_message(conn, Message::new_scalar(VaultOp::Redraw.to_usize().unwrap(), 0, 0, 0, 0)).ok();
            }
            Some(VaultOp::Redraw) => {
                if allow_redraw {
                    vaultux.redraw().expect("Vault couldn't redraw");
                }
            }
            Some(VaultOp::FullRedraw) => {
                vaultux.update_mode();
                if allow_redraw {
                    vaultux.redraw().expect("Vault couldn't redraw");
                }
            }
            Some(VaultOp::ReloadDbAndFullRedraw) => {
                send_message(
                    actions_conn,
                    Message::new_blocking_scalar(ActionOp::ReloadDb.to_usize().unwrap(), 0, 0, 0, 0),
                )
                .ok();
                vaultux.update_mode();
                if allow_redraw {
                    vaultux.redraw().expect("Vault couldn't redraw");
                }
            }
            Some(VaultOp::BasisChange) => {
                vaultux.basis_change();
                // this set of calls will effectively force a reload of any UX data
                *mode.lock().unwrap() = VaultMode::Fido;
                send_message(
                    actions_conn,
                    Message::new_blocking_scalar(ActionOp::ReloadDb.to_usize().unwrap(), 0, 0, 0, 0),
                )
                .ok();
                vaultux.update_mode();
                vaultux.input("").unwrap();
                send_message(conn, Message::new_scalar(VaultOp::Redraw.to_usize().unwrap(), 0, 0, 0, 0)).ok();
            }
            Some(VaultOp::ChangeFocus) => xous::msg_scalar_unpack!(msg, new_state_code, _, _, _, {
                let new_state = gam::FocusState::convert_focus_change(new_state_code);
                vaultux.change_focus_to(&new_state);
                log::debug!("change focus: {:?}", new_state);
                match new_state {
                    gam::FocusState::Background => {
                        allow_redraw = false;
                    }
                    gam::FocusState::Foreground => {
                        // HID is always selected if the vault is foregrounded
                        vaultux.ensure_hid();
                        allow_redraw = true;
                        if first_time {
                            // Populate the initial fields, just the first time
                            send_message(
                                actions_conn,
                                Message::new_blocking_scalar(
                                    ActionOp::UpdateMode.to_usize().unwrap(),
                                    0,
                                    0,
                                    0,
                                    0,
                                ),
                            )
                            .ok();
                            vaultux.update_mode();
                            first_time = false;
                        }
                    }
                }
            }),
            Some(VaultOp::MenuChangeFont) => {
                for item in FONT_LIST {
                    modals.add_list_item(item).expect("couldn't build radio item list");
                }
                allow_totp_rendering.store(false, Ordering::SeqCst);
                match modals.get_radiobutton(t!("vault.select_font", locales::LANG)) {
                    Ok(style) => {
                        vaultux.set_glyph_style(name_to_style(&style).unwrap_or(DEFAULT_FONT));
                    }
                    _ => log::error!("get_radiobutton failed"),
                }
                allow_totp_rendering.store(true, Ordering::SeqCst);
                vaultux.update_mode();
            }
            Some(VaultOp::MenuAutotype) => msg_scalar_unpack!(msg, select_username, _, _, _, {
                allow_totp_rendering.store(false, Ordering::SeqCst);
                modals.dynamic_notification(Some(t!("vault.autotyping", locales::LANG)), None).ok();
                match vaultux.autotype(select_username == 1) {
                    Err(xous::Error::UseBeforeInit) => {
                        // USB not plugged in
                        modals
                            .dynamic_notification_update(
                                Some(t!("vault.error.usb_error", locales::LANG)),
                                None,
                            )
                            .ok();
                        tt.sleep_ms(ERR_TIMEOUT_MS).unwrap();
                    }
                    Err(xous::Error::InvalidString) => {
                        // deserialzation error
                        modals
                            .dynamic_notification_update(
                                Some(t!("vault.error.record_error", locales::LANG)),
                                None,
                            )
                            .ok();
                        tt.sleep_ms(ERR_TIMEOUT_MS).unwrap();
                    }
                    Err(xous::Error::ProcessNotFound) => {
                        // key or dictionary not found
                        modals
                            .dynamic_notification_update(
                                Some(t!("vault.error.not_found", locales::LANG)),
                                None,
                            )
                            .ok();
                        tt.sleep_ms(ERR_TIMEOUT_MS).unwrap();
                    }
                    Err(xous::Error::InvalidPID) => {
                        // nothing was selected
                        modals
                            .dynamic_notification_update(
                                Some(t!("vault.error.nothing_selected", locales::LANG)),
                                None,
                            )
                            .ok();
                        tt.sleep_ms(ERR_TIMEOUT_MS).unwrap();
                    }
                    Err(xous::Error::OutOfMemory) => {
                        // trouble updating the key
                        modals
                            .dynamic_notification_update(
                                Some(t!("vault.error.update_error", locales::LANG)),
                                None,
                            )
                            .ok();
                        tt.sleep_ms(ERR_TIMEOUT_MS).unwrap();
                    }
                    Ok(_) => {}
                    Err(e) => {
                        // unknown error
                        modals
                            .dynamic_notification(
                                Some(&format!(
                                    "{}\n{:?}",
                                    t!("vault.error.internal_error", locales::LANG),
                                    e
                                )),
                                None,
                            )
                            .ok();
                        tt.sleep_ms(ERR_TIMEOUT_MS).unwrap();
                    }
                }
                modals.dynamic_notification_close().ok();
                allow_totp_rendering.store(true, Ordering::SeqCst);
                // force the one entry to update its UX cache so that the autotype time increments up
                if let Some(entry) = vaultux.selected_entry() {
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::UpdateOneItem.to_u32().unwrap())
                        .expect("messaging error");
                }
            }),
            Some(VaultOp::MenuDeleteStage1) => {
                // stage 1 happens here because the filtered list and selection entry are in the responsive UX
                // section.
                if let Some(entry) = vaultux.selected_entry() {
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::MenuDeleteStage2.to_u32().unwrap())
                        .expect("messaging error");
                } else {
                    allow_totp_rendering.store(false, Ordering::SeqCst);
                    // this will block redraws
                    modals.show_notification(t!("vault.error.nothing_selected", locales::LANG), None).ok();
                    allow_totp_rendering.store(true, Ordering::SeqCst);
                }
            }
            Some(VaultOp::MenuEditStage1) => {
                // stage 1 happens here because the filtered list and selection entry are in the responsive UX
                // section.
                log::debug!("selecting entry for edit");
                if let Some(entry) = vaultux.selected_entry() {
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::MenuEditStage2.to_u32().unwrap())
                        .expect("messaging error");
                } else {
                    // this will block redraws
                    allow_totp_rendering.store(false, Ordering::SeqCst);
                    modals.show_notification(t!("vault.error.nothing_selected", locales::LANG), None).ok();
                    allow_totp_rendering.store(true, Ordering::SeqCst);
                }
            }
            #[cfg(feature = "crypto-wallet")]
            Some(VaultOp::MenuViewAddressStage1) => {
                // stage 1 happens here because the filtered list and selection entry are in the responsive UX
                // section.
                log::info!("***CRYPTO*** View Address Stage 1 - selecting entry");
                if let Some(entry) = vaultux.selected_entry() {
                    log::info!("***CRYPTO*** Entry selected: {} (mode: {:?})", entry.description, entry.mode);
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::MenuViewAddressStage2.to_u32().unwrap())
                        .expect("messaging error");
                    log::info!("***CRYPTO*** Sent to Stage 2 handler");
                } else {
                    log::info!("***CRYPTO*** No entry selected!");
                    // this will block redraws
                    allow_totp_rendering.store(false, Ordering::SeqCst);
                    modals.show_notification(t!("vault.error.nothing_selected", locales::LANG), None).ok();
                    allow_totp_rendering.store(true, Ordering::SeqCst);
                }
            }
            #[cfg(feature = "crypto-wallet")]
            Some(VaultOp::MenuSignMessageStage1) => {
                // stage 1 happens here because the filtered list and selection entry are in the responsive UX
                // section.
                log::info!("***CRYPTO*** Sign Message Stage 1 - selecting entry");
                if let Some(entry) = vaultux.selected_entry() {
                    log::info!("***CRYPTO*** Entry selected: {} (mode: {:?})", entry.description, entry.mode);
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::MenuSignMessageStage2.to_u32().unwrap())
                        .expect("messaging error");
                    log::info!("***CRYPTO*** Sent to Stage 2 handler");
                } else {
                    log::info!("***CRYPTO*** No entry selected!");
                    // this will block redraws
                    allow_totp_rendering.store(false, Ordering::SeqCst);
                    modals.show_notification(t!("vault.error.nothing_selected", locales::LANG), None).ok();
                    allow_totp_rendering.store(true, Ordering::SeqCst);
                }
            }
            #[cfg(feature = "crypto-wallet-net")]
            Some(VaultOp::MenuViewGasObjectsStage1) => {
                // stage 1 happens here because the filtered list and selection entry are in the responsive UX
                // section.
                log::info!("***CRYPTO*** View Gas Objects Stage 1 - selecting entry");
                if let Some(entry) = vaultux.selected_entry() {
                    log::info!("***CRYPTO*** Entry selected: {} (mode: {:?})", entry.description, entry.mode);
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::MenuViewGasObjectsStage2.to_u32().unwrap())
                        .expect("messaging error");
                    log::info!("***CRYPTO*** Sent to Stage 2 handler");
                } else {
                    log::info!("***CRYPTO*** No entry selected!");
                    // this will block redraws
                    allow_totp_rendering.store(false, Ordering::SeqCst);
                    modals.show_notification(t!("vault.error.nothing_selected", locales::LANG), None).ok();
                    allow_totp_rendering.store(true, Ordering::SeqCst);
                }
            }
            #[cfg(feature = "crypto-wallet-net")]
            Some(VaultOp::MenuTransferSuiStage1) => {
                // stage 1 happens here because the filtered list and selection entry are in the responsive UX
                // section.
                log::info!("***CRYPTO*** Transfer SUI Stage 1 - selecting entry");
                if let Some(entry) = vaultux.selected_entry() {
                    log::info!("***CRYPTO*** Entry selected: {} (mode: {:?})", entry.description, entry.mode);
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::MenuTransferSuiStage2.to_u32().unwrap())
                        .expect("messaging error");
                    log::info!("***CRYPTO*** Sent to Stage 2 handler");
                } else {
                    log::info!("***CRYPTO*** No entry selected!");
                    // this will block redraws
                    allow_totp_rendering.store(false, Ordering::SeqCst);
                    modals.show_notification(t!("vault.error.nothing_selected", locales::LANG), None).ok();
                    allow_totp_rendering.store(true, Ordering::SeqCst);
                }
            }
            #[cfg(feature = "crypto-wallet-net")]
            Some(VaultOp::MenuTransferBtcStage1) => {
                if let Some(entry) = vaultux.selected_entry() {
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::MenuTransferBtcStage2.to_u32().unwrap())
                        .expect("messaging error");
                } else {
                    allow_totp_rendering.store(false, Ordering::SeqCst);
                    modals.show_notification(t!("vault.error.nothing_selected", locales::LANG), None).ok();
                    allow_totp_rendering.store(true, Ordering::SeqCst);
                }
            }
            #[cfg(feature = "crypto-wallet-net")]
            Some(VaultOp::MenuSendStage1) => {
                if let Some(entry) = vaultux.selected_entry() {
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::MenuSendStage2.to_u32().unwrap())
                        .expect("messaging error");
                } else {
                    allow_totp_rendering.store(false, Ordering::SeqCst);
                    modals.show_notification(t!("vault.error.nothing_selected", locales::LANG), None).ok();
                    allow_totp_rendering.store(true, Ordering::SeqCst);
                }
            }
            #[cfg(feature = "crypto-wallet-net")]
            Some(VaultOp::MenuTransferEthStage1) => {
                // Stage 1 runs here because the selection lives in the responsive UX thread.
                if let Some(entry) = vaultux.selected_entry() {
                    let buf = Buffer::into_buf(entry).expect("IPC error");
                    buf.send(actions_conn, ActionOp::MenuTransferEthStage2.to_u32().unwrap())
                        .expect("messaging error");
                } else {
                    allow_totp_rendering.store(false, Ordering::SeqCst);
                    modals.show_notification(t!("vault.error.nothing_selected", locales::LANG), None).ok();
                    allow_totp_rendering.store(true, Ordering::SeqCst);
                }
            }
            Some(VaultOp::MenuReadoutMode) => {
                modals.dynamic_notification(Some(t!("vault.readout_switchover", locales::LANG)), None).ok();
                vaultux.readout_mode(true);
                modals.dynamic_notification_close().ok();

                allow_host.store(true, Ordering::SeqCst);
                allow_totp_rendering.store(false, Ordering::SeqCst);
                modals.show_notification(t!("vault.readout_active", locales::LANG), None).ok();
                allow_host.store(false, Ordering::SeqCst);
                allow_totp_rendering.store(true, Ordering::SeqCst);

                modals.dynamic_notification(Some(t!("vault.readout_switchover", locales::LANG)), None).ok();
                vaultux.readout_mode(false);
                modals.dynamic_notification_close().ok();

                xous::send_message(
                    conn,
                    xous::Message::new_scalar(VaultOp::ReloadDbAndFullRedraw.to_usize().unwrap(), 0, 0, 0, 0),
                )
                .ok();
            }
            Some(VaultOp::MenuAutotypeRate) => {
                let cv = {
                    let mut rate = prefs.autotype_rate_or_default().unwrap();
                    if rate == 0 {
                        rate = 30;
                    }
                    rate
                };
                let raw = modals
                    .alert_builder(t!("prefs.autotype_rate_in_ms", locales::LANG))
                    .field(
                        Some(cv.to_string()),
                        Some(|tf| match tf.as_str().parse::<usize>() {
                            Ok(_) => None,
                            Err(_) => Some(String::from(t!("prefs.autobacklight_err", locales::LANG))),
                        }),
                    )
                    .build()
                    .unwrap();
                autotype_delay_ms = raw.first().as_str().parse::<usize>().unwrap(); // we know this is a number, we checked with validator;
                prefs.set_autotype_rate(autotype_delay_ms).unwrap();
                vaultux.set_autotype_delay_ms(autotype_delay_ms);
            }
            Some(VaultOp::MenuLeftyMode) => {
                let cv = prefs.lefty_mode_or_default().unwrap();

                modals.add_list(vec![t!("prefs.yes", locales::LANG), t!("prefs.no", locales::LANG)]).unwrap();
                allow_totp_rendering.store(false, Ordering::SeqCst);
                let mode = yes_no_to_bool(
                    modals
                        .get_radiobutton(&format!(
                            "{} {}",
                            t!("prefs.current_setting", locales::LANG),
                            bool_to_yes_no(cv)
                        ))
                        .unwrap()
                        .as_str(),
                );
                allow_totp_rendering.store(true, Ordering::SeqCst);
                prefs.set_lefty_mode(mode).unwrap();
                lefty_mode.store(mode, Ordering::SeqCst);
            }
            Some(VaultOp::Quit) => {
                log::error!("got Quit");
                break;
            }
            Some(VaultOp::Nop) => {}
            _ => {
                log::trace!("got unknown message {:?}", msg);
            }
        }
        log::trace!("reached bottom of main loop");
    }
    // clean up our program
    log::error!("main loop exit, destroying servers");
    xns.unregister_server(sid).unwrap();
    // safety: server must have no pending blocking messages or lent pages
    unsafe {
        xous::destroy_server(sid).unwrap();
    }
    log::trace!("quitting");
    xous::terminate_process(0)
}

fn bool_to_yes_no(val: bool) -> String {
    match val {
        true => t!("prefs.yes", locales::LANG).to_owned(),
        false => t!("prefs.no", locales::LANG).to_owned(),
    }
}
fn yes_no_to_bool(val: &str) -> bool {
    if val == t!("prefs.yes", locales::LANG) {
        true
    } else if val == t!("prefs.no", locales::LANG) {
        false
    } else {
        unreachable!("cannot go here!");
    }
}
