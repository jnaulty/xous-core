#!/usr/bin/env python3
"""Host client for the Precursor vault wallet bridge (protocol v1).

Talks to the vault app over its FIDO USB HID interface using two CTAPHID
vendor commands (see apps/vault/src/crypto/bridge.rs):

  0x75 WALLET_REQUEST  JSON request  -> immediate result or {"status":"pending","request":id}
  0x76 WALLET_POLL     {"request":id} -> pending | ok | rejected | error

Every request needs approval (and the wallet password) on the device, so this
client submits, then polls until the user acts.

Usage:
  precursor_wallet.py info
  precursor_wallet.py accounts --chain eth|btc|sui
  precursor_wallet.py sign-message --chain eth|btc|sui "text" [--format bip322|legacy] [--hex]
  precursor_wallet.py sign-typed-data typed_data.json
Common options: --origin https://example.org  (shown on the device, marked unverified)
                --timeout 300
                --socket [PATH]  hosted emulator over its Unix socket instead of USB
                                 (default $VAULT_BRIDGE_SOCK or $XDG_RUNTIME_DIR/vault-bridge.sock)

Requires: pip install fido2   (python-fido2 0.9+ or 2.x; not needed with --socket)
"""

import argparse
import base64
import hashlib
import json
import os
import struct
import sys
import time

WALLET_REQUEST = 0x75
WALLET_POLL = 0x76
PROTOCOL_VERSION = 2
# Largest JSON document per CTAPHID message; bigger payloads go through blob_put.
MAX_MESSAGE = 7609
# Raw bytes per blob_put chunk (base64 grows them by 4/3; leaves room for JSON).
BLOB_CHUNK = 5000


class BridgeError(Exception):
    pass


def find_device():
    from fido2.hid import CtapHidDevice

    devices = list(CtapHidDevice.list_devices())
    if not devices:
        raise BridgeError("no FIDO HID device found (is the Precursor plugged in and the vault app running?)")
    # Prefer a device that answers get_info as a Precursor vault.
    for dev in devices:
        try:
            info = json.loads(dev.call(WALLET_REQUEST, _encode({"v": 1, "method": "get_info"})))
            if info.get("result", {}).get("device") == "precursor":
                return dev
        except Exception:
            continue
    raise BridgeError("found FIDO devices, but none answered the wallet bridge (vault app with crypto-wallet?)")


# Same default as the emulator: the per-user runtime dir, else /tmp.
DEFAULT_SOCKET = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/tmp", "vault-bridge.sock")


class SocketDevice:
    """The hosted emulator's bridge socket (no USB there). Same commands and
    payloads as CTAPHID, framed as:
      request:  cmd u8 || len u32 LE || payload
      response: len u32 LE || payload
    """

    def __init__(self, path=None, sock=None):
        import socket

        self.path = path or os.environ.get("VAULT_BRIDGE_SOCK") or DEFAULT_SOCKET
        if sock is None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(self.path)
            except OSError as e:
                sock.close()
                raise BridgeError("can't connect to %s (is the hosted vault running?): %s" % (self.path, e))
        self.sock = sock

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise BridgeError("bridge socket closed by the emulator")
            buf += chunk
        return buf

    def call(self, cmd, data):
        self.sock.sendall(bytes([cmd]) + struct.pack("<I", len(data)) + data)
        (n,) = struct.unpack("<I", self._recv_exact(4))
        return self._recv_exact(n)

    def close(self):
        self.sock.close()


def _encode(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


class WalletBridge:
    def __init__(self, device, poll_interval=0.5):
        self.dev = device
        self.poll_interval = poll_interval

    def _call(self, cmd, obj):
        raw = self.dev.call(cmd, _encode(obj))
        try:
            return json.loads(bytes(raw))
        except ValueError:
            raise BridgeError("device returned non-JSON: %r" % bytes(raw)[:64])

    def request(self, method, params=None, origin=None, timeout=300):
        req = {"v": PROTOCOL_VERSION, "method": method, "params": params or {}}
        if origin:
            req["origin"] = origin
        resp = self._call(WALLET_REQUEST, req)
        status = resp.get("status")
        if status == "ok":
            return resp["result"]
        if status == "error":
            raise BridgeError(resp.get("error", "unknown error"))
        if status != "pending":
            raise BridgeError("unexpected response: %r" % resp)
        rid = resp["request"]
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            time.sleep(self.poll_interval)
            r = self._call(WALLET_POLL, {"v": PROTOCOL_VERSION, "request": rid})
            s = r.get("status")
            if s == "pending":
                continue
            if s == "ok":
                return r["result"]
            if s == "rejected":
                raise BridgeError("rejected on the device")
            raise BridgeError(r.get("error", "unknown error"))
        raise BridgeError("timed out waiting for approval on the device")

    def get_info(self):
        return self.request("get_info")

    def get_accounts(self, chain, **kw):
        return self.request("get_accounts", {"chain": chain}, **kw)

    def show_address(self, chain, address, index=None, change=False, **kw):
        """Ask the device to show one of its own addresses for comparison
        (Bitcoin: optionally receive/change address `index` of the account)."""
        params = {"chain": chain, "address": address}
        if index is not None:
            params["index"] = index
            params["change"] = change
        return self.request("show_address", params, **kw)

    def sign_message(self, chain, message: bytes, fmt=None, **kw):
        params = {"chain": chain, "message_hex": "0x" + message.hex()}
        if fmt:
            params["format"] = fmt
        return self.request("sign_message", params, **kw)

    def sign_typed_data(self, typed_data: dict, **kw):
        return self.request("sign_typed_data", {"chain": "eth", "typed_data": typed_data}, **kw)

    def put_blob(self, data: bytes) -> str:
        """Stage `data` on the device (protocol v2); returns its name."""
        name = hashlib.sha256(data).hexdigest()
        offset = 0
        while True:
            chunk = data[offset : offset + BLOB_CHUNK]
            r = self.request(
                "blob_put",
                {"blob": name, "offset": offset, "total": len(data), "data_b64": base64.b64encode(chunk).decode()},
            )
            offset += len(chunk)
            if r.get("received") != offset:
                raise BridgeError("blob upload out of sync: %r" % r)
            if offset >= len(data):
                return name

    def sign_transaction(self, chain, tx: bytes, objects=None, signer=None, **kw):
        """eth: unsigned EIP-1559 payload (0x02 || rlp). sui: TransactionData
        BCS, plus the owned objects it uses (BCS) so amounts can be shown.
        signer="mldsa65" (sui): sign for the wallet's Ed25519 sender with its
        ML-DSA-65 key (an address alias of the sender)."""
        params = {"chain": chain}
        extra = {"signer": signer} if signer else {}
        params.update(extra)
        if chain == "eth":
            params["tx_hex"] = "0x" + tx.hex()
        else:
            params["tx_b64"] = base64.b64encode(tx).decode()
        if objects:
            params["objects_b64"] = [base64.b64encode(o).decode() for o in objects]
        if len(_encode({"v": PROTOCOL_VERSION, "method": "sign_transaction", "params": params, "origin": kw.get("origin") or ""})) > MAX_MESSAGE:
            params = {"chain": chain, "blob": self.put_blob(tx), **extra}
            if objects:
                packed = b"".join(len(o).to_bytes(4, "little") + o for o in objects)
                params["objects_blob"] = self.put_blob(packed)
        return self.request("sign_transaction", params, **kw)

    def get_xpub(self, account=None, address=None, **kw):
        """BIP-84 account xpub + descriptors (shown and approved on the device)."""
        params = {"chain": "btc"}
        if account is not None:
            params["account"] = account
        if address:
            params["address"] = address
        return self.request("get_xpub", params, **kw)

    def hashi_deposit_address(self, network=None, address=None, **kw):
        """The wallet's Hashi (hBTC) deposit address, derived on the device from
        a signed pack's Hashi keys and the wallet's Sui address (approve on the device)."""
        params = {}
        if network:
            params["network"] = network
        if address:
            params["address"] = address
        return self.request("hashi_deposit_address", params, **kw)

    def sign_psbt(self, psbt: bytes, finalize=True, address=None, **kw):
        """BIP-174 v0 PSBT: the device signs the inputs that pay to its P2WPKH
        key and, if every input is its own, finalizes (tx_hex/txid)."""
        params = {"chain": "btc", "psbt_b64": base64.b64encode(psbt).decode()}
        if not finalize:
            params["finalize"] = False
        if address:
            params["address"] = address
        if len(_encode({"v": PROTOCOL_VERSION, "method": "sign_psbt", "params": params, "origin": kw.get("origin") or ""})) > MAX_MESSAGE:
            params = {k: v for k, v in params.items() if k != "psbt_b64"}
            params["blob"] = self.put_blob(psbt)
        return self.request("sign_psbt", params, **kw)

    # --- display packs (clear-signing spec §2.6) ---------------------------

    def pack_install(self, pack: bytes, **kw):
        """Install a signed display pack (BCS bundle from build_pack.py)."""
        params = {"pack_b64": base64.b64encode(pack).decode()}
        if len(_encode({"v": PROTOCOL_VERSION, "method": "pack_install", "params": params, "origin": kw.get("origin") or ""})) > MAX_MESSAGE:
            params = {"blob": self.put_blob(pack)}
        return self.request("pack_install", params, **kw)

    def pack_list(self, **kw):
        return self.request("pack_list", {}, **kw)

    def pack_remove(self, protocol=None, **kw):
        """Remove one protocol's entries, or all with protocol=None."""
        return self.request("pack_remove", {"protocol": protocol} if protocol else {"all": True}, **kw)

    def signer_add(self, name: str, pubkey: bytes, **kw):
        return self.request("signer_add", {"name": name, "pubkey_hex": pubkey.hex()}, **kw)

    def signer_remove(self, fingerprint: str, **kw):
        return self.request("signer_remove", {"fingerprint": fingerprint}, **kw)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--origin", help="requester shown on the device (unverified)")
    p.add_argument("--timeout", type=float, default=300)
    p.add_argument(
        "--socket",
        nargs="?",
        const="",
        metavar="PATH",
        help="talk to the hosted emulator's Unix socket instead of USB "
        "(default $VAULT_BRIDGE_SOCK or %s)" % DEFAULT_SOCKET,
    )
    sub =p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    a = sub.add_parser("accounts")
    a.add_argument("--chain", required=True, choices=["eth", "btc", "sui", "sui-mldsa65"])
    sa_ = sub.add_parser("show-address", help="show one of the device's addresses on its screen to compare")
    sa_.add_argument("--chain", required=True, choices=["eth", "btc", "sui", "sui-mldsa65"])
    sa_.add_argument("--index", type=int, help="btc: address index below the account")
    sa_.add_argument("--change", action="store_true", help="btc: change address (with --index)")
    sa_.add_argument("address")
    xp = sub.add_parser("xpub", help="export the BIP-84 account xpub and descriptors (approve on the device)")
    xp.add_argument("--account", type=int)
    xp.add_argument("--address", help="pick the wallet by its address")
    hd = sub.add_parser("hashi-deposit", help="Hashi (hBTC) deposit address derived on the device (approve on the device)")
    hd.add_argument("--network", help="expected Bitcoin network (Mainnet, Signet, Regtest)")
    hd.add_argument("--address", help="pick the wallet by its address")
    m = sub.add_parser("sign-message")
    m.add_argument("--chain", required=True, choices=["eth", "btc", "sui", "sui-mldsa65"])
    m.add_argument("--format", choices=["bip322", "legacy"])
    m.add_argument("--hex", action="store_true", help="message argument is hex")
    m.add_argument("message")
    t = sub.add_parser("sign-typed-data")
    t.add_argument("file", help="EIP-712 v4 JSON file ('-' for stdin)")
    x = sub.add_parser("sign-transaction", help="sign (not broadcast) an unsigned transaction")
    x.add_argument("--chain", required=True, choices=["eth", "sui"])
    x.add_argument("tx", help="eth: 0x-hex unsigned EIP-1559 payload; sui: base64 TransactionData")
    x.add_argument("--object", action="append", default=[], help="sui: base64 object BCS (repeatable)")
    x.add_argument("--signer", choices=["mldsa65"], help="sui: sign with the post-quantum key as an address alias of the sender")
    sp = sub.add_parser("sign-psbt", help="sign a BIP-174 PSBT (file: binary or base64; or a base64 string)")
    sp.add_argument("psbt", help="PSBT file (binary or base64 text) or a base64 string")
    sp.add_argument("--no-finalize", action="store_true", help="return partial signatures only")
    sp.add_argument("--address", help="the wallet's BTC address (picks the wallet)")
    pi = sub.add_parser("pack-install", help="install a display pack (.bcs from build_pack.py)")
    pi.add_argument("file")
    sub.add_parser("pack-list")
    pr = sub.add_parser("pack-remove")
    g = pr.add_mutually_exclusive_group(required=True)
    g.add_argument("--protocol")
    g.add_argument("--all", action="store_true")
    sa = sub.add_parser("signer-add", help="(refused by current firmware: add signers on the device, Crypto menu > Wallet settings > Pack signers)")
    sa.add_argument("--name", required=True)
    sa.add_argument("pubkey_hex")
    sr = sub.add_parser("signer-remove")
    sr.add_argument("fingerprint")
    # `--socket info`: argparse would take the command as the socket PATH.
    argv = list(sys.argv[1:] if argv is None else argv)
    for i, a in enumerate(argv[:-1]):
        if a == "--socket" and argv[i + 1] in sub.choices:
            argv[i] = "--socket="
    args = p.parse_args(argv)

    try:
        dev = find_device() if args.socket is None else SocketDevice(args.socket or None)
        bridge = WalletBridge(dev)
        kw = {"origin": args.origin, "timeout": args.timeout}
        if args.cmd == "info":
            out = bridge.get_info()
        elif args.cmd == "accounts":
            out = bridge.get_accounts(args.chain, **kw)
        elif args.cmd == "show-address":
            out = bridge.show_address(args.chain, args.address, args.index, args.change, **kw)
        elif args.cmd == "xpub":
            out = bridge.get_xpub(args.account, args.address, **kw)
        elif args.cmd == "hashi-deposit":
            out = bridge.hashi_deposit_address(args.network, args.address, **kw)
        elif args.cmd == "sign-message":
            msg = bytes.fromhex(args.message.removeprefix("0x")) if args.hex else args.message.encode()
            out = bridge.sign_message(args.chain, msg, args.format, **kw)
        elif args.cmd == "sign-transaction":
            tx = bytes.fromhex(args.tx.removeprefix("0x")) if args.chain == "eth" else base64.b64decode(args.tx)
            objs = [base64.b64decode(o) for o in args.object]
            out = bridge.sign_transaction(args.chain, tx, objs, signer=args.signer, **kw)
        elif args.cmd == "sign-psbt":
            if os.path.exists(args.psbt):
                raw = open(args.psbt, "rb").read()
                psbt = raw if raw.startswith(b"psbt\xff") else base64.b64decode(raw.strip())
            else:
                psbt = base64.b64decode(args.psbt)
            out = bridge.sign_psbt(psbt, finalize=not args.no_finalize, address=args.address, **kw)
        elif args.cmd == "pack-install":
            out = bridge.pack_install(open(args.file, "rb").read(), **kw)
        elif args.cmd == "pack-list":
            out = bridge.pack_list(**kw)
        elif args.cmd == "pack-remove":
            out = bridge.pack_remove(None if args.all else args.protocol, **kw)
        elif args.cmd == "signer-add":
            out = bridge.signer_add(args.name, bytes.fromhex(args.pubkey_hex.removeprefix("0x")), **kw)
        elif args.cmd == "signer-remove":
            out = bridge.signer_remove(args.fingerprint, **kw)
        else:
            f = sys.stdin if args.file == "-" else open(args.file)
            out = bridge.sign_typed_data(json.load(f), **kw)
        print(json.dumps(out, indent=2))
        return 0
    except BridgeError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
