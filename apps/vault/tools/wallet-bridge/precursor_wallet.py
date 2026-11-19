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

Requires: pip install fido2   (python-fido2 0.9+ or 2.x)
"""

import argparse
import json
import sys
import time

WALLET_REQUEST = 0x75
WALLET_POLL = 0x76
PROTOCOL_VERSION = 1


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

    def sign_message(self, chain, message: bytes, fmt=None, **kw):
        params = {"chain": chain, "message_hex": "0x" + message.hex()}
        if fmt:
            params["format"] = fmt
        return self.request("sign_message", params, **kw)

    def sign_typed_data(self, typed_data: dict, **kw):
        return self.request("sign_typed_data", {"chain": "eth", "typed_data": typed_data}, **kw)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--origin", help="requester shown on the device (unverified)")
    p.add_argument("--timeout", type=float, default=300)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    a = sub.add_parser("accounts")
    a.add_argument("--chain", required=True, choices=["eth", "btc", "sui"])
    m = sub.add_parser("sign-message")
    m.add_argument("--chain", required=True, choices=["eth", "btc", "sui"])
    m.add_argument("--format", choices=["bip322", "legacy"])
    m.add_argument("--hex", action="store_true", help="message argument is hex")
    m.add_argument("message")
    t = sub.add_parser("sign-typed-data")
    t.add_argument("file", help="EIP-712 v4 JSON file ('-' for stdin)")
    args = p.parse_args(argv)

    try:
        bridge = WalletBridge(find_device())
        kw = {"origin": args.origin, "timeout": args.timeout}
        if args.cmd == "info":
            out = bridge.get_info()
        elif args.cmd == "accounts":
            out = bridge.get_accounts(args.chain, **kw)
        elif args.cmd == "sign-message":
            msg = bytes.fromhex(args.message.removeprefix("0x")) if args.hex else args.message.encode()
            out = bridge.sign_message(args.chain, msg, args.format, **kw)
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
