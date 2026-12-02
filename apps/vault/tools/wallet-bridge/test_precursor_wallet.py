"""Offline tests for precursor_wallet.py against a fake device that follows
the bridge protocol (no hardware needed): python3 -m unittest discover"""

import json
import unittest

import precursor_wallet as pw


class FakeDevice:
    """Mimics the device: queues one request, completes it after N polls."""

    def __init__(self, outcome, polls_before_done=2):
        self.outcome = outcome
        self.polls_left = polls_before_done
        self.pending = None
        self.seen = []
        self.blobs = {}

    def call(self, cmd, data):
        req = json.loads(data)
        self.seen.append((cmd, req))
        if cmd == pw.WALLET_REQUEST:
            if req["method"] == "get_info":
                return json.dumps({"v": 1, "status": "ok", "result": {"device": "precursor"}}).encode()
            if req["method"] == "blob_put":
                p = req["params"]
                buf = self.blobs.setdefault(p["blob"], b"")
                assert p["offset"] == len(buf), "out of order"
                buf += __import__("base64").b64decode(p["data_b64"])
                self.blobs[p["blob"]] = buf
                if len(buf) == p["total"]:
                    assert __import__("hashlib").sha256(buf).hexdigest() == p["blob"]
                return json.dumps({"v": 2, "status": "ok", "result": {"received": len(buf)}}).encode()
            assert len(data) <= pw.MAX_MESSAGE, "request too large for one CTAPHID message"
            if self.pending is not None:
                return json.dumps({"v": 1, "status": "error", "error": "busy"}).encode()
            self.pending = 77
            return json.dumps({"v": 1, "status": "pending", "request": 77}).encode()
        if cmd == pw.WALLET_POLL:
            if req.get("request") != self.pending:
                return json.dumps({"v": 1, "status": "error", "error": "unknown_request"}).encode()
            if self.polls_left > 0:
                self.polls_left -= 1
                return json.dumps({"v": 1, "status": "pending"}).encode()
            self.pending = None
            return json.dumps(dict({"v": 1}, **self.outcome)).encode()
        raise AssertionError("unexpected cmd %x" % cmd)


class BridgeTests(unittest.TestCase):
    def bridge(self, outcome, polls=2):
        dev = FakeDevice(outcome, polls)
        return pw.WalletBridge(dev, poll_interval=0), dev

    def test_info_is_immediate(self):
        b, dev = self.bridge({})
        self.assertEqual(b.get_info()["device"], "precursor")
        self.assertEqual(len(dev.seen), 1)

    def test_sign_message_polls_until_ok(self):
        b, dev = self.bridge({"status": "ok", "result": {"signature": "0xabc"}}, polls=3)
        out = b.sign_message("eth", b"hello", origin="https://x.org")
        self.assertEqual(out["signature"], "0xabc")
        req = dev.seen[0][1]
        self.assertEqual(req["params"]["message_hex"], "0x68656c6c6f")
        self.assertEqual(req["origin"], "https://x.org")
        self.assertEqual(sum(1 for c, _ in dev.seen if c == pw.WALLET_POLL), 4)

    def test_rejected(self):
        b, _ = self.bridge({"status": "rejected"})
        with self.assertRaisesRegex(pw.BridgeError, "rejected"):
            b.get_accounts("btc")

    def test_device_error(self):
        b, _ = self.bridge({"status": "error", "error": "no_wallet"})
        with self.assertRaisesRegex(pw.BridgeError, "no_wallet"):
            b.sign_typed_data({"types": {}})

    def test_timeout(self):
        b, _ = self.bridge({"status": "ok", "result": {}}, polls=10**9)
        with self.assertRaisesRegex(pw.BridgeError, "timed out"):
            b.request("get_accounts", {"chain": "eth"}, timeout=0.01)

    def test_sign_transaction_small_is_inline(self):
        b, dev = self.bridge({"status": "ok", "result": {"raw_tx": "0x02"}})
        b.sign_transaction("eth", bytes.fromhex("02c0"))
        req = dev.seen[0][1]
        self.assertEqual(req["v"], 2)
        self.assertEqual(req["params"]["tx_hex"], "0x02c0")

    def test_sign_transaction_large_uses_blobs(self):
        b, dev = self.bridge({"status": "ok", "result": {"signature": "x"}})
        tx = bytes(range(256)) * 60  # 15 KiB
        objs = [b"\x01" * 3000, b"\x02" * 3000]
        b.sign_transaction("sui", tx, objs)
        methods = [r["method"] for c, r in dev.seen if c == pw.WALLET_REQUEST]
        self.assertGreater(methods.count("blob_put"), 3)
        final = [r for c, r in dev.seen if c == pw.WALLET_REQUEST and r["method"] == "sign_transaction"][0]
        self.assertIn(final["params"]["blob"], dev.blobs)
        self.assertEqual(dev.blobs[final["params"]["blob"]], tx)
        packed = dev.blobs[final["params"]["objects_blob"]]
        self.assertEqual(packed[:4], (3000).to_bytes(4, "little"))

    def test_pack_install_small_inline_large_blob(self):
        b, dev = self.bridge({"status": "ok", "result": {"installed": 7}})
        b.pack_install(b"\x01" * 100)
        req = dev.seen[0][1]
        self.assertEqual(req["method"], "pack_install")
        self.assertIn("pack_b64", req["params"])
        b, dev = self.bridge({"status": "ok", "result": {"installed": 70}})
        big = bytes(range(256)) * 40
        b.pack_install(big)
        final = [r for c, r in dev.seen if c == pw.WALLET_REQUEST and r["method"] == "pack_install"][0]
        self.assertEqual(dev.blobs[final["params"]["blob"]], big)

    def test_pack_remove_and_signer_params(self):
        b, dev = self.bridge({"status": "ok", "result": {"removed": 1}})
        b.pack_remove("Hashi")
        self.assertEqual(dev.seen[0][1]["params"], {"protocol": "Hashi"})
        b, dev = self.bridge({"status": "ok", "result": {"removed": 3}})
        b.pack_remove()
        self.assertEqual(dev.seen[0][1]["params"], {"all": True})
        b, dev = self.bridge({"status": "ok", "result": {"fingerprint": "ab"}})
        b.signer_add("mine", bytes(32))
        self.assertEqual(dev.seen[0][1]["params"]["pubkey_hex"], "00" * 32)


class SocketTransportTests(unittest.TestCase):
    """--socket framing against a real Unix socket served by a thread that
    forwards to FakeDevice (cmd u8 || len u32 LE || payload / len u32 LE || payload)."""

    def serve(self, dev, path):
        import socket
        import struct
        import threading

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(1)
        frames = []

        def recv_exact(c, n):
            buf = b""
            while len(buf) < n:
                chunk = c.recv(n - len(buf))
                if not chunk:
                    return None
                buf += chunk
            return buf

        def run():
            c, _ = srv.accept()
            with c:
                while True:
                    hdr = recv_exact(c, 5)
                    if hdr is None:
                        break
                    cmd, n = hdr[0], struct.unpack("<I", hdr[1:])[0]
                    payload = recv_exact(c, n)
                    frames.append((cmd, n))
                    resp = dev.call(cmd, payload)
                    c.sendall(struct.pack("<I", len(resp)) + resp)
            srv.close()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, frames

    def test_socket_round_trips(self):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bridge.sock")
            dev = FakeDevice({"status": "ok", "result": {"accounts": ["0xabc"], "public_keys": ["02" + "11" * 32]}})
            t, frames = self.serve(dev, path)
            sd = pw.SocketDevice(path)
            b = pw.WalletBridge(sd, poll_interval=0)
            self.assertEqual(b.get_info()["device"], "precursor")
            out = b.get_accounts("sui")
            self.assertEqual(out["accounts"], ["0xabc"])
            sd.close()
            t.join(5)
            cmds = [c for c, _ in frames]
            # info, request, then polls - all on one connection
            self.assertEqual(cmds[:2], [pw.WALLET_REQUEST, pw.WALLET_REQUEST])
            self.assertEqual(set(cmds[2:]), {pw.WALLET_POLL})
            self.assertEqual(len(cmds), 2 + 3)

    def test_socket_missing(self):
        with self.assertRaisesRegex(pw.BridgeError, "can't connect"):
            pw.SocketDevice("/nonexistent/vault-bridge.sock")

    def test_cli_socket_flag(self):
        import contextlib
        import io
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s")
            t, _ = self.serve(FakeDevice({}), path)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = pw.main(["--socket", path, "info"])
            t.join(5)
            self.assertEqual(rc, 0)
            self.assertIn("precursor", buf.getvalue())
            # bare `--socket <command>` uses $VAULT_BRIDGE_SOCK / the default path
            os.environ["VAULT_BRIDGE_SOCK"] = path = os.path.join(d, "s2")
            try:
                t, _ = self.serve(FakeDevice({}), path)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(pw.main(["--socket", "info"]), 0)
                t.join(5)
            finally:
                del os.environ["VAULT_BRIDGE_SOCK"]


if __name__ == "__main__":
    unittest.main()
