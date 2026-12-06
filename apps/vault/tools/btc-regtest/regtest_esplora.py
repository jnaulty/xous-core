#!/usr/bin/env python3
"""A local stand-in for mempool.space, backed by a Bitcoin Core regtest node.

The vault's Bitcoin client (src/crypto/btc/esplora.rs) uses three calls; this
serves exactly those under /api, plus a small explorer and a faucet, so the
hosted emulator can receive and send bitcoin with no internet:

  GET  /api/address/<addr>/utxo     Esplora UTXO list (confirmed + mempool)
  GET  /api/v1/fees/recommended     mempool.space fee shape (fixed, sat/vB)
  POST /api/tx                      broadcast raw hex -> txid; a block is mined
                                    AUTO_MINE_S seconds later
  GET  /api/tx/<txid>/hex           raw transaction (bitcoind needs txindex=1)
  GET  /tx/<txid>, /address/<addr>  explorer pages (HTML)
  POST /faucet?address=A&amount=BTC send from the node's "faucet" wallet, mine 1
  POST /mine?blocks=N               mine N blocks

Stdlib only. Node RPC: --rpc http://demo:demo@127.0.0.1:18443 (bitcoin.conf
in this directory's README). Regtest only: refuses any other chain.
"""
import argparse
import base64
import html
import json
import re
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ARGS = None
SAT = 100_000_000
SCAN_LOCK = threading.Lock()


def rpc(method, *params, wallet=None):
    u = urllib.parse.urlsplit(ARGS.rpc)
    url = f"{u.scheme}://{u.hostname}:{u.port}" + (f"/wallet/{wallet}" if wallet else "")
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "1.0", "id": "x", "method": method, "params": list(params)}).encode())
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{u.username}:{u.password}".encode()).decode())
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            out = json.load(r)
    except urllib.error.HTTPError as e:
        out = json.load(e)
    if out.get("error"):
        raise RuntimeError(out["error"].get("message", str(out["error"])))
    return out["result"]


ADDR_RE = re.compile(r"^[A-Za-z0-9]{14,90}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def mine(n=1):
    addr = rpc("getnewaddress", wallet="faucet")
    return rpc("generatetoaddress", n, addr)


def utxos(address):
    """Confirmed (UTXO set) plus unconfirmed outputs from the mempool."""
    tip = rpc("getblockcount")
    with SCAN_LOCK:  # Bitcoin Core runs one scantxoutset at a time
        scan = rpc("scantxoutset", "start", [f"addr({address})"])
    out = []
    for u in scan["unspents"]:
        h = u["height"]
        blk = rpc("getblockhash", h)
        out.append({"txid": u["txid"], "vout": u["vout"], "value": round(u["amount"] * SAT),
                    "status": {"confirmed": True, "block_height": h, "block_hash": blk,
                               "block_time": rpc("getblockheader", blk)["time"]}})
    spent = set()
    for txid in rpc("getrawmempool"):
        tx = rpc("getrawtransaction", txid, True)
        for i in tx["vin"]:
            spent.add((i.get("txid"), i.get("vout")))
        for o in tx["vout"]:
            if o["scriptPubKey"].get("address") == address:
                out.append({"txid": txid, "vout": o["n"], "value": round(o["value"] * SAT), "status": {"confirmed": False}})
    out = [u for u in out if (u["txid"], u["vout"]) not in spent]
    del tip
    return out


def tx_view(txid):
    tx = rpc("getrawtransaction", txid, True)
    ins = []
    for i in tx["vin"]:
        if "coinbase" in i:
            ins.append(("coinbase", "new coins", None))
            continue
        prev = rpc("getrawtransaction", i["txid"], True)["vout"][i["vout"]]
        ins.append((prev["scriptPubKey"].get("address", "?"), prev["value"], f"{i['txid']}:{i['vout']}"))
    outs = [(o["scriptPubKey"].get("address", o["scriptPubKey"].get("type")), o["value"]) for o in tx["vout"]]
    fee = None
    if all(v[2] for v in ins):
        fee = round(sum(v[1] for v in ins) - sum(o[1] for o in outs), 8)
    return tx, ins, outs, fee


PAGE = """<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>{title}</title><style>
:root{{--bg:#f4f5f2;--fg:#1b1e1a;--mut:#5f665c;--line:#d5d9d1;--acc:#b45309;--ok:#1d7a3e}}
@media (prefers-color-scheme:dark){{:root{{--bg:#151714;--fg:#e6e9e3;--mut:#9ba398;--line:#2d322b;--acc:#f59e0b;--ok:#5fd18a}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:20px/1.5 system-ui,sans-serif;padding:28px max(16px,3vw)}}
h1{{font-size:1.5rem;margin:0 0 4px}} .tag{{display:inline-block;font:600 .75rem system-ui;letter-spacing:.06em;text-transform:uppercase;color:var(--acc)}}
.mono{{font-family:ui-monospace,Menlo,monospace;word-break:break-all}} .mut{{color:var(--mut)}}
table{{border-collapse:collapse;width:100%;max-width:900px;margin-top:12px}} td,th{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{font-size:.8rem;color:var(--mut);font-weight:500}} .ok{{color:var(--ok);font-weight:600}} .amt{{white-space:nowrap;font-variant-numeric:tabular-nums}}
a{{color:inherit}}</style></head><body><div class=tag>Local regtest explorer</div>{body}</body></html>"""


def fmt(btc):
    return f"{btc:.8f} BTC"


def page_tx(txid):
    tx, ins, outs, fee = tx_view(txid)
    conf = tx.get("confirmations", 0)
    status = f'<span class=ok>Confirmed</span> ({conf} confirmation{"s" if conf != 1 else ""})' if conf else "Unconfirmed (in mempool)"
    rows_in = "".join(f'<tr><td class=mono>{html.escape(str(a))}</td><td class=amt>{fmt(v) if isinstance(v, float) else html.escape(str(v))}</td></tr>' for a, v, _ in ins)
    rows_out = "".join(f'<tr><td class=mono><a href="/address/{html.escape(str(a))}">{html.escape(str(a))}</a></td><td class=amt>{fmt(v)}</td></tr>' for a, v in outs)
    body = (f"<h1>Transaction</h1><div class=mono>{html.escape(txid)}</div><p>{status}"
            + (f" · fee {fmt(fee)}" if fee is not None else "") + f" · {tx['vsize']} vB</p>"
            f"<table><tr><th>From</th><th>Amount</th></tr>{rows_in}</table>"
            f"<table><tr><th>To</th><th>Amount</th></tr>{rows_out}</table>")
    return PAGE.format(title=f"tx {txid[:8]}", body=body)


def page_address(addr):
    us = utxos(addr)
    conf = sum(u["value"] for u in us if u["status"]["confirmed"]) / SAT
    unconf = sum(u["value"] for u in us if not u["status"]["confirmed"]) / SAT
    rows = "".join(f'<tr><td class=mono><a href="/tx/{u["txid"]}">{u["txid"]}</a>:{u["vout"]}</td><td class=amt>{fmt(u["value"] / SAT)}</td>'
                   f'<td>{"confirmed" if u["status"]["confirmed"] else "unconfirmed"}</td></tr>' for u in us)
    body = (f"<h1>Address</h1><div class=mono>{html.escape(addr)}</div>"
            f"<p>Balance <b class=amt>{fmt(conf)}</b>" + (f" <span class=mut>(+{fmt(unconf)} unconfirmed)</span>" if unconf else "") + "</p>"
            f"<table><tr><th>Unspent output</th><th>Amount</th><th>Status</th></tr>{rows or '<tr><td colspan=3 class=mut>Nothing yet</td></tr>'}</table>")
    return PAGE.format(title=f"address {addr[:10]}", body=body)


class H(BaseHTTPRequestHandler):
    def log_message(self, fmt_, *a):
        print("[regtest-esplora]", self.command, self.path, flush=True)

    def send(self, code, body, ctype="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Access-Control-Allow-Origin", "*")  # like mempool.space
        self.end_headers()
        self.wfile.write(b)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        p = urllib.parse.urlsplit(self.path).path
        try:
            if m := re.fullmatch(r"/api/address/([^/]+)/utxo", p):
                if not ADDR_RE.match(m.group(1)):
                    return self.send(400, "bad address", "text/plain")
                return self.send(200, json.dumps(utxos(m.group(1))))
            if m := re.fullmatch(r"/api/tx/([0-9a-f]{64})/hex", p):
                # Raw transaction (needs txindex=1): wallets put it in PSBTs
                # as non_witness_utxo, which the Precursor requires.
                return self.send(200, rpc("getrawtransaction", m.group(1)), "text/plain")
            if p == "/api/v1/fees/recommended":
                return self.send(200, json.dumps({"fastestFee": 3, "halfHourFee": 2, "hourFee": 2, "economyFee": 1, "minimumFee": 1}))
            if p == "/":
                info = rpc("getblockchaininfo")
                body = (f"<h1>Private Bitcoin test chain</h1><p>Bitcoin Core {html.escape(str(rpc('getnetworkinfo')['subversion']))} "
                        f"in regtest mode on this computer · block height <b>{info['blocks']}</b></p>"
                        "<p class=mut>Coins here have no value. Blocks are mined on demand: a payment is confirmed a few seconds after it is broadcast.</p>")
                return self.send(200, PAGE.format(title="Regtest explorer", body=body), "text/html; charset=utf-8")
            if m := re.fullmatch(r"/tx/([0-9a-f]{64})", p):
                return self.send(200, page_tx(m.group(1)), "text/html; charset=utf-8")
            if m := re.fullmatch(r"/address/([A-Za-z0-9]+)", p):
                return self.send(200, page_address(m.group(1)), "text/html; charset=utf-8")
            return self.send(404, "not found", "text/plain")
        except Exception as e:
            return self.send(500, str(e), "text/plain")

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode().strip() if n else ""
        try:
            if u.path == "/api/tx":
                if not re.fullmatch(r"[0-9a-fA-F]+", data):
                    return self.send(400, "bad transaction hex", "text/plain")
                try:
                    txid = rpc("sendrawtransaction", data)
                except RuntimeError as e:
                    return self.send(400, str(e), "text/plain")
                if ARGS.auto_mine >= 0:
                    threading.Timer(ARGS.auto_mine, lambda: mine(1)).start()
                return self.send(200, txid, "text/plain")
            if u.path == "/faucet":
                addr = q.get("address", [""])[0]
                amount = float(q.get("amount", ["0.01"])[0])
                if not ADDR_RE.match(addr) or not (0 < amount <= 10):
                    return self.send(400, "address and 0 < amount <= 10 required", "text/plain")
                txid = rpc("sendtoaddress", addr, amount, wallet="faucet")
                if q.get("mine", ["1"])[0] != "0":
                    mine(1)
                return self.send(200, json.dumps({"txid": txid}))
            if u.path == "/mine":
                return self.send(200, json.dumps({"blocks": mine(int(q.get("blocks", ["1"])[0]))}))
            return self.send(404, "not found", "text/plain")
        except Exception as e:
            return self.send(500, str(e), "text/plain")


def main():
    global ARGS
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rpc", default="http://demo:demo@127.0.0.1:18443")
    ap.add_argument("--port", type=int, default=3002)
    ap.add_argument("--auto-mine", type=float, default=5.0, help="seconds after a broadcast to mine a block (-1: never)")
    ARGS = ap.parse_args()
    chain = rpc("getblockchaininfo")["chain"]
    if chain != "regtest":
        raise SystemExit(f"refusing to serve chain {chain!r}: regtest only")
    try:
        rpc("loadwallet", "faucet")
    except RuntimeError:
        pass
    print(f"[regtest-esplora] serving http://127.0.0.1:{ARGS.port} (api at /api)", flush=True)
    ThreadingHTTPServer(("127.0.0.1", ARGS.port), H).serve_forever()


if __name__ == "__main__":
    main()
