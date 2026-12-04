#!/usr/bin/env python3
"""Make Bitcoin Core (regtest) build an unsigned PSBT spending from a device's
P2WPKH address, the way Sparrow or a dapp would.

  make_psbt.py <pubkey_hex> <address> [--amount 0.1] [--fund 0.5]
prints JSON {psbt, dest, wallet}. The node only watches the address (public key
descriptor); it never sees a private key.
"""
import argparse, json, os, subprocess, urllib.request

BCLI = os.environ.get("BCLI", "bitcoin-cli")  # e.g. a wrapper adding -datadir


def bcli(*a, wallet=None):
    cmd = [BCLI] + ([f"-rpcwallet={wallet}"] if wallet else []) + [str(x) for x in a]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode:
        raise SystemExit(f"{' '.join(cmd[1:])}: {out.stderr.strip()}")
    s = out.stdout.strip()
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pubkey")
    ap.add_argument("address")
    ap.add_argument("--amount", type=float, default=0.1)
    ap.add_argument("--fund", type=float, default=0.5)
    a = ap.parse_args()
    wallet = "watch-" + a.address[-8:]
    if wallet not in bcli("listwallets"):
        try:
            bcli("loadwallet", wallet)
        except SystemExit:
            bcli("createwallet", wallet, "true", "true")
            desc = bcli("getdescriptorinfo", f"wpkh({a.pubkey})")["descriptor"]
            bcli("importdescriptors", json.dumps([{"desc": desc, "timestamp": 0}]), wallet=wallet)
    bal = bcli("getbalance", "*", 1, "true", wallet=wallet)
    if float(bal) < a.amount + 0.001:
        urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:3002/faucet?address={a.address}&amount={a.fund}", method="POST"))
        bcli("rescanblockchain", wallet=wallet)
    dest = bcli("getnewaddress", "shop", "bech32", wallet="faucet")
    r = bcli("walletcreatefundedpsbt", "[]", json.dumps([{dest: a.amount}]), 0,
             json.dumps({"changeAddress": a.address, "includeWatching": True, "fee_rate": 2, "lockUnspents": True}), "true", wallet=wallet)
    print(json.dumps({"psbt": r["psbt"], "fee": r["fee"], "dest": dest, "wallet": wallet}))


if __name__ == "__main__":
    main()
