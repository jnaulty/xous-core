#!/usr/bin/env python3
"""Build a signed vault display pack (clear-signing spec §2) from JSON sources.

    python3 build_pack.py --test-key --series 1 --seq 1 --issued-at 1764547200 \
        -o out/pack.bcs sources/hashi.json

    python3 build_pack.py --keygen my.key      # new Ed25519 seed (hex), prints pubkey

The output is the exact `pack_install` blob: BCS(PackBundle). Encoding is
written independently of the Rust code on purpose; the Rust tests verify what
this script produces. The same inputs always give the same bytes (Ed25519 is
deterministic), so anyone can rebuild a published pack and compare.

The test key's secret is public (seed = 32 bytes of 0x42). The device trusts
it only in hosted (emulator) builds.
"""

import argparse
import hashlib
import json
import os
import sys

import nacl.signing

MAGIC = b"VCSP"
FORMAT = 1
VALID_SECS = 60 * 86400  # D3
TEST_SEED = bytes([0x42]) * 32


def blake(*parts):
    h = hashlib.blake2b(digest_size=32)
    for p in parts:
        h.update(p)
    return h.digest()


# --- BCS -------------------------------------------------------------------

def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def u8(n): return n.to_bytes(1, "little")
def u16(n): return n.to_bytes(2, "little")
def u32(n): return n.to_bytes(4, "little")
def u64(n): return n.to_bytes(8, "little")
def string(s): b = s.encode(); return uleb(len(b)) + b
def vec(items, enc): return uleb(len(items)) + b"".join(enc(i) for i in items)
def option(v, enc): return b"\x00" if v is None else b"\x01" + enc(v)
def variant(i, body=b""): return uleb(i) + body


def addr32(s):
    h = s[2:] if s.startswith("0x") else s
    b = bytes.fromhex(h.rjust(64, "0"))
    assert len(b) == 32, s
    return b


# --- schema (variant order mirrors src/crypto/clear/pack.rs) ---------------

REF = {"imm": 0, "mut": 1, "value": 2, "returned": 3}
ROLE = {"info": 0, "amount": 1, "recipient": 2, "spender": 3, "deadline": 4, "min_out": 5, "slippage": 6}
MOVE_PRIM = {"bool": 10, "u8": 11, "u16": 12, "u32": 13, "u64": 14, "u128": 15, "u256": 16,
             "address": 17, "string": 20}


def param(p):
    if isinstance(p, str):
        return variant(MOVE_PRIM[p])
    if "vector" in p:
        return variant(18, param(p["vector"]))
    if "option" in p:
        return variant(19, param(p["option"]))
    if "struct" in p:
        return variant(21, string(p["struct"]) + variant(REF[p["by"]]))
    raise ValueError(p)


def fmt(f):
    if f == "raw": return variant(0)
    if f == "bool": return variant(1)
    if f == "address": return variant(4)
    if f == "object_id": return variant(5)
    if f == "coin_amount": return variant(6)
    if f == "btc_txid": return variant(8)
    if f == "tagged": return variant(9)
    if f == "date_ms": return variant(10)
    if "enum" in f: return variant(2, vec(f["enum"], lambda kv: u64(kv[0]) + string(kv[1])))
    if "units" in f: return variant(3, u8(f["units"][0]) + string(f["units"][1]))
    if "btc_witness_program" in f: return variant(7, u8(f["btc_witness_program"]))
    if "coin_units" in f: return variant(11, string(f["coin_units"]))
    if "tagged_amount" in f:
        t = f["tagged_amount"]
        return variant(12, string(t["type"]) + vec(sorted(t["words"].items()), lambda kv: string(kv[0]) + string(kv[1])))
    raise ValueError(f)


def field(f):
    return u16(f["param"]) + string(f["label"]) + fmt(f["format"]) + variant(ROLE[f["role"]])


def binding(e):
    if e["kind"] in ("call", "constructor"):
        return variant(2, addr32(e["package"]) + string(e["module"]) + string(e["function"]))
    if e["kind"] == "name":
        return variant(5, addr32(e["address"]))
    if e["kind"] == "token":
        return variant(4, string(e["coin_type"]))
    if e["kind"] == "hashi_deposit":
        return variant(7, u8(HASHI_NETWORKS[e["btc_network"]]))
    raise ValueError(e["kind"])


# Bitcoin networks Hashi runs on (src/crypto/btc/hashi.rs network_code).
HASHI_NETWORKS = {"mainnet": 0, "signet": 1, "regtest": 2}


def hashi_keys(e):
    mpc = bytes.fromhex(e["mpc_public_key"])
    guardian = bytes.fromhex(e["guardian_btc_public_key"])
    if len(mpc) != 33 or mpc[32] not in (0x00, 0x80) or len(guardian) != 32:
        raise ValueError("hashi keys: mpc 33 bytes (arkworks, flag 00/80), guardian 32 bytes x-only")
    return uleb(len(mpc)) + mpc + guardian


def body(e):
    if e["kind"] == "call":
        return variant(0, string(e["intent"]) + u8(e.get("type_args", 0)) + vec(e["params"], param)
                       + vec(e["returns"], param) + vec(e["fields"], field) + string(e.get("note", "")))
    if e["kind"] == "constructor":
        return variant(1, string(e["tag"]) + vec(e["params"], param) + vec(e["fields"], field))
    if e["kind"] == "name":
        return variant(3, string(e["name"]))
    if e["kind"] == "token":
        return variant(2, string(e["symbol"]) + u8(e["decimals"]) + string(e["token_name"]))
    if e["kind"] == "hashi_deposit":
        return variant(4, addr32(e["package"]) + hashi_keys(e))
    raise ValueError(e["kind"])


FLAGS = {"upgradeable": 1, "proxy": 2, "deprecated": 4, "high_risk": 8}


def entry(e, protocol, source):
    flags = sum(FLAGS[f] for f in e.get("flags", []))
    src = json.dumps(e, sort_keys=True, separators=(",", ":")).encode()
    prov = blake(b"vault-pack-source-v1", src) + vec([source], string)
    return (binding(e) + string(protocol) + body(e) + option(e.get("expires_at"), u64) + u32(flags) + prov)


def binding_id(e):
    return blake(b"vault-binding-v1", binding(e))[:16]


# --- Merkle (leaf 0x00, node 0x01, odd node promoted) ----------------------

def merkle(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        levels.append([blake(b"\x01", cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i]
                       for i in range(0, len(cur), 2)])
    return levels


def proof(levels, i):
    out = []
    for lvl in levels[:-1]:
        s = i ^ 1
        if s < len(lvl):
            out.append(lvl[s])
        i //= 2
    return out


# --- main ------------------------------------------------------------------

def build(sources, seed, series, seq, min_valid_seq, issued_at, title):
    entries, index = [], []
    for path in sources:
        src = json.load(open(path))
        for e in src["entries"]:
            if e["kind"] == "hashi_deposit" and not isinstance(e.get("expires_at"), int):
                # The device refuses Hashi keys without their own expiry: the
                # date by which a reviewer re-checks them against the chain.
                raise ValueError("%s: hashi_deposit entries need expires_at (unix seconds)" % path)
            entries.append(entry(e, src["protocol"], src["source"]))
            label = e.get("function") and "%s::%s" % (e["module"], e["function"]) or e.get("name") or e.get("symbol")
            index.append({"protocol": src["protocol"], "kind": e["kind"], "what": label,
                          "binding_id": binding_id(e).hex()})
    leaves = [blake(b"\x00", e) for e in entries]
    levels = merkle(leaves)
    root = levels[-1][0] if leaves else bytes(32)
    expires_at = issued_at + VALID_SECS
    header = (MAGIC + u8(FORMAT) + u32(series) + u64(seq) + u64(min_valid_seq) + u64(issued_at)
              + u64(expires_at) + u32(len(entries)) + root + vec([], lambda x: x) + string(title))
    sk = nacl.signing.SigningKey(seed)
    sig = sk.sign(blake(b"vault-pack-header-v1", header)).signature
    signed = header + vec([bytes(sk.verify_key) + uleb(64) + sig], lambda x: x)
    with_proofs = [e + u32(i) + vec(proof(levels, i), lambda x: x) for i, e in enumerate(entries)]
    bundle = signed + vec(with_proofs, lambda x: x)
    meta = {"title": title, "series": series, "seq": seq, "issued_at": issued_at, "expires_at": expires_at,
            "signer": bytes(sk.verify_key).hex(), "merkle_root": root.hex(),
            "sha256": hashlib.sha256(bundle).hexdigest(), "entries": index}
    return bundle, meta


def draft_todos(src, path="source"):
    """Placeholders draft.py leaves for a reviewer: TODO protocol/source/name/intent/tag."""
    out = ["%s: %s" % (path, k) for k in ("protocol", "source") if "TODO" in str(src.get(k, ""))]
    for e in src.get("entries", []):
        label = e.get("function") and "%s::%s" % (e.get("module"), e["function"]) or e.get("address", "?")
        for k in ("intent", "name", "tag", "symbol"):
            if "TODO" in str(e.get(k, "")):
                out.append("%s: %s %s" % (path, label, k))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sources", nargs="*")
    ap.add_argument("--keygen", metavar="FILE", help="write a new hex seed to FILE and print the public key")
    ap.add_argument("--key", metavar="FILE", help="hex Ed25519 seed")
    ap.add_argument("--test-key", action="store_true", help="sign with the public test key (emulator only)")
    ap.add_argument("--series", type=int, default=1)
    ap.add_argument("--seq", type=int, required=False, default=1)
    ap.add_argument("--min-valid-seq", type=int, default=0)
    ap.add_argument("--issued-at", type=int, required=False)
    ap.add_argument("--title", default="vault packs")
    ap.add_argument("-o", "--out", help="output .bcs (index written next to it as .json)")
    ap.add_argument("--allow-draft", action="store_true",
                    help="build even if a source still has TODO placeholders (draft.py output); never for release")
    a = ap.parse_args()

    if a.keygen:
        seed = os.urandom(32)
        fd = os.open(a.keygen, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, seed.hex().encode() + b"\n")
        os.close(fd)
        print("public key:", bytes(nacl.signing.SigningKey(seed).verify_key).hex())
        return
    if not a.sources or not a.out or a.issued_at is None or not (a.key or a.test_key):
        ap.error("need sources, -o, --issued-at and --key or --test-key")
    todo = [t for p in a.sources for t in draft_todos(json.load(open(p)), p)]
    if todo and not a.allow_draft:
        sys.exit("refusing to build: unreviewed TODO placeholders (draft.py output):\n  "
                 + "\n  ".join(todo[:20]) + ("\n  ... %d more" % (len(todo) - 20) if len(todo) > 20 else ""))
    seed = TEST_SEED if a.test_key else bytes.fromhex(open(a.key).read().strip())
    bundle, meta = build(a.sources, seed, a.series, a.seq, a.min_valid_seq, a.issued_at, a.title)
    open(a.out, "wb").write(bundle)
    json.dump(meta, open(os.path.splitext(a.out)[0] + ".json", "w"), indent=1)
    print("%s: %d bytes, %d entries, sha256 %s" % (a.out, len(bundle), len(meta["entries"]), meta["sha256"]))


if __name__ == "__main__":
    sys.exit(main())
