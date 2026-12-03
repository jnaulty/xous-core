#!/usr/bin/env python3
"""Draft a Sui pack source from chain data (pack-program.md §3.1).

    python3 draft.py 0xd30f...9d06 -o drafts/hashi.json
    python3 draft.py @mvr/core --module app_record -o drafts/mvr.json

Fetches every function a transaction can call (public or entry) from Sui
mainnet GraphQL and writes a file in the sources/*.json format with params and
returns filled in from the on-chain signatures. Everything a person must
decide is left as TODO: protocol name, package name, each `intent`, and the
`fields` that label arguments. build_pack.py refuses files that still contain
TODO (unless --allow-draft), so a draft can't be signed by accident.

What the device format can't express is reported in `notes` and the function
is still emitted, for the reviewer to drop or rework:
  - an argument whose type is a bare type parameter (`T`), since struct tags
    must name a module;
  - a returned-and-given-back object (`by: "returned"`, e.g. Fluid's
    Option<PositionOwnerCap>): chain data can't tell, drafts say `value`.
"""

import argparse
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sui_chain  # noqa: E402
from sui_chain import norm_addr  # noqa: E402

STD = "0x" + "0" * 63 + "1"
SUI = "0x" + "0" * 63 + "2"
PRIMS = {"bool", "u8", "u16", "u32", "u64", "u128", "u256", "address"}
REFS = {"&": "imm", "&mut": "mut"}


class Unsupported(Exception):
    pass


def type_tag(b):
    """OpenMoveTypeSignatureBody -> canonical tag; type parameters as $n."""
    if isinstance(b, str):
        if b in PRIMS:
            return b
        raise Unsupported("type %r" % b)
    if "vector" in b:
        return "vector<%s>" % type_tag(b["vector"])
    if "typeParameter" in b:
        return "$%d" % b["typeParameter"]
    if "datatype" in b:
        d = b["datatype"]
        tag = "%s::%s::%s" % (norm_addr(d["package"]), d["module"], d["type"])
        if d.get("typeParameters"):
            tag += "<%s>" % ",".join(type_tag(t) for t in d["typeParameters"])
        return tag
    raise Unsupported("type %r" % b)


def _is(d, pkg, module, name):
    return norm_addr(d["package"]) == pkg and d["module"] == module and d["type"] == name


def is_tx_context(sig):
    b = sig.get("body")
    return isinstance(b, dict) and "datatype" in b and _is(b["datatype"], SUI, "tx_context", "TxContext")


def body_param(b, by="value"):
    """Body -> build_pack param. Pure values (what a PTB passes as bytes) get
    the primitive forms; everything else is a struct with `by`."""
    if isinstance(b, str):
        if b in PRIMS:
            return b
        raise Unsupported("type %r" % b)
    if "vector" in b:
        return {"vector": body_param(b["vector"])}
    if "typeParameter" in b:
        # Allowed inside struct tags only; the device needs "<addr>::<module>::<T>".
        raise Unsupported("bare type parameter $%d (the device needs <address>::<module>::<Type>)"
                          % b["typeParameter"])
    d = b["datatype"]
    if by == "value":
        if _is(d, STD, "string", "String") or _is(d, STD, "ascii", "String"):
            return "string"
        if _is(d, SUI, "object", "ID"):
            return "address"  # an ID is passed as 32 pure bytes, same as an address
        if _is(d, STD, "option", "Option"):
            try:
                p = body_param(d["typeParameters"][0])
            except Unsupported:
                p = None  # Option<T>: a value of a generic type, kept as a struct
            if p is not None and not (isinstance(p, dict) and "struct" in p):
                return {"option": p}
    return {"struct": type_tag(b), "by": by}


def sig_param(sig):
    by = REFS.get(sig.get("ref"), "value")
    return body_param(sig["body"], by)


def callable_fn(f):
    return f["visibility"] == "PUBLIC" or f["isEntry"]


def draft_entry(pkg, module, f, problems):
    params = []
    for s in (p["signature"] for p in f["parameters"]):
        if is_tx_context(s):
            continue  # never a PTB argument
        try:
            params.append(sig_param(s))
        except Unsupported as e:
            problems.append("%s::%s: %s" % (module, f["name"], e))
            params.append({"struct": type_tag(s["body"]), "by": REFS.get(s.get("ref"), "value")})
    returns = []
    for s in (p["signature"] for p in f["return"] or []):
        try:
            returns.append(sig_param(s))
        except Unsupported as e:
            problems.append("%s::%s returns: %s" % (module, f["name"], e))
            returns.append({"struct": type_tag(s["body"]), "by": REFS.get(s.get("ref"), "value")})
    e = {"kind": "call", "package": pkg, "module": module, "function": f["name"], "intent": "TODO"}
    if f["typeParameters"]:
        e["type_args"] = len(f["typeParameters"])
    e.update({"params": params, "returns": returns, "fields": []})
    return e


def draft(pkg_info, label, today, mvr=None):
    pkg = pkg_info["address"]
    problems, entries = [], [{"kind": "name", "address": pkg, "name": "TODO"}]
    skipped = 0
    for module in sorted(pkg_info["modules"]):
        for f in sorted(pkg_info["modules"][module], key=lambda f: f["name"]):
            if not callable_fn(f):
                skipped += 1
                continue
            entries.append(draft_entry(pkg, module, f, problems))
    notes = [
        "DRAFT from Sui mainnet GraphQL on %s: package %s version %d. Params/returns are chain data; "
        "every intent, field, name and the protocol are TODO for a reviewer (pack-program.md §3.4)."
        % (today, pkg, pkg_info["version"]),
        "%d public/entry functions drafted, %d private/package-only skipped. Delete the ones the "
        "protocol's frontends don't call." % (len(entries) - 1, skipped),
    ]
    if mvr:
        git = (mvr.get("git_info") or {})
        notes.append("MVR %s -> %s; source %s %s %s" % (label, pkg, git.get("repository_url", "?"),
                                                       git.get("path", ""), git.get("tag", "")))
    notes += ["NOT EXPRESSIBLE: " + p for p in problems]
    return {"protocol": "TODO", "source": "TODO (draft of %s v%d)" % (label, pkg_info["version"]),
            "notes": notes, "entries": entries}


def _same_param(hand, chain):
    """`returned` is a reviewer's refinement of a by-value object; chain data says `value`."""
    if isinstance(hand, dict) and isinstance(chain, dict) and "struct" in hand and "struct" in chain:
        return hand["struct"] == chain["struct"] and (
            hand["by"] == chain["by"] or (hand["by"] == "returned" and chain["by"] == "value"))
    if isinstance(hand, dict) and isinstance(chain, dict):
        k = next(iter(hand))
        return set(hand) == set(chain) and _same_param(hand[k], chain[k])
    return hand == chain


def _same_list(hand, chain):
    return len(hand) == len(chain) and all(_same_param(h, c) for h, c in zip(hand, chain))


def check(source_path, fetch=None):
    """Compare every call/constructor in a source file with the chain.
    Returns a list of (entry label, problem) — empty when all match."""
    fetch = fetch or sui_chain.package_functions
    src = json.load(open(source_path))
    wanted = {}
    for e in src["entries"]:
        if e["kind"] in ("call", "constructor"):
            wanted.setdefault(norm_addr(e["package"]), set()).add(e["module"])
    chain = {p: fetch(p, sorted(m)) for p, m in wanted.items()}
    bad = []
    for e in src["entries"]:
        if e["kind"] not in ("call", "constructor"):
            continue
        label = "%s::%s" % (e["module"], e["function"])
        fns = {f["name"]: f for f in chain[norm_addr(e["package"])]["modules"].get(e["module"], [])}
        f = fns.get(e["function"])
        if f is None:
            bad.append((label, "not in the package"))
            continue
        if not callable_fn(f):
            bad.append((label, "not public or entry"))
        d = draft_entry(norm_addr(e["package"]), e["module"], f, [])
        if not _same_list(e["params"], d["params"]):
            bad.append((label, "params differ: chain %s" % json.dumps(d["params"])))
        if e["kind"] == "call":
            if not _same_list(e["returns"], d["returns"]):
                bad.append((label, "returns differ: chain %s" % json.dumps(d["returns"])))
            if e.get("type_args", 0) != d.get("type_args", 0):
                bad.append((label, "type_args %d, chain %d" % (e.get("type_args", 0), d.get("type_args", 0))))
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("package", nargs="?", help="package id (0x...) or MVR name (@org/app)")
    ap.add_argument("--module", action="append", help="only these modules (repeatable)")
    ap.add_argument("-o", "--out", help="output file (default stdout)")
    ap.add_argument("--check", metavar="SOURCE", action="append",
                    help="instead of drafting: compare a source file's signatures with the chain (exit 1 on mismatch)")
    a = ap.parse_args()
    if a.check:
        failed = False
        for path in a.check:
            bad = check(path)
            for label, why in bad:
                print("%s: %s: %s" % (path, label, why))
            print("%s: %s" % (path, "MISMATCH" if bad else "all signatures match the chain"))
            failed |= bool(bad)
        return 1 if failed else 0
    if not a.package:
        ap.error("give a package id or MVR name (or --check SOURCE)")
    mvr = None
    if a.package.startswith("@") or "/" in a.package:
        pkg, mvr = sui_chain.mvr_resolve(a.package)
    else:
        pkg = sui_chain.norm_addr(a.package)
    info = sui_chain.package_functions(pkg, a.module)
    out = draft(info, a.package, datetime.date.today().isoformat(), mvr)
    text = json.dumps(out, indent=2) + "\n"
    if a.out:
        open(a.out, "w").write(text)
        print("%s: %d entries, %d not expressible" % (a.out, len(out["entries"]),
                                                     sum(n.startswith("NOT EXPRESSIBLE") for n in out["notes"])),
              file=sys.stderr)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    sys.exit(main())
