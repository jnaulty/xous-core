"""Sui mainnet lookups for the pack tools (stdlib only).

GraphQL: https://graphql.mainnet.sui.io/graphql (public). MVR (Move Registry)
resolver: https://mainnet.mvr.mystenlabs.com, `GET /v1/resolution/<name>` ->
{"package_id"} and `GET /v1/names/<name>` -> metadata + git_info. Both checked
2026-12-03. Nothing here is trusted by the device: these only fill in drafts
and reports that a person reviews.
"""

import json
import os
import re
import urllib.parse
import urllib.request

GRAPHQL = os.environ.get("SUI_GRAPHQL", "https://graphql.mainnet.sui.io/graphql")
MVR = os.environ.get("MVR_URL", "https://mainnet.mvr.mystenlabs.com")
UA = {"user-agent": "vault-clear-signing-packs/1", "content-type": "application/json"}


def norm_addr(a):
    """0x-prefixed, 64 lowercase hex digits."""
    h = a[2:] if a.startswith("0x") else a
    if not re.fullmatch(r"[0-9a-fA-F]{1,64}", h):
        raise ValueError("not a Sui address: %r" % a)
    return "0x" + h.lower().rjust(64, "0")


def graphql(query, variables=None):
    body = json.dumps({"query": query, "variables": variables or {}}).encode()
    req = urllib.request.Request(GRAPHQL, data=body, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        out = json.load(r)
    if out.get("errors"):
        raise RuntimeError("GraphQL: %s" % out["errors"])
    return out["data"]


def _get(url):
    req = urllib.request.Request(url, headers={"user-agent": UA["user-agent"]})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def mvr_resolve(name):
    """@org/app (or org.sui/app) -> (package_id, names_record or None)."""
    q = urllib.parse.quote(name, safe="@/.")
    pid = _get("%s/v1/resolution/%s" % (MVR, q))["package_id"]
    try:
        rec = _get("%s/v1/names/%s" % (MVR, q))
    except Exception:  # metadata is a nice-to-have
        rec = None
    return norm_addr(pid), rec


def package_versions(pkg):
    """Every version of the package family `pkg` belongs to, oldest first:
    [{"address", "version", "checkpoint", "timestamp"}]."""
    q = """query($a: SuiAddress!, $after: String) {
      packageVersions(address: $a, first: 50, after: $after) {
        nodes { address version
                previousTransaction { effects { checkpoint { sequenceNumber timestamp } } } }
        pageInfo { hasNextPage endCursor } } }"""
    out, after = [], None
    while True:
        d = graphql(q, {"a": pkg, "after": after})["packageVersions"]
        for n in d["nodes"]:
            cp = ((n.get("previousTransaction") or {}).get("effects") or {}).get("checkpoint") or {}
            out.append({"address": norm_addr(n["address"]), "version": n["version"],
                        "checkpoint": cp.get("sequenceNumber"), "timestamp": cp.get("timestamp")})
        if not d["pageInfo"]["hasNextPage"]:
            return sorted(out, key=lambda v: v["version"])
        after = d["pageInfo"]["endCursor"]


FN_FIELDS = "name visibility isEntry typeParameters { constraints } parameters { signature } return { signature }"


def package_functions(pkg, modules=None):
    """{"address", "version", "modules": {name: [function json, ...]}} for `pkg`."""
    head = graphql("""query($a: SuiAddress!, $after: String) {
      package(address: $a) { address version
        modules(first: 50, after: $after) { nodes { name } pageInfo { hasNextPage endCursor } } } }""",
                   {"a": pkg, "after": None})["package"]
    if head is None:
        raise RuntimeError("no package at %s" % pkg)
    names, mods = [n["name"] for n in head["modules"]["nodes"]], head["modules"]
    while mods["pageInfo"]["hasNextPage"]:
        mods = graphql("""query($a: SuiAddress!, $after: String) { package(address: $a) {
          modules(first: 50, after: $after) { nodes { name } pageInfo { hasNextPage endCursor } } } }""",
                       {"a": pkg, "after": mods["pageInfo"]["endCursor"]})["package"]["modules"]
        names += [n["name"] for n in mods["nodes"]]
    if modules:
        missing = set(modules) - set(names)
        if missing:
            raise RuntimeError("no such module(s): %s" % ", ".join(sorted(missing)))
        names = [n for n in names if n in modules]
    out = {}
    q = """query($a: SuiAddress!, $m: String!, $after: String) { package(address: $a) { module(name: $m) {
      functions(first: 50, after: $after) { nodes { %s } pageInfo { hasNextPage endCursor } } } } }""" % FN_FIELDS
    for m in names:
        fns, after = [], None
        while True:
            d = graphql(q, {"a": pkg, "m": m, "after": after})["package"]["module"]["functions"]
            fns += d["nodes"]
            if not d["pageInfo"]["hasNextPage"]:
                break
            after = d["pageInfo"]["endCursor"]
        out[m] = fns
    return {"address": norm_addr(head["address"]), "version": head["version"], "modules": out}
