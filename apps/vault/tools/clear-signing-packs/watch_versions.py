#!/usr/bin/env python3
"""Report Sui packages in pack sources that have been upgraded (pack-program.md §3.1).

    python3 watch_versions.py sources/*.json       # exit 1 if any source is behind

For every package a source's call/constructor entries bind to, fetch the
package's version history from Sui mainnet GraphQL. A source is behind when
the newest version of that package family is not one of the package IDs it
covers: frontends will move to the new version, and the device then shows
those calls with the generic view (or, under owner decision D10, warns that a
newer version exists). Also lists older version IDs the source doesn't name
(D10 wants every older ID as a `name` entry).

Meant for a daily CI job that opens a pull request; exit status 0 = up to date,
1 = something to review, 2 = lookup failed.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sui_chain  # noqa: E402
from sui_chain import norm_addr  # noqa: E402


def covered(src):
    """Package IDs bound by call/constructor entries, and every address named."""
    pkgs = {norm_addr(e["package"]) for e in src["entries"] if e["kind"] in ("call", "constructor")}
    named = {norm_addr(e["address"]) for e in src["entries"] if e["kind"] == "name"}
    return pkgs, named


def report(src, versions_of):
    """[(row dict)] for one source; versions_of(pkg) -> package_versions list."""
    pkgs, named = covered(src)
    rows, seen = [], set()
    for p in sorted(pkgs):
        fam = versions_of(p)
        key = fam[0]["address"]
        if key in seen:  # two covered versions of one family: report once
            continue
        seen.add(key)
        ids = [v["address"] for v in fam]
        mine = [v for v in fam if v["address"] in pkgs]
        latest = fam[-1]
        rows.append({
            "package": p,
            "covered": max(v["version"] for v in mine),
            "latest": latest["version"],
            "latest_id": latest["address"],
            "checkpoint": latest["checkpoint"],
            "timestamp": latest["timestamp"],
            "behind": latest["address"] not in pkgs,
            "unnamed_older": [i for i in ids if i not in pkgs and i not in named and i != latest["address"]],
        })
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sources", nargs="+")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    a = ap.parse_args()
    cache = {}

    def versions_of(p):
        if p not in cache:
            fam = sui_chain.package_versions(p)
            for v in fam:
                cache[v["address"]] = fam
        return cache[p]

    out, behind = {}, False
    try:
        for path in a.sources:
            out[path] = report(json.load(open(path)), versions_of)
    except Exception as e:  # network / GraphQL
        print("lookup failed: %s" % e, file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(out, indent=1))
    else:
        print("%-24s %-14s %7s %6s  %s" % ("source", "package", "covered", "latest", "status"))
        for path, rows in out.items():
            for r in rows:
                status = "up to date"
                if r["behind"]:
                    status = "BEHIND: v%d %s (checkpoint %s, %s)" % (
                        r["latest"], r["latest_id"], r["checkpoint"], r["timestamp"])
                if r["unnamed_older"]:
                    status += "; %d older ID(s) not named (D10)" % len(r["unnamed_older"])
                print("%-24s %-14s %7s %6s  %s" % (os.path.basename(path), r["package"][:10] + "…",
                                                   "v%d" % r["covered"], "v%d" % r["latest"], status))
    behind = any(r["behind"] for rows in out.values() for r in rows)
    return 1 if behind else 0


if __name__ == "__main__":
    sys.exit(main())
