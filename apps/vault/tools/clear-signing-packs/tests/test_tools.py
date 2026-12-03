"""Offline tests for draft.py / watch_versions.py / build_pack.py's draft guard.

    cd apps/vault/tools/clear-signing-packs && python3 -m unittest discover -s tests

Fixtures are Sui mainnet GraphQL results recorded 2026-12-03 (Hashi, Fluid,
afSUI); no network access here.
"""

import copy
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)

import build_pack  # noqa: E402
import draft  # noqa: E402
import watch_versions  # noqa: E402


def load(path):
    with open(path) as f:
        return json.load(f)


FX = load(os.path.join(HERE, "fixtures", "package_functions.json"))
VERSIONS = load(os.path.join(HERE, "fixtures", "package_versions.json"))
HASHI = "0xd30fb3f8914efdbeb7b8e85fae1d65dc584b44a1281f66737b92bb9f03a59d06"
FLUID_VAULTS = "0x937156ee38d5c0a9e061dedd549867aeee88c478fad7f3213b66ca4f95906743"
AFSUI_V1 = "0x7f6ce7ade63857c4fd16ef7783fed2dfc4d7fb7e40615abdb653030b76aef0c6"
AFSUI_V2 = "0x1575034d2729907aefca1ac757d6ccfcd3fc7e9e77927523c06007d8353ad836"
STD = draft.STD
SUI = draft.SUI


def fetch(pkg, modules=None):
    info = copy.deepcopy(FX[pkg])
    if modules:
        info["modules"] = {m: f for m, f in info["modules"].items() if m in modules}
    return info


def dt(pkg, module, name, *tps):
    return {"datatype": {"package": pkg, "module": module, "type": name, "typeParameters": list(tps)}}


def source(name):
    return os.path.join(TOOLS, "sources", name)


class Mapping(unittest.TestCase):
    def test_primitives_and_vectors(self):
        self.assertEqual(draft.body_param("u64"), "u64")
        self.assertEqual(draft.body_param("address"), "address")
        self.assertEqual(draft.body_param({"vector": "u8"}), {"vector": "u8"})
        self.assertEqual(draft.body_param({"vector": {"vector": "u8"}}), {"vector": {"vector": "u8"}})

    def test_pure_wrappers(self):
        self.assertEqual(draft.body_param(dt(STD, "string", "String")), "string")
        self.assertEqual(draft.body_param(dt(STD, "ascii", "String")), "string")
        self.assertEqual(draft.body_param(dt(SUI, "object", "ID")), "address")
        self.assertEqual(draft.body_param(dt(STD, "option", "Option", "address")), {"option": "address"})
        self.assertEqual(draft.body_param(dt(STD, "option", "Option", {"vector": "u8"})),
                         {"option": {"vector": "u8"}})

    def test_option_of_object_stays_a_struct(self):
        cap = dt(FLUID_VAULTS, "position", "PositionOwnerCap")
        self.assertEqual(draft.body_param(dt(STD, "option", "Option", cap)),
                         {"struct": "%s::option::Option<%s::position::PositionOwnerCap>" % (STD, FLUID_VAULTS),
                          "by": "value"})
        self.assertEqual(draft.body_param(dt(STD, "option", "Option", {"typeParameter": 0})),
                         {"struct": "%s::option::Option<$0>" % STD, "by": "value"})

    def test_references_and_type_params(self):
        bal = dt(SUI, "balance", "Balance", {"typeParameter": 1})
        self.assertEqual(draft.sig_param({"ref": "&mut", "body": bal}),
                         {"struct": "%s::balance::Balance<$1>" % SUI, "by": "mut"})
        # a String/ID behind a reference is an object field, not a pure value
        self.assertEqual(draft.sig_param({"ref": "&", "body": dt(STD, "string", "String")}),
                         {"struct": "%s::string::String" % STD, "by": "imm"})
        tag = draft.type_tag(dt(FLUID_VAULTS, "vault_market", "VaultMarket", {"typeParameter": 0},
                                {"typeParameter": 1}))
        self.assertEqual(tag, "%s::vault_market::VaultMarket<$0,$1>" % FLUID_VAULTS)

    def test_bare_type_parameter_is_unsupported(self):
        with self.assertRaises(draft.Unsupported):
            draft.body_param({"typeParameter": 0})

    def test_tx_context_dropped(self):
        f = {"name": "f", "visibility": "PRIVATE", "isEntry": True, "typeParameters": [],
             "parameters": [{"signature": {"body": "u64"}},
                            {"signature": {"ref": "&mut", "body": dt(SUI, "tx_context", "TxContext")}}],
             "return": []}
        e = draft.draft_entry(HASHI, "m", f, [])
        self.assertEqual(e["params"], ["u64"])
        self.assertNotIn("type_args", e)


class AgainstHandWrittenSources(unittest.TestCase):
    """The chain-derived params must equal what reviewers wrote by hand."""

    def test_hashi_withdraw_functions_match(self):
        hand = {e["function"]: e for e in load(source("hashi.json"))["entries"] if "function" in e}
        fns = {f["name"]: f for f in FX[HASHI]["modules"]["withdraw"]}
        for name in ("request_withdrawal", "cancel_withdrawal"):
            d = draft.draft_entry(HASHI, "withdraw", fns[name], [])
            self.assertEqual(d["params"], hand[name]["params"], name)
            self.assertEqual(d["returns"], hand[name]["returns"], name)

    def test_check_passes_for_real_sources(self):
        self.assertEqual(draft.check(source("hashi.json"), fetch), [])
        self.assertEqual(draft.check(source("fluid.json"), fetch), [])

    def test_check_catches_a_wrong_param(self):
        src = load(source("hashi.json"))
        for e in src["entries"]:
            if e.get("function") == "request_withdrawal":
                e["params"][3] = "u64"  # was vector<u8>
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(src, f)
        try:
            bad = draft.check(f.name, fetch)
        finally:
            os.unlink(f.name)
        self.assertEqual(len(bad), 1)
        self.assertIn("withdraw::request_withdrawal", bad[0][0])

    def test_returned_refinement_accepted_but_nothing_else(self):
        hand = {"struct": "x::m::T", "by": "returned"}
        self.assertTrue(draft._same_param(hand, {"struct": "x::m::T", "by": "value"}))
        self.assertFalse(draft._same_param(hand, {"struct": "x::m::T", "by": "mut"}))
        self.assertFalse(draft._same_param({"struct": "x::m::T", "by": "imm"}, {"struct": "x::m::T", "by": "value"}))


class Drafting(unittest.TestCase):
    def test_draft_shape_and_todos(self):
        out = draft.draft(fetch(HASHI), HASHI, "2026-12-03")
        self.assertEqual(out["protocol"], "TODO")
        self.assertEqual(out["entries"][0], {"kind": "name", "address": HASHI, "name": "TODO"})
        calls = [e for e in out["entries"] if e["kind"] == "call"]
        self.assertTrue(calls and all(e["intent"] == "TODO" and e["fields"] == [] for e in calls))
        self.assertTrue(any(e["function"] == "request_withdrawal" for e in calls))
        # every drafted entry encodes with the real builder
        for e in out["entries"]:
            build_pack.entry(e, "t", "t")
        # and the builder's guard sees the placeholders
        todos = build_pack.draft_todos(out)
        self.assertIn("source: protocol", todos)
        self.assertTrue(any(t.endswith("request_withdrawal intent") for t in todos))

    def test_private_functions_skipped(self):
        out = draft.draft(fetch(HASHI), HASHI, "2026-12-03")
        names = {(e.get("module"), e.get("function")) for e in out["entries"]}
        private = [(m, f["name"]) for m, fns in FX[HASHI]["modules"].items() for f in fns
                   if not draft.callable_fn(f)]
        self.assertTrue(private)
        self.assertFalse(names & set(private))

    def test_real_sources_have_no_todos(self):
        for name in ("hashi.json", "fluid.json"):
            self.assertEqual(build_pack.draft_todos(load(source(name))), [], name)


class Watching(unittest.TestCase):
    def versions_of(self, p):
        for fam in VERSIONS.values():
            if any(v["address"] == p for v in fam):
                return fam
        raise KeyError(p)

    def src(self, pkgs, named=()):
        e = [{"kind": "call", "package": p, "module": "m", "function": "f"} for p in pkgs]
        return {"entries": e + [{"kind": "name", "address": a, "name": "n"} for a in named]}

    def test_up_to_date(self):
        rows = watch_versions.report(self.src([HASHI]), self.versions_of)
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["behind"])

    def test_behind_after_upgrade(self):
        rows = watch_versions.report(self.src([AFSUI_V1]), self.versions_of)
        self.assertTrue(rows[0]["behind"])
        self.assertEqual((rows[0]["covered"], rows[0]["latest"], rows[0]["latest_id"]), (1, 2, AFSUI_V2))
        self.assertEqual(rows[0]["timestamp"], "2024-10-29T03:44:21.119Z")

    def test_latest_covered_older_unnamed(self):
        rows = watch_versions.report(self.src([AFSUI_V2]), self.versions_of)
        self.assertFalse(rows[0]["behind"])
        self.assertEqual(rows[0]["unnamed_older"], [AFSUI_V1])
        rows = watch_versions.report(self.src([AFSUI_V2], named=[AFSUI_V1]), self.versions_of)
        self.assertEqual(rows[0]["unnamed_older"], [])

    def test_family_reported_once(self):
        rows = watch_versions.report(self.src([AFSUI_V1, AFSUI_V2]), self.versions_of)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["covered"], 2)


if __name__ == "__main__":
    unittest.main()
