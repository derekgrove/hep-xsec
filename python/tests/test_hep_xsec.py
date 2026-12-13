"""Comprehensive unittest suite for the `hep_xsec` abi3-py39 Python bindings and CLI.

Zero third-party test dependencies: runs cleanly under both
`python -m unittest discover -v tests` (offline / `--no-index --no-deps`) and `pytest`.
"""

from __future__ import annotations

import ast
import inspect
import json
import math
import pickle
import subprocess
import sys
import tempfile
import typing
import unittest
from pathlib import Path

import hep_xsec as hx
import hep_xsec._cli as hx_cli
import hep_xsec._hep_xsec as hx_ext


CUSTOM_PACK_TOML = """\
schema  = "xsec-pack/0"
id      = "demo-bsm"
edition = "2026.01"
license = "CC-BY-4.0"

[[source]]
key   = "DemoBSM:2026"
arxiv = "2601.00001"

[[process]]
id         = "zprime"
aliases    = ["demo:zp"]
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nnlo", label = "NNLO" }
inputs     = { pdf = "PDF4LHC21_40_pdfas" }
ew         = "none"
includes   = []
source     = "DemoBSM:2026"
unit       = "pb"
axes       = [{ name = "m_zp", unit = "GeV", scale = "log" }]
interp     = "pchip"
table      = "tables/zprime.csv"
unc        = { kind = "rel_percent", total_rule = "quadrature", correlations = { scale = "zp_scale", pdf = "pdf4lhc21" } }

[[br]]
id     = "zp_to_ll"
source = "DemoBSM:2026"
value  = 0.06
"""

CUSTOM_PACK_CSV = """\
m_zp,xsec,scale_down,scale_up,pdf_down,pdf_up
1000.0,1.200,4.0,3.0,2.5,2.5
1500.0,0.240,4.5,3.5,3.0,3.0
2000.0,0.055,5.0,4.0,4.0,4.0
2500.0,0.014,5.5,4.5,5.0,5.0
"""

SAMPLE_MANIFEST_A = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTto2L2Nu_22EE"
dataset = "/TTto2L2Nu/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "TTtoLNu2Q_22EE"
dataset = "/TTtoLNu2Q/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_qq"]
multiplicity = 2.0
generator = { xsec_pb = 405.0, source = "genxsec", matching = "none" }
"""

SAMPLE_MANIFEST_B = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTtoLNu2Q_22EE"
dataset = "/TTtoLNu2Q/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_qq"]
multiplicity = 2.0
generator = { xsec_pb = 405.0, source = "genxsec", matching = "none" }

[[sample]]
name = "TTto2L2Nu_22EE"
dataset = "/TTto2L2Nu/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }
"""


class TestLookupAndUnits(unittest.TestCase):
    def test_scalar_ttbar_lookup_and_units(self) -> None:
        res = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
        self.assertIsInstance(res, hx.LookupResult)
        self.assertEqual(res.process, "lhc-top:ttbar")
        self.assertEqual(res.edition, "2026.12")
        self.assertAlmostEqual(res.sqrt_s_tev, 13.6, places=12)
        self.assertEqual(res.pb, 923.6)
        self.assertAlmostEqual(res.fb, 923.6 * 1e3, places=9)
        self.assertAlmostEqual(res.nb, 923.6 * 1e-3, places=12)
        self.assertAlmostEqual(res.mb, 923.6 * 1e-9, places=15)
        self.assertEqual(res.order_label, "NNLO+NNLL")
        self.assertTrue(res.exact_node)
        self.assertIsNone(res.interp_err_pb)
        self.assertEqual(res.source, "LHCTopWG:TtbarNNLO")
        self.assertEqual(res.refs, ["LHCTopWG:TtbarNNLO"])

        # Alias lookup matches canonical lookup exactly.
        alias_res = hx.lookup("order:tt", sqrt_s=13.6)
        self.assertEqual(alias_res.process, "lhc-top:ttbar")
        self.assertEqual(alias_res.pb, res.pb)

        # Structured TheoryUnc and AsymRel consistency.
        unc = res.unc
        self.assertIsInstance(unc, hx.TheoryUnc)
        self.assertEqual(unc.total_rule, "quadrature")
        tot = unc.total
        self.assertIsInstance(tot, hx.AsymRel)
        self.assertGreater(tot.down, 0.0)
        self.assertGreater(tot.up, 0.0)
        self.assertAlmostEqual(res.unc_down_rel, tot.down, places=15)
        self.assertAlmostEqual(res.unc_up_rel, tot.up, places=15)

        comps = unc.components
        self.assertIn("scale", comps)
        self.assertIn("pdf_alphas", comps)
        self.assertIn("m_top", comps)
        scale = comps["scale"]
        self.assertIsInstance(scale, hx.UncComponent)
        self.assertAlmostEqual(scale.down, 33.4 / 923.6, places=12)
        self.assertAlmostEqual(scale.up, 22.6 / 923.6, places=12)
        self.assertEqual(scale.correlation, "top_ttbar_scale")

        # Combine lnN and pyhf normsys helpers (both on TheoryUnc, AsymRel, and LookupResult).
        lnn = unc.to_combine_lnn()
        self.assertEqual(lnn, tot.to_combine_lnn())
        self.assertEqual(lnn, res.to_combine_lnn())
        self.assertAlmostEqual(lnn[0], 1.0 - tot.down, places=15)
        self.assertAlmostEqual(lnn[1], 1.0 + tot.up, places=15)

        pyhf = unc.to_pyhf_normsys()
        self.assertEqual(pyhf, tot.to_pyhf_normsys())
        self.assertEqual(pyhf, res.to_pyhf_normsys())
        self.assertAlmostEqual(pyhf["lo"], 1.0 - tot.down, places=15)
        self.assertAlmostEqual(pyhf["hi"], 1.0 + tot.up, places=15)

    def test_no_bare_value_or_float_coercion_on_lookup_result(self) -> None:
        res = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
        self.assertFalse(hasattr(res, "value"))
        with self.assertRaises(TypeError):
            float(res)  # type: ignore[arg-type]
        # Frozen PyClass: attribute mutation must fail.
        with self.assertRaises(AttributeError):
            res.pb = 0.0  # type: ignore[misc]

    def test_higgs_1d_grid_requires_explicit_mh(self) -> None:
        # Missing m_h must fail loudly (no silent default!).
        with self.assertRaises(ValueError):
            hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6)

        exact = hx.lookup("lhc-higgs-wg@interim-2024:ggf", sqrt_s=13.6, m_h=125.09)
        self.assertEqual(exact.pb, 52.17)
        self.assertTrue(exact.exact_node)
        self.assertNotIn("scale", exact.unc.components)
        self.assertAlmostEqual(exact.unc.components["thu"].down, 0.067, places=12)
        self.assertAlmostEqual(exact.unc.components["thu"].up, 0.046, places=12)
        self.assertEqual(exact.unc.components["thu"].correlation, "higgs_ggf_thu")

        # Off-node interpolation between 125.00 and 125.09.
        interp = hx.lookup("lhc-higgs-wg@interim-2024:ggf", sqrt_s=13.6, m_h=125.045)
        self.assertFalse(interp.exact_node)
        self.assertGreater(interp.pb, 52.17)
        self.assertLess(interp.pb, 52.23)

    def test_lookup_errors_and_asym_rel_asymmetry(self) -> None:
        with self.assertRaises(KeyError):
            hx.lookup("lhc-top:nonexistent", sqrt_s=13.6)
        # GeV instead of TeV rejected loudly.
        with self.assertRaises(ValueError):
            hx.lookup("lhc-top:ttbar", sqrt_s=13600.0)
        # Unexpected parameter on scalar process rejected.
        with self.assertRaises(ValueError):
            hx.lookup("lhc-top:ttbar", sqrt_s=13.6, m_h=125.0)

        # Asymmetric HH uncertainty never symmetrized in Combine lnN / pyhf normsys.
        hh = hx.AsymRel(0.2104, 0.0726)
        self.assertEqual(hh.to_combine_lnn(), (1.0 - 0.2104, 1.0 + 0.0726))
        self.assertEqual(hh.to_pyhf_normsys(), {"lo": 1.0 - 0.2104, "hi": 1.0 + 0.0726})
        with self.assertRaises(ValueError):
            hx.AsymRel(-0.01, 0.05)
        with self.assertRaises(ValueError):
            hx.AsymRel(math.nan, 0.05)

        # Fix 17: down >= 1.0 must raise ValueError on to_combine_lnn() and to_pyhf_normsys().
        for bad_down in (1.0, 1.2):
            bad_asym = hx.AsymRel(bad_down, 0.5)
            with self.assertRaises(ValueError):
                bad_asym.to_combine_lnn()
            with self.assertRaises(ValueError):
                bad_asym.to_pyhf_normsys()
            bad_comp = hx.UncComponent(bad_down, 0.5)
            with self.assertRaises(ValueError):
                bad_comp.to_combine_lnn()
            with self.assertRaises(ValueError):
                bad_comp.to_pyhf_normsys()


class TestPacksAndRegistry(unittest.TestCase):
    def test_pack_from_strings_and_properties(self) -> None:
        pack = hx.Pack.from_toml_str(
            CUSTOM_PACK_TOML, tables={"tables/zprime.csv": CUSTOM_PACK_CSV}
        )
        self.assertEqual(pack.id, "demo-bsm")
        self.assertEqual(pack.edition, "2026.01")
        self.assertEqual(pack.license, "CC-BY-4.0")
        self.assertIsNone(pack.superseded_by)
        self.assertEqual(pack.process_ids, ["demo-bsm:zprime"])
        self.assertEqual(pack.br_ids, ["demo-bsm:zp_to_ll"])

        # JSON pack parsing with inline points.
        json_pack = hx.Pack.from_json_str(
            json.dumps(
                {
                    "schema": "xsec-pack/0",
                    "id": "demo-json",
                    "edition": "2026.02",
                    "license": "CC0-1.0",
                    "superseded_by": "demo-json@2026.03",
                    "source": [{"key": "DemoJSON:2026"}],
                    "process": [
                        {
                            "id": "scalar_sig",
                            "sqrt_s_tev": 13.6,
                            "cc": "self",
                            "order": {"qcd": "nlo", "label": "NLO"},
                            "source": "DemoJSON:2026",
                            "unit": "fb",
                            "value": 42.5,
                        }
                    ],
                }
            )
        )
        self.assertEqual(json_pack.id, "demo-json")
        self.assertEqual(json_pack.superseded_by, "demo-json@2026.03")
        self.assertEqual(json_pack.process_ids, ["demo-json:scalar_sig"])

        reg = hx.PackRegistry.empty()
        self.assertEqual(len(reg), 0)
        reg.mount(json_pack)
        self.assertEqual(len(reg), 1)
        res = reg.lookup("demo-json:scalar_sig", sqrt_s=13.6)
        self.assertAlmostEqual(res.fb, 42.5, places=12)
        self.assertAlmostEqual(res.pb, 0.0425, places=12)

    def test_load_pack_resolves_sibling_csv_and_mounts_in_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tables_dir = root / "tables"
            tables_dir.mkdir()
            (tables_dir / "zprime.csv").write_text(CUSTOM_PACK_CSV, encoding="utf-8")
            pack_path = root / "pack.toml"
            pack_path.write_text(CUSTOM_PACK_TOML, encoding="utf-8")

            # Test both Path and str arguments to load_pack.
            pack = hx.load_pack(pack_path)
            pack_from_str = hx.load_pack(str(pack_path))
            self.assertEqual(pack.id, "demo-bsm")
            self.assertEqual(pack_from_str.process_ids, ["demo-bsm:zprime"])

            reg = hx.PackRegistry.bundled()
            initial_count = len(reg)
            self.assertGreaterEqual(initial_count, 3)
            reg.mount(pack)
            self.assertEqual(len(reg), initial_count + 1)

            # Exact node lookup on external CSV table.
            exact = reg.lookup("demo-bsm:zprime", sqrt_s=13.6, m_zp=1500.0)
            self.assertEqual(exact.pb, 0.240)
            self.assertTrue(exact.exact_node)
            self.assertEqual(exact.interp_err_pb, 0.0)

            # Off-node PCHIP lookup provides free |pchip - linear| error estimate.
            interp = reg.lookup("demo:zp", sqrt_s=13.6, m_zp=1750.0)
            self.assertFalse(interp.exact_node)
            self.assertGreater(interp.pb, 0.055)
            self.assertLess(interp.pb, 0.240)
            self.assertIsNotNone(interp.interp_err_pb)
            self.assertGreaterEqual(interp.interp_err_pb, 0.0)  # type: ignore[arg-type]

            # reg.packs() returns structured metadata dicts.
            pack_dicts = reg.packs()
            ids = {(p["id"], p["edition"]) for p in pack_dicts}
            self.assertIn(("demo-bsm", "2026.01"), ids)
            self.assertIn(("lhc-top", "2026.12"), ids)
            self.assertIn(("lhc-top-rare", "2025.05"), ids)

            # Duplicate mount rejected.
            with self.assertRaises(ValueError):
                reg.mount(pack)

            # Missing pack file raises FileNotFoundError.
            with self.assertRaises(FileNotFoundError):
                hx.load_pack(root / "does_not_exist.toml")

            # JSON pack with sibling CSV table also resolves relative to pack parent.
            json_pack_path = root / "pack.json"
            json_pack_path.write_text(
                json.dumps(
                    {
                        "schema": "xsec-pack/0",
                        "id": "demo-bsm-json",
                        "edition": "2026.01",
                        "license": "CC-BY-4.0",
                        "source": [{"key": "DemoBSM:2026"}],
                        "process": [
                            {
                                "id": "zprime",
                                "sqrt_s_tev": 13.6,
                                "cc": "self",
                                "order": {"qcd": "nnlo", "label": "NNLO"},
                                "source": "DemoBSM:2026",
                                "unit": "pb",
                                "axes": [{"name": "m_zp", "unit": "GeV", "scale": "log"}],
                                "interp": "pchip",
                                "table": "tables/zprime.csv",
                                "unc": {
                                    "kind": "rel_percent",
                                    "total_rule": "quadrature",
                                },
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            jpack = hx.load_pack(json_pack_path)
            jreg = hx.PackRegistry.empty()
            jreg.mount(jpack)
            self.assertEqual(
                jreg.lookup("demo-bsm-json:zprime", sqrt_s=13.6, m_zp=2000.0).pb,
                0.055,
            )

    def test_alias_collision_rejected(self) -> None:
        colliding = hx.Pack.from_toml_str(
            """\
schema  = "xsec-pack/0"
id      = "custom-top"
edition = "2026.01"
license = "CC-BY-4.0"

[[source]]
key = "Custom:2026"

[[process]]
id         = "ttbar_alt"
aliases    = ["order:tt"]
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nnlo", label = "NNLO" }
source     = "Custom:2026"
unit       = "pb"
value      = 920.0
"""
        )
        reg = hx.PackRegistry.bundled()
        reg.mount(colliding)
        with self.assertRaises(ValueError):
            reg.check_alias_uniqueness()
        with self.assertRaises(ValueError):
            reg.lookup("order:tt", sqrt_s=13.6)

    def test_load_pack_rejects_path_traversal_and_ignores_extension_table_keys(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "secret.txt"
            secret.write_text("TOP_SECRET_MARKER\n1,2\n", encoding="utf-8")
            sub = root / "sub"
            sub.mkdir()

            traversal_toml = CUSTOM_PACK_TOML.replace(
                'table      = "tables/zprime.csv"',
                'table      = "../secret.txt"',
            )
            trav_path = sub / "pack_trav.toml"
            trav_path.write_text(traversal_toml, encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                hx.load_pack(trav_path)
            self.assertNotIn("TOP_SECRET_MARKER", str(ctx.exception))

            abs_toml = CUSTOM_PACK_TOML.replace(
                'table      = "tables/zprime.csv"',
                'table      = "/etc/passwd"',
            )
            abs_path = sub / "pack_abs.toml"
            abs_path.write_text(abs_toml, encoding="utf-8")
            with self.assertRaises(ValueError):
                hx.load_pack(abs_path)

            trav_json = sub / "pack_trav.json"
            trav_json.write_text(
                json.dumps(
                    {
                        "schema": "xsec-pack/0",
                        "id": "demo-trav-json",
                        "edition": "2026.01",
                        "license": "CC-BY-4.0",
                        "source": [{"key": "DemoBSM:2026"}],
                        "process": [
                            {
                                "id": "zprime",
                                "sqrt_s_tev": 13.6,
                                "cc": "self",
                                "order": {"qcd": "nnlo", "label": "NNLO"},
                                "source": "DemoBSM:2026",
                                "unit": "pb",
                                "axes": [
                                    {"name": "m_zp", "unit": "GeV", "scale": "log"}
                                ],
                                "interp": "pchip",
                                "table": "../secret.txt",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_json:
                hx.load_pack(trav_json)
            self.assertNotIn("TOP_SECRET_MARKER", str(ctx_json.exception))

            # Pack with x-* extension maps containing `table` must load cleanly!
            ext_pack_path = sub / "pack_ext.toml"
            ext_pack_path.write_text(
                """\
schema  = "xsec-pack/0"
id      = "demo-ext"
edition = "2026.01"
license = "CC-BY-4.0"
x-provenance = { table = "Table 1" }

[[source]]
key = "DemoExt:2026"

[[process]]
id         = "scalar_ext"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nnlo", label = "NNLO" }
source     = "DemoExt:2026"
unit       = "pb"
value      = 12.34
x-provenance = { table = "Table 2 of arXiv:2402.09955" }
""",
                encoding="utf-8",
            )
            ext_pack = hx.load_pack(ext_pack_path)
            self.assertEqual(ext_pack.id, "demo-ext")
            self.assertEqual(ext_pack.process_ids, ["demo-ext:scalar_ext"])


class TestLockAndCatalog(unittest.TestCase):
    def test_lock_determinism_indexing_and_exports(self) -> None:
        cat_a, report_a = hx.lock(SAMPLE_MANIFEST_A)
        cat_b, report_b = hx.lock(SAMPLE_MANIFEST_B)

        self.assertIsInstance(cat_a, hx.Catalog)
        self.assertIsInstance(report_a, hx.LintReport)
        self.assertEqual(report_a.denied_count, 0)
        self.assertEqual(report_b.denied_count, 0)
        self.assertEqual(cat_a.lock_sha256, cat_b.lock_sha256)
        self.assertEqual(
            cat_a.lock_sha256,
            "39c2d29ac75b02b98972a0f54eb33038c6dd0ff7a062ee80111d332a7388d129",
        )
        self.assertEqual(len(cat_a.lock_sha256), 64)
        self.assertEqual(cat_a.to_canonical_json(), cat_b.to_canonical_json())

        # Mapping-style catalog accessors.
        self.assertEqual(len(cat_a), 2)
        self.assertEqual(cat_a.sample_names(), ["TTto2L2Nu_22EE", "TTtoLNu2Q_22EE"])
        self.assertIn("TTto2L2Nu_22EE", cat_a)
        self.assertNotIn("UnknownSample", cat_a)

        s = cat_a["TTto2L2Nu_22EE"]
        self.assertIsInstance(s, hx.LockedSample)
        self.assertEqual(s.name, "TTto2L2Nu_22EE")
        self.assertEqual(s.dataset, "/TTto2L2Nu/NANOAODSIM")
        self.assertEqual(s.campaign, "Summer22EE")
        self.assertAlmostEqual(s.sqrt_s_tev, 13.6, places=12)
        self.assertIsNotNone(s.pb)
        self.assertAlmostEqual(s.fb, s.pb * 1e3, places=9)  # type: ignore[operator]
        self.assertAlmostEqual(s.nb, s.pb * 1e-3, places=12)  # type: ignore[operator]
        self.assertAlmostEqual(s.mb, s.pb * 1e-9, places=15)  # type: ignore[operator]
        self.assertIsNotNone(s.unc)
        self.assertEqual(s.process, "lhc-top:ttbar@2026.12")
        self.assertEqual(s.order_label, "NNLO+NNLL")
        self.assertIsNotNone(s.implied_k)
        self.assertFalse(s.overridden)
        self.assertIsNone(s.override_reason)
        self.assertTrue(s.exact_node)
        self.assertEqual(s.params, {})
        self.assertIn("LHCTopWG:TtbarNNLO", s.refs)
        self.assertIn("Czakon:2013goa", s.refs)

        # CRITICAL: LockedSample must NOT expose .value or __float__!
        self.assertFalse(hasattr(s, "value"))
        with self.assertRaises(TypeError):
            float(s)  # type: ignore[arg-type]

        # Unknown sample raises KeyError.
        with self.assertRaises(KeyError):
            _ = cat_a["NonExistentSample"]

        # rows() returns list of dicts.
        rows = cat_a.rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["name"], "TTto2L2Nu_22EE")

        # JSON & CSV exports.
        exp_json = json.loads(cat_a.export_json())
        self.assertEqual(exp_json["schema"], "xsec-export/0")
        self.assertEqual(exp_json["lock_sha256"], cat_a.lock_sha256)
        self.assertEqual(len(exp_json["samples"]), 2)

        exp_csv = cat_a.export_csv()
        csv_lines = [ln for ln in exp_csv.splitlines() if ln.strip()]
        self.assertTrue(csv_lines[0].startswith("name,dataset,sqrt_s_tev,xsec_pb"))
        self.assertEqual(len(csv_lines), 3)
        self.assertFalse(any(ln.lstrip().startswith("#") for ln in csv_lines))

        # File round-trip and SHA-256 tamper detection.
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "xsec.lock.json"
            lock_path.write_text(cat_a.to_pretty_json() + "\n", encoding="utf-8")

            reloaded_path = hx.Catalog.from_lock(lock_path)
            reloaded_str = hx.Catalog.from_lock(str(lock_path))
            reloaded_json = hx.Catalog.from_lock_json(cat_a.to_canonical_json())
            self.assertEqual(reloaded_path.lock_sha256, cat_a.lock_sha256)
            self.assertEqual(reloaded_str.lock_sha256, cat_a.lock_sha256)
            self.assertEqual(reloaded_json.lock_sha256, cat_a.lock_sha256)

            tampered = cat_a.to_canonical_json().replace(
                "TTto2L2Nu_22EE", "TTto2L2Nu_TAMPER"
            )
            with self.assertRaises(ValueError):
                hx.Catalog.from_lock_json(tampered)

    def test_lock_from_file_custom_packs_strict_mode_and_suppressions(self) -> None:
        warn_manifest = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "NoWitnessTT"
process = "lhc-top:ttbar"
"""
        # Without strict: XS010 PROVENANCE_INCOMPLETE is warn (denied_count == 0).
        _, report_warn = hx.lock(warn_manifest, strict=False)
        self.assertEqual(report_warn.denied_count, 0)
        self.assertTrue(
            any(
                d.code == "XS010" and d.level == "warn"
                for d in report_warn.diagnostics
            )
        )

        # With strict=True and default check=True: raises LintDeniedError carrying .report!
        with self.assertRaises(hx.LintDeniedError) as denied_ctx:
            hx.lock(warn_manifest, strict=True)
        self.assertIsInstance(denied_ctx.exception, ValueError)
        self.assertGreaterEqual(denied_ctx.exception.report.denied_count, 1)
        self.assertTrue(
            any(
                d.code == "XS010" and d.level == "deny"
                for d in denied_ctx.exception.report.diagnostics
            )
        )

        # With strict=True and check=False: returns (Catalog, LintReport) directly for inspection.
        _, report_strict = hx.lock(warn_manifest, strict=True, check=False)
        self.assertGreaterEqual(report_strict.denied_count, 1)
        self.assertTrue(
            any(
                d.code == "XS010" and d.level == "deny"
                for d in report_strict.diagnostics
            )
        )
        rep_json = json.loads(report_strict.to_json())
        self.assertIn("diagnostics", rep_json)
        self.assertIn("suppressed", rep_json)

        # Hard-denied rule (XS004 LHE-level matched sample) raises LintDeniedError even without strict.
        hard_deny_manifest = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "BadLHE"
generator = { xsec_pb = 50000.0, source = "lhe", matching = "mlm", lhe_level = true }
"""
        with self.assertRaises(hx.LintDeniedError) as hard_ctx:
            hx.lock(hard_deny_manifest)
        self.assertGreaterEqual(hard_ctx.exception.report.denied_count, 1)
        _, hard_rep = hx.lock(hard_deny_manifest, check=False)
        self.assertEqual(hard_rep.denied_count, hard_ctx.exception.report.denied_count)

        # Inline lint suppression recorded in report.suppressed.
        # Use a self-contained pack with explicit `origin` so XS019 does not interfere under strict=True.
        sup_pack = hx.Pack.from_toml_str(
            """\
schema  = "xsec-pack/0"
id      = "demo-sup"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "DemoSup:2026"

[[process]]
id         = "tt_bench"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nnlo", label = "NNLO" }
source     = "DemoSup:2026"
origin     = { kind = "transcribed", locator = "Table 1", printed = "923.6 pb" }
unit       = "pb"
value      = 923.6
"""
        )
        suppressed_manifest = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "SuppressedTT"
process = "demo-sup:tt_bench"
allow_lints = [{ rule = "XS010", reason = "Signal benchmark without GenXSec log" }]
"""
        _, report_sup = hx.lock(suppressed_manifest, packs=[sup_pack], strict=True)
        self.assertEqual(report_sup.denied_count, 0)
        self.assertEqual(len(report_sup.suppressed), 1)
        sup = report_sup.suppressed[0]
        self.assertIsInstance(sup, hx.SuppressedLint)
        self.assertEqual(sup.code, "XS010")
        self.assertEqual(sup.sample, "SuppressedTT")

        # Lock from file path + custom pack path + override + off-node grid sample.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tables").mkdir()
            (root / "tables" / "zprime.csv").write_text(
                CUSTOM_PACK_CSV, encoding="utf-8"
            )
            pack_path = root / "pack.toml"
            pack_path.write_text(CUSTOM_PACK_TOML, encoding="utf-8")

            manifest_path = root / "xsec.toml"
            manifest_path.write_text(
                """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ZP_1500"
process = "demo-bsm:zprime"
params = { m_zp = 1500.0 }
generator = { xsec_pb = 0.23, source = "genxsec", matching = "none" }

[[sample]]
name = "ZP_1750_offnode"
process = "demo-bsm:zprime"
params = { m_zp = 1750.0 }
generator = { xsec_pb = 0.11, source = "genxsec", matching = "none" }

[[override]]
sample = "ZP_1500"
set    = { xsec_pb = 0.25 }
expect = { xsec_pb = 0.24 }
reason = "Benchmark adjustment"
source = "Internal note"
""",
                encoding="utf-8",
            )

            cat, report = hx.lock(manifest_path, packs=[pack_path])
            self.assertEqual(report.denied_count, 0)
            s_exact = cat["ZP_1500"]
            self.assertTrue(s_exact.overridden)
            self.assertEqual(s_exact.override_reason, "Benchmark adjustment")
            self.assertAlmostEqual(s_exact.pb, 0.25, places=12)  # type: ignore[arg-type]
            self.assertEqual(s_exact.params, {"m_zp": 1500.0})

            s_off = cat["ZP_1750_offnode"]
            self.assertFalse(s_off.exact_node)
            self.assertIsNone(s_off.pb)
            self.assertEqual(s_off.params, {"m_zp": 1750.0})

            # Also verify packs=PackRegistry and packs=[Pack] produce identical lock digest.
            loaded_pack = hx.load_pack(pack_path)
            reg = hx.PackRegistry.bundled()
            reg.mount(loaded_pack)
            cat_from_reg, _ = hx.lock(str(manifest_path), packs=reg)
            cat_from_pack, _ = hx.lock(manifest_path, packs=[loaded_pack])
            self.assertEqual(cat_from_reg.lock_sha256, cat.lock_sha256)
            self.assertEqual(cat_from_pack.lock_sha256, cat.lock_sha256)

    def test_lock_loads_manifest_overlays_and_rejects_missing_or_traversal(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay_dir = root / "overlays"
            (overlay_dir / "tables").mkdir(parents=True)
            (overlay_dir / "tables" / "zprime.csv").write_text(
                CUSTOM_PACK_CSV, encoding="utf-8"
            )
            (overlay_dir / "zprime.toml").write_text(CUSTOM_PACK_TOML, encoding="utf-8")

            manifest_ok = root / "xsec_overlay.toml"
            manifest_ok.write_text(
                """\
schema = "xsec-analysis/0"
overlays = ["overlays/zprime.toml"]
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ZP_1500_overlay"
process = "demo-bsm:zprime"
params = { m_zp = 1500.0 }
generator = { xsec_pb = 0.24, source = "genxsec", matching = "none" }
""",
                encoding="utf-8",
            )
            cat, report = hx.lock(manifest_ok)
            self.assertEqual(report.denied_count, 0)
            self.assertAlmostEqual(cat["ZP_1500_overlay"].pb, 0.24, places=12)  # type: ignore[arg-type]

            cat_str, _ = hx.lock(str(manifest_ok))
            self.assertEqual(cat_str.lock_sha256, cat.lock_sha256)

            # Missing overlay must raise FileNotFoundError.
            manifest_missing = root / "xsec_missing_overlay.toml"
            manifest_missing.write_text(
                """\
schema = "xsec-analysis/0"
overlays = ["overlays/does_not_exist.toml"]
[defaults]
sqrt_s_tev = 13.6
""",
                encoding="utf-8",
            )
            with self.assertRaises(FileNotFoundError):
                hx.lock(manifest_missing)

            # Traversal / absolute overlays must raise ValueError.
            manifest_trav = root / "xsec_trav_overlay.toml"
            manifest_trav.write_text(
                """\
schema = "xsec-analysis/0"
overlays = ["../outside.toml"]
[defaults]
sqrt_s_tev = 13.6
""",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                hx.lock(manifest_trav)

            manifest_abs = root / "xsec_abs_overlay.toml"
            manifest_abs.write_text(
                """\
schema = "xsec-analysis/0"
overlays = ["/etc/passwd"]
[defaults]
sqrt_s_tev = 13.6
""",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                hx.lock(manifest_abs)

    def test_off_node_samples_resolved_in_catalog_exports_and_tables(self) -> None:
        # Bundled off-node Higgs sample resolves automatically with registry=None.
        higgs_manifest = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ggF_offnode"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
generator = { xsec_pb = 52.2, source = "genxsec", matching = "none" }
"""
        cat, report = hx.lock(higgs_manifest)
        self.assertEqual(report.denied_count, 0)
        self.assertFalse(cat["ggF_offnode"].exact_node)
        self.assertIsNone(cat["ggF_offnode"].pb)

        exp_json = json.loads(cat.export_json())
        self.assertEqual(len(exp_json["samples"]), 1)
        row = exp_json["samples"][0]
        self.assertEqual(row["name"], "ggF_offnode")
        self.assertGreater(row["xsec_pb"], 52.17)
        self.assertLess(row["xsec_pb"], 52.23)

        exp_csv_lines = [ln for ln in cat.export_csv().splitlines() if ln.strip()]
        self.assertEqual(len(exp_csv_lines), 2)
        self.assertTrue(exp_csv_lines[1].startswith("ggF_offnode,"))

        tex = cat.to_latex(format="latex")
        self.assertIn("ggF\\_offnode", tex)
        self.assertIn("check: recomputed", cat.explain())
        self.assertIn("ggF_offnode", cat.explain())

        # Custom pack off-node sample resolves when custom registry is passed.
        custom_pack = hx.Pack.from_toml_str(
            CUSTOM_PACK_TOML, tables={"tables/zprime.csv": CUSTOM_PACK_CSV}
        )
        reg = hx.PackRegistry.bundled()
        reg.mount(custom_pack)
        zp_manifest = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ZP_1750_off"
process = "demo-bsm:zprime"
params = { m_zp = 1750.0 }
generator = { xsec_pb = 0.11, source = "genxsec", matching = "none" }
"""
        zp_cat, zp_rep = hx.lock(zp_manifest, packs=reg)
        self.assertEqual(zp_rep.denied_count, 0)
        zp_json = json.loads(zp_cat.export_json(registry=reg))
        self.assertEqual(len(zp_json["samples"]), 1)
        self.assertGreater(zp_json["samples"][0]["xsec_pb"], 0.055)
        self.assertLess(zp_json["samples"][0]["xsec_pb"], 0.240)
        zp_csv_lines = [
            ln for ln in zp_cat.export_csv(registry=reg).splitlines() if ln.strip()
        ]
        self.assertEqual(len(zp_csv_lines), 2)
        zp_tex = zp_cat.to_latex(format="markdown", registry=reg)
        self.assertIn("ZP", zp_tex)

    def test_missing_file_paths_raise_file_not_found_and_default_rel_tol(self) -> None:
        with self.assertRaises(FileNotFoundError):
            hx.lock("nonexistent_xsec.toml")
        with self.assertRaises(FileNotFoundError):
            hx.check_table("nonexistent_table.csv")
        with self.assertRaises(FileNotFoundError):
            hx.lock("missing_dir/xsec_manifest")

        # Single-line inline JSON still works without triggering FileNotFoundError.
        inline_report = json.loads(hx.check_table('{"TT": 923.6}', as_json=True))
        self.assertEqual(inline_report["findings"], [])

        # Default rel_tol is 1e-4 (5e-4 drift is detected as drift, not match).
        cat, _ = hx.lock(SAMPLE_MANIFEST_A)
        exact_pb = cat["TTto2L2Nu_22EE"].pb
        assert exact_pb is not None
        drifted_pb = exact_pb * (1.0 + 5e-4)
        with self.assertRaises(hx.TableAuditError) as audit_exc:
            hx.check_table(
                f"name,xsec_pb\nTTto2L2Nu_22EE,{drifted_pb}\n",
                against=cat,
                as_json=True,
            )
        audit_payload = json.loads(audit_exc.exception.report)
        self.assertAlmostEqual(audit_payload["rel_tol"], 1e-4, places=15)
        tt_row = next(
            r for r in audit_payload["rows"] if r["name"] == "TTto2L2Nu_22EE"
        )
        self.assertEqual(tt_row["status"], "drift")

        # Opting out via raise_on_failure=False returns the exact same report string directly.
        audit_optout = json.loads(
            hx.check_table(
                f"name,xsec_pb\nTTto2L2Nu_22EE,{drifted_pb}\n",
                against=cat,
                as_json=True,
                raise_on_failure=False,
            )
        )
        self.assertEqual(audit_optout, audit_payload)

    def test_get_type_hints_python39_compatible_for_all_public_functions(self) -> None:
        public_funcs = [
            getattr(hx, name)
            for name in hx.__all__
            if inspect.isfunction(getattr(hx, name))
        ]
        self.assertGreaterEqual(len(public_funcs), 4)
        for fn in public_funcs:
            hints = typing.get_type_hints(fn)
            self.assertIn("return", hints)

        # Also verify CLI entrypoint does not use PEP 604 `|` unions at runtime.
        hints = typing.get_type_hints(hx_cli.main)
        self.assertIn("return", hints)

    def test_lock_strict_raises_on_denied(self) -> None:
        warn_manifest = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "NoWitnessTT"
process = "lhc-top:ttbar"
"""
        with self.assertRaises(hx.LintDeniedError) as ctx:
            hx.lock(warn_manifest, strict=True)
        self.assertIsInstance(ctx.exception, ValueError)
        self.assertGreaterEqual(ctx.exception.report.denied_count, 1)
        self.assertTrue(
            any(
                d.code == "XS010" and d.level == "deny"
                for d in ctx.exception.report.diagnostics
            )
        )

        # check=False returns (Catalog, LintReport) without raising so callers can inspect diagnostics.
        _, rep = hx.lock(warn_manifest, strict=True, check=False)
        self.assertEqual(rep.denied_count, ctx.exception.report.denied_count)

        # Hard-denied rule (matched LHE XS009) raises LintDeniedError even with strict=False.
        hard_deny = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "MatchedLhe"
generator = { xsec_pb = 50000.0, source = "lhe", matching = "fxfx", lhe_level = true }
"""
        with self.assertRaises(hx.LintDeniedError) as hard_ctx:
            hx.lock(hard_deny, strict=False)
        self.assertGreaterEqual(hard_ctx.exception.report.denied_count, 1)


class TestProvenanceAndAbout(unittest.TestCase):
    def test_lookup_provenance_and_explain_process_and_br(self) -> None:
        res = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
        prov = res.provenance
        self.assertIsInstance(prov, hx.Provenance)
        self.assertEqual(prov.source, "LHCTopWG:TtbarNNLO")
        self.assertAlmostEqual(prov.check_recomputed, 923.6, places=12)
        self.assertTrue(prov.check_exact)
        self.assertTrue(len(prov.equation_latex) > 0)
        self.assertGreaterEqual(len(prov.variables), 1)
        self.assertEqual(prov.variables[0]["value"], 923.6)
        self.assertEqual(prov.variables[0]["unit"], "pb")

        txt = prov.to_text()
        self.assertIn("lhc-top@2026.12:ttbar", txt)
        self.assertIn("check: recomputed", txt)
        self.assertIn("\\begin{align*}", prov.to_latex())
        jdata = json.loads(prov.to_json())
        self.assertEqual(jdata["schema"], "xsec-explain/unstable")
        self.assertTrue(jdata["check_exact"])

        # Frozen PyClass: mutation must fail.
        with self.assertRaises(AttributeError):
            prov.check_exact = False  # type: ignore[misc]

        # hx.explain_process matches LookupResult.provenance.
        proc_prov = hx.explain_process("lhc-top:ttbar", sqrt_s=13.6)
        self.assertEqual(proc_prov, prov)

        # Off-node interpolation provenance carries bracketing variables and printed=None.
        interp = hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.045)
        self.assertIsNone(interp.provenance.printed)
        self.assertGreaterEqual(len(interp.provenance.variables), 2)
        self.assertAlmostEqual(
            interp.provenance.check_recomputed, interp.pb, delta=1e-4
        )

        # hx.explain_br works on bundled PDG BRs and raises KeyError on unknown IDs.
        br_prov = hx.explain_br("pdg-br:w_to_lnu")
        self.assertIsInstance(br_prov, hx.Provenance)
        self.assertTrue(br_prov.check_exact)
        self.assertIn("pdg-br@2026:w_to_lnu", br_prov.to_text())
        self.assertIn("\\begin{align*}", br_prov.to_latex())
        with self.assertRaises(KeyError):
            hx.explain_br("pdg-br:does_not_exist")

        # Custom pack with explicit transcribed origin exposes locator & printed verbatim.
        pack_with_origin = hx.Pack.from_toml_str(
            """\
schema  = "xsec-pack/0"
id      = "demo-origin"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "DemoOrigin:2026"

[[process]]
id         = "bench"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nnlo", label = "NNLO" }
source     = "DemoOrigin:2026"
origin     = { kind = "transcribed", locator = "Table 3, row 2", printed = "1.200 pb" }
unit       = "pb"
value      = 1.2
"""
        )
        self.assertEqual(len(pack_with_origin.content_sha256), 64)
        orig_prov = hx.explain_process(
            "demo-origin:bench", sqrt_s=13.6, packs=[pack_with_origin]
        )
        self.assertEqual(orig_prov.source, "DemoOrigin:2026")
        self.assertEqual(orig_prov.locator, "Table 3, row 2")
        self.assertEqual(orig_prov.printed, "1.200 pb")
        self.assertTrue(orig_prov.check_exact)

    def test_locked_sample_and_catalog_explain_and_about(self) -> None:
        cat, _ = hx.lock(SAMPLE_MANIFEST_A)
        sample = cat["TTto2L2Nu_22EE"]
        s_prov = sample.explain()
        c_prov = cat.explain("TTto2L2Nu_22EE")
        self.assertIsInstance(s_prov, hx.Provenance)
        self.assertEqual(s_prov, c_prov)
        self.assertTrue(s_prov.check_exact)
        assert sample.pb is not None
        self.assertAlmostEqual(s_prov.check_recomputed, sample.pb, places=10)
        self.assertIn("TTto2L2Nu_22EE", s_prov.to_text())
        self.assertIn("pdg-br@2026:w_to_lnu", s_prov.to_text())

        with self.assertRaises(KeyError):
            cat.explain("NoSuchSample")

        # Custom-pack locked sample explains offline with zero arguments AND with registry.
        custom_pack = hx.Pack.from_toml_str(
            CUSTOM_PACK_TOML, tables={"tables/zprime.csv": CUSTOM_PACK_CSV}
        )
        reg = hx.PackRegistry.bundled()
        reg.mount(custom_pack)
        zp_cat, _ = hx.lock(
            """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ZP_1500"
process = "demo-bsm:zprime"
params = { m_zp = 1500.0 }
generator = { xsec_pb = 0.24, source = "genxsec", matching = "none" }
""",
            packs=reg,
        )
        offline_prov = zp_cat["ZP_1500"].explain()
        verified_prov = zp_cat["ZP_1500"].explain(registry=reg)
        self.assertTrue(offline_prov.check_exact)
        self.assertTrue(verified_prov.check_exact)
        self.assertAlmostEqual(offline_prov.check_recomputed, 0.24, places=12)
        self.assertAlmostEqual(verified_prov.check_recomputed, 0.24, places=12)

        # hx.about() returns structured metadata including bundled packs & content_sha256.
        info = hx.about()
        self.assertEqual(info["version"], hx.__version__)
        self.assertIn("git_sha", info)
        self.assertIn("bundled-packs", info["features"])
        self.assertIn("cli", info["features"])
        self.assertGreaterEqual(len(info["packs"]), 3)
        for pack_meta in info["packs"]:
            self.assertEqual(len(pack_meta["content_sha256"]), 64)
        self.assertIn("citation", info)

        info_with_custom = hx.about(packs=[custom_pack])
        pack_refs = {p["ref"] for p in info_with_custom["packs"]}
        self.assertIn("demo-bsm@2026.01", pack_refs)


class TestCliModule(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "hep_xsec", *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_version_packs_and_lookup(self) -> None:
        ver = self._run_cli("--version")
        self.assertEqual(ver.returncode, 0, ver.stderr)
        self.assertEqual(hx.__version__, "0.2.0")
        self.assertIn(hx.__version__, ver.stdout)

        ver_short = self._run_cli("-V")
        self.assertEqual(ver_short.returncode, 0, ver_short.stderr)
        self.assertIn(hx.__version__, ver_short.stdout)

        packs = self._run_cli("packs")
        self.assertEqual(packs.returncode, 0, packs.stderr)
        self.assertIn("lhc-top@2026.12", packs.stdout)
        self.assertIn("lhc-top-rare@2025.05", packs.stdout)
        self.assertIn("pdg-br@2026", packs.stdout)

        packs_list = self._run_cli("packs", "list")
        self.assertEqual(packs_list.returncode, 0, packs_list.stderr)
        self.assertEqual(packs_list.stdout, packs.stdout)

        packs_show = self._run_cli("packs", "show", "lhc-top@2026.12")
        self.assertEqual(packs_show.returncode, 0, packs_show.stderr)
        self.assertIn("Pack:      lhc-top@2026.12", packs_show.stdout)
        self.assertIn("lhc-top:ttbar", packs_show.stdout)

        packs_show_json = self._run_cli("packs", "show", "lhc-top", "--json")
        self.assertEqual(packs_show_json.returncode, 0, packs_show_json.stderr)
        shown = json.loads(packs_show_json.stdout)
        self.assertEqual(len(shown), 1)
        self.assertEqual(shown[0]["id"], "lhc-top")

        packs_missing = self._run_cli("packs", "show", "no-such-pack@9999")
        self.assertEqual(packs_missing.returncode, 1)

        lk = self._run_cli("lookup", "lhc-top:ttbar", "--sqrt-s", "13.6")
        self.assertEqual(lk.returncode, 0, lk.stderr)
        self.assertIn("923.6 pb", lk.stdout)

        lk_json = self._run_cli(
            "lookup",
            "lhc-higgs-wg@interim-2024:ggf",
            "--sqrt-s",
            "13.6",
            "--param",
            "m_h=125.09",
            "--json",
        )
        self.assertEqual(lk_json.returncode, 0, lk_json.stderr)
        data = json.loads(lk_json.stdout)
        self.assertEqual(data["pb"], 52.17)
        self.assertNotIn("value", data)

    def test_cli_lock_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "xsec.toml"
            lockfile = root / "xsec.lock.json"
            manifest.write_text(SAMPLE_MANIFEST_A, encoding="utf-8")

            res_lock = self._run_cli("lock", str(manifest), "-o", str(lockfile))
            self.assertEqual(res_lock.returncode, 0, res_lock.stderr)
            self.assertTrue(lockfile.is_file())

            res_csv = self._run_cli("export", str(lockfile), "--format", "csv")
            self.assertEqual(res_csv.returncode, 0, res_csv.stderr)
            self.assertIn("TTto2L2Nu_22EE", res_csv.stdout)

            res_json = self._run_cli("export", str(lockfile), "--format", "json")
            self.assertEqual(res_json.returncode, 0, res_json.stderr)
            payload = json.loads(res_json.stdout)
            self.assertEqual(payload["schema"], "xsec-export/0")

            # Live Wave-1 wired APIs: to_latex, to_bibtex, diff, check_table
            cat_a, _ = hx.lock(SAMPLE_MANIFEST_A)
            tex = cat_a.to_latex(format="latex", group_by="era", units="auto")
            bib = cat_a.to_bibtex()
            self.assertIn(cat_a.lock_sha256, tex)
            self.assertIn("\\cite{", tex)
            self.assertIn("@article{Czakon:2013goa,", bib)

            manifest_b = (
                SAMPLE_MANIFEST_A
                + '\n[[override]]\nsample = "TTto2L2Nu_22EE"\nset = { xsec_pb = 100.0 }\nreason = "Test override"\nsource = "Audit"\n'
            )
            cat_b, _ = hx.lock(manifest_b)
            diff_json = json.loads(hx.diff(cat_a, cat_b, format="json"))
            self.assertEqual(diff_json["old_lock_sha256"], cat_a.lock_sha256)
            self.assertEqual(diff_json["new_lock_sha256"], cat_b.lock_sha256)
            self.assertTrue(len(diff_json["samples"]) >= 1)

            bad_table = (
                "name,xsec_pb\n"
                "QCDB_HT-1000to1500,55.15\n"
                "QCDB_HT-1500to2000,4729.0\n"
                "QCDB_HT-2000to9999,0.8673\n"
                "ZeroSample,0.0\n"
            )
            with self.assertRaises(hx.TableAuditError) as chk_exc:
                hx.check_table(bad_table, as_json=True)
            chk = json.loads(chk_exc.exception.report)
            codes = {f["code"] for f in chk["findings"]}
            self.assertIn("XS001", codes)
            self.assertIn("XS013", codes)
            self.assertEqual(
                json.loads(
                    hx.check_table(bad_table, as_json=True, raise_on_failure=False)
                ),
                chk,
            )

            audit_table = (
                "name,xsec_pb\n"
                f"TTto2L2Nu_22EE,{cat_a['TTto2L2Nu_22EE'].pb}\n"
                f"TTtoLNu2Q_22EE,{cat_a['TTtoLNu2Q_22EE'].pb}\n"
            )
            aud = json.loads(hx.check_table(audit_table, against=cat_a, as_json=True))
            self.assertEqual(aud["lock_sha256"], cat_a.lock_sha256)

    def test_cli_check_and_audit_exit_codes_text_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "xsec.toml"
            lockfile = root / "xsec.lock.json"
            manifest.write_text(SAMPLE_MANIFEST_A, encoding="utf-8")

            res_lock = self._run_cli(
                "lock", str(manifest), "-o", str(lockfile), "--explain"
            )
            self.assertEqual(res_lock.returncode, 0, res_lock.stderr)
            self.assertIn("TTto2L2Nu_22EE", res_lock.stdout)
            self.assertIn("equation:", res_lock.stdout)
            self.assertIn("check: recomputed", res_lock.stdout)

            cat = hx.Catalog.from_lock(lockfile)
            good_csv = root / "good.csv"
            good_csv.write_text(
                f"name,xsec_pb\n"
                f"TTto2L2Nu_22EE,{cat['TTto2L2Nu_22EE'].pb}\n"
                f"TTtoLNu2Q_22EE,{cat['TTtoLNu2Q_22EE'].pb}\n",
                encoding="utf-8",
            )
            bad_csv = root / "bad.csv"
            bad_csv.write_text(
                "name,xsec_pb\n"
                "ZeroSample,0.0\n"
                "DupSample,10.0\n"
                "DupSample,10.0\n",
                encoding="utf-8",
            )
            drifted_csv = root / "drifted.csv"
            drifted_csv.write_text(
                f"name,xsec_pb\n"
                f"TTto2L2Nu_22EE,{(cat['TTto2L2Nu_22EE'].pb or 0.0) * 1.10}\n"
                f"TTtoLNu2Q_22EE,{cat['TTtoLNu2Q_22EE'].pb}\n",
                encoding="utf-8",
            )

            # `check` exit codes: good -> 0, bad -> 1 in BOTH text and --json modes.
            chk_good_txt = self._run_cli("check", str(good_csv), "-f", "csv")
            self.assertEqual(chk_good_txt.returncode, 0, chk_good_txt.stdout + chk_good_txt.stderr)
            chk_good_json = self._run_cli("check", str(good_csv), "--json")
            self.assertEqual(chk_good_json.returncode, 0, chk_good_json.stdout + chk_good_json.stderr)
            self.assertEqual(json.loads(chk_good_json.stdout)["findings"], [])

            chk_bad_txt = self._run_cli("check", str(bad_csv))
            self.assertEqual(chk_bad_txt.returncode, 1, chk_bad_txt.stdout + chk_bad_txt.stderr)
            self.assertIn("XS001", chk_bad_txt.stdout)
            chk_bad_json = self._run_cli("check", str(bad_csv), "--json")
            self.assertEqual(chk_bad_json.returncode, 1, chk_bad_json.stdout + chk_bad_json.stderr)
            self.assertTrue(len(json.loads(chk_bad_json.stdout)["findings"]) >= 2)

            # `audit` exit codes: good -> 0, drifted -> 1 in BOTH text and --json modes.
            aud_good_txt = self._run_cli(
                "audit", str(good_csv), "--against", str(lockfile), "-f", "csv"
            )
            self.assertEqual(aud_good_txt.returncode, 0, aud_good_txt.stdout + aud_good_txt.stderr)
            aud_good_json = self._run_cli(
                "audit", str(good_csv), "--against", str(lockfile), "--json"
            )
            self.assertEqual(aud_good_json.returncode, 0, aud_good_json.stdout + aud_good_json.stderr)
            self.assertTrue(
                all(r["status"] == "match" for r in json.loads(aud_good_json.stdout)["rows"])
            )

            aud_drift_txt = self._run_cli(
                "audit", str(drifted_csv), "--against", str(lockfile)
            )
            self.assertEqual(aud_drift_txt.returncode, 1, aud_drift_txt.stdout + aud_drift_txt.stderr)
            self.assertIn("DRIFT", aud_drift_txt.stdout)
            aud_drift_json = self._run_cli(
                "audit", str(drifted_csv), "--against", str(lockfile), "--json"
            )
            self.assertEqual(aud_drift_json.returncode, 1, aud_drift_json.stdout + aud_drift_json.stderr)
            self.assertTrue(
                any(r["status"] == "drift" for r in json.loads(aud_drift_json.stdout)["rows"])
            )

    def test_cli_export_and_table_pack_flag_and_short_format_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tables").mkdir()
            (root / "tables" / "zprime.csv").write_text(
                CUSTOM_PACK_CSV, encoding="utf-8"
            )
            pack_path = root / "pack.toml"
            pack_path.write_text(CUSTOM_PACK_TOML, encoding="utf-8")

            manifest = root / "xsec.toml"
            lockfile = root / "xsec.lock.json"
            manifest.write_text(
                """\
schema = "xsec-analysis/0"
overlays = ["pack.toml"]
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ZP_1750_off"
process = "demo-bsm:zprime"
params = { m_zp = 1750.0 }
generator = { xsec_pb = 0.11, source = "genxsec", matching = "none" }
""",
                encoding="utf-8",
            )

            res_lock = self._run_cli("lock", str(manifest), "-o", str(lockfile))
            self.assertEqual(res_lock.returncode, 0, res_lock.stderr)

            res_exp = self._run_cli(
                "export", str(lockfile), "-f", "json", "--pack", str(pack_path)
            )
            self.assertEqual(res_exp.returncode, 0, res_exp.stderr)
            exp_data = json.loads(res_exp.stdout)
            self.assertEqual(len(exp_data["samples"]), 1)
            self.assertEqual(exp_data["samples"][0]["name"], "ZP_1750_off")

            res_exp_csv = self._run_cli(
                "export", str(lockfile), "-f", "csv", "--pack", str(pack_path)
            )
            self.assertEqual(res_exp_csv.returncode, 0, res_exp_csv.stderr)
            self.assertIn("ZP_1750_off,", res_exp_csv.stdout)

            res_tbl = self._run_cli(
                "table", str(lockfile), "-f", "markdown", "--pack", str(pack_path)
            )
            self.assertEqual(res_tbl.returncode, 0, res_tbl.stderr)
            self.assertTrue(
                "ZP_1750_off" in res_tbl.stdout or "ZP\\_1750\\_off" in res_tbl.stdout,
                res_tbl.stdout,
            )

            # Verify -f short flag on diff as well.
            res_diff = self._run_cli(
                "diff", str(lockfile), str(lockfile), "-f", "json"
            )
            self.assertEqual(res_diff.returncode, 0, res_diff.stderr)
            diff_data = json.loads(res_diff.stdout)
            self.assertEqual(diff_data["samples"], [])

            # Verify --exit-code on identical vs differing locks.
            res_same = self._run_cli(
                "diff", str(lockfile), str(lockfile), "--exit-code"
            )
            self.assertEqual(res_same.returncode, 0, res_same.stderr)

            manifest2 = root / "xsec2.toml"
            lockfile2 = root / "xsec2.lock.json"
            manifest2.write_text(SAMPLE_MANIFEST_A, encoding="utf-8")
            self.assertEqual(
                self._run_cli("lock", str(manifest2), "-o", str(lockfile2)).returncode,
                0,
            )
            res_diff_rc = self._run_cli(
                "diff", str(lockfile), str(lockfile2), "--exit-code"
            )
            self.assertEqual(res_diff_rc.returncode, 1)
            self.assertEqual(res_diff_rc.stderr, "")

    def test_cli_explain_about_import_sqrt_s_sig_figs_and_rust_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "xsec.toml"
            lockfile = root / "xsec.lock.json"
            manifest.write_text(SAMPLE_MANIFEST_A, encoding="utf-8")
            self.assertEqual(
                self._run_cli("lock", str(manifest), "-o", str(lockfile)).returncode, 0
            )

            # `explain` subcommand on process, BR, lockfile sample, and --all.
            exp_proc = self._run_cli("explain", "lhc-top:ttbar", "--sqrt-s", "13.6")
            self.assertEqual(exp_proc.returncode, 0, exp_proc.stderr)
            self.assertIn("check: recomputed", exp_proc.stdout)

            lk_exp = self._run_cli(
                "lookup", "lhc-top:ttbar", "--sqrt-s", "13.6", "--explain"
            )
            self.assertEqual(lk_exp.returncode, 0, lk_exp.stderr)
            self.assertEqual(lk_exp.stdout, exp_proc.stdout)

            exp_br = self._run_cli("explain", "pdg-br:w_to_lnu", "--format", "json")
            self.assertEqual(exp_br.returncode, 0, exp_br.stderr)
            self.assertEqual(json.loads(exp_br.stdout)["schema"], "xsec-explain/unstable")

            exp_samp = self._run_cli("explain", str(lockfile), "TTto2L2Nu_22EE")
            self.assertEqual(exp_samp.returncode, 0, exp_samp.stderr)
            self.assertIn("TTto2L2Nu_22EE", exp_samp.stdout)

            exp_all = self._run_cli(
                "explain", str(lockfile), "--all", "--format", "json"
            )
            self.assertEqual(exp_all.returncode, 0, exp_all.stderr)
            self.assertEqual(len(json.loads(exp_all.stdout)["reports"]), 2)

            # `about` subcommand (text and JSON).
            about_txt = self._run_cli("about")
            self.assertEqual(about_txt.returncode, 0, about_txt.stderr)
            self.assertIn(f"hep-xsec {hx.__version__}", about_txt.stdout)
            self.assertIn("lhc-top@2026.12", about_txt.stdout)
            self.assertIn("lhc-top-rare@2025.05", about_txt.stdout)

            about_json = self._run_cli("about", "--json")
            self.assertEqual(about_json.returncode, 0, about_json.stderr)
            about_data = json.loads(about_json.stdout)
            self.assertEqual(about_data["version"], hx.__version__)
            self.assertEqual(about_data, hx.about())

            # Fix 23: tiny 1e-9 pb cross section formats with sig figs, never 0.000000 pb.
            tiny_pack = root / "tiny_pack.toml"
            tiny_pack.write_text(
                """\
schema  = "xsec-pack/0"
id      = "tiny-test"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "Tiny:2026"
[[process]]
id         = "rare"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "lo", label = "LO" }
source     = "Tiny:2026"
unit       = "pb"
value      = 1e-9
""",
                encoding="utf-8",
            )
            tiny_lk = self._run_cli(
                "lookup", "tiny-test:rare", "--sqrt-s", "13.6", "--pack", str(tiny_pack)
            )
            self.assertEqual(tiny_lk.returncode, 0, tiny_lk.stderr)
            self.assertIn("1e-9 pb", tiny_lk.stdout)
            self.assertNotIn("0.000000 pb", tiny_lk.stdout)

            # Fix 19: `import` requires explicit `--sqrt-s` when source carries no energy.
            pmg_file = root / "pmg.txt"
            pmg_file.write_text(
                "dataset_number physics_short crossSection genFiltEff kFactor relUncertUP relUncertDOWN generator_name etag\n"
                "410470 PhPy8EG_ttbar 729.77 0.54382 1.139756 0.048 -0.056 PowhegPythia8EvtGen e6337\n",
                encoding="utf-8",
            )
            pmg_no_e = self._run_cli("import", "pmg", str(pmg_file))
            self.assertEqual(pmg_no_e.returncode, 1)
            self.assertIn("--sqrt-s", pmg_no_e.stderr)

            pmg_ok = self._run_cli(
                "import", "pmg", str(pmg_file), "--sqrt-s", "13.6", "--license", "CC0-1.0"
            )
            self.assertEqual(pmg_ok.returncode, 0, pmg_ok.stderr)
            self.assertIn('license = "CC0-1.0"', pmg_ok.stdout)

            genxsec_file = root / "genxsec.log"
            genxsec_file.write_text(
                "After filter: final cross section = 1.234e+02 +- 5.0e-01 pb\n",
                encoding="utf-8",
            )
            gx_no_e = self._run_cli("import", "genxsec", str(genxsec_file))
            self.assertEqual(gx_no_e.returncode, 1)
            self.assertIn("--sqrt-s", gx_no_e.stderr)

            xsdb_file = root / "xsdb.json"
            xsdb_file.write_text(
                '[{"process_name": "TT_test", "cross_section": 833.9}]',
                encoding="utf-8",
            )
            xsdb_no_e = self._run_cli("import", "xsdb", str(xsdb_file))
            self.assertEqual(xsdb_no_e.returncode, 1)
            self.assertIn("--sqrt-s", xsdb_no_e.stderr)

            susy_file = root / "susy.json"
            susy_file.write_text(
                '{"process_id": "gluino", "parameters": [["m_gl"]], "data": {"1000": {"xsec_pb": 0.325}}}',
                encoding="utf-8",
            )
            susy_no_e = self._run_cli("import", "susy-wg", str(susy_file))
            self.assertEqual(susy_no_e.returncode, 1)
            self.assertIn("--sqrt-s", susy_no_e.stderr)

            # Byte-identical parity between compiled Rust `hep-xsec` binary and Python CLI!
            repo_root = Path(__file__).resolve().parents[2]
            rust_bin: typing.Optional[Path] = None
            for candidate in (
                repo_root / "target" / "debug" / "hep-xsec",
                repo_root / "target" / "release" / "hep-xsec",
            ):
                if candidate.is_file():
                    rust_bin = candidate
                    break
            if rust_bin is not None:
                parity_cases = [
                    ("--version",),
                    ("packs",),
                    ("packs", "show", "lhc-top@2026.12", "--json"),
                    ("lookup", "lhc-top:ttbar", "--sqrt-s", "13.6"),
                    ("lookup", "lhc-top:ttbar", "--sqrt-s", "13.6", "--explain"),
                    ("explain", "pdg-br:w_to_lnu", "--format", "latex"),
                    ("explain", "pdg-br:w_to_lnu", "--format", "json"),
                    ("explain", str(lockfile), "TTto2L2Nu_22EE"),
                    ("about",),
                    ("about", "--json"),
                    ("lock", str(manifest), "-o", "-", "--canonical"),
                    ("import", "pmg", str(pmg_file)),
                    ("import", "pmg", str(pmg_file), "--sqrt-s", "13.6"),
                ]
                for case in parity_cases:
                    rs_res = subprocess.run(
                        [str(rust_bin), *case],
                        capture_output=True,
                        check=False,
                    )
                    py_res = subprocess.run(
                        [sys.executable, "-m", "hep_xsec", *case],
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(py_res.returncode, rs_res.returncode, f"case={case}")
                    if "--json" in case:
                        self.assertEqual(
                            json.loads(py_res.stdout.decode("utf-8")),
                            json.loads(rs_res.stdout.decode("utf-8")),
                            f"JSON mismatch for {case}",
                        )
                    else:
                        self.assertEqual(
                            py_res.stdout, rs_res.stdout, f"stdout mismatch for {case}"
                        )
                    self.assertEqual(py_res.stderr, rs_res.stderr, f"stderr mismatch for {case}")

    def test_explain_output_identical_between_rust_and_python_cli(self) -> None:
        explain_output_identical_between_rust_and_python_cli(self)


def explain_output_identical_between_rust_and_python_cli(
    tc: unittest.TestCase,
) -> None:
    """Section 7.7 regression check: byte-identical `explain` output across Rust and Python CLIs."""
    repo_root = Path(__file__).resolve().parents[2]
    rust_bin: typing.Optional[Path] = None
    for candidate in (
        repo_root / "target" / "debug" / "hep-xsec",
        repo_root / "target" / "release" / "hep-xsec",
    ):
        if candidate.is_file():
            rust_bin = candidate
            break
    if rust_bin is None:
        tc.skipTest("compiled Rust hep-xsec binary not present in target/")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = root / "xsec.toml"
        lockfile = root / "xsec.lock.json"
        manifest.write_text(SAMPLE_MANIFEST_A, encoding="utf-8")
        lock_res = subprocess.run(
            [str(rust_bin), "lock", str(manifest), "-o", str(lockfile)],
            capture_output=True,
            check=False,
        )
        tc.assertEqual(lock_res.returncode, 0, lock_res.stderr)

        explain_cases = [
            ("explain", "lhc-top:ttbar", "--sqrt-s", "13.6"),
            ("explain", "lhc-top:ttbar", "--sqrt-s", "13.6", "--format", "latex"),
            ("explain", "lhc-top:ttbar", "--sqrt-s", "13.6", "--format", "json"),
            ("explain", "lhc-higgs-wg:vbf", "--sqrt-s", "13.6", "--param", "m_h=125.2"),
            (
                "explain",
                "lhc-higgs-wg:vbf",
                "--sqrt-s",
                "13.6",
                "--param",
                "m_h=125.2",
                "--format",
                "latex",
            ),
            ("explain", "pdg-br:w_to_lnu"),
            ("explain", "pdg-br:w_to_lnu", "--format", "latex"),
            ("explain", "pdg-br:w_to_lnu", "--format", "json"),
            ("explain", str(lockfile), "TTto2L2Nu_22EE"),
            ("explain", str(lockfile), "TTto2L2Nu_22EE", "--format", "latex"),
            ("explain", str(lockfile), "TTto2L2Nu_22EE", "--format", "json"),
            ("explain", str(lockfile), "--all"),
            ("explain", str(lockfile), "--all", "--format", "json"),
        ]
        for case in explain_cases:
            rs_res = subprocess.run(
                [str(rust_bin), *case], capture_output=True, check=False
            )
            py_res = subprocess.run(
                [sys.executable, "-m", "hep_xsec", *case],
                capture_output=True,
                check=False,
            )
            tc.assertEqual(rs_res.returncode, 0, f"Rust CLI failed for {case}: {rs_res.stderr!r}")
            tc.assertEqual(py_res.returncode, rs_res.returncode, f"rc mismatch for {case}")
            if "--all" in case and "json" in case:
                # `explain --all --format json` wraps reports via serde_json::json!() whose top-level
                # key order depends on `serde_json/preserve_order` if cargo test was run with
                # `--features test-preserve-order`; verify exact structural JSON equality.
                tc.assertEqual(
                    json.loads(py_res.stdout.decode("utf-8")),
                    json.loads(rs_res.stdout.decode("utf-8")),
                    f"JSON mismatch for {case}",
                )
            else:
                tc.assertEqual(py_res.stdout, rs_res.stdout, f"stdout mismatch for {case}")
            tc.assertEqual(py_res.stderr, rs_res.stderr, f"stderr mismatch for {case}")


class TestV02ExceptionsPicklingHashingStubsAndSums(unittest.TestCase):
    def test_exception_hierarchy_and_backward_compatibility(self) -> None:
        # Base hierarchy preserves ValueError and KeyError backward compatibility.
        self.assertTrue(issubclass(hx.XsecError, ValueError))
        self.assertTrue(issubclass(hx.UnknownProcessError, hx.XsecError))
        self.assertTrue(issubclass(hx.UnknownProcessError, KeyError))
        self.assertTrue(issubclass(hx.UnknownProcessError, ValueError))
        self.assertTrue(issubclass(hx.UnknownBranchingRatioError, hx.XsecError))
        self.assertTrue(issubclass(hx.UnknownBranchingRatioError, KeyError))
        self.assertTrue(issubclass(hx.UnknownBranchingRatioError, ValueError))

        for exc_cls in (
            hx.InvalidValueError,
            hx.InvalidUncertaintyError,
            hx.OutOfBoundsError,
            hx.OutOfSupportError,
            hx.InvalidLockError,
            hx.InvalidLedgerError,
            hx.LedgerLockMismatchError,
            hx.InvalidReweightPlanError,
            hx.ReweightBlockedError,
            hx.ExportError,
            hx.LintDeniedError,
            hx.TableAuditError,
        ):
            self.assertTrue(issubclass(exc_cls, hx.XsecError), exc_cls.__name__)
            self.assertTrue(issubclass(exc_cls, ValueError), exc_cls.__name__)

        self.assertTrue(issubclass(hx.LedgerLockMismatchError, hx.InvalidLedgerError))
        self.assertTrue(issubclass(hx.XsecLintWarning, UserWarning))

        # Verify actual Rust errors raise the exact specific subclasses.
        with self.assertRaises(hx.UnknownProcessError) as ctx_proc:
            hx.lookup("lhc-top:does_not_exist", sqrt_s=13.6)
        self.assertIsInstance(ctx_proc.exception, KeyError)
        self.assertIsInstance(ctx_proc.exception, hx.XsecError)
        self.assertIn("does_not_exist", str(ctx_proc.exception))

        with self.assertRaises(hx.UnknownBranchingRatioError) as ctx_br:
            hx.explain_br("pdg-br:does_not_exist")
        self.assertIsInstance(ctx_br.exception, KeyError)
        self.assertIsInstance(ctx_br.exception, hx.XsecError)

        with self.assertRaises(hx.InvalidValueError):
            hx.lookup("lhc-top:ttbar", sqrt_s=13600.0)

        with self.assertRaises(hx.InvalidUncertaintyError):
            hx.AsymRel(-0.1, 0.2)

        with self.assertRaises(hx.InvalidUncertaintyError):
            hx.AsymRel(1.0, 0.2).to_combine_lnn()

        with self.assertRaises(hx.OutOfBoundsError):
            hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=500.0)

        cat, _ = hx.lock(SAMPLE_MANIFEST_A)
        tampered = cat.to_canonical_json().replace("TTto2L2Nu_22EE", "TAMPERED")
        with self.assertRaises(hx.InvalidLockError):
            hx.Catalog.from_lock_json(tampered)

        # ReweightBlockedError & LintDeniedError custom attributes + pickle roundtrip.
        rb_err = hx.ReweightBlockedError("blocked", blocked_samples=["S1", "S2"])
        self.assertEqual(rb_err.blocked_samples, ["S1", "S2"])
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            rb_rt = pickle.loads(pickle.dumps(rb_err, protocol=proto))
            self.assertIsInstance(rb_rt, hx.ReweightBlockedError)
            self.assertEqual(rb_rt.blocked_samples, ["S1", "S2"])
            self.assertEqual(str(rb_rt), "blocked")

        _, warn_rep = hx.lock(
            """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "NoWitnessTT"
process = "lhc-top:ttbar"
""",
            strict=True,
            check=False,
        )
        ld_err = hx.LintDeniedError("denied", report=warn_rep)
        self.assertEqual(ld_err.report, warn_rep)
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            ld_rt = pickle.loads(pickle.dumps(ld_err, protocol=proto))
            self.assertIsInstance(ld_rt, hx.LintDeniedError)
            self.assertEqual(ld_rt.report, warn_rep)
            self.assertEqual(str(ld_rt), "denied")

    def _assert_eq_hash_pickle(self, obj: object, other: object) -> None:
        self.assertEqual(obj, obj)
        self.assertNotEqual(obj, other)
        # Comparing against unrelated Python types must return False (never TypeError).
        self.assertFalse(obj == 42)
        self.assertTrue(obj != 42)
        self.assertFalse(obj == "unrelated")
        self.assertFalse(obj is None)

        h0 = hash(obj)
        self.assertIn(obj, {obj, other, 42})
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            restored = pickle.loads(pickle.dumps(obj, protocol=proto))
            self.assertEqual(restored, obj, f"pickle mismatch at protocol={proto}")
            self.assertEqual(
                hash(restored), h0, f"hash mismatch after pickle protocol={proto}"
            )
            self.assertEqual({obj: "ok"}[restored], "ok")

    def test_pickling_hashing_and_equality_on_value_objects(self) -> None:
        # CrossSection (explicit units, no .value, no float(), -0.0 == +0.0 hash invariant).
        xs_a = hx.CrossSection.from_pb(923.6)
        xs_b = hx.CrossSection.from_fb(923.6 * 1e3)
        self.assertEqual(xs_a, xs_b)
        self.assertEqual(hash(xs_a), hash(xs_b))
        self.assertFalse(hasattr(xs_a, "value"))
        with self.assertRaises(TypeError):
            float(xs_a)  # type: ignore[arg-type]
        self._assert_eq_hash_pickle(xs_a, hx.CrossSection.from_pb(52.17))

        xs_neg0 = hx.CrossSection.from_pb_signed(-0.0)
        xs_pos0 = hx.CrossSection.from_pb_signed(0.0)
        self.assertEqual(xs_neg0, xs_pos0)
        self.assertEqual(hash(xs_neg0), hash(xs_pos0))

        # AsymRel (including -0.0 vs +0.0 hash consistency).
        ar_a = hx.AsymRel(0.05, 0.04)
        ar_b = hx.AsymRel(0.06, 0.04)
        self._assert_eq_hash_pickle(ar_a, ar_b)
        ar_neg0 = hx.AsymRel(-0.0, 0.0)
        ar_pos0 = hx.AsymRel(0.0, -0.0)
        self.assertEqual(ar_neg0, ar_pos0)
        self.assertEqual(hash(ar_neg0), hash(ar_pos0))

        # UncComponent
        uc_a = hx.UncComponent(0.03, 0.02, "scale_tag")
        uc_b = hx.UncComponent(0.03, 0.02, None)
        self._assert_eq_hash_pickle(uc_a, uc_b)

        # LookupResult, TheoryUnc, Provenance
        tt = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
        ggf = hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.09)
        self._assert_eq_hash_pickle(tt.unc, ggf.unc)
        self._assert_eq_hash_pickle(tt.provenance, ggf.provenance)
        self._assert_eq_hash_pickle(tt, ggf)

        # Catalog, LockedSample, LintReport, LintDiagnostic, SuppressedLint
        cat_a, _ = hx.lock(SAMPLE_MANIFEST_A)
        cat_b, rep_b = hx.lock(
            """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "NoWitnessTT"
process = "lhc-top:ttbar"
[[sample]]
name = "SuppressedTT"
process = "lhc-top:ttbar"
allow_lints = [{ rule = "XS010", reason = "Signal benchmark" }]
""",
            check=False,
        )
        self._assert_eq_hash_pickle(cat_a, cat_b)
        self._assert_eq_hash_pickle(cat_a["TTto2L2Nu_22EE"], cat_a["TTtoLNu2Q_22EE"])
        self._assert_eq_hash_pickle(rep_b, hx.lock(SAMPLE_MANIFEST_A)[1])
        self.assertGreaterEqual(len(rep_b.diagnostics), 1)
        self.assertGreaterEqual(len(rep_b.suppressed), 1)
        self._assert_eq_hash_pickle(
            rep_b.diagnostics[0],
            hx.lock(
                """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "OtherNoWitness"
process = "lhc-top:ttbar"
""",
                check=False,
            )[1].diagnostics[0],
        )
        self._assert_eq_hash_pickle(
            rep_b.suppressed[0],
            hx.lock(
                """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "OtherSup"
process = "lhc-top:ttbar"
allow_lints = [{ rule = "XS010", reason = "Other reason" }]
""",
                check=False,
            )[1].suppressed[0],
        )

    def test_sum_processes_with_provenance_and_cross_pack_guard(self) -> None:
        wph = hx.lookup("lhc-higgs-wg:wph", sqrt_s=13.6, m_h=125.09)
        wmh = hx.lookup("lhc-higgs-wg:wmh", sqrt_s=13.6, m_h=125.09)

        xs_from_res, unc_from_res, prov_from_res = hx.sum_processes([wph, wmh])
        self.assertIsInstance(xs_from_res, hx.CrossSection)
        self.assertIsInstance(unc_from_res, hx.TheoryUnc)
        self.assertIsInstance(prov_from_res, hx.Provenance)
        self.assertAlmostEqual(xs_from_res.pb, wph.pb + wmh.pb, places=12)
        self.assertTrue(prov_from_res.check_exact)
        self.assertAlmostEqual(prov_from_res.check_recomputed, xs_from_res.pb, places=12)
        prov_json = json.loads(prov_from_res.to_json())
        self.assertEqual(prov_json["derivation"]["kind"], "sum")
        self.assertEqual(len(prov_json["derivation"]["terms"]), 2)

        # Equivalent query forms: strings + shared kwargs, tuples, and dicts.
        xs_str, unc_str, _ = hx.sum_processes(
            ["lhc-higgs-wg:wph", "lhc-higgs-wg:wmh"], sqrt_s=13.6, m_h=125.09
        )
        xs_tup, unc_tup, _ = hx.sum_processes(
            [
                ("lhc-higgs-wg:wph", 13.6, {"m_h": 125.09}),
                ("lhc-higgs-wg:wmh", 13.6, {"m_h": 125.09}),
            ]
        )
        xs_map, unc_map, _ = hx.sum_processes(
            [
                {"process": "lhc-higgs-wg:wph", "sqrt_s": 13.6, "params": {"m_h": 125.09}},
                {"process": "lhc-higgs-wg:wmh", "sqrt_s": 13.6, "params": {"m_h": 125.09}},
            ]
        )
        self.assertEqual(xs_str, xs_from_res)
        self.assertEqual(unc_str, unc_from_res)
        self.assertEqual(xs_tup, xs_from_res)
        self.assertEqual(unc_tup, unc_from_res)
        self.assertEqual(xs_map, xs_from_res)
        self.assertEqual(unc_map, unc_from_res)

        # Cross-pack sum with untagged component is rejected unless declared.
        p1 = hx.Pack.from_toml_str(
            """\
schema = "xsec-pack/0"
id = "pack-a"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "A:2026"
[[process]]
id = "sig"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "A:2026"
unit = "pb"
value = 10.0
unc = { kind = "rel", total_rule = "quadrature", scale = { down = 0.1, up = 0.1 } }
"""
        )
        p2 = hx.Pack.from_toml_str(
            """\
schema = "xsec-pack/0"
id = "pack-b"
edition = "2026.01"
license = "CC0-1.0"
[[source]]
key = "B:2026"
[[process]]
id = "sig"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "lo", label = "LO" }
source = "B:2026"
unit = "pb"
value = 20.0
unc = { kind = "rel", total_rule = "quadrature", scale = { down = 0.05, up = 0.05 } }
"""
        )
        with self.assertRaises(hx.InvalidUncertaintyError):
            hx.sum_processes(["pack-a:sig", "pack-b:sig"], sqrt_s=13.6, packs=[p1, p2])

        xs_cross, unc_cross, prov_cross = hx.sum_processes(
            ["pack-a:sig", "pack-b:sig"],
            sqrt_s=13.6,
            packs=[p1, p2],
            declared_cross_pack_tags=["scale"],
        )
        self.assertAlmostEqual(xs_cross.pb, 30.0, places=12)
        self.assertAlmostEqual(
            unc_cross.total.up, math.hypot(1.0, 1.0) / 30.0, places=12
        )
        self.assertTrue(prov_cross.check_exact)

    def test_catalog_table_rounding_and_provenance_appendix_flags(self) -> None:
        cat, _ = hx.lock(SAMPLE_MANIFEST_A)
        tex_sig = cat.table(format="latex", rounding="sigfig")
        tex_pdg = cat.table(format="latex", rounding="pdg", provenance_appendix=True)
        tex_top = hx.table(cat, format="latex", rounding="pdg", provenance_appendix=True)
        self.assertEqual(tex_pdg, tex_top)
        self.assertIn(cat.lock_sha256, tex_sig)
        self.assertIn(cat.lock_sha256, tex_pdg)
        with self.assertRaises(hx.InvalidValueError):
            cat.table(rounding="invalid_mode")

    def test_pyi_stub_completeness_and_all_exports(self) -> None:
        # 1. __all__ has no duplicates, is sorted, and every symbol exists on hx.
        self.assertEqual(hx.__all__, sorted(set(hx.__all__)))
        for name in hx.__all__:
            self.assertTrue(hasattr(hx, name), f"hx.__all__ entry missing: {name}")

        # 2. Parse _hep_xsec.pyi AST and verify 1-to-1 coverage with _hep_xsec runtime module.
        pyi_path = Path(hx.__file__).with_name("_hep_xsec.pyi")
        self.assertTrue(pyi_path.is_file(), f"missing stub file: {pyi_path}")
        tree = ast.parse(pyi_path.read_text(encoding="utf-8"), filename=str(pyi_path))

        stub_classes: dict[str, set[str]] = {}
        stub_funcs: set[str] = set()
        stub_vars: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                members: set[str] = set()
                for item in node.body:
                    if isinstance(item, ast.FunctionDef):
                        members.add(item.name)
                    elif isinstance(item, ast.AnnAssign) and isinstance(
                        item.target, ast.Name
                    ):
                        members.add(item.target.id)
                stub_classes[node.name] = members
            elif isinstance(node, ast.FunctionDef):
                stub_funcs.add(node.name)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                stub_vars.add(node.target.id)

        stub_top = set(stub_classes) | stub_funcs | stub_vars
        runtime_top = {
            name
            for name in dir(hx_ext)
            if not (name.startswith("__") and name.endswith("__")) or name == "__version__"
        }
        self.assertEqual(
            stub_top,
            runtime_top,
            f"Mismatch between _hep_xsec.pyi and _hep_xsec runtime: "
            f"missing_in_stub={runtime_top - stub_top}, extra_in_stub={stub_top - runtime_top}",
        )

        # Verify every public method/property of every PyClass matches its stub.
        for cls_name, stub_members in stub_classes.items():
            cls_obj = getattr(hx_ext, cls_name)
            if issubclass(cls_obj, BaseException):
                continue
            runtime_public = {
                name
                for name in cls_obj.__dict__
                if not name.startswith("_")
                or name in ("__getitem__", "__contains__", "__len__")
            }
            stub_public = {
                name
                for name in stub_members
                if not name.startswith("_")
                or name in ("__getitem__", "__contains__", "__len__")
            }
            self.assertEqual(
                stub_public,
                runtime_public,
                f"Member mismatch on {cls_name}: "
                f"missing_in_stub={runtime_public - stub_public}, extra_in_stub={stub_public - runtime_public}",
            )


if __name__ == "__main__":
    unittest.main()
