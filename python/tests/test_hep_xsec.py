"""Comprehensive unittest suite for the `hep_xsec` abi3-py39 Python bindings and CLI.

Zero third-party test dependencies: runs cleanly under both
`python -m unittest discover -v tests` (offline / `--no-index --no-deps`) and `pytest`.
"""

from __future__ import annotations

import inspect
import json
import math
import subprocess
import sys
import tempfile
import typing
import unittest
from pathlib import Path

import hep_xsec as hx
import hep_xsec._cli as hx_cli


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
        self.assertEqual(res.edition, "2022.07")
        self.assertAlmostEqual(res.sqrt_s_tev, 13.6, places=12)
        self.assertEqual(res.pb, 923.6)
        self.assertAlmostEqual(res.fb, 923.6 * 1e3, places=9)
        self.assertAlmostEqual(res.nb, 923.6 * 1e-3, places=12)
        self.assertAlmostEqual(res.mb, 923.6 * 1e-9, places=15)
        self.assertEqual(res.order_label, "NNLO+NNLL")
        self.assertTrue(res.exact_node)
        self.assertIsNone(res.interp_err_pb)
        self.assertEqual(res.source, "Czakon:2013goa")
        self.assertEqual(res.refs, ["Czakon:2013goa"])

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

        exact = hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.09)
        self.assertEqual(exact.pb, 52.17)
        self.assertTrue(exact.exact_node)
        self.assertAlmostEqual(exact.unc.components["scale"].down, 0.067, places=12)
        self.assertAlmostEqual(exact.unc.components["scale"].up, 0.046, places=12)

        # Off-node interpolation between 125.00 and 125.09.
        interp = hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.045)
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
            self.assertIn(("lhc-top", "2022.07"), ids)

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
        self.assertEqual(s.process, "lhc-top:ttbar@2022.07")
        self.assertEqual(s.order_label, "NNLO+NNLL")
        self.assertIsNotNone(s.implied_k)
        self.assertFalse(s.overridden)
        self.assertIsNone(s.override_reason)
        self.assertTrue(s.exact_node)
        self.assertEqual(s.params, {})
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

        # With strict=True: XS010 promoted to deny (denied_count >= 1).
        _, report_strict = hx.lock(warn_manifest, strict=True)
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

        # Inline lint suppression recorded in report.suppressed.
        suppressed_manifest = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "SuppressedTT"
process = "lhc-top:ttbar"
allow_lints = [{ rule = "XS010", reason = "Signal benchmark without GenXSec log" }]
"""
        _, report_sup = hx.lock(suppressed_manifest, strict=True)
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
process = "lhc-higgs-wg:ggf"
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
        self.assertIn("Factor breakdown", cat.explain())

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
        audit_payload = json.loads(
            hx.check_table(
                f"name,xsec_pb\nTTto2L2Nu_22EE,{drifted_pb}\n",
                against=cat,
                as_json=True,
            )
        )
        self.assertAlmostEqual(audit_payload["rel_tol"], 1e-4, places=15)
        tt_row = next(
            r for r in audit_payload["rows"] if r["name"] == "TTto2L2Nu_22EE"
        )
        self.assertEqual(tt_row["status"], "drift")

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

        # Also verify CLI helpers do not use PEP 604 `|` unions at runtime.
        for fn in (hx_cli.build_parser, hx_cli.main):
            hints = typing.get_type_hints(fn)
            self.assertIn("return", hints)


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
        self.assertEqual(hx.__version__, "0.1.0")
        self.assertIn(hx.__version__, ver.stdout)

        ver_short = self._run_cli("-V")
        self.assertEqual(ver_short.returncode, 0, ver_short.stderr)
        self.assertIn(hx.__version__, ver_short.stdout)

        packs = self._run_cli("packs")
        self.assertEqual(packs.returncode, 0, packs.stderr)
        self.assertIn("lhc-top@2022.07", packs.stdout)
        self.assertIn("pdg-br@2026", packs.stdout)

        packs_list = self._run_cli("packs", "list")
        self.assertEqual(packs_list.returncode, 0, packs_list.stderr)
        self.assertEqual(packs_list.stdout, packs.stdout)

        packs_show = self._run_cli("packs", "show", "lhc-top@2022.07")
        self.assertEqual(packs_show.returncode, 0, packs_show.stderr)
        self.assertIn("Pack:      lhc-top@2022.07", packs_show.stdout)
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
            "lhc-higgs-wg:ggf",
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
            chk = json.loads(hx.check_table(bad_table, as_json=True))
            codes = {f["code"] for f in chk["findings"]}
            self.assertIn("XS001", codes)
            self.assertIn("XS013", codes)

            audit_table = f"name,xsec_pb\nTTto2L2Nu_22EE,{cat_a['TTto2L2Nu_22EE'].pb}\n"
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
            self.assertIn("Factor breakdown", res_lock.stdout)
            self.assertIn("anchor=", res_lock.stdout)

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


if __name__ == "__main__":
    unittest.main()
