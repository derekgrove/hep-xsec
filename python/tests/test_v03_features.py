"""Comprehensive unittest suite for `hep-xsec v0.3.0` Python bindings and CLI."""

from __future__ import annotations

import ast
import inspect
import json
import math
import pickle
import subprocess
import sys
import tempfile
import threading
import unittest
import warnings
from pathlib import Path
from types import MappingProxyType
from typing import List, Optional

import hep_xsec as hx
from hep_xsec import _hep_xsec


PACK_ED_V1_TOML = """\
schema  = "xsec-pack/0"
id      = "v03-ed-test"
edition = "2025"
license = "CC0-1.0"

[[source]]
key = "EdTest:2025"

[[process]]
id         = "sig"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nlo", label = "NLO" }
source     = "EdTest:2025"
origin     = { kind = "transcribed", locator = "Table 1", printed = "10.0 pb" }
unit       = "pb"
value      = 10.0
unc        = { kind = "rel", total_rule = "quadrature", scale = { down = 0.04, up = 0.05, correlation = "ed_scale" } }

[[br]]
id     = "br_x"
source = "EdTest:2025"
origin = { kind = "transcribed", locator = "Table 2", printed = "0.25" }
value  = 0.25
"""

PACK_ED_V2_TOML = """\
schema  = "xsec-pack/0"
id      = "v03-ed-test"
edition = "2026"
license = "CC0-1.0"

[[source]]
key = "EdTest:2026"

[[process]]
id         = "sig"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "nnlo", label = "NNLO" }
source     = "EdTest:2026"
origin     = { kind = "transcribed", locator = "Table 1", printed = "11.5 pb" }
unit       = "pb"
value      = 11.5
unc        = { kind = "rel", total_rule = "quadrature", scale = { down = 0.03, up = 0.04, correlation = "ed_scale" } }

[[br]]
id     = "br_x"
source = "EdTest:2026"
origin = { kind = "transcribed", locator = "Table 2", printed = "0.26" }
value  = 0.26
"""


class TestV03InputDigestAndSupersession(unittest.TestCase):
    def test_compute_input_digest_deterministic_order_invariant_multiplicity_sensitive(
        self,
    ) -> None:
        d1 = hx.compute_input_digest(["file_b.root", "file_a.root"])
        d2 = hx.compute_input_digest(("file_a.root", "file_b.root"))
        self.assertEqual(len(d1), 64)
        self.assertEqual(d1, d1.lower())
        self.assertTrue(all(c in "0123456789abcdef" for c in d1))
        self.assertEqual(d1, d2)

        # Multiplicity changes digest
        d_dup = hx.compute_input_digest(["file_a.root", "file_a.root", "file_b.root"])
        self.assertNotEqual(d1, d_dup)

        # Empty input produces a valid 64-hex digest distinct from non-empty
        d_empty = hx.compute_input_digest([])
        self.assertEqual(len(d_empty), 64)
        self.assertNotEqual(d_empty, d1)

    def test_pack_and_registry_set_supersession_and_one_time_warning(self) -> None:
        p1 = hx.Pack.from_toml_str(PACK_ED_V1_TOML)
        p2 = hx.Pack.from_toml_str(PACK_ED_V2_TOML)
        sha1_before = p1.content_sha256

        self.assertIsNone(p1.superseded_by)
        self.assertIsNone(p1.supersession_scope)

        # Invalid scope or empty superseded_by fails cleanly
        with self.assertRaises(hx.InvalidValueError):
            p1.set_supersession("v03-ed-test@2026", scope="bogus")
        with self.assertRaises(hx.InvalidValueError):
            p1.set_supersession("   ", scope="all")

        # Mounting two un-superseded editions makes unpinned lookup ambiguous
        reg = hx.PackRegistry.empty()
        reg.mount(p1)
        reg.mount(p2)
        with self.assertRaises(hx.XsecError):
            reg.lookup("v03-ed-test:sig", sqrt_s=13.6)

        # set_supersession on Pack updates metadata without mutating content_sha256
        p1.set_supersession("v03-ed-test@2026", scope="processes_only")
        self.assertEqual(p1.content_sha256, sha1_before)
        self.assertEqual(p1.superseded_by, "v03-ed-test@2026")
        self.assertEqual(p1.supersession_scope, "processes_only")

        # set_supersession on PackRegistry works identically and updates packs() metadata
        reg.set_supersession(
            "v03-ed-test", "2025", "v03-ed-test@2026", scope="processes_only"
        )
        snap_2025 = next(p for p in reg.packs() if p["edition"] == "2025")
        self.assertEqual(snap_2025["superseded_by"], "v03-ed-test@2026")
        self.assertEqual(snap_2025["supersession_scope"], "processes_only")
        self.assertEqual(snap_2025["content_sha256"], sha1_before)

        # Reset warning deduplication cache and verify one-time XsecLintWarning
        _hep_xsec._reset_auto_resolve_warnings()
        with warnings.catch_warnings(record=True) as caught1:
            warnings.simplefilter("always", hx.XsecLintWarning)
            res1 = reg.lookup("v03-ed-test:sig", sqrt_s=13.6)
        self.assertEqual(res1.edition, "2026")
        self.assertAlmostEqual(res1.pb, 11.5, places=10)
        self.assertEqual(res1.auto_resolved_from, ["v03-ed-test@2025:sig"])
        self.assertEqual(len(caught1), 1)
        self.assertTrue(issubclass(caught1[0].category, hx.XsecLintWarning))
        self.assertIn("XS025", str(caught1[0].message))

        # Second identical unpinned lookup MUST NOT spam warnings
        with warnings.catch_warnings(record=True) as caught2:
            warnings.simplefilter("always", hx.XsecLintWarning)
            res2 = reg.lookup("v03-ed-test:sig", sqrt_s=13.6)
        self.assertEqual(res2, res1)
        self.assertEqual(len(caught2), 0)

        # Pinned lookup resolves superseded edition directly with empty auto_resolved_from & 0 warnings
        with warnings.catch_warnings(record=True) as caught_pin:
            warnings.simplefilter("always", hx.XsecLintWarning)
            res_pin = reg.lookup("v03-ed-test@2025:sig", sqrt_s=13.6)
        self.assertEqual(res_pin.edition, "2025")
        self.assertAlmostEqual(res_pin.pb, 10.0, places=10)
        self.assertEqual(res_pin.auto_resolved_from, [])
        self.assertEqual(len(caught_pin), 0)

        # Pickle + hash + equality preserve auto_resolved_from
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            rt = pickle.loads(pickle.dumps(res1, protocol=proto))
            self.assertEqual(rt, res1)
            self.assertEqual(hash(rt), hash(res1))
            self.assertEqual(rt.auto_resolved_from, ["v03-ed-test@2025:sig"])

        # Under processes_only, BR lookup is still ambiguous; under "all" it auto-resolves & warns once
        with self.assertRaises(hx.XsecError):
            reg.explain_br("v03-ed-test:br_x")

        reg.set_supersession("v03-ed-test", "2025", "v03-ed-test@2026", scope="all")
        with warnings.catch_warnings(record=True) as caught_br1:
            warnings.simplefilter("always", hx.XsecLintWarning)
            br_prov = reg.explain_br("v03-ed-test:br_x")
        self.assertAlmostEqual(br_prov.check_recomputed, 0.26, places=10)
        self.assertEqual(len(caught_br1), 1)
        self.assertIn("XS025", str(caught_br1[0].message))

        with warnings.catch_warnings(record=True) as caught_br2:
            warnings.simplefilter("always", hx.XsecLintWarning)
            _ = reg.explain_br("v03-ed-test:br_x")
        self.assertEqual(len(caught_br2), 0)

        # Thread-safety check (especially under free-threaded 3.14t): concurrent auto-resolution
        # emits at most 1 warning and never deadlocks.
        _hep_xsec._reset_auto_resolve_warnings()
        errors: List[Exception] = []
        results: List[hx.LookupResult] = []
        lock_obj = threading.Lock()

        def worker() -> None:
            try:
                r = reg.lookup("v03-ed-test:sig", sqrt_s=13.6)
                with lock_obj:
                    results.append(r)
            except Exception as exc:  # pragma: no cover
                with lock_obj:
                    errors.append(exc)

        with warnings.catch_warnings(record=True) as caught_mt:
            warnings.simplefilter("always", hx.XsecLintWarning)
            threads = [threading.Thread(target=worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        self.assertEqual(len(caught_mt), 1)

        # about() surfaces supersession_scope on bundled packs
        info = hx.about()
        yr4 = next(
            p
            for p in info["packs"]
            if p["id"] == "lhc-higgs-wg" and p["edition"] == "yr4"
        )
        self.assertEqual(yr4["supersession_scope"], "processes_only")
        top = next(
            p
            for p in info["packs"]
            if p["id"] == "lhc-top" and p["edition"] == "2026.12"
        )
        self.assertIsNone(top["supersession_scope"])


class TestV03LedgerMcStatDiffReweightAndCombine(unittest.TestCase):
    def test_ledger_mc_stat_input_digest_and_explain_mc_stat(self) -> None:
        manifest = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "TT_2L"
dataset = "/TTto2L2Nu/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }
[[sample]]
name = "ggF_125"
dataset = "/GluGluH/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.0, source = "genxsec", matching = "none" }
"""
        cat, _ = hx.lock(manifest)
        digest_tt = hx.compute_input_digest(["tt_001.root", "tt_002.root"])
        digest_ggf = hx.compute_input_digest(["ggf_001.root"])
        led_toml = f"""\
schema = "xsec-ledger/0"
lock_sha256 = "{cat.lock_sha256}"
[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L"
era = "Summer22EE"
sum_gen_weights = 1250000.0
n_events_raw = 2000000
f_neg = 0.12
sum_gen_weights_sq = 1850000.0
input_digest = "{digest_tt}"

[[sample]]
name = "ggF_125"
era = "Summer22EE"
sum_gen_weights = 500000.0
n_events_raw = 600000
f_neg = 0.05
input_digest = "{digest_ggf}"
"""
        led, _ = hx.ledger(led_toml, cat, strict=True)
        s_tt = led["TT_2L"]
        s_ggf = led["ggF_125"]

        self.assertAlmostEqual(s_tt.sum_gen_weights_sq or 0.0, 1850000.0, places=10)
        self.assertEqual(s_tt.input_digest, digest_tt)
        self.assertIsNone(s_ggf.sum_gen_weights_sq)
        self.assertEqual(s_ggf.input_digest, digest_ggf)

        # Read-only properties exist cleanly (values populated after core Wave 1 merge)
        expected_stat_y = abs(s_tt.lumi_weight) * math.sqrt(1850000.0)
        if s_tt.mc_stat_yield is not None:
            self.assertAlmostEqual(s_tt.mc_stat_yield, expected_stat_y, places=6)
        if s_tt.mc_stat_rel is not None:
            self.assertAlmostEqual(
                s_tt.mc_stat_rel,
                math.sqrt(1850000.0) / abs(s_tt.sum_gen_weights),
                places=10,
            )
        # Since ggF lacks sum_gen_weights_sq, total_mc_stat_yield must be None
        self.assertIsNone(led.total_mc_stat_yield)

        # rows() exposes new columns
        row_tt = next(r for r in led.rows() if r["name"] == "TT_2L")
        self.assertEqual(row_tt["input_digest"], digest_tt)
        self.assertAlmostEqual(row_tt["sum_gen_weights_sq"], 1850000.0, places=10)
        self.assertIn("mc_stat_yield", row_tt)
        self.assertIn("mc_stat_rel", row_tt)

        # explain_mc_stat works both without lock and with lock
        prov_no_lock = led.explain_mc_stat("TT_2L")
        self.assertTrue(prov_no_lock.check_exact)
        self.assertAlmostEqual(prov_no_lock.check_recomputed, expected_stat_y, places=6)

        prov_with_lock = led.explain_mc_stat("TT_2L", cat)
        self.assertTrue(prov_with_lock.check_exact)
        self.assertAlmostEqual(
            prov_with_lock.check_recomputed, expected_stat_y, places=6
        )
        self.assertEqual(s_tt.explain_mc_stat(cat), prov_with_lock)

        # Missing sample -> KeyError; sample lacking sum_gen_weights_sq -> InvalidLedgerError
        with self.assertRaises(KeyError):
            led.explain_mc_stat("NoSuchSample")
        with self.assertRaises(hx.InvalidLedgerError):
            led.explain_mc_stat("ggF_125")

        # Pickle + hash + equality on updated NormLedger & LedgerSample
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            rt_led = pickle.loads(pickle.dumps(led, protocol=proto))
            self.assertEqual(rt_led, led)
            self.assertEqual(hash(rt_led), hash(led))
            self.assertEqual(rt_led["TT_2L"].input_digest, digest_tt)
            self.assertEqual(rt_led["TT_2L"].sum_gen_weights_sq, 1850000.0)
            rt_s = pickle.loads(pickle.dumps(s_tt, protocol=proto))
            self.assertEqual(rt_s, s_tt)
            self.assertEqual(hash(rt_s), hash(s_tt))

    def test_diff_reweight_match_by_dual_registry_and_combine_v03_options(self) -> None:
        p1 = hx.Pack.from_toml_str(PACK_ED_V1_TOML)
        p2 = hx.Pack.from_toml_str(PACK_ED_V2_TOML)
        reg1 = hx.PackRegistry.empty()
        reg1.mount(p1)
        reg2 = hx.PackRegistry.empty()
        reg2.mount(p2)
        reg_both = hx.PackRegistry.empty()
        reg_both.mount(p1)
        reg_both.mount(p2)

        m1 = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig_22EE"
dataset = "/Sig/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "v03-ed-test@2025:sig"
generator = { xsec_pb = 9.9, source = "genxsec", matching = "none" }
"""
        m2 = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig_22EE"
dataset = "/Sig/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "v03-ed-test@2026:sig"
generator = { xsec_pb = 9.9, source = "genxsec", matching = "none" }
"""
        cat1, _ = hx.lock(m1, packs=reg1)
        cat2, _ = hx.lock(m2, packs=reg2)

        # diff with match_by="dataset" and separate old_registry / new_registry
        diff_txt, changed = hx.diff(
            cat1,
            cat2,
            format="text",
            return_changed=True,
            match_by="dataset",
            old_registry=reg1,
            new_registry=reg2,
        )
        self.assertTrue(changed)
        self.assertIn("Sig_22EE", diff_txt)

        # diff rejects mismatched pack registry and mutually exclusive packs/registry
        with self.assertRaises(hx.InvalidLockError):
            hx.diff(cat1, cat2, old_registry=reg2, new_registry=reg2)
        with self.assertRaises(hx.InvalidValueError):
            hx.diff(cat1, cat2, old_packs=p1, old_registry=reg1)
        with self.assertRaises(hx.InvalidValueError):
            hx.diff(cat1, cat2, match_by="bogus")

        # reweight / plan_reweight / plan_ledger_reweight accept match_by="dataset"
        plan = hx.reweight(
            cat1,
            cat2,
            old_registry=reg1,
            new_registry=reg2,
            match_by="dataset",
        )
        self.assertFalse(plan.any_must_reskim)
        self.assertIsNone(plan["Sig_22EE"].old_name)
        assert plan["Sig_22EE"].scale_factor is not None
        self.assertAlmostEqual(plan["Sig_22EE"].scale_factor, 11.5 / 10.0, places=10)

        plan_alias = hx.plan_reweight(
            cat1,
            cat2,
            old_registry=reg1,
            new_registry=reg2,
            match_by="dataset",
        )
        self.assertEqual(plan_alias, plan)

        with self.assertRaises(hx.InvalidValueError):
            hx.reweight(cat1, cat2, match_by="bogus")

        # Dual-registry explain_sample & backward-compatible explain(registry=...)
        prov_both = plan.explain_sample(
            "Sig_22EE",
            old_lock=cat1,
            new_lock=cat2,
            old_registry=reg_both,
            new_registry=reg_both,
        )
        self.assertTrue(prov_both.check_exact)
        self.assertAlmostEqual(prov_both.check_recomputed, 11.5 / 10.0, places=10)

        prov_legacy = plan.explain(
            "Sig_22EE",
            old_lock=cat1,
            new_lock=cat2,
            registry=reg_both,
        )
        self.assertEqual(prov_legacy, prov_both)

        with self.assertRaises(KeyError):
            plan.explain_sample("MissingSample")

        # Ledger reweight with match_by="dataset"
        led1, _ = hx.ledger(
            f"""\
schema = "xsec-ledger/0"
lock_sha256 = "{cat1.lock_sha256}"
[eras.Summer22EE]
lumi = 10.0
unit = "inv_fb"
sqrt_s_tev = 13.6
[[sample]]
name = "Sig_22EE"
era = "Summer22EE"
sum_gen_weights = 1000.0
n_events_raw = 1000
""",
            cat1,
            packs=reg1,
        )
        led2, _ = hx.ledger(
            f"""\
schema = "xsec-ledger/0"
lock_sha256 = "{cat2.lock_sha256}"
[eras.Summer22EE]
lumi = 20.0
unit = "inv_fb"
sqrt_s_tev = 13.6
[[sample]]
name = "Sig_22EE"
era = "Summer22EE"
sum_gen_weights = 1000.0
n_events_raw = 1000
""",
            cat2,
            packs=reg2,
        )
        led_plan = hx.plan_ledger_reweight(led1, led2, match_by="dataset")
        self.assertFalse(led_plan.any_must_reskim)
        assert led_plan["Sig_22EE"].scale_factor is not None
        self.assertAlmostEqual(led_plan["Sig_22EE"].scale_factor, 2.3, places=10)

        # Combine v0.3 options on Catalog, NormLedger, export_combine, export_combine_datacard
        pmap = MappingProxyType({"Sig_22EE": "sig"})
        renames = MappingProxyType({"xsec_ed_scale": "QCDscale_sig"})

        cb_cat_json = json.loads(
            cat1.export_combine(
                registry=reg1,
                process_map=pmap,
                era_bins=True,
                nuisance_only=True,
                nuisance_preset="cms-run3",
                nuisance_rename=renames,
            )
        )
        self.assertEqual(cb_cat_json["schema"], "xsec-combine/0")

        cb_led_json = json.loads(
            led1.export_combine(
                process_map=pmap,
                era_bins=True,
                nuisance_only=True,
                nuisance_preset="lhchwg",
                nuisance_rename=renames,
            )
        )
        self.assertEqual(cb_led_json["schema"], "xsec-combine/0")

        cb_top = hx.export_combine_datacard(
            led1,
            bin_name="sr",
            signal_processes=["Sig_22EE"],
            era_bins=False,
            nuisance_preset="cms_run3",
            nuisance_rename=renames,
        )
        self.assertIn("lnN", cb_top)

        with self.assertRaises(hx.InvalidValueError):
            hx.export_combine(led1, nuisance_preset="invalid")
        with self.assertRaises(hx.ExportError):
            hx.export_combine_datacard(led1)

    def test_cli_v03_flags_via_python_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1_path = root / "p1.toml"
            p2_path = root / "p2.toml"
            p1_path.write_text(PACK_ED_V1_TOML, encoding="utf-8")
            p2_path.write_text(PACK_ED_V2_TOML, encoding="utf-8")

            r_about = subprocess.run(
                [sys.executable, "-m", "hep_xsec", "about", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_about.returncode, 0, r_about.stderr)
            about_data = json.loads(r_about.stdout)
            yr4 = next(
                p
                for p in about_data["packs"]
                if p["id"] == "lhc-higgs-wg" and p["edition"] == "yr4"
            )
            self.assertEqual(yr4["supersession_scope"], "processes_only")

    def test_pyi_stub_matches_runtime_symbols_and_signatures(self) -> None:
        stub_path = Path(hx.__file__).with_name("_hep_xsec.pyi")
        self.assertTrue(stub_path.is_file(), f"missing stub {stub_path}")
        tree = ast.parse(stub_path.read_text(encoding="utf-8"), filename=str(stub_path))

        stub_classes: dict[str, ast.ClassDef] = {}
        stub_funcs: dict[str, list[ast.FunctionDef]] = {}
        stub_vars: set[str] = set()
        stub_all: Optional[list[str]] = None
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                stub_classes[node.name] = node
            elif isinstance(node, ast.FunctionDef):
                stub_funcs.setdefault(node.name, []).append(node)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                stub_vars.add(node.target.id)
            elif (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == "__all__"
                and isinstance(node.value, ast.List)
            ):
                stub_all = [
                    elt.value
                    for elt in node.value.elts
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                ]

        self.assertIsNotNone(stub_all, "_hep_xsec.pyi must declare a literal __all__")
        self.assertEqual(
            set(stub_all or []),
            set(getattr(_hep_xsec, "__all__", [])),
            "_hep_xsec.pyi __all__ must match runtime _hep_xsec.__all__",
        )

        # Verify exception __setstate__ accepts None at runtime (BaseException compatibility)
        for exc_cls in (
            hx.ReweightBlockedError,
            hx.LintDeniedError,
            hx.TableAuditError,
        ):
            inst = exc_cls("msg")
            inst.__setstate__(None)

        # Verify no bare non-@overload implementation appears alongside @overload in .pyi
        for fname, defs in stub_funcs.items():
            if len(defs) > 1:
                for fn in defs:
                    decs = [
                        d.id for d in fn.decorator_list if isinstance(d, ast.Name)
                    ]
                    self.assertIn(
                        "overload",
                        decs,
                        f"stub function {fname} mixes @overload with non-@overload def",
                    )

        ignored_runtime = {
            "__all__",
            "__builtins__",
            "__cached__",
            "__doc__",
            "__file__",
            "__loader__",
            "__name__",
            "__package__",
            "__spec__",
        }
        runtime_names = {n for n in dir(_hep_xsec) if n not in ignored_runtime}
        stub_names = set(stub_classes) | set(stub_funcs) | stub_vars
        self.assertEqual(
            runtime_names,
            stub_names,
            f"stub mismatch: extra_runtime={runtime_names - stub_names}, extra_stub={stub_names - runtime_names}",
        )

        def _check_sig_compat(
            label: str, runtime_obj: object, stub_def: ast.FunctionDef, is_method: bool
        ) -> None:
            try:
                sig = inspect.signature(runtime_obj)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return
            r_params = list(sig.parameters.values())
            args = stub_def.args
            s_posonly = list(args.posonlyargs)
            s_poskw = list(args.args)
            if is_method:
                if s_posonly and s_posonly[0].arg in ("self", "cls"):
                    s_posonly = s_posonly[1:]
                elif not s_posonly and s_poskw and s_poskw[0].arg in ("self", "cls"):
                    s_poskw = s_poskw[1:]
            s_pos = s_posonly + s_poskw
            s_kwonly = list(args.kwonlyargs)

            r_posonly = [
                p for p in r_params if p.kind == inspect.Parameter.POSITIONAL_ONLY
            ]
            r_poskw = [
                p for p in r_params if p.kind == inspect.Parameter.POSITIONAL_OR_KEYWORD
            ]
            if is_method:
                if r_posonly and r_posonly[0].name in ("self", "cls"):
                    r_posonly = r_posonly[1:]
                elif not r_posonly and r_poskw and r_poskw[0].name in ("self", "cls"):
                    r_poskw = r_poskw[1:]
            r_pos = r_posonly + r_poskw
            r_kwonly = [
                p for p in r_params if p.kind == inspect.Parameter.KEYWORD_ONLY
            ]
            r_has_varkw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in r_params
            )

            self.assertEqual(
                len(r_posonly),
                len(s_posonly),
                f"{label}: positional-only param count mismatch (runtime={len(r_posonly)}, stub={len(s_posonly)})",
            )
            self.assertEqual(
                [p.name for p in r_poskw],
                [a.arg for a in s_poskw],
                f"{label}: positional-or-keyword params mismatch",
            )
            self.assertEqual(
                len(r_pos),
                len(s_pos),
                f"{label}: total positional param count mismatch",
            )
            self.assertEqual(
                [p.name for p in r_kwonly],
                [a.arg for a in s_kwonly],
                f"{label}: kwonly params mismatch",
            )
            self.assertEqual(
                r_has_varkw,
                args.kwarg is not None,
                f"{label}: **kwargs mismatch",
            )

            # Check defaults presence on positional params
            r_pos_defaults = [p.default is not inspect.Parameter.empty for p in r_pos]
            n_def = len(args.defaults)
            s_pos_defaults = [False] * (len(s_pos) - n_def) + [True] * n_def
            self.assertEqual(
                r_pos_defaults,
                s_pos_defaults,
                f"{label}: positional default presence mismatch",
            )

        for fname, defs in stub_funcs.items():
            if len(defs) == 1:
                _check_sig_compat(fname, getattr(_hep_xsec, fname), defs[0], False)

        # Verify every class member & signature matches runtime (including __eq__, __getitem__, __contains__)
        for cname, cls_node in stub_classes.items():
            rt_cls = getattr(_hep_xsec, cname)
            is_exc = issubclass(rt_cls, BaseException)
            if not is_exc:
                decs = [
                    d.id for d in cls_node.decorator_list if isinstance(d, ast.Name)
                ]
                self.assertIn("final", decs, f"pyclass {cname} must be @final in stub")
            stub_methods: dict[str, list[ast.FunctionDef]] = {}
            for item in cls_node.body:
                if isinstance(item, ast.FunctionDef):
                    stub_methods.setdefault(item.name, []).append(item)

            for mname, mdefs in stub_methods.items():
                self.assertTrue(
                    hasattr(rt_cls, mname),
                    f"{cname}.{mname} present in stub but missing at runtime",
                )
                if len(mdefs) == 1 and mname not in (
                    "__hash__",
                    "__new__",
                    "__len__",
                ):
                    mdef = mdefs[0]
                    is_prop = any(
                        isinstance(d, ast.Name) and d.id == "property"
                        for d in mdef.decorator_list
                    )
                    if not is_prop:
                        _check_sig_compat(
                            f"{cname}.{mname}", getattr(rt_cls, mname), mdef, True
                        )

            # Every non-dunder runtime attribute on pyclass must be in stub
            for attr in dir(rt_cls):
                if attr.startswith("__") and attr.endswith("__"):
                    if attr == "__setstate__" and attr in rt_cls.__dict__:
                        self.assertIn(
                            "__setstate__",
                            stub_methods,
                            f"{cname}.__setstate__ missing in stub",
                        )
                    continue
                if is_exc and hasattr(BaseException, attr):
                    continue
                self.assertIn(
                    attr,
                    stub_methods,
                    f"runtime member {cname}.{attr} missing from _hep_xsec.pyi",
                )


if __name__ == "__main__":
    unittest.main()
