"""Live integration unittest suite for `hep-xsec v0.2.0` Python bindings and CLI.

Covers `NormLedger` (`xsec-ledger/0`), negative-weight guards (`XS020`/`XS021`), correlated
yield shifts, `ReweightPlan` (`xsec-reweight/0`) with `must_reskim` / `ReweightBlockedError`,
`correctionlib` v2 / Combine / `hep-fig` exporters, PDG Rule-354 + provenance-appendix tables,
off-node `check_table` audits, and v0.2 CLI subcommands (`ledger`, `reweight`, `export`, `explain`).
"""

from __future__ import annotations

import json
import os
import pickle
import subprocess
import sys
import tempfile
import threading
import unittest
import warnings
from pathlib import Path
from typing import List, Optional

import hep_xsec as hx


MANIFEST_V1 = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L"
dataset = "/TTto2L2Nu/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "ggF_125"
dataset = "/GluGluH/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.0, source = "genxsec", matching = "none" }
"""

MANIFEST_V2_SAFE = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L"
dataset = "/TTto2L2Nu/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "ggF_125"
dataset = "/GluGluH/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.0, source = "genxsec", matching = "none" }

[[override]]
sample = "TT_2L"
set = { xsec_pb = 100.0 }
reason = "Reweight calibration update"
source = "Benchmark:2026"
"""

MANIFEST_V3_RESKIM = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L"
dataset = "/TTto2L2Nu_v2/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "ggF_125"
dataset = "/GluGluH/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.0, source = "genxsec", matching = "none" }
"""


def _ledger_toml(lock_sha256: str, lumi_fb: float = 34.65) -> str:
    return f"""\
schema = "xsec-ledger/0"
lock_sha256 = "{lock_sha256}"
lumi = {lumi_fb}
lumi_unit = "inv_fb"

[[sample]]
name = "TT_2L"
sum_gen_weights = 1250000.0
n_events_raw = 2000000
f_neg = 0.12

[[sample]]
name = "ggF_125"
sum_gen_weights = 500000.0
n_events_raw = 600000
f_neg = 0.05
"""


class TestV02LedgerAndReweight(unittest.TestCase):
    def test_ledger_compilation_pickling_hashing_and_explain(self) -> None:
        cat, _ = hx.lock(MANIFEST_V1)
        led, report = hx.ledger(_ledger_toml(cat.lock_sha256), cat, strict=True)
        self.assertIsInstance(led, hx.NormLedger)
        self.assertIsInstance(report, hx.LintReport)
        self.assertEqual(report.denied_count, 0)
        self.assertEqual(len(led.ledger_sha256), 64)
        self.assertEqual(led.lock_sha256, cat.lock_sha256)
        self.assertEqual(len(led), 2)
        self.assertEqual(led.sample_names(), ["TT_2L", "ggF_125"])
        self.assertIn("TT_2L", led)
        self.assertNotIn("MissingSample", led)

        s = led["TT_2L"]
        self.assertIsInstance(s, hx.LedgerSample)
        self.assertFalse(hasattr(s, "value"))
        with self.assertRaises(TypeError):
            float(s)  # type: ignore[arg-type]
        self.assertAlmostEqual(s.lumi_inv_fb, 34.65, places=10)
        self.assertAlmostEqual(s.lumi_inv_pb, 34650.0, places=8)
        self.assertAlmostEqual(s.expected_yield, s.pb * s.lumi_inv_pb, places=6)
        self.assertAlmostEqual(
            s.lumi_weight * s.sum_gen_weights, s.expected_yield, places=6
        )
        self.assertIsNotNone(s.total_yield_shift)
        self.assertGreater(len(s.component_yield_shifts), 0)
        self.assertAlmostEqual(
            led.total_expected_yield,
            led["TT_2L"].expected_yield + led["ggF_125"].expected_yield,
            places=6,
        )

        # Verify against matching vs mismatched lockfile.
        led.verify_against_lock(cat)
        cat_other, _ = hx.lock(MANIFEST_V2_SAFE)
        with self.assertRaises(hx.LedgerLockMismatchError):
            led.verify_against_lock(cat_other)
        with self.assertRaises(hx.LedgerLockMismatchError):
            hx.build_ledger(_ledger_toml(cat_other.lock_sha256), cat)

        # JSON round-trip and pickle + hash + eq on NormLedger, LedgerSample, YieldShift, CorrelatedYieldShift.
        reloaded = hx.NormLedger.from_json(led.to_canonical_json())
        self.assertEqual(reloaded, led)
        self.assertEqual(hash(reloaded), hash(led))

        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            self.assertEqual(pickle.loads(pickle.dumps(led, protocol=proto)), led)
            self.assertEqual(pickle.loads(pickle.dumps(s, protocol=proto)), s)
            if s.total_yield_shift is not None:
                self.assertEqual(
                    pickle.loads(pickle.dumps(s.total_yield_shift, protocol=proto)),
                    s.total_yield_shift,
                )
            for shift in led.correlated_yield_shifts.values():
                rt = pickle.loads(pickle.dumps(shift, protocol=proto))
                self.assertEqual(rt, shift)
                self.assertEqual(hash(rt), hash(shift))

        # Provenance explain for lumi_weight and expected_yield.
        prov_w = led.explain("TT_2L", cat)
        prov_y = led.explain_yield("TT_2L", cat)
        self.assertTrue(prov_w.check_exact)
        self.assertTrue(prov_y.check_exact)
        self.assertAlmostEqual(prov_w.check_recomputed, s.lumi_weight, places=10)
        self.assertAlmostEqual(prov_y.check_recomputed, s.expected_yield, places=6)
        self.assertEqual(prov_w, s.explain(cat))
        self.assertEqual(prov_y, s.explain_yield(cat))

    def test_reweight_safe_and_must_reskim_blocked_error(self) -> None:
        cat1, _ = hx.lock(MANIFEST_V1)
        cat2, _ = hx.lock(MANIFEST_V2_SAFE)
        cat3, _ = hx.lock(MANIFEST_V3_RESKIM)

        # Safe lock-to-lock reweight.
        plan_safe = hx.reweight(cat1, cat2)
        self.assertIsInstance(plan_safe, hx.ReweightPlan)
        self.assertEqual(plan_safe.kind, "lock_xsec")
        self.assertFalse(plan_safe.any_must_reskim)
        self.assertEqual(plan_safe.blocked_samples, [])
        self.assertEqual(plan_safe["ggF_125"].status, "unchanged")
        self.assertEqual(plan_safe["TT_2L"].status, "safe")
        assert cat1["TT_2L"].pb is not None
        assert plan_safe["TT_2L"].scale_factor is not None
        self.assertAlmostEqual(
            plan_safe["TT_2L"].scale_factor, 100.0 / cat1["TT_2L"].pb, places=10
        )

        # Pickle + hash + eq on ReweightPlan and ReweightEntry.
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            rt_plan = pickle.loads(pickle.dumps(plan_safe, protocol=proto))
            self.assertEqual(rt_plan, plan_safe)
            self.assertEqual(hash(rt_plan), hash(plan_safe))
            rt_entry = pickle.loads(pickle.dumps(plan_safe["TT_2L"], protocol=proto))
            self.assertEqual(rt_entry, plan_safe["TT_2L"])
            self.assertEqual(hash(rt_entry), hash(plan_safe["TT_2L"]))

        # Reweight explain provenance.
        rw_prov = plan_safe.explain("TT_2L", old_lock=cat1, new_lock=cat2)
        self.assertTrue(rw_prov.check_exact)
        self.assertAlmostEqual(
            rw_prov.check_recomputed, plan_safe["TT_2L"].scale_factor, places=10
        )

        # Dataset change triggers must_reskim & ReweightBlockedError on CSV / correctionlib export.
        plan_blocked = hx.reweight(cat1, cat3)
        self.assertTrue(plan_blocked.any_must_reskim)
        self.assertEqual(plan_blocked.blocked_samples, ["TT_2L"])
        self.assertTrue(plan_blocked["TT_2L"].must_reskim)

        with self.assertRaises(hx.ReweightBlockedError) as csv_ctx:
            plan_blocked.to_csv()
        self.assertEqual(csv_ctx.exception.blocked_samples, ["TT_2L"])

        with self.assertRaises(hx.ReweightBlockedError) as clib_ctx:
            hx.export_correctionlib(plan_blocked)
        self.assertEqual(clib_ctx.exception.blocked_samples, ["TT_2L"])

        # Opting into allow_partial=True exports the safe subset cleanly.
        partial_csv = plan_blocked.to_csv(allow_partial=True)
        self.assertIn("ggF_125", partial_csv)
        self.assertNotIn("TT_2L", partial_csv)
        partial_clib = json.loads(
            hx.export_correctionlib(plan_blocked, allow_partial=True)
        )
        self.assertEqual(partial_clib["schema_version"], 2)

        # Ledger-to-ledger reweighting (lumi change only -> safe).
        led1, _ = hx.ledger(_ledger_toml(cat1.lock_sha256, lumi_fb=34.65), cat1)
        led2, _ = hx.ledger(_ledger_toml(cat1.lock_sha256, lumi_fb=69.30), cat1)
        led_plan = hx.reweight(led1, led2)
        self.assertEqual(led_plan.kind, "ledger_weight")
        self.assertFalse(led_plan.any_must_reskim)
        assert led_plan["TT_2L"].scale_factor is not None
        self.assertAlmostEqual(led_plan["TT_2L"].scale_factor, 2.0, places=10)


class TestV02ExportsTableAuditAndCli(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "hep_xsec", *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_correctionlib_combine_and_fig_exports(self) -> None:
        cat, _ = hx.lock(MANIFEST_V1)
        led, _ = hx.ledger(_ledger_toml(cat.lock_sha256), cat)

        clib_lock = json.loads(hx.export_correctionlib(cat))
        self.assertEqual(clib_lock["schema_version"], 2)
        self.assertIn(cat.lock_sha256, clib_lock["description"])
        self.assertEqual(clib_lock, json.loads(cat.export_correctionlib()))

        clib_led = json.loads(hx.export_correctionlib(led))
        self.assertEqual(clib_led["schema_version"], 2)
        self.assertIn(led.ledger_sha256, clib_led["description"])

        cb_lock = json.loads(hx.export_combine(cat))
        self.assertEqual(cb_lock["schema"], "xsec-combine/0")
        self.assertEqual(cb_lock["rates_kind"], "xsec_pb")
        self.assertIn("TT_2L", cb_lock["rates"])

        cb_led_card = hx.export_combine(
            led, datacard=True, bin_name="sr_2l", signal_processes=["ggF_125"]
        )
        self.assertIn("sr_2l", cb_led_card)
        self.assertIn("lnN", cb_led_card)
        self.assertIn("ggF_125", cb_led_card)

        fig_lock = json.loads(hx.export_fig(cat, unit="pb", experiment="CMS"))
        self.assertIsInstance(fig_lock, dict)
        self.assertEqual(fig_lock, json.loads(cat.export_fig(unit="pb", experiment="CMS")))

        fig_curve = json.loads(
            hx.export_fig("lhc-higgs-wg:ggf", sqrt_s=13.6, unit="pb", split_components=True)
        )
        self.assertIsInstance(fig_curve, dict)

    def test_table_pdg_rounding_provenance_appendix_and_offnode_audit(self) -> None:
        cat, _ = hx.lock(MANIFEST_V1)
        tex_plain = cat.table(format="latex", rounding="sigfig", provenance_appendix=False)
        tex_pdg_app = cat.table(format="latex", rounding="pdg", provenance_appendix=True)
        self.assertGreater(len(tex_pdg_app), len(tex_plain))

        # Off-node bundled sample resolves cleanly inside check_table(..., against=...).
        offnode_cat, _ = hx.lock(
            """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_interp"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.045 }
generator = { xsec_pb = 52.2, source = "genxsec", matching = "none" }
"""
        )
        interp_val = hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.045).pb
        audit_json = json.loads(
            hx.check_table(
                f"name,xsec_pb\nggF_interp,{interp_val}\n",
                against=offnode_cat,
                as_json=True,
            )
        )
        row = next(r for r in audit_json["rows"] if r["name"] == "ggF_interp")
        self.assertEqual(row["status"], "match")

    def test_cli_v02_subcommands_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            m1 = root / "xsec1.toml"
            m2 = root / "xsec2.toml"
            l1 = root / "v1.lock.json"
            l2 = root / "v2.lock.json"
            led_in = root / "ledger.toml"
            led_out = root / "ledger.lock.json"
            rw_out = root / "reweight.json"

            m1.write_text(MANIFEST_V1, encoding="utf-8")
            m2.write_text(MANIFEST_V2_SAFE, encoding="utf-8")
            self.assertEqual(self._run_cli("lock", str(m1), "-o", str(l1)).returncode, 0)
            self.assertEqual(self._run_cli("lock", str(m2), "-o", str(l2)).returncode, 0)

            cat1 = hx.Catalog.from_lock(l1)
            led_in.write_text(_ledger_toml(cat1.lock_sha256), encoding="utf-8")

            res_led = self._run_cli(
                "ledger", str(led_in), "--lock", str(l1), "--strict", "-o", str(led_out)
            )
            self.assertEqual(res_led.returncode, 0, res_led.stderr)
            self.assertTrue(led_out.is_file())

            res_rw = self._run_cli(
                "reweight", str(l1), str(l2), "--format", "json", "-o", str(rw_out)
            )
            self.assertEqual(res_rw.returncode, 0, res_rw.stderr)
            self.assertTrue(rw_out.is_file())

            for fmt in ("correctionlib", "combine", "csv", "json"):
                r = self._run_cli("export", str(led_out), "--format", fmt)
                self.assertEqual(r.returncode, 0, f"{fmt}: {r.stderr}")

            # M7: combine-datacard requires explicit --signal
            r_card_missing = self._run_cli(
                "export", str(led_out), "--format", "combine-datacard"
            )
            self.assertEqual(r_card_missing.returncode, 1)
            self.assertIn("--signal", r_card_missing.stderr)

            r_card_ok = self._run_cli(
                "export",
                str(led_out),
                "--format",
                "combine-datacard",
                "--signal",
                "ggF_125",
            )
            self.assertEqual(r_card_ok.returncode, 0, r_card_ok.stderr)

            r_fig = self._run_cli(
                "export", "--format", "fig", "--process", "lhc-higgs-wg:ggf", "--sqrt-s", "13.6"
            )
            self.assertEqual(r_fig.returncode, 0, r_fig.stderr)

            r_exp_led = self._run_cli(
                "explain", str(led_out), "--lock", str(l1), "--sample", "TT_2L", "--yield"
            )
            self.assertEqual(r_exp_led.returncode, 0, r_exp_led.stderr)
            self.assertIn("check: recomputed", r_exp_led.stdout)

            r_exp_rw = self._run_cli(
                "explain", str(rw_out), "--sample", "TT_2L", "--old-lock", str(l1), "--new-lock", str(l2)
            )
            self.assertEqual(r_exp_rw.returncode, 0, r_exp_rw.stderr)
            self.assertIn("check: recomputed", r_exp_rw.stdout)


CUSTOM_EXACT_PACK_TOML = """\
schema  = "xsec-pack/0"
id      = "custom-exact"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "CustomExact:2026"

[[process]]
id         = "sig"
sqrt_s_tev = 13.6
cc         = "self"
order      = { qcd = "lo", label = "LO" }
source     = "CustomExact:2026"
origin     = { kind = "transcribed", locator = "Table 1", printed = "12.5 pb" }
unit       = "pb"
value      = 12.5
unc        = { kind = "rel", total_rule = "quadrature", scale = { down = 0.04, up = 0.06, correlation = "custom_scale" } }
"""

SIGNED_POS_PACK_TOML = """\
schema  = "xsec-pack/0"
id      = "signed-pos-demo"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "SignedPos:2026"

[[process]]
id          = "interf_pos"
sqrt_s_tev  = 13.6
cc          = "self"
order       = { qcd = "lo", label = "LO" }
signed      = true
source      = "SignedPos:2026"
origin      = { kind = "transcribed", locator = "Table 2", printed = "+5.0 pb" }
unit        = "pb"
value       = 5.0
unc         = { kind = "rel", total_rule = "quadrature", scale = { down = 0.10, up = 0.10, correlation = "interf_scale" } }
"""


class TestWave3AuditRegressions(unittest.TestCase):
    def _run_cli(
        self, *args: str, cwd: Optional[Path] = None
    ) -> subprocess.CompletedProcess[str]:
        env = None
        if cwd is not None and os.environ.get("PYTHONPATH"):
            env = dict(os.environ)
            env["PYTHONPATH"] = os.pathsep.join(
                str(Path(p).resolve()) if p else p
                for p in env["PYTHONPATH"].split(os.pathsep)
            )
        return subprocess.run(
            [sys.executable, "-m", "hep_xsec", *args],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
        )

    def test_unpickle_rejects_forged_payloads_across_all_types(self) -> None:
        from hep_xsec import _hep_xsec as ext

        # 1. Provenance: forged value / check_recomputed / check_exact.
        res = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
        _, (_, prov_json) = res.provenance.__reduce__()
        prov_dict = json.loads(prov_json)

        forged_val = dict(prov_dict)
        forged_val["value"] = 1.0
        forged_val["check_recomputed"] = 1.0
        forged_val["check_exact"] = True
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("Provenance", json.dumps(forged_val))

        forged_recomp = dict(prov_dict)
        forged_recomp["check_recomputed"] = 1.0
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("Provenance", json.dumps(forged_recomp))

        forged_exact = dict(prov_dict)
        forged_exact["check_exact"] = False
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("Provenance", json.dumps(forged_exact))

        # 2. LookupResult: negative unsigned pb, inconsistent fb/nb/mb, bad sqrt_s,
        # bad unc_down_rel, negative interp_err_pb, and forged provenance.
        _, (_, lr_json) = res.__reduce__()
        lr_dict = json.loads(lr_json)

        # Valid baseline round-trips cleanly (including backward-compat omitting is_signed).
        lr_compat = dict(lr_dict)
        lr_compat.pop("is_signed", None)
        rt_compat = ext._unpickle("LookupResult", json.dumps(lr_compat))
        self.assertEqual(rt_compat, res)
        self.assertFalse(rt_compat.is_signed)

        bad_pb = dict(lr_dict, pb=-999.0, fb=-999e3, nb=-999e-3, mb=-999e-9)
        with self.assertRaises(hx.XsecError):
            ext._unpickle("LookupResult", json.dumps(bad_pb))

        bad_fb = dict(lr_dict, fb=12345.0)
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("LookupResult", json.dumps(bad_fb))

        bad_nb = dict(lr_dict, nb=12345.0)
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("LookupResult", json.dumps(bad_nb))

        bad_mb = dict(lr_dict, mb=12345.0)
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("LookupResult", json.dumps(bad_mb))

        bad_sqrts = dict(lr_dict, sqrt_s_tev=-1.0)
        with self.assertRaises(hx.XsecError):
            ext._unpickle("LookupResult", json.dumps(bad_sqrts))

        bad_unc_neg = dict(lr_dict, unc_down_rel=-0.5)
        with self.assertRaises(hx.XsecError):
            ext._unpickle("LookupResult", json.dumps(bad_unc_neg))

        bad_unc_mismatch = dict(lr_dict, unc_down_rel=0.99)
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("LookupResult", json.dumps(bad_unc_mismatch))

        bad_interp_err = dict(lr_dict, interp_err_pb=-0.1)
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("LookupResult", json.dumps(bad_interp_err))

        bad_prov_in_lr = dict(lr_dict, provenance=forged_val)
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("LookupResult", json.dumps(bad_prov_in_lr))

        # Valid provenance for a different value cannot be paired with forged pb/fb/nb/mb.
        other_res = hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.09)
        _, (_, other_prov_json) = other_res.provenance.__reduce__()
        mismatched_prov_lr = dict(lr_dict, provenance=json.loads(other_prov_json))
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("LookupResult", json.dumps(mismatched_prov_lr))

        # 3. ReweightEntry: status/must_reskim mismatch, negative or missing scale_factor.
        cat1, _ = hx.lock(MANIFEST_V1)
        cat2, _ = hx.lock(MANIFEST_V2_SAFE)
        plan = hx.reweight(cat1, cat2)
        _, (_, rwe_json) = plan["TT_2L"].__reduce__()
        rwe_dict = json.loads(rwe_json)

        with self.assertRaises(hx.XsecError):
            ext._unpickle(
                "ReweightEntry",
                json.dumps(
                    dict(rwe_dict, status="safe", must_reskim=True, scale_factor=-5.0)
                ),
            )
        with self.assertRaises(hx.XsecError):
            ext._unpickle(
                "ReweightEntry",
                json.dumps(
                    dict(rwe_dict, status="must_reskim", must_reskim=False, scale_factor=None)
                ),
            )
        with self.assertRaises(hx.XsecError):
            ext._unpickle(
                "ReweightEntry",
                json.dumps(
                    dict(rwe_dict, status="safe", must_reskim=False, scale_factor=None)
                ),
            )
        with self.assertRaises(hx.XsecError):
            ext._unpickle(
                "ReweightEntry",
                json.dumps(
                    dict(rwe_dict, status="safe", must_reskim=False, scale_factor=-1.5)
                ),
            )

        # 4. YieldShift: negative down_rel / up_rel rejected.
        led, _ = hx.ledger(_ledger_toml(cat1.lock_sha256), cat1)
        ys = led["TT_2L"].total_yield_shift
        assert ys is not None
        _, (_, ys_json) = ys.__reduce__()
        ys_dict = json.loads(ys_json)

        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("YieldShift", json.dumps(dict(ys_dict, down_rel=-0.5)))
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("YieldShift", json.dumps(dict(ys_dict, up_rel=-0.2)))

        # 5. CorrelatedYieldShift: empty tag, negative abs/rel, inconsistent shift bounds.
        cys = next(iter(led.correlated_yield_shifts.values()))
        _, (_, cys_json) = cys.__reduce__()
        cys_dict = json.loads(cys_json)

        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("CorrelatedYieldShift", json.dumps(dict(cys_dict, tag="")))
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("CorrelatedYieldShift", json.dumps(dict(cys_dict, down_abs=-1.0)))
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("CorrelatedYieldShift", json.dumps(dict(cys_dict, up_abs=-1.0)))
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("CorrelatedYieldShift", json.dumps(dict(cys_dict, down_rel=-0.1)))
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("CorrelatedYieldShift", json.dumps(dict(cys_dict, up_rel=-0.1)))
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle(
                "CorrelatedYieldShift",
                json.dumps(dict(cys_dict, down_abs=cys_dict["down_abs"] + 12345.0)),
            )

        # 6. LintDiagnostic: bogus level rejected.
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle(
                "LintDiagnostic",
                json.dumps(
                    {
                        "code": "XS010",
                        "rule": "PROVENANCE_INCOMPLETE",
                        "level": "BOGUS",
                        "sample": None,
                        "message": "forged",
                    }
                ),
            )

        # 7. ReweightPlan: inconsistent blocked_samples rejected.
        _, (_, plan_json) = plan.__reduce__()
        plan_dict = json.loads(plan_json)
        forged_plan = dict(plan_dict, blocked_samples=["TT_2L"])
        with self.assertRaises(hx.XsecError):
            ext._unpickle("ReweightPlan", json.dumps(forged_plan))

    def test_custom_pack_exact_node_lockfile_works_without_packs_arg(self) -> None:
        custom_pack = hx.Pack.from_toml_str(CUSTOM_EXACT_PACK_TOML)
        manifest_v1 = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig"
dataset = "/Sig/NANOAODSIM"
campaign = "Summer22EE"
process = "custom-exact:sig"
generator = { xsec_pb = 12.0, source = "genxsec", matching = "none" }
"""
        manifest_v2 = manifest_v1 + """
[[override]]
sample = "Sig"
set = { xsec_pb = 15.0 }
reason = "Calibration update"
source = "Bench:2026"
"""
        cat1, _ = hx.lock(manifest_v1, packs=[custom_pack])
        cat2, _ = hx.lock(manifest_v2, packs=[custom_pack])

        # Reload purely from JSON with NO custom pack registry passed!
        cat1_rt = hx.Catalog.from_lock_json(cat1.to_canonical_json())
        cat2_rt = hx.Catalog.from_lock_json(cat2.to_canonical_json())

        # export_json / export_csv work without registry.
        exp_json = json.loads(cat1_rt.export_json())
        self.assertEqual(exp_json["samples"][0]["name"], "Sig")
        self.assertAlmostEqual(exp_json["samples"][0]["xsec_pb"], 12.5, places=10)
        exp_csv = cat1_rt.export_csv()
        self.assertIn("Sig,", exp_csv)

        # build_ledger works without packs/registry.
        led_toml = f"""\
schema = "xsec-ledger/0"
lock_sha256 = "{cat1_rt.lock_sha256}"
lumi = 10.0
lumi_unit = "inv_fb"
[[sample]]
name = "Sig"
sum_gen_weights = 1000.0
n_events_raw = 1000
"""
        led, rep = hx.build_ledger(led_toml, cat1_rt, strict=True)
        self.assertEqual(rep.denied_count, 0)
        self.assertAlmostEqual(led["Sig"].pb, 12.5, places=10)

        # reweight & plan.explain work without packs/registry.
        rw = hx.reweight(cat1_rt, cat2_rt)
        self.assertFalse(rw.any_must_reskim)
        assert rw["Sig"].scale_factor is not None
        self.assertAlmostEqual(rw["Sig"].scale_factor, 15.0 / 12.5, places=10)
        prov = rw.explain("Sig", old_lock=cat1_rt, new_lock=cat2_rt)
        self.assertTrue(prov.check_exact)
        self.assertAlmostEqual(prov.check_recomputed, 15.0 / 12.5, places=10)

        # CLI `hep-xsec ledger` also works on the custom-pack exact-node lockfile without `--pack`.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            l1_path = root / "custom.lock.json"
            led_in = root / "ledger.toml"
            led_out = root / "ledger.json"
            l1_path.write_text(cat1_rt.to_canonical_json(), encoding="utf-8")
            led_in.write_text(led_toml, encoding="utf-8")
            r = self._run_cli(
                "ledger", str(led_in), "--lock", str(l1_path), "--strict", "-o", str(led_out)
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(led_out.is_file())

    def test_export_fig_path_and_arg_routing(self) -> None:
        cat, _ = hx.lock(MANIFEST_V1)
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "sample.lock.json"
            lock_path.write_text(cat.to_canonical_json(), encoding="utf-8")

            # Valid lockfile exports via Path and str work cleanly.
            expected = json.loads(cat.export_fig())
            self.assertEqual(json.loads(hx.export_fig(lock_path)), expected)
            self.assertEqual(json.loads(hx.export_fig(str(lock_path))), expected)

            # Passing curve-only args with PathLike or str lockfile path must raise InvalidValueError.
            with self.assertRaises(hx.InvalidValueError):
                hx.export_fig(lock_path, sqrt_s=13.6)
            with self.assertRaises(hx.InvalidValueError):
                hx.export_fig(lock_path, scan_axis="m_h")
            with self.assertRaises(hx.InvalidValueError):
                hx.export_fig(lock_path, m_h=125.09)
            with self.assertRaises(hx.InvalidValueError):
                hx.export_fig(str(lock_path), sqrt_s=13.6)
            with self.assertRaises(hx.InvalidValueError):
                hx.export_fig("nonexistent_lock.json", sqrt_s=13.6)

            # Overlong non-path string must not leak OSError from Path.is_file().
            with self.assertRaises(hx.UnknownProcessError):
                hx.export_fig("unknown_proc_" + ("x" * 5000), sqrt_s=13.6)

    def test_sum_processes_param_validation_and_positive_signed_preservation(self) -> None:
        # Non-Mapping params in mapping or tuple terms must raise TypeError (never silently become {}).
        with self.assertRaises(TypeError):
            hx.sum_processes(
                [{"process": "lhc-top:ttbar", "sqrt_s": 13.6, "params": "not_a_dict"}]
            )
        with self.assertRaises(TypeError):
            hx.sum_processes(
                [{"process": "lhc-top:ttbar", "sqrt_s": 13.6, "params": [125.09]}]
            )
        with self.assertRaises(TypeError):
            hx.sum_processes([("lhc-top:ttbar", 13.6, "not_a_dict")])  # type: ignore[list-item]

        # Positive-valued signed_interference LookupResult preserves is_signed across lookup,
        # pickle, and sum_processes().
        signed_pack = hx.Pack.from_toml_str(SIGNED_POS_PACK_TOML)
        reg = hx.PackRegistry.empty()
        reg.mount(signed_pack)
        res = reg.lookup("signed-pos-demo:interf_pos", sqrt_s=13.6)
        self.assertGreater(res.pb, 0.0)
        self.assertTrue(res.is_signed)

        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            rt = pickle.loads(pickle.dumps(res, protocol=proto))
            self.assertEqual(rt, res)
            self.assertEqual(hash(rt), hash(res))
            self.assertTrue(rt.is_signed)

        xs_sum, _, prov = hx.sum_processes([res, res])
        self.assertAlmostEqual(xs_sum.pb, 10.0, places=12)
        self.assertTrue(xs_sum.is_signed)
        self.assertTrue(prov.check_exact)

        # Standard positive lookup has is_signed=False.
        tt = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
        self.assertFalse(tt.is_signed)

    def test_cli_minor_fixes_canonical_export_error_and_table_dash(self) -> None:
        cat, _ = hx.lock(MANIFEST_V1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            l1 = root / "v1.lock.json"
            led_in = root / "ledger.toml"
            led_out = root / "ledger.canon.json"
            l1.write_text(cat.to_canonical_json(), encoding="utf-8")
            led_in.write_text(_ledger_toml(cat.lock_sha256), encoding="utf-8")

            # ledger --canonical bytes match across stdout, -o -, and -o <file>.
            r_std = self._run_cli("ledger", str(led_in), "--lock", str(l1), "--canonical")
            r_dash = self._run_cli(
                "ledger", str(led_in), "--lock", str(l1), "--canonical", "-o", "-"
            )
            r_file = self._run_cli(
                "ledger", str(led_in), "--lock", str(l1), "--canonical", "-o", str(led_out)
            )
            self.assertEqual(r_std.returncode, 0, r_std.stderr)
            self.assertEqual(r_dash.returncode, 0, r_dash.stderr)
            self.assertEqual(r_file.returncode, 0, r_file.stderr)
            self.assertEqual(r_std.stdout, r_dash.stdout)
            self.assertEqual(r_std.stdout, led_out.read_text(encoding="utf-8"))

            # export --format fig --sqrt-s without --process gives clarified error.
            r_fig_err = self._run_cli(
                "export", str(l1), "--format", "fig", "--sqrt-s", "13.6"
            )
            self.assertEqual(r_fig_err.returncode, 1)
            self.assertIn("--format fig --process <id>", r_fig_err.stderr)

            # table -o - writes to stdout and does NOT create a literal '-' file.
            r_tbl_plain = self._run_cli(
                "table", str(l1), "--format", "markdown", cwd=root
            )
            r_tbl = self._run_cli(
                "table", str(l1), "--format", "markdown", "-o", "-", cwd=root
            )
            self.assertEqual(r_tbl_plain.returncode, 0, r_tbl_plain.stderr)
            self.assertEqual(r_tbl.returncode, 0, r_tbl.stderr)
            self.assertEqual(r_tbl.stdout, r_tbl_plain.stdout)
            self.assertIn("TT\\_2L", r_tbl.stdout)
            self.assertFalse((root / "-").exists())


class TestPreTagV02Hardening(unittest.TestCase):
    def _run_cli(
        self, *args: str, cwd: Optional[Path] = None
    ) -> subprocess.CompletedProcess[str]:
        env = None
        if cwd is not None and os.environ.get("PYTHONPATH"):
            env = dict(os.environ)
            env["PYTHONPATH"] = os.pathsep.join(
                str(Path(p).resolve()) if p else p
                for p in env["PYTHONPATH"].split(os.pathsep)
            )
        return subprocess.run(
            [sys.executable, "-m", "hep_xsec", *args],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
        )

    def test_b3_reweight_authentication_exception_taxonomy_and_keyerror_lookups(
        self,
    ) -> None:
        from hep_xsec import _hep_xsec as ext

        # Malformed JSON raises specific subclasses (never bare XsecError).
        with self.assertRaises(hx.InvalidLockError):
            hx.Catalog.from_lock_json("{not valid json")
        with self.assertRaises(hx.InvalidLedgerError):
            hx.NormLedger.from_json("{not valid json")
        with self.assertRaises(hx.InvalidReweightPlanError):
            hx.ReweightPlan.from_json("{not valid json")

        cat1, _ = hx.lock(MANIFEST_V1)
        cat2, _ = hx.lock(MANIFEST_V2_SAFE)
        cat3, _ = hx.lock(MANIFEST_V3_RESKIM)
        led, _ = hx.ledger(_ledger_toml(cat1.lock_sha256), cat1)
        plan_safe = hx.reweight(cat1, cat2)
        plan_blocked = hx.reweight(cat1, cat3)

        # New properties exposed on ReweightPlan and ReweightEntry.
        self.assertEqual(len(plan_safe.plan_sha256), 64)
        self.assertEqual(plan_safe.acknowledged, [])
        self.assertEqual(plan_safe["TT_2L"].notes, [])
        self.assertEqual(plan_safe["TT_2L"].acknowledged, [])
        self.assertEqual(plan_safe.entry("TT_2L"), plan_safe["TT_2L"])
        self.assertEqual(led.sample("TT_2L"), led["TT_2L"])
        self.assertIn("TT_2L", led.export_csv())
        self.assertIn("TT_2L", led.export_json())

        # Missing sample lookups map to Python KeyError consistently across Catalog, NormLedger, ReweightPlan.
        with self.assertRaises(KeyError):
            led.sample("DoesNotExist")
        with self.assertRaises(KeyError):
            led.explain("DoesNotExist", cat1)
        with self.assertRaises(KeyError):
            led.explain_yield("DoesNotExist", cat1)
        with self.assertRaises(KeyError):
            plan_safe.entry("DoesNotExist")
        with self.assertRaises(KeyError):
            plan_safe.explain("DoesNotExist", old_lock=cat1, new_lock=cat2)

        # Tampered ReweightPlan JSON & pickle rejected with InvalidReweightPlanError.
        plan_dict = json.loads(plan_safe.to_json())

        bad_hash = json.loads(json.dumps(plan_dict))
        bad_hash["plan_sha256"] = "0" * 64
        with self.assertRaises(hx.InvalidReweightPlanError):
            hx.ReweightPlan.from_json(json.dumps(bad_hash))
        with self.assertRaises(hx.InvalidReweightPlanError):
            ext._unpickle("ReweightPlan", json.dumps(bad_hash))

        bad_sf = json.loads(json.dumps(plan_dict))
        bad_sf["payload"]["entries"]["TT_2L"]["scale_factor"] = 123.456
        with self.assertRaises(hx.InvalidReweightPlanError):
            hx.ReweightPlan.from_json(json.dumps(bad_sf))
        with self.assertRaises(hx.InvalidReweightPlanError):
            ext._unpickle("ReweightPlan", json.dumps(bad_sf))

        blocked_dict = json.loads(plan_blocked.to_json())
        flipped = json.loads(json.dumps(blocked_dict))
        flipped["payload"]["entries"]["TT_2L"]["status"] = "safe"
        flipped["payload"]["entries"]["TT_2L"]["must_reskim"] = False
        flipped["payload"]["entries"]["TT_2L"]["scale_factor"] = 1.0
        with self.assertRaises(hx.InvalidReweightPlanError):
            hx.ReweightPlan.from_json(json.dumps(flipped))

        # Tampered ReweightEntry pickle (altered scale_factor or flipped blocked->safe) rejected.
        _, (_, safe_entry_json) = plan_safe["TT_2L"].__reduce__()
        safe_entry_dict = json.loads(safe_entry_json)
        with self.assertRaises(hx.InvalidReweightPlanError):
            ext._unpickle(
                "ReweightEntry",
                json.dumps(dict(safe_entry_dict, scale_factor=999.0)),
            )

        _, (_, blocked_entry_json) = plan_blocked["TT_2L"].__reduce__()
        blocked_entry_dict = json.loads(blocked_entry_json)
        with self.assertRaises(hx.InvalidReweightPlanError):
            ext._unpickle(
                "ReweightEntry",
                json.dumps(
                    dict(
                        blocked_entry_dict,
                        status="safe",
                        must_reskim=False,
                        scale_factor=1.0,
                    )
                ),
            )

    def test_m2_m3_m7_m8_m9_m14_python_ergonomics_and_guards(self) -> None:
        cat1, _ = hx.lock(MANIFEST_V1)
        cat2, _ = hx.lock(MANIFEST_V2_SAFE)
        led1, _ = hx.ledger(_ledger_toml(cat1.lock_sha256, lumi_fb=34.65), cat1)
        led2, _ = hx.ledger(_ledger_toml(cat1.lock_sha256, lumi_fb=69.30), cat1)

        # M2/M3: plan_reweight, reweight, plan_ledger_reweight accept new options & separate registries.
        reg_old = hx.PackRegistry.bundled()
        reg_new = hx.PackRegistry.bundled()
        p_lock = hx.plan_reweight(
            cat1,
            cat2,
            old_registry=reg_old,
            new_registry=reg_new,
            allow_anchor_change=["TT_2L"],
            trust_sample_names=True,
            allow_sumw_change=False,
        )
        self.assertEqual(p_lock.kind, "lock_xsec")
        self.assertFalse(p_lock.any_must_reskim)

        p_same_reg = hx.reweight(cat1, cat2, old_registry=reg_old, new_registry=reg_old)
        p_shared_reg = hx.reweight(cat1, cat2, registry=reg_old)
        self.assertEqual(p_same_reg, p_shared_reg)
        self.assertAlmostEqual(
            p_lock["TT_2L"].scale_factor,  # type: ignore[arg-type]
            p_same_reg["TT_2L"].scale_factor,  # type: ignore[arg-type]
            places=12,
        )

        p_led = hx.plan_ledger_reweight(
            led1,
            led2,
            allow_anchor_change=[],
            trust_sample_names=False,
            allow_sumw_change=True,
        )
        self.assertEqual(p_led.kind, "ledger_weight")
        self.assertAlmostEqual(p_led["TT_2L"].scale_factor, 2.0, places=10)  # type: ignore[arg-type]

        # M7: Combine datacard export requires non-empty signal_processes.
        for fn in (
            lambda: cat1.export_combine(datacard=True),
            lambda: cat1.export_combine(datacard=True, signal_processes=[]),
            lambda: led1.export_combine(datacard=True),
            lambda: led1.export_combine(datacard=True, signal_processes=[]),
            lambda: hx.export_combine(led1, datacard=True),
            lambda: hx.export_combine_datacard(led1),
            lambda: hx.export_combine_datacard(led1, signal_processes=[]),
        ):
            with self.assertRaises(hx.ExportError):
                fn()

        card = hx.export_combine_datacard(
            led1, bin_name="sr_1", signal_processes=["ggF_125"]
        )
        self.assertIn("ggF_125", card)
        self.assertIn("sr_1", card)

        # M8: Inline manifest declaring overlays requires manifest_dir!
        inline_overlay_manifest = """\
schema = "xsec-analysis/0"
overlays = ["custom_exact.toml"]
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig"
process = "custom-exact:sig"
generator = { xsec_pb = 12.5, source = "genxsec", matching = "none" }
"""
        with self.assertRaises(hx.InvalidValueError) as ov_ctx:
            hx.lock(inline_overlay_manifest)
        self.assertIn("manifest_dir", str(ov_ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "custom_exact.toml").write_text(
                CUSTOM_EXACT_PACK_TOML, encoding="utf-8"
            )
            cat_ov, rep_ov = hx.lock(inline_overlay_manifest, manifest_dir=root)
            self.assertEqual(rep_ov.denied_count, 0)
            self.assertAlmostEqual(cat_ov["Sig"].pb, 12.5, places=12)  # type: ignore[arg-type]

            # Traversal in inline overlay with manifest_dir is still rejected!
            trav_inline = inline_overlay_manifest.replace(
                "custom_exact.toml", "../escape.toml"
            )
            with self.assertRaises(hx.InvalidValueError):
                hx.lock(trav_inline, manifest_dir=root)

        # M9: diff return_changed=True/False
        d_same_str = hx.diff(cat1, cat1)
        self.assertIsInstance(d_same_str, str)
        d_same_rep, same_changed = hx.diff(cat1, cat1, return_changed=True)
        self.assertEqual(d_same_rep, d_same_str)
        self.assertFalse(same_changed)

        d_diff_rep, diff_changed = hx.diff(cat1, cat2, return_changed=True)
        self.assertTrue(diff_changed)
        self.assertIn("TT_2L", d_diff_rep)

        # M9 & M14: audit_table / check_table raise TableAuditError by default, accept unc_rel_tol
        good_csv = (
            "name,xsec_pb\n"
            f"TT_2L,{cat1['TT_2L'].pb}\n"
            f"ggF_125,{cat1['ggF_125'].pb}\n"
        )
        ok_rep = hx.audit_table(good_csv, cat1, unc_rel_tol=0.02)
        self.assertIn("MATCH", ok_rep)

        with self.assertRaises(hx.InvalidValueError):
            hx.audit_table(good_csv, cat1, unc_rel_tol=-0.01)

        bad_csv = "name,xsec_pb\nTT_2L,9999.0\n"
        with self.assertRaises(hx.TableAuditError) as ta_ctx:
            hx.audit_table(bad_csv, cat1, as_json=True)
        self.assertIn("drift", ta_ctx.exception.report)
        # TableAuditError round-trips through pickle!
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            rt_err = pickle.loads(pickle.dumps(ta_ctx.exception, protocol=proto))
            self.assertIsInstance(rt_err, hx.TableAuditError)
            self.assertEqual(rt_err.report, ta_ctx.exception.report)

        optout_rep = hx.audit_table(
            bad_csv, cat1, as_json=True, raise_on_failure=False
        )
        self.assertEqual(optout_rep, ta_ctx.exception.report)

        # M9: XsecLintWarning emitted on warn-level lints during lock() and ledger() unless warn_lints=False
        warn_lock_manifest = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "NoWitnessTT"
process = "lhc-top:ttbar"
"""
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            hx.lock(warn_lock_manifest, strict=False)
        lint_warns = [w for w in caught if issubclass(w.category, hx.XsecLintWarning)]
        self.assertGreaterEqual(len(lint_warns), 1)
        self.assertTrue(any("XS010" in str(w.message) for w in lint_warns))

        with warnings.catch_warnings(record=True) as caught_off:
            warnings.simplefilter("always")
            hx.lock(warn_lock_manifest, strict=False, warn_lints=False)
        lint_warns_off = [
            w for w in caught_off if issubclass(w.category, hx.XsecLintWarning)
        ]
        self.assertEqual(lint_warns_off, [])

        # Ledger warn-level lint (XS020 / XS021): trigger f_neg high negative-weight warning!
        warn_ledger_toml = f"""\
schema = "xsec-ledger/0"
lock_sha256 = "{cat1.lock_sha256}"
lumi = 10.0
lumi_unit = "inv_fb"
[[sample]]
name = "TT_2L"
sum_gen_weights = 50000.0
n_events_raw = 200000
f_neg = 0.38
"""
        with warnings.catch_warnings(record=True) as caught_led:
            warnings.simplefilter("always")
            _, led_rep = hx.ledger(warn_ledger_toml, cat1, strict=False)
        if any(d.level == "warn" for d in led_rep.diagnostics):
            led_warns = [
                w for w in caught_led if issubclass(w.category, hx.XsecLintWarning)
            ]
            self.assertGreaterEqual(len(led_warns), 1)

            with warnings.catch_warnings(record=True) as caught_led_off:
                warnings.simplefilter("always")
                hx.ledger(warn_ledger_toml, cat1, strict=False, warn_lints=False)
            self.assertEqual(
                [w for w in caught_led_off if issubclass(w.category, hx.XsecLintWarning)],
                [],
            )

        # Fig options x_range, y_range, ratio_pad
        fig_spec = json.loads(
            hx.export_fig(
                "lhc-higgs-wg:ggf",
                sqrt_s=13.6,
                x_range=(120.0, 130.0),
                y_range=(10.0, 100.0),
                ratio_pad=True,
            )
        )
        self.assertIsInstance(fig_spec, dict)
        with self.assertRaises(hx.InvalidValueError):
            hx.export_fig(
                "lhc-higgs-wg:ggf", sqrt_s=13.6, x_range=(130.0, 120.0)
            )

    def test_m10_pack_registry_multithreaded_concurrent_mount_and_lookup(self) -> None:
        """Verify PackRegistry handles concurrent mount() and lookup() across 10 threads (GIL & 3.14t)."""
        reg = hx.PackRegistry.bundled()
        n_threads = 10
        barrier = threading.Barrier(n_threads)
        errors: List[BaseException] = []
        errors_lock = threading.Lock()

        packs = [
            hx.Pack.from_toml_str(
                f"""\
schema  = "xsec-pack/0"
id      = "mt-pack-{idx}"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "MT:{idx}"

[[process]]
id         = "sig"
sqrt_s_tev = 13.6
cc         = "self"
order      = {{ qcd = "lo", label = "LO" }}
source     = "MT:{idx}"
unit       = "pb"
value      = {float(idx + 1) * 10.0}
"""
            )
            for idx in range(n_threads)
        ]

        def worker(idx: int) -> None:
            try:
                barrier.wait()
                for _ in range(10):
                    r_tt = reg.lookup("lhc-top:ttbar", sqrt_s=13.6)
                    assert r_tt.pb == 923.6
                reg.mount(packs[idx])
                for _ in range(15):
                    r_own = reg.lookup(f"mt-pack-{idx}:sig", sqrt_s=13.6)
                    assert abs(r_own.pb - float(idx + 1) * 10.0) < 1e-12
                    _ = len(reg)
                    _ = reg.packs()
            except BaseException as exc:  # noqa: BLE001
                with errors_lock:
                    errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(idx,)) for idx in range(n_threads)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [], f"concurrent PackRegistry errors: {errors!r}")
        for idx in range(n_threads):
            r = reg.lookup(f"mt-pack-{idx}:sig", sqrt_s=13.6)
            self.assertAlmostEqual(r.pb, float(idx + 1) * 10.0, places=12)

    def test_cli_b2_offline_and_m2_reskim_exit_code_2(self) -> None:
        custom_pack = hx.Pack.from_toml_str(CUSTOM_EXACT_PACK_TOML)
        manifest_custom = """\
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "Sig"
process = "custom-exact:sig"
generator = { xsec_pb = 12.5, source = "genxsec", matching = "none" }
"""
        cat_custom, _ = hx.lock(manifest_custom, packs=[custom_pack])
        cat1, _ = hx.lock(MANIFEST_V1)
        cat3, _ = hx.lock(MANIFEST_V3_RESKIM)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            l_custom = root / "custom.lock.json"
            p_custom = root / "custom.toml"
            l1 = root / "v1.lock.json"
            l3 = root / "v3.lock.json"
            l_custom.write_text(cat_custom.to_canonical_json(), encoding="utf-8")
            p_custom.write_text(CUSTOM_EXACT_PACK_TOML, encoding="utf-8")
            l1.write_text(cat1.to_canonical_json(), encoding="utf-8")
            l3.write_text(cat3.to_canonical_json(), encoding="utf-8")

            # B2: explain & table fail without --pack or --offline, succeed with either.
            r_exp_fail = self._run_cli("explain", str(l_custom), "Sig")
            self.assertEqual(r_exp_fail.returncode, 1)
            self.assertIn("--offline", r_exp_fail.stderr)

            r_exp_off = self._run_cli("explain", str(l_custom), "Sig", "--offline")
            self.assertEqual(r_exp_off.returncode, 0, r_exp_off.stderr)

            r_tbl_fail = self._run_cli("table", str(l_custom), "--format", "markdown")
            self.assertEqual(r_tbl_fail.returncode, 1)
            self.assertIn("--offline", r_tbl_fail.stderr)

            r_tbl_off = self._run_cli(
                "table", str(l_custom), "--format", "markdown", "--offline"
            )
            self.assertEqual(r_tbl_off.returncode, 0, r_tbl_off.stderr)

            r_tbl_pack = self._run_cli(
                "table",
                str(l_custom),
                "--format",
                "markdown",
                "--pack",
                str(p_custom),
            )
            self.assertEqual(r_tbl_pack.returncode, 0, r_tbl_pack.stderr)

            # M2: reweight exits 2 on must_reskim for text/json unless --report-only.
            r_rw_blocked = self._run_cli("reweight", str(l1), str(l3))
            self.assertEqual(r_rw_blocked.returncode, 2)
            self.assertIn("MUST RESKIM", r_rw_blocked.stdout)
            self.assertIn("--report-only", r_rw_blocked.stderr)

            r_rw_report = self._run_cli("reweight", str(l1), str(l3), "--report-only")
            self.assertEqual(r_rw_report.returncode, 0, r_rw_report.stderr)
            self.assertIn("MUST RESKIM", r_rw_report.stdout)


if __name__ == "__main__":
    unittest.main()
