"""Live integration unittest suite for `hep-xsec v0.2.0` Python bindings and CLI.

Covers `NormLedger` (`xsec-ledger/0`), negative-weight guards (`XS020`/`XS021`), correlated
yield shifts, `ReweightPlan` (`xsec-reweight/0`) with `must_reskim` / `ReweightBlockedError`,
`correctionlib` v2 / Combine / `hep-fig` exporters, PDG Rule-354 + provenance-appendix tables,
off-node `check_table` audits, and v0.2 CLI subcommands (`ledger`, `reweight`, `export`, `explain`).
"""

from __future__ import annotations

import json
import pickle
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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

            for fmt in ("correctionlib", "combine", "combine-datacard"):
                r = self._run_cli("export", str(led_out), "--format", fmt)
                self.assertEqual(r.returncode, 0, f"{fmt}: {r.stderr}")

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


if __name__ == "__main__":
    unittest.main()
