"""Real-consumer validation tests for `hep-xsec` downstream ecosystem exports.

When `correctionlib` is installed (e.g. in the real-consumer CI step), validates exported
JSON against `correctionlib.schemav2.CorrectionSet.model_validate_json(...)` and evaluates
`correctionlib.CorrectionSet.from_string(...).evaluate(...)` across ALL keys of lock,
ledger, and reweight exports, asserting exact numeric parity (`<= 1e-12` relative).
"""

from __future__ import annotations

import json
import math
import unittest
from typing import Any, Dict, Set

import hep_xsec as hx

try:
    import correctionlib
    import correctionlib.schemav2 as clib_v2

    HAS_CORRECTIONLIB = True
except ImportError:
    HAS_CORRECTIONLIB = False


MANIFEST_V1 = """\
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
dataset = "/GluGluHtoZZto4L/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.09 }
generator = { xsec_pb = 52.0, source = "genxsec", matching = "none" }
"""

MANIFEST_V2_SAFE = (
    MANIFEST_V1
    + """
[[override]]
sample = "TT_2L"
set = { xsec_pb = 100.0 }
reason = "Calibration scale update"
source = "Benchmark:2026"
"""
)


def _ledger_toml(
    lock_sha256: str,
    *,
    lumi_fb: float = 26.6717,
    with_sum_w2: bool = False,
) -> str:
    w2_tt = "sum_gen_weights_sq = 1850000.0\n" if with_sum_w2 else ""
    w2_ggf = "sum_gen_weights_sq = 620000.0\n" if with_sum_w2 else ""
    return f"""\
schema = "xsec-ledger/0"
lock_sha256 = "{lock_sha256}"

[eras.Summer22EE]
lumi = {lumi_fb}
unit = "inv_fb"
sqrt_s_tev = 13.6

[[sample]]
name = "TT_2L"
era = "Summer22EE"
sum_gen_weights = 1250000.0
n_events_raw = 2000000
f_neg = 0.12
{w2_tt}
[[sample]]
name = "ggF_125"
era = "Summer22EE"
sum_gen_weights = 500000.0
n_events_raw = 600000
f_neg = 0.05
{w2_ggf}"""


class TestRealConsumers(unittest.TestCase):
    def _assert_rel_close(
        self, actual: float, expected: float, *, rel_tol: float = 1e-12, msg: str = ""
    ) -> None:
        self.assertTrue(math.isfinite(actual), f"non-finite actual {actual} ({msg})")
        self.assertTrue(math.isfinite(expected), f"non-finite expected {expected} ({msg})")
        scale = max(abs(actual), abs(expected), 1e-30)
        self.assertLessEqual(
            abs(actual - expected),
            rel_tol * scale,
            f"actual={actual!r} != expected={expected!r} (rel_tol={rel_tol}) {msg}",
        )

    def _validate_and_evaluate_all_keys(
        self, raw_json: str, expected_names: Set[str]
    ) -> Any:
        # 1. Strict Pydantic v2 schema validation via correctionlib.schemav2
        schema_obj = clib_v2.CorrectionSet.model_validate_json(raw_json)
        self.assertEqual(schema_obj.schema_version, 2)

        # 2. Runtime C++ evaluator loading via correctionlib.CorrectionSet.from_string
        cset = correctionlib.CorrectionSet.from_string(raw_json)
        self.assertTrue(
            expected_names.issubset(set(cset.keys())),
            f"missing expected corrections: {expected_names - set(cset.keys())}",
        )

        # 3. Exhaustive evaluation across EVERY correction and EVERY category key in JSON
        parsed: Dict[str, Any] = json.loads(raw_json)
        for corr in parsed["corrections"]:
            cname = corr["name"]
            ev = cset[cname]
            n_inputs = len(corr["inputs"])
            if n_inputs == 2:
                for sample_item in corr["data"]["content"]:
                    skey = sample_item["key"]
                    for var_item in sample_item["value"]["content"]:
                        vkey = var_item["key"]
                        expected_val = float(var_item["value"])
                        actual_val = float(ev.evaluate(skey, vkey))
                        self._assert_rel_close(
                            actual_val,
                            expected_val,
                            msg=f"{cname}({skey!r}, {vkey!r})",
                        )
                # Verify missing keys fail loudly (no silent default fallback)
                with self.assertRaises(Exception):
                    ev.evaluate("__nonexistent_sample__", "nominal")
                first_sample = corr["data"]["content"][0]["key"]
                with self.assertRaises(Exception):
                    ev.evaluate(first_sample, "__nonexistent_variation__")
            elif n_inputs == 1:
                for sample_item in corr["data"]["content"]:
                    skey = sample_item["key"]
                    expected_val = float(sample_item["value"])
                    actual_val = float(ev.evaluate(skey))
                    self._assert_rel_close(
                        actual_val,
                        expected_val,
                        msg=f"{cname}({skey!r})",
                    )
                with self.assertRaises(Exception):
                    ev.evaluate("__nonexistent_sample__")
            else:
                self.fail(f"unexpected correction input arity {n_inputs} for {cname}")

        return cset

    @unittest.skipUnless(HAS_CORRECTIONLIB, "correctionlib not installed")
    def test_real_correctionlib_consumer(self) -> None:
        cat1, _ = hx.lock(MANIFEST_V1)
        cat2, _ = hx.lock(MANIFEST_V2_SAFE)

        # --- 1. Lock export (`xsec_pb`, `xsec_ratio`) ---
        lock_raw = hx.export_correctionlib(cat1)
        lock_cset = self._validate_and_evaluate_all_keys(
            lock_raw, {"xsec_pb", "xsec_ratio"}
        )
        lock_parsed = json.loads(lock_raw)
        xsec_corr = next(c for c in lock_parsed["corrections"] if c["name"] == "xsec_pb")
        var_keys = [
            v["key"] for v in xsec_corr["data"]["content"][0]["value"]["content"]
        ]
        for sname in cat1.sample_names():
            sample = cat1[sname]
            assert sample.pb is not None
            nom = float(lock_cset["xsec_pb"].evaluate(sname, "nominal"))
            self._assert_rel_close(nom, sample.pb, msg=f"lock nominal {sname}")
            self._assert_rel_close(
                float(lock_cset["xsec_ratio"].evaluate(sname, "nominal")),
                1.0,
                msg=f"lock ratio nominal {sname}",
            )
            if sample.unc is not None:
                self._assert_rel_close(
                    float(lock_cset["xsec_ratio"].evaluate(sname, "total_up")),
                    1.0 + sample.unc.total.up,
                    msg=f"lock ratio total_up {sname}",
                )
                self._assert_rel_close(
                    float(lock_cset["xsec_ratio"].evaluate(sname, "total_down")),
                    1.0 - sample.unc.total.down,
                    msg=f"lock ratio total_down {sname}",
                )
            for vkey in var_keys:
                abs_v = float(lock_cset["xsec_pb"].evaluate(sname, vkey))
                rat_v = float(lock_cset["xsec_ratio"].evaluate(sname, vkey))
                self._assert_rel_close(
                    abs_v / nom,
                    rat_v,
                    msg=f"lock ratio parity {sname}/{vkey}",
                )

        # --- 2. Ledger export without sum_gen_weights_sq ---
        led1, _ = hx.ledger(_ledger_toml(cat1.lock_sha256, lumi_fb=26.6717), cat1)
        led2, _ = hx.ledger(_ledger_toml(cat1.lock_sha256, lumi_fb=53.3434), cat1)
        led_raw = hx.export_correctionlib(led1)
        led_cset = self._validate_and_evaluate_all_keys(
            led_raw,
            {"lumi_weight", "lumi_weight_ratio", "sum_gen_weights", "n_events_raw"},
        )
        self.assertNotIn("mc_stat_rel", set(led_cset.keys()))
        led_parsed = json.loads(led_raw)
        lw_corr = next(c for c in led_parsed["corrections"] if c["name"] == "lumi_weight")
        led_var_keys = [
            v["key"] for v in lw_corr["data"]["content"][0]["value"]["content"]
        ]
        for sname in led1.sample_names():
            ls = led1[sname]
            w_nom = float(led_cset["lumi_weight"].evaluate(sname, "nominal"))
            self._assert_rel_close(w_nom, ls.lumi_weight, msg=f"ledger w_nom {sname}")
            self._assert_rel_close(
                float(led_cset["sum_gen_weights"].evaluate(sname)),
                ls.sum_gen_weights,
                msg=f"ledger sumw {sname}",
            )
            self._assert_rel_close(
                float(led_cset["n_events_raw"].evaluate(sname)),
                float(ls.n_events_raw),
                msg=f"ledger nraw {sname}",
            )
            for vkey in led_var_keys:
                w_v = float(led_cset["lumi_weight"].evaluate(sname, vkey))
                r_v = float(led_cset["lumi_weight_ratio"].evaluate(sname, vkey))
                self._assert_rel_close(
                    w_v / w_nom,
                    r_v,
                    msg=f"ledger ratio parity {sname}/{vkey}",
                )

        # --- 3. Ledger export with sum_gen_weights_sq (optional `mc_stat_rel`) ---
        led_mc, _ = hx.ledger(
            _ledger_toml(cat1.lock_sha256, lumi_fb=26.6717, with_sum_w2=True), cat1
        )
        led_mc_raw = hx.export_correctionlib(led_mc)
        expected_led_mc = {
            "lumi_weight",
            "lumi_weight_ratio",
            "sum_gen_weights",
            "n_events_raw",
        }
        has_all_mc_stat = all(
            led_mc[sname].mc_stat_rel is not None for sname in led_mc.sample_names()
        )
        if has_all_mc_stat:
            expected_led_mc.add("mc_stat_rel")
        led_mc_cset = self._validate_and_evaluate_all_keys(led_mc_raw, expected_led_mc)
        if has_all_mc_stat:
            for sname in led_mc.sample_names():
                expected_rel = led_mc[sname].mc_stat_rel
                assert expected_rel is not None
                self._assert_rel_close(
                    float(led_mc_cset["mc_stat_rel"].evaluate(sname)),
                    expected_rel,
                    msg=f"ledger mc_stat_rel {sname}",
                )

        # --- 4. Reweight lock export (`reweight_lock_xsec`) ---
        rw_lock = hx.reweight(cat1, cat2)
        rw_lock_raw = hx.export_correctionlib(rw_lock)
        rw_lock_cset = self._validate_and_evaluate_all_keys(
            rw_lock_raw, {"reweight_lock_xsec"}
        )
        for sname in rw_lock.sample_names():
            sf = rw_lock[sname].scale_factor
            assert sf is not None
            self._assert_rel_close(
                float(rw_lock_cset["reweight_lock_xsec"].evaluate(sname)),
                sf,
                msg=f"reweight_lock_xsec {sname}",
            )

        # --- 5. Reweight ledger export (`reweight_ledger_weight`) ---
        rw_led = hx.reweight(led1, led2)
        rw_led_raw = hx.export_correctionlib(rw_led)
        rw_led_cset = self._validate_and_evaluate_all_keys(
            rw_led_raw, {"reweight_ledger_weight"}
        )
        for sname in rw_led.sample_names():
            sf = rw_led[sname].scale_factor
            assert sf is not None
            self._assert_rel_close(
                float(rw_led_cset["reweight_ledger_weight"].evaluate(sname)),
                sf,
                msg=f"reweight_ledger_weight {sname}",
            )


if __name__ == "__main__":
    unittest.main()
