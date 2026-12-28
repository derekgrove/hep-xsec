"""Hostile and degenerate inputs at the Python boundary: numbers, types, files, and pickles."""

from __future__ import annotations

import copy
import json
import math
import pickle
import tempfile
import threading
import unittest
import warnings
from pathlib import Path
from typing import Any, Callable, Iterator, List, Tuple

import hep_xsec as hx
from hep_xsec import _hep_xsec as ext

NAN, INF = math.nan, math.inf

MANIFEST = """\
schema = "xsec-analysis/0"

[[sample]]
name = "TT_2L"
dataset = "/TTto2L2Nu/Run3Summer22/NANOAODSIM"
campaign = "Summer22"
sqrt_s_tev = 13.6
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }
"""

LEDGER = """\
schema = "xsec-ledger/0"

[eras.Summer22]
lumi = 7.98
unit = "inv_fb"

[[sample]]
name = "TT_2L"
sum_gen_weights = 9000000.0
n_events_raw = 10000000
f_neg = 0.05
"""

IMPORTED_PACK = """\
schema = "xsec-pack/0"
id = "imported"
edition = "1"
license = "CC0-1.0"

[[source]]
key = "Imported:1"

[[process]]
id = "sig"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "Imported:1"
origin = { kind = "imported", file = "f.json", sha256 = "%s", location = "row 1", importer = "xsdb" }
unit = "pb"
value = 10.0
unc = { kind = "rel", total_rule = "quadrature", scale = { down = 0.04, up = 0.05 } }
"""


def documents() -> Tuple[hx.Catalog, hx.NormLedger, hx.ReweightPlan]:
    """Build a catalog, its ledger, and a no-op self-reweight plan."""
    catalog, _ = hx.lock(MANIFEST, warn_lints=False)
    ledger, _ = hx.build_ledger(LEDGER, catalog, warn_lints=False)
    return catalog, ledger, hx.reweight(catalog, catalog)


class TestNumbers(unittest.TestCase):
    def test_constructors_reject_impossible_numbers(self) -> None:
        for bad in (NAN, INF, -INF, 0.0, -1.0):
            for make in (hx.CrossSection.from_pb, hx.CrossSection.from_fb):
                with self.subTest(make=make, bad=bad), self.assertRaises(hx.XsecError):
                    make(bad)
        for bad in (NAN, INF, -1e-9):
            with self.subTest(bad=bad):
                with self.assertRaises(hx.InvalidUncertaintyError):
                    hx.AsymRel(bad, 0.1)
                with self.assertRaises(hx.InvalidUncertaintyError):
                    hx.UncComponent(0.1, bad)
        self.assertEqual(hx.CrossSection.from_pb_signed(-1.5).pb, -1.5)
        self.assertEqual(hx.AsymRel(-0.0, 0.0), hx.AsymRel(0.0, 0.0))

    def test_lookup_rejects_impossible_coordinates(self) -> None:
        for sqrt_s in (NAN, INF, -13.6, 0.0, 1e300):
            with self.subTest(sqrt_s=sqrt_s), self.assertRaises(hx.XsecError):
                hx.lookup("lhc-top:ttbar", sqrt_s=sqrt_s)
        query = "lhc-higgs-wg@r5-2026:ggf"
        for m_h in (NAN, INF, -125.0, 0.0, 1e6):
            with self.subTest(m_h=m_h), self.assertRaises(hx.XsecError):
                hx.lookup(query, sqrt_s=13.6, m_h=m_h)
        with self.assertRaises(hx.XsecError):
            hx.lookup(query, sqrt_s=13.6)
        with self.assertRaises(hx.XsecError):
            hx.lookup(query, sqrt_s=13.6, m_h=125.0, m_t=172.5)
        for wrong in ("125", None, [125.0]):
            with self.subTest(m_h=wrong), self.assertRaises(TypeError):
                hx.lookup(query, sqrt_s=13.6, m_h=wrong)  # type: ignore[arg-type]

    def test_sum_processes_rejects_malformed_terms(self) -> None:
        for terms, error in (
            ([("lhc-top:ttbar",)], hx.InvalidValueError),
            ([("lhc-top:ttbar", 13.6, {}, 1)], hx.InvalidValueError),
            ([("lhc-top:ttbar", 13.6, [1])], TypeError),
            ([("lhc-top:ttbar", None)], TypeError),
            ([{"sqrt_s": 13.6}], hx.InvalidValueError),
            ([{"process": "lhc-top:ttbar", "sqrt_s": 13.6, "params": 1}], TypeError),
            ([{"process": "lhc-top:ttbar"}], hx.InvalidValueError),
            (["lhc-top:ttbar"], hx.InvalidValueError),
            ([13.6], TypeError),
            ([], hx.XsecError),
        ):
            with self.subTest(terms=terms), self.assertRaises(error):
                hx.sum_processes(terms)  # type: ignore[arg-type]

        expected = 2 * hx.lookup("lhc-top:ttbar", sqrt_s=13.6).pb
        accepted: Tuple[Any, ...] = (
            ["lhc-top:ttbar", ("lhc-top:ttbar", 13.6)],
            [("lhc-top:ttbar", 13.6, None), {"process": "lhc-top:ttbar", "params": None}],
            (hx.lookup("lhc-top:ttbar", sqrt_s=13.6) for _ in range(2)),
        )
        for same_terms in accepted:
            total, _, provenance = hx.sum_processes(same_terms, sqrt_s=13.6)
            self.assertEqual(total.pb, expected)
            self.assertTrue(provenance.check_exact)


class TestFiles(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_documents_are_the_same_from_an_object_a_path_or_a_string_path(self) -> None:
        catalog, ledger, plan = documents()
        lock = self.write("lock.json", catalog.to_canonical_json())
        ledger_path = self.write("ledger.json", ledger.to_canonical_json())
        plan_path = self.write("plan.json", plan.to_json())

        for targets in ((catalog, lock, str(lock)), (ledger, ledger_path, str(ledger_path))):
            combine = [hx.export_combine(target) for target in targets]
            corrections = [hx.export_correctionlib(target) for target in targets]
            plans = [hx.reweight(target, targets[0]) for target in targets]
            for outputs in (combine, corrections, plans):
                self.assertEqual(outputs[1:], outputs[:1] * 2)
        self.assertEqual(hx.export_correctionlib(plan), hx.export_correctionlib(plan_path))
        self.assertEqual(hx.table(catalog), hx.table(lock))
        self.assertEqual(hx.export_fig(catalog), hx.export_fig(str(lock)))
        self.assertEqual(hx.diff(catalog, lock, return_changed=True), (hx.diff(lock, catalog), False))

    def test_documents_of_the_wrong_kind_are_refused(self) -> None:
        catalog, ledger, plan = documents()
        lock = self.write("lock.json", catalog.to_canonical_json())
        ledger_path = self.write("ledger.json", ledger.to_canonical_json())
        plan_path = self.write("plan.json", plan.to_json())
        unknown = self.write("unknown.json", '{"schema": "xsec-future/9"}')
        listed = self.write("list.json", "[1, 2]")
        broken = self.write("broken.json", "{")

        with self.assertRaisesRegex(hx.InvalidValueError, "mismatched types"):
            hx.reweight(catalog, ledger)
        for old, new in ((lock, ledger_path), (catalog, ledger_path), (ledger, lock)):
            with self.assertRaisesRegex(hx.InvalidValueError, "mismatched schemas"):
                hx.reweight(old, new)
        for path in (plan_path, unknown, listed, broken):
            with self.subTest(path=path.name):
                with self.assertRaisesRegex(hx.InvalidValueError, "unsupported schema"):
                    hx.reweight(path, catalog)
                with self.assertRaises(hx.XsecError):
                    hx.export_combine(path)
        for wrong in (1, None, b"lock.json"):
            for call in (hx.export_combine, hx.export_correctionlib, hx.export_fig):
                with self.subTest(call=call, wrong=wrong), self.assertRaises(TypeError):
                    call(wrong)  # type: ignore[arg-type]
            with self.assertRaisesRegex(TypeError, "new must be"):
                hx.reweight(catalog, wrong)  # type: ignore[arg-type]

    def test_missing_paths_are_not_taken_for_inline_text(self) -> None:
        absent = self.directory / "absent.toml"
        for path in (absent, str(absent), "absent.json", "no/such/file"):
            with self.subTest(path=path), self.assertRaises(FileNotFoundError):
                hx.lock(path)
        with self.assertRaises(OSError):
            hx.lock(self.directory)
        with self.assertRaises(OSError):
            hx.lock(str(self.directory))
        # Longer than any file name may be, so asking the file system about it fails.
        with self.assertRaises(hx.XsecError):
            hx.lock("x" * 5000)
        with self.assertRaises(TypeError):
            hx.lock(12)  # type: ignore[arg-type]

    def test_files_that_are_not_text_are_errors(self) -> None:
        path = self.directory / "binary.toml"
        path.write_bytes(b"\xff\xfe\x00schema")
        for call in (hx.lock, hx.load_pack, hx.Catalog.from_lock, hx.NormLedger.from_file):
            with self.subTest(call=call), self.assertRaises((hx.XsecError, OSError, ValueError)):
                call(path)

    def test_tampered_documents_are_refused(self) -> None:
        catalog, ledger, plan = documents()
        for document, text, read, error in (
            (catalog, catalog.to_canonical_json(), hx.Catalog.from_lock_json, hx.InvalidLockError),
            (ledger, ledger.to_canonical_json(), hx.NormLedger.from_json, hx.InvalidLedgerError),
            (plan, plan.to_json(), hx.ReweightPlan.from_json, hx.InvalidReweightPlanError),
        ):
            self.assertEqual(read(text), document)
            for forged in (text.replace("TT_2L", "TT_3L"), text[:-1], "", "null", text + "}"):
                with self.subTest(read=read), self.assertRaises(error):
                    read(forged)


class TestPickles(unittest.TestCase):
    MISSING = object()

    def objects(self) -> List[Any]:
        catalog, ledger, plan = documents()
        report = hx.lock(MANIFEST.replace("97.5", "9.75"), check=False, warn_lints=False)[1]
        found = hx.lookup("lhc-higgs-wg@r5-2026:ggf", sqrt_s=13.6, m_h=125.3)
        self.assertTrue(report.diagnostics)
        return [
            *(catalog, catalog["TT_2L"], ledger, ledger["TT_2L"], plan, plan["TT_2L"]),
            *(found, found.unc, found.provenance, hx.CrossSection.from_pb_signed(-2.0)),
            *(report, report.diagnostics[0], *ledger.correlated_yield_shifts.values()),
        ]

    def test_round_trip_keeps_value_and_hash(self) -> None:
        for original in self.objects():
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                loaded = pickle.loads(pickle.dumps(original, protocol))
                self.assertEqual(loaded, original)
                self.assertEqual(hash(loaded), hash(original))
            self.assertEqual(copy.deepcopy(original), original)

    def damaged(self, payload: Any) -> Iterator[Any]:
        """`payload` with each of its top-level fields replaced or removed."""
        for key in payload:
            for value in (self.MISSING, None, -1, "", " ", [], {}, 1e300, True):
                forged = dict(payload)
                if value is self.MISSING:
                    del forged[key]
                else:
                    forged[key] = value
                yield forged

    def test_damaged_payloads_raise_or_give_a_consistent_object(self) -> None:
        for original in self.objects():
            _, (tag, text) = original.__reduce__()
            for forged in self.damaged(json.loads(text)):
                try:
                    loaded = ext._unpickle(tag, json.dumps(forged))
                except (hx.XsecError, KeyError):
                    continue
                # Any accepted payload must deserialize to a valid instance of the same class.
                self.assertIs(type(loaded), type(original))
                self.assertEqual(pickle.loads(pickle.dumps(loaded)), loaded)
                self.assertIsInstance(repr(loaded), str)
            for text in ("", "null", "[]", "1", '"text"', "{"):
                with self.subTest(tag=tag, text=text), self.assertRaises(hx.XsecError):
                    ext._unpickle(tag, text)
        with self.assertRaises(hx.InvalidValueError):
            ext._unpickle("os.system", "{}")

    def test_signedness_must_be_recorded_as_a_bool_or_not_at_all(self) -> None:
        original = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
        payload = json.loads(original.__reduce__()[1][1])
        del payload["is_signed"]
        self.assertEqual(ext._unpickle("LookupResult", json.dumps(payload)), original)
        for wrong in (None, 0, "false"):
            with self.subTest(wrong=wrong), self.assertRaises(hx.InvalidValueError):
                ext._unpickle("LookupResult", json.dumps({**payload, "is_signed": wrong}))


class TestText(unittest.TestCase):
    def test_digests_that_are_not_ascii_can_be_shown(self) -> None:
        registry = hx.PackRegistry.bundled()
        digest = "a" + "\u03b1" * 40
        registry.mount(hx.Pack.from_toml_str(IMPORTED_PACK % digest))
        provenance = registry.lookup("imported:sig", sqrt_s=13.6).provenance
        shown = f"sha256={digest[:12]})"
        self.assertIn(shown, provenance.to_text())
        self.assertIn(shown, provenance.variables[0]["origin"])

    def test_auto_resolution_warning_names_the_line_of_the_caller(self) -> None:
        ext._reset_auto_resolve_warnings()
        self.addCleanup(ext._reset_auto_resolve_warnings)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            hx.sum_processes([("lhc-higgs-wg:ggf", 13.6, {"m_h": 125.0})])
        self.assertEqual([warning.filename for warning in caught], [__file__])


class TestThreads(unittest.TestCase):
    def test_a_registry_can_be_read_while_packs_are_mounted(self) -> None:
        registry = hx.PackRegistry.bundled()
        errors: List[BaseException] = []

        def guarded(work: Callable[[int], object]) -> Callable[[], None]:
            def run() -> None:
                try:
                    for step in range(40):
                        work(step)
                except BaseException as error:  # noqa: BLE001 - reported by the main thread
                    errors.append(error)

            return run

        def mount(step: int) -> None:
            text = IMPORTED_PACK.replace('"imported"\n', f'"imported{step}"\n', 1)
            registry.mount(hx.Pack.from_toml_str(text % "00"))

        jobs = [
            mount,
            lambda step: registry.lookup("lhc-top:ttbar", sqrt_s=13.6),
            lambda step: hx.lock(MANIFEST, packs=registry, warn_lints=False),
            lambda step: hx.about(packs=registry),
        ]
        threads = [threading.Thread(target=guarded(job)) for job in jobs]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(registry.lookup("imported39:sig", sqrt_s=13.6).pb, 10.0)


if __name__ == "__main__":
    unittest.main()
