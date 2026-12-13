# `hep-xsec` (Python)

Zero-dependency `abi3-py39` and free-threaded (`gil_used = false`, `cp314t` + opt-in `abi3t` Cargo feature) Python bindings and CLI for the pure-Rust `hep-xsec` particle physics cross-section lookup, validation, normalization-ledger, reweighting, and deterministic lockfile engine.

- **Zero mandatory Python dependencies** (`dependencies = []`, `requires-python >= 3.9`).
- **Offline-first & typed:** explicit unit accessors (`.pb`, `.fb`, `.nb`, `.mb`) — no bare `.value` attribute and no implicit `float(result)` coercion.
- **Typed exception hierarchy:** `XsecError(ValueError)` base with specific subclasses (`UnknownProcessError(XsecError, KeyError)`, `UnknownBranchingRatioError(XsecError, KeyError)`, `InvalidValueError`, `InvalidUncertaintyError`, `OutOfBoundsError`, `OutOfSupportError`, `InvalidLockError`, `InvalidLedgerError`, `LedgerLockMismatchError`, `InvalidReweightPlanError`, `ReweightBlockedError`, `ExportError`, `LintDeniedError`, `TableAuditError`) plus `XsecLintWarning(UserWarning)` preserving 100% `except ValueError:` and `except KeyError:` compatibility.
- **Picklable, hashable, immutable value objects:** full `pickle`, `hash()`, and `==` support across `CrossSection`, `AsymRel`, `UncComponent`, `TheoryUnc`, `LookupResult`, `Provenance`, `Catalog`, `LockedSample`, `NormLedger`, `LedgerSample`, `YieldShift`, `CorrelatedYieldShift`, `ReweightPlan`, `ReweightEntry`, and lint reports for `multiprocessing` / Dask / Coffea workflows.
- **Scoped edition supersession & auto-resolution diagnostics:** `Pack.set_supersession(..., scope=...)` / `PackRegistry.set_supersession(...)`, read-only `Pack.supersession_scope`, `LookupResult.auto_resolved_from`, and thread-safe one-time `XsecLintWarning` (`XS025`) when unpinned queries auto-resolve across multiple mounted editions (such as `lhc-higgs-wg@r5-2026` superseding `yr4` and `interim-2024` for production cross sections while keeping YR4 Higgs branching ratios authoritative).
- **Structured asymmetric uncertainties & correlated sums:** `.unc.total`, `.unc.components`, `.unc.to_combine_lnn()`, `.unc.to_pyhf_normsys()`, and `hx.sum_processes(...)` with verified `Derivation::Sum` provenance.
- **Deterministic lockfiles, normalization ledgers, MC-stat tracking & safe reweighting:** compile `xsec-analysis/0` manifests into `xsec-lock/0` catalogs, build `xsec-ledger/0` normalization ledgers with negative-weight guards (`XS020`/`XS021`), MC statistical uncertainties (`sum_gen_weights_sq`, `mc_stat_yield`, `mc_stat_rel`, `total_mc_stat_yield`, `explain_mc_stat`), and `compute_input_digest(...)` input-list hashing; plan safe `reweight` / `diff` transitions with `match_by="dataset"` alias-rename support and dual-registry `explain_sample(..., old_registry=..., new_registry=...)`.
- **Production ecosystem exporters:** zero-dependency `correctionlib` schema v2 JSON (including optional `mc_stat_rel`), multi-era CMS Combine / `hep-combine` / `pyhf` bundles and datacards (`era_bins=True`, `process_map=...`, `nuisance_only=True`, `nuisance_preset="cms-run3" | "lhchwg"`, `nuisance_rename=...`), `hep-fig` `curve1d` specs, and PDG Rule-354 Analysis Note LaTeX tables with provenance appendices.

## Quick Start

### Process Lookup & Correlated Sums

```python
import hep_xsec as hx

# Scalar process (e.g. LHCTopWG ttbar at 13.6 TeV)
tt = hx.lookup("lhc-top:ttbar", sqrt_s=13.6)
print(tt.pb, tt.fb, tt.nb, tt.mb)
print(tt.unc.total_rule, tt.unc.total.down, tt.unc.total.up)
print(tt.unc.components["scale"].correlation)
print(tt.unc.to_combine_lnn())    # (kappa_down, kappa_up)
print(tt.unc.to_pyhf_normsys())   # {"hi": ..., "lo": ...}

# 1D grid process (Higgs lookups require explicit m_h — no silent default!)
ggf = hx.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.09)
print(ggf.pb, ggf.edition, ggf.exact_node, ggf.auto_resolved_from)

# Correlated process sum with verified Derivation::Sum provenance
wph = hx.lookup("lhc-higgs-wg:wph", sqrt_s=13.6, m_h=125.09)
wmh = hx.lookup("lhc-higgs-wg:wmh", sqrt_s=13.6, m_h=125.09)
wh_xsec, wh_unc, wh_prov = hx.sum_processes([wph, wmh])
print(wh_xsec.pb, wh_unc.total, wh_prov.check_exact)
```

### Custom Packs, Scoped Supersession & Registries

```python
import hep_xsec as hx

# Load a TOML or JSON xsec-pack/0 file (automatically resolves sibling CSV tables)
pack = hx.load_pack("my_pack/pack.toml")
pack.set_supersession("my-pack@2026.02", scope="processes_only")

reg = hx.PackRegistry.bundled()
reg.mount(pack)
res = reg.lookup("my-pack:signal", sqrt_s=13.6, m_x=500.0)
```

### Deterministic Lockfiles, Ledgers, Reweighting & Multi-Era Combine Exports

```python
import hep_xsec as hx

cat, report = hx.lock("xsec.toml", strict=True)
assert report.denied_count == 0

sample = cat["TTto2L2Nu_22EE"]
print(sample.pb, sample.fb, sample.implied_k, sample.refs)
print(cat.lock_sha256)

# Deterministic input-file digest for smart ledger reweighting
digest = hx.compute_input_digest(["file_001.root", "file_002.root"])

# Normalization ledger (xsec-ledger/0), MC-stat provenance & downstream exports
led, led_report = hx.ledger("ledger.toml", cat, strict=True)
clib_json = hx.export_correctionlib(led)
combine_card = hx.export_combine_datacard(
    led,
    bin_name="sr_2l",
    signal_processes=["ggF"],
    era_bins=True,
    process_map={"ggF_22EE": "ggF", "TT_22EE": "ttbar"},
    nuisance_preset="cms-run3",
)
fig_json = hx.export_fig("lhc-higgs-wg:ggf", sqrt_s=13.6, unit="pb")

# Safe lock-to-lock or ledger-to-ledger reweight & diff (supports match_by="dataset")
delta = hx.diff(cat_old, cat_new, match_by="dataset")
plan = hx.reweight(cat_old, cat_new, match_by="dataset")
if not plan.any_must_reskim:
    rw_clib = plan.export_correctionlib()
```

### CLI

Both `hep-xsec` and `python -m hep_xsec` expose the same unified Rust command-line interface:

```bash
hep-xsec -V
python -m hep_xsec packs
python -m hep_xsec packs show lhc-top@2026.12
python -m hep_xsec lookup lhc-top:ttbar --sqrt-s 13.6
python -m hep_xsec lookup lhc-higgs-wg:ggf --sqrt-s 13.6 --param m_h=125.09
python -m hep_xsec lock xsec.toml -o xsec.lock.json --strict --explain
python -m hep_xsec ledger ledger.toml --lock xsec.lock.json --strict -o ledger.lock.json
python -m hep_xsec explain ledger.lock.json TT_22EE --mc-stat
python -m hep_xsec diff old.lock.json new.lock.json --match-by dataset
python -m hep_xsec reweight old.lock.json new.lock.json --match-by dataset --format correctionlib -o reweight.clib.json
python -m hep_xsec export xsec.lock.json -f correctionlib -o xsec.clib.json
python -m hep_xsec export ledger.lock.json -f combine-datacard --bin-name sr --era-bins --nuisance-preset cms-run3 --signal ggF -o card.txt
python -m hep_xsec export -f fig --process lhc-higgs-wg:ggf --sqrt-s 13.6 -o ggf_curve.fig.json
python -m hep_xsec table xsec.lock.json -f latex --rounding pdg --provenance-appendix --bib refs.bib
python -m hep_xsec check my_table.csv
python -m hep_xsec audit my_table.csv --against xsec.lock.json
```

## Attribution, Data Sources & Acknowledgments

`hep-xsec` is an independent pure-Rust implementation built from published physics tables and public file-format specifications, with zero copied third-party source code.

- **Primary Physics Reference Data & Working Groups:** Particle Data Group (`pdg-br@2026`, PDG 2024 `PRD 110, 030001` & PDG 2026 `IJMPA 41, 2630011`, `CC-BY-4.0`), LHC Higgs Working Group (`lhc-higgs-wg@r5-2026` `arXiv:2611.26281` `CC-BY-4.0`, Yellow Report 4 `arXiv:1610.07922`, Run-3 ad-interim `arXiv:2402.09955`, and CERN TWiki snapshots), LHC Top Working Group & ATLAS/CMS Collaborations (`lhc-top@2026.12`, `ATL-PHYS-PUB-2025-035` + CERN TWiki tables, plus underlying theory calculations by Czakon–Fiedler–Mitov, Top++, PDF4LHC21, Campbell–Neumann–Sullivan, Liu–Gao, Kidonakis–Yamanaka, and Kulesza et al.), and paper-sourced rare-top predictions (`lhc-top-rare@2025.05`, Buonocore et al. `arXiv:2306.16311` and van Beekveld et al. `arXiv:2505.10381`, `CC-BY-4.0`). Always cite the underlying primary papers listed in `NOTICE` and exported via `hep-xsec table --bib`.
- **Interoperable HEP Ecosystems & Conventions:** CMS Combine (`HiggsAnalysis-CombinedLimit`), `pyhf`, `correctionlib` schema v2, ATLAS PMG (`PMGxsecDB`), CMS `GenXSecAnalyzer` & XSDB, LHC SUSY WG (`fuenfundachtzig/xsec` & `HEPi`), CERN ROOT `RDataFrame`, Coffea, sibling Rust tools (`hep-combine`, `hep-fig`, `hep-root`), Fritsch–Carlson monotone cubic Hermite (PCHIP) interpolation, and PDG Rule-354 rounding.
- **Rust & Python Foundations:** `serde`, `serde_json`, `toml`, `sha2`, `libm`, `thiserror`, `PyO3`, and `maturin`.
- **Source Repository:** <https://gitlab.cern.ch/dgrove/hep-xsec>

## License

- **Source code:** dual-licensed under `MIT OR Apache-2.0` (see `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`).
- **Bundled physics reference packs:** per-pack and per-source licensed (`CC-BY-4.0` for peer-reviewed papers and CERN reports; `LicenseRef-*-TWiki` / `LicenseRef-*-Mixed` where CERN TWiki summary tables without an explicit Creative Commons license are included — see `NOTICE` and each pack's `license` field).
