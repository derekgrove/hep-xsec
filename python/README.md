# `hep-xsec` (Python)

Zero-dependency `abi3-py39` and free-threaded (`gil_used = false` / `cp314t` / PEP 803 `abi3t`-ready) Python bindings and CLI for the pure-Rust `hep-xsec` particle physics cross-section lookup, validation, normalization-ledger, reweighting, and deterministic lockfile engine.

- **Zero mandatory Python dependencies** (`dependencies = []`, `requires-python >= 3.9`).
- **Offline-first & typed:** explicit unit accessors (`.pb`, `.fb`, `.nb`, `.mb`) — no bare `.value` attribute and no implicit `float(result)` coercion.
- **Typed exception hierarchy:** `XsecError(ValueError)` base with specific subclasses (`UnknownProcessError(XsecError, KeyError)`, `UnknownBranchingRatioError(XsecError, KeyError)`, `InvalidValueError`, `InvalidUncertaintyError`, `OutOfBoundsError`, `OutOfSupportError`, `InvalidLockError`, `InvalidLedgerError`, `LedgerLockMismatchError`, `InvalidReweightPlanError`, `ReweightBlockedError`, `ExportError`, `LintDeniedError`, `TableAuditError`) plus `XsecLintWarning(UserWarning)` preserving 100% `except ValueError:` and `except KeyError:` compatibility.
- **Picklable, hashable, immutable value objects:** full `pickle`, `hash()`, and `==` support across `CrossSection`, `AsymRel`, `UncComponent`, `TheoryUnc`, `LookupResult`, `Provenance`, `Catalog`, `LockedSample`, `NormLedger`, `LedgerSample`, `YieldShift`, `CorrelatedYieldShift`, `ReweightPlan`, `ReweightEntry`, and lint reports for `multiprocessing` / Dask / Coffea workflows.
- **Structured asymmetric uncertainties & correlated sums:** `.unc.total`, `.unc.components`, `.unc.to_combine_lnn()`, `.unc.to_pyhf_normsys()`, and `hx.sum_processes(...)` with verified `Derivation::Sum` provenance.
- **Deterministic lockfiles, normalization ledgers & safe reweighting:** compile `xsec-analysis/0` manifests into `xsec-lock/0` catalogs, build `xsec-ledger/0` normalization ledgers with negative-weight `sum_gen_weights` vs. `n_events_raw` guards (`XS020`/`XS021`), plan safe `reweight` factors with `must_reskim` enforcement, and export directly to JSON, CSV, `correctionlib` v2 JSON, CMS Combine / `hep-combine` / `pyhf`, `hep-fig` `curve1d`, and PDG-rounded Analysis Note LaTeX tables with optional provenance appendices.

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
print(ggf.pb, ggf.exact_node, ggf.order_label, ggf.refs)

# Correlated process sum with verified Derivation::Sum provenance
wph = hx.lookup("lhc-higgs-wg:wph", sqrt_s=13.6, m_h=125.09)
wmh = hx.lookup("lhc-higgs-wg:wmh", sqrt_s=13.6, m_h=125.09)
wh_xsec, wh_unc, wh_prov = hx.sum_processes([wph, wmh])
print(wh_xsec.pb, wh_unc.total, wh_prov.check_exact)
```

### Custom Packs & Registries

```python
import hep_xsec as hx

# Load a TOML or JSON xsec-pack/0 file (automatically resolves sibling CSV tables)
pack = hx.load_pack("my_pack/pack.toml")

reg = hx.PackRegistry.bundled()
reg.mount(pack)
res = reg.lookup("my-pack:signal", sqrt_s=13.6, m_x=500.0)
```

### Deterministic Lockfiles, Ledgers, Reweighting & Ecosystem Exports

```python
import hep_xsec as hx

cat, report = hx.lock("xsec.toml", strict=True)
assert report.denied_count == 0

sample = cat["TTto2L2Nu_22EE"]
print(sample.pb, sample.fb, sample.implied_k, sample.refs)
print(cat.lock_sha256)

# Analysis Note LaTeX table with PDG Rule-354 rounding & provenance appendix
tex = cat.table(format="latex", rounding="pdg", provenance_appendix=True)

# Normalization ledger (xsec-ledger/0) & downstream exports
led, led_report = hx.ledger("ledger.toml", cat, strict=True)
clib_json = hx.export_correctionlib(led)
combine_card = hx.export_combine(led, datacard=True, bin_name="sr_2l", signal_processes=["ggF"])
fig_json = hx.export_fig("lhc-higgs-wg:ggf", sqrt_s=13.6, unit="pb")

# Safe lock-to-lock or ledger-to-ledger reweight planner
plan = hx.reweight(cat_old, cat_new)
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
python -m hep_xsec reweight old.lock.json new.lock.json --format correctionlib -o reweight.clib.json
python -m hep_xsec export xsec.lock.json -f correctionlib -o xsec.clib.json
python -m hep_xsec export ledger.lock.json -f combine-datacard --bin-name sr --signal ggF -o card.txt
python -m hep_xsec export -f fig --process lhc-higgs-wg:ggf --sqrt-s 13.6 -o ggf_curve.fig.json
python -m hep_xsec table xsec.lock.json -f latex --rounding pdg --provenance-appendix --bib refs.bib
python -m hep_xsec check my_table.csv
python -m hep_xsec audit my_table.csv --against xsec.lock.json
```

## License

- Code: dual-licensed under `MIT OR Apache-2.0`.
- Bundled physics reference packs: `CC-BY-4.0` (see `NOTICE` and per-pack `license` fields).
