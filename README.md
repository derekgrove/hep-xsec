# hep-xsec

Offline-first, typed particle physics cross-section lookup, validation, interpolation, deterministic lockfile, and normalization ledger engine in pure Rust — with zero-dependency `abi3-py39` and free-threaded Python (`gil_used = false` / PEP 803 `abi3t`-ready) bindings, unified CLI, and `wasm32-unknown-unknown` library compatibility.

Every bundled physics number carries explicit per-source provenance and licensing (`CC-BY-4.0` peer-reviewed papers and CERN reports alongside explicitly tagged working-group TWiki snapshots), a machine-verifiable derivation tree (`hep-xsec explain`), and 1-to-1 golden central-value and uncertainty verification.

---

## What's New in v0.2.0

- **Typed Normalization Ledger (`xsec-ledger/0`):** Compile a verified `xsec-lock/0`, global or per-era integrated luminosities (with optional per-era `sqrt_s_tev` energy checks), and per-sample MC bookkeeping (`sum_gen_weights` strictly separated from `n_events_raw`) into SHA-256-pinned `NormLedger` event weights (`w_lumi = sigma_eff * L / sum_gen_weights`), expected yields, and cross-sample correlated systematic yield shifts. Built-in guardrails catch negative-weight normalization traps (`XS020` default-deny when `f_neg > 0` and `sum_gen_weights == n_events_raw`; `XS021` default-warn when `n_eff < n_events_raw` and `sum_gen_weights == n_events_raw`; `XS022` default-deny on era fallback to global lumi; `XS023` default-warn on unused eras; `XS024` default-info when `f_neg` is omitted with `sum_gen_weights == n_events_raw`).
- **Safe Reweighting Planner (`hep-xsec reweight`):** Compute exact, provenance-verified, SHA-256-authenticated (`plan_sha256`, `schemas/xsec-reweight-0.schema.json`) per-sample ratios `r_s = sigma_new / sigma_old` (lock-to-lock) or `w_new / w_old` (ledger-to-ledger) while hard-blocking `must_reskim` transitions (energy, dataset, campaign, era, sign-policy, sign-flip/non-positive, support, unverified identity, `sum_gen_weights`, or MC raw-event count changes) with explicit audited opt-in flags (`--trust-sample-names`, `--allow-anchor-change`, `--allow-sumw-change`).
- **Zero-Dependency Ecosystem Exporters:** Pure-Rust `correctionlib` schema v2 (`CorrectionSet`) JSON export for locks (`xsec_pb`, `xsec_ratio`), ledgers (`lumi_weight`, `lumi_weight_ratio`, `sum_gen_weights`, `n_events_raw`), and reweight plans (`reweight_lock_xsec`, `reweight_ledger_weight`) with uniform non-ragged variation keys matching Combine nuisance names 1-for-1; sibling `hep-combine` / CMS Combine / `pyhf` export (asymmetric `lnN` nuisances, `pyhf` `normsys`, correlation groups, and Combine text datacards requiring explicit `--signal`); and sibling `hep-fig` `curve1d` JSON specs with split theory bands and exact node markers.
- **Publication-Grade LaTeX & Provenance Phase 2:** Analysis Note tables now support `--provenance-appendix` (per-sample `pdflatex`-safe `align*` derivations and cited variable tables) and `--rounding pdg` (PDG Rule-354 asymmetric rounding), alongside `sum_processes` `Derivation::Sum` provenance and explicit Fritsch–Carlson cubic Hermite PCHIP formulas in `explain`.
- **Hardened Python Bindings:** Typed `XsecError` exception hierarchy (preserving `ValueError`/`KeyError` `v0.1.0` compatibility), `pickle`/`hash`/`==` support across value objects, and free-threaded CPython readiness (`#[pymodule(gil_used = false)]`, `3.14t` builds, thread-safe `PackRegistry`, and PEP 803 `abi3t` feature path).

---

## 30-Second Physicist Quickstart

### CLI (Zero Migration -> Locked, Normalized & Publication-Ready)

```bash
# 1. Inspect build provenance, mounted packs, and per-pack SHA-256 digests
hep-xsec about
hep-xsec packs list
hep-xsec packs show lhc-top@2026.12

# 2. Look up NNLO+NNLL ttbar and Run-3 Higgs ggF (m_H is strictly required — never silently defaulted)
hep-xsec lookup lhc-top:ttbar --sqrt-s 13.6
hep-xsec lookup lhc-higgs-wg:ggf --sqrt-s 13.6 --param m_h=125.09

# 3. Audit the exact equation, PCHIP cubic Hermite slopes, table locator, and recomputation
hep-xsec explain lhc-top:ttbar --sqrt-s 13.6
hep-xsec explain pdg-br:w_to_lnu
hep-xsec explain lhc-higgs-wg:vbf --sqrt-s 13.6 --param m_h=125.2 --format latex

# 4. Zero-migration sanity check on ANY existing CSV/JSON cross-section table (no xsec.toml needed!)
#    Catches 0.0/negative/NaN, duplicate keys, unit slips, and 1000x HT/pT monotonicity spikes:
hep-xsec check samples.csv

# 5. Compile an analysis manifest into a canonical SHA-256 lockfile and normalization ledger
hep-xsec lock xsec.toml -o xsec.lock.json --strict --explain
hep-xsec ledger ledger.toml --lock xsec.lock.json --strict -o ledger.lock.json
hep-xsec explain ledger.lock.json --lock xsec.lock.json --sample TTto2L2Nu_22EE

# 6. Plan safe reweighting between pinned lockfiles or ledgers (blocks must_reskim transitions)
hep-xsec reweight old.lock.json new.lock.json --format text
hep-xsec reweight old.ledger.json new.ledger.json --format correctionlib -o reweight_clib.json

# 7. Export to CSV, correctionlib v2, hep-combine / CMS Combine / pyhf, hep-fig, and LaTeX + BibTeX
hep-xsec export xsec.lock.json --format csv -o xsec.csv
hep-xsec export ledger.lock.json --format correctionlib -o lumi_weights_clib.json
hep-xsec export ledger.lock.json --format combine -o combine.json
hep-xsec export ledger.lock.json --format combine-datacard --bin-name sr1 --signal ggF_H4l -o datacard.txt
hep-xsec export xsec.lock.json --format fig -o xsec_curve.json
hep-xsec export --process lhc-higgs-wg:ggf --sqrt-s 13.6 --format fig -o ggf_curve.json
hep-xsec table xsec.lock.json --format latex --group-by era --rounding pdg --siunitx \
    --provenance-appendix --bib refs.bib -o xsec_table.tex
```

### Python (`pip install hep-xsec` — zero runtime dependencies, `abi3-py39` + free-threaded ready)

```python
import hep_xsec

# Typed lookup with asymmetric Combine lnN, pyhf normsys, and built-in derivation provenance
tt = hep_xsec.lookup("lhc-top:ttbar", sqrt_s=13.6)
print(f"ttbar (13.6 TeV): {tt.pb:.1f} pb (+{tt.unc_up_rel:.2%} / -{tt.unc_down_rel:.2%})")
print("Combine lnN:", tt.to_combine_lnn(), "pyhf:", tt.to_pyhf_normsys())
print(tt.provenance.to_text())

ggf = hep_xsec.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.09)
print(f"ggF (125.09 GeV): {ggf.pb:.2f} pb ({ggf.fb:.0f} fb)")

# Lock an analysis manifest, compile a normalization ledger, plan safe reweights, and export
cat, report = hep_xsec.lock("xsec.toml", strict=True)
norm_ledger, ledger_lint = hep_xsec.ledger("ledger.toml", cat, strict=True)
print("Lock SHA-256:", cat.lock_sha256, "Ledger SHA-256:", norm_ledger.ledger_sha256)

clib_json = hep_xsec.export_correctionlib(norm_ledger)
datacard = hep_xsec.export_combine(
    norm_ledger, datacard=True, bin_name="sr1", signal_processes=["ggF_H4l"]
)
fig_spec = hep_xsec.export_fig("lhc-higgs-wg:ggf", sqrt_s=13.6)
tex = cat.table(group_by="era", siunitx=True, rounding="pdg", provenance_appendix=True)
bib = cat.to_bibtex()
info = hep_xsec.about()
```

### Minimal `xsec.toml` & `ledger.toml` Examples

```toml
# xsec.toml (xsec-analysis/0)
schema = "xsec-analysis/0"

[defaults]
sqrt_s_tev = 13.6
params = { m_h = 125.09 }

[[sample]]
name = "ggF_H4l_22EE"
dataset = "/GluGluHtoZZto4L_M-125_TuneCP5_13p6TeV/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
br = ["lhc-higgs-wg:br_h_to_4l"]
generator = { xsec_pb = 0.00653, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "TTto2L2Nu_22EE"
dataset = "/TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8/Run3Summer22EE/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-top@2026.12:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }
```

```toml
# ledger.toml (xsec-ledger/0)
schema = "xsec-ledger/0"
lock_sha256 = "<64-hex-sha256-from-xsec.lock.json>"

[eras.Summer22EE]
lumi = 26.6717
unit = "inv_fb"
sqrt_s_tev = 13.6

[[sample]]
name = "ggF_H4l_22EE"
era = "Summer22EE"
sum_gen_weights = 2480000.0
n_events_raw = 3000000
f_neg = 0.08

[[sample]]
name = "TTto2L2Nu_22EE"
era = "Summer22EE"
sum_gen_weights = 15400000.0
n_events_raw = 22000000
f_neg = 0.15
```

### Consuming Exported `correctionlib` Weights in Coffea / `RDataFrame`

`correctionlib` string-keyed category lookups are not vectorized over event arrays — evaluate once per dataset/sample (and assert your processor's observed `sum_gen_weights` / `n_events_raw` matches the pinned ledger), then multiply the scalar weight by per-event `genWeight`:

```python
import correctionlib

cset = correctionlib.CorrectionSet.from_file("lumi_weights_clib.json")

# 1. Evaluate once per dataset (not per event!) and verify pinned MC bookkeeping
sample = "TTto2L2Nu_22EE"
pinned_sumw = cset["sum_gen_weights"].evaluate(sample)
pinned_nraw = cset["n_events_raw"].evaluate(sample)
assert abs(observed_sumw - pinned_sumw) / abs(pinned_sumw) < 1e-6

# 2. Multiply scalar per-event lumi weight by per-event genWeight (Coffea / Awkward)
w_nom = cset["lumi_weight"].evaluate(sample, "nominal")
event_weights_nom = w_nom * events.genWeight

# 3. Uniform non-ragged nuisance variations (same variation keys across all samples;
#    non-applicable nuisances evaluate to nominal / ratio 1.0 — never stack with total_up/down!)
r_pdf_up = cset["lumi_weight_ratio"].evaluate(sample, "xsec_pdf4lhc21_up")
event_weights_pdf_up = event_weights_nom * r_pdf_up
```

In ROOT `RDataFrame` (C++), look up `w_nom` once when configuring the `RDataFrame` for a dataset and pass it into `Define("w_lumi", [w_nom](double genWeight) { return w_nom * genWeight; }, {"genWeight"})`.

### Rust

```rust
use std::collections::BTreeMap;
use hep_xsec::{bundled_registry, SqrtSGeV};

let reg = bundled_registry()?;
let e13p6 = SqrtSGeV::from_tev(13.6)?;

let tt = reg.lookup("lhc-top:ttbar", e13p6, &BTreeMap::new())?;
let ggf = reg.lookup(
    "lhc-higgs-wg:ggf",
    e13p6,
    &BTreeMap::from([("m_h".to_string(), 125.09)]),
)?;
let report = reg.explain_process("lhc-top:ttbar", e13p6, &BTreeMap::new())?;
println!("ttbar = {} pb, ggF = {} pb", tt.eval.xsec.pb(), ggf.eval.xsec.pb());
println!("{}", report.render_text());
```

---

## Trust & Independent Verification

Any physicist or Analysis Review Committee (ARC) referee can audit every bundled number, citation, equation derivation, physics identity, normalization ledger invariant, and ecosystem export in under 30 seconds — see **[`docs/VERIFICATION.md`](docs/VERIFICATION.md)** for the full auto-generated provenance ledger and per-process table.

```bash
# Inspect build provenance, pack SHA-256 digests, and step-by-step equations
hep-xsec about
hep-xsec explain lhc-top:ttbar --sqrt-s 13.6
hep-xsec explain xsec.lock.json --all

# Run all workspace unit tests, Phase-0 invariants, 7 public audit suites, and doctests
# (For air-gapped offline verification on a fresh clone, run `cargo fetch --locked` once first,
#  then pass `--offline` to any `cargo test` / `cargo run` command below.)
cargo test --workspace --all-targets --locked
cargo test --doc --workspace --locked

# Run all 7 flagship public verification & credibility suites directly
cargo test -p hep-xsec --test 'public_*' --locked

# Verify per-source licenses, BibTeX LaTeX hygiene, derived BRs, 1-to-1 golden values+uncertainties, and < 1.5 MB cap
cargo run -p xtask --locked -- verify-packs
cargo run -p xtask --locked -- generate-schemas --check

# Verify canonical lock and ledger SHA-256 invariance even under serde_json/preserve_order
cargo test -p hep-xsec --features test-preserve-order --locked
```

| Public Verification Suite | What It Independently Proves |
| :--- | :--- |
| [`public_provenance_audit.rs`](crates/hep-xsec/tests/public_provenance_audit.rs) | Honest per-pack/per-source SPDX licenses (`CC-BY-4.0`/`CC0-1.0` vs. explicit `LicenseRef-*-Mixed` / `LicenseRef-*-TWiki`), parseable LaTeX-clean BibTeX with zero bare `_`/`^`, explicit `pdf`/`m_top` inputs, bit-exact (`to_bits()`) 1-to-1 match against `provenance/golden_*.toml` central values & uncertainty digits (with derived PDG sums tagged `derived = true`), `\caption` SHA-256 stamping, override & suppressed-lint footnotes, and 1-to-1 zero-dangling `\cite{...}` <-> `.bib` resolution. |
| [`public_explain_provenance.rs`](crates/hep-xsec/tests/public_explain_provenance.rs) | 100% source & `[origin]` locator completeness across all 39 bundled processes and 37 BRs, algebraic re-evaluation (`Derivation::recompute_value`) across scalar/exact/off-node/`BR^2`/`[[override]]`/generator-anchored/`Derivation::Sum` samples, explicit PCHIP cubic Hermite slope and formula rendering, registry-free lockfile explanation (including off-node `deferred_brackets`), honest missing-locator reporting without fabrication, `pdflatex`-safe `ExplainReport::render_latex()` & appendix blocks, and canonical `explain` text snapshots. |
| [`public_physics_verification.rs`](crates/hep-xsec/tests/public_physics_verification.rs) | PDG W/Z/tau/`ttbar` BR closure & `+4.7%` LO `1/9` vs. `0.1086` trap, LHCHWG `W+H + W-H = WH` correlated linear scale sums, `~+10%` Pauli interference in `H -> 4e` vs `H -> 2e2mu`, YR4 smoothness/monotonicity & strict `m_h` enforcement, colored + EWKino PCHIP leave-one-out accuracy (`< 1%`), N-D `OutOfSupport` guards, and full importer round-trips (`pmg` effective cross sections, `genxsec`, `xsdb`, `susy-wg`). |
| [`public_bug_regressions.rs`](crates/hep-xsec/tests/public_bug_regressions.rs) | Hall-of-Fame LHC bug regression gallery: `1000×` HT-binned typos, `1,647×` missing Higgs BRs, `2×–10×` unmatched MLM/FxFx/CKKW LHE `XSECUP`, double-counted factors (`XS003`), stale/unused overrides (`XS006`/`XS007`), campaign prefix collisions (`Summer22` != `Summer22EE`), mixed PDF/`m_top` (`XS016`), `zh`+`ggzh` overlap (`XS014`), asymmetric HH `lnN` non-symmetrization & `down >= 1` refusal, edition/digest pinning, sub-MeV axes, future schema peeking, and tamper detection / `must_reskim`. |
| [`public_ledger_reweight.rs`](crates/hep-xsec/tests/public_ledger_reweight.rs) | End-to-end `xsec-ledger/0` normalization ledger closure (`sum_s w_lumi * sumW == total_expected_yield`), negative-weight `XS020`/`XS021` trap detection, Cauchy–Schwarz `n_eff <= n_events_raw` & `SignedInterference` policy enforcement, cross-sample correlated yield propagation, tamper/lock-mismatch checks, and safe lock-to-lock & ledger-to-ledger `reweight` planning with `must_reskim` guards and verified `explain` trees. |
| [`public_ecosystem_exports.rs`](crates/hep-xsec/tests/public_ecosystem_exports.rs) | Pure-Rust `correctionlib` v2 (`CorrectionSet`) JSON round-trips for locks, ledgers, and reweight plans (rejecting non-positive downward shifts and `must_reskim` plans), `hep-combine` / CMS Combine / `pyhf` asymmetric `lnN` & datacard export, `hep-fig` `curve1d` theory-band specs, PDG Rule-354 LaTeX rounding + `--provenance-appendix` citation consistency, and off-node `audit` resolution. |
| [`public_repo_hygiene.rs`](crates/hep-xsec/tests/public_repo_hygiene.rs) | Full official `LICENSES/` texts + `NOTICE` attributions (PDG 2026, LHCHWG, LHCTopWG, `ATL-PHYS-PUB-2025-035`, `Buonocore:2023ljm`, `vanBeekveld:2025ghw`), `< 1.5 MB` uncompressed data cap, zero internal paths or private emails in public assets, `#![forbid(unsafe_code)]` with zero `unsafe` blocks across all crates, and zero `std::fs`/`SystemTime`/`std::net` in core `hep-xsec` library modules. |

---

## Bundled Reference Packs

All bundled packs live in [`crates/hep-xsec-data/packs/`](crates/hep-xsec-data/packs/) and are paired 1-to-1 with value-as-printed and derived provenance ledgers in [`crates/hep-xsec-data/provenance/`](crates/hep-xsec-data/provenance/). Total uncompressed footprint is **193.9 KB** (well under the 1.5 MB budget).

| Pack | Edition | License | Processes | BRs | CSV Tables | Primary Sources |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| `pdg-br` | `2026` | `CC-BY-4.0` | 0 | 24 | 0 | PDG 2024 (`PRD 110, 030001`) & PDG 2026 (`IJMPA 41, 2630011`) — W, Z, top, tau BRs (explicit `derived` sums) |
| `lhc-top` | `2026.12` | `LicenseRef-LHCTopWG-Mixed` | 12 (6 slugs) | 0 | 0 | `ATL-PHYS-PUB-2025-035` (`CC-BY-4.0`, single-top `t/s/tW`) + LHCTopWG CERN TWiki (`LicenseRef-LHCTopWG-TWiki`, `ttbar`, `ttz`, `ttz_mt_scan`; `PDF4LHC21`, `m_top = 172.5 GeV`) |
| `lhc-top-rare` | `2025.05` | `CC-BY-4.0` | 3 (2 slugs) | 0 | 0 | `Buonocore:2023ljm` (`PRL 131, 231901`, `ttw`) & `vanBeekveld:2025ghw` (`JHEP 10 (2025) 209`, `tttt`) |
| `lhc-higgs-wg` | `yr4` | `LicenseRef-LHCHWG-Mixed` | 12 | 13 | 24 | CERN Yellow Report 4 (`arXiv:1610.07922`, `CC-BY-4.0`, 13 TeV `m_H ∈ [120, 130] GeV` + explicit 4-fermion BRs) + YR4 TWiki (`twh`) |
| `lhc-higgs-wg` | `interim-2024` | `LicenseRef-LHCHWG-Mixed` | 12 | 0 | 1 | LHCHWG-2024-001 (`arXiv:2402.09955`, `CC-BY-4.0`, 13.6 TeV Tables 1–9) + Run-3 TWiki (`ggzh`) |

> **Upcoming Pack Roadmap (`lhc-higgs-wg@r5-2026`, queued for `v0.3.0`):** LHCHWG Report 5 (`arXiv:2611.26281` / `LHCHWG-2026-005`, `CC-BY-4.0`, official tables at https://gitlab.cern.ch/LHCHIGGSXS/LHCHXSWG1/crosssections) is verified and tracked via `XS017` supersession hints, and is intentionally queued for `v0.3.0` pending edition-resolution policy sign-off so `v0.2.0` preserves 100% `v0.1.0`-compatible unpinned `lookup("lhc-higgs-wg:ggf", 13.6)` calls without triggering `AmbiguousMatch` against `yr4` and `interim-2024`.
>
> **Note on `pdf4lhc15` correlation tag in `yr4` / `interim-2024`:** In the bundled `lhc-higgs-wg@yr4` and `lhc-higgs-wg@interim-2024` packs, `pdf4lhc15` is currently shared across `gg`-initiated (`ggf`, `tth`, `ggzh`) and `qqbar`-initiated (`vbf`, `wh`, `zh`) Higgs production modes (`xsec_pdf4lhc15` in Combine / `correctionlib`). Splitting this into distinct `pdf_Higgs_gg`, `pdf_Higgs_qqbar`, and `pdf_Higgs_ttH` correlation tags is planned alongside `lhc-higgs-wg@r5-2026` in `v0.3.0`.

---

## Offline Importers & Zero-Migration Checks

`hep-xsec` never phones home or requires grid proxies at runtime. Convert local experiment exports into versioned `xsec-pack/0` packs (defaulting to `license = "LicenseRef-Unspecified"` and requiring explicit `--sqrt-s` whenever the source file omits collision energy) or validate existing tables directly offline:

| Command | Input Format | Built-In Safety Guards |
| :--- | :--- | :--- |
| `hep-xsec check <table.csv\|json>` | Existing flat CSV/TSV/JSON table | Zero-migration lint for `0.0`/negative/NaN (`XS001`), duplicate keys, extra-cell column shifts, unit outliers (`XS011`), and automatic HT/`pT`/mass monotonicity spikes (`XS013`). |
| `hep-xsec audit <table> --against <lock>` | Existing flat table + `xsec.lock.json` | Resolves exact and off-node locked samples against mounted packs; reports `MATCH`, `DRIFT` (with `table / lock` ratio), `MISSING_IN_LOCK`, `MISSING_IN_TABLE`, and `INVALID_TABLE_VALUE`. |
| `hep-xsec import pmg <file> --sqrt-s <TeV> -o pack.toml` | ATLAS `PMGxsecDB_mc{15,16,21,23}.txt` | Composite `(DSID, e-tag)` keys (never collapses duplicate DSIDs), 7-digit DSIDs, signed interference rows, effective `sigma * kFactor * genFiltEff` in `pb` with `includes = ["filter_eff", "k_factor"]`, and input SHA-256 `origin` provenance. |
| `hep-xsec import genxsec <log> --sqrt-s <TeV> -o pack.toml` | CMS `GenXSecAnalyzer` stdout log | Strictly uses **weighted** filter efficiency (never unweighted event-level ratio); handles HepMC filters and multi-block logs; tags `Before matching` with `lhe_level = true` so `XS009` blocks raw MLM/FxFx/CKKW LHE. |
| `hep-xsec import xsdb <dump.json> --sqrt-s <TeV> -o pack.toml` | Offline CMS XSDB JSON dump | Quarantines `"0.0"`/negative/NaN/sentinel rows, normalizes mixed `"2%"` vs absolute `pb` uncertainties, suffix-guarded campaign matching (`Summer22` != `Summer22EE`), fails loudly on unresolved ties. |
| `hep-xsec import susy-wg <grid.json> -o pack.toml` | `fuenfundachtzig/xsec` & `HEPi` JSON | Handles `'110p0'` mass keys, all 3 uncertainty schemas (symmetric, asymmetric negative-down, split scale+PDF), missing `parameters` depth inference, partial-NaN grids, and `interp = "none"` for triangular 2D grids. |

---

## Architecture & Design Guarantees

`hep-xsec` enforces a clean schema-backed pipeline backed by six Draft 2020-12 JSON Schemas in [`schemas/`](schemas/) (`xsec-pack-0`, `xsec-analysis-0`, `xsec-lock-0`, `xsec-export-0`, `xsec-ledger-0`, and `xsec-reweight-0`):

1. **Pack (`xsec-pack/0`):** Versioned, immutable, process-keyed physics cross sections and branching ratios (TOML/JSON + optional CSV tables) with structured `[origin]` provenance (`EntryOrigin`), per-source licensing, and content SHA-256 pinning. Strict `deny_unknown_fields` with explicit `x-*` extension preservation and version-first schema peeking.
2. **Analysis (`xsec-analysis/0`):** Explicit `Process` / `SampleSpec` / `RouteRule` declarations, pack edition pinning (`packs = ["pack@edition"]` or `pack@edition:slug`), opt-in `[[family]]` checks, compare-and-swap `[[override]]` rules, and inline `allow_lints` suppressions with mandatory reasons.
3. **Lock (`xsec-lock/0`), Normalization Ledger (`xsec-ledger/0`), Provenance (`ExplainReport`) & Export (`xsec-export/0`):** Canonical `BTreeMap`-serialized, SHA-256-verified lockfiles and normalization ledgers, safe lock/ledger reweight plans (`xsec-reweight/0`), self-verifying `Derivation` / `ExplainReport` trees (text, `pdflatex` LaTeX, JSON), clean JSON, comment-free CSV (`RDataFrame::FromCSV` / `pandas` ready), `correctionlib` v2 JSON, `hep-combine` / CMS Combine / `pyhf` bundles, `hep-fig` `curve1d` specs, and publication-ready LaTeX + BibTeX.

Key engineering invariants:

- `#![forbid(unsafe_code)]`, zero C/C++ build dependencies, zero runtime network calls, `wasm32-unknown-unknown` library target verified in CI.
- Typed units (`Mb`, `Nb`, `Pb`, `Fb`), luminosities (`InvMb`, `InvNb`, `InvPb`, `InvFb`), and event weights (`LumiWeight`) — no bare unitless floats cross public API boundaries.
- Explicit `includes` (`IncludeTag`) + `matching` (`none | mlm | fxfx | ckkw | unknown`) instead of ambiguous stage enums.
- Structured per-record uncertainty rules (`quadrature | linear | envelope | given`) with component correlation tags and exact asymmetric `lnN` / `pyhf` export (rejecting unphysical `down >= 1.0`).
- Independent-witness & normalization linting (`XS001`..`XS024`) catching missing branching ratios, unit mistakes, `1000×` typos, NLO negative-weight `sum_gen_weights == n_events_raw` traps, and era/energy mismatches without fragile sample-name heuristics.

## License

- Source code: dual-licensed under `MIT OR Apache-2.0` (see [`LICENSES/`](LICENSES/)).
- Bundled physics reference packs in `crates/hep-xsec-data`: per-pack and per-source licensed (`CC-BY-4.0` for peer-reviewed papers and CERN reports; `LicenseRef-*-TWiki` / `LicenseRef-*-Mixed` where CERN TWiki summary tables without an explicit CC license are included — see [`NOTICE`](NOTICE) and per-pack `license` fields).
