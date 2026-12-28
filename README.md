# hep-xsec

Offline-first, typed particle physics cross-section lookup, validation, interpolation, deterministic lockfile, and normalization ledger engine in pure Rust — with zero-dependency `abi3-py39` and free-threaded Python (`gil_used = false`, `cp314t` + opt-in `abi3t` Cargo feature) bindings, unified CLI, and `wasm32-unknown-unknown` library compatibility.

Every bundled physics number carries explicit per-source provenance and licensing (`CC-BY-4.0` peer-reviewed papers and CERN reports alongside explicitly tagged working-group TWiki snapshots), a machine-verifiable derivation tree (`hep-xsec explain`), and 1-to-1 golden central-value and uncertainty verification.

---

## What's New in v0.3.0

- **LHC Higgs Working Group Report 5 (`lhc-higgs-wg@r5-2026`, `CC-BY-4.0`):** Bundled all 10 primary inclusive Standard Model Higgs production modes (`ggf`, `vbf`, `wph`, `wmh`, `zh`, `tth`, `th_tchan`, `th_schan`, `twh`, `bbh`) at `13.0`, `13.6`, and `14.0` TeV across all 14 official mass nodes (`120.00`–`130.00` GeV including `125.00`, `125.09`, and `125.38` GeV), transcribed verbatim from the `CC-BY-4.0` `arXiv:2611.26281v1` (`LHCHWG-2026-005`) LaTeX tables with split Higgs PDF correlation tags (`pdf_Higgs_gg`, `pdf_Higgs_qqbar`, `pdf_Higgs_ttH`) and full 420-node printed central-value and uncertainty-component verification.
- **Scoped Edition Supersession & `XS025` (`EDITION_AUTO_RESOLVED`):** Immutable packs attach `SupersessionScope` (`All`, `ProcessesOnly`, `BranchingRatiosOnly`, `Scoped`) strictly outside `content_sha256`. Unpinned Higgs production lookups (`lhc-higgs-wg:ggf`) now resolve automatically to `r5-2026` (emitting `XS025` in `build_lock` and a deduplicated one-time `XsecLintWarning` in Python), explicit `pack@edition:slug` pins continue to resolve cleanly (emitting `XS017` when targeting superseded cross sections), and `lhc-higgs-wg:br_h_to_*` branching ratios resolve cleanly to `yr4` with zero `XS017` warnings.
- **Ledger MC-Statistical Uncertainties (`sum_gen_weights_sq`) & `input_digest` Smart Reweighting:** Optional `sum_gen_weights_sq` (`sum w_i^2`) enforces Cauchy–Schwarz (`0 < n_eff <= n_events_raw`), automatically derives `n_eff`, exact per-sample `mc_stat_yield`, `mc_stat_rel`, ledger-wide quadrature `total_mc_stat_yield`, `correctionlib` `mc_stat_rel` export, and self-verifying `explain --mc-stat`. Deterministic `compute_input_digest` (`input_digest`) hard-blocks `InputDigestChanged` reskims while automatically approving `sum_gen_weights` bookkeeping bugfixes on identical input file sets.
- **Production Multi-Era Combine Datacards & Official Nuisance Presets:** `hep-xsec export --format combine / combine-datacard` now supports `--era-bins` (multi-bin datacards with consistent process IDs and cross-era correlated `lnN` rows), `--process-map <SAMPLE=PROC>`, `--nuisance-only` (splice-ready aligned `lnN` + `group` fragment for appending to an existing datacard), `--nuisance-preset <default|cms-run3|lhchwg>` (official `QCDscale_*`, process-conditional `pdf_gg`/`pdf_qg`/`pdf_qqbar`, `pdf_Higgs_*`, `BR_h*`, `alpha_s`, and `mtop` naming), and `--rename-nuisance <OLD=NEW>`.
- **Dataset-Identity Pairing (`--match-by dataset`) & Dual-Registry `explain` / `diff`:** Pair samples across snapshots by `(dataset, campaign)` (falling back to unique `dataset`) across local sample alias renames (`old_name`) in `diff` and `reweight`, and pass `--old-pack` / `--new-pack` to `explain` and `diff` for full provenance auditing across pack upgrades.
- **Real-Consumer CI & Direct Release Pipeline:** Automated CI validation against upstream `correctionlib` v2 (`CorrectionSet.model_validate_json` + `.evaluate(...)`) and `mypy.stubtest` / `mypy --strict`, plus env-gated live sibling `hep-combine` and `hep-fig` integration tests.

### Core Capabilities

- **Typed Normalization Ledger (`xsec-ledger/0`) & Safe Reweighting (`xsec-reweight/0`):** Compile verified `xsec-lock/0` snapshots, global or per-era luminosities, and per-sample MC bookkeeping (`sum_gen_weights`, `n_events_raw`, `sum_gen_weights_sq`, `input_digest`) into SHA-256-pinned event weights, yields, MC-stat uncertainties, and cross-sample correlated systematic shifts — with built-in negative-weight traps (`XS020`–`XS024`) and hard-blocked `must_reskim` reweight planning.
- **Zero-Dependency Ecosystem Exporters:** Pure-Rust `correctionlib` schema v2 (`CorrectionSet`) JSON, `hep-combine` / CMS Combine / `pyhf` bundles and multi-era datacards, `hep-fig` `curve1d` theory-band JSON specs, and publication-grade Analysis Note LaTeX (`--rounding pdg`, `--siunitx`, `--provenance-appendix`, `--bib`).

---

## 30-Second Physicist Quickstart

### CLI (Zero Migration -> Locked, Normalized & Publication-Ready)

```bash
# 1. Inspect build provenance, mounted packs, supersession scopes, and per-pack SHA-256 digests
hep-xsec about
hep-xsec packs list
hep-xsec packs show lhc-higgs-wg@r5-2026

# 2. Look up NNLO+NNLL ttbar and LHCHWG Report 5 Higgs ggF (m_H is strictly required)
hep-xsec lookup lhc-top:ttbar --sqrt-s 13.6
hep-xsec lookup lhc-higgs-wg:ggf --sqrt-s 13.6 --param m_h=125.09
hep-xsec lookup lhc-higgs-wg@interim-2024:ggf --sqrt-s 13.6 --param m_h=125.09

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
hep-xsec explain ledger.lock.json --lock xsec.lock.json --sample TTto2L2Nu_22EE --mc-stat

# 6. Diff and plan safe reweighting across pack upgrades or sample alias renames (--match-by dataset)
hep-xsec diff old.lock.json new.lock.json --match-by dataset
hep-xsec reweight old.ledger.json new.ledger.json --match-by dataset --format correctionlib -o reweight_clib.json
hep-xsec explain reweight.json --old-lock old.lock.json --new-lock new.lock.json --sample ggF_H4l_22EE

# 7. Export to CSV, correctionlib v2, multi-era CMS Combine / pyhf, hep-fig, and LaTeX + BibTeX
hep-xsec export xsec.lock.json --format csv -o xsec.csv
hep-xsec export ledger.lock.json --format correctionlib -o lumi_weights_clib.json
hep-xsec export ledger.lock.json --format combine-datacard \
    --bin-name sr --era-bins --nuisance-preset cms-run3 \
    --process-map ggF_H4l_22EE=ggH --process-map TTto2L2Nu_22EE=ttbar \
    --signal ggH -o datacard.txt
#   Or emit a splice-ready aligned lnN + group fragment to append into an existing Combine datacard:
hep-xsec export ledger.lock.json --format combine-datacard \
    --era-bins --nuisance-preset lhchwg --nuisance-only -o nuisances_fragment.txt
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

# Unpinned Higgs lookup resolves automatically to LHCHWG Report 5 (r5-2026) with a one-time warning
ggf = hep_xsec.lookup("lhc-higgs-wg:ggf", sqrt_s=13.6, m_h=125.09)
print(f"ggF R5 (125.09 GeV): {ggf.pb:.2f} pb (edition={ggf.edition})")

# Deterministic, order-invariant input file list digest for smart ledger reweighting
digest = hep_xsec.compute_input_digest(["file_b.root", "file_a.root"])

# Lock an analysis manifest, compile a normalization ledger, and export multi-era Combine datacards
cat, report = hep_xsec.lock("xsec.toml", strict=True)
norm_ledger, ledger_lint = hep_xsec.ledger("ledger.toml", cat, strict=True)
print("Total MC-stat yield unc:", norm_ledger.total_mc_stat_yield)

clib_json = hep_xsec.export_correctionlib(norm_ledger)
datacard = hep_xsec.export_combine(
    norm_ledger,
    datacard=True,
    bin_name="sr",
    era_bins=True,
    nuisance_preset="cms-run3",
    process_map={"ggF_H4l_22EE": "ggH", "TTto2L2Nu_22EE": "ttbar"},
    signal_processes=["ggH"],
)
plan = hep_xsec.reweight(old_ledger, norm_ledger, match_by="dataset")
tex = cat.table(group_by="era", siunitx=True, rounding="pdg", provenance_appendix=True)
bib = cat.to_bibtex()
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
process = "lhc-higgs-wg@r5-2026:ggf"
br = ["lhc-higgs-wg:br_h_to_4l"]
generator = { xsec_pb = 0.00646, source = "GenXSecAnalyzer", matching = "none" }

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
sum_gen_weights_sq = 2650000.0
n_events_raw = 3000000
f_neg = 0.08
input_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[[sample]]
name = "TTto2L2Nu_22EE"
era = "Summer22EE"
sum_gen_weights = 15400000.0
sum_gen_weights_sq = 19800000.0
n_events_raw = 22000000
f_neg = 0.15
input_digest = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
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

# 4. Optional relative MC-statistical uncertainty (present when all samples supply sum_gen_weights_sq)
if "mc_stat_rel" in cset:
    mc_stat_rel = cset["mc_stat_rel"].evaluate(sample)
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
println!("ttbar = {} pb, ggF ({}) = {} pb", tt.eval.xsec.pb(), ggf.pack.edition, ggf.eval.xsec.pb());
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

# Run all workspace unit tests, Phase-0 invariants, 8 public audit suites, and doctests
# (For air-gapped offline verification on a fresh clone, run `cargo fetch --locked` once first,
#  then pass `--offline` to any `cargo test` / `cargo run` command below.)
cargo test --workspace --all-targets --locked
cargo test --doc --workspace --locked

# Run all 8 flagship public verification & credibility suites directly
cargo test -p hep-xsec --test 'public_*' --locked

# Verify per-source licenses, BibTeX LaTeX hygiene, derived BRs, 1-to-1 golden values+uncertainties, and < 1.5 MB cap
cargo run -p xtask --locked -- verify-packs
cargo run -p xtask --locked -- generate-schemas --check

# Verify canonical lock and ledger SHA-256 invariance even under serde_json/preserve_order
cargo test -p hep-xsec --features test-preserve-order --locked
```

| Public Verification Suite | What It Independently Proves |
| :--- | :--- |
| [`public_provenance_audit.rs`](crates/hep-xsec/tests/public_provenance_audit.rs) | Honest per-pack/per-source SPDX licenses (`CC-BY-4.0`/`CC0-1.0` vs. explicit `LicenseRef-*-Mixed` / `LicenseRef-*-TWiki`), parseable LaTeX-clean BibTeX with zero bare `_`/`^`, explicit `pdf`/`m_top` inputs, pinned legacy `content_sha256` digests, 100% node coverage across all 420 R5 tabulated nodes plus bit-exact (`to_bits()`) 1-to-1 match against `provenance/golden_*.toml` printed central values & uncertainty components (with derived PDG sums tagged `derived = true` and quadrature totals separated under `derived_total_unc_*`), `\caption` SHA-256 stamping, override & suppressed-lint footnotes, and 1-to-1 zero-dangling `\cite{...}` <-> `.bib` resolution. |
| [`public_explain_provenance.rs`](crates/hep-xsec/tests/public_explain_provenance.rs) | 100% source & `[origin]` locator completeness across all 69 bundled processes and 37 BRs, algebraic re-evaluation (`Derivation::recompute_value`) across scalar/exact/off-node/`BR^2`/`[[override]]`/generator-anchored/`Derivation::Sum`/`explain_mc_stat` samples, explicit PCHIP cubic Hermite slope and formula rendering, registry-free lockfile explanation (including off-node `deferred_brackets`), honest missing-locator reporting without fabrication, `pdflatex`-safe `ExplainReport::render_latex()` & appendix blocks, and canonical `explain` text snapshots. |
| [`public_physics_verification.rs`](crates/hep-xsec/tests/public_physics_verification.rs) | PDG W/Z/tau/`ttbar` BR closure & `+4.7%` LO `1/9` vs. `0.1086` trap, LHCHWG `W+H + W-H = WH` correlated linear scale sums, `~+10%` Pauli interference in `H -> 4e` vs `H -> 2e2mu`, YR4 smoothness/monotonicity & strict `m_h` enforcement across YR4/R5, colored + EWKino PCHIP leave-one-out accuracy (`< 1%`), N-D `OutOfSupport` guards, and full importer round-trips (`pmg` effective cross sections, `genxsec`, `xsdb`, `susy-wg`). |
| [`public_bug_regressions.rs`](crates/hep-xsec/tests/public_bug_regressions.rs) | Hall-of-Fame LHC bug regression gallery: `1000×` HT-binned typos, `1,647×` missing Higgs BRs, `2×–10×` unmatched MLM/FxFx/CKKW LHE `XSECUP`, double-counted factors (`XS003`), stale/unused overrides (`XS006`/`XS007`), campaign prefix collisions (`Summer22` != `Summer22EE`), mixed PDF/`m_top` (`XS016`), `zh`+`ggzh` overlap (`XS014`), asymmetric HH `lnN` non-symmetrization & `down >= 1` refusal, edition/digest pinning, sub-MeV axes, future schema peeking, and tamper detection / `must_reskim`. |
| [`public_ledger_reweight.rs`](crates/hep-xsec/tests/public_ledger_reweight.rs) | End-to-end `xsec-ledger/0` normalization ledger closure (`sum_s w_lumi * sumW == total_expected_yield`), `sum_gen_weights_sq` / `mc_stat_yield` / `mc_stat_rel` / `total_mc_stat_yield`, negative-weight `XS020`/`XS021` trap detection, Cauchy–Schwarz `n_eff <= n_events_raw` & `SignedInterference` policy enforcement, cross-sample correlated yield propagation, tamper/lock-mismatch checks, `input_digest` smart reweighting (`InputDigestChanged` hard block vs. safe `sum_gen_weights` update), `MatchMode::Dataset` alias-rename pairing, and dual-registry `explain` trees. |
| [`public_ecosystem_exports.rs`](crates/hep-xsec/tests/public_ecosystem_exports.rs) | Pure-Rust `correctionlib` v2 (`CorrectionSet`) JSON round-trips for locks, ledgers (with optional `mc_stat_rel`), and reweight plans, multi-era `hep-combine` / CMS Combine / `pyhf` asymmetric `lnN` & datacard export (`--era-bins`, `--process-map`, `--nuisance-only`, `CmsRun3`/`Lhchwg` presets, `--rename-nuisance`, plus env-gated live `hep-combine` & `hep-fig` consumer validation), `hep-fig` `curve1d` theory-band specs, PDG Rule-354 LaTeX rounding + `--provenance-appendix` citation consistency, and off-node `audit` resolution. |
| [`public_adversarial_inputs.rs`](crates/hep-xsec/tests/public_adversarial_inputs.rs) | Hostile and malformed inputs: randomly damaged locks, ledgers, plans, manifests, CSV, JSON, SUSY-WG, XSDB, PMG, and GenXSecAnalyzer files never panic, any single changed value of a sealed document is detected, duplicate / `NaN` / infinite grid nodes and scattered N-D points are refused, PCHIP agrees with SciPy to `1e-12`, correlated shifts of opposite sign cancel, unit conversions report overflow and underflow, and the CLI refuses impossible arguments. |
| [`public_repo_hygiene.rs`](crates/hep-xsec/tests/public_repo_hygiene.rs) | Full official `LICENSES/` texts + `NOTICE` attributions (PDG 2026, LHCHWG Report 5 / YR4 / interim-2024, LHCTopWG, `ATL-PHYS-PUB-2025-035`, `Buonocore:2023ljm`, `vanBeekveld:2025ghw`), `< 1.5 MB` uncompressed data cap, zero internal paths or private emails in public assets and all 6 JSON schemas, `#![forbid(unsafe_code)]` with zero `unsafe` blocks across all crates, and zero `std::fs`/`SystemTime`/`std::net` in core `hep-xsec` library modules. |

---

## Bundled Reference Packs

All bundled packs live in [`crates/hep-xsec-data/packs/`](crates/hep-xsec-data/packs/) and are paired 1-to-1 with value-as-printed and derived provenance ledgers in [`crates/hep-xsec-data/provenance/`](crates/hep-xsec-data/provenance/). Total uncompressed footprint across all 6 bundled packs (**69 processes**, **37 branching ratios**, **55 CSV tables**, and all **517 golden process + 6 parameterized + 76 BR provenance rows**) is **507.7 KB** (well under the 1.5 MB budget).

| Pack | Edition | License | Processes | BRs | CSV Tables | Primary Sources |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| `pdg-br` | `2026` | `CC-BY-4.0` | 0 | 24 | 0 | PDG 2024 (`PRD 110, 030001`) & PDG 2026 (`IJMPA 41, 2630011`) — W, Z, top, tau BRs (explicit `derived` sums) |
| `lhc-top` | `2026.12` | `LicenseRef-LHCTopWG-Mixed` | 12 (6 slugs) | 0 | 0 | `ATL-PHYS-PUB-2025-035` (`CC-BY-4.0`, single-top `t/s/tW`) + LHCTopWG CERN TWiki (`LicenseRef-LHCTopWG-TWiki`, `ttbar`, `ttz`, `ttz_mt_scan`; `PDF4LHC21`, `m_top = 172.5 GeV`) |
| `lhc-top-rare` | `2025.05` | `CC-BY-4.0` | 3 (2 slugs) | 0 | 0 | `Buonocore:2023ljm` (`PRL 131, 231901`, `ttw`) & `vanBeekveld:2025ghw` (`JHEP 10 (2025) 209`, `tttt`) |
| `lhc-higgs-wg` | `r5-2026` | `CC-BY-4.0` | 30 (10 slugs) | 0 | 30 | LHCHWG Report 5 (`LHCHWG-2026-005` / `arXiv:2611.26281`, `CC-BY-4.0`, 13.0 / 13.6 / 14.0 TeV, 14 `m_H` nodes in `[120, 130]` GeV; split `pdf_Higgs_gg` / `pdf_Higgs_qqbar` / `pdf_Higgs_ttH`) |
| `lhc-higgs-wg` | `yr4` | `LicenseRef-LHCHWG-Mixed` | 12 | 13 | 24 | CERN Yellow Report 4 (`arXiv:1610.07922`, `CC-BY-4.0`, 13 TeV `m_H ∈ [120, 130] GeV` + explicit 4-fermion BRs) + YR4 TWiki (`twh`); processes superseded (`ProcessesOnly`) by `r5-2026`, BRs active |
| `lhc-higgs-wg` | `interim-2024` | `LicenseRef-LHCHWG-Mixed` | 12 | 0 | 1 | LHCHWG-2024-001 (`arXiv:2402.09955`, `CC-BY-4.0`, 13.6 TeV Tables 1–9) + Run-3 TWiki (`ggzh`); superseded (`ProcessesOnly`) by `r5-2026` |

> **Scoped Supersession (`ProcessesOnly`) & Combine Nuisance Presets:** Legacy `lhc-higgs-wg@yr4` and `lhc-higgs-wg@interim-2024` packs remain bit-for-bit immutable (`content_sha256` unchanged). Unpinned Higgs production lookups (`lhc-higgs-wg:ggf`, `vbf`, `wph`, `wmh`, `zh`, `tth`, `th_tchan`, `th_schan`, `twh`, `bbh`) resolve automatically to `lhc-higgs-wg@r5-2026` (emitting `XS025 EDITION_AUTO_RESOLVED` in lock builds and a one-time `XsecLintWarning` in Python), while Higgs branching ratios (`lhc-higgs-wg:br_h_to_*`) resolve cleanly to `lhc-higgs-wg@yr4` with zero `XS017` warnings.
>
> Under `--nuisance-preset cms-run3` / `lhchwg`:
> - `pdf4lhc21` is mapped process-conditionally by parton initial state: `ttbar`, `ttz`, `ttz_mt_scan` → `pdf_gg`; `single_top_tchan`, `single_top_tw` → `pdf_qg`; `single_top_schan` → `pdf_qqbar`. Top-quark mass uncertainty (`m_top`) maps to `mtop`.
> - Legacy `pdf4lhc15` Higgs tags (`yr4`/`interim-2024`) are split automatically by production mode into `pdf_Higgs_gg`, `pdf_Higgs_qqbar`, and `pdf_Higgs_ttH`.
> - Single-top-associated Higgs modes (`th_tchan`, `th_schan`, `twh`) carry the `pdf_Higgs_ttH` correlation tag from `lhc-higgs-wg@r5-2026` (grouped with `tth` as a heavy-quark Higgs production PDF nuisance). Analyses whose combination convention assigns `tH`/`tWH` to a separate `pdf_Higgs_qg` nuisance can override it explicitly with `--rename-nuisance`.

---

## Offline Importers & Zero-Migration Checks

`hep-xsec` never phones home or requires grid proxies at runtime. Convert local experiment exports into versioned `xsec-pack/0` packs (defaulting to `license = "LicenseRef-Unspecified"` and requiring explicit `--sqrt-s` whenever the source file omits collision energy) or validate existing tables directly offline:

| Command | Input Format | Built-In Safety Guards |
| :--- | :--- | :--- |
| `hep-xsec check <table.csv\|json>` | Existing flat CSV/TSV/JSON table | Zero-migration lint for `0.0`/negative/NaN (`XS001`), duplicate keys, extra-cell column shifts, unit outliers (`XS011`), and automatic HT/`pT`/mass monotonicity spikes (`XS013`). |
| `hep-xsec audit <table> --against <lock>` | Existing flat table + `xsec.lock.json` | Resolves exact and off-node locked samples against mounted packs; reports `MATCH`, `DRIFT` (with `table / lock` ratio), `UNC_DRIFT`, `MISSING_IN_LOCK`, `MISSING_IN_TABLE`, and `INVALID_TABLE_VALUE`. |
| `hep-xsec import pmg <file> --sqrt-s <TeV> -o pack.toml` | ATLAS `PMGxsecDB_mc{15,16,21,23}.txt` | Composite `(DSID, e-tag)` keys (never collapses duplicate DSIDs), 7-digit DSIDs, signed interference rows, effective `sigma * kFactor * genFiltEff` in `pb` with `includes = ["filter_eff", "k_factor"]`, and input SHA-256 `origin` provenance. |
| `hep-xsec import genxsec <log> --sqrt-s <TeV> -o pack.toml` | CMS `GenXSecAnalyzer` stdout log | Strictly uses **weighted** filter efficiency (never unweighted event-level ratio); handles HepMC filters and multi-block logs; tags `Before matching` with `lhe_level = true` so `XS009` blocks raw MLM/FxFx/CKKW LHE. |
| `hep-xsec import xsdb <dump.json> --sqrt-s <TeV> -o pack.toml` | Offline CMS XSDB JSON dump | Quarantines `"0.0"`/negative/NaN/sentinel rows, normalizes mixed `"2%"` vs absolute `pb` uncertainties, suffix-guarded campaign matching (`Summer22` != `Summer22EE`), fails loudly on unresolved ties. |
| `hep-xsec import susy-wg <grid.json> -o pack.toml` | `fuenfundachtzig/xsec` & `HEPi` JSON | Handles `'110p0'` mass keys, all 3 uncertainty schemas (symmetric, asymmetric negative-down, split scale+PDF), missing `parameters` depth inference, partial-NaN grids, and `interp = "none"` for triangular 2D grids. |

---

## Architecture & Design Guarantees

`hep-xsec` enforces a clean schema-backed pipeline backed by six Draft 2020-12 JSON Schemas in [`schemas/`](schemas/) (`xsec-pack-0`, `xsec-analysis-0`, `xsec-lock-0`, `xsec-export-0`, `xsec-ledger-0`, and `xsec-reweight-0`):

1. **Pack (`xsec-pack/0`):** Versioned, immutable, process-keyed physics cross sections and branching ratios (TOML/JSON + optional CSV tables) with structured `[origin]` provenance (`EntryOrigin`), per-source licensing, scoped supersession metadata outside `content_sha256`, and content SHA-256 pinning. Strict `deny_unknown_fields` with explicit `x-*` extension preservation and version-first schema peeking.
2. **Analysis (`xsec-analysis/0`):** Explicit `Process` / `SampleSpec` / `RouteRule` declarations, pack edition pinning (`packs = ["pack@edition"]` or `pack@edition:slug`), opt-in `[[family]]` checks, compare-and-swap `[[override]]` rules, and inline `allow_lints` suppressions with mandatory reasons.
3. **Lock (`xsec-lock/0`), Normalization Ledger (`xsec-ledger/0`), Provenance (`ExplainReport`) & Export (`xsec-export/0`):** Canonical `BTreeMap`-serialized, SHA-256-verified lockfiles and normalization ledgers, safe lock/ledger reweight plans (`xsec-reweight/0`), self-verifying `Derivation` / `ExplainReport` trees (text, `pdflatex` LaTeX, JSON), clean JSON, comment-free CSV (`RDataFrame::FromCSV` / `pandas` ready), `correctionlib` v2 JSON, multi-era `hep-combine` / CMS Combine / `pyhf` bundles and datacards, `hep-fig` `curve1d` specs, and publication-ready LaTeX + BibTeX.

Key engineering invariants:

- `#![forbid(unsafe_code)]`, zero C/C++ build dependencies, zero runtime network calls, `wasm32-unknown-unknown` library target verified in CI.
- Typed units (`Mb`, `Nb`, `Pb`, `Fb`), luminosities (`InvMb`, `InvNb`, `InvPb`, `InvFb`), and event weights (`LumiWeight`) — no bare unitless floats cross public API boundaries.
- Explicit `includes` (`IncludeTag`) + `matching` (`none | mlm | fxfx | ckkw | unknown`) instead of ambiguous stage enums.
- Structured per-record uncertainty rules (`quadrature | linear | envelope | given`) with component correlation tags and exact asymmetric `lnN` / `pyhf` export (rejecting unphysical `down >= 1.0`).
- Independent-witness, edition-resolution, and normalization linting (`XS001`..`XS025`) catching missing branching ratios, unit mistakes, `1000×` typos, unpinned edition auto-resolution, NLO negative-weight `sum_gen_weights == n_events_raw` traps, and era/energy mismatches without fragile sample-name heuristics.

---

## Attribution, Data Sources & Acknowledgments

`hep-xsec` is developed at [https://github.com/derekgrove/hep-xsec](https://github.com/derekgrove/hep-xsec) as an **independent pure-Rust implementation** written from public specifications, file formats, and documentation, with **zero copied source code** from any external HEP framework. We gratefully credit the physics working groups, theory authors, software ecosystems, and open-source foundations that this toolkit builds upon and interoperates with:

### Primary Physics Data Sources & Working Groups

- **Particle Data Group (PDG):** Standard Model W, Z, top, and τ branching ratios in `pdg-br@2026` (`CC-BY-4.0`) from the *Review of Particle Physics* — S. Navas et al., *Phys. Rev. D* **110**, 030001 (2024) and F. Takahashi et al., *Int. J. Mod. Phys. A* **41**, 2630011 (2026) ([pdg.lbl.gov](https://pdg.lbl.gov/)).
- **LHC Higgs Working Group (LHCHWG):**
  - **Report 5 (`lhc-higgs-wg@r5-2026`, `CC-BY-4.0`):** R. Hayes, A. Karlberg, B. Mistlberger, D. Moran et al., *Predictions for Inclusive Production Cross Sections of the Higgs Boson at the LHC and HL-LHC*, `LHCHWG-2026-005` / `arXiv:2611.26281v1` (19 Nov 2026; transcribed verbatim from the `CC-BY-4.0` arXiv LaTeX tables).
  - **CERN Yellow Report 4 (`lhc-higgs-wg@yr4`):** D. de Florian et al., *Handbook of LHC Higgs Cross Sections: 4*, `CERN-2017-002-M` / `arXiv:1610.07922` (`CC-BY-4.0`), plus the LHCHWG YR4 CERN TWiki (`twh`).
  - **Run-3 Ad Interim Recommendations (`lhc-higgs-wg@interim-2024`):** A. Karlberg et al., `LHCHWG-2024-001` / `arXiv:2402.09955` (`CC-BY-4.0`), plus the LHCHWG 13.6 TeV CERN TWiki (`ggzh`).
- **LHC Top Working Group (LHCTopWG) & ATLAS/CMS Collaborations (`lhc-top@2026.12`):** Single-top reference cross sections from ATLAS & CMS Collaborations, `ATL-PHYS-PUB-2025-035` (CDS 2942746, `CC-BY-4.0`), `ttbar` and `ttz` from the LHCTopWG `TtbarNNLO` and `TopXRef` CERN TWiki tables, and the underlying theory and PDF calculations by M. Czakon, P. Fiedler & A. Mitov (`Top++`), R. D. Ball et al. (`PDF4LHC21`), J. Campbell, T. Neumann & Z. Sullivan, Z. L. Liu & J. Gao, N. Kidonakis & N. Yamanaka, and A. Kulesza et al.
- **Rare Top Theory Calculations (`lhc-top-rare@2025.05`, `CC-BY-4.0`):** L. Buonocore et al., *Phys. Rev. Lett.* **131**, 231901 (2023) (`arXiv:2306.16311`, `ttw`) and M. van Beekveld, A. Kulesza, M. Lupattelli & T. Saracco, *JHEP* **10** (2025) 209 (`arXiv:2505.10381`, `tttt`).

### Interoperating HEP Software Ecosystems, Formats & Numerical Standards

`hep-xsec` implements independent pure-Rust importers, exporters, and conventions to interoperate cleanly with established community tools and standards (with zero copied source code):

- **Statistical & Analysis Frameworks:** `CMS Combine / HiggsAnalysis-CombinedLimit` (datacard format, asymmetric `lnN` nuisances, and Run-3 / LHCHWG nuisance naming conventions), `pyhf` (`normsys` JSON conventions), `correctionlib` (JSON schema v2 `CorrectionSet` specification), CERN ROOT `RDataFrame`, and `Coffea` / `Awkward Array`.
- **Experiment Cross-Section Formats:** ATLAS PMG `PMGxsecDB` (`PMGxsecDB_mc{15,16,21,23}.txt`), CMS `GenXSecAnalyzer` & XSDB JSON exports, and LHC SUSY Cross Section Working Group / `fuenfundachtzig/xsec` & `HEPi` JSON cross-section grids.
- **Sibling Rust HEP Tools:** `hep-combine`, `hep-fig` (`curve1d` JSON specification), and `hep-root`.
- **Numerical & Formatting Algorithms:** Fritsch–Carlson monotone piecewise cubic Hermite interpolation (PCHIP, *SIAM J. Numer. Anal.* **17**, 238, 1980) and PDG Rule-354 significant-digit rounding.

### Core Rust & Python Foundations

Built on the open-source Rust and Python packaging ecosystem: `serde`, `serde_json`, `toml`, `sha2`, `libm`, `thiserror`, `PyO3`, and `maturin`. See [`NOTICE`](NOTICE) for complete legal notices and primary bibliographic attributions.

---

## License

- Source code: dual-licensed under `MIT OR Apache-2.0` (see [`LICENSES/`](LICENSES/)).
- Bundled physics reference packs in `crates/hep-xsec-data`: per-pack and per-source licensed (`CC-BY-4.0` for peer-reviewed papers and CERN reports; `LicenseRef-*-TWiki` / `LicenseRef-*-Mixed` where CERN TWiki summary tables without an explicit CC license are included — see [`NOTICE`](NOTICE) and per-pack `license` fields).
