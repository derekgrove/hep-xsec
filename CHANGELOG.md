# Changelog

All notable changes to `hep-xsec` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-12

### Added
- **Typed Normalization Ledger (`xsec-ledger/0`):**
  - `NormLedger`, `LedgerManifest`, `LedgerSample`, `LumiWeight`, `YieldShift`, and `CorrelatedYieldShift` combining verified `LockFile` snapshots, global or per-era integrated luminosity (`inv_mb`, `inv_nb`, `inv_pb`, `inv_fb`), and per-sample MC bookkeeping (`sum_gen_weights` strictly separated from `n_events_raw`).
  - Negative-weight trap lints (`XS020` / `XS021`) catching `sum_gen_weights == n_events_raw` with non-zero `f_neg`, implausible `n_eff`, and unsigned interference normalization errors, plus cryptographic `ledger_sha256` and `lock_sha256` pinning (`LedgerLockMismatch`).
  - Cross-sample correlated systematic yield shift propagation grouped by explicit correlation tags, plus full `explain_sample` (`w_lumi`) and `explain_yield` (`Y = sigma_eff * L`) provenance reports.
  - Draft 2020-12 JSON Schema (`schemas/xsec-ledger-0.schema.json`).
- **Safe Reweight Planner (`xsec-reweight/0`):**
  - `plan_reweight` (lock-to-lock `sigma_new / sigma_old`) and `plan_ledger_reweight` (ledger-to-ledger `w_new / w_old`) with hard `must_reskim` guards (`EnergyChanged`, `DatasetChanged`, `CampaignChanged`, `EraChanged`, `SignPolicyChanged`, `SignFlipOrNonPositive`, `SampleRemoved`, `SampleAdded`, `SupportChanged`, `McEventsChanged`).
  - Refuses CSV and `correctionlib` export with `ReweightBlocked` unless `--allow-partial` / `allow_partial=True` is explicitly opted into.
  - Self-verifying `explain_sample` derivation for reweight factors.
- **Downstream HEP Ecosystem Exporters (pure Rust, zero C/C++ deps, `wasm32`-compatible):**
  - `correctionlib` schema v2 (`CorrectionSet`) JSON export for `LockFile`, `NormLedger`, and `ReweightPlan` stamped with cryptographic digests.
  - CMS Combine / `hep-combine` / `pyhf` adapter (`CombineExport`, `xsec-combine/0` JSON and text datacards) preserving exact asymmetric `k_down/k_up` `lnN` systematics and correlation-tag `group = ...` declarations.
  - `hep-fig` `curve1d` JSON exporter for both parameterized process curves (split theory bands + exact tabulated node markers) and `LockFile` summaries.
- **Analysis Note Table & Provenance Enhancements:**
  - PDG Rule-354 rounding (`LatexRounding::Pdg354`, `--rounding pdg`) alongside 2-sig-fig rounding (`--rounding sigfig`).
  - Optional self-verifying provenance appendix (`--provenance-appendix` / `provenance_appendix=True`) in LaTeX and Markdown tables.
  - `TheoryUnc::sum_processes_with_provenance` emitting verified `Derivation::Sum` trees and `hx.sum_processes(...)` in Python.
  - Exact PCHIP cubic Hermite slope recomputation and reporting in `Derivation::Interpolated` / `explain`.
  - Off-node locked sample resolution in `audit_table_against_lock_resolved`, `hep-xsec audit --pack`, and Python `check_table(..., against=..., packs=...)`.
- **Unified CLI v0.2 Subcommands:**
  - `hep-xsec ledger`, `hep-xsec reweight`, extended `hep-xsec export` (`correctionlib`, `combine`, `combine-datacard`, `fig`), extended `hep-xsec table`, extended `hep-xsec audit`, and extended `hep-xsec explain` (supporting `xsec-ledger/0` with `--lock` / `--yield` and `xsec-reweight/0` with `--old-lock` / `--new-lock`).
- **Python Bindings & Free-Threaded Readiness:**
  - Typed exception hierarchy rooted at `XsecError(ValueError)` with `UnknownProcessError(XsecError, KeyError)`, `UnknownBranchingRatioError(XsecError, KeyError)`, `InvalidValueError`, `InvalidUncertaintyError`, `OutOfBoundsError`, `OutOfSupportError`, `InvalidLockError`, `InvalidLedgerError`, `LedgerLockMismatchError`, `ReweightBlockedError` (`.blocked_samples`), `ExportError`, and `LintDeniedError` (`.report`).
  - Full `pickle` (protocols 0..=5), deterministic `hash()` (with `-0.0` / `NaN` canonicalization), and `==` support across all value objects (`CrossSection`, `AsymRel`, `UncComponent`, `TheoryUnc`, `LookupResult`, `Provenance`, `LintDiagnostic`, `SuppressedLint`, `LintReport`, `LockedSample`, `Catalog`, `NormLedger`, `LedgerSample`, `YieldShift`, `CorrelatedYieldShift`, `ReweightPlan`, `ReweightEntry`).
  - Free-threaded CPython readiness: `#[pymodule(gil_used = false)]`, CI & release builds for CPython `3.13t` / `3.14t`, and opt-in PEP 803 `abi3t` (`pyo3/abi3t-py315`) Cargo feature.
  - Complete `.pyi` stub coverage verified by AST reflection tests.
- **Metadata:** Added `CHANGELOG.md` and `CITATION.cff` (CFF 1.2.0).

### Fixed
- `TheoryUnc::product_independent` now folds non-zero empty-component `TotalRule::Given` factors (such as `lhc-higgs-wg@yr4:bbh` or `pdg-br:w_to_lnu`) into an explicit `"total"` component in `unc.components` while preserving exact `given_total`, preventing downstream per-component consumers from dropping production or BR uncertainties. *(Existing `v0.1.0` `xsec-lock/0` files remain readable; newly compiled `v0.2.0` lockfiles multiplying empty-component `Given` entries carry the complete `unc.components` breakdown and corresponding updated `lock_sha256`.)*
- `TheoryUnc::sum_processes` now preserves algebraic sign cancellation for correlated `SignedInterference` terms, enforces cross-pack correlation declarations on pre-coalesced `pdf`/`alphas` independently, and handles `TotalRule::Envelope` without inactive-component covariance inflation.
- `export_table` (`--siunitx`) now emits `siunitx` v2/v3-safe `$\num{a} \pm \num{b}$` for symmetric uncertainties, escapes physics Greek/math Unicode cleanly for `pdflatex`, and fixes `format_sig_figs` carry across decade boundaries.

### Notes
- The verified LHC Higgs Working Group Report 5 (`arXiv:2611.26281` / `LHCHWG-2026-005`) edition is documented in `docs/VERIFICATION.md` and queued for `v0.3.0` to preserve `v0.1.0`-compatible unpinned `lookup("lhc-higgs-wg:ggf", 13.6)` resolution.

## [0.1.0] - 2026-12-01

### Added
- Initial public release of `hep-xsec`, `hep-xsec-data`, and the zero-dependency `abi3-py39` Python package.
- Offline-first three-format pipeline (`xsec-pack/0` -> `xsec-analysis/0` -> `xsec-lock/0` / `xsec-export/0`) with deterministic SHA-256 lockfiles, `#![forbid(unsafe_code)]`, and `wasm32-unknown-unknown` core library support.
- Bundled physics reference packs (`pdg-br@2026`, `lhc-top@2026.12`, `lhc-top-rare@2025.05`, `lhc-higgs-wg@yr4`, `lhc-higgs-wg@interim-2024`) with per-source provenance and licensing (`CC-BY-4.0`).
- Typed cross-section units (`.pb`, `.fb`, `.nb`, `.mb`), structured asymmetric `TheoryUnc` (`to_combine_lnn`, `to_pyhf_normsys`, `sum_processes`), PCHIP / log-linear interpolation with free error estimation, lint rules `XS001`..`XS019`, self-verifying `explain` provenance reports, Analysis Note LaTeX / Markdown / BibTeX exporters, flat table `check` / `audit`, and offline importers (`pmg`, `genxsec`, `xsdb`, `susy-wg`).
