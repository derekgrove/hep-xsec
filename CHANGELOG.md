# Changelog

All notable changes to `hep-xsec` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-12

### Added
- **Typed Normalization Ledger (`xsec-ledger/0`):**
  - `NormLedger`, `LedgerManifest`, `LedgerSample`, `LumiWeight`, `YieldShift`, and `CorrelatedYieldShift` combining verified `LockFile` snapshots, global or per-era integrated luminosity (`inv_mb`, `inv_nb`, `inv_pb`, `inv_fb`, with optional per-era `EraLumiSpec.sqrt_s_tev` center-of-mass verification), and per-sample MC bookkeeping (`sum_gen_weights` strictly separated from `n_events_raw`).
  - Negative-weight and era-configuration lints (`XS020`–`XS024`): `XS020` (default-deny) catching `sum_gen_weights == n_events_raw` with non-zero `f_neg`, `XS021` (default-warn) catching `n_eff < n_events_raw` with `sum_gen_weights == n_events_raw`, `XS022` (default-deny) catching silent fallback from an undeclared era to global `lumi`, `XS023` (default-warn) flagging unused `[eras]` entries, and `XS024` (default-info) flagging omitted `f_neg` when `sum_gen_weights == n_events_raw`, plus per-sample `[[suppress]]` scoping (`LintSuppression.sample`) and cryptographic `ledger_sha256` / `lock_sha256` pinning (`LedgerLockMismatch`).
  - Unified cross-sample correlated systematic yield shift propagation via `effective_nuisance_components` (explicit correlation tags + implicit pack-derived `<pack>:<slug>/<comp>` correlation keys) matching Combine/`pyhf` and `correctionlib` 1-for-1, plus full `explain_sample` (`w_lumi`) and `explain_yield` (`Y = sigma_eff * L`) provenance reports.
  - Load-time arithmetic integrity verification on both `LockFile::from_json_str` and `NormLedger::from_json_str`.
  - Draft 2020-12 JSON Schema (`schemas/xsec-ledger-0.schema.json`).
- **Safe Reweight Planner (`xsec-reweight/0`):**
  - `plan_reweight` / `plan_reweight_with_options` (lock-to-lock `sigma_new / sigma_old`, supporting separate `old_registry` / `new_registry`) and `plan_ledger_reweight` / `plan_ledger_reweight_with_options` (ledger-to-ledger `w_new / w_old`), sealed with canonical SHA-256 integrity hash (`plan_sha256`, `InvalidReweightPlan`, `schemas/xsec-reweight-0.schema.json`).
  - Hard `must_reskim` guards (`EnergyChanged`, `DatasetChanged`, `CampaignChanged`, `EraChanged`, `SignPolicyChanged`, `SignFlipOrNonPositive`, `SampleRemoved`, `SampleAdded`, `SupportChanged`, `McEventsChanged`, `IdentityUnverifiable`, `SumGenWeightsChanged`) with explicit audited `ReweightOptions` opt-ins (`allow_anchor_change`, `trust_sample_names`, `allow_sumw_change`) recorded in `notes` and `acknowledged`.
  - Refuses CSV and `correctionlib` export with `ReweightBlocked` unless `--allow-partial` / `allow_partial=True` is explicitly opted into.
  - Self-verifying `explain_sample` derivation for reweight factors.
- **Downstream HEP Ecosystem Exporters (pure Rust, zero C/C++ deps, `wasm32`-compatible):**
  - `correctionlib` schema v2 (`CorrectionSet`) JSON export with uniform, non-ragged variation keys matching Combine nuisance names 1-for-1 across all samples: lockfiles emit `xsec_pb` + `xsec_ratio`; ledgers emit `(sample, variation)` `lumi_weight` + `lumi_weight_ratio` alongside `sum_gen_weights` and `n_events_raw` processor-assertion tables (dropping the redundant `era` dimension); reweight plans verify `plan_sha256` and emit kind-distinct `reweight_lock_xsec` / `reweight_ledger_weight` corrections with Rich-safe `(...)` descriptions.
  - CMS Combine / `hep-combine` / `pyhf` adapter (`CombineExport`, `xsec-combine/0` JSON and text datacards) preserving exact asymmetric `k_down/k_up` `lnN` systematics, shortest round-trip rates, correlation-tag `group = ...` declarations, header annotations for uncertainty-free samples and shared `pdf4lhc15` Higgs modes, and mandatory explicit `--signal` / `signal_processes` on datacard export.
  - `hep-fig` `curve1d` JSON exporter for both parameterized process curves (split theory bands + exact tabulated node markers; discrete points-only for `interp = "none"`) and `LockFile` summaries, with `x_range` / `y_range` / `ratio_pad` support, compact 12-hex SHA footnotes, and bounded log-y band floors.
- **Analysis Note Table, Audit & Provenance Enhancements:**
  - PDG Rule-354 rounding (`LatexRounding::Pdg354`, `--rounding pdg`) alongside 2-sig-fig rounding (`--rounding sigfig`), shortest round-trip decimal formatting for values without uncertainties, and strict refusal on unresolved deferred off-node samples without a `PackRegistry`.
  - Optional self-verifying provenance appendix (`--provenance-appendix` / `provenance_appendix=True`) in LaTeX and Markdown tables with expanded non-leaf `Product` lines, `% Requires:` package header, complete pure-ASCII Unicode escaping (including `ℓ`, `⊗`, combining tilde/macron, subscripts/superscripts), breakable SHA digests and wrapped columns for zero `Overfull \hbox > 10 pt` in default `article`, plus BibTeX brace-protected titles, brace-balanced escaping, and cite-key collision protection.
  - `TheoryUnc::sum_processes_with_provenance` emitting verified `Derivation::Sum` trees and `hx.sum_processes(...)` in Python.
  - Exact Fritsch–Carlson cubic Hermite PCHIP slope recomputation (`n >= 3` nodes) and linear value-space interpolation (`ValueSpace::Linear`) for signed interference grids in `Derivation::Interpolated` / `explain`.
  - Full table audit (`audit_table_against_lock_full`, `TableAuditStatus::UncDrift`, `--unc-tol` / `unc_rel_tol`) checking both central values and total relative uncertainties, rejecting blank sample-name rows and `>= 1.0` tolerances, and noting when input tables omit uncertainty columns.
- **Unified CLI v0.2 Subcommands:**
  - `hep-xsec ledger`, `hep-xsec reweight`, extended `hep-xsec export` (`correctionlib`, `combine`, `combine-datacard`, `fig`, plus ledger `csv`/`json`), extended `hep-xsec table` (with `--offline` opt-in), extended `hep-xsec audit` (with `--pack` and `--unc-tol`), and extended `hep-xsec explain` (supporting `xsec-ledger/0` with `--lock` / `--yield`, `xsec-reweight/0` with `--old-lock` / `--new-lock`, and explicit `--offline` opt-in).
- **Python Bindings & Free-Threaded Readiness:**
  - Typed exception hierarchy rooted at `XsecError(ValueError)` with `UnknownProcessError(XsecError, KeyError)`, `UnknownBranchingRatioError(XsecError, KeyError)`, `InvalidValueError`, `InvalidUncertaintyError`, `OutOfBoundsError`, `OutOfSupportError`, `InvalidLockError`, `InvalidLedgerError`, `InvalidReweightPlanError`, `LedgerLockMismatchError`, `ReweightBlockedError` (`.blocked_samples`), `TableAuditError`, `ExportError`, `LintDeniedError` (`.report`), and `XsecLintWarning(UserWarning)`.
  - Full `pickle` (protocols 0..=5), deterministic `hash()` (with `-0.0` / `NaN` canonicalization), and `==` support across all value objects (`CrossSection`, `AsymRel`, `UncComponent`, `TheoryUnc`, `LookupResult`, `Provenance`, `LintDiagnostic`, `SuppressedLint`, `LintReport`, `LockedSample`, `Catalog`, `NormLedger`, `LedgerSample`, `YieldShift`, `CorrelatedYieldShift`, `ReweightPlan`, `ReweightEntry`).
  - Free-threaded CPython readiness: `#[pymodule(gil_used = false)]`, thread-safe `RwLock`-backed `PackRegistry`, CI & release builds for CPython `3.14t`, and opt-in PEP 803 `abi3t` (`pyo3/abi3t-py315`) Cargo feature.
  - Complete `@final`-annotated `.pyi` stub coverage verified by AST reflection tests.
- **Metadata:** Added `CHANGELOG.md` and `CITATION.cff` (CFF 1.2.0 with valid YAML license list).

### Fixed
- **Unified Cross-Sample Uncertainty Correlation & Labelled Products (`TheoryUnc::product_factors`, `combine_labelled_sample_uncs`, `effective_nuisance_components`):** Multiplying an anchor process by one or more branching ratios now decomposes factors into distinct, collision-free labelled components (`anchor`, `br_<slug>`, `br_<slug>_<comp>`) and attaches implicit pack-derived correlation keys (`<pack>:<slug>/<comp>` for anchor components, `<pack>:<slug>` for BR factors) at lock-sample finalisation while preserving explicit pack correlation tags. `NormLedger`, Combine/`pyhf`, and `correctionlib` all share `effective_nuisance_components`, preserving multi-era correlation for empty-component `Given` (`lhc-higgs-wg@yr4:bbh`), non-quadrature `Given` BRs (`lhc-higgs-wg:br_h_to_bb`), repeated `BR^2` factors (`pdg-br:w_to_lnu`), and legacy `v0.1.0` `Given` lockfiles (via exact quadrature `residual`). *(Existing `v0.1.0` `xsec-lock/0` files remain readable; newly compiled `v0.2.0` lockfiles carry the complete labelled `unc.components` breakdown and corresponding updated `lock_sha256`.)*
- `TheoryUnc::sum_processes` now preserves algebraic sign cancellation for correlated `SignedInterference` terms, enforces cross-pack correlation declarations on pre-coalesced `pdf`/`alphas` independently, and handles `TotalRule::Envelope` without inactive-component covariance inflation.
- `export_table` now refuses unresolved deferred off-node samples without a `PackRegistry` (instead of printing `"--"`), formats values without uncertainty using exact shortest round-trip decimals, fixes `round_to_step` half-way rounding (`1.0 ± 0.95 -> 1.0 ± 1.0`) and small `$k$` / Markdown BR precision, folds multi-line captions, emits `siunitx` v2/v3-safe `$\num{a} \pm \num{b}$`, and guarantees pure-ASCII LaTeX/BibTeX escaping.

### Notes
- The verified LHC Higgs Working Group Report 5 (`arXiv:2611.26281` / `LHCHWG-2026-005`) edition is documented in `docs/VERIFICATION.md` and queued for `v0.3.0` to preserve `v0.1.0`-compatible unpinned `lookup("lhc-higgs-wg:ggf", 13.6)` resolution.

## [0.1.0] - 2026-12-01

### Added
- Initial public release of `hep-xsec`, `hep-xsec-data`, and the zero-dependency `abi3-py39` Python package.
- Offline-first three-format pipeline (`xsec-pack/0` -> `xsec-analysis/0` -> `xsec-lock/0` / `xsec-export/0`) with deterministic SHA-256 lockfiles, `#![forbid(unsafe_code)]`, and `wasm32-unknown-unknown` core library support.
- Bundled physics reference packs (`pdg-br@2026`, `lhc-top@2026.12`, `lhc-top-rare@2025.05`, `lhc-higgs-wg@yr4`, `lhc-higgs-wg@interim-2024`) with per-source provenance and licensing (`CC-BY-4.0`).
- Typed cross-section units (`.pb`, `.fb`, `.nb`, `.mb`), structured asymmetric `TheoryUnc` (`to_combine_lnn`, `to_pyhf_normsys`, `sum_processes`), PCHIP / log-linear interpolation with free error estimation, lint rules `XS001`..`XS019`, self-verifying `explain` provenance reports, Analysis Note LaTeX / Markdown / BibTeX exporters, flat table `check` / `audit`, and offline importers (`pmg`, `genxsec`, `xsdb`, `susy-wg`).
