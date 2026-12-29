# Changelog

All notable changes to `hep-xsec` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2026-12-29

### Changed
- **Internal restructuring, same results.** The CLI, lock, ledger, reweight, provenance, importer, and exporter code and the Python bindings are split into smaller modules that share one implementation of each rule. Lockfiles, digests, exports, and explain reports are byte-for-byte unchanged, and no public Rust or Python name was removed or changed.
- **Faster:** reading a lockfile, ledger, or reweight plan (1.3 to 1.9 times), interpolated branching ratios (2.2 times), BibTeX export and lock diffs (1.6 times), and correctionlib export (1.4 times). `PackRegistry.bundled()` in Python no longer copies the packs.
- Python warnings raised by `sum_processes` now point at the calling line.
- **Stricter grid validation:** pack grids that repeat a column name or specify more than one value column (`xsec`, `br`, `value`) now return an error instead of silently ignoring extra columns.
- Table auditing now checks one-sided uncertainty columns (`unc_up` or `unc_down` alone) in CSV tables with the same precedence rules as JSON.
- `hep-xsec import ... -o -` now writes the generated pack to stdout instead of creating a file named `-`.

### Added
- `as_str` on `AxisScale`, `DerivedOp`, `EwOrder`, `IncludeKind`, `LintLevel`, `MatchingScheme`, `QcdOrder`, `ResumOrder`, `ReweightKind`, `ReweightStatus`, `SignedNormPolicy`, `SourceKind`, `SupersessionScope`, `SusyWgFormat`, `TableAuditStatus`, `TotalRule`, and `UncKind`; `Display` for `ReskimReason`; and `From<&LockedFactors>` for `ExportFactors`.
- `public_adversarial_inputs.rs` and `python/tests/test_adversarial_inputs.py`: damaged documents, impossible grids, degenerate uncertainties, unit overflow, and tamper detection.

### Fixed
- `TheoryUnc::sum_processes` dropped an uncertainty when the name it chose for a split component was already in use. The component now gets a numbered name, and the total includes it.
- A linear table of scattered N-D points tried to allocate the full tensor grid and aborted the process. More than 16,777,216 cells is now an error that suggests `interp = "none"`.
- A rectilinear grid without points was accepted; it is now an error.
- A digest containing multi-byte characters caused a panic when it was shortened for a message.
- BibTeX titles with a combining accent next to a brace were written with unbalanced braces.

## [0.3.0] - 2026-12-12

### Added
- **LHC Higgs Working Group Report 5 Bundled Pack (`lhc-higgs-wg@r5-2026`, `CC-BY-4.0`):**
  - Bundled all 10 primary inclusive Standard Model Higgs production modes (`ggf`, `vbf`, `wph`, `wmh`, `zh`, `tth`, `th_tchan`, `th_schan`, `twh`, `bbh`) at `13.0`, `13.6`, and `14.0` TeV (30 process tables across all 14 official mass nodes `120.00`–`130.00` GeV including `125.00`, `125.09`, and `125.38` GeV), transcribed 100% verbatim from the `CC-BY-4.0` `arXiv:2611.26281v1` (`LHCHWG-2026-005`) LaTeX tables with 100% node coverage (all 420 tabulated nodes verified bit-for-bit against printed central values and every printed uncertainty component in `provenance/golden_values.toml`, with quadrature-derived totals recorded separately under `derived_total_unc_*`).
  - Split Higgs PDF correlation tags into `pdf_Higgs_gg` (`ggf`, `bbh`), `pdf_Higgs_qqbar` (`vbf`, `wph`, `wmh`, `zh`), and `pdf_Higgs_ttH` (`tth`, `th_tchan`, `th_schan`, `twh`), with `ggf` preserving exact printed `delta(Total)` (`total_rule = "given"`) while pairing `thu` + `pdf_th` under shared `higgs_ggf_thu` (handled cleanly without spurious residuals in `effective_nuisance_components`).
- **Scoped Edition Supersession & `XS025` (`EDITION_AUTO_RESOLVED`):**
  - Added `SupersessionScope` (`All`, `ProcessesOnly`, `BranchingRatiosOnly`, `Scoped`) strictly outside `Pack.content_sha256` so attaching supersession metadata never mutates immutable pack digests.
  - Unpinned lookups across multiple mounted editions (e.g. `lhc-higgs-wg:ggf` at `13.0` or `13.6` TeV) automatically filter superseded editions and resolve cleanly to `lhc-higgs-wg@r5-2026` while `lhc-higgs-wg:br_h_to_4l` remains authoritative in `lhc-higgs-wg@yr4` with zero `XS017` warnings; explicit `pack@edition:slug` pins always resolve to the requested edition.
  - Added lint rule `XS025` (`EDITION_AUTO_RESOLVED`, default `Info`, promoted to `Deny` under `--strict`, suppressible via `allow_lints`) whenever `build_lock` auto-resolves an unpinned process or BR across multiple mounted editions, plus a thread-safe one-time `XsecLintWarning` in Python (`LookupResult.auto_resolved_from`) and `Pack.set_supersession` / `PackRegistry.set_supersession`.
  - Updated `XS017` (`STALE_PACK_EDITION`) to be scope-aware across `ProcessesOnly`, `BranchingRatiosOnly`, `All`, and `Scoped`.
- **Normalization Ledger MC-Statistical Uncertainties (`sum_gen_weights_sq`) & `input_digest` Smart Reweighting:**
  - Added optional `sum_gen_weights_sq` (`sum w_i^2`) to `LedgerSampleInput` / `LedgerSample`, enforcing Cauchy–Schwarz (`0 < n_eff <= n_events_raw`) and consistency with optional `n_eff` (`<= 1e-6` rel), automatically deriving `n_eff = (sum w_i)^2 / sum w_i^2`, exact per-sample `mc_stat_yield = |w_lumi| * sqrt(sum w_i^2)`, `mc_stat_rel = sqrt(sum w_i^2) / |sum w_i|`, ledger-wide quadrature `total_mc_stat_yield`, load-time tamper verification, and self-verifying `NormLedger::explain_mc_stat` (`hep-xsec explain <ledger> --mc-stat`).
  - Extended ledger CSV (`sum_gen_weights_sq,mc_stat_yield,mc_stat_rel`), JSON, and `correctionlib` v2 exports (optional 5th `mc_stat_rel` correction when all samples provide `sum_gen_weights_sq`).
  - Added deterministic, order-invariant, multiplicity-preserving `compute_input_digest` (`input_digest` on `LedgerSampleInput` / `LedgerSample`) and `ReskimReason::InputDigestChanged` (hard-blocked, cannot be overridden by `--allow-sumw-change`). When both snapshots carry identical `input_digest` and matching `n_events_raw`, `sum_gen_weights` bookkeeping fixes are automatically approved as safe with an audit note.
- **Production Multi-Era Combine Datacards & Official Nuisance Naming Presets:**
  - Extended `CombineOptions` and `hep-xsec export --format combine / combine-datacard` with `--era-bins` (multi-bin datacards with consistent integer process IDs across eras and shared correlated `lnN` rows), `--process-map <SAMPLE=PROC>` (mapping era-suffixed samples onto shared Combine process names with strict `(bin, process)` collision rejection), `--nuisance-only` (splice-ready aligned `lnN` + `group` fragment for appending into an existing Combine datacard without requiring `--signal`), `--nuisance-preset <default|cms-run3|lhchwg>` (official `QCDscale_*`, process-conditional `pdf4lhc21` → `pdf_gg`/`pdf_qg`/`pdf_qqbar`, `pdf_Higgs_*`, `BR_h*`, `alpha_s`, and `mtop` naming with intentional row unification), and `--rename-nuisance <OLD=NEW>`.
- **Dataset-Identity Pairing (`MatchMode::Dataset`) & Dual-Registry `explain` / `diff`:**
  - Added `MatchMode::Dataset` (`--match-by dataset` / `match_by="dataset"`) to `diff_locks_with_options`, `plan_reweight_with_options`, and `plan_ledger_reweight_with_options`, pairing samples by `(dataset, campaign)` (with unambiguous unique-`dataset` fallback) across local sample alias renames (`ReweightEntry.old_name`).
  - Added `ReweightPlan::explain_sample_with_registries` and CLI `--old-pack` / `--new-pack` support on `hep-xsec explain` and `hep-xsec diff` for full provenance auditing across pack-edition upgrades and alias renames.
- **Real-Consumer Validation & Streamlined Direct Release Pipeline:**
  - Added live sibling `hep-combine` (`summary`/`lint`/`validate`) and `hep-fig` (SVG render) consumer integration tests alongside CI real-consumer validation against upstream `correctionlib` v2 (`CorrectionSet.model_validate_json` + `.evaluate(...)`) and `mypy.stubtest` / `mypy --strict`.
  - Streamlined `.github/workflows/release.yml` for direct crates.io and PyPI publishing (first public release at `v0.3.0`, gated on full `ci.yml` via `workflow_call`, concurrency-guarded, refusing `publish: true` off a version tag, with `workflow_dispatch` dry-run mode and `3.14t` free-threaded wheel builds).
  - Hardened TOML ingestion against non-finite floats (`nan`/`inf`/`-inf` rejected with dotted key paths), lock/ledger load-time integrity checks (rejecting empty-term exact process samples and forged `correlated_yield_shifts` / `total_correlated_yield_shift`), registry `explain` drift enforcement (`DRIFT` + non-zero exit), `audit` pack-uncertainty verification, `sum_processes` per-`(name, tag)` preservation, legacy `v0.1.0` residual re-lock warnings, and LaTeX escaping (`>`, `<`, `|`) + automatic `longtable` pagination for wide multi-era locks.
  - Updated all 6 Draft 2020-12 JSON Schemas in `schemas/`, regenerated `docs/VERIFICATION.md`, updated `NOTICE` (adding CC BY 4.0 URI, statement of changes, and `arXiv:2611.26281v1`) and `CITATION.cff`, and added transparent `Attribution, Data Sources & Acknowledgments` documentation in `README.md`.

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

## [0.1.0] - 2026-12-01 (pre-publish internal milestone)

### Added
- Initial internal pre-publish milestone of `hep-xsec`, `hep-xsec-data`, and the zero-dependency `abi3-py39` Python package (`v0.3.0` is the first public crates.io and PyPI release).
- Offline-first three-format pipeline (`xsec-pack/0` -> `xsec-analysis/0` -> `xsec-lock/0` / `xsec-export/0`) with deterministic SHA-256 lockfiles, `#![forbid(unsafe_code)]`, and `wasm32-unknown-unknown` core library support.
- Bundled physics reference packs (`pdg-br@2026`, `lhc-top@2026.12`, `lhc-top-rare@2025.05`, `lhc-higgs-wg@yr4`, `lhc-higgs-wg@interim-2024`) with per-source provenance and licensing (`CC-BY-4.0`).
- Typed cross-section units (`.pb`, `.fb`, `.nb`, `.mb`), structured asymmetric `TheoryUnc` (`to_combine_lnn`, `to_pyhf_normsys`, `sum_processes`), PCHIP / log-linear interpolation with free error estimation, lint rules `XS001`..`XS019`, self-verifying `explain` provenance reports, Analysis Note LaTeX / Markdown / BibTeX exporters, flat table `check` / `audit`, and offline importers (`pmg`, `genxsec`, `xsdb`, `susy-wg`).
