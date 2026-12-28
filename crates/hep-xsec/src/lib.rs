#![forbid(unsafe_code)]
//! Offline-first, typed particle physics cross-section lookup, validation, interpolation,
//! and deterministic lockfile engine.
//!
//! `hep-xsec` enforces a three-format pipeline (`xsec-pack/0` -> `xsec-analysis/0` ->
//! `xsec-lock/0` / `xsec-export/0`) with zero `unsafe` code, zero runtime network calls,
//! full `wasm32-unknown-unknown` library compatibility, and explicit per-source provenance
//! and licensing across all bundled reference packs (`CC-BY-4.0` peer-reviewed papers and
//! CERN reports alongside explicitly tagged working-group TWiki snapshots).
//!
//! # Examples
//!
//! ## 1. Typed lookup & asymmetric Combine / `pyhf` uncertainty conversion
//!
//! ```
//! # fn main() -> hep_xsec::Result<()> {
//! # #[cfg(feature = "bundled-packs")]
//! # {
//! use std::collections::BTreeMap;
//! use hep_xsec::{bundled_registry, SqrtSGeV};
//!
//! let reg = bundled_registry()?;
//! let e13p6 = SqrtSGeV::from_tev(13.6)?;
//!
//! // Scalar lookup: LHCTopWG NNLO+NNLL ttbar at 13.6 TeV (923.6 pb).
//! let tt = reg.lookup("lhc-top:ttbar", e13p6, &BTreeMap::new())?;
//! assert!((tt.eval.xsec.pb() - 923.6).abs() < 1e-12);
//! let (k_down, k_up) = tt.eval.unc.to_combine_lnn()?;
//! assert!(k_down < 1.0 && k_up > 1.0);
//!
//! // Parameterized Higgs lookup: `m_h` is strictly required (no silent default).
//! // Unpinned `lhc-higgs-wg:ggf` auto-resolves to LHCHWG Report 5 (`r5-2026`: 51.60 pb).
//! let params = BTreeMap::from([("m_h".to_string(), 125.09)]);
//! let ggf = reg.lookup("lhc-higgs-wg:ggf", e13p6, &params)?;
//! assert!(ggf.eval.exact_node);
//! assert_eq!(ggf.pack.edition, "r5-2026");
//! assert!((ggf.eval.xsec.pb() - 51.60).abs() < 1e-12);
//! # }
//! # Ok(())
//! # }
//! ```
//!
//! ## 2. Deterministic lockfile compilation & Analysis Note LaTeX / BibTeX export
//!
//! ```
//! # fn main() -> hep_xsec::Result<()> {
//! # #[cfg(feature = "bundled-packs")]
//! # {
//! use hep_xsec::export::{export_bibtex, export_table, LatexOptions};
//! use hep_xsec::{build_lock, bundled_registry, AnalysisManifest, LockOptions};
//!
//! let reg = bundled_registry()?;
//! let manifest = AnalysisManifest::from_toml_str(r#"
//! schema = "xsec-analysis/0"
//! [defaults]
//! sqrt_s_tev = 13.6
//!
//! [[sample]]
//! name = "TTto2L2Nu_22EE"
//! campaign = "Summer22EE"
//! process = "lhc-top:ttbar"
//! br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
//! generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }
//! "#)?;
//!
//! let res = build_lock(&manifest, &reg, LockOptions::default())?;
//! assert_eq!(res.lint_report.denied_count(), 0);
//!
//! let tex = export_table(&res.lock, &LatexOptions::default())?;
//! let bib = export_bibtex(&res.lock);
//! assert!(tex.contains(&res.lock.lock_sha256));
//! assert!(bib.contains("@article{Czakon:2013goa,"));
//! # }
//! # Ok(())
//! # }
//! ```
//!
//! ## 3. Zero-migration flat table sanity check (`hep-xsec check`)
//!
//! ```
//! # fn main() -> hep_xsec::Result<()> {
//! use hep_xsec::import::{check_table_str, TableFormat};
//!
//! // Catches a classic 1000x HT-binned typo (4729 pb between 55.15 and 0.8673 pb) with no manifest:
//! let csv = "\
//! sample,xsec_pb
//! QCDB_HT-1000to1500,55.15
//! QCDB_HT-1500to2000,4729
//! QCDB_HT-2000to9999,0.8673
//! ";
//! let report = check_table_str(csv, TableFormat::Csv)?;
//! assert!(report.findings.iter().any(|f| f.code == "XS013"));
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "cli")]
pub mod cli;
pub mod diff;
pub mod error;
pub mod export;
pub mod glob;
pub mod import;
pub mod interp;
pub mod ledger;
pub mod lint;
pub mod lock;
pub mod pack;
mod pairing;
pub mod process;
pub mod provenance;
pub mod reweight;
pub mod sample;
mod sealed;
pub mod unc;
pub mod units;
mod util;

pub use diff::{diff_locks, diff_locks_with_options};
pub use error::{Result, XsecError};
pub use glob::{CapturePattern, GlobPattern};
pub use interp::{DiscreteGrid, Grid1D, RectilinearGrid};
pub use ledger::{
    build_ledger, build_ledger_checked, compute_input_digest, CorrelatedYieldShift, EraLumiSpec,
    LedgerBuildResult, LedgerManifest, LedgerOptions, LedgerSample, LedgerSampleInput, LumiWeight,
    NormLedger, NormLedgerPayload, YieldShift,
};
pub use lint::{LintDiagnostic, LintReport, LintRule, SuppressedLint};
pub use lock::{
    build_lock, lock_strict_checked, DeferredBracket1D, DeferredBrackets, DeferredRecipe,
    LockBuildResult, LockFile, LockOptions, LockPayload, LockedFactors, LockedPackRef,
    LockedSample, LockedTerm, LookupOutcome, PackRegistry,
};
pub use pack::{Pack, SupersessionScope};
pub use process::{
    AxisScale, AxisSpec, BranchingRatio, ChargeConjugate, EvalResult, EwOrder, EwTreatment,
    GridDatum, IncludeKind, IncludeTag, Inputs, InterpMethod, MassMeV, Order, Process, ProcessGrid,
    ProcessId, QcdOrder, ResumOrder, SourceEntry, SqrtSGeV,
};
pub use provenance::{
    Derivation, DerivedOp, EntryOrigin, ExplainReport, ProductFactor, SourceKind, UncDerivation,
    ValueSpace,
};
pub use reweight::{
    plan_ledger_reweight, plan_ledger_reweight_with_options, plan_reweight,
    plan_reweight_with_options, MatchMode, ReskimReason, ReweightEntry, ReweightKind,
    ReweightOptions, ReweightPayload, ReweightPlan, ReweightStatus,
};
pub use sample::{
    AnalysisDefaults, AnalysisManifest, BrLiteral, BrTerm, FamilySpec, GeneratorWitness, LintLevel,
    LintSuppression, MatchingScheme, MonotonicityExpect, OverrideSpec, OverrideValue, RouteRule,
    SampleSpec,
};
pub use unc::{
    canonical_pack_slug, combine_labelled_sample_uncs, effective_correlation_key,
    effective_nuisance_components, nuisance_name_from_correlation_key, sanitize_nuisance_token,
    uses_legacy_residual_decomposition, AsymRel, EffectiveNuisance, ProcessSumResult,
    ProcessSumTerm, ProvenanceSumTerm, PyhfNormSys, TheoryUnc, TotalRule, UncComponent, UncFactor,
    UncFactorRole, UncKind,
};
pub use units::{CrossSection, LumiUnit, Luminosity, SignPolicy, SignedNormPolicy, XsecUnit};

/// Mount all immutable reference packs shipped inside `hep-xsec-data` (when `bundled-packs` feature is enabled).
#[cfg(feature = "bundled-packs")]
pub fn bundled_registry() -> Result<PackRegistry> {
    let mut reg = PackRegistry::new();
    for bp in hep_xsec_data::ALL_PACKS {
        let mut pack = Pack::from_toml_str(bp.content, |name| {
            bp.tables.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
        })?;
        if let Some(sup) = bp.superseded_by {
            pack.superseded_by = Some(sup.to_string());
            pack.supersession_scope = match bp.supersession_scope {
                hep_xsec_data::SupersessionScope::All => SupersessionScope::All,
                hep_xsec_data::SupersessionScope::ProcessesOnly => SupersessionScope::ProcessesOnly,
                hep_xsec_data::SupersessionScope::BranchingRatiosOnly => {
                    SupersessionScope::BranchingRatiosOnly
                }
                _ => SupersessionScope::All,
            };
        }
        reg.mount(pack)?;
    }
    reg.check_alias_uniqueness()?;
    Ok(reg)
}
