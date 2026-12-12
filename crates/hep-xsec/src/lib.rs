#![forbid(unsafe_code)]
//! Offline-first, typed particle physics cross-section lookup, validation, interpolation,
//! and deterministic lockfile engine.

pub mod diff;
pub mod error;
pub mod export;
pub mod glob;
pub mod import;
pub mod interp;
pub mod lint;
pub mod lock;
pub mod pack;
pub mod process;
pub mod sample;
pub mod unc;
pub mod units;

pub use error::{Result, XsecError};
pub use glob::{CapturePattern, GlobPattern};
pub use interp::{DiscreteGrid, Grid1D, RectilinearGrid};
pub use lint::{LintDiagnostic, LintReport, LintRule, SuppressedLint};
pub use lock::{
    build_lock, lock_strict_checked, LockBuildResult, LockFile, LockOptions, LockPayload,
    LockedFactors, LockedSample, LookupOutcome, PackRegistry,
};
pub use pack::Pack;
pub use process::{
    AxisScale, AxisSpec, BranchingRatio, ChargeConjugate, EvalResult, EwOrder, EwTreatment,
    GridDatum, IncludeKind, IncludeTag, Inputs, InterpMethod, MassMeV, Order, Process, ProcessGrid,
    ProcessId, QcdOrder, ResumOrder, SourceEntry, SqrtSGeV,
};
pub use sample::{
    AnalysisDefaults, AnalysisManifest, BrTerm, FamilySpec, GeneratorWitness, LintLevel,
    LintSuppression, MatchingScheme, MonotonicityExpect, OverrideSpec, OverrideValue, RouteRule,
    SampleSpec,
};
pub use unc::{AsymRel, ProcessSumTerm, PyhfNormSys, TheoryUnc, TotalRule, UncComponent, UncKind};
pub use units::{CrossSection, LumiUnit, Luminosity, SignPolicy, SignedNormPolicy, XsecUnit};

/// Mount all immutable reference packs shipped inside `hep-xsec-data` (when `bundled-packs` feature is enabled).
#[cfg(feature = "bundled-packs")]
pub fn bundled_registry() -> Result<PackRegistry> {
    let mut reg = PackRegistry::new();
    for bp in hep_xsec_data::ALL_PACKS {
        let pack = Pack::from_toml_str(bp.content, |name| {
            bp.tables.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
        })?;
        reg.mount(pack)?;
    }
    reg.check_alias_uniqueness()?;
    Ok(reg)
}
