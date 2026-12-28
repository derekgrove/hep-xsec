use thiserror::Error;

/// Unified error type for `hep-xsec`.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum XsecError {
    #[error("invalid numeric value for {field}: {value} ({reason})")]
    InvalidValue {
        field: &'static str,
        value: f64,
        reason: &'static str,
    },

    #[error("cross section must be strictly positive (got {value} {unit}); opt in to SignedInterference for signed samples")]
    NonPositiveCrossSection { value: f64, unit: &'static str },

    #[error("signed interference sample requires an explicit normalization policy (sum of weights may be near zero or negative)")]
    SignedNormalizationRequired,

    #[error("center-of-mass energy sqrt_s_tev={value} is out of valid range [0.05, 200.0] TeV (did you pass GeV instead of TeV?)")]
    InvalidSqrtS { value: f64 },

    #[error("invalid identifier '{id}': {reason}")]
    InvalidIdentifier { id: String, reason: &'static str },

    #[error("invalid uncertainty specification: {0}")]
    InvalidUncertainty(String),

    #[error("cross-pack uncertainty sum between '{left_pack}' and '{right_pack}' requires an explicit correlation declaration for component '{component}'")]
    UncorrelatedCrossPackSum {
        left_pack: String,
        right_pack: String,
        component: String,
    },

    #[error("{}", format_unknown_process(.query, *.sqrt_s_gev))]
    UnknownProcess { query: String, sqrt_s_gev: u32 },

    #[error("unknown branching ratio '{query}'")]
    UnknownBranchingRatio { query: String },

    #[error("ambiguous alias '{alias}' matches multiple processes: {candidates:?}")]
    AmbiguousAlias {
        alias: String,
        candidates: Vec<String>,
    },

    #[error("ambiguous match for '{target}': multiple candidates matched without an explicit override: {candidates:?}")]
    AmbiguousMatch {
        target: String,
        candidates: Vec<String>,
    },

    #[error("missing required parameter '{param}' for process '{process}'")]
    MissingParameter { process: String, param: String },

    #[error("unexpected parameter '{param}' for process '{process}'")]
    UnexpectedParameter { process: String, param: String },

    #[error("query {query} for axis '{axis}' is outside tabulated bounds [{min}, {max}]")]
    OutOfBounds {
        axis: String,
        query: f64,
        min: f64,
        max: f64,
    },

    #[error("query point is outside the supported grid domain for process '{process}': {reason}")]
    OutOfSupport { process: String, reason: String },

    #[error("axis '{axis}' values must be strictly increasing and finite: {reason}")]
    NonMonotonicAxis { axis: String, reason: String },

    #[error("invalid pack '{pack}': {reason}")]
    InvalidPack { pack: String, reason: String },

    #[error("invalid analysis manifest: {0}")]
    InvalidAnalysis(String),

    #[error("invalid CSV table '{table}': {reason}")]
    InvalidCsv { table: String, reason: String },

    #[error("invalid lockfile: {0}")]
    InvalidLock(String),

    #[error("invalid normalization ledger: {0}")]
    InvalidLedger(String),

    #[error("ledger lock_sha256 mismatch: ledger pins '{expected}', lockfile has '{actual}'")]
    LedgerLockMismatch { expected: String, actual: String },

    #[error("reweight blocked for {count} sample(s) requiring reskim: {samples:?}")]
    ReweightBlocked { count: usize, samples: Vec<String> },

    #[error("invalid reweight plan: {0}")]
    InvalidReweightPlan(String),

    #[error("export failed: {0}")]
    ExportError(String),

    #[error("invalid ATLAS PMG database at line {line}: {reason}")]
    InvalidPmg { line: usize, reason: String },

    #[error("invalid {format} input: {reason}")]
    InvalidImport {
        format: &'static str,
        reason: String,
    },

    #[error("lint check failed with {denied} denied diagnostic(s)")]
    LintDenied { denied: usize },

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Shorthand constructors for the struct variants raised throughout the crate.
impl XsecError {
    pub(crate) fn value(field: &'static str, value: f64, reason: &'static str) -> Self {
        Self::InvalidValue {
            field,
            value,
            reason,
        }
    }

    pub(crate) fn identifier(id: &str, reason: &'static str) -> Self {
        Self::InvalidIdentifier {
            id: id.to_string(),
            reason,
        }
    }

    pub(crate) fn pack(pack: &str, reason: impl Into<String>) -> Self {
        Self::InvalidPack {
            pack: pack.to_string(),
            reason: reason.into(),
        }
    }

    pub(crate) fn csv(table: &str, reason: impl Into<String>) -> Self {
        Self::InvalidCsv {
            table: table.to_string(),
            reason: reason.into(),
        }
    }

    pub(crate) fn import(format: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidImport {
            format,
            reason: reason.into(),
        }
    }
}

pub type Result<T> = std::result::Result<T, XsecError>;

fn format_unknown_process(query: &str, sqrt_s_gev: u32) -> String {
    if sqrt_s_gev == 0 {
        format!("unknown process '{query}'")
    } else {
        let tev = f64::from(sqrt_s_gev) / 1000.0;
        format!("unknown process '{query}' at sqrt_s={tev} TeV ({sqrt_s_gev} GeV)")
    }
}
