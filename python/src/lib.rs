#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};

use hep_xsec::cli::{about_json_value, run_cli_args};
use hep_xsec::diff::{diff_locks_with_options, DiffFormat};
use hep_xsec::export::{
    build_combine_from_ledger, build_combine_from_lock, export_bibtex, export_combine_datacard,
    export_combine_json, export_correctionlib_ledger, export_correctionlib_lock,
    export_correctionlib_reweight, export_fig_lock, export_fig_process_curve, export_ledger_csv,
    export_ledger_json, export_table_resolved, CombineOptions, FigOptions, LatexGroupBy,
    LatexOptions, LatexRounding, LatexTableFormat, LatexUnits, NuisancePreset,
};
use hep_xsec::import::{audit_table_against_lock_full, check_table_str, TableFormat};
use hep_xsec::provenance::{Derivation, DerivedOp, ExplainReport, UncDerivation};
use hep_xsec::{
    build_ledger, build_lock, export, plan_ledger_reweight_with_options,
    plan_reweight_with_options, AnalysisManifest, AsymRel, CorrelatedYieldShift, CrossSection,
    LedgerManifest, LedgerOptions, LedgerSample, LintDiagnostic, LintLevel, LintReport, LockFile,
    LockOptions, LockedSample, LookupOutcome, MatchMode, NormLedger, Pack, PackRegistry,
    ProvenanceSumTerm, ReweightEntry, ReweightKind, ReweightOptions, ReweightPlan, ReweightStatus,
    SignedNormPolicy, SqrtSGeV, SupersessionScope, SuppressedLint, TheoryUnc, TotalRule,
    UncComponent, XsecError, XsecUnit, YieldShift,
};
use pyo3::exceptions::{PyFileNotFoundError, PyKeyError, PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyAny, PyDict, PyList, PyMapping, PyTuple, PyType};

// ============================================================================
// Exception Hierarchy (zero unsafe, inherits from ValueError / KeyError)
// ============================================================================

struct ExceptionTypes {
    xsec_error: Py<PyType>,
    unknown_process: Py<PyType>,
    unknown_br: Py<PyType>,
    invalid_value: Py<PyType>,
    invalid_uncertainty: Py<PyType>,
    out_of_bounds: Py<PyType>,
    out_of_support: Py<PyType>,
    invalid_lock: Py<PyType>,
    invalid_ledger: Py<PyType>,
    ledger_lock_mismatch: Py<PyType>,
    invalid_reweight_plan: Py<PyType>,
    reweight_blocked: Py<PyType>,
    export_error: Py<PyType>,
    lint_denied: Py<PyType>,
    table_audit_error: Py<PyType>,
    lint_warning: Py<PyType>,
}

static EXCEPTIONS: PyOnceLock<ExceptionTypes> = PyOnceLock::new();

const EXCEPTIONS_PY_SRC: &std::ffi::CStr = cr#"
class XsecError(ValueError):
    """Base exception for all hep-xsec errors (inherits from ValueError)."""


class UnknownProcessError(XsecError, KeyError):
    """Raised when a requested process identifier or alias is not found."""

    def __str__(self):
        return BaseException.__str__(self)


class UnknownBranchingRatioError(XsecError, KeyError):
    """Raised when a requested branching-ratio identifier is not found."""

    def __str__(self):
        return BaseException.__str__(self)


class InvalidValueError(XsecError):
    """Raised when a numeric input or cross-section value violates physical constraints."""


class InvalidUncertaintyError(XsecError):
    """Raised when an uncertainty specification or combination is invalid."""


class OutOfBoundsError(XsecError):
    """Raised when a query lies outside tabulated grid bounds."""


class OutOfSupportError(XsecError):
    """Raised when a query lies outside the supported grid domain."""


class InvalidLockError(XsecError):
    """Raised when an xsec-lock/0 document fails parsing or SHA-256 verification."""


class InvalidLedgerError(XsecError):
    """Raised when an xsec-ledger/0 manifest or ledger fails validation or verification."""


class LedgerLockMismatchError(InvalidLedgerError):
    """Raised when a ledger's pinned lock_sha256 disagrees with the target lockfile."""


class InvalidReweightPlanError(XsecError):
    """Raised when an xsec-reweight/0 document fails parsing, SHA-256 verification, or validation."""


class ReweightBlockedError(XsecError):
    """Raised when a reweight export is blocked by one or more must_reskim samples."""

    def __init__(self, message="", *, blocked_samples=None):
        super().__init__(message)
        self.blocked_samples = list(blocked_samples) if blocked_samples is not None else []

    def __reduce__(self):
        return (self.__class__, self.args, {"blocked_samples": list(self.blocked_samples)})

    def __setstate__(self, state):
        state = state or {}
        self.blocked_samples = list(state.get("blocked_samples", []))


class ExportError(XsecError):
    """Raised when exporting to an external format fails."""


class LintDeniedError(XsecError):
    """Raised when lock or ledger compilation encounters denied lint diagnostics."""

    def __init__(self, message="", *, report=None):
        super().__init__(message)
        self.report = report

    def __reduce__(self):
        return (self.__class__, self.args, {"report": self.report})

    def __setstate__(self, state):
        state = state or {}
        self.report = state.get("report")


class TableAuditError(XsecError):
    """Raised when table checking or lockfile auditing detects errors or mismatches."""

    def __init__(self, message="", *, report=None):
        super().__init__(message)
        self.report = message if report is None else report

    def __reduce__(self):
        return (self.__class__, self.args, {"report": self.report})

    def __setstate__(self, state):
        state = state or {}
        self.report = state.get("report", "")


class XsecLintWarning(UserWarning):
    """Warning emitted for warn-level lint diagnostics during lock or ledger compilation."""
"#;

fn get_exception_type(ns: &Bound<'_, PyDict>, name: &str) -> PyResult<Py<PyType>> {
    let obj = ns
        .get_item(name)?
        .ok_or_else(|| PyValueError::new_err(format!("missing exception type '{name}'")))?;
    Ok(obj.cast_into::<PyType>()?.unbind())
}

fn exceptions(py: Python<'_>) -> PyResult<&'static ExceptionTypes> {
    EXCEPTIONS.get_or_try_init(py, || {
        let ns = PyDict::new(py);
        ns.set_item("__name__", "hep_xsec._hep_xsec")?;
        py.run(EXCEPTIONS_PY_SRC, Some(&ns), Some(&ns))?;
        Ok(ExceptionTypes {
            xsec_error: get_exception_type(&ns, "XsecError")?,
            unknown_process: get_exception_type(&ns, "UnknownProcessError")?,
            unknown_br: get_exception_type(&ns, "UnknownBranchingRatioError")?,
            invalid_value: get_exception_type(&ns, "InvalidValueError")?,
            invalid_uncertainty: get_exception_type(&ns, "InvalidUncertaintyError")?,
            out_of_bounds: get_exception_type(&ns, "OutOfBoundsError")?,
            out_of_support: get_exception_type(&ns, "OutOfSupportError")?,
            invalid_lock: get_exception_type(&ns, "InvalidLockError")?,
            invalid_ledger: get_exception_type(&ns, "InvalidLedgerError")?,
            ledger_lock_mismatch: get_exception_type(&ns, "LedgerLockMismatchError")?,
            invalid_reweight_plan: get_exception_type(&ns, "InvalidReweightPlanError")?,
            reweight_blocked: get_exception_type(&ns, "ReweightBlockedError")?,
            export_error: get_exception_type(&ns, "ExportError")?,
            lint_denied: get_exception_type(&ns, "LintDeniedError")?,
            table_audit_error: get_exception_type(&ns, "TableAuditError")?,
            lint_warning: get_exception_type(&ns, "XsecLintWarning")?,
        })
    })
}

fn map_err_py(py: Python<'_>, err: XsecError) -> PyErr {
    let msg = err.to_string();
    let Ok(exc) = exceptions(py) else {
        return PyValueError::new_err(msg);
    };
    match err {
        XsecError::UnknownProcess { .. } => {
            PyErr::from_type(exc.unknown_process.bind(py).clone(), (msg,))
        }
        XsecError::UnknownBranchingRatio { .. } => {
            PyErr::from_type(exc.unknown_br.bind(py).clone(), (msg,))
        }
        XsecError::InvalidValue { .. }
        | XsecError::NonPositiveCrossSection { .. }
        | XsecError::SignedNormalizationRequired
        | XsecError::InvalidSqrtS { .. }
        | XsecError::InvalidIdentifier { .. }
        | XsecError::NonMonotonicAxis { .. } => {
            PyErr::from_type(exc.invalid_value.bind(py).clone(), (msg,))
        }
        XsecError::InvalidUncertainty(_) | XsecError::UncorrelatedCrossPackSum { .. } => {
            PyErr::from_type(exc.invalid_uncertainty.bind(py).clone(), (msg,))
        }
        XsecError::OutOfBounds { .. } => {
            PyErr::from_type(exc.out_of_bounds.bind(py).clone(), (msg,))
        }
        XsecError::OutOfSupport { .. } => {
            PyErr::from_type(exc.out_of_support.bind(py).clone(), (msg,))
        }
        XsecError::InvalidLock(_) => PyErr::from_type(exc.invalid_lock.bind(py).clone(), (msg,)),
        XsecError::InvalidLedger(_) => {
            PyErr::from_type(exc.invalid_ledger.bind(py).clone(), (msg,))
        }
        XsecError::LedgerLockMismatch { .. } => {
            PyErr::from_type(exc.ledger_lock_mismatch.bind(py).clone(), (msg,))
        }
        XsecError::InvalidReweightPlan(_) => {
            PyErr::from_type(exc.invalid_reweight_plan.bind(py).clone(), (msg,))
        }
        XsecError::ReweightBlocked { samples, .. } => {
            let cls = exc.reweight_blocked.bind(py);
            let kwargs = PyDict::new(py);
            if kwargs.set_item("blocked_samples", samples).is_ok() {
                if let Ok(inst) = cls.call((msg.clone(),), Some(&kwargs)) {
                    return PyErr::from_value(inst);
                }
            }
            PyErr::from_type(cls.clone(), (msg,))
        }
        XsecError::ExportError(_) => PyErr::from_type(exc.export_error.bind(py).clone(), (msg,)),
        XsecError::LintDenied { .. } => PyErr::from_type(exc.lint_denied.bind(py).clone(), (msg,)),
        _ => PyErr::from_type(exc.xsec_error.bind(py).clone(), (msg,)),
    }
}

fn map_err(err: XsecError) -> PyErr {
    Python::attach(|py| map_err_py(py, err))
}

fn invalid_value_err(msg: impl Into<String>) -> PyErr {
    let msg = msg.into();
    Python::attach(|py| match exceptions(py) {
        Ok(exc) => PyErr::from_type(exc.invalid_value.bind(py).clone(), (msg,)),
        Err(_) => PyValueError::new_err(msg),
    })
}

fn invalid_reweight_plan_err(msg: impl Into<String>) -> PyErr {
    let msg = msg.into();
    Python::attach(|py| match exceptions(py) {
        Ok(exc) => PyErr::from_type(exc.invalid_reweight_plan.bind(py).clone(), (msg,)),
        Err(_) => PyValueError::new_err(msg),
    })
}

fn map_lock_parse_err(err: XsecError) -> PyErr {
    match err {
        XsecError::Json(e) => map_err(XsecError::InvalidLock(format!(
            "malformed lockfile JSON: {e}"
        ))),
        other => map_err(other),
    }
}

fn map_ledger_parse_err(err: XsecError) -> PyErr {
    match err {
        XsecError::Json(e) => map_err(XsecError::InvalidLedger(format!(
            "malformed ledger JSON: {e}"
        ))),
        other => map_err(other),
    }
}

fn map_reweight_parse_err(err: XsecError) -> PyErr {
    match err {
        XsecError::Json(e) => map_err(XsecError::InvalidReweightPlan(format!(
            "malformed reweight plan JSON: {e}"
        ))),
        XsecError::InvalidLock(msg) => map_err(XsecError::InvalidReweightPlan(msg)),
        XsecError::InvalidValue { .. } => map_err(XsecError::InvalidReweightPlan(err.to_string())),
        other => map_err(other),
    }
}

fn map_io_err(path: &Path, err: std::io::Error) -> PyErr {
    let msg = format!("{}: {err}", path.display());
    if err.kind() == std::io::ErrorKind::NotFound {
        PyFileNotFoundError::new_err(msg)
    } else {
        PyOSError::new_err(msg)
    }
}

// ============================================================================
// Deterministic Value Hashing (f64 -0.0 / NaN canonicalization) & Pickling
// ============================================================================

struct FnvHasher(u64);

impl FnvHasher {
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn write_u8(&mut self, v: u8) {
        self.write_bytes(&[v]);
    }

    fn write_u64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_i64(&mut self, v: i64) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }

    fn write_str(&mut self, s: &str) {
        self.write_u64(s.len() as u64);
        self.write_bytes(s.as_bytes());
    }

    fn write_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.write_u8(1);
                self.write_str(v);
            }
            None => self.write_u8(0),
        }
    }

    fn write_f64(&mut self, v: f64) {
        let bits = if v == 0.0 {
            0.0_f64.to_bits()
        } else if v.is_nan() {
            f64::NAN.to_bits()
        } else {
            v.to_bits()
        };
        self.write_u64(bits);
    }

    fn write_opt_f64(&mut self, v: Option<f64>) {
        match v {
            Some(x) => {
                self.write_u8(1);
                self.write_f64(x);
            }
            None => self.write_u8(0),
        }
    }

    fn write_json(&mut self, val: &serde_json::Value) {
        match val {
            serde_json::Value::Null => self.write_u8(0),
            serde_json::Value::Bool(b) => {
                self.write_u8(1);
                self.write_bool(*b);
            }
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    self.write_u8(2);
                    self.write_i64(i);
                } else if let Some(u) = n.as_u64() {
                    self.write_u8(3);
                    self.write_u64(u);
                } else if let Some(f) = n.as_f64() {
                    self.write_u8(4);
                    self.write_f64(f);
                } else {
                    self.write_u8(5);
                    self.write_str(&n.to_string());
                }
            }
            serde_json::Value::String(s) => {
                self.write_u8(6);
                self.write_str(s);
            }
            serde_json::Value::Array(items) => {
                self.write_u8(7);
                self.write_u64(items.len() as u64);
                for item in items {
                    self.write_json(item);
                }
            }
            serde_json::Value::Object(map) => {
                self.write_u8(8);
                self.write_u64(map.len() as u64);
                let mut entries: Vec<(&str, &serde_json::Value)> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                entries.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
                for (k, v) in entries {
                    self.write_str(k);
                    self.write_json(v);
                }
            }
        }
    }

    fn finish_isize(self) -> isize {
        let h = self.0 as isize;
        if h == -1 {
            -2
        } else {
            h
        }
    }
}

fn hash_tagged_json(tag: &str, val: &serde_json::Value) -> isize {
    let mut h = FnvHasher::new();
    h.write_str(tag);
    h.write_json(val);
    h.finish_isize()
}

fn reduce_via_json<'py>(
    py: Python<'py>,
    tag: &str,
    payload_json: String,
) -> PyResult<Bound<'py, PyTuple>> {
    let module = py.import("hep_xsec._hep_xsec")?;
    let unpickle = module.getattr("_unpickle")?;
    let args = (tag, payload_json).into_pyobject(py)?;
    (unpickle, args).into_pyobject(py)
}

// ============================================================================
// Enum & Conversion Helpers
// ============================================================================

fn total_rule_str(rule: TotalRule) -> &'static str {
    match rule {
        TotalRule::Quadrature => "quadrature",
        TotalRule::Linear => "linear",
        TotalRule::Envelope => "envelope",
        TotalRule::Given => "given",
        _ => "unknown",
    }
}

fn lint_level_str(level: LintLevel) -> &'static str {
    match level {
        LintLevel::Allow => "allow",
        LintLevel::Info => "info",
        LintLevel::Warn => "warn",
        LintLevel::Deny => "deny",
        _ => "unknown",
    }
}

fn derived_op_str(op: DerivedOp) -> &'static str {
    match op {
        DerivedOp::Sum => "sum",
        DerivedOp::Product => "product",
        DerivedOp::Scale => "scale",
        DerivedOp::OneMinus => "one_minus",
        DerivedOp::Ratio => "ratio",
        DerivedOp::LinearPlusQuadrature => "linear_plus_quadrature",
        DerivedOp::Sqrt => "sqrt",
        _ => "derived",
    }
}

fn supersession_scope_str(scope: &SupersessionScope) -> &'static str {
    match scope {
        SupersessionScope::All => "all",
        SupersessionScope::ProcessesOnly => "processes_only",
        SupersessionScope::BranchingRatiosOnly => "branching_ratios_only",
        SupersessionScope::Scoped { .. } => "scoped",
        _ => "unknown",
    }
}

fn parse_supersession_scope(raw: &str) -> PyResult<SupersessionScope> {
    match raw.to_ascii_lowercase().as_str() {
        "all" => Ok(SupersessionScope::All),
        "processes_only" => Ok(SupersessionScope::ProcessesOnly),
        "branching_ratios_only" => Ok(SupersessionScope::BranchingRatiosOnly),
        other => Err(invalid_value_err(format!(
            "invalid supersession scope '{other}' (expected 'all', 'processes_only', or 'branching_ratios_only')"
        ))),
    }
}

fn parse_match_mode(raw: &str) -> PyResult<MatchMode> {
    match raw.to_ascii_lowercase().as_str() {
        "name" => Ok(MatchMode::Name),
        "dataset" => Ok(MatchMode::Dataset),
        other => Err(invalid_value_err(format!(
            "invalid match_by '{other}' (expected 'name' or 'dataset')"
        ))),
    }
}

fn parse_nuisance_preset(raw: &str) -> PyResult<NuisancePreset> {
    match raw.to_ascii_lowercase().as_str() {
        "default" => Ok(NuisancePreset::Default),
        "cms-run3" | "cms_run3" => Ok(NuisancePreset::CmsRun3),
        "lhchwg" => Ok(NuisancePreset::Lhchwg),
        other => Err(invalid_value_err(format!(
            "invalid nuisance_preset '{other}' (expected 'default', 'cms-run3', or 'lhchwg')"
        ))),
    }
}

fn signed_norm_policy_str(policy: SignedNormPolicy) -> &'static str {
    match policy {
        SignedNormPolicy::AlgebraicSigned => "algebraic_signed",
        SignedNormPolicy::AbsoluteMagnitude => "absolute_magnitude",
        _ => "unknown",
    }
}

fn reweight_status_str(status: ReweightStatus) -> &'static str {
    match status {
        ReweightStatus::Unchanged => "unchanged",
        ReweightStatus::Safe => "safe",
        ReweightStatus::MustReskim => "must_reskim",
        _ => "unknown",
    }
}

fn reweight_kind_str(kind: ReweightKind) -> &'static str {
    match kind {
        ReweightKind::LockXsec => "lock_xsec",
        ReweightKind::LedgerWeight => "ledger_weight",
        _ => "unknown",
    }
}

fn parse_xsec_unit(raw: &str) -> PyResult<XsecUnit> {
    match raw.to_ascii_lowercase().as_str() {
        "pb" => Ok(XsecUnit::Pb),
        "fb" => Ok(XsecUnit::Fb),
        "nb" => Ok(XsecUnit::Nb),
        "mb" => Ok(XsecUnit::Mb),
        other => Err(invalid_value_err(format!(
            "invalid unit '{other}' (expected 'pb', 'fb', 'nb', or 'mb')"
        ))),
    }
}

fn extract_str_map(obj: Option<&Bound<'_, PyAny>>) -> PyResult<Option<BTreeMap<String, String>>> {
    let Some(any) = obj else {
        return Ok(None);
    };
    let mapping = any.cast::<PyMapping>()?;
    let items = mapping.items()?;
    let mut out = BTreeMap::new();
    for entry in items.iter() {
        let (k, v): (String, String) = entry.extract()?;
        out.insert(k, v);
    }
    Ok(Some(out))
}

#[allow(clippy::too_many_arguments)]
fn build_combine_options(
    bin_name: &str,
    signal_processes: Option<Vec<String>>,
    process_map: Option<&Bound<'_, PyAny>>,
    era_bins: bool,
    nuisance_only: bool,
    nuisance_preset: &str,
    nuisance_rename: Option<&Bound<'_, PyAny>>,
) -> PyResult<CombineOptions> {
    let preset = parse_nuisance_preset(nuisance_preset)?;
    let mut opts = CombineOptions::new()
        .with_bin_name(bin_name)
        .with_era_bins(era_bins)
        .with_nuisance_only(nuisance_only)
        .with_nuisance_preset(preset);
    if let Some(signals) = signal_processes {
        opts = opts.with_signal_processes(signals);
    }
    if let Some(pmap) = extract_str_map(process_map)? {
        opts = opts.with_process_map(pmap);
    }
    if let Some(renames) = extract_str_map(nuisance_rename)? {
        opts = opts.with_nuisance_rename(renames);
    }
    Ok(opts)
}

// ============================================================================
// Thread-safe one-time `XsecLintWarning` cache for unpinned edition auto-resolution
// ============================================================================

type AutoResolveWarnKey = (String, String, String, Vec<String>);

static AUTO_RESOLVE_WARNED: OnceLock<RwLock<BTreeSet<AutoResolveWarnKey>>> = OnceLock::new();

fn auto_resolve_warned_set() -> &'static RwLock<BTreeSet<AutoResolveWarnKey>> {
    AUTO_RESOLVE_WARNED.get_or_init(|| RwLock::new(BTreeSet::new()))
}

struct AutoResolveWarningInfo {
    query: String,
    pack_id: String,
    edition: String,
    slug: String,
    auto_resolved_from: Vec<String>,
}

fn maybe_warn_auto_resolved(py: Python<'_>, info: Option<AutoResolveWarningInfo>) -> PyResult<()> {
    let Some(info) = info else {
        return Ok(());
    };
    if info.auto_resolved_from.is_empty() {
        return Ok(());
    }
    let key = (
        info.query.clone(),
        info.pack_id.clone(),
        info.edition.clone(),
        info.auto_resolved_from.clone(),
    );
    {
        let set = auto_resolve_warned_set()
            .read()
            .map_err(|_| PyRuntimeError::new_err("auto-resolve warning cache poisoned"))?;
        if set.contains(&key) {
            return Ok(());
        }
    }
    let inserted = {
        let mut set = auto_resolve_warned_set()
            .write()
            .map_err(|_| PyRuntimeError::new_err("auto-resolve warning cache poisoned"))?;
        set.insert(key.clone())
    };
    if !inserted {
        return Ok(());
    }
    let msg = format!(
        "XS025 (EDITION_AUTO_RESOLVED): unpinned query '{}' auto-resolved to {}@{}:{} (filtered superseded edition(s): {}); pin '{}@{}:{}' to silence this warning",
        info.query,
        info.pack_id,
        info.edition,
        info.slug,
        info.auto_resolved_from.join(", "),
        info.pack_id,
        info.edition,
        info.slug
    );
    let exc = exceptions(py)?;
    let warnings_mod = py.import("warnings")?;
    let kwargs = PyDict::new(py);
    kwargs.set_item("stacklevel", 2)?;
    if let Err(err) =
        warnings_mod.call_method("warn", (msg, exc.lint_warning.bind(py)), Some(&kwargs))
    {
        if let Ok(mut set) = auto_resolve_warned_set().write() {
            set.remove(&key);
        }
        return Err(err);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_fig_options(
    unit: &str,
    experiment: &str,
    status: &str,
    log_x: bool,
    log_y: bool,
    split_components: bool,
    title: Option<String>,
    lumi_label: Option<String>,
    x_range: Option<(f64, f64)>,
    y_range: Option<(f64, f64)>,
    ratio_pad: bool,
) -> PyResult<FigOptions> {
    let mut opts = FigOptions::new()
        .with_unit(parse_xsec_unit(unit)?)
        .with_experiment(experiment)
        .with_status(status)
        .with_log_y(log_y)
        .with_split_components(split_components)
        .with_ratio_pad(ratio_pad);
    opts.log_x = log_x;
    if let Some(t) = title {
        opts = opts.with_title(t);
    }
    if let Some(l) = lumi_label {
        opts = opts.with_lumi_label(l);
    }
    if let Some((lo, hi)) = x_range {
        if !lo.is_finite() || !hi.is_finite() || lo >= hi {
            return Err(invalid_value_err(format!(
                "invalid x_range ({lo}, {hi}): requires finite min < max"
            )));
        }
        opts = opts.with_x_range(lo, hi);
    }
    if let Some((lo, hi)) = y_range {
        if !lo.is_finite() || !hi.is_finite() || lo >= hi {
            return Err(invalid_value_err(format!(
                "invalid y_range ({lo}, {hi}): requires finite min < max"
            )));
        }
        opts = opts.with_y_range(lo, hi);
    }
    Ok(opts)
}

fn cached_bundled_registry() -> PyResult<&'static PackRegistry> {
    static CACHE: OnceLock<std::result::Result<PackRegistry, String>> = OnceLock::new();
    let res = CACHE.get_or_init(|| hep_xsec::bundled_registry().map_err(|e| e.to_string()));
    match res {
        Ok(reg) => Ok(reg),
        Err(msg) => Err(invalid_value_err(msg.clone())),
    }
}

fn extract_params(params: Option<&Bound<'_, PyDict>>) -> PyResult<BTreeMap<String, f64>> {
    let mut param_map = BTreeMap::new();
    if let Some(kw) = params {
        for (k, v) in kw.iter() {
            let ks: String = k.extract()?;
            let vf: f64 = v.extract()?;
            param_map.insert(ks, vf);
        }
    }
    Ok(param_map)
}

fn unique_process_ids(pack: &Pack) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for p in &pack.processes {
        let id = p.id.to_string();
        if seen.insert(id.clone()) {
            out.push(id);
        }
    }
    out
}

fn unique_br_ids(pack: &Pack) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for br in &pack.branching_ratios {
        let id = br.id.to_string();
        if seen.insert(id.clone()) {
            out.push(id);
        }
    }
    out
}

fn json_to_py<'py>(py: Python<'py>, val: &serde_json::Value) -> PyResult<Bound<'py, PyAny>> {
    match val {
        serde_json::Value::Null => Ok(py.None().into_bound(py)),
        serde_json::Value::Bool(b) => Ok((*b).into_pyobject(py)?.to_owned().into_any()),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any())
            } else {
                Ok(n.to_string().into_pyobject(py)?.into_any())
            }
        }
        serde_json::Value::String(s) => Ok(s.into_pyobject(py)?.into_any()),
        serde_json::Value::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(json_to_py(py, item)?)?;
            }
            Ok(list.into_any())
        }
        serde_json::Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_to_py(py, v)?)?;
            }
            Ok(dict.into_any())
        }
    }
}

/// Validate that a pack- or manifest-referenced relative path cannot escape its base directory.
fn validate_relative_path(rel: &str, kind: &str) -> PyResult<PathBuf> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(invalid_value_err(format!(
            "disallowed {kind} path '{rel}': must be a non-empty relative path"
        )));
    }
    let p = Path::new(rel);
    if p.is_absolute()
        || p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(invalid_value_err(format!(
            "disallowed {kind} path '{rel}': must be a relative path without '..' or root/prefix components"
        )));
    }
    Ok(p.to_path_buf())
}

/// Extract `table` paths strictly from top-level `process[*].table` and `br[*].table`,
/// ignoring `x-*` extension maps.
fn collect_table_refs_from_json(value: &serde_json::Value) -> Vec<String> {
    let mut refs = BTreeSet::new();
    for section in ["process", "br"] {
        if let Some(items) = value.get(section).and_then(serde_json::Value::as_array) {
            for item in items {
                if let Some(rel) = item.get("table").and_then(serde_json::Value::as_str) {
                    refs.insert(rel.to_string());
                }
            }
        }
    }
    refs.into_iter().collect()
}

/// Extract `table` paths strictly from top-level `process[*].table` and `br[*].table`,
/// ignoring `x-*` extension maps.
fn collect_table_refs_from_toml(value: &toml::Value) -> Vec<String> {
    let mut refs = BTreeSet::new();
    for section in ["process", "br"] {
        if let Some(items) = value.get(section).and_then(toml::Value::as_array) {
            for item in items {
                if let Some(rel) = item.get("table").and_then(toml::Value::as_str) {
                    refs.insert(rel.to_string());
                }
            }
        }
    }
    refs.into_iter().collect()
}

fn load_sibling_tables(
    base_dir: &Path,
    table_refs: &[String],
) -> PyResult<BTreeMap<String, String>> {
    let mut tables = BTreeMap::new();
    for rel in table_refs {
        let rel_path = validate_relative_path(rel, "table")?;
        let full = base_dir.join(rel_path);
        match std::fs::read_to_string(&full) {
            Ok(content) => {
                tables.insert(rel.clone(), content);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Leave missing so `Pack::from_*_str` emits its canonical `InvalidCsv` error.
            }
            Err(err) => return Err(map_io_err(&full, err)),
        }
    }
    Ok(tables)
}

fn load_pack_from_file(path: &Path) -> PyResult<Pack> {
    let text = std::fs::read_to_string(path).map_err(|err| map_io_err(path, err))?;
    let base_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let is_json = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));

    if is_json {
        let table_refs = serde_json::from_str::<serde_json::Value>(&text)
            .map(|v| collect_table_refs_from_json(&v))
            .unwrap_or_default();
        let table_map = load_sibling_tables(base_dir, &table_refs)?;
        Pack::from_json_str(&text, |name| table_map.get(name).map(String::as_str)).map_err(map_err)
    } else {
        let table_refs = toml::from_str::<toml::Value>(&text)
            .map(|tv| collect_table_refs_from_toml(&tv))
            .unwrap_or_default();
        let table_map = load_sibling_tables(base_dir, &table_refs)?;
        Pack::from_toml_str(&text, |name| table_map.get(name).map(String::as_str)).map_err(map_err)
    }
}

// ============================================================================
// Provenance / ExplainReport helpers
// ============================================================================

fn extract_primary_source(deriv: &Derivation) -> Option<String> {
    match deriv {
        Derivation::Transcribed { source_key, .. } if !source_key.is_empty() => {
            Some(source_key.clone())
        }
        Derivation::UnitConversion { inner, .. } => extract_primary_source(inner),
        Derivation::Interpolated { lower, upper, .. } => {
            extract_primary_source(lower).or_else(|| extract_primary_source(upper))
        }
        Derivation::GeneratorAnchor { source, .. } if !source.is_empty() => Some(source.clone()),
        Derivation::Override { source, .. } if !source.is_empty() => Some(source.clone()),
        Derivation::Imported { importer, file, .. } => Some(format!("{importer}:{file}")),
        Derivation::Product { factors, .. } => factors
            .iter()
            .find(|f| f.role == "anchor")
            .and_then(|f| extract_primary_source(&f.node))
            .or_else(|| factors.iter().find_map(|f| extract_primary_source(&f.node))),
        Derivation::Derived { inputs, .. } => inputs.iter().find_map(extract_primary_source),
        Derivation::Sum { terms, .. } => terms.iter().find_map(extract_primary_source),
        _ => None,
    }
}

fn extract_primary_locator(deriv: &Derivation) -> Option<String> {
    match deriv {
        Derivation::Transcribed { locator, .. } => locator.clone(),
        Derivation::UnitConversion { inner, .. } => extract_primary_locator(inner),
        Derivation::Interpolated { lower, upper, .. } => {
            extract_primary_locator(lower).or_else(|| extract_primary_locator(upper))
        }
        Derivation::Imported { location, .. } => Some(location.clone()),
        Derivation::Product { factors, .. } => factors
            .iter()
            .find(|f| f.role == "anchor")
            .and_then(|f| extract_primary_locator(&f.node))
            .or_else(|| {
                factors
                    .iter()
                    .find_map(|f| extract_primary_locator(&f.node))
            }),
        Derivation::Derived { inputs, note, .. } => inputs
            .iter()
            .find_map(extract_primary_locator)
            .or_else(|| note.clone()),
        Derivation::Sum { terms, .. } => terms.iter().find_map(extract_primary_locator),
        Derivation::Override { base, .. } => base.as_deref().and_then(extract_primary_locator),
        _ => None,
    }
}

fn extract_primary_printed(deriv: &Derivation) -> Option<String> {
    match deriv {
        Derivation::Transcribed { printed, .. } => printed.clone(),
        Derivation::UnitConversion { inner, .. } => extract_primary_printed(inner),
        _ => None,
    }
}

fn format_entry_label(pack_id: &str, edition: &str, entry_id: &str) -> String {
    if pack_id.is_empty() {
        return entry_id.to_string();
    }
    let slug = entry_id.split_once(':').map(|(_, s)| s).unwrap_or(entry_id);
    if edition.is_empty() {
        format!("{pack_id}:{slug}")
    } else {
        format!("{pack_id}@{edition}:{slug}")
    }
}

fn missing_locator_note(pack_id: &str) -> String {
    if pack_id.is_empty() {
        "locator: not recorded".to_string()
    } else {
        format!("locator: not recorded in pack '{pack_id}'")
    }
}

struct PyVarRow {
    variable: String,
    value: f64,
    unit: Option<String>,
    origin: String,
    source: Option<String>,
    locator: Option<String>,
    printed: Option<String>,
}

fn collect_derivation_vars(deriv: &Derivation, rows: &mut Vec<PyVarRow>) {
    match deriv {
        Derivation::Transcribed {
            pack_id,
            edition,
            entry_id,
            coords,
            source_key,
            locator,
            printed,
            unit,
            value,
            ..
        } => {
            let mut name = format_entry_label(pack_id, edition, entry_id);
            if !coords.is_empty() {
                let coord_str: Vec<String> =
                    coords.iter().map(|(k, v)| format!("{k}={v}")).collect();
                let _ = write!(&mut name, "({})", coord_str.join(", "));
            }
            let origin = match locator {
                Some(loc) => {
                    let printed_part = printed
                        .as_deref()
                        .map(|p| format!(" (printed: {p})"))
                        .unwrap_or_default();
                    if source_key.is_empty() {
                        format!("{loc}{printed_part}")
                    } else {
                        format!("{source_key}: {loc}{printed_part}")
                    }
                }
                None => {
                    let missing = missing_locator_note(pack_id);
                    if source_key.is_empty() {
                        missing
                    } else {
                        format!("{source_key} ({missing})")
                    }
                }
            };
            rows.push(PyVarRow {
                variable: name,
                value: *value,
                unit: unit.map(|u| u.to_string()),
                origin,
                source: (!source_key.is_empty()).then(|| source_key.clone()),
                locator: locator.clone(),
                printed: printed.clone(),
            });
        }
        Derivation::Derived {
            pack_id,
            edition,
            entry_id,
            op,
            factor,
            inputs,
            note,
            unit,
            value,
            ..
        } => {
            if inputs.is_empty() {
                let op_str = derived_op_str(*op);
                let mut origin = format!("derived ({op_str}) in {pack_id}@{edition}");
                if let Some(fac) = factor {
                    let _ = write!(&mut origin, ", factor={fac}");
                }
                if let Some(n) = note {
                    let _ = write!(&mut origin, ": {n}");
                }
                rows.push(PyVarRow {
                    variable: format_entry_label(pack_id, edition, entry_id),
                    value: *value,
                    unit: unit.map(|u| u.to_string()),
                    origin,
                    source: None,
                    locator: note.clone(),
                    printed: None,
                });
            } else {
                for inp in inputs {
                    collect_derivation_vars(inp, rows);
                }
            }
        }
        Derivation::Interpolated { lower, upper, .. } => {
            collect_derivation_vars(lower, rows);
            collect_derivation_vars(upper, rows);
        }
        Derivation::Product { factors, .. } => {
            for f in factors {
                match &f.node {
                    Derivation::Transcribed {
                        pack_id,
                        source_key,
                        locator,
                        printed,
                        ..
                    } if pack_id.is_empty() && source_key.is_empty() => {
                        let origin = match (locator, printed) {
                            (Some(l), Some(p)) => format!("{l} (printed: {p})"),
                            (Some(l), None) => l.clone(),
                            (None, _) => format!("manifest factor ({})", f.role),
                        };
                        rows.push(PyVarRow {
                            variable: f.label.clone(),
                            value: f.node.value(),
                            unit: f.node.unit().map(|u| u.to_string()),
                            origin,
                            source: None,
                            locator: locator.clone(),
                            printed: printed.clone(),
                        });
                    }
                    other => collect_derivation_vars(other, rows),
                }
            }
        }
        Derivation::Sum { terms, .. } => {
            for t in terms {
                collect_derivation_vars(t, rows);
            }
        }
        Derivation::UnitConversion {
            from,
            to,
            factor,
            inner,
            ..
        } => {
            collect_derivation_vars(inner, rows);
            rows.push(PyVarRow {
                variable: format!("conv({from}->{to})"),
                value: *factor,
                unit: Some(format!("{to}/{from}")),
                origin: format!("exact SI unit conversion (1 {from} = {factor} {to})"),
                source: None,
                locator: None,
                printed: None,
            });
        }
        Derivation::GeneratorAnchor {
            sample,
            source,
            matching,
            includes,
            unit,
            value,
        } => {
            let inc_str = if includes.is_empty() {
                String::new()
            } else {
                let tags: Vec<String> = includes.iter().map(ToString::to_string).collect();
                format!(", includes=[{}]", tags.join(", "))
            };
            rows.push(PyVarRow {
                variable: format!("sigma_gen({sample})"),
                value: *value,
                unit: Some(unit.to_string()),
                origin: format!("generator anchor ({source}, matching={matching:?}{inc_str})"),
                source: Some(source.clone()),
                locator: None,
                printed: None,
            });
        }
        Derivation::Imported {
            pack_id,
            edition,
            entry_id,
            file,
            sha256,
            location,
            importer,
            transform,
            unit,
            value,
        } => {
            let short = &sha256[..sha256.len().min(12)];
            let mut origin =
                format!("imported via {importer} from {file} ({location}, sha256={short})");
            if let Some(tr) = transform {
                let _ = write!(&mut origin, " [{tr}]");
            }
            rows.push(PyVarRow {
                variable: format_entry_label(pack_id, edition, entry_id),
                value: *value,
                unit: unit.map(|u| u.to_string()),
                origin,
                source: Some(format!("{importer}:{file}")),
                locator: Some(location.clone()),
                printed: None,
            });
        }
        Derivation::Override {
            sample,
            reason,
            source,
            base,
            unit,
            value,
        } => {
            rows.push(PyVarRow {
                variable: format!("override({sample})"),
                value: *value,
                unit: Some(unit.to_string()),
                origin: format!("override ({source}): {reason}"),
                source: Some(source.clone()),
                locator: Some(reason.clone()),
                printed: None,
            });
            if let Some(b) = base {
                rows.push(PyVarRow {
                    variable: format!("base({sample}) [replaced]"),
                    value: b.value(),
                    unit: b.unit().map(|u| u.to_string()),
                    origin: "underlying pre-override calculation".to_string(),
                    source: extract_primary_source(b),
                    locator: extract_primary_locator(b),
                    printed: extract_primary_printed(b),
                });
            }
        }
        Derivation::Literal {
            label,
            unit_label,
            value,
            note,
        } => {
            rows.push(PyVarRow {
                variable: label.clone(),
                value: *value,
                unit: unit_label.clone(),
                origin: note
                    .clone()
                    .unwrap_or_else(|| "declared numeric input".to_string()),
                source: None,
                locator: note.clone(),
                printed: None,
            });
        }
        _ => {}
    }
}

enum RegistryRef<'a> {
    Static(&'static PackRegistry),
    Guarded(RwLockReadGuard<'a, PackRegistry>),
}

impl Deref for RegistryRef<'_> {
    type Target = PackRegistry;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Static(reg) => reg,
            Self::Guarded(guard) => guard,
        }
    }
}

fn resolve_optional_locks_registry<'a>(
    locks: &[&LockFile],
    registry: Option<&'a PyPackRegistry>,
) -> PyResult<Option<RegistryRef<'a>>> {
    if let Some(r) = registry {
        return Ok(Some(RegistryRef::Guarded(r.read_guard()?)));
    }
    let bundled = cached_bundled_registry()?;
    let all_bundled = locks
        .iter()
        .flat_map(|lock| lock.payload.packs.keys())
        .all(|pack_ed| {
            pack_ed
                .split_once('@')
                .is_some_and(|(id, ed)| bundled.get_pack(id, ed).is_some())
        });
    if all_bundled {
        Ok(Some(RegistryRef::Static(bundled)))
    } else {
        Ok(None)
    }
}

fn resolve_optional_lock_registry<'a>(
    lock: &LockFile,
    registry: Option<&'a PyPackRegistry>,
) -> PyResult<Option<RegistryRef<'a>>> {
    resolve_optional_locks_registry(&[lock], registry)
}

fn explain_locked_sample(
    sample: &LockedSample,
    lock: &LockFile,
    registry: Option<&PyPackRegistry>,
) -> PyResult<PyProvenance> {
    let reg = resolve_optional_lock_registry(lock, registry)?;
    let report = sample.explain(lock, reg.as_deref()).map_err(map_err)?;
    Ok(PyProvenance { inner: report })
}

fn lookup_outcome_to_py(out: LookupOutcome<'_>) -> PyResult<PyLookupResult> {
    let tot = out.eval.unc.total().map_err(map_err)?;
    let source = out.process.source.clone();

    let unc_deriv =
        Some(UncDerivation::from_theory_unc(&out.eval.unc, Vec::new()).map_err(map_err)?);
    let mut sources = BTreeMap::new();
    if let Some(src) = out.pack.sources.get(&out.process.source) {
        sources.insert(src.key.clone(), src.clone());
    }
    for mr in &out.process.method_refs {
        if let Some(src) = out.pack.sources.get(mr) {
            sources.insert(src.key.clone(), src.clone());
        }
    }
    let title = format!(
        "{}@{}:{}",
        out.pack.id, out.pack.edition, out.process.id.slug
    );
    let report = ExplainReport::from_derivation(
        title,
        Some(out.process.sqrt_s.tev()),
        out.eval.provenance,
        unc_deriv,
        sources,
        None,
        BTreeMap::new(),
    )
    .map_err(map_err)?;

    Ok(PyLookupResult {
        process: out.process.id.to_string(),
        edition: out.process.edition.clone(),
        sqrt_s_tev: out.process.sqrt_s.tev(),
        pb: out.eval.xsec.pb(),
        fb: out.eval.xsec.fb(),
        nb: out.eval.xsec.nb(),
        mb: out.eval.xsec.mb(),
        is_signed: out.eval.xsec.is_signed(),
        unc: PyTheoryUnc {
            inner: out.eval.unc,
        },
        unc_down_rel: tot.down,
        unc_up_rel: tot.up,
        order_label: out.process.order.label.clone(),
        exact_node: out.eval.exact_node,
        interp_err_pb: out.eval.interp_err_pb,
        refs: vec![source.clone()],
        source,
        provenance: PyProvenance { inner: report },
        auto_resolved_from: out.auto_resolved_from,
    })
}

// ============================================================================
// Core Value Classes (frozen, eq, deterministic __hash__, pickle __reduce__)
// ============================================================================

/// Typed cross section with enforced units and sign policy.
/// Exposes explicit unit accessors (`.pb`, `.fb`, `.nb`, `.mb`) only — intentionally has
/// no `.value` attribute and no `__float__` method.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "CrossSection")]
#[derive(Clone, PartialEq)]
struct PyCrossSection {
    inner: CrossSection,
}

#[pymethods]
impl PyCrossSection {
    #[classmethod]
    fn from_pb(_cls: &Bound<'_, PyType>, value: f64) -> PyResult<Self> {
        Ok(Self {
            inner: CrossSection::from_pb(value).map_err(map_err)?,
        })
    }

    #[classmethod]
    fn from_fb(_cls: &Bound<'_, PyType>, value: f64) -> PyResult<Self> {
        Ok(Self {
            inner: CrossSection::from_fb(value).map_err(map_err)?,
        })
    }

    #[classmethod]
    fn from_nb(_cls: &Bound<'_, PyType>, value: f64) -> PyResult<Self> {
        Ok(Self {
            inner: CrossSection::from_nb(value).map_err(map_err)?,
        })
    }

    #[classmethod]
    fn from_mb(_cls: &Bound<'_, PyType>, value: f64) -> PyResult<Self> {
        Ok(Self {
            inner: CrossSection::from_mb(value).map_err(map_err)?,
        })
    }

    #[classmethod]
    fn from_pb_signed(_cls: &Bound<'_, PyType>, value: f64) -> PyResult<Self> {
        Ok(Self {
            inner: CrossSection::from_unit_signed(value, XsecUnit::Pb).map_err(map_err)?,
        })
    }

    #[getter]
    fn pb(&self) -> f64 {
        self.inner.pb()
    }

    #[getter]
    fn fb(&self) -> f64 {
        self.inner.fb()
    }

    #[getter]
    fn nb(&self) -> f64 {
        self.inner.nb()
    }

    #[getter]
    fn mb(&self) -> f64 {
        self.inner.mb()
    }

    #[getter]
    fn is_signed(&self) -> bool {
        self.inner.is_signed()
    }

    fn __hash__(&self) -> isize {
        let mut h = FnvHasher::new();
        h.write_str("CrossSection");
        h.write_f64(self.inner.pb());
        h.write_bool(self.inner.is_signed());
        h.finish_isize()
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload =
            serde_json::to_string(&self.inner).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "CrossSection", payload)
    }

    fn __repr__(&self) -> String {
        if self.inner.is_signed() {
            format!("CrossSection(pb={:.6}, signed=True)", self.inner.pb())
        } else {
            format!("CrossSection(pb={:.6})", self.inner.pb())
        }
    }
}

/// Complete, self-verifying provenance and mathematical derivation report.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "Provenance")]
#[derive(Clone, PartialEq)]
struct PyProvenance {
    inner: ExplainReport,
}

#[pymethods]
impl PyProvenance {
    #[getter]
    fn source(&self) -> Option<String> {
        extract_primary_source(&self.inner.derivation)
            .or_else(|| self.inner.sources.keys().next().cloned())
    }

    #[getter]
    fn locator(&self) -> Option<String> {
        extract_primary_locator(&self.inner.derivation)
    }

    #[getter]
    fn printed(&self) -> Option<String> {
        extract_primary_printed(&self.inner.derivation)
    }

    #[getter]
    fn equation_latex(&self) -> String {
        self.inner
            .render_text()
            .lines()
            .find_map(|line| line.strip_prefix("LaTeX: "))
            .unwrap_or("")
            .to_string()
    }

    #[getter]
    fn variables<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let mut rows = Vec::new();
        collect_derivation_vars(&self.inner.derivation, &mut rows);
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let d = PyDict::new(py);
            d.set_item("variable", row.variable)?;
            d.set_item("value", row.value)?;
            d.set_item("unit", row.unit)?;
            d.set_item("origin", row.origin)?;
            d.set_item("source", row.source)?;
            d.set_item("locator", row.locator)?;
            d.set_item("printed", row.printed)?;
            out.push(d);
        }
        Ok(out)
    }

    #[getter]
    fn check_recomputed(&self) -> f64 {
        self.inner.check_recomputed
    }

    #[getter]
    fn check_exact(&self) -> bool {
        self.inner.check_exact
    }

    fn to_text(&self) -> String {
        self.inner.render_text()
    }

    fn to_latex(&self) -> String {
        self.inner.render_latex()
    }

    fn to_json(&self) -> PyResult<String> {
        self.inner.render_json().map_err(map_err)
    }

    fn __hash__(&self) -> isize {
        let val = serde_json::to_value(&self.inner).unwrap_or(serde_json::Value::Null);
        hash_tagged_json("Provenance", &val)
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload =
            serde_json::to_string(&self.inner).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "Provenance", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "Provenance(title={:?}, value={}, check_exact={})",
            self.inner.title, self.inner.value, self.inner.check_exact
        )
    }
}

/// Asymmetric relative uncertainty with non-negative fractional magnitudes (`down`, `up`).
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "AsymRel")]
#[derive(Clone, PartialEq)]
struct PyAsymRel {
    #[pyo3(get)]
    down: f64,
    #[pyo3(get)]
    up: f64,
}

impl From<AsymRel> for PyAsymRel {
    fn from(value: AsymRel) -> Self {
        Self {
            down: value.down,
            up: value.up,
        }
    }
}

#[pymethods]
impl PyAsymRel {
    #[new]
    fn new(down: f64, up: f64) -> PyResult<Self> {
        let inner = AsymRel::new(down, up).map_err(map_err)?;
        Ok(Self::from(inner))
    }

    fn to_combine_lnn(&self) -> PyResult<(f64, f64)> {
        AsymRel {
            down: self.down,
            up: self.up,
        }
        .to_combine_lnn()
        .map_err(map_err)
    }

    fn to_pyhf_normsys<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let ns = AsymRel {
            down: self.down,
            up: self.up,
        }
        .to_pyhf_normsys()
        .map_err(map_err)?;
        let d = PyDict::new(py);
        d.set_item("hi", ns.hi)?;
        d.set_item("lo", ns.lo)?;
        Ok(d)
    }

    fn __hash__(&self) -> isize {
        let mut h = FnvHasher::new();
        h.write_str("AsymRel");
        h.write_f64(self.down);
        h.write_f64(self.up);
        h.finish_isize()
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let cls = py.get_type::<Self>();
        (cls, (self.down, self.up)).into_pyobject(py)
    }

    fn __repr__(&self) -> String {
        format!("AsymRel(down={}, up={})", self.down, self.up)
    }
}

/// Single named relative uncertainty component with an optional correlation tag.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "UncComponent")]
#[derive(Clone, PartialEq)]
struct PyUncComponent {
    #[pyo3(get)]
    down: f64,
    #[pyo3(get)]
    up: f64,
    #[pyo3(get)]
    correlation: Option<String>,
}

impl From<&UncComponent> for PyUncComponent {
    fn from(value: &UncComponent) -> Self {
        Self {
            down: value.down,
            up: value.up,
            correlation: value.correlation.clone(),
        }
    }
}

#[pymethods]
impl PyUncComponent {
    #[new]
    #[pyo3(signature = (down, up, correlation = None))]
    fn new(down: f64, up: f64, correlation: Option<String>) -> PyResult<Self> {
        let inner = UncComponent::new(down, up, correlation).map_err(map_err)?;
        Ok(Self::from(&inner))
    }

    fn to_combine_lnn(&self) -> PyResult<(f64, f64)> {
        AsymRel {
            down: self.down,
            up: self.up,
        }
        .to_combine_lnn()
        .map_err(map_err)
    }

    fn to_pyhf_normsys<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let ns = AsymRel {
            down: self.down,
            up: self.up,
        }
        .to_pyhf_normsys()
        .map_err(map_err)?;
        let d = PyDict::new(py);
        d.set_item("hi", ns.hi)?;
        d.set_item("lo", ns.lo)?;
        Ok(d)
    }

    fn __hash__(&self) -> isize {
        let mut h = FnvHasher::new();
        h.write_str("UncComponent");
        h.write_f64(self.down);
        h.write_f64(self.up);
        h.write_opt_str(self.correlation.as_deref());
        h.finish_isize()
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let cls = py.get_type::<Self>();
        (cls, (self.down, self.up, self.correlation.clone())).into_pyobject(py)
    }

    fn __repr__(&self) -> String {
        format!(
            "UncComponent(down={}, up={}, correlation={:?})",
            self.down, self.up, self.correlation
        )
    }
}

/// Structured, asymmetric theoretical uncertainty with combination rule and component breakdown.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "TheoryUnc")]
#[derive(Clone, PartialEq)]
struct PyTheoryUnc {
    inner: TheoryUnc,
}

#[pymethods]
impl PyTheoryUnc {
    #[getter]
    fn total_rule(&self) -> &'static str {
        total_rule_str(self.inner.total_rule)
    }

    #[getter]
    fn total(&self) -> PyResult<PyAsymRel> {
        let tot = self.inner.total().map_err(map_err)?;
        Ok(PyAsymRel::from(tot))
    }

    #[getter]
    fn components<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (name, comp) in &self.inner.components {
            d.set_item(name, Py::new(py, PyUncComponent::from(comp))?)?;
        }
        Ok(d)
    }

    fn to_combine_lnn(&self) -> PyResult<(f64, f64)> {
        self.inner.to_combine_lnn().map_err(map_err)
    }

    fn to_pyhf_normsys<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let ns = self.inner.to_pyhf_normsys().map_err(map_err)?;
        let d = PyDict::new(py);
        d.set_item("hi", ns.hi)?;
        d.set_item("lo", ns.lo)?;
        Ok(d)
    }

    fn __hash__(&self) -> isize {
        let val = serde_json::to_value(&self.inner).unwrap_or(serde_json::Value::Null);
        hash_tagged_json("TheoryUnc", &val)
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload =
            serde_json::to_string(&self.inner).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "TheoryUnc", payload)
    }

    fn __repr__(&self) -> String {
        match self.inner.total() {
            Ok(tot) => format!(
                "TheoryUnc(total_rule={:?}, total=AsymRel(down={:.6}, up={:.6}), components={})",
                self.total_rule(),
                tot.down,
                tot.up,
                self.inner.components.len()
            ),
            Err(_) => format!(
                "TheoryUnc(total_rule={:?}, components={})",
                self.total_rule(),
                self.inner.components.len()
            ),
        }
    }
}

/// Typed cross-section lookup result.
/// Exposes explicit unit accessors (`.pb`, `.fb`, `.nb`, `.mb`) only — intentionally has
/// no `.value` attribute and no `__float__` method.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "LookupResult")]
#[derive(Clone, PartialEq)]
struct PyLookupResult {
    #[pyo3(get)]
    process: String,
    #[pyo3(get)]
    edition: String,
    #[pyo3(get)]
    sqrt_s_tev: f64,
    #[pyo3(get)]
    pb: f64,
    #[pyo3(get)]
    fb: f64,
    #[pyo3(get)]
    nb: f64,
    #[pyo3(get)]
    mb: f64,
    #[pyo3(get)]
    is_signed: bool,
    #[pyo3(get)]
    unc: PyTheoryUnc,
    #[pyo3(get)]
    unc_down_rel: f64,
    #[pyo3(get)]
    unc_up_rel: f64,
    #[pyo3(get)]
    order_label: String,
    #[pyo3(get)]
    exact_node: bool,
    #[pyo3(get)]
    interp_err_pb: Option<f64>,
    #[pyo3(get)]
    source: String,
    #[pyo3(get)]
    refs: Vec<String>,
    #[pyo3(get)]
    provenance: PyProvenance,
    #[pyo3(get)]
    auto_resolved_from: Vec<String>,
}

#[pymethods]
impl PyLookupResult {
    fn to_combine_lnn(&self) -> PyResult<(f64, f64)> {
        AsymRel {
            down: self.unc_down_rel,
            up: self.unc_up_rel,
        }
        .to_combine_lnn()
        .map_err(map_err)
    }

    fn to_pyhf_normsys<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let ns = AsymRel {
            down: self.unc_down_rel,
            up: self.unc_up_rel,
        }
        .to_pyhf_normsys()
        .map_err(map_err)?;
        let d = PyDict::new(py);
        d.set_item("hi", ns.hi)?;
        d.set_item("lo", ns.lo)?;
        Ok(d)
    }

    fn __hash__(&self) -> isize {
        let mut h = FnvHasher::new();
        h.write_str("LookupResult");
        h.write_str(&self.process);
        h.write_str(&self.edition);
        h.write_f64(self.sqrt_s_tev);
        h.write_f64(self.pb);
        h.write_f64(self.fb);
        h.write_f64(self.nb);
        h.write_f64(self.mb);
        h.write_bool(self.is_signed);
        h.write_json(&serde_json::to_value(&self.unc.inner).unwrap_or(serde_json::Value::Null));
        h.write_f64(self.unc_down_rel);
        h.write_f64(self.unc_up_rel);
        h.write_str(&self.order_label);
        h.write_bool(self.exact_node);
        h.write_opt_f64(self.interp_err_pb);
        h.write_str(&self.source);
        h.write_u64(self.refs.len() as u64);
        for r in &self.refs {
            h.write_str(r);
        }
        h.write_json(
            &serde_json::to_value(&self.provenance.inner).unwrap_or(serde_json::Value::Null),
        );
        h.write_u64(self.auto_resolved_from.len() as u64);
        for item in &self.auto_resolved_from {
            h.write_str(item);
        }
        h.finish_isize()
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let val = serde_json::json!({
            "process": self.process,
            "edition": self.edition,
            "sqrt_s_tev": self.sqrt_s_tev,
            "pb": self.pb,
            "fb": self.fb,
            "nb": self.nb,
            "mb": self.mb,
            "is_signed": self.is_signed,
            "unc": self.unc.inner,
            "unc_down_rel": self.unc_down_rel,
            "unc_up_rel": self.unc_up_rel,
            "order_label": self.order_label,
            "exact_node": self.exact_node,
            "interp_err_pb": self.interp_err_pb,
            "source": self.source,
            "refs": self.refs,
            "provenance": self.provenance.inner,
            "auto_resolved_from": self.auto_resolved_from,
        });
        let payload = serde_json::to_string(&val).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "LookupResult", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "LookupResult(process={:?}, edition={:?}, sqrt_s_tev={}, pb={:.6}, fb={:.3})",
            self.process, self.edition, self.sqrt_s_tev, self.pb, self.fb
        )
    }
}

/// Validated `xsec-pack/0` physics reference bundle (thread-safe under free-threaded CPython).
#[pyclass(frozen, module = "hep_xsec._hep_xsec", name = "Pack")]
struct PyPack {
    inner: RwLock<Pack>,
}

impl PyPack {
    fn read_guard(&self) -> PyResult<RwLockReadGuard<'_, Pack>> {
        self.inner
            .read()
            .map_err(|_| PyRuntimeError::new_err("Pack lock poisoned"))
    }

    fn write_guard(&self) -> PyResult<RwLockWriteGuard<'_, Pack>> {
        self.inner
            .write()
            .map_err(|_| PyRuntimeError::new_err("Pack lock poisoned"))
    }
}

#[pymethods]
impl PyPack {
    #[classmethod]
    #[pyo3(signature = (toml_str, tables = None))]
    fn from_toml_str(
        _cls: &Bound<'_, PyType>,
        toml_str: &str,
        tables: Option<BTreeMap<String, String>>,
    ) -> PyResult<Self> {
        let table_map = tables.unwrap_or_default();
        let pack = Pack::from_toml_str(toml_str, |name| table_map.get(name).map(String::as_str))
            .map_err(map_err)?;
        Ok(Self {
            inner: RwLock::new(pack),
        })
    }

    #[classmethod]
    #[pyo3(signature = (json_str, tables = None))]
    fn from_json_str(
        _cls: &Bound<'_, PyType>,
        json_str: &str,
        tables: Option<BTreeMap<String, String>>,
    ) -> PyResult<Self> {
        let table_map = tables.unwrap_or_default();
        let pack = Pack::from_json_str(json_str, |name| table_map.get(name).map(String::as_str))
            .map_err(map_err)?;
        Ok(Self {
            inner: RwLock::new(pack),
        })
    }

    /// Load a TOML or JSON pack file, resolving any referenced sibling CSV tables relative to its parent directory.
    #[classmethod]
    fn from_file(_cls: &Bound<'_, PyType>, path: PathBuf) -> PyResult<Self> {
        Ok(Self {
            inner: RwLock::new(load_pack_from_file(&path)?),
        })
    }

    #[getter]
    fn id(&self) -> PyResult<String> {
        Ok(self.read_guard()?.id.clone())
    }

    #[getter]
    fn edition(&self) -> PyResult<String> {
        Ok(self.read_guard()?.edition.clone())
    }

    #[getter]
    fn license(&self) -> PyResult<String> {
        Ok(self.read_guard()?.license.clone())
    }

    #[getter]
    fn content_sha256(&self) -> PyResult<String> {
        Ok(self.read_guard()?.content_sha256.clone())
    }

    #[getter]
    fn superseded_by(&self) -> PyResult<Option<String>> {
        Ok(self.read_guard()?.superseded_by.clone())
    }

    #[getter]
    fn supersession_scope(&self) -> PyResult<Option<&'static str>> {
        let guard = self.read_guard()?;
        Ok(guard
            .superseded_by
            .as_ref()
            .map(|_| supersession_scope_str(&guard.supersession_scope)))
    }

    #[pyo3(signature = (superseded_by, scope = "all"))]
    fn set_supersession(&self, superseded_by: &str, scope: &str) -> PyResult<()> {
        if superseded_by.trim().is_empty() {
            return Err(invalid_value_err(
                "superseded_by must be a non-empty string",
            ));
        }
        let parsed_scope = parse_supersession_scope(scope)?;
        let mut guard = self.write_guard()?;
        guard.superseded_by = Some(superseded_by.to_string());
        guard.supersession_scope = parsed_scope;
        Ok(())
    }

    #[getter]
    fn process_ids(&self) -> PyResult<Vec<String>> {
        let guard = self.read_guard()?;
        Ok(unique_process_ids(&guard))
    }

    #[getter]
    fn br_ids(&self) -> PyResult<Vec<String>> {
        let guard = self.read_guard()?;
        Ok(unique_br_ids(&guard))
    }

    fn __repr__(&self) -> PyResult<String> {
        let guard = self.read_guard()?;
        Ok(format!(
            "Pack(id={:?}, edition={:?}, processes={}, brs={})",
            guard.id,
            guard.edition,
            guard.processes.len(),
            guard.branching_ratios.len()
        ))
    }
}

/// In-memory registry of mounted `xsec-pack/0` packs (thread-safe under free-threaded CPython).
#[pyclass(frozen, module = "hep_xsec._hep_xsec", name = "PackRegistry")]
struct PyPackRegistry {
    inner: RwLock<PackRegistry>,
}

impl PyPackRegistry {
    fn read_guard(&self) -> PyResult<RwLockReadGuard<'_, PackRegistry>> {
        self.inner
            .read()
            .map_err(|_| PyRuntimeError::new_err("PackRegistry lock poisoned"))
    }

    fn write_guard(&self) -> PyResult<RwLockWriteGuard<'_, PackRegistry>> {
        self.inner
            .write()
            .map_err(|_| PyRuntimeError::new_err("PackRegistry lock poisoned"))
    }
}

struct PackMetadataSnapshot {
    id: String,
    edition: String,
    schema: String,
    license: String,
    content_sha256: String,
    superseded_by: Option<String>,
    supersession_scope: Option<&'static str>,
    sources: Vec<String>,
    process_count: usize,
    br_count: usize,
    process_ids: Vec<String>,
    br_ids: Vec<String>,
}

#[pymethods]
impl PyPackRegistry {
    #[classmethod]
    fn bundled(_cls: &Bound<'_, PyType>) -> PyResult<Self> {
        Ok(Self {
            inner: RwLock::new(cached_bundled_registry()?.clone()),
        })
    }

    #[classmethod]
    fn empty(_cls: &Bound<'_, PyType>) -> Self {
        Self {
            inner: RwLock::new(PackRegistry::new()),
        }
    }

    fn mount(&self, pack: &PyPack) -> PyResult<()> {
        let cloned = pack.read_guard()?.clone();
        let mut guard = self.write_guard()?;
        guard.mount(cloned).map_err(map_err)
    }

    #[pyo3(signature = (pack_id, edition, superseded_by, scope = "all"))]
    fn set_supersession(
        &self,
        pack_id: &str,
        edition: &str,
        superseded_by: &str,
        scope: &str,
    ) -> PyResult<()> {
        if superseded_by.trim().is_empty() {
            return Err(invalid_value_err(
                "superseded_by must be a non-empty string",
            ));
        }
        let parsed_scope = parse_supersession_scope(scope)?;
        let mut guard = self.write_guard()?;
        guard
            .set_supersession(pack_id, edition, superseded_by, parsed_scope)
            .map_err(map_err)
    }

    fn check_alias_uniqueness(&self) -> PyResult<()> {
        let guard = self.read_guard()?;
        guard.check_alias_uniqueness().map_err(map_err)
    }

    #[pyo3(signature = (process, *, sqrt_s, **params))]
    fn lookup(
        &self,
        py: Python<'_>,
        process: &str,
        sqrt_s: f64,
        params: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyLookupResult> {
        let e = SqrtSGeV::from_tev(sqrt_s).map_err(map_err)?;
        let param_map = extract_params(params)?;
        let (res, warn_info) = {
            let guard = self.read_guard()?;
            let out = guard.lookup(process, e, &param_map).map_err(map_err)?;
            let warn_info = (!out.auto_resolved_from.is_empty()).then(|| AutoResolveWarningInfo {
                query: process.to_string(),
                pack_id: out.pack.id.clone(),
                edition: out.pack.edition.clone(),
                slug: out.process.id.slug.clone(),
                auto_resolved_from: out.auto_resolved_from.clone(),
            });
            (lookup_outcome_to_py(out)?, warn_info)
        };
        maybe_warn_auto_resolved(py, warn_info)?;
        Ok(res)
    }

    #[pyo3(signature = (process, *, sqrt_s, **params))]
    fn explain_process(
        &self,
        py: Python<'_>,
        process: &str,
        sqrt_s: f64,
        params: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyProvenance> {
        let e = SqrtSGeV::from_tev(sqrt_s).map_err(map_err)?;
        let param_map = extract_params(params)?;
        let (report, warn_info) = {
            let guard = self.read_guard()?;
            let warn_info = guard
                .resolve_process_detailed(process, e, None)
                .ok()
                .and_then(|(pack, proc, auto)| {
                    (!auto.is_empty()).then(|| AutoResolveWarningInfo {
                        query: process.to_string(),
                        pack_id: pack.id.clone(),
                        edition: pack.edition.clone(),
                        slug: proc.id.slug.clone(),
                        auto_resolved_from: auto,
                    })
                });
            let report = guard
                .explain_process(process, e, &param_map)
                .map_err(map_err)?;
            (report, warn_info)
        };
        maybe_warn_auto_resolved(py, warn_info)?;
        Ok(PyProvenance { inner: report })
    }

    #[pyo3(signature = (br_id, **params))]
    fn explain_br(
        &self,
        py: Python<'_>,
        br_id: &str,
        params: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyProvenance> {
        let param_map = extract_params(params)?;
        let (report, warn_info) = {
            let guard = self.read_guard()?;
            let warn_info =
                guard
                    .resolve_br_detailed(br_id, None)
                    .ok()
                    .and_then(|(pack, br, auto)| {
                        (!auto.is_empty()).then(|| AutoResolveWarningInfo {
                            query: br_id.to_string(),
                            pack_id: pack.id.clone(),
                            edition: pack.edition.clone(),
                            slug: br.id.slug.clone(),
                            auto_resolved_from: auto,
                        })
                    });
            let report = guard.explain_br(br_id, &param_map).map_err(map_err)?;
            (report, warn_info)
        };
        maybe_warn_auto_resolved(py, warn_info)?;
        Ok(PyProvenance { inner: report })
    }

    fn about<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let val = {
            let guard = self.read_guard()?;
            about_json_value(&guard)
        };
        json_to_py(py, &val)
    }

    fn packs<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let snapshots: Vec<PackMetadataSnapshot> = {
            let guard = self.read_guard()?;
            guard
                .mounted_packs()
                .map(|pack| PackMetadataSnapshot {
                    id: pack.id.clone(),
                    edition: pack.edition.clone(),
                    schema: pack.schema.clone(),
                    license: pack.license.clone(),
                    content_sha256: pack.content_sha256.clone(),
                    superseded_by: pack.superseded_by.clone(),
                    supersession_scope: pack
                        .superseded_by
                        .as_ref()
                        .map(|_| supersession_scope_str(&pack.supersession_scope)),
                    sources: pack.sources.keys().cloned().collect(),
                    process_count: pack.processes.len(),
                    br_count: pack.branching_ratios.len(),
                    process_ids: unique_process_ids(pack),
                    br_ids: unique_br_ids(pack),
                })
                .collect()
        };
        let mut out = Vec::with_capacity(snapshots.len());
        for snap in snapshots {
            let d = PyDict::new(py);
            d.set_item("id", snap.id)?;
            d.set_item("edition", snap.edition)?;
            d.set_item("schema", snap.schema)?;
            d.set_item("license", snap.license)?;
            d.set_item("content_sha256", snap.content_sha256)?;
            d.set_item("superseded_by", snap.superseded_by)?;
            d.set_item("supersession_scope", snap.supersession_scope)?;
            d.set_item("sources", snap.sources)?;
            d.set_item("process_count", snap.process_count)?;
            d.set_item("br_count", snap.br_count)?;
            d.set_item("process_ids", snap.process_ids)?;
            d.set_item("br_ids", snap.br_ids)?;
            out.push(d);
        }
        Ok(out)
    }

    fn __len__(&self) -> PyResult<usize> {
        let guard = self.read_guard()?;
        Ok(guard.mounted_packs().count())
    }

    fn __repr__(&self) -> PyResult<String> {
        let count = self.read_guard()?.mounted_packs().count();
        Ok(format!("PackRegistry(packs={count})"))
    }
}

/// Single emitted lint diagnostic (`XS001`..`XS021`).
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "LintDiagnostic")]
#[derive(Clone, PartialEq, Eq)]
struct PyLintDiagnostic {
    #[pyo3(get)]
    code: String,
    #[pyo3(get)]
    rule: String,
    #[pyo3(get)]
    level: String,
    #[pyo3(get)]
    sample: Option<String>,
    #[pyo3(get)]
    message: String,
}

impl From<&LintDiagnostic> for PyLintDiagnostic {
    fn from(d: &LintDiagnostic) -> Self {
        Self {
            code: d.code.clone(),
            rule: d.rule.clone(),
            level: lint_level_str(d.level).to_string(),
            sample: d.sample.clone(),
            message: d.message.clone(),
        }
    }
}

#[pymethods]
impl PyLintDiagnostic {
    fn __hash__(&self) -> isize {
        let mut h = FnvHasher::new();
        h.write_str("LintDiagnostic");
        h.write_str(&self.code);
        h.write_str(&self.rule);
        h.write_str(&self.level);
        h.write_opt_str(self.sample.as_deref());
        h.write_str(&self.message);
        h.finish_isize()
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let val = serde_json::json!({
            "code": self.code,
            "rule": self.rule,
            "level": self.level,
            "sample": self.sample,
            "message": self.message,
        });
        let payload = serde_json::to_string(&val).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "LintDiagnostic", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "LintDiagnostic(code={:?}, rule={:?}, level={:?}, sample={:?}, message={:?})",
            self.code, self.rule, self.level, self.sample, self.message
        )
    }
}

/// Record of an explicitly suppressed diagnostic with its justification.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "SuppressedLint")]
#[derive(Clone, PartialEq, Eq)]
struct PySuppressedLint {
    #[pyo3(get)]
    code: String,
    #[pyo3(get)]
    rule: String,
    #[pyo3(get)]
    sample: String,
    #[pyo3(get)]
    reason: String,
}

impl From<&SuppressedLint> for PySuppressedLint {
    fn from(s: &SuppressedLint) -> Self {
        Self {
            code: s.code.clone(),
            rule: s.rule.clone(),
            sample: s.sample.clone(),
            reason: s.reason.clone(),
        }
    }
}

#[pymethods]
impl PySuppressedLint {
    fn __hash__(&self) -> isize {
        let mut h = FnvHasher::new();
        h.write_str("SuppressedLint");
        h.write_str(&self.code);
        h.write_str(&self.rule);
        h.write_str(&self.sample);
        h.write_str(&self.reason);
        h.finish_isize()
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let val = serde_json::json!({
            "code": self.code,
            "rule": self.rule,
            "sample": self.sample,
            "reason": self.reason,
        });
        let payload = serde_json::to_string(&val).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "SuppressedLint", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "SuppressedLint(code={:?}, rule={:?}, sample={:?}, reason={:?})",
            self.code, self.rule, self.sample, self.reason
        )
    }
}

/// Aggregated lint report produced during lock or ledger compilation.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "LintReport")]
#[derive(Clone, PartialEq, Eq)]
struct PyLintReport {
    inner: LintReport,
}

#[pymethods]
impl PyLintReport {
    #[getter]
    fn diagnostics(&self) -> Vec<PyLintDiagnostic> {
        self.inner
            .diagnostics
            .iter()
            .map(PyLintDiagnostic::from)
            .collect()
    }

    #[getter]
    fn suppressed(&self) -> Vec<PySuppressedLint> {
        self.inner
            .suppressed
            .iter()
            .map(PySuppressedLint::from)
            .collect()
    }

    #[getter]
    fn denied_count(&self) -> usize {
        self.inner.denied_count()
    }

    fn to_json(&self) -> PyResult<String> {
        self.inner
            .to_json_pretty()
            .map_err(|e| invalid_value_err(e.to_string()))
    }

    fn __hash__(&self) -> isize {
        let val = serde_json::to_value(&self.inner).unwrap_or(serde_json::Value::Null);
        hash_tagged_json("LintReport", &val)
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload =
            serde_json::to_string(&self.inner).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "LintReport", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "LintReport(diagnostics={}, suppressed={}, denied_count={})",
            self.inner.diagnostics.len(),
            self.inner.suppressed.len(),
            self.inner.denied_count()
        )
    }
}

/// Typed locked sample entry inside an `xsec-lock/0` catalog.
/// Exposes explicit unit accessors (`.pb`, `.fb`, `.nb`, `.mb`) only — intentionally has
/// no `.value` attribute and no `__float__` method.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "LockedSample")]
#[derive(Clone)]
struct PyLockedSample {
    inner: LockedSample,
    lock: Arc<LockFile>,
}

impl PartialEq for PyLockedSample {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner && self.lock.lock_sha256 == other.lock.lock_sha256
    }
}

#[pymethods]
impl PyLockedSample {
    #[getter]
    fn name(&self) -> &str {
        &self.inner.name
    }

    #[getter]
    fn dataset(&self) -> Option<&str> {
        self.inner.dataset.as_deref()
    }

    #[getter]
    fn campaign(&self) -> Option<&str> {
        self.inner.campaign.as_deref()
    }

    #[getter]
    fn sqrt_s_tev(&self) -> f64 {
        f64::from(self.inner.sqrt_s_gev) / 1000.0
    }

    #[getter]
    fn pb(&self) -> Option<f64> {
        self.inner.xsec_pb
    }

    #[getter]
    fn fb(&self) -> Option<f64> {
        self.inner
            .xsec_pb
            .map(|pb| pb / XsecUnit::Fb.to_pb_factor())
    }

    #[getter]
    fn nb(&self) -> Option<f64> {
        self.inner
            .xsec_pb
            .map(|pb| pb / XsecUnit::Nb.to_pb_factor())
    }

    #[getter]
    fn mb(&self) -> Option<f64> {
        self.inner
            .xsec_pb
            .map(|pb| pb / XsecUnit::Mb.to_pb_factor())
    }

    #[getter]
    fn unc(&self) -> Option<PyTheoryUnc> {
        self.inner
            .unc
            .as_ref()
            .cloned()
            .map(|inner| PyTheoryUnc { inner })
    }

    #[getter]
    fn process(&self) -> Option<&str> {
        self.inner.process.as_deref()
    }

    #[getter]
    fn order_label(&self) -> Option<&str> {
        self.inner.order.as_ref().map(|o| o.label.as_str())
    }

    #[getter]
    fn implied_k(&self) -> Option<f64> {
        self.inner.implied_k
    }

    #[getter]
    fn overridden(&self) -> bool {
        self.inner.overridden
    }

    #[getter]
    fn override_reason(&self) -> Option<&str> {
        self.inner.override_reason.as_deref()
    }

    #[getter]
    fn refs(&self) -> Vec<String> {
        self.inner.refs.clone()
    }

    #[getter]
    fn exact_node(&self) -> bool {
        self.inner.exact_node
    }

    #[getter]
    fn params<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, &v) in &self.inner.params {
            d.set_item(k, v)?;
        }
        Ok(d)
    }

    #[pyo3(signature = (registry = None))]
    fn explain(&self, registry: Option<&PyPackRegistry>) -> PyResult<PyProvenance> {
        explain_locked_sample(&self.inner, &self.lock, registry)
    }

    fn __hash__(&self) -> isize {
        let mut h = FnvHasher::new();
        h.write_str("LockedSample");
        h.write_str(&self.lock.lock_sha256);
        h.write_json(&serde_json::to_value(&self.inner).unwrap_or(serde_json::Value::Null));
        h.finish_isize()
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let lock_json = self.lock.to_canonical_json().map_err(map_err)?;
        let val = serde_json::json!({
            "lock_json": lock_json,
            "sample_name": self.inner.name,
        });
        let payload = serde_json::to_string(&val).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "LockedSample", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "LockedSample(name={:?}, sqrt_s_tev={}, pb={:?}, process={:?})",
            self.inner.name,
            self.sqrt_s_tev(),
            self.inner.xsec_pb,
            self.inner.process
        )
    }
}

/// ARC-frozen `xsec-lock/0` catalog verified by SHA-256.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "Catalog")]
#[derive(Clone, PartialEq)]
struct PyCatalog {
    lock: Arc<LockFile>,
}

impl PyCatalog {
    #[allow(clippy::too_many_arguments)]
    fn render_table(
        &self,
        format: &str,
        group_by: &str,
        units: &str,
        siunitx: bool,
        longtable: bool,
        caption: Option<String>,
        provenance_appendix: bool,
        rounding: &str,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<String> {
        let table_fmt = match format.to_ascii_lowercase().as_str() {
            "latex" | "tex" => LatexTableFormat::Latex,
            "markdown" | "md" => LatexTableFormat::Markdown,
            other => {
                return Err(invalid_value_err(format!(
                    "invalid table format '{other}' (expected 'latex' or 'markdown')"
                )))
            }
        };
        let group = match group_by.to_ascii_lowercase().as_str() {
            "era" => LatexGroupBy::Era,
            "process" => LatexGroupBy::Process,
            "none" => LatexGroupBy::None,
            other => {
                return Err(invalid_value_err(format!(
                    "invalid group_by '{other}' (expected 'era', 'process', or 'none')"
                )))
            }
        };
        let unit_mode = match units.to_ascii_lowercase().as_str() {
            "pb" => LatexUnits::Pb,
            "fb" => LatexUnits::Fb,
            "auto" => LatexUnits::Auto,
            other => {
                return Err(invalid_value_err(format!(
                    "invalid units '{other}' (expected 'pb', 'fb', or 'auto')"
                )))
            }
        };
        let rounding_mode = match rounding.to_ascii_lowercase().as_str() {
            "sigfig" | "sigfig2" => LatexRounding::SigFig2,
            "pdg" | "pdg354" => LatexRounding::Pdg354,
            other => {
                return Err(invalid_value_err(format!(
                    "invalid rounding '{other}' (expected 'sigfig' or 'pdg')"
                )))
            }
        };
        let mut opts = LatexOptions::new()
            .with_format(table_fmt)
            .with_group_by(group)
            .with_units(unit_mode)
            .with_rounding(rounding_mode)
            .with_siunitx(siunitx)
            .with_longtable(longtable)
            .with_provenance_appendix(provenance_appendix);
        opts.caption = caption;
        let reg = resolve_optional_lock_registry(&self.lock, registry)?;
        export_table_resolved(&self.lock, reg.as_deref(), &opts).map_err(map_err)
    }
}

#[pymethods]
impl PyCatalog {
    #[classmethod]
    fn from_lock(_cls: &Bound<'_, PyType>, path: PathBuf) -> PyResult<Self> {
        let text = std::fs::read_to_string(&path).map_err(|err| map_io_err(&path, err))?;
        let lock = LockFile::from_json_str(&text).map_err(map_lock_parse_err)?;
        Ok(Self {
            lock: Arc::new(lock),
        })
    }

    #[classmethod]
    fn from_lock_json(_cls: &Bound<'_, PyType>, json_str: &str) -> PyResult<Self> {
        let lock = LockFile::from_json_str(json_str).map_err(map_lock_parse_err)?;
        Ok(Self {
            lock: Arc::new(lock),
        })
    }

    #[getter]
    fn lock_sha256(&self) -> &str {
        &self.lock.lock_sha256
    }

    fn __getitem__(&self, sample_name: &str) -> PyResult<PyLockedSample> {
        match self.lock.payload.samples.get(sample_name) {
            Some(sample) => Ok(PyLockedSample {
                inner: sample.clone(),
                lock: Arc::clone(&self.lock),
            }),
            None => Err(PyKeyError::new_err(sample_name.to_string())),
        }
    }

    fn __contains__(&self, sample_name: &str) -> bool {
        self.lock.payload.samples.contains_key(sample_name)
    }

    fn __len__(&self) -> usize {
        self.lock.payload.samples.len()
    }

    fn sample_names(&self) -> Vec<String> {
        self.lock.payload.samples.keys().cloned().collect()
    }

    fn rows<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let mut out = Vec::with_capacity(self.lock.payload.samples.len());
        for s in self.lock.payload.samples.values() {
            let d = PyDict::new(py);
            d.set_item("name", &s.name)?;
            d.set_item("dataset", s.dataset.as_deref())?;
            d.set_item("campaign", s.campaign.as_deref())?;
            d.set_item("sqrt_s_tev", f64::from(s.sqrt_s_gev) / 1000.0)?;
            d.set_item("xsec_pb", s.xsec_pb)?;
            d.set_item(
                "xsec_fb",
                s.xsec_pb.map(|pb| pb / XsecUnit::Fb.to_pb_factor()),
            )?;
            d.set_item(
                "xsec_nb",
                s.xsec_pb.map(|pb| pb / XsecUnit::Nb.to_pb_factor()),
            )?;
            d.set_item(
                "xsec_mb",
                s.xsec_pb.map(|pb| pb / XsecUnit::Mb.to_pb_factor()),
            )?;
            let (unc_dn, unc_up) = match &s.unc {
                Some(u) => {
                    let t = u.total().map_err(map_err)?;
                    (Some(t.down), Some(t.up))
                }
                None => (None, None),
            };
            d.set_item("unc_down_rel", unc_dn)?;
            d.set_item("unc_up_rel", unc_up)?;
            d.set_item("process", s.process.as_deref())?;
            d.set_item("order_label", s.order.as_ref().map(|o| o.label.as_str()))?;
            d.set_item("exact_node", s.exact_node)?;
            d.set_item("implied_k", s.implied_k)?;
            d.set_item("overridden", s.overridden)?;
            d.set_item("override_reason", s.override_reason.as_deref())?;
            d.set_item("refs", &s.refs)?;
            let params_dict = PyDict::new(py);
            for (k, &v) in &s.params {
                params_dict.set_item(k, v)?;
            }
            d.set_item("params", params_dict)?;
            out.push(d);
        }
        Ok(out)
    }

    fn to_canonical_json(&self) -> PyResult<String> {
        self.lock.to_canonical_json().map_err(map_err)
    }

    fn to_pretty_json(&self) -> PyResult<String> {
        self.lock.to_pretty_json().map_err(map_err)
    }

    #[pyo3(signature = (registry = None))]
    fn export_json(&self, registry: Option<&PyPackRegistry>) -> PyResult<String> {
        match resolve_optional_lock_registry(&self.lock, registry)? {
            Some(reg) => export::export_json_resolved(&self.lock, &reg).map_err(map_err),
            None => export::export_json(&self.lock).map_err(map_err),
        }
    }

    #[pyo3(signature = (registry = None))]
    fn export_csv(&self, registry: Option<&PyPackRegistry>) -> PyResult<String> {
        match resolve_optional_lock_registry(&self.lock, registry)? {
            Some(reg) => export::export_csv_resolved(&self.lock, &reg).map_err(map_err),
            None => export::export_csv(&self.lock).map_err(map_err),
        }
    }

    #[pyo3(signature = (registry = None))]
    fn export_correctionlib(&self, registry: Option<&PyPackRegistry>) -> PyResult<String> {
        let reg = resolve_optional_lock_registry(&self.lock, registry)?;
        export_correctionlib_lock(&self.lock, reg.as_deref()).map_err(map_err)
    }

    #[pyo3(signature = (*, registry = None, datacard = false, bin_name = "ch1", signal_processes = None, process_map = None, era_bins = false, nuisance_only = false, nuisance_preset = "default", nuisance_rename = None))]
    #[allow(clippy::too_many_arguments)]
    fn export_combine(
        &self,
        registry: Option<&PyPackRegistry>,
        datacard: bool,
        bin_name: &str,
        signal_processes: Option<Vec<String>>,
        process_map: Option<&Bound<'_, PyAny>>,
        era_bins: bool,
        nuisance_only: bool,
        nuisance_preset: &str,
        nuisance_rename: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<String> {
        let opts = build_combine_options(
            bin_name,
            signal_processes,
            process_map,
            era_bins,
            nuisance_only,
            nuisance_preset,
            nuisance_rename,
        )?;
        if datacard && !opts.nuisance_only && opts.signal_processes.is_empty() {
            return Err(map_err(XsecError::ExportError(
                "Combine datacard export requires non-empty signal_processes unless nuisance_only=True"
                    .to_string(),
            )));
        }
        let reg = resolve_optional_lock_registry(&self.lock, registry)?;
        let cb = build_combine_from_lock(&self.lock, reg.as_deref(), &opts).map_err(map_err)?;
        if datacard {
            export_combine_datacard(&cb, &opts).map_err(map_err)
        } else {
            export_combine_json(&cb).map_err(map_err)
        }
    }

    #[pyo3(signature = (*, registry = None, unit = "pb", experiment = "none", status = "Theory", log_x = false, log_y = true, split_components = true, title = None, lumi_label = None, x_range = None, y_range = None, ratio_pad = false))]
    #[allow(clippy::too_many_arguments)]
    fn export_fig(
        &self,
        registry: Option<&PyPackRegistry>,
        unit: &str,
        experiment: &str,
        status: &str,
        log_x: bool,
        log_y: bool,
        split_components: bool,
        title: Option<String>,
        lumi_label: Option<String>,
        x_range: Option<(f64, f64)>,
        y_range: Option<(f64, f64)>,
        ratio_pad: bool,
    ) -> PyResult<String> {
        let opts = build_fig_options(
            unit,
            experiment,
            status,
            log_x,
            log_y,
            split_components,
            title,
            lumi_label,
            x_range,
            y_range,
            ratio_pad,
        )?;
        let reg = resolve_optional_lock_registry(&self.lock, registry)?;
        export_fig_lock(&self.lock, reg.as_deref(), &opts).map_err(map_err)
    }

    #[pyo3(signature = (*, format = "latex", group_by = "none", units = "auto", siunitx = false, longtable = false, caption = None, provenance_appendix = false, rounding = "sigfig", registry = None))]
    #[allow(clippy::too_many_arguments)]
    fn to_latex(
        &self,
        format: &str,
        group_by: &str,
        units: &str,
        siunitx: bool,
        longtable: bool,
        caption: Option<String>,
        provenance_appendix: bool,
        rounding: &str,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<String> {
        self.render_table(
            format,
            group_by,
            units,
            siunitx,
            longtable,
            caption,
            provenance_appendix,
            rounding,
            registry,
        )
    }

    #[pyo3(signature = (*, format = "latex", group_by = "none", units = "auto", siunitx = false, longtable = false, caption = None, provenance_appendix = false, rounding = "sigfig", registry = None))]
    #[allow(clippy::too_many_arguments)]
    fn table(
        &self,
        format: &str,
        group_by: &str,
        units: &str,
        siunitx: bool,
        longtable: bool,
        caption: Option<String>,
        provenance_appendix: bool,
        rounding: &str,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<String> {
        self.render_table(
            format,
            group_by,
            units,
            siunitx,
            longtable,
            caption,
            provenance_appendix,
            rounding,
            registry,
        )
    }

    fn to_bibtex(&self) -> String {
        export_bibtex(&self.lock)
    }

    #[pyo3(signature = (sample = None, registry = None))]
    fn explain<'py>(
        &self,
        py: Python<'py>,
        sample: Option<&str>,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<Bound<'py, PyAny>> {
        if let Some(name) = sample {
            let s = self
                .lock
                .payload
                .samples
                .get(name)
                .ok_or_else(|| PyKeyError::new_err(name.to_string()))?;
            let prov = explain_locked_sample(s, &self.lock, registry)?;
            return Ok(Py::new(py, prov)?.into_bound(py).into_any());
        }
        let mut parts = Vec::with_capacity(self.lock.payload.samples.len());
        for s in self.lock.payload.samples.values() {
            let prov = explain_locked_sample(s, &self.lock, registry)?;
            parts.push(prov.inner.render_text());
        }
        Ok(parts.join("\n").into_pyobject(py)?.into_any())
    }

    fn __hash__(&self) -> isize {
        let val = serde_json::to_value(&*self.lock).unwrap_or(serde_json::Value::Null);
        hash_tagged_json("Catalog", &val)
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload = self.lock.to_canonical_json().map_err(map_err)?;
        reduce_via_json(py, "Catalog", payload)
    }

    fn __repr__(&self) -> String {
        let short = &self.lock.lock_sha256[..12.min(self.lock.lock_sha256.len())];
        format!(
            "Catalog(samples={}, lock_sha256={short:?})",
            self.lock.payload.samples.len()
        )
    }
}

// ============================================================================
// Normalization Ledger (`xsec-ledger/0`) Classes
// ============================================================================

/// Asymmetric expected-yield variation pair (`down` and `up`).
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "YieldShift")]
#[derive(Clone, PartialEq)]
struct PyYieldShift {
    inner: YieldShift,
}

impl From<YieldShift> for PyYieldShift {
    fn from(inner: YieldShift) -> Self {
        Self { inner }
    }
}

#[pymethods]
impl PyYieldShift {
    #[getter]
    fn down_yield(&self) -> f64 {
        self.inner.down_yield
    }

    #[getter]
    fn up_yield(&self) -> f64 {
        self.inner.up_yield
    }

    #[getter]
    fn down_rel(&self) -> f64 {
        self.inner.down_rel
    }

    #[getter]
    fn up_rel(&self) -> f64 {
        self.inner.up_rel
    }

    fn __hash__(&self) -> isize {
        let mut h = FnvHasher::new();
        h.write_str("YieldShift");
        h.write_f64(self.inner.down_yield);
        h.write_f64(self.inner.up_yield);
        h.write_f64(self.inner.down_rel);
        h.write_f64(self.inner.up_rel);
        h.finish_isize()
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload =
            serde_json::to_string(&self.inner).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "YieldShift", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "YieldShift(down_yield={}, up_yield={}, down_rel={}, up_rel={})",
            self.inner.down_yield, self.inner.up_yield, self.inner.down_rel, self.inner.up_rel
        )
    }
}

/// Aggregated cross-sample correlated systematic yield shift for one correlation tag.
#[pyclass(
    frozen,
    eq,
    module = "hep_xsec._hep_xsec",
    name = "CorrelatedYieldShift"
)]
#[derive(Clone, PartialEq)]
struct PyCorrelatedYieldShift {
    inner: CorrelatedYieldShift,
}

impl From<&CorrelatedYieldShift> for PyCorrelatedYieldShift {
    fn from(value: &CorrelatedYieldShift) -> Self {
        Self {
            inner: value.clone(),
        }
    }
}

#[pymethods]
impl PyCorrelatedYieldShift {
    #[getter]
    fn tag(&self) -> &str {
        &self.inner.tag
    }

    #[getter]
    fn samples(&self) -> Vec<String> {
        self.inner.samples.clone()
    }

    #[getter]
    fn nominal_yield(&self) -> f64 {
        self.inner.nominal_yield
    }

    #[getter]
    fn down_yield(&self) -> f64 {
        self.inner.down_yield
    }

    #[getter]
    fn up_yield(&self) -> f64 {
        self.inner.up_yield
    }

    #[getter]
    fn down_abs(&self) -> f64 {
        self.inner.down_abs
    }

    #[getter]
    fn up_abs(&self) -> f64 {
        self.inner.up_abs
    }

    #[getter]
    fn down_rel(&self) -> f64 {
        self.inner.down_rel
    }

    #[getter]
    fn up_rel(&self) -> f64 {
        self.inner.up_rel
    }

    fn __hash__(&self) -> isize {
        let val = serde_json::to_value(&self.inner).unwrap_or(serde_json::Value::Null);
        hash_tagged_json("CorrelatedYieldShift", &val)
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload =
            serde_json::to_string(&self.inner).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "CorrelatedYieldShift", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "CorrelatedYieldShift(tag={:?}, samples={}, nominal_yield={:.6}, down_rel={:.6}, up_rel={:.6})",
            self.inner.tag,
            self.inner.samples.len(),
            self.inner.nominal_yield,
            self.inner.down_rel,
            self.inner.up_rel
        )
    }
}

/// One compiled, audited sample record inside a `NormLedger` (`xsec-ledger/0`).
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "LedgerSample")]
#[derive(Clone)]
struct PyLedgerSample {
    inner: LedgerSample,
    ledger: Arc<NormLedger>,
}

impl PartialEq for PyLedgerSample {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner && self.ledger.ledger_sha256 == other.ledger.ledger_sha256
    }
}

#[pymethods]
impl PyLedgerSample {
    #[getter]
    fn name(&self) -> &str {
        &self.inner.name
    }

    #[getter]
    fn era(&self) -> Option<&str> {
        self.inner.era.as_deref()
    }

    #[getter]
    fn campaign(&self) -> Option<&str> {
        self.inner.campaign.as_deref()
    }

    #[getter]
    fn sqrt_s_tev(&self) -> f64 {
        f64::from(self.inner.sqrt_s_gev) / 1000.0
    }

    #[getter]
    fn pb(&self) -> f64 {
        self.inner.xsec_pb
    }

    #[getter]
    fn fb(&self) -> f64 {
        self.inner.xsec_pb / XsecUnit::Fb.to_pb_factor()
    }

    #[getter]
    fn nb(&self) -> f64 {
        self.inner.xsec_pb / XsecUnit::Nb.to_pb_factor()
    }

    #[getter]
    fn mb(&self) -> f64 {
        self.inner.xsec_pb / XsecUnit::Mb.to_pb_factor()
    }

    #[getter]
    fn lumi_inv_pb(&self) -> f64 {
        self.inner.lumi_inv_pb
    }

    #[getter]
    fn lumi_inv_fb(&self) -> f64 {
        self.inner.lumi_inv_pb / 1000.0
    }

    #[getter]
    fn sum_gen_weights(&self) -> f64 {
        self.inner.sum_gen_weights
    }

    #[getter]
    fn n_events_raw(&self) -> u64 {
        self.inner.n_events_raw
    }

    #[getter]
    fn f_neg(&self) -> Option<f64> {
        self.inner.f_neg
    }

    #[getter]
    fn n_eff(&self) -> Option<f64> {
        self.inner.n_eff
    }

    #[getter]
    fn sum_gen_weights_sq(&self) -> Option<f64> {
        self.inner.sum_gen_weights_sq
    }

    #[getter]
    fn mc_stat_yield(&self) -> Option<f64> {
        self.inner.mc_stat_yield
    }

    #[getter]
    fn mc_stat_rel(&self) -> Option<f64> {
        self.inner.mc_stat_rel
    }

    #[getter]
    fn input_digest(&self) -> Option<&str> {
        self.inner.input_digest.as_deref()
    }

    #[getter]
    fn lumi_weight(&self) -> f64 {
        self.inner.lumi_weight.weight()
    }

    #[getter]
    fn expected_yield(&self) -> f64 {
        self.inner.expected_yield
    }

    #[getter]
    fn signed(&self) -> bool {
        self.inner.signed
    }

    #[getter]
    fn signed_norm_policy(&self) -> Option<&'static str> {
        self.inner.signed_norm_policy.map(signed_norm_policy_str)
    }

    #[getter]
    fn unc(&self) -> Option<PyTheoryUnc> {
        self.inner
            .unc
            .as_ref()
            .cloned()
            .map(|inner| PyTheoryUnc { inner })
    }

    #[getter]
    fn total_yield_shift(&self) -> Option<PyYieldShift> {
        self.inner.total_yield_shift.map(PyYieldShift::from)
    }

    #[getter]
    fn component_yield_shifts<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, &v) in &self.inner.component_yield_shifts {
            d.set_item(k, Py::new(py, PyYieldShift::from(v))?)?;
        }
        Ok(d)
    }

    #[getter]
    fn refs(&self) -> Vec<String> {
        self.inner.refs.clone()
    }

    #[pyo3(signature = (lock, registry = None))]
    fn explain(
        &self,
        lock: &PyCatalog,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<PyProvenance> {
        let reg = resolve_optional_lock_registry(&lock.lock, registry)?;
        let report = self
            .ledger
            .explain_sample(&self.inner.name, &lock.lock, reg.as_deref())
            .map_err(map_err)?;
        Ok(PyProvenance { inner: report })
    }

    #[pyo3(signature = (lock, registry = None))]
    fn explain_yield(
        &self,
        lock: &PyCatalog,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<PyProvenance> {
        let reg = resolve_optional_lock_registry(&lock.lock, registry)?;
        let report = self
            .ledger
            .explain_yield(&self.inner.name, &lock.lock, reg.as_deref())
            .map_err(map_err)?;
        Ok(PyProvenance { inner: report })
    }

    #[pyo3(signature = (lock = None, registry = None))]
    fn explain_mc_stat(
        &self,
        lock: Option<&PyCatalog>,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<PyProvenance> {
        let reg = match lock {
            Some(lf) => resolve_optional_lock_registry(&lf.lock, registry)?,
            None => None,
        };
        let report = self
            .ledger
            .explain_mc_stat(&self.inner.name, lock.map(|c| &*c.lock), reg.as_deref())
            .map_err(map_err)?;
        Ok(PyProvenance { inner: report })
    }

    fn __hash__(&self) -> isize {
        let mut h = FnvHasher::new();
        h.write_str("LedgerSample");
        h.write_str(&self.ledger.ledger_sha256);
        h.write_json(&serde_json::to_value(&self.inner).unwrap_or(serde_json::Value::Null));
        h.finish_isize()
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let ledger_json = self.ledger.to_canonical_json().map_err(map_err)?;
        let val = serde_json::json!({
            "ledger_json": ledger_json,
            "sample_name": self.inner.name,
        });
        let payload = serde_json::to_string(&val).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "LedgerSample", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "LedgerSample(name={:?}, lumi_weight={:.6e}, expected_yield={:.6})",
            self.inner.name,
            self.inner.lumi_weight.weight(),
            self.inner.expected_yield
        )
    }
}

/// Compiled, cryptographically pinned `xsec-ledger/0` normalization ledger.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "NormLedger")]
#[derive(Clone, PartialEq)]
struct PyNormLedger {
    ledger: Arc<NormLedger>,
}

#[pymethods]
impl PyNormLedger {
    #[classmethod]
    fn from_file(_cls: &Bound<'_, PyType>, path: PathBuf) -> PyResult<Self> {
        let text = std::fs::read_to_string(&path).map_err(|err| map_io_err(&path, err))?;
        let ledger = NormLedger::from_json_str(&text).map_err(map_ledger_parse_err)?;
        Ok(Self {
            ledger: Arc::new(ledger),
        })
    }

    #[classmethod]
    fn from_json(_cls: &Bound<'_, PyType>, json_str: &str) -> PyResult<Self> {
        let ledger = NormLedger::from_json_str(json_str).map_err(map_ledger_parse_err)?;
        Ok(Self {
            ledger: Arc::new(ledger),
        })
    }

    #[getter]
    fn ledger_sha256(&self) -> &str {
        &self.ledger.ledger_sha256
    }

    #[getter]
    fn lock_sha256(&self) -> &str {
        &self.ledger.payload.lock_sha256
    }

    #[getter]
    fn eras_inv_pb<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, &v) in &self.ledger.payload.eras_inv_pb {
            d.set_item(k, v)?;
        }
        Ok(d)
    }

    #[getter]
    fn total_expected_yield(&self) -> f64 {
        self.ledger.payload.total_expected_yield
    }

    #[getter]
    fn total_mc_stat_yield(&self) -> Option<f64> {
        self.ledger.payload.total_mc_stat_yield
    }

    #[getter]
    fn correlated_yield_shifts<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in &self.ledger.payload.correlated_yield_shifts {
            d.set_item(k, Py::new(py, PyCorrelatedYieldShift::from(v))?)?;
        }
        Ok(d)
    }

    #[getter]
    fn total_correlated_yield_shift(&self) -> Option<PyYieldShift> {
        self.ledger
            .payload
            .total_correlated_yield_shift
            .map(PyYieldShift::from)
    }

    #[getter]
    fn suppressed_lints(&self) -> Vec<PySuppressedLint> {
        self.ledger
            .payload
            .suppressed_lints
            .iter()
            .map(PySuppressedLint::from)
            .collect()
    }

    fn __getitem__(&self, sample_name: &str) -> PyResult<PyLedgerSample> {
        match self.ledger.payload.samples.get(sample_name) {
            Some(sample) => Ok(PyLedgerSample {
                inner: sample.clone(),
                ledger: Arc::clone(&self.ledger),
            }),
            None => Err(PyKeyError::new_err(sample_name.to_string())),
        }
    }

    fn sample(&self, sample_name: &str) -> PyResult<PyLedgerSample> {
        self.__getitem__(sample_name)
    }

    fn __contains__(&self, sample_name: &str) -> bool {
        self.ledger.payload.samples.contains_key(sample_name)
    }

    fn __len__(&self) -> usize {
        self.ledger.payload.samples.len()
    }

    fn sample_names(&self) -> Vec<String> {
        self.ledger.payload.samples.keys().cloned().collect()
    }

    fn rows<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let mut out = Vec::with_capacity(self.ledger.payload.samples.len());
        for s in self.ledger.payload.samples.values() {
            let d = PyDict::new(py);
            d.set_item("name", &s.name)?;
            d.set_item("era", s.era.as_deref())?;
            d.set_item("campaign", s.campaign.as_deref())?;
            d.set_item("sqrt_s_tev", f64::from(s.sqrt_s_gev) / 1000.0)?;
            d.set_item("xsec_pb", s.xsec_pb)?;
            d.set_item("lumi_inv_pb", s.lumi_inv_pb)?;
            d.set_item("sum_gen_weights", s.sum_gen_weights)?;
            d.set_item("n_events_raw", s.n_events_raw)?;
            d.set_item("f_neg", s.f_neg)?;
            d.set_item("n_eff", s.n_eff)?;
            d.set_item("sum_gen_weights_sq", s.sum_gen_weights_sq)?;
            d.set_item("mc_stat_yield", s.mc_stat_yield)?;
            d.set_item("mc_stat_rel", s.mc_stat_rel)?;
            d.set_item("input_digest", s.input_digest.as_deref())?;
            d.set_item("lumi_weight", s.lumi_weight.weight())?;
            d.set_item("expected_yield", s.expected_yield)?;
            d.set_item("signed", s.signed)?;
            d.set_item(
                "signed_norm_policy",
                s.signed_norm_policy.map(signed_norm_policy_str),
            )?;
            d.set_item("refs", &s.refs)?;
            out.push(d);
        }
        Ok(out)
    }

    fn verify_against_lock(&self, lock: &PyCatalog) -> PyResult<()> {
        self.ledger.verify_against_lock(&lock.lock).map_err(map_err)
    }

    fn to_canonical_json(&self) -> PyResult<String> {
        self.ledger.to_canonical_json().map_err(map_err)
    }

    fn to_pretty_json(&self) -> PyResult<String> {
        self.ledger.to_pretty_json().map_err(map_err)
    }

    fn export_json(&self) -> PyResult<String> {
        export_ledger_json(&self.ledger).map_err(map_err)
    }

    fn export_csv(&self) -> PyResult<String> {
        export_ledger_csv(&self.ledger).map_err(map_err)
    }

    fn export_correctionlib(&self) -> PyResult<String> {
        export_correctionlib_ledger(&self.ledger).map_err(map_err)
    }

    #[pyo3(signature = (*, datacard = false, bin_name = "ch1", signal_processes = None, process_map = None, era_bins = false, nuisance_only = false, nuisance_preset = "default", nuisance_rename = None))]
    #[allow(clippy::too_many_arguments)]
    fn export_combine(
        &self,
        datacard: bool,
        bin_name: &str,
        signal_processes: Option<Vec<String>>,
        process_map: Option<&Bound<'_, PyAny>>,
        era_bins: bool,
        nuisance_only: bool,
        nuisance_preset: &str,
        nuisance_rename: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<String> {
        let opts = build_combine_options(
            bin_name,
            signal_processes,
            process_map,
            era_bins,
            nuisance_only,
            nuisance_preset,
            nuisance_rename,
        )?;
        if datacard && !opts.nuisance_only && opts.signal_processes.is_empty() {
            return Err(map_err(XsecError::ExportError(
                "Combine datacard export requires non-empty signal_processes unless nuisance_only=True"
                    .to_string(),
            )));
        }
        let cb = build_combine_from_ledger(&self.ledger, &opts).map_err(map_err)?;
        if datacard {
            export_combine_datacard(&cb, &opts).map_err(map_err)
        } else {
            export_combine_json(&cb).map_err(map_err)
        }
    }

    #[pyo3(signature = (sample, lock, *, yield_mode = false, registry = None))]
    fn explain(
        &self,
        sample: &str,
        lock: &PyCatalog,
        yield_mode: bool,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<PyProvenance> {
        self.ledger
            .verify_against_lock(&lock.lock)
            .map_err(map_err)?;
        if !self.ledger.payload.samples.contains_key(sample)
            || !lock.lock.payload.samples.contains_key(sample)
        {
            return Err(PyKeyError::new_err(sample.to_string()));
        }
        let reg = resolve_optional_lock_registry(&lock.lock, registry)?;
        let report = if yield_mode {
            self.ledger
                .explain_yield(sample, &lock.lock, reg.as_deref())
                .map_err(map_err)?
        } else {
            self.ledger
                .explain_sample(sample, &lock.lock, reg.as_deref())
                .map_err(map_err)?
        };
        Ok(PyProvenance { inner: report })
    }

    #[pyo3(signature = (sample, lock, *, registry = None))]
    fn explain_yield(
        &self,
        sample: &str,
        lock: &PyCatalog,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<PyProvenance> {
        self.explain(sample, lock, true, registry)
    }

    #[pyo3(signature = (sample, lock = None, registry = None))]
    fn explain_mc_stat(
        &self,
        sample: &str,
        lock: Option<&PyCatalog>,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<PyProvenance> {
        if let Some(lf) = lock {
            self.ledger.verify_against_lock(&lf.lock).map_err(map_err)?;
        }
        if !self.ledger.payload.samples.contains_key(sample) {
            return Err(PyKeyError::new_err(sample.to_string()));
        }
        let reg = match lock {
            Some(lf) => resolve_optional_lock_registry(&lf.lock, registry)?,
            None => None,
        };
        let report = self
            .ledger
            .explain_mc_stat(sample, lock.map(|c| &*c.lock), reg.as_deref())
            .map_err(map_err)?;
        Ok(PyProvenance { inner: report })
    }

    fn __hash__(&self) -> isize {
        let val = serde_json::to_value(&*self.ledger).unwrap_or(serde_json::Value::Null);
        hash_tagged_json("NormLedger", &val)
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload = self.ledger.to_canonical_json().map_err(map_err)?;
        reduce_via_json(py, "NormLedger", payload)
    }

    fn __repr__(&self) -> String {
        let short = &self.ledger.ledger_sha256[..12.min(self.ledger.ledger_sha256.len())];
        format!(
            "NormLedger(samples={}, ledger_sha256={short:?})",
            self.ledger.payload.samples.len()
        )
    }
}

// ============================================================================
// Reweight Planner (`xsec-reweight/0`) Classes
// ============================================================================

/// Per-sample reweight factor and safety verdict.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "ReweightEntry")]
#[derive(Clone, PartialEq)]
struct PyReweightEntry {
    inner: ReweightEntry,
}

impl From<&ReweightEntry> for PyReweightEntry {
    fn from(entry: &ReweightEntry) -> Self {
        Self {
            inner: entry.clone(),
        }
    }
}

#[pymethods]
impl PyReweightEntry {
    #[getter]
    fn name(&self) -> &str {
        &self.inner.name
    }

    #[getter]
    fn old_name(&self) -> Option<&str> {
        self.inner.old_name.as_deref()
    }

    #[getter]
    fn status(&self) -> &'static str {
        reweight_status_str(self.inner.status)
    }

    #[getter]
    fn old_value(&self) -> Option<f64> {
        self.inner.old_value
    }

    #[getter]
    fn new_value(&self) -> Option<f64> {
        self.inner.new_value
    }

    #[getter]
    fn scale_factor(&self) -> Option<f64> {
        self.inner.scale_factor
    }

    #[getter]
    fn must_reskim(&self) -> bool {
        self.inner.must_reskim
    }

    #[getter]
    fn reasons<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let val = serde_json::to_value(&self.inner.reasons)
            .map_err(|e| invalid_value_err(e.to_string()))?;
        json_to_py(py, &val)
    }

    #[getter]
    fn old_refs(&self) -> Vec<String> {
        self.inner.old_refs.clone()
    }

    #[getter]
    fn new_refs(&self) -> Vec<String> {
        self.inner.new_refs.clone()
    }

    #[getter]
    fn notes(&self) -> Vec<String> {
        self.inner.notes.clone()
    }

    #[getter]
    fn acknowledged(&self) -> Vec<String> {
        self.inner.acknowledged.clone()
    }

    fn __hash__(&self) -> isize {
        let val = serde_json::to_value(&self.inner).unwrap_or(serde_json::Value::Null);
        hash_tagged_json("ReweightEntry", &val)
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload =
            serde_json::to_string(&self.inner).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "ReweightEntry", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "ReweightEntry(name={:?}, status={:?}, scale_factor={:?}, must_reskim={})",
            self.inner.name,
            self.status(),
            self.inner.scale_factor,
            self.inner.must_reskim
        )
    }
}

/// Complete, auditable reweight plan between two pinned snapshots (`xsec-reweight/0`).
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "ReweightPlan")]
#[derive(Clone, PartialEq)]
struct PyReweightPlan {
    plan: Arc<ReweightPlan>,
}

#[pymethods]
impl PyReweightPlan {
    #[classmethod]
    fn from_file(_cls: &Bound<'_, PyType>, path: PathBuf) -> PyResult<Self> {
        let text = std::fs::read_to_string(&path).map_err(|err| map_io_err(&path, err))?;
        let plan = parse_and_validate_reweight_plan(&text)?;
        Ok(Self {
            plan: Arc::new(plan),
        })
    }

    #[classmethod]
    fn from_json(_cls: &Bound<'_, PyType>, json_str: &str) -> PyResult<Self> {
        let plan = parse_and_validate_reweight_plan(json_str)?;
        Ok(Self {
            plan: Arc::new(plan),
        })
    }

    #[getter]
    fn schema(&self) -> &str {
        &self.plan.schema
    }

    #[getter]
    fn plan_sha256(&self) -> &str {
        &self.plan.plan_sha256
    }

    #[getter]
    fn kind(&self) -> &'static str {
        reweight_kind_str(self.plan.payload.kind)
    }

    #[getter]
    fn old_sha256(&self) -> &str {
        &self.plan.payload.old_sha256
    }

    #[getter]
    fn new_sha256(&self) -> &str {
        &self.plan.payload.new_sha256
    }

    #[getter]
    fn any_must_reskim(&self) -> bool {
        self.plan.payload.any_must_reskim
    }

    #[getter]
    fn blocked_samples(&self) -> Vec<String> {
        self.plan.payload.blocked_samples.clone()
    }

    #[getter]
    fn acknowledged(&self) -> Vec<String> {
        self.plan.payload.acknowledged.clone()
    }

    #[getter]
    fn entries<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in &self.plan.payload.entries {
            d.set_item(k, Py::new(py, PyReweightEntry::from(v))?)?;
        }
        Ok(d)
    }

    fn __getitem__(&self, sample_name: &str) -> PyResult<PyReweightEntry> {
        match self.plan.payload.entries.get(sample_name) {
            Some(entry) => Ok(PyReweightEntry::from(entry)),
            None => Err(PyKeyError::new_err(sample_name.to_string())),
        }
    }

    fn entry(&self, sample_name: &str) -> PyResult<PyReweightEntry> {
        self.__getitem__(sample_name)
    }

    fn __contains__(&self, sample_name: &str) -> bool {
        self.plan.payload.entries.contains_key(sample_name)
    }

    fn __len__(&self) -> usize {
        self.plan.payload.entries.len()
    }

    fn sample_names(&self) -> Vec<String> {
        self.plan.payload.entries.keys().cloned().collect()
    }

    fn to_text(&self) -> String {
        self.plan.format_text()
    }

    fn to_json(&self) -> PyResult<String> {
        self.plan.to_json_pretty().map_err(map_err)
    }

    #[pyo3(signature = (*, allow_partial = false))]
    fn to_csv(&self, allow_partial: bool) -> PyResult<String> {
        self.plan.to_csv(allow_partial).map_err(map_err)
    }

    #[pyo3(signature = (*, allow_partial = false))]
    fn export_correctionlib(&self, allow_partial: bool) -> PyResult<String> {
        export_correctionlib_reweight(&self.plan, allow_partial).map_err(map_err)
    }

    #[pyo3(signature = (sample, *, old_lock = None, new_lock = None, registry = None, old_registry = None, new_registry = None))]
    fn explain(
        &self,
        sample: &str,
        old_lock: Option<&PyCatalog>,
        new_lock: Option<&PyCatalog>,
        registry: Option<&PyPackRegistry>,
        old_registry: Option<&PyPackRegistry>,
        new_registry: Option<&PyPackRegistry>,
    ) -> PyResult<PyProvenance> {
        self.explain_sample(
            sample,
            old_lock,
            new_lock,
            registry,
            old_registry,
            new_registry,
        )
    }

    #[pyo3(signature = (sample, *, old_lock = None, new_lock = None, registry = None, old_registry = None, new_registry = None))]
    fn explain_sample(
        &self,
        sample: &str,
        old_lock: Option<&PyCatalog>,
        new_lock: Option<&PyCatalog>,
        registry: Option<&PyPackRegistry>,
        old_registry: Option<&PyPackRegistry>,
        new_registry: Option<&PyPackRegistry>,
    ) -> PyResult<PyProvenance> {
        self.plan.verify_hash().map_err(map_reweight_parse_err)?;
        if !self.plan.payload.entries.contains_key(sample) {
            return Err(PyKeyError::new_err(sample.to_string()));
        }
        let eff_old = old_registry.or(registry);
        let eff_new = new_registry.or(registry);
        let old_lf = old_lock.map(|c| &*c.lock);
        let new_lf = new_lock.map(|c| &*c.lock);

        let report = match (eff_old, eff_new) {
            (Some(a), Some(b)) if std::ptr::eq(a, b) => {
                let guard = a.read_guard()?;
                self.plan
                    .explain_sample_with_registries(
                        sample,
                        old_lf,
                        new_lf,
                        Some(&*guard),
                        Some(&*guard),
                    )
                    .map_err(map_err)?
            }
            (Some(a), Some(b)) => {
                if (std::ptr::from_ref(a) as usize) < (std::ptr::from_ref(b) as usize) {
                    let ga = a.read_guard()?;
                    let gb = b.read_guard()?;
                    self.plan
                        .explain_sample_with_registries(
                            sample,
                            old_lf,
                            new_lf,
                            Some(&*ga),
                            Some(&*gb),
                        )
                        .map_err(map_err)?
                } else {
                    let gb = b.read_guard()?;
                    let ga = a.read_guard()?;
                    self.plan
                        .explain_sample_with_registries(
                            sample,
                            old_lf,
                            new_lf,
                            Some(&*ga),
                            Some(&*gb),
                        )
                        .map_err(map_err)?
                }
            }
            (old_opt, new_opt) => {
                let old_reg = match (old_lf, old_opt) {
                    (_, Some(r)) => Some(RegistryRef::Guarded(r.read_guard()?)),
                    (Some(lf), None) => resolve_optional_lock_registry(lf, None)?,
                    (None, None) => None,
                };
                let new_reg = match (new_lf, new_opt) {
                    (_, Some(r)) => Some(RegistryRef::Guarded(r.read_guard()?)),
                    (Some(lf), None) => resolve_optional_lock_registry(lf, None)?,
                    (None, None) => None,
                };
                self.plan
                    .explain_sample_with_registries(
                        sample,
                        old_lf,
                        new_lf,
                        old_reg.as_deref(),
                        new_reg.as_deref(),
                    )
                    .map_err(map_err)?
            }
        };
        Ok(PyProvenance { inner: report })
    }

    fn __hash__(&self) -> isize {
        let val = serde_json::to_value(&*self.plan).unwrap_or(serde_json::Value::Null);
        hash_tagged_json("ReweightPlan", &val)
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let payload =
            serde_json::to_string(&*self.plan).map_err(|e| invalid_value_err(e.to_string()))?;
        reduce_via_json(py, "ReweightPlan", payload)
    }

    fn __repr__(&self) -> String {
        format!(
            "ReweightPlan(kind={:?}, entries={}, any_must_reskim={})",
            self.kind(),
            self.plan.payload.entries.len(),
            self.plan.payload.any_must_reskim
        )
    }
}

// ============================================================================
// Private Unpickle Dispatcher (all pickle protocols 0..=5)
// ============================================================================

fn json_str_field<'a>(obj: &'a serde_json::Value, key: &str) -> PyResult<&'a str> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid_value_err(format!("malformed pickle payload: missing '{key}'")))
}

fn json_f64_field(obj: &serde_json::Value, key: &str) -> PyResult<f64> {
    obj.get(key)
        .and_then(serde_json::Value::as_f64)
        .ok_or_else(|| invalid_value_err(format!("malformed pickle payload: missing '{key}'")))
}

fn json_bool_field(obj: &serde_json::Value, key: &str) -> PyResult<bool> {
    obj.get(key)
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| invalid_value_err(format!("malformed pickle payload: missing '{key}'")))
}

fn approx_eq_rel(actual: f64, expected: f64, rel_tol: f64) -> bool {
    actual.is_finite()
        && expected.is_finite()
        && (actual - expected).abs() <= rel_tol * actual.abs().max(expected.abs()).max(1e-30)
}

fn validate_explain_report(inner: &ExplainReport) -> PyResult<()> {
    if let Some(e) = inner.sqrt_s_tev {
        SqrtSGeV::from_tev(e).map_err(map_err)?;
    }
    if !inner.value.is_finite() || !inner.check_recomputed.is_finite() {
        return Err(invalid_value_err(
            "malformed Provenance pickle: value and check_recomputed must be finite",
        ));
    }
    let deriv_val = inner.derivation.value();
    if !deriv_val.is_finite()
        || (inner.value - deriv_val).abs() > 1e-12 * inner.value.abs().max(1.0)
        || !approx_eq_rel(inner.value, deriv_val, 1e-12)
    {
        return Err(invalid_value_err(format!(
            "malformed Provenance pickle: value ({}) disagrees with derivation.value() ({deriv_val})",
            inner.value
        )));
    }
    if let Some(u) = &inner.unc {
        AsymRel::new(u.total_down_rel, u.total_up_rel).map_err(map_err)?;
        for (dn, up, _) in u.components.values() {
            AsymRel::new(*dn, *up).map_err(map_err)?;
        }
    }
    let _ = inner.derivation.recompute_value().map_err(map_err)?;
    let rebuilt = ExplainReport::from_derivation(
        inner.title.clone(),
        inner.sqrt_s_tev,
        inner.derivation.clone(),
        inner.unc.clone(),
        inner.sources.clone(),
        inner.lock_sha256.clone(),
        inner.locked_packs.clone(),
    )
    .map_err(map_err)?;
    if rebuilt.unit != inner.unit {
        return Err(invalid_value_err(
            "malformed Provenance pickle: unit disagrees with derivation",
        ));
    }
    if !approx_eq_rel(inner.check_recomputed, rebuilt.check_recomputed, 1e-12) {
        return Err(invalid_value_err(format!(
            "malformed Provenance pickle: check_recomputed ({}) disagrees with recomputed derivation ({})",
            inner.check_recomputed, rebuilt.check_recomputed
        )));
    }
    if rebuilt.check_exact != inner.check_exact {
        return Err(invalid_value_err(format!(
            "malformed Provenance pickle: check_exact ({}) disagrees with derivation verification ({})",
            inner.check_exact, rebuilt.check_exact
        )));
    }
    Ok(())
}

fn validate_yield_shift(inner: &YieldShift) -> PyResult<()> {
    if !inner.down_yield.is_finite()
        || !inner.up_yield.is_finite()
        || !inner.down_rel.is_finite()
        || !inner.up_rel.is_finite()
    {
        return Err(invalid_value_err(
            "malformed YieldShift pickle: all float fields must be finite",
        ));
    }
    if inner.down_rel < 0.0 || inner.up_rel < 0.0 {
        return Err(invalid_value_err(format!(
            "malformed YieldShift pickle: down_rel ({}) and up_rel ({}) must be >= 0",
            inner.down_rel, inner.up_rel
        )));
    }
    Ok(())
}

fn validate_correlated_yield_shift(inner: &CorrelatedYieldShift) -> PyResult<()> {
    if inner.tag.trim().is_empty() {
        return Err(invalid_value_err(
            "malformed CorrelatedYieldShift pickle: tag must be non-empty",
        ));
    }
    if !inner.nominal_yield.is_finite()
        || !inner.down_yield.is_finite()
        || !inner.up_yield.is_finite()
        || !inner.down_abs.is_finite()
        || !inner.up_abs.is_finite()
        || !inner.down_rel.is_finite()
        || !inner.up_rel.is_finite()
    {
        return Err(invalid_value_err(
            "malformed CorrelatedYieldShift pickle: all float fields must be finite",
        ));
    }
    if inner.down_abs < 0.0 || inner.up_abs < 0.0 || inner.down_rel < 0.0 || inner.up_rel < 0.0 {
        return Err(invalid_value_err(
            "malformed CorrelatedYieldShift pickle: down_abs, up_abs, down_rel, and up_rel must be >= 0",
        ));
    }
    let dn_scale = inner
        .nominal_yield
        .abs()
        .max(inner.down_yield.abs())
        .max(inner.down_abs)
        .max(1e-30);
    if ((inner.down_yield - inner.nominal_yield).abs() - inner.down_abs).abs() > 1e-9 * dn_scale {
        return Err(invalid_value_err(
            "malformed CorrelatedYieldShift pickle: down_abs disagrees with |down_yield - nominal_yield|",
        ));
    }
    let up_scale = inner
        .nominal_yield
        .abs()
        .max(inner.up_yield.abs())
        .max(inner.up_abs)
        .max(1e-30);
    if ((inner.up_yield - inner.nominal_yield).abs() - inner.up_abs).abs() > 1e-9 * up_scale {
        return Err(invalid_value_err(
            "malformed CorrelatedYieldShift pickle: up_abs disagrees with |up_yield - nominal_yield|",
        ));
    }
    let denom = inner.nominal_yield.abs();
    if denom > 0.0 {
        if !approx_eq_rel(inner.down_rel, inner.down_abs / denom, 1e-9)
            || !approx_eq_rel(inner.up_rel, inner.up_abs / denom, 1e-9)
        {
            return Err(invalid_value_err(
                "malformed CorrelatedYieldShift pickle: down_rel/up_rel disagree with down_abs/up_abs / |nominal_yield|",
            ));
        }
    } else if inner.down_rel != 0.0 || inner.up_rel != 0.0 {
        return Err(invalid_value_err(
            "malformed CorrelatedYieldShift pickle: down_rel/up_rel must be 0 when nominal_yield == 0",
        ));
    }
    Ok(())
}

fn validate_reweight_entry_strict(inner: &ReweightEntry) -> PyResult<()> {
    if inner.name.trim().is_empty() {
        return Err(invalid_reweight_plan_err(
            "reweight entry 'name' must be non-empty",
        ));
    }
    if let Some(old_name) = &inner.old_name {
        if old_name.trim().is_empty() {
            return Err(invalid_reweight_plan_err(
                "reweight entry 'old_name' must be non-empty when present",
            ));
        }
    }
    inner.validate().map_err(map_reweight_parse_err)?;
    if inner.must_reskim {
        if inner.reasons.is_empty() {
            return Err(invalid_reweight_plan_err(format!(
                "reweight entry '{}' is must_reskim=true but carries no reasons",
                inner.name
            )));
        }
    } else {
        if !inner.reasons.is_empty() {
            return Err(invalid_reweight_plan_err(format!(
                "reweight entry '{}' is not must_reskim but carries reskim reasons",
                inner.name
            )));
        }
        if let (Some(ov), Some(nv), Some(sf)) =
            (inner.old_value, inner.new_value, inner.scale_factor)
        {
            if ov == 0.0 || !approx_eq_rel(sf, nv / ov, 1e-9) {
                return Err(invalid_reweight_plan_err(format!(
                    "reweight entry '{}' scale_factor ({sf}) disagrees with new_value / old_value ({nv} / {ov})",
                    inner.name
                )));
            }
        }
        if inner.status == ReweightStatus::Unchanged {
            if let Some(sf) = inner.scale_factor {
                if (sf - 1.0).abs() > 1e-9 {
                    return Err(invalid_reweight_plan_err(format!(
                        "reweight entry '{}' has status='unchanged' but scale_factor={sf}",
                        inner.name
                    )));
                }
            }
        }
        if let (Some(d), Some(sf)) = (&inner.derivation, inner.scale_factor) {
            if !approx_eq_rel(sf, d.value(), 1e-9) {
                return Err(invalid_reweight_plan_err(format!(
                    "reweight entry '{}' scale_factor ({sf}) disagrees with derivation value ({})",
                    inner.name,
                    d.value()
                )));
            }
        }
    }
    Ok(())
}

fn parse_and_validate_reweight_plan(json_str: &str) -> PyResult<ReweightPlan> {
    let plan = ReweightPlan::from_json_str(json_str).map_err(map_reweight_parse_err)?;
    for entry in plan.payload.entries.values() {
        validate_reweight_entry_strict(entry)?;
    }
    Ok(plan)
}

#[pyfunction]
fn _unpickle(py: Python<'_>, tag: &str, payload_json: &str) -> PyResult<Py<PyAny>> {
    match tag {
        "CrossSection" => {
            let inner: CrossSection =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            Ok(Py::new(py, PyCrossSection { inner })?.into_any())
        }
        "TheoryUnc" => {
            let inner: TheoryUnc =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            inner.validate().map_err(map_err)?;
            Ok(Py::new(py, PyTheoryUnc { inner })?.into_any())
        }
        "Provenance" => {
            let inner: ExplainReport =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            validate_explain_report(&inner)?;
            Ok(Py::new(py, PyProvenance { inner })?.into_any())
        }
        "LookupResult" => {
            let v: serde_json::Value =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            let process = json_str_field(&v, "process")?.to_string();
            let edition = json_str_field(&v, "edition")?.to_string();
            if process.trim().is_empty() || edition.trim().is_empty() {
                return Err(invalid_value_err(
                    "malformed LookupResult pickle: process and edition must be non-empty",
                ));
            }
            let sqrt_s_tev = json_f64_field(&v, "sqrt_s_tev")?;
            SqrtSGeV::from_tev(sqrt_s_tev).map_err(map_err)?;
            let is_signed = match v.get("is_signed") {
                None => false,
                Some(val) => val.as_bool().ok_or_else(|| {
                    invalid_value_err("malformed LookupResult pickle: 'is_signed' must be a bool")
                })?,
            };
            let pb = json_f64_field(&v, "pb")?;
            let fb = json_f64_field(&v, "fb")?;
            let nb = json_f64_field(&v, "nb")?;
            let mb = json_f64_field(&v, "mb")?;
            let xsec = if is_signed {
                CrossSection::from_unit_signed(pb, XsecUnit::Pb).map_err(map_err)?
            } else {
                CrossSection::from_pb(pb).map_err(map_err)?
            };
            if !approx_eq_rel(fb, xsec.fb(), 1e-12)
                || !approx_eq_rel(nb, xsec.nb(), 1e-12)
                || !approx_eq_rel(mb, xsec.mb(), 1e-12)
            {
                return Err(invalid_value_err(
                    "malformed LookupResult pickle: fb/nb/mb values disagree with pb",
                ));
            }
            let unc_val = v
                .get("unc")
                .ok_or_else(|| invalid_value_err("malformed LookupResult pickle: missing 'unc'"))?;
            let unc: TheoryUnc = serde_json::from_value(unc_val.clone())
                .map_err(|e| invalid_value_err(e.to_string()))?;
            unc.validate().map_err(map_err)?;
            let unc_down_rel = json_f64_field(&v, "unc_down_rel")?;
            let unc_up_rel = json_f64_field(&v, "unc_up_rel")?;
            let unc_tot = unc.total().map_err(map_err)?;
            let rel = AsymRel::new(unc_down_rel, unc_up_rel).map_err(map_err)?;
            if !approx_eq_rel(rel.down, unc_tot.down, 1e-12)
                || !approx_eq_rel(rel.up, unc_tot.up, 1e-12)
            {
                return Err(invalid_value_err(
                    "malformed LookupResult pickle: unc_down_rel/unc_up_rel disagree with unc.total()",
                ));
            }
            let interp_err_pb = match v.get("interp_err_pb") {
                None | Some(serde_json::Value::Null) => None,
                Some(val) => {
                    let err = val.as_f64().ok_or_else(|| {
                        invalid_value_err(
                            "malformed LookupResult pickle: 'interp_err_pb' must be a number or null",
                        )
                    })?;
                    if !err.is_finite() || err < 0.0 {
                        return Err(invalid_value_err(format!(
                            "malformed LookupResult pickle: interp_err_pb ({err}) must be finite and >= 0"
                        )));
                    }
                    Some(err)
                }
            };
            let prov_val = v.get("provenance").ok_or_else(|| {
                invalid_value_err("malformed LookupResult pickle: missing 'provenance'")
            })?;
            let provenance: ExplainReport = serde_json::from_value(prov_val.clone())
                .map_err(|e| invalid_value_err(e.to_string()))?;
            validate_explain_report(&provenance)?;
            if !approx_eq_rel(provenance.value, pb, 1e-12) {
                return Err(invalid_value_err(format!(
                    "malformed LookupResult pickle: provenance.value ({}) disagrees with pb ({pb})",
                    provenance.value
                )));
            }
            let refs: Vec<String> = v
                .get("refs")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| invalid_value_err("malformed LookupResult pickle: missing 'refs'"))?
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| invalid_value_err("malformed LookupResult pickle: bad ref"))
                })
                .collect::<PyResult<_>>()?;
            let auto_resolved_from: Vec<String> = match v.get("auto_resolved_from") {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(val) => val
                    .as_array()
                    .ok_or_else(|| {
                        invalid_value_err(
                            "malformed LookupResult pickle: 'auto_resolved_from' must be a list",
                        )
                    })?
                    .iter()
                    .map(|item| {
                        item.as_str().map(str::to_string).ok_or_else(|| {
                            invalid_value_err(
                                "malformed LookupResult pickle: bad auto_resolved_from entry",
                            )
                        })
                    })
                    .collect::<PyResult<_>>()?,
            };
            let res = PyLookupResult {
                process,
                edition,
                sqrt_s_tev,
                pb,
                fb,
                nb,
                mb,
                is_signed,
                unc: PyTheoryUnc { inner: unc },
                unc_down_rel,
                unc_up_rel,
                order_label: json_str_field(&v, "order_label")?.to_string(),
                exact_node: json_bool_field(&v, "exact_node")?,
                interp_err_pb,
                source: json_str_field(&v, "source")?.to_string(),
                refs,
                provenance: PyProvenance { inner: provenance },
                auto_resolved_from,
            };
            Ok(Py::new(py, res)?.into_any())
        }
        "LintDiagnostic" => {
            let v: serde_json::Value =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            let code = json_str_field(&v, "code")?.to_string();
            let rule = json_str_field(&v, "rule")?.to_string();
            let level = json_str_field(&v, "level")?.to_string();
            let message = json_str_field(&v, "message")?.to_string();
            if code.trim().is_empty() || rule.trim().is_empty() {
                return Err(invalid_value_err(
                    "malformed LintDiagnostic pickle: code and rule must be non-empty",
                ));
            }
            if !matches!(level.as_str(), "allow" | "info" | "warn" | "deny") {
                return Err(invalid_value_err(format!(
                    "malformed LintDiagnostic pickle: invalid level '{level}' (expected allow, info, warn, or deny)"
                )));
            }
            let sample = match v.get("sample") {
                None | Some(serde_json::Value::Null) => None,
                Some(val) => Some(
                    val.as_str()
                        .ok_or_else(|| {
                            invalid_value_err(
                                "malformed LintDiagnostic pickle: 'sample' must be a string or null",
                            )
                        })?
                        .to_string(),
                ),
            };
            let diag = PyLintDiagnostic {
                code,
                rule,
                level,
                sample,
                message,
            };
            Ok(Py::new(py, diag)?.into_any())
        }
        "SuppressedLint" => {
            let v: serde_json::Value =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            let code = json_str_field(&v, "code")?.to_string();
            let rule = json_str_field(&v, "rule")?.to_string();
            let sample = json_str_field(&v, "sample")?.to_string();
            let reason = json_str_field(&v, "reason")?.to_string();
            if code.trim().is_empty()
                || rule.trim().is_empty()
                || sample.trim().is_empty()
                || reason.trim().is_empty()
            {
                return Err(invalid_value_err(
                    "malformed SuppressedLint pickle: code, rule, sample, and reason must be non-empty",
                ));
            }
            let sup = PySuppressedLint {
                code,
                rule,
                sample,
                reason,
            };
            Ok(Py::new(py, sup)?.into_any())
        }
        "LintReport" => {
            let inner: LintReport =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            for d in &inner.diagnostics {
                if d.code.trim().is_empty() || d.rule.trim().is_empty() {
                    return Err(invalid_value_err(
                        "malformed LintReport pickle: diagnostic code and rule must be non-empty",
                    ));
                }
            }
            for s in &inner.suppressed {
                if s.code.trim().is_empty()
                    || s.rule.trim().is_empty()
                    || s.sample.trim().is_empty()
                    || s.reason.trim().is_empty()
                {
                    return Err(invalid_value_err(
                        "malformed LintReport pickle: suppressed entry fields must be non-empty",
                    ));
                }
            }
            Ok(Py::new(py, PyLintReport { inner })?.into_any())
        }
        "Catalog" => {
            let lock = LockFile::from_json_str(payload_json).map_err(map_lock_parse_err)?;
            Ok(Py::new(
                py,
                PyCatalog {
                    lock: Arc::new(lock),
                },
            )?
            .into_any())
        }
        "LockedSample" => {
            let v: serde_json::Value =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            let lock_json = json_str_field(&v, "lock_json")?;
            let sample_name = json_str_field(&v, "sample_name")?;
            let lock = Arc::new(LockFile::from_json_str(lock_json).map_err(map_lock_parse_err)?);
            let sample = lock
                .payload
                .samples
                .get(sample_name)
                .cloned()
                .ok_or_else(|| PyKeyError::new_err(sample_name.to_string()))?;
            Ok(Py::new(
                py,
                PyLockedSample {
                    inner: sample,
                    lock,
                },
            )?
            .into_any())
        }
        "YieldShift" => {
            let inner: YieldShift =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            validate_yield_shift(&inner)?;
            Ok(Py::new(py, PyYieldShift { inner })?.into_any())
        }
        "CorrelatedYieldShift" => {
            let inner: CorrelatedYieldShift =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            validate_correlated_yield_shift(&inner)?;
            Ok(Py::new(py, PyCorrelatedYieldShift { inner })?.into_any())
        }
        "NormLedger" => {
            let ledger = NormLedger::from_json_str(payload_json).map_err(map_ledger_parse_err)?;
            Ok(Py::new(
                py,
                PyNormLedger {
                    ledger: Arc::new(ledger),
                },
            )?
            .into_any())
        }
        "LedgerSample" => {
            let v: serde_json::Value =
                serde_json::from_str(payload_json).map_err(|e| invalid_value_err(e.to_string()))?;
            let ledger_json = json_str_field(&v, "ledger_json")?;
            let sample_name = json_str_field(&v, "sample_name")?;
            let ledger =
                Arc::new(NormLedger::from_json_str(ledger_json).map_err(map_ledger_parse_err)?);
            let sample = ledger
                .payload
                .samples
                .get(sample_name)
                .cloned()
                .ok_or_else(|| PyKeyError::new_err(sample_name.to_string()))?;
            Ok(Py::new(
                py,
                PyLedgerSample {
                    inner: sample,
                    ledger,
                },
            )?
            .into_any())
        }
        "ReweightEntry" => {
            let inner: ReweightEntry = serde_json::from_str(payload_json)
                .map_err(|e| invalid_reweight_plan_err(e.to_string()))?;
            validate_reweight_entry_strict(&inner)?;
            Ok(Py::new(py, PyReweightEntry { inner })?.into_any())
        }
        "ReweightPlan" => {
            let plan = parse_and_validate_reweight_plan(payload_json)?;
            Ok(Py::new(
                py,
                PyReweightPlan {
                    plan: Arc::new(plan),
                },
            )?
            .into_any())
        }
        other => Err(invalid_value_err(format!("unknown pickle tag '{other}'"))),
    }
}

// ============================================================================
// Module-level Functions
// ============================================================================

#[pyfunction]
fn _run_cli(argv: Vec<String>) -> i32 {
    run_cli_args(&argv)
}

#[pyfunction]
fn _reset_auto_resolve_warnings() -> PyResult<()> {
    let mut set = auto_resolve_warned_set()
        .write()
        .map_err(|_| PyRuntimeError::new_err("auto-resolve warning cache poisoned"))?;
    set.clear();
    Ok(())
}

#[pyfunction]
fn compute_input_digest(items: Vec<String>) -> String {
    hep_xsec::compute_input_digest(&items)
}

#[pyfunction]
#[pyo3(signature = (process, *, sqrt_s, **params))]
fn lookup(
    py: Python<'_>,
    process: &str,
    sqrt_s: f64,
    params: Option<&Bound<'_, PyDict>>,
) -> PyResult<PyLookupResult> {
    let e = SqrtSGeV::from_tev(sqrt_s).map_err(map_err)?;
    let param_map = extract_params(params)?;
    let reg = cached_bundled_registry()?;
    let out = reg.lookup(process, e, &param_map).map_err(map_err)?;
    let warn_info = (!out.auto_resolved_from.is_empty()).then(|| AutoResolveWarningInfo {
        query: process.to_string(),
        pack_id: out.pack.id.clone(),
        edition: out.pack.edition.clone(),
        slug: out.process.id.slug.clone(),
        auto_resolved_from: out.auto_resolved_from.clone(),
    });
    let res = lookup_outcome_to_py(out)?;
    maybe_warn_auto_resolved(py, warn_info)?;
    Ok(res)
}

#[pyfunction]
#[pyo3(signature = (process, *, sqrt_s, registry = None, **params))]
fn explain_process(
    py: Python<'_>,
    process: &str,
    sqrt_s: f64,
    registry: Option<&PyPackRegistry>,
    params: Option<&Bound<'_, PyDict>>,
) -> PyResult<PyProvenance> {
    let e = SqrtSGeV::from_tev(sqrt_s).map_err(map_err)?;
    let param_map = extract_params(params)?;
    let (report, warn_info) = {
        let reg = match registry {
            Some(r) => RegistryRef::Guarded(r.read_guard()?),
            None => RegistryRef::Static(cached_bundled_registry()?),
        };
        let warn_info = reg
            .resolve_process_detailed(process, e, None)
            .ok()
            .and_then(|(pack, proc, auto)| {
                (!auto.is_empty()).then(|| AutoResolveWarningInfo {
                    query: process.to_string(),
                    pack_id: pack.id.clone(),
                    edition: pack.edition.clone(),
                    slug: proc.id.slug.clone(),
                    auto_resolved_from: auto,
                })
            });
        let report = reg
            .explain_process(process, e, &param_map)
            .map_err(map_err)?;
        (report, warn_info)
    };
    maybe_warn_auto_resolved(py, warn_info)?;
    Ok(PyProvenance { inner: report })
}

#[pyfunction]
#[pyo3(signature = (br_id, *, registry = None, **params))]
fn explain_br(
    py: Python<'_>,
    br_id: &str,
    registry: Option<&PyPackRegistry>,
    params: Option<&Bound<'_, PyDict>>,
) -> PyResult<PyProvenance> {
    let param_map = extract_params(params)?;
    let (report, warn_info) = {
        let reg = match registry {
            Some(r) => RegistryRef::Guarded(r.read_guard()?),
            None => RegistryRef::Static(cached_bundled_registry()?),
        };
        let warn_info = reg
            .resolve_br_detailed(br_id, None)
            .ok()
            .and_then(|(pack, br, auto)| {
                (!auto.is_empty()).then(|| AutoResolveWarningInfo {
                    query: br_id.to_string(),
                    pack_id: pack.id.clone(),
                    edition: pack.edition.clone(),
                    slug: br.id.slug.clone(),
                    auto_resolved_from: auto,
                })
            });
        let report = reg.explain_br(br_id, &param_map).map_err(map_err)?;
        (report, warn_info)
    };
    maybe_warn_auto_resolved(py, warn_info)?;
    Ok(PyProvenance { inner: report })
}

#[pyfunction]
#[pyo3(signature = (*, registry = None))]
fn about<'py>(py: Python<'py>, registry: Option<&PyPackRegistry>) -> PyResult<Bound<'py, PyAny>> {
    let val = {
        let reg = match registry {
            Some(r) => RegistryRef::Guarded(r.read_guard()?),
            None => RegistryRef::Static(cached_bundled_registry()?),
        };
        about_json_value(&reg)
    };
    json_to_py(py, &val)
}

#[pyfunction]
#[pyo3(signature = (manifest_toml, *, registry = None, strict = false, manifest_dir = None))]
fn lock_manifest(
    manifest_toml: &str,
    registry: Option<&PyPackRegistry>,
    strict: bool,
    manifest_dir: Option<PathBuf>,
) -> PyResult<(PyCatalog, PyLintReport)> {
    let manifest = AnalysisManifest::from_toml_str(manifest_toml).map_err(map_err)?;
    if !manifest.overlays.is_empty() && manifest_dir.is_none() {
        return Err(invalid_value_err(
            "inline manifest declares overlays but manifest_dir was not provided",
        ));
    }
    let options = LockOptions::new().with_strict(strict);
    let built = if let Some(base_dir) = manifest_dir.filter(|_| !manifest.overlays.is_empty()) {
        let base = if base_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            base_dir.as_path()
        };
        let mut reg = match registry {
            Some(r) => r.read_guard()?.clone(),
            None => cached_bundled_registry()?.clone(),
        };
        for overlay in &manifest.overlays {
            let rel = validate_relative_path(overlay, "overlay")?;
            let full = base.join(rel);
            let pack = load_pack_from_file(&full)?;
            reg.mount(pack).map_err(map_err)?;
        }
        reg.check_alias_uniqueness().map_err(map_err)?;
        build_lock(&manifest, &reg, options).map_err(map_err)?
    } else {
        match registry {
            Some(r) => {
                let guard = r.read_guard()?;
                build_lock(&manifest, &guard, options).map_err(map_err)?
            }
            None => {
                let reg = cached_bundled_registry()?;
                build_lock(&manifest, reg, options).map_err(map_err)?
            }
        }
    };
    Ok((
        PyCatalog {
            lock: Arc::new(built.lock),
        },
        PyLintReport {
            inner: built.lint_report,
        },
    ))
}

#[pyfunction]
#[pyo3(signature = (manifest_str, lock, *, is_json = None, registry = None, strict = false))]
fn build_ledger_manifest(
    manifest_str: &str,
    lock: &PyCatalog,
    is_json: Option<bool>,
    registry: Option<&PyPackRegistry>,
    strict: bool,
) -> PyResult<(PyNormLedger, PyLintReport)> {
    let parse_as_json = is_json.unwrap_or_else(|| manifest_str.trim_start().starts_with('{'));
    let manifest = if parse_as_json {
        LedgerManifest::from_json_str(manifest_str).map_err(map_ledger_parse_err)?
    } else {
        LedgerManifest::from_toml_str(manifest_str).map_err(map_err)?
    };
    let reg = resolve_optional_lock_registry(&lock.lock, registry)?;
    let mut opts = LedgerOptions::default();
    opts.strict = strict;
    let built = build_ledger(&manifest, &lock.lock, reg.as_deref(), opts).map_err(map_err)?;
    Ok((
        PyNormLedger {
            ledger: Arc::new(built.ledger),
        },
        PyLintReport {
            inner: built.lint_report,
        },
    ))
}

#[pyfunction]
#[pyo3(signature = (old_lock, new_lock, *, registry = None, old_registry = None, new_registry = None, allow_anchor_change = None, trust_sample_names = false, allow_sumw_change = false, match_by = "name"))]
#[allow(clippy::too_many_arguments)]
fn plan_reweight_locks(
    old_lock: &PyCatalog,
    new_lock: &PyCatalog,
    registry: Option<&PyPackRegistry>,
    old_registry: Option<&PyPackRegistry>,
    new_registry: Option<&PyPackRegistry>,
    allow_anchor_change: Option<Vec<String>>,
    trust_sample_names: bool,
    allow_sumw_change: bool,
    match_by: &str,
) -> PyResult<PyReweightPlan> {
    let opts = ReweightOptions::new()
        .with_allow_anchor_change(
            allow_anchor_change
                .unwrap_or_default()
                .into_iter()
                .collect(),
        )
        .with_trust_sample_names(trust_sample_names)
        .with_allow_sumw_change(allow_sumw_change)
        .with_match_by(parse_match_mode(match_by)?);

    let eff_old = old_registry.or(registry);
    let eff_new = new_registry.or(registry);

    let plan = match (eff_old, eff_new) {
        (Some(a), Some(b)) if std::ptr::eq(a, b) => {
            let guard = a.read_guard()?;
            plan_reweight_with_options(
                &old_lock.lock,
                &new_lock.lock,
                Some(&*guard),
                Some(&*guard),
                &opts,
            )
            .map_err(map_err)?
        }
        (Some(a), Some(b)) => {
            if (std::ptr::from_ref(a) as usize) < (std::ptr::from_ref(b) as usize) {
                let ga = a.read_guard()?;
                let gb = b.read_guard()?;
                plan_reweight_with_options(
                    &old_lock.lock,
                    &new_lock.lock,
                    Some(&*ga),
                    Some(&*gb),
                    &opts,
                )
                .map_err(map_err)?
            } else {
                let gb = b.read_guard()?;
                let ga = a.read_guard()?;
                plan_reweight_with_options(
                    &old_lock.lock,
                    &new_lock.lock,
                    Some(&*ga),
                    Some(&*gb),
                    &opts,
                )
                .map_err(map_err)?
            }
        }
        (old_opt, new_opt) => {
            let old_reg = resolve_optional_lock_registry(&old_lock.lock, old_opt)?;
            let new_reg = resolve_optional_lock_registry(&new_lock.lock, new_opt)?;
            plan_reweight_with_options(
                &old_lock.lock,
                &new_lock.lock,
                old_reg.as_deref(),
                new_reg.as_deref(),
                &opts,
            )
            .map_err(map_err)?
        }
    };
    Ok(PyReweightPlan {
        plan: Arc::new(plan),
    })
}

#[pyfunction]
#[pyo3(signature = (old_ledger, new_ledger, *, allow_anchor_change = None, trust_sample_names = false, allow_sumw_change = false, match_by = "name"))]
fn plan_reweight_ledgers(
    old_ledger: &PyNormLedger,
    new_ledger: &PyNormLedger,
    allow_anchor_change: Option<Vec<String>>,
    trust_sample_names: bool,
    allow_sumw_change: bool,
    match_by: &str,
) -> PyResult<PyReweightPlan> {
    let opts = ReweightOptions::new()
        .with_allow_anchor_change(
            allow_anchor_change
                .unwrap_or_default()
                .into_iter()
                .collect(),
        )
        .with_trust_sample_names(trust_sample_names)
        .with_allow_sumw_change(allow_sumw_change)
        .with_match_by(parse_match_mode(match_by)?);
    let plan = plan_ledger_reweight_with_options(&old_ledger.ledger, &new_ledger.ledger, &opts)
        .map_err(map_err)?;
    Ok(PyReweightPlan {
        plan: Arc::new(plan),
    })
}

#[pyfunction]
#[pyo3(signature = (process, *, sqrt_s, registry = None, unit = "pb", experiment = "none", status = "Theory", log_x = false, log_y = true, split_components = true, scan_axis = None, title = None, lumi_label = None, x_range = None, y_range = None, ratio_pad = false, **params))]
#[allow(clippy::too_many_arguments)]
fn export_fig_process(
    process: &str,
    sqrt_s: f64,
    registry: Option<&PyPackRegistry>,
    unit: &str,
    experiment: &str,
    status: &str,
    log_x: bool,
    log_y: bool,
    split_components: bool,
    scan_axis: Option<&str>,
    title: Option<String>,
    lumi_label: Option<String>,
    x_range: Option<(f64, f64)>,
    y_range: Option<(f64, f64)>,
    ratio_pad: bool,
    params: Option<&Bound<'_, PyDict>>,
) -> PyResult<String> {
    let e = SqrtSGeV::from_tev(sqrt_s).map_err(map_err)?;
    let param_map = extract_params(params)?;
    let opts = build_fig_options(
        unit,
        experiment,
        status,
        log_x,
        log_y,
        split_components,
        title,
        lumi_label,
        x_range,
        y_range,
        ratio_pad,
    )?;
    let reg = match registry {
        Some(r) => RegistryRef::Guarded(r.read_guard()?),
        None => RegistryRef::Static(cached_bundled_registry()?),
    };
    export_fig_process_curve(&reg, process, e, &param_map, scan_axis, &opts).map_err(map_err)
}

#[pyfunction]
#[pyo3(signature = (terms, *, declared_cross_pack_tags = None, title = None))]
fn sum_lookup_results(
    terms: &Bound<'_, PyAny>,
    declared_cross_pack_tags: Option<Vec<String>>,
    title: Option<String>,
) -> PyResult<(PyCrossSection, PyTheoryUnc, PyProvenance)> {
    let mut items: Vec<PyLookupResult> = Vec::new();
    for item in terms.try_iter()? {
        let bound = item?;
        let r: PyRef<'_, PyLookupResult> = bound.extract()?;
        items.push((*r).clone());
    }

    let declared: BTreeSet<String> = declared_cross_pack_tags
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut xsecs: Vec<CrossSection> = Vec::with_capacity(items.len());
    for item in &items {
        let xs = if item.is_signed {
            CrossSection::from_unit_signed(item.pb, XsecUnit::Pb).map_err(map_err)?
        } else {
            CrossSection::from_pb(item.pb).map_err(map_err)?
        };
        xsecs.push(xs);
    }

    let prov_terms: Vec<ProvenanceSumTerm<'_>> = items
        .iter()
        .zip(&xsecs)
        .map(|(item, &xsec)| {
            let pack_id = item
                .process
                .split_once(':')
                .map(|(p, _)| p)
                .unwrap_or(item.process.as_str());
            ProvenanceSumTerm {
                pack_id,
                xsec,
                unc: &item.unc.inner,
                derivation: &item.provenance.inner.derivation,
            }
        })
        .collect();

    let summed =
        TheoryUnc::sum_processes_with_provenance(&prov_terms, &declared).map_err(map_err)?;

    let mut merged_sources = BTreeMap::new();
    for item in &items {
        for (k, v) in &item.provenance.inner.sources {
            merged_sources.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    let sqrt_s_tev = items.first().and_then(|first| {
        items
            .iter()
            .all(|it| (it.sqrt_s_tev - first.sqrt_s_tev).abs() <= 1e-9)
            .then_some(first.sqrt_s_tev)
    });
    let report_title = title.unwrap_or_else(|| {
        items
            .iter()
            .map(|it| format!("{}@{}", it.process, it.edition))
            .collect::<Vec<_>>()
            .join(" + ")
    });
    let report = ExplainReport::from_derivation(
        report_title,
        sqrt_s_tev,
        summed.derivation,
        Some(summed.unc_derivation),
        merged_sources,
        None,
        BTreeMap::new(),
    )
    .map_err(map_err)?;

    Ok((
        PyCrossSection { inner: summed.xsec },
        PyTheoryUnc { inner: summed.unc },
        PyProvenance { inner: report },
    ))
}

#[pyfunction]
#[pyo3(signature = (old_lock, new_lock, *, format = "text", return_changed = false, match_by = "name", old_registry = None, new_registry = None))]
#[allow(clippy::too_many_arguments)]
fn diff<'py>(
    py: Python<'py>,
    old_lock: &PyCatalog,
    new_lock: &PyCatalog,
    format: &str,
    return_changed: bool,
    match_by: &str,
    old_registry: Option<&PyPackRegistry>,
    new_registry: Option<&PyPackRegistry>,
) -> PyResult<Bound<'py, PyAny>> {
    let diff_fmt = match format.to_ascii_lowercase().as_str() {
        "text" => DiffFormat::Text,
        "markdown" | "md" => DiffFormat::Markdown,
        "json" => DiffFormat::Json,
        other => {
            return Err(invalid_value_err(format!(
                "invalid diff format '{other}' (expected 'text', 'markdown', or 'json')"
            )))
        }
    };
    let match_mode = parse_match_mode(match_by)?;
    if let Some(reg) = old_registry {
        let guard = reg.read_guard()?;
        old_lock.lock.verify_lock_packs(&guard).map_err(map_err)?;
    }
    if let Some(reg) = new_registry {
        let guard = reg.read_guard()?;
        new_lock.lock.verify_lock_packs(&guard).map_err(map_err)?;
    }
    let d = diff_locks_with_options(&old_lock.lock, &new_lock.lock, match_mode).map_err(map_err)?;
    let changed = !d.is_empty();
    let rendered = d.format(diff_fmt).map_err(map_err)?;
    if return_changed {
        Ok((rendered, changed).into_pyobject(py)?.into_any())
    } else {
        Ok(rendered.into_pyobject(py)?.into_any())
    }
}

#[pyfunction]
#[pyo3(signature = (table_str, *, format = "auto", against = None, rel_tol = 1e-4, unc_rel_tol = 0.01, as_json = false, registry = None))]
#[allow(clippy::too_many_arguments)]
fn check_table_with_status(
    table_str: &str,
    format: &str,
    against: Option<&PyCatalog>,
    rel_tol: f64,
    unc_rel_tol: f64,
    as_json: bool,
    registry: Option<&PyPackRegistry>,
) -> PyResult<(String, bool)> {
    if !unc_rel_tol.is_finite() || unc_rel_tol < 0.0 {
        return Err(invalid_value_err(format!(
            "invalid numeric value for unc_rel_tol: {unc_rel_tol} (must be finite and >= 0)"
        )));
    }
    let tbl_fmt = match format.to_ascii_lowercase().as_str() {
        "auto" => TableFormat::Auto,
        "csv" => TableFormat::Csv,
        "json" => TableFormat::Json,
        other => {
            return Err(invalid_value_err(format!(
                "invalid table format '{other}' (expected 'auto', 'csv', or 'json')"
            )))
        }
    };
    match against {
        Some(cat) => {
            let reg = resolve_optional_lock_registry(&cat.lock, registry)?;
            let report = audit_table_against_lock_full(
                table_str,
                tbl_fmt,
                &cat.lock,
                reg.as_deref(),
                rel_tol,
                Some(unc_rel_tol),
            )
            .map_err(map_err)?;
            let failed = report.has_mismatches();
            let rendered = if as_json {
                report.to_json_pretty().map_err(map_err)?
            } else {
                report.to_text()
            };
            Ok((rendered, failed))
        }
        None => {
            let report = check_table_str(table_str, tbl_fmt).map_err(map_err)?;
            let failed = report.has_errors();
            let rendered = if as_json {
                report.to_json_pretty().map_err(map_err)?
            } else {
                report.to_text()
            };
            Ok((rendered, failed))
        }
    }
}

#[pyfunction]
#[pyo3(signature = (table_str, *, format = "auto", against = None, rel_tol = 1e-4, unc_rel_tol = 0.01, as_json = false, registry = None))]
#[allow(clippy::too_many_arguments)]
fn check_table(
    table_str: &str,
    format: &str,
    against: Option<&PyCatalog>,
    rel_tol: f64,
    unc_rel_tol: f64,
    as_json: bool,
    registry: Option<&PyPackRegistry>,
) -> PyResult<String> {
    Ok(check_table_with_status(
        table_str,
        format,
        against,
        rel_tol,
        unc_rel_tol,
        as_json,
        registry,
    )?
    .0)
}

#[pymodule(gil_used = false)]
fn _hep_xsec(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let exc = exceptions(py)?;

    m.add("__version__", env!("CARGO_PKG_VERSION"))?;

    // Exception & warning hierarchy
    m.add("XsecError", exc.xsec_error.bind(py))?;
    m.add("UnknownProcessError", exc.unknown_process.bind(py))?;
    m.add("UnknownBranchingRatioError", exc.unknown_br.bind(py))?;
    m.add("InvalidValueError", exc.invalid_value.bind(py))?;
    m.add("InvalidUncertaintyError", exc.invalid_uncertainty.bind(py))?;
    m.add("OutOfBoundsError", exc.out_of_bounds.bind(py))?;
    m.add("OutOfSupportError", exc.out_of_support.bind(py))?;
    m.add("InvalidLockError", exc.invalid_lock.bind(py))?;
    m.add("InvalidLedgerError", exc.invalid_ledger.bind(py))?;
    m.add("LedgerLockMismatchError", exc.ledger_lock_mismatch.bind(py))?;
    m.add(
        "InvalidReweightPlanError",
        exc.invalid_reweight_plan.bind(py),
    )?;
    m.add("ReweightBlockedError", exc.reweight_blocked.bind(py))?;
    m.add("ExportError", exc.export_error.bind(py))?;
    m.add("LintDeniedError", exc.lint_denied.bind(py))?;
    m.add("TableAuditError", exc.table_audit_error.bind(py))?;
    m.add("XsecLintWarning", exc.lint_warning.bind(py))?;

    // Value & domain classes
    m.add_class::<PyCrossSection>()?;
    m.add_class::<PyAsymRel>()?;
    m.add_class::<PyUncComponent>()?;
    m.add_class::<PyTheoryUnc>()?;
    m.add_class::<PyProvenance>()?;
    m.add_class::<PyLookupResult>()?;
    m.add_class::<PyPack>()?;
    m.add_class::<PyPackRegistry>()?;
    m.add_class::<PyLintDiagnostic>()?;
    m.add_class::<PySuppressedLint>()?;
    m.add_class::<PyLintReport>()?;
    m.add_class::<PyLockedSample>()?;
    m.add_class::<PyCatalog>()?;
    m.add_class::<PyYieldShift>()?;
    m.add_class::<PyCorrelatedYieldShift>()?;
    m.add_class::<PyLedgerSample>()?;
    m.add_class::<PyNormLedger>()?;
    m.add_class::<PyReweightEntry>()?;
    m.add_class::<PyReweightPlan>()?;

    // Functions
    m.add_function(wrap_pyfunction!(_unpickle, m)?)?;
    m.add_function(wrap_pyfunction!(_run_cli, m)?)?;
    m.add_function(wrap_pyfunction!(_reset_auto_resolve_warnings, m)?)?;
    m.add_function(wrap_pyfunction!(compute_input_digest, m)?)?;
    m.add_function(wrap_pyfunction!(lookup, m)?)?;
    m.add_function(wrap_pyfunction!(explain_process, m)?)?;
    m.add_function(wrap_pyfunction!(explain_br, m)?)?;
    m.add_function(wrap_pyfunction!(about, m)?)?;
    m.add_function(wrap_pyfunction!(lock_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(build_ledger_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(plan_reweight_locks, m)?)?;
    m.add_function(wrap_pyfunction!(plan_reweight_ledgers, m)?)?;
    m.add_function(wrap_pyfunction!(export_fig_process, m)?)?;
    m.add_function(wrap_pyfunction!(sum_lookup_results, m)?)?;
    m.add_function(wrap_pyfunction!(diff, m)?)?;
    m.add_function(wrap_pyfunction!(check_table, m)?)?;
    m.add_function(wrap_pyfunction!(check_table_with_status, m)?)?;
    Ok(())
}
