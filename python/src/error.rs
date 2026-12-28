//! Python exception classes, and the conversion of library errors to them.

use std::ffi::CStr;
use std::path::Path;

use hep_xsec::XsecError;
use pyo3::exceptions::{PyFileNotFoundError, PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyDict, PyType};

const CLASSES_SOURCE: &CStr = cr#"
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

/// The exception classes, in the order the module lists them.
const CLASS_NAMES: [&str; 16] = [
    "XsecError",
    "UnknownProcessError",
    "UnknownBranchingRatioError",
    "InvalidValueError",
    "InvalidUncertaintyError",
    "OutOfBoundsError",
    "OutOfSupportError",
    "InvalidLockError",
    "InvalidLedgerError",
    "LedgerLockMismatchError",
    "InvalidReweightPlanError",
    "ReweightBlockedError",
    "ExportError",
    "LintDeniedError",
    "TableAuditError",
    "XsecLintWarning",
];

static CLASSES: PyOnceLock<Py<PyDict>> = PyOnceLock::new();

pub fn exception_class<'py>(py: Python<'py>, name: &str) -> PyResult<Bound<'py, PyType>> {
    let classes = CLASSES.get_or_try_init(py, || -> PyResult<_> {
        let namespace = PyDict::new(py);
        namespace.set_item("__name__", "hep_xsec._hep_xsec")?;
        py.run(CLASSES_SOURCE, Some(&namespace), Some(&namespace))?;
        Ok(namespace.unbind())
    })?;
    Ok(classes.bind(py).as_any().get_item(name)?.cast_into()?)
}

pub fn add_exception_classes(module: &Bound<'_, PyModule>) -> PyResult<()> {
    for name in CLASS_NAMES {
        module.add(name, exception_class(module.py(), name)?)?;
    }
    Ok(())
}

/// Error of a binding function: any Python exception, or a library error converted to one, so
/// that `?` works on both.
pub struct Error(PyErr);

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    fn new(class_name: &str, message: String) -> Self {
        Python::attach(|py| match exception_class(py, class_name) {
            Ok(class) => Self(PyErr::from_type(class, (message,))),
            Err(_) => Self(PyValueError::new_err(message)),
        })
    }

    /// An `InvalidValueError`.
    pub fn invalid_value(message: impl Into<String>) -> Self {
        Self::new("InvalidValueError", message.into())
    }

    /// A `ReweightBlockedError` that lists the blocked samples.
    fn reweight_blocked(message: String, samples: Vec<String>) -> Self {
        Python::attach(|py| {
            let details = PyDict::new(py);
            let exception = details
                .set_item("blocked_samples", samples)
                .and_then(|()| exception_class(py, "ReweightBlockedError"))
                .and_then(|class| class.call((message,), Some(&details)));
            Self(exception.map_or_else(|err| err, PyErr::from_value))
        })
    }

    /// An `OSError`, or `FileNotFoundError`, that names the file.
    pub fn io(path: &Path, err: &std::io::Error) -> Self {
        let message = format!("{}: {err}", path.display());
        Self(match err.kind() {
            std::io::ErrorKind::NotFound => PyFileNotFoundError::new_err(message),
            _ => PyOSError::new_err(message),
        })
    }
}

impl From<Error> for PyErr {
    fn from(err: Error) -> Self {
        err.0
    }
}

impl From<PyErr> for Error {
    fn from(err: PyErr) -> Self {
        Self(err)
    }
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Self::invalid_value(err.to_string())
    }
}

impl From<XsecError> for Error {
    fn from(err: XsecError) -> Self {
        let message = err.to_string();
        let class_name = match err {
            XsecError::ReweightBlocked { samples, .. } => {
                return Self::reweight_blocked(message, samples)
            }
            XsecError::UnknownProcess { .. } => "UnknownProcessError",
            XsecError::UnknownBranchingRatio { .. } => "UnknownBranchingRatioError",
            XsecError::InvalidValue { .. }
            | XsecError::NonPositiveCrossSection { .. }
            | XsecError::SignedNormalizationRequired
            | XsecError::InvalidSqrtS { .. }
            | XsecError::InvalidIdentifier { .. }
            | XsecError::NonMonotonicAxis { .. } => "InvalidValueError",
            XsecError::InvalidUncertainty(_) | XsecError::UncorrelatedCrossPackSum { .. } => {
                "InvalidUncertaintyError"
            }
            XsecError::OutOfBounds { .. } => "OutOfBoundsError",
            XsecError::OutOfSupport { .. } => "OutOfSupportError",
            XsecError::InvalidLock(_) => "InvalidLockError",
            XsecError::InvalidLedger(_) => "InvalidLedgerError",
            XsecError::LedgerLockMismatch { .. } => "LedgerLockMismatchError",
            XsecError::InvalidReweightPlan(_) => "InvalidReweightPlanError",
            XsecError::ExportError(_) => "ExportError",
            XsecError::LintDenied { .. } => "LintDeniedError",
            _ => "XsecError",
        };
        Self::new(class_name, message)
    }
}

pub fn read_text(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|err| Error::io(path, &err))
}
