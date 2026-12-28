//! Lint reports.

use hep_xsec::{LintDiagnostic, LintReport, SuppressedLint};
use pyo3::prelude::*;
use pyo3::types::PyTuple;

use crate::error::Result;
use crate::hash::{hash_fields, hash_json};
use crate::pickle::{reduce, require_text};

/// Single emitted lint diagnostic (`XS001`..`XS021`).
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "LintDiagnostic")]
#[derive(Clone, PartialEq, Eq)]
pub struct PyLintDiagnostic {
    inner: LintDiagnostic,
}

impl PyLintDiagnostic {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let inner = serde_json::from_str(payload)?;
        validate_diagnostic("LintDiagnostic", &inner)?;
        Ok(Self { inner })
    }
}

fn validate_diagnostic(class: &str, diagnostic: &LintDiagnostic) -> Result<()> {
    let LintDiagnostic { code, rule, .. } = diagnostic;
    require_text(class, &[("code", code), ("rule", rule)])
}

#[pymethods]
impl PyLintDiagnostic {
    #[getter]
    fn code(&self) -> &str {
        &self.inner.code
    }

    #[getter]
    fn rule(&self) -> &str {
        &self.inner.rule
    }

    #[getter]
    fn level(&self) -> &'static str {
        self.inner.level.as_str()
    }

    #[getter]
    fn sample(&self) -> Option<&str> {
        self.inner.sample.as_deref()
    }

    #[getter]
    fn message(&self) -> &str {
        &self.inner.message
    }

    fn __hash__(&self) -> isize {
        let LintDiagnostic {
            code,
            rule,
            level,
            sample,
            message,
        } = &self.inner;
        hash_fields(
            "LintDiagnostic",
            &[code, rule, &level.as_str(), sample, message],
        )
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        let payload = serde_json::to_value(&self.inner)?;
        reduce(py, "LintDiagnostic", payload.to_string())
    }

    fn __repr__(&self) -> String {
        format!(
            "LintDiagnostic(code={:?}, rule={:?}, level={:?}, sample={:?}, message={:?})",
            self.inner.code,
            self.inner.rule,
            self.level(),
            self.inner.sample,
            self.inner.message
        )
    }
}

/// Record of an explicitly suppressed diagnostic with its justification.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "SuppressedLint")]
#[derive(Clone, PartialEq, Eq)]
pub struct PySuppressedLint {
    inner: SuppressedLint,
}

impl PySuppressedLint {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let inner = serde_json::from_str(payload)?;
        validate_suppressed("SuppressedLint", &inner)?;
        Ok(Self { inner })
    }
}

impl From<&SuppressedLint> for PySuppressedLint {
    fn from(suppressed: &SuppressedLint) -> Self {
        Self {
            inner: suppressed.clone(),
        }
    }
}

fn validate_suppressed(class: &str, suppressed: &SuppressedLint) -> Result<()> {
    let SuppressedLint {
        code,
        rule,
        sample,
        reason,
    } = suppressed;
    let fields = [
        ("code", code.as_str()),
        ("rule", rule),
        ("sample", sample),
        ("reason", reason),
    ];
    require_text(class, &fields)
}

#[pymethods]
impl PySuppressedLint {
    #[getter]
    fn code(&self) -> &str {
        &self.inner.code
    }

    #[getter]
    fn rule(&self) -> &str {
        &self.inner.rule
    }

    #[getter]
    fn sample(&self) -> &str {
        &self.inner.sample
    }

    #[getter]
    fn reason(&self) -> &str {
        &self.inner.reason
    }

    fn __hash__(&self) -> isize {
        let SuppressedLint {
            code,
            rule,
            sample,
            reason,
        } = &self.inner;
        hash_fields("SuppressedLint", &[code, rule, sample, reason])
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        let payload = serde_json::to_value(&self.inner)?;
        reduce(py, "SuppressedLint", payload.to_string())
    }

    fn __repr__(&self) -> String {
        format!(
            "SuppressedLint(code={:?}, rule={:?}, sample={:?}, reason={:?})",
            self.inner.code, self.inner.rule, self.inner.sample, self.inner.reason
        )
    }
}

/// Aggregated lint report produced during lock or ledger compilation.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "LintReport")]
#[derive(Clone, PartialEq, Eq)]
pub struct PyLintReport {
    pub inner: LintReport,
}

impl PyLintReport {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let inner: LintReport = serde_json::from_str(payload)?;
        for diagnostic in &inner.diagnostics {
            validate_diagnostic("LintReport", diagnostic)?;
        }
        for suppressed in &inner.suppressed {
            validate_suppressed("LintReport", suppressed)?;
        }
        Ok(Self { inner })
    }
}

#[pymethods]
impl PyLintReport {
    #[getter]
    fn diagnostics(&self) -> Vec<PyLintDiagnostic> {
        let diagnostics = self.inner.diagnostics.iter().cloned();
        diagnostics
            .map(|inner| PyLintDiagnostic { inner })
            .collect()
    }

    #[getter]
    fn suppressed(&self) -> Vec<PySuppressedLint> {
        self.inner.suppressed.iter().map(Into::into).collect()
    }

    #[getter]
    fn denied_count(&self) -> usize {
        self.inner.denied_count()
    }

    fn to_json(&self) -> Result<String> {
        Ok(self.inner.to_json_pretty()?)
    }

    fn __hash__(&self) -> isize {
        hash_json("LintReport", serde_json::to_value(&self.inner))
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(py, "LintReport", serde_json::to_string(&self.inner)?)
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
