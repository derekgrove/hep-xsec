//! Provenance reports.

use std::borrow::Cow;
use std::collections::BTreeMap;

use hep_xsec::provenance::Variable;
use hep_xsec::{AsymRel, ExplainReport, SqrtSGeV};
use pyo3::prelude::*;
use pyo3::types::PyTuple;

use crate::error::Result;
use crate::hash::hash_json;
use crate::pickle::{agree, malformed, reduce};

/// Largest relative difference between numbers of a pickled report that must be equal.
const RECORDED_REL_TOL: f64 = 1e-12;

/// Complete, self-verifying provenance and mathematical derivation report.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "Provenance")]
#[derive(Clone, PartialEq)]
pub struct PyProvenance {
    pub inner: ExplainReport,
}

impl From<ExplainReport> for PyProvenance {
    fn from(inner: ExplainReport) -> Self {
        Self { inner }
    }
}

impl PyProvenance {
    pub fn unpickle(payload: &str) -> Result<Self> {
        Self::verified(serde_json::from_str(payload)?)
    }

    /// Check every number of a report against its derivation.
    pub fn verified(report: ExplainReport) -> Result<Self> {
        if let Some(tev) = report.sqrt_s_tev {
            SqrtSGeV::from_tev(tev)?;
        }
        let derived = report.derivation.value();
        if !agree(report.value, derived, RECORDED_REL_TOL) {
            let value = report.value;
            return invalid(format!(
                "value ({value}) disagrees with derivation.value() ({derived})"
            ));
        }
        if let Some(unc) = &report.unc {
            AsymRel::new(unc.total_down_rel, unc.total_up_rel)?;
            for (down, up, _) in unc.components.values() {
                AsymRel::new(*down, *up)?;
            }
        }
        let rebuilt = ExplainReport::from_derivation(
            "",
            None,
            report.derivation.clone(),
            None,
            BTreeMap::new(),
            None,
            BTreeMap::new(),
        )?;
        if report.unit != rebuilt.unit {
            return invalid("unit disagrees with derivation".to_string());
        }
        let (recorded, recomputed) = (report.check_recomputed, rebuilt.check_recomputed);
        if !agree(recorded, recomputed, RECORDED_REL_TOL) {
            return invalid(format!(
                "check_recomputed ({recorded}) disagrees with recomputed derivation ({recomputed})"
            ));
        }
        let (recorded, verified) = (report.check_exact, rebuilt.check_exact);
        if recorded != verified {
            return invalid(format!(
                "check_exact ({recorded}) disagrees with derivation verification ({verified})"
            ));
        }
        Ok(report.into())
    }
}

fn invalid<T>(reason: String) -> Result<T> {
    Err(malformed("Provenance", reason))
}

/// One row of `Provenance.variables`, as a dict.
#[derive(IntoPyObject)]
struct VariableRow<'a> {
    variable: String,
    value: f64,
    unit: Option<Cow<'a, str>>,
    origin: String,
    source: Option<Cow<'a, str>>,
    locator: Option<&'a str>,
    printed: Option<&'a str>,
}

impl<'a> From<Variable<'a>> for VariableRow<'a> {
    fn from(variable: Variable<'a>) -> Self {
        Self {
            variable: variable.name,
            value: variable.value,
            unit: variable.unit,
            origin: capitalize_matching(variable.origin),
            source: variable.source,
            locator: variable.locator,
            printed: variable.printed,
        }
    }
}

/// These rows have always named the matching scheme of a generator as `Mlm`, not `mlm`.
fn capitalize_matching(mut origin: String) -> String {
    const MATCHING: &str = ", matching=";
    if origin.starts_with("generator anchor (") {
        if let Some(at) = origin.rfind(MATCHING) {
            let scheme = at + MATCHING.len();
            if let Some(initial) = origin.get_mut(scheme..=scheme) {
                initial.make_ascii_uppercase();
            }
        }
    }
    origin
}

#[pymethods]
impl PyProvenance {
    #[getter]
    fn source(&self) -> Option<Cow<'_, str>> {
        let first_listed = || self.inner.sources.keys().next().map(Into::into);
        self.inner.derivation.primary_source().or_else(first_listed)
    }

    #[getter]
    fn locator(&self) -> Option<&str> {
        self.inner.derivation.primary_locator()
    }

    #[getter]
    fn printed(&self) -> Option<&str> {
        self.inner.derivation.primary_printed()
    }

    #[getter]
    fn equation_latex(&self) -> String {
        let text = self.inner.render_text();
        let equation = text.lines().find_map(|line| line.strip_prefix("LaTeX: "));
        equation.unwrap_or_default().to_string()
    }

    #[getter]
    fn variables(&self) -> Vec<VariableRow<'_>> {
        let rows = self.inner.derivation.variables();
        rows.into_iter().map(Into::into).collect()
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

    fn to_json(&self) -> Result<String> {
        Ok(self.inner.render_json()?)
    }

    fn __hash__(&self) -> isize {
        hash_json("Provenance", serde_json::to_value(&self.inner))
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(py, "Provenance", serde_json::to_string(&self.inner)?)
    }

    fn __repr__(&self) -> String {
        format!(
            "Provenance(title={:?}, value={}, check_exact={})",
            self.inner.title, self.inner.value, self.inner.check_exact
        )
    }
}
