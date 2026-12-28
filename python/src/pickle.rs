//! Pickling: every object is rebuilt, and checked again, from its class name and a JSON payload.

use std::fmt::Display;

use pyo3::prelude::*;
use pyo3::types::PyTuple;
use serde_json::{from_str, from_value, json, Value};

use crate::catalog::{PyCatalog, PyLockedSample};
use crate::error::{Error, Result};
use crate::ledger::{PyCorrelatedYieldShift, PyLedgerSample, PyNormLedger, PyYieldShift};
use crate::lint::{PyLintDiagnostic, PyLintReport, PySuppressedLint};
use crate::lookup::PyLookupResult;
use crate::provenance::PyProvenance;
use crate::reweight::{PyReweightEntry, PyReweightPlan};
use crate::values::{PyCrossSection, PyTheoryUnc};

/// The `__reduce__` of an object that [`_unpickle`] rebuilds from `payload`.
pub fn reduce<'py>(py: Python<'py>, class: &str, payload: String) -> Result<Bound<'py, PyTuple>> {
    let unpickle = py.import("hep_xsec._hep_xsec")?.getattr("_unpickle")?;
    Ok((unpickle, (class, payload)).into_pyobject(py)?)
}

#[pyfunction]
pub fn _unpickle(py: Python<'_>, tag: &str, payload_json: &str) -> Result<Py<PyAny>> {
    let object = match tag {
        "CrossSection" => Py::new(py, PyCrossSection::unpickle(payload_json)?)?.into_any(),
        "TheoryUnc" => Py::new(py, PyTheoryUnc::unpickle(payload_json)?)?.into_any(),
        "Provenance" => Py::new(py, PyProvenance::unpickle(payload_json)?)?.into_any(),
        "LookupResult" => Py::new(py, PyLookupResult::unpickle(payload_json)?)?.into_any(),
        "LintDiagnostic" => Py::new(py, PyLintDiagnostic::unpickle(payload_json)?)?.into_any(),
        "SuppressedLint" => Py::new(py, PySuppressedLint::unpickle(payload_json)?)?.into_any(),
        "LintReport" => Py::new(py, PyLintReport::unpickle(payload_json)?)?.into_any(),
        "Catalog" => Py::new(py, PyCatalog::parse(payload_json)?)?.into_any(),
        "LockedSample" => Py::new(py, PyLockedSample::unpickle(payload_json)?)?.into_any(),
        "YieldShift" => Py::new(py, PyYieldShift::unpickle(payload_json)?)?.into_any(),
        "CorrelatedYieldShift" => {
            Py::new(py, PyCorrelatedYieldShift::unpickle(payload_json)?)?.into_any()
        }
        "NormLedger" => Py::new(py, PyNormLedger::parse(payload_json)?)?.into_any(),
        "LedgerSample" => Py::new(py, PyLedgerSample::unpickle(payload_json)?)?.into_any(),
        "ReweightEntry" => Py::new(py, PyReweightEntry::unpickle(payload_json)?)?.into_any(),
        "ReweightPlan" => Py::new(py, PyReweightPlan::parse(payload_json)?)?.into_any(),
        other => {
            return Err(Error::invalid_value(format!(
                "unknown pickle tag '{other}'"
            )))
        }
    };
    Ok(object)
}

/// The error for a forged or damaged pickle of class `class`.
pub fn malformed(class: &str, reason: impl Display) -> Error {
    Error::invalid_value(format!("malformed {class} pickle: {reason}"))
}

/// Take one field out of a pickled object. `parse` is `serde_json::from_value`, which reads the
/// type that the caller needs; an absent field reads as `null`.
pub fn take_field<T>(
    payload: &mut Value,
    name: &str,
    parse: fn(Value) -> serde_json::Result<T>,
) -> Result<T> {
    let field = payload.get_mut(name).map(Value::take).unwrap_or_default();
    parse(field)
        .map_err(|_| Error::invalid_value(format!("malformed pickle payload: missing '{name}'")))
}

/// Fail if any of the named `fields` is blank.
pub fn require_text(class: &str, fields: &[(&str, &str)]) -> Result<()> {
    match fields.iter().find(|(_, text)| text.trim().is_empty()) {
        Some((name, _)) => Err(malformed(class, format_args!("{name} must be non-empty"))),
        None => Ok(()),
    }
}

/// Whether two numbers agree within the relative tolerance `rel_tol`.
pub fn agree(a: f64, b: f64, rel_tol: f64) -> bool {
    (a - b).abs() <= rel_tol * a.abs().max(b.abs()).max(1e-30)
}

/// Pickle a sample as the whole document that it belongs to, and its name in there.
pub fn reduce_sample<'py>(
    py: Python<'py>,
    class: &str,
    document_key: &str,
    document: &str,
    name: &str,
) -> Result<Bound<'py, PyTuple>> {
    let payload = json!({ document_key: document, "sample_name": name });
    reduce(py, class, payload.to_string())
}

/// The document and sample name pickled by [`reduce_sample`].
pub fn sample_payload(document_key: &str, payload_json: &str) -> Result<(String, String)> {
    let mut payload: Value = from_str(payload_json)?;
    let document = take_field(&mut payload, document_key, from_value)?;
    let name = take_field(&mut payload, "sample_name", from_value)?;
    Ok((document, name))
}
