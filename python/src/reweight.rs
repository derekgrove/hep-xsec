//! Reweight plans (`xsec-reweight/0`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use hep_xsec::export::export_correctionlib_reweight;
use hep_xsec::{
    plan_ledger_reweight_with_options, plan_reweight_with_options, ReweightEntry, ReweightOptions,
    ReweightPlan, XsecError,
};
use pyo3::exceptions::PyKeyError;
use pyo3::prelude::*;
use pyo3::types::{PyTuple, PyType};

use crate::catalog::{match_mode, PyCatalog};
use crate::convert::json_to_py;
use crate::error::{read_text, Error, Result};
use crate::hash::hash_json;
use crate::ledger::PyNormLedger;
use crate::pickle::{agree, reduce};
use crate::provenance::PyProvenance;
use crate::registry::{registry_for_lock, PyPackRegistry};

/// Report any problem with the text or numbers of a plan as an invalid plan.
fn invalid_plan(err: XsecError) -> Error {
    let reason = match err {
        XsecError::Json(err) => format!("malformed reweight plan JSON: {err}"),
        XsecError::InvalidLock(reason) => reason,
        XsecError::InvalidValue { .. } => err.to_string(),
        other => return other.into(),
    };
    XsecError::InvalidReweightPlan(reason).into()
}

/// In addition to recomputed derivation validation in core, verifies that the recorded
/// `derivation.value()` matches `entry.scale_factor` (interpolated nodes allow up to 1e-6 drift
/// against recomputation).
fn check_recorded_scale(entry: &ReweightEntry) -> Result<()> {
    if let (Some(scale), Some(derivation)) = (entry.scale_factor, &entry.derivation) {
        let recorded = derivation.value();
        if !agree(scale, recorded, 1e-9) {
            let reason = format!(
                "reweight entry '{}' scale_factor ({scale}) disagrees with derivation value ({recorded})",
                entry.name
            );
            return Err(XsecError::InvalidReweightPlan(reason).into());
        }
    }
    Ok(())
}

/// Per-sample reweight factor and safety verdict.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "ReweightEntry")]
#[derive(Clone, PartialEq)]
pub struct PyReweightEntry {
    inner: ReweightEntry,
}

impl From<&ReweightEntry> for PyReweightEntry {
    fn from(entry: &ReweightEntry) -> Self {
        Self {
            inner: entry.clone(),
        }
    }
}

impl PyReweightEntry {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let inner: ReweightEntry = serde_json::from_str(payload)
            .map_err(|err| XsecError::InvalidReweightPlan(err.to_string()))?;
        inner.validate().map_err(invalid_plan)?;
        check_recorded_scale(&inner)?;
        Ok(Self { inner })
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
        self.inner.status.as_str()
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
    fn reasons<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>> {
        let reasons = serde_json::to_value(&self.inner.reasons)?;
        Ok(json_to_py(py, &reasons)?)
    }

    #[getter]
    fn old_refs(&self) -> &[String] {
        &self.inner.old_refs
    }

    #[getter]
    fn new_refs(&self) -> &[String] {
        &self.inner.new_refs
    }

    #[getter]
    fn notes(&self) -> &[String] {
        &self.inner.notes
    }

    #[getter]
    fn acknowledged(&self) -> &[String] {
        &self.inner.acknowledged
    }

    fn __hash__(&self) -> isize {
        hash_json("ReweightEntry", serde_json::to_value(&self.inner))
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(py, "ReweightEntry", serde_json::to_string(&self.inner)?)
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
pub struct PyReweightPlan {
    plan: Arc<ReweightPlan>,
}

impl From<ReweightPlan> for PyReweightPlan {
    fn from(plan: ReweightPlan) -> Self {
        Self {
            plan: Arc::new(plan),
        }
    }
}

impl PyReweightPlan {
    pub fn parse(json: &str) -> Result<Self> {
        let plan = ReweightPlan::from_json_str(json).map_err(invalid_plan)?;
        plan.payload
            .entries
            .values()
            .try_for_each(check_recorded_scale)?;
        Ok(plan.into())
    }
}

#[pymethods]
impl PyReweightPlan {
    #[classmethod]
    fn from_file(_cls: &Bound<'_, PyType>, path: PathBuf) -> Result<Self> {
        Self::parse(&read_text(&path)?)
    }

    #[classmethod]
    fn from_json(_cls: &Bound<'_, PyType>, json_str: &str) -> Result<Self> {
        Self::parse(json_str)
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
        self.plan.payload.kind.as_str()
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
    fn blocked_samples(&self) -> &[String] {
        &self.plan.payload.blocked_samples
    }

    #[getter]
    fn acknowledged(&self) -> &[String] {
        &self.plan.payload.acknowledged
    }

    #[getter]
    fn entries(&self) -> BTreeMap<&str, PyReweightEntry> {
        let entries = self.plan.payload.entries.iter();
        entries
            .map(|(name, entry)| (name.as_str(), entry.into()))
            .collect()
    }

    fn __getitem__(&self, sample_name: &str) -> PyResult<PyReweightEntry> {
        match self.plan.payload.entries.get(sample_name) {
            Some(entry) => Ok(entry.into()),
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

    fn sample_names(&self) -> Vec<&str> {
        let names = self.plan.payload.entries.keys();
        names.map(String::as_str).collect()
    }

    fn to_text(&self) -> String {
        self.plan.format_text()
    }

    fn to_json(&self) -> Result<String> {
        Ok(self.plan.to_json_pretty()?)
    }

    #[pyo3(signature = (*, allow_partial = false))]
    fn to_csv(&self, allow_partial: bool) -> Result<String> {
        Ok(self.plan.to_csv(allow_partial)?)
    }

    #[pyo3(signature = (*, allow_partial = false))]
    fn export_correctionlib(&self, allow_partial: bool) -> Result<String> {
        Ok(export_correctionlib_reweight(&self.plan, allow_partial)?)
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
    ) -> Result<PyProvenance> {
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
    ) -> Result<PyProvenance> {
        self.plan.verify_hash().map_err(invalid_plan)?;
        self.entry(sample)?;
        let resolve = |lock: Option<&PyCatalog>, registry: Option<&PyPackRegistry>| match lock {
            Some(catalog) => registry_for_lock(&catalog.lock, registry),
            None => registry.map(PyPackRegistry::snapshot).transpose(),
        };
        let old_registry = resolve(old_lock, old_registry.or(registry))?;
        let new_registry = resolve(new_lock, new_registry.or(registry))?;
        let report = self.plan.explain_sample_with_registries(
            sample,
            old_lock.map(|catalog| &*catalog.lock),
            new_lock.map(|catalog| &*catalog.lock),
            old_registry.as_deref(),
            new_registry.as_deref(),
        )?;
        Ok(report.into())
    }

    fn __hash__(&self) -> isize {
        hash_json("ReweightPlan", serde_json::to_value(&*self.plan))
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(py, "ReweightPlan", serde_json::to_string(&*self.plan)?)
    }

    fn __repr__(&self) -> String {
        format!(
            "ReweightPlan(kind={:?}, entries={}, any_must_reskim={})",
            self.kind(),
            self.__len__(),
            self.plan.payload.any_must_reskim
        )
    }
}

fn reweight_options(
    allow_anchor_change: Option<Vec<String>>,
    trust_sample_names: bool,
    allow_sumw_change: bool,
    match_by: &str,
) -> Result<ReweightOptions> {
    let anchors = allow_anchor_change.unwrap_or_default();
    Ok(ReweightOptions::new()
        .with_allow_anchor_change(anchors.into_iter().collect())
        .with_trust_sample_names(trust_sample_names)
        .with_allow_sumw_change(allow_sumw_change)
        .with_match_by(match_mode(match_by)?))
}

#[pyfunction]
#[pyo3(signature = (old_lock, new_lock, *, registry = None, old_registry = None, new_registry = None, allow_anchor_change = None, trust_sample_names = false, allow_sumw_change = false, match_by = "name"))]
#[allow(clippy::too_many_arguments)]
pub fn plan_reweight_locks(
    old_lock: &PyCatalog,
    new_lock: &PyCatalog,
    registry: Option<&PyPackRegistry>,
    old_registry: Option<&PyPackRegistry>,
    new_registry: Option<&PyPackRegistry>,
    allow_anchor_change: Option<Vec<String>>,
    trust_sample_names: bool,
    allow_sumw_change: bool,
    match_by: &str,
) -> Result<PyReweightPlan> {
    let options = reweight_options(
        allow_anchor_change,
        trust_sample_names,
        allow_sumw_change,
        match_by,
    )?;
    let (old_lock, new_lock) = (&old_lock.lock, &new_lock.lock);
    let old_registry = registry_for_lock(old_lock, old_registry.or(registry))?;
    let new_registry = registry_for_lock(new_lock, new_registry.or(registry))?;
    let plan = plan_reweight_with_options(
        old_lock,
        new_lock,
        old_registry.as_deref(),
        new_registry.as_deref(),
        &options,
    )?;
    Ok(plan.into())
}

#[pyfunction]
#[pyo3(signature = (old_ledger, new_ledger, *, allow_anchor_change = None, trust_sample_names = false, allow_sumw_change = false, match_by = "name"))]
pub fn plan_reweight_ledgers(
    old_ledger: &PyNormLedger,
    new_ledger: &PyNormLedger,
    allow_anchor_change: Option<Vec<String>>,
    trust_sample_names: bool,
    allow_sumw_change: bool,
    match_by: &str,
) -> Result<PyReweightPlan> {
    let options = reweight_options(
        allow_anchor_change,
        trust_sample_names,
        allow_sumw_change,
        match_by,
    )?;
    let (old_ledger, new_ledger) = (&old_ledger.ledger, &new_ledger.ledger);
    Ok(plan_ledger_reweight_with_options(old_ledger, new_ledger, &options)?.into())
}
