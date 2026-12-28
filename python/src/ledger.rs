//! Normalization ledgers (`xsec-ledger/0`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use hep_xsec::export::{
    build_combine_from_ledger, export_correctionlib_ledger, export_ledger_csv, export_ledger_json,
};
use hep_xsec::{
    build_ledger, CorrelatedYieldShift, LedgerManifest, LedgerOptions, LedgerSample, NormLedger,
    XsecError, XsecUnit, YieldShift,
};
use pyo3::exceptions::PyKeyError;
use pyo3::prelude::*;
use pyo3::types::{PyTuple, PyType};

use crate::catalog::{short_digest, PyCatalog};
use crate::error::{read_text, Error, Result};
use crate::export::{combine_options, render_combine};
use crate::hash::{hash_fields, hash_json};
use crate::lint::{PyLintReport, PySuppressedLint};
use crate::pickle::{agree, malformed, reduce, reduce_sample, require_text, sample_payload};
use crate::provenance::PyProvenance;
use crate::registry::{registry_for_lock, PyPackRegistry};
use crate::values::{pb_to, PyTheoryUnc};

/// Asymmetric expected-yield variation pair (`down` and `up`).
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "YieldShift")]
#[derive(Clone, PartialEq)]
pub struct PyYieldShift {
    inner: YieldShift,
}

impl From<YieldShift> for PyYieldShift {
    fn from(inner: YieldShift) -> Self {
        Self { inner }
    }
}

impl PyYieldShift {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let inner: YieldShift = serde_json::from_str(payload)?;
        if inner.down_rel < 0.0 || inner.up_rel < 0.0 {
            let reason = format!(
                "down_rel ({}) and up_rel ({}) must be >= 0",
                inner.down_rel, inner.up_rel
            );
            return Err(malformed("YieldShift", reason));
        }
        Ok(Self { inner })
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
        let shift = &self.inner;
        hash_fields(
            "YieldShift",
            &[
                &shift.down_yield,
                &shift.up_yield,
                &shift.down_rel,
                &shift.up_rel,
            ],
        )
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(py, "YieldShift", serde_json::to_string(&self.inner)?)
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
pub struct PyCorrelatedYieldShift {
    inner: CorrelatedYieldShift,
}

impl PyCorrelatedYieldShift {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let inner = serde_json::from_str(payload)?;
        validate_correlated_shift(&inner)?;
        Ok(Self { inner })
    }
}

/// Check that the absolute and relative shifts follow from the yields.
fn validate_correlated_shift(shift: &CorrelatedYieldShift) -> Result<()> {
    const CLASS: &str = "CorrelatedYieldShift";
    const REL_TOL: f64 = 1e-9;

    require_text(CLASS, &[("tag", &shift.tag)])?;
    let sizes = [shift.down_abs, shift.up_abs, shift.down_rel, shift.up_rel];
    if sizes.iter().any(|size| *size < 0.0) {
        let reason = "down_abs, up_abs, down_rel, and up_rel must be >= 0";
        return Err(malformed(CLASS, reason));
    }
    let nominal = shift.nominal_yield;
    for (side, shifted, abs) in [
        ("down", shift.down_yield, shift.down_abs),
        ("up", shift.up_yield, shift.up_abs),
    ] {
        let scale = nominal.abs().max(shifted.abs()).max(abs).max(1e-30);
        if ((shifted - nominal).abs() - abs).abs() > REL_TOL * scale {
            let reason = format!("{side}_abs disagrees with |{side}_yield - nominal_yield|");
            return Err(malformed(CLASS, reason));
        }
    }
    if nominal == 0.0 {
        if shift.down_rel != 0.0 || shift.up_rel != 0.0 {
            let reason = "down_rel/up_rel must be 0 when nominal_yield == 0";
            return Err(malformed(CLASS, reason));
        }
    } else if !agree(shift.down_rel, shift.down_abs / nominal.abs(), REL_TOL)
        || !agree(shift.up_rel, shift.up_abs / nominal.abs(), REL_TOL)
    {
        let reason = "down_rel/up_rel disagree with down_abs/up_abs / |nominal_yield|";
        return Err(malformed(CLASS, reason));
    }
    Ok(())
}

#[pymethods]
impl PyCorrelatedYieldShift {
    #[getter]
    fn tag(&self) -> &str {
        &self.inner.tag
    }

    #[getter]
    fn samples(&self) -> &[String] {
        &self.inner.samples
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
        hash_json("CorrelatedYieldShift", serde_json::to_value(&self.inner))
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(
            py,
            "CorrelatedYieldShift",
            serde_json::to_string(&self.inner)?,
        )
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
pub struct PyLedgerSample {
    inner: LedgerSample,
    ledger: Arc<NormLedger>,
}

impl PartialEq for PyLedgerSample {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner && self.ledger.ledger_sha256 == other.ledger.ledger_sha256
    }
}

impl PyLedgerSample {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let (ledger_json, name) = sample_payload("ledger_json", payload)?;
        Ok(PyNormLedger::parse(&ledger_json)?.__getitem__(&name)?)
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
        pb_to(XsecUnit::Fb, self.inner.xsec_pb)
    }

    #[getter]
    fn nb(&self) -> f64 {
        pb_to(XsecUnit::Nb, self.inner.xsec_pb)
    }

    #[getter]
    fn mb(&self) -> f64 {
        pb_to(XsecUnit::Mb, self.inner.xsec_pb)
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
        self.inner.signed_norm_policy.map(|policy| policy.as_str())
    }

    #[getter]
    fn unc(&self) -> Option<PyTheoryUnc> {
        let inner = self.inner.unc.clone()?;
        Some(PyTheoryUnc { inner })
    }

    #[getter]
    fn total_yield_shift(&self) -> Option<PyYieldShift> {
        self.inner.total_yield_shift.map(Into::into)
    }

    #[getter]
    fn component_yield_shifts(&self) -> BTreeMap<&str, PyYieldShift> {
        let shifts = self.inner.component_yield_shifts.iter();
        shifts
            .map(|(name, &shift)| (name.as_str(), shift.into()))
            .collect()
    }

    #[getter]
    fn refs(&self) -> &[String] {
        &self.inner.refs
    }

    #[pyo3(signature = (lock, registry = None))]
    fn explain(&self, lock: &PyCatalog, registry: Option<&PyPackRegistry>) -> Result<PyProvenance> {
        let registry = registry_for_lock(&lock.lock, registry)?;
        let report =
            self.ledger
                .explain_sample(&self.inner.name, &lock.lock, registry.as_deref())?;
        Ok(report.into())
    }

    #[pyo3(signature = (lock, registry = None))]
    fn explain_yield(
        &self,
        lock: &PyCatalog,
        registry: Option<&PyPackRegistry>,
    ) -> Result<PyProvenance> {
        let registry = registry_for_lock(&lock.lock, registry)?;
        let report =
            self.ledger
                .explain_yield(&self.inner.name, &lock.lock, registry.as_deref())?;
        Ok(report.into())
    }

    #[pyo3(signature = (lock = None, registry = None))]
    fn explain_mc_stat(
        &self,
        lock: Option<&PyCatalog>,
        registry: Option<&PyPackRegistry>,
    ) -> Result<PyProvenance> {
        explain_mc_stat(&self.ledger, &self.inner.name, lock, registry)
    }

    fn __hash__(&self) -> isize {
        let sample = serde_json::to_value(&self.inner).unwrap_or_default();
        hash_fields("LedgerSample", &[&self.ledger.ledger_sha256, &sample])
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        let ledger_json = self.ledger.to_canonical_json()?;
        reduce_sample(py, "LedgerSample", "ledger_json", &ledger_json, self.name())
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

fn explain_mc_stat(
    ledger: &NormLedger,
    sample: &str,
    lock: Option<&PyCatalog>,
    registry: Option<&PyPackRegistry>,
) -> Result<PyProvenance> {
    let registry = match lock {
        Some(catalog) => registry_for_lock(&catalog.lock, registry)?,
        None => None,
    };
    let lock = lock.map(|catalog| &*catalog.lock);
    Ok(ledger
        .explain_mc_stat(sample, lock, registry.as_deref())?
        .into())
}

/// One sample of `NormLedger.rows()`, as a dict.
#[derive(IntoPyObject)]
struct LedgerRow<'a> {
    name: &'a str,
    era: Option<&'a str>,
    campaign: Option<&'a str>,
    sqrt_s_tev: f64,
    xsec_pb: f64,
    lumi_inv_pb: f64,
    sum_gen_weights: f64,
    n_events_raw: u64,
    f_neg: Option<f64>,
    n_eff: Option<f64>,
    sum_gen_weights_sq: Option<f64>,
    mc_stat_yield: Option<f64>,
    mc_stat_rel: Option<f64>,
    input_digest: Option<&'a str>,
    lumi_weight: f64,
    expected_yield: f64,
    signed: bool,
    signed_norm_policy: Option<&'static str>,
    refs: &'a [String],
}

impl<'a> From<&'a LedgerSample> for LedgerRow<'a> {
    fn from(sample: &'a LedgerSample) -> Self {
        Self {
            name: &sample.name,
            era: sample.era.as_deref(),
            campaign: sample.campaign.as_deref(),
            sqrt_s_tev: f64::from(sample.sqrt_s_gev) / 1000.0,
            xsec_pb: sample.xsec_pb,
            lumi_inv_pb: sample.lumi_inv_pb,
            sum_gen_weights: sample.sum_gen_weights,
            n_events_raw: sample.n_events_raw,
            f_neg: sample.f_neg,
            n_eff: sample.n_eff,
            sum_gen_weights_sq: sample.sum_gen_weights_sq,
            mc_stat_yield: sample.mc_stat_yield,
            mc_stat_rel: sample.mc_stat_rel,
            input_digest: sample.input_digest.as_deref(),
            lumi_weight: sample.lumi_weight.weight(),
            expected_yield: sample.expected_yield,
            signed: sample.signed,
            signed_norm_policy: sample.signed_norm_policy.map(|policy| policy.as_str()),
            refs: &sample.refs,
        }
    }
}

/// Compiled, cryptographically pinned `xsec-ledger/0` normalization ledger.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "NormLedger")]
#[derive(Clone, PartialEq)]
pub struct PyNormLedger {
    pub ledger: Arc<NormLedger>,
}

impl PyNormLedger {
    pub fn parse(json: &str) -> Result<Self> {
        let ledger = NormLedger::from_json_str(json).map_err(malformed_json)?;
        Ok(Self {
            ledger: Arc::new(ledger),
        })
    }

    fn require_sample(&self, name: &str) -> PyResult<()> {
        if self.__contains__(name) {
            Ok(())
        } else {
            Err(PyKeyError::new_err(name.to_string()))
        }
    }
}

/// Report a JSON syntax or type error as an invalid ledger.
fn malformed_json(err: XsecError) -> Error {
    match err {
        XsecError::Json(err) => {
            XsecError::InvalidLedger(format!("malformed ledger JSON: {err}")).into()
        }
        other => other.into(),
    }
}

#[pymethods]
impl PyNormLedger {
    #[classmethod]
    fn from_file(_cls: &Bound<'_, PyType>, path: PathBuf) -> Result<Self> {
        Self::parse(&read_text(&path)?)
    }

    #[classmethod]
    fn from_json(_cls: &Bound<'_, PyType>, json_str: &str) -> Result<Self> {
        Self::parse(json_str)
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
    fn eras_inv_pb(&self) -> &BTreeMap<String, f64> {
        &self.ledger.payload.eras_inv_pb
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
    fn correlated_yield_shifts(&self) -> BTreeMap<&str, PyCorrelatedYieldShift> {
        let shifts = self.ledger.payload.correlated_yield_shifts.iter();
        shifts
            .map(|(tag, shift)| {
                let inner = shift.clone();
                (tag.as_str(), PyCorrelatedYieldShift { inner })
            })
            .collect()
    }

    #[getter]
    fn total_correlated_yield_shift(&self) -> Option<PyYieldShift> {
        let shift = self.ledger.payload.total_correlated_yield_shift;
        shift.map(Into::into)
    }

    #[getter]
    fn suppressed_lints(&self) -> Vec<PySuppressedLint> {
        let suppressed = &self.ledger.payload.suppressed_lints;
        suppressed.iter().map(Into::into).collect()
    }

    fn __getitem__(&self, sample_name: &str) -> PyResult<PyLedgerSample> {
        self.require_sample(sample_name)?;
        Ok(PyLedgerSample {
            inner: self.ledger.payload.samples[sample_name].clone(),
            ledger: Arc::clone(&self.ledger),
        })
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

    fn sample_names(&self) -> Vec<&str> {
        let names = self.ledger.payload.samples.keys();
        names.map(String::as_str).collect()
    }

    fn rows(&self) -> Vec<LedgerRow<'_>> {
        let samples = self.ledger.payload.samples.values();
        samples.map(Into::into).collect()
    }

    fn verify_against_lock(&self, lock: &PyCatalog) -> Result<()> {
        Ok(self.ledger.verify_against_lock(&lock.lock)?)
    }

    fn to_canonical_json(&self) -> Result<String> {
        Ok(self.ledger.to_canonical_json()?)
    }

    fn to_pretty_json(&self) -> Result<String> {
        Ok(self.ledger.to_pretty_json()?)
    }

    fn export_json(&self) -> Result<String> {
        Ok(export_ledger_json(&self.ledger)?)
    }

    fn export_csv(&self) -> Result<String> {
        Ok(export_ledger_csv(&self.ledger)?)
    }

    fn export_correctionlib(&self) -> Result<String> {
        Ok(export_correctionlib_ledger(&self.ledger)?)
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
    ) -> Result<String> {
        let options = combine_options(
            datacard,
            bin_name,
            signal_processes,
            process_map,
            era_bins,
            nuisance_only,
            nuisance_preset,
            nuisance_rename,
        )?;
        let export = build_combine_from_ledger(&self.ledger, &options)?;
        render_combine(&export, &options, datacard)
    }

    #[pyo3(signature = (sample, lock, *, yield_mode = false, registry = None))]
    fn explain(
        &self,
        sample: &str,
        lock: &PyCatalog,
        yield_mode: bool,
        registry: Option<&PyPackRegistry>,
    ) -> Result<PyProvenance> {
        self.ledger.verify_against_lock(&lock.lock)?;
        self.require_sample(sample)?;
        lock.__getitem__(sample)?;
        let entry = self.__getitem__(sample)?;
        if yield_mode {
            entry.explain_yield(lock, registry)
        } else {
            entry.explain(lock, registry)
        }
    }

    #[pyo3(signature = (sample, lock, *, registry = None))]
    fn explain_yield(
        &self,
        sample: &str,
        lock: &PyCatalog,
        registry: Option<&PyPackRegistry>,
    ) -> Result<PyProvenance> {
        self.explain(sample, lock, true, registry)
    }

    #[pyo3(signature = (sample, lock = None, registry = None))]
    fn explain_mc_stat(
        &self,
        sample: &str,
        lock: Option<&PyCatalog>,
        registry: Option<&PyPackRegistry>,
    ) -> Result<PyProvenance> {
        if let Some(catalog) = lock {
            self.ledger.verify_against_lock(&catalog.lock)?;
        }
        self.require_sample(sample)?;
        explain_mc_stat(&self.ledger, sample, lock, registry)
    }

    fn __hash__(&self) -> isize {
        hash_json("NormLedger", serde_json::to_value(&*self.ledger))
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(py, "NormLedger", self.ledger.to_canonical_json()?)
    }

    fn __repr__(&self) -> String {
        format!(
            "NormLedger(samples={}, ledger_sha256={:?})",
            self.__len__(),
            short_digest(&self.ledger.ledger_sha256)
        )
    }
}

#[pyfunction]
#[pyo3(signature = (manifest_str, lock, *, is_json = None, registry = None, strict = false))]
pub fn build_ledger_manifest(
    manifest_str: &str,
    lock: &PyCatalog,
    is_json: Option<bool>,
    registry: Option<&PyPackRegistry>,
    strict: bool,
) -> Result<(PyNormLedger, PyLintReport)> {
    let is_json = is_json.unwrap_or_else(|| manifest_str.trim_start().starts_with('{'));
    let manifest = if is_json {
        LedgerManifest::from_json_str(manifest_str).map_err(malformed_json)?
    } else {
        LedgerManifest::from_toml_str(manifest_str)?
    };
    let registry = registry_for_lock(&lock.lock, registry)?;
    let options = LedgerOptions::new().with_strict(strict);
    let built = build_ledger(&manifest, &lock.lock, registry.as_deref(), options)?;
    let ledger = PyNormLedger {
        ledger: Arc::new(built.ledger),
    };
    let report = PyLintReport {
        inner: built.lint_report,
    };
    Ok((ledger, report))
}
