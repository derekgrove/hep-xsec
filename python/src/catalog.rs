//! Locked samples and the catalogs they belong to.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use hep_xsec::diff::{diff_locks_with_options, DiffFormat};
use hep_xsec::export::{
    build_combine_from_lock, export_bibtex, export_correctionlib_lock, export_csv,
    export_csv_resolved, export_fig_lock, export_json, export_json_resolved, export_table_resolved,
    LatexGroupBy, LatexOptions, LatexRounding, LatexTableFormat, LatexUnits,
};
use hep_xsec::import::{audit_table_against_lock_full, check_table_str, TableFormat};
use hep_xsec::{
    build_lock, AnalysisManifest, LockFile, LockOptions, LockedSample, MatchMode, XsecError,
    XsecUnit,
};
use pyo3::exceptions::PyKeyError;
use pyo3::prelude::*;
use pyo3::types::{PyString, PyTuple, PyType};

use crate::convert::choice;
use crate::error::{read_text, Error, Result};
use crate::export::{combine_options, fig_options, render_combine};
use crate::hash::{hash_fields, hash_json};
use crate::lint::PyLintReport;
use crate::pickle::{reduce, reduce_sample, sample_payload};
use crate::provenance::PyProvenance;
use crate::registry::{
    load_pack, registry_for_lock, registry_or_bundled, relative_path, PyPackRegistry,
};
use crate::values::{pb_to, PyTheoryUnc};

/// First 12 characters of a digest, for display (UTF-8 safe).
pub fn short_digest(digest: &str) -> &str {
    let end = digest
        .char_indices()
        .nth(12)
        .map_or(digest.len(), |(idx, _)| idx);
    &digest[..end]
}

/// Typed locked sample entry inside an `xsec-lock/0` catalog.
/// Exposes explicit unit accessors (`.pb`, `.fb`, `.nb`, `.mb`) only — intentionally has
/// no `.value` attribute and no `__float__` method.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "LockedSample")]
#[derive(Clone)]
pub struct PyLockedSample {
    inner: LockedSample,
    lock: Arc<LockFile>,
}

impl PartialEq for PyLockedSample {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner && self.lock.lock_sha256 == other.lock.lock_sha256
    }
}

impl PyLockedSample {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let (lock_json, name) = sample_payload("lock_json", payload)?;
        Ok(PyCatalog::parse(&lock_json)?.__getitem__(&name)?)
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
        self.inner.xsec_pb.map(|pb| pb_to(XsecUnit::Fb, pb))
    }

    #[getter]
    fn nb(&self) -> Option<f64> {
        self.inner.xsec_pb.map(|pb| pb_to(XsecUnit::Nb, pb))
    }

    #[getter]
    fn mb(&self) -> Option<f64> {
        self.inner.xsec_pb.map(|pb| pb_to(XsecUnit::Mb, pb))
    }

    #[getter]
    fn unc(&self) -> Option<PyTheoryUnc> {
        let inner = self.inner.unc.clone()?;
        Some(PyTheoryUnc { inner })
    }

    #[getter]
    fn process(&self) -> Option<&str> {
        self.inner.process.as_deref()
    }

    #[getter]
    fn order_label(&self) -> Option<&str> {
        self.inner.order.as_ref().map(|order| order.label.as_str())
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
    fn refs(&self) -> &[String] {
        &self.inner.refs
    }

    #[getter]
    fn exact_node(&self) -> bool {
        self.inner.exact_node
    }

    #[getter]
    fn params(&self) -> &BTreeMap<String, f64> {
        &self.inner.params
    }

    #[pyo3(signature = (registry = None))]
    fn explain(&self, registry: Option<&PyPackRegistry>) -> Result<PyProvenance> {
        let registry = registry_for_lock(&self.lock, registry)?;
        Ok(self.inner.explain(&self.lock, registry.as_deref())?.into())
    }

    fn __hash__(&self) -> isize {
        let sample = serde_json::to_value(&self.inner).unwrap_or_default();
        hash_fields("LockedSample", &[&self.lock.lock_sha256, &sample])
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        let lock_json = self.lock.to_canonical_json()?;
        reduce_sample(py, "LockedSample", "lock_json", &lock_json, self.name())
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

/// One sample of `Catalog.rows()`, as a dict.
#[derive(IntoPyObject)]
struct CatalogRow<'a> {
    name: &'a str,
    dataset: Option<&'a str>,
    campaign: Option<&'a str>,
    sqrt_s_tev: f64,
    xsec_pb: Option<f64>,
    xsec_fb: Option<f64>,
    xsec_nb: Option<f64>,
    xsec_mb: Option<f64>,
    unc_down_rel: Option<f64>,
    unc_up_rel: Option<f64>,
    process: Option<&'a str>,
    order_label: Option<&'a str>,
    exact_node: bool,
    implied_k: Option<f64>,
    overridden: bool,
    override_reason: Option<&'a str>,
    refs: &'a [String],
    params: &'a BTreeMap<String, f64>,
}

/// ARC-frozen `xsec-lock/0` catalog verified by SHA-256.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "Catalog")]
#[derive(Clone, PartialEq)]
pub struct PyCatalog {
    pub lock: Arc<LockFile>,
}

impl PyCatalog {
    pub fn parse(json: &str) -> Result<Self> {
        let lock = LockFile::from_json_str(json).map_err(|err| match err {
            XsecError::Json(err) => {
                XsecError::InvalidLock(format!("malformed lockfile JSON: {err}"))
            }
            other => other,
        })?;
        Ok(Self {
            lock: Arc::new(lock),
        })
    }
}

#[pymethods]
impl PyCatalog {
    #[classmethod]
    fn from_lock(_cls: &Bound<'_, PyType>, path: PathBuf) -> Result<Self> {
        Self::parse(&read_text(&path)?)
    }

    #[classmethod]
    fn from_lock_json(_cls: &Bound<'_, PyType>, json_str: &str) -> Result<Self> {
        Self::parse(json_str)
    }

    #[getter]
    fn lock_sha256(&self) -> &str {
        &self.lock.lock_sha256
    }

    pub fn __getitem__(&self, sample_name: &str) -> PyResult<PyLockedSample> {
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

    fn sample_names(&self) -> Vec<&str> {
        let names = self.lock.payload.samples.keys();
        names.map(String::as_str).collect()
    }

    fn rows(&self) -> Result<Vec<CatalogRow<'_>>> {
        let samples = self.lock.payload.samples.values();
        samples
            .map(|sample| {
                let total = sample.unc.as_ref().map(|unc| unc.total()).transpose()?;
                let in_unit = |unit| sample.xsec_pb.map(|pb| pb_to(unit, pb));
                Ok(CatalogRow {
                    name: &sample.name,
                    dataset: sample.dataset.as_deref(),
                    campaign: sample.campaign.as_deref(),
                    sqrt_s_tev: f64::from(sample.sqrt_s_gev) / 1000.0,
                    xsec_pb: sample.xsec_pb,
                    xsec_fb: in_unit(XsecUnit::Fb),
                    xsec_nb: in_unit(XsecUnit::Nb),
                    xsec_mb: in_unit(XsecUnit::Mb),
                    unc_down_rel: total.map(|total| total.down),
                    unc_up_rel: total.map(|total| total.up),
                    process: sample.process.as_deref(),
                    order_label: sample.order.as_ref().map(|order| order.label.as_str()),
                    exact_node: sample.exact_node,
                    implied_k: sample.implied_k,
                    overridden: sample.overridden,
                    override_reason: sample.override_reason.as_deref(),
                    refs: &sample.refs,
                    params: &sample.params,
                })
            })
            .collect()
    }

    fn to_canonical_json(&self) -> Result<String> {
        Ok(self.lock.to_canonical_json()?)
    }

    fn to_pretty_json(&self) -> Result<String> {
        Ok(self.lock.to_pretty_json()?)
    }

    #[pyo3(signature = (registry = None))]
    fn export_json(&self, registry: Option<&PyPackRegistry>) -> Result<String> {
        Ok(match registry_for_lock(&self.lock, registry)? {
            Some(registry) => export_json_resolved(&self.lock, &registry)?,
            None => export_json(&self.lock)?,
        })
    }

    #[pyo3(signature = (registry = None))]
    fn export_csv(&self, registry: Option<&PyPackRegistry>) -> Result<String> {
        Ok(match registry_for_lock(&self.lock, registry)? {
            Some(registry) => export_csv_resolved(&self.lock, &registry)?,
            None => export_csv(&self.lock)?,
        })
    }

    #[pyo3(signature = (registry = None))]
    fn export_correctionlib(&self, registry: Option<&PyPackRegistry>) -> Result<String> {
        let registry = registry_for_lock(&self.lock, registry)?;
        Ok(export_correctionlib_lock(&self.lock, registry.as_deref())?)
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
        let registry = registry_for_lock(&self.lock, registry)?;
        let export = build_combine_from_lock(&self.lock, registry.as_deref(), &options)?;
        render_combine(&export, &options, datacard)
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
    ) -> Result<String> {
        let options = fig_options(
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
        let registry = registry_for_lock(&self.lock, registry)?;
        Ok(export_fig_lock(&self.lock, registry.as_deref(), &options)?)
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
    ) -> Result<String> {
        self.table(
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
    ) -> Result<String> {
        let mut options = LatexOptions::new();
        options.format = choice(
            "table format",
            format,
            "'latex' or 'markdown'",
            [
                ("latex", LatexTableFormat::Latex),
                ("tex", LatexTableFormat::Latex),
                ("markdown", LatexTableFormat::Markdown),
                ("md", LatexTableFormat::Markdown),
            ],
        )?;
        options.group_by = choice(
            "group_by",
            group_by,
            "'era', 'process', or 'none'",
            [
                ("era", LatexGroupBy::Era),
                ("process", LatexGroupBy::Process),
                ("none", LatexGroupBy::None),
            ],
        )?;
        options.units = choice(
            "units",
            units,
            "'pb', 'fb', or 'auto'",
            [
                ("pb", LatexUnits::Pb),
                ("fb", LatexUnits::Fb),
                ("auto", LatexUnits::Auto),
            ],
        )?;
        options.rounding = choice(
            "rounding",
            rounding,
            "'sigfig' or 'pdg'",
            [
                ("sigfig", LatexRounding::SigFig2),
                ("sigfig2", LatexRounding::SigFig2),
                ("pdg", LatexRounding::Pdg354),
                ("pdg354", LatexRounding::Pdg354),
            ],
        )?;
        options.siunitx = siunitx;
        options.longtable = longtable;
        options.caption = caption;
        options.provenance_appendix = provenance_appendix;
        let registry = registry_for_lock(&self.lock, registry)?;
        Ok(export_table_resolved(
            &self.lock,
            registry.as_deref(),
            &options,
        )?)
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
    ) -> Result<Bound<'py, PyAny>> {
        if let Some(name) = sample {
            let report = self.__getitem__(name)?.explain(registry)?;
            return Ok(report.into_pyobject(py)?.into_any());
        }
        let registry = registry_for_lock(&self.lock, registry)?;
        let mut texts = Vec::with_capacity(self.__len__());
        for sample in self.lock.payload.samples.values() {
            let report = sample.explain(&self.lock, registry.as_deref())?;
            texts.push(report.render_text());
        }
        Ok(PyString::new(py, &texts.join("\n")).into_any())
    }

    fn __hash__(&self) -> isize {
        hash_json("Catalog", serde_json::to_value(&*self.lock))
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(py, "Catalog", self.lock.to_canonical_json()?)
    }

    fn __repr__(&self) -> String {
        format!(
            "Catalog(samples={}, lock_sha256={:?})",
            self.__len__(),
            short_digest(&self.lock.lock_sha256)
        )
    }
}

#[pyfunction]
#[pyo3(signature = (manifest_toml, *, registry = None, strict = false, manifest_dir = None))]
pub fn lock_manifest(
    manifest_toml: &str,
    registry: Option<&PyPackRegistry>,
    strict: bool,
    manifest_dir: Option<PathBuf>,
) -> Result<(PyCatalog, PyLintReport)> {
    let manifest = AnalysisManifest::from_toml_str(manifest_toml)?;
    let mut registry = registry_or_bundled(registry)?;
    if !manifest.overlays.is_empty() {
        let directory = manifest_dir.ok_or_else(|| {
            Error::invalid_value(
                "inline manifest declares overlays but manifest_dir was not provided",
            )
        })?;
        let extended = Arc::make_mut(&mut registry);
        for overlay in &manifest.overlays {
            let path = directory.join(relative_path(overlay, "overlay")?);
            extended.mount(load_pack(&path)?)?;
        }
        extended.check_alias_uniqueness()?;
    }
    let built = build_lock(&manifest, &registry, LockOptions::new().with_strict(strict))?;
    let catalog = PyCatalog {
        lock: Arc::new(built.lock),
    };
    let report = PyLintReport {
        inner: built.lint_report,
    };
    Ok((catalog, report))
}

pub fn match_mode(match_by: &str) -> Result<MatchMode> {
    choice(
        "match_by",
        match_by,
        "'name' or 'dataset'",
        [("name", MatchMode::Name), ("dataset", MatchMode::Dataset)],
    )
}

/// Rendered diff text, optionally paired with a boolean indicating whether any difference exists.
#[derive(IntoPyObject)]
pub enum Comparison {
    Rendered(String),
    WithChanged(String, bool),
}

#[pyfunction]
#[pyo3(signature = (old_lock, new_lock, *, format = "text", return_changed = false, match_by = "name", old_registry = None, new_registry = None))]
pub fn diff(
    old_lock: &PyCatalog,
    new_lock: &PyCatalog,
    format: &str,
    return_changed: bool,
    match_by: &str,
    old_registry: Option<&PyPackRegistry>,
    new_registry: Option<&PyPackRegistry>,
) -> Result<Comparison> {
    let format = choice(
        "diff format",
        format,
        "'text', 'markdown', or 'json'",
        [
            ("text", DiffFormat::Text),
            ("markdown", DiffFormat::Markdown),
            ("md", DiffFormat::Markdown),
            ("json", DiffFormat::Json),
        ],
    )?;
    let match_by = match_mode(match_by)?;
    for (catalog, registry) in [(old_lock, old_registry), (new_lock, new_registry)] {
        if let Some(registry) = registry {
            catalog.lock.verify_lock_packs(&*registry.snapshot()?)?;
        }
    }
    let difference = diff_locks_with_options(&old_lock.lock, &new_lock.lock, match_by)?;
    let rendered = difference.format(format)?;
    Ok(if return_changed {
        Comparison::WithChanged(rendered, !difference.is_empty())
    } else {
        Comparison::Rendered(rendered)
    })
}

#[pyfunction]
#[pyo3(signature = (table_str, *, format = "auto", against = None, rel_tol = 1e-4, unc_rel_tol = 0.01, as_json = false, registry = None))]
pub fn check_table_with_status(
    table_str: &str,
    format: &str,
    against: Option<&PyCatalog>,
    rel_tol: f64,
    unc_rel_tol: f64,
    as_json: bool,
    registry: Option<&PyPackRegistry>,
) -> Result<(String, bool)> {
    if !unc_rel_tol.is_finite() || unc_rel_tol < 0.0 {
        return Err(Error::invalid_value(format!(
            "invalid numeric value for unc_rel_tol: {unc_rel_tol} (must be finite and >= 0)"
        )));
    }
    let format = choice(
        "table format",
        format,
        "'auto', 'csv', or 'json'",
        [
            ("auto", TableFormat::Auto),
            ("csv", TableFormat::Csv),
            ("json", TableFormat::Json),
        ],
    )?;
    let Some(PyCatalog { lock }) = against else {
        let report = check_table_str(table_str, format)?;
        let rendered = if as_json {
            report.to_json_pretty()?
        } else {
            report.to_text()
        };
        return Ok((rendered, report.has_errors()));
    };
    let registry = registry_for_lock(lock, registry)?;
    let report = audit_table_against_lock_full(
        table_str,
        format,
        lock,
        registry.as_deref(),
        rel_tol,
        Some(unc_rel_tol),
    )?;
    let rendered = if as_json {
        report.to_json_pretty()?
    } else {
        report.to_text()
    };
    Ok((rendered, report.has_mismatches()))
}

#[pyfunction]
#[pyo3(signature = (table_str, *, format = "auto", against = None, rel_tol = 1e-4, unc_rel_tol = 0.01, as_json = false, registry = None))]
pub fn check_table(
    table_str: &str,
    format: &str,
    against: Option<&PyCatalog>,
    rel_tol: f64,
    unc_rel_tol: f64,
    as_json: bool,
    registry: Option<&PyPackRegistry>,
) -> Result<String> {
    let (rendered, _) = check_table_with_status(
        table_str,
        format,
        against,
        rel_tol,
        unc_rel_tol,
        as_json,
        registry,
    )?;
    Ok(rendered)
}
