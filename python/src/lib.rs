#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use hep_xsec::diff::{diff_locks, DiffFormat};
use hep_xsec::export::{
    export_bibtex, export_table_resolved, LatexGroupBy, LatexOptions, LatexTableFormat, LatexUnits,
};
use hep_xsec::import::{audit_table_against_lock, check_table_str, TableFormat};
use hep_xsec::{
    build_lock, export, AnalysisManifest, AsymRel, LintDiagnostic, LintLevel, LintReport, LockFile,
    LockOptions, LockedSample, LookupOutcome, Pack, PackRegistry, SqrtSGeV, SuppressedLint,
    TheoryUnc, TotalRule, UncComponent, XsecError, XsecUnit,
};
use pyo3::exceptions::{PyFileNotFoundError, PyKeyError, PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyType};

fn map_err(err: XsecError) -> PyErr {
    match err {
        XsecError::UnknownProcess { .. } => PyKeyError::new_err(err.to_string()),
        _ => PyValueError::new_err(err.to_string()),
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

fn cached_bundled_registry() -> PyResult<&'static PackRegistry> {
    static CACHE: OnceLock<std::result::Result<PackRegistry, String>> = OnceLock::new();
    let res = CACHE.get_or_init(|| hep_xsec::bundled_registry().map_err(|e| e.to_string()));
    match res {
        Ok(reg) => Ok(reg),
        Err(msg) => Err(PyValueError::new_err(msg.clone())),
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

/// Validate that a pack- or manifest-referenced relative path cannot escape its base directory.
fn validate_relative_path(rel: &str, kind: &str) -> PyResult<PathBuf> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(PyValueError::new_err(format!(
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
        return Err(PyValueError::new_err(format!(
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

fn lookup_outcome_to_py(out: LookupOutcome<'_>) -> PyResult<PyLookupResult> {
    let tot = out.eval.unc.total().map_err(map_err)?;
    let source = out.process.source.clone();
    Ok(PyLookupResult {
        process: out.process.id.to_string(),
        edition: out.process.edition.clone(),
        sqrt_s_tev: out.process.sqrt_s.tev(),
        pb: out.eval.xsec.pb(),
        fb: out.eval.xsec.fb(),
        nb: out.eval.xsec.nb(),
        mb: out.eval.xsec.mb(),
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
    })
}

/// Asymmetric relative uncertainty with non-negative fractional magnitudes (`down`, `up`).
#[pyclass(frozen, name = "AsymRel")]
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

    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    fn __repr__(&self) -> String {
        format!("AsymRel(down={}, up={})", self.down, self.up)
    }
}

/// Single named relative uncertainty component with an optional correlation tag.
#[pyclass(frozen, name = "UncComponent")]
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

    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    fn __repr__(&self) -> String {
        format!(
            "UncComponent(down={}, up={}, correlation={:?})",
            self.down, self.up, self.correlation
        )
    }
}

/// Structured, asymmetric theoretical uncertainty with combination rule and component breakdown.
#[pyclass(frozen, name = "TheoryUnc")]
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

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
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
#[pyclass(frozen, name = "LookupResult")]
#[derive(Clone)]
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

    fn __repr__(&self) -> String {
        format!(
            "LookupResult(process={:?}, edition={:?}, sqrt_s_tev={}, pb={:.6}, fb={:.3})",
            self.process, self.edition, self.sqrt_s_tev, self.pb, self.fb
        )
    }
}

/// Validated `xsec-pack/0` physics reference bundle.
#[pyclass(frozen, name = "Pack")]
#[derive(Clone)]
struct PyPack {
    inner: Pack,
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
        Ok(Self { inner: pack })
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
        Ok(Self { inner: pack })
    }

    /// Load a TOML or JSON pack file, resolving any referenced sibling CSV tables relative to its parent directory.
    #[classmethod]
    fn from_file(_cls: &Bound<'_, PyType>, path: PathBuf) -> PyResult<Self> {
        Ok(Self {
            inner: load_pack_from_file(&path)?,
        })
    }

    #[getter]
    fn id(&self) -> &str {
        &self.inner.id
    }

    #[getter]
    fn edition(&self) -> &str {
        &self.inner.edition
    }

    #[getter]
    fn license(&self) -> &str {
        &self.inner.license
    }

    #[getter]
    fn superseded_by(&self) -> Option<&str> {
        self.inner.superseded_by.as_deref()
    }

    #[getter]
    fn process_ids(&self) -> Vec<String> {
        unique_process_ids(&self.inner)
    }

    #[getter]
    fn br_ids(&self) -> Vec<String> {
        unique_br_ids(&self.inner)
    }

    fn __repr__(&self) -> String {
        format!(
            "Pack(id={:?}, edition={:?}, processes={}, brs={})",
            self.inner.id,
            self.inner.edition,
            self.inner.processes.len(),
            self.inner.branching_ratios.len()
        )
    }
}

/// In-memory registry of mounted `xsec-pack/0` packs.
#[pyclass(name = "PackRegistry")]
#[derive(Clone)]
struct PyPackRegistry {
    inner: PackRegistry,
}

#[pymethods]
impl PyPackRegistry {
    #[classmethod]
    fn bundled(_cls: &Bound<'_, PyType>) -> PyResult<Self> {
        Ok(Self {
            inner: cached_bundled_registry()?.clone(),
        })
    }

    #[classmethod]
    fn empty(_cls: &Bound<'_, PyType>) -> Self {
        Self {
            inner: PackRegistry::new(),
        }
    }

    fn mount(&mut self, pack: &PyPack) -> PyResult<()> {
        self.inner.mount(pack.inner.clone()).map_err(map_err)
    }

    fn check_alias_uniqueness(&self) -> PyResult<()> {
        self.inner.check_alias_uniqueness().map_err(map_err)
    }

    #[pyo3(signature = (process, *, sqrt_s, **params))]
    fn lookup(
        &self,
        process: &str,
        sqrt_s: f64,
        params: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyLookupResult> {
        let e = SqrtSGeV::from_tev(sqrt_s).map_err(map_err)?;
        let param_map = extract_params(params)?;
        let out = self.inner.lookup(process, e, &param_map).map_err(map_err)?;
        lookup_outcome_to_py(out)
    }

    fn packs<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let mut out = Vec::new();
        for pack in self.inner.mounted_packs() {
            let d = PyDict::new(py);
            d.set_item("id", &pack.id)?;
            d.set_item("edition", &pack.edition)?;
            d.set_item("schema", &pack.schema)?;
            d.set_item("license", &pack.license)?;
            d.set_item("superseded_by", pack.superseded_by.as_deref())?;
            d.set_item(
                "sources",
                pack.sources.keys().cloned().collect::<Vec<String>>(),
            )?;
            d.set_item("process_count", pack.processes.len())?;
            d.set_item("br_count", pack.branching_ratios.len())?;
            d.set_item("process_ids", unique_process_ids(pack))?;
            d.set_item("br_ids", unique_br_ids(pack))?;
            out.push(d);
        }
        Ok(out)
    }

    fn __len__(&self) -> usize {
        self.inner.mounted_packs().count()
    }

    fn __repr__(&self) -> String {
        format!("PackRegistry(packs={})", self.inner.mounted_packs().count())
    }
}

/// Single emitted lint diagnostic (`XS001`..`XS018`).
#[pyclass(frozen, name = "LintDiagnostic")]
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
    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    fn __repr__(&self) -> String {
        format!(
            "LintDiagnostic(code={:?}, rule={:?}, level={:?}, sample={:?}, message={:?})",
            self.code, self.rule, self.level, self.sample, self.message
        )
    }
}

/// Record of an explicitly suppressed diagnostic with its justification.
#[pyclass(frozen, name = "SuppressedLint")]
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
    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    fn __repr__(&self) -> String {
        format!(
            "SuppressedLint(code={:?}, rule={:?}, sample={:?}, reason={:?})",
            self.code, self.rule, self.sample, self.reason
        )
    }
}

/// Aggregated lint report produced during lock compilation.
#[pyclass(frozen, name = "LintReport")]
#[derive(Clone)]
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
            .map_err(|e| PyValueError::new_err(e.to_string()))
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
#[pyclass(frozen, name = "LockedSample")]
#[derive(Clone)]
struct PyLockedSample {
    inner: LockedSample,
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
#[pyclass(frozen, name = "Catalog")]
#[derive(Clone)]
struct PyCatalog {
    lock: LockFile,
}

#[pymethods]
impl PyCatalog {
    #[classmethod]
    fn from_lock(_cls: &Bound<'_, PyType>, path: PathBuf) -> PyResult<Self> {
        let text = std::fs::read_to_string(&path).map_err(|err| map_io_err(&path, err))?;
        let lock = LockFile::from_json_str(&text).map_err(map_err)?;
        Ok(Self { lock })
    }

    #[classmethod]
    fn from_lock_json(_cls: &Bound<'_, PyType>, json_str: &str) -> PyResult<Self> {
        let lock = LockFile::from_json_str(json_str).map_err(map_err)?;
        Ok(Self { lock })
    }

    #[getter]
    fn lock_sha256(&self) -> &str {
        &self.lock.lock_sha256
    }

    fn __getitem__(&self, sample_name: &str) -> PyResult<PyLockedSample> {
        match self.lock.payload.samples.get(sample_name) {
            Some(sample) => Ok(PyLockedSample {
                inner: sample.clone(),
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
        let reg = match registry {
            Some(r) => &r.inner,
            None => cached_bundled_registry()?,
        };
        export::export_json_resolved(&self.lock, reg).map_err(map_err)
    }

    #[pyo3(signature = (registry = None))]
    fn export_csv(&self, registry: Option<&PyPackRegistry>) -> PyResult<String> {
        let reg = match registry {
            Some(r) => &r.inner,
            None => cached_bundled_registry()?,
        };
        export::export_csv_resolved(&self.lock, reg).map_err(map_err)
    }

    #[pyo3(signature = (*, format = "latex", group_by = "none", units = "auto", siunitx = false, longtable = false, caption = None, registry = None))]
    #[allow(clippy::too_many_arguments)]
    fn to_latex(
        &self,
        format: &str,
        group_by: &str,
        units: &str,
        siunitx: bool,
        longtable: bool,
        caption: Option<String>,
        registry: Option<&PyPackRegistry>,
    ) -> PyResult<String> {
        let table_fmt = match format.to_ascii_lowercase().as_str() {
            "latex" | "tex" => LatexTableFormat::Latex,
            "markdown" | "md" => LatexTableFormat::Markdown,
            other => {
                return Err(PyValueError::new_err(format!(
                    "invalid table format '{other}' (expected 'latex' or 'markdown')"
                )))
            }
        };
        let group = match group_by.to_ascii_lowercase().as_str() {
            "era" => LatexGroupBy::Era,
            "process" => LatexGroupBy::Process,
            "none" => LatexGroupBy::None,
            other => {
                return Err(PyValueError::new_err(format!(
                    "invalid group_by '{other}' (expected 'era', 'process', or 'none')"
                )))
            }
        };
        let unit_mode = match units.to_ascii_lowercase().as_str() {
            "pb" => LatexUnits::Pb,
            "fb" => LatexUnits::Fb,
            "auto" => LatexUnits::Auto,
            other => {
                return Err(PyValueError::new_err(format!(
                    "invalid units '{other}' (expected 'pb', 'fb', or 'auto')"
                )))
            }
        };
        let mut opts = LatexOptions::new()
            .with_format(table_fmt)
            .with_group_by(group)
            .with_units(unit_mode)
            .with_siunitx(siunitx)
            .with_longtable(longtable);
        opts.caption = caption;
        let reg = match registry {
            Some(r) => &r.inner,
            None => cached_bundled_registry()?,
        };
        export_table_resolved(&self.lock, Some(reg), &opts).map_err(map_err)
    }

    fn to_bibtex(&self) -> String {
        export_bibtex(&self.lock)
    }

    fn explain(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            &mut out,
            "Factor breakdown (lock {}):",
            self.lock.lock_sha256
        );
        for s in self.lock.payload.samples.values() {
            let proc = s.process.as_deref().unwrap_or("generator-anchored");
            let xs = s
                .xsec_pb
                .map(|v| format!("{v:.6} pb"))
                .unwrap_or_else(|| "deferred (off-node)".to_string());
            let _ = writeln!(
                &mut out,
                "  {} ({} TeV, {proc}) => {xs}",
                s.name,
                f64::from(s.sqrt_s_gev) / 1000.0
            );
            if let Some(f) = &s.factors {
                let _ = writeln!(
                    &mut out,
                    "      anchor={:.6} pb, br={:.6}, filter_eff={:.6}, mult={:.4}, k={:.4}, k_ew={:.4}",
                    f.anchor_pb, f.br, f.filter_eff, f.multiplicity, f.k_factor, f.k_ew
                );
            }
            if let Some(g) = s.generator_xsec_pb {
                let ik = s
                    .implied_k
                    .map(|k| format!(", implied_k={k:.4}"))
                    .unwrap_or_default();
                let _ = writeln!(&mut out, "      generator={g:.6} pb{ik}");
            }
            if s.overridden {
                let reason = s.override_reason.as_deref().unwrap_or("explicit override");
                let _ = writeln!(&mut out, "      OVERRIDDEN: {reason}");
            }
            if !s.refs.is_empty() {
                let _ = writeln!(&mut out, "      refs: {}", s.refs.join(", "));
            }
        }
        out
    }

    fn __repr__(&self) -> String {
        let short = &self.lock.lock_sha256[..12.min(self.lock.lock_sha256.len())];
        format!(
            "Catalog(samples={}, lock_sha256={short:?})",
            self.lock.payload.samples.len()
        )
    }
}

#[pyfunction]
#[pyo3(signature = (process, *, sqrt_s, **params))]
fn lookup(
    process: &str,
    sqrt_s: f64,
    params: Option<&Bound<'_, PyDict>>,
) -> PyResult<PyLookupResult> {
    let e = SqrtSGeV::from_tev(sqrt_s).map_err(map_err)?;
    let param_map = extract_params(params)?;
    let reg = cached_bundled_registry()?;
    let out = reg.lookup(process, e, &param_map).map_err(map_err)?;
    lookup_outcome_to_py(out)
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
    let options = LockOptions::new().with_strict(strict);
    let built = if let Some(base_dir) = manifest_dir.filter(|_| !manifest.overlays.is_empty()) {
        let base = if base_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            base_dir.as_path()
        };
        let mut reg = match registry {
            Some(r) => r.inner.clone(),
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
            Some(reg) => build_lock(&manifest, &reg.inner, options).map_err(map_err)?,
            None => {
                let reg = cached_bundled_registry()?;
                build_lock(&manifest, reg, options).map_err(map_err)?
            }
        }
    };
    Ok((
        PyCatalog { lock: built.lock },
        PyLintReport {
            inner: built.lint_report,
        },
    ))
}

#[pyfunction]
#[pyo3(signature = (old_lock, new_lock, *, format = "text"))]
fn diff(old_lock: &PyCatalog, new_lock: &PyCatalog, format: &str) -> PyResult<String> {
    let diff_fmt = match format.to_ascii_lowercase().as_str() {
        "text" => DiffFormat::Text,
        "markdown" | "md" => DiffFormat::Markdown,
        "json" => DiffFormat::Json,
        other => {
            return Err(PyValueError::new_err(format!(
                "invalid diff format '{other}' (expected 'text', 'markdown', or 'json')"
            )))
        }
    };
    diff_locks(&old_lock.lock, &new_lock.lock)
        .format(diff_fmt)
        .map_err(map_err)
}

#[pyfunction]
#[pyo3(signature = (table_str, *, format = "auto", against = None, rel_tol = 1e-4, as_json = false))]
fn check_table_with_status(
    table_str: &str,
    format: &str,
    against: Option<&PyCatalog>,
    rel_tol: f64,
    as_json: bool,
) -> PyResult<(String, bool)> {
    let tbl_fmt = match format.to_ascii_lowercase().as_str() {
        "auto" => TableFormat::Auto,
        "csv" => TableFormat::Csv,
        "json" => TableFormat::Json,
        other => {
            return Err(PyValueError::new_err(format!(
                "invalid table format '{other}' (expected 'auto', 'csv', or 'json')"
            )))
        }
    };
    match against {
        Some(cat) => {
            let report = audit_table_against_lock(table_str, tbl_fmt, &cat.lock, rel_tol)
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
#[pyo3(signature = (table_str, *, format = "auto", against = None, rel_tol = 1e-4, as_json = false))]
fn check_table(
    table_str: &str,
    format: &str,
    against: Option<&PyCatalog>,
    rel_tol: f64,
    as_json: bool,
) -> PyResult<String> {
    Ok(check_table_with_status(table_str, format, against, rel_tol, as_json)?.0)
}

#[pymodule]
fn _hep_xsec(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_class::<PyAsymRel>()?;
    m.add_class::<PyUncComponent>()?;
    m.add_class::<PyTheoryUnc>()?;
    m.add_class::<PyLookupResult>()?;
    m.add_class::<PyPack>()?;
    m.add_class::<PyPackRegistry>()?;
    m.add_class::<PyLintDiagnostic>()?;
    m.add_class::<PySuppressedLint>()?;
    m.add_class::<PyLintReport>()?;
    m.add_class::<PyLockedSample>()?;
    m.add_class::<PyCatalog>()?;
    m.add_function(wrap_pyfunction!(lookup, m)?)?;
    m.add_function(wrap_pyfunction!(lock_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(diff, m)?)?;
    m.add_function(wrap_pyfunction!(check_table, m)?)?;
    m.add_function(wrap_pyfunction!(check_table_with_status, m)?)?;
    Ok(())
}
