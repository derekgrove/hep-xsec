//! Packs, and the registry they are mounted in.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use hep_xsec::cli::about_json_value;
use hep_xsec::{LockFile, Pack, PackRegistry, SupersessionScope};
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{IntoPyDict, PyDict, PyType};
use serde_json::Value;

use crate::convert::{choice, json_to_py};
use crate::error::{exception_class, read_text, Error, Result};
use crate::lookup::{explain_br, explain_process, lookup_in, PyLookupResult};
use crate::provenance::PyProvenance;

/// Validated `xsec-pack/0` physics reference bundle (thread-safe under free-threaded CPython).
#[pyclass(frozen, module = "hep_xsec._hep_xsec", name = "Pack")]
pub struct PyPack {
    inner: RwLock<Pack>,
}

impl PyPack {
    fn new(pack: Pack) -> Self {
        Self {
            inner: RwLock::new(pack),
        }
    }

    fn read(&self) -> Result<RwLockReadGuard<'_, Pack>> {
        self.inner.read().map_err(|_| poisoned("Pack"))
    }
}

fn poisoned(what: &str) -> Error {
    PyRuntimeError::new_err(format!("{what} lock poisoned")).into()
}

#[pymethods]
impl PyPack {
    #[classmethod]
    #[pyo3(signature = (toml_str, tables = None))]
    fn from_toml_str(
        _cls: &Bound<'_, PyType>,
        toml_str: &str,
        tables: Option<BTreeMap<String, String>>,
    ) -> Result<Self> {
        let tables = tables.unwrap_or_default();
        let pack = Pack::from_toml_str(toml_str, |name| tables.get(name).map(String::as_str))?;
        Ok(Self::new(pack))
    }

    #[classmethod]
    #[pyo3(signature = (json_str, tables = None))]
    fn from_json_str(
        _cls: &Bound<'_, PyType>,
        json_str: &str,
        tables: Option<BTreeMap<String, String>>,
    ) -> Result<Self> {
        let tables = tables.unwrap_or_default();
        let pack = Pack::from_json_str(json_str, |name| tables.get(name).map(String::as_str))?;
        Ok(Self::new(pack))
    }

    /// Load a TOML or JSON pack file, resolving any referenced sibling CSV tables relative to its parent directory.
    #[classmethod]
    fn from_file(_cls: &Bound<'_, PyType>, path: PathBuf) -> Result<Self> {
        Ok(Self::new(load_pack(&path)?))
    }

    #[getter]
    fn id(&self) -> Result<String> {
        Ok(self.read()?.id.clone())
    }

    #[getter]
    fn edition(&self) -> Result<String> {
        Ok(self.read()?.edition.clone())
    }

    #[getter]
    fn license(&self) -> Result<String> {
        Ok(self.read()?.license.clone())
    }

    #[getter]
    fn content_sha256(&self) -> Result<String> {
        Ok(self.read()?.content_sha256.clone())
    }

    #[getter]
    fn superseded_by(&self) -> Result<Option<String>> {
        Ok(self.read()?.superseded_by.clone())
    }

    #[getter]
    fn supersession_scope(&self) -> Result<Option<&'static str>> {
        Ok(supersession_scope(&*self.read()?))
    }

    #[pyo3(signature = (superseded_by, scope = "all"))]
    fn set_supersession(&self, superseded_by: &str, scope: &str) -> Result<()> {
        let scope = parse_supersession(superseded_by, scope)?;
        let mut pack = self.inner.write().map_err(|_| poisoned("Pack"))?;
        pack.superseded_by = Some(superseded_by.to_string());
        pack.supersession_scope = scope;
        Ok(())
    }

    #[getter]
    fn process_ids(&self) -> Result<Vec<String>> {
        Ok(process_ids(&*self.read()?))
    }

    #[getter]
    fn br_ids(&self) -> Result<Vec<String>> {
        Ok(br_ids(&*self.read()?))
    }

    fn __repr__(&self) -> Result<String> {
        let pack = self.read()?;
        Ok(format!(
            "Pack(id={:?}, edition={:?}, processes={}, brs={})",
            pack.id,
            pack.edition,
            pack.processes.len(),
            pack.branching_ratios.len()
        ))
    }
}

/// Returns the supersession scope string if `pack` is marked superseded.
fn supersession_scope(pack: &Pack) -> Option<&'static str> {
    let superseded_by = pack.superseded_by.as_ref();
    superseded_by.map(|_| pack.supersession_scope.as_str())
}

fn parse_supersession(superseded_by: &str, scope: &str) -> Result<SupersessionScope> {
    if superseded_by.trim().is_empty() {
        return Err(Error::invalid_value(
            "superseded_by must be a non-empty string",
        ));
    }
    choice(
        "supersession scope",
        scope,
        "'all', 'processes_only', or 'branching_ratios_only'",
        [
            ("all", SupersessionScope::All),
            ("processes_only", SupersessionScope::ProcessesOnly),
            (
                "branching_ratios_only",
                SupersessionScope::BranchingRatiosOnly,
            ),
        ],
    )
}

/// The IDs of a pack's processes. An ID is repeated for every energy, but listed once.
fn process_ids(pack: &Pack) -> Vec<String> {
    distinct(pack.processes.iter().map(|process| process.id.to_string()))
}

fn br_ids(pack: &Pack) -> Vec<String> {
    distinct(pack.branching_ratios.iter().map(|br| br.id.to_string()))
}

fn distinct(ids: impl Iterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    ids.filter(|id| seen.insert(id.clone())).collect()
}

/// Load a pack file and the CSV tables it refers to.
pub fn load_pack(path: &Path) -> Result<Pack> {
    let text = read_text(path)?;
    let extension = path.extension().unwrap_or_default();
    let is_json = extension.eq_ignore_ascii_case("json");
    // Malformed documents are reported by the pack parser below.
    let document: Value = if is_json {
        serde_json::from_str(&text).unwrap_or_default()
    } else {
        toml::from_str(&text).unwrap_or_default()
    };

    let directory = path.parent().unwrap_or(path);
    let mut tables = BTreeMap::new();
    for name in table_names(&document) {
        let table_path = directory.join(relative_path(name, "table")?);
        match std::fs::read_to_string(&table_path) {
            Ok(csv) => drop(tables.insert(name, csv)),
            // Missing tables are reported by the pack parser below.
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(Error::io(&table_path, &err)),
        }
    }
    let table = |name: &str| tables.get(name).map(String::as_str);
    Ok(if is_json {
        Pack::from_json_str(&text, table)?
    } else {
        Pack::from_toml_str(&text, table)?
    })
}

/// The files named by `process[*].table` and `br[*].table`, ignoring `x-*` extension maps.
fn table_names(document: &Value) -> BTreeSet<&str> {
    let sections = ["process", "br"].into_iter();
    sections
        .filter_map(|section| document.get(section)?.as_array())
        .flatten()
        .filter_map(|entry| entry.get("table")?.as_str())
        .collect()
}

/// Require a path named by a pack or manifest to stay inside the directory of that file.
pub fn relative_path<'a>(path: &'a str, kind: &str) -> Result<&'a Path> {
    let disallowed =
        |rule| Error::invalid_value(format!("disallowed {kind} path '{path}': must be {rule}"));
    if path.is_empty() || path.contains('\0') {
        return Err(disallowed("a non-empty relative path"));
    }
    let escapes = Path::new(path).components().any(|part| {
        matches!(
            part,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    });
    if escapes {
        return Err(disallowed(
            "a relative path without '..' or root/prefix components",
        ));
    }
    Ok(Path::new(path))
}

/// In-memory registry of mounted `xsec-pack/0` packs (thread-safe under free-threaded CPython).
#[pyclass(frozen, module = "hep_xsec._hep_xsec", name = "PackRegistry")]
pub struct PyPackRegistry {
    /// Readers take a snapshot and release the lock at once; writers copy a shared registry first.
    inner: RwLock<Arc<PackRegistry>>,
}

impl PyPackRegistry {
    fn new(registry: Arc<PackRegistry>) -> Self {
        Self {
            inner: RwLock::new(registry),
        }
    }

    pub fn snapshot(&self) -> Result<Arc<PackRegistry>> {
        let registry = self.inner.read().map_err(|_| poisoned("PackRegistry"))?;
        Ok(Arc::clone(&registry))
    }

    fn write(&self) -> Result<RwLockWriteGuard<'_, Arc<PackRegistry>>> {
        self.inner.write().map_err(|_| poisoned("PackRegistry"))
    }
}

/// One mounted pack, as a dict.
#[derive(IntoPyObject)]
struct PackSummary {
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

impl From<&Pack> for PackSummary {
    fn from(pack: &Pack) -> Self {
        Self {
            id: pack.id.clone(),
            edition: pack.edition.clone(),
            schema: pack.schema.clone(),
            license: pack.license.clone(),
            content_sha256: pack.content_sha256.clone(),
            superseded_by: pack.superseded_by.clone(),
            supersession_scope: supersession_scope(pack),
            sources: pack.sources.keys().cloned().collect(),
            process_count: pack.processes.len(),
            br_count: pack.branching_ratios.len(),
            process_ids: process_ids(pack),
            br_ids: br_ids(pack),
        }
    }
}

#[pymethods]
impl PyPackRegistry {
    #[classmethod]
    fn bundled(_cls: &Bound<'_, PyType>) -> Result<Self> {
        Ok(Self::new(bundled_registry()?))
    }

    #[classmethod]
    fn empty(_cls: &Bound<'_, PyType>) -> Self {
        Self::new(Arc::default())
    }

    fn mount(&self, pack: &PyPack) -> Result<()> {
        let pack = pack.read()?.clone();
        Ok(Arc::make_mut(&mut *self.write()?).mount(pack)?)
    }

    #[pyo3(signature = (pack_id, edition, superseded_by, scope = "all"))]
    fn set_supersession(
        &self,
        pack_id: &str,
        edition: &str,
        superseded_by: &str,
        scope: &str,
    ) -> Result<()> {
        let scope = parse_supersession(superseded_by, scope)?;
        let mut registry = self.write()?;
        Ok(Arc::make_mut(&mut *registry).set_supersession(
            pack_id,
            edition,
            superseded_by,
            scope,
        )?)
    }

    fn check_alias_uniqueness(&self) -> Result<()> {
        Ok(self.snapshot()?.check_alias_uniqueness()?)
    }

    #[pyo3(signature = (process, *, sqrt_s, **params))]
    fn lookup<'py>(
        &self,
        py: Python<'py>,
        process: &str,
        sqrt_s: f64,
        params: Option<&Bound<'_, PyDict>>,
    ) -> Result<Bound<'py, PyLookupResult>> {
        lookup_in(py, Some(self), process, sqrt_s, params)
    }

    #[pyo3(signature = (process, *, sqrt_s, **params))]
    fn explain_process(
        &self,
        py: Python<'_>,
        process: &str,
        sqrt_s: f64,
        params: Option<&Bound<'_, PyDict>>,
    ) -> Result<PyProvenance> {
        explain_process(py, process, sqrt_s, Some(self), params)
    }

    #[pyo3(signature = (br_id, **params))]
    fn explain_br(
        &self,
        py: Python<'_>,
        br_id: &str,
        params: Option<&Bound<'_, PyDict>>,
    ) -> Result<PyProvenance> {
        explain_br(py, br_id, Some(self), params)
    }

    fn about<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyAny>> {
        about(py, Some(self))
    }

    fn packs(&self) -> Result<Vec<PackSummary>> {
        let registry = self.snapshot()?;
        Ok(registry.mounted_packs().map(Into::into).collect())
    }

    fn __len__(&self) -> Result<usize> {
        Ok(self.snapshot()?.mounted_packs().count())
    }

    fn __repr__(&self) -> Result<String> {
        Ok(format!("PackRegistry(packs={})", self.__len__()?))
    }
}

fn bundled_registry() -> Result<Arc<PackRegistry>> {
    static BUNDLED: OnceLock<std::result::Result<Arc<PackRegistry>, String>> = OnceLock::new();
    let bundled = BUNDLED.get_or_init(|| match hep_xsec::bundled_registry() {
        Ok(registry) => Ok(Arc::new(registry)),
        Err(err) => Err(err.to_string()),
    });
    bundled.clone().map_err(Error::invalid_value)
}

/// The registry that was passed, or else the bundled packs.
pub fn registry_or_bundled(registry: Option<&PyPackRegistry>) -> Result<Arc<PackRegistry>> {
    registry.map_or_else(bundled_registry, PyPackRegistry::snapshot)
}

/// Returns the explicitly passed registry, or falls back to the bundled packs if they include
/// every pack pinned by `lock`.
pub fn registry_for_lock(
    lock: &LockFile,
    registry: Option<&PyPackRegistry>,
) -> Result<Option<Arc<PackRegistry>>> {
    if let Some(registry) = registry {
        return registry.snapshot().map(Some);
    }
    let bundled = bundled_registry()?;
    let is_bundled = |pinned: &String| {
        pinned
            .split_once('@')
            .is_some_and(|(id, edition)| bundled.get_pack(id, edition).is_some())
    };
    let is_complete = lock.payload.packs.keys().all(is_bundled);
    Ok(is_complete.then_some(bundled))
}

#[pyfunction]
#[pyo3(signature = (*, registry = None))]
pub fn about<'py>(py: Python<'py>, registry: Option<&PyPackRegistry>) -> Result<Bound<'py, PyAny>> {
    let description = about_json_value(&*registry_or_bundled(registry)?);
    Ok(json_to_py(py, &description)?)
}

/// Every `XS025` warning emitted so far; each is shown once per process.
static SHOWN_WARNINGS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Emits an `XsecLintWarning` (once per process) when an unpinned `query` auto-resolves past
/// `superseded` editions.
pub fn warn_auto_resolved(
    py: Python<'_>,
    query: &str,
    pack: &Pack,
    slug: &str,
    superseded: &[String],
) -> Result<()> {
    if superseded.is_empty() {
        return Ok(());
    }
    let resolved = format!("{}@{}:{slug}", pack.id, pack.edition);
    let message = format!(
        "XS025 (EDITION_AUTO_RESOLVED): unpinned query '{query}' auto-resolved to {resolved} (filtered superseded edition(s): {}); pin '{resolved}' to silence this warning",
        superseded.join(", ")
    );
    if !shown_warnings().insert(message.clone()) {
        return Ok(());
    }
    let category = exception_class(py, "XsecLintWarning")?;
    let options = [("stacklevel", 2)].into_py_dict(py)?;
    let warnings = py.import("warnings")?;
    if let Err(err) = warnings.call_method("warn", (&message, category), Some(&options)) {
        // Turned into an exception by a filter: the next query must raise it again.
        shown_warnings().remove(&message);
        return Err(err.into());
    }
    Ok(())
}

fn shown_warnings() -> std::sync::MutexGuard<'static, BTreeSet<String>> {
    SHOWN_WARNINGS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

#[pyfunction]
pub fn _reset_auto_resolve_warnings() {
    shown_warnings().clear();
}
