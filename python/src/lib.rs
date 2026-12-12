use std::collections::BTreeMap;

use hep_xsec::{LockFile, PackRegistry, SqrtSGeV, XsecError};
use pyo3::exceptions::{PyKeyError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;

fn map_err(err: XsecError) -> PyErr {
    match err {
        XsecError::UnknownProcess { .. } => PyKeyError::new_err(err.to_string()),
        _ => PyValueError::new_err(err.to_string()),
    }
}

/// Typed cross-section lookup result.
/// Exposes `.pb` and `.fb` only — intentionally has no `.value` and no `__float__`.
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
}

#[pymethods]
impl PyLookupResult {
    fn to_combine_lnn(&self) -> (f64, f64) {
        (1.0 - self.unc_down_rel, 1.0 + self.unc_up_rel)
    }

    fn to_pyhf_normsys<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        d.set_item("hi", 1.0 + self.unc_up_rel)?;
        d.set_item("lo", 1.0 - self.unc_down_rel)?;
        Ok(d)
    }

    fn __repr__(&self) -> String {
        format!(
            "LookupResult(process={:?}, edition={:?}, sqrt_s_tev={}, pb={:.6}, fb={:.3})",
            self.process, self.edition, self.sqrt_s_tev, self.pb, self.fb
        )
    }
}

/// Loaded `xsec-lock/0` catalog.
#[pyclass(frozen, name = "Catalog")]
struct PyCatalog {
    lock: LockFile,
}

#[pymethods]
impl PyCatalog {
    #[staticmethod]
    fn from_lock_json(json_str: &str) -> PyResult<Self> {
        let lock = LockFile::from_json_str(json_str).map_err(map_err)?;
        Ok(Self { lock })
    }

    #[getter]
    fn lock_sha256(&self) -> &str {
        &self.lock.lock_sha256
    }

    fn rows<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let mut out = Vec::with_capacity(self.lock.payload.samples.len());
        for s in self.lock.payload.samples.values() {
            let d = PyDict::new(py);
            d.set_item("name", &s.name)?;
            d.set_item("dataset", &s.dataset)?;
            d.set_item("sqrt_s_tev", f64::from(s.sqrt_s_gev) / 1000.0)?;
            d.set_item("xsec_pb", s.xsec_pb)?;
            d.set_item("xsec_fb", s.xsec_pb.map(|v| v * 1000.0))?;
            d.set_item("process", &s.process)?;
            d.set_item("implied_k", s.implied_k)?;
            d.set_item("overridden", s.overridden)?;
            d.set_item("refs", &s.refs)?;
            out.push(d);
        }
        Ok(out)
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
    let mut param_map = BTreeMap::new();
    if let Some(kw) = params {
        for (k, v) in kw.iter() {
            let ks: String = k.extract()?;
            let vf: f64 = v.extract()?;
            param_map.insert(ks, vf);
        }
    }
    let reg: PackRegistry = hep_xsec::bundled_registry().map_err(map_err)?;
    let out = reg.lookup(process, e, &param_map).map_err(map_err)?;
    let tot = out.eval.unc.total().map_err(map_err)?;
    Ok(PyLookupResult {
        process: out.process.id.to_string(),
        edition: out.process.edition.clone(),
        sqrt_s_tev: out.process.sqrt_s.tev(),
        pb: out.eval.xsec.pb(),
        fb: out.eval.xsec.fb(),
        unc_down_rel: tot.down,
        unc_up_rel: tot.up,
        order_label: out.process.order.label.clone(),
        exact_node: out.eval.exact_node,
        interp_err_pb: out.eval.interp_err_pb,
        source: out.process.source.clone(),
    })
}

#[pymodule]
fn _hep_xsec(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_class::<PyLookupResult>()?;
    m.add_class::<PyCatalog>()?;
    m.add_function(wrap_pyfunction!(lookup, m)?)?;
    Ok(())
}
