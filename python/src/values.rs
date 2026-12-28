//! Cross sections and uncertainties.

use std::collections::BTreeMap;

use hep_xsec::{AsymRel, CrossSection, PyhfNormSys, TheoryUnc, UncComponent, XsecUnit};
use pyo3::prelude::*;
use pyo3::types::{PyTuple, PyType};

use crate::error::Result;
use crate::hash::{hash_fields, hash_json};
use crate::pickle::reduce;

/// Express a value in pb in another unit.
pub fn pb_to(unit: XsecUnit, pb: f64) -> f64 {
    pb / unit.to_pb_factor()
}

/// A `pyhf` `normsys` modifier, as the dict `{"hi": ..., "lo": ...}`.
#[derive(IntoPyObject)]
pub struct NormSys {
    hi: f64,
    lo: f64,
}

impl From<PyhfNormSys> for NormSys {
    fn from(PyhfNormSys { hi, lo, .. }: PyhfNormSys) -> Self {
        Self { hi, lo }
    }
}

/// Typed cross section with enforced units and sign policy.
/// Exposes explicit unit accessors (`.pb`, `.fb`, `.nb`, `.mb`) only — intentionally has
/// no `.value` attribute and no `__float__` method.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "CrossSection")]
#[derive(Clone, PartialEq)]
pub struct PyCrossSection {
    pub inner: CrossSection,
}

impl PyCrossSection {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let inner = serde_json::from_str(payload)?;
        Ok(Self { inner })
    }
}

#[pymethods]
impl PyCrossSection {
    #[classmethod]
    fn from_pb(_cls: &Bound<'_, PyType>, value: f64) -> Result<Self> {
        let inner = CrossSection::from_pb(value)?;
        Ok(Self { inner })
    }

    #[classmethod]
    fn from_fb(_cls: &Bound<'_, PyType>, value: f64) -> Result<Self> {
        let inner = CrossSection::from_fb(value)?;
        Ok(Self { inner })
    }

    #[classmethod]
    fn from_nb(_cls: &Bound<'_, PyType>, value: f64) -> Result<Self> {
        let inner = CrossSection::from_nb(value)?;
        Ok(Self { inner })
    }

    #[classmethod]
    fn from_mb(_cls: &Bound<'_, PyType>, value: f64) -> Result<Self> {
        let inner = CrossSection::from_mb(value)?;
        Ok(Self { inner })
    }

    #[classmethod]
    fn from_pb_signed(_cls: &Bound<'_, PyType>, value: f64) -> Result<Self> {
        let inner = CrossSection::from_unit_signed(value, XsecUnit::Pb)?;
        Ok(Self { inner })
    }

    #[getter]
    fn pb(&self) -> f64 {
        self.inner.pb()
    }

    #[getter]
    fn fb(&self) -> f64 {
        self.inner.fb()
    }

    #[getter]
    fn nb(&self) -> f64 {
        self.inner.nb()
    }

    #[getter]
    fn mb(&self) -> f64 {
        self.inner.mb()
    }

    #[getter]
    fn is_signed(&self) -> bool {
        self.inner.is_signed()
    }

    fn __hash__(&self) -> isize {
        hash_fields("CrossSection", &[&self.inner.pb(), &self.inner.is_signed()])
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(py, "CrossSection", serde_json::to_string(&self.inner)?)
    }

    fn __repr__(&self) -> String {
        let signed = if self.is_signed() {
            ", signed=True"
        } else {
            ""
        };
        format!("CrossSection(pb={:.6}{signed})", self.pb())
    }
}

/// Asymmetric relative uncertainty with non-negative fractional magnitudes (`down`, `up`).
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "AsymRel")]
#[derive(Clone, PartialEq)]
pub struct PyAsymRel {
    inner: AsymRel,
}

#[pymethods]
impl PyAsymRel {
    #[new]
    fn new(down: f64, up: f64) -> Result<Self> {
        let inner = AsymRel::new(down, up)?;
        Ok(Self { inner })
    }

    #[getter]
    fn down(&self) -> f64 {
        self.inner.down
    }

    #[getter]
    fn up(&self) -> f64 {
        self.inner.up
    }

    fn to_combine_lnn(&self) -> Result<(f64, f64)> {
        Ok(self.inner.to_combine_lnn()?)
    }

    fn to_pyhf_normsys(&self) -> Result<NormSys> {
        Ok(self.inner.to_pyhf_normsys()?.into())
    }

    fn __hash__(&self) -> isize {
        hash_fields("AsymRel", &[&self.inner.down, &self.inner.up])
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        (py.get_type::<Self>(), (self.inner.down, self.inner.up)).into_pyobject(py)
    }

    fn __repr__(&self) -> String {
        format!("AsymRel(down={}, up={})", self.inner.down, self.inner.up)
    }
}

/// Single named relative uncertainty component with an optional correlation tag.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "UncComponent")]
#[derive(Clone, PartialEq)]
pub struct PyUncComponent {
    inner: UncComponent,
}

impl PyUncComponent {
    fn rel(&self) -> AsymRel {
        let UncComponent { down, up, .. } = self.inner;
        AsymRel { down, up }
    }
}

#[pymethods]
impl PyUncComponent {
    #[new]
    #[pyo3(signature = (down, up, correlation = None))]
    fn new(down: f64, up: f64, correlation: Option<String>) -> Result<Self> {
        let inner = UncComponent::new(down, up, correlation)?;
        Ok(Self { inner })
    }

    #[getter]
    fn down(&self) -> f64 {
        self.inner.down
    }

    #[getter]
    fn up(&self) -> f64 {
        self.inner.up
    }

    #[getter]
    fn correlation(&self) -> Option<&str> {
        self.inner.correlation.as_deref()
    }

    fn to_combine_lnn(&self) -> Result<(f64, f64)> {
        Ok(self.rel().to_combine_lnn()?)
    }

    fn to_pyhf_normsys(&self) -> Result<NormSys> {
        Ok(self.rel().to_pyhf_normsys()?.into())
    }

    fn __hash__(&self) -> isize {
        let UncComponent {
            down,
            up,
            correlation,
            ..
        } = &self.inner;
        hash_fields("UncComponent", &[down, up, correlation])
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let args = (self.inner.down, self.inner.up, self.correlation());
        (py.get_type::<Self>(), args).into_pyobject(py)
    }

    fn __repr__(&self) -> String {
        format!(
            "UncComponent(down={}, up={}, correlation={:?})",
            self.inner.down, self.inner.up, self.inner.correlation
        )
    }
}

/// Structured, asymmetric theoretical uncertainty with combination rule and component breakdown.
#[pyclass(frozen, eq, module = "hep_xsec._hep_xsec", name = "TheoryUnc")]
#[derive(Clone, PartialEq)]
pub struct PyTheoryUnc {
    pub inner: TheoryUnc,
}

impl PyTheoryUnc {
    pub fn unpickle(payload: &str) -> Result<Self> {
        let inner: TheoryUnc = serde_json::from_str(payload)?;
        inner.validate()?;
        Ok(Self { inner })
    }
}

#[pymethods]
impl PyTheoryUnc {
    #[getter]
    fn total_rule(&self) -> &'static str {
        self.inner.total_rule.as_str()
    }

    #[getter]
    fn total(&self) -> Result<PyAsymRel> {
        let inner = self.inner.total()?;
        Ok(PyAsymRel { inner })
    }

    #[getter]
    fn components(&self) -> BTreeMap<&str, PyUncComponent> {
        let components = self.inner.components.iter();
        components
            .map(|(name, component)| {
                let inner = component.clone();
                (name.as_str(), PyUncComponent { inner })
            })
            .collect()
    }

    fn to_combine_lnn(&self) -> Result<(f64, f64)> {
        Ok(self.inner.to_combine_lnn()?)
    }

    fn to_pyhf_normsys(&self) -> Result<NormSys> {
        Ok(self.inner.to_pyhf_normsys()?.into())
    }

    fn __hash__(&self) -> isize {
        hash_json("TheoryUnc", serde_json::to_value(&self.inner))
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        reduce(py, "TheoryUnc", serde_json::to_string(&self.inner)?)
    }

    fn __repr__(&self) -> String {
        let total = match self.inner.total() {
            Ok(AsymRel { down, up }) => {
                format!(", total=AsymRel(down={down:.6}, up={up:.6})")
            }
            Err(_) => String::new(),
        };
        format!(
            "TheoryUnc(total_rule={:?}{total}, components={})",
            self.total_rule(),
            self.inner.components.len()
        )
    }
}
