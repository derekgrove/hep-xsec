//! Lookups, explanations, and sums of processes.

use std::collections::{BTreeMap, BTreeSet};

use hep_xsec::{
    AsymRel, CrossSection, ExplainReport, LookupOutcome, ProvenanceSumTerm, SqrtSGeV, TheoryUnc,
    XsecUnit,
};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyTuple};
use serde_json::{from_value, json, Value};

use crate::convert::lookup_params;
use crate::error::Result;
use crate::hash::hash_fields;
use crate::pickle::{agree, malformed, reduce, require_text, take_field};
use crate::provenance::PyProvenance;
use crate::registry::{registry_or_bundled, warn_auto_resolved, PyPackRegistry};
use crate::values::{NormSys, PyCrossSection, PyTheoryUnc};

/// Typed cross-section lookup result.
/// Exposes explicit unit accessors (`.pb`, `.fb`, `.nb`, `.mb`) only — intentionally has
/// no `.value` attribute and no `__float__` method.
#[pyclass(
    frozen,
    eq,
    get_all,
    module = "hep_xsec._hep_xsec",
    name = "LookupResult"
)]
#[derive(Clone, PartialEq)]
pub struct PyLookupResult {
    process: String,
    edition: String,
    sqrt_s_tev: f64,
    pb: f64,
    fb: f64,
    nb: f64,
    mb: f64,
    is_signed: bool,
    unc: PyTheoryUnc,
    unc_down_rel: f64,
    unc_up_rel: f64,
    order_label: String,
    exact_node: bool,
    interp_err_pb: Option<f64>,
    source: String,
    refs: Vec<String>,
    provenance: PyProvenance,
    auto_resolved_from: Vec<String>,
}

impl PyLookupResult {
    fn new(outcome: LookupOutcome<'_>) -> Result<Self> {
        let LookupOutcome {
            pack,
            process,
            eval,
            auto_resolved_from,
        } = outcome;
        let AsymRel { down, up } = eval.unc.total()?;
        let report = ExplainReport::for_process(pack, process, eval.provenance, &eval.unc)?;
        Ok(Self {
            process: process.id.to_string(),
            edition: process.edition.clone(),
            sqrt_s_tev: process.sqrt_s.tev(),
            pb: eval.xsec.pb(),
            fb: eval.xsec.fb(),
            nb: eval.xsec.nb(),
            mb: eval.xsec.mb(),
            is_signed: eval.xsec.is_signed(),
            unc: PyTheoryUnc { inner: eval.unc },
            unc_down_rel: down,
            unc_up_rel: up,
            order_label: process.order.label.clone(),
            exact_node: eval.exact_node,
            interp_err_pb: eval.interp_err_pb,
            source: process.source.clone(),
            refs: vec![process.source.clone()],
            provenance: report.into(),
            auto_resolved_from,
        })
    }

    fn cross_section(&self) -> Result<CrossSection> {
        Ok(if self.is_signed {
            CrossSection::from_unit_signed(self.pb, XsecUnit::Pb)?
        } else {
            CrossSection::from_pb(self.pb)?
        })
    }

    fn rel(&self) -> AsymRel {
        AsymRel {
            down: self.unc_down_rel,
            up: self.unc_up_rel,
        }
    }

    pub fn unpickle(payload_json: &str) -> Result<Self> {
        let mut payload: Value = serde_json::from_str(payload_json)?;
        let payload = &mut payload;
        // Not recorded before signed cross sections and automatic resolution were supported.
        let is_signed = match payload.get("is_signed") {
            Some(_) => take_field(payload, "is_signed", from_value)?,
            None => false,
        };
        let resolved: Option<_> = take_field(payload, "auto_resolved_from", from_value)?;
        let report = take_field(payload, "provenance", from_value)?;
        let result = Self {
            process: take_field(payload, "process", from_value)?,
            edition: take_field(payload, "edition", from_value)?,
            sqrt_s_tev: take_field(payload, "sqrt_s_tev", from_value)?,
            pb: take_field(payload, "pb", from_value)?,
            fb: take_field(payload, "fb", from_value)?,
            nb: take_field(payload, "nb", from_value)?,
            mb: take_field(payload, "mb", from_value)?,
            is_signed,
            unc: PyTheoryUnc {
                inner: take_field(payload, "unc", from_value)?,
            },
            unc_down_rel: take_field(payload, "unc_down_rel", from_value)?,
            unc_up_rel: take_field(payload, "unc_up_rel", from_value)?,
            order_label: take_field(payload, "order_label", from_value)?,
            exact_node: take_field(payload, "exact_node", from_value)?,
            interp_err_pb: take_field(payload, "interp_err_pb", from_value)?,
            source: take_field(payload, "source", from_value)?,
            refs: take_field(payload, "refs", from_value)?,
            provenance: PyProvenance::verified(report)?,
            auto_resolved_from: resolved.unwrap_or_default(),
        };
        result.validate()?;
        Ok(result)
    }

    /// Check that fields which record the same number twice agree.
    fn validate(&self) -> Result<()> {
        const CLASS: &str = "LookupResult";
        let recorded = |a, b| agree(a, b, 1e-12);

        require_text(
            CLASS,
            &[("process", &self.process), ("edition", &self.edition)],
        )?;
        SqrtSGeV::from_tev(self.sqrt_s_tev)?;
        let xsec = self.cross_section()?;
        if !recorded(self.fb, xsec.fb())
            || !recorded(self.nb, xsec.nb())
            || !recorded(self.mb, xsec.mb())
        {
            return Err(malformed(CLASS, "fb/nb/mb values disagree with pb"));
        }
        self.unc.inner.validate()?;
        let total = self.unc.inner.total()?;
        let rel = AsymRel::new(self.unc_down_rel, self.unc_up_rel)?;
        if !recorded(rel.down, total.down) || !recorded(rel.up, total.up) {
            let reason = "unc_down_rel/unc_up_rel disagree with unc.total()";
            return Err(malformed(CLASS, reason));
        }
        if let Some(err) = self.interp_err_pb.filter(|&err| err < 0.0) {
            let reason = format!("interp_err_pb ({err}) must be finite and >= 0");
            return Err(malformed(CLASS, reason));
        }
        let (pb, value) = (self.pb, self.provenance.inner.value);
        if !recorded(value, pb) {
            let reason = format!("provenance.value ({value}) disagrees with pb ({pb})");
            return Err(malformed(CLASS, reason));
        }
        Ok(())
    }
}

#[pymethods]
impl PyLookupResult {
    fn to_combine_lnn(&self) -> Result<(f64, f64)> {
        Ok(self.rel().to_combine_lnn()?)
    }

    fn to_pyhf_normsys(&self) -> Result<NormSys> {
        Ok(self.rel().to_pyhf_normsys()?.into())
    }

    fn __hash__(&self) -> isize {
        let unc = serde_json::to_value(&self.unc.inner).unwrap_or_default();
        let provenance = serde_json::to_value(&self.provenance.inner).unwrap_or_default();
        hash_fields(
            "LookupResult",
            &[
                &self.process,
                &self.edition,
                &self.sqrt_s_tev,
                &self.pb,
                &self.fb,
                &self.nb,
                &self.mb,
                &self.is_signed,
                &unc,
                &self.unc_down_rel,
                &self.unc_up_rel,
                &self.order_label,
                &self.exact_node,
                &self.interp_err_pb,
                &self.source,
                &self.refs,
                &provenance,
                &self.auto_resolved_from,
            ],
        )
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>> {
        let payload = json!({
            "process": self.process,
            "edition": self.edition,
            "sqrt_s_tev": self.sqrt_s_tev,
            "pb": self.pb,
            "fb": self.fb,
            "nb": self.nb,
            "mb": self.mb,
            "is_signed": self.is_signed,
            "unc": self.unc.inner,
            "unc_down_rel": self.unc_down_rel,
            "unc_up_rel": self.unc_up_rel,
            "order_label": self.order_label,
            "exact_node": self.exact_node,
            "interp_err_pb": self.interp_err_pb,
            "source": self.source,
            "refs": self.refs,
            "provenance": self.provenance.inner,
            "auto_resolved_from": self.auto_resolved_from,
        });
        reduce(py, "LookupResult", payload.to_string())
    }

    fn __repr__(&self) -> String {
        format!(
            "LookupResult(process={:?}, edition={:?}, sqrt_s_tev={}, pb={:.6}, fb={:.3})",
            self.process, self.edition, self.sqrt_s_tev, self.pb, self.fb
        )
    }
}

pub fn lookup_in<'py>(
    py: Python<'py>,
    registry: Option<&PyPackRegistry>,
    process: &str,
    sqrt_s: f64,
    params: Option<&Bound<'_, PyDict>>,
) -> Result<Bound<'py, PyLookupResult>> {
    let energy = SqrtSGeV::from_tev(sqrt_s)?;
    let params = lookup_params(params)?;
    let registry = registry_or_bundled(registry)?;
    let outcome = registry.lookup(process, energy, &params)?;
    let (pack, slug) = (outcome.pack, &outcome.process.id.slug);
    let result = Bound::new(py, PyLookupResult::new(outcome)?)?;
    warn_auto_resolved(py, process, pack, slug, &result.get().auto_resolved_from)?;
    Ok(result)
}

#[pyfunction]
#[pyo3(signature = (process, *, sqrt_s, **params))]
pub fn lookup<'py>(
    py: Python<'py>,
    process: &str,
    sqrt_s: f64,
    params: Option<&Bound<'_, PyDict>>,
) -> Result<Bound<'py, PyLookupResult>> {
    lookup_in(py, None, process, sqrt_s, params)
}

#[pyfunction]
#[pyo3(signature = (process, *, sqrt_s, registry = None, **params))]
pub fn explain_process(
    py: Python<'_>,
    process: &str,
    sqrt_s: f64,
    registry: Option<&PyPackRegistry>,
    params: Option<&Bound<'_, PyDict>>,
) -> Result<PyProvenance> {
    let energy = SqrtSGeV::from_tev(sqrt_s)?;
    let params = lookup_params(params)?;
    let registry = registry_or_bundled(registry)?;
    let report = registry.explain_process(process, energy, &params)?;
    let (pack, entry, superseded) = registry.resolve_process_detailed(process, energy, None)?;
    warn_auto_resolved(py, process, pack, &entry.id.slug, &superseded)?;
    Ok(report.into())
}

#[pyfunction]
#[pyo3(signature = (br_id, *, registry = None, **params))]
pub fn explain_br(
    py: Python<'_>,
    br_id: &str,
    registry: Option<&PyPackRegistry>,
    params: Option<&Bound<'_, PyDict>>,
) -> Result<PyProvenance> {
    let params = lookup_params(params)?;
    let registry = registry_or_bundled(registry)?;
    let report = registry.explain_br(br_id, &params)?;
    let (pack, entry, superseded) = registry.resolve_br_detailed(br_id, None)?;
    warn_auto_resolved(py, br_id, pack, &entry.id.slug, &superseded)?;
    Ok(report.into())
}

#[pyfunction]
#[pyo3(signature = (terms, *, declared_cross_pack_tags = None, title = None))]
pub fn sum_lookup_results(
    terms: &Bound<'_, PyAny>,
    declared_cross_pack_tags: Option<Vec<String>>,
    title: Option<String>,
) -> Result<(PyCrossSection, PyTheoryUnc, PyProvenance)> {
    let terms: Vec<PyRef<'_, PyLookupResult>> = terms
        .try_iter()?
        .map(|term| Ok(term?.extract()?))
        .collect::<PyResult<_>>()?;
    let declared: BTreeSet<String> = declared_cross_pack_tags
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut sum_terms = Vec::with_capacity(terms.len());
    for term in &terms {
        let process = term.process.as_str();
        sum_terms.push(ProvenanceSumTerm {
            pack_id: process.split_once(':').map_or(process, |(pack, _)| pack),
            xsec: term.cross_section()?,
            unc: &term.unc.inner,
            derivation: &term.provenance.inner.derivation,
        });
    }
    let sum = TheoryUnc::sum_processes_with_provenance(&sum_terms, &declared)?;

    let mut sources = BTreeMap::new();
    for (key, source) in terms.iter().flat_map(|term| &term.provenance.inner.sources) {
        sources.entry(key.clone()).or_insert_with(|| source.clone());
    }
    let common_energy = terms.first().map(|first| first.sqrt_s_tev).filter(|tev| {
        terms
            .iter()
            .all(|term| (term.sqrt_s_tev - tev).abs() <= 1e-9)
    });
    let title = title.unwrap_or_else(|| {
        let titles = terms.iter();
        titles
            .map(|term| format!("{}@{}", term.process, term.edition))
            .collect::<Vec<_>>()
            .join(" + ")
    });
    let (xsec, unc) = (sum.xsec, sum.unc.clone());
    let report =
        ExplainReport::from_process_sum(title, common_energy, sum, sources, None, BTreeMap::new())?;
    Ok((
        PyCrossSection { inner: xsec },
        PyTheoryUnc { inner: unc },
        report.into(),
    ))
}
