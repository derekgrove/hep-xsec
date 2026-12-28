#![forbid(unsafe_code)]
//! Python bindings: the extension module `hep_xsec._hep_xsec`.

mod catalog;
mod convert;
mod error;
mod export;
mod hash;
mod ledger;
mod lint;
mod lookup;
mod pickle;
mod provenance;
mod registry;
mod reweight;
mod values;

use hep_xsec::cli::run_cli_args;
use pyo3::prelude::*;

#[pyfunction]
fn _run_cli(argv: Vec<String>) -> i32 {
    run_cli_args(&argv)
}

#[pyfunction]
fn compute_input_digest(items: Vec<String>) -> String {
    hep_xsec::compute_input_digest(&items)
}

#[pymodule(gil_used = false)]
fn _hep_xsec(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    error::add_exception_classes(m)?;

    m.add_class::<values::PyCrossSection>()?;
    m.add_class::<values::PyAsymRel>()?;
    m.add_class::<values::PyUncComponent>()?;
    m.add_class::<values::PyTheoryUnc>()?;
    m.add_class::<provenance::PyProvenance>()?;
    m.add_class::<lookup::PyLookupResult>()?;
    m.add_class::<registry::PyPack>()?;
    m.add_class::<registry::PyPackRegistry>()?;
    m.add_class::<lint::PyLintDiagnostic>()?;
    m.add_class::<lint::PySuppressedLint>()?;
    m.add_class::<lint::PyLintReport>()?;
    m.add_class::<catalog::PyLockedSample>()?;
    m.add_class::<catalog::PyCatalog>()?;
    m.add_class::<ledger::PyYieldShift>()?;
    m.add_class::<ledger::PyCorrelatedYieldShift>()?;
    m.add_class::<ledger::PyLedgerSample>()?;
    m.add_class::<ledger::PyNormLedger>()?;
    m.add_class::<reweight::PyReweightEntry>()?;
    m.add_class::<reweight::PyReweightPlan>()?;

    m.add_function(wrap_pyfunction!(pickle::_unpickle, m)?)?;
    m.add_function(wrap_pyfunction!(_run_cli, m)?)?;
    m.add_function(wrap_pyfunction!(registry::_reset_auto_resolve_warnings, m)?)?;
    m.add_function(wrap_pyfunction!(compute_input_digest, m)?)?;
    m.add_function(wrap_pyfunction!(lookup::lookup, m)?)?;
    m.add_function(wrap_pyfunction!(lookup::explain_process, m)?)?;
    m.add_function(wrap_pyfunction!(lookup::explain_br, m)?)?;
    m.add_function(wrap_pyfunction!(registry::about, m)?)?;
    m.add_function(wrap_pyfunction!(catalog::lock_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(ledger::build_ledger_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(reweight::plan_reweight_locks, m)?)?;
    m.add_function(wrap_pyfunction!(reweight::plan_reweight_ledgers, m)?)?;
    m.add_function(wrap_pyfunction!(export::export_fig_process, m)?)?;
    m.add_function(wrap_pyfunction!(lookup::sum_lookup_results, m)?)?;
    m.add_function(wrap_pyfunction!(catalog::diff, m)?)?;
    m.add_function(wrap_pyfunction!(catalog::check_table, m)?)?;
    m.add_function(wrap_pyfunction!(catalog::check_table_with_status, m)?)?;
    Ok(())
}
