//! Adapter emitting asymmetric `lnN` nuisances, rate tables, `pyhf` `normsys` payloads,
//! and correlated systematic groups for `hep-combine`, CMS Combine, and `pyhf`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::ledger::NormLedger;
use crate::lock::{LockFile, PackRegistry};
use crate::unc::PyhfNormSys;

/// Configuration for [`build_combine_from_lock`], [`build_combine_from_ledger`], and
/// [`export_combine_datacard`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombineOptions {
    /// Datacard channel/bin label (default: `"ch1"`).
    pub bin_name: String,
    /// When a sample carries only `given_total` (empty `components`), emit a per-sample total `lnN`.
    pub include_total_fallback: bool,
    /// Group nuisances by explicit `correlation` tags across samples (default: `true`).
    pub use_correlation_tags: bool,
    /// Optional list of process names classified as signal (`process_id <= 0`) in datacard export.
    pub signal_processes: Vec<String>,
}

impl Default for CombineOptions {
    fn default() -> Self {
        Self {
            bin_name: "ch1".to_string(),
            include_total_fallback: true,
            use_correlation_tags: true,
            signal_processes: Vec::new(),
        }
    }
}

impl CombineOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_bin_name(mut self, bin_name: impl Into<String>) -> Self {
        self.bin_name = bin_name.into();
        self
    }

    pub fn with_signal_processes(mut self, signals: Vec<String>) -> Self {
        self.signal_processes = signals;
        self
    }
}

/// One asymmetric `lnN` nuisance parameter spanning one or more samples.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CombineNuisance {
    pub name: String,
    pub distribution: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_tag: Option<String>,
    pub component_kind: String,
    /// Per-sample `(kappa_down, kappa_up)` pairs — never symmetrized.
    pub effects: BTreeMap<String, (f64, f64)>,
    /// Equivalent `pyhf` `normsys` payloads (`{"hi": kappa_up, "lo": kappa_down}`).
    pub pyhf_normsys: BTreeMap<String, PyhfNormSys>,
}

/// Structured Combine / `hep-combine` / `pyhf` export bundle (`xsec-combine/0`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CombineExport {
    pub schema: String,
    pub lock_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_sha256: Option<String>,
    /// `"xsec_pb"` (from `LockFile`) or `"expected_yield"` (from `NormLedger`).
    pub rates_kind: String,
    pub rates: BTreeMap<String, f64>,
    pub nuisances: Vec<CombineNuisance>,
    /// Combine nuisance groups (`<group> group = <nuis1> <nuis2> ...`).
    pub groups: BTreeMap<String, Vec<String>>,
    pub refs: Vec<String>,
}

pub fn build_combine_from_lock(
    _lock: &LockFile,
    _registry: Option<&PackRegistry>,
    _opts: &CombineOptions,
) -> Result<CombineExport> {
    Err(XsecError::ExportError(
        "build_combine_from_lock not yet implemented".to_string(),
    ))
}

pub fn build_combine_from_ledger(
    _ledger: &NormLedger,
    _opts: &CombineOptions,
) -> Result<CombineExport> {
    Err(XsecError::ExportError(
        "build_combine_from_ledger not yet implemented".to_string(),
    ))
}

pub fn export_combine_json(export: &CombineExport) -> Result<String> {
    Ok(serde_json::to_string_pretty(export)?)
}

/// Render a CMS Combine / `hep-combine` text datacard with exact asymmetric `k_down/k_up` `lnN`
/// lines and `group = ...` declarations.
pub fn export_combine_datacard(_export: &CombineExport, _opts: &CombineOptions) -> Result<String> {
    Err(XsecError::ExportError(
        "export_combine_datacard not yet implemented".to_string(),
    ))
}
