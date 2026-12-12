//! Adapter emitting publication-ready `hep-fig` `curve1d` JSON specifications for
//! cross-section vs. mass/energy curves and locked-sample summaries with split theory bands,
//! exact tabulated node markers, primary citations, and cryptographic hash captions.

use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::lock::{LockFile, PackRegistry};
use crate::process::SqrtSGeV;
use crate::units::XsecUnit;

/// Configuration for `hep-fig` `curve1d` JSON export.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FigOptions {
    pub experiment: String,
    pub status: String,
    pub unit: XsecUnit,
    pub log_x: bool,
    pub log_y: bool,
    pub split_components: bool,
    pub samples_per_interval: usize,
    pub title: Option<String>,
    pub lumi_label: Option<String>,
}

impl Default for FigOptions {
    fn default() -> Self {
        Self {
            experiment: "none".to_string(),
            status: "Theory".to_string(),
            unit: XsecUnit::Pb,
            log_x: false,
            log_y: true,
            split_components: true,
            samples_per_interval: 8,
            title: None,
            lumi_label: None,
        }
    }
}

impl FigOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_experiment(mut self, experiment: impl Into<String>) -> Self {
        self.experiment = experiment.into();
        self
    }

    pub fn with_status(mut self, status: impl Into<String>) -> Self {
        self.status = status.into();
        self
    }

    pub fn with_unit(mut self, unit: XsecUnit) -> Self {
        self.unit = unit;
        self
    }

    pub fn with_log_y(mut self, log_y: bool) -> Self {
        self.log_y = log_y;
        self
    }

    pub fn with_split_components(mut self, split: bool) -> Self {
        self.split_components = split;
        self
    }

    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    pub fn with_lumi_label(mut self, lumi_label: impl Into<String>) -> Self {
        self.lumi_label = Some(lumi_label.into());
        self
    }
}

/// Emit a `hep-fig curve1d` JSON specification for a parameterized process (1D grid or 1D slice
/// of an N-D grid), including central curve, split theory bands (`scale`/`pdf`/`alphas`/`total`),
/// exact tabulated node markers, primary citation, and pack SHA-256 metadata.
pub fn export_fig_process_curve(
    _registry: &PackRegistry,
    _process_query: &str,
    _sqrt_s: SqrtSGeV,
    _fixed_params: &BTreeMap<String, f64>,
    _scan_axis: Option<&str>,
    _opts: &FigOptions,
) -> Result<String> {
    Err(XsecError::ExportError(
        "export_fig_process_curve not yet implemented".to_string(),
    ))
}

/// Emit a `hep-fig curve1d` JSON specification summarizing a [`LockFile`] (plotting against
/// a varying parameter or center-of-mass energy when applicable, or sample index otherwise),
/// stamped with `lock.lock_sha256` and primary citations.
pub fn export_fig_lock(
    _lock: &LockFile,
    _registry: Option<&PackRegistry>,
    _opts: &FigOptions,
) -> Result<String> {
    Err(XsecError::ExportError(
        "export_fig_lock not yet implemented".to_string(),
    ))
}
