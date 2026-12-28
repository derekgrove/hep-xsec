//! Export options that catalogs, ledgers, and process curves have in common.

use hep_xsec::export::{
    export_combine_datacard, export_combine_json, export_fig_process_curve, CombineExport,
    CombineOptions, FigOptions, NuisancePreset,
};
use hep_xsec::{SqrtSGeV, XsecError, XsecUnit};
use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::convert::{choice, lookup_params, string_map};
use crate::error::{Error, Result};
use crate::registry::{registry_or_bundled, PyPackRegistry};

#[allow(clippy::too_many_arguments)]
pub fn combine_options(
    datacard: bool,
    bin_name: &str,
    signal_processes: Option<Vec<String>>,
    process_map: Option<&Bound<'_, PyAny>>,
    era_bins: bool,
    nuisance_only: bool,
    nuisance_preset: &str,
    nuisance_rename: Option<&Bound<'_, PyAny>>,
) -> Result<CombineOptions> {
    let mut options = CombineOptions::new();
    options.nuisance_preset = choice(
        "nuisance_preset",
        nuisance_preset,
        "'default', 'cms-run3', or 'lhchwg'",
        [
            ("default", NuisancePreset::Default),
            ("cms-run3", NuisancePreset::CmsRun3),
            ("cms_run3", NuisancePreset::CmsRun3),
            ("lhchwg", NuisancePreset::Lhchwg),
        ],
    )?;
    options.bin_name = bin_name.to_string();
    options.era_bins = era_bins;
    options.nuisance_only = nuisance_only;
    options.signal_processes = signal_processes.unwrap_or_default();
    if let Some(names) = process_map {
        options.process_map = string_map(names)?;
    }
    if let Some(names) = nuisance_rename {
        options.nuisance_rename = string_map(names)?;
    }
    if datacard && !nuisance_only && options.signal_processes.is_empty() {
        let reason =
            "Combine datacard export requires non-empty signal_processes unless nuisance_only=True";
        return Err(XsecError::ExportError(reason.to_string()).into());
    }
    Ok(options)
}

pub fn render_combine(
    export: &CombineExport,
    options: &CombineOptions,
    datacard: bool,
) -> Result<String> {
    Ok(if datacard {
        export_combine_datacard(export, options)?
    } else {
        export_combine_json(export)?
    })
}

type Range = Option<(f64, f64)>;

#[allow(clippy::too_many_arguments)]
pub fn fig_options(
    unit: &str,
    experiment: &str,
    status: &str,
    log_x: bool,
    log_y: bool,
    split_components: bool,
    title: Option<String>,
    lumi_label: Option<String>,
    x_range: Range,
    y_range: Range,
    ratio_pad: bool,
) -> Result<FigOptions> {
    let mut options = FigOptions::new();
    options.unit = choice(
        "unit",
        unit,
        "'pb', 'fb', 'nb', or 'mb'",
        [
            ("pb", XsecUnit::Pb),
            ("fb", XsecUnit::Fb),
            ("nb", XsecUnit::Nb),
            ("mb", XsecUnit::Mb),
        ],
    )?;
    options.experiment = experiment.to_string();
    options.status = status.to_string();
    options.log_x = log_x;
    options.log_y = log_y;
    options.split_components = split_components;
    options.title = title;
    options.lumi_label = lumi_label;
    options.x_range = checked_range("x_range", x_range)?;
    options.y_range = checked_range("y_range", y_range)?;
    options.ratio_pad = ratio_pad;
    Ok(options)
}

fn checked_range(name: &str, range: Range) -> Result<Range> {
    match range {
        Some((min, max)) if !(min.is_finite() && max.is_finite() && min < max) => {
            Err(Error::invalid_value(format!(
                "invalid {name} ({min}, {max}): requires finite min < max"
            )))
        }
        _ => Ok(range),
    }
}

#[pyfunction]
#[pyo3(signature = (process, *, sqrt_s, registry = None, unit = "pb", experiment = "none", status = "Theory", log_x = false, log_y = true, split_components = true, scan_axis = None, title = None, lumi_label = None, x_range = None, y_range = None, ratio_pad = false, **params))]
#[allow(clippy::too_many_arguments)]
pub fn export_fig_process(
    process: &str,
    sqrt_s: f64,
    registry: Option<&PyPackRegistry>,
    unit: &str,
    experiment: &str,
    status: &str,
    log_x: bool,
    log_y: bool,
    split_components: bool,
    scan_axis: Option<&str>,
    title: Option<String>,
    lumi_label: Option<String>,
    x_range: Range,
    y_range: Range,
    ratio_pad: bool,
    params: Option<&Bound<'_, PyDict>>,
) -> Result<String> {
    let energy = SqrtSGeV::from_tev(sqrt_s)?;
    let params = lookup_params(params)?;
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
    let registry = registry_or_bundled(registry)?;
    Ok(export_fig_process_curve(
        &registry, process, energy, &params, scan_axis, &options,
    )?)
}
