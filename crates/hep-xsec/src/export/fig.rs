//! Adapter emitting publication-ready `hep-fig` `curve1d` JSON specifications for
//! cross-section vs. mass/energy curves and locked-sample summaries with split theory bands,
//! exact tabulated node markers, primary citations, and cryptographic hash captions.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::export::bib::cited_keys;
use crate::export::json::resolve_off_node_sample;
use crate::lock::{LockFile, PackRegistry};
use crate::pack::Pack;
use crate::process::{AxisScale, AxisSpec, InterpMethod, Process, ProcessGrid, SqrtSGeV};
use crate::unc::TheoryUnc;
use crate::units::XsecUnit;

/// Configuration for `hep-fig` `curve1d` JSON export.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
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
    pub x_range: Option<(f64, f64)>,
    pub y_range: Option<(f64, f64)>,
    pub ratio_pad: bool,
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
            x_range: None,
            y_range: None,
            ratio_pad: false,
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

    pub fn with_x_range(mut self, min: f64, max: f64) -> Self {
        self.x_range = Some((min, max));
        self
    }

    pub fn with_y_range(mut self, min: f64, max: f64) -> Self {
        self.y_range = Some((min, max));
        self
    }

    pub fn with_ratio_pad(mut self, ratio_pad: bool) -> Self {
        self.ratio_pad = ratio_pad;
        self
    }
}

#[derive(Debug, Serialize)]
struct Curve1dSpec {
    experiment: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lumi_label: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    extra_lines: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    footnote: Option<String>,
    x_title: String,
    y_title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    x_range: Option<[f64; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    y_range: Option<[f64; 2]>,
    log_x: bool,
    log_y: bool,
    grid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ratio_pad: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    bands: Vec<BandLayer>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    curves: Vec<CurveLayer>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    points: Vec<PointsLayer>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    annotations: Vec<AnnotationLayer>,
    legend: LegendSpec,
}

#[derive(Debug, Serialize)]
struct BandLayer {
    label: String,
    x: Vec<f64>,
    y_lo: Vec<f64>,
    y_hi: Vec<f64>,
    color: String,
    alpha: f64,
    zorder: f64,
}

#[derive(Debug, Serialize)]
struct CurveLayer {
    label: String,
    x: Vec<f64>,
    y: Vec<f64>,
    color: String,
    width: f64,
    style: String,
    zorder: f64,
}

#[derive(Debug, Serialize)]
struct PointsLayer {
    label: String,
    x: Vec<f64>,
    values: Vec<f64>,
    errors_lo: Vec<f64>,
    errors_hi: Vec<f64>,
    color: String,
    marker: String,
    zorder: f64,
}

#[derive(Debug, Serialize)]
struct AnnotationLayer {
    text: String,
    x: f64,
    y: f64,
    coords: &'static str,
    color: String,
}

#[derive(Debug, Serialize)]
struct LegendSpec {
    pos: String,
    ncol: usize,
    frame: bool,
}

const EXTRA_BAND_COLORS: &[&str] = &["#3D9350", "#94A4A2", "#E76300", "#717581", "#A96B59"];

fn component_band_style(name: &str, extra_idx: usize) -> (String, String, f64) {
    match name {
        "scale" => ("Scale unc.".to_string(), "#FFA90E".to_string(), 0.30),
        "thu" => ("Theory (THU) unc.".to_string(), "#FFA90E".to_string(), 0.30),
        "pdf" => ("PDF unc.".to_string(), "#BD1F01".to_string(), 0.25),
        "alphas" => ("#alpha_{s} unc.".to_string(), "#832DB6".to_string(), 0.25),
        "pdf_alphas" => (
            "PDF + #alpha_{s} unc.".to_string(),
            "#BD1F01".to_string(),
            0.25,
        ),
        "m_top" => ("m_{t} unc.".to_string(), "#3D9350".to_string(), 0.25),
        other => (
            format!("{other} unc."),
            EXTRA_BAND_COLORS[extra_idx % EXTRA_BAND_COLORS.len()].to_string(),
            0.24,
        ),
    }
}

fn validate_axis_range(field: &'static str, range: Option<(f64, f64)>) -> Result<Option<[f64; 2]>> {
    let Some((lo, hi)) = range else {
        return Ok(None);
    };
    if !lo.is_finite() {
        return Err(XsecError::InvalidValue {
            field,
            value: lo,
            reason: "range lower bound must be finite",
        });
    }
    if !hi.is_finite() {
        return Err(XsecError::InvalidValue {
            field,
            value: hi,
            reason: "range upper bound must be finite",
        });
    }
    if lo >= hi {
        return Err(XsecError::InvalidValue {
            field,
            value: lo,
            reason: "range lower bound must be strictly less than upper bound",
        });
    }
    Ok(Some([lo, hi]))
}

fn band_bounds_with_floor(
    y: f64,
    down_rel: f64,
    up_rel: f64,
    log_y: bool,
    log_floor: Option<f64>,
) -> (f64, f64) {
    let raw_lo = y * (1.0 - down_rel);
    let raw_hi = y * (1.0 + up_rel);
    let (lo, hi) = if raw_lo <= raw_hi {
        (raw_lo, raw_hi)
    } else {
        (raw_hi, raw_lo)
    };
    if log_y && y > 0.0 && lo <= 0.0 {
        let base_floor = log_floor.unwrap_or(y * 0.1).min(y * 0.5);
        (base_floor.max(f64::MIN_POSITIVE).min(y), hi.max(y))
    } else {
        (lo, hi)
    }
}

fn choose_legend_pos(ys: &[f64], is_continuous: bool) -> String {
    if !is_continuous {
        return "outside-right".to_string();
    }
    if ys.len() >= 2 {
        let first = ys[0];
        let last = ys[ys.len() - 1];
        if first > last {
            return "top-right".to_string();
        }
        if last > first {
            return "top-left".to_string();
        }
    }
    "auto".to_string()
}

fn format_primary_citation(pack: &Pack, proc: &Process) -> String {
    if let Some(src) = pack.sources.get(&proc.source) {
        let mut tags = Vec::new();
        if let Some(doi) = &src.doi {
            tags.push(format!("doi:{doi}"));
        }
        if let Some(arxiv) = &src.arxiv {
            tags.push(format!("arXiv:{arxiv}"));
        }
        if tags.is_empty() {
            src.key.clone()
        } else {
            format!("{} ({})", src.key, tags.join(", "))
        }
    } else {
        proc.source.clone()
    }
}

fn format_axis_title(axis: &AxisSpec) -> String {
    match &axis.unit {
        Some(u) if !u.trim().is_empty() => format!("{} [{}]", axis.name, u),
        _ => axis.name.clone(),
    }
}

fn build_dense_x_grid(
    x_nodes: &[f64],
    axis: &AxisSpec,
    interp: InterpMethod,
    samples: usize,
) -> Vec<f64> {
    if interp == InterpMethod::None || samples == 0 || x_nodes.len() < 2 {
        return x_nodes.to_vec();
    }
    let mut dense = Vec::with_capacity(x_nodes.len() + (x_nodes.len() - 1) * samples);
    for (i, &x0) in x_nodes.iter().enumerate() {
        dense.push(x0);
        if let Some(&x1) = x_nodes.get(i + 1) {
            let use_log = axis.scale == AxisScale::Log && x0 > 0.0 && x1 > 0.0;
            let u0 = if use_log { libm::log(x0) } else { x0 };
            let u1 = if use_log { libm::log(x1) } else { x1 };
            for k in 1..=samples {
                let frac = (k as f64) / ((samples + 1) as f64);
                let u = u0 + frac * (u1 - u0);
                let x = if use_log { libm::exp(u) } else { u };
                dense.push(x);
            }
        }
    }
    dense
}

fn resolve_nd_scan_axis<'a>(
    proc_id: &str,
    axes: &'a [AxisSpec],
    fixed_params: &BTreeMap<String, f64>,
    scan_axis: Option<&str>,
) -> Result<(usize, &'a AxisSpec)> {
    for k in fixed_params.keys() {
        if !axes.iter().any(|a| a.name == *k) {
            return Err(XsecError::UnexpectedParameter {
                process: proc_id.to_string(),
                param: k.clone(),
            });
        }
    }

    let axis_idx = if let Some(req) = scan_axis {
        let Some(idx) = axes.iter().position(|a| a.name == req) else {
            return Err(XsecError::ExportError(format!(
                "scan_axis '{req}' is not an axis of process '{proc_id}' (available: {:?})",
                axes.iter().map(|a| a.name.as_str()).collect::<Vec<_>>()
            )));
        };
        if fixed_params.contains_key(req) {
            return Err(XsecError::ExportError(format!(
                "scan_axis '{req}' must not also appear in fixed_params for process '{proc_id}'"
            )));
        }
        idx
    } else {
        let free: Vec<usize> = axes
            .iter()
            .enumerate()
            .filter(|(_, a)| !fixed_params.contains_key(&a.name))
            .map(|(i, _)| i)
            .collect();
        match free.as_slice() {
            [idx] => *idx,
            [] => {
                return Err(XsecError::ExportError(format!(
                    "all axes of '{proc_id}' are fixed; omit one parameter or specify scan_axis"
                )));
            }
            many => {
                let names: Vec<&str> = many.iter().map(|&i| axes[i].name.as_str()).collect();
                return Err(XsecError::ExportError(format!(
                    "multiple unspecified axes {names:?} on '{proc_id}'; fix all other axes so exactly one axis is scanned"
                )));
            }
        }
    };

    for (d, ax) in axes.iter().enumerate() {
        if d != axis_idx && !fixed_params.contains_key(&ax.name) {
            return Err(XsecError::MissingParameter {
                process: proc_id.to_string(),
                param: ax.name.clone(),
            });
        }
    }

    Ok((axis_idx, &axes[axis_idx]))
}

fn build_bands_from_series(
    xs: &[f64],
    ys: &[f64],
    uncs: &[Option<&TheoryUnc>],
    split_components: bool,
    log_y: bool,
) -> Result<Vec<BandLayer>> {
    if xs.len() < 2 || xs.len() != ys.len() || xs.len() != uncs.len() {
        return Ok(Vec::new());
    }

    let mut bands = Vec::new();

    let min_pos_y = ys
        .iter()
        .copied()
        .filter(|&v| v > 0.0)
        .fold(f64::INFINITY, f64::min);
    let log_floor = min_pos_y.is_finite().then_some(min_pos_y * 0.5);

    // Total theory band across all points if every point carries an uncertainty and at least one is non-zero.
    if uncs.iter().all(Option::is_some) {
        let mut tot_lo = Vec::with_capacity(xs.len());
        let mut tot_hi = Vec::with_capacity(xs.len());
        let mut any_nonzero = false;
        for (&y, u_opt) in ys.iter().zip(uncs.iter()) {
            let tot = u_opt.unwrap().total()?;
            if tot.down > 0.0 || tot.up > 0.0 {
                any_nonzero = true;
            }
            let (lo, hi) = band_bounds_with_floor(y, tot.down, tot.up, log_y, log_floor);
            tot_lo.push(lo);
            tot_hi.push(hi);
        }
        if any_nonzero {
            bands.push(BandLayer {
                label: "Total theory unc.".to_string(),
                x: xs.to_vec(),
                y_lo: tot_lo,
                y_hi: tot_hi,
                color: "#3F90DA".to_string(),
                alpha: 0.22,
                zorder: 2.0,
            });
        }

        if split_components {
            // Collect component names present across EVERY point in deterministic sorted order.
            let mut common_names: BTreeSet<String> =
                uncs[0].unwrap().components.keys().cloned().collect();
            for u_opt in &uncs[1..] {
                let keys: BTreeSet<&str> = u_opt
                    .unwrap()
                    .components
                    .keys()
                    .map(String::as_str)
                    .collect();
                common_names.retain(|k| keys.contains(k.as_str()));
            }

            // Order canonical components cleanly: scale/thu first, then pdf, alphas, pdf_alphas, m_top, others.
            fn component_priority(k: &str) -> (u8, &str) {
                match k {
                    "scale" => (0, k),
                    "thu" => (1, k),
                    "pdf" => (2, k),
                    "alphas" => (3, k),
                    "pdf_alphas" => (4, k),
                    "m_top" => (5, k),
                    _ => (6, k),
                }
            }
            let mut ordered: Vec<String> = common_names.into_iter().collect();
            ordered.sort_by(|a, b| component_priority(a).cmp(&component_priority(b)));

            let mut extra_idx = 0usize;
            for (ci, comp_name) in ordered.into_iter().enumerate() {
                let mut c_lo = Vec::with_capacity(xs.len());
                let mut c_hi = Vec::with_capacity(xs.len());
                let mut comp_nonzero = false;
                for (&y, u_opt) in ys.iter().zip(uncs.iter()) {
                    let comp = &u_opt.unwrap().components[&comp_name];
                    if comp.down > 0.0 || comp.up > 0.0 {
                        comp_nonzero = true;
                    }
                    let (lo, hi) = band_bounds_with_floor(y, comp.down, comp.up, log_y, log_floor);
                    c_lo.push(lo);
                    c_hi.push(hi);
                }
                if comp_nonzero {
                    let (label, color, alpha) = component_band_style(&comp_name, extra_idx);
                    if !matches!(
                        comp_name.as_str(),
                        "scale" | "thu" | "pdf" | "alphas" | "pdf_alphas" | "m_top"
                    ) {
                        extra_idx += 1;
                    }
                    bands.push(BandLayer {
                        label,
                        x: xs.to_vec(),
                        y_lo: c_lo,
                        y_hi: c_hi,
                        color,
                        alpha,
                        zorder: 3.0 + (ci as f64) * 0.2,
                    });
                }
            }
        }
    }

    Ok(bands)
}

/// Emit a `hep-fig curve1d` JSON specification for a parameterized process (1D grid or 1D slice
/// of an N-D grid), including central curve, split theory bands (`scale`/`pdf`/`alphas`/`total`),
/// exact tabulated node markers, primary citation, and pack SHA-256 metadata.
pub fn export_fig_process_curve(
    registry: &PackRegistry,
    process_query: &str,
    sqrt_s: SqrtSGeV,
    fixed_params: &BTreeMap<String, f64>,
    scan_axis: Option<&str>,
    opts: &FigOptions,
) -> Result<String> {
    let (pack, proc) = registry.resolve_process(process_query, sqrt_s)?;
    let proc_id = proc.id.to_string();

    let (axis, interp, x_nodes): (AxisSpec, InterpMethod, Vec<f64>) = match &proc.grid {
        ProcessGrid::Scalar(_) => {
            return Err(XsecError::ExportError(format!(
                "process '{proc_id}' is scalar (0D) and cannot be exported as a 1D curve"
            )));
        }
        ProcessGrid::Grid1D(g) => {
            if let Some(req) = scan_axis {
                if req != g.axis.name {
                    return Err(XsecError::ExportError(format!(
                        "scan_axis '{req}' does not match 1D process '{proc_id}' axis '{}'",
                        g.axis.name
                    )));
                }
            }
            if let Some((unexpected, _)) = fixed_params.iter().next() {
                return Err(XsecError::UnexpectedParameter {
                    process: proc_id,
                    param: unexpected.clone(),
                });
            }
            (g.axis.clone(), g.interp, g.nodes_x().to_vec())
        }
        ProcessGrid::RectilinearND(g) => {
            let (idx, ax) = resolve_nd_scan_axis(&proc_id, &g.axes, fixed_params, scan_axis)?;
            (ax.clone(), g.interp, g.axis_nodes()[idx].clone())
        }
        ProcessGrid::DiscreteND(g) => {
            let (idx, ax) = resolve_nd_scan_axis(&proc_id, &g.axes, fixed_params, scan_axis)?;
            let nodes = g.slice_nodes_for_axis(&proc_id, idx, fixed_params)?;
            if nodes.is_empty() {
                return Err(XsecError::OutOfSupport {
                    process: proc_id,
                    reason: format!(
                        "no discrete grid points match fixed parameters {fixed_params:?}"
                    ),
                });
            }
            (ax.clone(), InterpMethod::None, nodes)
        }
    };

    if x_nodes.is_empty() {
        return Err(XsecError::ExportError(format!(
            "process '{proc_id}' has no tabulated nodes along axis '{}'",
            axis.name
        )));
    }

    let x_range = validate_axis_range("x_range", opts.x_range)?;
    let y_range = validate_axis_range("y_range", opts.y_range)?;

    // 1. Evaluate tabulated nodes (or N-D slice points when fixed coordinates are off-node).
    let mut node_y = Vec::with_capacity(x_nodes.len());
    let mut node_err_lo = Vec::with_capacity(x_nodes.len());
    let mut node_err_hi = Vec::with_capacity(x_nodes.len());
    let mut all_nodes_exact = true;
    for &x in &x_nodes {
        let mut params = fixed_params.clone();
        params.insert(axis.name.clone(), x);
        let eval = proc.evaluate(&params)?;
        if !eval.exact_node {
            all_nodes_exact = false;
        }
        let y = eval.xsec.in_unit(opts.unit);
        let tot = eval.unc.total()?;
        let (lo, hi) = band_bounds_with_floor(y, tot.down, tot.up, false, None);
        node_y.push(y);
        node_err_lo.push(y - lo);
        node_err_hi.push(hi - y);
    }

    // 2. For `InterpMethod::None`, render discrete points/markers ONLY (no connecting curve or band).
    let is_continuous = interp != InterpMethod::None && x_nodes.len() >= 2;
    let (log_x, log_y, bands, curves, legend_pos) = if is_continuous {
        let x_curve = build_dense_x_grid(&x_nodes, &axis, interp, opts.samples_per_interval);
        let mut curve_y = Vec::with_capacity(x_curve.len());
        let mut curve_uncs = Vec::with_capacity(x_curve.len());
        for &x in &x_curve {
            let mut params = fixed_params.clone();
            params.insert(axis.name.clone(), x);
            let eval = proc.evaluate(&params)?;
            curve_y.push(eval.xsec.in_unit(opts.unit));
            curve_uncs.push(eval.unc);
        }
        let log_x = opts.log_x
            && x_curve.iter().all(|&x| x > 0.0)
            && x_range.is_none_or(|[lo, _]| lo > 0.0);
        let log_y = opts.log_y
            && curve_y.iter().all(|&y| y > 0.0)
            && y_range.is_none_or(|[lo, _]| lo > 0.0);
        let unc_refs: Vec<Option<&TheoryUnc>> = curve_uncs.iter().map(Some).collect();
        let bands =
            build_bands_from_series(&x_curve, &curve_y, &unc_refs, opts.split_components, log_y)?;
        let legend_pos = choose_legend_pos(&curve_y, true);
        let curves = vec![CurveLayer {
            label: format!("{} ({})", proc.id, proc.order.label),
            x: x_curve,
            y: curve_y,
            color: "#1F5A99".to_string(),
            width: 2.2,
            style: "solid".to_string(),
            zorder: 8.0,
        }];
        (log_x, log_y, bands, curves, legend_pos)
    } else {
        let log_x = opts.log_x
            && x_nodes.iter().all(|&x| x > 0.0)
            && x_range.is_none_or(|[lo, _]| lo > 0.0);
        let log_y =
            opts.log_y && node_y.iter().all(|&y| y > 0.0) && y_range.is_none_or(|[lo, _]| lo > 0.0);
        let legend_pos = choose_legend_pos(&node_y, false);
        (log_x, log_y, Vec::new(), Vec::new(), legend_pos)
    };

    let points = vec![PointsLayer {
        label: if all_nodes_exact {
            "Tabulated nodes".to_string()
        } else {
            "Slice points".to_string()
        },
        x: x_nodes,
        values: node_y,
        errors_lo: node_err_lo,
        errors_hi: node_err_hi,
        color: "#000000".to_string(),
        marker: "circle".to_string(),
        zorder: 10.0,
    }];

    let citation = format_primary_citation(pack, proc);
    let short_sha: String = pack.content_sha256.chars().take(12).collect();
    let mut extra_lines = vec![format!(
        "{} ({}), #sqrt{{s}} = {} TeV",
        proc.id,
        proc.order.label,
        sqrt_s.tev()
    )];
    if !fixed_params.is_empty() {
        let fixed_str: Vec<String> = fixed_params
            .iter()
            .map(|(k, v)| format!("{k} = {v}"))
            .collect();
        extra_lines.push(format!("Fixed: {}", fixed_str.join(", ")));
    }
    extra_lines.push(format!("Citation: {citation}"));
    extra_lines.push(format!("Pack: {}@{}", pack.id, pack.edition));

    let footnote = format!(
        "Source: {citation} | {}@{} (sha256: {short_sha})",
        pack.id, pack.edition
    );

    let spec = Curve1dSpec {
        experiment: opts.experiment.clone(),
        status: opts.status.clone(),
        title: opts
            .title
            .clone()
            .or_else(|| Some(format!("{} ({} TeV)", proc.id, sqrt_s.tev()))),
        lumi_label: opts
            .lumi_label
            .clone()
            .or_else(|| Some(format!("#sqrt{{s}} = {} TeV", sqrt_s.tev()))),
        extra_lines,
        footnote: Some(footnote),
        x_title: format_axis_title(&axis),
        y_title: format!("#sigma [{}]", opts.unit.as_str()),
        x_range,
        y_range,
        log_x,
        log_y,
        grid: true,
        ratio_pad: opts.ratio_pad.then_some(true),
        bands,
        curves,
        points,
        annotations: Vec::new(),
        legend: LegendSpec {
            pos: legend_pos,
            ncol: 1,
            frame: true,
        },
    };

    Ok(serde_json::to_string_pretty(&spec)?)
}

struct ResolvedLockPoint {
    name: String,
    process: Option<String>,
    sqrt_s_gev: u32,
    params: BTreeMap<String, f64>,
    y: f64,
    err_lo: f64,
    err_hi: f64,
    unc: Option<TheoryUnc>,
}

/// Extract canonical `(pack_id, slug)` ignoring `@edition` so continuous curves never connect
/// distinct processes or unanchored samples.
fn canonical_process_id(proc_ref: Option<&str>) -> Option<(&str, &str)> {
    let raw = proc_ref?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some((pack, _edition, slug)) = crate::lock::parse_process_edition_ref(raw) {
        return Some((pack, slug));
    }
    if raw.contains('@') {
        return None;
    }
    let (pack, slug) = raw.split_once(':')?;
    if pack.is_empty() || slug.is_empty() {
        return None;
    }
    Some((pack, slug))
}

fn has_single_canonical_process(points: &[ResolvedLockPoint]) -> bool {
    let Some(first) = points
        .first()
        .and_then(|p| canonical_process_id(p.process.as_deref()))
    else {
        return false;
    };
    points
        .iter()
        .skip(1)
        .all(|p| canonical_process_id(p.process.as_deref()) == Some(first))
}

fn all_coords_strictly_distinct(mut xs: Vec<f64>) -> bool {
    if xs.len() < 2 {
        return false;
    }
    xs.sort_by(f64::total_cmp);
    xs.windows(2).all(|w| {
        let tol = 1e-12 * w[0].abs().max(w[1].abs()).max(1.0);
        w[1] > w[0] && (w[1] - w[0]) > tol
    })
}

/// Detect whether all samples belong to the same canonical process and `sqrt(s)`, share identical
/// parameter keys with exactly one varying numeric axis, and have strictly distinct x coordinates.
fn detect_single_varying_param(points: &[ResolvedLockPoint]) -> Option<String> {
    if points.len() < 2 || !has_single_canonical_process(points) {
        return None;
    }
    let first_energy = points[0].sqrt_s_gev;
    if !points.iter().all(|p| p.sqrt_s_gev == first_energy) {
        return None;
    }
    let first_keys: Vec<&String> = points[0].params.keys().collect();
    if first_keys.is_empty() {
        return None;
    }
    if !points.iter().all(|p| {
        p.params.len() == first_keys.len() && first_keys.iter().all(|k| p.params.contains_key(*k))
    }) {
        return None;
    }

    let mut varying = Vec::new();
    for &k in &first_keys {
        let first_val = points[0].params[k];
        if !first_val.is_finite() {
            return None;
        }
        let mut differs = false;
        for p in &points[1..] {
            let v = p.params[k];
            if !v.is_finite() {
                return None;
            }
            if (v - first_val).abs() > 1e-12 * first_val.abs().max(1.0) {
                differs = true;
            }
        }
        if differs {
            varying.push(k.clone());
        }
    }
    if varying.len() != 1 {
        return None;
    }
    let param = varying.remove(0);
    let xs: Vec<f64> = points.iter().map(|p| p.params[&param]).collect();
    if !all_coords_strictly_distinct(xs) {
        return None;
    }
    Some(param)
}

fn detect_varying_sqrt_s(points: &[ResolvedLockPoint]) -> bool {
    if points.len() < 2 || !has_single_canonical_process(points) {
        return false;
    }
    let first_params = &points[0].params;
    if !points.iter().all(|p| p.params == *first_params) {
        return false;
    }
    let energies: BTreeSet<u32> = points.iter().map(|p| p.sqrt_s_gev).collect();
    energies.len() == points.len()
}

/// Emit a `hep-fig curve1d` JSON specification summarizing a [`LockFile`] (plotting against
/// a varying parameter or center-of-mass energy when applicable, or sample index otherwise),
/// stamped with `lock.lock_sha256` and primary citations.
pub fn export_fig_lock(
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    opts: &FigOptions,
) -> Result<String> {
    crate::ledger::verify_lock_hash(lock)?;
    if let Some(reg) = registry {
        lock.verify_lock_packs(reg)?;
    }

    if lock.payload.samples.is_empty() {
        return Err(XsecError::ExportError(
            "lockfile contains no samples to export to hep-fig".to_string(),
        ));
    }

    let x_range = validate_axis_range("x_range", opts.x_range)?;
    let y_range = validate_axis_range("y_range", opts.y_range)?;

    let unit_scale = 1.0 / opts.unit.to_pb_factor();
    let mut resolved_pts = Vec::with_capacity(lock.payload.samples.len());

    for (name, sample) in &lock.payload.samples {
        let (xsec_pb, unc) = if let Some(xs) = sample.xsec_pb {
            (xs, sample.unc.clone())
        } else if !sample.overridden {
            let Some(reg) = registry else {
                return Err(XsecError::ExportError(format!(
                    "sample '{name}' is deferred off-node; a PackRegistry is required to evaluate deferred off-node samples for hep-fig export"
                )));
            };
            let Some(res) = resolve_off_node_sample(sample, reg)? else {
                return Err(XsecError::ExportError(format!(
                    "deferred sample '{name}' could not be resolved against the provided PackRegistry"
                )));
            };
            (res.xsec_pb, sample.unc.clone().or(res.unc))
        } else {
            return Err(XsecError::ExportError(format!(
                "overridden sample '{name}' is missing xsec_pb"
            )));
        };

        let y = xsec_pb * unit_scale;
        let (err_lo, err_hi) = match &unc {
            Some(u) => {
                let tot = u.total()?;
                let (lo, hi) = band_bounds_with_floor(y, tot.down, tot.up, false, None);
                (y - lo, hi - y)
            }
            None => (0.0, 0.0),
        };

        resolved_pts.push(ResolvedLockPoint {
            name: name.clone(),
            process: sample.process.clone(),
            sqrt_s_gev: sample.sqrt_s_gev,
            params: sample.params.clone(),
            y,
            err_lo,
            err_hi,
            unc,
        });
    }

    let varying_param = detect_single_varying_param(&resolved_pts);
    let varying_energy = varying_param.is_none() && detect_varying_sqrt_s(&resolved_pts);

    let grid_is_discrete_none = if let (Some(reg), Some(first)) = (registry, resolved_pts.first()) {
        if let Some(proc_ref) = first.process.as_deref() {
            crate::lock::resolve_pinned_process_strict(proc_ref, first.sqrt_s_gev, reg)
                .ok()
                .is_some_and(|(_, proc)| match &proc.grid {
                    ProcessGrid::Grid1D(g) => g.interp == InterpMethod::None,
                    ProcessGrid::RectilinearND(g) => g.interp == InterpMethod::None,
                    ProcessGrid::DiscreteND(_) => true,
                    ProcessGrid::Scalar(_) => false,
                })
        } else {
            false
        }
    } else {
        false
    };

    let (x_title, xs, is_continuous): (String, Vec<f64>, bool) =
        if let Some(ref param_name) = varying_param {
            resolved_pts.sort_by(|a, b| {
                a.params[param_name]
                    .total_cmp(&b.params[param_name])
                    .then_with(|| a.name.cmp(&b.name))
            });
            let xs: Vec<f64> = resolved_pts.iter().map(|p| p.params[param_name]).collect();
            (param_name.clone(), xs, !grid_is_discrete_none)
        } else if varying_energy {
            resolved_pts.sort_by(|a, b| {
                a.sqrt_s_gev
                    .cmp(&b.sqrt_s_gev)
                    .then_with(|| a.name.cmp(&b.name))
            });
            let xs: Vec<f64> = resolved_pts
                .iter()
                .map(|p| f64::from(p.sqrt_s_gev) / 1000.0)
                .collect();
            ("#sqrt{s} [TeV]".to_string(), xs, !grid_is_discrete_none)
        } else {
            let xs: Vec<f64> = (1..=resolved_pts.len()).map(|i| i as f64).collect();
            ("Sample index".to_string(), xs, false)
        };

    let ys: Vec<f64> = resolved_pts.iter().map(|p| p.y).collect();
    let errs_lo: Vec<f64> = resolved_pts.iter().map(|p| p.err_lo).collect();
    let errs_hi: Vec<f64> = resolved_pts.iter().map(|p| p.err_hi).collect();

    let log_x = opts.log_x && xs.iter().all(|&x| x > 0.0) && x_range.is_none_or(|[lo, _]| lo > 0.0);
    let log_y = opts.log_y && ys.iter().all(|&y| y > 0.0) && y_range.is_none_or(|[lo, _]| lo > 0.0);

    let (bands, curves, annotations) = if is_continuous {
        let unc_refs: Vec<Option<&TheoryUnc>> =
            resolved_pts.iter().map(|p| p.unc.as_ref()).collect();
        let bands = build_bands_from_series(&xs, &ys, &unc_refs, opts.split_components, log_y)?;
        let curves = vec![CurveLayer {
            label: "Locked central #sigma".to_string(),
            x: xs.clone(),
            y: ys.clone(),
            color: "#1F5A99".to_string(),
            width: 2.2,
            style: "solid".to_string(),
            zorder: 8.0,
        }];
        (bands, curves, Vec::new())
    } else {
        let annos: Vec<AnnotationLayer> = resolved_pts
            .iter()
            .zip(xs.iter())
            .map(|(p, &x)| AnnotationLayer {
                text: p.name.clone(),
                x,
                y: p.y + p.err_hi,
                coords: "data",
                color: "#333333".to_string(),
            })
            .collect();
        (Vec::new(), Vec::new(), annos)
    };

    let legend_pos = choose_legend_pos(&ys, is_continuous);

    let points = vec![PointsLayer {
        label: "Locked samples".to_string(),
        x: xs,
        values: ys,
        errors_lo: errs_lo,
        errors_hi: errs_hi,
        color: "#000000".to_string(),
        marker: "circle".to_string(),
        zorder: 10.0,
    }];

    let cited: Vec<String> = cited_keys(lock).into_iter().collect();
    let short_sha: String = lock.lock_sha256.chars().take(12).collect();
    let mut extra_lines = vec![format!(
        "{} locked sample(s) (lock {})",
        resolved_pts.len(),
        short_sha
    )];
    if !cited.is_empty() {
        extra_lines.push(format!("Citations: {}", cited.join(", ")));
    }

    let footnote = if cited.is_empty() {
        format!("hep-xsec lock: {short_sha}")
    } else {
        format!("hep-xsec lock: {short_sha} | refs: {}", cited.join(", "))
    };

    let energies: BTreeSet<u32> = resolved_pts.iter().map(|p| p.sqrt_s_gev).collect();
    let default_lumi = if energies.len() == 1 {
        let e = *energies.iter().next().unwrap();
        Some(format!("#sqrt{{s}} = {} TeV", f64::from(e) / 1000.0))
    } else {
        None
    };

    let spec = Curve1dSpec {
        experiment: opts.experiment.clone(),
        status: opts.status.clone(),
        title: opts
            .title
            .clone()
            .or_else(|| Some("Locked cross-section summary".to_string())),
        lumi_label: opts.lumi_label.clone().or(default_lumi),
        extra_lines,
        footnote: Some(footnote),
        x_title,
        y_title: format!("#sigma [{}]", opts.unit.as_str()),
        x_range,
        y_range,
        log_x,
        log_y,
        grid: true,
        ratio_pad: opts.ratio_pad.then_some(true),
        bands,
        curves,
        points,
        annotations,
        legend: LegendSpec {
            pos: legend_pos,
            ncol: 1,
            frame: true,
        },
    };

    Ok(serde_json::to_string_pretty(&spec)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::Pack;
    use serde_json::Value;

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn export_fig_process_curve_1d_emits_split_bands_nodes_and_provenance() {
        let reg = crate::bundled_registry().unwrap();
        let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();
        let opts = FigOptions::new()
            .with_experiment("cms")
            .with_status("Theory")
            .with_unit(XsecUnit::Fb)
            .with_split_components(true);

        let json_str = export_fig_process_curve(
            &reg,
            "lhc-higgs-wg:vbf",
            e13p6,
            &BTreeMap::new(),
            None,
            &opts,
        )
        .unwrap();
        let v: Value = serde_json::from_str(&json_str).unwrap();

        assert_eq!(v["experiment"], "cms");
        assert_eq!(v["status"], "Theory");
        assert_eq!(v["x_title"], "m_h [GeV]");
        assert_eq!(v["y_title"], "#sigma [fb]");
        assert_eq!(v["log_y"], true);

        // Bands: total + scale + pdf + alphas!
        let bands = v["bands"].as_array().unwrap();
        assert!(
            bands.len() >= 4,
            "expected total + split bands, got {bands:?}"
        );
        assert_eq!(bands[0]["label"], "Total theory unc.");

        // Dense curve has more points than raw nodes, and values are in fb (1000x pb)!
        let curve_x = v["curves"][0]["x"].as_array().unwrap();
        let node_x = v["points"][0]["x"].as_array().unwrap();
        assert!(curve_x.len() > node_x.len());
        let node_y0 = v["points"][0]["values"][0].as_f64().unwrap();
        assert!(
            node_y0 > 3000.0 && node_y0 < 5000.0,
            "expected VBF ~4078 fb, got {node_y0}"
        );
        assert_eq!(v["points"][0]["marker"], "circle");

        // Primary citation and short 12-hex pack content_sha256 stamped in footnote!
        let (pack, _) = reg.resolve_process("lhc-higgs-wg:vbf", e13p6).unwrap();
        let footnote = v["footnote"].as_str().unwrap();
        assert!(footnote.contains(&pack.content_sha256[..12]));
        assert!(!footnote.contains(&pack.content_sha256));
        assert!(footnote.contains(&format!("{}@{}", pack.id, pack.edition)));
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn export_fig_process_curve_rejects_scalar_process() {
        let reg = crate::bundled_registry().unwrap();
        let e13p6 = SqrtSGeV::from_tev(13.6).unwrap();
        let err = export_fig_process_curve(
            &reg,
            "lhc-top:ttbar",
            e13p6,
            &BTreeMap::new(),
            None,
            &FigOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, XsecError::ExportError(_)));
    }

    #[test]
    fn export_fig_process_curve_handles_2d_rectilinear_slice() {
        let pack_toml = r#"
schema = "xsec-pack/0"
id = "test-2d"
edition = "2026.01"
license = "CC0-1.0"

[[source]]
key = "Test2D:2026"
doi = "10.1000/test2d"

[[process]]
id = "scan"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nlo", label = "NLO" }
source = "Test2D:2026"
unit = "pb"
axes = [
  { name = "m1", unit = "GeV", scale = "linear" },
  { name = "m2", unit = "GeV", scale = "linear" },
]
interp = "linear"
unc = { kind = "rel", total_rule = "quadrature" }
columns = ["m1", "m2", "xsec", "scale_down", "scale_up"]
points = [
  [100.0, 50.0, 10.0, 0.10, 0.12],
  [100.0, 80.0,  8.0, 0.10, 0.12],
  [200.0, 50.0,  4.0, 0.11, 0.13],
  [200.0, 80.0,  3.2, 0.11, 0.13],
]
"#;
        let pack = Pack::from_toml_str(pack_toml, |_| None).unwrap();
        let mut reg = PackRegistry::new();
        reg.mount(pack).unwrap();

        let fixed = BTreeMap::from([("m2".to_string(), 65.0)]);
        let json_str = export_fig_process_curve(
            &reg,
            "test-2d:scan",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &fixed,
            None,
            &FigOptions::default(),
        )
        .unwrap();
        let v: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["x_title"], "m1 [GeV]");
        assert_eq!(v["points"][0]["label"], "Slice points");
        assert_eq!(v["points"][0]["x"].as_array().unwrap().len(), 2);
        assert!(v["curves"][0]["x"].as_array().unwrap().len() > 2);
        assert!(v["footnote"].as_str().unwrap().contains("10.1000/test2d"));

        // Exact on-node slice keeps "Tabulated nodes" label.
        let fixed_exact = BTreeMap::from([("m2".to_string(), 50.0)]);
        let json_exact = export_fig_process_curve(
            &reg,
            "test-2d:scan",
            SqrtSGeV::from_tev(13.6).unwrap(),
            &fixed_exact,
            None,
            &FigOptions::default(),
        )
        .unwrap();
        let v_exact: Value = serde_json::from_str(&json_exact).unwrap();
        assert_eq!(v_exact["points"][0]["label"], "Tabulated nodes");
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn export_fig_lock_plots_varying_param_and_heterogeneous_samples() {
        let reg = crate::bundled_registry().unwrap();

        // 1. Varying numeric parameter (`m_h`) including an off-node point!
        let m_scan = crate::AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "ggF_124"
process = "lhc-higgs-wg:ggf"
params = { m_h = 124.0 }

[[sample]]
name = "ggF_125p045"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.045 }

[[sample]]
name = "ggF_126"
process = "lhc-higgs-wg:ggf"
params = { m_h = 126.0 }
"#,
        )
        .unwrap();
        let lock_scan = crate::build_lock(&m_scan, &reg, crate::LockOptions::default())
            .unwrap()
            .lock;

        // Without registry, deferred off-node sample fails cleanly.
        assert!(matches!(
            export_fig_lock(&lock_scan, None, &FigOptions::default()),
            Err(XsecError::ExportError(_))
        ));

        let scan_json = export_fig_lock(&lock_scan, Some(&reg), &FigOptions::default()).unwrap();
        let vs: Value = serde_json::from_str(&scan_json).unwrap();
        assert_eq!(vs["x_title"], "m_h");
        assert_eq!(vs["points"][0]["x"].as_array().unwrap().len(), 3);
        assert_eq!(vs["curves"].as_array().unwrap().len(), 1);
        assert!(!vs["bands"].as_array().unwrap().is_empty());
        assert!(vs["footnote"]
            .as_str()
            .unwrap()
            .contains(&lock_scan.lock_sha256[..12]));
        assert!(!vs["footnote"]
            .as_str()
            .unwrap()
            .contains(&lock_scan.lock_sha256));

        // 2. Heterogeneous samples -> discrete sample index mode.
        let m_het = crate::AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_22EE"
process = "lhc-top:ttbar"

[[sample]]
name = "ggF_125"
process = "lhc-higgs-wg:ggf"
params = { m_h = 125.09 }
"#,
        )
        .unwrap();
        let lock_het = crate::build_lock(&m_het, &reg, crate::LockOptions::default())
            .unwrap()
            .lock;
        let het_json = export_fig_lock(&lock_het, None, &FigOptions::default()).unwrap();
        let vh: Value = serde_json::from_str(&het_json).unwrap();
        assert_eq!(vh["x_title"], "Sample index");
        assert_eq!(vh["points"][0]["x"].as_array().unwrap().len(), 2);
        assert_eq!(vh["annotations"].as_array().unwrap().len(), 2);
        assert!(vh["footnote"]
            .as_str()
            .unwrap()
            .contains(&lock_het.lock_sha256[..12]));
        assert!(!vh["footnote"]
            .as_str()
            .unwrap()
            .contains(&lock_het.lock_sha256));
    }
}
