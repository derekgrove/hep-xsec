//! Adapter emitting publication-ready `hep-fig` `curve1d` JSON specifications for
//! cross-section vs. mass/energy curves and locked-sample summaries with split theory bands,
//! exact tabulated node markers, primary citations, and cryptographic hash captions.

use serde::Serialize;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::bib::cited_keys;
use super::samples::{require_numbers, verify_lock};
use crate::error::{Result, XsecError};
use crate::lock::{
    parse_process_edition_ref, resolve_pinned_process_strict, LockFile, LockedSample, PackRegistry,
};
use crate::process::{AxisScale, AxisSpec, InterpMethod, ProcessGrid, SourceEntry, SqrtSGeV};
use crate::unc::{canonical_pack_slug, AsymRel, TheoryUnc};
use crate::units::XsecUnit;
use crate::util::digest_prefix;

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

#[derive(Serialize)]
struct Curve1dSpec<'a> {
    experiment: &'a str,
    status: &'a str,
    title: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    lumi_label: Option<&'a str>,
    extra_lines: &'a [String],
    footnote: &'a str,
    x_title: &'a str,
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
    bands: Vec<BandLayer<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    curves: Vec<CurveLayer<'a>>,
    points: [PointsLayer<'a>; 1],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    annotations: &'a [AnnotationLayer<'a>],
    legend: LegendSpec,
}

#[derive(Serialize)]
struct BandLayer<'a> {
    label: String,
    x: &'a [f64],
    y_lo: Vec<f64>,
    y_hi: Vec<f64>,
    color: &'static str,
    alpha: f64,
    zorder: f64,
}

#[derive(Serialize)]
struct CurveLayer<'a> {
    label: &'a str,
    x: &'a [f64],
    y: &'a [f64],
    color: &'static str,
    width: f64,
    style: &'static str,
    zorder: f64,
}

#[derive(Serialize)]
struct PointsLayer<'a> {
    label: &'static str,
    x: &'a [f64],
    values: &'a [f64],
    errors_lo: &'a [f64],
    errors_hi: &'a [f64],
    color: &'static str,
    marker: &'static str,
    zorder: f64,
}

#[derive(Serialize)]
struct AnnotationLayer<'a> {
    text: &'a str,
    x: f64,
    y: f64,
    coords: &'static str,
    color: &'static str,
}

#[derive(Serialize)]
struct LegendSpec {
    pos: &'static str,
    ncol: usize,
    frame: bool,
}

/// What to plot. [`FigOptions`] decide how it looks and may replace the title and luminosity label.
struct Figure<'a> {
    title: String,
    lumi_label: Option<String>,
    extra_lines: Vec<String>,
    footnote: String,
    x_title: String,
    points_label: &'static str,
    points: Points,
    /// Absent when nothing may be drawn between the points.
    curve: Option<Curve<'a>>,
    annotations: Vec<AnnotationLayer<'a>>,
}

/// Central values with total theory error bars.
#[derive(Default)]
struct Points {
    x: Vec<f64>,
    y: Vec<f64>,
    err_lo: Vec<f64>,
    err_hi: Vec<f64>,
}

struct Curve<'a> {
    label: String,
    x: Vec<f64>,
    y: Vec<f64>,
    /// One uncertainty per point, or none at all when some point has no uncertainty.
    uncs: Vec<Cow<'a, TheoryUnc>>,
}

struct AxisRanges {
    x: Option<[f64; 2]>,
    y: Option<[f64; 2]>,
}

impl AxisRanges {
    fn new(opts: &FigOptions) -> Result<Self> {
        Ok(Self {
            x: validate_axis_range("x_range", opts.x_range)?,
            y: validate_axis_range("y_range", opts.y_range)?,
        })
    }
}

fn validate_axis_range(field: &'static str, range: Option<(f64, f64)>) -> Result<Option<[f64; 2]>> {
    let Some((lo, hi)) = range else {
        return Ok(None);
    };
    if !lo.is_finite() {
        return Err(XsecError::value(
            field,
            lo,
            "range lower bound must be finite",
        ));
    }
    if !hi.is_finite() {
        return Err(XsecError::value(
            field,
            hi,
            "range upper bound must be finite",
        ));
    }
    if lo >= hi {
        return Err(XsecError::value(
            field,
            lo,
            "range lower bound must be strictly less than upper bound",
        ));
    }
    Ok(Some([lo, hi]))
}

impl Points {
    fn push(&mut self, x: f64, y: f64, total: Option<AsymRel>) {
        let (err_lo, err_hi) = total.map_or((0.0, 0.0), |total| {
            let (lo, hi) = shifted_bounds(y, total);
            (y - lo, hi - y)
        });
        self.x.push(x);
        self.y.push(y);
        self.err_lo.push(err_lo);
        self.err_hi.push(err_hi);
    }
}

/// Lower and upper bounds `(lo, hi)` of `y` under a relative shift, ordered correctly for either sign of `y`.
fn shifted_bounds(y: f64, shift: AsymRel) -> (f64, f64) {
    let down = y * (1.0 - shift.down);
    let up = y * (1.0 + shift.up);
    if down <= up {
        (down, up)
    } else {
        (up, down)
    }
}

impl Figure<'_> {
    fn to_json(&self, ranges: &AxisRanges, opts: &FigOptions) -> Result<String> {
        let points = &self.points;
        let (x, y) = match &self.curve {
            Some(curve) => (&curve.x, &curve.y),
            None => (&points.x, &points.y),
        };
        let log_y = opts.log_y && fits_log_axis(y, ranges.y);
        let bands = match &self.curve {
            Some(curve) => curve.theory_bands(log_y, opts.split_components)?,
            None => Vec::new(),
        };
        let curve_layer = self.curve.as_ref().map(|curve| CurveLayer {
            label: &curve.label,
            x: &curve.x,
            y: &curve.y,
            color: "#1F5A99",
            width: 2.2,
            style: "solid",
            zorder: 8.0,
        });
        let legend_pos = match &self.curve {
            Some(_) => match y.first().partial_cmp(&y.last()) {
                Some(Ordering::Greater) => "top-right",
                Some(Ordering::Less) => "top-left",
                _ => "auto",
            },
            None => "outside-right",
        };
        let spec = Curve1dSpec {
            experiment: &opts.experiment,
            status: &opts.status,
            title: opts.title.as_deref().unwrap_or(&self.title),
            lumi_label: opts.lumi_label.as_deref().or(self.lumi_label.as_deref()),
            extra_lines: &self.extra_lines,
            footnote: &self.footnote,
            x_title: &self.x_title,
            y_title: format!("#sigma [{}]", opts.unit.as_str()),
            x_range: ranges.x,
            y_range: ranges.y,
            log_x: opts.log_x && fits_log_axis(x, ranges.x),
            log_y,
            grid: true,
            ratio_pad: opts.ratio_pad.then_some(true),
            bands,
            curves: Vec::from_iter(curve_layer),
            points: [PointsLayer {
                label: self.points_label,
                x: &points.x,
                values: &points.y,
                errors_lo: &points.err_lo,
                errors_hi: &points.err_hi,
                color: "#000000",
                marker: "circle",
                zorder: 10.0,
            }],
            annotations: &self.annotations,
            legend: LegendSpec {
                pos: legend_pos,
                ncol: 1,
                frame: true,
            },
        };
        Ok(serde_json::to_string_pretty(&spec)?)
    }
}

/// Whether every value, and the lower end of the requested range, is positive.
fn fits_log_axis(values: &[f64], range: Option<[f64; 2]>) -> bool {
    values.iter().all(|value| *value > 0.0) && range.is_none_or(|[lo, _]| lo > 0.0)
}

/// Label, color, and opacity for components with a fixed style, in drawing order.
const COMPONENT_STYLES: [(&str, &str, &str, f64); 6] = [
    ("scale", "Scale unc.", "#FFA90E", 0.30),
    ("thu", "Theory (THU) unc.", "#FFA90E", 0.30),
    ("pdf", "PDF unc.", "#BD1F01", 0.25),
    ("alphas", "#alpha_{s} unc.", "#832DB6", 0.25),
    ("pdf_alphas", "PDF + #alpha_{s} unc.", "#BD1F01", 0.25),
    ("m_top", "m_{t} unc.", "#3D9350", 0.25),
];
const EXTRA_BAND_COLORS: [&str; 5] = ["#3D9350", "#94A4A2", "#E76300", "#717581", "#A96B59"];

impl Curve<'_> {
    /// The total band and, when split, one band per component that every point has. Bands without
    /// any width are left out.
    fn theory_bands(&self, log_y: bool, split: bool) -> Result<Vec<BandLayer<'_>>> {
        let Some((first, rest)) = self.uncs.split_first() else {
            return Ok(Vec::new());
        };
        // A lower edge at or below zero cannot be drawn on a log axis.
        let log_floor = 0.5 * self.y.iter().copied().fold(f64::INFINITY, f64::min);
        let edges = |shifts: &[AsymRel]| -> Option<(Vec<f64>, Vec<f64>)> {
            let has_width = shifts
                .iter()
                .any(|shift| shift.down > 0.0 || shift.up > 0.0);
            let points = self.y.iter().zip(shifts);
            let edges = points.map(|(&y, &shift)| match shifted_bounds(y, shift) {
                (lo, hi) if log_y && lo <= 0.0 => {
                    (log_floor.max(f64::MIN_POSITIVE).min(y), hi.max(y))
                }
                edges => edges,
            });
            has_width.then(|| edges.unzip())
        };

        let mut bands = Vec::new();
        let totals = self.uncs.iter().map(|unc| unc.total());
        if let Some((y_lo, y_hi)) = edges(&totals.collect::<Result<Vec<_>>>()?) {
            bands.push(BandLayer {
                label: "Total theory unc.".to_string(),
                x: &self.x,
                y_lo,
                y_hi,
                color: "#3F90DA",
                alpha: 0.22,
                zorder: 2.0,
            });
        }
        if !split {
            return Ok(bands);
        }

        let style_idx = |name: &str| {
            COMPONENT_STYLES
                .iter()
                .position(|(known, ..)| *known == name)
        };
        let is_common = |name: &&String| rest.iter().all(|unc| unc.components.contains_key(*name));
        let mut names: Vec<&String> = first.components.keys().filter(is_common).collect();
        names.sort_by_key(|name| style_idx(name).unwrap_or(COMPONENT_STYLES.len()));
        let mut extra_colors = EXTRA_BAND_COLORS.into_iter().cycle();
        for (idx, name) in names.into_iter().enumerate() {
            let components = self.uncs.iter().map(|unc| &unc.components[name]);
            let shifts = components.map(|component| AsymRel {
                down: component.down,
                up: component.up,
            });
            let Some((y_lo, y_hi)) = edges(&Vec::from_iter(shifts)) else {
                continue;
            };
            let (label, color, alpha) = match style_idx(name) {
                Some(idx) => {
                    let (_, label, color, alpha) = COMPONENT_STYLES[idx];
                    (label.to_string(), color, alpha)
                }
                None => {
                    let color = extra_colors.next().unwrap_or_default();
                    (format!("{name} unc."), color, 0.24)
                }
            };
            bands.push(BandLayer {
                label,
                x: &self.x,
                y_lo,
                y_hi,
                color,
                alpha,
                zorder: 3.0 + (idx as f64) * 0.2,
            });
        }
        Ok(bands)
    }
}

/// The nodes with `samples` extra points in every interval, evenly spaced on the axis scale.
fn dense_grid(nodes: &[f64], axis: &AxisSpec, samples: usize) -> Vec<f64> {
    let mut dense = Vec::with_capacity(nodes.len() * (samples + 1));
    for (idx, &x0) in nodes.iter().enumerate() {
        dense.push(x0);
        let Some(&x1) = nodes.get(idx + 1) else {
            break;
        };
        let is_log = axis.scale == AxisScale::Log && x0 > 0.0 && x1 > 0.0;
        let (u0, u1) = if is_log {
            (libm::log(x0), libm::log(x1))
        } else {
            (x0, x1)
        };
        dense.extend((1..=samples).map(|step| {
            let frac = (step as f64) / ((samples + 1) as f64);
            let u = u0 + frac * (u1 - u0);
            if is_log {
                libm::exp(u)
            } else {
                u
            }
        }));
    }
    dense
}

/// Index of the axis to scan: the requested one, else the only one without a fixed value. Every
/// other axis must be fixed.
fn scan_axis_index(
    process: &str,
    axes: &[AxisSpec],
    fixed_params: &BTreeMap<String, f64>,
    scan_axis: Option<&str>,
) -> Result<usize> {
    let invalid = |reason: String| Err(XsecError::ExportError(reason));
    let is_free = |axis: &AxisSpec| !fixed_params.contains_key(&axis.name);
    let mut fixed = fixed_params.keys();
    if let Some(param) = fixed.find(|param| axes.iter().all(|axis| axis.name != **param)) {
        return Err(XsecError::UnexpectedParameter {
            process: process.to_string(),
            param: param.clone(),
        });
    }
    let names =
        |axes: &[&AxisSpec]| -> Vec<String> { axes.iter().map(|axis| axis.name.clone()).collect() };

    let Some(requested) = scan_axis else {
        let free: Vec<usize> = (0..axes.len()).filter(|idx| is_free(&axes[*idx])).collect();
        return match free[..] {
            [idx] => Ok(idx),
            [] => invalid(format!(
                "all axes of '{process}' are fixed; omit one parameter or specify scan_axis"
            )),
            _ => {
                let free = names(&Vec::from_iter(free.iter().map(|idx| &axes[*idx])));
                invalid(format!(
                    "multiple unspecified axes {free:?} on '{process}'; fix all other axes so exactly one axis is scanned"
                ))
            }
        };
    };
    let Some(scan_idx) = axes.iter().position(|axis| axis.name == requested) else {
        let available = names(&Vec::from_iter(axes));
        return invalid(format!(
            "scan_axis '{requested}' is not an axis of process '{process}' (available: {available:?})"
        ));
    };
    if !is_free(&axes[scan_idx]) {
        return invalid(format!(
            "scan_axis '{requested}' must not also appear in fixed_params for process '{process}'"
        ));
    }
    let mut others = axes.iter().enumerate().filter(|(idx, _)| *idx != scan_idx);
    match others.find(|(_, axis)| is_free(axis)) {
        Some((_, axis)) => Err(XsecError::MissingParameter {
            process: process.to_string(),
            param: axis.name.clone(),
        }),
        None => Ok(scan_idx),
    }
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
    let (pack, process) = registry.resolve_process(process_query, sqrt_s)?;
    let id = process.id.to_string();
    let (axis, interp, nodes): (&AxisSpec, InterpMethod, Cow<'_, [f64]>) = match &process.grid {
        ProcessGrid::Scalar(_) => {
            return Err(XsecError::ExportError(format!(
                "process '{id}' is scalar (0D) and cannot be exported as a 1D curve"
            )));
        }
        ProcessGrid::Grid1D(grid) => {
            let axis = &grid.axis;
            if let Some(requested) = scan_axis.filter(|requested| *requested != axis.name) {
                return Err(XsecError::ExportError(format!(
                    "scan_axis '{requested}' does not match 1D process '{id}' axis '{}'",
                    axis.name
                )));
            }
            if let Some(param) = fixed_params.keys().next() {
                return Err(XsecError::UnexpectedParameter {
                    process: id,
                    param: param.clone(),
                });
            }
            (axis, grid.interp, grid.nodes_x().into())
        }
        ProcessGrid::RectilinearND(grid) => {
            let idx = scan_axis_index(&id, &grid.axes, fixed_params, scan_axis)?;
            (
                &grid.axes[idx],
                grid.interp,
                (&grid.axis_nodes()[idx]).into(),
            )
        }
        ProcessGrid::DiscreteND(grid) => {
            let idx = scan_axis_index(&id, &grid.axes, fixed_params, scan_axis)?;
            let nodes = grid.slice_nodes_for_axis(&id, idx, fixed_params)?;
            if nodes.is_empty() {
                return Err(XsecError::OutOfSupport {
                    process: id,
                    reason: format!(
                        "no discrete grid points match fixed parameters {fixed_params:?}"
                    ),
                });
            }
            (&grid.axes[idx], InterpMethod::None, nodes.into())
        }
    };
    if nodes.is_empty() {
        return Err(XsecError::ExportError(format!(
            "process '{id}' has no tabulated nodes along axis '{}'",
            axis.name
        )));
    }
    let ranges = AxisRanges::new(opts)?;

    let mut params = fixed_params.clone();
    let mut evaluate = |x: f64| {
        params.insert(axis.name.clone(), x);
        process.evaluate(&params)
    };
    let mut points = Points::default();
    let mut all_exact = true;
    for &x in nodes.iter() {
        let eval = evaluate(x)?;
        all_exact &= eval.exact_node;
        points.push(x, eval.xsec.in_unit(opts.unit), Some(eval.unc.total()?));
    }
    let label = format!("{id} ({})", process.order.label);
    // Without interpolation (or with fewer than 2 nodes), omit the continuous curve and plot nodes only.
    let curve = if interp != InterpMethod::None && nodes.len() >= 2 {
        let mut curve = Curve {
            label: label.clone(),
            x: dense_grid(&nodes, axis, opts.samples_per_interval),
            y: Vec::new(),
            uncs: Vec::new(),
        };
        for &x in &curve.x {
            let eval = evaluate(x)?;
            curve.y.push(eval.xsec.in_unit(opts.unit));
            curve.uncs.push(Cow::Owned(eval.unc));
        }
        Some(curve)
    } else {
        None
    };

    let source = pack.sources.get(&process.source);
    let citation = source.map_or_else(|| process.source.clone(), SourceEntry::citation);
    let energy = format!("#sqrt{{s}} = {} TeV", sqrt_s.tev());
    let mut extra_lines = vec![format!("{label}, {energy}")];
    if !fixed_params.is_empty() {
        let fixed = fixed_params
            .iter()
            .map(|(name, value)| format!("{name} = {value}"));
        extra_lines.push(format!("Fixed: {}", Vec::from_iter(fixed).join(", ")));
    }
    extra_lines.push(format!("Citation: {citation}"));
    extra_lines.push(format!("Pack: {}@{}", pack.id, pack.edition));
    let axis_unit = axis.unit.as_deref().filter(|unit| !unit.trim().is_empty());
    let figure = Figure {
        title: format!("{id} ({} TeV)", sqrt_s.tev()),
        lumi_label: Some(energy),
        extra_lines,
        footnote: format!(
            "Source: {citation} | {}@{} (sha256: {})",
            pack.id,
            pack.edition,
            digest_prefix(&pack.content_sha256, 12)
        ),
        x_title: match axis_unit {
            Some(unit) => format!("{} [{unit}]", axis.name),
            None => axis.name.clone(),
        },
        points_label: if all_exact {
            "Tabulated nodes"
        } else {
            "Slice points"
        },
        points,
        curve,
        annotations: Vec::new(),
    };
    figure.to_json(&ranges, opts)
}

struct LockPoint<'a> {
    name: &'a str,
    sample: &'a LockedSample,
    y: f64,
    unc: Option<Cow<'a, TheoryUnc>>,
    total: Option<AsymRel>,
}

/// Canonical `(pack_id, slug)` without the edition, or `None` for an unanchored sample.
fn canonical_process_id(sample: &LockedSample) -> Option<(&str, &str)> {
    let process = sample.process.as_deref()?.trim();
    if process.contains('@') {
        parse_process_edition_ref(process).map(|(pack, _edition, slug)| (pack, slug))
    } else {
        canonical_pack_slug(process)
    }
}

/// X-axis variable selected for plotting a lockfile summary.
enum LockAxis {
    Param(String),
    Energy,
    Index,
}

impl LockAxis {
    /// The one parameter or the energy that varies among samples of a single process. Curves must
    /// never connect distinct processes, so everything else is plotted by index.
    fn detect(points: &[LockPoint<'_>]) -> Self {
        let samples: Vec<&LockedSample> = points.iter().map(|point| point.sample).collect();
        let [first, rest @ ..] = &samples[..] else {
            return Self::Index;
        };
        let process = canonical_process_id(first);
        let is_one_process = rest
            .iter()
            .all(|sample| canonical_process_id(sample) == process);
        if rest.is_empty() || process.is_none() || !is_one_process {
            return Self::Index;
        }
        if let Some(param) = varying_param(first, rest) {
            return Self::Param(param.clone());
        }
        let energies: BTreeSet<u32> = samples.iter().map(|sample| sample.sqrt_s_gev).collect();
        let is_energy_scan = energies.len() == samples.len()
            && rest.iter().all(|sample| sample.params == first.params);
        if is_energy_scan {
            Self::Energy
        } else {
            Self::Index
        }
    }

    fn coordinate(&self, sample: &LockedSample) -> Option<f64> {
        match self {
            Self::Param(name) => sample.params.get(name).copied(),
            Self::Energy => Some(f64::from(sample.sqrt_s_gev) / 1000.0),
            Self::Index => None,
        }
    }

    fn title(&self) -> &str {
        match self {
            Self::Param(name) => name,
            Self::Energy => "#sqrt{s} [TeV]",
            Self::Index => "Sample index",
        }
    }
}

/// The only parameter that differs between samples at one energy, if its values are all distinct.
fn varying_param<'a>(first: &'a LockedSample, rest: &[&LockedSample]) -> Option<&'a String> {
    let is_comparable = rest.iter().all(|sample| {
        sample.sqrt_s_gev == first.sqrt_s_gev && sample.params.keys().eq(first.params.keys())
    });
    let mut values = rest
        .iter()
        .chain([&first])
        .flat_map(|sample| sample.params.values());
    if !is_comparable || !values.all(|value| value.is_finite()) {
        return None;
    }
    let mut varying = first.params.iter().filter(|(name, value)| {
        let tol = 1e-12 * value.abs().max(1.0);
        rest.iter()
            .any(|sample| (sample.params[*name] - **value).abs() > tol)
    });
    let (param, _) = varying.next()?;
    if varying.next().is_some() {
        return None;
    }
    let mut xs: Vec<f64> = rest.iter().map(|sample| sample.params[param]).collect();
    xs.push(first.params[param]);
    xs.sort_by(f64::total_cmp);
    let is_distinct = xs.windows(2).all(|pair| {
        let tol = 1e-12 * pair[0].abs().max(pair[1].abs()).max(1.0);
        pair[1] - pair[0] > tol
    });
    is_distinct.then_some(param)
}

/// Whether the sample's process is known to have no interpolation between its nodes.
fn is_discrete(sample: &LockedSample, registry: Option<&PackRegistry>) -> bool {
    let process = registry
        .zip(sample.process.as_deref())
        .and_then(|(registry, reference)| {
            resolve_pinned_process_strict(reference, sample.sqrt_s_gev, registry).ok()
        });
    process.is_some_and(|(_, process)| match &process.grid {
        ProcessGrid::Grid1D(grid) => grid.interp == InterpMethod::None,
        ProcessGrid::RectilinearND(grid) => grid.interp == InterpMethod::None,
        ProcessGrid::DiscreteND(_) => true,
        ProcessGrid::Scalar(_) => false,
    })
}

/// Emit a `hep-fig curve1d` JSON specification summarizing a [`LockFile`] (plotting against
/// a varying parameter or center-of-mass energy when applicable, or sample index otherwise),
/// stamped with `lock.lock_sha256` and primary citations.
pub fn export_fig_lock(
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    opts: &FigOptions,
) -> Result<String> {
    verify_lock(lock, registry)?;
    if lock.payload.samples.is_empty() {
        return Err(XsecError::ExportError(
            "lockfile contains no samples to export to hep-fig".to_string(),
        ));
    }
    let ranges = AxisRanges::new(opts)?;

    let unit_scale = 1.0 / opts.unit.to_pb_factor();
    let samples = lock.payload.samples.iter();
    let mut lock_points: Vec<LockPoint<'_>> = samples
        .map(|(name, sample)| {
            let numbers = require_numbers(name, sample, registry, "hep-fig")?;
            Ok(LockPoint {
                name,
                sample,
                y: numbers.xsec_pb * unit_scale,
                total: numbers.unc.as_ref().map(|unc| unc.total()).transpose()?,
                unc: numbers.unc,
            })
        })
        .collect::<Result<_>>()?;

    let axis = LockAxis::detect(&lock_points);
    let first_sample = lock_points[0].sample;
    let is_continuous = !matches!(axis, LockAxis::Index) && !is_discrete(first_sample, registry);
    let coordinate = |point: &LockPoint<'_>| axis.coordinate(point.sample).unwrap_or_default();
    lock_points.sort_by(|a, b| coordinate(a).total_cmp(&coordinate(b)));
    let mut points = Points::default();
    for (idx, point) in lock_points.iter().enumerate() {
        let x = axis.coordinate(point.sample).unwrap_or((idx + 1) as f64);
        points.push(x, point.y, point.total);
    }

    let mut curve = None;
    let mut annotations = Vec::new();
    if is_continuous {
        let uncs: Option<Vec<_>> = lock_points.iter().map(|point| point.unc.clone()).collect();
        curve = Some(Curve {
            label: "Locked central #sigma".to_string(),
            x: points.x.clone(),
            y: points.y.clone(),
            uncs: uncs.unwrap_or_default(),
        });
    } else {
        let labels = lock_points.iter().zip(points.x.iter().zip(&points.err_hi));
        annotations.extend(labels.map(|(point, (&x, err_hi))| AnnotationLayer {
            text: point.name,
            x,
            y: point.y + err_hi,
            coords: "data",
            color: "#333333",
        }));
    }

    let lock_hash = digest_prefix(&lock.lock_sha256, 12);
    let mut extra_lines = vec![format!(
        "{} locked sample(s) (lock {lock_hash})",
        lock_points.len()
    )];
    let mut footnote = format!("hep-xsec lock: {lock_hash}");
    let cited = Vec::from_iter(cited_keys(lock)).join(", ");
    if !cited.is_empty() {
        extra_lines.push(format!("Citations: {cited}"));
        footnote.push_str(&format!(" | refs: {cited}"));
    }
    let sqrt_s_gev = first_sample.sqrt_s_gev;
    let is_one_energy = lock_points
        .iter()
        .all(|point| point.sample.sqrt_s_gev == sqrt_s_gev);
    let figure = Figure {
        title: "Locked cross-section summary".to_string(),
        lumi_label: is_one_energy
            .then(|| format!("#sqrt{{s}} = {} TeV", f64::from(sqrt_s_gev) / 1000.0)),
        extra_lines,
        footnote,
        x_title: axis.title().to_string(),
        points_label: "Locked samples",
        points,
        curve,
        annotations,
    };
    figure.to_json(&ranges, opts)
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
