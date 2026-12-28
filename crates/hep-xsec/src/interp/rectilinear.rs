use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::interp::{
    check_query, find_exact_axis_node, lerp_unc, AxisKey, GridEvalContext, Interpolation,
};
use crate::process::{
    reject_extra_params, required_param, AxisScale, AxisSpec, EvalResult, GridDatum, InterpMethod,
};
use crate::provenance::{Derivation, ValueSpace};
use crate::unc::TheoryUnc;
use crate::units::{CrossSection, XsecUnit};

/// Maximum dimensionality for N-D rectilinear multilinear interpolation (RFC Decision 4.8).
pub const MAX_RECTILINEAR_DIMS: usize = 6;

/// Maximum number of tensor cells a rectilinear grid may allocate; guards against memory
/// exhaustion from scattered points (`n` points with distinct coordinates span `n^d` cells).
const MAX_TENSOR_CELLS: usize = 1 << 24;

/// Full tensor-product N-D rectilinear grid (`2 <= N <= 6`) with multilinear interpolation in transformed coordinates.
///
/// Exact node hits return the tabulated datum bit-for-bit; missing cell corners return `OutOfSupport`.
#[derive(Debug, Clone, PartialEq)]
pub struct RectilinearGrid {
    pub axes: Vec<AxisSpec>,
    pub interp: InterpMethod,
    axis_nodes: Vec<Vec<f64>>,
    axis_keys: Vec<Vec<AxisKey>>,
    axis_us: Vec<Vec<f64>>,
    strides: Vec<usize>,
    /// Flat row-major storage (`None` indicates a missing corner inside the bounding tensor).
    cells: Vec<Option<GridDatum>>,
    signed: bool,
}

impl RectilinearGrid {
    pub fn try_from_points(
        process_name: &str,
        axes: Vec<AxisSpec>,
        interp: InterpMethod,
        points: &[(Vec<f64>, GridDatum)],
    ) -> Result<Self> {
        let ndim = axes.len();
        if !(2..=MAX_RECTILINEAR_DIMS).contains(&ndim) {
            return Err(XsecError::pack(process_name, format!(
                    "rectilinear grid dimensionality {ndim} outside supported range [2, {MAX_RECTILINEAR_DIMS}]"
                )));
        }

        if points.is_empty() {
            return Err(XsecError::pack(
                process_name,
                "rectilinear grid must contain at least one point",
            ));
        }

        let mut axis_sets: Vec<BTreeSet<AxisKey>> = vec![BTreeSet::new(); ndim];
        let mut signed = false;
        for (coords, datum) in points {
            if coords.len() != ndim {
                return Err(XsecError::pack(
                    process_name,
                    format!(
                        "point coordinate count {} != axes count {ndim}",
                        coords.len()
                    ),
                ));
            }
            signed |= datum.xsec.is_signed();
            for (keys, &c) in axis_sets.iter_mut().zip(coords) {
                keys.insert(AxisKey::try_from_f64(c)?);
            }
        }

        let mut axis_nodes = Vec::with_capacity(ndim);
        let mut axis_us = Vec::with_capacity(ndim);
        let mut total_cells = 1usize;
        for (axis, keys) in axes.iter().zip(&axis_sets) {
            let xs: Vec<f64> = keys.iter().map(|key| key.value()).collect();
            if axis.scale == AxisScale::Log && xs[0] <= 0.0 {
                return Err(XsecError::NonMonotonicAxis {
                    axis: axis.name.clone(),
                    reason: format!("log-scaled axis cannot contain coordinate {}", xs[0]),
                });
            }
            total_cells = total_cells.saturating_mul(xs.len());
            if total_cells > MAX_TENSOR_CELLS {
                return Err(XsecError::pack(
                    process_name,
                    format!(
                        "{} points span a tensor grid of more than {MAX_TENSOR_CELLS} cells; \
                         tabulate scattered points with interp = \"none\"",
                        points.len()
                    ),
                ));
            }
            axis_us.push(xs.iter().map(|&x| axis.scale.transform(x)).collect());
            axis_nodes.push(xs);
        }
        let axis_keys: Vec<Vec<AxisKey>> = axis_sets
            .into_iter()
            .map(|keys| keys.into_iter().collect())
            .collect();

        // Compute row-major strides.
        let mut strides = vec![1usize; ndim];
        for d in (0..ndim - 1).rev() {
            strides[d] = strides[d + 1] * axis_nodes[d + 1].len();
        }

        let mut cells: Vec<Option<GridDatum>> = vec![None; total_cells];
        for (coords, datum) in points {
            let mut flat = 0usize;
            for (d, &c) in coords.iter().enumerate() {
                let idx = axis_keys[d]
                    .binary_search(&AxisKey::try_from_f64(c)?)
                    .map_err(|_| XsecError::pack(process_name, "internal grid indexing failure"))?;
                flat += idx * strides[d];
            }
            if cells[flat].replace(datum.clone()).is_some() {
                return Err(XsecError::pack(
                    process_name,
                    format!("duplicate grid point at coordinates {coords:?}"),
                ));
            }
        }

        Ok(Self {
            axes,
            interp,
            axis_nodes,
            axis_keys,
            axis_us,
            strides,
            cells,
            signed,
        })
    }

    /// True if every tensor cell in the bounding box is populated (full tensor grid).
    pub fn is_complete_tensor(&self) -> bool {
        self.cells.iter().all(Option::is_some)
    }

    /// Sorted tabulated node coordinates along each grid axis.
    pub fn axis_nodes(&self) -> &[Vec<f64>] {
        &self.axis_nodes
    }

    pub fn eval(&self, process_name: &str, params: &BTreeMap<String, f64>) -> Result<EvalResult> {
        let ctx = GridEvalContext::standalone(process_name);
        self.eval_with_context(&ctx, params)
    }

    pub(crate) fn eval_with_context(
        &self,
        ctx: &GridEvalContext<'_>,
        params: &BTreeMap<String, f64>,
    ) -> Result<EvalResult> {
        let mut query = Vec::with_capacity(self.axes.len());
        for axis in &self.axes {
            let x = required_param(params, &axis.name, ctx.entry_id)?;
            if !x.is_finite() {
                return Err(XsecError::value("axis_query", x, "must be finite"));
            }
            query.push(x);
        }
        reject_extra_params(params, &self.axes, ctx.entry_id)?;

        // The query's cell is spanned by `corner` and, along each axis in `steps`, the next node.
        let mut corner = Vec::with_capacity(query.len());
        let mut steps = Vec::new();
        for (d, &x) in query.iter().enumerate() {
            let nodes = &self.axis_nodes[d];
            check_query(&self.axes[d], nodes, x)?;
            if let Some(idx) = find_exact_axis_node(nodes, &self.axis_keys[d], x) {
                corner.push(idx);
                continue;
            }
            let lo = nodes.partition_point(|&node| node < x) - 1;
            let us = &self.axis_us[d];
            let t = (self.axes[d].scale.transform(x) - us[lo]) / (us[lo + 1] - us[lo]);
            corner.push(lo);
            steps.push((d, t));
        }

        if steps.is_empty() {
            let datum = self.datum(&corner).ok_or_else(|| XsecError::OutOfSupport {
                process: ctx.entry_id.to_string(),
                reason: format!("node {query:?} is not populated in grid"),
            })?;
            return Ok(ctx.tabulated(self.coords(&corner), datum, Some(0.0)));
        }
        if self.interp == InterpMethod::None {
            return Err(XsecError::OutOfSupport {
                process: ctx.entry_id.to_string(),
                reason: format!("interp='none' forbids off-node query {query:?}"),
            });
        }

        // Gather every corner of the cell, failing with OutOfSupport if ANY of them is missing.
        let mut corners = Vec::with_capacity(1 << steps.len());
        for mask in 0..1usize << steps.len() {
            let mut idx = corner.clone();
            for (bit, &(d, _)) in steps.iter().enumerate() {
                idx[d] += (mask >> bit) & 1;
            }
            let datum = self.datum(&idx).ok_or_else(|| XsecError::OutOfSupport {
                process: ctx.entry_id.to_string(),
                reason: format!("missing corner in enclosing cell for query {query:?}"),
            })?;
            let pb = datum.xsec.pb();
            corners.push(Corner {
                y: if self.signed { pb } else { libm::log(pb) },
                unc: datum.unc.clone(),
                derivation: ctx.knot(self.coords(&idx), pb),
            });
        }

        // Collapse the cell axis by axis (multilinear interpolation).
        let to_pb = |y: f64| if self.signed { y } else { libm::exp(y) };
        for (d, t) in steps {
            let mut collapsed = Vec::with_capacity(corners.len() / 2);
            let mut remaining = corners.into_iter();
            while let (Some(lower), Some(upper)) = (remaining.next(), remaining.next()) {
                let y = lower.y + t * (upper.y - lower.y);
                let step = Interpolation {
                    method: InterpMethod::Linear,
                    query: query[d],
                    t,
                    pchip_slopes: None,
                    value_space: if self.signed {
                        ValueSpace::Linear
                    } else {
                        ValueSpace::Log
                    },
                };
                collapsed.push(Corner {
                    y,
                    unc: lerp_unc(&lower.unc, &upper.unc, t)?,
                    derivation: ctx.interpolated(
                        &self.axes[d],
                        step,
                        lower.derivation,
                        upper.derivation,
                        to_pb(y),
                    ),
                });
            }
            corners = collapsed;
        }

        let result = corners.swap_remove(0);
        let xsec = if self.signed {
            CrossSection::from_unit_signed(result.y, XsecUnit::Pb)?
        } else {
            CrossSection::from_pb(to_pb(result.y))?
        };
        Ok(EvalResult {
            xsec,
            unc: result.unc,
            interp_err_pb: None,
            exact_node: false,
            provenance: ctx.in_pb(result.derivation, xsec.pb()),
        })
    }

    fn datum(&self, idx: &[usize]) -> Option<&GridDatum> {
        let flat: usize = idx.iter().zip(&self.strides).map(|(i, s)| i * s).sum();
        self.cells[flat].as_ref()
    }

    fn coords(&self, idx: &[usize]) -> BTreeMap<String, f64> {
        self.axes
            .iter()
            .zip(&self.axis_nodes)
            .zip(idx)
            .map(|((axis, nodes), &i)| (axis.name.clone(), nodes[i]))
            .collect()
    }
}

/// A cell corner or intermediate partially collapsed point in interpolation space.
struct Corner {
    y: f64,
    unc: TheoryUnc,
    derivation: Derivation,
}

/// Exact-lookup discrete N-D table (used for sparse/triangular grids with `interp = "none"` in v0.1).
#[derive(Debug, Clone, PartialEq)]
pub struct DiscreteGrid {
    pub axes: Vec<AxisSpec>,
    entries: BTreeMap<Vec<AxisKey>, GridDatum>,
}

impl DiscreteGrid {
    pub fn from_points(
        process_name: &str,
        axes: Vec<AxisSpec>,
        points: &[(Vec<f64>, GridDatum)],
    ) -> Result<Self> {
        let ndim = axes.len();
        let mut entries = BTreeMap::new();
        for (coords, datum) in points {
            if coords.len() != ndim {
                return Err(XsecError::pack(
                    process_name,
                    format!("coordinate length {} != axes {}", coords.len(), ndim),
                ));
            }
            let key: Vec<AxisKey> = coords
                .iter()
                .map(|&c| AxisKey::try_from_f64(c))
                .collect::<Result<_>>()?;
            if entries.insert(key, datum.clone()).is_some() {
                return Err(XsecError::pack(
                    process_name,
                    format!("duplicate discrete grid point {coords:?}"),
                ));
            }
        }
        Ok(Self { axes, entries })
    }

    pub fn eval(&self, process_name: &str, params: &BTreeMap<String, f64>) -> Result<EvalResult> {
        let ctx = GridEvalContext::standalone(process_name);
        self.eval_with_context(&ctx, params)
    }

    /// Return the sorted tabulated node coordinates along `axis_idx` for all discrete entries
    /// matching `fixed_params` on every other axis.
    pub fn slice_nodes_for_axis(
        &self,
        process_name: &str,
        axis_idx: usize,
        fixed_params: &BTreeMap<String, f64>,
    ) -> Result<Vec<f64>> {
        if axis_idx >= self.axes.len() {
            return Err(XsecError::ExportError(format!(
                "axis index {axis_idx} out of range for discrete grid '{process_name}'"
            )));
        }
        let mut expected_fixed: Vec<(usize, AxisKey)> = Vec::with_capacity(self.axes.len() - 1);
        for (d, ax) in self.axes.iter().enumerate() {
            if d == axis_idx {
                continue;
            }
            let v = required_param(fixed_params, &ax.name, process_name)?;
            expected_fixed.push((d, AxisKey::try_from_f64(v)?));
        }
        let nodes: BTreeSet<AxisKey> = self
            .entries
            .keys()
            .filter(|key| expected_fixed.iter().all(|&(d, ak)| key[d] == ak))
            .map(|key| key[axis_idx])
            .collect();
        Ok(nodes.into_iter().map(AxisKey::value).collect())
    }

    pub(crate) fn eval_with_context(
        &self,
        ctx: &GridEvalContext<'_>,
        params: &BTreeMap<String, f64>,
    ) -> Result<EvalResult> {
        let mut key = Vec::with_capacity(self.axes.len());
        let mut coords = BTreeMap::new();
        for axis in &self.axes {
            let x = required_param(params, &axis.name, ctx.entry_id)?;
            let node = AxisKey::try_from_f64(x)?;
            coords.insert(axis.name.clone(), node.value());
            key.push(node);
        }
        reject_extra_params(params, &self.axes, ctx.entry_id)?;
        let datum = self
            .entries
            .get(&key)
            .ok_or_else(|| XsecError::OutOfSupport {
                process: ctx.entry_id.to_string(),
                reason: format!("exact discrete grid point not found for params {params:?}"),
            })?;
        Ok(ctx.tabulated(coords, datum, Some(0.0)))
    }
}
