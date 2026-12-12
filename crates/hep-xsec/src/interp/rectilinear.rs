use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::interp::{
    build_grid_knot_derivation_native, build_leaf_derivation_native, find_exact_axis_node,
    lerp_unc, wrap_native_to_pb, AxisKey, GridEvalContext,
};
use crate::process::{AxisScale, AxisSpec, EvalResult, GridDatum, InterpMethod};
use crate::provenance::{Derivation, ValueSpace};
use crate::units::{CrossSection, XsecUnit};

/// Maximum dimensionality for N-D rectilinear multilinear interpolation (RFC Decision 4.8).
pub const MAX_RECTILINEAR_DIMS: usize = 6;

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
            return Err(XsecError::InvalidPack {
                pack: process_name.to_string(),
                reason: format!(
                    "rectilinear grid dimensionality {ndim} outside supported range [2, {MAX_RECTILINEAR_DIMS}]"
                ),
            });
        }

        let mut axis_maps: Vec<BTreeMap<AxisKey, f64>> = vec![BTreeMap::new(); ndim];
        let mut signed = false;
        for (coords, datum) in points {
            if coords.len() != ndim {
                return Err(XsecError::InvalidPack {
                    pack: process_name.to_string(),
                    reason: format!(
                        "point coordinate count {} != axes count {}",
                        coords.len(),
                        ndim
                    ),
                });
            }
            if datum.xsec.is_signed() {
                signed = true;
            }
            for (d, &c) in coords.iter().enumerate() {
                let key = AxisKey::try_from_f64(c)?;
                axis_maps[d].entry(key).or_insert(key.value());
            }
        }

        let mut axis_nodes = Vec::with_capacity(ndim);
        let mut axis_keys = Vec::with_capacity(ndim);
        let mut axis_us = Vec::with_capacity(ndim);
        let mut total_cells = 1usize;

        for (d, map) in axis_maps.into_iter().enumerate() {
            let mut xs = Vec::with_capacity(map.len());
            let mut keys = Vec::with_capacity(map.len());
            let mut us = Vec::with_capacity(map.len());
            for (key, x) in map {
                let u = match axes[d].scale {
                    AxisScale::Log => {
                        if x <= 0.0 {
                            return Err(XsecError::NonMonotonicAxis {
                                axis: axes[d].name.clone(),
                                reason: format!("log-scaled axis cannot contain coordinate {x}"),
                            });
                        }
                        libm::log(x)
                    }
                    AxisScale::Linear => x,
                };
                keys.push(key);
                xs.push(x);
                us.push(u);
            }
            total_cells =
                total_cells
                    .checked_mul(xs.len())
                    .ok_or_else(|| XsecError::InvalidPack {
                        pack: process_name.to_string(),
                        reason: "tensor grid size overflow".to_string(),
                    })?;
            axis_nodes.push(xs);
            axis_keys.push(keys);
            axis_us.push(us);
        }

        // Compute row-major strides.
        let mut strides = vec![1usize; ndim];
        for d in (0..ndim - 1).rev() {
            strides[d] = strides[d + 1] * axis_nodes[d + 1].len();
        }

        let mut cells: Vec<Option<GridDatum>> = vec![None; total_cells];
        for (coords, datum) in points {
            let mut flat = 0usize;
            for (d, &c) in coords.iter().enumerate() {
                let key = AxisKey::try_from_f64(c)?;
                let idx = axis_keys[d]
                    .binary_search(&key)
                    .map_err(|_| XsecError::InvalidPack {
                        pack: process_name.to_string(),
                        reason: "internal grid indexing failure".to_string(),
                    })?;
                flat += idx * strides[d];
            }
            if cells[flat].is_some() {
                return Err(XsecError::InvalidPack {
                    pack: process_name.to_string(),
                    reason: format!("duplicate grid point at coordinates {coords:?}"),
                });
            }
            cells[flat] = Some(datum.clone());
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
        let ndim = self.axes.len();
        let mut q = Vec::with_capacity(ndim);
        for axis in &self.axes {
            let Some(&val) = params.get(&axis.name) else {
                return Err(XsecError::MissingParameter {
                    process: ctx.entry_id.to_string(),
                    param: axis.name.clone(),
                });
            };
            if !val.is_finite() {
                return Err(XsecError::InvalidValue {
                    field: "axis_query",
                    value: val,
                    reason: "must be finite",
                });
            }
            q.push(val);
        }
        for k in params.keys() {
            if !self.axes.iter().any(|a| &a.name == k) {
                return Err(XsecError::UnexpectedParameter {
                    process: ctx.entry_id.to_string(),
                    param: k.clone(),
                });
            }
        }

        // Check bounds and exact node hit simultaneously.
        let mut exact_indices: Vec<Option<usize>> = Vec::with_capacity(ndim);
        let mut all_exact = true;
        for (d, &x) in q.iter().enumerate() {
            let nodes = &self.axis_nodes[d];
            let min = nodes[0];
            let max = *nodes.last().unwrap();
            if x < min || x > max {
                return Err(XsecError::OutOfBounds {
                    axis: self.axes[d].name.clone(),
                    query: x,
                    min,
                    max,
                });
            }
            if let Some(idx) = find_exact_axis_node(nodes, &self.axis_keys[d], x) {
                exact_indices.push(Some(idx));
            } else {
                exact_indices.push(None);
                all_exact = false;
            }
        }

        if all_exact {
            let flat: usize = exact_indices
                .iter()
                .zip(self.strides.iter())
                .map(|(i, &s)| i.unwrap() * s)
                .sum();
            let datum = self.cells[flat]
                .as_ref()
                .ok_or_else(|| XsecError::OutOfSupport {
                    process: ctx.entry_id.to_string(),
                    reason: format!("node {q:?} is not populated in grid"),
                })?;
            let mut coords = BTreeMap::new();
            for (d, opt_i) in exact_indices.iter().enumerate() {
                coords.insert(
                    self.axes[d].name.clone(),
                    self.axis_nodes[d][opt_i.unwrap()],
                );
            }
            let leaf = build_leaf_derivation_native(ctx, coords, datum.xsec.pb());
            let provenance = wrap_native_to_pb(leaf, ctx.native_unit, datum.xsec.pb());
            return Ok(EvalResult {
                xsec: datum.xsec,
                unc: datum.unc.clone(),
                interp_err_pb: Some(0.0),
                exact_node: true,
                provenance,
            });
        }

        if self.interp == InterpMethod::None {
            return Err(XsecError::OutOfSupport {
                process: ctx.entry_id.to_string(),
                reason: format!("interp='none' forbids off-node query {q:?}"),
            });
        }

        // Locate bracketing intervals `(lo_d, hi_d)` and normalized positions `t_d in [0, 1]`.
        let mut lo_idx = Vec::with_capacity(ndim);
        let mut hi_idx = Vec::with_capacity(ndim);
        let mut ts = Vec::with_capacity(ndim);

        for (d, &x) in q.iter().enumerate() {
            if let Some(idx) = exact_indices[d] {
                lo_idx.push(idx);
                hi_idx.push(idx);
                ts.push(0.0);
            } else {
                let nodes = &self.axis_nodes[d];
                let hi = nodes.partition_point(|&v| v < x);
                let lo = hi - 1;
                let u = match self.axes[d].scale {
                    AxisScale::Log => libm::log(x),
                    AxisScale::Linear => x,
                };
                let t = (u - self.axis_us[d][lo]) / (self.axis_us[d][hi] - self.axis_us[d][lo]);
                lo_idx.push(lo);
                hi_idx.push(hi);
                ts.push(t);
            }
        }

        // Gather all 2^ndim corners, failing with OutOfSupport if ANY corner is missing.
        let n_corners = 1usize << ndim;
        let mut corner_ys = Vec::with_capacity(n_corners);
        let mut corner_uncs = Vec::with_capacity(n_corners);
        let mut corner_derivs = Vec::with_capacity(n_corners);

        for mask in 0..n_corners {
            let mut flat = 0usize;
            let mut coords = BTreeMap::new();
            for d in 0..ndim {
                let idx = if (mask & (1 << d)) != 0 {
                    hi_idx[d]
                } else {
                    lo_idx[d]
                };
                coords.insert(self.axes[d].name.clone(), self.axis_nodes[d][idx]);
                flat += idx * self.strides[d];
            }
            let datum = self.cells[flat]
                .as_ref()
                .ok_or_else(|| XsecError::OutOfSupport {
                    process: ctx.entry_id.to_string(),
                    reason: format!("missing corner in enclosing cell for query {q:?}"),
                })?;
            let y = if self.signed {
                datum.xsec.pb()
            } else {
                libm::log(datum.xsec.pb())
            };
            corner_ys.push(y);
            corner_uncs.push(datum.unc.clone());
            corner_derivs.push(build_grid_knot_derivation_native(
                ctx,
                coords,
                datum.xsec.pb(),
            ));
        }

        let to_native = |pb: f64| match ctx.native_unit {
            Some(u) if u != XsecUnit::Pb => pb / u.to_pb_factor(),
            _ => pb,
        };

        // Collapse dimension by dimension (multilinear interpolation).
        let mut ys = corner_ys;
        let mut uncs = corner_uncs;
        let mut derivs = corner_derivs;
        for (d, &t) in ts.iter().enumerate() {
            let half = 1usize << (ndim - 1 - d);
            let mut next_ys = Vec::with_capacity(half);
            let mut next_uncs = Vec::with_capacity(half);
            let mut next_derivs = Vec::with_capacity(half);
            let mut deriv_iter = derivs.into_iter();
            for i in 0..half {
                let a_idx = i * 2;
                let b_idx = a_idx + 1;
                let lower_d = deriv_iter.next().unwrap();
                let upper_d = deriv_iter.next().unwrap();
                let y_mid = ys[a_idx] + t * (ys[b_idx] - ys[a_idx]);
                next_ys.push(y_mid);
                next_uncs.push(lerp_unc(&uncs[a_idx], &uncs[b_idx], t)?);
                if lo_idx[d] == hi_idx[d] {
                    next_derivs.push(lower_d);
                } else {
                    let mid_pb = if self.signed { y_mid } else { libm::exp(y_mid) };
                    next_derivs.push(Derivation::Interpolated {
                        pack_id: ctx.pack_id.to_string(),
                        edition: ctx.edition.to_string(),
                        entry_id: ctx.entry_id.to_string(),
                        method: InterpMethod::Linear,
                        axis: self.axes[d].name.clone(),
                        query: q[d],
                        scale: self.axes[d].scale,
                        t,
                        lower: Box::new(lower_d),
                        upper: Box::new(upper_d),
                        pchip_slopes: None,
                        value_space: Some(if self.signed {
                            ValueSpace::Linear
                        } else {
                            ValueSpace::Log
                        }),
                        unit: ctx.native_unit,
                        value: to_native(mid_pb),
                        symbol: ctx.symbol.map(str::to_string),
                    });
                }
            }
            ys = next_ys;
            uncs = next_uncs;
            derivs = next_derivs;
        }

        let xsec = if self.signed {
            CrossSection::from_unit_signed(ys[0], XsecUnit::Pb)?
        } else {
            CrossSection::from_pb(libm::exp(ys[0]))?
        };
        let final_deriv = derivs.into_iter().next().unwrap();
        let provenance = wrap_native_to_pb(final_deriv, ctx.native_unit, xsec.pb());

        Ok(EvalResult {
            xsec,
            unc: uncs.into_iter().next().unwrap(),
            interp_err_pb: None,
            exact_node: false,
            provenance,
        })
    }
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
                return Err(XsecError::InvalidPack {
                    pack: process_name.to_string(),
                    reason: format!("coordinate length {} != axes {}", coords.len(), ndim),
                });
            }
            let key: Vec<AxisKey> = coords
                .iter()
                .map(|&c| AxisKey::try_from_f64(c))
                .collect::<Result<_>>()?;
            if entries.insert(key, datum.clone()).is_some() {
                return Err(XsecError::InvalidPack {
                    pack: process_name.to_string(),
                    reason: format!("duplicate discrete grid point {coords:?}"),
                });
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
            let Some(&v) = fixed_params.get(&ax.name) else {
                return Err(XsecError::MissingParameter {
                    process: process_name.to_string(),
                    param: ax.name.clone(),
                });
            };
            expected_fixed.push((d, AxisKey::try_from_f64(v)?));
        }
        let mut xs = Vec::new();
        for key in self.entries.keys() {
            if expected_fixed.iter().all(|&(d, ak)| key[d] == ak) {
                let x = key[axis_idx].value();
                if xs.last().is_none_or(|&prev| prev != x) {
                    xs.push(x);
                }
            }
        }
        xs.sort_by(f64::total_cmp);
        xs.dedup();
        Ok(xs)
    }

    pub(crate) fn eval_with_context(
        &self,
        ctx: &GridEvalContext<'_>,
        params: &BTreeMap<String, f64>,
    ) -> Result<EvalResult> {
        let mut key = Vec::with_capacity(self.axes.len());
        let mut coords = BTreeMap::new();
        for axis in &self.axes {
            let Some(&v) = params.get(&axis.name) else {
                return Err(XsecError::MissingParameter {
                    process: ctx.entry_id.to_string(),
                    param: axis.name.clone(),
                });
            };
            let ak = AxisKey::try_from_f64(v)?;
            coords.insert(axis.name.clone(), ak.value());
            key.push(ak);
        }
        for k in params.keys() {
            if !self.axes.iter().any(|a| &a.name == k) {
                return Err(XsecError::UnexpectedParameter {
                    process: ctx.entry_id.to_string(),
                    param: k.clone(),
                });
            }
        }
        let datum = self
            .entries
            .get(&key)
            .ok_or_else(|| XsecError::OutOfSupport {
                process: ctx.entry_id.to_string(),
                reason: format!("exact discrete grid point not found for params {params:?}"),
            })?;
        let leaf = build_leaf_derivation_native(ctx, coords, datum.xsec.pb());
        let provenance = wrap_native_to_pb(leaf, ctx.native_unit, datum.xsec.pb());
        Ok(EvalResult {
            xsec: datum.xsec,
            unc: datum.unc.clone(),
            interp_err_pb: Some(0.0),
            exact_node: true,
            provenance,
        })
    }
}
