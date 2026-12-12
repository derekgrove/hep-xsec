use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::interp::lerp_unc;
use crate::process::{AxisScale, AxisSpec, EvalResult, GridDatum, InterpMethod, MassMeV};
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
    axis_nodes_mev: Vec<Vec<MassMeV>>,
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

        let mut axis_maps: Vec<BTreeMap<MassMeV, f64>> = vec![BTreeMap::new(); ndim];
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
                let mev = MassMeV::from_gev(c)?;
                axis_maps[d].entry(mev).or_insert(c);
            }
        }

        let mut axis_nodes = Vec::with_capacity(ndim);
        let mut axis_nodes_mev = Vec::with_capacity(ndim);
        let mut axis_us = Vec::with_capacity(ndim);
        let mut total_cells = 1usize;

        for (d, map) in axis_maps.into_iter().enumerate() {
            let mut xs = Vec::with_capacity(map.len());
            let mut mevs = Vec::with_capacity(map.len());
            let mut us = Vec::with_capacity(map.len());
            for (mev, x) in map {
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
                mevs.push(mev);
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
            axis_nodes_mev.push(mevs);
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
                let mev = MassMeV::from_gev(c)?;
                let idx =
                    axis_nodes_mev[d]
                        .binary_search(&mev)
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
            axis_nodes_mev,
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

    pub fn eval(&self, process_name: &str, params: &BTreeMap<String, f64>) -> Result<EvalResult> {
        let ndim = self.axes.len();
        let mut q = Vec::with_capacity(ndim);
        for axis in &self.axes {
            let Some(&val) = params.get(&axis.name) else {
                return Err(XsecError::MissingParameter {
                    process: process_name.to_string(),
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
                    process: process_name.to_string(),
                    param: k.clone(),
                });
            }
        }

        // Check bounds and exact node hit simultaneously.
        let mut exact_indices = Vec::with_capacity(ndim);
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
            let mev = MassMeV::from_gev(x)?;
            if let Ok(idx) = self.axis_nodes_mev[d].binary_search(&mev) {
                if (nodes[idx] - x).abs() <= 1e-12 * nodes[idx].abs().max(1.0) {
                    exact_indices.push(idx);
                    continue;
                }
            }
            all_exact = false;
        }

        if all_exact {
            let flat: usize = exact_indices
                .iter()
                .zip(self.strides.iter())
                .map(|(&i, &s)| i * s)
                .sum();
            let datum = self.cells[flat]
                .as_ref()
                .ok_or_else(|| XsecError::OutOfSupport {
                    process: process_name.to_string(),
                    reason: format!("node {q:?} is not populated in grid"),
                })?;
            return Ok(EvalResult {
                xsec: datum.xsec,
                unc: datum.unc.clone(),
                interp_err_pb: Some(0.0),
                exact_node: true,
            });
        }

        if self.interp == InterpMethod::None {
            return Err(XsecError::OutOfSupport {
                process: process_name.to_string(),
                reason: format!("interp='none' forbids off-node query {q:?}"),
            });
        }

        // Locate bracketing intervals `(lo_d, hi_d)` and normalized positions `t_d in [0, 1]`.
        let mut lo_idx = Vec::with_capacity(ndim);
        let mut hi_idx = Vec::with_capacity(ndim);
        let mut ts = Vec::with_capacity(ndim);

        for (d, &x) in q.iter().enumerate() {
            let nodes = &self.axis_nodes[d];
            let hi = nodes.partition_point(|&v| v < x);
            if hi == 0 {
                lo_idx.push(0);
                hi_idx.push(0);
                ts.push(0.0);
            } else if hi >= nodes.len() {
                let last = nodes.len() - 1;
                lo_idx.push(last);
                hi_idx.push(last);
                ts.push(0.0);
            } else if (nodes[hi] - x).abs() <= 1e-12 * nodes[hi].abs().max(1.0) {
                lo_idx.push(hi);
                hi_idx.push(hi);
                ts.push(0.0);
            } else {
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

        for mask in 0..n_corners {
            let mut flat = 0usize;
            for d in 0..ndim {
                let idx = if (mask & (1 << d)) != 0 {
                    hi_idx[d]
                } else {
                    lo_idx[d]
                };
                flat += idx * self.strides[d];
            }
            let datum = self.cells[flat]
                .as_ref()
                .ok_or_else(|| XsecError::OutOfSupport {
                    process: process_name.to_string(),
                    reason: format!("missing corner in enclosing cell for query {q:?}"),
                })?;
            let y = if self.signed {
                datum.xsec.pb()
            } else {
                libm::log(datum.xsec.pb())
            };
            corner_ys.push(y);
            corner_uncs.push(datum.unc.clone());
        }

        // Collapse dimension by dimension (multilinear interpolation).
        let mut ys = corner_ys;
        let mut uncs = corner_uncs;
        for (d, &t) in ts.iter().enumerate() {
            let half = 1usize << (ndim - 1 - d);
            let mut next_ys = Vec::with_capacity(half);
            let mut next_uncs = Vec::with_capacity(half);
            for i in 0..half {
                let a_idx = i * 2;
                let b_idx = a_idx + 1;
                next_ys.push(ys[a_idx] + t * (ys[b_idx] - ys[a_idx]));
                next_uncs.push(lerp_unc(&uncs[a_idx], &uncs[b_idx], t)?);
            }
            ys = next_ys;
            uncs = next_uncs;
        }

        let xsec = if self.signed {
            CrossSection::from_unit_signed(ys[0], XsecUnit::Pb)?
        } else {
            CrossSection::from_pb(libm::exp(ys[0]))?
        };

        Ok(EvalResult {
            xsec,
            unc: uncs.into_iter().next().unwrap(),
            interp_err_pb: None,
            exact_node: false,
        })
    }
}

/// Exact-lookup discrete N-D table (used for sparse/triangular grids with `interp = "none"` in v0.1).
#[derive(Debug, Clone, PartialEq)]
pub struct DiscreteGrid {
    pub axes: Vec<AxisSpec>,
    entries: BTreeMap<Vec<MassMeV>, GridDatum>,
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
            let key: Vec<MassMeV> = coords
                .iter()
                .map(|&c| MassMeV::from_gev(c))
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
        let mut key = Vec::with_capacity(self.axes.len());
        for axis in &self.axes {
            let Some(&v) = params.get(&axis.name) else {
                return Err(XsecError::MissingParameter {
                    process: process_name.to_string(),
                    param: axis.name.clone(),
                });
            };
            key.push(MassMeV::from_gev(v)?);
        }
        for k in params.keys() {
            if !self.axes.iter().any(|a| &a.name == k) {
                return Err(XsecError::UnexpectedParameter {
                    process: process_name.to_string(),
                    param: k.clone(),
                });
            }
        }
        let datum = self
            .entries
            .get(&key)
            .ok_or_else(|| XsecError::OutOfSupport {
                process: process_name.to_string(),
                reason: format!("exact discrete grid point not found for params {params:?}"),
            })?;
        Ok(EvalResult {
            xsec: datum.xsec,
            unc: datum.unc.clone(),
            interp_err_pb: Some(0.0),
            exact_node: true,
        })
    }
}
