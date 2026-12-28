use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::interp::{
    check_query, find_exact_axis_node, hermite, lerp_unc, AxisKey, GridEvalContext, Interpolation,
};
use crate::process::{AxisScale, AxisSpec, EvalResult, GridDatum, InterpMethod};
use crate::provenance::ValueSpace;
use crate::units::{CrossSection, XsecUnit};

/// 1D cross-section grid supporting Fritsch–Carlson monotone PCHIP and linear interpolation in `ln(sigma)`.
///
/// Guarantees:
/// - Exact node hit returns the tabulated cross section and uncertainty **bit-for-bit**.
/// - Strict `OutOfBounds` refusal (no silent extrapolation).
/// - Free `|pchip - linear|` error estimate on off-node PCHIP queries (`>= 3` nodes).
#[derive(Debug, Clone, PartialEq)]
pub struct Grid1D {
    pub axis: AxisSpec,
    pub interp: InterpMethod,
    xs: Vec<f64>,
    xs_keys: Vec<AxisKey>,
    us: Vec<f64>,
    ys: Vec<f64>,
    pchip_slopes: Option<Vec<f64>>,
    data: Vec<GridDatum>,
    signed: bool,
}

impl Grid1D {
    pub fn new(
        axis: AxisSpec,
        interp: InterpMethod,
        xs: Vec<f64>,
        data: Vec<GridDatum>,
    ) -> Result<Self> {
        if xs.is_empty() || xs.len() != data.len() {
            return Err(XsecError::NonMonotonicAxis {
                axis: axis.name.clone(),
                reason: "grid must be non-empty with equal x and datum lengths".to_string(),
            });
        }

        let signed = data.iter().any(|d| d.xsec.is_signed());
        if signed && interp == InterpMethod::Pchip {
            // Signed records only allow linear-in-sigma or exact-node lookup.
            return Err(XsecError::pack(
                &axis.name,
                "signed cross-section tables only support interp = 'linear' or 'none'",
            ));
        }

        let mut xs_keys = Vec::with_capacity(xs.len());
        let mut us = Vec::with_capacity(xs.len());
        let mut ys = Vec::with_capacity(xs.len());

        for (idx, (&x, d)) in xs.iter().zip(data.iter()).enumerate() {
            if !x.is_finite() {
                return Err(XsecError::NonMonotonicAxis {
                    axis: axis.name.clone(),
                    reason: format!("non-finite coordinate at index {idx}"),
                });
            }
            if idx > 0 && x <= xs[idx - 1] {
                return Err(XsecError::NonMonotonicAxis {
                    axis: axis.name.clone(),
                    reason: format!(
                        "coordinates must be strictly increasing ({} <= {})",
                        x,
                        xs[idx - 1]
                    ),
                });
            }
            if axis.scale == AxisScale::Log && x <= 0.0 {
                return Err(XsecError::NonMonotonicAxis {
                    axis: axis.name.clone(),
                    reason: format!("log-scaled axis cannot contain non-positive coordinate {x}"),
                });
            }
            let y = if signed {
                d.xsec.pb()
            } else {
                libm::log(d.xsec.pb())
            };
            xs_keys.push(AxisKey::try_from_f64(x)?);
            us.push(axis.scale.transform(x));
            ys.push(y);
        }

        let pchip_slopes = (interp == InterpMethod::Pchip && xs.len() >= 3)
            .then(|| compute_pchip_slopes(&us, &ys));

        Ok(Self {
            axis,
            interp,
            xs,
            xs_keys,
            us,
            ys,
            pchip_slopes,
            data,
            signed,
        })
    }

    pub fn nodes_x(&self) -> &[f64] {
        &self.xs
    }

    pub fn data(&self) -> &[GridDatum] {
        &self.data
    }

    /// Computed Fritsch–Carlson monotone cubic Hermite slopes in `d(ln sigma)/du` when
    /// `interp == InterpMethod::Pchip` on `>= 3` positive nodes.
    pub fn pchip_slopes(&self) -> Option<&[f64]> {
        self.pchip_slopes.as_deref()
    }

    pub fn eval(&self, process_name: &str, x: f64) -> Result<EvalResult> {
        let ctx = GridEvalContext::standalone(process_name);
        self.eval_with_context(&ctx, x)
    }

    pub(crate) fn eval_with_context(
        &self,
        ctx: &GridEvalContext<'_>,
        x: f64,
    ) -> Result<EvalResult> {
        check_query(&self.axis, &self.xs, x)?;

        // Exact node hit returns tabulated bits identically under EVERY interpolation mode.
        if let Some(idx) = find_exact_axis_node(&self.xs, &self.xs_keys, x) {
            return Ok(ctx.tabulated(self.coords(idx), &self.data[idx], Some(0.0)));
        }
        if self.interp == InterpMethod::None {
            return Err(XsecError::OutOfSupport {
                process: ctx.entry_id.to_string(),
                reason: format!(
                    "interp='none' forbids off-node query {}={x} (not on tabulated grid)",
                    self.axis.name
                ),
            });
        }

        let hi = self.xs.partition_point(|&node| node < x);
        let lo = hi - 1;
        let h = self.us[hi] - self.us[lo];
        let t = (self.axis.scale.transform(x) - self.us[lo]) / h;
        let y_linear = self.ys[lo] + t * (self.ys[hi] - self.ys[lo]);
        let unc = lerp_unc(&self.data[lo].unc, &self.data[hi].unc, t)?;

        let pchip_slopes = self.pchip_slopes.as_ref().map(|d| (d[lo], d[hi]));
        let mut interp_err_pb = None;
        let xsec = if self.signed {
            CrossSection::from_unit_signed(y_linear, XsecUnit::Pb)?
        } else if let Some(slopes) = pchip_slopes {
            let sigma = libm::exp(hermite(t, h, (self.ys[lo], self.ys[hi]), slopes));
            interp_err_pb = Some((sigma - libm::exp(y_linear)).abs());
            CrossSection::from_pb(sigma)?
        } else {
            CrossSection::from_pb(libm::exp(y_linear))?
        };

        let step = Interpolation {
            method: self.interp,
            query: x,
            t,
            pchip_slopes,
            value_space: if self.signed {
                ValueSpace::Linear
            } else {
                ValueSpace::Log
            },
        };
        let knot = |idx: usize| ctx.knot(self.coords(idx), self.data[idx].xsec.pb());
        let interpolated = ctx.interpolated(&self.axis, step, knot(lo), knot(hi), xsec.pb());
        Ok(EvalResult {
            xsec,
            unc,
            interp_err_pb,
            exact_node: false,
            provenance: ctx.in_pb(interpolated, xsec.pb()),
        })
    }

    fn coords(&self, idx: usize) -> BTreeMap<String, f64> {
        BTreeMap::from([(self.axis.name.clone(), self.xs[idx])])
    }
}

/// Fritsch–Carlson shape-preserving monotone cubic Hermite slopes (SciPy/MATLAB convention).
fn compute_pchip_slopes(u: &[f64], y: &[f64]) -> Vec<f64> {
    let n = u.len();
    debug_assert!(n >= 3);
    let h: Vec<f64> = u.windows(2).map(|w| w[1] - w[0]).collect();
    let delta: Vec<f64> = y
        .windows(2)
        .zip(&h)
        .map(|(w, hk)| (w[1] - w[0]) / hk)
        .collect();

    // Interior knots: weighted harmonic mean when adjacent secants share sign; 0 at extrema.
    let mut d = vec![0.0; n];
    for k in 1..(n - 1) {
        let (d_prev, d_next) = (delta[k - 1], delta[k]);
        let flat = d_prev == 0.0 || d_next == 0.0;
        if !flat && (d_prev > 0.0) == (d_next > 0.0) {
            let w1 = 2.0 * h[k] + h[k - 1];
            let w2 = h[k] + 2.0 * h[k - 1];
            d[k] = (w1 + w2) / (w1 / d_prev + w2 / d_next);
        }
    }

    // Non-centered shape-preserving three-point endpoint formulas.
    d[0] = endpoint_slope(h[0], h[1], delta[0], delta[1]);
    d[n - 1] = endpoint_slope(h[n - 2], h[n - 3], delta[n - 2], delta[n - 3]);
    d
}

fn endpoint_slope(h0: f64, h1: f64, del0: f64, del1: f64) -> f64 {
    let d = ((2.0 * h0 + h1) * del0 - h0 * del1) / (h0 + h1);
    if !same_sign(d, del0) {
        0.0
    } else if !same_sign(del0, del1) && d.abs() > 3.0 * del0.abs() {
        3.0 * del0
    } else {
        d
    }
}

/// True if `a` and `b` are both strictly positive or both strictly negative.
fn same_sign(a: f64, b: f64) -> bool {
    (a > 0.0 && b > 0.0) || (a < 0.0 && b < 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::ExplainReport;
    use crate::unc::TheoryUnc;

    #[test]
    fn pchip_log_axis_and_fb_native_unit_recompute_and_format_hermite() {
        let grid = Grid1D::new(
            AxisSpec {
                name: "m_gluino".to_string(),
                unit: Some("GeV".to_string()),
                scale: AxisScale::Log,
            },
            InterpMethod::Pchip,
            vec![1000.0, 1500.0, 2000.0, 2500.0],
            vec![300.0, 20.0, 2.0, 0.3]
                .into_iter()
                .map(|fb| GridDatum {
                    xsec: CrossSection::from_fb(fb).unwrap(),
                    unc: TheoryUnc::zero(),
                })
                .collect(),
        )
        .unwrap();

        let slopes = grid
            .pchip_slopes()
            .expect("4-node PCHIP must compute slopes");
        assert_eq!(slopes.len(), 4);

        let ctx = GridEvalContext {
            pack_id: "test-susy",
            edition: "2026",
            entry_id: "test-susy:gluino_pair",
            source_key: "SusyWG:2026",
            origin: None,
            native_unit: Some(XsecUnit::Fb),
            symbol: Some(r"\sigma(pp \to \tilde{g}\tilde{g})"),
        };

        let eval = grid.eval_with_context(&ctx, 1750.0).unwrap();
        assert!(!eval.exact_node);
        assert!(eval.interp_err_pb.is_some());
        let recomputed = eval.provenance.recompute_value().unwrap();
        let rel = (recomputed - eval.xsec.pb()).abs() / eval.xsec.pb();
        assert!(
            rel < 1e-12,
            "recompute mismatch on fb PCHIP grid: {rel:.3e}"
        );

        let rep = ExplainReport::from_derivation(
            "test-susy@2026:gluino_pair",
            Some(13.6),
            eval.provenance,
            None,
            BTreeMap::new(),
            None,
            BTreeMap::new(),
        )
        .unwrap();
        assert!(rep.check_exact);
        let txt = rep.render_text();
        assert!(txt.contains("x0=1500, x1=2000"));
        assert!(txt.contains("h00(t)*ln(20) + h10(t)*h*d0 + h01(t)*ln(2) + h11(t)*h*d1"));
        let tex = rep.render_latex();
        assert!(tex.contains("x_0=1500,\\;x_1=2000"));
        assert!(tex.contains("h_{00}(t)\\ln 20"));
    }
}
