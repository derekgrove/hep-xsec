pub mod pchip;
pub mod rectilinear;

pub use pchip::Grid1D;
pub use rectilinear::{DiscreteGrid, RectilinearGrid};

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::process::{AxisSpec, EvalResult, GridDatum, InterpMethod};
use crate::provenance::{Derivation, EntryOrigin, ValueSpace};
use crate::unc::{AsymRel, TheoryUnc, UncComponent};
use crate::units::XsecUnit;

/// Canonical finite `f64` axis coordinate key ordered via `f64::total_cmp` (`-0.0` normalized to `+0.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct AxisKey(u64);

impl AxisKey {
    pub(crate) fn try_from_f64(v: f64) -> Result<Self> {
        if !v.is_finite() {
            return Err(XsecError::value("axis_coordinate", v, "must be finite"));
        }
        let norm = if v == 0.0 { 0.0_f64 } else { v };
        Ok(Self(norm.to_bits()))
    }

    pub(crate) fn value(self) -> f64 {
        f64::from_bits(self.0)
    }
}

impl Ord for AxisKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.value().total_cmp(&other.value())
    }
}

impl PartialOrd for AxisKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Locate an exact node index along a strictly increasing axis.
///
/// Checks exact canonical bit equality first (`-0.0 == +0.0`). Otherwise accepts a relative
/// tolerance of `1e-12` ONLY when the query is unambiguously closer than half the nearest
/// neighbor spacing, preventing false snapping on sub-MeV or ultra-fine axes.
pub(crate) fn find_exact_axis_node(nodes: &[f64], keys: &[AxisKey], query: f64) -> Option<usize> {
    let q_key = AxisKey::try_from_f64(query).ok()?;
    match keys.binary_search(&q_key) {
        Ok(idx) => Some(idx),
        Err(ins) => {
            let candidates = [ins.checked_sub(1), (ins < nodes.len()).then_some(ins)];
            for idx in candidates.into_iter().flatten() {
                let node = nodes[idx];
                let dist = (node - query).abs();
                let spacing = nearest_neighbor_spacing(nodes, idx);
                let rel_tol = 1e-12 * node.abs();
                if dist <= rel_tol && dist < 0.5 * spacing {
                    return Some(idx);
                }
            }
            None
        }
    }
}

fn nearest_neighbor_spacing(nodes: &[f64], idx: usize) -> f64 {
    let gap = |lo: usize| match nodes.get(lo..=lo + 1) {
        Some(pair) => (pair[1] - pair[0]).abs(),
        None => f64::INFINITY,
    };
    let below = idx.checked_sub(1).map_or(f64::INFINITY, gap);
    below.min(gap(idx))
}

/// Metadata passed from `Process` or `BranchingRatio` into grid evaluators to build complete
/// provenance derivations in a single code path.
#[derive(Debug, Clone)]
pub(crate) struct GridEvalContext<'a> {
    pub pack_id: &'a str,
    pub edition: &'a str,
    pub entry_id: &'a str,
    pub source_key: &'a str,
    pub origin: Option<&'a EntryOrigin>,
    pub native_unit: Option<XsecUnit>,
    pub symbol: Option<&'a str>,
}

impl<'a> GridEvalContext<'a> {
    pub(crate) fn standalone(entry_id: &'a str) -> Self {
        Self {
            pack_id: "",
            edition: "",
            entry_id,
            source_key: "",
            origin: None,
            native_unit: Some(XsecUnit::Pb),
            symbol: None,
        }
    }

    /// Convert picobarns to the unit the pack tabulates; branching ratios pass through.
    fn to_native(&self, value_pb: f64) -> f64 {
        self.native_unit
            .map_or(value_pb, |unit| value_pb / unit.to_pb_factor())
    }

    /// Provenance of a tabulated value, following the entry's declared origin.
    pub(crate) fn leaf(&self, coords: BTreeMap<String, f64>, value_pb: f64) -> Derivation {
        match self.origin {
            Some(EntryOrigin::Derived {
                op, factor, note, ..
            }) => Derivation::Derived {
                pack_id: self.pack_id.to_string(),
                edition: self.edition.to_string(),
                entry_id: self.entry_id.to_string(),
                op: *op,
                factor: *factor,
                inputs: Vec::new(),
                note: note.clone(),
                unit: self.native_unit,
                value: self.to_native(value_pb),
                symbol: self.symbol.map(str::to_string),
            },
            Some(EntryOrigin::Imported {
                file,
                sha256,
                location,
                importer,
                transform,
            }) => Derivation::Imported {
                pack_id: self.pack_id.to_string(),
                edition: self.edition.to_string(),
                entry_id: self.entry_id.to_string(),
                file: file.clone(),
                sha256: sha256.clone(),
                location: location.clone(),
                importer: importer.clone(),
                transform: transform.clone(),
                unit: self.native_unit,
                value: self.to_native(value_pb),
            },
            Some(EntryOrigin::Transcribed { .. }) | None => self.knot(coords, value_pb),
        }
    }

    /// Provenance of a grid node used as an interpolation knot, always shown as a table entry.
    fn knot(&self, coords: BTreeMap<String, f64>, value_pb: f64) -> Derivation {
        let (locator, printed) = match self.origin {
            Some(EntryOrigin::Transcribed {
                locator,
                printed,
                printed_unit,
            }) => {
                let printed = match printed_unit {
                    Some(unit) => format!("{printed} {unit}"),
                    None => printed.clone(),
                };
                (Some(locator.clone()), Some(printed))
            }
            Some(EntryOrigin::Imported {
                file,
                location,
                importer,
                ..
            }) => (
                Some(format!("imported via {importer} from {file} ({location})")),
                None,
            ),
            Some(EntryOrigin::Derived { note, .. }) => (note.clone(), None),
            None => (None, None),
        };
        Derivation::Transcribed {
            pack_id: self.pack_id.to_string(),
            edition: self.edition.to_string(),
            entry_id: self.entry_id.to_string(),
            coords,
            source_key: self.source_key.to_string(),
            locator,
            printed,
            unit: self.native_unit,
            value: self.to_native(value_pb),
            symbol: self.symbol.map(str::to_string),
        }
    }

    /// Provenance of a value interpolated between two bracketing nodes.
    fn interpolated(
        &self,
        axis: &AxisSpec,
        step: Interpolation,
        lower: Derivation,
        upper: Derivation,
        value_pb: f64,
    ) -> Derivation {
        Derivation::Interpolated {
            pack_id: self.pack_id.to_string(),
            edition: self.edition.to_string(),
            entry_id: self.entry_id.to_string(),
            method: step.method,
            axis: axis.name.clone(),
            query: step.query,
            scale: axis.scale,
            t: step.t,
            lower: Box::new(lower),
            upper: Box::new(upper),
            pchip_slopes: step.pchip_slopes,
            value_space: Some(step.value_space),
            unit: self.native_unit,
            value: self.to_native(value_pb),
            symbol: self.symbol.map(str::to_string),
        }
    }

    /// Record the final conversion to picobarns, when the pack tabulates another unit.
    fn in_pb(&self, inner: Derivation, value_pb: f64) -> Derivation {
        match self.native_unit {
            Some(from) if from != XsecUnit::Pb => Derivation::UnitConversion {
                from,
                to: XsecUnit::Pb,
                factor: from.to_pb_factor(),
                inner: Box::new(inner),
                value: value_pb,
            },
            _ => inner,
        }
    }

    /// Evaluation that returns a tabulated datum bit-for-bit.
    pub(crate) fn tabulated(
        &self,
        coords: BTreeMap<String, f64>,
        datum: &GridDatum,
        interp_err_pb: Option<f64>,
    ) -> EvalResult {
        let value_pb = datum.xsec.pb();
        EvalResult {
            xsec: datum.xsec,
            unc: datum.unc.clone(),
            interp_err_pb,
            exact_node: true,
            provenance: self.in_pb(self.leaf(coords, value_pb), value_pb),
        }
    }
}

/// Where and how a query falls between two adjacent nodes of one axis.
struct Interpolation {
    method: InterpMethod,
    query: f64,
    /// Fractional position between the nodes in the axis's transformed coordinate.
    t: f64,
    pchip_slopes: Option<(f64, f64)>,
    value_space: ValueSpace,
}

fn check_query(axis: &AxisSpec, nodes: &[f64], x: f64) -> Result<()> {
    if !x.is_finite() {
        return Err(XsecError::value("axis_query", x, "must be finite"));
    }
    let (min, max) = (nodes[0], nodes[nodes.len() - 1]);
    if x < min || x > max {
        return Err(XsecError::OutOfBounds {
            axis: axis.name.clone(),
            query: x,
            min,
            max,
        });
    }
    Ok(())
}

/// Cubic Hermite interpolation at `t` on an interval of width `h`, from values and slopes.
pub(crate) fn hermite(t: f64, h: f64, (y0, y1): (f64, f64), (d0, d1): (f64, f64)) -> f64 {
    let (h00, h10, h01, h11) = hermite_basis(t);
    h00 * y0 + h10 * h * d0 + h01 * y1 + h11 * h * d1
}

pub(crate) fn hermite_basis(t: f64) -> (f64, f64, f64, f64) {
    let t2 = t * t;
    let t3 = t2 * t;
    (
        2.0 * t3 - 3.0 * t2 + 1.0,
        t3 - 2.0 * t2 + t,
        -2.0 * t3 + 3.0 * t2,
        t3 - t2,
    )
}

/// Linearly interpolate two `TheoryUnc` records at weight `t in [0, 1]`.
///
/// Relative uncertainties are always interpolated linearly (never with PCHIP).
pub(crate) fn lerp_unc(a: &TheoryUnc, b: &TheoryUnc, t: f64) -> Result<TheoryUnc> {
    if a.total_rule != b.total_rule {
        return Err(XsecError::InvalidUncertainty(format!(
            "cannot interpolate uncertainties across differing total_rule ({:?} vs {:?})",
            a.total_rule, b.total_rule
        )));
    }
    let given_total = match (a.given_total, b.given_total) {
        (Some(ga), Some(gb)) => Some(AsymRel::new(
            ga.down + t * (gb.down - ga.down),
            ga.up + t * (gb.up - ga.up),
        )?),
        (None, None) => None,
        _ => {
            return Err(XsecError::InvalidUncertainty(
                "inconsistent given_total across adjacent grid nodes".to_string(),
            ))
        }
    };

    let mut components = BTreeMap::new();
    for (k, ca) in &a.components {
        let cb = b.components.get(k).ok_or_else(|| {
            XsecError::InvalidUncertainty(format!(
                "component '{k}' missing on adjacent grid node during interpolation"
            ))
        })?;
        let corr = if ca.correlation == cb.correlation {
            ca.correlation.clone()
        } else {
            None
        };
        components.insert(
            k.clone(),
            UncComponent::new(
                ca.down + t * (cb.down - ca.down),
                ca.up + t * (cb.up - ca.up),
                corr,
            )?,
        );
    }
    if components.len() != b.components.len() {
        return Err(XsecError::InvalidUncertainty(
            "mismatched uncertainty component keys across adjacent grid nodes".to_string(),
        ));
    }
    TheoryUnc::new(a.total_rule, given_total, components)
}
