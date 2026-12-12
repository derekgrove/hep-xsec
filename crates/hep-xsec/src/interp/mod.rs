pub mod pchip;
pub mod rectilinear;

pub use pchip::Grid1D;
pub use rectilinear::{DiscreteGrid, RectilinearGrid};

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::provenance::{Derivation, EntryOrigin};
use crate::unc::{AsymRel, TheoryUnc, UncComponent};
use crate::units::XsecUnit;

/// Canonical finite `f64` axis coordinate key ordered via `f64::total_cmp` (`-0.0` normalized to `+0.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct AxisKey(u64);

impl AxisKey {
    pub(crate) fn try_from_f64(v: f64) -> Result<Self> {
        if !v.is_finite() {
            return Err(XsecError::InvalidValue {
                field: "axis_coordinate",
                value: v,
                reason: "must be finite",
            });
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
    if nodes.len() <= 1 {
        return f64::INFINITY;
    }
    if idx == 0 {
        (nodes[1] - nodes[0]).abs()
    } else if idx + 1 == nodes.len() {
        (nodes[idx] - nodes[idx - 1]).abs()
    } else {
        (nodes[idx] - nodes[idx - 1])
            .abs()
            .min((nodes[idx + 1] - nodes[idx]).abs())
    }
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
}

pub(crate) fn build_leaf_derivation_native(
    ctx: &GridEvalContext<'_>,
    coords: BTreeMap<String, f64>,
    value_pb: f64,
) -> Derivation {
    let (unit, value) = match ctx.native_unit {
        Some(u) if u != XsecUnit::Pb => (Some(u), value_pb / u.to_pb_factor()),
        Some(XsecUnit::Pb) => (Some(XsecUnit::Pb), value_pb),
        None => (None, value_pb),
        Some(u) => (Some(u), value_pb / u.to_pb_factor()),
    };
    match ctx.origin {
        Some(EntryOrigin::Transcribed {
            locator,
            printed,
            printed_unit,
        }) => {
            let printed_full = match printed_unit {
                Some(pu) => format!("{printed} {pu}"),
                None => printed.clone(),
            };
            Derivation::Transcribed {
                pack_id: ctx.pack_id.to_string(),
                edition: ctx.edition.to_string(),
                entry_id: ctx.entry_id.to_string(),
                coords,
                source_key: ctx.source_key.to_string(),
                locator: Some(locator.clone()),
                printed: Some(printed_full),
                unit,
                value,
                symbol: ctx.symbol.map(str::to_string),
            }
        }
        Some(EntryOrigin::Derived {
            op, factor, note, ..
        }) => Derivation::Derived {
            pack_id: ctx.pack_id.to_string(),
            edition: ctx.edition.to_string(),
            entry_id: ctx.entry_id.to_string(),
            op: *op,
            factor: *factor,
            inputs: Vec::new(),
            note: note.clone(),
            unit,
            value,
            symbol: ctx.symbol.map(str::to_string),
        },
        Some(EntryOrigin::Imported {
            file,
            sha256,
            location,
            importer,
            transform,
        }) => Derivation::Imported {
            pack_id: ctx.pack_id.to_string(),
            edition: ctx.edition.to_string(),
            entry_id: ctx.entry_id.to_string(),
            file: file.clone(),
            sha256: sha256.clone(),
            location: location.clone(),
            importer: importer.clone(),
            transform: transform.clone(),
            unit,
            value,
        },
        None => Derivation::Transcribed {
            pack_id: ctx.pack_id.to_string(),
            edition: ctx.edition.to_string(),
            entry_id: ctx.entry_id.to_string(),
            coords,
            source_key: ctx.source_key.to_string(),
            locator: None,
            printed: None,
            unit,
            value,
            symbol: ctx.symbol.map(str::to_string),
        },
    }
}

pub(crate) fn build_grid_knot_derivation_native(
    ctx: &GridEvalContext<'_>,
    coords: BTreeMap<String, f64>,
    value_pb: f64,
) -> Derivation {
    let (unit, value) = match ctx.native_unit {
        Some(u) if u != XsecUnit::Pb => (Some(u), value_pb / u.to_pb_factor()),
        Some(XsecUnit::Pb) => (Some(XsecUnit::Pb), value_pb),
        None => (None, value_pb),
        Some(u) => (Some(u), value_pb / u.to_pb_factor()),
    };
    let (locator, printed) = match ctx.origin {
        Some(EntryOrigin::Transcribed {
            locator,
            printed,
            printed_unit,
        }) => {
            let printed_full = match printed_unit {
                Some(pu) => format!("{printed} {pu}"),
                None => printed.clone(),
            };
            (Some(locator.clone()), Some(printed_full))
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
        pack_id: ctx.pack_id.to_string(),
        edition: ctx.edition.to_string(),
        entry_id: ctx.entry_id.to_string(),
        coords,
        source_key: ctx.source_key.to_string(),
        locator,
        printed,
        unit,
        value,
        symbol: ctx.symbol.map(str::to_string),
    }
}

pub(crate) fn wrap_native_to_pb(
    inner: Derivation,
    native_unit: Option<XsecUnit>,
    value_pb: f64,
) -> Derivation {
    match native_unit {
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
