use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::export::bib::bibtex_cite_key;
use crate::export::latex::escape_latex;
use crate::lock::LockedPackRef;
use crate::process::{AxisScale, IncludeTag, InterpMethod, SourceEntry};
use crate::sample::MatchingScheme;
use crate::unc::{TheoryUnc, TotalRule};
use crate::units::XsecUnit;

/// High-level kind of bibliographic or technical source referenced by a pack.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Paper,
    Report,
    Twiki,
    Database,
    GeneratorLog,
    Private,
}

/// Mathematical operation describing how a pack entry is derived from other pack entries.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DerivedOp {
    Sum,
    Product,
    Scale,
    OneMinus,
    Ratio,
    LinearPlusQuadrature,
    Sqrt,
}

/// Machine-readable provenance declaration attached to a process or branching-ratio entry in a pack.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntryOrigin {
    Transcribed {
        locator: String,
        printed: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        printed_unit: Option<String>,
    },
    Derived {
        op: DerivedOp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        factor: Option<f64>,
        #[serde(default)]
        inputs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    Imported {
        file: String,
        sha256: String,
        location: String,
        importer: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transform: Option<String>,
    },
}

/// One multiplicative factor in a [`Derivation::Product`] node.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductFactor {
    pub role: String,
    pub label: String,
    pub power: i32,
    pub node: Derivation,
}

impl ProductFactor {
    pub fn new(
        role: impl Into<String>,
        label: impl Into<String>,
        power: i32,
        node: Derivation,
    ) -> Self {
        Self {
            role: role.into(),
            label: label.into(),
            power,
            node,
        }
    }
}

/// Value-space domain in which grid interpolation is performed (`log` for positive cross sections,
/// `linear` for signed interference tables).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueSpace {
    #[default]
    Log,
    Linear,
}

/// Complete, auditable mathematical derivation tree for any lookup, branching ratio, or locked sample.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Derivation {
    Transcribed {
        pack_id: String,
        edition: String,
        entry_id: String,
        coords: BTreeMap<String, f64>,
        source_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        locator: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        printed: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<XsecUnit>,
        value: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol: Option<String>,
    },
    Derived {
        pack_id: String,
        edition: String,
        entry_id: String,
        op: DerivedOp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        factor: Option<f64>,
        inputs: Vec<Derivation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<XsecUnit>,
        value: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol: Option<String>,
    },
    Interpolated {
        pack_id: String,
        edition: String,
        entry_id: String,
        method: InterpMethod,
        axis: String,
        query: f64,
        scale: AxisScale,
        t: f64,
        lower: Box<Derivation>,
        upper: Box<Derivation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pchip_slopes: Option<(f64, f64)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value_space: Option<ValueSpace>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<XsecUnit>,
        value: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol: Option<String>,
    },
    Product {
        factors: Vec<ProductFactor>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<XsecUnit>,
        value: f64,
    },
    Sum {
        terms: Vec<Derivation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<XsecUnit>,
        value: f64,
    },
    UnitConversion {
        from: XsecUnit,
        to: XsecUnit,
        factor: f64,
        inner: Box<Derivation>,
        value: f64,
    },
    GeneratorAnchor {
        sample: String,
        source: String,
        matching: MatchingScheme,
        includes: Vec<IncludeTag>,
        unit: XsecUnit,
        value: f64,
    },
    Imported {
        pack_id: String,
        edition: String,
        entry_id: String,
        file: String,
        sha256: String,
        location: String,
        importer: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transform: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<XsecUnit>,
        value: f64,
    },
    Override {
        sample: String,
        reason: String,
        source: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<Box<Derivation>>,
        unit: XsecUnit,
        value: f64,
    },
    /// Dimensionless or external-unit literal term (e.g. luminosity in `pb^-1`, `sum_gen_weights`).
    Literal {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit_label: Option<String>,
        value: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
}

impl Derivation {
    /// Recorded numerical value at this derivation node.
    pub fn value(&self) -> f64 {
        match self {
            Self::Transcribed { value, .. }
            | Self::Derived { value, .. }
            | Self::Interpolated { value, .. }
            | Self::Product { value, .. }
            | Self::Sum { value, .. }
            | Self::UnitConversion { value, .. }
            | Self::GeneratorAnchor { value, .. }
            | Self::Imported { value, .. }
            | Self::Override { value, .. }
            | Self::Literal { value, .. } => *value,
        }
    }

    /// Physical unit at this derivation node (`None` for dimensionless quantities such as BRs).
    pub fn unit(&self) -> Option<XsecUnit> {
        match self {
            Self::Transcribed { unit, .. }
            | Self::Derived { unit, .. }
            | Self::Interpolated { unit, .. }
            | Self::Product { unit, .. }
            | Self::Sum { unit, .. }
            | Self::Imported { unit, .. } => *unit,
            Self::UnitConversion { to, .. } => Some(*to),
            Self::GeneratorAnchor { unit, .. } | Self::Override { unit, .. } => Some(*unit),
            Self::Literal { .. } => None,
        }
    }

    /// Return true if this node or any descendant involves grid interpolation.
    pub fn contains_interpolation(&self) -> bool {
        match self {
            Self::Interpolated { .. } => true,
            Self::Derived { inputs, .. } => inputs.iter().any(Self::contains_interpolation),
            Self::Product { factors, .. } => {
                factors.iter().any(|f| f.node.contains_interpolation())
            }
            Self::Sum { terms, .. } => terms.iter().any(Self::contains_interpolation),
            Self::UnitConversion { inner, .. } => inner.contains_interpolation(),
            Self::Override { base, .. } => {
                base.as_deref().is_some_and(Self::contains_interpolation)
            }
            Self::Transcribed { .. }
            | Self::GeneratorAnchor { .. }
            | Self::Imported { .. }
            | Self::Literal { .. } => false,
        }
    }

    /// Extract a named coordinate from this node (peeling `UnitConversion` if needed).
    pub fn coord(&self, axis: &str) -> Option<f64> {
        match self {
            Self::Transcribed { coords, .. } => coords.get(axis).copied(),
            Self::UnitConversion { inner, .. } => inner.coord(axis),
            _ => None,
        }
    }

    /// Re-evaluate this derivation tree bottom-up from its leaf values and verify that the
    /// recomputed value matches `self.value()` within `1e-12` (algebraic) or `1e-6` (interpolated).
    pub fn recompute_value(&self) -> Result<f64> {
        let expected = self.value();
        if !expected.is_finite() {
            return Err(XsecError::InvalidValue {
                field: "derivation",
                value: expected,
                reason: "recorded derivation value must be finite",
            });
        }

        let (recomputed, tol) = match self {
            Self::Transcribed { value, .. }
            | Self::GeneratorAnchor { value, .. }
            | Self::Imported { value, .. }
            | Self::Literal { value, .. } => (*value, 1e-12),
            Self::Override { value, base, .. } => {
                if let Some(base_node) = base {
                    let _ = base_node.recompute_value()?;
                }
                (*value, 1e-12)
            }
            Self::UnitConversion {
                from,
                to,
                factor,
                inner,
                ..
            } => {
                let expected_factor = from.to_pb_factor() / to.to_pb_factor();
                let f_rel = (factor - expected_factor).abs() / expected_factor.abs().max(1e-30);
                if !factor.is_finite() || f_rel > 1e-12 {
                    return Err(XsecError::InvalidValue {
                        field: "unit_conversion_factor",
                        value: *factor,
                        reason: "unit conversion factor does not match declared units",
                    });
                }
                let inner_val = inner.recompute_value()?;
                let tol = if inner.contains_interpolation() {
                    1e-6
                } else {
                    1e-12
                };
                (inner_val * factor, tol)
            }
            Self::Product { factors, .. } => {
                if factors.is_empty() {
                    return Err(XsecError::InvalidValue {
                        field: "derivation_product",
                        value: expected,
                        reason: "product derivation must contain at least one factor",
                    });
                }
                let mut prod = 1.0_f64;
                for f in factors {
                    let v = f.node.recompute_value()?;
                    prod *= pow_i32(v, f.power)?;
                }
                let tol = if self.contains_interpolation() {
                    1e-6
                } else {
                    1e-12
                };
                (prod, tol)
            }
            Self::Sum { terms, .. } => {
                if terms.is_empty() {
                    return Err(XsecError::InvalidValue {
                        field: "derivation_sum",
                        value: expected,
                        reason: "sum derivation must contain at least one term",
                    });
                }
                let mut sum = 0.0_f64;
                for term in terms {
                    sum += term.recompute_value()?;
                }
                let tol = if self.contains_interpolation() {
                    1e-6
                } else {
                    1e-12
                };
                (sum, tol)
            }
            Self::Derived {
                op,
                factor,
                inputs,
                value,
                ..
            } => {
                if inputs.is_empty() {
                    // Unexpanded derived pack leaf (standalone evaluation without registry expansion).
                    (*value, 1e-12)
                } else {
                    let vals: Vec<f64> = inputs
                        .iter()
                        .map(Self::recompute_value)
                        .collect::<Result<_>>()?;
                    let computed = match op {
                        DerivedOp::Sum => vals.iter().copied().sum::<f64>(),
                        DerivedOp::Product => vals.iter().copied().product::<f64>(),
                        DerivedOp::Scale => {
                            let fac = factor.unwrap_or(1.0);
                            if !fac.is_finite() {
                                return Err(XsecError::InvalidValue {
                                    field: "derived_factor",
                                    value: fac,
                                    reason: "derived scale factor must be finite",
                                });
                            }
                            vals.iter().copied().product::<f64>() * fac
                        }
                        DerivedOp::OneMinus => 1.0 - vals.iter().copied().sum::<f64>(),
                        DerivedOp::Ratio => {
                            if vals.len() != 2 || vals[1] == 0.0 {
                                return Err(XsecError::InvalidValue {
                                    field: "derivation_ratio",
                                    value: expected,
                                    reason: "ratio derivation requires two inputs with non-zero denominator",
                                });
                            }
                            vals[0] / vals[1]
                        }
                        DerivedOp::LinearPlusQuadrature => {
                            let quad_sq: f64 = vals[1..].iter().map(|v| v * v).sum();
                            vals[0] + libm::sqrt(quad_sq)
                        }
                        DerivedOp::Sqrt => {
                            if vals.len() != 1 || !vals[0].is_finite() || vals[0] < 0.0 {
                                return Err(XsecError::InvalidValue {
                                    field: "derivation_sqrt",
                                    value: expected,
                                    reason:
                                        "sqrt derivation requires one finite non-negative input",
                                });
                            }
                            libm::sqrt(vals[0])
                        }
                    };
                    let tol = if self.contains_interpolation() {
                        1e-6
                    } else {
                        1e-12
                    };
                    (computed, tol)
                }
            }
            Self::Interpolated {
                method,
                axis,
                query,
                scale,
                t,
                lower,
                upper,
                pchip_slopes,
                value_space,
                ..
            } => {
                if !t.is_finite() || *t < -1e-12 || *t > 1.0 + 1e-12 {
                    return Err(XsecError::InvalidValue {
                        field: "interpolation_t",
                        value: *t,
                        reason: "interpolation parameter t must be finite and within [0, 1]",
                    });
                }
                if !query.is_finite() {
                    return Err(XsecError::InvalidValue {
                        field: "interpolation_query",
                        value: *query,
                        reason: "interpolation query must be finite",
                    });
                }
                if let (Some(x0), Some(x1)) = (lower.coord(axis), upper.coord(axis)) {
                    let u0 = axis_transform(*scale, x0)?;
                    let u1 = axis_transform(*scale, x1)?;
                    let u_q = axis_transform(*scale, *query)?;
                    let h = u1 - u0;
                    if !h.is_finite() || h <= 0.0 {
                        return Err(XsecError::InvalidValue {
                            field: "interpolation_h",
                            value: h,
                            reason: "bracketing interval width must be strictly positive",
                        });
                    }
                    let expected_t = (u_q - u0) / h;
                    if (*t - expected_t).abs() > 1e-9 {
                        return Err(XsecError::InvalidValue {
                            field: "interpolation_t",
                            value: *t,
                            reason:
                                "interpolation parameter t disagrees with bracketing coordinates",
                        });
                    }
                }
                let v0 = lower.recompute_value()?;
                let v1 = upper.recompute_value()?;
                let is_linear_space = matches!(value_space, Some(ValueSpace::Linear))
                    || (value_space.is_none() && (v0 <= 0.0 || v1 <= 0.0));
                let computed = if is_linear_space {
                    // Linear-in-sigma interpolation (signed tables or non-positive brackets).
                    v0 + t * (v1 - v0)
                } else {
                    let y0 = libm::log(v0);
                    let y1 = libm::log(v1);
                    if *method == InterpMethod::Pchip {
                        if let Some((d0, d1)) = *pchip_slopes {
                            let x0 = lower.coord(axis).ok_or_else(|| {
                                XsecError::InvalidLock(format!(
                                    "PCHIP derivation missing lower coordinate for axis '{axis}'"
                                ))
                            })?;
                            let x1 = upper.coord(axis).ok_or_else(|| {
                                XsecError::InvalidLock(format!(
                                    "PCHIP derivation missing upper coordinate for axis '{axis}'"
                                ))
                            })?;
                            let u0 = axis_transform(*scale, x0)?;
                            let u1 = axis_transform(*scale, x1)?;
                            let h = u1 - u0;
                            if !h.is_finite() || h <= 0.0 {
                                return Err(XsecError::InvalidValue {
                                    field: "interpolation_h",
                                    value: h,
                                    reason: "bracketing interval width must be strictly positive",
                                });
                            }
                            let t2 = t * t;
                            let t3 = t2 * t;
                            let h00 = 2.0 * t3 - 3.0 * t2 + 1.0;
                            let h10 = t3 - 2.0 * t2 + t;
                            let h01 = -2.0 * t3 + 3.0 * t2;
                            let h11 = t3 - t2;
                            let y_pchip = h00 * y0 + h10 * h * d0 + h01 * y1 + h11 * h * d1;
                            libm::exp(y_pchip)
                        } else {
                            libm::exp(y0 + t * (y1 - y0))
                        }
                    } else {
                        libm::exp(y0 + t * (y1 - y0))
                    }
                };
                (computed, 1e-6)
            }
        };

        if !recomputed.is_finite() {
            return Err(XsecError::InvalidValue {
                field: "derivation",
                value: recomputed,
                reason: "recomputed derivation value is not finite",
            });
        }
        let denom = expected.abs().max(recomputed.abs()).max(1e-30);
        let rel_diff = (recomputed - expected).abs() / denom;
        if rel_diff > tol {
            return Err(XsecError::InvalidValue {
                field: "derivation",
                value: recomputed,
                reason: "recomputed derivation disagrees with recorded value",
            });
        }
        Ok(recomputed)
    }

    fn collect_variables(&self, rows: &mut Vec<VarRow>) {
        match self {
            Self::Transcribed {
                pack_id,
                edition,
                entry_id,
                coords,
                source_key,
                locator,
                printed,
                unit,
                value,
                ..
            } => {
                let mut name = format_entry_label(pack_id, edition, entry_id);
                if !coords.is_empty() {
                    let coord_str: Vec<String> =
                        coords.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    let _ = write!(&mut name, "({})", coord_str.join(", "));
                }
                let val_str = format_val_with_unit(*value, *unit);
                let origin = match locator {
                    Some(loc) => {
                        let printed_part = printed
                            .as_deref()
                            .map(|p| format!(" (printed: {p})"))
                            .unwrap_or_default();
                        if source_key.is_empty() {
                            format!("{loc}{printed_part}")
                        } else {
                            format!("{source_key}: {loc}{printed_part}")
                        }
                    }
                    None => {
                        let missing = missing_locator_note(pack_id);
                        if source_key.is_empty() {
                            missing
                        } else {
                            format!("{source_key} ({missing})")
                        }
                    }
                };
                rows.push(VarRow {
                    variable: name,
                    value: val_str,
                    origin,
                });
            }
            Self::Derived {
                pack_id,
                edition,
                entry_id,
                op,
                factor,
                inputs,
                note,
                unit,
                value,
                ..
            } => {
                if inputs.is_empty() {
                    let op_str = derived_op_str(*op);
                    let mut origin = format!("derived ({op_str}) in {pack_id}@{edition}");
                    if let Some(fac) = factor {
                        let _ = write!(&mut origin, ", factor={fac}");
                    }
                    if let Some(n) = note {
                        let _ = write!(&mut origin, ": {n}");
                    }
                    rows.push(VarRow {
                        variable: format_entry_label(pack_id, edition, entry_id),
                        value: format_val_with_unit(*value, *unit),
                        origin,
                    });
                } else {
                    for inp in inputs {
                        inp.collect_variables(rows);
                    }
                }
            }
            Self::Interpolated { lower, upper, .. } => {
                lower.collect_variables(rows);
                upper.collect_variables(rows);
            }
            Self::Product { factors, .. } => {
                for f in factors {
                    match &f.node {
                        Self::Transcribed {
                            pack_id,
                            source_key,
                            locator,
                            printed,
                            ..
                        } if pack_id.is_empty() && source_key.is_empty() => {
                            let origin = match (locator, printed) {
                                (Some(l), Some(p)) => format!("{l} (printed: {p})"),
                                (Some(l), None) => l.clone(),
                                (None, _) => format!("manifest factor ({})", f.role),
                            };
                            rows.push(VarRow {
                                variable: f.label.clone(),
                                value: format_val_with_unit(f.node.value(), f.node.unit()),
                                origin,
                            });
                        }
                        other => other.collect_variables(rows),
                    }
                }
            }
            Self::Sum { terms, .. } => {
                for t in terms {
                    t.collect_variables(rows);
                }
            }
            Self::UnitConversion {
                from,
                to,
                factor,
                inner,
                ..
            } => {
                inner.collect_variables(rows);
                rows.push(VarRow {
                    variable: format!("conv({from}->{to})"),
                    value: format!("{factor}"),
                    origin: format!("exact SI unit conversion (1 {from} = {factor} {to})"),
                });
            }
            Self::GeneratorAnchor {
                sample,
                source,
                matching,
                includes,
                unit,
                value,
            } => {
                let inc_str = if includes.is_empty() {
                    String::new()
                } else {
                    let tags: Vec<String> = includes.iter().map(ToString::to_string).collect();
                    format!(", includes=[{}]", tags.join(", "))
                };
                rows.push(VarRow {
                    variable: format!("sigma_gen({sample})"),
                    value: format_val_with_unit(*value, Some(*unit)),
                    origin: format!(
                        "generator anchor ({source}, matching={}{inc_str})",
                        matching_scheme_str(*matching)
                    ),
                });
            }
            Self::Imported {
                pack_id,
                edition,
                entry_id,
                file,
                sha256,
                location,
                importer,
                transform,
                unit,
                value,
            } => {
                let short = &sha256[..sha256.len().min(12)];
                let mut origin =
                    format!("imported via {importer} from {file} ({location}, sha256={short})");
                if let Some(tr) = transform {
                    let _ = write!(&mut origin, " [{tr}]");
                }
                rows.push(VarRow {
                    variable: format_entry_label(pack_id, edition, entry_id),
                    value: format_val_with_unit(*value, *unit),
                    origin,
                });
            }
            Self::Override {
                sample,
                reason,
                source,
                base,
                unit,
                value,
            } => {
                rows.push(VarRow {
                    variable: format!("override({sample})"),
                    value: format_val_with_unit(*value, Some(*unit)),
                    origin: format!("override ({source}): {reason}"),
                });
                if let Some(b) = base {
                    rows.push(VarRow {
                        variable: format!("base({sample}) [replaced]"),
                        value: format_val_with_unit(b.value(), b.unit()),
                        origin: "underlying pre-override calculation".to_string(),
                    });
                }
            }
            Self::Literal {
                label,
                unit_label,
                value,
                note,
            } => {
                let val_str = match unit_label {
                    Some(u) => format!("{value} {u}"),
                    None => format!("{value}"),
                };
                rows.push(VarRow {
                    variable: label.clone(),
                    value: val_str,
                    origin: note
                        .clone()
                        .unwrap_or_else(|| "declared numeric input".to_string()),
                });
            }
        }
    }

    fn collect_missing_locator_packs(&self, out: &mut Vec<(String, String)>) {
        match self {
            Self::Transcribed {
                pack_id,
                entry_id,
                locator: None,
                ..
            } if !pack_id.is_empty() => {
                out.push((pack_id.clone(), entry_id.clone()));
            }
            Self::Derived { inputs, .. } => {
                for i in inputs {
                    i.collect_missing_locator_packs(out);
                }
            }
            Self::Interpolated { lower, upper, .. } => {
                lower.collect_missing_locator_packs(out);
                upper.collect_missing_locator_packs(out);
            }
            Self::Product { factors, .. } => {
                for f in factors {
                    f.node.collect_missing_locator_packs(out);
                }
            }
            Self::Sum { terms, .. } => {
                for t in terms {
                    t.collect_missing_locator_packs(out);
                }
            }
            Self::UnitConversion { inner, .. } => inner.collect_missing_locator_packs(out),
            Self::Override { base: Some(b), .. } => b.collect_missing_locator_packs(out),
            _ => {}
        }
    }

    fn format_plain_expr(&self) -> (String, String) {
        match self {
            Self::Transcribed {
                pack_id,
                edition,
                entry_id,
                coords,
                unit,
                value,
                symbol,
                ..
            } => {
                let sym = symbol
                    .clone()
                    .unwrap_or_else(|| format_entry_label(pack_id, edition, entry_id));
                let lhs = if coords.is_empty() {
                    sym
                } else {
                    let cs: Vec<String> = coords.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    format!("{sym}({})", cs.join(", "))
                };
                (lhs, format_val_with_unit(*value, *unit))
            }
            Self::Derived {
                pack_id,
                edition,
                entry_id,
                op,
                factor,
                inputs,
                unit,
                value,
                symbol,
                ..
            } => {
                let sym = symbol
                    .clone()
                    .unwrap_or_else(|| format_entry_label(pack_id, edition, entry_id));
                if inputs.is_empty() {
                    return (sym, format_val_with_unit(*value, *unit));
                }
                let child_syms: Vec<String> =
                    inputs.iter().map(|i| i.format_plain_expr().0).collect();
                let child_nums: Vec<String> =
                    inputs.iter().map(|i| format!("{}", i.value())).collect();
                let (s_expr, n_expr) = match op {
                    DerivedOp::Sum => (child_syms.join(" + "), child_nums.join(" + ")),
                    DerivedOp::Product => (child_syms.join(" * "), child_nums.join(" * ")),
                    DerivedOp::Scale => {
                        let fac = factor.unwrap_or(1.0);
                        (
                            format!("{fac} * {}", child_syms.join(" * ")),
                            format!("{fac} * {}", child_nums.join(" * ")),
                        )
                    }
                    DerivedOp::OneMinus => (
                        format!("1 - ({})", child_syms.join(" + ")),
                        format!("1 - ({})", child_nums.join(" + ")),
                    ),
                    DerivedOp::Ratio if child_syms.len() == 2 => (
                        format!("({}) / ({})", child_syms[0], child_syms[1]),
                        format!("{} / {}", child_nums[0], child_nums[1]),
                    ),
                    DerivedOp::LinearPlusQuadrature if !child_syms.is_empty() => {
                        let quad_s = child_syms[1..]
                            .iter()
                            .map(|s| format!("{s}^2"))
                            .collect::<Vec<_>>()
                            .join(" + ");
                        let quad_n = child_nums[1..]
                            .iter()
                            .map(|s| format!("{s}^2"))
                            .collect::<Vec<_>>()
                            .join(" + ");
                        (
                            format!("{} + sqrt({quad_s})", child_syms[0]),
                            format!("{} + sqrt({quad_n})", child_nums[0]),
                        )
                    }
                    DerivedOp::Sqrt if child_syms.len() == 1 => (
                        format!("sqrt({})", child_syms[0]),
                        format!("sqrt({})", child_nums[0]),
                    ),
                    _ => (child_syms.join(", "), child_nums.join(", ")),
                };
                (
                    format!("{sym} = {s_expr}"),
                    format!("{n_expr} = {}", format_val_with_unit(*value, *unit)),
                )
            }
            Self::Interpolated {
                pack_id,
                edition,
                entry_id,
                method,
                axis,
                query,
                scale,
                t,
                lower,
                upper,
                pchip_slopes,
                value_space,
                unit,
                value,
                symbol,
            } => {
                let sym = symbol
                    .clone()
                    .unwrap_or_else(|| format_entry_label(pack_id, edition, entry_id));
                let m_str = match method {
                    InterpMethod::Pchip if pchip_slopes.is_some() => "pchip",
                    InterpMethod::Pchip => "linear (pchip <3-node fallback)",
                    InterpMethod::Linear => "linear",
                    InterpMethod::None => "none",
                };
                let sc_str = match scale {
                    AxisScale::Log => "log",
                    AxisScale::Linear => "linear",
                };
                let lhs = format!("{sym}({axis}={query})");
                let is_linear_space = matches!(value_space, Some(ValueSpace::Linear))
                    || (value_space.is_none() && (lower.value() <= 0.0 || upper.value() <= 0.0));
                let rhs = if is_linear_space {
                    format!(
                        "(1 - {t:.6}) * {} + {t:.6} * {} [{m_str}, {sc_str}] = {}",
                        lower.value(),
                        upper.value(),
                        format_val_with_unit(*value, *unit)
                    )
                } else if *method == InterpMethod::Pchip {
                    if let Some((d0, d1)) = pchip_slopes {
                        let y0 = lower.value();
                        let y1 = upper.value();
                        let (h00, h10, h01, h11) = hermite_basis(*t);
                        let bracket_meta = match (lower.coord(axis), upper.coord(axis)) {
                            (Some(x0), Some(x1)) => {
                                match (axis_transform(*scale, x0), axis_transform(*scale, x1)) {
                                    (Ok(u0), Ok(u1)) => {
                                        let h = u1 - u0;
                                        format!(
                                        "x0={x0}, x1={x1}, t={t:.6}, h={h:.6}, d0={d0:.6}, d1={d1:.6}"
                                    )
                                    }
                                    _ => format!(
                                        "x0={x0}, x1={x1}, t={t:.6}, d0={d0:.6}, d1={d1:.6}"
                                    ),
                                }
                            }
                            _ => format!("t={t:.6}, d0={d0:.6}, d1={d1:.6}"),
                        };
                        format!(
                            "exp(h00(t)*ln({y0}) + h10(t)*h*d0 + h01(t)*ln({y1}) + h11(t)*h*d1) [{m_str}, {sc_str}; {bracket_meta}; h00={h00:.6}, h10={h10:.6}, h01={h01:.6}, h11={h11:.6}] = {}",
                            format_val_with_unit(*value, *unit)
                        )
                    } else {
                        format!(
                            "exp((1 - {t:.6}) * ln({}) + {t:.6} * ln({})) [{m_str}, {sc_str}] = {}",
                            lower.value(),
                            upper.value(),
                            format_val_with_unit(*value, *unit)
                        )
                    }
                } else {
                    format!(
                        "exp((1 - {t:.6}) * ln({}) + {t:.6} * ln({})) [{m_str}, {sc_str}] = {}",
                        lower.value(),
                        upper.value(),
                        format_val_with_unit(*value, *unit)
                    )
                };
                (lhs, rhs)
            }
            Self::Product {
                factors,
                unit,
                value,
            } => {
                let sym_parts: Vec<String> = factors
                    .iter()
                    .map(|f| {
                        if f.power == 1 {
                            f.label.clone()
                        } else {
                            format!("({})^{}", f.label, f.power)
                        }
                    })
                    .collect();
                let num_parts: Vec<String> = factors
                    .iter()
                    .map(|f| {
                        let v = f.node.value();
                        if f.power == 1 {
                            format!("{v}")
                        } else {
                            format!("{v}^{}", f.power)
                        }
                    })
                    .collect();
                (
                    sym_parts.join(" * "),
                    format!(
                        "{} = {}",
                        num_parts.join(" * "),
                        format_val_with_unit(*value, *unit)
                    ),
                )
            }
            Self::Sum { terms, unit, value } => {
                let sym_parts: Vec<String> =
                    terms.iter().map(|t| t.format_plain_expr().0).collect();
                let num_parts: Vec<String> =
                    terms.iter().map(|t| format!("{}", t.value())).collect();
                (
                    sym_parts.join(" + "),
                    format!(
                        "{} = {}",
                        num_parts.join(" + "),
                        format_val_with_unit(*value, *unit)
                    ),
                )
            }
            Self::UnitConversion {
                from,
                to,
                factor,
                inner,
                value,
            } => {
                let (inner_lhs, inner_rhs) = inner.format_plain_expr();
                if matches!(inner.as_ref(), Self::Interpolated { .. }) {
                    (
                        format!("{inner_lhs} * ({factor} {to}/{from})"),
                        format!("{inner_rhs}; * {factor} {to}/{from} = {value} {to}"),
                    )
                } else {
                    (
                        format!("{inner_lhs} * ({factor} {to}/{from})"),
                        format!("{} {from} * {factor} = {} {to}", inner.value(), value),
                    )
                }
            }
            Self::GeneratorAnchor {
                sample,
                unit,
                value,
                ..
            } => (
                format!("sigma_gen({sample})"),
                format_val_with_unit(*value, Some(*unit)),
            ),
            Self::Imported {
                pack_id,
                edition,
                entry_id,
                unit,
                value,
                ..
            } => (
                format_entry_label(pack_id, edition, entry_id),
                format_val_with_unit(*value, *unit),
            ),
            Self::Override {
                sample,
                reason,
                unit,
                value,
                ..
            } => (
                format!("sigma_eff({sample})"),
                format!(
                    "{} [OVERRIDE: {reason}]",
                    format_val_with_unit(*value, Some(*unit))
                ),
            ),
            Self::Literal {
                label,
                unit_label,
                value,
                ..
            } => {
                let rhs = match unit_label {
                    Some(u) => format!("{value} {u}"),
                    None => format!("{value}"),
                };
                (label.clone(), rhs)
            }
        }
    }

    fn format_latex_expr(&self) -> (String, String) {
        match self {
            Self::Transcribed {
                pack_id,
                edition,
                entry_id,
                coords,
                unit,
                value,
                symbol,
                ..
            } => {
                let sym = symbol.clone().unwrap_or_else(|| {
                    format!(
                        "\\text{{{}}}",
                        escape_latex(&format_entry_label(pack_id, edition, entry_id))
                    )
                });
                let lhs = if coords.is_empty() {
                    sym
                } else {
                    let cs: Vec<String> = coords
                        .iter()
                        .map(|(k, v)| format!("\\text{{{}}} = {v}", escape_latex(k)))
                        .collect();
                    format!("{sym}({})", cs.join(",\\,"))
                };
                (lhs, format_val_latex(*value, *unit))
            }
            Self::Derived {
                pack_id,
                edition,
                entry_id,
                op,
                factor,
                inputs,
                unit,
                value,
                symbol,
                ..
            } => {
                let sym = symbol.clone().unwrap_or_else(|| {
                    format!(
                        "\\text{{{}}}",
                        escape_latex(&format_entry_label(pack_id, edition, entry_id))
                    )
                });
                if inputs.is_empty() {
                    return (sym, format_val_latex(*value, *unit));
                }
                let child_syms: Vec<String> =
                    inputs.iter().map(|i| i.format_latex_expr().0).collect();
                let child_nums: Vec<String> =
                    inputs.iter().map(|i| format!("{}", i.value())).collect();
                let (s_expr, n_expr) = match op {
                    DerivedOp::Sum => (child_syms.join(" + "), child_nums.join(" + ")),
                    DerivedOp::Product => {
                        (child_syms.join(" \\times "), child_nums.join(" \\times "))
                    }
                    DerivedOp::Scale => {
                        let fac = factor.unwrap_or(1.0);
                        (
                            format!("{fac} \\times {}", child_syms.join(" \\times ")),
                            format!("{fac} \\times {}", child_nums.join(" \\times ")),
                        )
                    }
                    DerivedOp::OneMinus => (
                        format!("1 - ({})", child_syms.join(" + ")),
                        format!("1 - ({})", child_nums.join(" + ")),
                    ),
                    DerivedOp::Ratio if child_syms.len() == 2 => (
                        format!("\\frac{{{}}}{{{}}}", child_syms[0], child_syms[1]),
                        format!("\\frac{{{}}}{{{}}}", child_nums[0], child_nums[1]),
                    ),
                    DerivedOp::LinearPlusQuadrature if !child_syms.is_empty() => {
                        let quad_s = child_syms[1..]
                            .iter()
                            .map(|s| format!("({s})^{{2}}"))
                            .collect::<Vec<_>>()
                            .join(" + ");
                        let quad_n = child_nums[1..]
                            .iter()
                            .map(|s| format!("{s}^{{2}}"))
                            .collect::<Vec<_>>()
                            .join(" + ");
                        (
                            format!("{} + \\sqrt{{{quad_s}}}", child_syms[0]),
                            format!("{} + \\sqrt{{{quad_n}}}", child_nums[0]),
                        )
                    }
                    DerivedOp::Sqrt if child_syms.len() == 1 => (
                        format!("\\sqrt{{{}}}", child_syms[0]),
                        format!("\\sqrt{{{}}}", child_nums[0]),
                    ),
                    _ => (child_syms.join(", "), child_nums.join(", ")),
                };
                (
                    sym,
                    format!("{s_expr} = {n_expr} = {}", format_val_latex(*value, *unit)),
                )
            }
            Self::Interpolated {
                pack_id,
                edition,
                entry_id,
                method,
                axis,
                query,
                scale,
                t,
                lower,
                upper,
                pchip_slopes,
                value_space,
                unit,
                value,
                symbol,
            } => {
                let sym = symbol.clone().unwrap_or_else(|| {
                    format!(
                        "\\text{{{}}}",
                        escape_latex(&format_entry_label(pack_id, edition, entry_id))
                    )
                });
                let m_str = match method {
                    InterpMethod::Pchip if pchip_slopes.is_some() => "pchip",
                    InterpMethod::Pchip => "linear (pchip <3-node fallback)",
                    InterpMethod::Linear => "linear",
                    InterpMethod::None => "none",
                };
                let sc_str = match scale {
                    AxisScale::Log => "log",
                    AxisScale::Linear => "linear",
                };
                let lhs = format!("{sym}(\\text{{{}}} = {query})", escape_latex(axis));
                let is_linear_space = matches!(value_space, Some(ValueSpace::Linear))
                    || (value_space.is_none() && (lower.value() <= 0.0 || upper.value() <= 0.0));
                let rhs = if is_linear_space {
                    format!(
                        "(1 - {t:.6})\\times {} + {t:.6}\\times {} \\;(\\text{{{m_str}, {sc_str}}};\\;t={t:.6}) = {}",
                        lower.value(),
                        upper.value(),
                        format_val_latex(*value, *unit)
                    )
                } else if *method == InterpMethod::Pchip {
                    if let Some((d0, d1)) = pchip_slopes {
                        let y0 = lower.value();
                        let y1 = upper.value();
                        let params_tex = match (lower.coord(axis), upper.coord(axis)) {
                            (Some(x0), Some(x1)) => {
                                match (axis_transform(*scale, x0), axis_transform(*scale, x1)) {
                                    (Ok(u0), Ok(u1)) => {
                                        let h = u1 - u0;
                                        format!(
                                            "x_0={x0},\\;x_1={x1},\\;t={t:.6},\\;h={h:.6},\\;d_0={d0:.6},\\;d_1={d1:.6}"
                                        )
                                    }
                                    _ => format!(
                                        "x_0={x0},\\;x_1={x1},\\;t={t:.6},\\;d_0={d0:.6},\\;d_1={d1:.6}"
                                    ),
                                }
                            }
                            _ => format!("t={t:.6},\\;d_0={d0:.6},\\;d_1={d1:.6}"),
                        };
                        format!(
                            "\\exp\\!\\left(h_{{00}}(t)\\ln {y0} + h_{{10}}(t)\\,h\\,d_0 + h_{{01}}(t)\\ln {y1} + h_{{11}}(t)\\,h\\,d_1\\right) \\quad (\\text{{{m_str}, {sc_str}}};\\;{params_tex}) = {}",
                            format_val_latex(*value, *unit)
                        )
                    } else {
                        format!(
                            "\\exp\\!\\left((1 - {t:.6})\\ln {} + {t:.6}\\ln {}\\right) \\;(\\text{{{m_str}, {sc_str}}};\\;t={t:.6}) = {}",
                            lower.value(),
                            upper.value(),
                            format_val_latex(*value, *unit)
                        )
                    }
                } else {
                    format!(
                        "\\exp\\!\\left((1 - {t:.6})\\ln {} + {t:.6}\\ln {}\\right) \\;(\\text{{{m_str}, {sc_str}}};\\;t={t:.6}) = {}",
                        lower.value(),
                        upper.value(),
                        format_val_latex(*value, *unit)
                    )
                };
                (lhs, rhs)
            }
            Self::Product {
                factors,
                unit,
                value,
            } => {
                let mut symbol_labels: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
                for f in factors {
                    let sym = match &f.node {
                        Self::Transcribed {
                            symbol: Some(s), ..
                        }
                        | Self::Derived {
                            symbol: Some(s), ..
                        }
                        | Self::Interpolated {
                            symbol: Some(s), ..
                        } => Some(s.as_str()),
                        _ => None,
                    };
                    if let Some(s) = sym {
                        symbol_labels.entry(s).or_default().insert(f.label.as_str());
                    }
                }
                let sym_parts: Vec<String> = factors
                    .iter()
                    .map(|f| {
                        let base = match &f.node {
                            Self::Transcribed {
                                symbol: Some(s), ..
                            }
                            | Self::Derived {
                                symbol: Some(s), ..
                            }
                            | Self::Interpolated {
                                symbol: Some(s), ..
                            } if symbol_labels
                                .get(s.as_str())
                                .is_some_and(|labels| labels.len() == 1) =>
                            {
                                s.clone()
                            }
                            _ => format!("\\text{{{}}}", escape_latex(&f.label)),
                        };
                        if f.power == 1 {
                            base
                        } else {
                            format!("({base})^{{{}}}", f.power)
                        }
                    })
                    .collect();
                let num_parts: Vec<String> = factors
                    .iter()
                    .map(|f| {
                        let v = f.node.value();
                        if f.power == 1 {
                            format!("{v}")
                        } else if v < 0.0 {
                            format!("({v})^{{{}}}", f.power)
                        } else {
                            format!("{v}^{{{}}}", f.power)
                        }
                    })
                    .collect();
                (
                    sym_parts.join(" \\times "),
                    format!(
                        "{} = {}",
                        num_parts.join(" \\times "),
                        format_val_latex(*value, *unit)
                    ),
                )
            }
            Self::Sum { terms, unit, value } => {
                let sym_parts: Vec<String> =
                    terms.iter().map(|t| t.format_latex_expr().0).collect();
                let num_parts: Vec<String> =
                    terms.iter().map(|t| format!("{}", t.value())).collect();
                (
                    sym_parts.join(" + "),
                    format!(
                        "{} = {}",
                        num_parts.join(" + "),
                        format_val_latex(*value, *unit)
                    ),
                )
            }
            Self::UnitConversion {
                from,
                to,
                factor,
                inner,
                value,
            } => {
                let (inner_lhs, inner_rhs) = inner.format_latex_expr();
                if matches!(inner.as_ref(), Self::Interpolated { .. }) {
                    (
                        format!("{inner_lhs} \\times {factor}\\,\\mathrm{{{to}/{from}}}"),
                        format!(
                            "{inner_rhs} \\implies {}\\,\\mathrm{{{from}}} \\times {factor} = {}\\,\\mathrm{{{to}}}",
                            inner.value(),
                            value
                        ),
                    )
                } else {
                    (
                        format!("{inner_lhs} \\times {factor}\\,\\mathrm{{{to}/{from}}}"),
                        format!(
                            "{}\\,\\mathrm{{{from}}} \\times {factor} = {}\\,\\mathrm{{{to}}}",
                            inner.value(),
                            value
                        ),
                    )
                }
            }
            Self::GeneratorAnchor {
                sample,
                unit,
                value,
                ..
            } => (
                format!(
                    "\\sigma_{{\\mathrm{{gen}}}}(\\text{{{}}})",
                    escape_latex(sample)
                ),
                format_val_latex(*value, Some(*unit)),
            ),
            Self::Imported {
                pack_id,
                edition,
                entry_id,
                unit,
                value,
                ..
            } => (
                format!(
                    "\\text{{{}}}",
                    escape_latex(&format_entry_label(pack_id, edition, entry_id))
                ),
                format_val_latex(*value, *unit),
            ),
            Self::Override {
                sample,
                unit,
                value,
                ..
            } => (
                format!(
                    "\\sigma_{{\\mathrm{{eff}}}}(\\text{{{}}})",
                    escape_latex(sample)
                ),
                format!(
                    "{}\\;\\text{{(override)}}",
                    format_val_latex(*value, Some(*unit))
                ),
            ),
            Self::Literal {
                label,
                unit_label,
                value,
                ..
            } => {
                let rhs = match unit_label {
                    Some(u) => format!("{value}\\,\\text{{{}}}", escape_latex(u)),
                    None => format!("{value}"),
                };
                (format!("\\text{{{}}}", escape_latex(label)), rhs)
            }
        }
    }

    fn is_non_leaf_factor(&self) -> bool {
        match self {
            Self::Interpolated { .. }
            | Self::Sum { .. }
            | Self::Product { .. }
            | Self::Override { .. } => true,
            Self::Derived { inputs, .. } => !inputs.is_empty(),
            Self::UnitConversion { inner, .. } => inner.is_non_leaf_factor(),
            Self::Transcribed { .. }
            | Self::GeneratorAnchor { .. }
            | Self::Imported { .. }
            | Self::Literal { .. } => false,
        }
    }

    fn collect_product_sub_plain_eqs(&self, out: &mut Vec<(String, String)>) {
        if let Self::Product { factors, .. } = self {
            for f in factors {
                if f.node.is_non_leaf_factor() {
                    f.node.collect_product_sub_plain_eqs(out);
                    let pair = f.node.format_plain_expr();
                    if !out.contains(&pair) {
                        out.push(pair);
                    }
                }
            }
        } else if let Self::UnitConversion { inner, .. } = self {
            inner.collect_product_sub_plain_eqs(out);
        }
    }

    fn collect_product_sub_latex_eqs(&self, out: &mut Vec<(String, String)>) {
        if let Self::Product { factors, .. } = self {
            for f in factors {
                if f.node.is_non_leaf_factor() {
                    f.node.collect_product_sub_latex_eqs(out);
                    let pair = f.node.format_latex_expr();
                    if !out.contains(&pair) {
                        out.push(pair);
                    }
                }
            }
        } else if let Self::UnitConversion { inner, .. } = self {
            inner.collect_product_sub_latex_eqs(out);
        }
    }
}

/// Structured uncertainty breakdown accompanying an [`ExplainReport`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UncDerivation {
    pub total_rule: TotalRule,
    pub total_down_rel: f64,
    pub total_up_rel: f64,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub components: BTreeMap<String, (f64, f64, Option<String>)>,
}

impl UncDerivation {
    pub fn from_theory_unc(unc: &TheoryUnc, notes: Vec<String>) -> Result<Self> {
        let tot = unc.total()?;
        let mut components = BTreeMap::new();
        for (name, c) in &unc.components {
            components.insert(name.clone(), (c.down, c.up, c.correlation.clone()));
        }
        Ok(Self {
            total_rule: unc.total_rule,
            total_down_rel: tot.down,
            total_up_rel: tot.up,
            notes,
            components,
        })
    }
}

/// Complete, self-verifying provenance and mathematical explanation report.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainReport {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqrt_s_tev: Option<f64>,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<XsecUnit>,
    pub derivation: Derivation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unc: Option<UncDerivation>,
    #[serde(default)]
    pub sources: BTreeMap<String, SourceEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_sha256: Option<String>,
    #[serde(default)]
    pub locked_packs: BTreeMap<String, LockedPackRef>,
    pub check_recomputed: f64,
    pub check_exact: bool,
}

#[derive(Serialize)]
struct ExplainReportJson<'a> {
    schema: &'static str,
    #[serde(flatten)]
    report: &'a ExplainReport,
}

impl ExplainReport {
    /// Construct an [`ExplainReport`], automatically running [`Derivation::recompute_value`]
    /// to verify internal consistency between leaf values and final value.
    #[allow(clippy::too_many_arguments)]
    pub fn from_derivation(
        title: impl Into<String>,
        sqrt_s_tev: Option<f64>,
        derivation: Derivation,
        unc: Option<UncDerivation>,
        sources: BTreeMap<String, SourceEntry>,
        lock_sha256: Option<String>,
        locked_packs: BTreeMap<String, LockedPackRef>,
    ) -> Result<Self> {
        let value = derivation.value();
        let unit = derivation.unit();
        let check_recomputed = derivation.recompute_value()?;
        let denom = value.abs().max(check_recomputed.abs()).max(1e-30);
        let rel_diff = (check_recomputed - value).abs() / denom;
        let check_exact = rel_diff <= 1e-12;
        Ok(Self {
            title: title.into(),
            sqrt_s_tev,
            value,
            unit,
            derivation,
            unc,
            sources,
            lock_sha256,
            locked_packs,
            check_recomputed,
            check_exact,
        })
    }

    /// Render a human-readable plain-text audit explanation with equation, LaTeX line,
    /// aligned variable/value/origin table, uncertainty summary, recomputed check, and sources.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let energy_tag = self
            .sqrt_s_tev
            .map(|e| format!(" ({e} TeV)"))
            .unwrap_or_default();
        let _ = writeln!(
            &mut out,
            "{}{energy_tag} = {}",
            self.title,
            format_val_with_unit(self.value, self.unit)
        );
        if let Some(sha) = &self.lock_sha256 {
            let _ = writeln!(&mut out, "lock_sha256: {sha}");
        }

        let mut sub_plain = Vec::new();
        self.derivation
            .collect_product_sub_plain_eqs(&mut sub_plain);
        for (sub_lhs, sub_rhs) in &sub_plain {
            let _ = writeln!(&mut out, "sub-equation: {sub_lhs} = {sub_rhs}");
        }
        let (plain_lhs, plain_rhs) = self.derivation.format_plain_expr();
        let _ = writeln!(&mut out, "equation: {plain_lhs} = {plain_rhs}");

        let (tex_lhs, tex_rhs) = self.derivation.format_latex_expr();
        let _ = writeln!(&mut out, "LaTeX: {tex_lhs} = {tex_rhs}");

        let mut rows = Vec::new();
        self.derivation.collect_variables(&mut rows);
        if !rows.is_empty() {
            let w_var = rows
                .iter()
                .map(|r| r.variable.len())
                .max()
                .unwrap_or(0)
                .max("variable".len());
            let w_val = rows
                .iter()
                .map(|r| r.value.len())
                .max()
                .unwrap_or(0)
                .max("value".len());
            out.push('\n');
            let _ = writeln!(
                &mut out,
                "{:<w_var$}  {:<w_val$}  origin",
                "variable", "value"
            );
            let _ = writeln!(
                &mut out,
                "{}  {}  ------",
                "-".repeat(w_var),
                "-".repeat(w_val)
            );
            for r in &rows {
                let _ = writeln!(
                    &mut out,
                    "{:<w_var$}  {:<w_val$}  {}",
                    r.variable, r.value, r.origin
                );
            }
        }

        if let Some(u) = &self.unc {
            out.push('\n');
            let _ = writeln!(
                &mut out,
                "uncertainty: +{:.2}% / -{:.2}% (total_rule={})",
                u.total_up_rel * 100.0,
                u.total_down_rel * 100.0,
                total_rule_label(u.total_rule)
            );
            for (name, (dn, up, corr)) in &u.components {
                let corr_tag = corr
                    .as_deref()
                    .map(|c| format!(" [corr={c}]"))
                    .unwrap_or_default();
                let _ = writeln!(
                    &mut out,
                    "  - {name}: +{:.2}% / -{:.2}%{corr_tag}",
                    up * 100.0,
                    dn * 100.0
                );
            }
            for note in &u.notes {
                let _ = writeln!(&mut out, "  note: {note}");
            }
        }

        let denom = self.value.abs().max(self.check_recomputed.abs()).max(1e-30);
        let rel_diff = (self.check_recomputed - self.value).abs() / denom;
        let bit_exact = self.check_recomputed.to_bits() == self.value.to_bits()
            || (self.check_recomputed == 0.0 && self.value == 0.0);
        let status = if !self.check_exact {
            "DRIFT"
        } else if bit_exact {
            "EXACT"
        } else {
            "OK"
        };
        out.push('\n');
        let _ = writeln!(
            &mut out,
            "check: recomputed = {} ({status}, rel_diff={rel_diff:.2e})",
            format_val_with_unit(self.check_recomputed, self.unit)
        );

        let mut missing_locs = Vec::new();
        self.derivation
            .collect_missing_locator_packs(&mut missing_locs);
        missing_locs.sort();
        missing_locs.dedup();

        if !self.sources.is_empty() || !missing_locs.is_empty() || !self.locked_packs.is_empty() {
            out.push('\n');
            let _ = writeln!(&mut out, "sources:");
            for src in self.sources.values() {
                let mut meta = Vec::new();
                if let Some(k) = src.kind {
                    meta.push(format!("kind={}", source_kind_str(k)));
                }
                if let Some(doi) = &src.doi {
                    meta.push(format!("doi:{doi}"));
                }
                if let Some(arxiv) = &src.arxiv {
                    meta.push(format!("arXiv:{arxiv}"));
                }
                if let Some(url) = src.url.as_deref().or(src.see_also.as_deref()) {
                    meta.push(url.to_string());
                }
                if let Some(rev) = &src.revision {
                    meta.push(format!("rev={rev}"));
                }
                if let Some(acc) = &src.accessed {
                    meta.push(format!("accessed={acc}"));
                }
                if let Some(lic) = &src.license {
                    meta.push(format!("license={lic}"));
                }
                if meta.is_empty() {
                    let _ = writeln!(&mut out, "  - {}", src.key);
                } else {
                    let _ = writeln!(&mut out, "  - {} ({})", src.key, meta.join(", "));
                }
            }
            for (pack_id, entry_id) in &missing_locs {
                let _ = writeln!(
                    &mut out,
                    "  - {entry_id}: {}",
                    missing_locator_note(pack_id)
                );
            }
            for (pack_ed, pref) in &self.locked_packs {
                let short = &pref.sha256[..pref.sha256.len().min(12)];
                let _ = writeln!(
                    &mut out,
                    "  - pack {pack_ed} [license={}, sha256={short}]",
                    pref.license
                );
            }
        }

        out
    }

    /// Render a `pdflatex`-ready LaTeX derivation (`align*` equation block + `tabular` variable table).
    pub fn render_latex(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "% {}", self.title.replace('\n', " "));
        if let Some(sha) = &self.lock_sha256 {
            let _ = writeln!(&mut out, "% lock_sha256: {sha}");
        }
        write_align_block(&mut out, &self.derivation);

        let mut rows = Vec::new();
        self.derivation.collect_variables(&mut rows);
        if !rows.is_empty() {
            out.push('\n');
            write_var_tabular(&mut out, &rows);
        }
        out
    }

    /// Build a verified [`ExplainReport`] directly from a [`crate::unc::ProcessSumResult`].
    pub fn from_process_sum(
        title: impl Into<String>,
        sqrt_s_tev: Option<f64>,
        sum: crate::unc::ProcessSumResult,
        sources: BTreeMap<String, SourceEntry>,
        lock_sha256: Option<String>,
        packs: BTreeMap<String, LockedPackRef>,
    ) -> Result<Self> {
        Self::from_derivation(
            title,
            sqrt_s_tev,
            sum.derivation,
            Some(sum.unc_derivation),
            sources,
            lock_sha256,
            packs,
        )
    }

    /// Render a `pdflatex`-ready LaTeX appendix subsection block (`\subsubsection*{...}` +
    /// `\begin{align*}` + `booktabs` wrapped `\begin{tabular}` + uncertainty summary + `\cite{...}` keys
    /// matching [`crate::export::bib::bibtex_cite_key`]) ready for embedding in
    /// `hep-xsec table --provenance-appendix`.
    pub fn render_latex_appendix_block(&self) -> String {
        let mut out = String::new();
        let energy_suffix = self
            .sqrt_s_tev
            .map(|e| format!(" ({e}~TeV)"))
            .unwrap_or_default();
        let _ = writeln!(
            &mut out,
            "\\subsubsection*{{{}{energy_suffix}}}",
            escape_latex_wrappable(&self.title)
        );
        if let Some(sha) = &self.lock_sha256 {
            let _ = writeln!(&mut out, "% lock_sha256: {sha}");
        }

        write_align_block(&mut out, &self.derivation);

        let mut rows = Vec::new();
        self.derivation.collect_variables(&mut rows);
        if !rows.is_empty() {
            out.push('\n');
            write_var_tabular(&mut out, &rows);
        }

        if let Some(u) = &self.unc {
            out.push('\n');
            let _ = writeln!(
                &mut out,
                "\\noindent\\textbf{{Uncertainty:}} $+{:.2}\\% / -{:.2}\\%$ (\\texttt{{{}}}).",
                u.total_up_rel * 100.0,
                u.total_down_rel * 100.0,
                total_rule_label(u.total_rule)
            );
            if !u.notes.is_empty() {
                let escaped_notes: Vec<String> =
                    u.notes.iter().map(|n| escape_latex_wrappable(n)).collect();
                let _ = writeln!(
                    &mut out,
                    "\\noindent\\textbf{{Notes:}} {}.",
                    escaped_notes.join("; ")
                );
            }
        }

        let cite_keys = self.collect_appendix_cite_keys();
        if !cite_keys.is_empty() {
            out.push('\n');
            let joined = cite_keys.into_iter().collect::<Vec<_>>().join(",");
            let _ = writeln!(
                &mut out,
                "\\noindent\\textbf{{References:}} \\cite{{{joined}}}."
            );
        }

        out
    }

    fn collect_appendix_cite_keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for k in self.sources.keys() {
            if !k.trim().is_empty() {
                keys.insert(bibtex_cite_key(k));
            }
        }
        collect_non_pack_source_keys(&self.derivation, &mut keys);
        keys
    }

    /// Serialize this explanation report to pretty-printed JSON with `"schema": "xsec-explain/unstable"`.
    pub fn render_json(&self) -> Result<String> {
        let wrapped = ExplainReportJson {
            schema: "xsec-explain/unstable",
            report: self,
        };
        Ok(serde_json::to_string_pretty(&wrapped)?)
    }
}

struct VarRow {
    variable: String,
    value: String,
    origin: String,
}

fn write_align_block(out: &mut String, deriv: &Derivation) {
    let mut eqs = Vec::new();
    deriv.collect_product_sub_latex_eqs(&mut eqs);
    eqs.push(deriv.format_latex_expr());

    let single_short = eqs.len() == 1 && eqs[0].0.len() + eqs[0].1.len() <= 72;
    let mut lines: Vec<String> = Vec::new();
    if single_short {
        lines.push(format!("{} &= {}", eqs[0].0, eqs[0].1));
    } else {
        for (lhs, rhs) in eqs {
            push_wrapped_align_eq(&mut lines, &lhs, &rhs);
        }
    }

    let _ = writeln!(out, "\\begin{{align*}}");
    for (idx, line) in lines.iter().enumerate() {
        if idx + 1 < lines.len() {
            let _ = writeln!(out, "  {line} \\\\");
        } else {
            let _ = writeln!(out, "  {line}");
        }
    }
    let _ = writeln!(out, "\\end{{align*}}");
}

fn push_wrapped_align_eq(lines: &mut Vec<String>, lhs: &str, rhs: &str) {
    // Use 0-width left column (`&lhs` / `&\quad = rhs`) so `align*` width is
    // `max(single_line_width)` instead of `max(lhs) + max(rhs)`, preventing
    // `Overfull \hbox` in default-geometry `article` (`\textwidth = 345 pt`).
    push_wrapped_math_chain(lines, "&", "&\\quad ", lhs, 68);

    // Split top-level ` = ` and ` \implies ` segments cleanly, and separate trailing parenthesized
    // interpolation metadata (` \quad (...)` or ` \;(...)`) onto its own indented line.
    for (idx, part) in rhs.split(" \\implies ").enumerate() {
        let prefix = if idx == 0 {
            "&\\quad = "
        } else {
            "&\\quad \\implies "
        };
        let eq_parts: Vec<&str> = part.split(" = ").collect();
        for (j, eq_p) in eq_parts.into_iter().enumerate() {
            let pfx = if j == 0 { prefix } else { "&\\quad = " };
            if let Some(meta_pos) = eq_p.find(" \\quad (").or_else(|| eq_p.find(" \\;(")) {
                let main_part = eq_p[..meta_pos].trim();
                let meta_part = eq_p[meta_pos..].trim();
                let meta_clean = meta_part
                    .strip_prefix("\\quad ")
                    .or_else(|| meta_part.strip_prefix("\\;"))
                    .unwrap_or(meta_part);
                push_wrapped_math_chain(lines, pfx, "&\\qquad ", main_part, 72);
                push_wrapped_meta_line(lines, meta_clean);
            } else {
                push_wrapped_math_chain(lines, pfx, "&\\qquad ", eq_p.trim(), 72);
            }
        }
    }
}

fn push_wrapped_math_chain(
    lines: &mut Vec<String>,
    prefix: &str,
    cont_prefix: &str,
    expr: &str,
    max_len: usize,
) {
    // Wrap long `\times`-separated chains so wide products fit comfortably inside default `article`.
    if expr.len() > max_len && expr.contains(" \\times ") && !expr.contains("\\left(") {
        let mut current = String::from(prefix);
        for (idx, tok) in expr.split(" \\times ").enumerate() {
            if idx == 0 {
                current.push_str(tok);
            } else if current.len() + tok.len() + 8 > max_len {
                lines.push(current);
                current = format!("{cont_prefix}\\times {tok}");
            } else {
                current.push_str(" \\times ");
                current.push_str(tok);
            }
        }
        lines.push(current);
    } else {
        lines.push(format!("{prefix}{expr}"));
    }
}

fn push_wrapped_meta_line(lines: &mut Vec<String>, meta: &str) {
    // Split long PCHIP metadata tuples across lines while preserving `x_0=...,x_1=...,t=...,h=...,d_0=...`
    // verbatim on a single line so both human readers and default-geometry `article` stay under 345 pt.
    if meta.len() > 75 {
        if let Some(semi) = meta.find(";\\;") {
            let head = &meta[..semi + 3];
            let tail = &meta[semi + 3..];
            lines.push(format!("&\\qquad {head}"));
            if let Some(d1_pos) = tail.find(",\\;d_1=") {
                lines.push(format!("&\\qquad\\quad {}", &tail[..d1_pos + 3]));
                lines.push(format!("&\\qquad\\quad {}", &tail[d1_pos + 3..]));
            } else {
                lines.push(format!("&\\qquad\\quad {tail}"));
            }
            return;
        }
    }
    lines.push(format!("&\\qquad {meta}"));
}

fn write_var_tabular(out: &mut String, rows: &[VarRow]) {
    let _ = writeln!(
        out,
        "\\noindent\\begin{{tabular}}{{@{{}}p{{0.29\\linewidth}}p{{0.20\\linewidth}}p{{0.41\\linewidth}}@{{}}}}"
    );
    let _ = writeln!(out, "\\toprule");
    let _ = writeln!(out, "Variable & Value & Origin \\\\");
    let _ = writeln!(out, "\\midrule");
    for r in rows {
        let _ = writeln!(
            out,
            "{{\\raggedright {}}} & {{\\raggedright {}}} & {{\\raggedright {}}} \\\\",
            escape_latex_wrappable(&r.variable),
            escape_latex_wrappable(&r.value),
            escape_latex_wrappable(&r.origin)
        );
    }
    let _ = writeln!(out, "\\bottomrule");
    let _ = writeln!(out, "\\end{{tabular}}");
}

/// Escape LaTeX special characters AND insert `\allowbreak` break points inside long identifiers
/// and 64-hex SHA digests so wrapped `p{...}` columns never produce `Overfull \hbox` warnings.
fn escape_latex_wrappable(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 32);
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Detect contiguous lowercase hex runs of length >= 32 (e.g. 64-hex SHA-256 digests) and
        // emit them in 16-char `\texttt{...}` chunks separated by `\allowbreak`.
        if bytes[i].is_ascii_hexdigit() && !bytes[i].is_ascii_uppercase() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() && !bytes[i].is_ascii_uppercase()
            {
                i += 1;
            }
            let run = &raw[start..i];
            if run.len() >= 32 {
                for (c_idx, chunk) in run.as_bytes().chunks(16).enumerate() {
                    if c_idx > 0 {
                        out.push_str("\\allowbreak{}");
                    }
                    let chunk_str = std::str::from_utf8(chunk).unwrap_or("");
                    out.push_str("\\texttt{");
                    out.push_str(chunk_str);
                    out.push('}');
                }
            } else {
                out.push_str(run);
            }
            continue;
        }
        // Take next UTF-8 character.
        let ch = raw[i..].chars().next().unwrap();
        i += ch.len_utf8();
        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        out.push_str(&escape_latex(s));
        if matches!(ch, '_' | ':' | '@' | '/' | '(') {
            out.push_str("\\allowbreak{}");
        }
    }
    out
}

fn matching_scheme_str(m: MatchingScheme) -> &'static str {
    match m {
        MatchingScheme::None => "none",
        MatchingScheme::Mlm => "mlm",
        MatchingScheme::Fxfx => "fxfx",
        MatchingScheme::Ckkw => "ckkw",
        MatchingScheme::Unknown => "unknown",
    }
}

fn missing_locator_note(pack_id: &str) -> String {
    if pack_id.is_empty() {
        "locator: not recorded".to_string()
    } else {
        format!("locator: not recorded in pack '{pack_id}'")
    }
}

fn format_entry_label(pack_id: &str, edition: &str, entry_id: &str) -> String {
    if pack_id.is_empty() {
        return entry_id.to_string();
    }
    let slug = entry_id.split_once(':').map(|(_, s)| s).unwrap_or(entry_id);
    if edition.is_empty() {
        format!("{pack_id}:{slug}")
    } else {
        format!("{pack_id}@{edition}:{slug}")
    }
}

fn format_val_with_unit(val: f64, unit: Option<XsecUnit>) -> String {
    match unit {
        Some(u) => format!("{val} {u}"),
        None => format!("{val}"),
    }
}

fn format_val_latex(val: f64, unit: Option<XsecUnit>) -> String {
    match unit {
        Some(u) => format!("{val}\\,\\mathrm{{{u}}}"),
        None => format!("{val}"),
    }
}

fn total_rule_label(rule: TotalRule) -> &'static str {
    match rule {
        TotalRule::Quadrature => "quadrature",
        TotalRule::Linear => "linear",
        TotalRule::Envelope => "envelope",
        TotalRule::Given => "given",
    }
}

fn derived_op_str(op: DerivedOp) -> &'static str {
    match op {
        DerivedOp::Sum => "sum",
        DerivedOp::Product => "product",
        DerivedOp::Scale => "scale",
        DerivedOp::OneMinus => "one_minus",
        DerivedOp::Ratio => "ratio",
        DerivedOp::LinearPlusQuadrature => "linear_plus_quadrature",
        DerivedOp::Sqrt => "sqrt",
    }
}

fn source_kind_str(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Paper => "paper",
        SourceKind::Report => "report",
        SourceKind::Twiki => "twiki",
        SourceKind::Database => "database",
        SourceKind::GeneratorLog => "generator_log",
        SourceKind::Private => "private",
    }
}

fn axis_transform(scale: AxisScale, x: f64) -> Result<f64> {
    match scale {
        AxisScale::Log => {
            if !x.is_finite() || x <= 0.0 {
                return Err(XsecError::InvalidValue {
                    field: "axis_coordinate",
                    value: x,
                    reason: "log-scaled axis requires strictly positive coordinate",
                });
            }
            Ok(libm::log(x))
        }
        AxisScale::Linear => {
            if !x.is_finite() {
                return Err(XsecError::InvalidValue {
                    field: "axis_coordinate",
                    value: x,
                    reason: "axis coordinate must be finite",
                });
            }
            Ok(x)
        }
    }
}

fn pow_i32(base: f64, exp: i32) -> Result<f64> {
    if exp == 0 {
        return Ok(1.0);
    }
    if exp == 1 {
        return Ok(base);
    }
    if exp < 0 && base == 0.0 {
        return Err(XsecError::InvalidValue {
            field: "factor_power",
            value: base,
            reason: "cannot raise zero to a negative power",
        });
    }
    let abs_exp = exp.unsigned_abs();
    let mut acc = 1.0_f64;
    let mut b = base;
    let mut e = abs_exp;
    while e > 0 {
        if (e & 1) != 0 {
            acc *= b;
        }
        e >>= 1;
        if e > 0 {
            b *= b;
        }
    }
    let out = if exp < 0 { 1.0 / acc } else { acc };
    if !out.is_finite() {
        return Err(XsecError::InvalidValue {
            field: "factor_power",
            value: out,
            reason: "factor power overflowed finite f64 range",
        });
    }
    Ok(out)
}

#[inline]
fn hermite_basis(t: f64) -> (f64, f64, f64, f64) {
    let t2 = t * t;
    let t3 = t2 * t;
    let h00 = 2.0 * t3 - 3.0 * t2 + 1.0;
    let h10 = t3 - 2.0 * t2 + t;
    let h01 = -2.0 * t3 + 3.0 * t2;
    let h11 = t3 - t2;
    (h00, h10, h01, h11)
}

fn collect_non_pack_source_keys(deriv: &Derivation, out: &mut BTreeSet<String>) {
    match deriv {
        Derivation::Override { source, .. } => {
            let trimmed = source.trim();
            if !trimmed.is_empty() && trimmed != "override" {
                out.insert(bibtex_cite_key(trimmed));
            }
        }
        Derivation::GeneratorAnchor { source, .. } => {
            let trimmed = source.trim();
            if !trimmed.is_empty() && trimmed != "generator" {
                out.insert(bibtex_cite_key(trimmed));
            }
        }
        Derivation::Transcribed {
            pack_id,
            source_key,
            ..
        } if pack_id.is_empty() => {
            let trimmed = source_key.trim();
            if !trimmed.is_empty() {
                out.insert(bibtex_cite_key(trimmed));
            }
        }
        Derivation::Product { factors, .. } => {
            for f in factors {
                collect_non_pack_source_keys(&f.node, out);
            }
        }
        Derivation::Sum { terms, .. } => {
            for t in terms {
                collect_non_pack_source_keys(t, out);
            }
        }
        Derivation::UnitConversion { inner, .. } => collect_non_pack_source_keys(inner, out),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "bundled-packs")]
    use crate::export::bib::{bibtex_cite_key, cited_keys};
    use crate::interp::Grid1D;
    use crate::process::{AxisSpec, GridDatum};
    use crate::units::CrossSection;

    #[test]
    fn pchip_derivation_displays_explicit_hermite_formula_and_recomputes() {
        let grid = Grid1D::new(
            AxisSpec {
                name: "m_phi".to_string(),
                unit: Some("GeV".to_string()),
                scale: AxisScale::Linear,
            },
            InterpMethod::Pchip,
            vec![100.0, 200.0, 300.0, 400.0, 500.0],
            vec![10.0, 4.0, 1.8, 0.9, 0.5]
                .into_iter()
                .map(|v| GridDatum {
                    xsec: CrossSection::from_pb(v).unwrap(),
                    unc: TheoryUnc::zero(),
                })
                .collect(),
        )
        .unwrap();

        let eval = grid.eval("test_proc", 250.0).unwrap();
        assert!(!eval.exact_node);
        assert!(eval.provenance.recompute_value().is_ok());

        let rep = ExplainReport::from_derivation(
            "test_proc_250",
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
        assert!(
            txt.contains("h00(t)*ln(4) + h10(t)*h*d0 + h01(t)*ln(1.8) + h11(t)*h*d1"),
            "missing explicit Hermite formula in text:\n{txt}"
        );
        assert!(txt.contains("x0=200, x1=300, t=0.500000, h=100.000000, d0="));
        assert!(txt.contains("d1="));

        let tex = rep.render_latex();
        assert!(
            tex.contains(
                "h_{00}(t)\\ln 4 + h_{10}(t)\\,h\\,d_0 + h_{01}(t)\\ln 1.8 + h_{11}(t)\\,h\\,d_1"
            ),
            "missing explicit Hermite formula in LaTeX:\n{tex}"
        );
        assert!(tex.contains("x_0=200,\\;x_1=300,\\;t=0.500000,\\;h=100.000000,\\;d_0="));
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn appendix_block_has_subsubsection_booktabs_and_matching_cite_keys() {
        let reg = crate::bundled_registry().unwrap();
        let manifest = crate::AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTTo2L2Nu_Run3_22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSec Analyzer", matching = "none" }

[[sample]]
name = "TT_Override_100pct"
process = "lhc-top:ttbar"
generator = { xsec_pb = 923.6, source = "GenXSec Analyzer", matching = "none" }

[[override]]
sample = "TT_Override_100pct"
set = { xsec_pb = 100.0 }
reason = "ARC #1 benchmark 100%"
source = "AN 2026-001"
"#,
        )
        .unwrap();
        let lock = crate::build_lock(&manifest, &reg, crate::LockOptions::new())
            .unwrap()
            .lock;
        let all_bib_keys = cited_keys(&lock);

        for sname in ["TTTo2L2Nu_Run3_22EE", "TT_Override_100pct"] {
            let rep = lock.payload.samples[sname]
                .explain(&lock, Some(&reg))
                .unwrap();
            let block = rep.render_latex_appendix_block();
            assert!(block.contains("\\subsubsection*{"));
            assert!(block.contains("\\begin{align*}"));
            assert!(block.contains("\\begin{tabular}{"));
            assert!(block.contains("p{0.41\\linewidth}"));
            assert!(block.contains("\\toprule"));
            assert!(block.contains("\\midrule"));
            assert!(block.contains("\\bottomrule"));
            assert!(block.contains("\\cite{"));
            // Verify every cited key in the appendix block exists in `cited_keys(&lock)`.
            let cite_start = block.find("\\cite{").unwrap() + "\\cite{".len();
            let cite_end = cite_start + block[cite_start..].find('}').unwrap();
            for key in block[cite_start..cite_end].split(',') {
                assert!(
                    all_bib_keys.contains(key),
                    "appendix key '{key}' missing from lock BibTeX keys {all_bib_keys:?}"
                );
            }
            if sname == "TT_Override_100pct" {
                assert!(block.contains(&bibtex_cite_key("AN 2026-001")));
            }
        }
    }
}
