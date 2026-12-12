use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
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
                ..
            } => {
                if !t.is_finite() || !query.is_finite() {
                    return Err(XsecError::InvalidValue {
                        field: "interpolation_t",
                        value: *t,
                        reason: "interpolation parameter must be finite",
                    });
                }
                let v0 = lower.recompute_value()?;
                let v1 = upper.recompute_value()?;
                let computed = if v0 <= 0.0 || v1 <= 0.0 {
                    // Signed linear-in-sigma interpolation.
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
                    origin: format!("generator anchor ({source}, matching={matching:?}{inc_str})"),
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
                unit,
                value,
                symbol,
            } => {
                let sym = symbol
                    .clone()
                    .unwrap_or_else(|| format_entry_label(pack_id, edition, entry_id));
                let m_str = match method {
                    InterpMethod::Pchip if pchip_slopes.is_some() => "pchip",
                    InterpMethod::Pchip => "linear (pchip <4-node fallback)",
                    InterpMethod::Linear => "linear",
                    InterpMethod::None => "none",
                };
                let sc_str = match scale {
                    AxisScale::Log => "log",
                    AxisScale::Linear => "linear",
                };
                let lhs = format!("{sym}({axis}={query})");
                let rhs = if lower.value() <= 0.0 || upper.value() <= 0.0 {
                    format!(
                        "(1 - {t:.6}) * {} + {t:.6} * {} [{m_str}, {sc_str}] = {}",
                        lower.value(),
                        upper.value(),
                        format_val_with_unit(*value, *unit)
                    )
                } else if let Some((d0, d1)) = pchip_slopes {
                    format!(
                        "exp(H_pchip(ln({}), ln({}), t={t:.6}, d0={d0:.6}, d1={d1:.6})) [{m_str}, {sc_str}] = {}",
                        lower.value(),
                        upper.value(),
                        format_val_with_unit(*value, *unit)
                    )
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
                let (inner_lhs, _) = inner.format_plain_expr();
                (
                    format!("{inner_lhs} * ({factor} {to}/{from})"),
                    format!("{} {from} * {factor} = {} {to}", inner.value(), value),
                )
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
                        "\\mathrm{{{}}}",
                        escape_latex(&format_entry_label(pack_id, edition, entry_id))
                    )
                });
                let lhs = if coords.is_empty() {
                    sym
                } else {
                    let cs: Vec<String> = coords
                        .iter()
                        .map(|(k, v)| format!("\\mathrm{{{}}} = {v}", escape_latex(k)))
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
                        "\\mathrm{{{}}}",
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
                axis,
                query,
                t,
                lower,
                upper,
                pchip_slopes,
                unit,
                value,
                symbol,
                ..
            } => {
                let sym = symbol.clone().unwrap_or_else(|| {
                    format!(
                        "\\mathrm{{{}}}",
                        escape_latex(&format_entry_label(pack_id, edition, entry_id))
                    )
                });
                let lhs = format!("{sym}(\\mathrm{{{}}} = {query})", escape_latex(axis));
                let rhs = if lower.value() <= 0.0 || upper.value() <= 0.0 {
                    format!(
                        "(1 - {t:.6})\\times {} + {t:.6}\\times {} = {}",
                        lower.value(),
                        upper.value(),
                        format_val_latex(*value, *unit)
                    )
                } else if let Some((d0, d1)) = pchip_slopes {
                    format!(
                        "\\exp\\!\\left(H_{{\\mathrm{{PCHIP}}}}(\\ln {},\\,\\ln {},\\,t={t:.6},\\,d_0={d0:.6},\\,d_1={d1:.6})\\right) = {}",
                        lower.value(),
                        upper.value(),
                        format_val_latex(*value, *unit)
                    )
                } else {
                    format!(
                        "\\exp\\!\\left((1 - {t:.6})\\ln {} + {t:.6}\\ln {}\\right) = {}",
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
                            } => s.clone(),
                            _ => format!("\\mathrm{{{}}}", escape_latex(&f.label)),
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
                let (inner_lhs, _) = inner.format_latex_expr();
                (
                    format!("{inner_lhs} \\times {factor}\\,\\mathrm{{{to}/{from}}}"),
                    format!(
                        "{}\\,\\mathrm{{{from}}} \\times {factor} = {}\\,\\mathrm{{{to}}}",
                        inner.value(),
                        value
                    ),
                )
            }
            Self::GeneratorAnchor {
                sample,
                unit,
                value,
                ..
            } => (
                format!(
                    "\\sigma_{{\\mathrm{{gen}}}}(\\mathrm{{{}}})",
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
                    "\\mathrm{{{}}}",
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
                    "\\sigma_{{\\mathrm{{eff}}}}(\\mathrm{{{}}})",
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
                    Some(u) => format!("{value}\\,\\mathrm{{{}}}", escape_latex(u)),
                    None => format!("{value}"),
                };
                (format!("\\mathrm{{{}}}", escape_latex(label)), rhs)
            }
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
        let status = if self.check_exact { "EXACT" } else { "OK" };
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
        let (tex_lhs, tex_rhs) = self.derivation.format_latex_expr();
        let _ = writeln!(&mut out, "% {}", self.title.replace('\n', " "));
        if let Some(sha) = &self.lock_sha256 {
            let _ = writeln!(&mut out, "% lock_sha256: {sha}");
        }
        let _ = writeln!(&mut out, "\\begin{{align*}}");
        let _ = writeln!(&mut out, "  {tex_lhs} &= {tex_rhs}");
        let _ = writeln!(&mut out, "\\end{{align*}}");

        let mut rows = Vec::new();
        self.derivation.collect_variables(&mut rows);
        if !rows.is_empty() {
            out.push('\n');
            let _ = writeln!(&mut out, "\\begin{{tabular}}{{lll}}");
            let _ = writeln!(&mut out, "\\toprule");
            let _ = writeln!(&mut out, "Variable & Value & Origin \\\\");
            let _ = writeln!(&mut out, "\\midrule");
            for r in &rows {
                let _ = writeln!(
                    &mut out,
                    "{} & {} & {} \\\\",
                    escape_latex(&r.variable),
                    escape_latex(&r.value),
                    escape_latex(&r.origin)
                );
            }
            let _ = writeln!(&mut out, "\\bottomrule");
            let _ = writeln!(&mut out, "\\end{{tabular}}");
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

    /// Render a `pdflatex`-ready LaTeX appendix subsection block (`\begin{align*}` + variable/source table).
    pub fn render_latex_appendix_block(&self) -> String {
        self.render_latex()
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
