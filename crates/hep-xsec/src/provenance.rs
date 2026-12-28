mod expr;
mod report;

#[doc(hidden)]
pub use report::Variable;
pub use report::{ExplainReport, UncDerivation};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::interp::hermite;
use crate::process::{AxisScale, IncludeTag, InterpMethod};
use crate::sample::MatchingScheme;
use crate::units::XsecUnit;
use crate::util::{agrees_within, powi};

/// Largest relative difference allowed between a recorded value and the same value recomputed.
const ALGEBRAIC_REL_TOL: f64 = 1e-12;
/// Maximum relative tolerance for interpolated derivations.
const INTERPOLATED_REL_TOL: f64 = 1e-6;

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

impl SourceKind {
    /// Canonical string identifier used in serialized files, reports, CLI output, and Python.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Paper => "paper",
            Self::Report => "report",
            Self::Twiki => "twiki",
            Self::Database => "database",
            Self::GeneratorLog => "generator_log",
            Self::Private => "private",
        }
    }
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

impl DerivedOp {
    /// Canonical string identifier used in serialized files, reports, CLI output, and Python.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sum => "sum",
            Self::Product => "product",
            Self::Scale => "scale",
            Self::OneMinus => "one_minus",
            Self::Ratio => "ratio",
            Self::LinearPlusQuadrature => "linear_plus_quadrature",
            Self::Sqrt => "sqrt",
        }
    }

    /// Combine the inputs of a derived entry. `recorded` is only quoted in errors.
    fn apply(self, inputs: &[f64], factor: Option<f64>, recorded: f64) -> Result<f64> {
        match (self, inputs) {
            (Self::Sum, _) => Ok(inputs.iter().sum()),
            (Self::Product, _) => Ok(inputs.iter().product()),
            (Self::Scale, _) => {
                let factor = factor.unwrap_or(1.0);
                if !factor.is_finite() {
                    return Err(XsecError::value(
                        "derived_factor",
                        factor,
                        "derived scale factor must be finite",
                    ));
                }
                Ok(inputs.iter().product::<f64>() * factor)
            }
            (Self::OneMinus, _) => Ok(1.0 - inputs.iter().sum::<f64>()),
            (Self::Ratio, &[numerator, denominator]) if denominator != 0.0 => {
                Ok(numerator / denominator)
            }
            (Self::Ratio, _) => Err(XsecError::value(
                "derivation_ratio",
                recorded,
                "ratio derivation requires two inputs with non-zero denominator",
            )),
            (Self::LinearPlusQuadrature, [linear, in_quadrature @ ..]) => {
                let sum_of_squares: f64 = in_quadrature.iter().map(|v| v * v).sum();
                Ok(linear + libm::sqrt(sum_of_squares))
            }
            (Self::Sqrt, &[value]) if value >= 0.0 => Ok(libm::sqrt(value)),
            (Self::LinearPlusQuadrature | Self::Sqrt, _) => Err(XsecError::value(
                "derivation_sqrt",
                recorded,
                "sqrt derivation requires one finite non-negative input",
            )),
        }
    }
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

    /// A factor that is just a number, shown under the same label as the factor itself.
    pub(crate) fn literal(
        role: &str,
        label: impl Into<String>,
        power: i32,
        unit: Option<&str>,
        value: f64,
        note: impl Into<String>,
    ) -> Self {
        let label = label.into();
        let node = Derivation::literal(label.clone(), unit, value, Some(note.into()));
        Self::new(role, label, power, node)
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
    pub(crate) fn literal(
        label: impl Into<String>,
        unit: Option<&str>,
        value: f64,
        note: Option<String>,
    ) -> Self {
        Self::Literal {
            label: label.into(),
            unit_label: unit.map(str::to_string),
            value,
            note,
        }
    }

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
            Self::UnitConversion { to: unit, .. }
            | Self::GeneratorAnchor { unit, .. }
            | Self::Override { unit, .. } => Some(*unit),
            Self::Literal { .. } => None,
        }
    }

    /// Direct child nodes that feed into (or are replaced by) this derivation.
    fn children(&self) -> Vec<&Self> {
        match self {
            Self::Derived { inputs, .. } => inputs.iter().collect(),
            Self::Interpolated { lower, upper, .. } => vec![lower, upper],
            Self::Product { factors, .. } => factors.iter().map(|factor| &factor.node).collect(),
            Self::Sum { terms, .. } => terms.iter().collect(),
            Self::UnitConversion { inner, .. } => vec![inner],
            Self::Override { base, .. } => base.as_deref().into_iter().collect(),
            Self::Transcribed { .. }
            | Self::GeneratorAnchor { .. }
            | Self::Imported { .. }
            | Self::Literal { .. } => Vec::new(),
        }
    }

    /// Return true if this node or any descendant involves grid interpolation.
    pub fn contains_interpolation(&self) -> bool {
        matches!(self, Self::Interpolated { .. })
            || self
                .children()
                .into_iter()
                .any(Self::contains_interpolation)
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
        self.recompute().map(|(value, _)| value)
    }

    /// The recomputed value, and whether any node below used interpolation.
    fn recompute(&self) -> Result<(f64, bool)> {
        let recorded = self.value();
        if !recorded.is_finite() {
            return Err(XsecError::value(
                "derivation",
                recorded,
                "recorded derivation value must be finite",
            ));
        }
        let (recomputed, is_interpolated) = match self {
            Self::Transcribed { .. }
            | Self::GeneratorAnchor { .. }
            | Self::Imported { .. }
            | Self::Literal { .. } => (recorded, false),
            // The replaced calculation is verified too, but does not affect the value.
            Self::Override { base, .. } => {
                if let Some(base) = base {
                    base.recompute()?;
                }
                return Ok((recorded, self.contains_interpolation()));
            }
            Self::UnitConversion {
                from,
                to,
                factor,
                inner,
                ..
            } => {
                let exact_factor = from.to_pb_factor() / to.to_pb_factor();
                if !agrees_within(*factor, exact_factor, ALGEBRAIC_REL_TOL) {
                    return Err(XsecError::value(
                        "unit_conversion_factor",
                        *factor,
                        "unit conversion factor does not match declared units",
                    ));
                }
                let (value, is_interpolated) = inner.recompute()?;
                (value * factor, is_interpolated)
            }
            Self::Product { factors, .. } => {
                if factors.is_empty() {
                    return Err(XsecError::value(
                        "derivation_product",
                        recorded,
                        "product derivation must contain at least one factor",
                    ));
                }
                let (mut product, mut is_interpolated) = (1.0, false);
                for factor in factors {
                    let (value, interpolated) = factor.node.recompute()?;
                    product *= powi(value, factor.power)?;
                    is_interpolated |= interpolated;
                }
                (product, is_interpolated)
            }
            Self::Sum { terms, .. } => {
                if terms.is_empty() {
                    return Err(XsecError::value(
                        "derivation_sum",
                        recorded,
                        "sum derivation must contain at least one term",
                    ));
                }
                let (values, is_interpolated) = recompute_all(terms)?;
                (
                    values.iter().fold(0.0, |sum, value| sum + value),
                    is_interpolated,
                )
            }
            // An entry evaluated without its registry keeps its inputs unexpanded.
            Self::Derived { inputs, .. } if inputs.is_empty() => (recorded, false),
            Self::Derived {
                op, factor, inputs, ..
            } => {
                let (values, is_interpolated) = recompute_all(inputs)?;
                (op.apply(&values, *factor, recorded)?, is_interpolated)
            }
            Self::Interpolated { .. } => (self.reinterpolate()?, true),
        };

        if !recomputed.is_finite() {
            return Err(XsecError::value(
                "derivation",
                recomputed,
                "recomputed derivation value is not finite",
            ));
        }
        let tolerance = if is_interpolated {
            INTERPOLATED_REL_TOL
        } else {
            ALGEBRAIC_REL_TOL
        };
        if !agrees_within(recomputed, recorded, tolerance) {
            return Err(XsecError::value(
                "derivation",
                recomputed,
                "recomputed derivation disagrees with recorded value",
            ));
        }
        Ok((recomputed, is_interpolated))
    }

    fn reinterpolate(&self) -> Result<f64> {
        let Self::Interpolated {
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
        } = self
        else {
            return Ok(self.value());
        };
        if !(-1e-12..=1.0 + 1e-12).contains(t) {
            return Err(XsecError::value(
                "interpolation_t",
                *t,
                "interpolation parameter t must be finite and within [0, 1]",
            ));
        }
        if !query.is_finite() {
            return Err(XsecError::value(
                "interpolation_query",
                *query,
                "interpolation query must be finite",
            ));
        }
        let coords = (lower.coord(axis), upper.coord(axis));
        let mut interval_width = None;
        if let (Some(x0), Some(x1)) = coords {
            let u0 = axis_transform(*scale, x0)?;
            let u1 = axis_transform(*scale, x1)?;
            let u = axis_transform(*scale, *query)?;
            let width = u1 - u0;
            if !width.is_finite() || width <= 0.0 {
                return Err(XsecError::value(
                    "interpolation_h",
                    width,
                    "bracketing interval width must be strictly positive",
                ));
            }
            if (*t - (u - u0) / width).abs() > 1e-9 {
                return Err(XsecError::value(
                    "interpolation_t",
                    *t,
                    "interpolation parameter t disagrees with bracketing coordinates",
                ));
            }
            interval_width = Some(width);
        }

        let v0 = lower.recompute_value()?;
        let v1 = upper.recompute_value()?;
        if is_linear_in_value(*value_space, v0, v1) {
            return Ok(v0 + t * (v1 - v0));
        }
        let (y0, y1) = (libm::log(v0), libm::log(v1));
        let y = match (method, pchip_slopes) {
            (InterpMethod::Pchip, Some(slopes)) => {
                let width = interval_width.ok_or_else(|| {
                    let side = if coords.0.is_none() { "lower" } else { "upper" };
                    XsecError::InvalidLock(format!(
                        "PCHIP derivation missing {side} coordinate for axis '{axis}'"
                    ))
                })?;
                hermite(*t, width, (y0, y1), *slopes)
            }
            _ => y0 + t * (y1 - y0),
        };
        Ok(libm::exp(y))
    }
}

/// Recompute every node, stopping at the first error.
fn recompute_all(nodes: &[Derivation]) -> Result<(Vec<f64>, bool)> {
    let mut values = Vec::with_capacity(nodes.len());
    let mut is_interpolated = false;
    for node in nodes {
        let (value, interpolated) = node.recompute()?;
        values.push(value);
        is_interpolated |= interpolated;
    }
    Ok((values, is_interpolated))
}

/// Whether two bracketing values are interpolated directly rather than in their logarithms.
/// Records without an explicit value space fall back to linear when a logarithm does not exist.
fn is_linear_in_value(value_space: Option<ValueSpace>, v0: f64, v1: f64) -> bool {
    match value_space {
        Some(space) => space == ValueSpace::Linear,
        None => v0 <= 0.0 || v1 <= 0.0,
    }
}

fn axis_transform(scale: AxisScale, x: f64) -> Result<f64> {
    let reason = match scale {
        AxisScale::Log if x.is_finite() && x > 0.0 => return Ok(scale.transform(x)),
        AxisScale::Linear if x.is_finite() => return Ok(scale.transform(x)),
        AxisScale::Log => "log-scaled axis requires strictly positive coordinate",
        AxisScale::Linear => "axis coordinate must be finite",
    };
    Err(XsecError::value("axis_coordinate", x, reason))
}

fn format_entry_label(pack_id: &str, edition: &str, entry_id: &str) -> String {
    if pack_id.is_empty() {
        return entry_id.to_string();
    }
    let slug = entry_id.split_once(':').map_or(entry_id, |(_, slug)| slug);
    if edition.is_empty() {
        format!("{pack_id}:{slug}")
    } else {
        format!("{pack_id}@{edition}:{slug}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "bundled-packs")]
    use crate::export::bib::{bibtex_cite_key, cited_keys};
    use crate::interp::Grid1D;
    use crate::process::{AxisSpec, GridDatum};
    use crate::unc::TheoryUnc;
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
