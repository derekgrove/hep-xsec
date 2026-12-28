use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

use crate::error::{Result, XsecError};
use crate::interp::{DiscreteGrid, Grid1D, GridEvalContext, RectilinearGrid};
use crate::provenance::{Derivation, EntryOrigin, SourceKind};
use crate::unc::TheoryUnc;
use crate::units::{CrossSection, XsecUnit};

/// Center-of-mass energy stored internally as integer GeV.
///
/// Constructed from `sqrt_s_tev` range-checked to `[0.05, 200.0]` TeV (covering 91 GeV LEP,
/// 0.24 TeV FCC-ee, 0.9 TeV LHC injection, 13/13.6 TeV LHC, and 100 TeV FCC-hh) so passing
/// GeV (e.g. `13600.0`) by mistake is rejected loudly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SqrtSGeV(u32);

impl SqrtSGeV {
    pub fn from_tev(tev: f64) -> Result<Self> {
        if !tev.is_finite() || !(0.05..=200.0).contains(&tev) {
            return Err(XsecError::InvalidSqrtS { value: tev });
        }
        let gev = libm::round(tev * 1000.0);
        Ok(Self(gev as u32))
    }

    pub const fn from_gev_unchecked(gev: u32) -> Self {
        Self(gev)
    }

    pub const fn gev(self) -> u32 {
        self.0
    }

    pub fn tev(self) -> f64 {
        f64::from(self.0) / 1000.0
    }
}

impl fmt::Display for SqrtSGeV {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} TeV", self.tev())
    }
}

/// Mass / coordinate value quantized to integer MeV (0.001 GeV), retained for `'110p0'` mass parsing compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MassMeV(i64);

impl MassMeV {
    pub fn from_gev(gev: f64) -> Result<Self> {
        if !gev.is_finite() {
            return Err(XsecError::value("mass_gev", gev, "must be finite"));
        }
        Ok(Self(libm::round(gev * 1000.0) as i64))
    }

    /// Parse strings including decimal forms (`"500"`, `"80.0"`, `"125.09"`) and SUSY-WG `'110p0'`.
    pub fn parse_gev_str(raw: &str) -> Result<Self> {
        let normalized = raw.trim().replace('p', ".");
        let val: f64 = normalized.parse().map_err(|_| {
            XsecError::pack(
                "<mass>",
                format!("cannot parse mass coordinate '{raw}' as GeV float"),
            )
        })?;
        Self::from_gev(val)
    }

    pub const fn mev(self) -> i64 {
        self.0
    }

    pub fn gev(self) -> f64 {
        (self.0 as f64) / 1000.0
    }
}

/// Canonical process identifier scoped by pack: `<pack>:<slug>` (e.g. `lhc-top:ttbar`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProcessId {
    pub pack: String,
    pub slug: String,
}

impl ProcessId {
    pub fn new(pack: impl Into<String>, slug: impl Into<String>) -> Result<Self> {
        let pack = pack.into();
        let slug = slug.into();
        validate_slug(&pack)?;
        validate_slug(&slug)?;
        Ok(Self { pack, slug })
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let Some((pack, slug)) = raw.split_once(':') else {
            return Err(XsecError::identifier(
                raw,
                "process id must be formatted as '<pack>:<slug>'",
            ));
        };
        Self::new(pack, slug)
    }
}

impl fmt::Display for ProcessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.pack, self.slug)
    }
}

pub fn validate_slug(s: &str) -> Result<()> {
    if s.is_empty() {
        return Err(XsecError::identifier(s, "identifier cannot be empty"));
    }
    let valid = s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'));
    if !valid || !s.as_bytes()[0].is_ascii_alphanumeric() {
        return Err(XsecError::identifier(
            s,
            "must be lowercase ASCII alphanumeric with '_', '-', '.' and start with [a-z0-9]",
        ));
    }
    Ok(())
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QcdOrder {
    Lo,
    Nlo,
    Nnlo,
    N3lo,
}

impl QcdOrder {
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lo => "lo",
            Self::Nlo => "nlo",
            Self::Nnlo => "nnlo",
            Self::N3lo => "n3lo",
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResumOrder {
    Ll,
    Nll,
    Nnll,
    N3ll,
}

impl ResumOrder {
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ll => "ll",
            Self::Nll => "nll",
            Self::Nnll => "nnll",
            Self::N3ll => "n3ll",
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EwOrder {
    Lo,
    Nlo,
}

impl EwOrder {
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lo => "lo",
            Self::Nlo => "nlo",
        }
    }
}

/// Perturbative order represented as a structured descriptor (not a total order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qcd: Option<QcdOrder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resum: Option<ResumOrder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ew: Option<EwOrder>,
    #[serde(default)]
    pub approx: bool,
    pub label: String,
}

/// Charge-conjugate disposition for a process or sample.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChargeConjugate {
    #[serde(rename = "self")]
    SelfConjugate,
    #[serde(rename = "included")]
    Included,
    #[serde(rename = "excluded")]
    Excluded,
}

/// Electroweak correction treatment already present in a tabulated prediction.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum EwTreatment {
    #[default]
    #[serde(rename = "none")]
    None,
    #[serde(rename = "included:multiplicative")]
    IncludedMultiplicative,
    #[serde(rename = "included:additive")]
    IncludedAdditive,
}

/// High-level category of a baked-in factor or inclusive subprocess for double-counting checks.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncludeKind {
    Br,
    FilterEff,
    Matching,
    KFactor,
    Ew,
    Multiplicity,
    /// Inclusive process already contains a named subprocess (e.g. `"subprocess:lhc-higgs-wg:ggzh"`).
    Subprocess,
}

impl IncludeKind {
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::FilterEff => "filter_eff",
            Self::Matching => "matching",
            Self::KFactor => "k_factor",
            Self::Ew => "ew",
            Self::Multiplicity => "multiplicity",
            Self::Subprocess => "subprocess",
        }
    }
}

/// Structured declaration of what is already baked into a cross section
/// (e.g. `"br:t->bW"`, `"filter_eff"`, `"subprocess:lhc-higgs-wg:ggzh"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IncludeTag {
    pub kind: IncludeKind,
    pub detail: Option<String>,
}

impl IncludeTag {
    pub fn new(kind: IncludeKind, detail: Option<String>) -> Self {
        Self { kind, detail }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let (head, detail) = match raw.split_once(':') {
            Some((h, d)) if !d.is_empty() => (h, Some(d.to_string())),
            Some(_) => {
                return Err(XsecError::identifier(
                    raw,
                    "empty detail after ':' in includes tag",
                ))
            }
            None => (raw, None),
        };
        let kind = match head {
            "br" => IncludeKind::Br,
            "filter_eff" => IncludeKind::FilterEff,
            "matching" => IncludeKind::Matching,
            "k_factor" => IncludeKind::KFactor,
            "ew" => IncludeKind::Ew,
            "multiplicity" => IncludeKind::Multiplicity,
            "subprocess" => {
                if detail.is_none() {
                    return Err(XsecError::identifier(raw, "subprocess include tag must specify target process as 'subprocess:<pack:slug>'"));
                }
                IncludeKind::Subprocess
            }
            _ => {
                return Err(XsecError::identifier(raw, "unknown includes tag (expected br, filter_eff, matching, k_factor, ew, multiplicity, or subprocess)"))
            }
        };
        Ok(Self { kind, detail })
    }
}

impl fmt::Display for IncludeTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let head = self.kind.as_str();
        match &self.detail {
            Some(d) => write!(f, "{head}:{d}"),
            None => f.write_str(head),
        }
    }
}

impl Serialize for IncludeTag {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IncludeTag {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Theoretical input scheme parameters recorded on every theory record for mixed-scheme linting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Inputs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub m_top: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alphas: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<String>,
}

/// Citation / bibliographic source entry in a pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceEntry {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxiv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub see_also: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bibtex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<SourceKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accessed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

impl SourceEntry {
    /// The `doi:...` and `arXiv:...` identifiers recorded for this source.
    pub(crate) fn id_tags(&self) -> Vec<String> {
        let doi = self.doi.iter().map(|doi| format!("doi:{doi}"));
        let arxiv = self.arxiv.iter().map(|id| format!("arXiv:{id}"));
        doi.chain(arxiv).collect()
    }

    /// The source key, followed by its identifiers when any are recorded.
    pub(crate) fn citation(&self) -> String {
        let tags = self.id_tags();
        if tags.is_empty() {
            self.key.clone()
        } else {
            format!("{} ({})", self.key, tags.join(", "))
        }
    }
}

/// Coordinate scaling along a grid axis.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AxisScale {
    /// Logarithmic transform `u = ln(x)`; requires strictly positive node coordinates.
    Log,
    /// Linear transform `u = x`; valid for axes that may cross zero (e.g. `Delta m`, couplings).
    Linear,
}

impl AxisScale {
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Linear => "linear",
        }
    }

    /// Map a coordinate to the space interpolation is linear in; log axes need `x > 0`.
    pub(crate) fn transform(self, x: f64) -> f64 {
        match self {
            Self::Log => libm::log(x),
            Self::Linear => x,
        }
    }
}

/// Interpolation mode declared on a process grid.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum InterpMethod {
    /// Fritsch–Carlson monotone PCHIP in `ln(sigma)` (falls back to linear for `< 4` nodes).
    #[default]
    Pchip,
    /// Piecewise linear in `ln(sigma)` (or linear in `sigma` for explicitly signed records).
    Linear,
    /// Exact node lookup only — never interpolate off tabulated knots.
    None,
}

/// Grid axis metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AxisSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub scale: AxisScale,
}

/// Single evaluated scalar datum.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GridDatum {
    pub xsec: CrossSection,
    pub unc: TheoryUnc,
}

/// Read the coordinate `axis` that evaluating `process` requires.
pub(crate) fn required_param(
    params: &BTreeMap<String, f64>,
    axis: &str,
    process: &str,
) -> Result<f64> {
    params
        .get(axis)
        .copied()
        .ok_or_else(|| XsecError::MissingParameter {
            process: process.to_string(),
            param: axis.to_string(),
        })
}

/// Reject any parameter that names none of the grid's `axes`.
pub(crate) fn reject_extra_params(
    params: &BTreeMap<String, f64>,
    axes: &[AxisSpec],
    process: &str,
) -> Result<()> {
    match params.keys().find(|k| axes.iter().all(|a| a.name != **k)) {
        Some(extra) => Err(XsecError::UnexpectedParameter {
            process: process.to_string(),
            param: extra.clone(),
        }),
        None => Ok(()),
    }
}

/// Result of evaluating a `Process` at a parameter point.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct EvalResult {
    pub xsec: CrossSection,
    pub unc: TheoryUnc,
    /// Free interpolation-error estimate `|sigma_pchip - sigma_linear|` in `pb` for off-node 1D PCHIP queries (`>= 4` nodes).
    pub interp_err_pb: Option<f64>,
    /// True when the query hit a tabulated node bit-for-bit.
    pub exact_node: bool,
    /// Unconditional mathematical derivation and provenance record for this evaluation.
    pub provenance: Derivation,
}

/// Internal grid representation classified automatically at pack load time.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum ProcessGrid {
    Scalar(GridDatum),
    Grid1D(Grid1D),
    RectilinearND(RectilinearGrid),
    DiscreteND(DiscreteGrid),
}

/// Complete theory process definition from an `xsec-pack/0`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct Process {
    pub id: ProcessId,
    pub edition: String,
    pub aliases: Vec<String>,
    pub sqrt_s: SqrtSGeV,
    pub initial: String,
    pub cc: ChargeConjugate,
    pub order: Order,
    pub inputs: Inputs,
    pub ew: EwTreatment,
    pub includes: Vec<IncludeTag>,
    pub source: String,
    pub method_refs: Vec<String>,
    pub symbol: Option<String>,
    pub origin: Option<EntryOrigin>,
    pub native_unit: XsecUnit,
    pub grid: ProcessGrid,
}

impl Process {
    pub fn evaluate(&self, params: &BTreeMap<String, f64>) -> Result<EvalResult> {
        let entry_id = self.id.to_string();
        let ctx = GridEvalContext {
            pack_id: &self.id.pack,
            edition: &self.edition,
            entry_id: &entry_id,
            source_key: &self.source,
            origin: self.origin.as_ref(),
            native_unit: Some(self.native_unit),
            symbol: self.symbol.as_deref(),
        };

        match &self.grid {
            ProcessGrid::Scalar(datum) => {
                reject_extra_params(params, &[], &entry_id)?;
                Ok(ctx.tabulated(BTreeMap::new(), datum, None))
            }
            ProcessGrid::Grid1D(grid) => {
                let x = required_param(params, &grid.axis.name, &entry_id)?;
                reject_extra_params(params, std::slice::from_ref(&grid.axis), &entry_id)?;
                grid.eval_with_context(&ctx, x)
            }
            ProcessGrid::RectilinearND(grid) => grid.eval_with_context(&ctx, params),
            ProcessGrid::DiscreteND(grid) => grid.eval_with_context(&ctx, params),
        }
    }

    /// The subset of `params` this process is tabulated in; evaluation rejects any other.
    pub(crate) fn select_params(&self, params: &BTreeMap<String, f64>) -> BTreeMap<String, f64> {
        self.axis_names()
            .into_iter()
            .filter_map(|axis| Some((axis.to_string(), *params.get(axis)?)))
            .collect()
    }

    pub fn axis_names(&self) -> Vec<&str> {
        match &self.grid {
            ProcessGrid::Scalar(_) => Vec::new(),
            ProcessGrid::Grid1D(g) => vec![g.axis.name.as_str()],
            ProcessGrid::RectilinearND(RectilinearGrid { axes, .. })
            | ProcessGrid::DiscreteND(DiscreteGrid { axes, .. }) => {
                axes.iter().map(|a| a.name.as_str()).collect()
            }
        }
    }
}

/// Dimensionless branching ratio entry (scalar or 1D e.g. `m_h`-dependent) stored in a pack.
#[derive(Debug, Clone, PartialEq)]
pub struct BranchingRatio {
    pub id: ProcessId,
    pub edition: String,
    pub source: String,
    pub br_source_tag: String,
    pub method_refs: Vec<String>,
    pub symbol: Option<String>,
    pub origin: Option<EntryOrigin>,
    pub value: BranchingRatioGrid,
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum BranchingRatioGrid {
    Scalar {
        value: f64,
        unc: TheoryUnc,
    },
    Grid1D {
        axis: AxisSpec,
        interp: InterpMethod,
        nodes_x: Vec<f64>,
        nodes_val: Vec<f64>,
        nodes_unc: Vec<TheoryUnc>,
    },
}

impl BranchingRatio {
    /// Axis parameter name required by this branching ratio, if tabulated on a 1D grid.
    pub fn axis_name(&self) -> Option<&str> {
        match &self.value {
            BranchingRatioGrid::Scalar { .. } => None,
            BranchingRatioGrid::Grid1D { axis, .. } => Some(axis.name.as_str()),
        }
    }

    /// Evaluate this branching ratio, returning `(value, unc, exact_node, provenance)`.
    pub fn evaluate_with_provenance(
        &self,
        params: &BTreeMap<String, f64>,
    ) -> Result<(f64, TheoryUnc, bool, Derivation)> {
        let entry_id = self.id.to_string();
        let ctx = GridEvalContext {
            pack_id: &self.id.pack,
            edition: &self.edition,
            entry_id: &entry_id,
            source_key: &self.source,
            origin: self.origin.as_ref(),
            native_unit: None,
            symbol: self.symbol.as_deref(),
        };

        match &self.value {
            BranchingRatioGrid::Scalar { value, unc } => {
                let provenance = ctx.leaf(BTreeMap::new(), *value);
                Ok((*value, unc.clone(), true, provenance))
            }
            BranchingRatioGrid::Grid1D {
                axis,
                interp,
                nodes_x,
                nodes_val,
                nodes_unc,
            } => {
                let x = required_param(params, &axis.name, &entry_id)?;
                // Interpolated like a cross section in pb. Only the nodes on either side of `x`
                // contribute an uncertainty, so the others do without a copy of theirs.
                let next = nodes_x.partition_point(|&node| node < x);
                let datum = |(idx, (&value, unc)): (usize, (&f64, &TheoryUnc))| {
                    let is_adjacent = idx == next || idx + 1 == next;
                    Ok(GridDatum {
                        xsec: CrossSection::from_pb(value)?,
                        unc: if is_adjacent {
                            unc.clone()
                        } else {
                            TheoryUnc::zero()
                        },
                    })
                };
                let data = nodes_val.iter().zip(nodes_unc).enumerate().map(datum);
                let data = data.collect::<Result<Vec<_>>>()?;
                let grid = Grid1D::new(axis.clone(), *interp, nodes_x.clone(), data)?;
                let res = grid.eval_with_context(&ctx, x)?;
                Ok((res.xsec.pb(), res.unc, res.exact_node, res.provenance))
            }
        }
    }

    /// Evaluate this branching ratio, returning `(value, unc, exact_node)`.
    pub fn evaluate_exact(&self, params: &BTreeMap<String, f64>) -> Result<(f64, TheoryUnc, bool)> {
        self.evaluate_with_provenance(params)
            .map(|(v, u, ex, _)| (v, u, ex))
    }

    pub fn evaluate(&self, params: &BTreeMap<String, f64>) -> Result<(f64, TheoryUnc)> {
        self.evaluate_exact(params).map(|(v, u, _)| (v, u))
    }
}
