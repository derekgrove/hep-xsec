use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::lint::LintRule;
use crate::pack::strip_x_extensions;
use crate::process::{ChargeConjugate, IncludeKind, IncludeTag, SqrtSGeV};
use crate::units::{CrossSection, XsecUnit};

/// Parton-shower / matrix-element matching scheme declared on a generator sample.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MatchingScheme {
    /// Unmatched sample (e.g. POWHEG, unmatched MG, standalone Pythia8): LHE-level sigma is valid.
    None,
    /// MadGraph MLM matching: raw LHE sigma is 2x-10x too high and MUST be refused.
    Mlm,
    /// MadGraph5_aMC@NLO FxFx merging: raw LHE sigma MUST be refused.
    Fxfx,
    /// Sherpa/Pythia CKKW / CKKW-L / MEPS merging: raw LHE sigma MUST be refused.
    Ckkw,
    /// Undeclared / unknown matching scheme.
    #[default]
    Unknown,
}

impl MatchingScheme {
    /// Canonical string identifier used in serialized files, reports, CLI output, and Python.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Mlm => "mlm",
            Self::Fxfx => "fxfx",
            Self::Ckkw => "ckkw",
            Self::Unknown => "unknown",
        }
    }

    /// Whether the generator cross section is only valid after matching or merging.
    pub(crate) fn needs_matching(self) -> bool {
        matches!(self, Self::Mlm | Self::Fxfx | Self::Ckkw)
    }
}

/// Independent generator-reported cross-section witness (e.g. `GenXSecAnalyzer`, XSDB, ATLAS PMG).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratorWitness {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xsec_fb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xsec_nb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xsec_mb: Option<f64>,
    #[serde(default)]
    pub signed: bool,
    pub source: String,
    #[serde(default)]
    pub matching: MatchingScheme,
    /// True when the generator cross section was read pre-matching (raw LHE `XSECUP`).
    #[serde(default)]
    pub lhe_level: bool,
    /// Factors already baked into this generator cross section (`br`, `filter_eff`, `matching`, `k_factor`, `ew`).
    #[serde(default)]
    pub includes: BTreeSet<IncludeTag>,
}

/// Collects populated `(value, unit)` pairs from the four unit-suffixed cross-section fields.
fn values_with_units(
    pb: Option<f64>,
    fb: Option<f64>,
    nb: Option<f64>,
    mb: Option<f64>,
) -> Vec<(f64, XsecUnit)> {
    [
        (pb, XsecUnit::Pb),
        (fb, XsecUnit::Fb),
        (nb, XsecUnit::Nb),
        (mb, XsecUnit::Mb),
    ]
    .into_iter()
    .filter_map(|(value, unit)| Some((value?, unit)))
    .collect()
}

impl GeneratorWitness {
    /// A witness given in picobarns, marked signed only when the value is negative.
    pub(crate) fn from_pb(
        xsec_pb: f64,
        source: impl Into<String>,
        matching: MatchingScheme,
        lhe_level: bool,
        includes: impl IntoIterator<Item = IncludeKind>,
    ) -> Self {
        Self {
            xsec_pb: Some(xsec_pb),
            xsec_fb: None,
            xsec_nb: None,
            xsec_mb: None,
            signed: xsec_pb < 0.0,
            source: source.into(),
            matching,
            lhe_level,
            includes: includes
                .into_iter()
                .map(|kind| IncludeTag::new(kind, None))
                .collect(),
        }
    }

    pub fn cross_section(&self) -> Result<CrossSection> {
        let present = values_with_units(self.xsec_pb, self.xsec_fb, self.xsec_nb, self.xsec_mb);
        let [(value, unit)] = present[..] else {
            return Err(XsecError::InvalidAnalysis(format!(
                "generator witness must specify exactly one of xsec_pb, xsec_fb, xsec_nb, xsec_mb (found {})",
                present.len()
            )));
        };
        CrossSection::from_unit_with_sign(value, unit, self.signed)
    }
}

/// Explicit tagged branching-ratio literal inside `br = [...]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrLiteral {
    pub value: f64,
    pub source: String,
}

/// One branching-ratio factor in a binding: either a pack reference (`"pdg-br:w_to_lnu"`, `"pdg-br@2026:w_to_lnu"`) or an explicit tagged literal.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BrTerm {
    Ref(String),
    Literal(BrLiteral),
}

/// Optional sample-level or rule-level inline lint suppression with mandatory justification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LintSuppression {
    pub rule: String,
    pub reason: String,
    /// Optional sample scope (when omitted, applies to the enclosing sample or globally in a ledger).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample: Option<String>,
}

/// One MC sample declaration inside `xsec.toml` (`xsec-analysis/0`).
///
/// Supports two binding forms only:
/// 1. **Theory-anchored** (`process = Some(...)`): `sigma_process * prod(br) * filter_eff * multiplicity`
/// 2. **Generator-anchored** (`process = None`, `generator = Some(...)`): `sigma_gen * k_factor * k_ew * prod(br) * filter_eff * multiplicity`
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SampleSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqrt_s_tev: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cc: Option<ChargeConjugate>,
    /// Theory process reference (`pack:slug`, `pack@edition:slug`, or unique alias) for theory-anchored bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    /// Explicit parameter coordinates for 1D/N-D processes (e.g. `m_h = 125.38`, `m_gluino = 2000.0`).
    #[serde(default)]
    pub params: BTreeMap<String, f64>,
    /// Optional explicit cross section check value (if given, `XS002` verifies formula agreement).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_xsec_pb: Option<f64>,
    /// Branching-ratio factors applied to the anchor cross section.
    #[serde(default)]
    pub br: Vec<BrTerm>,
    /// Weighted generator filter efficiency applied to the anchor cross section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_eff: Option<f64>,
    /// Multiplicative state/chirality/flavor scaling factor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplicity: Option<f64>,
    /// QCD higher-order k-factor (generator-anchored bindings ONLY; rejected on theory-anchored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k_factor: Option<f64>,
    /// Electroweak k-factor (rejected if process already declares `ew != "none"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k_ew: Option<f64>,
    /// Optional phase-space partition group name (for `XS014 DATASET_OVERLAP_DOUBLE_COUNT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition: Option<String>,
    /// Optional phase-space region key inside `partition` (e.g. `"HT_100_200"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Independent generator witness (`GenXSecAnalyzer`, XSDB, ATLAS PMG).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generator: Option<GeneratorWitness>,
    /// Explicit lint suppressions on this sample (each requires a `reason`).
    #[serde(default)]
    pub allow_lints: Vec<LintSuppression>,
}

/// Optional routing rule binding samples matched by restricted glob (`*`, `?`, `{a,b}`) to a process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRule {
    pub pattern: String,
    pub process: String,
    #[serde(default)]
    pub params: BTreeMap<String, f64>,
}

/// Monotonicity expectation for an opt-in `[[family]]` declaration.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MonotonicityExpect {
    Decreasing,
    Increasing,
}

/// Opt-in sample family declaration for monotonicity checks (`XS013`), e.g. `QCD_HT-{lo}to{hi}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilySpec {
    pub name: String,
    pub pattern: String,
    pub ordered_by: String,
    pub expect: MonotonicityExpect,
}

/// Override payload setting a replacement cross section (explicitly unit-tagged).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverrideValue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xsec_fb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xsec_nb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xsec_mb: Option<f64>,
}

impl OverrideValue {
    pub fn cross_section(&self) -> Result<CrossSection> {
        let present = values_with_units(self.xsec_pb, self.xsec_fb, self.xsec_nb, self.xsec_mb);
        let [(value, unit)] = present[..] else {
            return Err(XsecError::InvalidAnalysis(
                "override set/expect must specify exactly one of xsec_pb, xsec_fb, xsec_nb, xsec_mb"
                    .to_string(),
            ));
        };
        CrossSection::from_unit(value, unit)
    }
}

/// First-class `[[override]]` rule with mandatory `reason`, `source`, and optional compare-and-swap `expect`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverrideSpec {
    pub sample: String,
    pub set: OverrideValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<OverrideValue>,
    #[serde(default = "default_expect_rel_tol")]
    pub expect_rel_tol: f64,
    pub reason: String,
    pub source: String,
}

fn default_expect_rel_tol() -> f64 {
    1e-6
}

/// Analysis-wide defaults (note: `m_h` is only applied when explicitly declared by the user here or on the sample).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AnalysisDefaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqrt_s_tev: Option<f64>,
    #[serde(default)]
    pub params: BTreeMap<String, f64>,
}

/// Severity level for lint rules.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LintLevel {
    Allow,
    Info,
    Warn,
    Deny,
}

impl LintLevel {
    /// Canonical string identifier used in serialized files, reports, CLI output, and Python.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Deny => "deny",
        }
    }
}

/// Top-level analysis manifest (`xsec-analysis/0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisManifest {
    pub schema: String,
    #[serde(default)]
    pub packs: Vec<String>,
    #[serde(default)]
    pub overlays: Vec<String>,
    #[serde(default)]
    pub defaults: AnalysisDefaults,
    #[serde(default)]
    pub lint: BTreeMap<String, LintLevel>,
    #[serde(default, rename = "route")]
    pub routes: Vec<RouteRule>,
    #[serde(default, rename = "sample")]
    pub samples: Vec<SampleSpec>,
    #[serde(default, rename = "family")]
    pub families: Vec<FamilySpec>,
    #[serde(default, rename = "override")]
    pub overrides: Vec<OverrideSpec>,
    /// Top-level `x-*` extension fields stripped before strict schema validation.
    #[serde(skip)]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Dotted key path and value of the first non-finite float (`NaN`, `inf`, `-inf`) in a TOML
/// document, which callers reject before converting the document to JSON.
///
/// `serde_json::to_value` silently maps non-finite floats to JSON `null`, which would turn an
/// invalid optional TOML float (e.g. `filter_eff = nan`) into `None` and apply defaults.
pub(crate) fn find_non_finite_toml_float(document: &toml::Value) -> Option<(String, f64)> {
    let mut path = String::new();
    let bad = descend_to_non_finite(document, &mut path)?;
    if path.is_empty() {
        path.push_str("<root>");
    }
    Some((path, bad))
}

/// Recursively searches `value` for the first non-finite float, leaving its dotted key path in
/// `path` (or restoring `path` unchanged if all floats are finite).
fn descend_to_non_finite(value: &toml::Value, path: &mut String) -> Option<f64> {
    let parent = path.len();
    match value {
        toml::Value::Float(float) => return (!float.is_finite()).then_some(*float),
        toml::Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let _ = write!(path, "[{index}]");
                if let Some(bad) = descend_to_non_finite(item, path) {
                    return Some(bad);
                }
                path.truncate(parent);
            }
        }
        toml::Value::Table(table) => {
            for (key, item) in table {
                if parent > 0 {
                    path.push('.');
                }
                path.push_str(key);
                if let Some(bad) = descend_to_non_finite(item, path) {
                    return Some(bad);
                }
                path.truncate(parent);
            }
        }
        _ => {}
    }
    None
}

impl AnalysisManifest {
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let invalid = |reason: String| Err(XsecError::InvalidAnalysis(reason));
        let raw_val: toml::Value = toml::from_str(input)?;
        if let Some((path, bad)) = find_non_finite_toml_float(&raw_val) {
            return invalid(format!(
                "non-finite float ({bad}) at TOML key '{path}' is not allowed"
            ));
        }
        let mut json_val = serde_json::to_value(raw_val)?;

        // Check the schema BEFORE strict `deny_unknown_fields` deserialization so future `/1`
        // schemas always report "unsupported schema" rather than "unknown field".
        if let Some(schema) = json_val.get("schema").and_then(serde_json::Value::as_str) {
            if schema != "xsec-analysis/0" {
                return invalid(format!(
                    "unsupported analysis schema '{schema}', expected 'xsec-analysis/0'"
                ));
            }
        }

        let extensions = strip_x_extensions(&mut json_val);
        let mut manifest: Self = serde_json::from_value(json_val).map_err(|e| {
            XsecError::InvalidAnalysis(format!("strict schema validation failed: {e}"))
        })?;
        manifest.extensions = extensions;

        if let Some(tev) = manifest.defaults.sqrt_s_tev {
            SqrtSGeV::from_tev(tev)?;
        }
        for key in manifest.lint.keys() {
            if LintRule::from_token(key).is_none() {
                return invalid(format!("unknown lint rule '{key}' in [lint] table"));
            }
        }
        for rule in &manifest.overrides {
            if rule.sample.trim().is_empty() {
                return invalid("override 'sample' must be non-empty".to_string());
            }
            for (field, text) in [("reason", &rule.reason), ("source", &rule.source)] {
                if text.trim().is_empty() {
                    return invalid(format!(
                        "override for sample '{}' must provide a non-empty '{field}'",
                        rule.sample
                    ));
                }
            }
            if !rule.expect_rel_tol.is_finite() || rule.expect_rel_tol < 0.0 {
                return Err(XsecError::value(
                    "expect_rel_tol",
                    rule.expect_rel_tol,
                    "must be finite and >= 0",
                ));
            }
        }
        Ok(manifest)
    }
}
