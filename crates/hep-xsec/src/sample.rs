use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, XsecError};
use crate::lint::LintRule;
use crate::pack::strip_x_extensions;
use crate::process::{ChargeConjugate, IncludeTag, SqrtSGeV};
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
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Mlm => "mlm",
            Self::Fxfx => "fxfx",
            Self::Ckkw => "ckkw",
            Self::Unknown => "unknown",
        }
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

impl GeneratorWitness {
    pub fn cross_section(&self) -> Result<CrossSection> {
        let mut present = Vec::new();
        if let Some(v) = self.xsec_pb {
            present.push((v, XsecUnit::Pb));
        }
        if let Some(v) = self.xsec_fb {
            present.push((v, XsecUnit::Fb));
        }
        if let Some(v) = self.xsec_nb {
            present.push((v, XsecUnit::Nb));
        }
        if let Some(v) = self.xsec_mb {
            present.push((v, XsecUnit::Mb));
        }
        if present.len() != 1 {
            return Err(XsecError::InvalidAnalysis(format!(
                "generator witness must specify exactly one of xsec_pb, xsec_fb, xsec_nb, xsec_mb (found {})",
                present.len()
            )));
        }
        let (v, u) = present[0];
        if self.signed {
            CrossSection::from_unit_signed(v, u)
        } else {
            CrossSection::from_unit(v, u)
        }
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
        let mut present = Vec::new();
        if let Some(v) = self.xsec_pb {
            present.push((v, XsecUnit::Pb));
        }
        if let Some(v) = self.xsec_fb {
            present.push((v, XsecUnit::Fb));
        }
        if let Some(v) = self.xsec_nb {
            present.push((v, XsecUnit::Nb));
        }
        if let Some(v) = self.xsec_mb {
            present.push((v, XsecUnit::Mb));
        }
        if present.len() != 1 {
            return Err(XsecError::InvalidAnalysis(
                "override set/expect must specify exactly one of xsec_pb, xsec_fb, xsec_nb, xsec_mb"
                    .to_string(),
            ));
        }
        CrossSection::from_unit(present[0].0, present[0].1)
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
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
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

/// Walk a parsed [`toml::Value`] tree before `serde_json::to_value` conversion and return the
/// dotted key path and value of the first non-finite float (`NaN`, `inf`, `-inf`), if any.
///
/// `serde_json::to_value` silently maps non-finite floats to JSON `null`, which would turn an
/// invalid optional TOML float (e.g. `filter_eff = nan`) into `None` and apply defaults.
pub(crate) fn find_non_finite_toml_float(val: &toml::Value, path: &str) -> Option<(String, f64)> {
    match val {
        toml::Value::Float(f) if !f.is_finite() => Some((
            if path.is_empty() {
                "<root>".to_string()
            } else {
                path.to_string()
            },
            *f,
        )),
        toml::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let child = if path.is_empty() {
                    format!("[{idx}]")
                } else {
                    format!("{path}[{idx}]")
                };
                if let Some(hit) = find_non_finite_toml_float(item, &child) {
                    return Some(hit);
                }
            }
            None
        }
        toml::Value::Table(tbl) => {
            for (k, v) in tbl {
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if let Some(hit) = find_non_finite_toml_float(v, &child) {
                    return Some(hit);
                }
            }
            None
        }
        _ => None,
    }
}

impl AnalysisManifest {
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let raw_val: toml::Value = toml::from_str(input)?;
        if let Some((path, bad)) = find_non_finite_toml_float(&raw_val, "") {
            return Err(XsecError::InvalidAnalysis(format!(
                "non-finite float ({bad}) at TOML key '{path}' is not allowed"
            )));
        }
        let mut json_val = serde_json::to_value(raw_val)?;

        // Peek schema BEFORE strict `deny_unknown_fields` deserialization so future `/1`
        // schemas always report "unsupported schema" rather than "unknown field".
        if let Some(schema_str) = json_val.get("schema").and_then(serde_json::Value::as_str) {
            if schema_str != "xsec-analysis/0" {
                return Err(XsecError::InvalidAnalysis(format!(
                    "unsupported analysis schema '{schema_str}', expected 'xsec-analysis/0'"
                )));
            }
        }

        let extensions = strip_x_extensions(&mut json_val)?;
        let mut m: Self = serde_json::from_value(json_val).map_err(|e| {
            XsecError::InvalidAnalysis(format!("strict schema validation failed: {e}"))
        })?;
        m.extensions = extensions;

        if m.schema != "xsec-analysis/0" {
            return Err(XsecError::InvalidAnalysis(format!(
                "unsupported analysis schema '{}', expected 'xsec-analysis/0'",
                m.schema
            )));
        }
        if let Some(tev) = m.defaults.sqrt_s_tev {
            SqrtSGeV::from_tev(tev)?;
        }
        for key in m.lint.keys() {
            if LintRule::from_token(key).is_none() {
                return Err(XsecError::InvalidAnalysis(format!(
                    "unknown lint rule '{key}' in [lint] table"
                )));
            }
        }
        for ov in &m.overrides {
            if ov.sample.trim().is_empty() {
                return Err(XsecError::InvalidAnalysis(
                    "override 'sample' must be non-empty".to_string(),
                ));
            }
            if ov.reason.trim().is_empty() {
                return Err(XsecError::InvalidAnalysis(format!(
                    "override for sample '{}' must provide a non-empty 'reason'",
                    ov.sample
                )));
            }
            if ov.source.trim().is_empty() {
                return Err(XsecError::InvalidAnalysis(format!(
                    "override for sample '{}' must provide a non-empty 'source'",
                    ov.sample
                )));
            }
            if !ov.expect_rel_tol.is_finite() || ov.expect_rel_tol < 0.0 {
                return Err(XsecError::InvalidValue {
                    field: "expect_rel_tol",
                    value: ov.expect_rel_tol,
                    reason: "must be finite and >= 0",
                });
            }
        }
        Ok(m)
    }
}
