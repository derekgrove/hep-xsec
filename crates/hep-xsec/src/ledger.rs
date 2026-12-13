//! Typed normalization ledger (`xsec-ledger/0`): combines a verified [`LockFile`],
//! integrated [`Luminosity`] (global or per-era), and per-sample MC bookkeeping
//! (`sum_gen_weights` strictly separated from `n_events_raw`) into cryptographically pinned
//! event weights, expected yields, correlated systematic shifts, and full provenance.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::lint::{LintDiagnostic, LintReport, LintRule, SuppressedLint};
use crate::lock::{LockFile, LockedPackRef, PackRegistry};
use crate::process::SqrtSGeV;
use crate::provenance::{Derivation, ExplainReport, ProductFactor};
use crate::sample::{LintLevel, LintSuppression};
use crate::unc::{effective_nuisance_components, TheoryUnc};
use crate::units::{CrossSection, LumiUnit, Luminosity, SignedNormPolicy, XsecUnit};

const LEDGER_SCHEMA: &str = "xsec-ledger/0";
const LOCK_SCHEMA: &str = "xsec-lock/0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLumiWeight {
    value: f64,
    #[serde(default)]
    signed: bool,
}

impl TryFrom<RawLumiWeight> for LumiWeight {
    type Error = XsecError;

    fn try_from(raw: RawLumiWeight) -> Result<Self> {
        if raw.signed {
            Self::from_signed(raw.value)
        } else {
            Self::new(raw.value)
        }
    }
}

/// Typed per-event luminosity weight (`w_lumi = sigma_eff * L / sum_gen_weights`).
///
/// Always finite; strictly positive unless explicitly constructed for a signed interference sample.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawLumiWeight")]
pub struct LumiWeight {
    value: f64,
    #[serde(default)]
    signed: bool,
}

impl LumiWeight {
    pub fn new(value: f64) -> Result<Self> {
        if !value.is_finite() || value <= 0.0 {
            return Err(XsecError::InvalidValue {
                field: "lumi_weight",
                value,
                reason: "must be finite and strictly positive",
            });
        }
        Ok(Self {
            value,
            signed: false,
        })
    }

    pub fn from_signed(value: f64) -> Result<Self> {
        if !value.is_finite() {
            return Err(XsecError::InvalidValue {
                field: "lumi_weight",
                value,
                reason: "must be finite",
            });
        }
        Ok(Self {
            value,
            signed: true,
        })
    }

    pub const fn weight(self) -> f64 {
        self.value
    }

    pub const fn is_signed(self) -> bool {
        self.signed
    }

    /// Reconstruct expected yield `w_lumi * sum_gen_weights`.
    pub fn expected_yield(self, sum_gen_weights: f64) -> Result<f64> {
        if !sum_gen_weights.is_finite() || sum_gen_weights == 0.0 {
            return Err(XsecError::InvalidValue {
                field: "sum_gen_weights",
                value: sum_gen_weights,
                reason: "must be finite and non-zero",
            });
        }
        let y = self.value * sum_gen_weights;
        if !y.is_finite() {
            return Err(XsecError::InvalidValue {
                field: "expected_yield",
                value: y,
                reason: "expected yield overflowed finite range",
            });
        }
        Ok(y)
    }
}

/// Per-era luminosity declaration inside a [`LedgerManifest`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EraLumiSpec {
    pub lumi: f64,
    #[serde(default = "default_lumi_unit")]
    pub unit: LumiUnit,
    /// Optional center-of-mass energy in TeV cross-checked against samples assigned to this era.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqrt_s_tev: Option<f64>,
}

fn default_lumi_unit() -> LumiUnit {
    LumiUnit::InvFb
}

impl EraLumiSpec {
    pub fn to_luminosity(&self) -> Result<Luminosity> {
        Luminosity::from_unit(self.lumi, self.unit)
    }
}

/// Per-sample Monte Carlo bookkeeping entry inside a [`LedgerManifest`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerSampleInput {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub era: Option<String>,
    /// Sum of generator event weights (`sum(w_i)`), explicitly separated from raw event count.
    pub sum_gen_weights: f64,
    /// Raw unweighted Monte Carlo event count (`N_raw > 0`).
    pub n_events_raw: u64,
    /// Optional fraction of negative-weight events in `[0.0, 1.0]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub f_neg: Option<f64>,
    /// Optional effective statistics `(sum w_i)^2 / (sum w_i^2)`; must satisfy `0 < n_eff <= n_events_raw`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n_eff: Option<f64>,
    /// Optional sum of squared generator event weights (`sum w_i^2`, strictly positive finite when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sum_gen_weights_sq: Option<f64>,
    /// Optional 64-hex SHA-256 digest of the sorted input file / lumi-section list (`compute_input_digest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_digest: Option<String>,
    /// Required explicit normalization choice for `SignPolicy::SignedInterference` samples.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_norm_policy: Option<SignedNormPolicy>,
}

/// Compute a deterministic 64-character lowercase SHA-256 hex digest over a slice of input file
/// or lumi-section identifiers.
///
/// Sorts the identifiers lexicographically (independent of caller ordering, preserving multiplicity
/// so accidental duplicate inputs change the digest) and frames each item with its 8-byte big-endian
/// UTF-8 byte length before hashing.
pub fn compute_input_digest<S: AsRef<str>>(items: &[S]) -> String {
    let mut sorted: Vec<&str> = items.iter().map(AsRef::as_ref).collect();
    sorted.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update((sorted.len() as u64).to_be_bytes());
    for item in sorted {
        let bytes = item.as_bytes();
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Declarative `xsec-ledger/0` input manifest (TOML or JSON).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerManifest {
    pub schema: String,
    /// Optional `lock_sha256` pin verified against the target `LockFile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_sha256: Option<String>,
    /// Optional global integrated luminosity value (interpreted in `lumi_unit`, default `inv_fb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lumi: Option<f64>,
    #[serde(default = "default_lumi_unit")]
    pub lumi_unit: LumiUnit,
    /// Optional per-era integrated luminosities keyed by era / campaign name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub eras: BTreeMap<String, EraLumiSpec>,
    /// Per-rule lint overrides (e.g. `XS020`, `XS021`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lints: BTreeMap<String, LintLevel>,
    /// Explicit lint suppressions with mandatory physics reasons.
    #[serde(default, rename = "suppress", skip_serializing_if = "Vec::is_empty")]
    pub suppressions: Vec<LintSuppression>,
    /// Per-sample MC bookkeeping entries (required; must be non-empty).
    #[serde(rename = "sample")]
    pub samples: Vec<LedgerSampleInput>,
}

impl LedgerManifest {
    /// Parse and strictly validate an `xsec-ledger/0` manifest from TOML.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let raw_val: toml::Value = toml::from_str(input)?;
        if let Some((path, bad)) = crate::sample::find_non_finite_toml_float(&raw_val, "") {
            return Err(XsecError::InvalidLedger(format!(
                "non-finite float ({bad}) at TOML key '{path}' is not allowed"
            )));
        }
        let json_val = serde_json::to_value(raw_val)?;
        Self::from_json_value(json_val)
    }

    /// Parse and strictly validate an `xsec-ledger/0` manifest from JSON.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let json_val: serde_json::Value = serde_json::from_str(input)?;
        Self::from_json_value(json_val)
    }

    fn from_json_value(json_val: serde_json::Value) -> Result<Self> {
        // Peek schema BEFORE strict `deny_unknown_fields` deserialization so future `/1`
        // schemas always report "unsupported ledger schema" rather than "unknown field".
        if let Some(schema_str) = json_val.get("schema").and_then(serde_json::Value::as_str) {
            if schema_str != LEDGER_SCHEMA {
                return Err(XsecError::InvalidLedger(format!(
                    "unsupported ledger schema '{schema_str}', expected '{LEDGER_SCHEMA}'"
                )));
            }
        }

        let manifest: Self = serde_json::from_value(json_val).map_err(|e| {
            XsecError::InvalidLedger(format!("strict ledger schema validation failed: {e}"))
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate all schema, luminosity, bookkeeping, lint-rule, and Cauchy-Schwarz invariants.
    pub fn validate(&self) -> Result<()> {
        if self.schema != LEDGER_SCHEMA {
            return Err(XsecError::InvalidLedger(format!(
                "unsupported ledger schema '{}', expected '{LEDGER_SCHEMA}'",
                self.schema
            )));
        }

        if let Some(pin) = &self.lock_sha256 {
            if !is_valid_sha256(pin) {
                return Err(XsecError::InvalidLedger(format!(
                    "lock_sha256 pin '{pin}' must be a 64-character lowercase hex SHA-256 digest"
                )));
            }
        }

        if let Some(lumi) = self.lumi {
            let _ = Luminosity::from_unit(lumi, self.lumi_unit)?;
        }

        for (era_name, spec) in &self.eras {
            if era_name.trim().is_empty() {
                return Err(XsecError::InvalidLedger(
                    "era key in [eras] must be non-empty".to_string(),
                ));
            }
            let _ = spec.to_luminosity()?;
            if let Some(tev) = spec.sqrt_s_tev {
                let _ = SqrtSGeV::from_tev(tev)?;
            }
        }

        for key in self.lints.keys() {
            if LintRule::from_token(key).is_none() {
                return Err(XsecError::InvalidLedger(format!(
                    "unknown lint rule '{key}' in [lints] table"
                )));
            }
        }

        for sup in &self.suppressions {
            if sup.rule.trim().is_empty() {
                return Err(XsecError::InvalidLedger(
                    "[[suppress]] entry must specify a non-empty 'rule'".to_string(),
                ));
            }
            if LintRule::from_token(&sup.rule).is_none() {
                return Err(XsecError::InvalidLedger(format!(
                    "unknown lint rule '{}' in [[suppress]] entry",
                    sup.rule
                )));
            }
            if sup.reason.trim().is_empty() {
                return Err(XsecError::InvalidLedger(format!(
                    "[[suppress]] for rule '{}' must provide a non-empty physics 'reason'",
                    sup.rule
                )));
            }
            if let Some(sname) = &sup.sample {
                if sname.trim().is_empty() {
                    return Err(XsecError::InvalidLedger(format!(
                        "[[suppress]] for rule '{}' has an empty 'sample' selector",
                        sup.rule
                    )));
                }
            }
        }

        if self.samples.is_empty() {
            return Err(XsecError::InvalidLedger(
                "ledger manifest must declare at least one [[sample]] entry".to_string(),
            ));
        }

        let mut seen_names: BTreeSet<&str> = BTreeSet::new();
        for s in &self.samples {
            if s.name.trim().is_empty() {
                return Err(XsecError::InvalidLedger(
                    "ledger sample 'name' must be non-empty".to_string(),
                ));
            }
            if !seen_names.insert(s.name.as_str()) {
                return Err(XsecError::InvalidLedger(format!(
                    "duplicate sample name '{}' in ledger manifest",
                    s.name
                )));
            }
            if let Some(era) = &s.era {
                if era.trim().is_empty() {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' has empty 'era' field",
                        s.name
                    )));
                }
            }
            if s.n_events_raw == 0 {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has n_events_raw=0 (must be > 0)",
                    s.name
                )));
            }
            if !s.sum_gen_weights.is_finite() || s.sum_gen_weights == 0.0 {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has invalid sum_gen_weights={} (must be finite and non-zero)",
                    s.name, s.sum_gen_weights
                )));
            }
            if s.sum_gen_weights < 0.0 && s.signed_norm_policy.is_none() {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has negative sum_gen_weights={} without a signed_norm_policy",
                    s.name, s.sum_gen_weights
                )));
            }
            if let Some(f_neg) = s.f_neg {
                if !f_neg.is_finite() || !(0.0..=1.0).contains(&f_neg) {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' has invalid f_neg={f_neg} (must be finite and in [0.0, 1.0])",
                        s.name
                    )));
                }
                if f_neg == 1.0 && s.sum_gen_weights > 0.0 {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' has impossible f_neg=1.0 (all negative weights) with positive sum_gen_weights={}",
                        s.name, s.sum_gen_weights
                    )));
                }
                if f_neg == 0.0 && s.sum_gen_weights < 0.0 {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' has impossible f_neg=0.0 (no negative weights) with negative sum_gen_weights={}",
                        s.name, s.sum_gen_weights
                    )));
                }
            }
            if let Some(n_eff) = s.n_eff {
                let n_raw_f = s.n_events_raw as f64;
                if !n_eff.is_finite() || n_eff <= 0.0 || n_eff > n_raw_f {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' violates Cauchy-Schwarz bound: n_eff={n_eff} must satisfy 0 < n_eff <= n_events_raw ({})",
                        s.name, s.n_events_raw
                    )));
                }
            }
            if let Some(s2) = s.sum_gen_weights_sq {
                if !s2.is_finite() || s2 <= 0.0 {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' has invalid sum_gen_weights_sq={s2} (must be finite and strictly positive)",
                        s.name
                    )));
                }
                let computed_n_eff = (s.sum_gen_weights * s.sum_gen_weights) / s2;
                let n_raw_f = s.n_events_raw as f64;
                if !computed_n_eff.is_finite() || computed_n_eff <= 0.0 {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' derived n_eff=(sum_gen_weights)^2/sum_gen_weights_sq={computed_n_eff} must be finite and strictly positive",
                        s.name
                    )));
                }
                if computed_n_eff > n_raw_f * (1.0 + 1e-9) {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' violates Cauchy-Schwarz bound: (sum_gen_weights)^2 / sum_gen_weights_sq = {computed_n_eff} > n_events_raw ({})",
                        s.name, s.n_events_raw
                    )));
                }
                if let Some(n_eff) = s.n_eff {
                    let rel_diff = (n_eff - computed_n_eff).abs() / computed_n_eff.max(1e-30);
                    if rel_diff > 1e-6 {
                        return Err(XsecError::InvalidLedger(format!(
                            "sample '{}' declared n_eff={n_eff} disagrees with (sum_gen_weights)^2 / sum_gen_weights_sq = {computed_n_eff} (rel_diff={rel_diff:.3e} > 1e-6)",
                            s.name
                        )));
                    }
                }
            }
            if let Some(d) = &s.input_digest {
                if !is_valid_sha256(d) {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' has invalid input_digest '{d}' (must be a 64-character lowercase hex SHA-256 digest)",
                        s.name
                    )));
                }
            }
        }

        Ok(())
    }
}

/// Options controlling [`build_ledger`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LedgerOptions {
    pub strict: bool,
}

impl LedgerOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }
}

/// Asymmetric expected-yield variation pair (`down` and `up`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YieldShift {
    pub down_yield: f64,
    pub up_yield: f64,
    pub down_rel: f64,
    pub up_rel: f64,
}

/// Aggregated cross-sample correlated systematic yield shift for one correlation tag.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelatedYieldShift {
    pub tag: String,
    pub samples: Vec<String>,
    pub nominal_yield: f64,
    pub down_yield: f64,
    pub up_yield: f64,
    pub down_abs: f64,
    pub up_abs: f64,
    pub down_rel: f64,
    pub up_rel: f64,
}

/// One compiled, audited sample record inside a [`NormLedger`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerSample {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub era: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    pub sqrt_s_gev: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, f64>,
    pub xsec_pb: f64,
    pub lumi_inv_pb: f64,
    pub sum_gen_weights: f64,
    pub n_events_raw: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub f_neg: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n_eff: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sum_gen_weights_sq: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mc_stat_yield: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mc_stat_rel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_digest: Option<String>,
    pub lumi_weight: LumiWeight,
    pub expected_yield: f64,
    pub signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_norm_policy: Option<SignedNormPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unc: Option<TheoryUnc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_yield_shift: Option<YieldShift>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub component_yield_shifts: BTreeMap<String, YieldShift>,
    pub refs: Vec<String>,
}

/// Canonical hashed payload of a compiled `xsec-ledger/0` document.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormLedgerPayload {
    pub schema: String,
    pub lock_sha256: String,
    pub packs: BTreeMap<String, LockedPackRef>,
    /// Resolved per-era integrated luminosities in `pb^-1`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub eras_inv_pb: BTreeMap<String, f64>,
    pub samples: BTreeMap<String, LedgerSample>,
    pub total_expected_yield: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_mc_stat_yield: Option<f64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub correlated_yield_shifts: BTreeMap<String, CorrelatedYieldShift>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_correlated_yield_shift: Option<YieldShift>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed_lints: Vec<SuppressedLint>,
}

/// Compiled, cryptographically pinned `xsec-ledger/0` normalization ledger.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormLedger {
    pub schema: String,
    pub ledger_sha256: String,
    pub payload: NormLedgerPayload,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, serde_json::Value>,
}

/// Result of compiling a [`LedgerManifest`] against a [`LockFile`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct LedgerBuildResult {
    pub ledger: NormLedger,
    pub lint_report: LintReport,
}

impl NormLedger {
    /// Serialize the canonical payload bytes and compute its SHA-256 hex digest.
    pub fn from_payload(payload: NormLedgerPayload) -> Result<Self> {
        if payload.schema != LEDGER_SCHEMA {
            return Err(XsecError::InvalidLedger(format!(
                "unsupported ledger payload schema '{}', expected '{LEDGER_SCHEMA}'",
                payload.schema
            )));
        }
        if !is_valid_sha256(&payload.lock_sha256) {
            return Err(XsecError::InvalidLedger(format!(
                "ledger payload lock_sha256 '{}' must be a 64-character lowercase hex SHA-256 digest",
                payload.lock_sha256
            )));
        }
        let canonical_payload = serde_json::to_vec(&payload)?;
        let hash = sha256_hex(&canonical_payload);
        Ok(Self {
            schema: LEDGER_SCHEMA.to_string(),
            ledger_sha256: hash,
            payload,
            meta: BTreeMap::new(),
        })
    }

    /// Parse and strictly verify a compiled `xsec-ledger/0` document's schema, SHA-256 digest,
    /// and semantic invariants.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let val: serde_json::Value = serde_json::from_str(input)
            .map_err(|e| XsecError::InvalidLedger(format!("invalid ledger JSON: {e}")))?;

        // Peek schema BEFORE strict `deny_unknown_fields` deserialization so future `/1`
        // schemas always report "unsupported ledger schema" rather than "unknown field".
        if let Some(schema_str) = val.get("schema").and_then(serde_json::Value::as_str) {
            if schema_str != LEDGER_SCHEMA {
                return Err(XsecError::InvalidLedger(format!(
                    "unsupported ledger schema '{schema_str}', expected '{LEDGER_SCHEMA}'"
                )));
            }
        }
        if let Some(payload_schema) = val
            .get("payload")
            .and_then(|p| p.get("schema"))
            .and_then(serde_json::Value::as_str)
        {
            if payload_schema != LEDGER_SCHEMA {
                return Err(XsecError::InvalidLedger(format!(
                    "unsupported ledger payload schema '{payload_schema}', expected '{LEDGER_SCHEMA}'"
                )));
            }
        }

        let ledger: Self = serde_json::from_value(val).map_err(|e| {
            XsecError::InvalidLedger(format!("strict ledger JSON validation failed: {e}"))
        })?;
        ledger.verify_hash()?;
        validate_ledger_semantics(&ledger)?;
        Ok(ledger)
    }

    pub fn to_canonical_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn to_pretty_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Recompute canonical payload SHA-256 and verify it matches `self.ledger_sha256`.
    pub fn verify_hash(&self) -> Result<()> {
        if self.schema != LEDGER_SCHEMA {
            return Err(XsecError::InvalidLedger(format!(
                "unsupported ledger schema '{}', expected '{LEDGER_SCHEMA}'",
                self.schema
            )));
        }
        if self.payload.schema != LEDGER_SCHEMA {
            return Err(XsecError::InvalidLedger(format!(
                "unsupported ledger payload schema '{}', expected '{LEDGER_SCHEMA}'",
                self.payload.schema
            )));
        }
        let expected = sha256_hex(&serde_json::to_vec(&self.payload)?);
        if self.ledger_sha256 != expected {
            return Err(XsecError::InvalidLedger(format!(
                "ledger_sha256 mismatch: file declares {}, recomputed {expected}",
                self.ledger_sha256
            )));
        }
        Ok(())
    }

    /// Verify this ledger's own cryptographic hash, the target [`LockFile`]'s hash, and that
    /// `self.payload.lock_sha256 == lock.lock_sha256`.
    pub fn verify_against_lock(&self, lock: &LockFile) -> Result<()> {
        self.verify_hash()?;
        verify_lock_hash(lock)?;
        if self.payload.lock_sha256 != lock.lock_sha256 {
            return Err(XsecError::LedgerLockMismatch {
                expected: self.payload.lock_sha256.clone(),
                actual: lock.lock_sha256.clone(),
            });
        }
        Ok(())
    }

    /// Build a self-verifying [`ExplainReport`] tracing a sample's `LumiWeight = sigma_eff * L / sumW`
    /// all the way back to the primary paper.
    pub fn explain_sample(
        &self,
        sample_name: &str,
        lock: &LockFile,
        registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.explain_inner(sample_name, lock, registry, true)
    }

    /// Build a self-verifying [`ExplainReport`] tracing a sample's expected yield `Y = sigma_eff * L`
    /// all the way back to the primary paper.
    pub fn explain_yield(
        &self,
        sample_name: &str,
        lock: &LockFile,
        registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.explain_inner(sample_name, lock, registry, false)
    }

    /// Build a self-verifying [`ExplainReport`] tracing a sample's exact MC statistical uncertainty
    /// `sigma_stat(Y) = |w_lumi| * sqrt(sum_gen_weights_sq)` (expanding `w_lumi` back to the
    /// primary paper when `lock` is provided) and effective statistics
    /// `N_eff = (sum_gen_weights)^2 / sum_gen_weights_sq`.
    pub fn explain_mc_stat(
        &self,
        sample_name: &str,
        lock: Option<&LockFile>,
        registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.verify_hash()?;
        validate_ledger_semantics(self)?;
        let sample = self.payload.samples.get(sample_name).ok_or_else(|| {
            XsecError::InvalidLedger(format!(
                "sample '{sample_name}' not found in normalization ledger"
            ))
        })?;
        let Some(sum_w2) = sample.sum_gen_weights_sq else {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{sample_name}' has no sum_gen_weights_sq; MC statistical uncertainty derivation unavailable"
            )));
        };
        let sqrt_s2 = libm::sqrt(sum_w2);
        let computed_n_eff = (sample.sum_gen_weights * sample.sum_gen_weights) / sum_w2;
        let mc_stat_yield = sample
            .mc_stat_yield
            .unwrap_or_else(|| norm_zero(sample.lumi_weight.weight().abs() * sqrt_s2));
        let mc_stat_rel = sample
            .mc_stat_rel
            .unwrap_or_else(|| norm_zero(sqrt_s2 / sample.sum_gen_weights.abs()));

        let sqrt_node = Derivation::Derived {
            pack_id: "ledger".to_string(),
            edition: "mc_stat".to_string(),
            entry_id: format!("{sample_name}:sqrt_sum_w2"),
            op: crate::provenance::DerivedOp::Sqrt,
            factor: None,
            inputs: vec![Derivation::Literal {
                label: "sum_gen_weights_sq".to_string(),
                unit_label: None,
                value: sum_w2,
                note: Some(format!(
                    "sum(w_i^2) for {sample_name}; N_eff = (sum_w)^2 / sum_w2 = {computed_n_eff:.6} (N_raw={}, rel MC stat = {:.4}%)",
                    sample.n_events_raw,
                    mc_stat_rel * 100.0
                )),
            }],
            note: Some(format!(
                "sqrt(sum w_i^2); N_eff = (sum_w)^2 / sum_w2 = {computed_n_eff:.6}"
            )),
            unit: None,
            value: sqrt_s2,
            symbol: Some("\\sqrt{\\sum w_i^2}".to_string()),
        };

        let (factors, sources) = if let Some(lf) = lock {
            let w_rep = self.explain_sample(sample_name, lf, registry)?;
            let mut fs = vec![ProductFactor::new(
                "lumi_weight",
                format!("w_lumi({sample_name})"),
                1,
                w_rep.derivation,
            )];
            if sample.lumi_weight.weight() < 0.0 {
                fs.push(ProductFactor::new(
                    "abs_sign",
                    "sgn(w_lumi)",
                    1,
                    Derivation::Literal {
                        label: "sgn(w_lumi)".to_string(),
                        unit_label: None,
                        value: -1.0,
                        note: Some(
                            "|w_lumi| = -1 * w_lumi for signed negative luminosity weight"
                                .to_string(),
                        ),
                    },
                ));
            }
            fs.push(ProductFactor::new(
                "sqrt_sum_w2",
                "sqrt(sum_w2)",
                1,
                sqrt_node,
            ));
            (fs, w_rep.sources)
        } else {
            let fs = vec![
                ProductFactor::new(
                    "lumi_weight",
                    "|w_lumi|",
                    1,
                    Derivation::Literal {
                        label: "|w_lumi|".to_string(),
                        unit_label: Some("events/weight".to_string()),
                        value: sample.lumi_weight.weight().abs(),
                        note: Some(format!(
                            "|w_lumi| = |sigma_eff * L / sum_w| (sigma_eff={} pb, L={} pb^-1, sum_w={})",
                            sample.xsec_pb, sample.lumi_inv_pb, sample.sum_gen_weights
                        )),
                    },
                ),
                ProductFactor::new("sqrt_sum_w2", "sqrt(sum_w2)", 1, sqrt_node),
            ];
            (fs, BTreeMap::new())
        };

        let deriv = Derivation::Product {
            factors,
            unit: None,
            value: mc_stat_yield,
        };
        ExplainReport::from_derivation(
            format!("{sample_name} (mc_stat_yield)"),
            Some(f64::from(sample.sqrt_s_gev) / 1000.0),
            deriv,
            None,
            sources,
            Some(self.ledger_sha256.clone()),
            self.payload.packs.clone(),
        )
    }

    fn explain_inner(
        &self,
        sample_name: &str,
        lock: &LockFile,
        registry: Option<&PackRegistry>,
        as_lumi_weight: bool,
    ) -> Result<ExplainReport> {
        self.verify_against_lock(lock)?;
        let ledger_sample = self.payload.samples.get(sample_name).ok_or_else(|| {
            XsecError::InvalidLedger(format!("sample '{sample_name}' not found in ledger"))
        })?;
        let locked_sample = lock.payload.samples.get(sample_name).ok_or_else(|| {
            XsecError::InvalidLedger(format!("sample '{sample_name}' not found in lockfile"))
        })?;

        let sigma_report = locked_sample.explain(lock, registry)?;
        let sigma_val = sigma_report.derivation.value();
        let sigma_label = format!("sigma_eff({sample_name})");

        let mut factors = vec![ProductFactor::new(
            "xsec",
            sigma_label,
            1,
            sigma_report.derivation,
        )];

        if ledger_sample.signed
            && ledger_sample.signed_norm_policy == Some(SignedNormPolicy::AbsoluteMagnitude)
            && sigma_val < 0.0
        {
            factors.push(ProductFactor::new(
                "sign_policy",
                "sgn_abs",
                1,
                Derivation::Literal {
                    label: "sgn_abs".to_string(),
                    unit_label: None,
                    value: -1.0,
                    note: Some(
                        "SignedNormPolicy::AbsoluteMagnitude flips negative interference cross section to |sigma|"
                            .to_string(),
                    ),
                },
            ));
        }

        let lumi_note = match &ledger_sample.era {
            Some(era) => format!(
                "integrated luminosity for era '{era}' ({} fb^-1)",
                ledger_sample.lumi_inv_pb / 1000.0
            ),
            None => format!(
                "global integrated luminosity ({} fb^-1)",
                ledger_sample.lumi_inv_pb / 1000.0
            ),
        };
        factors.push(ProductFactor::new(
            "lumi",
            "L",
            1,
            Derivation::Literal {
                label: "L".to_string(),
                unit_label: Some("pb^-1".to_string()),
                value: ledger_sample.lumi_inv_pb,
                note: Some(lumi_note),
            },
        ));

        let (title, value) = if as_lumi_weight {
            factors.push(ProductFactor::new(
                "sum_gen_weights",
                "sumW",
                -1,
                Derivation::Literal {
                    label: "sumW".to_string(),
                    unit_label: None,
                    value: ledger_sample.sum_gen_weights,
                    note: Some(format!(
                        "sum of generator event weights over N_raw={} MC events",
                        ledger_sample.n_events_raw
                    )),
                },
            ));
            (
                format!("w_lumi({sample_name})"),
                ledger_sample.lumi_weight.weight(),
            )
        } else {
            (
                format!("expected_yield({sample_name})"),
                ledger_sample.expected_yield,
            )
        };

        let deriv = Derivation::Product {
            factors,
            unit: None,
            value,
        };

        let sqrt_s_tev = Some(f64::from(ledger_sample.sqrt_s_gev) / 1000.0);
        ExplainReport::from_derivation(
            title,
            sqrt_s_tev,
            deriv,
            sigma_report.unc,
            sigma_report.sources,
            Some(lock.lock_sha256.clone()),
            self.payload.packs.clone(),
        )
    }
}

/// Build a normalization ledger and return `Err(XsecError::LintDenied)` if any `Deny` diagnostic fired.
pub fn build_ledger_checked(
    manifest: &LedgerManifest,
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    opts: LedgerOptions,
) -> Result<LedgerBuildResult> {
    let out = build_ledger(manifest, lock, registry, opts)?;
    let denied = out.lint_report.denied_count();
    if denied > 0 {
        return Err(XsecError::LintDenied { denied });
    }
    Ok(out)
}

/// Compile a [`LedgerManifest`] against a verified [`LockFile`] (and optional [`PackRegistry`] for
/// deferred off-node samples), checking negative-weight traps and propagating correlated shifts.
pub fn build_ledger(
    manifest: &LedgerManifest,
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    opts: LedgerOptions,
) -> Result<LedgerBuildResult> {
    manifest.validate()?;
    verify_lock_hash(lock)?;
    if let Some(reg) = registry {
        lock.verify_lock_packs(reg)?;
    }

    if let Some(expected) = &manifest.lock_sha256 {
        if expected != &lock.lock_sha256 {
            return Err(XsecError::LedgerLockMismatch {
                expected: expected.clone(),
                actual: lock.lock_sha256.clone(),
            });
        }
    }

    let mut eras_inv_pb: BTreeMap<String, f64> = BTreeMap::new();
    let mut eras_lumi: BTreeMap<String, Luminosity> = BTreeMap::new();
    for (era_name, spec) in &manifest.eras {
        let lumi = spec.to_luminosity()?;
        eras_inv_pb.insert(era_name.clone(), lumi.inv_pb());
        eras_lumi.insert(era_name.clone(), lumi);
    }
    let global_lumi = manifest
        .lumi
        .map(|v| Luminosity::from_unit(v, manifest.lumi_unit))
        .transpose()?;

    let mut lint_report = LintReport::default();
    let mut used_suppressions: BTreeSet<usize> = BTreeSet::new();
    let mut used_eras: BTreeSet<String> = BTreeSet::new();
    let mut samples: BTreeMap<String, LedgerSample> = BTreeMap::new();

    for input in &manifest.samples {
        let ls = lock.payload.samples.get(&input.name).ok_or_else(|| {
            XsecError::InvalidLedger(format!(
                "sample '{}' not found in lockfile '{}'",
                input.name, lock.lock_sha256
            ))
        })?;

        let (xsec_pb, unc) = if let Some(xs) = ls.xsec_pb {
            (xs, ls.unc.clone())
        } else {
            let Some(reg) = registry else {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' is an off-node deferred sample; a PackRegistry is required to resolve its cross section",
                    input.name
                )));
            };
            let resolved =
                crate::export::json::resolve_off_node_sample(ls, reg)?.ok_or_else(|| {
                    XsecError::InvalidLedger(format!(
                        "sample '{}' has no resolvable cross section in lockfile or registry",
                        input.name
                    ))
                })?;
            (resolved.xsec_pb, ls.unc.clone().or(resolved.unc))
        };

        let xsec = if ls.signed {
            CrossSection::from_unit_signed(xsec_pb, XsecUnit::Pb)?
        } else {
            CrossSection::from_pb(xsec_pb)?
        };

        // Resolve luminosity: explicit `input.era` -> `ls.campaign` in `[eras]` -> global `lumi`.
        let (lumi, resolved_era) = if let Some(era_name) = &input.era {
            let &l = eras_lumi.get(era_name).ok_or_else(|| {
                XsecError::InvalidLedger(format!(
                    "sample '{}' references unknown era '{}' (not declared in [eras])",
                    input.name, era_name
                ))
            })?;
            (l, Some(era_name.clone()))
        } else if let Some(camp) = &ls.campaign {
            if let Some(&l) = eras_lumi.get(camp) {
                (l, Some(camp.clone()))
            } else if let Some(gl) = global_lumi {
                if !manifest.eras.is_empty() {
                    emit_ledger_lint(
                        &mut lint_report,
                        LintRule::EraFallbackToGlobalLumi,
                        Some(&input.name),
                        &manifest.lints,
                        &manifest.suppressions,
                        &mut used_suppressions,
                        opts.strict,
                        format!(
                            "sample '{}' (campaign '{camp}') matched no entry in [eras] ({:?}) and fell back to global lumi; fix the era key or suppress XS022 if intentional",
                            input.name,
                            manifest.eras.keys().collect::<Vec<_>>()
                        ),
                    );
                }
                (gl, None)
            } else {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' (campaign '{camp}') has no matching entry in [eras] and no global 'lumi' declared",
                    input.name
                )));
            }
        } else if let Some(gl) = global_lumi {
            (gl, None)
        } else {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{}' has no era specified and no global 'lumi' declared",
                input.name
            )));
        };

        if let Some(era_name) = &resolved_era {
            used_eras.insert(era_name.clone());
            if let Some(era_tev) = manifest.eras.get(era_name).and_then(|e| e.sqrt_s_tev) {
                let era_gev = SqrtSGeV::from_tev(era_tev)?.gev();
                if era_gev != ls.sqrt_s_gev {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' has sqrt_s={} TeV ({} GeV), which disagrees with era '{}' sqrt_s_tev={} TeV ({} GeV)",
                        input.name,
                        f64::from(ls.sqrt_s_gev) / 1000.0,
                        ls.sqrt_s_gev,
                        era_name,
                        era_tev,
                        era_gev
                    )));
                }
            }
        }

        let (expected_yield, lumi_weight, signed_norm_policy) = if ls.signed {
            let Some(policy) = input.signed_norm_policy else {
                return Err(XsecError::SignedNormalizationRequired);
            };
            let y = norm_zero(lumi.expected_yield_signed(xsec, policy));
            if !y.is_finite() {
                return Err(XsecError::InvalidValue {
                    field: "expected_yield",
                    value: y,
                    reason: "expected yield overflowed finite range",
                });
            }
            if !input.sum_gen_weights.is_finite() || input.sum_gen_weights == 0.0 {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has invalid sum_gen_weights={}",
                    input.name, input.sum_gen_weights
                )));
            }
            let w = LumiWeight::from_signed(norm_zero(y / input.sum_gen_weights))?;
            (y, w, Some(policy))
        } else {
            if !input.sum_gen_weights.is_finite() || input.sum_gen_weights <= 0.0 {
                return Err(XsecError::InvalidLedger(format!(
                    "non-signed sample '{}' requires strictly positive sum_gen_weights (got {})",
                    input.name, input.sum_gen_weights
                )));
            }
            let y = norm_zero(lumi.expected_yield(xsec)?);
            if !y.is_finite() {
                return Err(XsecError::InvalidValue {
                    field: "expected_yield",
                    value: y,
                    reason: "expected yield overflowed finite range",
                });
            }
            let w = LumiWeight::new(norm_zero(y / input.sum_gen_weights))?;
            (y, w, None)
        };

        // Derive effective statistics and exact MC statistical error when `sum_gen_weights_sq` is given.
        let raw_f = input.n_events_raw as f64;
        let (effective_n_eff, mc_stat_yield, mc_stat_rel) = if let Some(s2) =
            input.sum_gen_weights_sq
        {
            let computed_n_eff = (input.sum_gen_weights * input.sum_gen_weights) / s2;
            if !computed_n_eff.is_finite() || computed_n_eff <= 0.0 {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' derived n_eff={computed_n_eff} is invalid",
                    input.name
                )));
            }
            let sqrt_s2 = libm::sqrt(s2);
            let stat_y = norm_zero(lumi_weight.weight().abs() * sqrt_s2);
            let stat_rel = norm_zero(sqrt_s2 / input.sum_gen_weights.abs());
            if !stat_y.is_finite() || stat_y <= 0.0 {
                return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' computed mc_stat_yield={stat_y} must be finite and strictly positive",
                        input.name
                    )));
            }
            if !stat_rel.is_finite() || stat_rel <= 0.0 {
                return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' computed mc_stat_rel={stat_rel} must be finite and strictly positive",
                        input.name
                    )));
            }
            let alt_stat_y = expected_yield.abs() / libm::sqrt(computed_n_eff);
            let stat_denom = stat_y.abs().max(alt_stat_y.abs()).max(1e-30);
            if !alt_stat_y.is_finite() || (stat_y - alt_stat_y).abs() / stat_denom > 1e-9 {
                return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' mc_stat_yield ({stat_y}) disagrees with |expected_yield|/sqrt(n_eff) ({alt_stat_y})",
                        input.name
                    )));
            }
            let n_eff_val = input
                .n_eff
                .unwrap_or_else(|| norm_zero(computed_n_eff.min(raw_f)));
            (Some(n_eff_val), Some(stat_y), Some(stat_rel))
        } else {
            (input.n_eff, None, None)
        };

        // Negative-weight trap lint checks (`XS020`, `XS021`, `XS024`).
        let sum_equals_raw = (input.sum_gen_weights - raw_f).abs() <= 1e-9 * raw_f.max(1.0);
        if let Some(f_neg) = input.f_neg.filter(|&f| f > 0.0) {
            if sum_equals_raw {
                emit_ledger_lint(
                    &mut lint_report,
                    LintRule::NegativeWeightSumTrap,
                    Some(&input.name),
                    &manifest.lints,
                    &manifest.suppressions,
                    &mut used_suppressions,
                    opts.strict,
                    format!(
                        "sample '{}' has negative-weight fraction f_neg={f_neg:.4} > 0, yet sum_gen_weights={} equals n_events_raw={} (did you pass raw N_events instead of sum(w_i)?)",
                        input.name, input.sum_gen_weights, input.n_events_raw
                    ),
                );
            }
        } else if let Some(n_eff) = effective_n_eff {
            if n_eff < raw_f * (1.0 - 1e-6) && sum_equals_raw {
                emit_ledger_lint(
                    &mut lint_report,
                    LintRule::NonUniformWeightSumEqualsRaw,
                    Some(&input.name),
                    &manifest.lints,
                    &manifest.suppressions,
                    &mut used_suppressions,
                    opts.strict,
                    format!(
                        "sample '{}' has non-uniform event weights (n_eff={n_eff} < n_events_raw={}), yet sum_gen_weights={} equals n_events_raw={} (verify sum_gen_weights is sum(w_i))",
                        input.name, input.n_events_raw, input.sum_gen_weights, input.n_events_raw
                    ),
                );
            }
        } else if sum_equals_raw && input.f_neg.is_none() && effective_n_eff.is_none() {
            emit_ledger_lint(
                &mut lint_report,
                LintRule::RawSumWeightsFnegOmitted,
                Some(&input.name),
                &manifest.lints,
                &manifest.suppressions,
                &mut used_suppressions,
                opts.strict,
                format!(
                    "sample '{}' has sum_gen_weights={} equal to n_events_raw={} with neither f_neg nor n_eff declared; declare f_neg = 0.0 if genuinely unweighted or verify negative-weight bookkeeping",
                    input.name, input.sum_gen_weights, input.n_events_raw
                ),
            );
        }

        // Per-sample yield shifts (`total_yield_shift` and `component_yield_shifts`).
        let (total_yield_shift, component_yield_shifts) = match &unc {
            Some(u) => {
                let tot = u.total()?;
                let total_shift = yield_shift_from_rel(expected_yield, tot.down, tot.up);
                let mut comp_shifts = BTreeMap::new();
                for (cname, comp) in &u.components {
                    comp_shifts.insert(
                        cname.clone(),
                        yield_shift_from_rel(expected_yield, comp.down, comp.up),
                    );
                }
                (Some(total_shift), comp_shifts)
            }
            None => (None, BTreeMap::new()),
        };

        samples.insert(
            input.name.clone(),
            LedgerSample {
                name: input.name.clone(),
                dataset: ls.dataset.clone(),
                era: resolved_era,
                campaign: ls.campaign.clone(),
                sqrt_s_gev: ls.sqrt_s_gev,
                process: ls.process.clone(),
                params: ls.params.clone(),
                xsec_pb: norm_zero(xsec_pb),
                lumi_inv_pb: lumi.inv_pb(),
                sum_gen_weights: norm_zero(input.sum_gen_weights),
                n_events_raw: input.n_events_raw,
                f_neg: input.f_neg.map(norm_zero),
                n_eff: effective_n_eff,
                sum_gen_weights_sq: input.sum_gen_weights_sq.map(norm_zero),
                mc_stat_yield,
                mc_stat_rel,
                input_digest: input.input_digest.clone(),
                lumi_weight,
                expected_yield,
                signed: ls.signed,
                signed_norm_policy,
                unc,
                total_yield_shift,
                component_yield_shifts,
                refs: ls.refs.clone(),
            },
        );
    }

    // Flag any declared `[eras.<name>]` that no sample resolved to (`XS023`).
    for era_name in manifest.eras.keys() {
        if !used_eras.contains(era_name) {
            emit_ledger_lint(
                &mut lint_report,
                LintRule::UnusedEra,
                None,
                &manifest.lints,
                &manifest.suppressions,
                &mut used_suppressions,
                opts.strict,
                format!(
                    "declared era '[eras.{era_name}]' is not resolved by any sample in the ledger"
                ),
            );
        }
    }

    // Flag any unused suppressions (`XS018`).
    for (idx, sup) in manifest.suppressions.iter().enumerate() {
        if !used_suppressions.contains(&idx) {
            emit_ledger_lint_unsuppressible(
                &mut lint_report,
                LintRule::UnusedSuppression,
                None,
                &manifest.lints,
                opts.strict,
                format!(
                    "unused ledger lint suppression for rule '{}' (reason: {})",
                    sup.rule, sup.reason
                ),
            );
        }
    }

    // Sort suppressed lints deterministically so `ledger_sha256` is invariant under manifest order.
    lint_report.suppressed.sort_by(|a, b| {
        (&a.sample, &a.code, &a.rule, &a.reason).cmp(&(&b.sample, &b.code, &b.rule, &b.reason))
    });

    // Sum total expected yield in deterministic sorted `BTreeMap` order so `ledger_sha256`
    // is bit-identical regardless of `[[sample]]` declaration order in the manifest.
    let total_expected_yield = norm_zero(samples.values().map(|s| s.expected_yield).sum::<f64>());
    if !total_expected_yield.is_finite() {
        return Err(XsecError::InvalidValue {
            field: "total_expected_yield",
            value: total_expected_yield,
            reason: "summed expected yield overflowed finite range",
        });
    }

    // Total MC statistical uncertainty in quadrature iff ALL samples provide `mc_stat_yield`.
    let total_mc_stat_yield =
        if !samples.is_empty() && samples.values().all(|s| s.mc_stat_yield.is_some()) {
            let sum_sq: f64 = samples
                .values()
                .map(|s| {
                    let sy = s.mc_stat_yield.unwrap();
                    sy * sy
                })
                .sum();
            let tot = norm_zero(libm::sqrt(sum_sq));
            if !tot.is_finite() || tot <= 0.0 {
                return Err(XsecError::InvalidValue {
                    field: "total_mc_stat_yield",
                    value: tot,
                    reason: "total MC statistical uncertainty must be finite and strictly positive",
                });
            }
            Some(tot)
        } else {
            None
        };

    // Propagate cross-sample correlated yield shifts grouped by explicit `correlation` tag.
    let (correlated_yield_shifts, total_correlated_yield_shift) =
        compute_correlated_yield_shifts(&samples, total_expected_yield)?;

    let payload = NormLedgerPayload {
        schema: LEDGER_SCHEMA.to_string(),
        lock_sha256: lock.lock_sha256.clone(),
        packs: lock.payload.packs.clone(),
        eras_inv_pb,
        samples,
        total_expected_yield,
        total_mc_stat_yield,
        correlated_yield_shifts,
        total_correlated_yield_shift,
        suppressed_lints: lint_report.suppressed.clone(),
    };
    let ledger = NormLedger::from_payload(payload)?;

    Ok(LedgerBuildResult {
        ledger,
        lint_report,
    })
}

/// Compute per-key correlated yield shifts (signed linear sum within each canonical correlation
/// key) and the combined total correlated shift across all samples using the unified
/// [`effective_nuisance_components`] model shared identically with Combine/`pyhf` and `correctionlib`.
///
/// - Every resolved nuisance with `correlation_key: Some(key)` correlates linearly (with signed
///   `expected_yield`) across all samples sharing `key` (and within a single sample when `key`
///   appears on multiple components).
/// - Untagged components on generator-only samples (`correlation_key: None`) remain independent
///   and enter the total variance in quadrature.
/// - Non-decomposable `TotalRule::Linear`, `Envelope`, and `Given` records fold cleanly into one
///   nuisance equal to `unc.total()?` with key `<pack>:<slug>/total` (or independent when
///   `process == None`), preserving exact single-sample and multi-era totals.
fn compute_correlated_yield_shifts(
    samples: &BTreeMap<String, LedgerSample>,
    total_expected_yield: f64,
) -> Result<(BTreeMap<String, CorrelatedYieldShift>, Option<YieldShift>)> {
    let mut tag_samples: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut tag_signed: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    let mut uncorr_dn2 = 0.0_f64;
    let mut uncorr_up2 = 0.0_f64;
    let mut any_unc = false;
    let mut has_intra_sample_shared_key = false;

    for (sname, s) in samples {
        let Some(u) = &s.unc else {
            continue;
        };
        any_unc = true;
        let y = s.expected_yield;
        let nuisances = effective_nuisance_components(s.process.as_deref(), u)?;
        let mut seen_keys_in_sample: BTreeSet<String> = BTreeSet::new();
        for nuis in nuisances {
            let d = y * nuis.down_rel;
            let u_val = y * nuis.up_rel;
            if let Some(key) = nuis.correlation_key {
                if !seen_keys_in_sample.insert(key.clone()) {
                    has_intra_sample_shared_key = true;
                }
                tag_samples
                    .entry(key.clone())
                    .or_default()
                    .insert(sname.clone());
                let entry = tag_signed.entry(key).or_insert((0.0, 0.0));
                entry.0 += d;
                entry.1 += u_val;
            } else {
                uncorr_dn2 += d * d;
                uncorr_up2 += u_val * u_val;
            }
        }
    }

    let denom = total_expected_yield.abs();
    let mut correlated_yield_shifts = BTreeMap::new();
    let mut tot_dn2 = uncorr_dn2;
    let mut tot_up2 = uncorr_up2;

    for (tag, (signed_dn, signed_up)) in &tag_signed {
        let participating: Vec<String> = tag_samples[tag].iter().cloned().collect();
        let down_abs = signed_dn.abs();
        let up_abs = signed_up.abs();
        tot_dn2 += down_abs * down_abs;
        tot_up2 += up_abs * up_abs;

        let down_rel = if denom == 0.0 { 0.0 } else { down_abs / denom };
        let up_rel = if denom == 0.0 { 0.0 } else { up_abs / denom };
        correlated_yield_shifts.insert(
            tag.clone(),
            CorrelatedYieldShift {
                tag: tag.clone(),
                samples: participating,
                nominal_yield: total_expected_yield,
                down_yield: norm_zero(total_expected_yield - signed_dn),
                up_yield: norm_zero(total_expected_yield + signed_up),
                down_abs: norm_zero(down_abs),
                up_abs: norm_zero(up_abs),
                down_rel: norm_zero(down_rel),
                up_rel: norm_zero(up_rel),
            },
        );
    }

    let total_correlated_yield_shift = if !any_unc {
        None
    } else if samples.len() == 1 && !has_intra_sample_shared_key {
        samples.values().next().and_then(|s| s.total_yield_shift)
    } else {
        let down_abs = libm::sqrt(tot_dn2);
        let up_abs = libm::sqrt(tot_up2);
        let sign = if total_expected_yield < 0.0 {
            -1.0
        } else {
            1.0
        };
        let down_rel = if denom == 0.0 { 0.0 } else { down_abs / denom };
        let up_rel = if denom == 0.0 { 0.0 } else { up_abs / denom };
        Some(YieldShift {
            down_yield: norm_zero(total_expected_yield - sign * down_abs),
            up_yield: norm_zero(total_expected_yield + sign * up_abs),
            down_rel: norm_zero(down_rel),
            up_rel: norm_zero(up_rel),
        })
    };

    Ok((correlated_yield_shifts, total_correlated_yield_shift))
}

/// Build a [`YieldShift`] from relative `(down_rel, up_rel)` magnitudes.
///
/// For positive yields, `down_yield = Y * (1 - down_rel) <= Y <= Y * (1 + up_rel) = up_yield`.
/// For negative signed-interference yields (`AlgebraicSigned`), the same multiplicative scaling
/// `Y * (1 - down_rel)` / `Y * (1 + up_rel)` scales the signed cross-section magnitude consistently.
fn yield_shift_from_rel(expected_yield: f64, down_rel: f64, up_rel: f64) -> YieldShift {
    YieldShift {
        down_yield: norm_zero(expected_yield * (1.0 - down_rel)),
        up_yield: norm_zero(expected_yield * (1.0 + up_rel)),
        down_rel: norm_zero(down_rel),
        up_rel: norm_zero(up_rel),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_ledger_lint(
    report: &mut LintReport,
    rule: LintRule,
    sample: Option<&str>,
    overrides: &BTreeMap<String, LintLevel>,
    suppressions: &[LintSuppression],
    used_suppressions: &mut BTreeSet<usize>,
    strict: bool,
    message: String,
) {
    for (idx, sup) in suppressions.iter().enumerate() {
        if !rule.matches_token(&sup.rule) || sup.reason.trim().is_empty() {
            continue;
        }
        let sample_matches = match (&sup.sample, sample) {
            (Some(target), Some(actual)) => target == actual,
            (Some(_), None) => false,
            (None, _) => true,
        };
        if sample_matches {
            used_suppressions.insert(idx);
            report.suppressed.push(SuppressedLint {
                code: rule.code().to_string(),
                rule: rule.name().to_string(),
                sample: sample.unwrap_or("<ledger>").to_string(),
                reason: sup.reason.clone(),
            });
            return;
        }
    }
    emit_ledger_lint_unsuppressible(report, rule, sample, overrides, strict, message);
}

fn emit_ledger_lint_unsuppressible(
    report: &mut LintReport,
    rule: LintRule,
    sample: Option<&str>,
    overrides: &BTreeMap<String, LintLevel>,
    strict: bool,
    message: String,
) {
    let level = rule.effective_level(overrides, strict, false);
    if level == LintLevel::Allow {
        return;
    }
    report.diagnostics.push(LintDiagnostic {
        code: rule.code().to_string(),
        rule: rule.name().to_string(),
        level,
        sample: sample.map(str::to_string),
        message,
    });
}

fn validate_yield_shift(label: &str, shift: &YieldShift) -> Result<()> {
    if !shift.down_yield.is_finite()
        || !shift.up_yield.is_finite()
        || !shift.down_rel.is_finite()
        || !shift.up_rel.is_finite()
        || shift.down_rel < 0.0
        || shift.up_rel < 0.0
    {
        return Err(XsecError::InvalidLedger(format!(
            "invalid yield shift for '{label}': down_rel={}, up_rel={}",
            shift.down_rel, shift.up_rel
        )));
    }
    Ok(())
}

fn validate_ledger_semantics(ledger: &NormLedger) -> Result<()> {
    if !is_valid_sha256(&ledger.payload.lock_sha256) {
        return Err(XsecError::InvalidLedger(format!(
            "ledger lock_sha256 '{}' must be a 64-character lowercase hex SHA-256 digest",
            ledger.payload.lock_sha256
        )));
    }

    for (pack_ed, pref) in &ledger.payload.packs {
        if pref.license.trim().is_empty() {
            return Err(XsecError::InvalidLedger(format!(
                "pinned pack '{pack_ed}' has empty license"
            )));
        }
        if !is_valid_sha256(&pref.sha256) {
            return Err(XsecError::InvalidLedger(format!(
                "pinned pack '{pack_ed}' has invalid sha256 '{}'",
                pref.sha256
            )));
        }
    }

    for (era, &lumi) in &ledger.payload.eras_inv_pb {
        if era.trim().is_empty() || !lumi.is_finite() || lumi <= 0.0 {
            return Err(XsecError::InvalidLedger(format!(
                "invalid era luminosity '{era}': {lumi}"
            )));
        }
    }

    if !ledger.payload.total_expected_yield.is_finite() {
        return Err(XsecError::InvalidLedger(
            "total_expected_yield must be finite".to_string(),
        ));
    }

    for (key, shift) in &ledger.payload.correlated_yield_shifts {
        if shift.tag.trim().is_empty() || shift.tag != *key {
            return Err(XsecError::InvalidLedger(format!(
                "correlated_yield_shifts key '{key}' does not match tag '{}'",
                shift.tag
            )));
        }
        if !shift.nominal_yield.is_finite()
            || !shift.down_yield.is_finite()
            || !shift.up_yield.is_finite()
            || !shift.down_abs.is_finite()
            || !shift.up_abs.is_finite()
            || !shift.down_rel.is_finite()
            || !shift.up_rel.is_finite()
            || shift.down_abs < 0.0
            || shift.up_abs < 0.0
            || shift.down_rel < 0.0
            || shift.up_rel < 0.0
        {
            return Err(XsecError::InvalidLedger(format!(
                "correlated_yield_shifts['{key}'] has non-finite or negative shift magnitude"
            )));
        }
    }
    if let Some(tot_shift) = &ledger.payload.total_correlated_yield_shift {
        validate_yield_shift("total_correlated_yield_shift", tot_shift)?;
    }

    for (key, s) in &ledger.payload.samples {
        if s.name.trim().is_empty() || s.name != *key {
            return Err(XsecError::InvalidLedger(format!(
                "sample map key '{key}' does not match sample.name '{}'",
                s.name
            )));
        }
        if !(50..=200_000).contains(&s.sqrt_s_gev) {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{}' has out-of-range sqrt_s_gev={}",
                s.name, s.sqrt_s_gev
            )));
        }
        if !s.lumi_inv_pb.is_finite() || s.lumi_inv_pb <= 0.0 {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{}' has invalid lumi_inv_pb={}",
                s.name, s.lumi_inv_pb
            )));
        }
        if s.n_events_raw == 0 {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{}' has n_events_raw=0",
                s.name
            )));
        }
        if !s.sum_gen_weights.is_finite() || s.sum_gen_weights == 0.0 {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{}' has invalid sum_gen_weights={}",
                s.name, s.sum_gen_weights
            )));
        }
        if !s.xsec_pb.is_finite()
            || !s.expected_yield.is_finite()
            || !s.lumi_weight.weight().is_finite()
        {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{}' has non-finite cross section, yield, or lumi_weight",
                s.name
            )));
        }
        if !s.signed
            && (s.xsec_pb <= 0.0
                || s.sum_gen_weights <= 0.0
                || s.expected_yield <= 0.0
                || s.lumi_weight.weight() <= 0.0
                || s.lumi_weight.is_signed())
        {
            return Err(XsecError::InvalidLedger(format!(
                "non-signed sample '{}' must have strictly positive xsec_pb, sum_gen_weights, expected_yield, and lumi_weight",
                s.name
            )));
        }
        if s.signed && s.signed_norm_policy.is_none() {
            return Err(XsecError::InvalidLedger(format!(
                "signed sample '{}' must specify signed_norm_policy",
                s.name
            )));
        }
        let eff_xsec_pb =
            if s.signed && s.signed_norm_policy == Some(SignedNormPolicy::AbsoluteMagnitude) {
                s.xsec_pb.abs()
            } else {
                s.xsec_pb
            };
        let expected_y = norm_zero(eff_xsec_pb * s.lumi_inv_pb);
        let y_denom = expected_y.abs().max(s.expected_yield.abs()).max(1e-30);
        if !expected_y.is_finite() || (s.expected_yield - expected_y).abs() / y_denom > 1e-12 {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{}' expected_yield ({}) disagrees with xsec_pb * lumi_inv_pb ({expected_y})",
                s.name, s.expected_yield
            )));
        }
        let expected_w = norm_zero(s.expected_yield / s.sum_gen_weights);
        let w_actual = s.lumi_weight.weight();
        let w_denom = expected_w.abs().max(w_actual.abs()).max(1e-30);
        if !expected_w.is_finite() || (w_actual - expected_w).abs() / w_denom > 1e-12 {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{}' lumi_weight ({w_actual}) disagrees with expected_yield / sum_gen_weights ({expected_w})",
                s.name
            )));
        }
        if let Some(f_neg) = s.f_neg {
            if !f_neg.is_finite() || !(0.0..=1.0).contains(&f_neg) {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has invalid f_neg={f_neg}",
                    s.name
                )));
            }
            if f_neg == 1.0 && s.sum_gen_weights > 0.0 {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has impossible f_neg=1.0 with positive sum_gen_weights={}",
                    s.name, s.sum_gen_weights
                )));
            }
            if f_neg == 0.0 && s.sum_gen_weights < 0.0 {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has impossible f_neg=0.0 with negative sum_gen_weights={}",
                    s.name, s.sum_gen_weights
                )));
            }
        }
        if let Some(n_eff) = s.n_eff {
            if !n_eff.is_finite() || n_eff <= 0.0 || n_eff > s.n_events_raw as f64 {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' violates Cauchy-Schwarz bound: n_eff={n_eff} > n_events_raw={}",
                    s.name, s.n_events_raw
                )));
            }
        }
        if let Some(d) = &s.input_digest {
            if !is_valid_sha256(d) {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has invalid input_digest '{d}' (must be a 64-character lowercase hex SHA-256 digest)",
                    s.name
                )));
            }
        }
        if let Some(s2) = s.sum_gen_weights_sq {
            if !s2.is_finite() || s2 <= 0.0 {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has invalid sum_gen_weights_sq={s2} (must be finite and strictly positive)",
                    s.name
                )));
            }
            let computed_n_eff = (s.sum_gen_weights * s.sum_gen_weights) / s2;
            let n_raw_f = s.n_events_raw as f64;
            if !computed_n_eff.is_finite()
                || computed_n_eff <= 0.0
                || computed_n_eff > n_raw_f * (1.0 + 1e-9)
            {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' violates Cauchy-Schwarz bound: (sum_gen_weights)^2 / sum_gen_weights_sq = {computed_n_eff} > n_events_raw ({})",
                    s.name, s.n_events_raw
                )));
            }
            match s.n_eff {
                Some(n_eff) => {
                    let rel_diff = (n_eff - computed_n_eff).abs() / computed_n_eff.max(1e-30);
                    if rel_diff > 1e-6 {
                        return Err(XsecError::InvalidLedger(format!(
                            "sample '{}' n_eff ({n_eff}) disagrees with (sum_gen_weights)^2 / sum_gen_weights_sq ({computed_n_eff})",
                            s.name
                        )));
                    }
                }
                None => {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' has sum_gen_weights_sq but is missing n_eff",
                        s.name
                    )));
                }
            }
            let sqrt_s2 = libm::sqrt(s2);
            let exp_stat_y = norm_zero(s.lumi_weight.weight().abs() * sqrt_s2);
            let exp_stat_rel = norm_zero(sqrt_s2 / s.sum_gen_weights.abs());
            let Some(stat_y) = s.mc_stat_yield else {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has sum_gen_weights_sq but is missing mc_stat_yield",
                    s.name
                )));
            };
            let sy_denom = exp_stat_y.abs().max(stat_y.abs()).max(1e-30);
            if !stat_y.is_finite()
                || stat_y <= 0.0
                || !exp_stat_y.is_finite()
                || (stat_y - exp_stat_y).abs() / sy_denom > 1e-9
            {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' mc_stat_yield ({stat_y}) disagrees with |w_lumi|*sqrt(sum_gen_weights_sq) ({exp_stat_y})",
                    s.name
                )));
            }
            let Some(stat_rel) = s.mc_stat_rel else {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' has sum_gen_weights_sq but is missing mc_stat_rel",
                    s.name
                )));
            };
            let sr_denom = exp_stat_rel.abs().max(stat_rel.abs()).max(1e-30);
            if !stat_rel.is_finite()
                || stat_rel <= 0.0
                || !exp_stat_rel.is_finite()
                || (stat_rel - exp_stat_rel).abs() / sr_denom > 1e-9
            {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' mc_stat_rel ({stat_rel}) disagrees with sqrt(sum_gen_weights_sq)/|sum_gen_weights| ({exp_stat_rel})",
                    s.name
                )));
            }
        } else if s.mc_stat_yield.is_some() || s.mc_stat_rel.is_some() {
            return Err(XsecError::InvalidLedger(format!(
                "sample '{}' declares mc_stat_yield or mc_stat_rel without sum_gen_weights_sq",
                s.name
            )));
        }
        if let Some(era_name) = &s.era {
            let Some(&era_lumi) = ledger.payload.eras_inv_pb.get(era_name) else {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' references era '{}' which is absent from eras_inv_pb",
                    s.name, era_name
                )));
            };
            let el_denom = era_lumi.abs().max(s.lumi_inv_pb.abs()).max(1e-30);
            if (s.lumi_inv_pb - era_lumi).abs() / el_denom > 1e-12 {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' lumi_inv_pb ({}) disagrees with eras_inv_pb['{}'] ({era_lumi})",
                    s.name, s.lumi_inv_pb, era_name
                )));
            }
        }
        if let Some(u) = &s.unc {
            u.validate()
                .map_err(|e| XsecError::InvalidLedger(format!("sample '{}': {e}", s.name)))?;
            let tot = u.total()?;
            let exp_total = yield_shift_from_rel(s.expected_yield, tot.down, tot.up);
            let Some(actual_total) = &s.total_yield_shift else {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' carries unc but is missing total_yield_shift",
                    s.name
                )));
            };
            validate_yield_shift(&s.name, actual_total)?;
            assert_yield_shift_close(
                &format!("sample '{}' total_yield_shift", s.name),
                actual_total,
                &exp_total,
                s.expected_yield,
            )?;
            if s.component_yield_shifts.len() != u.components.len() {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' component_yield_shifts keys disagree with unc.components",
                    s.name
                )));
            }
            for (cname, comp) in &u.components {
                let Some(actual_cs) = s.component_yield_shifts.get(cname) else {
                    return Err(XsecError::InvalidLedger(format!(
                        "sample '{}' missing component_yield_shifts entry for '{}'",
                        s.name, cname
                    )));
                };
                validate_yield_shift(&format!("{}.{cname}", s.name), actual_cs)?;
                let exp_cs = yield_shift_from_rel(s.expected_yield, comp.down, comp.up);
                assert_yield_shift_close(
                    &format!("sample '{}' component_yield_shifts['{cname}']", s.name),
                    actual_cs,
                    &exp_cs,
                    s.expected_yield,
                )?;
            }
        } else {
            if s.total_yield_shift.is_some() {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' declares total_yield_shift without unc",
                    s.name
                )));
            }
            if !s.component_yield_shifts.is_empty() {
                return Err(XsecError::InvalidLedger(format!(
                    "sample '{}' declares component_yield_shifts without unc",
                    s.name
                )));
            }
        }
    }

    let sum_expected_yield = norm_zero(
        ledger
            .payload
            .samples
            .values()
            .map(|s| s.expected_yield)
            .sum::<f64>(),
    );
    let tot_denom = sum_expected_yield
        .abs()
        .max(ledger.payload.total_expected_yield.abs())
        .max(1e-30);
    if !sum_expected_yield.is_finite()
        || (ledger.payload.total_expected_yield - sum_expected_yield).abs() / tot_denom > 1e-12
    {
        return Err(XsecError::InvalidLedger(format!(
            "total_expected_yield ({}) disagrees with sum of sample expected yields ({sum_expected_yield})",
            ledger.payload.total_expected_yield
        )));
    }

    let all_have_mc_stat = !ledger.payload.samples.is_empty()
        && ledger
            .payload
            .samples
            .values()
            .all(|s| s.mc_stat_yield.is_some());
    match (all_have_mc_stat, ledger.payload.total_mc_stat_yield) {
        (true, Some(actual)) => {
            let sum_sq: f64 = ledger
                .payload
                .samples
                .values()
                .map(|s| {
                    let sy = s.mc_stat_yield.unwrap();
                    sy * sy
                })
                .sum();
            let expected = norm_zero(libm::sqrt(sum_sq));
            let denom = expected.abs().max(actual.abs()).max(1e-30);
            if !actual.is_finite()
                || actual <= 0.0
                || !expected.is_finite()
                || (actual - expected).abs() / denom > 1e-9
            {
                return Err(XsecError::InvalidLedger(format!(
                    "total_mc_stat_yield ({actual}) disagrees with quadrature sum of sample mc_stat_yield ({expected})"
                )));
            }
        }
        (true, None) => {
            return Err(XsecError::InvalidLedger(
                "all samples provide mc_stat_yield but total_mc_stat_yield is missing".to_string(),
            ));
        }
        (false, Some(actual)) => {
            return Err(XsecError::InvalidLedger(format!(
                "total_mc_stat_yield ({actual}) must be absent when not all samples provide sum_gen_weights_sq"
            )));
        }
        (false, None) => {}
    }

    // Recompute correlated yield shifts and ledger-wide total shift from validated per-sample
    // entries and reject any resealed tampering or drift.
    let (exp_corr_shifts, exp_total_corr_shift) = compute_correlated_yield_shifts(
        &ledger.payload.samples,
        ledger.payload.total_expected_yield,
    )?;
    if ledger.payload.correlated_yield_shifts.len() != exp_corr_shifts.len() {
        return Err(XsecError::InvalidLedger(format!(
            "correlated_yield_shifts entry count ({}) disagrees with recomputed count ({})",
            ledger.payload.correlated_yield_shifts.len(),
            exp_corr_shifts.len()
        )));
    }
    for (tag, exp) in &exp_corr_shifts {
        let Some(actual) = ledger.payload.correlated_yield_shifts.get(tag) else {
            return Err(XsecError::InvalidLedger(format!(
                "correlated_yield_shifts is missing expected tag '{tag}'"
            )));
        };
        if actual.tag != exp.tag || actual.samples != exp.samples {
            return Err(XsecError::InvalidLedger(format!(
                "correlated_yield_shifts['{tag}'] metadata disagrees with recomputed tag/samples"
            )));
        }
        let y_scale = ledger.payload.total_expected_yield.abs().max(1.0);
        assert_float_close(
            &format!("correlated_yield_shifts['{tag}'].nominal_yield"),
            actual.nominal_yield,
            exp.nominal_yield,
            y_scale,
        )?;
        assert_float_close(
            &format!("correlated_yield_shifts['{tag}'].down_yield"),
            actual.down_yield,
            exp.down_yield,
            y_scale,
        )?;
        assert_float_close(
            &format!("correlated_yield_shifts['{tag}'].up_yield"),
            actual.up_yield,
            exp.up_yield,
            y_scale,
        )?;
        assert_float_close(
            &format!("correlated_yield_shifts['{tag}'].down_abs"),
            actual.down_abs,
            exp.down_abs,
            y_scale,
        )?;
        assert_float_close(
            &format!("correlated_yield_shifts['{tag}'].up_abs"),
            actual.up_abs,
            exp.up_abs,
            y_scale,
        )?;
        assert_float_close(
            &format!("correlated_yield_shifts['{tag}'].down_rel"),
            actual.down_rel,
            exp.down_rel,
            1.0,
        )?;
        assert_float_close(
            &format!("correlated_yield_shifts['{tag}'].up_rel"),
            actual.up_rel,
            exp.up_rel,
            1.0,
        )?;
    }

    match (
        &ledger.payload.total_correlated_yield_shift,
        &exp_total_corr_shift,
    ) {
        (Some(actual), Some(exp)) => {
            validate_yield_shift("total_correlated_yield_shift", actual)?;
            assert_yield_shift_close(
                "total_correlated_yield_shift",
                actual,
                exp,
                ledger.payload.total_expected_yield,
            )?;
        }
        (None, None) => {}
        (Some(_), None) => {
            return Err(XsecError::InvalidLedger(
                "total_correlated_yield_shift must be absent when no samples carry uncertainties"
                    .to_string(),
            ));
        }
        (None, Some(_)) => {
            return Err(XsecError::InvalidLedger(
                "total_correlated_yield_shift is missing while samples carry uncertainties"
                    .to_string(),
            ));
        }
    }

    Ok(())
}

fn assert_float_close(label: &str, actual: f64, expected: f64, scale: f64) -> Result<()> {
    if !actual.is_finite() || !expected.is_finite() {
        return Err(XsecError::InvalidLedger(format!(
            "{label} has non-finite value (actual={actual}, expected={expected})"
        )));
    }
    let tol = 1e-9 * actual.abs().max(expected.abs()).max(scale).max(1e-30) + 1e-12;
    if (actual - expected).abs() > tol {
        return Err(XsecError::InvalidLedger(format!(
            "{label} ({actual}) disagrees with recomputed value ({expected})"
        )));
    }
    Ok(())
}

fn assert_yield_shift_close(
    label: &str,
    actual: &YieldShift,
    expected: &YieldShift,
    nominal_yield: f64,
) -> Result<()> {
    let y_scale = nominal_yield.abs().max(1.0);
    assert_float_close(
        &format!("{label}.down_yield"),
        actual.down_yield,
        expected.down_yield,
        y_scale,
    )?;
    assert_float_close(
        &format!("{label}.up_yield"),
        actual.up_yield,
        expected.up_yield,
        y_scale,
    )?;
    assert_float_close(
        &format!("{label}.down_rel"),
        actual.down_rel,
        expected.down_rel,
        1.0,
    )?;
    assert_float_close(
        &format!("{label}.up_rel"),
        actual.up_rel,
        expected.up_rel,
        1.0,
    )?;
    Ok(())
}

pub(crate) fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Verify canonical SHA-256 hash integrity and schema version of a [`LockFile`].
pub(crate) fn verify_lock_hash(lock: &LockFile) -> Result<()> {
    if lock.schema != LOCK_SCHEMA {
        return Err(XsecError::InvalidLock(format!(
            "unsupported lock schema '{}', expected '{LOCK_SCHEMA}'",
            lock.schema
        )));
    }
    if lock.payload.schema != LOCK_SCHEMA {
        return Err(XsecError::InvalidLock(format!(
            "unsupported lock payload schema '{}', expected '{LOCK_SCHEMA}'",
            lock.payload.schema
        )));
    }
    let expected = sha256_hex(&serde_json::to_vec(&lock.payload)?);
    if lock.lock_sha256 != expected {
        return Err(XsecError::InvalidLock(format!(
            "lock_sha256 mismatch: file declares {}, recomputed {expected}",
            lock.lock_sha256
        )));
    }
    Ok(())
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[inline]
fn norm_zero(v: f64) -> f64 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::{LockPayload, LockedSample};
    use crate::unc::{TotalRule, UncComponent};

    fn make_synthetic_sample(
        name: &str,
        xsec_pb: f64,
        campaign: Option<&str>,
        signed: bool,
        unc: Option<TheoryUnc>,
    ) -> LockedSample {
        LockedSample {
            name: name.to_string(),
            dataset: None,
            campaign: campaign.map(str::to_string),
            sqrt_s_gev: 13600,
            process: None,
            order: None,
            exact_node: true,
            signed,
            params: BTreeMap::new(),
            xsec_pb: Some(xsec_pb),
            generator_xsec_pb: Some(xsec_pb),
            factors: None,
            deferred_recipe: None,
            deferred_brackets: None,
            terms: Vec::new(),
            implied_k: Some(1.0),
            unc,
            overridden: false,
            override_reason: None,
            refs: vec!["SynthRef:2026".to_string()],
        }
    }

    fn make_synthetic_lock(samples: Vec<LockedSample>) -> LockFile {
        let mut smap = BTreeMap::new();
        for s in samples {
            smap.insert(s.name.clone(), s);
        }
        LockFile::from_payload(LockPayload {
            schema: LOCK_SCHEMA.to_string(),
            packs: BTreeMap::new(),
            samples: smap,
            sources: BTreeMap::new(),
            suppressed_lints: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn manifest_peeks_schema_and_validates_guards() {
        // Future schema version with unknown field must report unsupported schema, not unknown field.
        let err = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/1"
future_field = 42
"#,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("unsupported ledger schema"),
            "unexpected error: {err}"
        );

        // JSON schema peek works identically.
        let err_json =
            LedgerManifest::from_json_str(r#"{"schema": "xsec-ledger/99", "extra_v99": true}"#)
                .unwrap_err();
        assert!(err_json.to_string().contains("unsupported ledger schema"));

        // Unknown field rejected strictly.
        let err_unk = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
typo_lumi = 100.0
"#,
        )
        .unwrap_err();
        assert!(err_unk.to_string().contains("strict ledger schema"));

        // Cauchy-Schwarz violation (`n_eff > n_events_raw`) rejected.
        let err_cs = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT"
sum_gen_weights = 5000.0
n_events_raw = 10000
n_eff = 10001.0
"#,
        )
        .unwrap_err();
        assert!(err_cs.to_string().contains("Cauchy-Schwarz"));

        // `f_neg > 1.0` rejected.
        let err_fneg = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT"
sum_gen_weights = 5000.0
n_events_raw = 10000
f_neg = 1.2
"#,
        )
        .unwrap_err();
        assert!(err_fneg.to_string().contains("f_neg"));

        // Duplicate sample rejected.
        let err_dup = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT"
sum_gen_weights = 5000.0
n_events_raw = 10000
[[sample]]
name = "TT"
sum_gen_weights = 6000.0
n_events_raw = 10000
"#,
        )
        .unwrap_err();
        assert!(err_dup.to_string().contains("duplicate sample"));

        // `n_events_raw == 0` rejected.
        let err_zero = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "TT"
sum_gen_weights = 5000.0
n_events_raw = 0
"#,
        )
        .unwrap_err();
        assert!(err_zero.to_string().contains("n_events_raw=0"));
    }

    #[test]
    fn ledger_negative_weight_traps_xs020_xs021_suppressions_and_xs018() {
        let lock = make_synthetic_lock(vec![
            make_synthetic_sample("TT_NLO", 923.6, None, false, None),
            make_synthetic_sample("DY_Weighted", 6000.0, None, false, None),
        ]);

        // XS020 fires as Deny when f_neg > 0 and sum_gen_weights == n_events_raw.
        let m_trap = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 138.0
[[sample]]
name = "TT_NLO"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
f_neg = 0.22
[[sample]]
name = "DY_Weighted"
sum_gen_weights = 500000.0
n_events_raw = 500000
n_eff = 250000.0
"#,
        )
        .unwrap();

        let res = build_ledger(&m_trap, &lock, None, LedgerOptions::default()).unwrap();
        assert!(res.lint_report.has_rule(LintRule::NegativeWeightSumTrap));
        assert!(res
            .lint_report
            .has_rule(LintRule::NonUniformWeightSumEqualsRaw));
        // XS020 is Deny, XS021 is Warn in non-strict mode.
        assert_eq!(res.lint_report.denied_count(), 1);

        // Under strict = true, XS021 is promoted to Deny -> 2 denied.
        let res_strict =
            build_ledger(&m_trap, &lock, None, LedgerOptions::new().with_strict(true)).unwrap();
        assert_eq!(res_strict.lint_report.denied_count(), 2);

        // Explicit suppression silences XS020 and records it in suppressed_lints; unused suppression triggers XS018.
        let m_sup = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 138.0
[[suppress]]
rule = "XS020"
reason = "Verified generator weight sum coincidentally matches raw count in synthetic test"
[[suppress]]
rule = "XS021"
reason = "Unused suppression for test"
[[sample]]
name = "TT_NLO"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
f_neg = 0.22
"#,
        )
        .unwrap();
        let res_sup = build_ledger(&m_sup, &lock, None, LedgerOptions::default()).unwrap();
        assert_eq!(res_sup.lint_report.denied_count(), 0);
        assert_eq!(res_sup.ledger.payload.suppressed_lints.len(), 1);
        assert_eq!(res_sup.ledger.payload.suppressed_lints[0].code, "XS020");
        assert!(res_sup.lint_report.has_rule(LintRule::UnusedSuppression));
    }

    #[test]
    fn ledger_multi_era_closure_order_invariance_and_hash_verification() {
        let lock = make_synthetic_lock(vec![
            make_synthetic_sample("A_22", 100.0, Some("Run2022"), false, None),
            make_synthetic_sample("B_23", 50.0, Some("Run2023"), false, None),
            make_synthetic_sample("C_global", 20.0, None, false, None),
        ]);

        let toml_a = format!(
            r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
lumi = 10.0
lumi_unit = "inv_fb"

[eras.Run2022]
lumi = 34.7
unit = "inv_fb"

[eras.Run2023]
lumi = 27200.0
unit = "inv_pb"

[[sample]]
name = "A_22"
sum_gen_weights = 500000.0
n_events_raw = 1000000
f_neg = 0.25

[[sample]]
name = "B_23"
era = "Run2023"
sum_gen_weights = 250000.0
n_events_raw = 500000

[[sample]]
name = "C_global"
sum_gen_weights = 100000.0
n_events_raw = 100000
"#,
            lock.lock_sha256
        );
        let toml_b = format!(
            r#"
schema = "xsec-ledger/0"
lock_sha256 = "{}"
lumi = 10.0
lumi_unit = "inv_fb"

[eras.Run2023]
lumi = 27200.0
unit = "inv_pb"

[eras.Run2022]
lumi = 34.7
unit = "inv_fb"

[[sample]]
name = "C_global"
sum_gen_weights = 100000.0
n_events_raw = 100000

[[sample]]
name = "B_23"
era = "Run2023"
sum_gen_weights = 250000.0
n_events_raw = 500000

[[sample]]
name = "A_22"
sum_gen_weights = 500000.0
n_events_raw = 1000000
f_neg = 0.25
"#,
            lock.lock_sha256
        );

        let r1 = build_ledger(
            &LedgerManifest::from_toml_str(&toml_a).unwrap(),
            &lock,
            None,
            LedgerOptions::default(),
        )
        .unwrap();
        let r2 = build_ledger(
            &LedgerManifest::from_toml_str(&toml_b).unwrap(),
            &lock,
            None,
            LedgerOptions::default(),
        )
        .unwrap();

        assert_eq!(r1.lint_report.denied_count(), 0);
        assert_eq!(r1.ledger.ledger_sha256, r2.ledger.ledger_sha256);
        assert_eq!(
            r1.ledger.to_canonical_json().unwrap(),
            r2.ledger.to_canonical_json().unwrap()
        );

        // Closure: sum_s w_lumi_s * sumW_s == total_expected_yield
        let reconstructed_total: f64 = r1
            .ledger
            .payload
            .samples
            .values()
            .map(|s| s.lumi_weight.expected_yield(s.sum_gen_weights).unwrap())
            .sum();
        assert!(
            (reconstructed_total - r1.ledger.payload.total_expected_yield).abs() < 1e-6,
            "closure mismatch: {reconstructed_total} vs {}",
            r1.ledger.payload.total_expected_yield
        );

        // JSON round-trip verifies hash, and tampering fails.
        let json = r1.ledger.to_canonical_json().unwrap();
        let parsed = NormLedger::from_json_str(&json).unwrap();
        assert_eq!(parsed, r1.ledger);
        parsed.verify_against_lock(&lock).unwrap();

        let tampered = json.replace("27200.0", "27201.0");
        assert!(NormLedger::from_json_str(&tampered).is_err());

        // Lock pin mismatch returns `LedgerLockMismatch`.
        let other_lock = make_synthetic_lock(vec![make_synthetic_sample(
            "A_22", 101.0, None, false, None,
        )]);
        assert!(matches!(
            parsed.verify_against_lock(&other_lock),
            Err(XsecError::LedgerLockMismatch { .. })
        ));
    }

    #[test]
    fn ledger_signed_interference_enforcement_and_explain_recompute() {
        let lock = make_synthetic_lock(vec![make_synthetic_sample(
            "ggH_int", -2.5, None, true, None,
        )]);

        // Missing `signed_norm_policy` MUST return `SignedNormalizationRequired`.
        let m_missing = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "ggH_int"
sum_gen_weights = 50000.0
n_events_raw = 100000
"#,
        )
        .unwrap();
        assert!(matches!(
            build_ledger(&m_missing, &lock, None, LedgerOptions::default()),
            Err(XsecError::SignedNormalizationRequired)
        ));

        // AlgebraicSigned: negative expected_yield and negative lumi_weight.
        let m_alg = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "ggH_int"
sum_gen_weights = 50000.0
n_events_raw = 100000
signed_norm_policy = "algebraic_signed"
"#,
        )
        .unwrap();
        let res_alg = build_ledger(&m_alg, &lock, None, LedgerOptions::default()).unwrap();
        let s_alg = &res_alg.ledger.payload.samples["ggH_int"];
        assert!((s_alg.expected_yield - (-250_000.0)).abs() < 1e-9);
        assert!((s_alg.lumi_weight.weight() - (-5.0)).abs() < 1e-12);
        assert!(s_alg.lumi_weight.is_signed());
        let rep_alg_y = res_alg
            .ledger
            .explain_yield("ggH_int", &lock, None)
            .unwrap();
        assert!(rep_alg_y.check_exact);
        let rep_alg_w = res_alg
            .ledger
            .explain_sample("ggH_int", &lock, None)
            .unwrap();
        assert!(rep_alg_w.check_exact);

        // AbsoluteMagnitude: positive expected_yield even though sigma < 0; explain MUST recompute!
        let m_abs = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "ggH_int"
sum_gen_weights = -50000.0
n_events_raw = 100000
signed_norm_policy = "absolute_magnitude"
"#,
        )
        .unwrap();
        let res_abs = build_ledger(&m_abs, &lock, None, LedgerOptions::default()).unwrap();
        let s_abs = &res_abs.ledger.payload.samples["ggH_int"];
        assert!((s_abs.expected_yield - 250_000.0).abs() < 1e-9);
        assert!((s_abs.lumi_weight.weight() - (-5.0)).abs() < 1e-12);
        let rep_abs_y = res_abs
            .ledger
            .explain_yield("ggH_int", &lock, None)
            .unwrap();
        assert!(rep_abs_y.check_exact);
        assert!((rep_abs_y.value - 250_000.0).abs() < 1e-9);
        let rep_abs_w = res_abs
            .ledger
            .explain_sample("ggH_int", &lock, None)
            .unwrap();
        assert!(rep_abs_w.check_exact);
        assert!((rep_abs_w.value - (-5.0)).abs() < 1e-12);
    }

    #[test]
    fn ledger_correlated_shifts_match_simultaneous_reevaluation_and_linear_single_sample() {
        // Sample A (Quadrature): scale_a (+4%/-5%), pdf4lhc21 (+2.5%/-2.5%)
        let unc_a = TheoryUnc::new(
            TotalRule::Quadrature,
            None,
            BTreeMap::from([
                (
                    "scale".to_string(),
                    UncComponent::new(0.05, 0.04, Some("scale_a".to_string())).unwrap(),
                ),
                (
                    "pdf_alphas".to_string(),
                    UncComponent::new(0.025, 0.025, Some("pdf4lhc21".to_string())).unwrap(),
                ),
            ]),
        )
        .unwrap();
        // Sample B (Quadrature): scale_b (+3%/-2%), pdf4lhc21 (+3.0%/-2.0%)
        let unc_b = TheoryUnc::new(
            TotalRule::Quadrature,
            None,
            BTreeMap::from([
                (
                    "scale".to_string(),
                    UncComponent::new(0.02, 0.03, Some("scale_b".to_string())).unwrap(),
                ),
                (
                    "pdf_alphas".to_string(),
                    UncComponent::new(0.02, 0.03, Some("pdf4lhc21".to_string())).unwrap(),
                ),
            ]),
        )
        .unwrap();
        // Sample C (no unc): unaffected spectator yield
        let lock = make_synthetic_lock(vec![
            make_synthetic_sample("A", 10.0, None, false, Some(unc_a)),
            make_synthetic_sample("B", 5.0, None, false, Some(unc_b)),
            make_synthetic_sample("C", 3.0, None, false, None),
        ]);

        let manifest = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
lumi_unit = "inv_pb"
[[sample]]
name = "A"
sum_gen_weights = 1000.0
n_events_raw = 1000
[[sample]]
name = "B"
sum_gen_weights = 1000.0
n_events_raw = 1000
[[sample]]
name = "C"
sum_gen_weights = 1000.0
n_events_raw = 1000
"#,
        )
        .unwrap();

        let res = build_ledger(&manifest, &lock, None, LedgerOptions::default()).unwrap();
        let p = &res.ledger.payload;
        // Yields: Y_A = 1000, Y_B = 500, Y_C = 300 -> Y_tot = 1800.
        assert!((p.total_expected_yield - 1800.0).abs() < 1e-12);

        // Simultaneous +1 sigma and -1 sigma re-evaluation of `pdf4lhc21`:
        let direct_up = 1000.0 * 1.025 + 500.0 * 1.030 + 300.0; // 1840.0
        let direct_dn = 1000.0 * 0.975 + 500.0 * 0.980 + 300.0; // 1765.0
        let pdf_shift = &p.correlated_yield_shifts["pdf4lhc21"];
        assert_eq!(pdf_shift.samples, vec!["A", "B"]);
        assert!((pdf_shift.nominal_yield - 1800.0).abs() < 1e-12);
        assert!((pdf_shift.up_yield - direct_up).abs() < 1e-12);
        assert!((pdf_shift.down_yield - direct_dn).abs() < 1e-12);
        assert!((pdf_shift.up_abs - 40.0).abs() < 1e-12);
        assert!((pdf_shift.down_abs - 35.0).abs() < 1e-12);
        assert!((pdf_shift.up_rel - 40.0 / 1800.0).abs() < 1e-12);
        assert!((pdf_shift.down_rel - 35.0 / 1800.0).abs() < 1e-12);

        // Total correlated yield shift: sqrt(scale_a^2 + scale_b^2 + (pdf_a + pdf_b)^2).
        let exp_up_abs = libm::sqrt(40.0_f64 * 40.0 + 15.0 * 15.0 + 40.0 * 40.0);
        let exp_dn_abs = libm::sqrt(50.0_f64 * 50.0 + 10.0 * 10.0 + 35.0 * 35.0);
        let tot = p.total_correlated_yield_shift.unwrap();
        assert!((tot.up_yield - (1800.0 + exp_up_abs)).abs() < 1e-12);
        assert!((tot.down_yield - (1800.0 - exp_dn_abs)).abs() < 1e-12);

        // Single-sample Linear rule MUST match sample's exact `total_yield_shift`.
        let unc_lin = TheoryUnc::new(
            TotalRule::Linear,
            None,
            BTreeMap::from([
                (
                    "scale".to_string(),
                    UncComponent::new(0.05, 0.022, Some("hh_scale".to_string())).unwrap(),
                ),
                (
                    "m_top".to_string(),
                    UncComponent::new(0.18, 0.04, Some("hh_mtop".to_string())).unwrap(),
                ),
            ]),
        )
        .unwrap();
        let lock_lin = make_synthetic_lock(vec![make_synthetic_sample(
            "HH",
            0.03413,
            None,
            false,
            Some(unc_lin),
        )]);
        let m_lin = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "HH"
sum_gen_weights = 10000.0
n_events_raw = 10000
"#,
        )
        .unwrap();
        let res_lin = build_ledger(&m_lin, &lock_lin, None, LedgerOptions::default()).unwrap();
        let hh = &res_lin.ledger.payload.samples["HH"];
        assert_eq!(
            res_lin.ledger.payload.total_correlated_yield_shift,
            hh.total_yield_shift
        );
        // Linear sum: down_rel = 0.05 + 0.18 = 0.23, up_rel = 0.022 + 0.04 = 0.062.
        assert!((hh.total_yield_shift.unwrap().down_rel - 0.23).abs() < 1e-12);
        assert!((hh.total_yield_shift.unwrap().up_rel - 0.062).abs() < 1e-12);
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn ledger_end_to_end_bundled_exact_offnode_and_primary_paper_explain() {
        let reg = crate::bundled_registry().unwrap();
        let analysis = crate::AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTto2L2Nu"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "GenXSecAnalyzer", matching = "none" }

[[sample]]
name = "ggF_offnode"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
generator = { xsec_pb = 52.2, source = "GenXSecAnalyzer", matching = "none" }
"#,
        )
        .unwrap();
        let lock = crate::build_lock(&analysis, &reg, crate::LockOptions::new())
            .unwrap()
            .lock;

        let manifest = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
[eras.Summer22EE]
lumi = 26.67
unit = "inv_fb"

[[sample]]
name = "TTto2L2Nu"
sum_gen_weights = 5000000.0
n_events_raw = 8000000
f_neg = 0.18

[[sample]]
name = "ggF_offnode"
sum_gen_weights = 1000000.0
n_events_raw = 1000000
"#,
        )
        .unwrap();

        // Without registry: fails cleanly because `ggF_offnode` is deferred.
        let err_no_reg =
            build_ledger(&manifest, &lock, None, LedgerOptions::default()).unwrap_err();
        assert!(err_no_reg.to_string().contains("PackRegistry"));

        // With registry: compiles cleanly and traces back to primary papers!
        let res = build_ledger(&manifest, &lock, Some(&reg), LedgerOptions::default()).unwrap();
        assert_eq!(res.lint_report.denied_count(), 0);

        let rep_w = res
            .ledger
            .explain_sample("TTto2L2Nu", &lock, Some(&reg))
            .unwrap();
        assert!(rep_w.check_exact);
        let txt_w = rep_w.render_text();
        assert!(txt_w.contains("Czakon:2013goa"));
        assert!(txt_w.contains("PDG:2024"));
        assert!(txt_w.contains("sumW"));
        assert!(txt_w.contains("26670"));

        let rep_y = res
            .ledger
            .explain_yield("ggF_offnode", &lock, Some(&reg))
            .unwrap();
        assert!(rep_y.derivation.recompute_value().is_ok());
        assert!(rep_y.render_text().contains("LHCHWG:2024interim"));

        // Correlated `pdf4lhc21` shift spans BOTH `TTto2L2Nu` and `ggF_offnode` if both carry it,
        // or at least `TTto2L2Nu` carries `pdf4lhc21`.
        assert!(res
            .ledger
            .payload
            .correlated_yield_shifts
            .contains_key("pdf4lhc21"));
    }
}
