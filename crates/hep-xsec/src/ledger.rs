//! Typed normalization ledger (`xsec-ledger/0`): combines a verified [`LockFile`],
//! integrated [`Luminosity`] (global or per-era), and per-sample MC bookkeeping
//! (`sum_gen_weights` strictly separated from `n_events_raw`) into cryptographically pinned
//! event weights, expected yields, correlated systematic shifts, and full provenance.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::lint::{LintReport, SuppressedLint};
use crate::lock::{LockFile, LockedPackRef, PackRegistry};
use crate::provenance::ExplainReport;
use crate::sample::{LintLevel, LintSuppression};
use crate::unc::TheoryUnc;
use crate::units::{LumiUnit, Luminosity, SignedNormPolicy};

/// Typed per-event luminosity weight (`w_lumi = sigma_eff * L / sum_gen_weights`).
///
/// Always finite; strictly positive unless explicitly constructed for a signed interference sample.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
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
    /// Required explicit normalization choice for `SignPolicy::SignedInterference` samples.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_norm_policy: Option<SignedNormPolicy>,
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
    /// Per-sample MC bookkeeping entries.
    #[serde(default, rename = "sample")]
    pub samples: Vec<LedgerSampleInput>,
}

impl LedgerManifest {
    pub fn from_toml_str(_input: &str) -> Result<Self> {
        Err(XsecError::InvalidLedger(
            "LedgerManifest::from_toml_str not yet implemented".to_string(),
        ))
    }

    pub fn from_json_str(_input: &str) -> Result<Self> {
        Err(XsecError::InvalidLedger(
            "LedgerManifest::from_json_str not yet implemented".to_string(),
        ))
    }
}

/// Options controlling [`build_ledger`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LedgerOptions {
    pub strict: bool,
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
    pub era: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    pub sqrt_s_gev: u32,
    pub xsec_pb: f64,
    pub lumi_inv_pb: f64,
    pub sum_gen_weights: f64,
    pub n_events_raw: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub f_neg: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n_eff: Option<f64>,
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
    pub fn from_payload(_payload: NormLedgerPayload) -> Result<Self> {
        Err(XsecError::InvalidLedger(
            "NormLedger::from_payload not yet implemented".to_string(),
        ))
    }

    pub fn from_json_str(_input: &str) -> Result<Self> {
        Err(XsecError::InvalidLedger(
            "NormLedger::from_json_str not yet implemented".to_string(),
        ))
    }

    pub fn to_canonical_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn to_pretty_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn verify_hash(&self) -> Result<()> {
        Err(XsecError::InvalidLedger(
            "NormLedger::verify_hash not yet implemented".to_string(),
        ))
    }

    pub fn verify_against_lock(&self, _lock: &LockFile) -> Result<()> {
        Err(XsecError::InvalidLedger(
            "NormLedger::verify_against_lock not yet implemented".to_string(),
        ))
    }

    /// Build a self-verifying [`ExplainReport`] tracing a sample's `LumiWeight = sigma_eff * L / sumW`
    /// all the way back to the primary paper.
    pub fn explain_sample(
        &self,
        _sample_name: &str,
        _lock: &LockFile,
        _registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        Err(XsecError::InvalidLedger(
            "NormLedger::explain_sample not yet implemented".to_string(),
        ))
    }

    /// Build a self-verifying [`ExplainReport`] tracing a sample's expected yield `Y = sigma_eff * L`
    /// all the way back to the primary paper.
    pub fn explain_yield(
        &self,
        _sample_name: &str,
        _lock: &LockFile,
        _registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        Err(XsecError::InvalidLedger(
            "NormLedger::explain_yield not yet implemented".to_string(),
        ))
    }
}

/// Compile a [`LedgerManifest`] against a verified [`LockFile`] (and optional [`PackRegistry`] for
/// deferred off-node samples), checking negative-weight traps and propagating correlated shifts.
pub fn build_ledger(
    _manifest: &LedgerManifest,
    _lock: &LockFile,
    _registry: Option<&PackRegistry>,
    _opts: LedgerOptions,
) -> Result<LedgerBuildResult> {
    Err(XsecError::InvalidLedger(
        "build_ledger not yet implemented".to_string(),
    ))
}
