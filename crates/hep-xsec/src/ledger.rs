//! Typed normalization ledger (`xsec-ledger/0`): combines a verified [`LockFile`],
//! integrated [`Luminosity`] (global or per-era), and per-sample MC bookkeeping
//! (`sum_gen_weights` strictly separated from `n_events_raw`) into cryptographically pinned
//! event weights, expected yields, correlated systematic shifts, and full provenance.

mod build;
mod explain;
mod verify;

pub use build::{build_ledger, build_ledger_checked};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::error::{Result, XsecError};
use crate::lint::{LintReport, LintRule, SuppressedLint};
use crate::lock::{LockFile, LockedPackRef};
use crate::process::SqrtSGeV;
use crate::sample::{LintLevel, LintSuppression};
use crate::sealed::{is_valid_sha256, payload_digest, SealedFormat};
use crate::unc::TheoryUnc;
use crate::units::{LumiUnit, Luminosity, SignedNormPolicy};
use crate::util::hex;

const LEDGER_SCHEMA: &str = "xsec-ledger/0";

const LEDGER_FORMAT: SealedFormat = SealedFormat {
    noun: "ledger",
    schema: LEDGER_SCHEMA,
    digest_field: "ledger_sha256",
    invalid: XsecError::InvalidLedger,
};

fn invalid<T>(reason: impl Into<String>) -> Result<T> {
    Err(XsecError::InvalidLedger(reason.into()))
}

fn invalid_sample<T>(name: &str, reason: impl fmt::Display) -> Result<T> {
    invalid(format!("sample '{name}' {reason}"))
}

/// Effective number of events, `(sum w)^2 / sum w^2`.
fn effective_events(sum_gen_weights: f64, sum_gen_weights_sq: f64) -> f64 {
    (sum_gen_weights * sum_gen_weights) / sum_gen_weights_sq
}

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
            return Err(XsecError::value(
                "lumi_weight",
                value,
                "must be finite and strictly positive",
            ));
        }
        Ok(Self {
            value,
            signed: false,
        })
    }

    pub fn from_signed(value: f64) -> Result<Self> {
        if !value.is_finite() {
            return Err(XsecError::value("lumi_weight", value, "must be finite"));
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
            return Err(XsecError::value(
                "sum_gen_weights",
                sum_gen_weights,
                "must be finite and non-zero",
            ));
        }
        let y = self.value * sum_gen_weights;
        if !y.is_finite() {
            return Err(XsecError::value(
                "expected_yield",
                y,
                "expected yield overflowed finite range",
            ));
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
    hex(hasher.finalize())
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
        let document: toml::Value = toml::from_str(input)?;
        if let Some((path, bad)) = crate::sample::find_non_finite_toml_float(&document, "") {
            return invalid(format!(
                "non-finite float ({bad}) at TOML key '{path}' is not allowed"
            ));
        }
        Self::from_json_value(serde_json::to_value(document)?)
    }

    /// Parse and strictly validate an `xsec-ledger/0` manifest from JSON.
    pub fn from_json_str(input: &str) -> Result<Self> {
        Self::from_json_value(serde_json::from_str(input)?)
    }

    fn from_json_value(document: serde_json::Value) -> Result<Self> {
        // Checked before unknown fields, so a newer manifest reports its unsupported schema.
        if let Some(schema) = document.get("schema").and_then(serde_json::Value::as_str) {
            LEDGER_FORMAT.check_schema("", schema)?;
        }
        let manifest: Self = serde_json::from_value(document).map_err(|e| {
            XsecError::InvalidLedger(format!("strict ledger schema validation failed: {e}"))
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate all schema, luminosity, bookkeeping, lint-rule, and Cauchy-Schwarz invariants.
    pub fn validate(&self) -> Result<()> {
        LEDGER_FORMAT.check_schema("", &self.schema)?;
        if let Some(pin) = self
            .lock_sha256
            .as_ref()
            .filter(|pin| !is_valid_sha256(pin))
        {
            return invalid(format!(
                "lock_sha256 pin '{pin}' must be a 64-character lowercase hex SHA-256 digest"
            ));
        }
        if let Some(lumi) = self.lumi {
            Luminosity::from_unit(lumi, self.lumi_unit)?;
        }
        for (era, spec) in &self.eras {
            if era.trim().is_empty() {
                return invalid("era key in [eras] must be non-empty");
            }
            spec.to_luminosity()?;
            spec.sqrt_s_tev.map(SqrtSGeV::from_tev).transpose()?;
        }
        for rule in self.lints.keys() {
            if LintRule::from_token(rule).is_none() {
                return invalid(format!("unknown lint rule '{rule}' in [lints] table"));
            }
        }
        for LintSuppression {
            rule,
            reason,
            sample,
        } in &self.suppressions
        {
            if rule.trim().is_empty() {
                return invalid("[[suppress]] entry must specify a non-empty 'rule'");
            }
            if LintRule::from_token(rule).is_none() {
                return invalid(format!("unknown lint rule '{rule}' in [[suppress]] entry"));
            }
            if reason.trim().is_empty() {
                return invalid(format!(
                    "[[suppress]] for rule '{rule}' must provide a non-empty physics 'reason'"
                ));
            }
            if sample.as_ref().is_some_and(|name| name.trim().is_empty()) {
                return invalid(format!(
                    "[[suppress]] for rule '{rule}' has an empty 'sample' selector"
                ));
            }
        }

        if self.samples.is_empty() {
            return invalid("ledger manifest must declare at least one [[sample]] entry");
        }
        let mut names = BTreeSet::new();
        for sample in &self.samples {
            if sample.name.trim().is_empty() {
                return invalid("ledger sample 'name' must be non-empty");
            }
            if !names.insert(&sample.name) {
                return invalid(format!(
                    "duplicate sample name '{}' in ledger manifest",
                    sample.name
                ));
            }
            sample.validate()?;
        }
        Ok(())
    }
}

impl LedgerSampleInput {
    fn invalid(&self, reason: impl fmt::Display) -> Result<()> {
        invalid_sample(&self.name, reason)
    }

    fn validate(&self) -> Result<()> {
        let sum_w = self.sum_gen_weights;
        let n_raw = self.n_events_raw;
        if self.era.as_ref().is_some_and(|era| era.trim().is_empty()) {
            return self.invalid("has empty 'era' field");
        }
        if n_raw == 0 {
            return self.invalid("has n_events_raw=0 (must be > 0)");
        }
        if !sum_w.is_finite() || sum_w == 0.0 {
            return self.invalid(format_args!(
                "has invalid sum_gen_weights={sum_w} (must be finite and non-zero)"
            ));
        }
        if sum_w < 0.0 && self.signed_norm_policy.is_none() {
            return self.invalid(format_args!(
                "has negative sum_gen_weights={sum_w} without a signed_norm_policy"
            ));
        }
        if let Some(f_neg) = self.f_neg {
            if !(0.0..=1.0).contains(&f_neg) {
                return self.invalid(format_args!(
                    "has invalid f_neg={f_neg} (must be finite and in [0.0, 1.0])"
                ));
            }
            if f_neg == 1.0 && sum_w > 0.0 {
                return self.invalid(format_args!(
                    "has impossible f_neg=1.0 (all negative weights) with positive sum_gen_weights={sum_w}"
                ));
            }
            if f_neg == 0.0 && sum_w < 0.0 {
                return self.invalid(format_args!(
                    "has impossible f_neg=0.0 (no negative weights) with negative sum_gen_weights={sum_w}"
                ));
            }
        }
        if let Some(n_eff) = self.n_eff {
            if !(n_eff > 0.0 && n_eff <= n_raw as f64) {
                return self.invalid(format_args!(
                    "violates Cauchy-Schwarz bound: n_eff={n_eff} must satisfy 0 < n_eff <= n_events_raw ({n_raw})"
                ));
            }
        }
        if let Some(sum_w2) = self.sum_gen_weights_sq {
            self.validate_sum_of_squares(sum_w2)?;
        }
        if let Some(digest) = self.input_digest.as_ref().filter(|d| !is_valid_sha256(d)) {
            return self.invalid(format_args!(
                "has invalid input_digest '{digest}' (must be a 64-character lowercase hex SHA-256 digest)"
            ));
        }
        Ok(())
    }

    fn validate_sum_of_squares(&self, sum_w2: f64) -> Result<()> {
        if !sum_w2.is_finite() || sum_w2 <= 0.0 {
            return self.invalid(format_args!(
                "has invalid sum_gen_weights_sq={sum_w2} (must be finite and strictly positive)"
            ));
        }
        let derived = effective_events(self.sum_gen_weights, sum_w2);
        if !derived.is_finite() || derived <= 0.0 {
            return self.invalid(format_args!(
                "derived n_eff=(sum_gen_weights)^2/sum_gen_weights_sq={derived} must be finite and strictly positive"
            ));
        }
        let n_raw = self.n_events_raw;
        if derived > n_raw as f64 * (1.0 + 1e-9) {
            return self.invalid(format_args!(
                "violates Cauchy-Schwarz bound: (sum_gen_weights)^2 / sum_gen_weights_sq = {derived} > n_events_raw ({n_raw})"
            ));
        }
        if let Some(n_eff) = self.n_eff {
            let rel_diff = (n_eff - derived).abs() / derived.max(1e-30);
            if rel_diff > 1e-6 {
                return self.invalid(format_args!(
                    "declared n_eff={n_eff} disagrees with (sum_gen_weights)^2 / sum_gen_weights_sq = {derived} (rel_diff={rel_diff:.3e} > 1e-6)"
                ));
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
        LEDGER_FORMAT.check_schema(" payload", &payload.schema)?;
        if !is_valid_sha256(&payload.lock_sha256) {
            return invalid(format!(
                "ledger payload lock_sha256 '{}' must be a 64-character lowercase hex SHA-256 digest",
                payload.lock_sha256
            ));
        }
        Ok(Self {
            schema: LEDGER_SCHEMA.to_string(),
            ledger_sha256: payload_digest(&payload)?,
            payload,
            meta: BTreeMap::new(),
        })
    }

    /// Parse and strictly verify a compiled `xsec-ledger/0` document's schema, SHA-256 digest,
    /// and semantic invariants.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let ledger: Self = LEDGER_FORMAT.parse(input)?;
        ledger.verify_hash()?;
        ledger.payload.validate()?;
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
        LEDGER_FORMAT.check_schemas(&self.schema, &self.payload.schema)?;
        LEDGER_FORMAT.check_digest(&self.ledger_sha256, &self.payload)
    }

    /// Verify this ledger's own cryptographic hash, the target [`LockFile`]'s hash, and that
    /// `self.payload.lock_sha256 == lock.lock_sha256`.
    pub fn verify_against_lock(&self, lock: &LockFile) -> Result<()> {
        self.verify_hash()?;
        lock.verify_hash()?;
        check_lock_pin(&self.payload.lock_sha256, lock)
    }
}

fn check_lock_pin(pinned: &str, lock: &LockFile) -> Result<()> {
    if pinned == lock.lock_sha256 {
        return Ok(());
    }
    Err(XsecError::LedgerLockMismatch {
        expected: pinned.to_string(),
        actual: lock.lock_sha256.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::LOCK_SCHEMA;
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
