//! Safe lock-to-lock and ledger-to-ledger reweighting planner.
//!
//! Computes exact per-sample scale ratios `r_s = sigma_new / sigma_old` (or `w_new / w_old`)
//! with full [`Derivation`] provenance while hard-blocking `must_reskim` transitions (energy,
//! dataset, campaign, sign-policy, sign-flip/non-positive, missing sample, or off-node support
//! changes).

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::ledger::{is_valid_sha256, verify_lock_hash, LedgerSample, NormLedger};
use crate::lock::{LockFile, LockedPackRef, LockedSample, PackRegistry};
use crate::process::SourceEntry;
use crate::provenance::{Derivation, ExplainReport, ProductFactor};
use crate::units::SignedNormPolicy;

const REWEIGHT_SCHEMA: &str = "xsec-reweight/0";

/// How samples are paired across two snapshots during diffing or reweighting.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Pair samples by their local sample `name` (default; 100% v0.1/v0.2 compatible).
    #[default]
    Name,
    /// Pair samples by MC dataset identity `(dataset, campaign)` (falling back to unique `dataset`
    /// when `campaign` is absent), allowing local sample alias renames across snapshots.
    Dataset,
}

/// Explicit reason why a sample transition cannot be safely reweighted and requires a reskim.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReskimReason {
    EnergyChanged {
        old_sqrt_s_gev: u32,
        new_sqrt_s_gev: u32,
    },
    DatasetChanged {
        old: Option<String>,
        new: Option<String>,
    },
    CampaignChanged {
        old: Option<String>,
        new: Option<String>,
    },
    EraChanged {
        old: Option<String>,
        new: Option<String>,
    },
    SignPolicyChanged {
        old_signed: bool,
        new_signed: bool,
    },
    SignFlipOrNonPositive {
        old_value: f64,
        new_value: f64,
    },
    SampleRemoved,
    SampleAdded,
    SupportChanged {
        reason: String,
    },
    McEventsChanged {
        old_n_events_raw: u64,
        new_n_events_raw: u64,
    },
    IdentityUnverifiable {
        reason: String,
    },
    SumGenWeightsChanged {
        old_sum_gen_weights: f64,
        new_sum_gen_weights: f64,
    },
    InputDigestChanged {
        old: String,
        new: String,
    },
}

/// Options controlling reweight safety overrides and acknowledgements.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReweightOptions {
    /// Per-sample opt-in releasing anchor slug / parameter changes when `dataset` is identical.
    pub allow_anchor_change: BTreeSet<String>,
    /// Opt-in allowing reweighting samples where `dataset` is absent (`None`) on either side.
    pub trust_sample_names: bool,
    /// Opt-in allowing `sum_gen_weights` changes in ledger reweighting at fixed `n_events_raw`.
    pub allow_sumw_change: bool,
    /// How samples are paired across the old and new snapshots (`Name` by default).
    pub match_by: MatchMode,
}

impl ReweightOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_allow_anchor_change(mut self, samples: BTreeSet<String>) -> Self {
        self.allow_anchor_change = samples;
        self
    }

    pub fn with_trust_sample_names(mut self, trust: bool) -> Self {
        self.trust_sample_names = trust;
        self
    }

    pub fn with_allow_sumw_change(mut self, allow: bool) -> Self {
        self.allow_sumw_change = allow;
        self
    }

    pub fn with_match_by(mut self, match_by: MatchMode) -> Self {
        self.match_by = match_by;
        self
    }
}

/// Reweighting eligibility classification for one sample.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReweightStatus {
    Unchanged,
    Safe,
    MustReskim,
}

/// Whether a [`ReweightPlan`] compares lock cross sections (`sigma_new / sigma_old`)
/// or normalization-ledger event weights (`w_new / w_old`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReweightKind {
    LockXsec,
    LedgerWeight,
}

/// Per-sample reweight factor and safety verdict.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReweightEntry {
    pub name: String,
    /// Original sample name in the old snapshot when paired by [`MatchMode::Dataset`] across a rename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_name: Option<String>,
    pub status: ReweightStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_value: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_value: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_factor: Option<f64>,
    pub must_reskim: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<ReskimReason>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub old_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acknowledged: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation: Option<Derivation>,
}

impl ReweightEntry {
    /// Validate internal status, `must_reskim`, `scale_factor`, ratio, and derivation invariants.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(XsecError::InvalidReweightPlan(
                "reweight entry 'name' must be non-empty".to_string(),
            ));
        }
        if let Some(old_name) = &self.old_name {
            if old_name.trim().is_empty() {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' has empty or whitespace-only old_name",
                    self.name
                )));
            }
        }
        let expect_blocked = self.status == ReweightStatus::MustReskim;
        if self.must_reskim != expect_blocked {
            return Err(XsecError::InvalidReweightPlan(format!(
                "reweight entry '{}' has inconsistent status ({:?}) and must_reskim ({})",
                self.name, self.status, self.must_reskim
            )));
        }
        if let Some(v) = self.old_value {
            if !v.is_finite() {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' has non-finite old_value ({v})",
                    self.name
                )));
            }
        }
        if let Some(v) = self.new_value {
            if !v.is_finite() {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' has non-finite new_value ({v})",
                    self.name
                )));
            }
        }
        if self.must_reskim {
            if self.scale_factor.is_some() {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' is must_reskim=true but carries a non-null scale_factor",
                    self.name
                )));
            }
            if self.derivation.is_some() {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' is must_reskim=true but carries a non-null derivation",
                    self.name
                )));
            }
            if self.reasons.is_empty() {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' is must_reskim=true but has no reasons",
                    self.name
                )));
            }
            for reason in &self.reasons {
                if let ReskimReason::InputDigestChanged { old, new } = reason {
                    if !is_valid_sha256(old) || !is_valid_sha256(new) || old == new {
                        return Err(XsecError::InvalidReweightPlan(format!(
                            "reweight entry '{}' has invalid InputDigestChanged reason (old='{old}', new='{new}'): both must be distinct 64-character lowercase SHA-256 hex digests",
                            self.name
                        )));
                    }
                }
            }
        } else {
            if !self.reasons.is_empty() {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' is safe/unchanged but carries non-empty reskim reasons",
                    self.name
                )));
            }
            let Some(sf) = self.scale_factor else {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' is safe/unchanged but missing scale_factor",
                    self.name
                )));
            };
            if !sf.is_finite() || sf <= 0.0 {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' has invalid scale_factor ({sf}): must be finite and > 0",
                    self.name
                )));
            }
            let (Some(ov), Some(nv)) = (self.old_value, self.new_value) else {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' is safe/unchanged but missing old_value or new_value",
                    self.name
                )));
            };
            if ov == 0.0 {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' has zero old_value",
                    self.name
                )));
            }
            let expected_sf = nv / ov;
            if !expected_sf.is_finite()
                || expected_sf <= 0.0
                || (expected_sf - sf).abs() / sf.abs().max(1e-30) > 1e-12
            {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' scale_factor ({sf}) disagrees with new_value / old_value ({expected_sf})",
                    self.name
                )));
            }
            if self.status == ReweightStatus::Unchanged && (sf - 1.0).abs() > 1e-12 {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry '{}' has status=unchanged but scale_factor={sf} != 1.0",
                    self.name
                )));
            }
            if let Some(d) = &self.derivation {
                let d_val = d.recompute_value().map_err(|e| {
                    XsecError::InvalidReweightPlan(format!(
                        "reweight entry '{}' derivation failed self-verification: {e}",
                        self.name
                    ))
                })?;
                if (d_val - sf).abs() / sf.abs().max(1e-30) > 1e-12 {
                    return Err(XsecError::InvalidReweightPlan(format!(
                        "reweight entry '{}' derivation value ({d_val}) disagrees with scale_factor ({sf})",
                        self.name
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Canonical hashed payload of an `xsec-reweight/0` plan.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReweightPayload {
    pub schema: String,
    pub kind: ReweightKind,
    pub old_sha256: String,
    pub new_sha256: String,
    pub entries: BTreeMap<String, ReweightEntry>,
    pub any_must_reskim: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_samples: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acknowledged: Vec<String>,
}

/// Complete, cryptographically pinned reweight plan between two snapshots (`xsec-reweight/0`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReweightPlan {
    pub schema: String,
    pub plan_sha256: String,
    pub payload: ReweightPayload,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, serde_json::Value>,
}

impl ReweightPlan {
    /// Seal a [`ReweightPayload`] with its canonical SHA-256 digest and validate all invariants.
    pub fn from_payload(payload: ReweightPayload) -> Result<Self> {
        let canonical = serde_json::to_vec(&payload)?;
        let digest = crate::import::sha256_hex(&canonical);
        let plan = Self {
            schema: REWEIGHT_SCHEMA.to_string(),
            plan_sha256: digest,
            payload,
            meta: BTreeMap::new(),
        };
        plan.verify_hash()?;
        Ok(plan)
    }

    /// Recompute the canonical payload SHA-256 and verify schema, digests, and entry invariants.
    pub fn verify_hash(&self) -> Result<()> {
        if self.schema != REWEIGHT_SCHEMA || self.payload.schema != REWEIGHT_SCHEMA {
            return Err(XsecError::InvalidReweightPlan(format!(
                "unsupported reweight plan schema '{}' / '{}', expected '{REWEIGHT_SCHEMA}'",
                self.schema, self.payload.schema
            )));
        }
        if !is_valid_sha256(&self.payload.old_sha256) {
            return Err(XsecError::InvalidReweightPlan(format!(
                "invalid old_sha256 '{}' (expected 64 lowercase hex chars)",
                self.payload.old_sha256
            )));
        }
        if !is_valid_sha256(&self.payload.new_sha256) {
            return Err(XsecError::InvalidReweightPlan(format!(
                "invalid new_sha256 '{}' (expected 64 lowercase hex chars)",
                self.payload.new_sha256
            )));
        }
        let expected = crate::import::sha256_hex(&serde_json::to_vec(&self.payload)?);
        if self.plan_sha256 != expected {
            return Err(XsecError::InvalidReweightPlan(format!(
                "plan_sha256 mismatch: file declares {}, recomputed {expected}",
                self.plan_sha256
            )));
        }
        let mut expected_blocked = Vec::new();
        for (key, entry) in &self.payload.entries {
            if entry.name != *key || entry.name.trim().is_empty() {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "reweight entry key '{key}' does not match entry.name '{}'",
                    entry.name
                )));
            }
            entry.validate()?;
            if entry.must_reskim {
                expected_blocked.push(key.clone());
            }
        }
        if self.payload.blocked_samples != expected_blocked {
            return Err(XsecError::InvalidReweightPlan(format!(
                "reweight plan blocked_samples ({:?}) disagrees with blocked entries ({:?})",
                self.payload.blocked_samples, expected_blocked
            )));
        }
        if self.payload.any_must_reskim == expected_blocked.is_empty() {
            return Err(XsecError::InvalidReweightPlan(
                "reweight plan any_must_reskim disagrees with entry flags".to_string(),
            ));
        }
        Ok(())
    }

    /// Deterministic compact canonical JSON bytes.
    pub fn to_canonical_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Parse and validate a serialized `xsec-reweight/0` plan from JSON.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let val: serde_json::Value = serde_json::from_str(input).map_err(|e| {
            XsecError::InvalidReweightPlan(format!("invalid reweight plan JSON: {e}"))
        })?;
        if let Some(schema_str) = val.get("schema").and_then(serde_json::Value::as_str) {
            if schema_str != REWEIGHT_SCHEMA {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "unsupported reweight plan schema '{schema_str}', expected '{REWEIGHT_SCHEMA}'"
                )));
            }
        }
        if let Some(payload_schema) = val
            .get("payload")
            .and_then(|p| p.get("schema"))
            .and_then(serde_json::Value::as_str)
        {
            if payload_schema != REWEIGHT_SCHEMA {
                return Err(XsecError::InvalidReweightPlan(format!(
                    "unsupported reweight plan payload schema '{payload_schema}', expected '{REWEIGHT_SCHEMA}'"
                )));
            }
        }
        let plan: Self = serde_json::from_value(val).map_err(|e| {
            XsecError::InvalidReweightPlan(format!(
                "strict reweight plan JSON validation failed: {e}"
            ))
        })?;
        plan.verify_hash()?;
        Ok(plan)
    }

    /// Format a human-readable audit report summarizing every sample transition and safety verdict.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let kind_label = match self.payload.kind {
            ReweightKind::LockXsec => "lock_xsec",
            ReweightKind::LedgerWeight => "ledger_weight",
        };
        let _ = writeln!(
            &mut out,
            "Reweight plan ({kind_label}): {} -> {}",
            short_hash(&self.payload.old_sha256),
            short_hash(&self.payload.new_sha256)
        );
        if !self.payload.acknowledged.is_empty() {
            let _ = writeln!(
                &mut out,
                "Acknowledged: [{}]",
                self.payload.acknowledged.join(", ")
            );
        }
        if self.payload.any_must_reskim {
            let _ = writeln!(
                &mut out,
                "BLOCKED: MUST RESKIM — {} sample(s) cannot be reweighted in-place: [{}]",
                self.payload.blocked_samples.len(),
                self.payload.blocked_samples.join(", ")
            );
        }
        if self.payload.entries.is_empty() {
            let _ = writeln!(&mut out, "No samples.");
            return out;
        }
        for entry in self.payload.entries.values() {
            let tag = match entry.status {
                ReweightStatus::Unchanged => "[=]",
                ReweightStatus::Safe => "[~]",
                ReweightStatus::MustReskim => "[!]",
            };
            let rename_suffix = entry
                .old_name
                .as_deref()
                .map(|prev| format!(" (renamed from {prev})"))
                .unwrap_or_default();
            let old_s = format_opt_val(entry.old_value);
            let new_s = format_opt_val(entry.new_value);
            if entry.must_reskim {
                let reason_strs: Vec<String> = entry.reasons.iter().map(format_reason).collect();
                let _ = writeln!(
                    &mut out,
                    "  {tag} {}{rename_suffix}: {old_s} -> {new_s}  [MUST RESKIM: {}]",
                    entry.name,
                    reason_strs.join("; ")
                );
            } else if let Some(sf) = entry.scale_factor {
                let pct = (sf - 1.0) * 100.0;
                let _ = writeln!(
                    &mut out,
                    "  {tag} {}{rename_suffix}: {old_s} -> {new_s}  (scale_factor={sf:.6}, {pct:+.2}%)",
                    entry.name
                );
                for note in &entry.notes {
                    let _ = writeln!(&mut out, "      note: {note}");
                }
                for ack in &entry.acknowledged {
                    let _ = writeln!(&mut out, "      acknowledged: {ack}");
                }
            }
        }
        out
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Export safe reweight factors as comment-free RFC-4180 CSV (`sample,status,old_value,new_value,scale_factor`).
    ///
    /// Refuses with [`XsecError::ReweightBlocked`] when `self.payload.any_must_reskim` is true unless
    /// `allow_partial` is explicitly set (in which case only non-blocked samples are emitted).
    pub fn to_csv(&self, allow_partial: bool) -> Result<String> {
        self.verify_hash()?;
        if self.payload.any_must_reskim && !allow_partial {
            return Err(XsecError::ReweightBlocked {
                count: self.payload.blocked_samples.len(),
                samples: self.payload.blocked_samples.clone(),
            });
        }
        let mut out = String::from("sample,status,old_value,new_value,scale_factor\n");
        for entry in self.payload.entries.values() {
            if entry.must_reskim {
                continue;
            }
            let status_str = match entry.status {
                ReweightStatus::Unchanged => "unchanged",
                ReweightStatus::Safe => "safe",
                ReweightStatus::MustReskim => "must_reskim",
            };
            let old_s = entry.old_value.map(format_csv_f64).unwrap_or_default();
            let new_s = entry.new_value.map(format_csv_f64).unwrap_or_default();
            let sf_s = entry.scale_factor.map(format_csv_f64).unwrap_or_default();
            let _ = writeln!(
                &mut out,
                "{},{status_str},{old_s},{new_s},{sf_s}",
                escape_csv_field(&entry.name)
            );
        }
        Ok(out)
    }

    /// Build a self-verifying [`ExplainReport`] for one reweight factor `r_s = new / old`.
    pub fn explain_sample(
        &self,
        sample_name: &str,
        old_lock: Option<&LockFile>,
        new_lock: Option<&LockFile>,
        registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.explain_sample_with_registries(sample_name, old_lock, new_lock, registry, registry)
    }

    /// Build a self-verifying [`ExplainReport`] for one reweight factor `r_s = new / old` with
    /// optional separate old and new [`PackRegistry`] instances.
    pub fn explain_sample_with_registries(
        &self,
        sample_name: &str,
        old_lock: Option<&LockFile>,
        new_lock: Option<&LockFile>,
        old_registry: Option<&PackRegistry>,
        new_registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.verify_hash()?;
        let entry = self.payload.entries.get(sample_name).ok_or_else(|| {
            XsecError::InvalidReweightPlan(format!(
                "sample '{sample_name}' not found in reweight plan"
            ))
        })?;
        if entry.must_reskim {
            return Err(XsecError::ReweightBlocked {
                count: 1,
                samples: vec![sample_name.to_string()],
            });
        }
        let scale_factor = entry.scale_factor.ok_or_else(|| {
            XsecError::InvalidReweightPlan(format!(
                "reweight entry '{sample_name}' has no scale_factor"
            ))
        })?;

        let old_sample_name = entry.old_name.as_deref().unwrap_or(sample_name);
        let mut sources: BTreeMap<String, SourceEntry> = BTreeMap::new();
        let mut locked_packs: BTreeMap<String, LockedPackRef> = BTreeMap::new();
        let mut sqrt_s_tev: Option<f64> = None;

        // For a `LockXsec` plan, ALWAYS verify each supplied lockfile's hash, SHA-256 pin, and
        // matching registry packs individually (even if only one lockfile is passed). If both are
        // supplied, rebuild the complete primary-paper derivation tree for `sigma_new / sigma_old`.
        if self.payload.kind == ReweightKind::LockXsec {
            if let Some(ol) = old_lock {
                verify_lock_hash(ol)?;
                if ol.lock_sha256 != self.payload.old_sha256 {
                    return Err(XsecError::InvalidLock(format!(
                        "old_lock sha256 '{}' does not match reweight plan old_sha256 '{}'",
                        ol.lock_sha256, self.payload.old_sha256
                    )));
                }
                if let Some(oreg) = old_registry {
                    ol.verify_lock_packs(oreg)?;
                }
            }
            if let Some(nl) = new_lock {
                verify_lock_hash(nl)?;
                if nl.lock_sha256 != self.payload.new_sha256 {
                    return Err(XsecError::InvalidLock(format!(
                        "new_lock sha256 '{}' does not match reweight plan new_sha256 '{}'",
                        nl.lock_sha256, self.payload.new_sha256
                    )));
                }
                if let Some(nreg) = new_registry {
                    nl.verify_lock_packs(nreg)?;
                }
            }
            if let (Some(ol), Some(nl)) = (old_lock, new_lock) {
                let os = ol.payload.samples.get(old_sample_name).ok_or_else(|| {
                    XsecError::InvalidLock(format!(
                        "sample '{old_sample_name}' not found in old_lock"
                    ))
                })?;
                let ns = nl.payload.samples.get(sample_name).ok_or_else(|| {
                    XsecError::InvalidLock(format!("sample '{sample_name}' not found in new_lock"))
                })?;
                let old_rep = os.explain(ol, old_registry)?;
                let new_rep = ns.explain(nl, new_registry)?;
                sqrt_s_tev = new_rep.sqrt_s_tev.or(old_rep.sqrt_s_tev);
                for (k, v) in old_rep.sources {
                    sources.entry(k).or_insert(v);
                }
                for (k, v) in new_rep.sources {
                    sources.insert(k, v);
                }
                for (k, v) in old_rep.locked_packs {
                    locked_packs.entry(k).or_insert(v);
                }
                for (k, v) in new_rep.locked_packs {
                    locked_packs.insert(k, v);
                }
                let deriv = Derivation::Product {
                    factors: vec![
                        ProductFactor::new(
                            "new_xsec",
                            format!("sigma_new({sample_name})"),
                            1,
                            new_rep.derivation,
                        ),
                        ProductFactor::new(
                            "old_xsec",
                            format!("sigma_old({old_sample_name})"),
                            -1,
                            old_rep.derivation,
                        ),
                    ],
                    unit: None,
                    value: scale_factor,
                };
                return ExplainReport::from_derivation(
                    format!("reweight({sample_name})"),
                    sqrt_s_tev,
                    deriv,
                    None,
                    sources,
                    Some(self.payload.new_sha256.clone()),
                    locked_packs,
                );
            }
        }

        // Enrich metadata from any supplied lockfile(s), verifying hash & pack integrity first.
        for (lock_opt, lookup_name, reg_opt) in [
            (old_lock, old_sample_name, old_registry),
            (new_lock, sample_name, new_registry),
        ] {
            if let Some(l) = lock_opt {
                verify_lock_hash(l)?;
                if let Some(reg) = reg_opt {
                    l.verify_lock_packs(reg)?;
                }
                if let Some(s) = l.payload.samples.get(lookup_name) {
                    sqrt_s_tev = Some(f64::from(s.sqrt_s_gev) / 1000.0);
                    for r in &s.refs {
                        if let Some(src) = l.payload.sources.get(r) {
                            sources.insert(src.key.clone(), src.clone());
                        }
                    }
                }
                for (k, v) in &l.payload.packs {
                    locked_packs.insert(k.clone(), v.clone());
                }
            }
        }

        let deriv = match &entry.derivation {
            Some(d) => d.clone(),
            None => {
                let ov = entry.old_value.ok_or_else(|| {
                    XsecError::InvalidReweightPlan(format!(
                        "reweight entry '{sample_name}' is missing old_value"
                    ))
                })?;
                let nv = entry.new_value.ok_or_else(|| {
                    XsecError::InvalidReweightPlan(format!(
                        "reweight entry '{sample_name}' is missing new_value"
                    ))
                })?;
                literal_ratio_derivation(
                    old_sample_name,
                    sample_name,
                    self.payload.kind,
                    ov,
                    nv,
                    scale_factor,
                    &self.payload.old_sha256,
                    &self.payload.new_sha256,
                )
            }
        };

        ExplainReport::from_derivation(
            format!("reweight({sample_name})"),
            sqrt_s_tev,
            deriv,
            None,
            sources,
            Some(self.payload.new_sha256.clone()),
            locked_packs,
        )
    }
}

/// Plan safe cross-section reweighting `r_s = sigma_new / sigma_old` between two [`LockFile`] snapshots.
pub fn plan_reweight(
    old_lock: &LockFile,
    new_lock: &LockFile,
    registry: Option<&PackRegistry>,
) -> Result<ReweightPlan> {
    plan_reweight_with_options(
        old_lock,
        new_lock,
        registry,
        registry,
        &ReweightOptions::default(),
    )
}

/// Deterministic pairing outcome between an old and new snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SamplePairing<'a> {
    Matched {
        old_name: &'a str,
        new_name: &'a str,
    },
    Removed {
        old_name: &'a str,
    },
    Added {
        new_name: &'a str,
    },
}

/// Pair samples across two snapshots by either [`MatchMode::Name`] or [`MatchMode::Dataset`].
///
/// Under [`MatchMode::Dataset`]:
/// - Every sample in both snapshots MUST carry a non-empty `dataset` identifier.
/// - Duplicate `(dataset, campaign)` keys within either snapshot are rejected.
/// - Exact `(dataset, campaign)` keys pair first; remaining unmatched samples where at least one
///   side has `campaign == None` fall back to unique `dataset` ONLY when that `dataset` appears
///   at most once in `old_samples` AND at most once in `new_samples`.
pub(crate) fn pair_samples<'a, T, FD, FC, FE>(
    old_samples: &'a BTreeMap<String, T>,
    new_samples: &'a BTreeMap<String, T>,
    match_by: MatchMode,
    dataset_of: FD,
    campaign_of: FC,
    make_err: FE,
) -> Result<Vec<SamplePairing<'a>>>
where
    FD: Fn(&T) -> Option<&str>,
    FC: Fn(&T) -> Option<&str>,
    FE: Fn(String) -> XsecError,
{
    match match_by {
        MatchMode::Name => {
            let mut all_names: BTreeSet<&str> = BTreeSet::new();
            for k in old_samples.keys() {
                all_names.insert(k.as_str());
            }
            for k in new_samples.keys() {
                all_names.insert(k.as_str());
            }
            let mut out = Vec::with_capacity(all_names.len());
            for name in all_names {
                match (
                    old_samples.contains_key(name),
                    new_samples.contains_key(name),
                ) {
                    (true, true) => out.push(SamplePairing::Matched {
                        old_name: name,
                        new_name: name,
                    }),
                    (true, false) => out.push(SamplePairing::Removed { old_name: name }),
                    (false, true) => out.push(SamplePairing::Added { new_name: name }),
                    (false, false) => unreachable!(),
                }
            }
            Ok(out)
        }
        MatchMode::Dataset => {
            let mut old_by_key: BTreeMap<(&str, Option<&str>), &str> = BTreeMap::new();
            let mut old_ds_counts: BTreeMap<&str, usize> = BTreeMap::new();
            let mut old_meta: BTreeMap<&str, (&str, Option<&str>)> = BTreeMap::new();
            for (name, sample) in old_samples {
                let ds = dataset_of(sample)
                    .filter(|d| !d.trim().is_empty())
                    .ok_or_else(|| {
                        make_err(format!(
                            "match_by=dataset requires a non-empty 'dataset' on every sample (missing on old sample '{name}')"
                        ))
                    })?;
                let camp = campaign_of(sample);
                if let Some(prev) = old_by_key.insert((ds, camp), name.as_str()) {
                    return Err(make_err(format!(
                        "duplicate (dataset='{ds}', campaign={camp:?}) in old snapshot on samples '{prev}' and '{name}'"
                    )));
                }
                *old_ds_counts.entry(ds).or_insert(0) += 1;
                old_meta.insert(name.as_str(), (ds, camp));
            }

            let mut new_by_key: BTreeMap<(&str, Option<&str>), &str> = BTreeMap::new();
            let mut new_ds_counts: BTreeMap<&str, usize> = BTreeMap::new();
            let mut new_meta: BTreeMap<&str, (&str, Option<&str>)> = BTreeMap::new();
            for (name, sample) in new_samples {
                let ds = dataset_of(sample)
                    .filter(|d| !d.trim().is_empty())
                    .ok_or_else(|| {
                        make_err(format!(
                            "match_by=dataset requires a non-empty 'dataset' on every sample (missing on new sample '{name}')"
                        ))
                    })?;
                let camp = campaign_of(sample);
                if let Some(prev) = new_by_key.insert((ds, camp), name.as_str()) {
                    return Err(make_err(format!(
                        "duplicate (dataset='{ds}', campaign={camp:?}) in new snapshot on samples '{prev}' and '{name}'"
                    )));
                }
                *new_ds_counts.entry(ds).or_insert(0) += 1;
                new_meta.insert(name.as_str(), (ds, camp));
            }

            let mut matched_old: BTreeSet<&str> = BTreeSet::new();
            let mut matched_new: BTreeSet<&str> = BTreeSet::new();
            let mut out: Vec<SamplePairing<'a>> = Vec::new();

            // Pass 1: exact `(dataset, campaign)` matches.
            for (key, &new_name) in &new_by_key {
                if let Some(&old_name) = old_by_key.get(key) {
                    out.push(SamplePairing::Matched { old_name, new_name });
                    matched_old.insert(old_name);
                    matched_new.insert(new_name);
                }
            }

            // Pass 2: unique `dataset` fallback where at least one side has `campaign == None`
            // and `dataset` appears at most once in old AND at most once in new.
            let mut unmatched_old_by_ds: BTreeMap<&str, (&str, Option<&str>)> = BTreeMap::new();
            for (&old_name, &(ds, old_camp)) in &old_meta {
                if !matched_old.contains(old_name)
                    && old_ds_counts.get(ds).copied().unwrap_or(0) == 1
                    && new_ds_counts.get(ds).copied().unwrap_or(0) == 1
                {
                    unmatched_old_by_ds.insert(ds, (old_name, old_camp));
                }
            }
            for (&new_name, &(ds, new_camp)) in &new_meta {
                if matched_new.contains(new_name) {
                    continue;
                }
                if let Some(&(old_name, old_camp)) = unmatched_old_by_ds.get(ds) {
                    if old_camp.is_none() || new_camp.is_none() {
                        out.push(SamplePairing::Matched { old_name, new_name });
                        matched_old.insert(old_name);
                        matched_new.insert(new_name);
                    }
                }
            }

            // Remaining unmatched samples become Removed or Added.
            for old_name in old_samples.keys() {
                if !matched_old.contains(old_name.as_str()) {
                    out.push(SamplePairing::Removed {
                        old_name: old_name.as_str(),
                    });
                }
            }
            for new_name in new_samples.keys() {
                if !matched_new.contains(new_name.as_str()) {
                    out.push(SamplePairing::Added {
                        new_name: new_name.as_str(),
                    });
                }
            }

            // Deterministic ordering by primary display name, then pairing kind, then old name.
            out.sort_by_key(|p| match *p {
                SamplePairing::Matched { old_name, new_name } => (new_name, 0u8, old_name),
                SamplePairing::Added { new_name } => (new_name, 1u8, ""),
                SamplePairing::Removed { old_name } => (old_name, 2u8, old_name),
            });
            Ok(out)
        }
    }
}

fn allocate_removed_entry_key<T>(
    old_name: &str,
    dataset: Option<&str>,
    entries: &BTreeMap<String, ReweightEntry>,
    new_samples: &BTreeMap<String, T>,
) -> (String, Option<String>) {
    if !entries.contains_key(old_name) && !new_samples.contains_key(old_name) {
        return (old_name.to_string(), None);
    }
    let base = format!("{old_name} (removed:{})", dataset.unwrap_or("unknown"));
    let mut candidate = base.clone();
    let mut idx = 2usize;
    while entries.contains_key(&candidate) || new_samples.contains_key(&candidate) {
        candidate = format!("{base}#{idx}");
        idx += 1;
    }
    (candidate, Some(old_name.to_string()))
}

/// Plan safe cross-section reweighting with explicit safety overrides and optional separate
/// old/new [`PackRegistry`] instances.
pub fn plan_reweight_with_options(
    old_lock: &LockFile,
    new_lock: &LockFile,
    old_registry: Option<&PackRegistry>,
    new_registry: Option<&PackRegistry>,
    opts: &ReweightOptions,
) -> Result<ReweightPlan> {
    verify_lock_hash(old_lock)?;
    verify_lock_hash(new_lock)?;
    if let Some(reg) = old_registry {
        old_lock.verify_lock_packs(reg)?;
    }
    if let Some(reg) = new_registry {
        new_lock.verify_lock_packs(reg)?;
    }

    let pairings = pair_samples(
        &old_lock.payload.samples,
        &new_lock.payload.samples,
        opts.match_by,
        |s| s.dataset.as_deref(),
        |s| s.campaign.as_deref(),
        XsecError::InvalidLock,
    )?;

    let mut entries = BTreeMap::new();
    let mut plan_acknowledged: BTreeSet<String> = BTreeSet::new();

    for pairing in pairings {
        match pairing {
            SamplePairing::Removed { old_name } => {
                let os = &old_lock.payload.samples[old_name];
                let (key, orig_name) = allocate_removed_entry_key(
                    old_name,
                    os.dataset.as_deref(),
                    &entries,
                    &new_lock.payload.samples,
                );
                entries.insert(
                    key.clone(),
                    ReweightEntry {
                        name: key,
                        old_name: orig_name,
                        status: ReweightStatus::MustReskim,
                        old_value: os.xsec_pb,
                        new_value: None,
                        scale_factor: None,
                        must_reskim: true,
                        reasons: vec![ReskimReason::SampleRemoved],
                        old_refs: os.refs.clone(),
                        new_refs: Vec::new(),
                        notes: Vec::new(),
                        acknowledged: Vec::new(),
                        derivation: None,
                    },
                );
            }
            SamplePairing::Added { new_name } => {
                let ns = &new_lock.payload.samples[new_name];
                entries.insert(
                    new_name.to_string(),
                    ReweightEntry {
                        name: new_name.to_string(),
                        old_name: None,
                        status: ReweightStatus::MustReskim,
                        old_value: None,
                        new_value: ns.xsec_pb,
                        scale_factor: None,
                        must_reskim: true,
                        reasons: vec![ReskimReason::SampleAdded],
                        old_refs: Vec::new(),
                        new_refs: ns.refs.clone(),
                        notes: Vec::new(),
                        acknowledged: Vec::new(),
                        derivation: None,
                    },
                );
            }
            SamplePairing::Matched { old_name, new_name } => {
                let os = &old_lock.payload.samples[old_name];
                let ns = &new_lock.payload.samples[new_name];
                let old_name_opt = (old_name != new_name).then(|| old_name.to_string());
                let rename_note = old_name_opt.as_ref().map(|prev| {
                    format!("matched by dataset across alias rename ('{prev}' -> '{new_name}')")
                });
                let mut reasons = Vec::new();
                let mut notes = Vec::new();
                if let Some(ref rn) = rename_note {
                    notes.push(rn.clone());
                }
                let mut entry_ack: BTreeSet<String> = BTreeSet::new();
                let mut plan_ack_pending: Vec<String> = Vec::new();

                if os.sqrt_s_gev != ns.sqrt_s_gev {
                    reasons.push(ReskimReason::EnergyChanged {
                        old_sqrt_s_gev: os.sqrt_s_gev,
                        new_sqrt_s_gev: ns.sqrt_s_gev,
                    });
                }
                if os.dataset != ns.dataset {
                    reasons.push(ReskimReason::DatasetChanged {
                        old: os.dataset.clone(),
                        new: ns.dataset.clone(),
                    });
                }
                if os.campaign != ns.campaign {
                    reasons.push(ReskimReason::CampaignChanged {
                        old: os.campaign.clone(),
                        new: ns.campaign.clone(),
                    });
                }
                if os.signed != ns.signed {
                    reasons.push(ReskimReason::SignPolicyChanged {
                        old_signed: os.signed,
                        new_signed: ns.signed,
                    });
                }

                let has_verified_dataset = os.dataset.is_some() && os.dataset == ns.dataset;

                check_anchor_and_params(
                    new_name,
                    old_name_opt.as_deref(),
                    has_verified_dataset,
                    os.process.as_deref(),
                    ns.process.as_deref(),
                    &os.params,
                    &ns.params,
                    Some((os.exact_node, ns.exact_node)),
                    opts,
                    &mut reasons,
                    &mut notes,
                    &mut entry_ack,
                    &mut plan_ack_pending,
                );

                let old_val = resolve_lock_sample_pb(os, old_registry)?;
                let new_val = resolve_lock_sample_pb(ns, new_registry)?;

                if old_val.is_none() || new_val.is_none() {
                    reasons.push(ReskimReason::SupportChanged {
                        reason: "deferred off-node sample requires a PackRegistry to resolve cross section"
                            .to_string(),
                    });
                }

                if let (Some(ov), Some(nv)) = (old_val, new_val) {
                    let bad_sign = if !ov.is_finite() || !nv.is_finite() {
                        true
                    } else if !os.signed && !ns.signed {
                        ov <= 0.0 || nv <= 0.0
                    } else {
                        ov == 0.0 || nv == 0.0 || (ov > 0.0) != (nv > 0.0)
                    };
                    if bad_sign {
                        reasons.push(ReskimReason::SignFlipOrNonPositive {
                            old_value: ov,
                            new_value: nv,
                        });
                    } else if os.dataset.is_none() && ns.dataset.is_none() {
                        let ratio = nv / ov;
                        if ratio.is_finite() && (ratio - 1.0).abs() > 1e-15 {
                            if opts.trust_sample_names {
                                entry_ack.insert("trust_sample_names".to_string());
                                plan_ack_pending.push("trust_sample_names".to_string());
                            } else {
                                reasons.push(ReskimReason::IdentityUnverifiable {
                                    reason: "sample has no dataset identifier; pass --trust-sample-names to reweight by sample name alone".to_string(),
                                });
                            }
                        }
                    }
                }

                if reasons.is_empty() {
                    let ov = old_val.unwrap();
                    let nv = new_val.unwrap();
                    let ratio = nv / ov;
                    if !ratio.is_finite() || ratio <= 0.0 {
                        reasons.push(ReskimReason::SignFlipOrNonPositive {
                            old_value: ov,
                            new_value: nv,
                        });
                    } else {
                        let status = if (ratio - 1.0).abs() <= 1e-15 {
                            ReweightStatus::Unchanged
                        } else {
                            ReweightStatus::Safe
                        };
                        let deriv = build_lock_ratio_derivation(
                            os,
                            ns,
                            old_lock,
                            new_lock,
                            old_registry,
                            new_registry,
                            ov,
                            nv,
                            ratio,
                        );
                        plan_acknowledged.extend(plan_ack_pending);
                        entries.insert(
                            new_name.to_string(),
                            ReweightEntry {
                                name: new_name.to_string(),
                                old_name: old_name_opt,
                                status,
                                old_value: Some(ov),
                                new_value: Some(nv),
                                scale_factor: Some(ratio),
                                must_reskim: false,
                                reasons: Vec::new(),
                                old_refs: os.refs.clone(),
                                new_refs: ns.refs.clone(),
                                notes,
                                acknowledged: entry_ack.into_iter().collect(),
                                derivation: Some(deriv),
                            },
                        );
                        continue;
                    }
                }

                entries.insert(
                    new_name.to_string(),
                    ReweightEntry {
                        name: new_name.to_string(),
                        old_name: old_name_opt,
                        status: ReweightStatus::MustReskim,
                        old_value: old_val,
                        new_value: new_val,
                        scale_factor: None,
                        must_reskim: true,
                        reasons,
                        old_refs: os.refs.clone(),
                        new_refs: ns.refs.clone(),
                        notes: rename_note.into_iter().collect(),
                        acknowledged: Vec::new(),
                        derivation: None,
                    },
                );
            }
        }
    }

    let blocked_samples: Vec<String> = entries
        .iter()
        .filter(|(_, e)| e.must_reskim)
        .map(|(k, _)| k.clone())
        .collect();
    let any_must_reskim = !blocked_samples.is_empty();
    ReweightPlan::from_payload(ReweightPayload {
        schema: REWEIGHT_SCHEMA.to_string(),
        kind: ReweightKind::LockXsec,
        old_sha256: old_lock.lock_sha256.clone(),
        new_sha256: new_lock.lock_sha256.clone(),
        entries,
        any_must_reskim,
        blocked_samples,
        acknowledged: plan_acknowledged.into_iter().collect(),
    })
}

/// Plan safe event-weight reweighting `r_s = w_new / w_old` between two [`NormLedger`] snapshots.
pub fn plan_ledger_reweight(
    old_ledger: &NormLedger,
    new_ledger: &NormLedger,
) -> Result<ReweightPlan> {
    plan_ledger_reweight_with_options(old_ledger, new_ledger, &ReweightOptions::default())
}

/// Plan safe event-weight reweighting between two [`NormLedger`] snapshots with explicit safety
/// overrides and acknowledgements.
pub fn plan_ledger_reweight_with_options(
    old_ledger: &NormLedger,
    new_ledger: &NormLedger,
    opts: &ReweightOptions,
) -> Result<ReweightPlan> {
    old_ledger.verify_hash()?;
    new_ledger.verify_hash()?;

    let pairings = pair_samples(
        &old_ledger.payload.samples,
        &new_ledger.payload.samples,
        opts.match_by,
        |s| s.dataset.as_deref(),
        |s| s.campaign.as_deref(),
        XsecError::InvalidLedger,
    )?;

    let mut entries = BTreeMap::new();
    let mut plan_acknowledged: BTreeSet<String> = BTreeSet::new();

    for pairing in pairings {
        match pairing {
            SamplePairing::Removed { old_name } => {
                let os = &old_ledger.payload.samples[old_name];
                let (key, orig_name) = allocate_removed_entry_key(
                    old_name,
                    os.dataset.as_deref(),
                    &entries,
                    &new_ledger.payload.samples,
                );
                entries.insert(
                    key.clone(),
                    ReweightEntry {
                        name: key,
                        old_name: orig_name,
                        status: ReweightStatus::MustReskim,
                        old_value: Some(os.lumi_weight.weight()),
                        new_value: None,
                        scale_factor: None,
                        must_reskim: true,
                        reasons: vec![ReskimReason::SampleRemoved],
                        old_refs: os.refs.clone(),
                        new_refs: Vec::new(),
                        notes: Vec::new(),
                        acknowledged: Vec::new(),
                        derivation: None,
                    },
                );
            }
            SamplePairing::Added { new_name } => {
                let ns = &new_ledger.payload.samples[new_name];
                entries.insert(
                    new_name.to_string(),
                    ReweightEntry {
                        name: new_name.to_string(),
                        old_name: None,
                        status: ReweightStatus::MustReskim,
                        old_value: None,
                        new_value: Some(ns.lumi_weight.weight()),
                        scale_factor: None,
                        must_reskim: true,
                        reasons: vec![ReskimReason::SampleAdded],
                        old_refs: Vec::new(),
                        new_refs: ns.refs.clone(),
                        notes: Vec::new(),
                        acknowledged: Vec::new(),
                        derivation: None,
                    },
                );
            }
            SamplePairing::Matched { old_name, new_name } => {
                let os = &old_ledger.payload.samples[old_name];
                let ns = &new_ledger.payload.samples[new_name];
                let old_name_opt = (old_name != new_name).then(|| old_name.to_string());
                let rename_note = old_name_opt.as_ref().map(|prev| {
                    format!("matched by dataset across alias rename ('{prev}' -> '{new_name}')")
                });
                let mut reasons = Vec::new();
                let mut notes = Vec::new();
                if let Some(ref rn) = rename_note {
                    notes.push(rn.clone());
                }
                let mut entry_ack: BTreeSet<String> = BTreeSet::new();
                let mut plan_ack_pending: Vec<String> = Vec::new();

                if os.sqrt_s_gev != ns.sqrt_s_gev {
                    reasons.push(ReskimReason::EnergyChanged {
                        old_sqrt_s_gev: os.sqrt_s_gev,
                        new_sqrt_s_gev: ns.sqrt_s_gev,
                    });
                }
                if os.dataset != ns.dataset {
                    reasons.push(ReskimReason::DatasetChanged {
                        old: os.dataset.clone(),
                        new: ns.dataset.clone(),
                    });
                }
                if os.era != ns.era {
                    reasons.push(ReskimReason::EraChanged {
                        old: os.era.clone(),
                        new: ns.era.clone(),
                    });
                }
                if os.campaign != ns.campaign {
                    reasons.push(ReskimReason::CampaignChanged {
                        old: os.campaign.clone(),
                        new: ns.campaign.clone(),
                    });
                }

                let has_verified_dataset = os.dataset.is_some() && os.dataset == ns.dataset;

                check_anchor_and_params(
                    new_name,
                    old_name_opt.as_deref(),
                    has_verified_dataset,
                    os.process.as_deref(),
                    ns.process.as_deref(),
                    &os.params,
                    &ns.params,
                    None,
                    opts,
                    &mut reasons,
                    &mut notes,
                    &mut entry_ack,
                    &mut plan_ack_pending,
                );

                if os.signed != ns.signed {
                    reasons.push(ReskimReason::SignPolicyChanged {
                        old_signed: os.signed,
                        new_signed: ns.signed,
                    });
                } else if os.signed && os.signed_norm_policy != ns.signed_norm_policy {
                    reasons.push(ReskimReason::SupportChanged {
                        reason: format!(
                            "signed_norm_policy changed ({:?} -> {:?})",
                            os.signed_norm_policy, ns.signed_norm_policy
                        ),
                    });
                }

                // `input_digest` smart reweighting:
                // - Differing digests -> hard-blocked (NEVER overridden by `allow_sumw_change`).
                // - Identical digests + same `n_events_raw` -> automatically allow `sum_gen_weights` bugfix.
                let mut matching_input_digest = false;
                if let (Some(old_d), Some(new_d)) = (&os.input_digest, &ns.input_digest) {
                    if old_d != new_d {
                        reasons.push(ReskimReason::InputDigestChanged {
                            old: old_d.clone(),
                            new: new_d.clone(),
                        });
                    } else {
                        matching_input_digest = true;
                    }
                }

                if os.n_events_raw != ns.n_events_raw {
                    reasons.push(ReskimReason::McEventsChanged {
                        old_n_events_raw: os.n_events_raw,
                        new_n_events_raw: ns.n_events_raw,
                    });
                } else {
                    let sumw_denom = os
                        .sum_gen_weights
                        .abs()
                        .max(ns.sum_gen_weights.abs())
                        .max(1e-30);
                    if (os.sum_gen_weights - ns.sum_gen_weights).abs() / sumw_denom > 1e-12 {
                        if matching_input_digest {
                            notes.push(
                                "sum_gen_weights updated with matching input_digest".to_string(),
                            );
                        } else if opts.allow_sumw_change {
                            entry_ack.insert("allow_sumw_change".to_string());
                            plan_ack_pending.push("allow_sumw_change".to_string());
                        } else {
                            reasons.push(ReskimReason::SumGenWeightsChanged {
                                old_sum_gen_weights: os.sum_gen_weights,
                                new_sum_gen_weights: ns.sum_gen_weights,
                            });
                        }
                    }
                }

                let ov = os.lumi_weight.weight();
                let nv = ns.lumi_weight.weight();
                let both_unsigned = !os.signed && !ns.signed;
                let bad_w_sign = is_bad_reweight_sign(ov, nv, both_unsigned);
                if bad_w_sign {
                    reasons.push(ReskimReason::SignFlipOrNonPositive {
                        old_value: ov,
                        new_value: nv,
                    });
                }
                if is_bad_reweight_sign(os.xsec_pb, ns.xsec_pb, both_unsigned) {
                    reasons.push(ReskimReason::SignFlipOrNonPositive {
                        old_value: os.xsec_pb,
                        new_value: ns.xsec_pb,
                    });
                }
                if is_bad_reweight_sign(os.sum_gen_weights, ns.sum_gen_weights, both_unsigned) {
                    reasons.push(ReskimReason::SignFlipOrNonPositive {
                        old_value: os.sum_gen_weights,
                        new_value: ns.sum_gen_weights,
                    });
                }

                if !bad_w_sign && os.dataset.is_none() && ns.dataset.is_none() {
                    let ratio = nv / ov;
                    if ratio.is_finite() && (ratio - 1.0).abs() > 1e-15 {
                        if opts.trust_sample_names {
                            entry_ack.insert("trust_sample_names".to_string());
                            plan_ack_pending.push("trust_sample_names".to_string());
                        } else {
                            reasons.push(ReskimReason::IdentityUnverifiable {
                                reason: "sample has no dataset identifier; pass --trust-sample-names to reweight by sample name alone".to_string(),
                            });
                        }
                    }
                }

                if reasons.is_empty() {
                    let ratio = nv / ov;
                    if !ratio.is_finite() || ratio <= 0.0 {
                        reasons.push(ReskimReason::SignFlipOrNonPositive {
                            old_value: ov,
                            new_value: nv,
                        });
                    } else {
                        let status = if (ratio - 1.0).abs() <= 1e-15 {
                            ReweightStatus::Unchanged
                        } else {
                            ReweightStatus::Safe
                        };
                        let deriv = build_ledger_ratio_derivation(
                            os,
                            ns,
                            ratio,
                            &old_ledger.ledger_sha256,
                            &new_ledger.ledger_sha256,
                        );
                        plan_acknowledged.extend(plan_ack_pending);
                        entries.insert(
                            new_name.to_string(),
                            ReweightEntry {
                                name: new_name.to_string(),
                                old_name: old_name_opt,
                                status,
                                old_value: Some(ov),
                                new_value: Some(nv),
                                scale_factor: Some(ratio),
                                must_reskim: false,
                                reasons: Vec::new(),
                                old_refs: os.refs.clone(),
                                new_refs: ns.refs.clone(),
                                notes,
                                acknowledged: entry_ack.into_iter().collect(),
                                derivation: Some(deriv),
                            },
                        );
                        continue;
                    }
                }

                entries.insert(
                    new_name.to_string(),
                    ReweightEntry {
                        name: new_name.to_string(),
                        old_name: old_name_opt,
                        status: ReweightStatus::MustReskim,
                        old_value: Some(ov),
                        new_value: Some(nv),
                        scale_factor: None,
                        must_reskim: true,
                        reasons,
                        old_refs: os.refs.clone(),
                        new_refs: ns.refs.clone(),
                        notes: rename_note.into_iter().collect(),
                        acknowledged: Vec::new(),
                        derivation: None,
                    },
                );
            }
        }
    }

    let blocked_samples: Vec<String> = entries
        .iter()
        .filter(|(_, e)| e.must_reskim)
        .map(|(k, _)| k.clone())
        .collect();
    let any_must_reskim = !blocked_samples.is_empty();
    ReweightPlan::from_payload(ReweightPayload {
        schema: REWEIGHT_SCHEMA.to_string(),
        kind: ReweightKind::LedgerWeight,
        old_sha256: old_ledger.ledger_sha256.clone(),
        new_sha256: new_ledger.ledger_sha256.clone(),
        entries,
        any_must_reskim,
        blocked_samples,
        acknowledged: plan_acknowledged.into_iter().collect(),
    })
}

#[allow(clippy::too_many_arguments)]
fn check_anchor_and_params(
    name: &str,
    old_name: Option<&str>,
    has_verified_dataset: bool,
    old_proc: Option<&str>,
    new_proc: Option<&str>,
    old_params: &BTreeMap<String, f64>,
    new_params: &BTreeMap<String, f64>,
    exact_node_pair: Option<(bool, bool)>,
    opts: &ReweightOptions,
    reasons: &mut Vec<ReskimReason>,
    notes: &mut Vec<String>,
    entry_ack: &mut BTreeSet<String>,
    plan_ack_pending: &mut Vec<String>,
) {
    let allow_anchor = opts.allow_anchor_change.contains(name)
        || old_name.is_some_and(|prev| opts.allow_anchor_change.contains(prev));

    match (old_proc, new_proc) {
        (None, None) => {}
        (None, Some(np)) => {
            if has_verified_dataset {
                notes.push(format!("re-anchored process (none -> {np})"));
            } else {
                reasons.push(ReskimReason::SupportChanged {
                    reason: format!("process anchor changed (none -> {np})"),
                });
            }
        }
        (Some(op), None) => {
            if has_verified_dataset {
                notes.push(format!("re-anchored process ({op} -> none)"));
            } else {
                reasons.push(ReskimReason::SupportChanged {
                    reason: format!("process anchor changed ({op} -> none)"),
                });
            }
        }
        (Some(op), Some(np)) => {
            let slug_changed = match (
                canonical_process_identity(op),
                canonical_process_identity(np),
            ) {
                (Some(oc), Some(nc)) => oc != nc,
                _ => op != np,
            };
            if slug_changed {
                let reason = format!("process anchor changed ({op} -> {np})");
                if has_verified_dataset && allow_anchor {
                    entry_ack.insert(format!("allow_anchor_change:{reason}"));
                    plan_ack_pending.push(format!("allow_anchor_change:{name}"));
                } else {
                    reasons.push(ReskimReason::SupportChanged { reason });
                }
            }
        }
    }

    if let Some((old_exact, new_exact)) = exact_node_pair {
        if old_exact != new_exact {
            if has_verified_dataset {
                notes.push(format!(
                    "exact_node support changed ({old_exact} -> {new_exact})"
                ));
            } else {
                reasons.push(ReskimReason::SupportChanged {
                    reason: format!("exact_node support changed ({old_exact} -> {new_exact})"),
                });
            }
        }
    }

    if old_params != new_params {
        let reanchoring_none_some =
            has_verified_dataset && (old_proc.is_none() != new_proc.is_none());
        let shared_param_changed = old_params
            .iter()
            .any(|(k, v)| new_params.get(k).is_some_and(|nv| nv != v));
        if reanchoring_none_some
            && !shared_param_changed
            && (old_params.is_empty() || new_params.is_empty())
        {
            notes.push(format!(
                "re-anchored grid parameters ({old_params:?} -> {new_params:?})"
            ));
        } else {
            let reason = format!("grid parameters changed ({old_params:?} -> {new_params:?})");
            if has_verified_dataset && allow_anchor {
                entry_ack.insert(format!("allow_anchor_change:{reason}"));
                plan_ack_pending.push(format!("allow_anchor_change:{name}"));
            } else {
                reasons.push(ReskimReason::SupportChanged { reason });
            }
        }
    }
}

fn canonical_process_identity(proc_ref: &str) -> Option<(&str, &str)> {
    if let Some((pack, _edition, slug)) = crate::lock::parse_process_edition_ref(proc_ref) {
        return Some((pack, slug));
    }
    let (pack, slug) = proc_ref.split_once(':')?;
    if pack.is_empty() || slug.is_empty() {
        None
    } else {
        Some((pack, slug))
    }
}

fn is_bad_reweight_sign(old_val: f64, new_val: f64, both_unsigned: bool) -> bool {
    if !old_val.is_finite() || !new_val.is_finite() {
        true
    } else if both_unsigned {
        old_val <= 0.0 || new_val <= 0.0
    } else {
        old_val == 0.0 || new_val == 0.0 || (old_val > 0.0) != (new_val > 0.0)
    }
}

fn resolve_lock_sample_pb(
    sample: &LockedSample,
    registry: Option<&PackRegistry>,
) -> Result<Option<f64>> {
    if let Some(xs) = sample.xsec_pb {
        return Ok(Some(xs));
    }
    if sample.overridden {
        return Ok(None);
    }
    let Some(reg) = registry else {
        return Ok(None);
    };
    Ok(crate::export::json::resolve_off_node_sample(sample, reg)?.map(|r| r.xsec_pb))
}

#[allow(clippy::too_many_arguments)]
fn build_lock_ratio_derivation(
    old_sample: &LockedSample,
    new_sample: &LockedSample,
    old_lock: &LockFile,
    new_lock: &LockFile,
    old_registry: Option<&PackRegistry>,
    new_registry: Option<&PackRegistry>,
    old_pb: f64,
    new_pb: f64,
    ratio: f64,
) -> Derivation {
    let old_name = &old_sample.name;
    let new_name = &new_sample.name;
    let new_node = new_sample
        .explain(new_lock, new_registry)
        .map(|r| r.derivation)
        .unwrap_or_else(|_| Derivation::Literal {
            label: format!("sigma_new({new_name})"),
            unit_label: Some("pb".to_string()),
            value: new_pb,
            note: Some(format!(
                "new lockfile {}",
                short_hash(&new_lock.lock_sha256)
            )),
        });
    let old_node = old_sample
        .explain(old_lock, old_registry)
        .map(|r| r.derivation)
        .unwrap_or_else(|_| Derivation::Literal {
            label: format!("sigma_old({old_name})"),
            unit_label: Some("pb".to_string()),
            value: old_pb,
            note: Some(format!(
                "old lockfile {}",
                short_hash(&old_lock.lock_sha256)
            )),
        });

    let candidate = Derivation::Product {
        factors: vec![
            ProductFactor::new("new_xsec", format!("sigma_new({new_name})"), 1, new_node),
            ProductFactor::new("old_xsec", format!("sigma_old({old_name})"), -1, old_node),
        ],
        unit: None,
        value: ratio,
    };

    if candidate.recompute_value().is_ok() {
        candidate
    } else {
        literal_ratio_derivation(
            old_name,
            new_name,
            ReweightKind::LockXsec,
            old_pb,
            new_pb,
            ratio,
            &old_lock.lock_sha256,
            &new_lock.lock_sha256,
        )
    }
}

fn build_ledger_ratio_derivation(
    old_sample: &LedgerSample,
    new_sample: &LedgerSample,
    ratio: f64,
    old_sha: &str,
    new_sha: &str,
) -> Derivation {
    let old_name = &old_sample.name;
    let new_name = &new_sample.name;
    let new_w = build_ledger_weight_derivation(new_name, "new", new_sample, new_sha);
    let old_w = build_ledger_weight_derivation(old_name, "old", old_sample, old_sha);
    let candidate = Derivation::Product {
        factors: vec![
            ProductFactor::new("new_weight", format!("w_new({new_name})"), 1, new_w),
            ProductFactor::new("old_weight", format!("w_old({old_name})"), -1, old_w),
        ],
        unit: None,
        value: ratio,
    };
    if candidate.recompute_value().is_ok() {
        candidate
    } else {
        literal_ratio_derivation(
            old_name,
            new_name,
            ReweightKind::LedgerWeight,
            old_sample.lumi_weight.weight(),
            new_sample.lumi_weight.weight(),
            ratio,
            old_sha,
            new_sha,
        )
    }
}

fn build_ledger_weight_derivation(
    sample_name: &str,
    tag: &str,
    s: &LedgerSample,
    ledger_sha: &str,
) -> Derivation {
    let mut factors = vec![ProductFactor::new(
        "xsec",
        format!("sigma_{tag}({sample_name})"),
        1,
        Derivation::Literal {
            label: format!("sigma_{tag}({sample_name})"),
            unit_label: Some("pb".to_string()),
            value: s.xsec_pb,
            note: Some(format!("{tag} ledger {}", short_hash(ledger_sha))),
        },
    )];
    if s.signed
        && s.signed_norm_policy == Some(SignedNormPolicy::AbsoluteMagnitude)
        && s.xsec_pb < 0.0
    {
        factors.push(ProductFactor::new(
            "sign_policy",
            format!("sgn_abs_{tag}"),
            1,
            Derivation::Literal {
                label: format!("sgn_abs_{tag}"),
                unit_label: None,
                value: -1.0,
                note: Some("SignedNormPolicy::AbsoluteMagnitude sign factor".to_string()),
            },
        ));
    }
    factors.push(ProductFactor::new(
        "lumi",
        format!("L_{tag}"),
        1,
        Derivation::Literal {
            label: format!("L_{tag}"),
            unit_label: Some("pb^-1".to_string()),
            value: s.lumi_inv_pb,
            note: Some(format!("{tag} ledger integrated luminosity")),
        },
    ));
    factors.push(ProductFactor::new(
        "sum_gen_weights",
        format!("sumW_{tag}"),
        -1,
        Derivation::Literal {
            label: format!("sumW_{tag}"),
            unit_label: None,
            value: s.sum_gen_weights,
            note: Some(format!(
                "{tag} sum of generator weights (N_raw={})",
                s.n_events_raw
            )),
        },
    ));
    let candidate = Derivation::Product {
        factors,
        unit: None,
        value: s.lumi_weight.weight(),
    };
    if candidate.recompute_value().is_ok() {
        candidate
    } else {
        Derivation::Literal {
            label: format!("w_{tag}({sample_name})"),
            unit_label: None,
            value: s.lumi_weight.weight(),
            note: Some(format!("{tag} ledger {}", short_hash(ledger_sha))),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn literal_ratio_derivation(
    old_sample_name: &str,
    new_sample_name: &str,
    kind: ReweightKind,
    old_val: f64,
    new_val: f64,
    ratio: f64,
    old_sha: &str,
    new_sha: &str,
) -> Derivation {
    let (prefix, unit_label) = match kind {
        ReweightKind::LockXsec => ("sigma", Some("pb".to_string())),
        ReweightKind::LedgerWeight => ("w", None),
    };
    Derivation::Product {
        factors: vec![
            ProductFactor::new(
                "new_value",
                format!("{prefix}_new({new_sample_name})"),
                1,
                Derivation::Literal {
                    label: format!("{prefix}_new({new_sample_name})"),
                    unit_label: unit_label.clone(),
                    value: new_val,
                    note: Some(format!("new snapshot {}", short_hash(new_sha))),
                },
            ),
            ProductFactor::new(
                "old_value",
                format!("{prefix}_old({old_sample_name})"),
                -1,
                Derivation::Literal {
                    label: format!("{prefix}_old({old_sample_name})"),
                    unit_label,
                    value: old_val,
                    note: Some(format!("old snapshot {}", short_hash(old_sha))),
                },
            ),
        ],
        unit: None,
        value: ratio,
    }
}

fn format_reason(reason: &ReskimReason) -> String {
    match reason {
        ReskimReason::EnergyChanged {
            old_sqrt_s_gev,
            new_sqrt_s_gev,
        } => format!(
            "sqrt_s changed ({} TeV -> {} TeV)",
            f64::from(*old_sqrt_s_gev) / 1000.0,
            f64::from(*new_sqrt_s_gev) / 1000.0
        ),
        ReskimReason::DatasetChanged { old, new } => {
            format!(
                "dataset changed ({} -> {})",
                old.as_deref().unwrap_or("none"),
                new.as_deref().unwrap_or("none")
            )
        }
        ReskimReason::CampaignChanged { old, new } => {
            format!(
                "campaign changed ({} -> {})",
                old.as_deref().unwrap_or("none"),
                new.as_deref().unwrap_or("none")
            )
        }
        ReskimReason::EraChanged { old, new } => {
            format!(
                "era changed ({} -> {})",
                old.as_deref().unwrap_or("none"),
                new.as_deref().unwrap_or("none")
            )
        }
        ReskimReason::SignPolicyChanged {
            old_signed,
            new_signed,
        } => format!("sign policy changed (signed: {old_signed} -> {new_signed})"),
        ReskimReason::SignFlipOrNonPositive {
            old_value,
            new_value,
        } => format!("sign flip or non-positive value ({old_value} -> {new_value})"),
        ReskimReason::SampleRemoved => "sample removed in new snapshot".to_string(),
        ReskimReason::SampleAdded => "sample added in new snapshot".to_string(),
        ReskimReason::SupportChanged { reason } => format!("support changed: {reason}"),
        ReskimReason::McEventsChanged {
            old_n_events_raw,
            new_n_events_raw,
        } => format!("MC raw event count changed ({old_n_events_raw} -> {new_n_events_raw})"),
        ReskimReason::IdentityUnverifiable { reason } => {
            format!("sample identity unverifiable: {reason}")
        }
        ReskimReason::SumGenWeightsChanged {
            old_sum_gen_weights,
            new_sum_gen_weights,
        } => format!("sum_gen_weights changed ({old_sum_gen_weights} -> {new_sum_gen_weights})"),
        ReskimReason::InputDigestChanged { old, new } => {
            format!(
                "input_digest changed ({} -> {})",
                short_hash(old),
                short_hash(new)
            )
        }
    }
}

fn short_hash(sha: &str) -> &str {
    let end = sha
        .char_indices()
        .nth(8)
        .map(|(idx, _)| idx)
        .unwrap_or(sha.len());
    &sha[..end]
}

fn format_opt_val(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x}"),
        None => "-".to_string(),
    }
}

fn format_csv_f64(v: f64) -> String {
    let v = if v == 0.0 { 0.0 } else { v };
    let mut s = format!("{v}");
    if v.is_finite() && !s.contains('.') && !s.contains('e') && !s.contains('E') {
        s.push_str(".0");
    }
    s
}

fn escape_csv_field(field: &str) -> Cow<'_, str> {
    if field.contains([',', '"', '\n', '\r']) || field.starts_with('#') {
        let mut escaped = String::with_capacity(field.len() + 2);
        escaped.push('"');
        for ch in field.chars() {
            if ch == '"' {
                escaped.push_str("\"\"");
            } else {
                escaped.push(ch);
            }
        }
        escaped.push('"');
        Cow::Owned(escaped)
    } else {
        Cow::Borrowed(field)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{build_ledger, LedgerManifest, LedgerOptions};
    use crate::lock::{LockPayload, LockedSample};

    fn make_sample(name: &str, xsec_pb: Option<f64>) -> LockedSample {
        LockedSample {
            name: name.to_string(),
            dataset: Some(format!("/{name}/NANOAODSIM")),
            campaign: Some("Summer22EE".to_string()),
            sqrt_s_gev: 13600,
            process: None,
            order: None,
            exact_node: xsec_pb.is_some(),
            signed: false,
            params: BTreeMap::new(),
            xsec_pb,
            generator_xsec_pb: xsec_pb,
            factors: None,
            deferred_recipe: None,
            deferred_brackets: None,
            terms: Vec::new(),
            implied_k: Some(1.0),
            unc: None,
            overridden: false,
            override_reason: None,
            refs: vec!["RefA:2026".to_string()],
        }
    }

    fn make_lock(samples: Vec<LockedSample>) -> LockFile {
        let mut smap = BTreeMap::new();
        for s in samples {
            smap.insert(s.name.clone(), s);
        }
        LockFile::from_payload(LockPayload {
            schema: "xsec-lock/0".to_string(),
            packs: BTreeMap::new(),
            samples: smap,
            sources: BTreeMap::new(),
            suppressed_lints: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn reweight_lock_safe_unchanged_csv_json_and_explain() {
        let old = make_lock(vec![
            make_sample("TT_same", Some(923.6)),
            make_sample("TT_update", Some(833.9)),
        ]);
        let new = make_lock(vec![
            make_sample("TT_same", Some(923.6)),
            make_sample("TT_update", Some(923.6)),
        ]);

        let plan = plan_reweight(&old, &new, None).unwrap();
        assert_eq!(plan.schema, "xsec-reweight/0");
        assert_eq!(plan.payload.kind, ReweightKind::LockXsec);
        assert!(!plan.payload.any_must_reskim);
        assert!(plan.payload.blocked_samples.is_empty());

        let e_same = &plan.payload.entries["TT_same"];
        assert_eq!(e_same.status, ReweightStatus::Unchanged);
        assert_eq!(e_same.scale_factor, Some(1.0));
        assert!(e_same
            .derivation
            .as_ref()
            .unwrap()
            .recompute_value()
            .is_ok());

        let e_upd = &plan.payload.entries["TT_update"];
        assert_eq!(e_upd.status, ReweightStatus::Safe);
        let expected_r = 923.6 / 833.9;
        assert!((e_upd.scale_factor.unwrap() - expected_r).abs() < 1e-15);
        assert!(e_upd.derivation.as_ref().unwrap().recompute_value().is_ok());

        // CSV is comment-free RFC-4180 with whole-float `.0`.
        let csv = plan.to_csv(false).unwrap();
        assert!(csv.starts_with("sample,status,old_value,new_value,scale_factor\n"));
        assert!(!csv.lines().any(|l| l.trim_start().starts_with('#')));
        assert!(csv.contains("TT_same,unchanged,923.6,923.6,1.0\n"));

        // JSON round-trip and future-schema peek.
        let json = plan.to_json_pretty().unwrap();
        let reloaded = ReweightPlan::from_json_str(&json).unwrap();
        assert_eq!(reloaded, plan);

        let err_v1 = ReweightPlan::from_json_str(r#"{"schema":"xsec-reweight/1","future":true}"#)
            .unwrap_err();
        assert!(err_v1
            .to_string()
            .contains("unsupported reweight plan schema"));

        // `explain_sample` produces verified ExplainReport.
        let rep = plan
            .explain_sample("TT_update", Some(&old), Some(&new), None)
            .unwrap();
        assert!(rep.check_exact);
        assert!((rep.value - expected_r).abs() < 1e-15);

        let txt = plan.format_text();
        assert!(txt.contains("TT_update"));
        assert!(txt.contains("scale_factor="));
    }

    #[test]
    fn reweight_lock_hard_blocks_every_unsafe_transition_and_csv_refuses_unless_partial() {
        let mut s_energy_old = make_sample("S_energy", Some(100.0));
        s_energy_old.sqrt_s_gev = 13000;
        let s_energy_new = make_sample("S_energy", Some(110.0));

        let mut s_ds_new = make_sample("S_dataset", Some(100.0));
        s_ds_new.dataset = Some("/Other/NANOAODSIM".to_string());

        let mut s_camp_new = make_sample("S_campaign", Some(100.0));
        s_camp_new.campaign = Some("Summer23".to_string());

        let mut s_signpol_new = make_sample("S_signpol", Some(100.0));
        s_signpol_new.signed = true;

        let mut s_flip_old = make_sample("S_flip", Some(-2.0));
        s_flip_old.signed = true;
        let mut s_flip_new = make_sample("S_flip", Some(2.0));
        s_flip_new.signed = true;

        let mut s_supp_new = make_sample("S_support", None);
        s_supp_new.exact_node = false;

        let old = make_lock(vec![
            make_sample("S_safe", Some(50.0)),
            make_sample("S_removed", Some(10.0)),
            s_energy_old,
            make_sample("S_dataset", Some(100.0)),
            make_sample("S_campaign", Some(100.0)),
            make_sample("S_signpol", Some(100.0)),
            s_flip_old,
            make_sample("S_support", Some(100.0)),
        ]);
        let new = make_lock(vec![
            make_sample("S_safe", Some(60.0)),
            make_sample("S_added", Some(10.0)),
            s_energy_new,
            s_ds_new,
            s_camp_new,
            s_signpol_new,
            s_flip_new,
            s_supp_new,
        ]);

        let plan = plan_reweight(&old, &new, None).unwrap();
        assert!(plan.payload.any_must_reskim);
        assert_eq!(plan.payload.entries["S_safe"].status, ReweightStatus::Safe);
        assert!((plan.payload.entries["S_safe"].scale_factor.unwrap() - 1.2).abs() < 1e-12);

        for (sname, expected_check) in [
            ("S_removed", "removed"),
            ("S_added", "added"),
            ("S_energy", "energy"),
            ("S_dataset", "dataset"),
            ("S_campaign", "campaign"),
            ("S_signpol", "signpol"),
            ("S_flip", "flip"),
            ("S_support", "support"),
        ] {
            let e = &plan.payload.entries[sname];
            assert!(e.must_reskim, "{sname} ({expected_check}) must be blocked");
            assert_eq!(e.status, ReweightStatus::MustReskim);
            assert!(e.scale_factor.is_none());
            assert!(e.derivation.is_none());
            assert!(!e.reasons.is_empty());
            assert!(matches!(
                plan.explain_sample(sname, None, None, None),
                Err(XsecError::ReweightBlocked { .. })
            ));
        }

        // `to_csv(false)` MUST fail with `ReweightBlocked`.
        assert!(matches!(
            plan.to_csv(false),
            Err(XsecError::ReweightBlocked { count: 8, .. })
        ));
        // `to_csv(true)` emits ONLY the safe sample.
        let partial_csv = plan.to_csv(true).unwrap();
        assert_eq!(partial_csv.lines().count(), 2);
        assert!(partial_csv.contains("S_safe,safe,50.0,60.0,1.2\n"));
    }

    #[test]
    fn reweight_ledger_allows_sumw_fix_and_lumi_update_but_blocks_mc_events_and_era_changes() {
        let lock = make_lock(vec![
            make_sample("TT_fix_sumw", Some(923.6)),
            make_sample("TT_mc_changed", Some(923.6)),
            make_sample("TT_era_changed", Some(923.6)),
        ]);

        let old_m = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
[eras.Run22]
lumi = 34.7
unit = "inv_fb"
[eras.Run23]
lumi = 27.2
unit = "inv_fb"

[[sample]]
name = "TT_fix_sumw"
era = "Run22"
sum_gen_weights = 1000000.0
n_events_raw = 1000000

[[sample]]
name = "TT_mc_changed"
era = "Run22"
sum_gen_weights = 500000.0
n_events_raw = 1000000

[[sample]]
name = "TT_era_changed"
era = "Run22"
sum_gen_weights = 500000.0
n_events_raw = 1000000
"#,
        )
        .unwrap();

        let new_m = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
[eras.Run22]
lumi = 35.0
unit = "inv_fb"
[eras.Run23]
lumi = 27.2
unit = "inv_fb"

[[sample]]
name = "TT_fix_sumw"
era = "Run22"
sum_gen_weights = 500000.0
n_events_raw = 1000000
f_neg = 0.25

[[sample]]
name = "TT_mc_changed"
era = "Run22"
sum_gen_weights = 600000.0
n_events_raw = 1200000

[[sample]]
name = "TT_era_changed"
era = "Run23"
sum_gen_weights = 500000.0
n_events_raw = 1000000
"#,
        )
        .unwrap();

        let old_l = build_ledger(&old_m, &lock, None, LedgerOptions::default())
            .unwrap()
            .ledger;
        let new_l = build_ledger(&new_m, &lock, None, LedgerOptions::default())
            .unwrap()
            .ledger;

        // By default, `TT_fix_sumw` is blocked by `SumGenWeightsChanged`!
        let plan_default = plan_ledger_reweight(&old_l, &new_l).unwrap();
        assert_eq!(plan_default.payload.kind, ReweightKind::LedgerWeight);
        assert!(plan_default.payload.any_must_reskim);
        let e_fix_blocked = &plan_default.payload.entries["TT_fix_sumw"];
        assert!(e_fix_blocked.must_reskim);
        assert!(e_fix_blocked
            .reasons
            .iter()
            .any(|r| matches!(r, ReskimReason::SumGenWeightsChanged { .. })));

        // With `allow_sumw_change = true`: `TT_fix_sumw` is Safe with exact ratio and acknowledgement!
        let plan = plan_ledger_reweight_with_options(
            &old_l,
            &new_l,
            &ReweightOptions::new().with_allow_sumw_change(true),
        )
        .unwrap();
        assert_eq!(plan.payload.kind, ReweightKind::LedgerWeight);
        assert!(plan.payload.any_must_reskim);
        assert!(plan
            .payload
            .acknowledged
            .contains(&"allow_sumw_change".to_string()));

        // `TT_fix_sumw`: same MC events (`n_events_raw=1e6`), lumi 34.7 -> 35.0, sumW 1e6 -> 5e5:
        // Exact reweight factor = (35.0 / 34.7) * (1e6 / 5e5) = 2 * 35.0 / 34.7!
        let e_fix = &plan.payload.entries["TT_fix_sumw"];
        assert_eq!(e_fix.status, ReweightStatus::Safe);
        assert!(e_fix
            .acknowledged
            .contains(&"allow_sumw_change".to_string()));
        let expected = (35.0 / 34.7) * 2.0;
        assert!((e_fix.scale_factor.unwrap() - expected).abs() < 1e-12);
        let rep = plan
            .explain_sample("TT_fix_sumw", Some(&old_l_lock_unused(&lock)), None, None)
            .unwrap();
        assert!(rep.check_exact);

        // `TT_mc_changed` blocked by `McEventsChanged`.
        let e_mc = &plan.payload.entries["TT_mc_changed"];
        assert!(e_mc.must_reskim);
        assert!(e_mc
            .reasons
            .iter()
            .any(|r| matches!(r, ReskimReason::McEventsChanged { .. })));

        // `TT_era_changed` blocked by `EraChanged`.
        let e_era = &plan.payload.entries["TT_era_changed"];
        assert!(e_era.must_reskim);
        assert!(e_era
            .reasons
            .iter()
            .any(|r| matches!(r, ReskimReason::EraChanged { .. })));
    }

    fn old_l_lock_unused(lock: &LockFile) -> LockFile {
        lock.clone()
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn reweight_off_node_lock_with_and_without_registry() {
        let reg = crate::bundled_registry().unwrap();
        let m1 = crate::AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_off"
dataset = "/GluGluH/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
filter_eff = 0.5
generator = { xsec_pb = 26.1, source = "gen", matching = "none" }
"#,
        )
        .unwrap();
        let m2 = crate::AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_off"
dataset = "/GluGluH/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
filter_eff = 0.75
generator = { xsec_pb = 39.15, source = "gen", matching = "none" }
"#,
        )
        .unwrap();
        let l1 = crate::build_lock(&m1, &reg, crate::LockOptions::new())
            .unwrap()
            .lock;
        let l2 = crate::build_lock(&m2, &reg, crate::LockOptions::new())
            .unwrap()
            .lock;

        // Without registry: blocked by `SupportChanged`.
        let p_noreg = plan_reweight(&l1, &l2, None).unwrap();
        assert!(p_noreg.payload.any_must_reskim);
        assert!(p_noreg.payload.entries["ggF_off"]
            .reasons
            .iter()
            .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));

        // With registry: exact ratio 0.75 / 0.50 = 1.5 with verified primary-paper derivation!
        let p_reg = plan_reweight(&l1, &l2, Some(&reg)).unwrap();
        assert!(!p_reg.payload.any_must_reskim);
        assert!((p_reg.payload.entries["ggF_off"].scale_factor.unwrap() - 1.5).abs() < 1e-12);
        let rep = p_reg
            .explain_sample("ggF_off", Some(&l1), Some(&l2), Some(&reg))
            .unwrap();
        assert!((rep.value - 1.5).abs() < 1e-12);
        assert!(rep.render_text().contains("LHCHWG:2024interim"));

        // Off-node parameter change (`m_h = 125.045 -> 125.20`) MUST be blocked even with registry!
        let m3 = crate::AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_off"
dataset = "/GluGluH/NANOAODSIM"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.2 }
filter_eff = 0.5
generator = { xsec_pb = 26.1, source = "gen", matching = "none" }
"#,
        )
        .unwrap();
        let l3 = crate::build_lock(&m3, &reg, crate::LockOptions::new())
            .unwrap()
            .lock;
        let p_shift = plan_reweight(&l1, &l3, Some(&reg)).unwrap();
        assert!(p_shift.payload.any_must_reskim);
        assert!(p_shift.payload.entries["ggF_off"]
            .reasons
            .iter()
            .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));
    }

    #[test]
    fn reweight_signed_same_sign_is_safe_but_norm_policy_change_blocks() {
        let mut s_old = make_sample("ggH_int", Some(-2.0));
        s_old.signed = true;
        let mut s_new = make_sample("ggH_int", Some(-3.0));
        s_new.signed = true;

        let l_old = make_lock(vec![s_old]);
        let l_new = make_lock(vec![s_new]);

        // Same negative sign (-2.0 -> -3.0) yields positive scale_factor = 1.5.
        let p_lock = plan_reweight(&l_old, &l_new, None).unwrap();
        assert!(!p_lock.payload.any_must_reskim);
        assert!((p_lock.payload.entries["ggH_int"].scale_factor.unwrap() - 1.5).abs() < 1e-12);

        // In ledger: same signed_norm_policy is safe; switching AlgebraicSigned -> AbsoluteMagnitude blocks!
        let m_alg = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "ggH_int"
sum_gen_weights = 10000.0
n_events_raw = 10000
signed_norm_policy = "algebraic_signed"
"#,
        )
        .unwrap();
        let m_abs = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 100.0
[[sample]]
name = "ggH_int"
sum_gen_weights = 10000.0
n_events_raw = 10000
signed_norm_policy = "absolute_magnitude"
"#,
        )
        .unwrap();
        let led_old = build_ledger(&m_alg, &l_old, None, LedgerOptions::default())
            .unwrap()
            .ledger;
        let led_new_alg = build_ledger(&m_alg, &l_new, None, LedgerOptions::default())
            .unwrap()
            .ledger;
        let led_new_abs = build_ledger(&m_abs, &l_new, None, LedgerOptions::default())
            .unwrap()
            .ledger;

        let p_safe = plan_ledger_reweight(&led_old, &led_new_alg).unwrap();
        assert!(!p_safe.payload.any_must_reskim);
        assert!((p_safe.payload.entries["ggH_int"].scale_factor.unwrap() - 1.5).abs() < 1e-12);
        assert!(
            p_safe
                .explain_sample("ggH_int", None, None, None)
                .unwrap()
                .check_exact
        );

        let p_blocked = plan_ledger_reweight(&led_old, &led_new_abs).unwrap();
        assert!(p_blocked.payload.any_must_reskim);
        assert!(p_blocked.payload.entries["ggH_int"]
            .reasons
            .iter()
            .any(|r| matches!(r, ReskimReason::SupportChanged { .. })));
    }

    #[test]
    fn b3_from_json_str_rejects_resealed_forgeries() {
        let l_old = make_lock(vec![make_sample("TT", Some(100.0))]);
        let l_new = make_lock(vec![make_sample("TT", Some(120.0))]);
        let plan = plan_reweight(&l_old, &l_new, None).unwrap();

        let reseal = |payload: &ReweightPayload| -> String {
            let digest = crate::import::sha256_hex(&serde_json::to_vec(payload).unwrap());
            let raw = ReweightPlan {
                schema: REWEIGHT_SCHEMA.to_string(),
                plan_sha256: digest,
                payload: payload.clone(),
                meta: BTreeMap::new(),
            };
            serde_json::to_string(&raw).unwrap()
        };

        // 1. Resealed forged scale_factor (1.5 instead of 1.2) -> rejected by from_json_str!
        let mut bad_sf = plan.payload.clone();
        bad_sf.entries.get_mut("TT").unwrap().scale_factor = Some(1.5);
        assert!(matches!(
            ReweightPlan::from_json_str(&reseal(&bad_sf)),
            Err(XsecError::InvalidReweightPlan(_))
        ));

        // 2. Resealed forged derivation disagreeing with scale_factor -> rejected!
        let mut bad_deriv = plan.payload.clone();
        bad_deriv.entries.get_mut("TT").unwrap().derivation = Some(Derivation::Literal {
            label: "fake".into(),
            unit_label: None,
            value: 2.0,
            note: None,
        });
        assert!(matches!(
            ReweightPlan::from_json_str(&reseal(&bad_deriv)),
            Err(XsecError::InvalidReweightPlan(_))
        ));

        // 3. Resealed Unchanged with ratio 1.2 -> rejected!
        let mut bad_unch = plan.payload.clone();
        bad_unch.entries.get_mut("TT").unwrap().status = ReweightStatus::Unchanged;
        assert!(matches!(
            ReweightPlan::from_json_str(&reseal(&bad_unch)),
            Err(XsecError::InvalidReweightPlan(_))
        ));
    }

    #[test]
    fn match_mode_dataset_unique_fallback_ambiguity_and_error_guards() {
        // Unique-dataset fallback pairs when one side has `campaign = None` and dataset is unique in both snapshots.
        let mut s_old_unique = make_sample("OldUnique", Some(10.0));
        s_old_unique.dataset = Some("/Unique/SIM".into());
        s_old_unique.campaign = None;
        let mut s_new_unique = make_sample("NewUnique", Some(12.0));
        s_new_unique.dataset = Some("/Unique/SIM".into());
        s_new_unique.campaign = Some("Summer22".into());

        // Multi-campaign dataset in old (`Summer22` + `Summer22EE`) with unmatched `Summer22` + `None` in new:
        // must NOT falsely pair `Summer22EE` with `None` because dataset appears twice in old!
        let mut s_old_mc1 = make_sample("MC_22", Some(50.0));
        s_old_mc1.dataset = Some("/MultiCamp/SIM".into());
        s_old_mc1.campaign = Some("Summer22".into());
        let mut s_old_mc2 = make_sample("MC_22EE", Some(50.0));
        s_old_mc2.dataset = Some("/MultiCamp/SIM".into());
        s_old_mc2.campaign = Some("Summer22EE".into());

        let mut s_new_mc1 = s_old_mc1.clone();
        s_new_mc1.name = "MC_22_ren".into();
        let mut s_new_mc_none = make_sample("MC_none", Some(50.0));
        s_new_mc_none.dataset = Some("/MultiCamp/SIM".into());
        s_new_mc_none.campaign = None;

        let l_old = make_lock(vec![s_old_unique, s_old_mc1, s_old_mc2]);
        let l_new = make_lock(vec![s_new_unique, s_new_mc1, s_new_mc_none]);

        let opts = ReweightOptions::new().with_match_by(MatchMode::Dataset);
        let plan = plan_reweight_with_options(&l_old, &l_new, None, None, &opts).unwrap();

        // `OldUnique` -> `NewUnique` paired via unique-dataset fallback and flagged `CampaignChanged`.
        let e_u = &plan.payload.entries["NewUnique"];
        assert_eq!(e_u.old_name.as_deref(), Some("OldUnique"));
        assert!(e_u.must_reskim);
        assert!(e_u
            .reasons
            .iter()
            .any(|r| matches!(r, ReskimReason::CampaignChanged { .. })));

        // `MC_22` -> `MC_22_ren` paired via exact `(dataset, Summer22)` and is Unchanged!
        let e_mc22 = &plan.payload.entries["MC_22_ren"];
        assert_eq!(e_mc22.old_name.as_deref(), Some("MC_22"));
        assert_eq!(e_mc22.status, ReweightStatus::Unchanged);

        // `MC_22EE` is Removed and `MC_none` is Added (zero false fallback pairing!).
        assert!(plan.payload.entries["MC_22EE"]
            .reasons
            .contains(&ReskimReason::SampleRemoved));
        assert!(plan.payload.entries["MC_none"]
            .reasons
            .contains(&ReskimReason::SampleAdded));

        // Blank/missing dataset in ledger reweight returns `InvalidLedger`.
        let mut s_blank = make_sample("BlankDS", Some(10.0));
        s_blank.dataset = Some("   ".into());
        let l_blank = make_lock(vec![s_blank]);
        assert!(matches!(
            plan_reweight_with_options(&l_blank, &l_new, None, None, &opts),
            Err(XsecError::InvalidLock(_))
        ));

        let m_led = LedgerManifest::from_toml_str(
            r#"
schema = "xsec-ledger/0"
lumi = 10.0
[[sample]]
name = "BlankDS"
sum_gen_weights = 100.0
n_events_raw = 100
"#,
        )
        .unwrap();
        let led_blank = build_ledger(&m_led, &l_blank, None, LedgerOptions::default())
            .unwrap()
            .ledger;
        assert!(matches!(
            plan_ledger_reweight_with_options(&led_blank, &led_blank, &opts),
            Err(XsecError::InvalidLedger(_))
        ));
    }
}
