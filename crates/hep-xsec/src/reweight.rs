//! Safe lock-to-lock and ledger-to-ledger reweighting planner.
//!
//! Computes exact per-sample scale ratios `r_s = sigma_new / sigma_old` (or `w_new / w_old`)
//! with full [`Derivation`] provenance while hard-blocking `must_reskim` transitions (energy,
//! dataset, campaign, sign-policy, sign-flip/non-positive, missing sample, or off-node support
//! changes).

mod plan;

pub use plan::{
    plan_ledger_reweight, plan_ledger_reweight_with_options, plan_reweight,
    plan_reweight_with_options,
};

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use crate::error::{Result, XsecError};
use crate::lock::{LockFile, LockedPackRef, LockedSample, PackRegistry};
use crate::process::SourceEntry;
use crate::provenance::{Derivation, ExplainReport};
use crate::sealed::{is_valid_sha256, payload_digest, SealedFormat};
use crate::util::{agrees_within, csv_f64, csv_field, short_hash};

const REWEIGHT_SCHEMA: &str = "xsec-reweight/0";

const PLAN_FORMAT: SealedFormat = SealedFormat {
    noun: "reweight plan",
    schema: REWEIGHT_SCHEMA,
    digest_field: "plan_sha256",
    invalid: XsecError::InvalidReweightPlan,
};

/// Largest relative difference allowed between a scale factor and the values it summarizes.
const SCALE_FACTOR_REL_TOL: f64 = 1e-12;

fn invalid<T>(reason: String) -> Result<T> {
    Err(XsecError::InvalidReweightPlan(reason))
}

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

impl ReweightStatus {
    /// Canonical snake_case string identifier used in serialized files, reports, and Python.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Safe => "safe",
            Self::MustReskim => "must_reskim",
        }
    }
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

impl ReweightKind {
    /// Canonical snake_case string identifier used in serialized files, reports, and Python.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LockXsec => "lock_xsec",
            Self::LedgerWeight => "ledger_weight",
        }
    }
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
    /// Creates a `MustReskim` entry with the given `reasons` and empty values/metadata.
    fn blocked(name: impl Into<String>, reasons: Vec<ReskimReason>) -> Self {
        Self {
            name: name.into(),
            old_name: None,
            status: ReweightStatus::MustReskim,
            old_value: None,
            new_value: None,
            scale_factor: None,
            must_reskim: true,
            reasons,
            old_refs: Vec::new(),
            new_refs: Vec::new(),
            notes: Vec::new(),
            acknowledged: Vec::new(),
            derivation: None,
        }
    }

    fn invalid(&self, reason: impl fmt::Display) -> Result<()> {
        invalid(format!("reweight entry '{}' {reason}", self.name))
    }

    /// Validate internal status, `must_reskim`, `scale_factor`, ratio, and derivation invariants.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return invalid("reweight entry 'name' must be non-empty".to_string());
        }
        if self.old_name.as_ref().is_some_and(|n| n.trim().is_empty()) {
            return self.invalid("has empty or whitespace-only old_name");
        }
        if self.must_reskim != (self.status == ReweightStatus::MustReskim) {
            return self.invalid(format_args!(
                "has inconsistent status ({:?}) and must_reskim ({})",
                self.status, self.must_reskim
            ));
        }
        for (field, value) in [("old_value", self.old_value), ("new_value", self.new_value)] {
            if let Some(value) = value.filter(|value| !value.is_finite()) {
                return self.invalid(format_args!("has non-finite {field} ({value})"));
            }
        }
        if self.must_reskim {
            self.validate_blocked()
        } else {
            self.validate_scaled()
        }
    }

    fn validate_blocked(&self) -> Result<()> {
        if self.scale_factor.is_some() {
            return self.invalid("is must_reskim=true but carries a non-null scale_factor");
        }
        if self.derivation.is_some() {
            return self.invalid("is must_reskim=true but carries a non-null derivation");
        }
        if self.reasons.is_empty() {
            return self.invalid("is must_reskim=true but has no reasons");
        }
        for reason in &self.reasons {
            if let ReskimReason::InputDigestChanged { old, new } = reason {
                if !is_valid_sha256(old) || !is_valid_sha256(new) || old == new {
                    return self.invalid(format_args!(
                        "has invalid InputDigestChanged reason (old='{old}', new='{new}'): both must be distinct 64-character lowercase SHA-256 hex digests"
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_scaled(&self) -> Result<()> {
        if !self.reasons.is_empty() {
            return self.invalid("is safe/unchanged but carries non-empty reskim reasons");
        }
        let Some(scale) = self.scale_factor else {
            return self.invalid("is safe/unchanged but missing scale_factor");
        };
        if !scale.is_finite() || scale <= 0.0 {
            return self.invalid(format_args!(
                "has invalid scale_factor ({scale}): must be finite and > 0"
            ));
        }
        let (Some(old), Some(new)) = (self.old_value, self.new_value) else {
            return self.invalid("is safe/unchanged but missing old_value or new_value");
        };
        if old == 0.0 {
            return self.invalid("has zero old_value");
        }
        let ratio = new / old;
        if ratio <= 0.0 || !agrees_within(ratio, scale, SCALE_FACTOR_REL_TOL) {
            return self.invalid(format_args!(
                "scale_factor ({scale}) disagrees with new_value / old_value ({ratio})"
            ));
        }
        if self.status == ReweightStatus::Unchanged && (scale - 1.0).abs() > SCALE_FACTOR_REL_TOL {
            return self.invalid(format_args!(
                "has status=unchanged but scale_factor={scale} != 1.0"
            ));
        }
        let Some(derivation) = &self.derivation else {
            return Ok(());
        };
        match derivation.recompute_value() {
            Err(e) => self.invalid(format_args!("derivation failed self-verification: {e}")),
            Ok(value) if !agrees_within(value, scale, SCALE_FACTOR_REL_TOL) => self.invalid(
                format_args!("derivation value ({value}) disagrees with scale_factor ({scale})"),
            ),
            Ok(_) => Ok(()),
        }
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
        let plan = Self {
            schema: REWEIGHT_SCHEMA.to_string(),
            plan_sha256: payload_digest(&payload)?,
            payload,
            meta: BTreeMap::new(),
        };
        plan.verify_pins()?;
        plan.verify_entries()?;
        Ok(plan)
    }

    /// Recompute the canonical payload SHA-256 and verify schema, digests, and entry invariants.
    pub fn verify_hash(&self) -> Result<()> {
        self.verify_pins()?;
        PLAN_FORMAT.check_digest(&self.plan_sha256, &self.payload)?;
        self.verify_entries()
    }

    fn verify_pins(&self) -> Result<()> {
        if self.schema != REWEIGHT_SCHEMA || self.payload.schema != REWEIGHT_SCHEMA {
            return invalid(format!(
                "unsupported reweight plan schema '{}' / '{}', expected '{REWEIGHT_SCHEMA}'",
                self.schema, self.payload.schema
            ));
        }
        for (field, digest) in [
            ("old_sha256", &self.payload.old_sha256),
            ("new_sha256", &self.payload.new_sha256),
        ] {
            if !is_valid_sha256(digest) {
                return invalid(format!(
                    "invalid {field} '{digest}' (expected 64 lowercase hex chars)"
                ));
            }
        }
        Ok(())
    }

    fn verify_entries(&self) -> Result<()> {
        for (key, entry) in &self.payload.entries {
            if entry.name != *key || entry.name.trim().is_empty() {
                return invalid(format!(
                    "reweight entry key '{key}' does not match entry.name '{}'",
                    entry.name
                ));
            }
            entry.validate()?;
        }
        let blocked = blocked_samples(&self.payload.entries);
        if self.payload.blocked_samples != blocked {
            return invalid(format!(
                "reweight plan blocked_samples ({:?}) disagrees with blocked entries ({blocked:?})",
                self.payload.blocked_samples
            ));
        }
        if self.payload.any_must_reskim == blocked.is_empty() {
            return invalid("reweight plan any_must_reskim disagrees with entry flags".to_string());
        }
        Ok(())
    }

    /// Deterministic compact canonical JSON bytes.
    pub fn to_canonical_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Parse and validate a serialized `xsec-reweight/0` plan from JSON.
    pub fn from_json_str(input: &str) -> Result<Self> {
        let plan: Self = PLAN_FORMAT.parse(input)?;
        PLAN_FORMAT.check_schemas(&plan.schema, &plan.payload.schema)?;
        plan.verify_hash()?;
        Ok(plan)
    }

    /// Format a human-readable audit report summarizing every sample transition and safety verdict.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let _ = self.write_text(&mut out);
        out
    }

    fn write_text(&self, out: &mut String) -> fmt::Result {
        let payload = &self.payload;
        writeln!(
            out,
            "Reweight plan ({}): {} -> {}",
            payload.kind.as_str(),
            short_hash(&payload.old_sha256),
            short_hash(&payload.new_sha256)
        )?;
        if !payload.acknowledged.is_empty() {
            writeln!(out, "Acknowledged: [{}]", payload.acknowledged.join(", "))?;
        }
        if payload.any_must_reskim {
            writeln!(
                out,
                "BLOCKED: MUST RESKIM — {} sample(s) cannot be reweighted in-place: [{}]",
                payload.blocked_samples.len(),
                payload.blocked_samples.join(", ")
            )?;
        }
        if payload.entries.is_empty() {
            return writeln!(out, "No samples.");
        }
        for entry in payload.entries.values() {
            entry.write_text(out)?;
        }
        Ok(())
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
        for entry in self.payload.entries.values().filter(|e| !e.must_reskim) {
            let number = |value: Option<f64>| value.map(csv_f64).unwrap_or_default();
            let _ = writeln!(
                out,
                "{},{},{},{},{}",
                csv_field(&entry.name),
                entry.status.as_str(),
                number(entry.old_value),
                number(entry.new_value),
                number(entry.scale_factor)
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
    ///
    /// Every supplied lock has its hash and pinned packs verified, and for a lock plan must be the
    /// one the plan was made from. With both locks of a lock plan, the complete primary-paper
    /// derivation of `sigma_new / sigma_old` is rebuilt.
    pub fn explain_sample_with_registries(
        &self,
        sample_name: &str,
        old_lock: Option<&LockFile>,
        new_lock: Option<&LockFile>,
        old_registry: Option<&PackRegistry>,
        new_registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.verify_hash()?;
        let payload = &self.payload;
        let Some(entry) = payload.entries.get(sample_name) else {
            return invalid(format!("sample '{sample_name}' not found in reweight plan"));
        };
        if entry.must_reskim {
            return Err(XsecError::ReweightBlocked {
                count: 1,
                samples: vec![sample_name.to_string()],
            });
        }
        let (Some(scale_factor), Some(old_value), Some(new_value)) =
            (entry.scale_factor, entry.old_value, entry.new_value)
        else {
            return invalid(format!("reweight entry '{sample_name}' has no values"));
        };

        let is_lock_plan = payload.kind == ReweightKind::LockXsec;
        for (side, lock, registry, pinned) in [
            ("old", old_lock, old_registry, &payload.old_sha256),
            ("new", new_lock, new_registry, &payload.new_sha256),
        ] {
            let Some(lock) = lock else { continue };
            lock.verify_hash()?;
            if is_lock_plan && lock.lock_sha256 != *pinned {
                return Err(XsecError::InvalidLock(format!(
                    "{side}_lock sha256 '{}' does not match reweight plan {side}_sha256 '{pinned}'",
                    lock.lock_sha256
                )));
            }
            if let Some(registry) = registry {
                lock.verify_lock_packs(registry)?;
            }
        }

        let old_name = entry.old_name.as_deref().unwrap_or(sample_name);
        let mut sqrt_s_tev = None;
        let mut sources: BTreeMap<String, SourceEntry> = BTreeMap::new();
        let mut packs: BTreeMap<String, LockedPackRef> = BTreeMap::new();
        let derivation =
            if let (true, Some(old_lock), Some(new_lock)) = (is_lock_plan, old_lock, new_lock) {
                let old_sample = locked_sample("old", old_lock, old_name)?;
                let new_sample = locked_sample("new", new_lock, sample_name)?;
                let old = old_sample.explain(old_lock, old_registry)?;
                let new = new_sample.explain(new_lock, new_registry)?;
                sqrt_s_tev = new.sqrt_s_tev;
                for report in [&old, &new] {
                    sources.extend(report.sources.clone());
                    packs.extend(report.locked_packs.clone());
                }
                plan::ratio_of_nodes(
                    payload.kind,
                    (old_name, old.derivation),
                    (sample_name, new.derivation),
                    scale_factor,
                )
            } else {
                for (lock, name) in [(old_lock, old_name), (new_lock, sample_name)] {
                    let Some(lock) = lock else { continue };
                    if let Some(sample) = lock.payload.samples.get(name) {
                        sqrt_s_tev = Some(f64::from(sample.sqrt_s_gev) / 1000.0);
                        let cited = sample
                            .refs
                            .iter()
                            .filter_map(|key| lock.payload.sources.get(key));
                        sources.extend(cited.map(|source| (source.key.clone(), source.clone())));
                    }
                    packs.extend(lock.payload.packs.clone());
                }
                entry.derivation.clone().unwrap_or_else(|| {
                    plan::ratio_of_literals(
                        payload.kind,
                        (old_name, old_value, &payload.old_sha256),
                        (sample_name, new_value, &payload.new_sha256),
                        scale_factor,
                    )
                })
            };

        ExplainReport::from_derivation(
            format!("reweight({sample_name})"),
            sqrt_s_tev,
            derivation,
            None,
            sources,
            Some(payload.new_sha256.clone()),
            packs,
        )
    }
}

fn locked_sample<'a>(side: &str, lock: &'a LockFile, name: &str) -> Result<&'a LockedSample> {
    lock.payload
        .samples
        .get(name)
        .ok_or_else(|| XsecError::InvalidLock(format!("sample '{name}' not found in {side}_lock")))
}

/// Names of the entries that must be reskimmed, in order.
fn blocked_samples(entries: &BTreeMap<String, ReweightEntry>) -> Vec<String> {
    entries
        .iter()
        .filter(|(_, entry)| entry.must_reskim)
        .map(|(name, _)| name.clone())
        .collect()
}

impl ReweightEntry {
    fn write_text(&self, out: &mut String) -> fmt::Result {
        let tag = match self.status {
            ReweightStatus::Unchanged => "[=]",
            ReweightStatus::Safe => "[~]",
            ReweightStatus::MustReskim => "[!]",
        };
        let renamed = match &self.old_name {
            Some(old_name) => format!(" (renamed from {old_name})"),
            None => String::new(),
        };
        let transition = format!(
            "  {tag} {}{renamed}: {} -> {}",
            self.name,
            optional_number(self.old_value),
            optional_number(self.new_value)
        );
        if self.must_reskim {
            let reasons: Vec<String> = self.reasons.iter().map(ToString::to_string).collect();
            writeln!(out, "{transition}  [MUST RESKIM: {}]", reasons.join("; "))?;
        } else if let Some(scale) = self.scale_factor {
            let percent = (scale - 1.0) * 100.0;
            writeln!(
                out,
                "{transition}  (scale_factor={scale:.6}, {percent:+.2}%)"
            )?;
            for note in &self.notes {
                writeln!(out, "      note: {note}")?;
            }
            for flag in &self.acknowledged {
                writeln!(out, "      acknowledged: {flag}")?;
            }
        }
        Ok(())
    }
}

/// Formats an optional `f64` using its shortest decimal form, or `"-"` when `None`.
pub(crate) fn optional_number(value: Option<f64>) -> String {
    value.map_or_else(|| "-".to_string(), |value| value.to_string())
}

impl fmt::Display for ReskimReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut changed = |what: &str, old: &Option<String>, new: &Option<String>| {
            let old = old.as_deref().unwrap_or("none");
            let new = new.as_deref().unwrap_or("none");
            write!(f, "{what} changed ({old} -> {new})")
        };
        match self {
            Self::EnergyChanged {
                old_sqrt_s_gev,
                new_sqrt_s_gev,
            } => write!(
                f,
                "sqrt_s changed ({} TeV -> {} TeV)",
                f64::from(*old_sqrt_s_gev) / 1000.0,
                f64::from(*new_sqrt_s_gev) / 1000.0
            ),
            Self::DatasetChanged { old, new } => changed("dataset", old, new),
            Self::CampaignChanged { old, new } => changed("campaign", old, new),
            Self::EraChanged { old, new } => changed("era", old, new),
            Self::SignPolicyChanged {
                old_signed,
                new_signed,
            } => write!(
                f,
                "sign policy changed (signed: {old_signed} -> {new_signed})"
            ),
            Self::SignFlipOrNonPositive {
                old_value,
                new_value,
            } => write!(
                f,
                "sign flip or non-positive value ({old_value} -> {new_value})"
            ),
            Self::SampleRemoved => f.write_str("sample removed in new snapshot"),
            Self::SampleAdded => f.write_str("sample added in new snapshot"),
            Self::SupportChanged { reason } => write!(f, "support changed: {reason}"),
            Self::McEventsChanged {
                old_n_events_raw,
                new_n_events_raw,
            } => write!(
                f,
                "MC raw event count changed ({old_n_events_raw} -> {new_n_events_raw})"
            ),
            Self::IdentityUnverifiable { reason } => {
                write!(f, "sample identity unverifiable: {reason}")
            }
            Self::SumGenWeightsChanged {
                old_sum_gen_weights,
                new_sum_gen_weights,
            } => write!(
                f,
                "sum_gen_weights changed ({old_sum_gen_weights} -> {new_sum_gen_weights})"
            ),
            Self::InputDigestChanged { old, new } => write!(
                f,
                "input_digest changed ({} -> {})",
                short_hash(old),
                short_hash(new)
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{build_ledger, LedgerManifest, LedgerOptions};
    use crate::lock::LockPayload;
    use crate::util::sha256_hex;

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
            let digest = sha256_hex(&serde_json::to_vec(payload).unwrap());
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
