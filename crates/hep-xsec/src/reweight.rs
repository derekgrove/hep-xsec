//! Safe lock-to-lock and ledger-to-ledger reweighting planner.
//!
//! Computes exact per-sample scale ratios `r_s = sigma_new / sigma_old` (or `w_new / w_old`)
//! with full [`Derivation`] provenance while hard-blocking `must_reskim` transitions (energy,
//! dataset, campaign, sign-policy, sign-flip/non-positive, missing sample, or off-node support
//! changes).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::ledger::NormLedger;
use crate::lock::{LockFile, PackRegistry};
use crate::provenance::{Derivation, ExplainReport};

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
pub struct ReweightEntry {
    pub name: String,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation: Option<Derivation>,
}

/// Complete, auditable reweight plan between two pinned snapshots (`xsec-reweight/0`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReweightPlan {
    pub schema: String,
    pub kind: ReweightKind,
    pub old_sha256: String,
    pub new_sha256: String,
    pub entries: BTreeMap<String, ReweightEntry>,
    pub any_must_reskim: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_samples: Vec<String>,
}

impl ReweightPlan {
    pub fn from_json_str(_input: &str) -> Result<Self> {
        Err(XsecError::InvalidLock(
            "ReweightPlan::from_json_str not yet implemented".to_string(),
        ))
    }

    pub fn format_text(&self) -> String {
        String::new()
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Export safe reweight factors as CSV. Refuses with [`XsecError::ReweightBlocked`] when
    /// `self.any_must_reskim` is true unless `allow_partial` is explicitly set.
    pub fn to_csv(&self, _allow_partial: bool) -> Result<String> {
        Err(XsecError::InvalidLock(
            "ReweightPlan::to_csv not yet implemented".to_string(),
        ))
    }

    /// Build a self-verifying [`ExplainReport`] for one reweight factor `r_s = new / old`.
    pub fn explain_sample(
        &self,
        _sample_name: &str,
        _old_lock: Option<&LockFile>,
        _new_lock: Option<&LockFile>,
        _registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        Err(XsecError::InvalidLock(
            "ReweightPlan::explain_sample not yet implemented".to_string(),
        ))
    }
}

/// Plan safe cross-section reweighting `r_s = sigma_new / sigma_old` between two [`LockFile`] snapshots.
pub fn plan_reweight(
    _old_lock: &LockFile,
    _new_lock: &LockFile,
    _registry: Option<&PackRegistry>,
) -> Result<ReweightPlan> {
    Err(XsecError::InvalidLock(
        "plan_reweight not yet implemented".to_string(),
    ))
}

/// Plan safe event-weight reweighting `r_s = w_new / w_old` between two [`NormLedger`] snapshots.
pub fn plan_ledger_reweight(
    _old_ledger: &NormLedger,
    _new_ledger: &NormLedger,
) -> Result<ReweightPlan> {
    Err(XsecError::InvalidLedger(
        "plan_ledger_reweight not yet implemented".to_string(),
    ))
}
