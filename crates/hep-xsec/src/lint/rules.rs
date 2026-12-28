use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::sample::LintLevel;

/// Stable lint rule identifiers (`XS001`..`XS025`) matching RFC §5 and v0.2/v0.3 checks.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LintRule {
    #[serde(rename = "XS001")]
    ZeroOrNonFiniteXsec,
    #[serde(rename = "XS002")]
    FormulaValueMismatch,
    #[serde(rename = "XS003")]
    DoubleCountedFactor,
    #[serde(rename = "XS004")]
    RoutingAmbiguity,
    #[serde(rename = "XS005")]
    EnergyMismatch,
    #[serde(rename = "XS006")]
    OverrideBaseDrift,
    #[serde(rename = "XS007")]
    UnusedOverride,
    #[serde(rename = "XS008")]
    ImpliedKImplausible,
    #[serde(rename = "XS009")]
    RawLheNormalization,
    #[serde(rename = "XS010")]
    ProvenanceIncomplete,
    #[serde(rename = "XS011")]
    UnitSanity,
    #[serde(rename = "XS012")]
    BrClosure,
    #[serde(rename = "XS013")]
    MonotonicityOutlier,
    #[serde(rename = "XS014")]
    DatasetOverlapDoubleCount,
    #[serde(rename = "XS015")]
    MissingChargeConjugate,
    #[serde(rename = "XS016")]
    MixedInputScheme,
    #[serde(rename = "XS017")]
    StalePackEdition,
    #[serde(rename = "XS018")]
    UnusedSuppression,
    #[serde(rename = "XS019")]
    ProvenanceLocatorMissing,
    #[serde(rename = "XS020")]
    NegativeWeightSumTrap,
    #[serde(rename = "XS021")]
    NonUniformWeightSumEqualsRaw,
    #[serde(rename = "XS022")]
    EraFallbackToGlobalLumi,
    #[serde(rename = "XS023")]
    UnusedEra,
    #[serde(rename = "XS024")]
    RawSumWeightsFnegOmitted,
    #[serde(rename = "XS025")]
    EditionAutoResolved,
}

impl LintRule {
    pub const ALL: &'static [Self] = &[
        Self::ZeroOrNonFiniteXsec,
        Self::FormulaValueMismatch,
        Self::DoubleCountedFactor,
        Self::RoutingAmbiguity,
        Self::EnergyMismatch,
        Self::OverrideBaseDrift,
        Self::UnusedOverride,
        Self::ImpliedKImplausible,
        Self::RawLheNormalization,
        Self::ProvenanceIncomplete,
        Self::UnitSanity,
        Self::BrClosure,
        Self::MonotonicityOutlier,
        Self::DatasetOverlapDoubleCount,
        Self::MissingChargeConjugate,
        Self::MixedInputScheme,
        Self::StalePackEdition,
        Self::UnusedSuppression,
        Self::ProvenanceLocatorMissing,
        Self::NegativeWeightSumTrap,
        Self::NonUniformWeightSumEqualsRaw,
        Self::EraFallbackToGlobalLumi,
        Self::UnusedEra,
        Self::RawSumWeightsFnegOmitted,
        Self::EditionAutoResolved,
    ];

    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.matches_token(token))
    }

    /// The rule's stable code, its name, and its level when `[lint]` does not override it.
    const fn info(self) -> (&'static str, &'static str, LintLevel) {
        use LintLevel::{Deny, Info, Warn};
        match self {
            Self::ZeroOrNonFiniteXsec => ("XS001", "ZERO_OR_NONFINITE_XSEC", Deny),
            Self::FormulaValueMismatch => ("XS002", "FORMULA_VALUE_MISMATCH", Deny),
            Self::DoubleCountedFactor => ("XS003", "DOUBLE_COUNTED_FACTOR", Deny),
            Self::RoutingAmbiguity => ("XS004", "ROUTING_AMBIGUITY", Deny),
            Self::EnergyMismatch => ("XS005", "ENERGY_MISMATCH", Deny),
            Self::OverrideBaseDrift => ("XS006", "OVERRIDE_BASE_DRIFT", Deny),
            Self::UnusedOverride => ("XS007", "UNUSED_OVERRIDE", Deny),
            Self::ImpliedKImplausible => ("XS008", "IMPLIED_K_IMPLAUSIBLE", Warn),
            Self::RawLheNormalization => ("XS009", "RAW_LHE_NORMALIZATION", Warn),
            Self::ProvenanceIncomplete => ("XS010", "PROVENANCE_INCOMPLETE", Warn),
            Self::UnitSanity => ("XS011", "UNIT_SANITY", Warn),
            Self::BrClosure => ("XS012", "BR_CLOSURE", Warn),
            Self::MonotonicityOutlier => ("XS013", "MONOTONICITY_OUTLIER", Warn),
            Self::DatasetOverlapDoubleCount => ("XS014", "DATASET_OVERLAP_DOUBLE_COUNT", Warn),
            Self::MissingChargeConjugate => ("XS015", "MISSING_CHARGE_CONJUGATE", Info),
            Self::MixedInputScheme => ("XS016", "MIXED_INPUT_SCHEME", Info),
            Self::StalePackEdition => ("XS017", "STALE_PACK_EDITION", Info),
            Self::UnusedSuppression => ("XS018", "UNUSED_SUPPRESSION", Warn),
            Self::ProvenanceLocatorMissing => ("XS019", "PROVENANCE_LOCATOR_MISSING", Warn),
            Self::NegativeWeightSumTrap => ("XS020", "NEGATIVE_WEIGHT_SUM_TRAP", Deny),
            Self::NonUniformWeightSumEqualsRaw => {
                ("XS021", "NON_UNIFORM_WEIGHT_SUM_EQUALS_RAW", Warn)
            }
            Self::EraFallbackToGlobalLumi => ("XS022", "ERA_FALLBACK_TO_GLOBAL_LUMI", Deny),
            Self::UnusedEra => ("XS023", "UNUSED_ERA", Warn),
            Self::RawSumWeightsFnegOmitted => ("XS024", "RAW_SUM_WEIGHTS_FNEG_OMITTED", Info),
            Self::EditionAutoResolved => ("XS025", "EDITION_AUTO_RESOLVED", Info),
        }
    }

    pub const fn code(self) -> &'static str {
        self.info().0
    }

    pub const fn name(self) -> &'static str {
        self.info().1
    }

    pub const fn default_level(self) -> LintLevel {
        self.info().2
    }

    pub fn matches_token(self, token: &str) -> bool {
        token.eq_ignore_ascii_case(self.code()) || token.eq_ignore_ascii_case(self.name())
    }

    pub fn effective_level(
        self,
        overrides: &BTreeMap<String, LintLevel>,
        strict: bool,
        force_deny: bool,
    ) -> LintLevel {
        if force_deny {
            return LintLevel::Deny;
        }
        let level = overrides
            .iter()
            .find(|(token, _)| self.matches_token(token))
            .map_or(self.default_level(), |(_, &level)| level);
        let is_promoted = match level {
            LintLevel::Warn => true,
            LintLevel::Info => self == Self::EditionAutoResolved,
            LintLevel::Allow | LintLevel::Deny => false,
        };
        if strict && is_promoted {
            LintLevel::Deny
        } else {
            level
        }
    }
}

/// One emitted lint diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintDiagnostic {
    pub code: String,
    pub rule: String,
    pub level: LintLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample: Option<String>,
    pub message: String,
}

/// Record of an explicitly suppressed diagnostic (stored in lockfile and printed as an AN footnote).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressedLint {
    pub code: String,
    pub rule: String,
    pub sample: String,
    pub reason: String,
}

/// Aggregated lint report serializable directly to JSON for CI.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LintReport {
    pub diagnostics: Vec<LintDiagnostic>,
    pub suppressed: Vec<SuppressedLint>,
}

impl LintReport {
    pub fn denied_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.level == LintLevel::Deny)
            .count()
    }

    /// Record a diagnostic, unless its level is `allow`.
    pub(crate) fn push(
        &mut self,
        rule: LintRule,
        level: LintLevel,
        sample: Option<&str>,
        message: String,
    ) {
        if level != LintLevel::Allow {
            self.diagnostics.push(LintDiagnostic {
                code: rule.code().to_string(),
                rule: rule.name().to_string(),
                level,
                sample: sample.map(str::to_string),
                message,
            });
        }
    }

    pub(crate) fn suppress(&mut self, rule: LintRule, sample: &str, reason: &str) {
        self.suppressed.push(SuppressedLint {
            code: rule.code().to_string(),
            rule: rule.name().to_string(),
            sample: sample.to_string(),
            reason: reason.to_string(),
        });
    }

    /// Put suppressed lints in an order that does not depend on the order of the manifest, which
    /// keeps the digests of locks and ledgers independent of it too.
    pub(crate) fn sort_suppressed(&mut self) {
        self.suppressed.sort_by(|a, b| {
            (&a.sample, &a.code, &a.rule, &a.reason).cmp(&(&b.sample, &b.code, &b.rule, &b.reason))
        });
    }

    pub fn has_rule(&self, rule: LintRule) -> bool {
        self.diagnostics.iter().any(|d| d.code == rule.code())
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xs025_defaults_to_info_promotes_under_strict_and_honors_allow_override() {
        assert_eq!(LintRule::EditionAutoResolved.code(), "XS025");
        assert_eq!(
            LintRule::EditionAutoResolved.name(),
            "EDITION_AUTO_RESOLVED"
        );
        assert_eq!(
            LintRule::from_token("XS025"),
            Some(LintRule::EditionAutoResolved)
        );
        assert_eq!(
            LintRule::from_token("edition_auto_resolved"),
            Some(LintRule::EditionAutoResolved)
        );
        assert_eq!(
            LintRule::EditionAutoResolved.default_level(),
            LintLevel::Info
        );

        let empty = BTreeMap::new();
        assert_eq!(
            LintRule::EditionAutoResolved.effective_level(&empty, false, false),
            LintLevel::Info
        );
        assert_eq!(
            LintRule::EditionAutoResolved.effective_level(&empty, true, false),
            LintLevel::Deny
        );

        let allow_by_code = BTreeMap::from([("XS025".to_string(), LintLevel::Allow)]);
        assert_eq!(
            LintRule::EditionAutoResolved.effective_level(&allow_by_code, true, false),
            LintLevel::Allow
        );

        let allow_by_name =
            BTreeMap::from([("EDITION_AUTO_RESOLVED".to_string(), LintLevel::Allow)]);
        assert_eq!(
            LintRule::EditionAutoResolved.effective_level(&allow_by_name, true, false),
            LintLevel::Allow
        );

        // Other Info rules (e.g. XS017) stay Info under strict mode.
        assert_eq!(
            LintRule::StalePackEdition.effective_level(&empty, true, false),
            LintLevel::Info
        );
    }
}
