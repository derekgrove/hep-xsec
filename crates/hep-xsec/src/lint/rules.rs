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

    pub const fn code(self) -> &'static str {
        match self {
            Self::ZeroOrNonFiniteXsec => "XS001",
            Self::FormulaValueMismatch => "XS002",
            Self::DoubleCountedFactor => "XS003",
            Self::RoutingAmbiguity => "XS004",
            Self::EnergyMismatch => "XS005",
            Self::OverrideBaseDrift => "XS006",
            Self::UnusedOverride => "XS007",
            Self::ImpliedKImplausible => "XS008",
            Self::RawLheNormalization => "XS009",
            Self::ProvenanceIncomplete => "XS010",
            Self::UnitSanity => "XS011",
            Self::BrClosure => "XS012",
            Self::MonotonicityOutlier => "XS013",
            Self::DatasetOverlapDoubleCount => "XS014",
            Self::MissingChargeConjugate => "XS015",
            Self::MixedInputScheme => "XS016",
            Self::StalePackEdition => "XS017",
            Self::UnusedSuppression => "XS018",
            Self::ProvenanceLocatorMissing => "XS019",
            Self::NegativeWeightSumTrap => "XS020",
            Self::NonUniformWeightSumEqualsRaw => "XS021",
            Self::EraFallbackToGlobalLumi => "XS022",
            Self::UnusedEra => "XS023",
            Self::RawSumWeightsFnegOmitted => "XS024",
            Self::EditionAutoResolved => "XS025",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroOrNonFiniteXsec => "ZERO_OR_NONFINITE_XSEC",
            Self::FormulaValueMismatch => "FORMULA_VALUE_MISMATCH",
            Self::DoubleCountedFactor => "DOUBLE_COUNTED_FACTOR",
            Self::RoutingAmbiguity => "ROUTING_AMBIGUITY",
            Self::EnergyMismatch => "ENERGY_MISMATCH",
            Self::OverrideBaseDrift => "OVERRIDE_BASE_DRIFT",
            Self::UnusedOverride => "UNUSED_OVERRIDE",
            Self::ImpliedKImplausible => "IMPLIED_K_IMPLAUSIBLE",
            Self::RawLheNormalization => "RAW_LHE_NORMALIZATION",
            Self::ProvenanceIncomplete => "PROVENANCE_INCOMPLETE",
            Self::UnitSanity => "UNIT_SANITY",
            Self::BrClosure => "BR_CLOSURE",
            Self::MonotonicityOutlier => "MONOTONICITY_OUTLIER",
            Self::DatasetOverlapDoubleCount => "DATASET_OVERLAP_DOUBLE_COUNT",
            Self::MissingChargeConjugate => "MISSING_CHARGE_CONJUGATE",
            Self::MixedInputScheme => "MIXED_INPUT_SCHEME",
            Self::StalePackEdition => "STALE_PACK_EDITION",
            Self::UnusedSuppression => "UNUSED_SUPPRESSION",
            Self::ProvenanceLocatorMissing => "PROVENANCE_LOCATOR_MISSING",
            Self::NegativeWeightSumTrap => "NEGATIVE_WEIGHT_SUM_TRAP",
            Self::NonUniformWeightSumEqualsRaw => "NON_UNIFORM_WEIGHT_SUM_EQUALS_RAW",
            Self::EraFallbackToGlobalLumi => "ERA_FALLBACK_TO_GLOBAL_LUMI",
            Self::UnusedEra => "UNUSED_ERA",
            Self::RawSumWeightsFnegOmitted => "RAW_SUM_WEIGHTS_FNEG_OMITTED",
            Self::EditionAutoResolved => "EDITION_AUTO_RESOLVED",
        }
    }

    pub const fn default_level(self) -> LintLevel {
        match self {
            Self::ZeroOrNonFiniteXsec
            | Self::FormulaValueMismatch
            | Self::DoubleCountedFactor
            | Self::RoutingAmbiguity
            | Self::EnergyMismatch
            | Self::OverrideBaseDrift
            | Self::UnusedOverride
            | Self::NegativeWeightSumTrap
            | Self::EraFallbackToGlobalLumi => LintLevel::Deny,
            Self::ImpliedKImplausible
            | Self::RawLheNormalization
            | Self::ProvenanceIncomplete
            | Self::UnitSanity
            | Self::BrClosure
            | Self::MonotonicityOutlier
            | Self::DatasetOverlapDoubleCount
            | Self::UnusedSuppression
            | Self::ProvenanceLocatorMissing
            | Self::NonUniformWeightSumEqualsRaw
            | Self::UnusedEra => LintLevel::Warn,
            Self::MissingChargeConjugate
            | Self::MixedInputScheme
            | Self::StalePackEdition
            | Self::RawSumWeightsFnegOmitted
            | Self::EditionAutoResolved => LintLevel::Info,
        }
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
        let mut level = self.default_level();
        for (k, &v) in overrides {
            if self.matches_token(k) {
                level = v;
                break;
            }
        }
        if strict
            && (level == LintLevel::Warn
                || (self == Self::EditionAutoResolved && level == LintLevel::Info))
        {
            level = LintLevel::Deny;
        }
        level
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
