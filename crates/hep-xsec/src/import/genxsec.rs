use serde::{Deserialize, Serialize};

use crate::error::{Result, XsecError};
use crate::import::pack_writer::{ImportSource, PackWriter};
use crate::import::{label_only_order, ImportMeta};
use crate::process::{validate_slug, IncludeKind};
use crate::provenance::SourceKind;
use crate::sample::{GeneratorWitness, MatchingScheme};
use crate::unc::{TotalRule, UncKind};
use crate::units::XsecUnit;
use crate::util::sha256_hex;

/// Parsed summary fields from a CMS `GenXSecAnalyzer` stdout log.
///
/// Note on negative-weight samples: `filter_eff_unweighted` (the event-level ratio printed with
/// `[TO BE USED IN MCM]`) diverges from `filter_eff_weighted` whenever negative weights are
/// present. Physics cross-section calculations and [`GeneratorWitness`] metadata MUST ONLY consult
/// `filter_eff_weighted` (and `hepmc_filter_eff`) — `filter_eff_unweighted` is captured strictly
/// for diagnostics.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct GenXSecReport {
    pub before_matching_pb: Option<f64>,
    pub before_matching_unc_pb: Option<f64>,
    pub after_matching_pb: Option<f64>,
    pub after_matching_unc_pb: Option<f64>,
    pub filter_eff_weighted: Option<f64>,
    pub filter_eff_weighted_unc: Option<f64>,
    pub filter_eff_unweighted: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hepmc_filter_eff: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hepmc_filter_eff_unc: Option<f64>,
    pub after_filter_pb: Option<f64>,
    pub after_filter_unc_pb: Option<f64>,
    pub neg_weight_fraction: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before_matching_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after_matching_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after_filter_line: Option<usize>,
}

/// The summary lines `GenXSecAnalyzer` prints, each at most once per block.
#[derive(Clone, Copy)]
enum SummaryLine {
    BeforeMatching,
    AfterMatching,
    WeightedFilterEff,
    EventFilterEff,
    HepmcFilterEff,
    AfterFilter,
    NegativeWeights,
}

impl SummaryLine {
    fn classify(line: &str) -> Option<Self> {
        let has = |needle: &str| line.contains(needle);
        if has("before matching:") && has("total cross section") {
            Some(Self::BeforeMatching)
        } else if has("after matching:") && has("total cross section") {
            Some(Self::AfterMatching)
        } else if has("filter efficiency") && has("taking into account weights") {
            Some(Self::WeightedFilterEff)
        } else if has("filter efficiency") && has("event-level") {
            Some(Self::EventFilterEff)
        } else if has("filter efficiency") && has("hepmc") {
            Some(Self::HepmcFilterEff)
        } else if has("after filter:") && has("final cross section") {
            Some(Self::AfterFilter)
        } else if has("after filter:") && has("fraction of events with negative weights") {
            Some(Self::NegativeWeights)
        } else {
            None
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::BeforeMatching => "'Before matching:' summary",
            Self::AfterMatching => "'After matching:' summary",
            Self::WeightedFilterEff => "weighted filter efficiency",
            Self::EventFilterEff => "event-level filter efficiency",
            Self::HepmcFilterEff => "HepMC filter efficiency",
            Self::AfterFilter => "'After filter:' summary",
            Self::NegativeWeights => "negative-weight fraction",
        }
    }
}

/// Best available cross-section stage in a report, with its source line and baked-in factors.
struct ReportedStage {
    name: &'static str,
    xsec_pb: f64,
    unc_pb: Option<f64>,
    line: Option<usize>,
    lhe_level: bool,
    includes: Vec<IncludeKind>,
}

impl GenXSecReport {
    /// Parse a CMS `GenXSecAnalyzer` stdout log from string content (zero filesystem I/O).
    ///
    /// Refuses logs containing multiple `GenXSecAnalyzer` summary blocks (separated by `======` /
    /// banner headers or repeating `Before matching:` / `After filter:` / filter lines) rather
    /// than silently merging fields from different runs or jobs.
    pub fn parse_str(input: &str) -> Result<Self> {
        let mut report = Self {
            input_sha256: Some(sha256_hex(input.as_bytes())),
            ..Self::default()
        };
        let mut matched_any = false;
        let mut block_closed = false;

        for (idx, raw_line) in input.lines().enumerate() {
            let text = raw_line.trim();
            let lower = text.to_ascii_lowercase();
            let Some(kind) = SummaryLine::classify(&lower) else {
                block_closed |= matched_any && is_block_banner(text, &lower);
                continue;
            };
            let line = LogLine {
                number: idx + 1,
                text,
            };
            let second_block = if block_closed {
                Some("summary field after block banner".to_string())
            } else if report.has_seen(kind) {
                Some(format!("repeated {} line", kind.description()))
            } else {
                None
            };
            if let Some(detail) = second_block {
                return Err(line.error(format!(
                    "multiple GenXSecAnalyzer summary blocks detected ({detail}); split the log so each summary block is imported independently"
                )));
            }
            report.record(kind, &line)?;
            matched_any = true;
        }

        if !matched_any {
            return Err(XsecError::import(
                "genxsec",
                "no GenXSecAnalyzer cross-section summary lines found",
            ));
        }
        Ok(report)
    }

    /// Returns `true` if a summary line of this kind cannot belong to the current summary block.
    fn has_seen(&self, kind: SummaryLine) -> bool {
        let after_filter = self.after_filter_pb.is_some();
        match kind {
            SummaryLine::BeforeMatching => self.before_matching_pb.is_some() || after_filter,
            SummaryLine::AfterMatching => self.after_matching_pb.is_some() || after_filter,
            SummaryLine::WeightedFilterEff => self.filter_eff_weighted.is_some() || after_filter,
            SummaryLine::EventFilterEff => self.filter_eff_unweighted.is_some() || after_filter,
            SummaryLine::HepmcFilterEff => self.hepmc_filter_eff.is_some() || after_filter,
            SummaryLine::AfterFilter => after_filter,
            SummaryLine::NegativeWeights => self.neg_weight_fraction.is_some(),
        }
    }

    fn record(&mut self, kind: SummaryLine, line: &LogLine) -> Result<()> {
        match kind {
            SummaryLine::BeforeMatching => {
                let (xsec, unc) = line.cross_section("before matching")?;
                self.before_matching_pb = Some(xsec);
                self.before_matching_unc_pb = Some(unc);
                self.before_matching_line = Some(line.number);
            }
            SummaryLine::AfterMatching => {
                let (xsec, unc) = line.cross_section("after matching")?;
                self.after_matching_pb = Some(xsec);
                self.after_matching_unc_pb = Some(unc);
                self.after_matching_line = Some(line.number);
            }
            SummaryLine::WeightedFilterEff => {
                let label = "filter efficiency (weighted)";
                let eff = line.measurement(line.value(label)?, label)?;
                self.filter_eff_weighted = Some(eff.value);
                self.filter_eff_weighted_unc = Some(eff.unc);
            }
            SummaryLine::EventFilterEff => {
                let label = "filter efficiency (event-level)";
                let eff = line.measurement(line.value(label)?, label)?;
                self.filter_eff_unweighted = Some(eff.value);
            }
            SummaryLine::HepmcFilterEff => {
                let label = "HepMC filter efficiency";
                let text = line.value(label)?;
                if split_plus_minus(text).is_some() {
                    let eff = line.measurement(text, label)?;
                    self.hepmc_filter_eff = Some(eff.value);
                    self.hepmc_filter_eff_unc = Some(eff.unc);
                } else {
                    self.hepmc_filter_eff = Some(line.first_float(text, label)?);
                }
            }
            SummaryLine::AfterFilter => {
                let (xsec, unc) = line.cross_section("after filter")?;
                self.after_filter_pb = Some(xsec);
                self.after_filter_unc_pb = Some(unc);
                self.after_filter_line = Some(line.number);
            }
            SummaryLine::NegativeWeights => {
                let label = "negative weight fraction";
                self.neg_weight_fraction = Some(line.first_float(line.value(label)?, label)?);
            }
        }
        Ok(())
    }

    fn has_folded_filter_eff(&self) -> bool {
        [self.filter_eff_weighted, self.hepmc_filter_eff]
            .into_iter()
            .flatten()
            .any(|eff| eff < 1.0 - 1e-12)
    }

    fn before_matching_stage(&self) -> Option<ReportedStage> {
        Some(ReportedStage {
            name: "before_matching",
            xsec_pb: self.before_matching_pb?,
            unc_pb: self.before_matching_unc_pb,
            line: self.before_matching_line,
            lhe_level: true,
            includes: Vec::new(),
        })
    }

    fn after_matching_stage(&self, matching: MatchingScheme) -> Option<ReportedStage> {
        let includes = matching.needs_matching().then_some(IncludeKind::Matching);
        Some(ReportedStage {
            name: "after_matching",
            xsec_pb: self.after_matching_pb?,
            unc_pb: self.after_matching_unc_pb,
            line: self.after_matching_line,
            lhe_level: false,
            includes: includes.into_iter().collect(),
        })
    }

    fn after_filter_stage(&self, matching: MatchingScheme) -> Option<ReportedStage> {
        // If a matched scheme (MLM/FxFx/CKKW) has no `After matching` line, `After filter`
        // came directly from an LHE-level job without matching -> guard via `XS009`!
        let lhe_level = matching.needs_matching() && self.after_matching_pb.is_none();
        let mut includes = Vec::new();
        if matching.needs_matching() && !lhe_level {
            includes.push(IncludeKind::Matching);
        }
        if self.has_folded_filter_eff() {
            includes.push(IncludeKind::FilterEff);
        }
        Some(ReportedStage {
            name: "after_filter",
            xsec_pb: self.after_filter_pb?,
            unc_pb: self.after_filter_unc_pb,
            line: self.after_filter_line,
            lhe_level,
            includes,
        })
    }

    fn final_stage(&self, matching: MatchingScheme) -> Result<ReportedStage> {
        self.after_filter_stage(matching)
            .or_else(|| self.after_matching_stage(matching))
            .or_else(|| self.before_matching_stage())
            .ok_or_else(|| {
                XsecError::import(
                    "genxsec",
                    "GenXSecAnalyzer report contains no cross-section value",
                )
            })
    }

    /// Build a [`GeneratorWitness`] from this `GenXSecAnalyzer` report.
    ///
    /// Safety invariants:
    /// - When `use_before_matching` is `true`, or when post-matching / post-filter values are
    ///   absent and this falls back to `before_matching_pb`, `lhe_level` is set to `true` so lint
    ///   `XS009` automatically rejects raw LHE normalization for MLM/FxFx/CKKW samples while
    ///   permitting unmatched (`MatchingScheme::None`, e.g. POWHEG) samples.
    /// - When reporting `after_filter_pb` and `filter_eff_weighted < 1.0`,
    ///   `IncludeTag::new(IncludeKind::FilterEff, None)` is added to `includes` so `XS003`
    ///   prevents double-counting filter efficiency.
    /// - `filter_eff_unweighted` is NEVER used for weighting, cross-section calculation, or
    ///   filter-inclusion decisions.
    pub fn to_generator_witness(
        &self,
        matching: MatchingScheme,
        use_before_matching: bool,
    ) -> Result<GeneratorWitness> {
        let stage = if use_before_matching {
            self.before_matching_stage().ok_or_else(|| {
                XsecError::import(
                    "genxsec",
                    "requested before_matching cross section, but log has none",
                )
            })?
        } else {
            self.final_stage(matching)?
        };
        Ok(GeneratorWitness::from_pb(
            stage.xsec_pb,
            format!("genxsec:{}", stage.name),
            matching,
            stage.lhe_level,
            stage.includes,
        ))
    }

    /// Emit a strictly valid `xsec-pack/0` TOML pack using default in-memory provenance and
    /// `license = "LicenseRef-Unspecified"`.
    pub fn to_pack_toml(
        &self,
        pack_id: &str,
        edition: &str,
        process_slug: &str,
        sqrt_s_tev: f64,
        matching: MatchingScheme,
    ) -> Result<String> {
        let meta = ImportMeta::in_memory_from_sha256(self.input_sha256.as_deref());
        self.to_pack_toml_with_meta(pack_id, edition, process_slug, sqrt_s_tev, matching, &meta)
    }

    /// Emit a strictly valid `xsec-pack/0` TOML pack with explicit provenance and license metadata.
    pub fn to_pack_toml_with_meta(
        &self,
        pack_id: &str,
        edition: &str,
        process_slug: &str,
        sqrt_s_tev: f64,
        matching: MatchingScheme,
        meta: &ImportMeta,
    ) -> Result<String> {
        validate_slug(pack_id)?;
        validate_slug(process_slug)?;
        let source = ImportSource {
            importer: "genxsec",
            key: "genxsec",
            kind: SourceKind::GeneratorLog,
            see_also: "CMS GenXSecAnalyzer",
        };
        let mut pack = PackWriter::new(pack_id, edition, sqrt_s_tev, source, meta)?;

        let stage = self.final_stage(matching)?;
        if stage.xsec_pb == 0.0 {
            return Err(XsecError::import("genxsec", "cannot emit xsec-pack/0 for zero cross section (0.0 pb); check generator or filter log"));
        }

        let order = label_only_order(format!("GenXSecAnalyzer ({})", stage.name));
        let includes: Vec<&str> = stage.includes.iter().map(|kind| kind.as_str()).collect();
        pack.process(process_slug, sqrt_s_tev, &order, &includes, XsecUnit::Pb);
        if stage.xsec_pb < 0.0 {
            pack.raw("signed", true);
        }
        pack.number("value", stage.xsec_pb);
        pack.string("x-genxsec-stage", stage.name);
        pack.string("x-matching", matching.as_str());
        pack.raw("x-lhe-level", stage.lhe_level);
        pack.optional_number("x-before-matching-pb", self.before_matching_pb);
        pack.optional_number("x-after-matching-pb", self.after_matching_pb);
        pack.optional_number("x-filter-eff-weighted", self.filter_eff_weighted);
        pack.optional_number("x-filter-eff-unweighted", self.filter_eff_unweighted);
        pack.optional_number("x-hepmc-filter-eff", self.hepmc_filter_eff);
        pack.optional_number("x-neg-weight-fraction", self.neg_weight_fraction);

        let location = match stage.line {
            Some(line) => format!("line {line} ({})", stage.name),
            None => stage.name.to_string(),
        };
        pack.origin(&location, None);
        if let Some(unc) = stage.unc_pb.map(f64::abs) {
            pack.uncertainty(UncKind::Abs, TotalRule::Quadrature, "mc_stat", (unc, unc));
        }
        Ok(pack.finish())
    }
}

fn is_block_banner(text: &str, lower: &str) -> bool {
    let is_dash_rule = text.len() >= 6 && text.bytes().all(|b| b == b'-');
    is_dash_rule || text.contains("======") || lower.contains("genxsecanalyzer")
}

fn split_plus_minus(text: &str) -> Option<(&str, &str)> {
    ["+-", "+/-", "±"]
        .iter()
        .find_map(|sign| text.split_once(sign))
}

/// A parsed `value +- uncertainty [unit]`.
struct Measurement {
    value: f64,
    unc: f64,
    unit: Option<XsecUnit>,
}

/// A trimmed log line paired with its 1-based line number for error reporting.
struct LogLine<'a> {
    number: usize,
    text: &'a str,
}

impl<'a> LogLine<'a> {
    fn error(&self, reason: String) -> XsecError {
        XsecError::import("genxsec", format!("line {}: {reason}", self.number))
    }

    /// The text after the last `=`.
    fn value(&self, label: &str) -> Result<&'a str> {
        let (_, value) = self
            .text
            .rsplit_once('=')
            .ok_or_else(|| self.error(format!("missing '=' in {label} line")))?;
        Ok(value)
    }

    /// Read `= value +- uncertainty unit` as `(value, uncertainty)` in picobarns.
    fn cross_section(&self, label: &str) -> Result<(f64, f64)> {
        let measured = self.measurement(self.value(label)?, label)?;
        let factor = measured.unit.unwrap_or(XsecUnit::Pb).to_pb_factor();
        Ok((measured.value * factor, measured.unc * factor))
    }

    fn measurement(&self, text: &str, label: &str) -> Result<Measurement> {
        let (left, right) = split_plus_minus(text)
            .ok_or_else(|| self.error(format!("missing '+-' in {label} value '{text}'")))?;
        let value = left
            .split_whitespace()
            .last()
            .ok_or_else(|| self.error(format!("missing numeric value in {label}")))?;
        let value = self.float(value, label)?;

        let mut right = right.split_whitespace();
        let unc = right
            .next()
            .ok_or_else(|| self.error(format!("missing uncertainty in {label}")))?;
        let unc = self.float(unc, label)?;
        if unc < 0.0 {
            return Err(self.error(format!("negative uncertainty {unc} in {label}")));
        }
        let unit = right
            .next()
            .and_then(|token| XsecUnit::from_symbol(token.trim_end_matches(['.', ',', ';'])));
        Ok(Measurement { value, unc, unit })
    }

    fn first_float(&self, text: &str, label: &str) -> Result<f64> {
        let token = text
            .split_whitespace()
            .next()
            .ok_or_else(|| self.error(format!("missing value in {label}")))?;
        self.float(token, label)
    }

    fn float(&self, token: &str, label: &str) -> Result<f64> {
        let value: f64 = token
            .parse()
            .map_err(|_| self.error(format!("invalid float '{token}' in {label}")))?;
        if !value.is_finite() {
            return Err(self.error(format!("non-finite float '{token}' in {label}")));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::lint::LintRule;
    use crate::lock::{build_lock, LockOptions, PackRegistry};
    use crate::pack::Pack;
    use crate::process::IncludeTag;
    use crate::provenance::{EntryOrigin, SourceKind};
    use crate::sample::{AnalysisDefaults, AnalysisManifest, LintLevel, SampleSpec};

    const FXFX_LOG: &str = include_str!("../../tests/fixtures/genxsec_fxfx_negweights.log");
    const POWHEG_LOG: &str = include_str!("../../tests/fixtures/genxsec_powheg_unmatched.log");

    fn lock_single_witness(name: &str, gw: GeneratorWitness) -> crate::lock::LockBuildResult {
        let manifest = AnalysisManifest {
            schema: "xsec-analysis/0".to_string(),
            packs: vec![],
            overlays: vec![],
            defaults: AnalysisDefaults {
                sqrt_s_tev: Some(13.6),
                params: BTreeMap::new(),
            },
            lint: BTreeMap::new(),
            routes: vec![],
            samples: vec![SampleSpec {
                name: name.to_string(),
                dataset: None,
                campaign: Some("Summer22EE".to_string()),
                sqrt_s_tev: None,
                cc: None,
                process: None,
                params: BTreeMap::new(),
                declared_xsec_pb: None,
                br: vec![],
                filter_eff: None,
                multiplicity: None,
                k_factor: None,
                k_ew: None,
                partition: None,
                region: None,
                generator: Some(gw),
                allow_lints: vec![],
            }],
            families: vec![],
            overrides: vec![],
            extensions: BTreeMap::new(),
        };
        build_lock(&manifest, &PackRegistry::new(), LockOptions::default()).unwrap()
    }

    #[test]
    fn parse_fxfx_weighted_vs_unweighted_filter_eff_divergence() {
        let rep = GenXSecReport::parse_str(FXFX_LOG).expect("parses FxFx fixture");
        assert!((rep.before_matching_pb.unwrap() - 7420.0).abs() < 1e-9);
        assert!((rep.before_matching_unc_pb.unwrap() - 18.5).abs() < 1e-9);
        assert!((rep.after_matching_pb.unwrap() - 2105.0).abs() < 1e-9);
        assert!((rep.after_matching_unc_pb.unwrap() - 9.4).abs() < 1e-9);
        assert!((rep.filter_eff_weighted.unwrap() - 0.32).abs() < 1e-12);
        assert!((rep.filter_eff_weighted_unc.unwrap() - 0.0021).abs() < 1e-12);
        // Unweighted filter efficiency (0.48) diverges strongly from weighted (0.32) due to negative weights!
        assert!((rep.filter_eff_unweighted.unwrap() - 0.48).abs() < 1e-12);
        assert!((rep.after_filter_pb.unwrap() - 673.6).abs() < 1e-9);
        assert!((rep.after_filter_unc_pb.unwrap() - 5.31).abs() < 1e-9);
        assert!((rep.neg_weight_fraction.unwrap() - 0.2415).abs() < 1e-12);

        // Verify post-filter xsec matches after_matching * filter_eff_weighted (NOT unweighted!).
        assert!(
            (rep.after_matching_pb.unwrap() * rep.filter_eff_weighted.unwrap() - 673.6).abs()
                < 1e-6
        );

        // If weighted filter_eff == 1.0 but unweighted < 1.0, MUST NOT add FilterEff include tag!
        let mut fake = rep.clone();
        fake.filter_eff_weighted = Some(1.0);
        fake.filter_eff_unweighted = Some(0.48);
        let gw_unity_weighted = fake
            .to_generator_witness(MatchingScheme::Fxfx, false)
            .unwrap();
        assert!(
            !gw_unity_weighted
                .includes
                .contains(&IncludeTag::new(IncludeKind::FilterEff, None)),
            "must never use filter_eff_unweighted to decide FilterEff inclusion"
        );
    }

    #[test]
    fn matched_before_matching_triggers_xs009_while_after_matching_passes() {
        let rep = GenXSecReport::parse_str(FXFX_LOG).unwrap();

        // Using Before matching on an FxFx sample MUST set lhe_level = true and trigger XS009 Deny!
        let gw_lhe = rep
            .to_generator_witness(MatchingScheme::Fxfx, true)
            .unwrap();
        assert!(gw_lhe.lhe_level);
        assert!((gw_lhe.xsec_pb.unwrap() - 7420.0).abs() < 1e-9);
        let locked_lhe = lock_single_witness("dy_fxfx_lhe", gw_lhe);
        assert!(locked_lhe
            .lint_report
            .has_rule(LintRule::RawLheNormalization));
        let diag = locked_lhe
            .lint_report
            .diagnostics
            .iter()
            .find(|d| d.code == "XS009")
            .unwrap();
        assert_eq!(diag.level, LintLevel::Deny);

        // Using post-matching / post-filter on FxFx passes XS009 cleanly and tags FilterEff!
        let gw_post = rep
            .to_generator_witness(MatchingScheme::Fxfx, false)
            .unwrap();
        assert!(!gw_post.lhe_level);
        assert!((gw_post.xsec_pb.unwrap() - 673.6).abs() < 1e-9);
        assert!(gw_post
            .includes
            .contains(&IncludeTag::new(IncludeKind::FilterEff, None)));
        assert!(gw_post
            .includes
            .contains(&IncludeTag::new(IncludeKind::Matching, None)));
        let locked_post = lock_single_witness("dy_fxfx_post", gw_post);
        assert!(!locked_post
            .lint_report
            .has_rule(LintRule::RawLheNormalization));
        assert_eq!(locked_post.lint_report.denied_count(), 0);

        // Fallback when log ONLY contains Before matching MUST ALSO set lhe_level = true for MLM!
        let only_before = "Before matching: total cross section = 5.000e+02 +- 2.000e+00 pb\n";
        let rep_only = GenXSecReport::parse_str(only_before).unwrap();
        let gw_fallback = rep_only
            .to_generator_witness(MatchingScheme::Mlm, false)
            .unwrap();
        assert!(gw_fallback.lhe_level);
        let locked_fb = lock_single_witness("wjets_mlm_fallback", gw_fallback);
        assert!(locked_fb
            .lint_report
            .has_rule(LintRule::RawLheNormalization));
    }

    #[test]
    fn powheg_before_matching_with_matching_none_passes_xs009() {
        let rep = GenXSecReport::parse_str(POWHEG_LOG).unwrap();
        let gw = rep
            .to_generator_witness(MatchingScheme::None, true)
            .unwrap();
        assert!(gw.lhe_level);
        assert_eq!(gw.matching, MatchingScheme::None);
        assert!((gw.xsec_pb.unwrap() - 97.54).abs() < 1e-9);

        let locked = lock_single_witness("tt_powheg", gw);
        assert!(!locked.lint_report.has_rule(LintRule::RawLheNormalization));
        assert_eq!(locked.lint_report.denied_count(), 0);
    }

    #[test]
    fn genxsec_to_pack_toml_roundtrip() {
        let rep = GenXSecReport::parse_str(FXFX_LOG).unwrap();
        let toml_out = rep
            .to_pack_toml(
                "cms-genxsec-synth",
                "2026.01",
                "dy_fxfx",
                13.6,
                MatchingScheme::Fxfx,
            )
            .expect("emits valid xsec-pack/0 TOML");
        let pack =
            Pack::from_toml_str(&toml_out, |_| None).expect("genxsec pack TOML must parse cleanly");
        assert_eq!(pack.license, "LicenseRef-Unspecified");
        assert!(!toml_out.contains("CC-BY-4.0"));
        assert_eq!(pack.sources["genxsec"].kind, Some(SourceKind::GeneratorLog));
        assert_eq!(
            pack.sources["genxsec"].license.as_deref(),
            Some("LicenseRef-Unspecified")
        );
        assert_eq!(pack.processes.len(), 1);
        let proc = &pack.processes[0];
        assert!(matches!(
            proc.origin,
            Some(EntryOrigin::Imported { ref importer, .. }) if importer == "genxsec"
        ));
        assert_eq!(proc.id.to_string(), "cms-genxsec-synth:dy_fxfx");
        assert!(proc
            .includes
            .contains(&IncludeTag::new(IncludeKind::FilterEff, None)));
        assert!(proc
            .includes
            .contains(&IncludeTag::new(IncludeKind::Matching, None)));
        let eval = proc.evaluate(&BTreeMap::new()).unwrap();
        assert!((eval.xsec.pb() - 673.6).abs() < 1e-9);
        let tot_unc = eval.unc.total().unwrap();
        assert!((tot_unc.up - (5.31 / 673.6)).abs() < 1e-12);
        assert!((tot_unc.down - (5.31 / 673.6)).abs() < 1e-12);
    }

    #[test]
    fn genxsec_rejects_empty_or_garbage_log() {
        assert!(matches!(
            GenXSecReport::parse_str("no cross sections here\njust noise"),
            Err(XsecError::InvalidImport {
                format: "genxsec",
                ..
            })
        ));
    }

    #[test]
    fn zero_xsec_log_is_not_signed_and_triggers_xs001_deny() {
        let zero_log = "\
Before matching: total cross section = 0.000e+00 +- 0.000e+00 pb
After matching: total cross section = 0.000e+00 +- 0.000e+00 pb
After filter: final cross section = 0.000e+00 +- 0.000e+00 pb
";
        let rep = GenXSecReport::parse_str(zero_log).unwrap();
        let gw = rep
            .to_generator_witness(MatchingScheme::Fxfx, false)
            .unwrap();
        assert!(!gw.signed, "0.0 pb must never be marked signed");
        let locked = lock_single_witness("broken_zero_job", gw);
        assert!(locked.lint_report.has_rule(LintRule::ZeroOrNonFiniteXsec));
        assert!(locked.lint_report.denied_count() >= 1);

        assert!(matches!(
            rep.to_pack_toml(
                "bad-zero",
                "2026.01",
                "zero_proc",
                13.6,
                MatchingScheme::Fxfx
            ),
            Err(XsecError::InvalidImport {
                format: "genxsec",
                ..
            })
        ));
    }

    #[test]
    fn matched_after_filter_without_after_matching_sets_lhe_level_and_triggers_xs009() {
        let lhe_only_log = "\
Before matching: total cross section = 7.420e+03 +- 1.850e+01 pb
Filter efficiency (taking into account weights) = (1000.0) / (1000.0) = 1.000e+00 +- 0.000e+00
After filter: final cross section = 7.420e+03 +- 1.850e+01 pb
";
        let rep = GenXSecReport::parse_str(lhe_only_log).unwrap();
        assert!(rep.after_matching_pb.is_none());
        for scheme in [
            MatchingScheme::Mlm,
            MatchingScheme::Fxfx,
            MatchingScheme::Ckkw,
        ] {
            let gw = rep.to_generator_witness(scheme, false).unwrap();
            assert!(
                gw.lhe_level,
                "{scheme:?} without After matching must set lhe_level = true"
            );
            assert!(
                !gw.includes
                    .contains(&IncludeTag::new(IncludeKind::Matching, None)),
                "{scheme:?} without After matching must not add Matching include"
            );
            let locked = lock_single_witness("lhe_only_matched", gw);
            assert!(locked.lint_report.has_rule(LintRule::RawLheNormalization));
            assert!(locked.lint_report.denied_count() >= 1);
        }

        // Unmatched POWHEG log with After filter and no After matching still passes cleanly.
        let gw_none = rep
            .to_generator_witness(MatchingScheme::None, false)
            .unwrap();
        assert!(!gw_none.lhe_level);
        let locked_none = lock_single_witness("powheg_after_filter", gw_none);
        assert_eq!(locked_none.lint_report.denied_count(), 0);
    }

    #[test]
    fn genxsec_hepmc_filter_sets_filter_eff_include() {
        let hepmc_log = "\
------------------------------------
GenXSecAnalyzer (synthetic HepMC filter log)
------------------------------------
Before matching: total cross section = 7.420e+03 +- 1.850e+01 pb
After matching: total cross section = 2.105e+03 +- 9.400e+00 pb
Filter efficiency (taking into account weights)= (1.000e+05) / (1.000e+05) = 1.000e+00 +- 0.000e+00
Filter efficiency (event-level)= (10000) / (10000) = 1.000e+00 +- 0.000e+00    [TO BE USED IN MCM]
Filter efficiency (HepMC) = (2.500e+03) / (1.000e+04) = 2.500e-01 +- 4.330e-03
After filter: final cross section = 5.263e+02 +- 9.350e+00 pb
After filter: final fraction of events with negative weights = 1.820e-01
";
        let rep = GenXSecReport::parse_str(hepmc_log).expect("parses HepMC filter log");
        assert!((rep.filter_eff_weighted.unwrap() - 1.0).abs() < 1e-12);
        assert!((rep.hepmc_filter_eff.unwrap() - 0.25).abs() < 1e-12);
        assert!((rep.hepmc_filter_eff_unc.unwrap() - 0.00433).abs() < 1e-12);

        // Witness tags FilterEff even though gen-level filter_eff_weighted == 1.0!
        let gw = rep
            .to_generator_witness(MatchingScheme::Fxfx, false)
            .unwrap();
        assert!(gw
            .includes
            .contains(&IncludeTag::new(IncludeKind::FilterEff, None)));
        assert!(gw
            .includes
            .contains(&IncludeTag::new(IncludeKind::Matching, None)));

        // Emitted pack also tags filter_eff, carries provenance, and uses explicit ImportMeta!
        let meta = ImportMeta::from_content("dy_hepmc.log", hepmc_log);
        let toml_out = rep
            .to_pack_toml_with_meta(
                "cms-hepmc-test",
                "2026.01",
                "dy_hepmc",
                13.6,
                MatchingScheme::Fxfx,
                &meta,
            )
            .unwrap();
        assert!(toml_out.contains("x-hepmc-filter-eff = 0.25"));
        let pack = Pack::from_toml_str(&toml_out, |_| None).unwrap();
        assert_eq!(pack.license, "LicenseRef-Unspecified");
        assert!(pack.processes[0]
            .includes
            .contains(&IncludeTag::new(IncludeKind::FilterEff, None)));
        assert_eq!(
            pack.processes[0].origin,
            Some(EntryOrigin::Imported {
                file: "dy_hepmc.log".to_string(),
                sha256: meta.input_sha256,
                location: "line 9 (after_filter)".to_string(),
                importer: "genxsec".to_string(),
                transform: None,
            })
        );

        // Alternate phrasing `HepMC filter efficiency = ...` also parses cleanly.
        let alt_log = "\
Before matching: total cross section = 1.000e+02 +- 1.000e+00 pb
HepMC filter efficiency = 4.000e-01 +- 5.000e-03
After filter: final cross section = 4.000e+01 +- 6.000e-01 pb
";
        let rep_alt = GenXSecReport::parse_str(alt_log).unwrap();
        assert!((rep_alt.hepmc_filter_eff.unwrap() - 0.4).abs() < 1e-12);
        let gw_alt = rep_alt
            .to_generator_witness(MatchingScheme::None, false)
            .unwrap();
        assert!(gw_alt
            .includes
            .contains(&IncludeTag::new(IncludeKind::FilterEff, None)));
    }

    #[test]
    fn genxsec_multiple_summaries_rejected_or_isolated() {
        // 1. Disjoint fields separated by `======` banner MUST NOT be silently merged!
        let split_blocks = "\
====================================
Before matching: total cross section = 7.420e+03 +- 1.850e+01 pb
====================================
After filter: final cross section = 6.736e+02 +- 5.310e+00 pb
";
        assert!(matches!(
            GenXSecReport::parse_str(split_blocks),
            Err(XsecError::InvalidImport {
                format: "genxsec",
                ..
            })
        ));

        // 2. Repeated Before matching / After filter blocks with no banners MUST be rejected!
        let repeated_blocks = "\
Before matching: total cross section = 1.000e+02 +- 1.000e+00 pb
After filter: final cross section = 5.000e+01 +- 5.000e-01 pb
Before matching: total cross section = 2.000e+02 +- 2.000e+00 pb
After filter: final cross section = 1.000e+02 +- 1.000e+00 pb
";
        assert!(matches!(
            GenXSecReport::parse_str(repeated_blocks),
            Err(XsecError::InvalidImport {
                format: "genxsec",
                ..
            })
        ));

        // 3. Two blocks separated by a second GenXSecAnalyzer header MUST be rejected!
        let two_headers = "\
------------------------------------
GenXSecAnalyzer:
------------------------------------
After filter: final cross section = 5.000e+01 +- 5.000e-01 pb
------------------------------------
GenXSecAnalyzer:
------------------------------------
After filter: final cross section = 6.000e+01 +- 6.000e-01 pb
";
        assert!(matches!(
            GenXSecReport::parse_str(two_headers),
            Err(XsecError::InvalidImport {
                format: "genxsec",
                ..
            })
        ));

        // 4. Single block framed by leading and trailing `======` banners still parses cleanly!
        let single_framed = "\
====================================
GenXSecAnalyzer:
====================================
Before matching: total cross section = 9.754e+01 +- 1.420e-01 pb
After filter: final cross section = 9.754e+01 +- 1.420e-01 pb
====================================
";
        let rep = GenXSecReport::parse_str(single_framed).expect("single framed block is valid");
        assert!((rep.after_filter_pb.unwrap() - 97.54).abs() < 1e-9);
    }

    #[test]
    fn genxsec_hepmc_and_multi_block_fixtures() {
        const HEPMC_FIXTURE: &str = include_str!("../../tests/fixtures/genxsec_hepmc_filter.log");
        const MULTI_FIXTURE: &str = include_str!("../../tests/fixtures/genxsec_multi_block.log");

        let rep = GenXSecReport::parse_str(HEPMC_FIXTURE).expect("HepMC fixture parses cleanly");
        assert!((rep.hepmc_filter_eff.unwrap() - 0.25).abs() < 1e-12);
        let meta = ImportMeta::from_content("genxsec_hepmc_filter.log", HEPMC_FIXTURE);
        let toml_out = rep
            .to_pack_toml_with_meta(
                "cms-hepmc-fixture",
                "2026.01",
                "dy_hepmc",
                13.6,
                MatchingScheme::Fxfx,
                &meta,
            )
            .unwrap();
        let pack = Pack::from_toml_str(&toml_out, |_| None).unwrap();
        assert!(pack.processes[0]
            .includes
            .contains(&IncludeTag::new(IncludeKind::FilterEff, None)));

        assert!(matches!(
            GenXSecReport::parse_str(MULTI_FIXTURE),
            Err(XsecError::InvalidImport {
                format: "genxsec",
                ..
            })
        ));
    }
}
