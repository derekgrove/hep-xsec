use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::import::{format_toml_f64, toml_quote};
use crate::process::{validate_slug, IncludeKind, IncludeTag, SqrtSGeV};
use crate::sample::{GeneratorWitness, MatchingScheme};
use crate::units::XsecUnit;

/// Parsed summary fields from a CMS `GenXSecAnalyzer` stdout log.
///
/// Note on negative-weight samples: `filter_eff_unweighted` (the event-level ratio printed with
/// `[TO BE USED IN MCM]`) diverges from `filter_eff_weighted` whenever negative weights are
/// present. Physics cross-section calculations and [`GeneratorWitness`] metadata MUST ONLY consult
/// `filter_eff_weighted` — `filter_eff_unweighted` is captured strictly for diagnostics.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct GenXSecReport {
    pub before_matching_pb: Option<f64>,
    pub before_matching_unc_pb: Option<f64>,
    pub after_matching_pb: Option<f64>,
    pub after_matching_unc_pb: Option<f64>,
    pub filter_eff_weighted: Option<f64>,
    pub filter_eff_weighted_unc: Option<f64>,
    pub filter_eff_unweighted: Option<f64>,
    pub after_filter_pb: Option<f64>,
    pub after_filter_unc_pb: Option<f64>,
    pub neg_weight_fraction: Option<f64>,
}

impl GenXSecReport {
    /// Parse a CMS `GenXSecAnalyzer` stdout log from string content (zero filesystem I/O).
    ///
    /// If multiple summary blocks appear in the same log (e.g. per-file followed by combined final
    /// output), the latest parsed occurrence of each field is retained.
    pub fn parse_str(input: &str) -> Result<Self> {
        let mut report = Self::default();
        let mut matched_any = false;

        for (zero_idx, raw_line) in input.lines().enumerate() {
            let line_no = zero_idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();

            if lower.contains("before matching:") && lower.contains("total cross section") {
                let (val, unc) = parse_xsec_pm_line(trimmed, line_no, "before matching")?;
                report.before_matching_pb = Some(val);
                report.before_matching_unc_pb = Some(unc);
                matched_any = true;
            } else if lower.contains("after matching:") && lower.contains("total cross section") {
                let (val, unc) = parse_xsec_pm_line(trimmed, line_no, "after matching")?;
                report.after_matching_pb = Some(val);
                report.after_matching_unc_pb = Some(unc);
                matched_any = true;
            } else if lower.contains("filter efficiency")
                && lower.contains("taking into account weights")
            {
                let (val, unc) =
                    parse_scalar_pm_line(trimmed, line_no, "filter efficiency (weighted)")?;
                report.filter_eff_weighted = Some(val);
                report.filter_eff_weighted_unc = Some(unc);
                matched_any = true;
            } else if lower.contains("filter efficiency") && lower.contains("event-level") {
                let (val, _unc) =
                    parse_scalar_pm_line(trimmed, line_no, "filter efficiency (event-level)")?;
                report.filter_eff_unweighted = Some(val);
                matched_any = true;
            } else if lower.contains("after filter:") && lower.contains("final cross section") {
                let (val, unc) = parse_xsec_pm_line(trimmed, line_no, "after filter")?;
                report.after_filter_pb = Some(val);
                report.after_filter_unc_pb = Some(unc);
                matched_any = true;
            } else if lower.contains("after filter:")
                && lower.contains("fraction of events with negative weights")
            {
                let val =
                    parse_single_float_after_eq(trimmed, line_no, "negative weight fraction")?;
                report.neg_weight_fraction = Some(val);
                matched_any = true;
            }
        }

        if !matched_any {
            return Err(XsecError::InvalidImport {
                format: "genxsec",
                reason: "no GenXSecAnalyzer cross-section summary lines found".to_string(),
            });
        }

        Ok(report)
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
        let mut includes = BTreeSet::new();

        if use_before_matching {
            let bm = self
                .before_matching_pb
                .ok_or_else(|| XsecError::InvalidImport {
                    format: "genxsec",
                    reason: "requested before_matching cross section, but log has none".to_string(),
                })?;
            return Ok(GeneratorWitness {
                xsec_pb: Some(bm),
                xsec_fb: None,
                xsec_nb: None,
                xsec_mb: None,
                signed: bm < 0.0,
                source: "genxsec:before_matching".to_string(),
                matching,
                lhe_level: true,
                includes,
            });
        }

        if let Some(af) = self.after_filter_pb {
            let needs_matching = matches!(
                matching,
                MatchingScheme::Mlm | MatchingScheme::Fxfx | MatchingScheme::Ckkw
            );
            // If a matched scheme (MLM/FxFx/CKKW) has no `After matching` line, `After filter`
            // came directly from an LHE-level job without matching -> guard via `XS009`!
            let lhe_level = needs_matching && self.after_matching_pb.is_none();
            if needs_matching && !lhe_level {
                includes.insert(IncludeTag::new(IncludeKind::Matching, None));
            }
            if self
                .filter_eff_weighted
                .is_some_and(|eff| eff < 1.0 - 1e-12)
            {
                includes.insert(IncludeTag::new(IncludeKind::FilterEff, None));
            }
            return Ok(GeneratorWitness {
                xsec_pb: Some(af),
                xsec_fb: None,
                xsec_nb: None,
                xsec_mb: None,
                signed: af < 0.0,
                source: "genxsec:after_filter".to_string(),
                matching,
                lhe_level,
                includes,
            });
        }

        if let Some(am) = self.after_matching_pb {
            if !matches!(matching, MatchingScheme::None | MatchingScheme::Unknown) {
                includes.insert(IncludeTag::new(IncludeKind::Matching, None));
            }
            return Ok(GeneratorWitness {
                xsec_pb: Some(am),
                xsec_fb: None,
                xsec_nb: None,
                xsec_mb: None,
                signed: am < 0.0,
                source: "genxsec:after_matching".to_string(),
                matching,
                lhe_level: false,
                includes,
            });
        }

        if let Some(bm) = self.before_matching_pb {
            return Ok(GeneratorWitness {
                xsec_pb: Some(bm),
                xsec_fb: None,
                xsec_nb: None,
                xsec_mb: None,
                signed: bm < 0.0,
                source: "genxsec:before_matching".to_string(),
                matching,
                lhe_level: true,
                includes,
            });
        }

        Err(XsecError::InvalidImport {
            format: "genxsec",
            reason: "GenXSecAnalyzer report contains no cross-section value".to_string(),
        })
    }

    /// Emit a strictly valid `xsec-pack/0` TOML pack representing this `GenXSecAnalyzer` report.
    pub fn to_pack_toml(
        &self,
        pack_id: &str,
        edition: &str,
        process_slug: &str,
        sqrt_s_tev: f64,
        matching: MatchingScheme,
    ) -> Result<String> {
        validate_slug(pack_id)?;
        validate_slug(process_slug)?;
        SqrtSGeV::from_tev(sqrt_s_tev)?;
        if edition.trim().is_empty() {
            return Err(XsecError::InvalidImport {
                format: "genxsec",
                reason: "edition cannot be empty".to_string(),
            });
        }

        let needs_matching = matches!(
            matching,
            MatchingScheme::Mlm | MatchingScheme::Fxfx | MatchingScheme::Ckkw
        );
        let (val_pb, unc_pb, stage, lhe_level) = if let Some(af) = self.after_filter_pb {
            let is_lhe = needs_matching && self.after_matching_pb.is_none();
            (af, self.after_filter_unc_pb, "after_filter", is_lhe)
        } else if let Some(am) = self.after_matching_pb {
            (am, self.after_matching_unc_pb, "after_matching", false)
        } else if let Some(bm) = self.before_matching_pb {
            (bm, self.before_matching_unc_pb, "before_matching", true)
        } else {
            return Err(XsecError::InvalidImport {
                format: "genxsec",
                reason: "GenXSecAnalyzer report contains no cross-section value".to_string(),
            });
        };

        if val_pb == 0.0 {
            return Err(XsecError::InvalidImport {
                format: "genxsec",
                reason: "cannot emit xsec-pack/0 for zero cross section (0.0 pb); check generator or filter log"
                    .to_string(),
            });
        }

        let mut includes: Vec<&str> = Vec::new();
        if !lhe_level && needs_matching {
            includes.push("matching");
        }
        if stage == "after_filter"
            && self
                .filter_eff_weighted
                .is_some_and(|eff| eff < 1.0 - 1e-12)
        {
            includes.push("filter_eff");
        }

        let matching_str = match matching {
            MatchingScheme::None => "none",
            MatchingScheme::Mlm => "mlm",
            MatchingScheme::Fxfx => "fxfx",
            MatchingScheme::Ckkw => "ckkw",
            MatchingScheme::Unknown => "unknown",
        };

        let mut out = String::new();
        let _ = writeln!(&mut out, "schema = \"xsec-pack/0\"");
        let _ = writeln!(&mut out, "id = {}", toml_quote(pack_id));
        let _ = writeln!(&mut out, "edition = {}", toml_quote(edition));
        let _ = writeln!(&mut out, "license = \"CC-BY-4.0\"");
        out.push('\n');
        let _ = writeln!(&mut out, "[[source]]");
        let _ = writeln!(&mut out, "key = \"genxsec\"");
        let _ = writeln!(&mut out, "see_also = \"CMS GenXSecAnalyzer\"");
        out.push('\n');
        let _ = writeln!(&mut out, "[[process]]");
        let _ = writeln!(&mut out, "id = {}", toml_quote(process_slug));
        let _ = writeln!(&mut out, "sqrt_s_tev = {}", format_toml_f64(sqrt_s_tev));
        let _ = writeln!(&mut out, "cc = \"self\"");
        let _ = writeln!(
            &mut out,
            "order = {{ label = \"GenXSecAnalyzer ({stage})\" }}"
        );
        let _ = writeln!(&mut out, "ew = \"none\"");
        let includes_toml: Vec<String> = includes.iter().map(|s| toml_quote(s)).collect();
        let _ = writeln!(&mut out, "includes = [{}]", includes_toml.join(", "));
        let _ = writeln!(&mut out, "source = \"genxsec\"");
        let _ = writeln!(&mut out, "unit = \"pb\"");
        if val_pb < 0.0 {
            let _ = writeln!(&mut out, "signed = true");
        }
        let _ = writeln!(&mut out, "value = {}", format_toml_f64(val_pb));
        let _ = writeln!(&mut out, "x-genxsec-stage = {}", toml_quote(stage));
        let _ = writeln!(&mut out, "x-matching = {}", toml_quote(matching_str));
        let _ = writeln!(&mut out, "x-lhe-level = {lhe_level}");
        if let Some(bm) = self.before_matching_pb {
            let _ = writeln!(&mut out, "x-before-matching-pb = {}", format_toml_f64(bm));
        }
        if let Some(am) = self.after_matching_pb {
            let _ = writeln!(&mut out, "x-after-matching-pb = {}", format_toml_f64(am));
        }
        if let Some(eff_w) = self.filter_eff_weighted {
            let _ = writeln!(
                &mut out,
                "x-filter-eff-weighted = {}",
                format_toml_f64(eff_w)
            );
        }
        if let Some(eff_u) = self.filter_eff_unweighted {
            let _ = writeln!(
                &mut out,
                "x-filter-eff-unweighted = {}",
                format_toml_f64(eff_u)
            );
        }
        if let Some(neg) = self.neg_weight_fraction {
            let _ = writeln!(&mut out, "x-neg-weight-fraction = {}", format_toml_f64(neg));
        }

        if let Some(u) = unc_pb {
            let u_abs = u.abs();
            if val_pb != 0.0 {
                let _ = writeln!(&mut out, "[process.unc]");
                let _ = writeln!(&mut out, "kind = \"abs\"");
                let _ = writeln!(&mut out, "total_rule = \"quadrature\"");
                let _ = writeln!(
                    &mut out,
                    "mc_stat = {{ down = {}, up = {} }}",
                    format_toml_f64(u_abs),
                    format_toml_f64(u_abs)
                );
            } else {
                let _ = writeln!(&mut out, "[process.unc]");
                let _ = writeln!(&mut out, "kind = \"rel\"");
                let _ = writeln!(&mut out, "total_rule = \"given\"");
                let _ = writeln!(&mut out, "total = {{ down = 0.0, up = 0.0 }}");
            }
        }

        Ok(out)
    }
}

fn parse_xsec_pm_line(line: &str, line_no: usize, label: &str) -> Result<(f64, f64)> {
    let (_, rhs) = line
        .rsplit_once('=')
        .ok_or_else(|| XsecError::InvalidImport {
            format: "genxsec",
            reason: format!("line {line_no}: missing '=' in {label} line"),
        })?;
    let (val, unc, unit) = parse_pm_tokens(rhs, line_no, label)?;
    let factor = unit.unwrap_or(XsecUnit::Pb).to_pb_factor();
    Ok((val * factor, unc * factor))
}

fn parse_scalar_pm_line(line: &str, line_no: usize, label: &str) -> Result<(f64, f64)> {
    let (_, rhs) = line
        .rsplit_once('=')
        .ok_or_else(|| XsecError::InvalidImport {
            format: "genxsec",
            reason: format!("line {line_no}: missing '=' in {label} line"),
        })?;
    let (val, unc, _unit) = parse_pm_tokens(rhs, line_no, label)?;
    Ok((val, unc))
}

fn parse_pm_tokens(rhs: &str, line_no: usize, label: &str) -> Result<(f64, f64, Option<XsecUnit>)> {
    let (left, right) = if let Some(pair) = rhs.split_once("+-") {
        pair
    } else if let Some(pair) = rhs.split_once("+/-") {
        pair
    } else if let Some(pair) = rhs.split_once('±') {
        pair
    } else {
        return Err(XsecError::InvalidImport {
            format: "genxsec",
            reason: format!("line {line_no}: missing '+-' in {label} value '{rhs}'"),
        });
    };

    let val_tok = left
        .split_whitespace()
        .last()
        .ok_or_else(|| XsecError::InvalidImport {
            format: "genxsec",
            reason: format!("line {line_no}: missing numeric value in {label}"),
        })?;
    let val = parse_finite_f64(val_tok, line_no, label)?;

    let mut right_iter = right.split_whitespace();
    let unc_tok = right_iter.next().ok_or_else(|| XsecError::InvalidImport {
        format: "genxsec",
        reason: format!("line {line_no}: missing uncertainty in {label}"),
    })?;
    let unc = parse_finite_f64(unc_tok, line_no, label)?;
    if unc < 0.0 {
        return Err(XsecError::InvalidImport {
            format: "genxsec",
            reason: format!("line {line_no}: negative uncertainty {unc} in {label}"),
        });
    }

    let unit = right_iter.next().and_then(parse_unit_token);
    Ok((val, unc, unit))
}

fn parse_single_float_after_eq(line: &str, line_no: usize, label: &str) -> Result<f64> {
    let (_, rhs) = line
        .rsplit_once('=')
        .ok_or_else(|| XsecError::InvalidImport {
            format: "genxsec",
            reason: format!("line {line_no}: missing '=' in {label} line"),
        })?;
    let tok = rhs
        .split_whitespace()
        .next()
        .ok_or_else(|| XsecError::InvalidImport {
            format: "genxsec",
            reason: format!("line {line_no}: missing value in {label}"),
        })?;
    parse_finite_f64(tok, line_no, label)
}

fn parse_finite_f64(tok: &str, line_no: usize, label: &str) -> Result<f64> {
    let v = tok.parse::<f64>().map_err(|_| XsecError::InvalidImport {
        format: "genxsec",
        reason: format!("line {line_no}: invalid float '{tok}' in {label}"),
    })?;
    if !v.is_finite() {
        return Err(XsecError::InvalidImport {
            format: "genxsec",
            reason: format!("line {line_no}: non-finite float '{tok}' in {label}"),
        });
    }
    Ok(v)
}

fn parse_unit_token(tok: &str) -> Option<XsecUnit> {
    match tok
        .trim_end_matches(['.', ',', ';'])
        .to_ascii_lowercase()
        .as_str()
    {
        "pb" => Some(XsecUnit::Pb),
        "fb" => Some(XsecUnit::Fb),
        "nb" => Some(XsecUnit::Nb),
        "mb" => Some(XsecUnit::Mb),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::lint::LintRule;
    use crate::lock::{build_lock, LockOptions, PackRegistry};
    use crate::pack::Pack;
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
        assert_eq!(pack.processes.len(), 1);
        let proc = &pack.processes[0];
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
}
