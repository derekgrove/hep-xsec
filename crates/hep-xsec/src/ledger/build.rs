//! Compiles a ledger manifest and a verified lock into a [`NormLedger`].

use std::collections::{BTreeMap, BTreeSet};

use super::{
    check_lock_pin, effective_events, invalid, invalid_sample, CorrelatedYieldShift,
    LedgerBuildResult, LedgerManifest, LedgerOptions, LedgerSample, LedgerSampleInput, LumiWeight,
    NormLedger, NormLedgerPayload, YieldShift, LEDGER_SCHEMA,
};
use crate::error::{Result, XsecError};
use crate::export::json::resolve_off_node_sample;
use crate::lint::{LintReport, LintRule};
use crate::lock::{LockFile, LockedSample, PackRegistry};
use crate::process::SqrtSGeV;
use crate::unc::{effective_nuisance_components, TheoryUnc};
use crate::units::{CrossSection, Luminosity, SignedNormPolicy, XsecUnit};
use crate::util::{agrees_within, normalize_zero};

/// Build a normalization ledger and return `Err(XsecError::LintDenied)` if any `Deny` diagnostic fired.
pub fn build_ledger_checked(
    manifest: &LedgerManifest,
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    opts: LedgerOptions,
) -> Result<LedgerBuildResult> {
    let result = build_ledger(manifest, lock, registry, opts)?;
    match result.lint_report.denied_count() {
        0 => Ok(result),
        denied => Err(XsecError::LintDenied { denied }),
    }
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
    lock.verify_hash()?;
    if let Some(registry) = registry {
        lock.verify_lock_packs(registry)?;
    }
    if let Some(pinned) = &manifest.lock_sha256 {
        check_lock_pin(pinned, lock)?;
    }

    let mut builder = LedgerBuilder {
        manifest,
        lock,
        registry,
        strict: opts.strict,
        eras: BTreeMap::new(),
        global_lumi: None,
        report: LintReport::default(),
        used_eras: BTreeSet::new(),
        used_suppressions: BTreeSet::new(),
    };
    for (era, spec) in &manifest.eras {
        builder.eras.insert(era, spec.to_luminosity()?);
    }
    if let Some(lumi) = manifest.lumi {
        builder.global_lumi = Some(Luminosity::from_unit(lumi, manifest.lumi_unit)?);
    }
    let mut samples = BTreeMap::new();
    for input in &manifest.samples {
        samples.insert(input.name.clone(), builder.compile_sample(input)?);
    }
    builder.check_unused_rules();
    builder.finish(samples)
}

struct LedgerBuilder<'a> {
    manifest: &'a LedgerManifest,
    lock: &'a LockFile,
    registry: Option<&'a PackRegistry>,
    strict: bool,
    eras: BTreeMap<&'a str, Luminosity>,
    global_lumi: Option<Luminosity>,
    report: LintReport,
    used_eras: BTreeSet<&'a str>,
    /// Indices into the manifest's suppressions.
    used_suppressions: BTreeSet<usize>,
}

impl<'a> LedgerBuilder<'a> {
    /// Emit a lint unless a `[[suppress]]` entry accepts it for this sample.
    fn lint(&mut self, rule: LintRule, sample: Option<&str>, message: String) {
        let accepted = self.manifest.suppressions.iter().position(|suppress| {
            rule.matches_token(&suppress.rule)
                && (suppress.sample.is_none() || suppress.sample.as_deref() == sample)
        });
        if let Some(idx) = accepted {
            self.used_suppressions.insert(idx);
            let reason = &self.manifest.suppressions[idx].reason;
            self.report
                .suppress(rule, sample.unwrap_or("<ledger>"), reason);
        } else {
            self.lint_always(rule, sample, message);
        }
    }

    fn lint_always(&mut self, rule: LintRule, sample: Option<&str>, message: String) {
        let level = rule.effective_level(&self.manifest.lints, self.strict, false);
        self.report.push(rule, level, sample, message);
    }

    fn compile_sample(&mut self, input: &'a LedgerSampleInput) -> Result<LedgerSample> {
        let Some(locked) = self.lock.payload.samples.get(&input.name) else {
            return invalid_sample(
                &input.name,
                format_args!("not found in lockfile '{}'", self.lock.lock_sha256),
            );
        };
        let (xsec_pb, unc) = self.resolve_xsec(locked, &input.name)?;
        let xsec = CrossSection::from_unit_with_sign(xsec_pb, XsecUnit::Pb, locked.signed)?;
        let (lumi, era) = self.resolve_lumi(input, locked)?;
        if let Some(era) = era {
            self.used_eras.insert(era);
            self.check_era_energy(era, locked, &input.name)?;
        }

        let (expected_yield, lumi_weight, signed_norm_policy) =
            normalize(input, locked.signed, lumi, xsec)?;
        let mc_stat = input
            .sum_gen_weights_sq
            .map(|sum_w2| McStat::derive(input, sum_w2, lumi_weight, expected_yield))
            .transpose()?;
        let n_eff = mc_stat
            .as_ref()
            .map_or(input.n_eff, |stat| Some(stat.n_eff));
        self.check_sum_of_weights(input, n_eff);

        let mut total_yield_shift = None;
        let mut component_yield_shifts = BTreeMap::new();
        if let Some(unc) = &unc {
            let total = unc.total()?;
            total_yield_shift = Some(YieldShift::scaled(expected_yield, total.down, total.up));
            for (name, component) in &unc.components {
                let shift = YieldShift::scaled(expected_yield, component.down, component.up);
                component_yield_shifts.insert(name.clone(), shift);
            }
        }

        Ok(LedgerSample {
            name: input.name.clone(),
            dataset: locked.dataset.clone(),
            era: era.map(str::to_string),
            campaign: locked.campaign.clone(),
            sqrt_s_gev: locked.sqrt_s_gev,
            process: locked.process.clone(),
            params: locked.params.clone(),
            xsec_pb: normalize_zero(xsec_pb),
            lumi_inv_pb: lumi.inv_pb(),
            sum_gen_weights: input.sum_gen_weights,
            n_events_raw: input.n_events_raw,
            f_neg: input.f_neg.map(normalize_zero),
            n_eff,
            sum_gen_weights_sq: input.sum_gen_weights_sq,
            mc_stat_yield: mc_stat.as_ref().map(|stat| stat.yield_abs),
            mc_stat_rel: mc_stat.as_ref().map(|stat| stat.rel),
            input_digest: input.input_digest.clone(),
            lumi_weight,
            expected_yield,
            signed: locked.signed,
            signed_norm_policy,
            unc,
            total_yield_shift,
            component_yield_shifts,
            refs: locked.refs.clone(),
        })
    }

    /// The locked cross section, or the interpolated one for an off-node sample.
    fn resolve_xsec(&self, locked: &LockedSample, name: &str) -> Result<(f64, Option<TheoryUnc>)> {
        if let Some(xsec_pb) = locked.xsec_pb {
            return Ok((xsec_pb, locked.unc.clone()));
        }
        let Some(registry) = self.registry else {
            return invalid_sample(
                name,
                "is an off-node deferred sample; a PackRegistry is required to resolve its cross section",
            );
        };
        let Some(resolved) = resolve_off_node_sample(locked, registry)? else {
            return invalid_sample(
                name,
                "has no resolvable cross section in lockfile or registry",
            );
        };
        Ok((resolved.xsec_pb, locked.unc.clone().or(resolved.unc)))
    }

    /// The era named by the ledger entry, else the era named like the locked campaign, else the
    /// global luminosity.
    fn resolve_lumi(
        &mut self,
        input: &'a LedgerSampleInput,
        locked: &LockedSample,
    ) -> Result<(Luminosity, Option<&'a str>)> {
        let name = &input.name;
        if let Some(era) = &input.era {
            let Some(&lumi) = self.eras.get(era.as_str()) else {
                return invalid_sample(
                    name,
                    format_args!("references unknown era '{era}' (not declared in [eras])"),
                );
            };
            return Ok((lumi, Some(era)));
        }
        let campaign = locked.campaign.as_deref();
        if let Some((&era, &lumi)) = campaign.and_then(|name| self.eras.get_key_value(name)) {
            return Ok((lumi, Some(era)));
        }
        match (self.global_lumi, campaign) {
            (Some(lumi), Some(campaign)) if !self.eras.is_empty() => {
                self.lint(
                    LintRule::EraFallbackToGlobalLumi,
                    Some(name),
                    format!(
                        "sample '{name}' (campaign '{campaign}') matched no entry in [eras] ({:?}) and fell back to global lumi; fix the era key or suppress XS022 if intentional",
                        self.eras.keys().collect::<Vec<_>>()
                    ),
                );
                Ok((lumi, None))
            }
            (Some(lumi), _) => Ok((lumi, None)),
            (None, Some(campaign)) => invalid(format!(
                "sample '{name}' (campaign '{campaign}') has no matching entry in [eras] and no global 'lumi' declared"
            )),
            (None, None) => invalid_sample(
                name,
                "has no era specified and no global 'lumi' declared",
            ),
        }
    }

    fn check_era_energy(&self, era: &str, locked: &LockedSample, name: &str) -> Result<()> {
        let Some(era_tev) = self.manifest.eras[era].sqrt_s_tev else {
            return Ok(());
        };
        let era_gev = SqrtSGeV::from_tev(era_tev)?.gev();
        let gev = locked.sqrt_s_gev;
        if era_gev == gev {
            return Ok(());
        }
        invalid_sample(
            name,
            format_args!(
                "has sqrt_s={} TeV ({gev} GeV), which disagrees with era '{era}' sqrt_s_tev={era_tev} TeV ({era_gev} GeV)",
                f64::from(gev) / 1000.0
            ),
        )
    }

    /// A sum of weights equal to the raw event count is suspicious unless every weight is one
    /// (`XS020`, `XS021`, `XS024`).
    fn check_sum_of_weights(&mut self, input: &LedgerSampleInput, n_eff: Option<f64>) {
        let (name, sum_w, n_raw) = (&input.name, input.sum_gen_weights, input.n_events_raw);
        let raw = n_raw as f64;
        if (sum_w - raw).abs() > 1e-9 * raw.max(1.0) {
            return;
        }
        let (rule, message) = match (input.f_neg, n_eff) {
            (Some(f_neg), _) if f_neg > 0.0 => (
                LintRule::NegativeWeightSumTrap,
                format!(
                    "sample '{name}' has negative-weight fraction f_neg={f_neg:.4} > 0, yet sum_gen_weights={sum_w} equals n_events_raw={n_raw} (did you pass raw N_events instead of sum(w_i)?)"
                ),
            ),
            (_, Some(n_eff)) if n_eff < raw * (1.0 - 1e-6) => (
                LintRule::NonUniformWeightSumEqualsRaw,
                format!(
                    "sample '{name}' has non-uniform event weights (n_eff={n_eff} < n_events_raw={n_raw}), yet sum_gen_weights={sum_w} equals n_events_raw={n_raw} (verify sum_gen_weights is sum(w_i))"
                ),
            ),
            (None, None) => (
                LintRule::RawSumWeightsFnegOmitted,
                format!(
                    "sample '{name}' has sum_gen_weights={sum_w} equal to n_events_raw={n_raw} with neither f_neg nor n_eff declared; declare f_neg = 0.0 if genuinely unweighted or verify negative-weight bookkeeping"
                ),
            ),
            _ => return,
        };
        self.lint(rule, Some(name), message);
    }

    /// Report eras that no sample resolved to (`XS023`) and suppressions that matched no lint
    /// (`XS018`).
    fn check_unused_rules(&mut self) {
        for era in self.manifest.eras.keys() {
            if !self.used_eras.contains(era.as_str()) {
                self.lint(
                    LintRule::UnusedEra,
                    None,
                    format!(
                        "declared era '[eras.{era}]' is not resolved by any sample in the ledger"
                    ),
                );
            }
        }
        for (idx, suppress) in self.manifest.suppressions.iter().enumerate() {
            if !self.used_suppressions.contains(&idx) {
                self.lint_always(
                    LintRule::UnusedSuppression,
                    None,
                    format!(
                        "unused ledger lint suppression for rule '{}' (reason: {})",
                        suppress.rule, suppress.reason
                    ),
                );
            }
        }
    }

    fn finish(self, samples: BTreeMap<String, LedgerSample>) -> Result<LedgerBuildResult> {
        let mut lint_report = self.report;
        lint_report.sort_suppressed();

        let total_expected_yield = sum_expected_yields(&samples);
        if !total_expected_yield.is_finite() {
            return Err(XsecError::value(
                "total_expected_yield",
                total_expected_yield,
                "summed expected yield overflowed finite range",
            ));
        }
        let total_mc_stat_yield = combine_mc_stat(&samples);
        if let Some(total) = total_mc_stat_yield.filter(|&total| !is_positive(total)) {
            return Err(XsecError::value(
                "total_mc_stat_yield",
                total,
                "total MC statistical uncertainty must be finite and strictly positive",
            ));
        }
        let (correlated_yield_shifts, total_correlated_yield_shift) =
            correlate_yield_shifts(&samples, total_expected_yield)?;

        let eras = self.eras.iter();
        let ledger = NormLedger::from_payload(NormLedgerPayload {
            schema: LEDGER_SCHEMA.to_string(),
            lock_sha256: self.lock.lock_sha256.clone(),
            packs: self.lock.payload.packs.clone(),
            eras_inv_pb: eras
                .map(|(era, lumi)| (era.to_string(), lumi.inv_pb()))
                .collect(),
            samples,
            total_expected_yield,
            total_mc_stat_yield,
            correlated_yield_shifts,
            total_correlated_yield_shift,
            suppressed_lints: lint_report.suppressed.clone(),
        })?;
        Ok(LedgerBuildResult {
            ledger,
            lint_report,
        })
    }
}

pub(super) fn is_positive(value: f64) -> bool {
    value.is_finite() && value > 0.0
}

/// Expected yield, per-event weight, and the policy used for a signed cross section.
fn normalize(
    input: &LedgerSampleInput,
    signed: bool,
    lumi: Luminosity,
    xsec: CrossSection,
) -> Result<(f64, LumiWeight, Option<SignedNormPolicy>)> {
    let sum_w = input.sum_gen_weights;
    let policy = if signed {
        let declared = input.signed_norm_policy;
        Some(declared.ok_or(XsecError::SignedNormalizationRequired)?)
    } else if sum_w > 0.0 {
        None
    } else {
        return invalid(format!(
            "non-signed sample '{}' requires strictly positive sum_gen_weights (got {sum_w})",
            input.name
        ));
    };
    let expected_yield = normalize_zero(
        lumi.expected_yield_signed(xsec, policy.unwrap_or(SignedNormPolicy::AlgebraicSigned)),
    );
    if !expected_yield.is_finite() {
        return Err(XsecError::value(
            "expected_yield",
            expected_yield,
            "expected yield overflowed finite range",
        ));
    }
    let weight = normalize_zero(expected_yield / sum_w);
    let weight = if signed {
        LumiWeight::from_signed(weight)?
    } else {
        LumiWeight::new(weight)?
    };
    Ok((expected_yield, weight, policy))
}

/// MC statistical uncertainty of one sample's yield, from its sum of squared weights.
struct McStat {
    n_eff: f64,
    yield_abs: f64,
    rel: f64,
}

impl McStat {
    fn derive(
        input: &LedgerSampleInput,
        sum_w2: f64,
        weight: LumiWeight,
        expected_yield: f64,
    ) -> Result<Self> {
        let derived_n_eff = effective_events(input.sum_gen_weights, sum_w2);
        let (yield_abs, rel) = mc_stat_errors(weight, input.sum_gen_weights, sum_w2);
        for (field, value) in [("mc_stat_yield", yield_abs), ("mc_stat_rel", rel)] {
            if !is_positive(value) {
                return invalid_sample(
                    &input.name,
                    format_args!("computed {field}={value} must be finite and strictly positive"),
                );
            }
        }
        let from_n_eff = expected_yield.abs() / libm::sqrt(derived_n_eff);
        if !agrees_within(yield_abs, from_n_eff, 1e-9) {
            return invalid_sample(
                &input.name,
                format_args!(
                    "mc_stat_yield ({yield_abs}) disagrees with |expected_yield|/sqrt(n_eff) ({from_n_eff})"
                ),
            );
        }
        let n_eff = input
            .n_eff
            .unwrap_or_else(|| derived_n_eff.min(input.n_events_raw as f64));
        Ok(Self {
            n_eff,
            yield_abs,
            rel,
        })
    }
}

/// `|w| * sqrt(sum w_i^2)` and `sqrt(sum w_i^2) / |sum w_i|`.
pub(super) fn mc_stat_errors(weight: LumiWeight, sum_w: f64, sum_w2: f64) -> (f64, f64) {
    let sqrt_sum_w2 = libm::sqrt(sum_w2);
    (
        normalize_zero(weight.weight().abs() * sqrt_sum_w2),
        normalize_zero(sqrt_sum_w2 / sum_w.abs()),
    )
}

/// Summed in name order, so the digest does not depend on the order of the manifest.
pub(super) fn sum_expected_yields(samples: &BTreeMap<String, LedgerSample>) -> f64 {
    normalize_zero(samples.values().map(|sample| sample.expected_yield).sum())
}

/// Quadrature sum of the MC statistical uncertainties, if every sample has one.
pub(super) fn combine_mc_stat(samples: &BTreeMap<String, LedgerSample>) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let squares = samples.values().map(|sample| {
        let mc_stat = sample.mc_stat_yield?;
        Some(mc_stat * mc_stat)
    });
    let sum_of_squares: f64 = squares.sum::<Option<f64>>()?;
    Some(normalize_zero(libm::sqrt(sum_of_squares)))
}

impl YieldShift {
    /// `Y * (1 - down)` and `Y * (1 + up)`. A negative interference yield scales the same way,
    /// so "up" is the larger magnitude for either sign.
    pub(super) fn scaled(expected_yield: f64, down_rel: f64, up_rel: f64) -> Self {
        Self {
            down_yield: normalize_zero(expected_yield * (1.0 - down_rel)),
            up_yield: normalize_zero(expected_yield * (1.0 + up_rel)),
            down_rel: normalize_zero(down_rel),
            up_rel: normalize_zero(up_rel),
        }
    }
}

/// Signed sum of the shifts that share one correlation key.
#[derive(Default)]
struct SharedShift {
    /// In name order.
    samples: Vec<String>,
    down: f64,
    up: f64,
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
pub(super) fn correlate_yield_shifts(
    samples: &BTreeMap<String, LedgerSample>,
    total_yield: f64,
) -> Result<(BTreeMap<String, CorrelatedYieldShift>, Option<YieldShift>)> {
    let mut shared: BTreeMap<String, SharedShift> = BTreeMap::new();
    let (mut down_sq, mut up_sq) = (0.0, 0.0);
    let mut shares_key_within_sample = false;
    for (name, sample) in samples {
        let Some(unc) = &sample.unc else { continue };
        for nuisance in effective_nuisance_components(sample.process.as_deref(), unc)? {
            let down = sample.expected_yield * nuisance.down_rel;
            let up = sample.expected_yield * nuisance.up_rel;
            let Some(key) = nuisance.correlation_key else {
                down_sq += down * down;
                up_sq += up * up;
                continue;
            };
            let shift = shared.entry(key).or_default();
            if shift.samples.last() == Some(name) {
                shares_key_within_sample = true;
            } else {
                shift.samples.push(name.clone());
            }
            shift.down += down;
            shift.up += up;
        }
    }

    let relative = |shift: f64| {
        if total_yield == 0.0 {
            0.0
        } else {
            normalize_zero(shift / total_yield.abs())
        }
    };
    let mut by_tag = BTreeMap::new();
    for (tag, SharedShift { samples, down, up }) in shared {
        down_sq += down * down;
        up_sq += up * up;
        let shift = CorrelatedYieldShift {
            tag: tag.clone(),
            samples,
            nominal_yield: total_yield,
            down_yield: normalize_zero(total_yield - down),
            up_yield: normalize_zero(total_yield + up),
            down_abs: down.abs(),
            up_abs: up.abs(),
            down_rel: relative(down.abs()),
            up_rel: relative(up.abs()),
        };
        by_tag.insert(tag, shift);
    }

    let total = if samples.values().all(|sample| sample.unc.is_none()) {
        None
    } else if samples.len() == 1 && !shares_key_within_sample {
        samples.values().next().and_then(|s| s.total_yield_shift)
    } else {
        let (down, up) = (libm::sqrt(down_sq), libm::sqrt(up_sq));
        let sign = if total_yield < 0.0 { -1.0 } else { 1.0 };
        Some(YieldShift {
            down_yield: normalize_zero(total_yield - sign * down),
            up_yield: normalize_zero(total_yield + sign * up),
            down_rel: relative(down),
            up_rel: relative(up),
        })
    };
    Ok((by_tag, total))
}
