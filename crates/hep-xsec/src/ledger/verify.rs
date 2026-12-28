//! Semantic checks on a parsed ledger: every derived number is recomputed from the recorded inputs,
//! so an edited ledger is rejected even when its digest was recomputed.

use std::collections::BTreeMap;
use std::fmt;

use super::build::{
    combine_mc_stat, correlate_yield_shifts, is_positive, mc_stat_errors, sum_expected_yields,
};
use super::{
    effective_events, invalid, invalid_sample, LedgerSample, NormLedgerPayload, YieldShift,
};
use crate::error::{Result, XsecError};
use crate::sealed::is_valid_sha256;
use crate::unc::TheoryUnc;
use crate::util::{agrees_within, normalize_zero};

/// Largest relative difference allowed between recorded numbers that must be equal.
const RECORDED_REL_TOL: f64 = 1e-12;
/// The same for statistical errors and shifts, which go through square roots and sums.
const DERIVED_REL_TOL: f64 = 1e-9;

impl NormLedgerPayload {
    pub(super) fn validate(&self) -> Result<()> {
        if !is_valid_sha256(&self.lock_sha256) {
            return invalid(format!(
                "ledger lock_sha256 '{}' must be a 64-character lowercase hex SHA-256 digest",
                self.lock_sha256
            ));
        }
        for (key, pinned) in &self.packs {
            pinned.validate(key).map_err(XsecError::InvalidLedger)?;
        }
        for (era, &lumi) in &self.eras_inv_pb {
            if era.trim().is_empty() || !is_positive(lumi) {
                return invalid(format!("invalid era luminosity '{era}': {lumi}"));
            }
        }
        if !self.total_expected_yield.is_finite() {
            return invalid("total_expected_yield must be finite");
        }
        for (key, shift) in &self.correlated_yield_shifts {
            if shift.tag.trim().is_empty() || shift.tag != *key {
                return invalid(format!(
                    "correlated_yield_shifts key '{key}' does not match tag '{}'",
                    shift.tag
                ));
            }
            let yields = [shift.nominal_yield, shift.down_yield, shift.up_yield];
            let magnitudes = [shift.down_abs, shift.up_abs, shift.down_rel, shift.up_rel];
            if !yields.iter().all(|y| y.is_finite()) || !magnitudes.into_iter().all(is_magnitude) {
                return invalid(format!(
                    "correlated_yield_shifts['{key}'] has non-finite or negative shift magnitude"
                ));
            }
        }
        if let Some(total) = &self.total_correlated_yield_shift {
            total.validate("total_correlated_yield_shift")?;
        }
        for (key, sample) in &self.samples {
            if sample.name.trim().is_empty() || sample.name != *key {
                return invalid(format!(
                    "sample map key '{key}' does not match sample.name '{}'",
                    sample.name
                ));
            }
            sample.validate(&self.eras_inv_pb)?;
        }
        self.check_total_yield()?;
        self.check_total_mc_stat()?;
        self.check_correlated_shifts()
    }

    fn check_total_yield(&self) -> Result<()> {
        let recorded = self.total_expected_yield;
        let sum = sum_expected_yields(&self.samples);
        if agrees_within(recorded, sum, RECORDED_REL_TOL) {
            return Ok(());
        }
        invalid(format!(
            "total_expected_yield ({recorded}) disagrees with sum of sample expected yields ({sum})"
        ))
    }

    fn check_total_mc_stat(&self) -> Result<()> {
        match (combine_mc_stat(&self.samples), self.total_mc_stat_yield) {
            (None, None) => Ok(()),
            (Some(expected), Some(recorded)) => {
                if is_positive(recorded) && agrees_within(recorded, expected, DERIVED_REL_TOL) {
                    return Ok(());
                }
                invalid(format!(
                    "total_mc_stat_yield ({recorded}) disagrees with quadrature sum of sample mc_stat_yield ({expected})"
                ))
            }
            (Some(_), None) => {
                invalid("all samples provide mc_stat_yield but total_mc_stat_yield is missing")
            }
            (None, Some(recorded)) => invalid(format!(
                "total_mc_stat_yield ({recorded}) must be absent when not all samples provide sum_gen_weights_sq"
            )),
        }
    }

    fn check_correlated_shifts(&self) -> Result<()> {
        let nominal = self.total_expected_yield;
        let recorded = &self.correlated_yield_shifts;
        let (expected, expected_total) = correlate_yield_shifts(&self.samples, nominal)?;
        if recorded.len() != expected.len() {
            return invalid(format!(
                "correlated_yield_shifts entry count ({}) disagrees with recomputed count ({})",
                recorded.len(),
                expected.len()
            ));
        }
        let yield_scale = nominal.abs().max(1.0);
        for (tag, expected) in &expected {
            let Some(recorded) = recorded.get(tag) else {
                return invalid(format!(
                    "correlated_yield_shifts is missing expected tag '{tag}'"
                ));
            };
            if recorded.tag != expected.tag || recorded.samples != expected.samples {
                return invalid(format!(
                    "correlated_yield_shifts['{tag}'] metadata disagrees with recomputed tag/samples"
                ));
            }
            check_recomputed(
                format_args!("correlated_yield_shifts['{tag}']"),
                yield_scale,
                [
                    (
                        "nominal_yield",
                        recorded.nominal_yield,
                        expected.nominal_yield,
                    ),
                    ("down_yield", recorded.down_yield, expected.down_yield),
                    ("up_yield", recorded.up_yield, expected.up_yield),
                    ("down_abs", recorded.down_abs, expected.down_abs),
                    ("up_abs", recorded.up_abs, expected.up_abs),
                    ("down_rel", recorded.down_rel, expected.down_rel),
                    ("up_rel", recorded.up_rel, expected.up_rel),
                ],
            )?;
        }
        match (&self.total_correlated_yield_shift, &expected_total) {
            (None, None) => Ok(()),
            (Some(recorded), Some(expected)) => {
                recorded.check_recomputed("total_correlated_yield_shift", expected, nominal)
            }
            (Some(_), None) => invalid(
                "total_correlated_yield_shift must be absent when no samples carry uncertainties",
            ),
            (None, Some(_)) => {
                invalid("total_correlated_yield_shift is missing while samples carry uncertainties")
            }
        }
    }
}

impl LedgerSample {
    fn invalid(&self, reason: impl fmt::Display) -> Result<()> {
        invalid_sample(&self.name, reason)
    }

    fn validate(&self, eras_inv_pb: &BTreeMap<String, f64>) -> Result<()> {
        self.check_normalization()?;
        self.check_generator_bookkeeping()?;
        self.check_mc_stat()?;
        if let Some(era) = &self.era {
            let Some(&era_lumi) = eras_inv_pb.get(era) else {
                return self.invalid(format_args!(
                    "references era '{era}' which is absent from eras_inv_pb"
                ));
            };
            if !agrees_within(self.lumi_inv_pb, era_lumi, RECORDED_REL_TOL) {
                return self.invalid(format_args!(
                    "lumi_inv_pb ({}) disagrees with eras_inv_pb['{era}'] ({era_lumi})",
                    self.lumi_inv_pb
                ));
            }
        }
        match &self.unc {
            Some(unc) => self.check_yield_shifts(unc),
            None if self.total_yield_shift.is_some() => {
                self.invalid("declares total_yield_shift without unc")
            }
            None if !self.component_yield_shifts.is_empty() => {
                self.invalid("declares component_yield_shifts without unc")
            }
            None => Ok(()),
        }
    }

    /// `expected_yield = sigma * L` and `lumi_weight = expected_yield / sum_gen_weights`.
    fn check_normalization(&self) -> Result<()> {
        let (xsec_pb, lumi, sum_w) = (self.xsec_pb, self.lumi_inv_pb, self.sum_gen_weights);
        let (expected_yield, weight) = (self.expected_yield, self.lumi_weight.weight());
        if !(50..=200_000).contains(&self.sqrt_s_gev) {
            return self.invalid(format_args!(
                "has out-of-range sqrt_s_gev={}",
                self.sqrt_s_gev
            ));
        }
        if !is_positive(lumi) {
            return self.invalid(format_args!("has invalid lumi_inv_pb={lumi}"));
        }
        if self.n_events_raw == 0 {
            return self.invalid("has n_events_raw=0");
        }
        if !sum_w.is_finite() || sum_w == 0.0 {
            return self.invalid(format_args!("has invalid sum_gen_weights={sum_w}"));
        }
        if ![xsec_pb, expected_yield, weight]
            .iter()
            .all(|v| v.is_finite())
        {
            return self.invalid("has non-finite cross section, yield, or lumi_weight");
        }
        if !self.signed {
            let values = [xsec_pb, sum_w, expected_yield, weight];
            if self.lumi_weight.is_signed() || values.iter().any(|&value| value <= 0.0) {
                return invalid(format!(
                    "non-signed sample '{}' must have strictly positive xsec_pb, sum_gen_weights, expected_yield, and lumi_weight",
                    self.name
                ));
            }
        } else if self.signed_norm_policy.is_none() {
            return invalid(format!(
                "signed sample '{}' must specify signed_norm_policy",
                self.name
            ));
        }

        let normalized_pb = if self.uses_absolute_magnitude() {
            xsec_pb.abs()
        } else {
            xsec_pb
        };
        let recomputed = normalize_zero(normalized_pb * lumi);
        if !agrees_within(expected_yield, recomputed, RECORDED_REL_TOL) {
            return self.invalid(format_args!(
                "expected_yield ({expected_yield}) disagrees with xsec_pb * lumi_inv_pb ({recomputed})"
            ));
        }
        let recomputed = normalize_zero(expected_yield / sum_w);
        if !agrees_within(weight, recomputed, RECORDED_REL_TOL) {
            return self.invalid(format_args!(
                "lumi_weight ({weight}) disagrees with expected_yield / sum_gen_weights ({recomputed})"
            ));
        }
        Ok(())
    }

    fn check_generator_bookkeeping(&self) -> Result<()> {
        let (sum_w, n_raw) = (self.sum_gen_weights, self.n_events_raw);
        if let Some(f_neg) = self.f_neg {
            if !(0.0..=1.0).contains(&f_neg) {
                return self.invalid(format_args!("has invalid f_neg={f_neg}"));
            }
            if f_neg == 1.0 && sum_w > 0.0 {
                return self.invalid(format_args!(
                    "has impossible f_neg=1.0 with positive sum_gen_weights={sum_w}"
                ));
            }
            if f_neg == 0.0 && sum_w < 0.0 {
                return self.invalid(format_args!(
                    "has impossible f_neg=0.0 with negative sum_gen_weights={sum_w}"
                ));
            }
        }
        if let Some(n_eff) = self.n_eff {
            if !(n_eff > 0.0 && n_eff <= n_raw as f64) {
                return self.invalid(format_args!(
                    "violates Cauchy-Schwarz bound: n_eff={n_eff} > n_events_raw={n_raw}"
                ));
            }
        }
        if let Some(digest) = self.input_digest.as_ref().filter(|d| !is_valid_sha256(d)) {
            return self.invalid(format_args!(
                "has invalid input_digest '{digest}' (must be a 64-character lowercase hex SHA-256 digest)"
            ));
        }
        Ok(())
    }

    fn check_mc_stat(&self) -> Result<()> {
        let Some(sum_w2) = self.sum_gen_weights_sq else {
            if self.mc_stat_yield.is_some() || self.mc_stat_rel.is_some() {
                return self
                    .invalid("declares mc_stat_yield or mc_stat_rel without sum_gen_weights_sq");
            }
            return Ok(());
        };
        if !is_positive(sum_w2) {
            return self.invalid(format_args!(
                "has invalid sum_gen_weights_sq={sum_w2} (must be finite and strictly positive)"
            ));
        }
        let n_raw = self.n_events_raw;
        let derived = effective_events(self.sum_gen_weights, sum_w2);
        if !is_positive(derived) || derived > n_raw as f64 * (1.0 + 1e-9) {
            return self.invalid(format_args!(
                "violates Cauchy-Schwarz bound: (sum_gen_weights)^2 / sum_gen_weights_sq = {derived} > n_events_raw ({n_raw})"
            ));
        }
        let Some(n_eff) = self.n_eff else {
            return self.invalid("has sum_gen_weights_sq but is missing n_eff");
        };
        if (n_eff - derived).abs() / derived.max(1e-30) > 1e-6 {
            return self.invalid(format_args!(
                "n_eff ({n_eff}) disagrees with (sum_gen_weights)^2 / sum_gen_weights_sq ({derived})"
            ));
        }
        let (yield_abs, rel) = mc_stat_errors(self.lumi_weight, self.sum_gen_weights, sum_w2);
        for (field, recorded, expected, formula) in [
            (
                "mc_stat_yield",
                self.mc_stat_yield,
                yield_abs,
                "|w_lumi|*sqrt(sum_gen_weights_sq)",
            ),
            (
                "mc_stat_rel",
                self.mc_stat_rel,
                rel,
                "sqrt(sum_gen_weights_sq)/|sum_gen_weights|",
            ),
        ] {
            let Some(recorded) = recorded else {
                return self.invalid(format_args!(
                    "has sum_gen_weights_sq but is missing {field}"
                ));
            };
            if !is_positive(recorded) || !agrees_within(recorded, expected, DERIVED_REL_TOL) {
                return self.invalid(format_args!(
                    "{field} ({recorded}) disagrees with {formula} ({expected})"
                ));
            }
        }
        Ok(())
    }

    fn check_yield_shifts(&self, unc: &TheoryUnc) -> Result<()> {
        let name = &self.name;
        let nominal = self.expected_yield;
        unc.validate()
            .map_err(|e| XsecError::InvalidLedger(format!("sample '{name}': {e}")))?;
        let total = unc.total()?;
        let Some(recorded) = &self.total_yield_shift else {
            return self.invalid("carries unc but is missing total_yield_shift");
        };
        recorded.validate(name)?;
        recorded.check_recomputed(
            format_args!("sample '{name}' total_yield_shift"),
            &YieldShift::scaled(nominal, total.down, total.up),
            nominal,
        )?;
        if self.component_yield_shifts.len() != unc.components.len() {
            return self.invalid("component_yield_shifts keys disagree with unc.components");
        }
        for (key, component) in &unc.components {
            let Some(recorded) = self.component_yield_shifts.get(key) else {
                return self.invalid(format_args!(
                    "missing component_yield_shifts entry for '{key}'"
                ));
            };
            recorded.validate(format_args!("{name}.{key}"))?;
            recorded.check_recomputed(
                format_args!("sample '{name}' component_yield_shifts['{key}']"),
                &YieldShift::scaled(nominal, component.down, component.up),
                nominal,
            )?;
        }
        Ok(())
    }
}

impl YieldShift {
    fn validate(&self, label: impl fmt::Display) -> Result<()> {
        let (down, up) = (self.down_rel, self.up_rel);
        let is_valid = self.down_yield.is_finite()
            && self.up_yield.is_finite()
            && is_magnitude(down)
            && is_magnitude(up);
        if is_valid {
            return Ok(());
        }
        invalid(format!(
            "invalid yield shift for '{label}': down_rel={down}, up_rel={up}"
        ))
    }

    fn check_recomputed(
        &self,
        label: impl fmt::Display,
        expected: &Self,
        nominal_yield: f64,
    ) -> Result<()> {
        check_recomputed(
            label,
            nominal_yield.abs().max(1.0),
            [
                ("down_yield", self.down_yield, expected.down_yield),
                ("up_yield", self.up_yield, expected.up_yield),
                ("down_rel", self.down_rel, expected.down_rel),
                ("up_rel", self.up_rel, expected.up_rel),
            ],
        )
    }
}

fn is_magnitude(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

/// Compare `(field, recorded, expected)` triples, with a tolerance relative to the total yield for
/// absolute quantities and to one for relative (`_rel`) ones.
fn check_recomputed<const N: usize>(
    label: impl fmt::Display,
    yield_scale: f64,
    fields: [(&str, f64, f64); N],
) -> Result<()> {
    for (field, recorded, expected) in fields {
        if !recorded.is_finite() || !expected.is_finite() {
            return invalid(format!(
                "{label}.{field} has non-finite value (actual={recorded}, expected={expected})"
            ));
        }
        let scale = if field.ends_with("_rel") {
            1.0
        } else {
            yield_scale
        };
        let tolerance =
            DERIVED_REL_TOL * recorded.abs().max(expected.abs()).max(scale).max(1e-30) + 1e-12;
        if (recorded - expected).abs() > tolerance {
            return invalid(format!(
                "{label}.{field} ({recorded}) disagrees with recomputed value ({expected})"
            ));
        }
    }
    Ok(())
}
