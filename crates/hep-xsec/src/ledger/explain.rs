//! Self-verifying explanations of ledger weights, yields, and MC statistical uncertainties.

use std::collections::BTreeMap;

use super::{effective_events, invalid_sample, LedgerSample, NormLedger};
use crate::error::Result;
use crate::lock::{LockFile, PackRegistry};
use crate::provenance::{Derivation, DerivedOp, ExplainReport, ProductFactor};
use crate::units::SignedNormPolicy;

#[derive(Clone, Copy, PartialEq)]
enum Quantity {
    LumiWeight,
    ExpectedYield,
}

impl NormLedger {
    /// Build a self-verifying [`ExplainReport`] tracing a sample's `LumiWeight = sigma_eff * L / sumW`
    /// all the way back to the primary paper.
    pub fn explain_sample(
        &self,
        sample_name: &str,
        lock: &LockFile,
        registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.explain_quantity(Quantity::LumiWeight, sample_name, lock, registry)
    }

    /// Build a self-verifying [`ExplainReport`] tracing a sample's expected yield `Y = sigma_eff * L`
    /// all the way back to the primary paper.
    pub fn explain_yield(
        &self,
        sample_name: &str,
        lock: &LockFile,
        registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.explain_quantity(Quantity::ExpectedYield, sample_name, lock, registry)
    }

    fn explain_quantity(
        &self,
        quantity: Quantity,
        name: &str,
        lock: &LockFile,
        registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.verify_against_lock(lock)?;
        let Some(sample) = self.payload.samples.get(name) else {
            return invalid_sample(name, "not found in ledger");
        };
        let Some(locked) = lock.payload.samples.get(name) else {
            return invalid_sample(name, "not found in lockfile");
        };
        let sigma = locked.explain(lock, registry)?;
        let is_negative = sigma.derivation.value() < 0.0;

        let mut factors = vec![ProductFactor::new(
            "xsec",
            format!("sigma_eff({name})"),
            1,
            sigma.derivation,
        )];
        if is_negative && sample.uses_absolute_magnitude() {
            factors.push(ProductFactor::literal(
                "sign_policy",
                "sgn_abs",
                1,
                None,
                -1.0,
                "SignedNormPolicy::AbsoluteMagnitude flips negative interference cross section to |sigma|",
            ));
        }
        let lumi_scope = match &sample.era {
            Some(era) => format!("integrated luminosity for era '{era}'"),
            None => "global integrated luminosity".to_string(),
        };
        factors.push(ProductFactor::literal(
            "lumi",
            "L",
            1,
            Some("pb^-1"),
            sample.lumi_inv_pb,
            format!("{lumi_scope} ({} fb^-1)", sample.lumi_inv_pb / 1000.0),
        ));
        let (title, value) = match quantity {
            Quantity::LumiWeight => ("w_lumi", sample.lumi_weight.weight()),
            Quantity::ExpectedYield => ("expected_yield", sample.expected_yield),
        };
        if quantity == Quantity::LumiWeight {
            factors.push(ProductFactor::literal(
                "sum_gen_weights",
                "sumW",
                -1,
                None,
                sample.sum_gen_weights,
                format!(
                    "sum of generator event weights over N_raw={} MC events",
                    sample.n_events_raw
                ),
            ));
        }
        ExplainReport::from_derivation(
            format!("{title}({name})"),
            Some(f64::from(sample.sqrt_s_gev) / 1000.0),
            Derivation::Product {
                factors,
                unit: None,
                value,
            },
            sigma.unc,
            sigma.sources,
            Some(lock.lock_sha256.clone()),
            self.payload.packs.clone(),
        )
    }

    /// Build a self-verifying [`ExplainReport`] tracing a sample's exact MC statistical uncertainty
    /// `sigma_stat(Y) = |w_lumi| * sqrt(sum_gen_weights_sq)` (expanding `w_lumi` back to the
    /// primary paper when `lock` is provided) and effective statistics
    /// `N_eff = (sum_gen_weights)^2 / sum_gen_weights_sq`.
    pub fn explain_mc_stat(
        &self,
        sample_name: &str,
        lock: Option<&LockFile>,
        registry: Option<&PackRegistry>,
    ) -> Result<ExplainReport> {
        self.verify_hash()?;
        self.payload.validate()?;
        let Some(sample) = self.payload.samples.get(sample_name) else {
            return invalid_sample(sample_name, "not found in normalization ledger");
        };
        let (Some(sum_w2), Some(mc_stat_yield), Some(mc_stat_rel)) = (
            sample.sum_gen_weights_sq,
            sample.mc_stat_yield,
            sample.mc_stat_rel,
        ) else {
            return invalid_sample(
                sample_name,
                "has no sum_gen_weights_sq; MC statistical uncertainty derivation unavailable",
            );
        };

        let weight = sample.lumi_weight.weight();
        let (mut factors, sources) = match lock {
            Some(lock) => {
                let report = self.explain_sample(sample_name, lock, registry)?;
                let label = format!("w_lumi({sample_name})");
                let mut factors = vec![ProductFactor::new(
                    "lumi_weight",
                    label,
                    1,
                    report.derivation,
                )];
                if weight < 0.0 {
                    factors.push(ProductFactor::literal(
                        "abs_sign",
                        "sgn(w_lumi)",
                        1,
                        None,
                        -1.0,
                        "|w_lumi| = -1 * w_lumi for signed negative luminosity weight",
                    ));
                }
                (factors, report.sources)
            }
            None => {
                let factor = ProductFactor::literal(
                    "lumi_weight",
                    "|w_lumi|",
                    1,
                    Some("events/weight"),
                    weight.abs(),
                    format!(
                        "|w_lumi| = |sigma_eff * L / sum_w| (sigma_eff={} pb, L={} pb^-1, sum_w={})",
                        sample.xsec_pb, sample.lumi_inv_pb, sample.sum_gen_weights
                    ),
                );
                (vec![factor], BTreeMap::new())
            }
        };
        factors.push(ProductFactor::new(
            "sqrt_sum_w2",
            "sqrt(sum_w2)",
            1,
            sqrt_sum_w2_derivation(sample_name, sample, sum_w2, mc_stat_rel),
        ));
        ExplainReport::from_derivation(
            format!("{sample_name} (mc_stat_yield)"),
            Some(f64::from(sample.sqrt_s_gev) / 1000.0),
            Derivation::Product {
                factors,
                unit: None,
                value: mc_stat_yield,
            },
            None,
            sources,
            Some(self.ledger_sha256.clone()),
            self.payload.packs.clone(),
        )
    }
}

impl LedgerSample {
    pub(crate) fn uses_absolute_magnitude(&self) -> bool {
        self.signed && self.signed_norm_policy == Some(SignedNormPolicy::AbsoluteMagnitude)
    }
}

fn sqrt_sum_w2_derivation(
    name: &str,
    sample: &LedgerSample,
    sum_w2: f64,
    mc_stat_rel: f64,
) -> Derivation {
    let n_eff = effective_events(sample.sum_gen_weights, sum_w2);
    let n_eff_note = format!("N_eff = (sum_w)^2 / sum_w2 = {n_eff:.6}");
    let input_note = format!(
        "sum(w_i^2) for {name}; {n_eff_note} (N_raw={}, rel MC stat = {:.4}%)",
        sample.n_events_raw,
        mc_stat_rel * 100.0
    );
    Derivation::Derived {
        pack_id: "ledger".to_string(),
        edition: "mc_stat".to_string(),
        entry_id: format!("{name}:sqrt_sum_w2"),
        op: DerivedOp::Sqrt,
        factor: None,
        inputs: vec![Derivation::literal(
            "sum_gen_weights_sq",
            None,
            sum_w2,
            Some(input_note),
        )],
        note: Some(format!("sqrt(sum w_i^2); {n_eff_note}")),
        unit: None,
        value: libm::sqrt(sum_w2),
        symbol: Some("\\sqrt{\\sum w_i^2}".to_string()),
    }
}
