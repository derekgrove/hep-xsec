use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::{Result, XsecError};
use crate::lock::{
    check_br_literal, check_scalar_factor, resolve_pinned_process_strict, LockFile, LockedFactors,
    LockedSample, PackRegistry,
};
use crate::sample::BrTerm;
use crate::unc::{combine_repeated_brs, TheoryUnc};
use crate::util::short_hash;

/// Exact multiplicative factor decomposition recorded for an exported sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExportFactors {
    pub sigma_pb: f64,
    pub br: f64,
    pub filter_eff: f64,
    pub multiplicity: f64,
    pub k_factor: f64,
    pub k_ew: f64,
}

impl From<&LockedFactors> for ExportFactors {
    fn from(locked: &LockedFactors) -> Self {
        Self {
            sigma_pb: locked.anchor_pb,
            br: locked.br,
            filter_eff: locked.filter_eff,
            multiplicity: locked.multiplicity,
            k_factor: locked.k_factor,
            k_ew: locked.k_ew,
        }
    }
}

/// One fully resolved sample row inside an `xsec-export/0` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExportRow {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    pub sqrt_s_tev: f64,
    pub xsec_pb: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub factors: Option<ExportFactors>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unc_down_rel: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unc_up_rel: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implied_k: Option<f64>,
    #[serde(default)]
    pub overridden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_reason: Option<String>,
    pub refs: Vec<String>,
}

/// Clean, fully-resolved `xsec-export/0` payload (zero unresolved grids).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExportPayload {
    pub schema: String,
    pub lock_sha256: String,
    pub samples: Vec<ExportRow>,
}

/// Build an `xsec-export/0` payload from a [`LockFile`].
///
/// Exact samples are exported directly from the lockfile. When `registry` is `Some`,
/// EVERY pack edition and content SHA-256 pinned in `lock.payload.packs` is verified
/// against `registry` before evaluating deferred off-node grid samples (`xsec_pb == None`).
pub fn build_export(lock: &LockFile, registry: Option<&PackRegistry>) -> Result<ExportPayload> {
    if let Some(reg) = registry {
        lock.verify_lock_packs(reg)?;
    }

    let mut samples = Vec::new();
    for s in lock.payload.samples.values() {
        let resolved = match registry {
            Some(reg) if s.xsec_pb.is_none() && !s.overridden => resolve_off_node_sample(s, reg)?,
            _ => None,
        };
        let (xsec_pb, factors, implied_k) = match (&resolved, s.xsec_pb) {
            (Some(r), _) => (r.xsec_pb, Some(&r.factors), r.implied_k),
            // An override replaces the product, so its factors would disagree with `xsec_pb`.
            (None, Some(xsec_pb)) => {
                let factors = s.factors.as_ref().filter(|_| !s.overridden);
                (xsec_pb, factors, s.implied_k)
            }
            (None, None) => continue,
        };
        let unc = s
            .unc
            .as_ref()
            .or(resolved.as_ref().and_then(|r| r.unc.as_ref()))
            .map(TheoryUnc::total)
            .transpose()?;

        samples.push(ExportRow {
            name: s.name.clone(),
            dataset: s.dataset.clone(),
            campaign: s.campaign.clone(),
            sqrt_s_tev: f64::from(s.sqrt_s_gev) / 1000.0,
            xsec_pb,
            factors: factors.map(ExportFactors::from),
            unc_down_rel: unc.map(|total| total.down),
            unc_up_rel: unc.map(|total| total.up),
            process: s.process.clone(),
            order: s.order.as_ref().map(|o| o.label.clone()),
            implied_k,
            overridden: s.overridden,
            override_reason: s.override_reason.clone(),
            refs: s.refs.clone(),
        });
    }

    Ok(ExportPayload {
        schema: "xsec-export/0".to_string(),
        lock_sha256: lock.lock_sha256.clone(),
        samples,
    })
}

pub(crate) struct ResolvedOffNode {
    pub xsec_pb: f64,
    pub factors: LockedFactors,
    pub unc: Option<TheoryUnc>,
    pub implied_k: Option<f64>,
}

/// Evaluate a deferred off-node sample against a [`PackRegistry`], applying its full
/// [`crate::lock::DeferredRecipe`] (branching ratios with linear self-correlation on repeated
/// refs, `filter_eff`, `multiplicity`, `k_factor`, `k_ew`) and combining anchor + BR uncertainties.
pub(crate) fn resolve_off_node_sample(
    sample: &LockedSample,
    registry: &PackRegistry,
) -> Result<Option<ResolvedOffNode>> {
    let (anchor_pb, anchor_unc) = if let Some(reference) = &sample.process {
        let (_, process) = resolve_pinned_process_strict(reference, sample.sqrt_s_gev, registry)?;
        let eval = process.evaluate(&process.select_params(&sample.params))?;
        (eval.xsec.pb(), Some(eval.unc))
    } else if let Some(generator_pb) = sample.generator_xsec_pb {
        (generator_pb, None)
    } else {
        return Ok(None);
    };

    let mut factors = LockedFactors {
        anchor_pb,
        br: 1.0,
        filter_eff: 1.0,
        multiplicity: 1.0,
        k_factor: 1.0,
        k_ew: 1.0,
    };
    let mut br_uncs: BTreeMap<String, (TheoryUnc, usize)> = BTreeMap::new();
    if let Some(recipe) = &sample.deferred_recipe {
        for term in &recipe.br {
            match term {
                BrTerm::Ref(reference) => {
                    let (pack, br) = registry.resolve_br(reference)?;
                    let (value, unc) = br.evaluate(&sample.params)?;
                    factors.br *= value;
                    br_uncs
                        .entry(format!("{}@{}", br.id, pack.edition))
                        .and_modify(|(_, count)| *count += 1)
                        .or_insert((unc, 1));
                }
                BrTerm::Literal(literal) => factors.br *= check_br_literal(literal.value)?,
            }
        }
        for (field, value) in recipe.scalars() {
            check_scalar_factor(field, value)?;
        }
        factors.filter_eff = recipe.filter_eff;
        factors.multiplicity = recipe.multiplicity;
        factors.k_factor = recipe.k_factor;
        factors.k_ew = recipe.k_ew;
    }

    let xsec_pb = anchor_pb
        * factors.br
        * factors.filter_eff
        * factors.multiplicity
        * factors.k_factor
        * factors.k_ew;
    if !xsec_pb.is_finite() {
        return Err(XsecError::value(
            "xsec_pb",
            xsec_pb,
            "resolved effective cross section must be finite",
        ));
    }
    let unc = combine_repeated_brs(sample.process.as_deref(), anchor_unc.as_ref(), br_uncs)?;
    let implied_k = sample.implied_k.or_else(|| {
        let generator_pb = sample.generator_xsec_pb?;
        (generator_pb.is_finite() && generator_pb != 0.0).then(|| xsec_pb / generator_pb)
    });
    Ok(Some(ResolvedOffNode {
        xsec_pb,
        factors,
        unc,
        implied_k,
    }))
}

/// Export fully resolved exact samples from a [`LockFile`] to `xsec-export/0` JSON.
pub fn export_json(lock: &LockFile) -> Result<String> {
    Ok(serde_json::to_string_pretty(&build_export(lock, None)?)?)
}

/// Export all samples (including off-node grid samples resolved via `registry`) to `xsec-export/0` JSON.
pub fn export_json_resolved(lock: &LockFile, registry: &PackRegistry) -> Result<String> {
    Ok(serde_json::to_string_pretty(&build_export(
        lock,
        Some(registry),
    )?)?)
}

/// Export a verified [`crate::ledger::NormLedger`] as pretty-printed canonical JSON.
pub fn export_ledger_json(ledger: &crate::ledger::NormLedger) -> Result<String> {
    ledger.verify_hash()?;
    ledger.to_pretty_json()
}

/// Construct a deterministic short-hash filename `<prefix>-<short8>.<ext>` from `lock.lock_sha256`.
pub fn export_short_hash_filename(prefix: &str, ext: &str, lock: &LockFile) -> String {
    let hash = short_hash(&lock.lock_sha256);
    let ext = ext.trim_start_matches('.');
    format!("{prefix}-{hash}.{ext}")
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "bundled-packs")]
    use super::*;
    #[cfg(feature = "bundled-packs")]
    use crate::lock::{build_lock, LockOptions};
    #[cfg(feature = "bundled-packs")]
    use crate::sample::AnalysisManifest;

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn build_export_resolves_exact_and_off_node_samples() {
        let reg = crate::bundled_registry().unwrap();
        let manifest = AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_exact"
campaign = "Summer22EE"
process = "lhc-top:ttbar"
br = ["pdg-br:w_to_lnu", "pdg-br:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "ggF_offnode"
campaign = "Summer22EE"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
generator = { xsec_pb = 52.2, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();

        let res = build_lock(&manifest, &reg, LockOptions::default()).unwrap();
        assert!(!res.lock.payload.samples["ggF_offnode"].exact_node);
        assert!(res.lock.payload.samples["ggF_offnode"].xsec_pb.is_none());

        // Without registry: only exact sample is emitted.
        let p_exact = build_export(&res.lock, None).unwrap();
        assert_eq!(p_exact.schema, "xsec-export/0");
        assert_eq!(p_exact.samples.len(), 1);
        assert_eq!(p_exact.samples[0].name, "TT_exact");
        assert_eq!(p_exact.samples[0].campaign.as_deref(), Some("Summer22EE"));
        assert!(!p_exact.samples[0].overridden);
        let f = p_exact.samples[0].factors.as_ref().unwrap();
        assert!((f.sigma_pb - 923.6).abs() < 1e-12);
        assert!((f.br - (0.3258 * 0.3258)).abs() < 1e-12);

        // With registry: off-node sample is also resolved cleanly.
        let json_resolved = export_json_resolved(&res.lock, &reg).unwrap();
        let p_res: ExportPayload = serde_json::from_str(&json_resolved).unwrap();
        assert_eq!(p_res.samples.len(), 2);
        let ggf = p_res
            .samples
            .iter()
            .find(|r| r.name == "ggF_offnode")
            .unwrap();
        // Interpolated linearly halfway between 52.23 (125.00) and 52.17 (125.09) -> ~52.20 pb.
        assert!((ggf.xsec_pb - 52.20).abs() < 0.01);
        assert!(ggf.implied_k.is_some());

        let fname = export_short_hash_filename("xsec", "json", &res.lock);
        assert!(fname.starts_with("xsec-"));
        assert!(fname.ends_with(".json"));
        assert_eq!(fname.len(), "xsec-".len() + 8 + ".json".len());
    }

    #[test]
    fn export_ledger_json_includes_mc_stat_and_input_digest_when_present() {
        use crate::ledger::{LedgerSample, LumiWeight, NormLedger, NormLedgerPayload};

        let digest = crate::ledger::compute_input_digest(&["file_b.root", "file_a.root"]);
        let mut samples = std::collections::BTreeMap::new();
        samples.insert(
            "TT_22EE".to_string(),
            LedgerSample {
                name: "TT_22EE".into(),
                dataset: None,
                era: Some("2022EE".into()),
                campaign: Some("Summer22EE".into()),
                sqrt_s_gev: 13600,
                process: None,
                params: std::collections::BTreeMap::new(),
                xsec_pb: 10.0,
                lumi_inv_pb: 1000.0,
                sum_gen_weights: 10_000.0,
                n_events_raw: 10_000,
                f_neg: None,
                n_eff: Some(10_000.0),
                sum_gen_weights_sq: Some(10_000.0),
                mc_stat_yield: Some(100.0),
                mc_stat_rel: Some(0.01),
                input_digest: Some(digest.clone()),
                lumi_weight: LumiWeight::new(1.0).unwrap(),
                expected_yield: 10_000.0,
                signed: false,
                signed_norm_policy: None,
                unc: None,
                total_yield_shift: None,
                component_yield_shifts: std::collections::BTreeMap::new(),
                refs: Vec::new(),
            },
        );
        let ledger = NormLedger::from_payload(NormLedgerPayload {
            schema: "xsec-ledger/0".into(),
            lock_sha256: "e".repeat(64),
            packs: std::collections::BTreeMap::new(),
            eras_inv_pb: std::collections::BTreeMap::from([("2022EE".into(), 1000.0)]),
            samples,
            total_expected_yield: 10_000.0,
            total_mc_stat_yield: Some(100.0),
            correlated_yield_shifts: std::collections::BTreeMap::new(),
            total_correlated_yield_shift: None,
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        let json_str = super::export_ledger_json(&ledger).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["payload"]["total_mc_stat_yield"], 100.0);
        let s = &val["payload"]["samples"]["TT_22EE"];
        assert_eq!(s["sum_gen_weights_sq"], 10_000.0);
        assert_eq!(s["mc_stat_yield"], 100.0);
        assert_eq!(s["mc_stat_rel"], 0.01);
        assert_eq!(s["input_digest"], digest);
    }
}
