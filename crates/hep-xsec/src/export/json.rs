use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::lock::{LockFile, LockedSample, PackRegistry};
use crate::process::{EvalResult, SqrtSGeV};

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
/// deferred off-node grid samples (`xsec_pb == None`) are also evaluated against the
/// mounted packs so every sample is materialized cleanly.
pub fn build_export(lock: &LockFile, registry: Option<&PackRegistry>) -> Result<ExportPayload> {
    let mut samples = Vec::new();
    for s in lock.payload.samples.values() {
        let (xsec_pb, factors, implied_k, eval_unc) = if let Some(xs) = s.xsec_pb {
            let factors = s.factors.as_ref().map(|f| ExportFactors {
                sigma_pb: f.anchor_pb,
                br: f.br,
                filter_eff: f.filter_eff,
                multiplicity: f.multiplicity,
                k_factor: f.k_factor,
                k_ew: f.k_ew,
            });
            (xs, factors, s.implied_k, None)
        } else if let Some(reg) = registry {
            let Some(eval) = resolve_off_node_eval(s, reg)? else {
                continue;
            };
            let xs = eval.xsec.pb();
            let factors = Some(ExportFactors {
                sigma_pb: xs,
                br: 1.0,
                filter_eff: 1.0,
                multiplicity: 1.0,
                k_factor: 1.0,
                k_ew: 1.0,
            });
            let ik = s.implied_k.or_else(|| {
                s.generator_xsec_pb
                    .filter(|&g| g.is_finite() && g != 0.0)
                    .map(|g| xs / g)
            });
            (xs, factors, ik, Some(eval.unc))
        } else {
            continue;
        };

        let effective_unc = s.unc.as_ref().or(eval_unc.as_ref());
        let (unc_down_rel, unc_up_rel) = match effective_unc {
            Some(u) => {
                let t = u.total()?;
                (Some(t.down), Some(t.up))
            }
            None => (None, None),
        };

        samples.push(ExportRow {
            name: s.name.clone(),
            dataset: s.dataset.clone(),
            campaign: s.campaign.clone(),
            sqrt_s_tev: f64::from(s.sqrt_s_gev) / 1000.0,
            xsec_pb,
            factors,
            unc_down_rel,
            unc_up_rel,
            process: s.process.clone(),
            order: s.order.as_ref().map(|o| o.label.clone()),
            implied_k,
            refs: s.refs.clone(),
        });
    }

    Ok(ExportPayload {
        schema: "xsec-export/0".to_string(),
        lock_sha256: lock.lock_sha256.clone(),
        samples,
    })
}

/// Evaluate a deferred off-node sample against a [`PackRegistry`].
pub(crate) fn resolve_off_node_eval(
    sample: &LockedSample,
    registry: &PackRegistry,
) -> Result<Option<EvalResult>> {
    let Some(proc_ref) = &sample.process else {
        return Ok(None);
    };

    if let Some((canonical_id, edition)) = proc_ref.rsplit_once('@') {
        for pack in registry.mounted_packs() {
            if pack.edition == edition {
                if let Some(proc) = pack.processes.iter().find(|p| {
                    p.id.to_string() == canonical_id && p.sqrt_s.gev() == sample.sqrt_s_gev
                }) {
                    return Ok(Some(proc.evaluate(&sample.params)?));
                }
            }
        }
        let outcome = registry.lookup(
            canonical_id,
            SqrtSGeV::from_gev_unchecked(sample.sqrt_s_gev),
            &sample.params,
        )?;
        return Ok(Some(outcome.eval));
    }

    let outcome = registry.lookup(
        proc_ref,
        SqrtSGeV::from_gev_unchecked(sample.sqrt_s_gev),
        &sample.params,
    )?;
    Ok(Some(outcome.eval))
}

/// Export fully resolved exact samples from a [`LockFile`] to `xsec-export/0` JSON.
pub fn export_json(lock: &LockFile) -> Result<String> {
    let payload = build_export(lock, None)?;
    Ok(serde_json::to_string_pretty(&payload)?)
}

/// Export all samples (including off-node grid samples resolved via `registry`) to `xsec-export/0` JSON.
pub fn export_json_resolved(lock: &LockFile, registry: &PackRegistry) -> Result<String> {
    let payload = build_export(lock, Some(registry))?;
    Ok(serde_json::to_string_pretty(&payload)?)
}

/// Construct a deterministic short-hash filename `<prefix>-<short8>.<ext>` from `lock.lock_sha256`.
pub fn export_short_hash_filename(prefix: &str, ext: &str, lock: &LockFile) -> String {
    let short8: String = lock.lock_sha256.chars().take(8).collect();
    let clean_ext = ext.trim_start_matches('.');
    format!("{prefix}-{short8}.{clean_ext}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::{build_lock, LockOptions};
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
process = "lhc-higgs-wg:ggf"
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
}
