//! Comment-free CSV of locked samples and normalization ledgers.

use std::borrow::Cow;

use crate::error::Result;
use crate::export::json::{build_export, ExportFactors};
use crate::ledger::NormLedger;
use crate::lock::{LockFile, PackRegistry};
use crate::util::{csv_f64, csv_field};

const LOCK_HEADER: &str = "name,dataset,sqrt_s_tev,xsec_pb,campaign,sigma_pb,br,filter_eff,multiplicity,k_factor,k_ew,unc_down_rel,unc_up_rel,process,order,implied_k,overridden,refs\n";
const LEDGER_HEADER: &str = "sample,era,xsec_pb,lumi_inv_pb,sum_gen_weights,n_events_raw,lumi_weight,expected_yield,sum_gen_weights_sq,mc_stat_yield,mc_stat_rel\n";

/// Export fully resolved exact samples as strictly comment-free RFC-4180 CSV
/// (directly readable by `RDataFrame::FromCSV` and `pandas`).
pub fn export_csv(lock: &LockFile) -> Result<String> {
    lock_csv(lock, None)
}

/// Export all samples (including off-node grid samples resolved via `registry`) as comment-free CSV.
pub fn export_csv_resolved(lock: &LockFile, registry: &PackRegistry) -> Result<String> {
    lock_csv(lock, Some(registry))
}

fn lock_csv(lock: &LockFile, registry: Option<&PackRegistry>) -> Result<String> {
    let mut out = String::from(LOCK_HEADER);
    for row in build_export(lock, registry)?.samples {
        let factor = |value: fn(&ExportFactors) -> f64| number(row.factors.as_ref().map(value));
        let refs = row.refs.join(";");
        push_row(
            &mut out,
            &[
                csv_field(&row.name),
                text(row.dataset.as_ref()),
                number(Some(row.sqrt_s_tev)),
                number(Some(row.xsec_pb)),
                text(row.campaign.as_ref()),
                factor(|factors| factors.sigma_pb),
                factor(|factors| factors.br),
                factor(|factors| factors.filter_eff),
                factor(|factors| factors.multiplicity),
                factor(|factors| factors.k_factor),
                factor(|factors| factors.k_ew),
                number(row.unc_down_rel),
                number(row.unc_up_rel),
                text(row.process.as_ref()),
                text(row.order.as_ref()),
                number(row.implied_k),
                row.overridden.to_string().into(),
                csv_field(&refs),
            ],
        );
    }
    Ok(out)
}

/// Export a verified [`crate::ledger::NormLedger`] as comment-free RFC-4180 CSV
/// (`sample,era,xsec_pb,lumi_inv_pb,sum_gen_weights,n_events_raw,lumi_weight,expected_yield,sum_gen_weights_sq,mc_stat_yield,mc_stat_rel`).
pub fn export_ledger_csv(ledger: &NormLedger) -> Result<String> {
    ledger.verify_hash()?;
    let mut out = String::from(LEDGER_HEADER);
    for sample in ledger.payload.samples.values() {
        push_row(
            &mut out,
            &[
                csv_field(&sample.name),
                text(sample.era.as_ref().or(sample.campaign.as_ref())),
                number(Some(sample.xsec_pb)),
                number(Some(sample.lumi_inv_pb)),
                number(Some(sample.sum_gen_weights)),
                sample.n_events_raw.to_string().into(),
                number(Some(sample.lumi_weight.weight())),
                number(Some(sample.expected_yield)),
                number(sample.sum_gen_weights_sq),
                number(sample.mc_stat_yield),
                number(sample.mc_stat_rel),
            ],
        );
    }
    Ok(out)
}

fn number(value: Option<f64>) -> Cow<'static, str> {
    value.map(csv_f64).unwrap_or_default().into()
}

fn text(value: Option<&String>) -> Cow<'_, str> {
    csv_field(value.map_or("", String::as_str))
}

fn push_row(out: &mut String, fields: &[Cow<'_, str>]) {
    out.push_str(&fields.join(","));
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::{LockPayload, LockedSample};
    use std::collections::BTreeMap;

    #[test]
    fn csv_is_comment_free_rfc4180_escaped_and_formats_whole_floats() {
        let mut samples = BTreeMap::new();
        samples.insert(
            "Sample,With\"Quote".to_string(),
            LockedSample {
                name: "Sample,With\"Quote".to_string(),
                dataset: Some("/DS/A,B/NANOAODSIM".to_string()),
                campaign: Some("Run3,2022".to_string()),
                sqrt_s_gev: 13000,
                process: None,
                order: None,
                exact_node: true,
                signed: false,
                params: BTreeMap::new(),
                xsec_pb: Some(125.0),
                generator_xsec_pb: Some(125.0),
                factors: None,
                deferred_recipe: None,
                deferred_brackets: None,
                terms: Vec::new(),
                implied_k: Some(1.0),
                unc: None,
                overridden: false,
                override_reason: None,
                refs: vec!["RefA".into(), "Ref,B".into()],
            },
        );
        let lock = LockFile::from_payload(LockPayload {
            schema: "xsec-lock/0".to_string(),
            packs: BTreeMap::new(),
            samples,
            sources: BTreeMap::new(),
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        let csv = export_csv(&lock).unwrap();
        assert!(csv.starts_with("name,dataset,sqrt_s_tev,xsec_pb,campaign,sigma_pb,br,filter_eff,multiplicity,k_factor,k_ew,unc_down_rel,unc_up_rel,process,order,implied_k,overridden,refs\n"));
        assert!(!csv.lines().any(|l| l.trim_start().starts_with('#')));
        let data_line = csv.lines().nth(1).unwrap();
        // Whole numbers 13.0, 125.0, 1.0 MUST include `.0` for ROOT RDataFrame::FromCSV safety!
        assert!(data_line.starts_with(
            "\"Sample,With\"\"Quote\",\"/DS/A,B/NANOAODSIM\",13.0,125.0,\"Run3,2022\""
        ));
        assert!(data_line.contains(",1.0,false,"));
        assert!(data_line.ends_with("\"RefA;Ref,B\""));
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn csv_resolved_materializes_off_node_samples() {
        let reg = crate::bundled_registry().unwrap();
        let manifest = crate::sample::AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6
[[sample]]
name = "ggF_interp"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
generator = { xsec_pb = 52.2, source = "genxsec", matching = "none" }
"#,
        )
        .unwrap();
        let res =
            crate::lock::build_lock(&manifest, &reg, crate::lock::LockOptions::default()).unwrap();
        let csv_exact = export_csv(&res.lock).unwrap();
        assert_eq!(csv_exact.lines().count(), 1); // header only

        let csv_res = export_csv_resolved(&res.lock, &reg).unwrap();
        assert_eq!(csv_res.lines().count(), 2);
        assert!(csv_res
            .lines()
            .nth(1)
            .unwrap()
            .starts_with("ggF_interp,,13.6,52."));
    }

    #[test]
    fn ledger_csv_includes_mc_stat_columns_when_present_and_empty_when_absent() {
        use crate::ledger::{LedgerSample, LumiWeight, NormLedger, NormLedgerPayload};

        let mut samples = BTreeMap::new();
        samples.insert(
            "WithStat".to_string(),
            LedgerSample {
                name: "WithStat".into(),
                dataset: None,
                era: Some("2022EE".into()),
                campaign: None,
                sqrt_s_gev: 13600,
                process: None,
                params: BTreeMap::new(),
                xsec_pb: 10.0,
                lumi_inv_pb: 1000.0,
                sum_gen_weights: 10_000.0,
                n_events_raw: 10_000,
                f_neg: None,
                n_eff: Some(10_000.0),
                sum_gen_weights_sq: Some(10_000.0),
                mc_stat_yield: Some(100.0),
                mc_stat_rel: Some(0.01),
                input_digest: Some("a".repeat(64)),
                lumi_weight: LumiWeight::new(1.0).unwrap(),
                expected_yield: 10_000.0,
                signed: false,
                signed_norm_policy: None,
                unc: None,
                total_yield_shift: None,
                component_yield_shifts: BTreeMap::new(),
                refs: Vec::new(),
            },
        );
        samples.insert(
            "WithoutStat".to_string(),
            LedgerSample {
                name: "WithoutStat".into(),
                dataset: None,
                era: Some("2022".into()),
                campaign: None,
                sqrt_s_gev: 13600,
                process: None,
                params: BTreeMap::new(),
                xsec_pb: 5.0,
                lumi_inv_pb: 1000.0,
                sum_gen_weights: 5_000.0,
                n_events_raw: 5_000,
                f_neg: None,
                n_eff: None,
                sum_gen_weights_sq: None,
                mc_stat_yield: None,
                mc_stat_rel: None,
                input_digest: None,
                lumi_weight: LumiWeight::new(1.0).unwrap(),
                expected_yield: 5_000.0,
                signed: false,
                signed_norm_policy: None,
                unc: None,
                total_yield_shift: None,
                component_yield_shifts: BTreeMap::new(),
                refs: Vec::new(),
            },
        );
        let ledger = NormLedger::from_payload(NormLedgerPayload {
            schema: "xsec-ledger/0".into(),
            lock_sha256: "b".repeat(64),
            packs: BTreeMap::new(),
            eras_inv_pb: BTreeMap::from([("2022".into(), 1000.0), ("2022EE".into(), 1000.0)]),
            samples,
            total_expected_yield: 15_000.0,
            total_mc_stat_yield: None,
            correlated_yield_shifts: BTreeMap::new(),
            total_correlated_yield_shift: None,
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        let csv = export_ledger_csv(&ledger).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "sample,era,xsec_pb,lumi_inv_pb,sum_gen_weights,n_events_raw,lumi_weight,expected_yield,sum_gen_weights_sq,mc_stat_yield,mc_stat_rel"
        );
        // Sorted by sample name: WithStat, WithoutStat.
        assert_eq!(
            lines[1],
            "WithStat,2022EE,10.0,1000.0,10000.0,10000,1.0,10000.0,10000.0,100.0,0.01"
        );
        assert_eq!(
            lines[2],
            "WithoutStat,2022,5.0,1000.0,5000.0,5000,1.0,5000.0,,,"
        );
    }
}
