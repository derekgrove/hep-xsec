use std::borrow::Cow;
use std::fmt::Write as _;

use crate::error::Result;
use crate::export::json::{build_export, ExportPayload};
use crate::lock::{LockFile, PackRegistry};

const CSV_HEADER: &str = "name,dataset,sqrt_s_tev,xsec_pb,campaign,sigma_pb,br,filter_eff,multiplicity,k_factor,k_ew,unc_down_rel,unc_up_rel,process,order,implied_k,overridden,refs\n";

/// Export fully resolved exact samples as strictly comment-free RFC-4180 CSV
/// (directly readable by `RDataFrame::FromCSV` and `pandas`).
pub fn export_csv(lock: &LockFile) -> Result<String> {
    let payload = build_export(lock, None)?;
    Ok(format_csv(&payload))
}

/// Export all samples (including off-node grid samples resolved via `registry`) as comment-free CSV.
pub fn export_csv_resolved(lock: &LockFile, registry: &PackRegistry) -> Result<String> {
    let payload = build_export(lock, Some(registry))?;
    Ok(format_csv(&payload))
}

/// Export a verified [`crate::ledger::NormLedger`] as comment-free RFC-4180 CSV
/// (`sample,era,xsec_pb,lumi_inv_pb,sum_gen_weights,n_events_raw,lumi_weight,expected_yield,sum_gen_weights_sq,mc_stat_yield,mc_stat_rel`).
pub fn export_ledger_csv(ledger: &crate::ledger::NormLedger) -> Result<String> {
    ledger.verify_hash()?;
    let mut out = String::from(
        "sample,era,xsec_pb,lumi_inv_pb,sum_gen_weights,n_events_raw,lumi_weight,expected_yield,sum_gen_weights_sq,mc_stat_yield,mc_stat_rel\n",
    );
    for s in ledger.payload.samples.values() {
        let era = s.era.as_deref().or(s.campaign.as_deref()).unwrap_or("");
        let sum_w2 = s.sum_gen_weights_sq.map(format_csv_f64).unwrap_or_default();
        let mc_stat_yield = s.mc_stat_yield.map(format_csv_f64).unwrap_or_default();
        let mc_stat_rel = s.mc_stat_rel.map(format_csv_f64).unwrap_or_default();
        let _ = writeln!(
            &mut out,
            "{},{},{},{},{},{},{},{},{},{},{}",
            escape_csv_field(&s.name),
            escape_csv_field(era),
            format_csv_f64(s.xsec_pb),
            format_csv_f64(s.lumi_inv_pb),
            format_csv_f64(s.sum_gen_weights),
            s.n_events_raw,
            format_csv_f64(s.lumi_weight.weight()),
            format_csv_f64(s.expected_yield),
            sum_w2,
            mc_stat_yield,
            mc_stat_rel,
        );
    }
    Ok(out)
}

/// Format an `f64` for CSV so it ALWAYS contains `.` or `e`/`E` (e.g. `1.0`, `125.0`, NEVER `1`
/// or `125`), preventing ROOT `RDataFrame::FromCSV` from inferring `Long64_t` and truncating rows.
fn format_csv_f64(v: f64) -> String {
    let v = if v == 0.0 { 0.0 } else { v };
    let mut s = format!("{v}");
    if v.is_finite() && !s.contains('.') && !s.contains('e') && !s.contains('E') {
        s.push_str(".0");
    }
    s
}

fn format_csv(payload: &ExportPayload) -> String {
    let mut out = String::from(CSV_HEADER);
    for r in &payload.samples {
        let ds = r.dataset.as_deref().unwrap_or("");
        let camp = r.campaign.as_deref().unwrap_or("");
        let (sigma_pb, br, filter_eff, mult, k_fac, k_ew) = match &r.factors {
            Some(f) => (
                format_csv_f64(f.sigma_pb),
                format_csv_f64(f.br),
                format_csv_f64(f.filter_eff),
                format_csv_f64(f.multiplicity),
                format_csv_f64(f.k_factor),
                format_csv_f64(f.k_ew),
            ),
            None => (
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ),
        };
        let dn = r.unc_down_rel.map(format_csv_f64).unwrap_or_default();
        let up = r.unc_up_rel.map(format_csv_f64).unwrap_or_default();
        let proc = r.process.as_deref().unwrap_or("");
        let ord = r.order.as_deref().unwrap_or("");
        let ik = r.implied_k.map(format_csv_f64).unwrap_or_default();
        let ov = if r.overridden { "true" } else { "false" };
        let refs = r.refs.join(";");

        let _ = writeln!(
            &mut out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            escape_csv_field(&r.name),
            escape_csv_field(ds),
            format_csv_f64(r.sqrt_s_tev),
            format_csv_f64(r.xsec_pb),
            escape_csv_field(camp),
            sigma_pb,
            br,
            filter_eff,
            mult,
            k_fac,
            k_ew,
            dn,
            up,
            escape_csv_field(proc),
            escape_csv_field(ord),
            ik,
            ov,
            escape_csv_field(&refs),
        );
    }
    out
}

fn escape_csv_field(field: &str) -> Cow<'_, str> {
    if field.contains([',', '"', '\n', '\r']) || field.starts_with('#') {
        let mut escaped = String::with_capacity(field.len() + 2);
        escaped.push('"');
        for ch in field.chars() {
            if ch == '"' {
                escaped.push_str("\"\"");
            } else {
                escaped.push(ch);
            }
        }
        escaped.push('"');
        Cow::Owned(escaped)
    } else {
        Cow::Borrowed(field)
    }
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
