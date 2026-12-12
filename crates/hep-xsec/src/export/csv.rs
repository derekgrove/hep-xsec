use std::borrow::Cow;
use std::fmt::Write as _;

use crate::error::Result;
use crate::export::json::{build_export, ExportPayload};
use crate::lock::{LockFile, PackRegistry};

const CSV_HEADER: &str = "name,dataset,sqrt_s_tev,xsec_pb,campaign,sigma_pb,br,filter_eff,multiplicity,k_factor,k_ew,unc_down_rel,unc_up_rel,process,order,implied_k,refs\n";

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

fn format_csv(payload: &ExportPayload) -> String {
    let mut out = String::from(CSV_HEADER);
    for r in &payload.samples {
        let ds = r.dataset.as_deref().unwrap_or("");
        let camp = r.campaign.as_deref().unwrap_or("");
        let (sigma_pb, br, filter_eff, mult, k_fac, k_ew) = match &r.factors {
            Some(f) => (
                format!("{}", f.sigma_pb),
                format!("{}", f.br),
                format!("{}", f.filter_eff),
                format!("{}", f.multiplicity),
                format!("{}", f.k_factor),
                format!("{}", f.k_ew),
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
        let dn = r.unc_down_rel.map(|v| format!("{v}")).unwrap_or_default();
        let up = r.unc_up_rel.map(|v| format!("{v}")).unwrap_or_default();
        let proc = r.process.as_deref().unwrap_or("");
        let ord = r.order.as_deref().unwrap_or("");
        let ik = r.implied_k.map(|v| format!("{v}")).unwrap_or_default();
        let refs = r.refs.join(";");

        let _ = writeln!(
            &mut out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            escape_csv_field(&r.name),
            escape_csv_field(ds),
            r.sqrt_s_tev,
            r.xsec_pb,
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
    fn csv_is_comment_free_and_rfc4180_escaped() {
        let mut samples = BTreeMap::new();
        samples.insert(
            "Sample,With\"Quote".to_string(),
            LockedSample {
                name: "Sample,With\"Quote".to_string(),
                dataset: Some("/DS/A,B/NANOAODSIM".to_string()),
                campaign: Some("Run3,2022".to_string()),
                sqrt_s_gev: 13600,
                process: None,
                order: None,
                exact_node: true,
                params: BTreeMap::new(),
                xsec_pb: Some(12.5),
                generator_xsec_pb: Some(12.5),
                factors: None,
                deferred_recipe: None,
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
        assert!(csv.starts_with("name,dataset,sqrt_s_tev,xsec_pb,campaign,sigma_pb,br,filter_eff,multiplicity,k_factor,k_ew,unc_down_rel,unc_up_rel,process,order,implied_k,refs\n"));
        assert!(!csv.lines().any(|l| l.trim_start().starts_with('#')));
        let data_line = csv.lines().nth(1).unwrap();
        assert!(data_line.starts_with(
            "\"Sample,With\"\"Quote\",\"/DS/A,B/NANOAODSIM\",13.6,12.5,\"Run3,2022\""
        ));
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
process = "lhc-higgs-wg:ggf"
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
}
