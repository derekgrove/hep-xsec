use serde::Serialize;

use crate::error::Result;
use crate::lock::LockFile;

/// Clean, fully-resolved `xsec-export/0` payload (zero unresolved grids).
#[derive(Debug, Clone, Serialize)]
pub struct ExportPayload {
    pub schema: String,
    pub lock_sha256: String,
    pub samples: Vec<ExportRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportRow {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    pub sqrt_s_tev: f64,
    pub xsec_pb: f64,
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

/// Export fully resolved exact samples from a `LockFile` to `xsec-export/0` JSON.
pub fn export_json(lock: &LockFile) -> Result<String> {
    let payload = build_export(lock)?;
    Ok(serde_json::to_string_pretty(&payload)?)
}

/// Export identical columns as comment-free CSV (directly readable by `RDataFrame::FromCSV` and `pandas`).
pub fn export_csv(lock: &LockFile) -> Result<String> {
    let payload = build_export(lock)?;
    let mut out = String::from(
        "name,dataset,sqrt_s_tev,xsec_pb,unc_down_rel,unc_up_rel,process,order,implied_k,refs\n",
    );
    for r in &payload.samples {
        use std::fmt::Write as _;
        let ds = r.dataset.as_deref().unwrap_or("");
        let dn = r.unc_down_rel.map(|v| format!("{v}")).unwrap_or_default();
        let up = r.unc_up_rel.map(|v| format!("{v}")).unwrap_or_default();
        let proc = r.process.as_deref().unwrap_or("");
        let ord = r.order.as_deref().unwrap_or("");
        let ik = r.implied_k.map(|v| format!("{v}")).unwrap_or_default();
        let refs = r.refs.join(";");
        let _ = writeln!(
            &mut out,
            "{},{},{},{},{},{},{},{},{},{}",
            r.name, ds, r.sqrt_s_tev, r.xsec_pb, dn, up, proc, ord, ik, refs
        );
    }
    Ok(out)
}

fn build_export(lock: &LockFile) -> Result<ExportPayload> {
    let mut samples = Vec::new();
    for s in lock.payload.samples.values() {
        let Some(xsec_pb) = s.xsec_pb else {
            continue;
        };
        let (unc_down_rel, unc_up_rel) = match &s.unc {
            Some(u) => {
                let t = u.total()?;
                (Some(t.down), Some(t.up))
            }
            None => (None, None),
        };
        samples.push(ExportRow {
            name: s.name.clone(),
            dataset: s.dataset.clone(),
            sqrt_s_tev: f64::from(s.sqrt_s_gev) / 1000.0,
            xsec_pb,
            unc_down_rel,
            unc_up_rel,
            process: s.process.clone(),
            order: s.order.as_ref().map(|o| o.label.clone()),
            implied_k: s.implied_k,
            refs: s.refs.clone(),
        });
    }
    Ok(ExportPayload {
        schema: "xsec-export/0".to_string(),
        lock_sha256: lock.lock_sha256.clone(),
        samples,
    })
}
