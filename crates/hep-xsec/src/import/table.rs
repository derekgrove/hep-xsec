//! Checks for existing flat CSV/JSON cross-section tables, with or without a lock to compare to.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::error::Result;
use crate::sample::LintLevel;
use crate::units::XsecUnit;

mod audit;
mod family;
mod parse;

pub use audit::{
    audit_table_against_lock, audit_table_against_lock_full, audit_table_against_lock_resolved,
    TableAuditReport, TableAuditRow, TableAuditStatus,
};

use family::binned_family;
use parse::{parse_table, RowProblem};

/// Upper magnitude sanity bound in `pb` (`100 mb = 1e11 pb`, approximate total pp inelastic xsec).
const MAX_PLAUSIBLE_XSEC_PB: f64 = 1.0e11;
/// Lower magnitude sanity bound in `pb` (`1e-12 pb = 1e-9 fb`).
const MIN_PLAUSIBLE_XSEC_PB: f64 = 1.0e-12;

/// Input serialization format for zero-migration existing cross-section tables.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TableFormat {
    Auto,
    Csv,
    Json,
}

/// One parsed row from an existing flat CSV or JSON cross-section table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableRow {
    pub name: String,
    pub xsec_pb: Option<f64>,
    pub raw_value: String,
    pub unit: XsecUnit,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unc_down_rel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unc_up_rel: Option<f64>,
    pub line: usize,
}

/// One diagnostic finding produced by [`check_table_str`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableFinding {
    pub severity: LintLevel,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row: Option<String>,
    pub message: String,
}

/// Aggregated result of checking an existing flat CSV/JSON cross-section table without a manifest.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableCheckReport {
    pub rows: Vec<TableRow>,
    pub findings: Vec<TableFinding>,
}

impl TableCheckReport {
    /// Returns `true` if any finding has severity [`LintLevel::Deny`].
    pub fn has_errors(&self) -> bool {
        self.count(LintLevel::Deny) > 0
    }

    fn count(&self, severity: LintLevel) -> usize {
        let matching = self.findings.iter().filter(|f| f.severity == severity);
        matching.count()
    }

    /// Format a concise human-readable text report.
    pub fn to_text(&self) -> String {
        let mut out = format!(
            "Checked {} row(s): {} error(s), {} warning(s)\n",
            self.rows.len(),
            self.count(LintLevel::Deny),
            self.count(LintLevel::Warn)
        );
        for finding in &self.findings {
            let severity = match finding.severity {
                LintLevel::Deny => "ERROR",
                LintLevel::Warn => "WARN",
                LintLevel::Info => "INFO",
                LintLevel::Allow => "ALLOW",
            };
            let row = finding.row.as_ref();
            let row = row.map_or(String::new(), |row| format!(" ({row})"));
            let _ = writeln!(
                out,
                "[{severity}] {}{row}: {}",
                finding.code, finding.message
            );
        }
        out
    }

    /// Serialize this check report as pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    fn push(&mut self, severity: LintLevel, code: &str, row: &str, message: String) {
        self.findings.push(TableFinding {
            severity,
            code: code.to_string(),
            row: Some(row.to_string()),
            message,
        });
    }

    /// Report a row that could not be read cleanly or whose cross section is not credible.
    fn check_value(&mut self, row: &TableRow, problem: Option<RowProblem>) {
        let TableRow {
            name,
            raw_value,
            line,
            ..
        } = row;
        match (problem, row.xsec_pb) {
            (Some(RowProblem::ColumnCount { found, expected }), _) => self.push(
                LintLevel::Deny,
                "TBL_COLUMN_COUNT_MISMATCH",
                name,
                format!("CSV row at line {line} has {found} column(s), expected {expected} (possible unquoted comma thousands/decimal separator; raw '{raw_value}')"),
            ),
            (Some(RowProblem::UnitConflict { inline, column }), _) => self.push(
                LintLevel::Deny,
                "XS011",
                name,
                format!("conflicting units at line/entry {line}: inline cell unit '{inline}' disagrees with explicit unit column '{column}' (raw '{raw_value}')"),
            ),
            (None, None) => self.push(
                LintLevel::Deny,
                "XS001",
                name,
                format!("unparseable or non-finite cross section '{raw_value}' at line/entry {line}"),
            ),
            (None, Some(xsec_pb)) if !xsec_pb.is_finite() || xsec_pb <= 0.0 => self.push(
                LintLevel::Deny,
                "XS001",
                name,
                format!("non-positive or non-finite cross section {xsec_pb} pb (raw '{raw_value}') at line/entry {line}"),
            ),
            (None, Some(xsec_pb)) if xsec_pb > MAX_PLAUSIBLE_XSEC_PB => self.push(
                LintLevel::Warn,
                "XS011",
                name,
                format!("cross section {xsec_pb:.4e} pb exceeds plausible LHC total pp scale ({MAX_PLAUSIBLE_XSEC_PB:.0e} pb); check units"),
            ),
            (None, Some(xsec_pb)) if xsec_pb < MIN_PLAUSIBLE_XSEC_PB => self.push(
                LintLevel::Warn,
                "XS011",
                name,
                format!("cross section {xsec_pb:.4e} pb is below {MIN_PLAUSIBLE_XSEC_PB:.0e} pb; check units (pb vs mb/nb slip?)"),
            ),
            (None, Some(_)) => {}
        }
    }

    /// Warn (`XS013`) where a cross section rises along an automatically recognized binned family.
    fn check_families(&mut self) {
        let mut families: BTreeMap<String, Vec<(f64, &str, f64)>> = BTreeMap::new();
        for row in &self.rows {
            let Some(xsec_pb) = row.xsec_pb.filter(|v| v.is_finite() && *v > 0.0) else {
                continue;
            };
            if let Some((family, bin)) = binned_family(&row.name) {
                families
                    .entry(family)
                    .or_default()
                    .push((bin, &row.name, xsec_pb));
            }
        }

        let mut spikes = Vec::new();
        for (family, mut members) in families {
            members.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(b.1)));
            // Duplicate sample names share a bin; compare only the first of them.
            members.dedup_by(|next, kept| (kept.0 - next.0).abs() <= 1e-12);
            for pair in members.windows(2) {
                let [(x0, name0, pb0), (x1, name1, pb1)] = *pair else {
                    continue;
                };
                if pb1 > pb0 {
                    let message = format!(
                        "binned family '{family}' monotonicity spike: '{name0}' ({x0} -> {pb0} pb) followed by '{name1}' ({x1} -> {pb1} pb, ratio {:.3}x)",
                        pb1 / pb0
                    );
                    spikes.push((name1.to_string(), message));
                }
            }
        }
        for (name, message) in spikes {
            self.push(LintLevel::Warn, "XS013", &name, message);
        }
    }
}

/// Check an existing flat CSV or JSON cross-section table for common bugs without requiring an
/// `xsec.toml` manifest:
/// 1. `0.0`, negative, NaN/Inf, or unparseable cross sections (`XS001`, Deny),
/// 2. Duplicate sample keys (`TBL_DUPLICATE_KEY`, Deny),
/// 3. Unphysical / unit-outlier magnitudes (`> 1e11 pb` or `< 1e-12 pb`, `XS011`, Warn),
/// 4. Automatic HT/pT/mass binned-family monotonicity spikes (`XS013`, Warn).
pub fn check_table_str(input: &str, format: TableFormat) -> Result<TableCheckReport> {
    let mut report = TableCheckReport {
        rows: Vec::new(),
        findings: Vec::new(),
    };
    let mut first_seen: BTreeMap<String, usize> = BTreeMap::new();
    for (row, problem) in parse_table(input, format)? {
        let first_line = *first_seen.entry(row.name.clone()).or_insert(row.line);
        if first_line != row.line {
            report.push(
                LintLevel::Deny,
                "TBL_DUPLICATE_KEY",
                &row.name,
                format!(
                    "duplicate sample key '{}' at line/entry {} (first seen at {first_line})",
                    row.name, row.line
                ),
            );
        }
        report.check_value(&row, problem);
        report.rows.push(row);
    }
    report.check_families();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::{build_lock, LockOptions};
    use crate::sample::AnalysisManifest;

    const SYNTH_CSV: &str = include_str!("../../tests/fixtures/table_synthetic_qcdb.csv");
    const SYNTH_JSON: &str = include_str!("../../tests/fixtures/table_synthetic_samples.json");

    #[test]
    fn check_csv_catches_all_four_bug_classes_including_qcdb_spike() {
        let rep = check_table_str(SYNTH_CSV, TableFormat::Auto).expect("CSV parses cleanly");
        assert_eq!(rep.rows.len(), 11);
        assert!(rep.has_errors());

        // 1. XS001 catches 0.0, negative (-1.25), and NaN.
        let xs001_rows: Vec<&str> = rep
            .findings
            .iter()
            .filter(|f| f.code == "XS001" && f.severity == LintLevel::Deny)
            .filter_map(|f| f.row.as_deref())
            .collect();
        assert!(xs001_rows.contains(&"SynthZeroSample"));
        assert!(xs001_rows.contains(&"SynthNegSample"));
        assert!(xs001_rows.contains(&"SynthNaNSample"));

        // 2. TBL_DUPLICATE_KEY catches duplicate TTto2L2Nu_22EE.
        let dup = rep
            .findings
            .iter()
            .find(|f| f.code == "TBL_DUPLICATE_KEY")
            .expect("duplicate key caught");
        assert_eq!(dup.severity, LintLevel::Deny);
        assert_eq!(dup.row.as_deref(), Some("TTto2L2Nu_22EE"));

        // 3. XS011 catches > 1e11 pb and < 1e-12 pb unit outliers (and does NOT false-fire on 0.0!).
        let xs011_rows: Vec<&str> = rep
            .findings
            .iter()
            .filter(|f| f.code == "XS011" && f.severity == LintLevel::Warn)
            .filter_map(|f| f.row.as_deref())
            .collect();
        assert_eq!(xs011_rows.len(), 2);
        assert!(xs011_rows.contains(&"SynthHugeUnitSlip"));
        assert!(xs011_rows.contains(&"SynthTinyUnitSlip"));

        // 4. XS013 automatically catches QCDB_HT-1500to2000 = 4729 spike without a manifest!
        let spike = rep
            .findings
            .iter()
            .find(|f| f.code == "XS013")
            .expect("QCDB HT spike caught automatically");
        assert_eq!(spike.severity, LintLevel::Warn);
        assert_eq!(spike.row.as_deref(), Some("QCDB_HT-1500to2000"));

        // Unit conversion from fb -> pb verified (1500 fb == 1.5 pb) and percent unc (2% == 0.02).
        let fb_row = rep.rows.iter().find(|r| r.name == "SynthFbSample").unwrap();
        assert_eq!(fb_row.unit, XsecUnit::Fb);
        assert!((fb_row.xsec_pb.unwrap() - 1.5).abs() < 1e-12);
        assert!((fb_row.unc_down_rel.unwrap() - 0.02).abs() < 1e-12);

        // Text and JSON serialization work cleanly.
        let txt = rep.to_text();
        assert!(txt.contains("XS013"));
        assert!(txt.contains("QCDB_HT-1500to2000"));
        let js = rep.to_json_pretty().unwrap();
        assert!(js.contains("TBL_DUPLICATE_KEY"));
    }

    #[test]
    fn check_json_map_and_array_and_duplicate_keys() {
        let rep = check_table_str(SYNTH_JSON, TableFormat::Auto).unwrap();
        assert_eq!(rep.rows.len(), 4);
        assert!(rep.has_errors());
        assert!(rep
            .findings
            .iter()
            .any(|f| f.code == "XS001" && f.row.as_deref() == Some("SynthBroken")));

        let fb_row = rep
            .rows
            .iter()
            .find(|r| r.name == "SynthExtraSample")
            .unwrap();
        assert!((fb_row.xsec_pb.unwrap() - 2.5).abs() < 1e-12);

        // Duplicate keys in JSON object map are preserved and caught!
        let dup_json = r#"{ "SampleA": 12.0, "SampleA": 15.0 }"#;
        let dup_rep = check_table_str(dup_json, TableFormat::Json).unwrap();
        assert!(dup_rep
            .findings
            .iter()
            .any(|f| f.code == "TBL_DUPLICATE_KEY"));

        // Array-of-objects with mass-binned spike also caught!
        let arr_json = r#"[
            { "sample": "Gluino_M-1000", "cross_section": 0.325 },
            { "sample": "Gluino_M-1200", "cross_section": 0.085 },
            { "sample": "Gluino_M-1400", "cross_section": 0.990 },
            { "sample": "Gluino_M-1600", "cross_section": 0.008 }
        ]"#;
        let arr_rep = check_table_str(arr_json, TableFormat::Auto).unwrap();
        assert!(!arr_rep.has_errors());
        assert!(arr_rep
            .findings
            .iter()
            .any(|f| f.code == "XS013" && f.row.as_deref() == Some("Gluino_M-1400")));
    }

    #[test]
    fn check_clean_pt_and_ht_families_do_not_false_positive() {
        let clean_csv = "\
dataset,cross_section_pb
WJetsToLNu_HT-100To200_22EE,1250.0
WJetsToLNu_HT-200To400_22EE,336.0
WJetsToLNu_HT-400To600_22EE,45.2
WJetsToLNu_HT-600ToInf_22EE,12.1
WJetsToLNu_HT-100To200_22,1240.0
WJetsToLNu_HT-200To400_22,334.0
QCD_Pt_170to300,117276.0
QCD_Pt_300to470,7823.0
QCD_Pt_470to600,648.2
";
        let rep = check_table_str(clean_csv, TableFormat::Csv).unwrap();
        assert!(
            rep.findings.is_empty(),
            "unexpected findings: {:?}",
            rep.findings
        );
    }

    #[test]
    fn audit_table_against_lock_classifies_all_statuses() {
        let pack_toml = r#"
schema = "xsec-pack/0"
id = "synth-top"
edition = "2026.01"
license = "CC-BY-4.0"

[[source]]
key = "SynthTop:2026"

[[process]]
id = "ttbar"
sqrt_s_tev = 13.6
cc = "self"
order = { qcd = "nnlo", resum = "nnll", label = "NNLO+NNLL" }
source = "SynthTop:2026"
unit = "pb"
value = 923.6

[[br]]
id = "w_to_lnu"
source = "SynthTop:2026"
value = 0.3257

[[br]]
id = "w_to_qq"
source = "SynthTop:2026"
value = 0.6741
"#;
        let pack = crate::pack::Pack::from_toml_str(pack_toml, |_| None).unwrap();
        let mut reg = crate::lock::PackRegistry::new();
        reg.mount(pack).unwrap();

        let manifest_toml = r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TTto2L2Nu_22EE"
process = "synth-top:ttbar"
br = ["synth-top:w_to_lnu", "synth-top:w_to_lnu"]
generator = { xsec_pb = 97.5, source = "genxsec", matching = "none" }

[[sample]]
name = "TTtoLNu2Q_22EE"
process = "synth-top:ttbar"
br = ["synth-top:w_to_lnu", "synth-top:w_to_qq"]
multiplicity = 2.0
generator = { xsec_pb = 405.0, source = "genxsec", matching = "none" }

[[sample]]
name = "TTto4Q_22EE"
process = "synth-top:ttbar"
br = ["synth-top:w_to_qq", "synth-top:w_to_qq"]
generator = { xsec_pb = 415.0, source = "genxsec", matching = "none" }
"#;
        let manifest = AnalysisManifest::from_toml_str(manifest_toml).unwrap();
        let locked = build_lock(&manifest, &reg, LockOptions::default())
            .unwrap()
            .lock;

        let exact_2l = locked.payload.samples["TTto2L2Nu_22EE"].xsec_pb.unwrap();
        let drifted_1l = locked.payload.samples["TTtoLNu2Q_22EE"].xsec_pb.unwrap() * 1.10;

        let table_csv = format!(
            "name,xsec_pb\n\
             TTto2L2Nu_22EE,{exact_2l}\n\
             TTtoLNu2Q_22EE,{drifted_1l}\n\
             ExtraOnlyInTable,12.34\n\
             InvalidZero,0.0\n"
        );

        let audit = audit_table_against_lock(&table_csv, TableFormat::Csv, &locked, 1e-4).unwrap();
        assert!(audit.has_mismatches());
        assert_eq!(audit.lock_sha256, locked.lock_sha256);

        let by_name: BTreeMap<&str, &TableAuditRow> =
            audit.rows.iter().map(|r| (r.name.as_str(), r)).collect();
        assert_eq!(by_name["TTto2L2Nu_22EE"].status, TableAuditStatus::Match);
        assert!((by_name["TTto2L2Nu_22EE"].ratio.unwrap() - 1.0).abs() < 1e-12);
        assert_eq!(by_name["TTtoLNu2Q_22EE"].status, TableAuditStatus::Drift);
        assert!((by_name["TTtoLNu2Q_22EE"].ratio.unwrap() - 1.10).abs() < 1e-9);
        assert_eq!(
            by_name["TTto4Q_22EE"].status,
            TableAuditStatus::MissingInTable
        );
        assert_eq!(
            by_name["ExtraOnlyInTable"].status,
            TableAuditStatus::MissingInLock
        );
        assert_eq!(
            by_name["InvalidZero"].status,
            TableAuditStatus::InvalidTableValue
        );

        let txt = audit.to_text();
        assert!(txt.contains("DRIFT"));
        assert!(txt.contains("MISSING_IN_TABLE"));
        let js = audit.to_json_pretty().unwrap();
        assert!(js.contains("\"invalid_table_value\""));

        // Exporting the lock to JSON/CSV and auditing back yields 100% Match!
        let exp_json = crate::export::export_json(&locked).unwrap();
        let audit_exp =
            audit_table_against_lock(&exp_json, TableFormat::Auto, &locked, 1e-9).unwrap();
        assert!(!audit_exp.has_mismatches());
        assert_eq!(audit_exp.rows.len(), 3);

        // Duplicate matching keys in the input table MUST be flagged (never silently overwritten or matched)!
        let dup_csv = format!(
            "name,xsec_pb\n\
             TTto2L2Nu_22EE,{exact_2l}\n\
             TTto2L2Nu_22EE,{exact_2l}\n\
             TTtoLNu2Q_22EE,{}\n\
             TTto4Q_22EE,{}\n",
            locked.payload.samples["TTtoLNu2Q_22EE"].xsec_pb.unwrap(),
            locked.payload.samples["TTto4Q_22EE"].xsec_pb.unwrap()
        );
        let audit_dup =
            audit_table_against_lock(&dup_csv, TableFormat::Csv, &locked, 1e-4).unwrap();
        assert!(audit_dup.has_mismatches());
        let dup_rows: Vec<&TableAuditRow> = audit_dup
            .rows
            .iter()
            .filter(|r| r.name == "TTto2L2Nu_22EE")
            .collect();
        assert_eq!(dup_rows.len(), 2);
        assert!(dup_rows
            .iter()
            .all(|r| r.status == TableAuditStatus::DuplicateTableKey));
        assert!(audit_dup.to_text().contains("DUPLICATE_TABLE_KEY"));
    }

    #[test]
    fn unicode_physics_sample_names_never_panic() {
        let csv = "\
name,xsec,unit
M→γγ,0.11,pb
H_HT-100→200,5.0,pb
H_HT-100to200_γγ,4.2,pb
H_HT-200to400_γγ,1.1,pb
Z→μ⁺μ⁻_M-500,0.85,pb
";
        let rep = check_table_str(csv, TableFormat::Csv).expect("unicode CSV parses cleanly");
        assert_eq!(rep.rows.len(), 5);
        assert!(!rep.has_errors(), "unexpected errors: {:?}", rep.findings);
        assert!(
            rep.findings.is_empty(),
            "unexpected findings: {:?}",
            rep.findings
        );
    }

    #[test]
    fn conflicting_inline_and_column_units_flag_xs011_error() {
        let csv = "\
name,xsec,unit
ConflictSample,1500 fb,pb
ConsistentSample,1500 fb,fb
";
        let rep = check_table_str(csv, TableFormat::Csv).unwrap();
        assert!(rep.has_errors());
        let conflict = rep
            .findings
            .iter()
            .find(|f| f.row.as_deref() == Some("ConflictSample"))
            .expect("conflict finding emitted");
        assert_eq!(conflict.code, "XS011");
        assert_eq!(conflict.severity, LintLevel::Deny);
        assert!(rep
            .rows
            .iter()
            .find(|r| r.name == "ConflictSample")
            .unwrap()
            .xsec_pb
            .is_none());
        let ok = rep
            .rows
            .iter()
            .find(|r| r.name == "ConsistentSample")
            .unwrap();
        assert!((ok.xsec_pb.unwrap() - 1.5).abs() < 1e-12);
    }

    #[test]
    fn json_wrapper_unwraps_even_with_numeric_and_object_metadata() {
        let wrapped = r#"{
            "version": 1,
            "metadata": { "campaign": "Summer22EE", "lumi_fb": 26.67 },
            "samples": [
                { "name": "TT_2L2Nu", "xsec_pb": 97.5 },
                { "name": "DY_50", "xsec": "6225.4 pb" }
            ]
        }"#;
        let rep = check_table_str(wrapped, TableFormat::Json).unwrap();
        assert!(!rep.has_errors());
        assert_eq!(rep.rows.len(), 2);
        assert_eq!(rep.rows[0].name, "TT_2L2Nu");
        assert!((rep.rows[0].xsec_pb.unwrap() - 97.5).abs() < 1e-12);
        assert_eq!(rep.rows[1].name, "DY_50");
        assert!((rep.rows[1].xsec_pb.unwrap() - 6225.4).abs() < 1e-12);
    }

    #[test]
    fn csv_row_with_extra_cells_is_denied_not_shifted() {
        let csv = "sample,xsec\nDYJetsToLL_M-50,6,077.22\nTTTo2L2Nu,88,29\n";
        let rep = check_table_str(csv, TableFormat::Csv).expect("CSV check returns report");
        assert!(rep.has_errors(), "extra CSV columns must be denied");
        assert_eq!(rep.rows.len(), 2);

        for expected_name in ["DYJetsToLL_M-50", "TTTo2L2Nu"] {
            let row = rep
                .rows
                .iter()
                .find(|r| r.name == expected_name)
                .expect("row recorded");
            assert!(
                row.xsec_pb.is_none(),
                "{expected_name} must NOT be silently shifted/parsed as {:?}",
                row.xsec_pb
            );
            let finding = rep
                .findings
                .iter()
                .find(|f| f.row.as_deref() == Some(expected_name))
                .expect("finding emitted for shifted row");
            assert_eq!(finding.severity, LintLevel::Deny);
            assert_eq!(finding.code, "TBL_COLUMN_COUNT_MISMATCH");
        }

        // At most ONE trailing empty cell from a trailing comma is allowed cleanly,
        // while TWO trailing empty cells or too few cells are still denied.
        let trailing_csv = "\
sample,xsec
ValidTrailing,12.3,
DoubleTrailing,12.3,,
TooFewCells
";
        let trail_rep = check_table_str(trailing_csv, TableFormat::Csv).unwrap();
        assert!(trail_rep.has_errors());
        let valid = trail_rep
            .rows
            .iter()
            .find(|r| r.name == "ValidTrailing")
            .unwrap();
        assert!((valid.xsec_pb.unwrap() - 12.3).abs() < 1e-12);
        assert!(!trail_rep
            .findings
            .iter()
            .any(|f| f.row.as_deref() == Some("ValidTrailing")));

        for bad_name in ["DoubleTrailing", "TooFewCells"] {
            let row = trail_rep.rows.iter().find(|r| r.name == bad_name).unwrap();
            assert!(row.xsec_pb.is_none());
            assert!(trail_rep.findings.iter().any(|f| {
                f.row.as_deref() == Some(bad_name)
                    && f.severity == LintLevel::Deny
                    && f.code == "TBL_COLUMN_COUNT_MISMATCH"
            }));
        }
    }

    #[cfg(feature = "bundled-packs")]
    #[test]
    fn audit_table_against_lock_resolved_evaluates_off_node_samples() {
        let reg = crate::bundled_registry().unwrap();
        let manifest = AnalysisManifest::from_toml_str(
            r#"
schema = "xsec-analysis/0"
[defaults]
sqrt_s_tev = 13.6

[[sample]]
name = "TT_exact"
process = "lhc-top:ttbar"

[[sample]]
name = "ggF_offnode"
process = "lhc-higgs-wg@interim-2024:ggf"
params = { m_h = 125.045 }
"#,
        )
        .unwrap();
        let lock = build_lock(&manifest, &reg, LockOptions::default())
            .unwrap()
            .lock;
        assert!(lock.payload.samples["ggF_offnode"].xsec_pb.is_none());

        // Export resolved JSON (contains both exact + interpolated off-node value) and audit!
        let exp_json = crate::export::export_json_resolved(&lock, &reg).unwrap();

        // Without registry: deferred off-node sample cannot resolve -> Drift with lock_xsec_pb=None.
        let unres =
            audit_table_against_lock_resolved(&exp_json, TableFormat::Json, &lock, None, 1e-6)
                .unwrap();
        assert!(unres.has_mismatches());
        let off_unres = unres.rows.iter().find(|r| r.name == "ggF_offnode").unwrap();
        assert_eq!(off_unres.status, TableAuditStatus::Drift);
        assert!(off_unres.lock_xsec_pb.is_none());

        // With registry: off-node sample resolves cleanly and matches within rel_tol!
        let res = audit_table_against_lock_resolved(
            &exp_json,
            TableFormat::Json,
            &lock,
            Some(&reg),
            1e-9,
        )
        .unwrap();
        assert!(
            !res.has_mismatches(),
            "unexpected mismatches: {:?}",
            res.rows
        );
        let off_res = res.rows.iter().find(|r| r.name == "ggF_offnode").unwrap();
        assert_eq!(off_res.status, TableAuditStatus::Match);
        assert!((off_res.lock_xsec_pb.unwrap() - 52.20).abs() < 0.01);
        assert!((off_res.ratio.unwrap() - 1.0).abs() < 1e-9);
    }
}
