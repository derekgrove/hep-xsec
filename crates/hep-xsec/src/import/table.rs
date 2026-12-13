use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::lock::LockFile;
use crate::sample::LintLevel;
use crate::units::XsecUnit;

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
        self.findings.iter().any(|f| f.severity == LintLevel::Deny)
    }

    /// Format a concise human-readable text report.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let errors = self
            .findings
            .iter()
            .filter(|f| f.severity == LintLevel::Deny)
            .count();
        let warnings = self
            .findings
            .iter()
            .filter(|f| f.severity == LintLevel::Warn)
            .count();
        let _ = writeln!(
            &mut out,
            "Checked {} row(s): {} error(s), {} warning(s)",
            self.rows.len(),
            errors,
            warnings
        );
        for f in &self.findings {
            let sev = match f.severity {
                LintLevel::Deny => "ERROR",
                LintLevel::Warn => "WARN",
                LintLevel::Info => "INFO",
                LintLevel::Allow => "ALLOW",
            };
            match &f.row {
                Some(row) => {
                    let _ = writeln!(&mut out, "[{sev}] {} ({row}): {}", f.code, f.message);
                }
                None => {
                    let _ = writeln!(&mut out, "[{sev}] {}: {}", f.code, f.message);
                }
            }
        }
        out
    }

    /// Serialize this check report as pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Per-sample comparison status produced by [`audit_table_against_lock`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableAuditStatus {
    Match,
    Drift,
    UncDrift,
    MissingInLock,
    MissingInTable,
    InvalidTableValue,
    DuplicateTableKey,
}

/// One sample comparison row inside [`TableAuditReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableAuditRow {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_xsec_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_unc_down_rel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_unc_up_rel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_unc_down_rel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_unc_up_rel: Option<f64>,
    pub status: TableAuditStatus,
}

/// Aggregated result of auditing an existing flat table against a verified [`LockFile`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableAuditReport {
    pub lock_sha256: String,
    pub rel_tol: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unc_rel_tol: Option<f64>,
    pub rows: Vec<TableAuditRow>,
}

impl TableAuditReport {
    /// Returns `true` if any row is not [`TableAuditStatus::Match`].
    pub fn has_mismatches(&self) -> bool {
        self.rows
            .iter()
            .any(|r| r.status != TableAuditStatus::Match)
    }

    /// Alias for [`Self::has_mismatches`]: returns `true` when any row failed audit
    /// (including [`TableAuditStatus::UncDrift`]).
    pub fn has_failures(&self) -> bool {
        self.has_mismatches()
    }

    /// Format a concise human-readable audit report.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let matched = self
            .rows
            .iter()
            .filter(|r| r.status == TableAuditStatus::Match)
            .count();
        let mismatched = self.rows.len() - matched;
        let _ = writeln!(
            &mut out,
            "Audit against lock {} (rel_tol={:.3e}): {} matched, {} mismatched",
            &self.lock_sha256[..self.lock_sha256.len().min(12)],
            self.rel_tol,
            matched,
            mismatched
        );
        let mut any_table_unc = false;
        for row in &self.rows {
            if row.table_unc_down_rel.is_some() || row.table_unc_up_rel.is_some() {
                any_table_unc = true;
            }
            let status_str = match row.status {
                TableAuditStatus::Match => "MATCH",
                TableAuditStatus::Drift => "DRIFT",
                TableAuditStatus::UncDrift => "UNC_DRIFT",
                TableAuditStatus::MissingInLock => "MISSING_IN_LOCK",
                TableAuditStatus::MissingInTable => "MISSING_IN_TABLE",
                TableAuditStatus::InvalidTableValue => "INVALID_TABLE_VALUE",
                TableAuditStatus::DuplicateTableKey => "DUPLICATE_TABLE_KEY",
            };
            let t_str = row
                .table_xsec_pb
                .map_or_else(|| "-".to_string(), format_compact_pb);
            let l_str = row
                .lock_xsec_pb
                .map_or_else(|| "-".to_string(), format_compact_pb);
            let r_str = row
                .ratio
                .map_or_else(|| "-".to_string(), |v| format!("{v:.6}"));
            if row.status == TableAuditStatus::UncDrift {
                let td = row
                    .table_unc_down_rel
                    .map_or_else(|| "-".to_string(), |v| format!("{v:.4}"));
                let tu = row
                    .table_unc_up_rel
                    .map_or_else(|| "-".to_string(), |v| format!("{v:.4}"));
                let ld = row
                    .lock_unc_down_rel
                    .map_or_else(|| "-".to_string(), |v| format!("{v:.4}"));
                let lu = row
                    .lock_unc_up_rel
                    .map_or_else(|| "-".to_string(), |v| format!("{v:.4}"));
                let _ = writeln!(
                    &mut out,
                    "  [{status_str}] {} | table={} pb | lock={} pb | ratio={} | table_unc=(-{td}/+{tu}) | lock_unc=(-{ld}/+{lu})",
                    row.name, t_str, l_str, r_str
                );
            } else {
                let _ = writeln!(
                    &mut out,
                    "  [{status_str}] {} | table={} pb | lock={} pb | ratio={}",
                    row.name, t_str, l_str, r_str
                );
            }
        }
        if !any_table_unc {
            let _ = writeln!(
                &mut out,
                "Note: table contains no uncertainty columns; uncertainties were not audited."
            );
        }
        out
    }

    /// Alias for [`Self::to_text`].
    pub fn format_text(&self) -> String {
        self.to_text()
    }

    /// Serialize this audit report as pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

fn format_compact_pb(v: f64) -> String {
    let abs = v.abs();
    if abs == 0.0 {
        "0.0".to_string()
    } else if !(1.0e-3..1.0e7).contains(&abs) {
        format!("{v:.4e}")
    } else {
        format!("{v:.6}")
    }
}

/// Check an existing flat CSV or JSON cross-section table for common bugs without requiring an
/// `xsec.toml` manifest:
/// 1. `0.0`, negative, NaN/Inf, or unparseable cross sections (`XS001`, Deny),
/// 2. Duplicate sample keys (`TBL_DUPLICATE_KEY`, Deny),
/// 3. Unphysical / unit-outlier magnitudes (`> 1e11 pb` or `< 1e-12 pb`, `XS011`, Warn),
/// 4. Automatic HT/pT/mass binned-family monotonicity spikes (`XS013`, Warn).
pub fn check_table_str(input: &str, format: TableFormat) -> Result<TableCheckReport> {
    let parsed = parse_table_rows_with_conflicts(input, format)?;
    let mut rows = Vec::with_capacity(parsed.len());
    let mut findings = Vec::new();

    // 1. Check XS001 (non-positive / non-finite / unparseable), unit conflicts (XS011),
    //    and XS011 magnitude outliers.
    // 2. Check duplicate sample keys (`TBL_DUPLICATE_KEY`).
    let mut seen_names: BTreeMap<String, usize> = BTreeMap::new();
    for item in parsed {
        let row = item.row;
        if let Some(&first_line) = seen_names.get(row.name.as_str()) {
            findings.push(TableFinding {
                severity: LintLevel::Deny,
                code: "TBL_DUPLICATE_KEY".to_string(),
                row: Some(row.name.clone()),
                message: format!(
                    "duplicate sample key '{}' at line/entry {} (first seen at {})",
                    row.name, row.line, first_line
                ),
            });
        } else {
            seen_names.insert(row.name.clone(), row.line);
        }

        if let Some((got_cols, expected_cols)) = item.column_count_mismatch {
            findings.push(TableFinding {
                severity: LintLevel::Deny,
                code: "TBL_COLUMN_COUNT_MISMATCH".to_string(),
                row: Some(row.name.clone()),
                message: format!(
                    "CSV row at line {} has {} column(s), expected {} (possible unquoted comma thousands/decimal separator; raw '{}')",
                    row.line, got_cols, expected_cols, row.raw_value
                ),
            });
        } else if let Some((inline_unit, col_unit)) = item.unit_conflict {
            findings.push(TableFinding {
                severity: LintLevel::Deny,
                code: "XS011".to_string(),
                row: Some(row.name.clone()),
                message: format!(
                    "conflicting units at line/entry {}: inline cell unit '{}' disagrees with explicit unit column '{}' (raw '{}')",
                    row.line, inline_unit, col_unit, row.raw_value
                ),
            });
        } else {
            match row.xsec_pb {
                None => {
                    findings.push(TableFinding {
                        severity: LintLevel::Deny,
                        code: "XS001".to_string(),
                        row: Some(row.name.clone()),
                        message: format!(
                            "unparseable or non-finite cross section '{}' at line/entry {}",
                            row.raw_value, row.line
                        ),
                    });
                }
                Some(v) if !v.is_finite() || v <= 0.0 => {
                    findings.push(TableFinding {
                        severity: LintLevel::Deny,
                        code: "XS001".to_string(),
                        row: Some(row.name.clone()),
                        message: format!(
                            "non-positive or non-finite cross section {} pb (raw '{}') at line/entry {}",
                            v, row.raw_value, row.line
                        ),
                    });
                }
                Some(v) => {
                    if v > MAX_PLAUSIBLE_XSEC_PB {
                        findings.push(TableFinding {
                            severity: LintLevel::Warn,
                            code: "XS011".to_string(),
                            row: Some(row.name.clone()),
                            message: format!(
                                "cross section {:.4e} pb exceeds plausible LHC total pp scale ({:.0e} pb); check units",
                                v, MAX_PLAUSIBLE_XSEC_PB
                            ),
                        });
                    } else if v < MIN_PLAUSIBLE_XSEC_PB {
                        findings.push(TableFinding {
                            severity: LintLevel::Warn,
                            code: "XS011".to_string(),
                            row: Some(row.name.clone()),
                            message: format!(
                                "cross section {:.4e} pb is below {:.0e} pb; check units (pb vs mb/nb slip?)",
                                v, MIN_PLAUSIBLE_XSEC_PB
                            ),
                        });
                    }
                }
            }
        }
        rows.push(row);
    }

    // 3. Automatic HT / pT / mass binned-family monotonicity spike detection (`XS013`).
    let mut families: BTreeMap<String, Vec<(f64, &str, f64)>> = BTreeMap::new();
    for row in &rows {
        let Some(xsec_pb) = row.xsec_pb.filter(|v| v.is_finite() && *v > 0.0) else {
            continue;
        };
        if let Some((fam_key, bin_order)) = extract_kinematic_family(&row.name) {
            families
                .entry(fam_key)
                .or_default()
                .push((bin_order, row.name.as_str(), xsec_pb));
        }
    }

    for (fam_key, mut members) in families {
        if members.len() < 2 {
            continue;
        }
        members.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        // Collapse identical bin_order entries (e.g. duplicate sample names) by taking the first.
        let mut deduped: Vec<(f64, &str, f64)> = Vec::with_capacity(members.len());
        for m in members {
            if deduped
                .last()
                .is_none_or(|prev| (prev.0 - m.0).abs() > 1e-12)
            {
                deduped.push(m);
            }
        }
        for pair in deduped.windows(2) {
            let (x0, n0, s0) = pair[0];
            let (x1, n1, s1) = pair[1];
            if s1 > s0 {
                findings.push(TableFinding {
                    severity: LintLevel::Warn,
                    code: "XS013".to_string(),
                    row: Some(n1.to_string()),
                    message: format!(
                        "binned family '{fam_key}' monotonicity spike: '{n0}' ({x0} -> {s0} pb) followed by '{n1}' ({x1} -> {s1} pb, ratio {:.3}x)",
                        s1 / s0
                    ),
                });
            }
        }
    }

    Ok(TableCheckReport { rows, findings })
}

/// Audit an existing flat CSV or JSON cross-section table against a verified [`LockFile`].
pub fn audit_table_against_lock(
    input: &str,
    format: TableFormat,
    lock: &LockFile,
    rel_tol: f64,
) -> Result<TableAuditReport> {
    audit_table_against_lock_resolved(input, format, lock, None, rel_tol)
}

/// Audit an existing flat CSV or JSON cross-section table against a verified [`LockFile`],
/// optionally resolving deferred off-node grid samples when `registry` is provided.
pub fn audit_table_against_lock_resolved(
    input: &str,
    format: TableFormat,
    lock: &LockFile,
    registry: Option<&crate::lock::PackRegistry>,
    rel_tol: f64,
) -> Result<TableAuditReport> {
    audit_table_against_lock_full(input, format, lock, registry, rel_tol, None)
}

/// Full table audit comparing central values (within `rel_tol`) and, whenever uncertainties are
/// present on both sides, total relative uncertainties (within `unc_rel_tol`, default `1e-2` rel
/// when `None`).
pub fn audit_table_against_lock_full(
    input: &str,
    format: TableFormat,
    lock: &LockFile,
    registry: Option<&crate::lock::PackRegistry>,
    rel_tol: f64,
    unc_rel_tol: Option<f64>,
) -> Result<TableAuditReport> {
    crate::ledger::verify_lock_hash(lock)?;

    if !rel_tol.is_finite() || !(0.0..1.0).contains(&rel_tol) {
        return Err(XsecError::InvalidValue {
            field: "rel_tol",
            value: rel_tol,
            reason: "must be finite and in [0, 1)",
        });
    }

    let eff_unc_tol = unc_rel_tol.unwrap_or(1.0e-2);
    if !eff_unc_tol.is_finite() || !(0.0..1.0).contains(&eff_unc_tol) {
        return Err(XsecError::InvalidValue {
            field: "unc_rel_tol",
            value: eff_unc_tol,
            reason: "must be finite and in [0, 1)",
        });
    }

    if let Some(reg) = registry {
        lock.verify_lock_packs(reg)?;
        for ls in lock.payload.samples.values() {
            verify_locked_sample_against_registry(ls, reg)?;
        }
    }

    type ResolvedLockEntry = (Option<f64>, Option<(f64, f64)>);
    let mut resolved_lock_samples: BTreeMap<&str, ResolvedLockEntry> = BTreeMap::new();
    for (name, ls) in &lock.payload.samples {
        let (effective_pb, effective_unc) = if let Some(xs) = ls.xsec_pb {
            let tot = ls.unc.as_ref().map(|u| u.total()).transpose()?;
            (Some(xs), tot.map(|t| (t.down, t.up)))
        } else if !ls.overridden {
            if let Some(reg) = registry {
                if let Some(res) = crate::export::json::resolve_off_node_sample(ls, reg)? {
                    let u_ref = ls.unc.as_ref().or(res.unc.as_ref());
                    let tot = u_ref.map(|u| u.total()).transpose()?;
                    (Some(res.xsec_pb), tot.map(|t| (t.down, t.up)))
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        resolved_lock_samples.insert(name.as_str(), (effective_pb, effective_unc));
    }

    let table_rows = parse_table_rows(input, format)?;
    let mut table_by_name: BTreeMap<String, Vec<&TableRow>> = BTreeMap::new();
    for r in &table_rows {
        table_by_name.entry(r.name.clone()).or_default().push(r);
    }

    let mut all_names: BTreeSet<String> = BTreeSet::new();
    for name in table_by_name.keys() {
        all_names.insert(name.clone());
    }
    for name in lock.payload.samples.keys() {
        all_names.insert(name.clone());
    }

    let unc_drifted = |tr: &TableRow, lock_unc: Option<(f64, f64)>| -> bool {
        let Some((lock_dn, lock_up)) = lock_unc else {
            return false;
        };
        let dn_bad = tr
            .unc_down_rel
            .is_some_and(|td| (td - lock_dn).abs() / lock_dn.max(1.0e-6) > eff_unc_tol);
        let up_bad = tr
            .unc_up_rel
            .is_some_and(|tu| (tu - lock_up).abs() / lock_up.max(1.0e-6) > eff_unc_tol);
        dn_bad || up_bad
    };

    let mut audit_rows = Vec::new();
    for name in all_names {
        let locked = lock.payload.samples.get(&name);
        let (lock_pb, lock_unc) = resolved_lock_samples
            .get(name.as_str())
            .copied()
            .unwrap_or((None, None));
        let (lock_unc_down_rel, lock_unc_up_rel) = match lock_unc {
            Some((d, u)) => (Some(d), Some(u)),
            None => (None, None),
        };
        match table_by_name.get(&name) {
            Some(t_list) => {
                let is_duplicate = t_list.len() > 1;
                let allow_signed = locked.is_some_and(|s| s.signed);
                for tr in t_list {
                    let valid_table = tr
                        .xsec_pb
                        .filter(|v| v.is_finite() && (allow_signed || *v > 0.0));
                    if is_duplicate {
                        let ratio = match (valid_table, lock_pb) {
                            (Some(tx), Some(lx)) if lx.is_finite() && lx != 0.0 => Some(tx / lx),
                            _ => None,
                        };
                        audit_rows.push(TableAuditRow {
                            name: name.clone(),
                            table_xsec_pb: tr.xsec_pb,
                            lock_xsec_pb: lock_pb,
                            ratio,
                            table_unc_down_rel: tr.unc_down_rel,
                            table_unc_up_rel: tr.unc_up_rel,
                            lock_unc_down_rel,
                            lock_unc_up_rel,
                            status: TableAuditStatus::DuplicateTableKey,
                        });
                        continue;
                    }
                    match (valid_table, locked) {
                        (None, Some(_)) => {
                            audit_rows.push(TableAuditRow {
                                name: name.clone(),
                                table_xsec_pb: tr.xsec_pb,
                                lock_xsec_pb: lock_pb,
                                ratio: None,
                                table_unc_down_rel: tr.unc_down_rel,
                                table_unc_up_rel: tr.unc_up_rel,
                                lock_unc_down_rel,
                                lock_unc_up_rel,
                                status: TableAuditStatus::InvalidTableValue,
                            });
                        }
                        (None, None) => {
                            audit_rows.push(TableAuditRow {
                                name: name.clone(),
                                table_xsec_pb: tr.xsec_pb,
                                lock_xsec_pb: None,
                                ratio: None,
                                table_unc_down_rel: tr.unc_down_rel,
                                table_unc_up_rel: tr.unc_up_rel,
                                lock_unc_down_rel: None,
                                lock_unc_up_rel: None,
                                status: TableAuditStatus::InvalidTableValue,
                            });
                        }
                        (Some(tx), None) => {
                            audit_rows.push(TableAuditRow {
                                name: name.clone(),
                                table_xsec_pb: Some(tx),
                                lock_xsec_pb: None,
                                ratio: None,
                                table_unc_down_rel: tr.unc_down_rel,
                                table_unc_up_rel: tr.unc_up_rel,
                                lock_unc_down_rel: None,
                                lock_unc_up_rel: None,
                                status: TableAuditStatus::MissingInLock,
                            });
                        }
                        (Some(tx), Some(_)) => {
                            if let Some(lx) = lock_pb {
                                if lx.is_finite() && lx != 0.0 {
                                    let ratio = tx / lx;
                                    let rel_diff = (tx - lx).abs() / lx.abs();
                                    let status = if rel_diff > rel_tol {
                                        TableAuditStatus::Drift
                                    } else if unc_drifted(tr, lock_unc) {
                                        TableAuditStatus::UncDrift
                                    } else {
                                        TableAuditStatus::Match
                                    };
                                    audit_rows.push(TableAuditRow {
                                        name: name.clone(),
                                        table_xsec_pb: Some(tx),
                                        lock_xsec_pb: Some(lx),
                                        ratio: Some(ratio),
                                        table_unc_down_rel: tr.unc_down_rel,
                                        table_unc_up_rel: tr.unc_up_rel,
                                        lock_unc_down_rel,
                                        lock_unc_up_rel,
                                        status,
                                    });
                                } else if lx.is_finite() && lx == 0.0 && tx == 0.0 {
                                    let status = if unc_drifted(tr, lock_unc) {
                                        TableAuditStatus::UncDrift
                                    } else {
                                        TableAuditStatus::Match
                                    };
                                    audit_rows.push(TableAuditRow {
                                        name: name.clone(),
                                        table_xsec_pb: Some(tx),
                                        lock_xsec_pb: Some(lx),
                                        ratio: None,
                                        table_unc_down_rel: tr.unc_down_rel,
                                        table_unc_up_rel: tr.unc_up_rel,
                                        lock_unc_down_rel,
                                        lock_unc_up_rel,
                                        status,
                                    });
                                } else {
                                    audit_rows.push(TableAuditRow {
                                        name: name.clone(),
                                        table_xsec_pb: Some(tx),
                                        lock_xsec_pb: Some(lx),
                                        ratio: None,
                                        table_unc_down_rel: tr.unc_down_rel,
                                        table_unc_up_rel: tr.unc_up_rel,
                                        lock_unc_down_rel,
                                        lock_unc_up_rel,
                                        status: TableAuditStatus::Drift,
                                    });
                                }
                            } else {
                                audit_rows.push(TableAuditRow {
                                    name: name.clone(),
                                    table_xsec_pb: Some(tx),
                                    lock_xsec_pb: None,
                                    ratio: None,
                                    table_unc_down_rel: tr.unc_down_rel,
                                    table_unc_up_rel: tr.unc_up_rel,
                                    lock_unc_down_rel,
                                    lock_unc_up_rel,
                                    status: TableAuditStatus::Drift,
                                });
                            }
                        }
                    }
                }
            }
            None => {
                audit_rows.push(TableAuditRow {
                    name,
                    table_xsec_pb: None,
                    lock_xsec_pb: lock_pb,
                    ratio: None,
                    table_unc_down_rel: None,
                    table_unc_up_rel: None,
                    lock_unc_down_rel,
                    lock_unc_up_rel,
                    status: TableAuditStatus::MissingInTable,
                });
            }
        }
    }

    Ok(TableAuditReport {
        lock_sha256: lock.lock_sha256.clone(),
        rel_tol,
        unc_rel_tol: Some(eff_unc_tol),
        rows: audit_rows,
    })
}

struct ParsedTableRow {
    row: TableRow,
    unit_conflict: Option<(XsecUnit, XsecUnit)>,
    column_count_mismatch: Option<(usize, usize)>,
}

fn parse_table_rows(input: &str, format: TableFormat) -> Result<Vec<TableRow>> {
    Ok(parse_table_rows_with_conflicts(input, format)?
        .into_iter()
        .map(|p| p.row)
        .collect())
}

fn parse_table_rows_with_conflicts(
    input: &str,
    format: TableFormat,
) -> Result<Vec<ParsedTableRow>> {
    let cleaned = input.trim_start_matches('\u{feff}');
    let detected = match format {
        TableFormat::Auto => {
            let first = cleaned.trim_start().as_bytes().first().copied();
            if matches!(first, Some(b'[' | b'{')) {
                TableFormat::Json
            } else {
                TableFormat::Csv
            }
        }
        other => other,
    };

    match detected {
        TableFormat::Csv => parse_csv_table(cleaned),
        TableFormat::Json => parse_json_table(cleaned),
        TableFormat::Auto => unreachable!(),
    }
}

#[derive(Debug, Clone, Copy)]
enum UncColKind {
    Rel,
    Percent,
    AbsPb,
}

fn parse_csv_table(input: &str) -> Result<Vec<ParsedTableRow>> {
    let mut lines_iter = input.lines().enumerate().filter(|(_, l)| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    });

    let (_, header_raw) = lines_iter.next().ok_or_else(|| XsecError::InvalidCsv {
        table: "<table>".to_string(),
        reason: "CSV table is empty".to_string(),
    })?;

    let delim = if header_raw.contains(',') {
        ','
    } else if header_raw.contains('\t') {
        '\t'
    } else {
        return Err(XsecError::InvalidCsv {
            table: "<table>".to_string(),
            reason: "could not detect comma or tab delimiter in header".to_string(),
        });
    };

    let headers: Vec<String> = split_delimited_line(header_raw, delim)
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    let name_col = headers
        .iter()
        .position(|h| {
            matches!(
                h.as_str(),
                "name"
                    | "sample"
                    | "sample_name"
                    | "dataset"
                    | "dataset_name"
                    | "process"
                    | "process_name"
                    | "key"
                    | "id"
            )
        })
        .ok_or_else(|| XsecError::InvalidCsv {
            table: "<table>".to_string(),
            reason: format!(
                "missing sample name column (expected name/sample/dataset/process; found {headers:?})"
            ),
        })?;

    let (xsec_col, default_unit) = headers
        .iter()
        .enumerate()
        .find_map(|(i, h)| classify_xsec_col(h).map(|u| (i, u)))
        .ok_or_else(|| XsecError::InvalidCsv {
            table: "<table>".to_string(),
            reason: format!(
                "missing cross-section column (expected xsec/xsec_pb/cross_section/xs/sigma; found {headers:?})"
            ),
        })?;

    let unit_col = headers
        .iter()
        .position(|h| matches!(h.as_str(), "unit" | "units" | "xsec_unit"));
    let unc_col = headers
        .iter()
        .enumerate()
        .find_map(|(i, h)| classify_sym_unc_col(h).map(|k| (i, k)));
    let unc_down_col = headers
        .iter()
        .enumerate()
        .find_map(|(i, h)| classify_down_unc_col(h).map(|k| (i, k)));
    let unc_up_col = headers
        .iter()
        .enumerate()
        .find_map(|(i, h)| classify_up_unc_col(h).map(|k| (i, k)));

    let mut rows = Vec::new();
    let expected_cols = headers.len();
    for (zero_idx, raw_line) in lines_iter {
        let line_no = zero_idx + 1;
        let mut cells = split_delimited_line(raw_line, delim);
        // Allow at most ONE trailing empty cell from a trailing delimiter (e.g. `foo,12.3,`).
        if cells.len() == expected_cols + 1 && cells.last().is_some_and(|c| c.trim().is_empty()) {
            cells.pop();
        }
        let column_count_mismatch =
            (cells.len() != expected_cols).then_some((cells.len(), expected_cols));

        let mut name = cells
            .get(name_col)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if name.is_empty() {
            if column_count_mismatch.is_some() {
                name = format!("<line:{line_no}>");
            } else {
                return Err(XsecError::InvalidCsv {
                    table: "<table>".to_string(),
                    reason: format!("blank sample name at line {line_no}"),
                });
            }
        }

        if column_count_mismatch.is_some() {
            let delim_str = delim.to_string();
            let raw_value = if xsec_col < cells.len() {
                cells[xsec_col..].join(&delim_str).trim().to_string()
            } else {
                raw_line.trim().to_string()
            };
            rows.push(ParsedTableRow {
                row: TableRow {
                    name,
                    xsec_pb: None,
                    raw_value,
                    unit: default_unit,
                    unc_down_rel: None,
                    unc_up_rel: None,
                    line: line_no,
                },
                unit_conflict: None,
                column_count_mismatch,
            });
            continue;
        }

        let raw_value = cells
            .get(xsec_col)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let explicit_unit = unit_col
            .and_then(|i| cells.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());

        let (unit, xsec_pb, unit_conflict) =
            parse_xsec_cell(&raw_value, default_unit, explicit_unit);

        let (unc_down_rel, unc_up_rel) = match (unc_down_col, unc_up_col, unc_col) {
            (Some((di, dk)), Some((ui, uk)), _) => {
                let dn = cells
                    .get(di)
                    .and_then(|s| parse_unc_cell(s.trim(), dk, xsec_pb));
                let up = cells
                    .get(ui)
                    .and_then(|s| parse_unc_cell(s.trim(), uk, xsec_pb));
                (dn, up)
            }
            (_, _, Some((si, sk))) => {
                let u = cells
                    .get(si)
                    .and_then(|s| parse_unc_cell(s.trim(), sk, xsec_pb));
                (u, u)
            }
            _ => (None, None),
        };

        rows.push(ParsedTableRow {
            row: TableRow {
                name,
                xsec_pb,
                raw_value,
                unit,
                unc_down_rel,
                unc_up_rel,
                line: line_no,
            },
            unit_conflict,
            column_count_mismatch: None,
        });
    }

    Ok(rows)
}

/// Custom top-level JSON structure preserving duplicate keys in object-map tables!
enum RawJsonTable {
    Array(Vec<serde_json::Value>),
    ObjectEntries(Vec<(String, serde_json::Value)>),
}

impl<'de> Deserialize<'de> for RawJsonTable {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct TableVisitor;
        impl<'de> serde::de::Visitor<'de> for TableVisitor {
            type Value = RawJsonTable;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON array of objects or a JSON object mapping sample names")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(v) = seq.next_element()? {
                    items.push(v);
                }
                Ok(RawJsonTable::Array(items))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some((k, v)) = map.next_entry()? {
                    entries.push((k, v));
                }
                Ok(RawJsonTable::ObjectEntries(entries))
            }
        }
        deserializer.deserialize_any(TableVisitor)
    }
}

fn parse_json_table(input: &str) -> Result<Vec<ParsedTableRow>> {
    let raw: RawJsonTable = serde_json::from_str(input)?;
    match raw {
        RawJsonTable::Array(arr) => parse_json_array_rows(&arr),
        RawJsonTable::ObjectEntries(entries) => {
            // Support wrapper objects like `{"samples": [...]}` / `{"rows": [...]}` / `{"records": [...]}` / `{"data": [...]}`
            // even when sibling metadata keys hold numbers or objects (e.g. `{"version": 1, "meta": {...}, "samples": [...]}`).
            if let Some((_, serde_json::Value::Array(arr))) = entries.iter().find(|(k, v)| {
                matches!(
                    k.to_ascii_lowercase().as_str(),
                    "samples" | "rows" | "records" | "data"
                ) && v.is_array()
            }) {
                return parse_json_array_rows(arr);
            }

            let mut rows = Vec::with_capacity(entries.len());
            for (idx, (name, val)) in entries.into_iter().enumerate() {
                let entry_no = idx + 1;
                if name.trim().is_empty() {
                    return Err(XsecError::InvalidImport {
                        format: "table",
                        reason: format!("JSON entry {entry_no} has a blank sample name"),
                    });
                }
                match val {
                    serde_json::Value::Object(obj) => {
                        rows.push(parse_json_object_row(Some(name), &obj, entry_no)?);
                    }
                    other => {
                        let raw_value = json_scalar_to_raw(&other);
                        let (unit, xsec_pb, unit_conflict) =
                            parse_xsec_json_val(&other, XsecUnit::Pb, None);
                        rows.push(ParsedTableRow {
                            row: TableRow {
                                name,
                                xsec_pb,
                                raw_value,
                                unit,
                                unc_down_rel: None,
                                unc_up_rel: None,
                                line: entry_no,
                            },
                            unit_conflict,
                            column_count_mismatch: None,
                        });
                    }
                }
            }
            Ok(rows)
        }
    }
}

fn parse_json_array_rows(arr: &[serde_json::Value]) -> Result<Vec<ParsedTableRow>> {
    let mut rows = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| XsecError::InvalidImport {
            format: "table",
            reason: format!("JSON array item {} is not an object", idx + 1),
        })?;
        rows.push(parse_json_object_row(None, obj, idx + 1)?);
    }
    Ok(rows)
}

fn parse_json_object_row(
    key_name: Option<String>,
    obj: &serde_json::Map<String, serde_json::Value>,
    entry_no: usize,
) -> Result<ParsedTableRow> {
    let name = match key_name {
        Some(n) => n,
        None => obj
            .iter()
            .find_map(|(k, v)| {
                let klc = k.to_ascii_lowercase();
                if matches!(
                    klc.as_str(),
                    "name"
                        | "sample"
                        | "sample_name"
                        | "dataset"
                        | "dataset_name"
                        | "process"
                        | "process_name"
                        | "key"
                        | "id"
                ) {
                    v.as_str().map(|s| s.trim().to_string())
                } else {
                    None
                }
            })
            .filter(|s| !s.is_empty())
            .ok_or_else(|| XsecError::InvalidImport {
                format: "table",
                reason: format!(
                    "JSON row {entry_no} missing name/sample/dataset/process string field"
                ),
            })?,
    };

    let explicit_unit_str = obj.iter().find_map(|(k, v)| {
        let klc = k.to_ascii_lowercase();
        if matches!(klc.as_str(), "unit" | "units" | "xsec_unit") {
            v.as_str().map(str::trim).filter(|s| !s.is_empty())
        } else {
            None
        }
    });

    let found_xsec = obj.iter().find_map(|(k, v)| {
        let klc = k.to_ascii_lowercase();
        classify_xsec_col(&klc).map(|u| (v, u))
    });

    let (raw_value, unit, xsec_pb, unit_conflict) = match found_xsec {
        Some((val, default_unit)) => {
            let raw = json_scalar_to_raw(val);
            let (u, xpb, conflict) = parse_xsec_json_val(val, default_unit, explicit_unit_str);
            (raw, u, xpb, conflict)
        }
        None => (String::new(), XsecUnit::Pb, None, None),
    };

    let sym_unc = obj.iter().find_map(|(k, v)| {
        let klc = k.to_ascii_lowercase();
        classify_sym_unc_col(&klc).and_then(|kind| parse_unc_json_val(v, kind, xsec_pb))
    });
    let dn_unc = obj.iter().find_map(|(k, v)| {
        let klc = k.to_ascii_lowercase();
        classify_down_unc_col(&klc).and_then(|kind| parse_unc_json_val(v, kind, xsec_pb))
    });
    let up_unc = obj.iter().find_map(|(k, v)| {
        let klc = k.to_ascii_lowercase();
        classify_up_unc_col(&klc).and_then(|kind| parse_unc_json_val(v, kind, xsec_pb))
    });

    let (unc_down_rel, unc_up_rel) = match (dn_unc, up_unc, sym_unc) {
        (Some(d), Some(u), _) => (Some(d), Some(u)),
        (Some(d), None, _) => (Some(d), None),
        (None, Some(u), _) => (None, Some(u)),
        (None, None, Some(s)) => (Some(s), Some(s)),
        (None, None, None) => (None, None),
    };

    Ok(ParsedTableRow {
        row: TableRow {
            name,
            xsec_pb,
            raw_value,
            unit,
            unc_down_rel,
            unc_up_rel,
            line: entry_no,
        },
        unit_conflict,
        column_count_mismatch: None,
    })
}

fn classify_xsec_col(col_lc: &str) -> Option<XsecUnit> {
    match col_lc {
        "xsec_pb" | "xs_pb" | "cross_section_pb" | "crosssection_pb" | "sigma_pb" => {
            Some(XsecUnit::Pb)
        }
        "xsec_fb" | "xs_fb" | "cross_section_fb" | "crosssection_fb" | "sigma_fb" => {
            Some(XsecUnit::Fb)
        }
        "xsec_nb" | "xs_nb" | "cross_section_nb" | "crosssection_nb" | "sigma_nb" => {
            Some(XsecUnit::Nb)
        }
        "xsec_mb" | "xs_mb" | "cross_section_mb" | "crosssection_mb" | "sigma_mb" => {
            Some(XsecUnit::Mb)
        }
        "xsec" | "cross_section" | "crosssection" | "xs" | "sigma" | "value" => Some(XsecUnit::Pb),
        _ => None,
    }
}

fn classify_sym_unc_col(col_lc: &str) -> Option<UncColKind> {
    match col_lc {
        "unc" | "uncertainty" | "unc_rel" | "rel_unc" | "total_unc" | "err" | "error" => {
            Some(UncColKind::Rel)
        }
        "unc_pct" | "unc_percent" | "rel_unc_pct" => Some(UncColKind::Percent),
        "unc_pb" | "err_pb" | "total_uncertainty_pb" => Some(UncColKind::AbsPb),
        _ => None,
    }
}

fn classify_down_unc_col(col_lc: &str) -> Option<UncColKind> {
    match col_lc {
        "unc_down" | "unc_dn" | "unc_down_rel" | "err_down" => Some(UncColKind::Rel),
        "unc_down_pct" | "unc_down_percent" => Some(UncColKind::Percent),
        "unc_down_pb" | "err_down_pb" => Some(UncColKind::AbsPb),
        _ => None,
    }
}

fn classify_up_unc_col(col_lc: &str) -> Option<UncColKind> {
    match col_lc {
        "unc_up" | "unc_up_rel" | "err_up" => Some(UncColKind::Rel),
        "unc_up_pct" | "unc_up_percent" => Some(UncColKind::Percent),
        "unc_up_pb" | "err_up_pb" => Some(UncColKind::AbsPb),
        _ => None,
    }
}

fn parse_unit_name(s: &str) -> Option<XsecUnit> {
    match s.trim().to_ascii_lowercase().as_str() {
        "pb" => Some(XsecUnit::Pb),
        "fb" => Some(XsecUnit::Fb),
        "nb" => Some(XsecUnit::Nb),
        "mb" => Some(XsecUnit::Mb),
        _ => None,
    }
}

fn parse_xsec_cell(
    raw: &str,
    default_unit: XsecUnit,
    explicit_unit_col: Option<&str>,
) -> (XsecUnit, Option<f64>, Option<(XsecUnit, XsecUnit)>) {
    let explicit_col_unit = match explicit_unit_col {
        Some(u_str) => match parse_unit_name(u_str) {
            Some(u) => Some(u),
            None => return (default_unit, None, None),
        },
        None => None,
    };
    let unit = explicit_col_unit.unwrap_or(default_unit);

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (unit, None, None);
    }

    let (num_part, inline_unit) = split_inline_unit(trimmed);
    if let (Some(col_u), Some(in_u)) = (explicit_col_unit, inline_unit) {
        if in_u != col_u {
            return (col_u, None, Some((in_u, col_u)));
        }
    }
    let eff_unit = match (explicit_col_unit, inline_unit) {
        (None, Some(u)) => u,
        _ => unit,
    };

    match num_part.parse::<f64>() {
        Ok(v) if v.is_finite() => (eff_unit, Some(v * eff_unit.to_pb_factor()), None),
        _ => (eff_unit, None, None),
    }
}

fn parse_xsec_json_val(
    val: &serde_json::Value,
    default_unit: XsecUnit,
    explicit_unit_col: Option<&str>,
) -> (XsecUnit, Option<f64>, Option<(XsecUnit, XsecUnit)>) {
    let unit = match explicit_unit_col {
        Some(u_str) => match parse_unit_name(u_str) {
            Some(u) => u,
            None => return (default_unit, None, None),
        },
        None => default_unit,
    };
    match val {
        serde_json::Value::Number(n) => match n.as_f64() {
            Some(v) if v.is_finite() => (unit, Some(v * unit.to_pb_factor()), None),
            _ => (unit, None, None),
        },
        serde_json::Value::String(s) => parse_xsec_cell(s, default_unit, explicit_unit_col),
        _ => (unit, None, None),
    }
}

fn json_scalar_to_raw(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

fn parse_unc_cell(raw: &str, col_kind: UncColKind, xsec_pb: Option<f64>) -> Option<f64> {
    let trimmed = raw
        .trim()
        .trim_start_matches("+-")
        .trim_start_matches('±')
        .trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") || trimmed == "-" {
        return None;
    }
    if let Some(pct_body) = trimmed.strip_suffix('%') {
        let p = pct_body.trim().parse::<f64>().ok()?;
        return p.is_finite().then_some(p.abs() * 0.01);
    }
    let v = trimmed.parse::<f64>().ok()?;
    if !v.is_finite() {
        return None;
    }
    match col_kind {
        UncColKind::Rel => Some(v.abs()),
        UncColKind::Percent => Some(v.abs() * 0.01),
        UncColKind::AbsPb => {
            let xs = xsec_pb.filter(|x| x.is_finite() && *x > 0.0)?;
            Some(v.abs() / xs)
        }
    }
}

fn parse_unc_json_val(
    val: &serde_json::Value,
    col_kind: UncColKind,
    xsec_pb: Option<f64>,
) -> Option<f64> {
    match val {
        serde_json::Value::Number(n) => {
            let v = n.as_f64()?;
            if !v.is_finite() {
                return None;
            }
            match col_kind {
                UncColKind::Rel => Some(v.abs()),
                UncColKind::Percent => Some(v.abs() * 0.01),
                UncColKind::AbsPb => {
                    let xs = xsec_pb.filter(|x| x.is_finite() && *x > 0.0)?;
                    Some(v.abs() / xs)
                }
            }
        }
        serde_json::Value::String(s) => parse_unc_cell(s, col_kind, xsec_pb),
        _ => None,
    }
}

fn split_inline_unit(s: &str) -> (&str, Option<XsecUnit>) {
    let trimmed = s.trim();
    for (suffix, unit) in [
        ("pb", XsecUnit::Pb),
        ("fb", XsecUnit::Fb),
        ("nb", XsecUnit::Nb),
        ("mb", XsecUnit::Mb),
    ] {
        if trimmed.len() > suffix.len() {
            let split_at = trimmed.len() - suffix.len();
            if trimmed.is_char_boundary(split_at)
                && trimmed[split_at..].eq_ignore_ascii_case(suffix)
            {
                let head = trimmed[..split_at].trim_end();
                if head
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_digit() || c == '.')
                {
                    return (head, Some(unit));
                }
            }
        }
    }
    (trimmed, None)
}

fn split_delimited_line(line: &str, delim: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else if ch == '"' && current.trim().is_empty() {
            current.clear();
            in_quotes = true;
        } else if ch == delim {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    fields.push(current);
    fields
}

/// Automatically extract a `(family_template, bin_lower_edge)` pair from common HEP kinematic
/// binned sample names (HT, pT, dilepton/invariant mass, or BSM single-mass scans) without a
/// manifest. Preserves exact prefix and suffix so distinct eras or processes never collide.
fn extract_kinematic_family(name: &str) -> Option<(String, f64)> {
    const RANGE_MARKERS: &[&str] = &[
        "PTZ", "PTV", "PTJ", "PTG", "P_T", "MLL", "MJJ", "MTT", "MASS", "HT", "PT", "MT", "M",
    ];
    const SINGLE_MARKERS: &[&str] = &[
        "MGLUINO", "MSTOP", "MSQUARK", "MSQ", "MSLEP", "MCHI", "MCH", "MASS", "MZP", "MWP", "MH",
        "M",
    ];

    let bytes = name.as_bytes();

    // Pass 1: Range bins (`HT-1000to1500`, `Pt_170to300`, `HT2000toInf`, `MLL-50to120`, etc.).
    for i in 0..bytes.len() {
        if !name.is_char_boundary(i) || !is_marker_start(bytes, i) {
            continue;
        }
        for &marker in RANGE_MARKERS {
            if let Some((lo, end)) = match_range_at(name, i, marker) {
                if name.is_char_boundary(end) {
                    let prefix = &name[..i];
                    let suffix = &name[end..];
                    return Some((format!("{prefix}<{marker}_BIN>{suffix}"), lo));
                }
            }
        }
    }

    // Pass 2: Single-mass points (`Gluino_M-1000`, `Zprime_M2000`, `Stop_mass-800`).
    for i in 0..bytes.len() {
        if !name.is_char_boundary(i) || !is_strict_delim_start(bytes, i) {
            continue;
        }
        for &marker in SINGLE_MARKERS {
            if let Some((val, end)) = match_single_at(name, i, marker) {
                if name.is_char_boundary(end) {
                    let prefix = &name[..i];
                    let suffix = &name[end..];
                    return Some((format!("{prefix}<{marker}_MASS>{suffix}"), val));
                }
            }
        }
    }

    None
}

fn is_strict_delim_start(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || matches!(bytes[idx - 1], b'_' | b'-' | b'/' | b'.' | b' ')
}

fn is_marker_start(bytes: &[u8], idx: usize) -> bool {
    if is_strict_delim_start(bytes, idx) {
        return true;
    }
    // Allow camelCase boundary such as `LHEFilterPtZ-50To100`.
    bytes[idx - 1].is_ascii_lowercase() && bytes[idx].is_ascii_uppercase()
}

fn match_range_at(s: &str, start: usize, marker: &str) -> Option<(f64, usize)> {
    let bytes = s.as_bytes();
    let mlen = marker.len();
    if start + mlen > bytes.len()
        || !bytes[start..start + mlen].eq_ignore_ascii_case(marker.as_bytes())
    {
        return None;
    }
    let mut pos = start + mlen;

    // Optional '-' or '_' between marker and lower edge.
    if pos < bytes.len() && matches!(bytes[pos], b'-' | b'_') {
        pos += 1;
    }

    let (lo, after_lo, _) = parse_bin_number(s, pos)?;
    pos = after_lo;

    // Range separator: case-insensitive "to" (always allowed) or '-'/'_' (with hi > lo guard).
    let is_to_sep = pos + 2 <= bytes.len() && bytes[pos..pos + 2].eq_ignore_ascii_case(b"to");
    let is_dash_sep = pos < bytes.len() && matches!(bytes[pos], b'-' | b'_');

    if is_to_sep {
        pos += 2;
    } else if is_dash_sep && marker != "M" {
        pos += 1;
    } else {
        return None;
    }

    // Parse upper bound: either "Inf" (case-insensitive) or a numeric upper edge > lo.
    let end = if pos + 3 <= bytes.len() && bytes[pos..pos + 3].eq_ignore_ascii_case(b"inf") {
        let after_inf = pos + 3;
        if after_inf < bytes.len() && bytes[after_inf].is_ascii_alphanumeric() {
            return None;
        }
        after_inf
    } else {
        let (hi, after_hi, _) = parse_bin_number(s, pos)?;
        if hi <= lo {
            return None;
        }
        if after_hi < bytes.len() && bytes[after_hi].is_ascii_alphanumeric() {
            return None;
        }
        after_hi
    };

    if !s.is_char_boundary(end) {
        return None;
    }
    Some((lo, end))
}

fn match_single_at(s: &str, start: usize, marker: &str) -> Option<(f64, usize)> {
    let bytes = s.as_bytes();
    let mlen = marker.len();
    if start + mlen > bytes.len()
        || !bytes[start..start + mlen].eq_ignore_ascii_case(marker.as_bytes())
    {
        return None;
    }
    let mut pos = start + mlen;
    let had_sep = if pos < bytes.len() && matches!(bytes[pos], b'-' | b'_') {
        pos += 1;
        true
    } else {
        false
    };

    let (val, after, digit_len) = parse_bin_number(s, pos)?;
    // Guard bare `M<n>` without separator to require >= 2 digits (e.g. M50, M1000, not M1).
    if marker == "M" && !had_sep && digit_len < 2 {
        return None;
    }
    if after < bytes.len() && bytes[after].is_ascii_alphanumeric() {
        return None;
    }
    if !s.is_char_boundary(after) {
        return None;
    }
    Some((val, after))
}

fn parse_bin_number(s: &str, start: usize) -> Option<(f64, usize, usize)> {
    let bytes = s.as_bytes();
    if start >= bytes.len() || !bytes[start].is_ascii_digit() {
        return None;
    }
    let mut pos = start;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    let int_digits = pos - start;

    // Optional decimal part using '.' or 'p' followed by digits (e.g. `125p5`, `12.5`).
    if pos + 1 < bytes.len() && matches!(bytes[pos], b'.' | b'p') && bytes[pos + 1].is_ascii_digit()
    {
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
    }

    let raw = s.get(start..pos)?.replace('p', ".");
    let val = raw.parse::<f64>().ok()?;
    if !val.is_finite() {
        return None;
    }
    Some((val, pos, int_digits))
}

/// Verify that a locked sample's recorded `xsec_pb` and `unc` (total, components, correlation
/// tags, and `given_total`) match the pinned packs mounted in `reg`.
fn verify_locked_sample_against_registry(
    ls: &crate::lock::LockedSample,
    reg: &crate::lock::PackRegistry,
) -> Result<()> {
    if ls.overridden {
        return Ok(());
    }
    let Some(proc_ref) = ls.process.as_deref() else {
        return Ok(());
    };
    let (_pack, proc) = crate::lock::resolve_pinned_process_strict(proc_ref, ls.sqrt_s_gev, reg)?;
    let mut proc_params = BTreeMap::new();
    for ax in proc.axis_names() {
        if let Some(&v) = ls.params.get(ax) {
            proc_params.insert(ax.to_string(), v);
        }
    }
    let eval = proc.evaluate(&proc_params)?;
    let mut expected_pb = eval.xsec.pb();
    let mut br_ref_uncs: BTreeMap<String, (crate::unc::TheoryUnc, usize)> = BTreeMap::new();

    if let Some(recipe) = &ls.deferred_recipe {
        let mut br_counts: BTreeMap<String, usize> = BTreeMap::new();
        for term in &recipe.br {
            match term {
                crate::sample::BrTerm::Ref(br_id) => {
                    *br_counts.entry(br_id.clone()).or_insert(0) += 1;
                }
                crate::sample::BrTerm::Literal(lit) => {
                    expected_pb *= lit.value;
                }
            }
        }
        for (br_id, count) in br_counts {
            let (br_pack, br_rec) = reg.resolve_br(&br_id)?;
            let (v, u) = br_rec.evaluate(&ls.params)?;
            expected_pb *= v.powi(count as i32);
            let label = format!("{}@{}:{}", br_pack.id, br_pack.edition, br_rec.id.slug);
            br_ref_uncs.insert(label, (u, count));
        }
        expected_pb *= recipe.filter_eff * recipe.multiplicity * recipe.k_factor * recipe.k_ew;
    } else {
        for term in &ls.terms {
            if term.role == "anchor" {
                continue;
            }
            if term.role == "br" {
                if let Some(br_ref) = &term.reference {
                    if let Ok((br_pack, br_rec)) = reg.resolve_br(br_ref) {
                        let (v, u) = br_rec.evaluate(&ls.params)?;
                        expected_pb *= v.powi(term.power);
                        let label =
                            format!("{}@{}:{}", br_pack.id, br_pack.edition, br_rec.id.slug);
                        br_ref_uncs
                            .entry(label)
                            .and_modify(|(_, c)| *c += term.power.max(1) as usize)
                            .or_insert((u, term.power.max(1) as usize));
                        continue;
                    }
                }
            }
            expected_pb *= term.value.powi(term.power);
        }
    }

    if let Some(recorded_pb) = ls.xsec_pb {
        let denom = expected_pb.abs().max(recorded_pb.abs()).max(1e-30);
        if (recorded_pb - expected_pb).abs() / denom > 1e-9 {
            return Err(XsecError::InvalidLock(format!(
                "lock sample '{}' recorded xsec_pb ({recorded_pb}) disagrees with pinned pack recomputation ({expected_pb})",
                ls.name
            )));
        }
    }

    let mut br_scaled: Vec<(String, crate::unc::TheoryUnc)> = Vec::with_capacity(br_ref_uncs.len());
    for (br_ref, (u, count)) in br_ref_uncs {
        let scaled = if count > 1 {
            u.scale_linear(count as f64)?
        } else {
            u
        };
        br_scaled.push((br_ref, scaled));
    }
    let br_factors: Vec<(&str, &crate::unc::TheoryUnc)> =
        br_scaled.iter().map(|(k, u)| (k.as_str(), u)).collect();
    let expected_unc =
        crate::unc::combine_labelled_sample_uncs(Some(proc_ref), Some(&eval.unc), &br_factors)?;

    // Deferred off-node samples legitimately omit `unc` (resolved from packs on demand).
    if ls.xsec_pb.is_none() && ls.unc.is_none() {
        return Ok(());
    }

    match (&ls.unc, &expected_unc) {
        (None, Some(exp_u)) => {
            let exp_tot = exp_u.total()?;
            if exp_tot.down > 0.0 || exp_tot.up > 0.0 {
                return Err(XsecError::InvalidLock(format!(
                    "lock sample '{}' is missing theory uncertainty expected from pinned pack (+{:.4}%/-{:.4}%)",
                    ls.name,
                    exp_tot.up * 100.0,
                    exp_tot.down * 100.0
                )));
            }
        }
        (Some(rec_u), None) => {
            let rec_tot = rec_u.total()?;
            if rec_tot.down > 0.0 || rec_tot.up > 0.0 {
                return Err(XsecError::InvalidLock(format!(
                    "lock sample '{}' carries unexpected theory uncertainty absent from pinned pack",
                    ls.name
                )));
            }
        }
        (Some(rec_u), Some(exp_u)) => {
            verify_sample_unc_matches_pack(
                &ls.name,
                Some(proc_ref),
                rec_u,
                exp_u,
                !br_factors.is_empty(),
            )?;
        }
        (None, None) => {}
    }

    Ok(())
}

fn verify_sample_unc_matches_pack(
    sample_name: &str,
    proc_ref: Option<&str>,
    rec_u: &crate::unc::TheoryUnc,
    exp_u: &crate::unc::TheoryUnc,
    has_br_factors: bool,
) -> Result<()> {
    let rec_tot = rec_u.total()?;
    let exp_tot = exp_u.total()?;
    let tol_dn = 1e-9 * rec_tot.down.max(exp_tot.down).max(1.0) + 1e-12;
    let tol_up = 1e-9 * rec_tot.up.max(exp_tot.up).max(1.0) + 1e-12;
    if (rec_tot.down - exp_tot.down).abs() > tol_dn || (rec_tot.up - exp_tot.up).abs() > tol_up {
        return Err(XsecError::InvalidLock(format!(
            "lock sample '{sample_name}' recorded total uncertainty (-{}/+{}) disagrees with pinned pack (-{}/+{})",
            rec_tot.down, rec_tot.up, exp_tot.down, exp_tot.up
        )));
    }
    if let Some(gt) = rec_u.given_total {
        if (gt.down - exp_tot.down).abs() > tol_dn || (gt.up - exp_tot.up).abs() > tol_up {
            return Err(XsecError::InvalidLock(format!(
                "lock sample '{sample_name}' recorded given_total (-{}/+{}) disagrees with pinned pack (-{}/+{})",
                gt.down, gt.up, exp_tot.down, exp_tot.up
            )));
        }
    }

    let is_v01_br_legacy = rec_u.total_rule == crate::unc::TotalRule::Given
        && has_br_factors
        && rec_u
            .components
            .keys()
            .all(|k| exp_u.components.contains_key(k))
        && exp_u
            .components
            .keys()
            .filter(|k| !rec_u.components.contains_key(*k))
            .all(|k| k.starts_with("br_"));

    if !is_v01_br_legacy && rec_u.components.len() != exp_u.components.len() {
        return Err(XsecError::InvalidLock(format!(
            "lock sample '{sample_name}' recorded uncertainty components ({:?}) disagree with pinned pack ({:?})",
            rec_u.components.keys().collect::<Vec<_>>(),
            exp_u.components.keys().collect::<Vec<_>>()
        )));
    }

    for (cname, rec_c) in &rec_u.components {
        let Some(exp_c) = exp_u.components.get(cname) else {
            return Err(XsecError::InvalidLock(format!(
                "lock sample '{sample_name}' has unexpected uncertainty component '{cname}' not present in pinned pack"
            )));
        };
        let c_tol_dn = 1e-9 * rec_c.down.max(exp_c.down).max(1.0) + 1e-12;
        let c_tol_up = 1e-9 * rec_c.up.max(exp_c.up).max(1.0) + 1e-12;
        if (rec_c.down - exp_c.down).abs() > c_tol_dn || (rec_c.up - exp_c.up).abs() > c_tol_up {
            return Err(XsecError::InvalidLock(format!(
                "lock sample '{sample_name}' component '{cname}' (-{}/+{}) disagrees with pinned pack (-{}/+{})",
                rec_c.down, rec_c.up, exp_c.down, exp_c.up
            )));
        }
        let rec_key =
            crate::unc::effective_correlation_key(proc_ref, cname, rec_c.correlation.as_deref());
        let exp_key =
            crate::unc::effective_correlation_key(proc_ref, cname, exp_c.correlation.as_deref());
        if rec_key != exp_key {
            return Err(XsecError::InvalidLock(format!(
                "lock sample '{sample_name}' component '{cname}' correlation tag ({:?}) disagrees with pinned pack ({:?})",
                rec_c.correlation, exp_c.correlation
            )));
        }
    }
    Ok(())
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
