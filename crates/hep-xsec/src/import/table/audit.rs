//! Comparison of an existing table with a verified lock.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::parse::parse_table;
use super::{TableFormat, TableRow};
use crate::error::{Result, XsecError};
use crate::export::json::resolve_off_node_sample;
use crate::lock::{resolve_pinned_process_strict, LockFile, LockedSample, PackRegistry};
use crate::sample::BrTerm;
use crate::unc::{combine_repeated_brs, effective_correlation_key, AsymRel, TheoryUnc, TotalRule};
use crate::util::{agrees_within, digest_prefix, powi};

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

impl TableAuditStatus {
    /// The spelling used in serialized files, reports, and the CLI and Python APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Drift => "drift",
            Self::UncDrift => "unc_drift",
            Self::MissingInLock => "missing_in_lock",
            Self::MissingInTable => "missing_in_table",
            Self::InvalidTableValue => "invalid_table_value",
            Self::DuplicateTableKey => "duplicate_table_key",
        }
    }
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
        self.matched() < self.rows.len()
    }

    /// Alias for [`Self::has_mismatches`]: returns `true` when any row failed audit
    /// (including [`TableAuditStatus::UncDrift`]).
    pub fn has_failures(&self) -> bool {
        self.has_mismatches()
    }

    fn matched(&self) -> usize {
        let matched = self
            .rows
            .iter()
            .filter(|row| row.status == TableAuditStatus::Match);
        matched.count()
    }

    /// Format a concise human-readable audit report.
    pub fn to_text(&self) -> String {
        let matched = self.matched();
        let mut out = format!(
            "Audit against lock {} (rel_tol={:.3e}): {matched} matched, {} mismatched\n",
            digest_prefix(&self.lock_sha256, 12),
            self.rel_tol,
            self.rows.len() - matched
        );
        for row in &self.rows {
            let _ = write!(
                out,
                "  [{}] {} | table={} pb | lock={} pb | ratio={}",
                row.status.as_str().to_ascii_uppercase(),
                row.name,
                or_dash(row.table_xsec_pb, compact_pb),
                or_dash(row.lock_xsec_pb, compact_pb),
                or_dash(row.ratio, |v| format!("{v:.6}"))
            );
            if row.status == TableAuditStatus::UncDrift {
                let side = |unc| or_dash(unc, |v| format!("{v:.4}"));
                let _ = write!(
                    out,
                    " | table_unc=(-{}/+{}) | lock_unc=(-{}/+{})",
                    side(row.table_unc_down_rel),
                    side(row.table_unc_up_rel),
                    side(row.lock_unc_down_rel),
                    side(row.lock_unc_up_rel)
                );
            }
            out.push('\n');
        }
        let has_table_unc = self
            .rows
            .iter()
            .any(|row| row.table_unc_down_rel.or(row.table_unc_up_rel).is_some());
        if !has_table_unc {
            out.push_str(
                "Note: table contains no uncertainty columns; uncertainties were not audited.\n",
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

fn or_dash(value: Option<f64>, format: impl Fn(f64) -> String) -> String {
    value.map_or_else(|| "-".to_string(), format)
}

fn compact_pb(value: f64) -> String {
    if value == 0.0 {
        "0.0".to_string()
    } else if (1.0e-3..1.0e7).contains(&value.abs()) {
        format!("{value:.6}")
    } else {
        format!("{value:.4e}")
    }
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
    registry: Option<&PackRegistry>,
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
    registry: Option<&PackRegistry>,
    rel_tol: f64,
    unc_rel_tol: Option<f64>,
) -> Result<TableAuditReport> {
    lock.verify_hash()?;
    let unc_rel_tol = unc_rel_tol.unwrap_or(1.0e-2);
    for (field, tolerance) in [("rel_tol", rel_tol), ("unc_rel_tol", unc_rel_tol)] {
        if !(0.0..1.0).contains(&tolerance) {
            return Err(XsecError::value(
                field,
                tolerance,
                "must be finite and in [0, 1)",
            ));
        }
    }
    if let Some(registry) = registry {
        lock.verify_lock_packs(registry)?;
        for sample in lock.payload.samples.values() {
            verify_sample_against_registry(sample, registry)?;
        }
    }

    let samples = &lock.payload.samples;
    let locked: BTreeMap<&str, LockedValue> = samples
        .iter()
        .map(|(name, sample)| Ok((name.as_str(), LockedValue::resolve(sample, registry)?)))
        .collect::<Result<_>>()?;
    let table_rows = parse_table(input, format)?;
    let mut table: BTreeMap<&str, Vec<&TableRow>> = BTreeMap::new();
    for (row, _) in &table_rows {
        table.entry(&row.name).or_default().push(row);
    }

    let names: BTreeSet<&str> = table.keys().chain(locked.keys()).copied().collect();
    let mut rows = Vec::new();
    for name in names {
        let locked = locked.get(name);
        let Some(entries) = table.get(name) else {
            rows.push(audit_row(
                name,
                None,
                locked,
                TableAuditStatus::MissingInTable,
            ));
            continue;
        };
        for entry in entries {
            let status = if entries.len() > 1 {
                TableAuditStatus::DuplicateTableKey
            } else {
                compare(entry, locked, rel_tol, unc_rel_tol)
            };
            rows.push(audit_row(name, Some(entry), locked, status));
        }
    }

    Ok(TableAuditReport {
        lock_sha256: lock.lock_sha256.clone(),
        rel_tol,
        unc_rel_tol: Some(unc_rel_tol),
        rows,
    })
}

/// What the lock says about one sample, as far as it can be resolved.
struct LockedValue {
    xsec_pb: Option<f64>,
    unc: Option<AsymRel>,
    signed: bool,
}

impl LockedValue {
    fn resolve(sample: &LockedSample, registry: Option<&PackRegistry>) -> Result<Self> {
        let is_deferred = sample.xsec_pb.is_none() && !sample.overridden;
        let resolved = match registry {
            Some(registry) if is_deferred => resolve_off_node_sample(sample, registry)?,
            _ => None,
        };
        let xsec_pb = sample.xsec_pb.or(resolved.as_ref().map(|r| r.xsec_pb));
        let unc = sample
            .unc
            .as_ref()
            .or(resolved.as_ref().and_then(|r| r.unc.as_ref()))
            .filter(|_| xsec_pb.is_some());
        Ok(Self {
            xsec_pb,
            unc: unc.map(TheoryUnc::total).transpose()?,
            signed: sample.signed,
        })
    }
}

/// The table's cross section if it is usable; only signed samples may be zero or negative.
fn usable_xsec(entry: &TableRow, locked: Option<&LockedValue>) -> Option<f64> {
    let is_signed = locked.is_some_and(|locked| locked.signed);
    entry
        .xsec_pb
        .filter(|v| v.is_finite() && (is_signed || *v > 0.0))
}

fn compare(
    entry: &TableRow,
    locked: Option<&LockedValue>,
    rel_tol: f64,
    unc_rel_tol: f64,
) -> TableAuditStatus {
    let Some(table_pb) = usable_xsec(entry, locked) else {
        return TableAuditStatus::InvalidTableValue;
    };
    let Some(locked) = locked else {
        return TableAuditStatus::MissingInLock;
    };
    let agrees = locked.xsec_pb.is_some_and(|lock_pb| {
        if lock_pb == 0.0 {
            table_pb == 0.0
        } else {
            lock_pb.is_finite() && (table_pb - lock_pb).abs() / lock_pb.abs() <= rel_tol
        }
    });
    if !agrees {
        return TableAuditStatus::Drift;
    }

    let drifted = |table: Option<f64>, lock: f64| {
        table.is_some_and(|table| (table - lock).abs() / lock.max(1.0e-6) > unc_rel_tol)
    };
    let unc_drifted = locked.unc.is_some_and(|lock| {
        drifted(entry.unc_down_rel, lock.down) || drifted(entry.unc_up_rel, lock.up)
    });
    if unc_drifted {
        TableAuditStatus::UncDrift
    } else {
        TableAuditStatus::Match
    }
}

fn audit_row(
    name: &str,
    entry: Option<&TableRow>,
    locked: Option<&LockedValue>,
    status: TableAuditStatus,
) -> TableAuditRow {
    let lock_xsec_pb = locked.and_then(|locked| locked.xsec_pb);
    let lock_unc = locked.and_then(|locked| locked.unc);
    let ratio = entry
        .and_then(|entry| usable_xsec(entry, locked))
        .zip(lock_xsec_pb.filter(|v| v.is_finite() && *v != 0.0))
        .map(|(table_pb, lock_pb)| table_pb / lock_pb);
    TableAuditRow {
        name: name.to_string(),
        table_xsec_pb: entry.and_then(|entry| entry.xsec_pb),
        lock_xsec_pb,
        ratio,
        table_unc_down_rel: entry.and_then(|entry| entry.unc_down_rel),
        table_unc_up_rel: entry.and_then(|entry| entry.unc_up_rel),
        lock_unc_down_rel: lock_unc.map(|unc| unc.down),
        lock_unc_up_rel: lock_unc.map(|unc| unc.up),
        status,
    }
}

fn invalid_sample<T>(sample: &LockedSample, reason: String) -> Result<T> {
    Err(XsecError::InvalidLock(format!(
        "lock sample '{}' {reason}",
        sample.name
    )))
}

/// Verify that a locked sample's recorded `xsec_pb` and `unc` (total, components, correlation
/// tags, and `given_total`) match the pinned packs mounted in `registry`.
fn verify_sample_against_registry(sample: &LockedSample, registry: &PackRegistry) -> Result<()> {
    let Some(process_ref) = sample.process.as_deref().filter(|_| !sample.overridden) else {
        return Ok(());
    };
    let (_, process) = resolve_pinned_process_strict(process_ref, sample.sqrt_s_gev, registry)?;
    let anchor = process.evaluate(&process.select_params(&sample.params))?;
    let mut expected_pb = anchor.xsec.pb();

    // Distinct pack branching ratios with how often each is applied.
    let mut brs: BTreeMap<String, (TheoryUnc, usize)> = BTreeMap::new();
    if let Some(recipe) = &sample.deferred_recipe {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for term in &recipe.br {
            match term {
                BrTerm::Ref(reference) => *counts.entry(reference).or_default() += 1,
                BrTerm::Literal(literal) => expected_pb *= literal.value,
            }
        }
        for (reference, count) in counts {
            let (pack, br) = registry.resolve_br(reference)?;
            let (value, unc) = br.evaluate(&sample.params)?;
            expected_pb *= powi(value, count as i32)?;
            brs.insert(pack.pinned_ref(&br.id.slug), (unc, count));
        }
        expected_pb *= recipe.filter_eff * recipe.multiplicity * recipe.k_factor * recipe.k_ew;
    } else {
        for term in sample.terms.iter().filter(|term| term.role != "anchor") {
            let from_pack = (term.role == "br")
                .then(|| registry.resolve_br(term.reference.as_deref()?).ok())
                .flatten();
            let Some((pack, br)) = from_pack else {
                expected_pb *= powi(term.value, term.power)?;
                continue;
            };
            let (value, unc) = br.evaluate(&sample.params)?;
            expected_pb *= powi(value, term.power)?;
            let count = term.power.max(1) as usize;
            brs.entry(pack.pinned_ref(&br.id.slug))
                .and_modify(|(_, seen)| *seen += count)
                .or_insert((unc, count));
        }
    }

    if let Some(recorded_pb) = sample.xsec_pb {
        if !agrees_within(recorded_pb, expected_pb, 1e-9) {
            return invalid_sample(sample, format!(
                "recorded xsec_pb ({recorded_pb}) disagrees with pinned pack recomputation ({expected_pb})"
            ));
        }
    }

    let has_brs = !brs.is_empty();
    let expected = combine_repeated_brs(Some(process_ref), Some(&anchor.unc), brs)?;
    match (&sample.unc, &expected) {
        // Deferred off-node samples legitimately omit `unc` (resolved from packs on demand).
        (None, _) if sample.xsec_pb.is_none() => Ok(()),
        (None, Some(expected)) => {
            let total = expected.total()?;
            if total.down > 0.0 || total.up > 0.0 {
                return invalid_sample(
                    sample,
                    format!(
                        "is missing theory uncertainty expected from pinned pack (+{:.4}%/-{:.4}%)",
                        total.up * 100.0,
                        total.down * 100.0
                    ),
                );
            }
            Ok(())
        }
        (Some(recorded), None) => {
            let total = recorded.total()?;
            if total.down > 0.0 || total.up > 0.0 {
                return invalid_sample(
                    sample,
                    "carries unexpected theory uncertainty absent from pinned pack".to_string(),
                );
            }
            Ok(())
        }
        (Some(recorded), Some(expected)) => {
            verify_unc_matches_pack(sample, process_ref, recorded, expected, has_brs)
        }
        (None, None) => Ok(()),
    }
}

fn verify_unc_matches_pack(
    sample: &LockedSample,
    process_ref: &str,
    recorded: &TheoryUnc,
    expected: &TheoryUnc,
    has_brs: bool,
) -> Result<()> {
    // Compare `(down, up)` magnitudes and describe the pair when they differ.
    let mismatch = |recorded: (f64, f64), expected: (f64, f64)| {
        let differs = |a: f64, b: f64| (a - b).abs() > 1e-9 * a.max(b).max(1.0) + 1e-12;
        (differs(recorded.0, expected.0) || differs(recorded.1, expected.1)).then(|| {
            format!(
                "(-{}/+{}) disagrees with pinned pack (-{}/+{})",
                recorded.0, recorded.1, expected.0, expected.1
            )
        })
    };

    let expected_total = expected.total()?;
    let totals = [
        ("total uncertainty", Some(recorded.total()?)),
        ("given_total", recorded.given_total),
    ];
    for (what, total) in totals {
        let differs = total.and_then(|total| {
            mismatch(
                (total.down, total.up),
                (expected_total.down, expected_total.up),
            )
        });
        if let Some(differs) = differs {
            return invalid_sample(sample, format!("recorded {what} {differs}"));
        }
    }

    // Locks written by v0.1 dropped the branching-ratio components of a `Given` total.
    let is_v01_without_brs = recorded.total_rule == TotalRule::Given
        && has_brs
        && recorded
            .components
            .keys()
            .all(|name| expected.components.contains_key(name))
        && expected
            .components
            .keys()
            .all(|name| recorded.components.contains_key(name) || name.starts_with("br_"));
    if !is_v01_without_brs && recorded.components.len() != expected.components.len() {
        return invalid_sample(
            sample,
            format!(
                "recorded uncertainty components ({:?}) disagree with pinned pack ({:?})",
                recorded.components.keys().collect::<Vec<_>>(),
                expected.components.keys().collect::<Vec<_>>()
            ),
        );
    }

    for (name, component) in &recorded.components {
        let Some(from_pack) = expected.components.get(name) else {
            return invalid_sample(
                sample,
                format!("has unexpected uncertainty component '{name}' not present in pinned pack"),
            );
        };
        let differs = mismatch(
            (component.down, component.up),
            (from_pack.down, from_pack.up),
        );
        if let Some(differs) = differs {
            return invalid_sample(sample, format!("component '{name}' {differs}"));
        }
        let key = |tag: &Option<String>| {
            effective_correlation_key(Some(process_ref), name, tag.as_deref())
        };
        if key(&component.correlation) != key(&from_pack.correlation) {
            return invalid_sample(
                sample,
                format!(
                    "component '{name}' correlation tag ({:?}) disagrees with pinned pack ({:?})",
                    component.correlation, from_pack.correlation
                ),
            );
        }
    }
    Ok(())
}
