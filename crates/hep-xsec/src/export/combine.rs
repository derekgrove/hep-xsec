//! Adapter emitting asymmetric `lnN` nuisances, rate tables, `pyhf` `normsys` payloads,
//! and correlated systematic groups for `hep-combine`, CMS Combine, and `pyhf`.
//!
//! Asymmetric uncertainties are never symmetrized: every effect uses exact `(1 - down, 1 + up)`
//! kappas via [`crate::unc::AsymRel::to_combine_lnn`] and [`crate::unc::AsymRel::to_pyhf_normsys`],
//! and datacards always write explicit `kappa_down/kappa_up` whenever `(1 / kappa_up - kappa_down).abs() > 1e-9`
//! to prevent Combine's reciprocal single-number convention from distorting symmetric percentage errors.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::export::json::resolve_off_node_sample;
use crate::ledger::NormLedger;
use crate::lock::{LockFile, PackRegistry};
use crate::unc::{
    effective_nuisance_components, nuisance_name_from_correlation_key, sanitize_nuisance_token,
    AsymRel, PyhfNormSys, TheoryUnc, TotalRule,
};

/// Combination-compatible nuisance parameter naming convention for Combine / `pyhf` export.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NuisancePreset {
    /// Default canonical `xsec_<tag>` naming matching `correctionlib` 1-for-1.
    #[default]
    Default,
    /// CMS Run-3 combination nuisance naming convention (`QCDscale_ggH`, `pdf_Higgs_gg`, `alpha_s`, ...).
    CmsRun3,
    /// LHCHWG combination nuisance naming convention (`QCDscale_ggH`, `pdf_Higgs_gg`, `BR_hbb`, ...).
    Lhchwg,
}

/// One `(bin, process)` column in a multi-bin or process-mapped [`CombineExport`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CombineColumn {
    pub sample: String,
    pub bin: String,
    pub process: String,
    pub rate: f64,
}

/// Configuration for [`build_combine_from_lock`], [`build_combine_from_ledger`], and
/// [`export_combine_datacard`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombineOptions {
    /// Datacard channel/bin label (or bin prefix when `era_bins = true`; default: `"ch1"`).
    pub bin_name: String,
    /// When a sample carries only `given_total` (empty `components`), emit a per-sample total `lnN`.
    pub include_total_fallback: bool,
    /// Group nuisances by explicit `correlation` tags across samples (default: `true`).
    pub use_correlation_tags: bool,
    /// Process names classified as signal (`process_id <= 0`) in datacard export (required unless `nuisance_only = true`).
    pub signal_processes: Vec<String>,
    /// Optional mapping from sample name (`TT_22`) to shared Combine process name (`ttbar`).
    pub process_map: BTreeMap<String, String>,
    /// Emit one Combine bin per sample `era` / `campaign` (`<bin_name>_<era>`).
    pub era_bins: bool,
    /// Emit only the aligned `lnN` nuisance rows and `group = ...` block with provenance header comments.
    pub nuisance_only: bool,
    /// Combination-compatible nuisance naming preset (`Default`, `CmsRun3`, `Lhchwg`).
    pub nuisance_preset: NuisancePreset,
    /// Explicit post-preset nuisance renames (`old_name -> new_name`).
    pub nuisance_rename: BTreeMap<String, String>,
}

impl Default for CombineOptions {
    fn default() -> Self {
        Self {
            bin_name: "ch1".to_string(),
            include_total_fallback: true,
            use_correlation_tags: true,
            signal_processes: Vec::new(),
            process_map: BTreeMap::new(),
            era_bins: false,
            nuisance_only: false,
            nuisance_preset: NuisancePreset::Default,
            nuisance_rename: BTreeMap::new(),
        }
    }
}

impl CombineOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_bin_name(mut self, bin_name: impl Into<String>) -> Self {
        self.bin_name = bin_name.into();
        self
    }

    pub fn with_signal_processes(mut self, signals: Vec<String>) -> Self {
        self.signal_processes = signals;
        self
    }

    pub fn with_process_map(mut self, process_map: BTreeMap<String, String>) -> Self {
        self.process_map = process_map;
        self
    }

    pub fn with_era_bins(mut self, era_bins: bool) -> Self {
        self.era_bins = era_bins;
        self
    }

    pub fn with_nuisance_only(mut self, nuisance_only: bool) -> Self {
        self.nuisance_only = nuisance_only;
        self
    }

    pub fn with_nuisance_preset(mut self, preset: NuisancePreset) -> Self {
        self.nuisance_preset = preset;
        self
    }

    pub fn with_nuisance_rename(mut self, nuisance_rename: BTreeMap<String, String>) -> Self {
        self.nuisance_rename = nuisance_rename;
        self
    }
}

/// One asymmetric `lnN` nuisance parameter spanning one or more samples.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CombineNuisance {
    pub name: String,
    pub distribution: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_tag: Option<String>,
    pub component_kind: String,
    /// Per-sample `(kappa_down, kappa_up)` pairs — never symmetrized.
    pub effects: BTreeMap<String, (f64, f64)>,
    /// Equivalent `pyhf` `normsys` payloads (`{"hi": kappa_up, "lo": kappa_down}`).
    pub pyhf_normsys: BTreeMap<String, PyhfNormSys>,
}

/// Structured Combine / `hep-combine` / `pyhf` export bundle (`xsec-combine/0`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CombineExport {
    pub schema: String,
    pub lock_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_sha256: Option<String>,
    /// `"xsec_pb"` (from `LockFile`) or `"expected_yield"` (from `NormLedger`).
    pub rates_kind: String,
    pub rates: BTreeMap<String, f64>,
    /// Multi-bin / process-mapped column layout (populated when `era_bins = true` or `process_map` is non-empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<CombineColumn>,
    pub nuisances: Vec<CombineNuisance>,
    /// Combine nuisance groups (`<group> group = <nuis1> <nuis2> ...`).
    pub groups: BTreeMap<String, Vec<String>>,
    pub refs: Vec<String>,
}

/// Sanitize a string into a valid Combine identifier matching `[A-Za-z0-9_]+`.
fn sanitize_combine_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_us = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "xsec".to_string()
    } else {
        out
    }
}

fn sample_nuisance_name(sample: &str, comp: &str) -> String {
    format!(
        "xsec_{}_{}",
        sanitize_nuisance_token(sample),
        sanitize_nuisance_token(comp)
    )
}

fn group_name_for_component(component_kind: &str) -> String {
    match component_kind {
        "scale" => "theory_scale".to_string(),
        "pdf" => "theory_pdf".to_string(),
        "alphas" => "theory_alphas".to_string(),
        "pdf_alphas" => "theory_pdf_alphas".to_string(),
        "m_top" | "mtop" => "theory_mtop".to_string(),
        other if other.starts_with("br_") => "theory_br".to_string(),
        other => format!("theory_{}", sanitize_combine_ident(other)),
    }
}

struct NuisanceAccum {
    correlation_tag: Option<String>,
    component_kinds: BTreeSet<String>,
    /// Accumulated `(down, up)` relative magnitudes per sample (linearly combined if the same
    /// correlation key appears on two components within the same sample).
    rel_effects: BTreeMap<String, (f64, f64)>,
}

struct SampleCombineInput<'a> {
    name: &'a str,
    process: Option<&'a str>,
    rate: f64,
    unc: Option<&'a TheoryUnc>,
    refs: &'a [String],
}

fn allocate_unique_name(base_name: String, used_names: &mut BTreeSet<String>) -> String {
    if used_names.insert(base_name.clone()) {
        return base_name;
    }
    let mut suffix = 2usize;
    loop {
        let cand = format!("{base_name}_{suffix}");
        if used_names.insert(cand.clone()) {
            return cand;
        }
        suffix += 1;
    }
}

fn allocate_nuisance_name(
    base_name: String,
    corr_tag: Option<&str>,
    tag_to_name: &mut BTreeMap<String, String>,
    used_names: &mut BTreeSet<String>,
) -> String {
    if let Some(tag) = corr_tag {
        if let Some(existing) = tag_to_name.get(tag) {
            return existing.clone();
        }
        let assigned = allocate_unique_name(base_name, used_names);
        tag_to_name.insert(tag.to_string(), assigned.clone());
        assigned
    } else {
        allocate_unique_name(base_name, used_names)
    }
}

fn build_combine_core(
    lock_sha256: String,
    ledger_sha256: Option<String>,
    rates_kind: &str,
    samples: &[SampleCombineInput<'_>],
    opts: &CombineOptions,
) -> Result<CombineExport> {
    if samples.is_empty() {
        return Err(XsecError::ExportError(
            "cannot build Combine export with zero samples".to_string(),
        ));
    }

    let mut rates = BTreeMap::new();
    let mut ref_set = BTreeSet::new();
    let mut accums: BTreeMap<String, NuisanceAccum> = BTreeMap::new();
    let mut tag_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut used_names: BTreeSet<String> = BTreeSet::new();

    for s in samples {
        if !s.rate.is_finite() || s.rate <= 0.0 {
            return Err(XsecError::ExportError(format!(
                "sample '{}' has non-positive or non-finite rate {} ({rates_kind}); Combine lnN requires strictly positive rates",
                s.name, s.rate
            )));
        }
        rates.insert(s.name.to_string(), s.rate);
        for r in s.refs {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                ref_set.insert(trimmed.to_string());
            }
        }

        let Some(unc) = s.unc else {
            continue;
        };
        unc.validate()?;

        if !opts.include_total_fallback
            && unc.total_rule == TotalRule::Given
            && unc.components.is_empty()
        {
            continue;
        }

        let effs = effective_nuisance_components(s.process, unc)?;
        for eff in effs {
            if eff.down_rel == 0.0 && eff.up_rel == 0.0 {
                continue;
            }
            // Validate individually first so down >= 1.0 immediately reports a crisp error.
            let _ = AsymRel::new(eff.down_rel, eff.up_rel)?.to_combine_lnn()?;

            let (base_name, corr_tag) = if opts.use_correlation_tags {
                if let Some(key) = eff.correlation_key {
                    (nuisance_name_from_correlation_key(&key), Some(key))
                } else {
                    (sample_nuisance_name(s.name, &eff.component_name), None)
                }
            } else {
                (sample_nuisance_name(s.name, &eff.component_name), None)
            };

            let nuis_name = allocate_nuisance_name(
                base_name,
                corr_tag.as_deref(),
                &mut tag_to_name,
                &mut used_names,
            );

            let entry = accums.entry(nuis_name).or_insert_with(|| NuisanceAccum {
                correlation_tag: corr_tag,
                component_kinds: BTreeSet::new(),
                rel_effects: BTreeMap::new(),
            });
            entry.component_kinds.insert(eff.component_name);
            entry
                .rel_effects
                .entry(s.name.to_string())
                .and_modify(|(d, u)| {
                    // Two components sharing the exact same correlation key on the same
                    // sample are 100% correlated and add linearly.
                    *d += eff.down_rel;
                    *u += eff.up_rel;
                })
                .or_insert((eff.down_rel, eff.up_rel));
        }
    }

    let mut nuisances = Vec::with_capacity(accums.len());
    let mut group_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (name, acc) in accums {
        let component_kind = if acc.component_kinds.len() == 1 {
            acc.component_kinds.into_iter().next().unwrap()
        } else if acc.component_kinds.contains("pdf_alphas")
            && acc
                .component_kinds
                .iter()
                .all(|k| matches!(k.as_str(), "pdf" | "alphas" | "pdf_alphas"))
        {
            "pdf_alphas".to_string()
        } else {
            acc.component_kinds
                .into_iter()
                .next()
                .unwrap_or_else(|| "other".to_string())
        };

        let mut effects = BTreeMap::new();
        let mut pyhf_normsys = BTreeMap::new();
        for (sample_name, (dn, up)) in acc.rel_effects {
            let rel = AsymRel::new(dn, up)?;
            let lnn = rel.to_combine_lnn()?;
            let normsys = rel.to_pyhf_normsys()?;
            effects.insert(sample_name.clone(), lnn);
            pyhf_normsys.insert(sample_name, normsys);
        }

        let kind_group = group_name_for_component(&component_kind);
        group_sets
            .entry(kind_group)
            .or_default()
            .insert(name.clone());
        group_sets
            .entry("theory_xsec".to_string())
            .or_default()
            .insert(name.clone());

        nuisances.push(CombineNuisance {
            name,
            distribution: "lnN".to_string(),
            correlation_tag: acc.correlation_tag,
            component_kind,
            effects,
            pyhf_normsys,
        });
    }

    let groups: BTreeMap<String, Vec<String>> = group_sets
        .into_iter()
        .filter(|(_, members)| !members.is_empty())
        .map(|(k, members)| (k, members.into_iter().collect()))
        .collect();

    Ok(CombineExport {
        schema: "xsec-combine/0".to_string(),
        lock_sha256,
        ledger_sha256,
        rates_kind: rates_kind.to_string(),
        rates,
        columns: Vec::new(),
        nuisances,
        groups,
        refs: ref_set.into_iter().collect(),
    })
}

pub fn build_combine_from_lock(
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    opts: &CombineOptions,
) -> Result<CombineExport> {
    crate::ledger::verify_lock_hash(lock)?;
    if let Some(reg) = registry {
        lock.verify_lock_packs(reg)?;
    }

    struct OwnedCombineSample {
        name: String,
        process: Option<String>,
        rate: f64,
        unc: Option<TheoryUnc>,
        refs: Vec<String>,
    }

    let mut owned: Vec<OwnedCombineSample> = Vec::with_capacity(lock.payload.samples.len());

    for (name, sample) in &lock.payload.samples {
        let (xsec_pb, unc) = if let Some(xs) = sample.xsec_pb {
            (xs, sample.unc.clone())
        } else if !sample.overridden {
            let Some(reg) = registry else {
                return Err(XsecError::ExportError(format!(
                    "sample '{name}' is deferred off-node; a PackRegistry is required to evaluate deferred off-node samples for Combine export"
                )));
            };
            let Some(resolved) = resolve_off_node_sample(sample, reg)? else {
                return Err(XsecError::ExportError(format!(
                    "deferred sample '{name}' could not be resolved against the provided PackRegistry"
                )));
            };
            (resolved.xsec_pb, sample.unc.clone().or(resolved.unc))
        } else {
            return Err(XsecError::ExportError(format!(
                "overridden sample '{name}' is missing xsec_pb"
            )));
        };
        owned.push(OwnedCombineSample {
            name: name.clone(),
            process: sample.process.clone(),
            rate: xsec_pb,
            unc,
            refs: sample.refs.clone(),
        });
    }

    let inputs: Vec<SampleCombineInput<'_>> = owned
        .iter()
        .map(|s| SampleCombineInput {
            name: s.name.as_str(),
            process: s.process.as_deref(),
            rate: s.rate,
            unc: s.unc.as_ref(),
            refs: s.refs.as_slice(),
        })
        .collect();

    build_combine_core(lock.lock_sha256.clone(), None, "xsec_pb", &inputs, opts)
}

pub fn build_combine_from_ledger(
    ledger: &NormLedger,
    opts: &CombineOptions,
) -> Result<CombineExport> {
    ledger.verify_hash()?;
    let inputs: Vec<SampleCombineInput<'_>> = ledger
        .payload
        .samples
        .iter()
        .map(|(name, sample)| SampleCombineInput {
            name: name.as_str(),
            process: sample.process.as_deref(),
            rate: sample.expected_yield,
            unc: sample.unc.as_ref(),
            refs: sample.refs.as_slice(),
        })
        .collect();

    build_combine_core(
        ledger.payload.lock_sha256.clone(),
        Some(ledger.ledger_sha256.clone()),
        "expected_yield",
        &inputs,
        opts,
    )
}

pub fn export_combine_json(export: &CombineExport) -> Result<String> {
    Ok(serde_json::to_string_pretty(export)?)
}

fn validate_combine_token(field: &str, token: &str) -> Result<()> {
    let trimmed = token.trim();
    if trimmed.is_empty()
        || trimmed != token
        || token.chars().any(char::is_whitespace)
        || token.contains('#')
        || token.starts_with("--")
    {
        return Err(XsecError::ExportError(format!(
            "invalid Combine {field} token '{token}': must be non-empty, whitespace-free, without '#' or leading '--'"
        )));
    }
    Ok(())
}

fn format_datacard_rate(rate: f64) -> String {
    let r = if rate == 0.0 { 0.0 } else { rate };
    let abs = r.abs();
    if abs > 0.0 && !(1.0e-6..1.0e12).contains(&abs) {
        format!("{r:e}")
    } else {
        format!("{r}")
    }
}

fn format_datacard_lnn(kappa_down: f64, kappa_up: f64) -> Result<String> {
    if !kappa_down.is_finite() || kappa_down <= 0.0 || !kappa_up.is_finite() || kappa_up <= 0.0 {
        return Err(XsecError::InvalidUncertainty(format!(
            "Combine lnN kappas must be finite and > 0 (got {kappa_down}/{kappa_up})"
        )));
    }
    if kappa_down < 1.0e-6 || kappa_up < 1.0e-6 {
        return Err(XsecError::InvalidUncertainty(format!(
            "Combine lnN kappas must be >= 1e-6 to avoid zero underflow in datacard text (got {kappa_down}/{kappa_up})"
        )));
    }
    // In Combine, a single number `k` means `(1/k, k)`, NOT `(1-d, 1+d)`.
    // Emit explicit asymmetric `kappa_down/kappa_up` whenever `(1/kappa_up - kappa_down).abs() > 1e-9`
    // so zero silent symmetrization or reciprocal distortion ever occurs.
    if (1.0 / kappa_up - kappa_down).abs() <= 1e-9 {
        Ok(format!("{kappa_up:.6}"))
    } else {
        Ok(format!("{kappa_down:.6}/{kappa_up:.6}"))
    }
}

/// Render a CMS Combine / `hep-combine` text datacard with exact asymmetric `k_down/k_up` `lnN`
/// lines and `group = ...` declarations.
pub fn export_combine_datacard(export: &CombineExport, opts: &CombineOptions) -> Result<String> {
    if export.rates.is_empty() {
        return Err(XsecError::ExportError(
            "cannot emit Combine datacard with zero processes".to_string(),
        ));
    }
    if opts.signal_processes.is_empty() {
        return Err(XsecError::ExportError(
            "Combine datacard export requires at least one signal process (pass --signal / signal_processes)"
                .to_string(),
        ));
    }
    validate_combine_token("bin_name", &opts.bin_name)?;

    // Build ordered process list, sanitizing only if a sample name would violate Combine syntax.
    let mut proc_keys: Vec<String> = Vec::with_capacity(export.rates.len());
    let mut proc_labels: Vec<String> = Vec::with_capacity(export.rates.len());
    let mut proc_rates: Vec<String> = Vec::with_capacity(export.rates.len());
    let mut used_labels: BTreeSet<String> = BTreeSet::new();

    for (raw_name, &rate) in &export.rates {
        if !rate.is_finite() || rate <= 0.0 {
            return Err(XsecError::ExportError(format!(
                "process '{raw_name}' has non-positive or non-finite rate {rate}; Combine datacard requires strictly positive rates"
            )));
        }
        let mut label = if raw_name.chars().any(char::is_whitespace)
            || raw_name.contains('#')
            || raw_name.starts_with("--")
            || raw_name.parse::<i64>().is_ok()
        {
            let clean = sanitize_combine_ident(raw_name);
            if clean.parse::<i64>().is_ok() {
                format!("proc_{clean}")
            } else {
                clean
            }
        } else {
            raw_name.clone()
        };
        if !used_labels.insert(label.clone()) {
            let base = label.clone();
            let mut idx = 2usize;
            loop {
                let cand = format!("{base}_{idx}");
                if used_labels.insert(cand.clone()) {
                    label = cand;
                    break;
                }
                idx += 1;
            }
        }
        proc_keys.push(raw_name.clone());
        proc_labels.push(label);
        proc_rates.push(format_datacard_rate(rate));
    }

    // Assign process IDs (`<= 0` for signal, `>= 1` for background).
    let sig_set: BTreeSet<&str> = opts.signal_processes.iter().map(String::as_str).collect();
    let mut proc_ids: Vec<i64> = Vec::with_capacity(proc_keys.len());
    let mut next_sig = 0i64;
    let mut next_bkg = 1i64;
    let mut matched_signals: BTreeSet<&str> = BTreeSet::new();
    for (raw, label) in proc_keys.iter().zip(proc_labels.iter()) {
        let match_raw = sig_set.contains(raw.as_str());
        let match_label = sig_set.contains(label.as_str());
        if match_raw {
            matched_signals.insert(raw.as_str());
        }
        if match_label {
            matched_signals.insert(label.as_str());
        }
        if match_raw || match_label {
            proc_ids.push(next_sig);
            next_sig -= 1;
        } else {
            proc_ids.push(next_bkg);
            next_bkg += 1;
        }
    }
    let unmatched: Vec<&str> = sig_set
        .iter()
        .copied()
        .filter(|s| !matched_signals.contains(s))
        .collect();
    if !unmatched.is_empty() {
        return Err(XsecError::ExportError(format!(
            "configured signal_processes contains unknown process name(s) {unmatched:?} not present in the Combine export"
        )));
    }

    let proc_id_strs: Vec<String> = proc_ids.iter().map(ToString::to_string).collect();

    // Prepare nuisance rows and compute column widths for clean aligned output.
    let mut nuis_rows: Vec<(String, String, Vec<String>)> =
        Vec::with_capacity(export.nuisances.len());
    for nuis in &export.nuisances {
        validate_combine_token("nuisance name", &nuis.name)?;
        validate_combine_token("nuisance distribution", &nuis.distribution)?;
        let mut cells = Vec::with_capacity(proc_keys.len());
        for key in &proc_keys {
            if let Some(&(kd, ku)) = nuis.effects.get(key) {
                cells.push(format_datacard_lnn(kd, ku)?);
            } else {
                cells.push("-".to_string());
            }
        }
        nuis_rows.push((nuis.name.clone(), nuis.distribution.clone(), cells));
    }

    let name_width = nuis_rows
        .iter()
        .map(|(n, _, _)| n.len())
        .max()
        .unwrap_or(0)
        .max("observation".len());
    let dist_width = nuis_rows
        .iter()
        .map(|(_, d, _)| d.len())
        .max()
        .unwrap_or(3)
        .max(3);

    let mut col_widths: Vec<usize> = vec![opts.bin_name.len(); proc_keys.len()];
    for (i, label) in proc_labels.iter().enumerate() {
        col_widths[i] = col_widths[i]
            .max(label.len())
            .max(proc_id_strs[i].len())
            .max(proc_rates[i].len());
    }
    for (_, _, cells) in &nuis_rows {
        for (i, cell) in cells.iter().enumerate() {
            col_widths[i] = col_widths[i].max(cell.len());
        }
    }

    let prefix_width = name_width + 2 + dist_width;
    let total_width = prefix_width + col_widths.iter().map(|w| w + 2).sum::<usize>();
    let sep = "-".repeat(total_width.max(40));

    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "# Generated by hep-xsec (schema: {})",
        export.schema
    );
    let _ = writeln!(&mut out, "# lock_sha256: {}", export.lock_sha256);
    if let Some(lsha) = &export.ledger_sha256 {
        let _ = writeln!(&mut out, "# ledger_sha256: {lsha}");
    }
    let _ = writeln!(&mut out, "# rates_kind: {}", export.rates_kind);
    if !export.refs.is_empty() {
        let _ = writeln!(&mut out, "# refs: {}", export.refs.join(", "));
    }
    let samples_without_unc: Vec<&str> = proc_keys
        .iter()
        .filter(|k| !export.nuisances.iter().any(|n| n.effects.contains_key(*k)))
        .map(String::as_str)
        .collect();
    if !samples_without_unc.is_empty() {
        let _ = writeln!(
            &mut out,
            "# Samples without theory uncertainties: {}",
            samples_without_unc.join(", ")
        );
    }
    let shares_pdf4lhc15 = export.nuisances.iter().any(|n| {
        (n.correlation_tag.as_deref() == Some("pdf4lhc15") || n.name == "xsec_pdf4lhc15")
            && n.effects.len() > 1
    });
    if shares_pdf4lhc15 {
        let _ = writeln!(
            &mut out,
            "# Note: xsec_pdf4lhc15 is shared across gg and qqbar Higgs production modes in yr4/interim-2024 (to be split in r5)."
        );
    }
    let _ = writeln!(&mut out, "imax 1 number of channels");
    let _ = writeln!(
        &mut out,
        "jmax {} number of backgrounds",
        proc_keys.len() - 1
    );
    let _ = writeln!(&mut out, "kmax * number of nuisance parameters");
    let _ = writeln!(&mut out, "{sep}");
    let _ = writeln!(&mut out, "bin          {}", opts.bin_name);
    let _ = writeln!(&mut out, "observation  0");
    let _ = writeln!(&mut out, "{sep}");

    let write_rate_row = |buf: &mut String, key: &str, vals: &[&str]| {
        let _ = write!(buf, "{key:<prefix_width$}");
        for (val, &w) in vals.iter().zip(col_widths.iter()) {
            let _ = write!(buf, "  {val:>w$}");
        }
        buf.push('\n');
    };

    let bin_cols: Vec<&str> = vec![opts.bin_name.as_str(); proc_keys.len()];
    let label_refs: Vec<&str> = proc_labels.iter().map(String::as_str).collect();
    let id_refs: Vec<&str> = proc_id_strs.iter().map(String::as_str).collect();
    let rate_refs: Vec<&str> = proc_rates.iter().map(String::as_str).collect();

    write_rate_row(&mut out, "bin", &bin_cols);
    write_rate_row(&mut out, "process", &label_refs);
    write_rate_row(&mut out, "process", &id_refs);
    write_rate_row(&mut out, "rate", &rate_refs);
    let _ = writeln!(&mut out, "{sep}");

    for (name, dist, cells) in &nuis_rows {
        let _ = write!(&mut out, "{name:<name_width$}  {dist:<dist_width$}");
        for (cell, &w) in cells.iter().zip(col_widths.iter()) {
            let _ = write!(&mut out, "  {cell:>w$}");
        }
        out.push('\n');
    }

    let mut wrote_group = false;
    for (group_name, members) in &export.groups {
        if members.is_empty() {
            continue;
        }
        validate_combine_token("group name", group_name)?;
        for m in members {
            validate_combine_token("group member", m)?;
        }
        if !wrote_group {
            let _ = writeln!(&mut out, "{sep}");
            wrote_group = true;
        }
        let _ = writeln!(&mut out, "{group_name} group = {}", members.join(" "));
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{LedgerSample, LumiWeight, NormLedgerPayload};
    use crate::lock::{LockPayload, LockedSample};
    use crate::unc::UncComponent;

    fn make_hh_and_tt_lock() -> LockFile {
        let mut samples = BTreeMap::new();

        // HH with strongly asymmetric +7.3% / -21.0% scale+mtop + correlated pdf_alphas!
        let mut hh_comps = BTreeMap::new();
        hh_comps.insert(
            "scale".to_string(),
            UncComponent::new(0.210, 0.073, Some("hh_scale_mtop".into())).unwrap(),
        );
        hh_comps.insert(
            "pdf_alphas".to_string(),
            UncComponent::new(0.030, 0.030, Some("pdf4lhc21".into())).unwrap(),
        );
        samples.insert(
            "ggHH_SM".to_string(),
            LockedSample {
                name: "ggHH_SM".into(),
                dataset: None,
                campaign: Some("Summer22EE".into()),
                sqrt_s_gev: 13600,
                process: Some("lhc-higgs-wg:gghh@interim-2024".into()),
                order: None,
                exact_node: true,
                signed: false,
                params: BTreeMap::new(),
                xsec_pb: Some(0.03413),
                generator_xsec_pb: None,
                factors: None,
                deferred_recipe: None,
                deferred_brackets: None,
                terms: Vec::new(),
                implied_k: None,
                unc: Some(TheoryUnc::new(TotalRule::Quadrature, None, hh_comps).unwrap()),
                overridden: false,
                override_reason: None,
                refs: vec!["LHCHWG:HH".into()],
            },
        );

        let mut tt_comps = BTreeMap::new();
        tt_comps.insert(
            "scale".to_string(),
            UncComponent::new(0.035, 0.024, Some("top_ttbar_scale".into())).unwrap(),
        );
        tt_comps.insert(
            "pdf_alphas".to_string(),
            UncComponent::new(0.023, 0.023, Some("pdf4lhc21".into())).unwrap(),
        );
        tt_comps.insert(
            "m_top".to_string(),
            UncComponent::new(0.024, 0.025, Some("m_top".into())).unwrap(),
        );
        samples.insert(
            "TT_2L2Nu".to_string(),
            LockedSample {
                name: "TT_2L2Nu".into(),
                dataset: None,
                campaign: Some("Summer22EE".into()),
                sqrt_s_gev: 13600,
                process: Some("lhc-top:ttbar@2026.12".into()),
                order: None,
                exact_node: true,
                signed: false,
                params: BTreeMap::new(),
                xsec_pb: Some(923.6),
                generator_xsec_pb: None,
                factors: None,
                deferred_recipe: None,
                deferred_brackets: None,
                terms: Vec::new(),
                implied_k: None,
                unc: Some(TheoryUnc::new(TotalRule::Quadrature, None, tt_comps).unwrap()),
                overridden: false,
                override_reason: None,
                refs: vec!["Czakon:2013goa".into()],
            },
        );

        LockFile::from_payload(LockPayload {
            schema: "xsec-lock/0".into(),
            packs: BTreeMap::new(),
            samples,
            sources: BTreeMap::new(),
            suppressed_lints: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn combine_from_lock_preserves_asymmetry_correlates_tags_and_builds_groups() {
        let lock = make_hh_and_tt_lock();
        let opts = CombineOptions::new()
            .with_bin_name("sr_hh")
            .with_signal_processes(vec!["ggHH_SM".into()]);
        let exp = build_combine_from_lock(&lock, None, &opts).unwrap();

        assert_eq!(exp.schema, "xsec-combine/0");
        assert_eq!(exp.rates_kind, "xsec_pb");
        assert!(exp.ledger_sha256.is_none());
        assert!((exp.rates["ggHH_SM"] - 0.03413).abs() < 1e-12);
        assert!((exp.rates["TT_2L2Nu"] - 923.6).abs() < 1e-12);

        // Correlated PDF+alphas merges BOTH samples into ONE nuisance!
        let pdf = exp
            .nuisances
            .iter()
            .find(|n| n.name == "xsec_pdf4lhc21")
            .expect("correlated pdf4lhc21 nuisance");
        assert_eq!(pdf.effects.len(), 2);
        assert!((pdf.effects["ggHH_SM"].0 - 0.97).abs() < 1e-12);
        assert!((pdf.effects["ggHH_SM"].1 - 1.03).abs() < 1e-12);
        assert!((pdf.pyhf_normsys["TT_2L2Nu"].lo - 0.977).abs() < 1e-12);
        assert!((pdf.pyhf_normsys["TT_2L2Nu"].hi - 1.023).abs() < 1e-12);

        // Strongly asymmetric HH scale+mtop stays exact (0.790, 1.073), never symmetrized!
        let hh_scale = exp
            .nuisances
            .iter()
            .find(|n| n.name == "xsec_hh_scale_mtop")
            .expect("hh scale nuisance");
        assert!((hh_scale.effects["ggHH_SM"].0 - 0.790).abs() < 1e-12);
        assert!((hh_scale.effects["ggHH_SM"].1 - 1.073).abs() < 1e-12);

        // Groups include per-kind and overall theory_xsec.
        assert!(exp.groups["theory_scale"].contains(&"xsec_hh_scale_mtop".to_string()));
        assert!(exp.groups["theory_scale"].contains(&"xsec_top_ttbar_scale".to_string()));
        assert_eq!(exp.groups["theory_pdf_alphas"], vec!["xsec_pdf4lhc21"]);
        assert_eq!(exp.groups["theory_mtop"], vec!["xsec_m_top"]);
        assert_eq!(exp.groups["theory_xsec"].len(), 4);

        // Datacard prints shortest round-trip rates and explicit asymmetric k_down/k_up even for symmetric percentage errors!
        let card = export_combine_datacard(&exp, &opts).unwrap();
        assert!(card.contains("imax 1"));
        assert!(card.contains("jmax 1"));
        assert!(card.contains("kmax *"));
        assert!(card.contains("0.03413"));
        assert!(card.contains("923.6"));
        assert!(!card.contains("923.600000"));
        assert!(card.contains("0.790000/1.073000"));
        // 3% symmetric error MUST print 0.970000/1.030000, NOT single 1.030000 (which Combine reads as 1/1.03)!
        assert!(card.contains("0.970000/1.030000"));
        assert!(card.contains("theory_xsec group ="));
        assert!(card.contains(&lock.lock_sha256));

        // M7: Empty signal_processes MUST fail with ExportError!
        let err_no_sig = export_combine_datacard(&exp, &CombineOptions::default()).unwrap_err();
        assert!(matches!(err_no_sig, XsecError::ExportError(_)));

        // JSON round-trip works cleanly.
        let j = export_combine_json(&exp).unwrap();
        let parsed: CombineExport = serde_json::from_str(&j).unwrap();
        assert_eq!(parsed, exp);
    }

    #[test]
    fn combine_from_ledger_uses_expected_yield_and_stamps_ledger_sha() {
        let mut samples = BTreeMap::new();
        samples.insert(
            "Sig".to_string(),
            LedgerSample {
                name: "Sig".into(),
                dataset: None,
                era: Some("2022EE".into()),
                campaign: None,
                sqrt_s_gev: 13600,
                process: None,
                params: BTreeMap::new(),
                xsec_pb: 1.0,
                lumi_inv_pb: 1000.0,
                sum_gen_weights: 10_000.0,
                n_events_raw: 10_000,
                f_neg: None,
                n_eff: None,
                sum_gen_weights_sq: None,
                mc_stat_yield: None,
                mc_stat_rel: None,
                input_digest: None,
                lumi_weight: LumiWeight::new(0.1).unwrap(),
                expected_yield: 1000.0,
                signed: false,
                signed_norm_policy: None,
                unc: Some(
                    TheoryUnc::new(
                        TotalRule::Given,
                        Some(AsymRel::new(0.10, 0.08).unwrap()),
                        BTreeMap::new(),
                    )
                    .unwrap(),
                ),
                total_yield_shift: None,
                component_yield_shifts: BTreeMap::new(),
                refs: vec!["Ref:2026".into()],
            },
        );
        let ledger = NormLedger::from_payload(NormLedgerPayload {
            schema: "xsec-ledger/0".into(),
            lock_sha256: "f".repeat(64),
            packs: BTreeMap::new(),
            eras_inv_pb: BTreeMap::from([("2022EE".into(), 1000.0)]),
            samples,
            total_expected_yield: 1000.0,
            total_mc_stat_yield: None,
            correlated_yield_shifts: BTreeMap::new(),
            total_correlated_yield_shift: None,
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        let opts = CombineOptions::default();
        let exp = build_combine_from_ledger(&ledger, &opts).unwrap();
        assert_eq!(exp.rates_kind, "expected_yield");
        assert_eq!(
            exp.ledger_sha256.as_deref(),
            Some(ledger.ledger_sha256.as_str())
        );
        assert!((exp.rates["Sig"] - 1000.0).abs() < 1e-12);
        // Empty-component Given total emits total fallback nuisance!
        assert_eq!(exp.nuisances.len(), 1);
        assert_eq!(exp.nuisances[0].name, "xsec_Sig_total");
        assert!((exp.nuisances[0].effects["Sig"].0 - 0.90).abs() < 1e-12);
        assert!((exp.nuisances[0].effects["Sig"].1 - 1.08).abs() < 1e-12);
    }

    #[test]
    fn combine_rejects_non_positive_rates_and_down_ge_1() {
        let mut lock = make_hh_and_tt_lock();
        lock.payload.samples.get_mut("ggHH_SM").unwrap().xsec_pb = Some(-0.5);
        let lock = LockFile::from_payload(lock.payload).unwrap();
        let err = build_combine_from_lock(&lock, None, &CombineOptions::default()).unwrap_err();
        assert!(matches!(err, XsecError::ExportError(_)));

        let mut lock2 = make_hh_and_tt_lock();
        let mut bad = BTreeMap::new();
        bad.insert("scale".into(), UncComponent::new(1.0, 0.2, None).unwrap());
        lock2.payload.samples.get_mut("ggHH_SM").unwrap().unc =
            Some(TheoryUnc::new(TotalRule::Quadrature, None, bad).unwrap());
        let lock2 = LockFile::from_payload(lock2.payload).unwrap();
        let err2 = build_combine_from_lock(&lock2, None, &CombineOptions::default()).unwrap_err();
        assert!(matches!(err2, XsecError::InvalidUncertainty(_)));
    }
}
