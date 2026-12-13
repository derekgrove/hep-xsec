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
    correlation_tags: BTreeSet<String>,
    component_kinds: BTreeSet<String>,
    /// Accumulated `(down, up)` relative magnitudes per sample (linearly combined if the same
    /// correlation key or unified nuisance appears on two components within the same sample).
    rel_effects: BTreeMap<String, (f64, f64)>,
}

struct SampleCombineInput<'a> {
    name: &'a str,
    era: Option<&'a str>,
    process: Option<&'a str>,
    rate: f64,
    unc: Option<&'a TheoryUnc>,
    refs: &'a [String],
}

fn sanitize_process_label(raw_name: &str) -> String {
    if raw_name.trim().is_empty()
        || raw_name.trim() != raw_name
        || raw_name.chars().any(char::is_whitespace)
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
        raw_name.to_string()
    }
}

fn format_era_bin(bin_prefix: &str, sample_name: &str, raw_era: Option<&str>) -> Result<String> {
    let era = raw_era
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            XsecError::ExportError(format!(
                "era_bins requires every sample to declare an 'era' or 'campaign', but sample '{sample_name}' has neither"
            ))
        })?;
    if !era.chars().any(|c| c.is_ascii_alphanumeric()) {
        return Err(XsecError::ExportError(format!(
            "sample '{sample_name}' has era/campaign '{era}' with no alphanumeric characters for Combine bin naming"
        )));
    }
    let sanitized_era = sanitize_combine_ident(era);
    let bin = if bin_prefix.is_empty() {
        if sanitized_era
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_digit)
        {
            format!("era_{sanitized_era}")
        } else {
            sanitized_era
        }
    } else {
        validate_combine_token("bin_name", bin_prefix)?;
        format!("{bin_prefix}_{sanitized_era}")
    };
    validate_combine_token("bin", &bin)?;
    Ok(bin)
}

fn preset_pdf4lhc15_name(sample_process: Option<&str>) -> &'static str {
    let slug = sample_process
        .and_then(crate::unc::canonical_pack_slug)
        .map(|(_, s)| s)
        .or(sample_process)
        .map(str::to_ascii_lowercase);
    match slug.as_deref() {
        Some("ggf" | "ggzh" | "bbh") => "pdf_Higgs_gg",
        Some("vbf" | "wh" | "wph" | "wmh" | "zh") => "pdf_Higgs_qqbar",
        Some("tth" | "th_tchan" | "th_schan" | "twh") => "pdf_Higgs_ttH",
        _ => "pdf_Higgs",
    }
}

fn preset_pdf4lhc21_name(sample_process: Option<&str>) -> &'static str {
    let slug = sample_process
        .and_then(crate::unc::canonical_pack_slug)
        .map(|(_, s)| s)
        .or(sample_process)
        .map(str::to_ascii_lowercase);
    match slug.as_deref() {
        Some("single_top_tchan" | "single_top_tw") => "pdf_qg",
        Some("single_top_schan") => "pdf_qqbar",
        Some("ttbar" | "ttz" | "ttz_mt_scan") => "pdf_gg",
        _ => "pdf_gg",
    }
}

fn preset_nuisance_name(
    preset: NuisancePreset,
    raw_tag: &str,
    sample_process: Option<&str>,
) -> Option<&'static str> {
    match preset {
        NuisancePreset::Default => None,
        NuisancePreset::CmsRun3 | NuisancePreset::Lhchwg => {
            let direct = match raw_tag {
                "higgs_ggf_thu" => Some("QCDscale_ggH"),
                "higgs_vbf_scale" | "higgs_vbf_thu" => Some("QCDscale_qqH"),
                "higgs_wh_scale" | "higgs_wh_thu" | "higgs_zh_scale" | "higgs_zh_thu" => {
                    Some("QCDscale_VH")
                }
                "higgs_ggzh_scale" | "higgs_ggzh_thu" => Some("QCDscale_ggZH"),
                "higgs_tth_scale" | "higgs_tth_thu" => Some("QCDscale_ttH"),
                "higgs_th_tchan_scale" | "higgs_th_tchan_thu" => Some("QCDscale_tHq"),
                "higgs_th_schan_scale" | "higgs_th_schan_thu" => Some("QCDscale_tHq_schan"),
                "higgs_twh_scale" | "higgs_twh_thu" => Some("QCDscale_tHW"),
                "higgs_bbh_thu" => Some("QCDscale_bbH"),
                "higgs_bbh_mb" => Some("mb_bbH"),
                "top_ttbar_scale" => Some("QCDscale_ttbar"),
                "top_single_tchan_scale" => Some("QCDscale_singletop_tchan"),
                "top_single_schan_scale" => Some("QCDscale_singletop_schan"),
                "top_single_tw_scale" => Some("QCDscale_singletop_tW"),
                "top_ttz_scale" => Some("QCDscale_ttZ"),
                "top_ttw_scale" => Some("QCDscale_ttW"),
                "top_tttt_scale" => Some("QCDscale_tttt"),
                "pdf_Higgs_gg" => Some("pdf_Higgs_gg"),
                "pdf_Higgs_qqbar" => Some("pdf_Higgs_qqbar"),
                "pdf_Higgs_ttH" => Some("pdf_Higgs_ttH"),
                "pdf4lhc21" => Some(preset_pdf4lhc21_name(sample_process)),
                "alphas" => Some("alpha_s"),
                "m_top" => Some("mtop"),
                "nnpdf31_luxqed" => Some("pdf_qqbar"),
                "pdf4lhc15" => Some(preset_pdf4lhc15_name(sample_process)),
                _ => None,
            };
            if direct.is_some() {
                return direct;
            }
            let br_slug = raw_tag.strip_prefix("lhc-higgs-wg:").unwrap_or(raw_tag);
            match br_slug {
                "br_h_to_bb" => Some("BR_hbb"),
                "br_h_to_tautau" => Some("BR_htt"),
                "br_h_to_mumu" => Some("BR_hmm"),
                "br_h_to_gamgam" => Some("BR_hgg"),
                "br_h_to_zgam" => Some("BR_hzg"),
                "br_h_to_ww" => Some("BR_hww"),
                "br_h_to_zz" | "br_h_to_4l" | "br_h_to_4e" | "br_h_to_2e2mu" | "br_h_to_4l_emt" => {
                    Some("BR_hzz")
                }
                _ => None,
            }
        }
    }
}

fn allocate_unmapped_name(
    base_name: String,
    owner_key: &str,
    owner_to_name: &mut BTreeMap<String, String>,
    name_to_owner: &mut BTreeMap<String, String>,
) -> String {
    if let Some(existing) = owner_to_name.get(owner_key) {
        return existing.clone();
    }
    let assigned = if !name_to_owner.contains_key(&base_name) {
        base_name
    } else {
        let mut suffix = 2usize;
        loop {
            let cand = format!("{base_name}_{suffix}");
            if !name_to_owner.contains_key(&cand) {
                break cand;
            }
            suffix += 1;
        }
    };
    owner_to_name.insert(owner_key.to_string(), assigned.clone());
    name_to_owner.insert(assigned.clone(), owner_key.to_string());
    assigned
}

fn validate_process_map(process_map: &BTreeMap<String, String>) -> Result<()> {
    for (sample_key, mapped_proc) in process_map {
        if sample_key.trim().is_empty() {
            return Err(XsecError::ExportError(
                "process_map sample key must be non-empty".to_string(),
            ));
        }
        validate_combine_token("process_map target", mapped_proc)?;
        if mapped_proc.parse::<i64>().is_ok() {
            return Err(XsecError::ExportError(format!(
                "invalid Combine process_map target '{mapped_proc}' for sample '{sample_key}': process name must not be a plain integer"
            )));
        }
    }
    Ok(())
}

fn validate_nuisance_rename(nuisance_rename: &BTreeMap<String, String>) -> Result<()> {
    for (old_key, new_name) in nuisance_rename {
        if old_key.trim().is_empty() {
            return Err(XsecError::ExportError(
                "nuisance_rename source key must be non-empty".to_string(),
            ));
        }
        validate_combine_token("nuisance_rename target", new_name)?;
    }
    Ok(())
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

    validate_process_map(&opts.process_map)?;
    validate_nuisance_rename(&opts.nuisance_rename)?;
    if !opts.era_bins || !opts.bin_name.is_empty() {
        validate_combine_token("bin_name", &opts.bin_name)?;
    }

    let populate_columns = opts.era_bins || !opts.process_map.is_empty();
    let mut columns: Vec<CombineColumn> = Vec::new();
    let mut seen_bin_proc: BTreeMap<(String, String), String> = BTreeMap::new();

    let mut rates = BTreeMap::new();
    let mut ref_set = BTreeSet::new();
    let mut accums: BTreeMap<String, NuisanceAccum> = BTreeMap::new();
    let mut owner_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut name_to_owner: BTreeMap<String, String> = BTreeMap::new();

    for s in samples {
        if !s.rate.is_finite() || s.rate <= 0.0 {
            return Err(XsecError::ExportError(format!(
                "sample '{}' has non-positive or non-finite rate {} ({rates_kind}); Combine lnN requires strictly positive rates",
                s.name, s.rate
            )));
        }
        rates.insert(s.name.to_string(), s.rate);

        if populate_columns {
            let bin = if opts.era_bins {
                format_era_bin(&opts.bin_name, s.name, s.era)?
            } else {
                opts.bin_name.clone()
            };
            let process = match opts.process_map.get(s.name) {
                Some(mapped) => mapped.clone(),
                None => sanitize_process_label(s.name),
            };
            validate_combine_token("process", &process)?;
            if let Some(prev_sample) =
                seen_bin_proc.insert((bin.clone(), process.clone()), s.name.to_string())
            {
                return Err(XsecError::ExportError(format!(
                    "duplicate Combine (bin, process) collision ('{bin}', '{process}'): samples '{prev_sample}' and '{}' both map to process '{process}' in bin '{bin}'",
                    s.name
                )));
            }
            columns.push(CombineColumn {
                sample: s.name.to_string(),
                bin,
                process,
                rate: s.rate,
            });
        }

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

            let raw_corr = if opts.use_correlation_tags {
                eff.correlation_key
            } else {
                None
            };
            let default_name = match &raw_corr {
                Some(key) => nuisance_name_from_correlation_key(key),
                None => sample_nuisance_name(s.name, &eff.component_name),
            };

            let preset_name = raw_corr
                .as_deref()
                .and_then(|tag| preset_nuisance_name(opts.nuisance_preset, tag, s.process));

            let effective_corr_tag: Option<String> = match (raw_corr.as_deref(), preset_name) {
                (Some("pdf4lhc15" | "pdf4lhc21"), Some(split_name)) => Some(split_name.to_string()),
                (Some(tag), _) => Some(tag.to_string()),
                (None, _) => None,
            };

            let pre_rename_name = preset_name
                .map(str::to_string)
                .unwrap_or_else(|| default_name.clone());

            let explicit_rename = opts
                .nuisance_rename
                .get(&pre_rename_name)
                .or_else(|| opts.nuisance_rename.get(&default_name))
                .or_else(|| {
                    raw_corr
                        .as_deref()
                        .and_then(|rk| opts.nuisance_rename.get(rk))
                })
                .or_else(|| {
                    effective_corr_tag
                        .as_deref()
                        .and_then(|ek| opts.nuisance_rename.get(ek))
                });

            let nuis_name = if let Some(renamed) = explicit_rename {
                // Explicit user renames unify intentionally onto the requested name.
                renamed.clone()
            } else if let Some(mapped) = preset_name {
                // Preset mappings unify intentionally onto the canonical preset name
                // (e.g. higgs_wh_scale + higgs_zh_scale -> QCDscale_VH).
                mapped.to_string()
            } else {
                let owner_key = match &effective_corr_tag {
                    Some(tag) => format!("tag:{tag}"),
                    None => format!("sample:{}\0comp:{}", s.name, eff.component_name),
                };
                allocate_unmapped_name(
                    default_name,
                    &owner_key,
                    &mut owner_to_name,
                    &mut name_to_owner,
                )
            };

            let entry = accums.entry(nuis_name).or_insert_with(|| NuisanceAccum {
                correlation_tags: BTreeSet::new(),
                component_kinds: BTreeSet::new(),
                rel_effects: BTreeMap::new(),
            });
            if let Some(tag) = effective_corr_tag {
                entry.correlation_tags.insert(tag);
            }
            let base_kind = eff
                .component_name
                .split("__")
                .next()
                .unwrap_or(&eff.component_name)
                .to_string();
            entry.component_kinds.insert(base_kind);
            entry
                .rel_effects
                .entry(s.name.to_string())
                .and_modify(|(d, u)| {
                    // Two components sharing the exact same correlation key or unified nuisance
                    // on the same sample are 100% correlated and add linearly.
                    *d += eff.down_rel;
                    *u += eff.up_rel;
                })
                .or_insert((eff.down_rel, eff.up_rel));
        }
    }

    if populate_columns {
        columns.sort_by(|a, b| a.bin.cmp(&b.bin).then_with(|| a.process.cmp(&b.process)));
    }

    let mut nuisances = Vec::with_capacity(accums.len());
    let mut group_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (name, acc) in accums {
        let correlation_tag = match acc.correlation_tags.len() {
            0 => None,
            1 => acc.correlation_tags.into_iter().next(),
            _ => Some(name.clone()),
        };

        let component_kind = if acc.component_kinds.len() == 1 {
            acc.component_kinds.into_iter().next().unwrap()
        } else if acc.component_kinds.contains("pdf_alphas")
            && acc
                .component_kinds
                .iter()
                .all(|k| matches!(k.as_str(), "pdf" | "alphas" | "pdf_alphas"))
        {
            "pdf_alphas".to_string()
        } else if acc.component_kinds.contains("thu")
            && acc
                .component_kinds
                .iter()
                .all(|k| matches!(k.as_str(), "thu" | "pdf_th" | "scale"))
        {
            "thu".to_string()
        } else if acc.component_kinds.contains("scale")
            && acc
                .component_kinds
                .iter()
                .all(|k| matches!(k.as_str(), "scale" | "pdf_th"))
        {
            "scale".to_string()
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
            correlation_tag,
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
        columns,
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
        era: Option<String>,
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
            era: sample.campaign.clone(),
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
            era: s.era.as_deref(),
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
        .map(|(name, sample)| {
            let era = sample
                .era
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    sample
                        .campaign
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
            SampleCombineInput {
                name: name.as_str(),
                era,
                process: sample.process.as_deref(),
                rate: sample.expected_yield,
                unc: sample.unc.as_ref(),
                refs: sample.refs.as_slice(),
            }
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
///
/// Supports single-bin, multi-era (`era_bins = true`), process-mapped (`process_map`),
/// preset-named (`nuisance_preset`), and `nuisance_only = true` datacard exports.
pub fn export_combine_datacard(export: &CombineExport, opts: &CombineOptions) -> Result<String> {
    if export.rates.is_empty() && export.columns.is_empty() {
        return Err(XsecError::ExportError(
            "cannot emit Combine datacard with zero processes".to_string(),
        ));
    }
    if !opts.nuisance_only && opts.signal_processes.is_empty() {
        return Err(XsecError::ExportError(
            "Combine datacard export requires at least one signal process (pass --signal / signal_processes)"
                .to_string(),
        ));
    }

    // Resolve ordered `(bin, process)` columns.
    let mut columns: Vec<CombineColumn> = Vec::new();
    if !export.columns.is_empty() {
        let mut seen_bin_proc: BTreeMap<(String, String), String> = BTreeMap::new();
        for col in &export.columns {
            validate_combine_token("bin", &col.bin)?;
            validate_combine_token("process", &col.process)?;
            if col.process.parse::<i64>().is_ok() {
                return Err(XsecError::ExportError(format!(
                    "invalid Combine process token '{}' for sample '{}': process name must not be a plain integer",
                    col.process, col.sample
                )));
            }
            if !col.rate.is_finite() || col.rate <= 0.0 {
                return Err(XsecError::ExportError(format!(
                    "process '{}' (sample '{}') has non-positive or non-finite rate {}; Combine datacard requires strictly positive rates",
                    col.process, col.sample, col.rate
                )));
            }
            if let Some(prev) =
                seen_bin_proc.insert((col.bin.clone(), col.process.clone()), col.sample.clone())
            {
                return Err(XsecError::ExportError(format!(
                    "duplicate Combine (bin, process) collision ('{}', '{}'): samples '{}' and '{}' both occupy the same cell",
                    col.bin, col.process, prev, col.sample
                )));
            }
            columns.push(col.clone());
        }
        columns.sort_by(|a, b| a.bin.cmp(&b.bin).then_with(|| a.process.cmp(&b.process)));
    } else {
        if opts.era_bins {
            return Err(XsecError::ExportError(
                "era_bins datacard export requires a CombineExport built with era_bins = true (columns is empty)"
                    .to_string(),
            ));
        }
        validate_combine_token("bin_name", &opts.bin_name)?;
        validate_process_map(&opts.process_map)?;

        if !opts.process_map.is_empty() {
            let mut seen_bin_proc: BTreeMap<(String, String), String> = BTreeMap::new();
            for (raw_name, &rate) in &export.rates {
                if !rate.is_finite() || rate <= 0.0 {
                    return Err(XsecError::ExportError(format!(
                        "process '{raw_name}' has non-positive or non-finite rate {rate}; Combine datacard requires strictly positive rates"
                    )));
                }
                let proc_label = match opts.process_map.get(raw_name) {
                    Some(mapped) => mapped.clone(),
                    None => sanitize_process_label(raw_name),
                };
                validate_combine_token("process", &proc_label)?;
                if let Some(prev) = seen_bin_proc.insert(
                    (opts.bin_name.clone(), proc_label.clone()),
                    raw_name.clone(),
                ) {
                    return Err(XsecError::ExportError(format!(
                        "duplicate Combine (bin, process) collision ('{}', '{}'): samples '{}' and '{}' both map to process '{}' in bin '{}'",
                        opts.bin_name, proc_label, prev, raw_name, proc_label, opts.bin_name
                    )));
                }
                columns.push(CombineColumn {
                    sample: raw_name.clone(),
                    bin: opts.bin_name.clone(),
                    process: proc_label,
                    rate,
                });
            }
            columns.sort_by(|a, b| a.bin.cmp(&b.bin).then_with(|| a.process.cmp(&b.process)));
        } else {
            // Standard single-bin mode: sanitize only if a sample name would violate Combine syntax.
            let mut used_labels: BTreeSet<String> = BTreeSet::new();
            for (raw_name, &rate) in &export.rates {
                if !rate.is_finite() || rate <= 0.0 {
                    return Err(XsecError::ExportError(format!(
                        "process '{raw_name}' has non-positive or non-finite rate {rate}; Combine datacard requires strictly positive rates"
                    )));
                }
                let mut label = sanitize_process_label(raw_name);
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
                columns.push(CombineColumn {
                    sample: raw_name.clone(),
                    bin: opts.bin_name.clone(),
                    process: label,
                    rate,
                });
            }
        }
    }

    let distinct_bins: Vec<&str> = columns
        .iter()
        .map(|c| c.bin.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let distinct_processes: Vec<&str> = columns
        .iter()
        .map(|c| c.process.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assign process IDs (`<= 0` for signal, `>= 1` for background), assigning the exact same
    // integer process ID to identical process names across distinct bins.
    let proc_id_strs: Vec<String> = if !opts.nuisance_only || !opts.signal_processes.is_empty() {
        let sig_set: BTreeSet<&str> = opts.signal_processes.iter().map(String::as_str).collect();
        let mut signal_proc_names: BTreeSet<&str> = BTreeSet::new();
        let mut matched_signals: BTreeSet<&str> = BTreeSet::new();
        for col in &columns {
            let match_sample = sig_set.contains(col.sample.as_str());
            let match_proc = sig_set.contains(col.process.as_str());
            if match_sample {
                matched_signals.insert(col.sample.as_str());
            }
            if match_proc {
                matched_signals.insert(col.process.as_str());
            }
            if match_sample || match_proc {
                signal_proc_names.insert(col.process.as_str());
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

        let mut proc_id_map: BTreeMap<&str, i64> = BTreeMap::new();
        let mut next_sig = 0i64;
        let mut next_bkg = 1i64;
        for &proc_name in &distinct_processes {
            if signal_proc_names.contains(proc_name) {
                proc_id_map.insert(proc_name, next_sig);
                next_sig -= 1;
            } else {
                proc_id_map.insert(proc_name, next_bkg);
                next_bkg += 1;
            }
        }
        columns
            .iter()
            .map(|c| proc_id_map[c.process.as_str()].to_string())
            .collect()
    } else {
        Vec::new()
    };

    let proc_rates: Vec<String> = columns
        .iter()
        .map(|c| format_datacard_rate(c.rate))
        .collect();

    // Prepare nuisance rows and compute column widths for clean aligned output.
    let mut nuis_rows: Vec<(String, String, Vec<String>)> =
        Vec::with_capacity(export.nuisances.len());
    for nuis in &export.nuisances {
        validate_combine_token("nuisance name", &nuis.name)?;
        validate_combine_token("nuisance distribution", &nuis.distribution)?;
        let mut cells = Vec::with_capacity(columns.len());
        for col in &columns {
            if let Some(&(kd, ku)) = nuis.effects.get(&col.sample) {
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

    let mut col_widths: Vec<usize> = columns
        .iter()
        .enumerate()
        .map(|(i, col)| {
            let mut w = col.bin.len().max(col.process.len());
            if !opts.nuisance_only {
                w = w.max(proc_id_strs[i].len()).max(proc_rates[i].len());
            }
            w
        })
        .collect();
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
    if opts.nuisance_only {
        let col_labels: Vec<String> = columns
            .iter()
            .map(|c| format!("({},{})", c.bin, c.process))
            .collect();
        let _ = writeln!(&mut out, "# columns: {}", col_labels.join(" "));
    }
    let samples_without_unc: Vec<&str> = columns
        .iter()
        .filter(|c| {
            !export
                .nuisances
                .iter()
                .any(|n| n.effects.contains_key(&c.sample))
        })
        .map(|c| c.sample.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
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
            "# Note: xsec_pdf4lhc15 is shared across gg and qqbar Higgs production modes in yr4/interim-2024 (use lhc-higgs-wg@r5-2026 or --nuisance-preset cms-run3|lhchwg to split gg/qqbar/ttH PDFs)."
        );
    }
    let legacy_residual_samples: Vec<&str> = export
        .nuisances
        .iter()
        .filter(|n| n.component_kind == "residual")
        .flat_map(|n| n.effects.keys().map(String::as_str))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !legacy_residual_samples.is_empty() {
        let _ = writeln!(
            &mut out,
            "# Warning: sample(s) [{}] use legacy v0.1.0 residual uncertainty decomposition (BR/scale nuisances may be decorrelated); re-lock with hep-xsec >= 0.2.0 to restore full per-component correlations.",
            legacy_residual_samples.join(", ")
        );
    }

    if !opts.nuisance_only {
        let _ = writeln!(&mut out, "imax {} number of channels", distinct_bins.len());
        let _ = writeln!(
            &mut out,
            "jmax {} number of backgrounds",
            distinct_processes.len() - 1
        );
        let _ = writeln!(&mut out, "kmax * number of nuisance parameters");
        let _ = writeln!(&mut out, "{sep}");

        let obs_label_w = "observation".len();
        let obs_col_ws: Vec<usize> = distinct_bins.iter().map(|b| b.len().max(2)).collect();
        let _ = write!(&mut out, "{:<obs_label_w$}", "bin");
        for (b, &w) in distinct_bins.iter().zip(obs_col_ws.iter()) {
            let _ = write!(&mut out, "  {b:>w$}");
        }
        out.push('\n');
        let _ = write!(&mut out, "{:<obs_label_w$}", "observation");
        for &w in &obs_col_ws {
            let _ = write!(&mut out, "  {:>w$}", "-1");
        }
        out.push('\n');
        let _ = writeln!(&mut out, "{sep}");

        let write_rate_row = |buf: &mut String, key: &str, vals: &[&str]| {
            let _ = write!(buf, "{key:<prefix_width$}");
            for (val, &w) in vals.iter().zip(col_widths.iter()) {
                let _ = write!(buf, "  {val:>w$}");
            }
            buf.push('\n');
        };

        let bin_cols: Vec<&str> = columns.iter().map(|c| c.bin.as_str()).collect();
        let label_refs: Vec<&str> = columns.iter().map(|c| c.process.as_str()).collect();
        let id_refs: Vec<&str> = proc_id_strs.iter().map(String::as_str).collect();
        let rate_refs: Vec<&str> = proc_rates.iter().map(String::as_str).collect();

        write_rate_row(&mut out, "bin", &bin_cols);
        write_rate_row(&mut out, "process", &label_refs);
        write_rate_row(&mut out, "process", &id_refs);
        write_rate_row(&mut out, "rate", &rate_refs);
        let _ = writeln!(&mut out, "{sep}");
    }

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

    #[test]
    fn multi_era_process_map_presets_pdf4lhc15_split_rename_and_nuisance_only() {
        let mut samples = BTreeMap::new();
        let mk_sample = |name: &str,
                         campaign: Option<&str>,
                         proc_ref: Option<&str>,
                         rate: f64,
                         comps: Vec<(&str, f64, f64, &str)>| {
            let mut map = BTreeMap::new();
            for (cname, d, u, tag) in comps {
                map.insert(
                    cname.to_string(),
                    UncComponent::new(d, u, Some(tag.to_string())).unwrap(),
                );
            }
            LockedSample {
                name: name.into(),
                dataset: None,
                campaign: campaign.map(str::to_string),
                sqrt_s_gev: 13600,
                process: proc_ref.map(str::to_string),
                order: None,
                exact_node: true,
                signed: false,
                params: BTreeMap::new(),
                xsec_pb: Some(rate),
                generator_xsec_pb: None,
                factors: None,
                deferred_recipe: None,
                deferred_brackets: None,
                terms: Vec::new(),
                implied_k: None,
                unc: Some(TheoryUnc::new(TotalRule::Quadrature, None, map).unwrap()),
                overridden: false,
                override_reason: None,
                refs: vec!["LHCHWG:2024".into()],
            }
        };

        samples.insert(
            "ggF_22".into(),
            mk_sample(
                "ggF_22",
                Some("2022"),
                Some("lhc-higgs-wg:ggf@interim-2024"),
                52.23,
                vec![
                    ("thu", 0.067, 0.046, "higgs_ggf_thu"),
                    ("pdf", 0.019, 0.019, "pdf4lhc15"),
                    ("alphas", 0.026, 0.026, "alphas"),
                    ("br_h_to_bb", 0.012, 0.012, "lhc-higgs-wg:br_h_to_bb"),
                ],
            ),
        );
        samples.insert(
            "ggF_22EE".into(),
            mk_sample(
                "ggF_22EE",
                Some("2022EE"),
                Some("lhc-higgs-wg:ggf@interim-2024"),
                52.23,
                vec![
                    ("thu", 0.067, 0.046, "higgs_ggf_thu"),
                    ("pdf", 0.019, 0.019, "pdf4lhc15"),
                    ("alphas", 0.026, 0.026, "alphas"),
                    ("br_h_to_bb", 0.012, 0.012, "lhc-higgs-wg:br_h_to_bb"),
                ],
            ),
        );
        samples.insert(
            "VBF_22EE".into(),
            mk_sample(
                "VBF_22EE",
                Some("2022EE"),
                Some("lhc-higgs-wg:vbf@interim-2024"),
                4.078,
                vec![
                    ("scale", 0.004, 0.004, "higgs_vbf_scale"),
                    ("pdf", 0.021, 0.021, "pdf4lhc15"),
                    ("alphas", 0.005, 0.005, "alphas"),
                ],
            ),
        );
        samples.insert(
            "WH_22".into(),
            mk_sample(
                "WH_22",
                Some("2022"),
                Some("lhc-higgs-wg:wh@interim-2024"),
                1.456,
                vec![
                    ("scale", 0.007, 0.005, "higgs_wh_scale"),
                    ("pdf", 0.017, 0.017, "pdf4lhc15"),
                ],
            ),
        );
        samples.insert(
            "ZH_22".into(),
            mk_sample(
                "ZH_22",
                Some("2022"),
                Some("lhc-higgs-wg:zh@interim-2024"),
                0.9439,
                vec![
                    ("scale", 0.031, 0.038, "higgs_zh_scale"),
                    ("pdf", 0.016, 0.016, "pdf4lhc15"),
                ],
            ),
        );
        samples.insert(
            "TT_22".into(),
            mk_sample(
                "TT_22",
                Some("2022"),
                Some("lhc-top:ttbar@2026.12"),
                923.6,
                vec![
                    ("scale", 0.035, 0.024, "top_ttbar_scale"),
                    ("pdf_alphas", 0.023, 0.023, "pdf4lhc21"),
                    ("m_top", 0.024, 0.025, "m_top"),
                ],
            ),
        );
        samples.insert(
            "TT_22EE".into(),
            mk_sample(
                "TT_22EE",
                Some("2022EE"),
                Some("lhc-top:ttbar@2026.12"),
                923.6,
                vec![
                    ("scale", 0.035, 0.024, "top_ttbar_scale"),
                    ("pdf_alphas", 0.023, 0.023, "pdf4lhc21"),
                    ("m_top", 0.024, 0.025, "m_top"),
                ],
            ),
        );

        let lock = LockFile::from_payload(LockPayload {
            schema: "xsec-lock/0".into(),
            packs: BTreeMap::new(),
            samples,
            sources: BTreeMap::new(),
            suppressed_lints: Vec::new(),
        })
        .unwrap();

        // 1. Default mode keeps columns empty (backward compatible).
        let exp_default = build_combine_from_lock(&lock, None, &CombineOptions::default()).unwrap();
        assert!(exp_default.columns.is_empty());

        // 2. Multi-era + process_map + CmsRun3 preset + explicit rename.
        let proc_map = BTreeMap::from([
            ("ggF_22".into(), "ggF".into()),
            ("ggF_22EE".into(), "ggF".into()),
            ("VBF_22EE".into(), "VBF".into()),
            ("WH_22".into(), "WH".into()),
            ("ZH_22".into(), "ZH".into()),
            ("TT_22".into(), "ttbar".into()),
            ("TT_22EE".into(), "ttbar".into()),
        ]);
        let rename = BTreeMap::from([
            ("mtop".into(), "CMS_mtop".into()),
            ("xsec_higgs_ggf_thu".into(), "QCDscale_ggH_custom".into()),
        ]);
        let opts = CombineOptions::new()
            .with_bin_name("sr")
            .with_era_bins(true)
            .with_process_map(proc_map.clone())
            .with_nuisance_preset(NuisancePreset::CmsRun3)
            .with_nuisance_rename(rename)
            .with_signal_processes(vec!["ggF".into(), "VBF_22EE".into()]);

        let exp = build_combine_from_lock(&lock, None, &opts).unwrap();
        assert_eq!(exp.columns.len(), 7);
        assert!(exp
            .columns
            .iter()
            .any(|c| c.sample == "TT_22" && c.bin == "sr_2022" && c.process == "ttbar"));
        assert!(exp
            .columns
            .iter()
            .any(|c| c.sample == "TT_22EE" && c.bin == "sr_2022EE" && c.process == "ttbar"));

        let nuis_by_name: BTreeMap<&str, &CombineNuisance> =
            exp.nuisances.iter().map(|n| (n.name.as_str(), n)).collect();

        // Preset unified WH + ZH scale onto single QCDscale_VH (NO _2 suffix!).
        assert!(nuis_by_name.contains_key("QCDscale_VH"));
        assert!(!nuis_by_name.contains_key("QCDscale_VH_2"));
        assert_eq!(nuis_by_name["QCDscale_VH"].effects.len(), 2);
        assert!(nuis_by_name["QCDscale_VH"].effects.contains_key("WH_22"));
        assert!(nuis_by_name["QCDscale_VH"].effects.contains_key("ZH_22"));

        // pdf4lhc15 split into distinct pdf_Higgs_gg (ggF) and pdf_Higgs_qqbar (VBF, WH, ZH).
        assert!(!nuis_by_name.contains_key("xsec_pdf4lhc15"));
        assert_eq!(nuis_by_name["pdf_Higgs_gg"].effects.len(), 2);
        assert!(nuis_by_name["pdf_Higgs_gg"].effects.contains_key("ggF_22"));
        assert!(nuis_by_name["pdf_Higgs_gg"]
            .effects
            .contains_key("ggF_22EE"));
        assert_eq!(nuis_by_name["pdf_Higgs_qqbar"].effects.len(), 3);
        assert!(nuis_by_name["pdf_Higgs_qqbar"]
            .effects
            .contains_key("VBF_22EE"));
        assert!(nuis_by_name["pdf_Higgs_qqbar"]
            .effects
            .contains_key("WH_22"));
        assert!(nuis_by_name["pdf_Higgs_qqbar"]
            .effects
            .contains_key("ZH_22"));

        // Preset + BR + post-preset renames (matched by both preset name and default xsec_* name).
        assert!(nuis_by_name.contains_key("QCDscale_ggH_custom"));
        assert!(nuis_by_name.contains_key("CMS_mtop"));
        assert!(nuis_by_name.contains_key("BR_hbb"));
        assert!(nuis_by_name.contains_key("alpha_s"));
        assert!(nuis_by_name.contains_key("pdf_gg"));
        assert!(nuis_by_name.contains_key("QCDscale_ttbar"));
        assert!(nuis_by_name.contains_key("QCDscale_qqH"));

        // Full multi-era datacard.
        let card = export_combine_datacard(&exp, &opts).unwrap();
        assert!(card.contains("imax 2 number of channels"));
        assert!(card.contains("jmax 4 number of backgrounds")); // 5 distinct processes - 1
        assert!(card.contains("observation") && card.contains("-1"));
        // pdf4lhc15 warning MUST NOT appear because pdf4lhc15 was split by CmsRun3!
        assert!(!card.contains("Note: xsec_pdf4lhc15"));

        // Verify identical process IDs across bins!
        let proc_lines: Vec<&str> = card.lines().filter(|l| l.starts_with("process ")).collect();
        assert_eq!(proc_lines.len(), 2);
        let names: Vec<&str> = proc_lines[0].split_whitespace().skip(1).collect();
        let ids: Vec<i64> = proc_lines[1]
            .split_whitespace()
            .skip(1)
            .map(|s| s.parse::<i64>().unwrap())
            .collect();
        let mut seen_ids: BTreeMap<&str, i64> = BTreeMap::new();
        for (p, id) in names.iter().zip(ids.iter()) {
            if let Some(&prev) = seen_ids.get(p) {
                assert_eq!(prev, *id, "process '{p}' changed ID across bins");
            } else {
                seen_ids.insert(p, *id);
            }
        }
        assert!(seen_ids["ggF"] <= 0);
        assert!(seen_ids["VBF"] <= 0);
        assert!(seen_ids["ttbar"] >= 1);
        assert!(seen_ids["WH"] >= 1);
        assert!(seen_ids["ZH"] >= 1);

        // 3. nuisance_only works WITHOUT signal_processes and omits imax/jmax/observation/rate.
        let nuis_only_opts = CombineOptions::new()
            .with_era_bins(true)
            .with_nuisance_only(true);
        let nuis_card = export_combine_datacard(&exp, &nuis_only_opts).unwrap();
        assert!(nuis_card.contains("# columns: (sr_2022,WH)"));
        assert!(!nuis_card.contains("imax "));
        assert!(!nuis_card.contains("observation"));
        assert!(!nuis_card.contains("\nrate "));
        assert!(nuis_card.contains("QCDscale_VH"));
        assert!(nuis_card.contains("theory_xsec group = "));

        // 4. Duplicate (bin, process) collision rejected when era_bins = false with process_map.
        let collide_opts = CombineOptions::new().with_process_map(proc_map);
        let err_collide = build_combine_from_lock(&lock, None, &collide_opts).unwrap_err();
        assert!(matches!(err_collide, XsecError::ExportError(_)));

        // 5. Empty bin_name with era_bins prefixes digit-leading eras with `era_`.
        let empty_prefix_opts = CombineOptions::new().with_bin_name("").with_era_bins(true);
        let exp_empty = build_combine_from_lock(&lock, None, &empty_prefix_opts).unwrap();
        assert!(exp_empty
            .columns
            .iter()
            .all(|c| c.bin == "era_2022" || c.bin == "era_2022EE"));

        // 6. Missing era/campaign rejected when era_bins = true.
        let mut no_era_lock = lock.clone();
        no_era_lock
            .payload
            .samples
            .get_mut("TT_22")
            .unwrap()
            .campaign = None;
        let no_era_lock = LockFile::from_payload(no_era_lock.payload).unwrap();
        let err_no_era = build_combine_from_lock(
            &no_era_lock,
            None,
            &CombineOptions::new().with_era_bins(true),
        )
        .unwrap_err();
        assert!(matches!(err_no_era, XsecError::ExportError(_)));

        // 7. Invalid rename target rejected.
        let bad_rename = CombineOptions::new()
            .with_nuisance_rename(BTreeMap::from([("alphas".into(), "bad name".into())]));
        assert!(matches!(
            build_combine_from_lock(&lock, None, &bad_rename),
            Err(XsecError::ExportError(_))
        ));

        // 8. Verify every Higgs BR key and pdf4lhc15 fallback under Lhchwg & CmsRun3.
        for preset in [NuisancePreset::CmsRun3, NuisancePreset::Lhchwg] {
            assert_eq!(
                preset_nuisance_name(preset, "lhc-higgs-wg:br_h_to_bb", None),
                Some("BR_hbb")
            );
            assert_eq!(
                preset_nuisance_name(preset, "br_h_to_tautau", None),
                Some("BR_htt")
            );
            assert_eq!(
                preset_nuisance_name(preset, "br_h_to_mumu", None),
                Some("BR_hmm")
            );
            assert_eq!(
                preset_nuisance_name(preset, "br_h_to_gamgam", None),
                Some("BR_hgg")
            );
            assert_eq!(
                preset_nuisance_name(preset, "br_h_to_zgam", None),
                Some("BR_hzg")
            );
            assert_eq!(
                preset_nuisance_name(preset, "br_h_to_ww", None),
                Some("BR_hww")
            );
            assert_eq!(
                preset_nuisance_name(preset, "br_h_to_zz", None),
                Some("BR_hzz")
            );
            assert_eq!(
                preset_nuisance_name(preset, "br_h_to_4l", None),
                Some("BR_hzz")
            );
            assert_eq!(
                preset_nuisance_name(preset, "br_h_to_4e", None),
                Some("BR_hzz")
            );
            assert_eq!(
                preset_nuisance_name(preset, "br_h_to_2e2mu", None),
                Some("BR_hzz")
            );
            assert_eq!(
                preset_nuisance_name(preset, "pdf4lhc15", Some("custom:other")),
                Some("pdf_Higgs")
            );
            assert_eq!(
                preset_nuisance_name(preset, "pdf4lhc15", None),
                Some("pdf_Higgs")
            );
            assert_eq!(
                preset_nuisance_name(preset, "pdf4lhc15", Some("lhc-higgs-wg:tth@yr4")),
                Some("pdf_Higgs_ttH")
            );
            assert_eq!(
                preset_nuisance_name(preset, "pdf4lhc15", Some("lhc-higgs-wg:ggzh@yr4")),
                Some("pdf_Higgs_gg")
            );
            assert_eq!(
                preset_nuisance_name(preset, "pdf4lhc15", Some("lhc-higgs-wg:wph@yr4")),
                Some("pdf_Higgs_qqbar")
            );
        }
    }
}
