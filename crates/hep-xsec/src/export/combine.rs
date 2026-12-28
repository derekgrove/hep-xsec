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

use super::samples::{ledger_samples, lock_samples, ExportSample, NuisanceNames};
use crate::error::{Result, XsecError};
use crate::ledger::NormLedger;
use crate::lock::{LockFile, PackRegistry};
use crate::unc::{
    canonical_pack_slug, effective_nuisance_components, nuisance_name_from_correlation_key,
    sample_nuisance_name, AsymRel, EffectiveNuisance, PyhfNormSys, TotalRule,
};
use crate::util::{sanitize_token, unused_name};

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
    let ident = sanitize_token(raw, |ch| ch.is_ascii_alphanumeric());
    if ident.is_empty() {
        "xsec".to_string()
    } else {
        ident
    }
}

fn is_combine_token(token: &str) -> bool {
    !token.is_empty()
        && !token.chars().any(char::is_whitespace)
        && !token.contains('#')
        && !token.starts_with("--")
}

fn validate_combine_token(field: &str, token: &str) -> Result<()> {
    if is_combine_token(token) {
        return Ok(());
    }
    Err(XsecError::ExportError(format!(
        "invalid Combine {field} token '{token}': must be non-empty, whitespace-free, without '#' or leading '--'"
    )))
}

fn is_plain_integer(token: &str) -> bool {
    token.parse::<i64>().is_ok()
}

/// The process name a sample is mapped to, else its own name made safe for a datacard.
fn process_label(sample: &str, process_map: &BTreeMap<String, String>) -> String {
    if let Some(mapped) = process_map.get(sample) {
        return mapped.clone();
    }
    if is_combine_token(sample) && !is_plain_integer(sample) {
        return sample.to_string();
    }
    let ident = sanitize_combine_ident(sample);
    if is_plain_integer(&ident) {
        format!("proc_{ident}")
    } else {
        ident
    }
}

fn era_bin(bin_prefix: &str, sample: &ExportSample<'_>) -> Result<String> {
    let name = sample.name;
    let era = sample.era.unwrap_or_default().trim();
    if era.is_empty() {
        return Err(XsecError::ExportError(format!(
            "era_bins requires every sample to declare an 'era' or 'campaign', but sample '{name}' has neither"
        )));
    }
    if !era.contains(|ch: char| ch.is_ascii_alphanumeric()) {
        return Err(XsecError::ExportError(format!(
            "sample '{name}' has era/campaign '{era}' with no alphanumeric characters for Combine bin naming"
        )));
    }
    let era = sanitize_combine_ident(era);
    Ok(if !bin_prefix.is_empty() {
        format!("{bin_prefix}_{era}")
    } else if era.starts_with(|ch: char| ch.is_ascii_digit()) {
        format!("era_{era}")
    } else {
        era
    })
}

/// Columns keyed by `(bin, process)`, each cell holding at most one sample.
type ColumnCells = BTreeMap<(String, String), CombineColumn>;

/// Inserts a `(bin, process)` column, returning an error formatted with `clash` if the cell is occupied.
fn insert_column(
    cells: &mut ColumnCells,
    column: CombineColumn,
    clash: fn(&CombineColumn) -> String,
) -> Result<()> {
    let key = (column.bin.clone(), column.process.clone());
    if let Some(previous) = cells.get(&key) {
        return Err(XsecError::ExportError(format!(
            "duplicate Combine (bin, process) collision ('{}', '{}'): samples '{}' and '{}' both {}",
            column.bin,
            column.process,
            previous.sample,
            column.sample,
            clash(&column)
        )));
    }
    cells.insert(key, column);
    Ok(())
}

fn maps_to_same_process(column: &CombineColumn) -> String {
    format!(
        "map to process '{}' in bin '{}'",
        column.process, column.bin
    )
}

/// The LHCHWG combination name for a correlation key, where the preset uses one.
fn preset_nuisance_name(
    preset: NuisancePreset,
    key: &str,
    process: Option<&str>,
) -> Option<&'static str> {
    if preset == NuisancePreset::Default {
        return None;
    }
    let branching_ratio = key
        .strip_prefix("lhc-higgs-wg:")
        .filter(|slug| slug.starts_with("br_h_to_"));
    let name = match branching_ratio.unwrap_or(key) {
        "higgs_ggf_thu" => "QCDscale_ggH",
        "higgs_vbf_scale" | "higgs_vbf_thu" => "QCDscale_qqH",
        "higgs_wh_scale" | "higgs_wh_thu" | "higgs_zh_scale" | "higgs_zh_thu" => "QCDscale_VH",
        "higgs_ggzh_scale" | "higgs_ggzh_thu" => "QCDscale_ggZH",
        "higgs_tth_scale" | "higgs_tth_thu" => "QCDscale_ttH",
        "higgs_th_tchan_scale" | "higgs_th_tchan_thu" => "QCDscale_tHq",
        "higgs_th_schan_scale" | "higgs_th_schan_thu" => "QCDscale_tHq_schan",
        "higgs_twh_scale" | "higgs_twh_thu" => "QCDscale_tHW",
        "higgs_bbh_thu" => "QCDscale_bbH",
        "higgs_bbh_mb" => "mb_bbH",
        "top_ttbar_scale" => "QCDscale_ttbar",
        "top_single_tchan_scale" => "QCDscale_singletop_tchan",
        "top_single_schan_scale" => "QCDscale_singletop_schan",
        "top_single_tw_scale" => "QCDscale_singletop_tW",
        "top_ttz_scale" => "QCDscale_ttZ",
        "top_ttw_scale" => "QCDscale_ttW",
        "top_tttt_scale" => "QCDscale_tttt",
        "pdf_Higgs_gg" => "pdf_Higgs_gg",
        "pdf_Higgs_qqbar" => "pdf_Higgs_qqbar",
        "pdf_Higgs_ttH" => "pdf_Higgs_ttH",
        "pdf4lhc15" => match process_slug(process).as_deref() {
            Some("ggf" | "ggzh" | "bbh") => "pdf_Higgs_gg",
            Some("vbf" | "wh" | "wph" | "wmh" | "zh") => "pdf_Higgs_qqbar",
            Some("tth" | "th_tchan" | "th_schan" | "twh") => "pdf_Higgs_ttH",
            _ => "pdf_Higgs",
        },
        "pdf4lhc21" => match process_slug(process).as_deref() {
            Some("single_top_tchan" | "single_top_tw") => "pdf_qg",
            Some("single_top_schan") => "pdf_qqbar",
            _ => "pdf_gg",
        },
        "alphas" => "alpha_s",
        "m_top" => "mtop",
        "nnpdf31_luxqed" => "pdf_qqbar",
        "br_h_to_bb" => "BR_hbb",
        "br_h_to_tautau" => "BR_htt",
        "br_h_to_mumu" => "BR_hmm",
        "br_h_to_gamgam" => "BR_hgg",
        "br_h_to_zgam" => "BR_hzg",
        "br_h_to_ww" => "BR_hww",
        "br_h_to_zz" | "br_h_to_4l" | "br_h_to_4e" | "br_h_to_2e2mu" | "br_h_to_4l_emt" => "BR_hzz",
        _ => return None,
    };
    Some(name)
}

fn process_slug(process: Option<&str>) -> Option<String> {
    let process = process?;
    let slug = canonical_pack_slug(process).map_or(process, |(_, slug)| slug);
    Some(slug.to_ascii_lowercase())
}

fn validate_process_map(process_map: &BTreeMap<String, String>) -> Result<()> {
    for (sample, process) in process_map {
        if sample.trim().is_empty() {
            return Err(XsecError::ExportError(
                "process_map sample key must be non-empty".to_string(),
            ));
        }
        validate_combine_token("process_map target", process)?;
        if is_plain_integer(process) {
            return Err(XsecError::ExportError(format!(
                "invalid Combine process_map target '{process}' for sample '{sample}': process name must not be a plain integer"
            )));
        }
    }
    Ok(())
}

fn validate_nuisance_rename(nuisance_rename: &BTreeMap<String, String>) -> Result<()> {
    for (old_name, new_name) in nuisance_rename {
        if old_name.trim().is_empty() {
            return Err(XsecError::ExportError(
                "nuisance_rename source key must be non-empty".to_string(),
            ));
        }
        validate_combine_token("nuisance_rename target", new_name)?;
    }
    Ok(())
}

/// Contributions gathered for one nuisance across samples.
#[derive(Default)]
struct NuisanceAccum {
    correlation_tags: BTreeSet<String>,
    component_kinds: BTreeSet<String>,
    /// Relative `(down, up)` per sample. Components of one sample that share a nuisance are fully
    /// correlated, so they add linearly.
    rel_effects: BTreeMap<String, (f64, f64)>,
}

/// Collects nuisances by the name that the options give each contribution.
struct NuisanceCollector<'a> {
    opts: &'a CombineOptions,
    names: NuisanceNames,
    by_name: BTreeMap<String, NuisanceAccum>,
}

impl NuisanceCollector<'_> {
    fn add(&mut self, sample: &ExportSample<'_>, eff: EffectiveNuisance) -> Result<()> {
        // Reject a down shift of 100% or more before it is added to anything.
        AsymRel::new(eff.down_rel, eff.up_rel)?.to_combine_lnn()?;

        let key = eff
            .correlation_key
            .as_deref()
            .filter(|_| self.opts.use_correlation_tags);
        let default_name = match key {
            Some(key) => nuisance_name_from_correlation_key(key),
            None => sample_nuisance_name(sample.name, &eff.component_name),
        };
        let preset_name = key
            .and_then(|key| preset_nuisance_name(self.opts.nuisance_preset, key, sample.process));
        // The presets split one PDF set by production mode, which then correlates only within a mode.
        let tag = match (key, preset_name) {
            (Some("pdf4lhc15" | "pdf4lhc21"), Some(split_name)) => Some(split_name),
            _ => key,
        };

        let rename = &self.opts.nuisance_rename;
        let renamed = [preset_name, Some(default_name.as_str()), key, tag]
            .into_iter()
            .flatten()
            .find_map(|name| rename.get(name));
        // Renames and presets merge nuisances on purpose; default names must stay distinct.
        let name = if let Some(name) = renamed {
            name.clone()
        } else if let Some(name) = preset_name {
            name.to_string()
        } else {
            let owner = match tag {
                Some(tag) => format!("tag:{tag}"),
                None => format!("sample:{}\0comp:{}", sample.name, eff.component_name),
            };
            self.names.assign(Some(&owner), &default_name)
        };

        let accum = self.by_name.entry(name).or_default();
        accum.correlation_tags.extend(tag.map(str::to_string));
        let kind = eff.component_name.split("__").next().unwrap_or_default();
        accum.component_kinds.insert(kind.to_string());
        let (down, up) = accum
            .rel_effects
            .entry(sample.name.to_string())
            .or_insert((0.0, 0.0));
        *down += eff.down_rel;
        *up += eff.up_rel;
        Ok(())
    }
}

impl NuisanceAccum {
    fn finish(self, name: String) -> Result<CombineNuisance> {
        let component_kind = self.component_kind();
        let correlation_tag = if self.correlation_tags.len() > 1 {
            Some(name.clone())
        } else {
            self.correlation_tags.into_iter().next()
        };
        let mut effects = BTreeMap::new();
        let mut pyhf_normsys = BTreeMap::new();
        for (sample, (down, up)) in self.rel_effects {
            let rel = AsymRel::new(down, up)?;
            effects.insert(sample.clone(), rel.to_combine_lnn()?);
            pyhf_normsys.insert(sample, rel.to_pyhf_normsys()?);
        }
        Ok(CombineNuisance {
            name,
            distribution: "lnN".to_string(),
            correlation_tag,
            component_kind,
            effects,
            pyhf_normsys,
        })
    }

    /// The kind covering all merged components, or the first one when no kind covers them.
    fn component_kind(&self) -> String {
        const COVERING_KINDS: [(&str, &[&str]); 3] = [
            ("pdf_alphas", &["pdf", "alphas", "pdf_alphas"]),
            ("thu", &["thu", "pdf_th", "scale"]),
            ("scale", &["scale", "pdf_th"]),
        ];
        let kinds = &self.component_kinds;
        let covering = COVERING_KINDS.iter().find(|(kind, covered)| {
            kinds.contains(*kind) && kinds.iter().all(|kind| covered.contains(&kind.as_str()))
        });
        match covering {
            Some((kind, _)) => (*kind).to_string(),
            None => kinds.first().cloned().unwrap_or_default(),
        }
    }
}

fn group_name_for_component(component_kind: &str) -> String {
    match component_kind {
        "m_top" => "theory_mtop".to_string(),
        kind if kind.starts_with("br_") => "theory_br".to_string(),
        kind => format!("theory_{}", sanitize_combine_ident(kind)),
    }
}

fn build_combine_core(
    lock_sha256: &str,
    ledger_sha256: Option<&str>,
    rates_kind: &str,
    samples: &[ExportSample<'_>],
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

    let has_columns = opts.era_bins || !opts.process_map.is_empty();
    let mut cells = ColumnCells::new();
    let mut rates = BTreeMap::new();
    let mut refs = BTreeSet::new();
    let mut collector = NuisanceCollector {
        opts,
        names: NuisanceNames::default(),
        by_name: BTreeMap::new(),
    };
    for sample in samples {
        let (name, rate) = (sample.name, sample.value);
        if !rate.is_finite() || rate <= 0.0 {
            return Err(XsecError::ExportError(format!(
                "sample '{name}' has non-positive or non-finite rate {rate} ({rates_kind}); Combine lnN requires strictly positive rates"
            )));
        }
        rates.insert(name.to_string(), rate);
        if has_columns {
            let column = CombineColumn {
                sample: name.to_string(),
                bin: if opts.era_bins {
                    era_bin(&opts.bin_name, sample)?
                } else {
                    opts.bin_name.clone()
                },
                process: process_label(name, &opts.process_map),
                rate,
            };
            insert_column(&mut cells, column, maps_to_same_process)?;
        }
        let cited = sample.refs.iter().map(|reference| reference.trim());
        refs.extend(cited.filter(|reference| !reference.is_empty()));

        let Some(unc) = &sample.unc else {
            continue;
        };
        unc.validate()?;
        let has_only_total = unc.total_rule == TotalRule::Given && unc.components.is_empty();
        if has_only_total && !opts.include_total_fallback {
            continue;
        }
        for eff in effective_nuisance_components(sample.process, unc)? {
            if eff.down_rel != 0.0 || eff.up_rel != 0.0 {
                collector.add(sample, eff)?;
            }
        }
    }

    let nuisances = collector
        .by_name
        .into_iter()
        .map(|(name, accum)| accum.finish(name))
        .collect::<Result<Vec<_>>>()?;
    let mut groups: BTreeMap<String, BTreeSet<&String>> = BTreeMap::new();
    for nuisance in &nuisances {
        let kind_group = group_name_for_component(&nuisance.component_kind);
        for group in [kind_group, "theory_xsec".to_string()] {
            groups.entry(group).or_default().insert(&nuisance.name);
        }
    }
    let groups = groups
        .into_iter()
        .map(|(group, members)| (group, members.into_iter().cloned().collect()))
        .collect();

    Ok(CombineExport {
        schema: "xsec-combine/0".to_string(),
        lock_sha256: lock_sha256.to_string(),
        ledger_sha256: ledger_sha256.map(str::to_string),
        rates_kind: rates_kind.to_string(),
        rates,
        columns: cells.into_values().collect(),
        nuisances,
        groups,
        refs: refs.into_iter().map(str::to_string).collect(),
    })
}

pub fn build_combine_from_lock(
    lock: &LockFile,
    registry: Option<&PackRegistry>,
    opts: &CombineOptions,
) -> Result<CombineExport> {
    let samples = lock_samples(lock, registry, "Combine")?;
    build_combine_core(&lock.lock_sha256, None, "xsec_pb", &samples, opts)
}

pub fn build_combine_from_ledger(
    ledger: &NormLedger,
    opts: &CombineOptions,
) -> Result<CombineExport> {
    let samples = ledger_samples(ledger, |sample| sample.expected_yield)?;
    build_combine_core(
        &ledger.payload.lock_sha256,
        Some(&ledger.ledger_sha256),
        "expected_yield",
        &samples,
        opts,
    )
}

pub fn export_combine_json(export: &CombineExport) -> Result<String> {
    Ok(serde_json::to_string_pretty(export)?)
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
    let columns = datacard_columns(export, opts)?;
    let process_ids = process_ids(&columns, &opts.signal_processes)?;

    let mut rate_rows: Vec<(&str, Vec<String>)> = vec![
        ("bin", columns.iter().map(|col| col.bin.clone()).collect()),
        (
            "process",
            columns.iter().map(|col| col.process.clone()).collect(),
        ),
    ];
    if !opts.nuisance_only {
        let ids = columns
            .iter()
            .map(|col| process_ids[col.process.as_str()].to_string());
        rate_rows.push(("process", ids.collect()));
        let rates = columns.iter().map(|col| format_datacard_rate(col.rate));
        rate_rows.push(("rate", rates.collect()));
    }
    let mut nuisance_rows: Vec<(&CombineNuisance, Vec<String>)> = Vec::new();
    for nuisance in &export.nuisances {
        validate_combine_token("nuisance name", &nuisance.name)?;
        validate_combine_token("nuisance distribution", &nuisance.distribution)?;
        let cells = columns
            .iter()
            .map(|col| match nuisance.effects.get(&col.sample) {
                Some(&(kappa_down, kappa_up)) => format_datacard_lnn(kappa_down, kappa_up),
                None => Ok("-".to_string()),
            });
        nuisance_rows.push((nuisance, cells.collect::<Result<_>>()?));
    }

    let names = nuisance_rows
        .iter()
        .map(|(nuisance, _)| nuisance.name.len());
    let name_width = names.fold("observation".len(), usize::max);
    let distributions = nuisance_rows
        .iter()
        .map(|(nuisance, _)| nuisance.distribution.len());
    let dist_width = distributions.fold("lnN".len(), usize::max);
    let label_width = name_width + 2 + dist_width;
    let all_cells = rate_rows.iter().map(|(_, cells)| cells);
    let all_cells = all_cells.chain(nuisance_rows.iter().map(|(_, cells)| cells));
    let mut widths = vec![0; columns.len()];
    for cells in all_cells {
        for (width, cell) in widths.iter_mut().zip(cells) {
            *width = cell.len().max(*width);
        }
    }
    let total_width = label_width + widths.iter().map(|width| width + 2).sum::<usize>();
    let separator = "-".repeat(total_width.max(40));

    let mut out = datacard_header(export, &columns, opts.nuisance_only);
    if !opts.nuisance_only {
        let bins: BTreeSet<&str> = columns.iter().map(|col| col.bin.as_str()).collect();
        let _ = writeln!(out, "imax {} number of channels", bins.len());
        let _ = writeln!(out, "jmax {} number of backgrounds", process_ids.len() - 1);
        let _ = writeln!(out, "kmax * number of nuisance parameters");
        let _ = writeln!(out, "{separator}");

        let bin_widths: Vec<usize> = bins.iter().map(|bin| bin.len().max("-1".len())).collect();
        let observation_width = "observation".len();
        write_row(&mut out, "bin", observation_width, &bins, &bin_widths);
        let observations = vec!["-1"; bins.len()];
        write_row(
            &mut out,
            "observation",
            observation_width,
            &observations,
            &bin_widths,
        );
        let _ = writeln!(out, "{separator}");

        for (label, cells) in &rate_rows {
            write_row(&mut out, label, label_width, cells, &widths);
        }
        let _ = writeln!(out, "{separator}");
    }
    for (nuisance, cells) in &nuisance_rows {
        let label = format!("{:<name_width$}  {}", nuisance.name, nuisance.distribution);
        write_row(&mut out, &label, label_width, cells, &widths);
    }

    let mut groups = export
        .groups
        .iter()
        .filter(|(_, members)| !members.is_empty())
        .peekable();
    if groups.peek().is_some() {
        let _ = writeln!(out, "{separator}");
    }
    for (group, members) in groups {
        validate_combine_token("group name", group)?;
        for member in members {
            validate_combine_token("group member", member)?;
        }
        let _ = writeln!(out, "{group} group = {}", members.join(" "));
    }
    Ok(out)
}

/// The columns recorded in the export, else one column per sample in a single bin.
fn datacard_columns(export: &CombineExport, opts: &CombineOptions) -> Result<Vec<CombineColumn>> {
    let mut cells = ColumnCells::new();
    if !export.columns.is_empty() {
        for column in &export.columns {
            let CombineColumn {
                sample,
                bin,
                process,
                rate,
            } = column;
            validate_combine_token("bin", bin)?;
            validate_combine_token("process", process)?;
            if is_plain_integer(process) {
                return Err(XsecError::ExportError(format!(
                    "invalid Combine process token '{process}' for sample '{sample}': process name must not be a plain integer"
                )));
            }
            if !rate.is_finite() || *rate <= 0.0 {
                return Err(XsecError::ExportError(format!(
                    "process '{process}' (sample '{sample}') has non-positive or non-finite rate {rate}; Combine datacard requires strictly positive rates"
                )));
            }
            insert_column(&mut cells, column.clone(), |_| {
                "occupy the same cell".to_string()
            })?;
        }
        return Ok(cells.into_values().collect());
    }

    if opts.era_bins {
        return Err(XsecError::ExportError(
            "era_bins datacard export requires a CombineExport built with era_bins = true (columns is empty)"
                .to_string(),
        ));
    }
    validate_combine_token("bin_name", &opts.bin_name)?;
    validate_process_map(&opts.process_map)?;
    let sample_columns = export.rates.iter().map(|(sample, &rate)| {
        if !rate.is_finite() || rate <= 0.0 {
            return Err(XsecError::ExportError(format!(
                "process '{sample}' has non-positive or non-finite rate {rate}; Combine datacard requires strictly positive rates"
            )));
        }
        Ok(CombineColumn {
            sample: sample.clone(),
            bin: opts.bin_name.clone(),
            process: process_label(sample, &opts.process_map),
            rate,
        })
    });
    if !opts.process_map.is_empty() {
        for column in sample_columns {
            insert_column(&mut cells, column?, maps_to_same_process)?;
        }
        return Ok(cells.into_values().collect());
    }
    // Without a process map, disambiguate colliding sanitized sample names with numeric suffixes.
    let mut used = BTreeSet::new();
    sample_columns
        .map(|column| {
            let mut column = column?;
            column.process = unused_name(&column.process, |name| used.contains(name));
            used.insert(column.process.clone());
            Ok(column)
        })
        .collect()
}

/// One ID per process, shared by all its bins: `<= 0` for signal and `>= 1` for background.
fn process_ids<'a>(
    columns: &'a [CombineColumn],
    signal_processes: &[String],
) -> Result<BTreeMap<&'a str, i64>> {
    let signals: BTreeSet<&str> = signal_processes.iter().map(String::as_str).collect();
    let mut unmatched = signals.clone();
    let mut is_signal: BTreeMap<&str, bool> = BTreeMap::new();
    for column in columns {
        for name in [column.sample.as_str(), column.process.as_str()] {
            unmatched.remove(name);
            *is_signal.entry(&column.process).or_default() |= signals.contains(name);
        }
    }
    if !unmatched.is_empty() {
        let unmatched = Vec::from_iter(unmatched);
        return Err(XsecError::ExportError(format!(
            "configured signal_processes contains unknown process name(s) {unmatched:?} not present in the Combine export"
        )));
    }
    let mut ids = BTreeMap::new();
    let (mut signal_id, mut background_id) = (0, 1);
    for (process, is_signal) in is_signal {
        if is_signal {
            ids.insert(process, signal_id);
            signal_id -= 1;
        } else {
            ids.insert(process, background_id);
            background_id += 1;
        }
    }
    Ok(ids)
}

/// Provenance comments, and notes on samples whose correlations need attention.
fn datacard_header(
    export: &CombineExport,
    columns: &[CombineColumn],
    list_columns: bool,
) -> String {
    let nuisances = &export.nuisances;
    let mut out = format!(
        "# Generated by hep-xsec (schema: {})\n# lock_sha256: {}\n",
        export.schema, export.lock_sha256
    );
    if let Some(ledger_sha256) = &export.ledger_sha256 {
        let _ = writeln!(out, "# ledger_sha256: {ledger_sha256}");
    }
    let _ = writeln!(out, "# rates_kind: {}", export.rates_kind);
    if !export.refs.is_empty() {
        let _ = writeln!(out, "# refs: {}", export.refs.join(", "));
    }
    if list_columns {
        let labels: Vec<String> = columns
            .iter()
            .map(|col| format!("({},{})", col.bin, col.process))
            .collect();
        let _ = writeln!(out, "# columns: {}", labels.join(" "));
    }

    let with_unc: BTreeSet<&String> = nuisances
        .iter()
        .flat_map(|nuis| nuis.effects.keys())
        .collect();
    let all_samples: BTreeSet<&String> = columns.iter().map(|col| &col.sample).collect();
    let without_unc: Vec<&str> = all_samples
        .difference(&with_unc)
        .map(|name| name.as_str())
        .collect();
    if !without_unc.is_empty() {
        let _ = writeln!(
            out,
            "# Samples without theory uncertainties: {}",
            without_unc.join(", ")
        );
    }
    let shares_pdf4lhc15 = nuisances.iter().any(|nuis| {
        (nuis.correlation_tag.as_deref() == Some("pdf4lhc15") || nuis.name == "xsec_pdf4lhc15")
            && nuis.effects.len() > 1
    });
    if shares_pdf4lhc15 {
        out.push_str("# Note: xsec_pdf4lhc15 is shared across gg and qqbar Higgs production modes in yr4/interim-2024 (use lhc-higgs-wg@r5-2026 or --nuisance-preset cms-run3|lhchwg to split gg/qqbar/ttH PDFs).\n");
    }
    let legacy: BTreeSet<&str> = nuisances
        .iter()
        .filter(|nuis| nuis.component_kind == "residual")
        .flat_map(|nuis| nuis.effects.keys().map(String::as_str))
        .collect();
    if !legacy.is_empty() {
        let legacy = Vec::from_iter(legacy);
        let _ = writeln!(
            out,
            "# Warning: sample(s) [{}] use legacy v0.1.0 residual uncertainty decomposition (BR/scale nuisances may be decorrelated); re-lock with hep-xsec >= 0.2.0 to restore full per-component correlations.",
            legacy.join(", ")
        );
    }
    out
}

fn write_row(
    out: &mut String,
    label: &str,
    label_width: usize,
    cells: impl IntoIterator<Item = impl std::fmt::Display>,
    widths: &[usize],
) {
    let _ = write!(out, "{label:<label_width$}");
    for (cell, width) in cells.into_iter().zip(widths) {
        let _ = write!(out, "  {cell:>width$}");
    }
    out.push('\n');
}

fn format_datacard_rate(rate: f64) -> String {
    if (1.0e-6..1.0e12).contains(&rate) {
        rate.to_string()
    } else {
        format!("{rate:e}")
    }
}

fn format_datacard_lnn(kappa_down: f64, kappa_up: f64) -> Result<String> {
    let kappas = [kappa_down, kappa_up];
    let problem = if !kappas.iter().all(|kappa| kappa.is_finite() && *kappa > 0.0) {
        "finite and > 0"
    } else if kappas.iter().any(|kappa| *kappa < 1.0e-6) {
        ">= 1e-6 to avoid zero underflow in datacard text"
    } else if (1.0 / kappa_up - kappa_down).abs() <= 1e-9 {
        // Combine reads a single number `k` as `(1/k, k)`, NOT `(1-d, 1+d)`, so every other pair
        // is written out in full.
        return Ok(format!("{kappa_up:.6}"));
    } else {
        return Ok(format!("{kappa_down:.6}/{kappa_up:.6}"));
    };
    Err(XsecError::InvalidUncertainty(format!(
        "Combine lnN kappas must be {problem} (got {kappa_down}/{kappa_up})"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{LedgerSample, LumiWeight, NormLedgerPayload};
    use crate::lock::{LockPayload, LockedSample};
    use crate::unc::TheoryUnc;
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
