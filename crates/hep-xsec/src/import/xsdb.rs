use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::error::{Result, XsecError};
use crate::import::{
    format_order_inline_toml, format_toml_f64, parse_order_label, sanitize_slug, sha256_hex,
    toml_quote, validate_import_meta, write_imported_origin_toml, ImportMeta,
};
use crate::process::{validate_slug, SqrtSGeV};
use crate::units::XsecUnit;

/// One sanitized, strictly positive record parsed from an offline CMS XSDB JSON dump.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct XsdbRecord {
    pub process_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<String>,
    pub cross_section_pb: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_uncertainty_rel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_uncertainty_pb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k_factor: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_efficiency: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub energy_tev: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuracy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcm_prepid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_index: Option<usize>,
}

/// Quarantine or warning diagnostic emitted while sanitizing an XSDB JSON export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XsdbIssue {
    pub index: usize,
    pub process_name: String,
    pub code: String,
    pub message: String,
}

/// Output of offline XSDB JSON sanitization: clean records, quarantined bad rows, and warnings.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct XsdbSanitizeReport {
    pub records: Vec<XsdbRecord>,
    pub quarantined: Vec<XsdbIssue>,
    pub warnings: Vec<XsdbIssue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input_sha256: Option<String>,
}

/// Suffix-guarded campaign matcher preventing prefix collisions such as:
/// - `Summer22` matching `Summer22EE` or `Summer22_EE`,
/// - `Summer23` matching `Summer23BPix` or `Summer23-BPix`,
/// - `UL16` matching `UL16APV`, `UL16_APV`, `UL16_preVFP`, or `UL16_postVFP`.
///
/// Matches `campaign` inside `haystack` (ASCII case-insensitively) only when immediately followed
/// by a non-alphanumeric boundary (or end of string) AND NOT followed by a separator-delimited
/// CMS sub-era extension (`_ee`, `-ee`, `_bpix`, `-bpix`, `_apv`, `-apv`, `_prevfp`, `-prevfp`,
/// `_postvfp`, `-postvfp`) absent from `campaign`.
pub fn campaign_matches(haystack: &str, campaign: &str) -> bool {
    const SUB_ERA_TOKENS: &[&str] = &["ee", "bpix", "apv", "prevfp", "postvfp"];

    let needle = campaign.trim();
    if needle.is_empty() || haystack.is_empty() {
        return false;
    }
    let hay_lc = haystack.to_ascii_lowercase();
    let needle_lc = needle.to_ascii_lowercase();
    let mut offset = 0usize;

    while let Some(rel_idx) = hay_lc[offset..].find(&needle_lc) {
        let start = offset + rel_idx;
        let end = start + needle_lc.len();
        let tail = &hay_lc[end..];
        let next_is_alnum = tail.chars().next().is_some_and(char::is_alphanumeric);
        let followed_by_sub_era = tail
            .strip_prefix('_')
            .or_else(|| tail.strip_prefix('-'))
            .is_some_and(|rest| {
                SUB_ERA_TOKENS.iter().any(|&tok| {
                    rest.starts_with(tok)
                        && rest[tok.len()..]
                            .chars()
                            .next()
                            .is_none_or(|c| !c.is_alphanumeric())
                        && !needle_lc.ends_with(tok)
                })
            });
        if !next_is_alnum && !followed_by_sub_era {
            return true;
        }
        // Advance by one UTF-8 char to continue searching for later occurrences.
        let step = hay_lc[start..].chars().next().map_or(1, char::len_utf8);
        offset = start + step;
    }
    false
}

/// Parse and sanitize an offline CMS XSDB JSON payload (`[ {...}, ... ]`, `{ "records": [...] }`,
/// or `{ "data": [...] }`) without touching the filesystem or network.
pub fn parse_xsdb_json(input: &str) -> Result<XsdbSanitizeReport> {
    let root: serde_json::Value = serde_json::from_str(input)?;
    let raw_items: &[serde_json::Value] = match &root {
        serde_json::Value::Array(arr) => arr.as_slice(),
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::Array(arr)) = map.get("records") {
                arr.as_slice()
            } else if let Some(serde_json::Value::Array(arr)) = map.get("data") {
                arr.as_slice()
            } else {
                return Err(XsecError::InvalidImport {
                    format: "xsdb",
                    reason: "expected JSON array or object containing a 'records' or 'data' array"
                        .to_string(),
                });
            }
        }
        _ => {
            return Err(XsecError::InvalidImport {
                format: "xsdb",
                reason: "expected top-level JSON array or object".to_string(),
            });
        }
    };

    let mut report = XsdbSanitizeReport {
        input_sha256: Some(sha256_hex(input.as_bytes())),
        ..XsdbSanitizeReport::default()
    };

    for (idx, item) in raw_items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            report.quarantined.push(XsdbIssue {
                index: idx,
                process_name: format!("<row:{idx}>"),
                code: "XSDB_NON_OBJECT_ROW".to_string(),
                message: "XSDB entry is not a JSON object".to_string(),
            });
            continue;
        };

        let process_name = first_non_empty_str(obj, &["process_name", "process", "name", "DAS"])
            .unwrap_or_default();
        if process_name.is_empty() {
            report.quarantined.push(XsdbIssue {
                index: idx,
                process_name: format!("<row:{idx}>"),
                code: "XSDB_MISSING_PROCESS_NAME".to_string(),
                message: "XSDB entry has empty or missing process_name".to_string(),
            });
            continue;
        }

        let xsec_val = first_field(obj, &["cross_section", "crossSection", "xsec"]);
        let xsec_pb = match xsec_val.map(parse_xsec_pb_value) {
            Some(Ok(v)) if v.is_finite() && v > 0.0 => v,
            Some(Ok(v)) => {
                report.quarantined.push(XsdbIssue {
                    index: idx,
                    process_name,
                    code: "XSDB_ZERO_OR_NONPOSITIVE_XSEC".to_string(),
                    message: format!("quarantined non-positive or non-finite cross_section={v}"),
                });
                continue;
            }
            Some(Err(reason)) => {
                report.quarantined.push(XsdbIssue {
                    index: idx,
                    process_name,
                    code: "XSDB_INVALID_XSEC".to_string(),
                    message: format!("quarantined invalid cross_section: {reason}"),
                });
                continue;
            }
            None => {
                report.quarantined.push(XsdbIssue {
                    index: idx,
                    process_name,
                    code: "XSDB_MISSING_XSEC".to_string(),
                    message: "quarantined record missing cross_section field".to_string(),
                });
                continue;
            }
        };

        // Parse uncertainty (handles mixed absolute pb and percent strings like "2%" / "+-1.5%").
        let unc_val = first_field(
            obj,
            &["total_uncertainty", "totalUncertainty", "uncertainty"],
        );
        let (total_uncertainty_rel, total_uncertainty_pb) = match unc_val {
            Some(v) => match parse_xsdb_uncertainty(v, xsec_pb) {
                Ok(Some((rel, abs_pb))) => (Some(rel), Some(abs_pb)),
                Ok(None) => (None, None),
                Err(reason) => {
                    report.warnings.push(XsdbIssue {
                        index: idx,
                        process_name: process_name.clone(),
                        code: "XSDB_INVALID_UNCERTAINTY".to_string(),
                        message: format!("ignoring invalid total_uncertainty: {reason}"),
                    });
                    (None, None)
                }
            },
            None => (None, None),
        };

        // Parse kFactor (flag missing / empty / "none" in warnings).
        let k_val = first_field(obj, &["kFactor", "k_factor", "kfactor"]);
        let k_factor = match k_val.map(parse_opt_f64_value) {
            None | Some(OptFloat::MissingOrEmpty) => {
                report.warnings.push(XsdbIssue {
                    index: idx,
                    process_name: process_name.clone(),
                    code: "XSDB_MISSING_KFACTOR".to_string(),
                    message: "empty or missing kFactor in XSDB record".to_string(),
                });
                None
            }
            Some(OptFloat::Valid(k)) if k > 0.0 => Some(k),
            Some(OptFloat::Valid(k)) => {
                report.warnings.push(XsdbIssue {
                    index: idx,
                    process_name: process_name.clone(),
                    code: "XSDB_INVALID_KFACTOR".to_string(),
                    message: format!("non-positive kFactor={k} in XSDB record"),
                });
                None
            }
            Some(OptFloat::Invalid(raw)) => {
                report.warnings.push(XsdbIssue {
                    index: idx,
                    process_name: process_name.clone(),
                    code: "XSDB_INVALID_KFACTOR".to_string(),
                    message: format!("unparseable kFactor '{raw}' in XSDB record"),
                });
                None
            }
        };

        // Parse optional filter_efficiency.
        let fe_val = first_field(
            obj,
            &["filter_efficiency", "filterEfficiency", "genFiltEff"],
        );
        let filter_efficiency = match fe_val.map(parse_opt_f64_value) {
            None | Some(OptFloat::MissingOrEmpty) => None,
            Some(OptFloat::Valid(fe)) if fe > 0.0 && fe <= 1.0 + 1e-9 => Some(fe),
            Some(OptFloat::Valid(fe)) => {
                report.warnings.push(XsdbIssue {
                    index: idx,
                    process_name: process_name.clone(),
                    code: "XSDB_INVALID_FILTER_EFF".to_string(),
                    message: format!("out-of-range filter_efficiency={fe}"),
                });
                None
            }
            Some(OptFloat::Invalid(raw)) => {
                report.warnings.push(XsdbIssue {
                    index: idx,
                    process_name: process_name.clone(),
                    code: "XSDB_INVALID_FILTER_EFF".to_string(),
                    message: format!("unparseable filter_efficiency '{raw}'"),
                });
                None
            }
        };

        // Parse optional energy (accepts numeric or unit-suffixed strings like "13.6 TeV" / "13600 GeV").
        let energy_tev = first_field(obj, &["energy", "sqrt_s_tev", "energy_tev"])
            .and_then(parse_energy_tev_value);

        let dataset = first_non_empty_str(obj, &["dataset", "dataset_name", "DAS", "das"]);
        let mcm_prepid = first_non_empty_str(obj, &["MCM", "mcm", "prepid", "mcm_prepid"]);
        let campaign = first_non_empty_str(obj, &["campaign", "era"])
            .or_else(|| extract_campaign_from_metadata(dataset.as_deref(), mcm_prepid.as_deref()));
        let accuracy = first_non_empty_str(obj, &["accuracy", "order"]);

        report.records.push(XsdbRecord {
            process_name,
            dataset,
            campaign,
            cross_section_pb: xsec_pb,
            total_uncertainty_rel,
            total_uncertainty_pb,
            k_factor,
            filter_efficiency,
            energy_tev,
            accuracy,
            mcm_prepid,
            source_index: Some(idx),
        });
    }

    Ok(report)
}

impl XsdbSanitizeReport {
    /// Resolve a unique non-quarantined record by `process_name` and optional suffix-guarded `campaign`.
    ///
    /// Never silently picks the first, last, or most-recent entry: returns [`XsecError::AmbiguousMatch`]
    /// whenever more than one candidate matches.
    pub fn resolve_unique(
        &self,
        process_name: &str,
        campaign: Option<&str>,
    ) -> Result<&XsdbRecord> {
        let matches: Vec<&XsdbRecord> = self
            .records
            .iter()
            .filter(|r| r.process_name == process_name)
            .filter(|r| match campaign {
                None => true,
                Some(camp) => record_matches_campaign(r, camp),
            })
            .collect();

        match matches.len() {
            0 => Err(XsecError::UnknownProcess {
                query: match campaign {
                    Some(c) => format!("{process_name} (campaign={c})"),
                    None => process_name.to_string(),
                },
                sqrt_s_gev: 0,
            }),
            1 => Ok(matches[0]),
            _ => {
                let candidates = matches
                    .iter()
                    .map(|r| {
                        let camp = r.campaign.as_deref().unwrap_or("<no-campaign>");
                        let prep = r.mcm_prepid.as_deref().unwrap_or("<no-prepid>");
                        format!(
                            "{} [campaign={}, mcm={}, xsec_pb={}]",
                            r.process_name, camp, prep, r.cross_section_pb
                        )
                    })
                    .collect();
                Err(XsecError::AmbiguousMatch {
                    target: match campaign {
                        Some(c) => format!("{process_name}@{c}"),
                        None => process_name.to_string(),
                    },
                    candidates,
                })
            }
        }
    }

    /// Emit a strictly valid `xsec-pack/0` TOML pack using default in-memory provenance and
    /// `license = "LicenseRef-Unspecified"`.
    ///
    /// Fails loudly with [`XsecError::AmbiguousMatch`] if duplicate `process_name` entries exist
    /// that are not cleanly disambiguated by distinct `campaign` tags.
    pub fn to_pack_toml(&self, pack_id: &str, edition: &str, sqrt_s_tev: f64) -> Result<String> {
        let meta = ImportMeta::in_memory_from_sha256(self.input_sha256.as_deref());
        self.to_pack_toml_with_meta(pack_id, edition, sqrt_s_tev, &meta)
    }

    /// Emit a strictly valid `xsec-pack/0` TOML pack with explicit provenance and license metadata.
    pub fn to_pack_toml_with_meta(
        &self,
        pack_id: &str,
        edition: &str,
        sqrt_s_tev: f64,
        meta: &ImportMeta,
    ) -> Result<String> {
        validate_slug(pack_id)?;
        SqrtSGeV::from_tev(sqrt_s_tev)?;
        validate_import_meta(meta, "xsdb")?;
        if edition.trim().is_empty() {
            return Err(XsecError::InvalidImport {
                format: "xsdb",
                reason: "edition cannot be empty".to_string(),
            });
        }

        // Group records by process_name to verify uniqueness or strict campaign disambiguation.
        let mut by_name: BTreeMap<&str, Vec<&XsdbRecord>> = BTreeMap::new();
        for rec in &self.records {
            by_name
                .entry(rec.process_name.as_str())
                .or_default()
                .push(rec);
        }

        // Resolve final deterministic (slug, record) pairs, failing loudly on any tie.
        let mut resolved: BTreeMap<String, &XsdbRecord> = BTreeMap::new();
        for (proc_name, group) in &by_name {
            if group.len() == 1 {
                let rec = group[0];
                let slug = sanitize_slug(proc_name, "xsdb");
                validate_slug(&slug)?;
                if let Some(prev) = resolved.insert(slug.clone(), rec) {
                    return Err(XsecError::AmbiguousMatch {
                        target: slug,
                        candidates: vec![prev.process_name.clone(), rec.process_name.clone()],
                    });
                }
            } else {
                // Multiple records share process_name: EVERY record must carry a unique non-empty campaign!
                let mut seen_camps: BTreeSet<String> = BTreeSet::new();
                let mut disambiguated = true;
                for rec in group {
                    let Some(camp) = rec
                        .campaign
                        .as_deref()
                        .map(str::trim)
                        .filter(|c| !c.is_empty())
                    else {
                        disambiguated = false;
                        break;
                    };
                    if !seen_camps.insert(camp.to_ascii_lowercase()) {
                        disambiguated = false;
                        break;
                    }
                }
                if !disambiguated {
                    let candidates = group
                        .iter()
                        .map(|r| {
                            format!(
                                "{} [campaign={}, xsec_pb={}]",
                                r.process_name,
                                r.campaign.as_deref().unwrap_or("<none>"),
                                r.cross_section_pb
                            )
                        })
                        .collect();
                    return Err(XsecError::AmbiguousMatch {
                        target: (*proc_name).to_string(),
                        candidates,
                    });
                }

                for rec in group {
                    let camp = rec.campaign.as_deref().unwrap().trim();
                    let slug = format!(
                        "{}_{}",
                        sanitize_slug(proc_name, "xsdb"),
                        sanitize_slug(camp, "camp")
                    );
                    validate_slug(&slug)?;
                    if let Some(prev) = resolved.insert(slug.clone(), rec) {
                        return Err(XsecError::AmbiguousMatch {
                            target: slug,
                            candidates: vec![
                                format!(
                                    "{} ({})",
                                    prev.process_name,
                                    prev.campaign.as_deref().unwrap_or("<none>")
                                ),
                                format!("{} ({camp})", rec.process_name),
                            ],
                        });
                    }
                }
            }
        }

        let mut out = String::new();
        let _ = writeln!(&mut out, "schema = \"xsec-pack/0\"");
        let _ = writeln!(&mut out, "id = {}", toml_quote(pack_id));
        let _ = writeln!(&mut out, "edition = {}", toml_quote(edition));
        let _ = writeln!(&mut out, "license = {}", toml_quote(&meta.license));
        out.push('\n');
        let _ = writeln!(&mut out, "[[source]]");
        let _ = writeln!(&mut out, "key = \"xsdb\"");
        let _ = writeln!(&mut out, "kind = \"database\"");
        let _ = writeln!(&mut out, "license = {}", toml_quote(&meta.license));
        let _ = writeln!(&mut out, "see_also = \"CMS XSDB offline export\"");

        for (slug, rec) in resolved {
            let energy = rec.energy_tev.unwrap_or(sqrt_s_tev);
            SqrtSGeV::from_tev(energy)?;
            let order = rec
                .accuracy
                .as_deref()
                .map(parse_order_label)
                .unwrap_or_else(|| parse_order_label("XSDB record"));

            out.push('\n');
            let _ = writeln!(&mut out, "[[process]]");
            let _ = writeln!(&mut out, "id = {}", toml_quote(&slug));
            let _ = writeln!(&mut out, "sqrt_s_tev = {}", format_toml_f64(energy));
            let _ = writeln!(&mut out, "cc = \"self\"");
            let _ = writeln!(&mut out, "order = {}", format_order_inline_toml(&order));
            let _ = writeln!(&mut out, "ew = \"none\"");
            let _ = writeln!(&mut out, "includes = []");
            let _ = writeln!(&mut out, "source = \"xsdb\"");
            let _ = writeln!(&mut out, "unit = \"pb\"");
            let _ = writeln!(
                &mut out,
                "value = {}",
                format_toml_f64(rec.cross_section_pb)
            );
            let _ = writeln!(
                &mut out,
                "x-process-name = {}",
                toml_quote(&rec.process_name)
            );
            if let Some(camp) = &rec.campaign {
                let _ = writeln!(&mut out, "x-campaign = {}", toml_quote(camp));
            }
            if let Some(ds) = &rec.dataset {
                let _ = writeln!(&mut out, "x-dataset = {}", toml_quote(ds));
            }
            if let Some(k) = rec.k_factor {
                let _ = writeln!(&mut out, "x-k-factor = {}", format_toml_f64(k));
            }
            if let Some(fe) = rec.filter_efficiency {
                let _ = writeln!(&mut out, "x-filter-efficiency = {}", format_toml_f64(fe));
            }
            if let Some(mcm) = &rec.mcm_prepid {
                let _ = writeln!(&mut out, "x-mcm-prepid = {}", toml_quote(mcm));
            }
            let location = match rec.source_index {
                Some(idx) => format!("record[{idx}] (process_name={})", rec.process_name),
                None => format!("process_name={}", rec.process_name),
            };
            write_imported_origin_toml(&mut out, meta, &location, "xsdb", None);
            if let Some(rel) = rec.total_uncertainty_rel {
                let _ = writeln!(&mut out, "[process.unc]");
                let _ = writeln!(&mut out, "kind = \"rel\"");
                let _ = writeln!(&mut out, "total_rule = \"given\"");
                let _ = writeln!(
                    &mut out,
                    "total = {{ down = {}, up = {} }}",
                    format_toml_f64(rel),
                    format_toml_f64(rel)
                );
            }
        }

        Ok(out)
    }
}

fn record_matches_campaign(rec: &XsdbRecord, camp: &str) -> bool {
    if let Some(rec_camp) = rec.campaign.as_deref() {
        return campaign_matches(rec_camp, camp);
    }
    rec.dataset
        .as_deref()
        .is_some_and(|d| campaign_matches(d, camp))
        || rec
            .mcm_prepid
            .as_deref()
            .is_some_and(|m| campaign_matches(m, camp))
        || campaign_matches(&rec.process_name, camp)
}

/// Extract a CMS campaign/era tag (e.g. `Run3Summer22EE`, `RunIISummer20UL18`, `RunIISummer20UL16APV`)
/// from a DAS path / `dataset_name` or McM `prepid` when an XSDB export omits a top-level `campaign`.
fn extract_campaign_from_metadata(
    dataset: Option<&str>,
    mcm_prepid: Option<&str>,
) -> Option<String> {
    if let Some(ds) = dataset {
        if let Some(camp) = extract_campaign_from_das(ds) {
            return Some(camp);
        }
    }
    if let Some(prep) = mcm_prepid {
        if let Some(camp) = extract_campaign_from_prepid(prep) {
            return Some(camp);
        }
    }
    None
}

fn extract_campaign_from_das(ds: &str) -> Option<String> {
    let parts: Vec<&str> = ds.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 2 {
        let processed = parts[1];
        let first_seg = processed.split('-').next().unwrap_or(processed);
        if let Some(camp) = extract_cms_campaign_token(first_seg, Some(processed)) {
            return Some(camp);
        }
    }
    extract_cms_campaign_token(ds, Some(ds))
}

fn extract_campaign_from_prepid(prep: &str) -> Option<String> {
    let parts: Vec<&str> = prep.split('-').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 3 {
        if let Some(camp) = extract_cms_campaign_token(parts[1], Some(prep)) {
            return Some(camp);
        }
    }
    extract_cms_campaign_token(prep, Some(prep))
}

fn extract_cms_campaign_token(tok: &str, full_context: Option<&str>) -> Option<String> {
    const RUN_PREFIXES: &[&str] = &["Phase2", "RunII", "Run3", "Run2", "RunI", ""];
    const SEASONS: &[&str] = &["Summer", "Winter", "Spring", "Autumn", "Fall"];
    const SUB_ERAS: &[&str] = &["BPix", "preVFP", "postVFP", "APV", "EE"];

    let bytes = tok.as_bytes();
    for i in 0..bytes.len() {
        if !tok.is_char_boundary(i) {
            continue;
        }
        // Require start-of-token or non-alphanumeric boundary before the campaign prefix.
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            continue;
        }
        for &prefix in RUN_PREFIXES {
            let Some(after_prefix) = strip_ascii_prefix_len(tok, i, prefix) else {
                continue;
            };
            for &season in SEASONS {
                let Some(after_season) = strip_ascii_prefix_len(tok, after_prefix, season) else {
                    continue;
                };
                if after_season + 2 > bytes.len()
                    || !bytes[after_season].is_ascii_digit()
                    || !bytes[after_season + 1].is_ascii_digit()
                {
                    continue;
                }
                let mut end = after_season + 2;
                // Optional `UL\d\d` suffix (e.g. `RunIISummer20UL18`, `RunIISummer20UL16`).
                if end + 4 <= bytes.len()
                    && bytes[end..end + 2].eq_ignore_ascii_case(b"ul")
                    && bytes[end + 2].is_ascii_digit()
                    && bytes[end + 3].is_ascii_digit()
                {
                    end += 4;
                }
                // Optional immediately attached (or `_`/`-`-delimited) sub-era tag.
                let mut has_sub_era = false;
                let sub_start = if end < bytes.len() && matches!(bytes[end], b'_' | b'-') {
                    end + 1
                } else {
                    end
                };
                for &sub in SUB_ERAS {
                    if let Some(after_sub) = strip_ascii_prefix_len(tok, sub_start, sub) {
                        if sub.eq_ignore_ascii_case("ee")
                            && after_sub < bytes.len()
                            && bytes[after_sub].eq_ignore_ascii_case(&b'e')
                        {
                            continue;
                        }
                        end = after_sub;
                        has_sub_era = true;
                        break;
                    }
                }
                if !tok.is_char_boundary(end) {
                    continue;
                }
                let mut camp = tok[i..end].to_string();
                // Handle CMS UL16 APV naming where `APV` appears after the data tier
                // (e.g. `RunIISummer20UL16MiniAODAPVv2` or `RunIISummer20UL16wmLHEGSAPV`)
                // or `preVFP` appears in the Global Tag.
                if !has_sub_era && camp.to_ascii_lowercase().ends_with("ul16") {
                    let tail = &tok[end..];
                    if tail_indicates_apv(tail)
                        || full_context.is_some_and(context_indicates_prevfp)
                    {
                        camp.push_str("APV");
                    }
                }
                return Some(camp);
            }
        }
    }

    // Fallback: standalone `UL\d\d` era token (e.g. `UL16APV`, `UL18`).
    for i in 0..bytes.len() {
        if !tok.is_char_boundary(i) || (i > 0 && bytes[i - 1].is_ascii_alphanumeric()) {
            continue;
        }
        if i + 4 <= bytes.len()
            && bytes[i..i + 2].eq_ignore_ascii_case(b"ul")
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
        {
            let mut end = i + 4;
            let sub_start = if end < bytes.len() && matches!(bytes[end], b'_' | b'-') {
                end + 1
            } else {
                end
            };
            for &sub in &["preVFP", "postVFP", "APV"] {
                if let Some(after_sub) = strip_ascii_prefix_len(tok, sub_start, sub) {
                    end = after_sub;
                    break;
                }
            }
            if (end == bytes.len() || !bytes[end].is_ascii_alphanumeric())
                && tok.is_char_boundary(end)
            {
                return Some(tok[i..end].to_string());
            }
        }
    }

    None
}

fn strip_ascii_prefix_len(s: &str, start: usize, prefix: &str) -> Option<usize> {
    let end = start + prefix.len();
    let bytes = s.as_bytes();
    if end <= bytes.len() && bytes[start..end].eq_ignore_ascii_case(prefix.as_bytes()) {
        Some(end)
    } else {
        None
    }
}

fn tail_indicates_apv(tail: &str) -> bool {
    let bytes = tail.as_bytes();
    let mut offset = 0usize;
    while offset + 3 <= bytes.len() {
        if bytes[offset..offset + 3].eq_ignore_ascii_case(b"apv") {
            let after = offset + 3;
            let boundary_ok = after == bytes.len()
                || !bytes[after].is_ascii_alphabetic()
                || (bytes[after].eq_ignore_ascii_case(&b'v')
                    && after + 1 < bytes.len()
                    && bytes[after + 1].is_ascii_digit());
            if boundary_ok {
                return true;
            }
        }
        offset += 1;
    }
    false
}

fn context_indicates_prevfp(ctx: &str) -> bool {
    let lower = ctx.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle = b"prevfp";
    let mut offset = 0usize;
    while offset + needle.len() <= bytes.len() {
        if &bytes[offset..offset + needle.len()] == needle {
            let before_ok = offset == 0 || !bytes[offset - 1].is_ascii_alphanumeric();
            let after = offset + needle.len();
            let after_ok = after == bytes.len() || !bytes[after].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
        }
        offset += 1;
    }
    false
}

fn parse_energy_tev_value(val: &serde_json::Value) -> Option<f64> {
    match val {
        serde_json::Value::Number(n) => {
            let e = n.as_f64()?;
            if !e.is_finite() {
                None
            } else if (1.0..=200.0).contains(&e) {
                Some(e)
            } else if (1000.0..=200_000.0).contains(&e) {
                Some(e / 1000.0)
            } else {
                None
            }
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if is_sentinel_missing(trimmed) {
                return None;
            }
            if trimmed.len() > 3 {
                let split = trimmed.len() - 3;
                if trimmed.is_char_boundary(split) {
                    let suffix = &trimmed[split..];
                    let head = trimmed[..split].trim();
                    if suffix.eq_ignore_ascii_case("tev") {
                        let e = head.parse::<f64>().ok()?;
                        return (e.is_finite() && (1.0..=200.0).contains(&e)).then_some(e);
                    }
                    if suffix.eq_ignore_ascii_case("gev") {
                        let e = head.parse::<f64>().ok()?;
                        return (e.is_finite() && (1000.0..=200_000.0).contains(&e))
                            .then_some(e / 1000.0);
                    }
                }
            }
            let e = trimmed.parse::<f64>().ok()?;
            if !e.is_finite() {
                None
            } else if (1.0..=200.0).contains(&e) {
                Some(e)
            } else if (1000.0..=200_000.0).contains(&e) {
                Some(e / 1000.0)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn first_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<&'a serde_json::Value> {
    for &k in keys {
        if let Some(v) = obj.get(k) {
            return Some(v);
        }
    }
    None
}

fn first_non_empty_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<String> {
    for &k in keys {
        if let Some(serde_json::Value::String(s)) = obj.get(k) {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !is_sentinel_missing(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn is_sentinel_missing(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    matches!(lc.as_str(), "" | "none" | "null" | "n/a" | "na" | "-")
}

enum OptFloat {
    MissingOrEmpty,
    Valid(f64),
    Invalid(String),
}

fn parse_opt_f64_value(val: &serde_json::Value) -> OptFloat {
    match val {
        serde_json::Value::Null => OptFloat::MissingOrEmpty,
        serde_json::Value::Number(n) => match n.as_f64() {
            Some(v) if v.is_finite() => OptFloat::Valid(v),
            _ => OptFloat::Invalid(n.to_string()),
        },
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if is_sentinel_missing(trimmed) {
                return OptFloat::MissingOrEmpty;
            }
            match trimmed.parse::<f64>() {
                Ok(v) if v.is_finite() => OptFloat::Valid(v),
                _ => OptFloat::Invalid(trimmed.to_string()),
            }
        }
        other => OptFloat::Invalid(other.to_string()),
    }
}

fn parse_xsec_pb_value(val: &serde_json::Value) -> std::result::Result<f64, String> {
    match val {
        serde_json::Value::Number(n) => n
            .as_f64()
            .filter(|v| v.is_finite())
            .ok_or_else(|| format!("non-finite numeric value '{n}'")),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if is_sentinel_missing(trimmed) {
                return Err(format!("empty or missing string '{trimmed}'"));
            }
            let (num_str, unit) = split_optional_unit(trimmed);
            let v: f64 = num_str
                .parse()
                .map_err(|_| format!("cannot parse '{trimmed}' as float"))?;
            if !v.is_finite() {
                return Err(format!("non-finite cross section '{trimmed}'"));
            }
            Ok(v * unit.unwrap_or(XsecUnit::Pb).to_pb_factor())
        }
        other => Err(format!("unexpected JSON type for cross_section: {other}")),
    }
}

fn parse_xsdb_uncertainty(
    val: &serde_json::Value,
    xsec_pb: f64,
) -> std::result::Result<Option<(f64, f64)>, String> {
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => {
            let v = n
                .as_f64()
                .filter(|v| v.is_finite())
                .ok_or_else(|| format!("non-finite uncertainty '{n}'"))?;
            // Negative (e.g. -1, -1.0) or zero (0, 0.0) XSDB values are unknown/absent sentinels.
            if v <= 0.0 {
                return Ok(None);
            }
            Ok(Some((v / xsec_pb, v)))
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if is_sentinel_missing(trimmed) {
                return Ok(None);
            }
            let stripped = trimmed
                .strip_prefix("+/-")
                .or_else(|| trimmed.strip_prefix("+-"))
                .or_else(|| trimmed.strip_prefix('±'))
                .unwrap_or(trimmed)
                .trim();
            if let Some(pct_body) = stripped.strip_suffix('%') {
                let pct: f64 = pct_body
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid percent uncertainty '{trimmed}'"))?;
                if !pct.is_finite() {
                    return Err(format!("non-finite percent uncertainty '{trimmed}'"));
                }
                if pct <= 0.0 {
                    return Ok(None);
                }
                let rel = pct * 0.01;
                Ok(Some((rel, rel * xsec_pb)))
            } else {
                let (num_str, unit) = split_optional_unit(stripped);
                let v: f64 = num_str
                    .parse()
                    .map_err(|_| format!("invalid uncertainty '{trimmed}'"))?;
                if !v.is_finite() {
                    return Err(format!("non-finite uncertainty '{trimmed}'"));
                }
                if v <= 0.0 {
                    return Ok(None);
                }
                let abs_pb = v * unit.unwrap_or(XsecUnit::Pb).to_pb_factor();
                Ok(Some((abs_pb / xsec_pb, abs_pb)))
            }
        }
        other => Err(format!("unexpected JSON type for uncertainty: {other}")),
    }
}

fn split_optional_unit(s: &str) -> (&str, Option<XsecUnit>) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::Pack;
    use crate::provenance::{EntryOrigin, SourceKind};

    const SYNTH_XSDB: &str = include_str!("../../tests/fixtures/xsdb_synthetic_defects.json");

    #[test]
    fn campaign_matches_enforces_strict_suffix_boundaries() {
        assert!(campaign_matches("Summer22", "Summer22"));
        assert!(campaign_matches("Run3Summer22", "Summer22"));
        assert!(campaign_matches("Run3Summer22_NanoAODv12", "Summer22"));
        assert!(!campaign_matches("Summer22EE", "Summer22"));
        assert!(!campaign_matches("Run3Summer22EE", "Summer22"));
        assert!(!campaign_matches("Run3Summer22EE_NanoAODv12", "Summer22"));
        assert!(campaign_matches("Run3Summer22EE_NanoAODv12", "Summer22EE"));

        assert!(campaign_matches("Run3Summer23", "Summer23"));
        assert!(!campaign_matches("Run3Summer23BPix", "Summer23"));
        assert!(campaign_matches("Run3Summer23BPix", "Summer23BPix"));

        assert!(campaign_matches("RunIISummer20UL16", "UL16"));
        assert!(!campaign_matches("RunIISummer20UL16APV", "UL16"));
        assert!(campaign_matches("RunIISummer20UL16APV", "UL16APV"));

        // Separator-delimited CMS sub-era extensions MUST NOT match base campaigns.
        assert!(!campaign_matches("Summer22_EE", "Summer22"));
        assert!(!campaign_matches("Summer22-EE", "Summer22"));
        assert!(!campaign_matches("Run3Summer22_EE_NanoAODv12", "Summer22"));
        assert!(campaign_matches(
            "Run3Summer22_EE_NanoAODv12",
            "Summer22_EE"
        ));
        assert!(!campaign_matches("Summer23_BPix", "Summer23"));
        assert!(!campaign_matches("Summer23-BPix", "Summer23"));
        assert!(!campaign_matches("UL16_APV", "UL16"));
        assert!(!campaign_matches("UL16-APV", "UL16"));
        assert!(!campaign_matches("UL16_preVFP", "UL16"));
        assert!(!campaign_matches("UL16-postVFP", "UL16"));

        assert!(!campaign_matches("Summer22", ""));
        assert!(!campaign_matches("", "Summer22"));
    }

    #[test]
    fn explicit_campaign_does_not_fall_back_to_process_name_or_dataset() {
        let json = r#"[
            {
                "process_name": "TT_Summer22_TuneCP5",
                "campaign": "Run3Summer22EE",
                "dataset": "SYNTH_TT_Summer22_NANO",
                "cross_section": "97.50",
                "energy": "13.6 TeV"
            },
            {
                "process_name": "DY_13p6TeV",
                "campaign": "Run3Summer22",
                "cross_section": "6225.4",
                "energy": "13600 GeV"
            }
        ]"#;
        let rep = parse_xsdb_json(json).unwrap();
        assert_eq!(rep.records.len(), 2);
        // Unit-suffixed energies parsed cleanly to TeV!
        assert!((rep.records[0].energy_tev.unwrap() - 13.6).abs() < 1e-12);
        assert!((rep.records[1].energy_tev.unwrap() - 13.6).abs() < 1e-12);

        // Record with explicit campaign="Run3Summer22EE" MUST NOT match "Summer22" even though
        // process_name and dataset contain "Summer22"!
        assert!(rep
            .resolve_unique("TT_Summer22_TuneCP5", Some("Summer22"))
            .is_err());
        let matched = rep
            .resolve_unique("TT_Summer22_TuneCP5", Some("Summer22EE"))
            .unwrap();
        assert!((matched.cross_section_pb - 97.50).abs() < 1e-12);
    }

    #[test]
    fn sanitize_synthetic_defects_and_quarantine_zeros() {
        let report = parse_xsdb_json(SYNTH_XSDB).expect("synthetic XSDB parses cleanly");

        // 6 valid records, 4 quarantined ("0.0", 0, "NaN", "-4.2").
        assert_eq!(report.records.len(), 6);
        assert_eq!(report.quarantined.len(), 4);
        assert!(report.records.iter().all(|r| r.cross_section_pb > 0.0));

        // Empty "" and "none" kFactor emitted as warnings.
        let k_warns: Vec<&XsdbIssue> = report
            .warnings
            .iter()
            .filter(|w| w.code == "XSDB_MISSING_KFACTOR")
            .collect();
        assert_eq!(k_warns.len(), 2);

        // Mixed percent ("2%") vs absolute pb ("1.95") normalized identically to 0.02 relative!
        let r_s22 = report
            .resolve_unique("SynthTTto2L2Nu_13p6TeV", Some("Summer22"))
            .unwrap();
        let r_s22ee = report
            .resolve_unique("SynthTTto2L2Nu_13p6TeV", Some("Summer22EE"))
            .unwrap();
        assert!((r_s22.cross_section_pb - 96.82).abs() < 1e-12);
        assert!((r_s22.total_uncertainty_rel.unwrap() - 0.02).abs() < 1e-12);
        assert!((r_s22.total_uncertainty_pb.unwrap() - (96.82 * 0.02)).abs() < 1e-12);
        assert!((r_s22.k_factor.unwrap() - 1.15).abs() < 1e-12);

        assert!((r_s22ee.cross_section_pb - 97.50).abs() < 1e-12);
        assert!((r_s22ee.total_uncertainty_pb.unwrap() - 1.95).abs() < 1e-12);
        assert!((r_s22ee.total_uncertainty_rel.unwrap() - 0.02).abs() < 1e-12);
        assert!(r_s22ee.k_factor.is_none());

        // Campaign suffix-guard disambiguates Summer23 vs Summer23BPix and UL16 vs UL16APV.
        let r_s23 = report
            .resolve_unique("SynthDYto2L_M50", Some("Summer23"))
            .unwrap();
        let r_s23b = report
            .resolve_unique("SynthDYto2L_M50", Some("Summer23BPix"))
            .unwrap();
        assert!((r_s23.cross_section_pb - 6225.4).abs() < 1e-12);
        assert!((r_s23.total_uncertainty_rel.unwrap() - 0.015).abs() < 1e-12);
        assert!((r_s23b.cross_section_pb - 6230.1).abs() < 1e-12);

        let r_ul16 = report
            .resolve_unique("SynthWJets_UL", Some("UL16"))
            .unwrap();
        let r_ul16apv = report
            .resolve_unique("SynthWJets_UL", Some("UL16APV"))
            .unwrap();
        assert!((r_ul16.cross_section_pb - 61526.7).abs() < 1e-12);
        assert!((r_ul16apv.cross_section_pb - 61500.0).abs() < 1e-12);

        // Without campaign, duplicate process_name MUST fail loudly with AmbiguousMatch!
        let ambig = report.resolve_unique("SynthTTto2L2Nu_13p6TeV", None);
        assert!(matches!(ambig, Err(XsecError::AmbiguousMatch { .. })));

        // Campaign-disambiguated records emit valid xsec-pack/0 TOML that round-trips cleanly.
        let toml_out = report
            .to_pack_toml("cms-xsdb-synth", "2026.01", 13.6)
            .expect("campaign-disambiguated XSDB emits valid TOML");
        assert!(toml_out.contains("license = \"LicenseRef-Unspecified\""));
        assert!(!toml_out.contains("CC-BY-4.0"));
        let pack = Pack::from_toml_str(&toml_out, |_| None)
            .expect("emitted XSDB pack TOML must parse cleanly");
        assert_eq!(pack.license, "LicenseRef-Unspecified");
        assert_eq!(pack.sources["xsdb"].kind, Some(SourceKind::Database));
        assert_eq!(pack.processes.len(), 6);
        assert!(pack.processes.iter().all(|p| matches!(
            p.origin,
            Some(EntryOrigin::Imported { ref importer, .. }) if importer == "xsdb"
        )));
    }

    #[test]
    fn xsdb_handles_wrapped_records_and_data_layouts() {
        let records_layout = r#"{
            "records": [
                {"process_name": "SynthProcA", "cross_section": "12.5", "total_uncertainty": "4%", "kFactor": "1.0"}
            ]
        }"#;
        let rep1 = parse_xsdb_json(records_layout).unwrap();
        assert_eq!(rep1.records.len(), 1);
        assert!((rep1.records[0].cross_section_pb - 12.5).abs() < 1e-12);

        let data_layout = r#"{
            "data": [
                {"process_name": "SynthProcB", "cross_section": 45.0, "total_uncertainty": 0.9, "kFactor": 1.1}
            ]
        }"#;
        let rep2 = parse_xsdb_json(data_layout).unwrap();
        assert_eq!(rep2.records.len(), 1);
        assert!((rep2.records[0].total_uncertainty_rel.unwrap() - 0.02).abs() < 1e-12);
    }

    #[test]
    fn xsdb_unresolved_duplicate_tie_fails_loudly_in_resolve_and_to_pack_toml() {
        let dup_tie = r#"[
            {"process_name": "SynthDupSample", "campaign": "Summer22EE", "cross_section": "10.0", "kFactor": "1.0"},
            {"process_name": "SynthDupSample", "campaign": "Summer22EE", "cross_section": "11.5", "kFactor": "1.0"}
        ]"#;
        let rep = parse_xsdb_json(dup_tie).unwrap();
        assert_eq!(rep.records.len(), 2);

        assert!(matches!(
            rep.resolve_unique("SynthDupSample", Some("Summer22EE")),
            Err(XsecError::AmbiguousMatch { .. })
        ));
        assert!(matches!(
            rep.to_pack_toml("cms-xsdb-dup", "2026.01", 13.6),
            Err(XsecError::AmbiguousMatch { .. })
        ));

        // Also fails when campaign is missing on duplicates.
        let no_camp_tie = r#"[
            {"process_name": "SynthNoCamp", "cross_section": "10.0", "kFactor": "1.0"},
            {"process_name": "SynthNoCamp", "cross_section": "10.5", "kFactor": "1.0"}
        ]"#;
        let rep_nc = parse_xsdb_json(no_camp_tie).unwrap();
        assert!(matches!(
            rep_nc.to_pack_toml("cms-xsdb-nocamp", "2026.01", 13.6),
            Err(XsecError::AmbiguousMatch { .. })
        ));
    }

    #[test]
    fn xsdb_negative_or_zero_uncertainty_is_unknown() {
        let json = r#"[
            {"process_name": "NegStrInt", "cross_section": "100.0", "total_uncertainty": "-1", "kFactor": "1.0"},
            {"process_name": "NegStrFloat", "cross_section": "100.0", "total_uncertainty": "-1.0", "kFactor": "1.0"},
            {"process_name": "NegNum", "cross_section": "100.0", "total_uncertainty": -1, "kFactor": "1.0"},
            {"process_name": "ZeroStrInt", "cross_section": "100.0", "total_uncertainty": "0", "kFactor": "1.0"},
            {"process_name": "ZeroStrFloat", "cross_section": "100.0", "total_uncertainty": "0.0", "kFactor": "1.0"},
            {"process_name": "ZeroNum", "cross_section": "100.0", "total_uncertainty": 0.0, "kFactor": "1.0"},
            {"process_name": "ZeroPct", "cross_section": "100.0", "total_uncertainty": "0%", "kFactor": "1.0"},
            {"process_name": "NegPct", "cross_section": "100.0", "total_uncertainty": "-2.5%", "kFactor": "1.0"},
            {"process_name": "NoneStr", "cross_section": "100.0", "total_uncertainty": "none", "kFactor": "1.0"},
            {"process_name": "EmptyStr", "cross_section": "100.0", "total_uncertainty": "", "kFactor": "1.0"},
            {"process_name": "ValidUnc", "cross_section": "100.0", "total_uncertainty": "2.5", "kFactor": "1.0"}
        ]"#;
        let rep = parse_xsdb_json(json).expect("sentinel uncertainties parse cleanly");
        assert_eq!(rep.records.len(), 11);
        assert!(
            !rep.warnings
                .iter()
                .any(|w| w.code == "XSDB_INVALID_UNCERTAINTY"),
            "sentinels should be silently treated as unknown, got warnings: {:?}",
            rep.warnings
        );

        for name in [
            "NegStrInt",
            "NegStrFloat",
            "NegNum",
            "ZeroStrInt",
            "ZeroStrFloat",
            "ZeroNum",
            "ZeroPct",
            "NegPct",
            "NoneStr",
            "EmptyStr",
        ] {
            let rec = rep.resolve_unique(name, None).unwrap();
            assert!(
                rec.total_uncertainty_rel.is_none() && rec.total_uncertainty_pb.is_none(),
                "{name} must treat negative/zero/empty sentinel as unknown (None), got rel={:?} pb={:?}",
                rec.total_uncertainty_rel,
                rec.total_uncertainty_pb
            );
        }

        let valid = rep.resolve_unique("ValidUnc", None).unwrap();
        assert!((valid.total_uncertainty_pb.unwrap() - 2.5).abs() < 1e-12);
        assert!((valid.total_uncertainty_rel.unwrap() - 0.025).abs() < 1e-12);

        // Only the 1 valid uncertainty emits [process.unc] in TOML!
        let toml_out = rep
            .to_pack_toml("cms-xsdb-sentinels", "2026.01", 13.6)
            .unwrap();
        assert_eq!(toml_out.matches("[process.unc]").count(), 1);
        let pack = Pack::from_toml_str(&toml_out, |_| None).unwrap();
        assert_eq!(pack.processes.len(), 11);
    }

    #[test]
    fn xsdb_real_shaped_campaign_free_dump_disambiguates_from_das_and_prepid() {
        let dump = r#"[
            {
                "process_name": "TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8",
                "DAS": "/TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8/Run3Summer22NanoAODv12-130X_mcRun3_2022_realistic_v5-v2/NANOAODSIM",
                "MCM": "TOP-Run3Summer22wmLHEGS-00018",
                "created": "2024-03-11T10:15:00Z",
                "energy": "13.6",
                "cross_section": "96.82",
                "total_uncertainty": "-1",
                "kFactor": "1.0",
                "accuracy": "NLO"
            },
            {
                "process_name": "TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8",
                "DAS": "/TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8/Run3Summer22EENanoAODv12-130X_mcRun3_2022_realistic_postEE_v6-v2/NANOAODSIM",
                "MCM": "TOP-Run3Summer22EEwmLHEGS-00042",
                "created": "2024-03-12T14:20:00Z",
                "energy": "13.6",
                "cross_section": "97.50",
                "total_uncertainty": "0.0",
                "kFactor": "1.0",
                "accuracy": "NLO"
            },
            {
                "process_name": "WJetsToLNu_TuneCP5_13TeV-madgraphMLM-pythia8",
                "dataset_name": "/WJetsToLNu_TuneCP5_13TeV-madgraphMLM-pythia8/RunIISummer20UL16MiniAODv2-106X_mcRun2_asymptotic_v17-v1/MINIAODSIM",
                "prepid": "SMP-RunIISummer20UL16wmLHEGS-00004",
                "energy": "13",
                "cross_section": "61526.7",
                "total_uncertainty": "2%",
                "kFactor": "1.21"
            },
            {
                "process_name": "WJetsToLNu_TuneCP5_13TeV-madgraphMLM-pythia8",
                "dataset_name": "/WJetsToLNu_TuneCP5_13TeV-madgraphMLM-pythia8/RunIISummer20UL16MiniAODAPVv2-106X_mcRun2_asymptotic_preVFP_v11-v1/MINIAODSIM",
                "prepid": "SMP-RunIISummer20UL16wmLHEGSAPV-00005",
                "energy": "13",
                "cross_section": "61500.0",
                "total_uncertainty": "-1.0",
                "kFactor": "1.21"
            },
            {
                "process_name": "DYJetsToLL_M-50_TuneCP5_13TeV-amcatnloFXFX-pythia8",
                "prepid": "SMP-RunIISummer20UL18wmLHEGS-00012",
                "energy": "13",
                "cross_section": "6529.0",
                "total_uncertainty": "1.5%",
                "kFactor": "1.0"
            }
        ]"#;

        let rep = parse_xsdb_json(dump).expect("real-shaped XSDB dump parses cleanly");
        assert_eq!(rep.records.len(), 5);

        let r22 = rep
            .resolve_unique("TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8", Some("Summer22"))
            .unwrap();
        let r22ee = rep
            .resolve_unique(
                "TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8",
                Some("Summer22EE"),
            )
            .unwrap();
        assert_eq!(r22.campaign.as_deref(), Some("Run3Summer22"));
        assert_eq!(r22ee.campaign.as_deref(), Some("Run3Summer22EE"));
        assert!(r22.total_uncertainty_rel.is_none());
        assert!(r22ee.total_uncertainty_rel.is_none());

        let r_ul16 = rep
            .resolve_unique("WJetsToLNu_TuneCP5_13TeV-madgraphMLM-pythia8", Some("UL16"))
            .unwrap();
        let r_ul16apv = rep
            .resolve_unique(
                "WJetsToLNu_TuneCP5_13TeV-madgraphMLM-pythia8",
                Some("UL16APV"),
            )
            .unwrap();
        assert_eq!(r_ul16.campaign.as_deref(), Some("RunIISummer20UL16"));
        assert_eq!(r_ul16apv.campaign.as_deref(), Some("RunIISummer20UL16APV"));

        let r_ul18 = rep
            .resolve_unique(
                "DYJetsToLL_M-50_TuneCP5_13TeV-amcatnloFXFX-pythia8",
                Some("UL18"),
            )
            .unwrap();
        assert_eq!(r_ul18.campaign.as_deref(), Some("RunIISummer20UL18"));

        let meta = ImportMeta::from_content("xsdb_dump.json", dump);
        let toml_out = rep
            .to_pack_toml_with_meta("cms-xsdb-real", "2026.01", 13.6, &meta)
            .expect("distinct extracted eras disambiguate cleanly into valid pack TOML");
        let pack = Pack::from_toml_str(&toml_out, |_| None).unwrap();
        assert_eq!(pack.processes.len(), 5);
        assert_eq!(pack.license, "LicenseRef-Unspecified");
        assert!(pack.processes.iter().all(|p| matches!(
            p.origin,
            Some(EntryOrigin::Imported { ref file, ref sha256, ref importer, .. })
                if file == "xsdb_dump.json" && sha256 == &meta.input_sha256 && importer == "xsdb"
        )));

        // Unresolved identical-era tie (two Run3Summer22EE entries for same process_name)
        // MUST STILL fail loudly with AmbiguousMatch!
        let same_era_tie = r#"[
            {
                "process_name": "TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8",
                "DAS": "/TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8/Run3Summer22EENanoAODv12-v1/NANOAODSIM",
                "cross_section": "97.50"
            },
            {
                "process_name": "TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8",
                "DAS": "/TTto2L2Nu_TuneCP5_13p6TeV_powheg-pythia8/Run3Summer22EENanoAODv12-v2/NANOAODSIM",
                "cross_section": "98.10"
            }
        ]"#;
        let tie_rep = parse_xsdb_json(same_era_tie).unwrap();
        assert!(matches!(
            tie_rep.to_pack_toml("cms-xsdb-tie", "2026.01", 13.6),
            Err(XsecError::AmbiguousMatch { .. })
        ));
    }

    #[test]
    fn xsdb_real_format_nocampaign_fixture_roundtrips() {
        const NOCAMP_FIXTURE: &str =
            include_str!("../../tests/fixtures/xsdb_real_format_nocampaign.json");
        let rep = parse_xsdb_json(NOCAMP_FIXTURE).expect("real-format fixture parses cleanly");
        assert_eq!(rep.records.len(), 5);
        assert!(rep.quarantined.is_empty());
        let meta = ImportMeta::from_content("xsdb_real_format_nocampaign.json", NOCAMP_FIXTURE);
        let toml_out = rep
            .to_pack_toml_with_meta("cms-xsdb-nocamp", "2026.01", 13.6, &meta)
            .unwrap();
        assert_eq!(toml_out.matches("[process.unc]").count(), 2);
        let pack = Pack::from_toml_str(&toml_out, |_| None).unwrap();
        assert_eq!(pack.processes.len(), 5);
        assert_eq!(pack.license, "LicenseRef-Unspecified");
    }
}
